#!/usr/bin/env python3
"""Execute the fixed Route A kernel's entry branch on a reviewed QEMU machine.

The input remains the host-verified ordinary ARM64 candidate. A synthetic ADT,
boot_args and an EL1 trampoline replace firmware; no TB371FC device is accessed.
A GDB hardware breakpoint plus one instruction step establishes actual execution
of __start's branch. UART intent or translated code alone never passes that gate.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from xml.parsers import expat

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_route_a_loader as loader
import minimal_empty_nvram as nvram
import route_a_qemu_platform as platforms

ROOT = Path(__file__).resolve().parents[1]
SOURCES = platforms.VIRT_SOURCES
RAM_BASE, RAM_SIZE, BLOCK = platforms.VIRT_RAM_BASE, platforms.VIRT_RAM_SIZE, 0x200000
STUB_BASE, STUB_LIMIT, BOOT_SIZE = platforms.VIRT_STUB_BASE, platforms.VIRT_STUB_LIMIT, 0x4000
MAX_LOG = 16 * 1024 * 1024
UINT64_END = 1 << 64
DEBUGGER_SYMBOL = "_DebuggerTrapWithState"
STRING_LIMIT, STACK_LIMIT, VA_LIST_LIMIT, READ_CHUNK = 512, 256, 256, 64
CORE_NAMES = tuple(f"x{i}" for i in range(31)) + ("sp", "pc", "cpsr")
CPUS = platforms.VIRT_CPUS
CLOCK_MODES = ("host-virtual", "instruction-1ns", "instruction-4ns")
HOST_TOOL_TIMEOUT_DEFAULT, HOST_TOOL_TIMEOUT_LIMIT = 30.0, 600.0
# Keep idle time host-paced: sleep=off can warp an idle CPU to a far-future
# ARM timer expiry and wedge QEMU 10.0.13 when resuming a GDB breakpoint.
INSTRUCTION_CLOCK = "shift=0,align=off,sleep=on"
INSTRUCTION_CLOCK_4NS = "shift=2,align=off,sleep=on"
QUALIFICATION = {
    "qemu_kernel_entry_executed": False,
    "qemu_early_cpu_entry_observed": False,
    "qemu_debugger_snapshot_verified": False,
    "tb371fc_primary_entry_verified": False,
    "runtime_kernel_slide_verified": False,
    "uefi_allocation_verified": False,
    "board_adt_verified": False,
    "tb371fc_kernel_qualified": False,
    "os_boot_verified": False,
}


class EntryError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise EntryError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path)
    hashed, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hashed.update(chunk)
            size += len(chunk)
    return {"path": str(path), "size": size, "sha256": hashed.hexdigest()}


def regular(path):
    path = Path(path).absolute()
    require(path.is_file() and not path.is_symlink(), f"not a regular input: {path}")
    path = path.resolve()
    require(not any(c in str(path) for c in ",\r\n"), "QEMU input path contains a delimiter")
    return path


def read_seed(path):
    """Read exactly one regular 256-byte seed, never a stream or a symlink."""
    path = regular(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == 256,
                "seed file must be regular and exactly 256 bytes")
        seed = stream.read(257)
    require(len(seed) == 256, "seed file changed size while reading")
    return seed, {"path": str(path), "size": len(seed), "sha256": digest(seed)}


def plan_owner_root_manifest(args, platform, adt_kind, native_devices, storage):
    """Bind an explicit VROOT01 envelope to the selected UFS image, not trust.

    Geometry follows VerifiedRoot 974f043d: 160-byte header, 384-byte signature
    and one 32-byte digest per 4096-byte block. Signature/table authentication
    and the independent compiled-in public key remain the kernel's job.
    """
    supplied = getattr(args, "owner_root_manifest", None)
    if supplied is None:
        return None
    require(platform["machine"] == "tb371fc" and adt_kind == "tb371fc" and native_devices and
            getattr(args, "ufs_lun0", None) is not None and getattr(args, "ramdisk", None) is None,
            "OwnerRootManifest requires native TB371FC with explicit UFS LUN0 and no RAMDisk")
    require(len(storage) == 1 and storage[0].get("lun") == 0 and
            storage[0].get("bus") == "ufs0" and storage[0].get("read_only") is True and
            storage[0].get("logical_block_size") == 4096,
            "OwnerRootManifest requires the selected read-only UFS LUN0")
    disk = storage[0]
    require(type(disk.get("size")) is int and 0 < disk["size"] < UINT64_END and disk["size"] % 4096 == 0 and
            isinstance(disk.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", disk["sha256"]),
            "OwnerRootManifest requires a complete UFS input identity")
    path = regular(supplied)
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        memory_size = platform["ram_base"] + platform["ram_size"] - platform["physical_base"]
        require(stat.S_ISREG(info.st_mode) and 544 <= info.st_size <= memory_size // 2,
                "OwnerRootManifest is truncated or exceeds half of boot memory")
        header = stream.read(160)
        require(len(header) == 160 and header[:8] == b"VROOT01\0",
                "OwnerRootManifest has an invalid VROOT01 header")
        version, header_bytes, block_bytes, flags = struct.unpack_from("<4I", header, 8)
        image_bytes, block_count = struct.unpack_from("<2Q", header, 24)
        generation = struct.unpack_from("<Q", header, 152)[0]
        require((version, header_bytes, block_bytes, flags) == (1, 160, 4096, 0) and generation > 0,
                "OwnerRootManifest header version, sizes, flags or generation differ")
        require(image_bytes == disk["size"] and block_count == image_bytes // 4096 and
                0 < block_count <= (UINT64_END - 1 - 544) // 32 and
                info.st_size == 544 + block_count * 32,
                "OwnerRootManifest geometry does not match the complete selected UFS image")
        require(header[56:88].hex() == disk["sha256"],
                "OwnerRootManifest image identity does not match selected UFS LUN0")
        hashed, size = hashlib.sha256(header), len(header)
        while chunk := stream.read(1024 * 1024):
            hashed.update(chunk)
            size += len(chunk)
            require(size <= info.st_size, "OwnerRootManifest grew while reading")
        require(size == info.st_size and os.fstat(stream.fileno()).st_size == info.st_size,
                "OwnerRootManifest changed size while reading")
    return {"input": {"path": str(path), "size": size, "sha256": hashed.hexdigest()},
            "geometry": {"format": "VROOT01", "header_bytes": header_bytes,
                         "signature_bytes": 384, "block_bytes": block_bytes,
                         "image_bytes": image_bytes, "block_count": block_count,
                         "generation": generation, "authentication_performed": False,
                         "public_key_from_firmware": False}}


def select_tool(name, *, timeout=HOST_TOOL_TIMEOUT_DEFAULT):
    """Preserve argv[0] for multicall drivers while identifying their binary."""
    validate_host_tool_timeout(timeout)
    selected = shutil.which(name)
    require(selected is not None, f"tool missing: {name}")
    invocation = os.path.abspath(selected)
    binary = str(Path(invocation).resolve(strict=True))
    version = subprocess.run([invocation, "--version"], capture_output=True, timeout=timeout)
    require(version.returncode == 0, f"tool version check failed: {invocation}")
    return invocation, {
        "invocation_path": invocation,
        "resolved_binary": identity(binary),
        "version": (version.stdout + version.stderr).decode(errors="replace")[:4096],
    }


def adt_node(name, properties=(), children=()):
    """Apple flattened-tree format; values are explicitly little-endian here."""
    properties = [("name", name.encode("ascii") + b"\0"), *properties]
    require(len({key for key, _ in properties}) == len(properties), "duplicate ADT property")
    encoded = bytearray(struct.pack("<II", len(properties), len(children)))
    for key, value in properties:
        key = key.encode("ascii")
        require(0 < len(key) <= 31 and b"\0" not in key, "invalid ADT property name")
        encoded += struct.pack("<32sI", key, len(value)) + value + bytes(-len(value) % 4)
    return bytes(encoded) + b"".join(children)


def make_adt(cpu, seed, *, memory_map=()):
    """Describe only the single-CPU, GICv3, PL011/PL031 QEMU fixture used below.

    The format and platform properties follow the pinned upstream make-dt.py.
    RAMDisk and TrustCache descriptors are emitted only for explicit payloads;
    the tree describes this QEMU fixture and its actual memory reservations.
    The random seed is captured in the generated ADT, so every run is replayable.
    """
    require(cpu in CPUS and len(seed) == 256, "unsupported CPU or entropy length")
    u32 = lambda value: struct.pack("<I", value)
    u64 = lambda value: struct.pack("<Q", value)
    return adt_node("device-tree", [("model", b"route-a-qemu-entry-fixture\0"),
                    ("compatible", b"linux,dummy-virt\0")], [
        adt_node("chosen", [("random-seed", seed), ("dram-base", u64(RAM_BASE)),
                            ("dram-size", u64(RAM_SIZE)),
                            # Exact algorithm name accepted by the retained Image4 expert.
                            ("crypto-hash-method", b"sha2-384\0"),
                            # Restrictive synthetic policy: original AMFI sets allow3rdParty=false.
                            ("amfi-only-platform-code", u32(1)),
                            # This QEMU Cortex-A76 fixture does not enable hardware CTRR lockdown.
                            ("kernel-ctrr-to-be-enabled", u32(0)),
                            *nvram.chosen_properties().items()],
                 [adt_node("memory-map", memory_map), adt_node("manifest-properties")]),
        adt_node("cpus", children=[adt_node("cpu0", [
            ("state", b"running\0"), ("reg", u32(0)), ("device_type", b"cpu\0"),
            ("compatible", ("arm," + cpu).encode("ascii") + b"\0"),
            ("timebase-frequency", u32(62500000))])]),
        # The firmware variable namespace exists even when it has no values.
        adt_node("options"),
        adt_node("defaults", [("vmm-present", u32(1)), ("serial-device", u32(1))]),
        adt_node("product", [("product-name", b"QEMU virt\0"),
                             ("model", b"linux,dummy-virt\0")]),
        adt_node("arm-io", [("device_type", b"qemu-virt\0"),
                            ("ranges", struct.pack("<QQQ", 0, 0x08000000, 0x04000000))], [
            adt_node("intc", [("compatible", b"arm,gic-v3\0"),
                              ("reg", struct.pack("<4Q", 0, 0x10000, 0xA0000, 0xF60000))]),
            adt_node("uart", [("compatible", b"arm,pl011\0"),
                              ("AAPL,phandle", u32(1)),
                              ("reg", struct.pack("<QQ", 0x01000000, 0x1000))]),
            adt_node("rtc@1010000", [("compatible", b"arm,pl031\0arm,primecell\0"),
                                     ("reg", struct.pack("<QQ", 0x01010000, 0x1000))]),
        ]),
    ])


def make_boot_args(contract, physical_base, args_pa, adt, command_line, *,
                   ram_base=RAM_BASE, ram_size=RAM_SIZE, stub_limit=STUB_LIMIT, payloads=(),
                   boot_video=None, signed_ramdisk=False, boot_bytes=BOOT_SIZE):
    """boot_bytes is the page of boot_args and the device tree behind it."""
    base, span = contract["virtual_base"], contract["memory_span"]
    require(isinstance(ram_base, int) and isinstance(ram_size, int)
            and ram_base >= 0 and ram_size > 0 and ram_base + ram_size <= UINT64_END,
            "invalid fixture RAM interval")
    ram_end = ram_base + ram_size
    require(ram_base < stub_limit <= ram_end, "trampoline limit is outside fixture RAM")
    require(physical_base % BLOCK == base % BLOCK,
            "physical and virtual bases must have identical low 21 bits")
    require(ram_base <= physical_base < ram_end and physical_base % 4096 == 0,
            "physical base is outside fixture RAM or not page aligned")
    require(physical_base >= stub_limit, "kernel overlaps the entry trampoline")
    require(args_pa % 0x4000 == 0 and physical_base + span <= args_pa,
            "boot_args must be 16 KiB aligned and follow the complete kernel image")
    require(args_pa + boot_bytes <= ram_end, "boot_args exceeds fixture RAM")
    memory_size = ram_end - physical_base
    # Even with a downward-rounded number of 2 MiB bootstrap blocks, all inputs
    # fit. QEMU owns the 16 KiB prefix too; this does not prove UEFI ownership.
    mapped_start = physical_base & -BLOCK
    conservative_end = mapped_start + (memory_size & -BLOCK)
    require(ram_base <= mapped_start and args_pa + boot_bytes <= conservative_end,
            "payload does not fit the conservative initial block mapping")
    top = args_pa + boot_bytes
    names = set()
    for payload in payloads:
        name, address, size = payload["name"], payload["physical_address"], payload["size"]
        require(name in ("RAMDisk", "TrustCache", "OwnerRootManifest") and name not in names,
                "unknown or duplicate firmware payload")
        names.add(name)
        # Only a kernel with rootdev=md0 (route_a_owner_ram_root) checks a RAM disk against a manifest.
        require(signed_ramdisk or not {"RAMDisk", "OwnerRootManifest"}.issubset(names),
                "OwnerRootManifest cannot share a RAMDisk firmware layout")
        require(type(address) is int and type(size) is int and size > 0,
                "invalid firmware payload address or size")
        require(address % 0x4000 == 0 and address >= top,
                "firmware payload overlaps a preceding reservation or is unaligned")
        require(name != "RAMDisk" or size % 4096 == 0,
                "RAMDisk size must contain complete native device pages")
        require(name != "OwnerRootManifest" or
                (size <= memory_size // 2 and address + size < UINT64_END),
                "OwnerRootManifest exceeds its boot memory or physical address bounds")
        top = (address + size + 0x3fff) & -0x4000
        require(top <= conservative_end, "firmware payload exceeds mapped fixture RAM")
    require(len(adt) <= boot_bytes - 0x1000, "synthetic ADT exceeds its reserved buffer")
    encoded = command_line.encode("ascii")
    require(len(encoded) < 1024 and b"\0" not in encoded, "invalid boot command line")
    boot = bytearray(boot_bytes)
    struct.pack_into("<HH4xQQQQ", boot, 0, 2, 2, base, physical_base,
                     memory_size, top)
    if boot_video is not None:
        qemu = (boot_video == platforms.BOOT_VIDEO and ram_base == 0x80000000
                and ram_size == 0x38000000 and ram_end <= platforms.FB_BASE)
        hardware = (boot_video == platforms.HW_BOOT_VIDEO and ram_base == platforms.HW_RAM_BASE
                    and ram_end <= platforms.HW_RAM_LIMIT)
        require(adt and (qemu or hardware),
                "boot video requires the reserved TB371FC framebuffer profile")
        struct.pack_into("<6Q", boot, 0x28, *boot_video)
    boot[0x6C:0x6C + len(encoded)] = encoded
    struct.pack_into("<Q", boot, 0x478, memory_size)
    if adt:
        boot[0x1000:0x1000 + len(adt)] = adt
        struct.pack_into("<QI", boot, 0x60, base + args_pa + 0x1000 - physical_base, len(adt))
    return bytes(boot), {
        "ram_base": ram_base, "ram_size": ram_size, "physical_base": physical_base,
        **({"boot_video": list(boot_video), "video_boot_args_sha256": digest(boot)}
           if boot_video is not None else {}),
        "entry_pa": physical_base + contract["entry_offset"], "boot_args_pa": args_pa,
        "device_tree_pa": args_pa + 0x1000 if adt else None,
        "device_tree_va": base + args_pa + 0x1000 - physical_base if adt else None,
        "top_of_kernel_data": top, "memory_size": memory_size,
        "firmware_payloads": list(payloads),
        "bootstrap_prefix_start": mapped_start,
        "conservative_bootstrap_mapped_end": conservative_end,
        "virtual_slide": 0, "synthetic_fixture": True,
    }


def validate_inputs(kernel, image, report, config):
    loader.verify_bytes(kernel, config["candidate"], "fixed platform candidate")
    require(report.get("status") == "host_loader_contract_verified", "loader report did not pass")
    for flag in ("host_loader_probe_verified", "kernel_segment_bytes_verified", "boot_args_abi_verified"):
        require(report.get(flag) is True, f"loader report lacks {flag}")
    require(report.get("protected_inputs_recheck", {}).get("unchanged") is True,
            "loader report's declared inputs changed")
    require(report.get("kernel", {}).get("sha256") == digest(kernel), "kernel/report identity mismatch")
    image_record = report.get("byte_load", {}).get("image", {})
    require(image_record.get("size") == len(image) and image_record.get("sha256") == digest(image),
            "loaded image/report identity mismatch")
    strict = loader.strict_kernel(kernel)
    contract = strict["metadata"]["load_contract"]
    require(all(report.get("load_contract", {}).get(k) == v for k, v in contract.items()),
            "loader geometry differs from the actual candidate")
    require(report["load_contract"].get("virtual_slide") == 0, "only the zero-slide candidate is supported")
    require(len(image) == contract["memory_span"], "loaded image span differs")
    expected = bytearray(len(image))
    for segment in strict["segments"]:
        at, size = segment["vmaddr"] - contract["virtual_base"], segment["filesize"]
        expected[at:at + size] = kernel[segment["fileoff"]:segment["fileoff"] + size]
    require(image == expected, "loaded image differs from the candidate's segments or zero fill")
    symbols = loader.check_entry_symbols(strict, config, kernel)
    require(symbols == report.get("entry_symbols"), "loader entry evidence differs from actual symbols")
    return strict, symbols


def debugger_target(strict, kernel):
    """Resolve the fixed candidate's actual symbol; no user-supplied PC root."""
    info = strict["metadata"]
    found = [s for s in info["symbols"]["records"] if s["name"] == DEBUGGER_SYMBOL]
    require(len(found) == 1, "debugger symbol absent or ambiguous")
    symbol = found[0]
    require(symbol["n_type"] == 0xF and not symbol["n_desc"] & 0x80
            and 1 <= symbol["n_sect"] <= len(info["sections"]),
            "debugger symbol is not a unique strong section definition")
    address = symbol["value"]
    section = info["sections"][symbol["n_sect"] - 1]
    require(0 <= address <= UINT64_END - 4 and address % 4 == 0,
            "debugger symbol address is unaligned or outside uint64")
    require(section["flags"] & 0x80000000 and section["flags"] & 0xFF == 0
            and section["addr"] <= address and address + 4 <= section["addr"] + section["size"],
            "debugger section does not contain a complete pure instruction")
    owners = [s for s in strict["segments"] if s["initprot"] & 4
              and s["vmaddr"] <= address and address + 4 <= s["vmaddr"] + s["filesize"]]
    require(len(owners) == 1 and owners[0]["name"] == section["segment"],
            "debugger symbol is not in its file-backed executable segment")
    offset = owners[0]["fileoff"] + address - owners[0]["vmaddr"]
    require(0 <= offset and offset + 4 <= len(kernel), "debugger instruction is outside the candidate file")
    return {"symbol": DEBUGGER_SYMBOL, "va": hex(address), "file_offset": hex(offset),
            "segment": owners[0]["name"], "section": section["name"],
            "section_ordinal": symbol["n_sect"], "n_type": hex(symbol["n_type"]),
            "instruction_bytes": kernel[offset:offset + 4].hex()}


def debugger_read_window(strict, layout):
    """Only the declared initial linear mapping intersected with owned RAM.

    This is an upper bound for reads, not a page-table/mapping qualification.
    The debugger must still return every requested byte successfully.
    """
    base = strict["metadata"]["load_contract"]["virtual_base"]
    physical = layout["physical_base"]
    start_pa = max(physical, layout["ram_base"])
    end_pa = min(physical + layout["memory_size"], layout["ram_base"] + layout["ram_size"],
                 layout["conservative_bootstrap_mapped_end"])
    start, end = base + start_pa - physical, base + end_pa - physical
    require(0 <= start < end <= UINT64_END, "invalid debugger read window")
    return start, end


def decode_rsp(payload):
    """Decode GDB escaping and run-length packets after checking wire checksum."""
    out, cursor = bytearray(), 0
    while cursor < len(payload):
        byte = payload[cursor]
        cursor += 1
        if byte == 0x7D:
            require(cursor < len(payload), "truncated GDB escape")
            out.append(payload[cursor] ^ 0x20)
            cursor += 1
        elif byte == 0x2A:
            require(out and cursor < len(payload), "invalid GDB run length")
            repeat = payload[cursor] - 29
            require(3 <= repeat <= 97, "unsupported GDB run length")
            out.extend([out[-1]] * repeat)
            cursor += 1
        else:
            out.append(byte)
        require(len(out) <= 1 << 20, "oversized GDB response")
    return bytes(out)


def parse_gdb_xml(text, annex):
    """Parse QEMU's finite GDB XML dialect without fetching any DTD/include.

    QEMU get_feature_xml emits literal xi:include tags under <target> without
    declaring xmlns:xi. Expat without namespace expansion preserves that known
    spelling; it does not silently discard architecture or include information.
    The only external declaration accepted is inert gdb-target.dtd metadata.
    """
    require(annex in ("target.xml", "aarch64-core.xml"), "unexpected GDB XML annex")
    # Neither of these fixed QEMU descriptions needs character/entity references.
    # Expat can silently omit undeclared entities after an unread external DTD,
    # including in attributes where SkippedEntityHandler is not called. Reject
    # reference syntax before parsing instead of accepting altered identifiers.
    require("&" not in text, "GDB XML entity/reference syntax is not supported")
    expected_root = "target" if annex == "target.xml" else "feature"
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate()  # No namespace separator: xi:include is literal.
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    def doctype(name, system, public, internal):
        require(name == expected_root and system == "gdb-target.dtd" and public is None and not internal,
                "unsupported GDB XML DTD or internal subset")
    def reject_entity(*_):
        raise EntryError("GDB XML entities and external resources are not supported")
    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = reject_entity
    parser.ExternalEntityRefHandler = reject_entity
    parser.SkippedEntityHandler = reject_entity
    try:
        parser.Parse(text, True)
        root = builder.close()
    except expat.ExpatError as exc:
        raise EntryError(f"invalid {annex}: {exc}") from exc
    require(root.tag == expected_root, "unexpected GDB XML root")
    if annex == "target.xml":
        require(root.attrib in ({}, {"xmlns:xi": "http://www.w3.org/2001/XInclude"}),
                "unsupported GDB target namespace or attributes")
        for child in root:
            require(child.tag in ("architecture", "xi:include") and not list(child),
                    "unsupported GDB target element")
            if child.tag == "architecture":
                require(not child.attrib, "unexpected GDB architecture attributes")
            else:
                require(set(child.attrib) == {"href"} and
                        re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\.xml", child.attrib["href"]) is not None,
                        "GDB include must name a local feature annex")
    else:
        require(root.attrib == {"name": "org.gnu.gdb.aarch64.core"}, "unexpected GDB core feature")
        # Recent QEMU adds a CPSR display type. It does not add a register or
        # change packet layout. Validate its finite structure rather than
        # rejecting the real target or ignoring arbitrary nested elements.
        flag_types = 0
        for child in root:
            if child.tag == "reg":
                require(not list(child), "unsupported GDB core register child")
                continue
            require(child.tag == "flags" and child.attrib == {"id": "cpsr_flags", "size": "4"},
                    "unsupported GDB core element")
            flag_types += 1
            require(flag_types == 1 and 0 < len(child) <= 32, "invalid GDB CPSR flags definition")
            names, used = set(), 0
            for field in child:
                require(field.tag == "field" and not list(field)
                        and set(field.attrib) == {"name", "start", "end"},
                        "unsupported GDB CPSR field")
                name, start, end = (field.attrib[key] for key in ("name", "start", "end"))
                require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is not None
                        and name not in names and re.fullmatch(r"[0-9]{1,2}", start) is not None
                        and re.fullmatch(r"[0-9]{1,2}", end) is not None, "invalid GDB CPSR field")
                low, high = int(start), int(end)
                require(0 <= low <= high < 32, "GDB CPSR field outside 32-bit register")
                mask = ((1 << (high - low + 1)) - 1) << low
                require(not used & mask, "overlapping GDB CPSR fields")
                used |= mask
                names.add(name)
        if flag_types:
            cpsr = [reg for reg in root.findall("reg") if reg.get("name") == "cpsr"]
            require(len(cpsr) == 1 and cpsr[0].get("type") == "cpsr_flags",
                    "GDB CPSR flags type is not bound to the CPSR register")
    return root


class Remote:
    """Small ACK-mode GDB remote client, on a private local Unix socket."""
    def __init__(self, connection, deadline, evidence_directory=None, xml_records=None):
        self.connection, self.deadline = connection, deadline
        self.evidence_directory = evidence_directory
        self.xml_records = xml_records if xml_records is not None else []

    def byte(self):
        while True:
            remaining = self.deadline - time.monotonic()
            require(remaining > 0, "entry observation timed out")
            self.connection.settimeout(min(remaining, 1))
            try:
                data = self.connection.recv(1)
            except socket.timeout:
                continue
            require(data, "QEMU debugger closed before observation completed")
            return data

    def receive(self):
        while self.byte() != b"$":
            pass
        packet = bytearray()
        while (byte := self.byte()) != b"#":
            packet += byte
            require(len(packet) <= 1 << 20, "oversized GDB wire packet")
        checksum = self.byte() + self.byte()
        require(re.fullmatch(b"[0-9a-fA-F]{2}", checksum) is not None and
                int(checksum, 16) == sum(packet) % 256, "GDB response checksum mismatch")
        self.connection.sendall(b"+")
        return decode_rsp(packet).decode("ascii")

    def send(self, command):
        raw = command.encode("ascii")
        self.connection.sendall(b"$" + raw + b"#" + f"{sum(raw) % 256:02x}".encode())

    def request(self, command):
        self.send(command)
        return self.receive()

    def xml(self, name):
        require(name in ("target.xml", "aarch64-core.xml"), "unexpected GDB XML annex")
        result, packets = "", []
        record = {"annex": name, "complete": False}
        self.xml_records.append(record)
        try:
            while len(result) <= 65536:
                command = f"qXfer:features:read:{name}:{len(result):x},800"
                part = self.request(command)
                packets.append({"command": command, "response": part})
                require(part[:1] in ("m", "l"), "QEMU did not provide its register XML")
                require(part[0] == "l" or len(part) > 1, "QEMU returned an empty continuation XML packet")
                result += part[1:]
                require(len(result) <= 65536, "oversized QEMU register XML")
                if part[0] == "l":
                    record["complete"] = True
                    break
        finally:
            raw = result.encode("ascii")
            record.update(size=len(raw), sha256=digest(raw), packet_count=len(packets))
            if self.evidence_directory is not None:
                xml_path = self.evidence_directory / ("gdb-" + name)
                responses_path = self.evidence_directory / ("gdb-" + name + ".responses.json")
                xml_path.write_bytes(raw)
                responses_path.write_text(json.dumps(packets, indent=2) + "\n")
                record.update(raw_xml=identity(xml_path), responses=identity(responses_path))
            else:
                record.update(raw_xml_text=result, responses=packets)
        return parse_gdb_xml(result, name)

    def validate_architecture(self):
        target = self.xml("target.xml")
        architectures = target.findall("architecture")
        require(len(architectures) == 1 and architectures[0].text == "aarch64", "unexpected QEMU GDB architecture")
        includes = [node.attrib["href"] for node in target if node.tag == "xi:include"]
        require(includes and includes[0] == "aarch64-core.xml" and includes.count("aarch64-core.xml") == 1,
                "QEMU target does not declare the core feature first and exactly once")
        core = self.xml("aarch64-core.xml")
        registers, number = [], 0
        for reg in core.iter("reg"):
            number = int(reg.get("regnum", str(number)))
            registers.append((reg.get("name"), number, int(reg.get("bitsize", "0"))))
            number += 1
        expected = [(f"x{i}", i, 64) for i in range(31)] + [("sp", 31, 64), ("pc", 32, 64), ("cpsr", 33, 32)]
        require(registers == expected, "unexpected AArch64 core register layout")

    def core_registers(self, record=None):
        if record is not None:
            require(time.monotonic() < self.deadline, "debugger snapshot timed out")
        packet = self.request("g")
        if record is not None:
            # The verified core prefix contains all 34 core registers. Do not
            # copy unneeded FPU/system-register tails into the snapshot report.
            record.update(raw_core_reply=packet[:536], register_reply_chars=len(packet),
                          register_reply_sha256=digest(packet.encode("ascii")))
        require(536 <= len(packet) <= 1 << 20 and len(packet) % 2 == 0
                and re.fullmatch("[0-9a-fA-F]+", packet) is not None,
                "invalid AArch64 core register reply")
        raw = bytes.fromhex(packet[:536])
        return dict(zip(CORE_NAMES, struct.unpack("<33QI", raw)))

    def registers(self):
        core = self.core_registers()
        return {name: core[name] for name in ("x0", "pc", "cpsr")}


def observe_entry(remote, layout, symbols):
    remote.request("qSupported")
    remote.validate_architecture()
    entry = layout["entry_pa"]
    early = entry + symbols["early_cpu"]["value"] - symbols["entry"]["value"]
    require(remote.request(f"Z1,{entry:x},4") == "OK", "QEMU rejected entry hardware breakpoint")
    stopped = remote.request("c")
    require(stopped.startswith(("T05", "S05")), f"unexpected entry stop: {stopped}")
    before = remote.registers()
    require(before["pc"] == entry and before["x0"] == layout["boot_args_pa"]
            and before["cpsr"] & 15 == 5, "entry breakpoint does not show expected PC, x0 and EL1h")
    expected = struct.pack("<I", symbols["trampoline"]["instruction_word"])
    require(remote.request(f"m{entry:x},4") == expected.hex(), "actual entry instruction differs")
    stepped = remote.request("s")
    require(stepped.startswith(("T05", "S05")), f"unexpected single-step stop: {stepped}")
    after = remote.registers()
    require(after["pc"] == early and after["x0"] == layout["boot_args_pa"],
            "single-stepped __start branch did not reach start_first_cpu")
    require(remote.request(f"z1,{entry:x},4") == "OK", "QEMU could not remove entry breakpoint")
    return {"before_branch": before, "after_branch": after,
            "instruction_bytes": expected.hex(), "gdb_stop_before": stopped, "gdb_stop_after": stepped,
            "scope": "one unchanged kernel B instruction actually single-stepped in QEMU; early CPU body not yet qualified"}


def bounded_memory_read(remote, address, limit, window, *, c_string=False, nullable=False, alignment=1):
    """Read small page-bounded chunks; retain partial bytes and every status.

    Limits are fixed by this diagnostic, never derived from guest strings or a
    format specifier. A short/error response is not silently treated as data.
    """
    result = {"address": hex(address), "limit_bytes": limit, "status": "not-read",
              "bytes_read": 0, "data_hex": "", "chunks": []}
    if c_string:
        result.update(nul_terminated=False, truncated=False)
    data = bytearray()
    try:
        start, end = window
        require(0 < limit <= STRING_LIMIT and 0 <= start < end <= UINT64_END,
                "invalid bounded memory read limits")
        if address == 0 and nullable:
            result["status"] = "null"
            return result
        require(0 < address < UINT64_END and address + limit <= UINT64_END
                and start <= address < end and address % alignment == 0,
                "pointer is outside the declared linear RAM window, overflows, or is unaligned")
        available = min(limit, end - address)
        while len(data) < available:
            require(time.monotonic() < remote.deadline, "debugger snapshot timed out")
            at = address + len(data)
            count = min(READ_CHUNK, available - len(data), 0x1000 - at % 0x1000)
            command = f"m{at:x},{count:x}"
            chunk = {"address": hex(at), "requested_bytes": count, "command": command}
            result["chunks"].append(chunk)
            reply = remote.request(command)
            chunk.update(response=reply[:2 * count + 32], response_chars=len(reply),
                         response_sha256=digest(reply.encode("ascii")))
            valid_hex = len(reply) % 2 == 0 and re.fullmatch("[0-9a-fA-F]*", reply) is not None
            if valid_hex and len(reply) <= 2 * count:
                data += bytes.fromhex(reply)
            require(valid_hex and len(reply) == 2 * count, "GDB memory read returned an error or wrong byte count")
            if c_string and b"\0" in data:
                nul = data.index(0)
                result.update(status="complete", nul_terminated=True, nul_offset=nul,
                              text_utf8=data[:nul].decode("utf-8", errors="replace"))
                break
        else:
            result["status"] = "truncated" if c_string or available < limit else "complete"
            if result["status"] == "truncated":
                result.update(truncated=True, truncation_reason="read-window-end" if available < limit else "byte-limit")
                if c_string:
                    result["text_utf8"] = data.decode("utf-8", errors="replace")
    except (EntryError, OSError, ValueError) as exc:
        result.update(status="read-error" if result["chunks"] else "invalid-pointer" if "pointer" in str(exc) else "read-error",
                      error=f"{type(exc).__name__}: {exc}")
    finally:
        result.update(bytes_read=len(data), data_hex=data.hex())
    return result


def observe_debugger(remote, target, window, record):
    """Stop at the real function entry and read; never resume past this stop."""
    address = int(target["va"], 16)
    record.update(status="observing", verified=False, registers_captured=False,
                  debugger_entry_observed=False, breakpoint_installed=False, breakpoint_removed=False,
                  read_window={"start": hex(window[0]), "end_exclusive": hex(window[1]),
                               "scope": "declared linear RAM upper bound; actual reads must also succeed"})
    paused = False
    def request(command):
        require(time.monotonic() < remote.deadline, "debugger snapshot timed out")
        return remote.request(command)
    try:
        reply = request(f"Z1,{address:x},4")
        record["breakpoint_set_response"] = reply[:64]
        require(reply == "OK", "QEMU rejected debugger hardware breakpoint")
        record["breakpoint_installed"] = True
        stopped = request("c")
        record.update(gdb_stop=stopped[:4096], gdb_stop_chars=len(stopped))
        paused = len(stopped) >= 3 and stopped[0] in ("T", "S") and re.fullmatch("[0-9a-fA-F]{2}", stopped[1:3]) is not None
        require(stopped.startswith(("T05", "S05")) and len(stopped) <= 4096,
                "unexpected stop before debugger entry")
        registers = remote.core_registers(record)
        record.update(registers={name: hex(value) for name, value in registers.items()}, registers_captured=True)
        require(registers["pc"] == address and registers["cpsr"] & 0x1F in (4, 5),
                "debugger breakpoint does not show expected PC and EL1")
        instruction = bounded_memory_read(remote, address, 4, window, alignment=4)
        record["instruction_read"] = instruction
        require(instruction["status"] == "complete" and instruction["data_hex"] == target["instruction_bytes"],
                "actual debugger entry instruction differs or is unreadable")
        record["debugger_entry_observed"] = True
        record["callers"] = {"panic_caller_x7": hex(registers["x7"]),
                             "link_register_x30": hex(registers["x30"]),
                             "frame_pointer_x29": hex(registers["x29"]),
                             "scope": "raw register values; no caller attribution or frame unwinding"}
        fields = record["memory"] = {}
        fields["message"] = bounded_memory_read(remote, registers["x1"], STRING_LIMIT, window, c_string=True, nullable=True)
        fields["panic_format"] = bounded_memory_read(remote, registers["x2"], STRING_LIMIT, window, c_string=True, nullable=True)
        cell = fields["va_list_cell"] = bounded_memory_read(remote, registers["x3"], 8, window, nullable=True, alignment=8)
        if cell["status"] in ("complete", "null"):
            # Darwin va_list is char*. This parameter is va_list*: exactly one
            # LE64 cursor cell, then a fixed raw slot window, not a pointer walk.
            cursor = int.from_bytes(bytes.fromhex(cell["data_hex"]), "little") if cell["status"] == "complete" else 0
            record["va_list_cursor"] = hex(cursor)
            fields["va_list_slots"] = bounded_memory_read(remote, cursor, VA_LIST_LIMIT, window, nullable=True, alignment=8)
        else:
            fields["va_list_slots"] = {"status": "not-read", "reason": "va_list_cell_incomplete", "bytes_read": 0, "data_hex": ""}
        fields["stack"] = bounded_memory_read(remote, registers["sp"], STACK_LIMIT, window, alignment=16)
        record["memory_complete"] = all(item["status"] in ("complete", "null") for item in fields.values())
        if not record["memory_complete"]:
            record["error"] = "one or more bounded memory fields failed or were truncated"
    except (EntryError, OSError, ValueError) as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        # If c timed out the guest may still be running. Do not issue a packet
        # which assumes it is stopped; run_qemu will terminate/reap it instead.
        if paused and record["breakpoint_installed"] and time.monotonic() < remote.deadline:
            try:
                reply = remote.request(f"z1,{address:x},4")
                record["breakpoint_remove_response"] = reply[:64]
                require(reply == "OK", "QEMU could not remove debugger breakpoint")
                record["breakpoint_removed"] = True
            except (EntryError, OSError, ValueError) as exc:
                record["cleanup_error"] = f"{type(exc).__name__}: {exc}"
        record["verified"] = bool(record["debugger_entry_observed"] and record.get("memory_complete")
                                  and record["breakpoint_removed"])
        record["status"] = "captured" if record["verified"] else "partial" if record["debugger_entry_observed"] else "failed"


def read_text(path):
    return path.read_bytes()[:MAX_LOG].decode("utf-8", errors="replace") if path.exists() else ""


def exception_summary(trace, serial, strict, image, layout):
    result = {"exception_observed": "Taking exception" in trace or "exception captured" in serial,
              "qemu_trace_prefix": trace[:8192]}
    event = re.search(r"Taking exception (\d+) \[([^\]]+)\](?: on CPU (\d+))?", trace)
    if event:
        result["first_exception"] = {"number": int(event[1]), "description": event[2],
                                     "cpu": int(event[3]) if event[3] else None}
    syndrome = re.search(r"with ESR (0x[0-9a-fA-F]+(?:/0x[0-9a-fA-F]+)?)", trace)
    if syndrome:
        result["qemu_esr_text"] = syndrome[1]
    for register in ("BootEL", "CurrentEL", "MMFR0", "CNTFRQ", "ESR_EL1", "ELR_EL1", "FAR_EL1"):
        match = re.search(r"ENTRY-PROBE: " + register + r"=0x([0-9a-fA-F]+)", serial)
        if match:
            result[register] = int(match[1], 16)
    match = re.search(r"with ELR 0x([0-9a-fA-F]+)", trace)
    pc = int(match[1], 16) if match else result.get("ELR_EL1")
    if pc is None:
        return result
    base, pa = strict["metadata"]["load_contract"]["virtual_base"], layout["physical_base"]
    virtual = pc if base <= pc < base + len(image) else (base + pc - pa if pa <= pc < pa + len(image) else None)
    result.update(fault_pc=pc, fault_va=virtual,
                  fault_address_space="kernel-virtual" if virtual == pc else "kernel-physical" if virtual is not None else "outside-kernel")
    for segment in strict["segments"]:
        if virtual is not None and segment["vmaddr"] <= virtual and virtual + 4 <= segment["vmaddr"] + segment["filesize"]:
            result.update(fault_segment=segment["name"],
                          fault_opcode=f"0x{struct.unpack_from('<I', image, virtual - base)[0]:08x}")
    return result


def native_device_option(args):
    """Accept the existing adapter spelling and the canonical platform field."""
    values = [getattr(args, name) for name in ("native_devices", "tb371fc_native_devices")
              if hasattr(args, name)]
    require(all(type(value) is bool for value in values),
            "native device flags must be explicit booleans")
    require(len(values) < 2 or values[0] == values[1],
            "native device flag spellings disagree")
    return values[0] if values else False


SESSION_PREFIX = b"ROUTE_A_SESSION_V1"
# XNU xnu-12377.121.6, osfmk/kern/debug.c, panic_debugger_log.
# A matching serial marker disqualifies a sample. It cannot identify a sender.
SESSION_PANIC = re.compile(rb"panic\(cpu [0-9]{1,10} caller 0x[0-9a-fA-F]{1,16}\):")
SESSION_CLASSES = ("IOFramebuffer", "IOMobileFramebuffer", "IOSurfaceRoot", "IOHIDSystem", "IOGPU")
SESSION_SERVICES = {"observed", "absent", "inactive", "duplicate", "malformed",
                    "changed", "missing", "mismatch", "proxy"}


class SessionSample:
    """Collect one complete console sample from route_a_macos_service_probe."""

    def __init__(self):
        self.pid = None
        self.services = {}
        self.logger_pid = None
        self.window_pid = None
        self.registry = {}
        self.tail = b""
        self.length = 0

    def feed(self, chunk):
        self.length += len(chunk)
        require(self.length < MAX_LOG, "session serial log limit")
        *lines, self.tail = (self.tail + chunk).split(b"\n")
        require(len(self.tail) <= 65536, "excessive unterminated console line")
        for line in lines:
            require(len(line) <= 65536, "excessive console line")
            line = line.removesuffix(b"\r").removesuffix(b"\r")
            require(not SESSION_PANIC.search(line), "XNU panic banner during session")
            require(b"exception captured" not in line, "entry exception during session")
            if SESSION_PREFIX not in line:
                continue
            require(line.startswith(SESSION_PREFIX + b" "), "interleaved session record")
            data = line[len(SESSION_PREFIX) + 1:]
            failure = re.fullmatch(rb"probe=error step=([a-z0-9-]{1,32})", data)
            if failure:
                raise EntryError("session probe failed at " + failure[1].decode("ascii"))
            if self.pid is None:
                match = re.fullmatch(rb"probe=observed pid=([1-9][0-9]{0,9}) "
                                     rb"syslogd=([a-z]+) WindowServer=([a-z]+)"
                                     rb"(?: syslogd_config=reply pid_syslogd=([1-9][0-9]{0,9})"
                                     rb"(?: pid_windowserver=([1-9][0-9]{0,9}))?)?", data)
                require(match and 1 < int(match[1]) <= 2147483647, "invalid session header")
                self.pid = int(match[1])
                self.services = {"syslogd": match[2].decode(), "WindowServer": match[3].decode()}
                require(set(self.services.values()) <= SESSION_SERVICES, "invalid session service state")
                if match[4]:
                    pid = int(match[4])
                    require(self.services["syslogd"] == "observed" and pid != self.pid
                            and 1 < pid <= 2147483647, "invalid syslogd reply sample")
                    self.logger_pid = pid
                if match[5]:
                    pid = int(match[5])
                    require(self.services["WindowServer"] == "observed" and pid not in (self.pid, self.logger_pid)
                            and 1 < pid <= 2147483647, "invalid WindowServer sample")
                    self.window_pid = pid
            else:
                row = re.fullmatch(rb"class=([A-Za-z]+) query=(observed|unavailable|absent|unrecognized)", data)
                index = len(self.registry)
                require(row and index < len(SESSION_CLASSES) and row[1].decode() == SESSION_CLASSES[index],
                        "unexpected or duplicate session record")
                self.registry[SESSION_CLASSES[index]] = row[2].decode()
        # A panic need not end in a newline, including during termination.
        require(not SESSION_PANIC.search(self.tail), "XNU panic banner during session")
        return len(self.registry) == len(SESSION_CLASSES)

    def result(self):
        require(len(self.registry) == len(SESSION_CLASSES), "incomplete session sample")
        sample = {"probe_pid": self.pid, "services": self.services, "registry": self.registry}
        if self.logger_pid is not None:
            sample["syslogd_config"] = {"pid": self.logger_pid, "reply_observed": True}
        if self.window_pid is not None:
            sample["windowserver"] = {"pid": self.window_pid, "matched_across_query": True}
        return sample

    def finish(self):
        require(SESSION_PREFIX not in self.tail and b"exception captured" not in self.tail,
                "incomplete session sample")
        return self.result()


def wait_session(process, serial, deadline):
    sample = SessionSample()
    with serial.open("rb") as stream:
        while process.poll() is None and time.monotonic() < deadline:
            chunk = stream.read(65536)
            if not chunk:
                time.sleep(0.05)
            elif sample.feed(chunk):
                require(time.monotonic() < deadline, "session observation timed out")
                return sample.result()
    raise EntryError("QEMU exited before session sample" if process.poll() is not None
                     else "session observation timed out")


def run_qemu(args, output, layout, symbols, image, strict, report):
    memory_profile = getattr(args, "tb371fc_memory_profile", None)
    platform = platforms.select(getattr(args, "machine", "virt"), cpu=getattr(args, "cpu", None),
                                memory_profile=memory_profile,
                                native_gicv3=getattr(args, "native_gicv3", False),
                                native_devices=native_device_option(args),
                                board_references=getattr(args, "board_references", False),
                                paravirt_pcie=getattr(args, "paravirt_pcie", False),
                                pcie_endpoint=getattr(args, "pcie_endpoint", None))
    if memory_profile is not None:
        require(layout.get("ram_base") == platform["ram_base"] and
                layout.get("ram_size") == platform["ram_size"] and
                layout.get("physical_base") == platform["physical_base"] and
                layout.get("memory_size") == platform["ram_base"] + platform["ram_size"] - platform["physical_base"],
                "selected TB371FC memory profile differs from the boot layout")
    qemu_ram = platform.get("qemu_ram_size", platform["ram_size"])
    if "boot_video" in platform or "boot_video" in layout:
        require("boot_video" in platform and layout.get("boot_video") == list(platform["boot_video"]),
                "selected display profile differs from the boot layout")
        require(identity(regular(output / "boot-args.bin"))["sha256"] == layout["video_boot_args_sha256"],
                "boot video or managed memory changed before QEMU launch")
    clock_mode = getattr(args, "clock_mode", "host-virtual")
    require(clock_mode in CLOCK_MODES, "unsupported clock mode")
    icount = {"instruction-1ns": INSTRUCTION_CLOCK,
              "instruction-4ns": INSTRUCTION_CLOCK_4NS}.get(clock_mode)
    clock_args = ["-icount", icount] if icount is not None else []
    endpoint = output / "gdb.sock"
    require(len(os.fsencode(endpoint)) <= 100, "output path is too long for the local GDB socket")
    serial, trace = output / "serial.log", output / "exceptions.log"
    session = getattr(args, "launchd_session", False)
    if session:
        require(not os.path.lexists(serial), "session requires fresh serial output")
    scanout = getattr(args, "session_scanout", False)
    qmp_path = output / "qmp.sock"
    if scanout:
        require(session and memory_profile == "896m-fb" and "boot_video" in platform,
                "scanout requires a 896m-fb launchd session")
        from route_a_session_scanout import Capture
    qmp_args = ["-qmp", f"unix:{qmp_path},server=on,wait=off"] if scanout else []
    trace_options = [] if session else ["-d", "int", "-D", str(trace)]
    machine_args = list(platform["qemu_args"])
    storage = layout.get("storage_devices", [])
    if storage:
        require(platform["machine"] == "tb371fc" and len(storage) == 1,
                "native UFS attachment requires one TB371FC LUN")
        index = machine_args.index("-M") + 1
        machine_args[index] += ",ufs-embedded-ref-clock=on"
    argv = [args.qemu, *machine_args, "-accel", "tcg", *clock_args,
            "-m", str(qemu_ram // (1024 * 1024)), "-display", "none", "-monitor", "none",
            "-nic", "none", "-no-reboot", "-serial", f"file:{serial}", "-kernel", str(output / "entry.bin"),
            *trace_options, *qmp_args, "-S", "-gdb", f"unix:{endpoint},server=on,wait=off",
            "-device", f"loader,file={args.loaded_image},addr={layout['physical_base']:#x},force-raw=on",
            "-device", f"loader,file={output / 'boot-args.bin'},addr={layout['boot_args_pa']:#x},force-raw=on"]
    for payload in layout.get("firmware_payloads", ()):
        argv.extend(["-device", f"loader,file={payload['path']},addr={payload['physical_address']:#x},force-raw=on"])
    for disk in storage:
        argv.extend(["-blockdev", json.dumps({"driver": "file", "node-name": "ufs-file0",
            "filename": disk["path"], "read-only": True}),
            "-blockdev", json.dumps({"driver": "raw", "node-name": "ufs-disk0",
            "file": "ufs-file0", "read-only": True}),
            "-device", "ufs-lu,bus=ufs0,drive=ufs-disk0,lun=0"])
    report["qemu"] = {"argv": argv, "cpu": platform["cpu"], "gic_version": 3, "timeout_seconds": args.timeout,
                      "machine": platform["machine"], "modeled_cpus": platform["modeled_cpus"],
                      "boot_cpus": platform["boot_cpus"],
                      "clock_mode": clock_mode, "icount": icount,
                      "max_file_bytes": MAX_LOG, "storage_devices": storage, "network_devices": [],
                      "firmware_payloads": list(layout.get("firmware_payloads", ()))}
    started = time.monotonic()
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG, MAX_LOG))
    with (output / "qemu.stderr.log").open("wb") as stderr:
        process = subprocess.Popen(argv, stdout=stderr, stderr=stderr, stdin=subprocess.DEVNULL,
                                   preexec_fn=limits)
        report["qemu"]["pid"] = process.pid
        try:
            deadline = started + args.timeout
            while True:
                require(process.poll() is None, f"QEMU exited before debugger attachment: {process.returncode}")
                require(time.monotonic() < deadline, "QEMU debugger socket did not become ready")
                try:
                    connection.connect(str(endpoint))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(0.02)
            remote = Remote(connection, deadline, output, report.setdefault("gdb_xml", []))
            report["entry_observation"] = observe_entry(remote, layout, symbols)
            report["qemu_kernel_entry_executed"] = True
            report["qemu_early_cpu_entry_observed"] = True
            if session:
                report["qemu"]["stop_reason"] = "session-incomplete"
                if scanout:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as qmp:
                        require(time.monotonic() < deadline, "session scanout timed out")
                        qmp.settimeout(max(0.0, deadline - time.monotonic()))
                        qmp.connect(str(qmp_path))
                        capture = Capture(qmp, deadline)
                        capture.frame(output, final=False)
                        remote.send("c")
                        observed = wait_session(process, serial, deadline)
                        capture.frame(output, final=True)
                else:
                    remote.send("c")
                    observed = wait_session(process, serial, deadline)
                reason = "launchd-session-sample"
            elif getattr(args, "debugger_snapshot", False):
                snapshot = report["debugger_snapshot"]
                observe_debugger(remote, snapshot["target"], debugger_read_window(strict, layout), snapshot)
                report["qemu_debugger_snapshot_verified"] = snapshot["verified"]
                reason = "debugger-snapshot" if snapshot["verified"] else "debugger-snapshot-incomplete"
            else:
                remote.send("c")
                reason = "timeout"
                while process.poll() is None and time.monotonic() < deadline:
                    if "Taking exception" in read_text(trace) or "exception captured" in read_text(serial):
                        reason = "first-exception"
                        break
                    if any(p.exists() and p.stat().st_size >= MAX_LOG for p in (serial, trace)):
                        reason = "log-limit"
                        break
                    time.sleep(0.05)
            if process.poll() is not None:
                reason = "qemu-exit"
            report["qemu"]["stop_reason"] = reason
        finally:
            connection.close()
            report["qemu"]["termination"] = "already-exited"
            if process.poll() is None:
                report["qemu"]["termination"] = "SIGTERM"
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    report["qemu"]["termination"] = "SIGKILL-after-2s"
                    process.kill()
                    process.wait(timeout=2)
            report["qemu"].update(exit_code=process.returncode, reaped=process.poll() is not None,
                                   elapsed_seconds=round(time.monotonic() - started, 6))
            console = read_text(serial)
            if session:
                # Preserve this observation even on timeout or early process exit.
                report["qemu"]["panic_banner_observed"] = bool(SESSION_PANIC.search(console.encode()))
            report["exception"] = exception_summary(read_text(trace), console, strict, image, layout)
    if session:
        state = report["qemu"]
        require(state["stop_reason"] == "launchd-session-sample" and state["termination"] == "SIGTERM"
                and state["reaped"] and state["exit_code"] in (0, -15), "session QEMU did not stop cleanly")
        require((output / "qemu.stderr.log").stat().st_size < MAX_LOG, "session stderr log limit")
        require(not state["panic_banner_observed"], "XNU panic banner during session")
        # Recheck the complete stream after reaping, including any late duplicates.
        retained = SessionSample()
        with serial.open("rb") as stream:
            while chunk := stream.read(65536):
                retained.feed(chunk)
        require(retained.finish() == observed, "session sample changed during termination")
        if scanout:
            observed["firmware_scanout"] = capture.compare()
        report["launchd_session"] = observed


def validate_observation_timeout(timeout, limit=60):
    require(limit in (60, 300, 720), "unsupported observation budget")
    require(0.5 <= timeout <= limit,
            f"timeout must be between 0.5 and {limit} seconds")


def validate_host_tool_timeout(timeout):
    require(type(timeout) in (int, float) and 0.5 <= timeout <= HOST_TOOL_TIMEOUT_LIMIT,
            f"host tool timeout must be between 0.5 and {HOST_TOOL_TIMEOUT_LIMIT:g} seconds")


def host_tool_timeout_argument(value):
    try:
        timeout = float(value)
        validate_host_tool_timeout(timeout)
    except (TypeError, ValueError, EntryError) as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    return timeout


def validate_native_device_candidate(strict):
    """Check required definitions; runtime behavior remains separately observed."""
    records = strict["metadata"]["symbols"]["records"]
    for name in ("_geni_uart_init", "_geni_uart_transmit_data",
                 "_geni_uart_serial_functions", "__unsafe_kernel_text_initialized",
                 "__unsafe_kernel_text"):
        matches = [record for record in records if record["name"] == name]
        require(len(matches) == 1 and matches[0]["n_sect"] != 0 and
                matches[0]["n_type"] & 0xe0 == 0 and
                matches[0]["n_type"] & 0x0e == 0x0e,
                "native-device candidate lacks a unique section definition: " + name)


def run(args, *, timeout_limit=60):
    output = args.output.absolute()
    require(not output.exists(), f"output already exists: {output}")
    require(not any(c in str(output) for c in ",\r\n"), "QEMU output path contains a delimiter")
    output = output.resolve()
    require(ROOT not in output.parents and output != ROOT, "write generated outputs outside the repository")
    output.mkdir(mode=0o700 if getattr(args, "session_scanout", False) else 0o777,
                 parents=True, exist_ok=False)
    report = {"schema": "route-a-qemu-entry-v1", "status": "failed", **QUALIFICATION,
              "started_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "machine": getattr(args, "machine", "virt"),
              "scope": "isolated QEMU primary-CPU entry diagnostic with synthetic firmware inputs"}
    if getattr(args, "debugger_snapshot", False):
        report["debugger_snapshot"] = {"requested": True, "verified": False, "status": "not-started"}
    inputs = []
    try:
        host_timeout = getattr(args, "host_tool_timeout", HOST_TOOL_TIMEOUT_DEFAULT)
        validate_host_tool_timeout(host_timeout)
        report["host_tool_budget"] = dict(requested_seconds=host_timeout, limit_seconds=HOST_TOOL_TIMEOUT_LIMIT,
            per_command=True, scope="tool version checks and entry compile/link/objcopy")
        validate_observation_timeout(args.timeout, timeout_limit)
        report["observation_budget"] = dict(limit_seconds=timeout_limit,
            requested_seconds=args.timeout, heartbeat_profile=timeout_limit == 720,
            userspace_profile=timeout_limit == 300)
        require(getattr(args, "clock_mode", "host-virtual") in CLOCK_MODES, "unsupported clock mode")
        for path in platforms.source_files(report["machine"]):
            inputs.append(identity(regular(path)))
        platform = platforms.select(report["machine"], cpu=getattr(args, "cpu", None),
                                    memory_profile=getattr(args, "tb371fc_memory_profile", None),
                                    native_gicv3=getattr(args, "native_gicv3", False),
                                    native_devices=native_device_option(args),
                                    board_references=getattr(args, "board_references", False),
                                    paravirt_pcie=getattr(args, "paravirt_pcie", False),
                                pcie_endpoint=getattr(args, "pcie_endpoint", None))
        native_devices = platform["native_devices"]
        command_line = platforms.boot_command_line(platform, args.command_line)
        report.update(native_gicv3=platform["native_gicv3"],
                      native_devices=platform["native_devices"], command_line=command_line,
                      board_references=platform.get("board_references", False),
                      paravirt_pcie=platform.get("paravirt_pcie", False),
                      pcie_endpoint=platform.get("pcie_endpoint"))
        sources = platform["sources"]
        adt_kind = getattr(args, "adt", None) or platform["adt_kind"]
        require(adt_kind in ("none", platform["adt_kind"]), "ADT kind does not match the selected QEMU machine")
        require(not platform["native_gicv3"] or adt_kind == "tb371fc",
                "native GICv3 requires the TB371FC synthetic ADT")
        physical_base = getattr(args, "physical_base", None)
        boot_args_pa = getattr(args, "boot_args_pa", None)
        physical_base = platform["physical_base"] if physical_base is None else physical_base
        boot_args_pa = platform["boot_args_pa"] if boot_args_pa is None else boot_args_pa
        for name in ("kernel", "loaded_image", "loader_report"):
            setattr(args, name, regular(getattr(args, name)))
            require(getattr(args, name).parent not in output.parents, "output must not be inside an input directory")
            inputs.append(identity(getattr(args, name)))
        config = json.loads(loader.CONFIG.read_text())
        kernel, image = args.kernel.read_bytes(), args.loaded_image.read_bytes()
        strict, symbols = validate_inputs(kernel, image, json.loads(args.loader_report.read_text()), config)
        if platform["native_devices"]:
            validate_native_device_candidate(strict)
        if platform["fixed_layout"]:
            # Raw -kernel also places a Linux FDT at 0x88000000. The kernel
            # remains above it; boot_args follows the validated full image.
            expected_physical, expected_args = platforms.boot_addresses(
                platform, strict["metadata"]["load_contract"]["memory_span"])
            if getattr(args, "physical_base", None) is None:
                physical_base = expected_physical
            if getattr(args, "boot_args_pa", None) is None:
                boot_args_pa = expected_args
            require((physical_base, boot_args_pa) == (expected_physical, expected_args),
                    "TB371FC requires its fixed kernel and size-derived boot_args physical addresses")
        seed_file = getattr(args, "seed_file", None)
        require(seed_file is None or adt_kind != "none", "seed file requires a synthetic ADT")
        if seed_file is not None:
            seed, seed_identity = read_seed(seed_file)
            inputs.append(seed_identity)
        else:
            seed = os.urandom(256) if adt_kind != "none" else b""
        payloads = []
        storage = []
        ufs_lun0 = getattr(args, "ufs_lun0", None)
        if ufs_lun0 is not None:
            require(platform["machine"] == "tb371fc" and native_devices and
                    getattr(args, "ramdisk", None) is None,
                    "UFS root requires native TB371FC devices without a RAMDisk")
            tokens = args.command_line.split()
            require(tokens.count("rd=ufs0") == 1 and
                    tokens.count("native-ufs-apfs-root=1") == 1 and
                    sum(t.startswith("rd=") for t in tokens) == 1 and
                    sum(t.startswith("native-ufs-apfs-root=") for t in tokens) == 1,
                    "UFS root requires unambiguous explicit root boot arguments")
            disk = regular(ufs_lun0)
            require(disk.stat().st_size >= 4096 and disk.stat().st_size % 4096 == 0,
                    "UFS root must be a whole raw 4 KiB-sector image")
            with disk.open("rb") as source:
                superblock = source.read(48)
            require(superblock[32:36] == b"NXSB" and
                    struct.unpack_from("<I", superblock, 36)[0] == 4096 and
                    struct.unpack_from("<Q", superblock, 40)[0] == disk.stat().st_size // 4096,
                    "UFS LUN 0 must contain an APFS container spanning the raw image")
            record = identity(disk)
            inputs.append(record)
            storage.append(dict(record, lun=0, logical_block_size=4096,
                                read_only=True, format="raw", bus="ufs0"))
        owner_manifest = plan_owner_root_manifest(args, platform, adt_kind, native_devices, storage)
        if getattr(args, "require_syslog_reply", False):
            require(getattr(args, "launchd_session", False), "syslogd reply requires a launchd session")
        if getattr(args, "launchd_session", False):
            require(timeout_limit == 300 and owner_manifest is not None and
                    not getattr(args, "debugger_snapshot", False) and not platform.get("paravirt_pcie"),
                    "launchd session requires a native UFS userspace window and OwnerRootManifest")
        next_payload = boot_args_pa + BOOT_SIZE
        for option, name in (("trust_cache", "TrustCache"), ("ramdisk", "RAMDisk"),
                             ("owner_root_manifest", "OwnerRootManifest")):
            supplied = getattr(args, option, None)
            if supplied is None:
                continue
            require(adt_kind == platform["adt_kind"],
                    "firmware payloads require the selected machine's synthetic ADT")
            supplied = regular(supplied)
            require(0 < supplied.stat().st_size <= platform["ram_size"],
                    "firmware payload is empty or larger than fixture RAM")
            record = owner_manifest["input"] if name == "OwnerRootManifest" else identity(supplied)
            inputs.append(record)
            require(0 <= next_payload < UINT64_END and
                    next_payload + record["size"] < UINT64_END,
                    "firmware payload address overflows its ADT descriptor")
            payloads.append(dict(record, name=name, physical_address=next_payload))
            next_payload = (next_payload + record["size"] + 0x3fff) & -0x4000
        if owner_manifest is not None:
            report["owner_root_manifest"] = owner_manifest["geometry"]
        memory_map = [(p["name"], struct.pack("<QQ", p["physical_address"], p["size"])) for p in payloads]
        if adt_kind == "qemu-virt":
            adt = make_adt(platform["cpu"], seed, memory_map=memory_map)
        else:
            adt = platforms.make_adt(platform, seed, memory_map=memory_map) if adt_kind != "none" else b""
        if seed:
            report["random_seed"] = {"source": "file" if seed_file is not None else "generated",
                                     "size": len(seed), "sha256": digest(seed)}
        boot, layout = make_boot_args(strict["metadata"]["load_contract"], physical_base,
                                      boot_args_pa, adt, command_line, payloads=payloads,
                                      ram_base=platform["ram_base"], ram_size=platform["ram_size"],
                                      stub_limit=platform["stub_limit"],
                                      boot_video=platform.get("boot_video"))
        layout.update(machine=platform["machine"], modeled_cpus=platform["modeled_cpus"],
                      boot_cpus=platform["boot_cpus"], counter_frequency=platform["counter_frequency"],
                      smp_boot_verified=False, native_kernel_console_verified=False,
                      native_geni_gic_firmware_requested=native_devices,
                      storage_devices=storage)
        report.update(layout=layout, adt={"kind": adt_kind, "bytes": len(adt), "sha256": digest(adt),
                                        "synthetic": True, "board_identity": False})
        if getattr(args, "debugger_snapshot", False):
            report["debugger_snapshot"]["target"] = debugger_target(strict, kernel)
            debugger_read_window(strict, layout)  # Validate the declared bound before QEMU launch.
        (output / "boot-args.bin").write_bytes(boot)
        if adt:
            (output / "synthetic-qemu.adt").write_bytes(adt)
        manifest = json.loads((sources / "sources.json").read_text())
        for record in manifest["files"]:
            path = regular(sources / record["path"])
            loader.verify_bytes(path.read_bytes(), record, str(path))
            inputs.append(identity(path))
        report["entry_source"] = manifest
        if getattr(args, "session_scanout", False):
            require(getattr(args, "launchd_session", False) and "boot_video" in platform,
                    "scanout requires a 896m-fb launchd session")
            import route_a_session_scanout
            inputs.append(identity(Path(route_a_session_scanout.__file__).resolve()))
        for path in (Path(__file__).resolve(), sources / "sources.json", loader.CONFIG,
                     Path(loader.__file__), Path(loader.platform_link.__file__), Path(nvram.__file__)):
            inputs.append(identity(path))
        report["tools"] = {}
        for name in ("clang", "linker", "objcopy", "qemu"):
            invocation, record = select_tool(getattr(args, name), timeout=host_timeout)
            setattr(args, name, invocation)
            # Recheck both selection and bytes: retargeting a driver symlink
            # must not silently substitute a different executable mid-run.
            inputs.append(identity(invocation))
            if record["resolved_binary"]["path"] != invocation:
                inputs.append(record["resolved_binary"])
            report["tools"][name] = record
        report["compile"] = []
        commands = [
            [args.clang, "--target=aarch64-none-elf", "-c", f"-DBOOT_ARGS_PA={layout['boot_args_pa']}",
             f"-DKERNEL_ENTRY_PA={layout['entry_pa']}", str(sources / "entry.S"), "-o", str(output / "entry.o")],
            [args.linker, "-T", str(sources / "link.ld"), str(output / "entry.o"), "-o", str(output / "entry.elf")],
            [args.objcopy, "-O", "binary", str(output / "entry.elf"), str(output / "entry.bin")],
        ]
        for index, argv in enumerate(commands):
            completed = subprocess.run(argv, capture_output=True, timeout=host_timeout)
            (output / f"compile-{index}.stdout").write_bytes(completed.stdout)
            (output / f"compile-{index}.stderr").write_bytes(completed.stderr)
            report["compile"].append({"argv": argv, "exit_code": completed.returncode,
                                      "timeout_seconds": host_timeout})
            require(completed.returncode == 0, f"trampoline build failed at step {index}")
        require((output / "entry.bin").stat().st_size <= platform["stub_limit"] - platform["stub_base"],
                "trampoline exceeds its reserved range")
        report["generated_inputs"] = [identity(output / "entry.bin"), identity(output / "boot-args.bin")]
        if adt:
            report["generated_inputs"].append(identity(output / "synthetic-qemu.adt"))
        inputs.extend(report["generated_inputs"])
        run_qemu(args, output, layout, symbols, image, strict, report)
        require(report["qemu_kernel_entry_executed"], "entry instruction execution was not established")
        require(report["exception"].get("CurrentEL") == 4, "trampoline did not report EL1")
        if adt or platform["machine"] == "tb371fc":
            require(report["exception"].get("CNTFRQ") == platform["counter_frequency"],
                    "actual QEMU counter frequency differs from the synthetic ADT")
        if platform["boot_el"] is not None:
            require(report["exception"].get("BootEL") == platform["boot_el"],
                    "TB371FC EL2 firmware entry was not observed")
        require(report["qemu"]["stop_reason"] != "qemu-exit", "QEMU exited unexpectedly; inspect logs")
        if getattr(args, "launchd_session", False):
            require(report["qemu"]["stop_reason"] == "launchd-session-sample" and
                    "launchd_session" in report and not report["exception"].get("exception_observed"),
                    "launchd session sample missing or invalid")
            if getattr(args, "require_syslog_reply", False):
                require("syslogd_config" in report["launchd_session"], "missing syslogd config reply")
            report["status"] = "launchd_session_sample_observed"
        elif getattr(args, "debugger_snapshot", False):
            require(report["qemu_debugger_snapshot_verified"], "debugger snapshot was not complete; inspect partial evidence")
            report["status"] = "qemu_debugger_snapshot_observed"
        else:
            report["status"] = "qemu_entry_observed"
        report["tb371fc_primary_entry_verified"] = platform["machine"] == "tb371fc"
    except (EntryError, loader.ProbeError, loader.platform_link.LinkError, OSError,
            ValueError, KeyError, ET.ParseError, subprocess.SubprocessError) as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        if "debugger_snapshot" in report:
            report["qemu_debugger_snapshot_verified"] = False
            report["debugger_snapshot"]["verified"] = False
            if report["debugger_snapshot"]["status"] == "captured":
                report["debugger_snapshot"].update(status="invalidated-diagnostic-failure",
                                                   qualification_error=report["error"])
    finally:
        changes = []
        for before in inputs:
            try:
                if identity(before["path"]) != before:
                    changes.append(before["path"])
            except OSError:
                changes.append(before["path"])
        report["inputs"] = inputs
        report["input_recheck"] = {"unchanged": not changes, "changed_paths": changes}
        if changes:
            report.update(status="failed", error="declared inputs changed during the diagnostic",
                          qemu_kernel_entry_executed=False, qemu_early_cpu_entry_observed=False,
                          qemu_debugger_snapshot_verified=False, tb371fc_primary_entry_verified=False)
            if "debugger_snapshot" in report:
                report["debugger_snapshot"].update(verified=False, status="invalidated-input-change")
        if report["status"] == "failed":
            report.pop("launchd_session", None)
        if "debugger_snapshot" in report or getattr(args, "launchd_session", False):
            # The opt-in report uses strings for legacy address/register fields
            # too, so JavaScript readers cannot round high virtual addresses.
            # Keep the default execution/report path compatible with run003.
            report["address_encoding"] = "hex-strings"
            for name in ("boot_args_pa", "bootstrap_prefix_start", "conservative_bootstrap_mapped_end",
                         "device_tree_pa", "device_tree_va", "entry_pa", "physical_base", "ram_base",
                         "top_of_kernel_data", "virtual_slide"):
                value = report.get("layout", {}).get(name)
                if value is not None:
                    report["layout"][name] = hex(value)
            for branch in ("before_branch", "after_branch"):
                values = report.get("entry_observation", {}).get(branch, {})
                for name, value in values.items():
                    values[name] = hex(value)
            for name in ("fault_pc", "fault_va", "BootEL", "CurrentEL", "MMFR0", "ESR_EL1", "ELR_EL1", "FAR_EL1"):
                value = report.get("exception", {}).get(name)
                if value is not None:
                    report["exception"][name] = hex(value)
        report["outputs"] = [identity(p) for p in sorted(output.iterdir()) if p.is_file() and not p.is_symlink()]
        report["finished_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        # In session mode the fileset wrapper still has to recheck its own inputs.
        if not getattr(args, "defer_report", False):
            (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--loaded-image", type=Path, required=True)
    parser.add_argument("--loader-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--machine", choices=platforms.MACHINES, default="virt")
    parser.add_argument("--tb371fc-memory-profile", choices=platforms.TB371FC_PROFILES,
                        help="896m-fb adds a reserved firmware display outside the 896 MiB ADT")
    parser.add_argument("--tb371fc-native-devices", action="store_true",
                        help="advertise native GENI console/GICv3 to a kernel built with those drivers")
    parser.add_argument("--native-gicv3", action="store_true",
                        help="TB371FC native Group 0 timer; select /gic and require armcpu-skip-gic=1")
    parser.add_argument("--physical-base", type=lambda value: int(value, 0),
                        help="default from the selected machine; TB371FC uses a fixed reviewed layout")
    parser.add_argument("--boot-args-pa", type=lambda value: int(value, 0),
                        help="default from the selected machine; TB371FC uses a fixed reviewed layout")
    parser.add_argument("--adt", choices=("none", "qemu-virt", "tb371fc"),
                        help="default from the selected machine; none is an explicit boundary experiment")
    parser.add_argument("--seed-file", type=Path, help="replay an exact regular 256-byte synthetic ADT seed")
    parser.add_argument("--ramdisk", type=Path, help="owned page-aligned filesystem image for the real RAMDisk boot interface")
    parser.add_argument("--ufs-lun0", type=Path,
                        help="read-only whole APFS image attached through the TB371FC UFS LUN 0")
    parser.add_argument("--trust-cache", type=Path, help="exact static/engineering cache container for the real TrustCache boot interface")
    parser.add_argument("--owner-root-manifest", type=Path,
                        help="explicit VROOT01 envelope for native TB371FC UFS; the independent public key stays in the kernel")
    parser.add_argument("--debugger-snapshot", action="store_true",
                        help="stop at the real DebuggerTrapWithState entry and capture bounded read-only state")
    parser.add_argument("--cpu", choices=CPUS, help="virt only; default cortex-a76; TB371FC uses its fixed CPUs")
    parser.add_argument("--clock-mode", choices=CLOCK_MODES, default="host-virtual",
                        help="QEMU default virtual clock or explicit fixed 1/4-nanosecond instruction counting")
    parser.add_argument("--command-line", default="-v serial=3 debug=0x14e")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--host-tool-timeout", type=host_tool_timeout_argument, default=HOST_TOOL_TIMEOUT_DEFAULT,
                        help="per host version/entry compile/link/objcopy command, 0.5–600 seconds (default 30); separate from guest observation")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--linker", default="ld.lld")
    parser.add_argument("--objcopy", default="llvm-objcopy")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    args = parser.parse_args()
    try:
        report = run(args)
    except EntryError as exc:
        parser.error(str(exc))
    print(json.dumps({k: report.get(k) for k in ("status", "error", "qemu_kernel_entry_executed",
                     "qemu_early_cpu_entry_observed", "qemu_debugger_snapshot_verified",
                     "tb371fc_primary_entry_verified",
                     "tb371fc_kernel_qualified", "os_boot_verified")}, sort_keys=True))
    return 0 if report["status"] in ("qemu_entry_observed", "qemu_debugger_snapshot_observed") else 2


if __name__ == "__main__":
    raise SystemExit(main())
