#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Pack a Route A XNU kernel into one file Linux kexec can start on the tablet.

Output layout: [2 MiB stub slot][4 KiB descriptor][payload]. The payload is
the flat XNU load image followed by boot_args (Apple device tree inside) and
the optional trust cache and RAM disk that the device tree points to, and is
byte for byte what must sit at the fixed physical address in the
descriptor. boot_args, the device tree and the command line come from the
same builders the QEMU probes use; only the RAM window and the video
description differ. Nothing here runs the kernel or touches a device.

--kernel may be a plain Route A kernel or the ordinary-pointer MH_FILESET
collection of build_route_a_macos_fileset.py. A collection is placed by its own
segments; its chained fixups stay encoded because XNU's arm_init applies them.
"""
import argparse
import hashlib
import json
import mmap
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import load_route_a_fileset as fileset  # noqa: E402
import probe_route_a_loader as loader  # noqa: E402
import probe_route_a_qemu_entry as entry  # noqa: E402
import route_a_qemu_platform as platforms  # noqa: E402
import route_a_tb371fc_boot as board  # noqa: E402

STUB_SLOT, DESCRIPTOR_SIZE, BLOCK = 0x200000, 0x1000, 0x200000
MAGIC = b"TBHWLDR1"
MH_FILESET = 12
DEFAULT_RAM_SIZE = 0x80000000
# The QEMU runs' line without serial=3: the hardware tree has no UART. 0x100
# in debug= writes a panic to the screen. The builders add armcpu-skip-gic=1
# and vc-text=1. The kernel is compiled for the iPhoneOS platform, whose default
# is a panic after 120000 ticks (6.25 ms here) without preemption; 0 is what
# osfmk/arm/preemption_disable.c gives macOS.
DEFAULT_COMMAND_LINE = "-v debug=0x14e -noprogress sched_preemption_disable_debug_mode=0"
CFLAGS = ("-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fpie",
          "-mgeneral-regs-only", "-fno-jump-tables", "-mstrict-align")


def flat_image(kernel):
    """The kernel's segments at their link-time offsets, zero filled between."""
    if len(kernel) >= 16 and struct.unpack_from("<I", kernel, 12)[0] == MH_FILESET:
        strict, facts = fileset.collection(kernel)
        # The A77/A55 cores have no pointer authentication: an original arm64e
        # collection, or one with authenticated chains left, cannot run here.
        entry.require(facts["ordinary_arm64"] and facts["authenticated_pointer_count"] == 0,
                      "the hardware loader needs an ordinary-pointer collection")
    else:
        strict = loader.strict_kernel(kernel)
    contract = strict["metadata"]["load_contract"]
    image = bytearray(contract["memory_span"])
    for segment in strict["segments"]:
        at, size = segment["vmaddr"] - contract["virtual_base"], segment["filesize"]
        image[at:at + size] = kernel[segment["fileoff"]:segment["fileoff"] + size]
    return contract, bytes(image)


def place(first, contents):
    """Descriptors for the /chosen/memory-map inputs, each on a 16 KiB boundary."""
    placed = []
    for name, data in contents.items():
        if data is not None:
            entry.require(len(data) > 0, f"{name} is empty")
            placed.append({"name": name, "physical_address": first, "size": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()})
            first = (first + len(data) + 0x3fff) & -0x4000
    return placed


# No signed boot manifest exists here. The value is a recognisable placeholder
# that Apple's Image4 kext only records; it is not the digest of any manifest.
PLACEHOLDER_MANIFEST_HASH = hashlib.sha384(b"route-a: no boot manifest").digest()


def load_window(total, ram_size=DEFAULT_RAM_SIZE):
    """[start, end) for kexec --mem-min/--mem-max: the first free RAM gap above XNU's window.

    The gap below the panel holds 187 MiB and the one above it 284 MiB with
    Android's own kernel inside. If the immediate gap above XNU's window is too
    small (e.g. [0xe8000000, 0xea000000) = 32 MiB before the reserved CMA region),
    advance past reserved regions to the next free gap (e.g. [0x100000000, 0x1f8c00000)).
    """
    cursor = (platforms.HW_RAM_BASE + ram_size + BLOCK - 1) & ~(BLOCK - 1)
    gib = 1 << 30
    for low, high in sorted(platforms.HW_RESERVED):
        if low > 0x1F8C00000:
            break
        if high <= cursor:
            continue
        if low > cursor:
            cand = cursor
            # Keep [cand, cand + total) inside one 1 GiB window for kexec initrd/bootmenu rules.
            if cand // gib != (cand + total - 1) // gib:
                cand = ((cand // gib) + 1) * gib
            if cand + total <= low and not reserved_overlap(cand, cand + total):
                return cand, low
        cursor = max(cursor, (high + BLOCK - 1) & ~(BLOCK - 1))
    entry.require(False, "no free RAM above XNU's window for this file; reduce --ram-size")


def reserved_overlap(start, end):
    """The first reserved range of the tablet that [start, end) touches, or None."""
    return next((r for r in platforms.HW_RESERVED if start < r[1] and r[0] < end), None)



UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def canonicalize_ufs_part_guid(value, label):
    """Validate and canonicalize a non-zero 36-char RFC 4122 UUID to uppercase."""
    entry.require(isinstance(value, str) and UUID_RE.fullmatch(value) is not None,
                  f"{label} must be a canonical 36-character RFC 4122 UUID")
    parsed_guid = uuid.UUID(value)
    entry.require(parsed_guid.int != 0, f"{label} cannot be the all-zero UUID")
    return str(parsed_guid).upper()


def validate_owner_manifest(manifest):
    """Validate VROOT01 header and exact per-4 KiB-block SHA-256 table geometry."""
    entry.require(len(manifest) >= 544 and manifest[:8] == b"VROOT01\0",
                  "OwnerRootManifest has an invalid VROOT01 header")
    version, header_bytes, block_bytes, flags = struct.unpack_from("<4I", manifest, 8)
    image_bytes, block_count = struct.unpack_from("<2Q", manifest, 24)
    generation = struct.unpack_from("<Q", manifest, 152)[0]
    entry.require((version, header_bytes, block_bytes, flags) == (1, 160, 4096, 0) and generation > 0,
                  "OwnerRootManifest header version, sizes, flags or generation differ")
    entry.require(image_bytes > 0 and image_bytes % 4096 == 0 and block_count == image_bytes // 4096
                  and len(manifest) == 544 + block_count * 32,
                  "OwnerRootManifest geometry does not match its block hash table length")
    return {"image_bytes": image_bytes, "block_count": block_count, "generation": generation,
            "manifest_bytes": len(manifest)}


def sd_arguments(command_line, part_guid, boot_uuid, lba_range=None, image_bytes=None, hash_table=False):
    """Merge a mandatory SD GPT selector and reject ambiguous boot media.

    lba_range selects a contiguous file inside that partition, in 512-byte LBAs."""
    selected = {}
    for token in command_line.split():
        key, sep, value = token.partition("=")
        entry.require(key not in ("rd", "native-ufs-apfs-root", "ufs-root-part-guid", "ufs-root-lba"),
                      "SDCC2 cannot be combined with rd or UFS selectors")
        if key in ("rootdev", "root-transport", "sd-root-part-guid"):
            entry.require(sep and value and key not in selected, "invalid or repeated " + key)
            selected[key] = value
    for key, value in (("rootdev", "sd0"), ("root-transport", "sdcc2")):
        entry.require(selected.get(key, value) == value, "SDCC2 requires " + key + "=" + value)
        if key not in selected:
            command_line += f" {key}={value}"

    def resolve(value):
        if value == "boot-uuid":
            entry.require(boot_uuid is not None, "sd-root-part-guid=boot-uuid requires --boot-uuid")
            value = boot_uuid
        return canonicalize_ufs_part_guid(value, "--sd-part-guid")

    raw = selected.get("sd-root-part-guid", part_guid)
    guid = resolve(raw)
    entry.require(part_guid is None or resolve(part_guid) == guid, "conflicting SD partition GUIDs")
    if "sd-root-part-guid" not in selected:
        command_line += " sd-root-part-guid=" + ("boot-uuid" if raw == "boot-uuid" else guid)
    entry.require(not any(t.partition("=")[0] == "sd-root-lba" for t in command_line.split()),
                  "select a file with --sd-lba-range, not in --command-line")
    if lba_range is not None:
        match = re.fullmatch(r"([0-9]{1,10}):([0-9]{1,10})", lba_range)
        entry.require(match is not None, "--sd-lba-range must be <start_lba>:<sector_count>")
        start, count = map(int, match.groups())
        entry.require(start >= 34 and start % 8 == 0 and start + count < 1 << 32,
                      "--sd-lba-range must start on a 4 KiB boundary inside the card")
        if hash_table:   # the manifest signs the table at the end of the range, hash_table.h
            root = count * 512 - image_bytes
            entry.require(count % 8192 == 0 and root > 0 and image_bytes // 4096 <= 1 + -(-root // 4096 // 128)
                          and image_bytes // 4096 > (root - (8 << 20)) // 4096 // 128,
                          "--sd-lba-range length does not go with the signed hash table")
        else:
            entry.require(count * 512 == image_bytes, "--sd-lba-range length differs from the signed root")
        command_line += f" sd-root-lba={start}:{count}"
    return command_line, guid


def build_payload(kernel, seed, *, ram_size=DEFAULT_RAM_SIZE, command_line=DEFAULT_COMMAND_LINE,
                  trust_cache=None, ramdisk=None, owner_manifest=None, ufs_root=False,
                  ufs_normal_boot=False, ufs_part_guid=None, ufs_lba_range=None,
                  sd_root=False, sd_part_guid=None, sd_lba_range=None, sd_hash_table=False,
                  qemu_serial=False, manifest_hash=None, boot_uuid=None, first_light=False):
    """Return (payload bytes, layout) for the tablet's 0xc0000000 RAM block."""
    contract, image = flat_image(kernel)
    ram_base = platforms.HW_RAM_BASE
    # XNU needs identical low 21 bits in the physical and virtual bases.
    physical = ram_base + (contract["virtual_base"] % BLOCK or BLOCK)
    profile = {"machine": "tb371fc", "native_gicv3": True, "physical_base": physical,
               "boot_args_pa": 0, "ram_base": ram_base, "ram_size": ram_size,
               "boot_video": platforms.HW_BOOT_VIDEO}
    physical, args_pa = platforms.boot_addresses(profile, len(image))
    entry.require(not (ufs_root and ramdisk is not None), "--ufs-root cannot be combined with --ramdisk")
    entry.require(not ufs_normal_boot or ufs_root, "--ufs-normal-boot requires --ufs-root")
    entry.require(ufs_part_guid is None or ufs_root, "--ufs-part-guid requires --ufs-root")
    entry.require(ufs_lba_range is None or ufs_root, "--ufs-lba-range requires --ufs-root")
    sd_info = None
    if sd_root:
        entry.require(not ufs_root and ramdisk is None and owner_manifest is not None,
                      "--sd-root requires an owner manifest and excludes UFS and RAM disks")
        sd_info = validate_owner_manifest(owner_manifest)
        volume = uuid.UUID(bytes=bytes(owner_manifest[40:56]))
        entry.require(volume.int != 0, "SD owner manifest has no volume UUID")
        if boot_uuid is not None:
            entry.require(canonicalize_ufs_part_guid(boot_uuid, "--boot-uuid") == str(volume).upper(),
                          "--boot-uuid differs from the signed SD volume")
        entry.require(not sd_hash_table or sd_lba_range is not None, "--sd-hash-table needs --sd-lba-range")
        entry.require(sd_hash_table or sd_info["image_bytes"] % (4 << 20) == 0, "SD root must be a multiple of 4 MiB")
        command_line, sd_part_guid = sd_arguments(command_line, sd_part_guid, boot_uuid, sd_lba_range,
                                                   sd_info["image_bytes"], sd_hash_table)
    else:
        entry.require(sd_part_guid is None and sd_lba_range is None and not any(
            t == "rootdev=sd0" or t.partition("=")[0] in ("sd-root-part-guid", "sd-root-lba", "root-transport")
            for t in command_line.split()), "SD selectors require --sd-root")
    entry.require(owner_manifest is None or ramdisk is not None or ufs_root or sd_root,
                  "an owner manifest signs a RAM disk or a --ufs-root or --sd-root image")
    ufs_manifest_info = validate_owner_manifest(owner_manifest) if (ufs_root and owner_manifest is not None) else None
    canonical_part_guid = None
    if ufs_part_guid is not None:
        canonical_part_guid = canonicalize_ufs_part_guid(ufs_part_guid, "--ufs-part-guid")
    entry.require(re.search(r"(?:^|\s)ufs-root-part-guid(?=$|\s)", command_line) is None,
                  "ufs-root-part-guid in --command-line requires =<UUID>")
    cmdline_part_guid = None

    def _canonicalize_cmdline_guid(match):
        nonlocal cmdline_part_guid
        prefix, raw_value = match.group(1), match.group(2)
        if raw_value == "boot-uuid":
            entry.require(boot_uuid is not None,
                          "ufs-root-part-guid=boot-uuid in --command-line requires --boot-uuid")
            canon = canonicalize_ufs_part_guid(boot_uuid, "--boot-uuid")
            replacement = "boot-uuid"
        else:
            canon = canonicalize_ufs_part_guid(raw_value, "ufs-root-part-guid= in --command-line")
            replacement = canon
        if cmdline_part_guid is not None:
            entry.require(cmdline_part_guid == canon,
                          "conflicting ufs-root-part-guid= entries in --command-line")
        cmdline_part_guid = canon
        return f"{prefix}{replacement}"

    command_line = re.sub(r"((?:^|\s)ufs-root-part-guid=)(\S*)", _canonicalize_cmdline_guid, command_line)
    if canonical_part_guid is not None and cmdline_part_guid is not None:
        entry.require(cmdline_part_guid == canonical_part_guid,
                      "--ufs-part-guid conflicts with ufs-root-part-guid= in --command-line")
    if ufs_lba_range is not None:
        parts = ufs_lba_range.split(":") if isinstance(ufs_lba_range, str) else []
        entry.require(len(parts) == 2 and all(item.isascii() and item.isdigit() for item in parts),
                      "--ufs-lba-range must be <start_lba>:<block_count>")
        start_lba, block_count = int(parts[0]), int(parts[1])
        entry.require(start_lba >= 2 and block_count >= 1 and start_lba + block_count < (1 << 64),
                      "--ufs-lba-range must have start_lba >= 2 and block_count >= 1")
        ufs_lba_range = f"{start_lba}:{block_count}"
    if ufs_root:
        if not re.search(r"(?:^| )native-ufs-apfs-root=", command_line):
            command_line += " native-ufs-apfs-root=1"
        if ufs_normal_boot:
            entry.require(re.search(r"(?:^| )rd=", command_line) is None,
                          "--ufs-normal-boot forbids rd= (rd= forces launchd restore mode)")
            existing_rootdev = re.search(r"(?:^| )rootdev=(\S+)", command_line)
            if existing_rootdev is not None:
                entry.require(existing_rootdev.group(1) == "ufs0",
                              "--ufs-normal-boot requires rootdev=ufs0")
            else:
                command_line += " rootdev=ufs0"
        elif not re.search(r"(?:^| )(?:rd|rootdev)=", command_line):
            command_line += " rd=ufs0"
        if canonical_part_guid is None and cmdline_part_guid is not None:
            canonical_part_guid = cmdline_part_guid
        elif canonical_part_guid is not None and cmdline_part_guid is None:
            command_line += f" ufs-root-part-guid={canonical_part_guid}"
        if ufs_lba_range is not None:
            existing_lba = re.search(r"(?:^| )ufs-root-lba=(\S+)", command_line)
            if existing_lba is not None:
                entry.require(existing_lba.group(1) == ufs_lba_range,
                              "--ufs-lba-range conflicts with ufs-root-lba= in --command-line")
            else:
                command_line += f" ufs-root-lba={ufs_lba_range}"
    if qemu_serial:
        command_line += " serial=3"
    command_line = platforms.boot_command_line(profile, command_line)
    contents = {"TrustCache": trust_cache, "OwnerRootManifest": owner_manifest, "RAMDisk": ramdisk}
    placed = place(args_pa + platforms.HW_BOOT_BYTES, contents)
    memory_map = [(item["name"], struct.pack("<QQ", item["physical_address"], item["size"]))
                  for item in placed]
    adt = board.make_adt(seed, native_gicv3=True, ram_size=ram_size, hardware_ram_base=ram_base,
                         memory_map=memory_map, boot_manifest_hash=manifest_hash, boot_uuid=boot_uuid,
                         qemu_serial=qemu_serial,
                         display=re.search(r"(?:^| )tb371fc-display=(?!0(?: |$))", command_line) is not None,
                         sd_part_guid=sd_part_guid, first_light=first_light,
                         ufs=ufs_root, ufs_part_guid=canonical_part_guid, ufs_lba_range=ufs_lba_range)
    boot, layout = entry.make_boot_args(
        contract, physical, args_pa, adt, command_line, ram_base=ram_base, ram_size=ram_size,
        stub_limit=physical, boot_video=platforms.HW_BOOT_VIDEO, payloads=placed,
        signed_ramdisk=(owner_manifest is not None and ramdisk is not None),
        boot_bytes=platforms.HW_BOOT_BYTES)
    payload = bytearray(image + bytes(args_pa - physical - len(image)) + boot)
    for item in placed:
        payload.extend(bytes(item["physical_address"] - physical - len(payload)))
        payload.extend(contents[item["name"]])
    payload.extend(bytes(-len(payload) % 8))  # the stub copies 64-bit words
    layout.update(command_line=command_line, adt_bytes=len(adt),
                  adt_sha256=hashlib.sha256(adt).hexdigest(), synthetic_fixture=False,
                  synthetic_device_tree=True, payload_bytes=len(payload),
                  root_medium="sdcc2" if sd_root else "ufs" if ufs_root else ("ramdisk" if ramdisk is not None else "none"),
                  **({"sd_part_guid": sd_part_guid, "sd_owner_manifest": sd_info} if sd_root else {}),
                  **({"ufs_owner_manifest": ufs_manifest_info} if ufs_manifest_info is not None else {}),
                  **({"ufs_normal_boot": True} if ufs_normal_boot else {}),
                  **({"ufs_part_guid": canonical_part_guid} if canonical_part_guid is not None else {}),
                  **({"ufs_lba_range": ufs_lba_range} if ufs_lba_range is not None else {}))
    return payload, layout


# Used by --first-light only; the addresses are those of
# route_a_first_light/boot_progress.c, and the RAM is inside a reserved range
# that no XNU window can contain.
WATCHDOG, WATCHDOG_HZ, WATCHDOG_SECONDS = 0x17c10000, 32765, 8
RAM_LOG, RAM_LOG_BYTES = 0x1f9000000, 0x40000


def descriptor(payload, layout, total, first_light=False):
    _, _, stride, _, height, _ = platforms.HW_BOOT_VIDEO
    extra = (WATCHDOG, WATCHDOG_SECONDS * WATCHDOG_HZ, RAM_LOG) if first_light else (0, 0, 0)
    return struct.pack("<8s14Q", MAGIC, layout["physical_base"], len(payload), layout["entry_pa"],
                       layout["boot_args_pa"], layout["ram_base"], layout["ram_size"],
                       sum(memoryview(payload).cast("Q")) & (2 ** 64 - 1), platforms.HW_FB_BASE, stride, height,
                       total, *extra).ljust(DESCRIPTOR_SIZE, b"\0")


def build_stub(cross, work):
    """Compile the stub; refuse any output that would need load-time relocation."""
    run = lambda *argv: subprocess.run(argv, check=True, capture_output=True, text=True).stdout
    run(cross + "gcc", "-c", "-o", f"{work}/head.o", str(HERE / "head.S"))
    run(cross + "gcc", "-c", *CFLAGS, "-o", f"{work}/loader.o", str(HERE / "loader.c"))
    run(cross + "ld", "-T", str(HERE / "link.ld"), "-o", f"{work}/stub.elf",
        f"{work}/head.o", f"{work}/loader.o")
    if "R_AARCH64" in run(cross + "readelf", "-r", f"{work}/stub.elf"):
        raise SystemExit("stub has relocations; it must be position independent")
    run(cross + "objcopy", "-O", "binary", f"{work}/stub.elf", f"{work}/stub.bin")
    return Path(f"{work}/stub.bin").read_bytes()


def pack_parts(kernel, seed, cross, *, first_light=False, **options):
    """(header, payload, layout). Two parts, because the payload can hold a RAM disk of gigabytes."""
    payload, layout = build_payload(kernel, seed, first_light=first_light, **options)
    total = STUB_SLOT + DESCRIPTOR_SIZE + len(payload)
    with tempfile.TemporaryDirectory() as work:
        stub = bytearray(build_stub(cross, work))
    struct.pack_into("<Q", stub, 16, total)  # arm64 Image header: image_size
    header = bytes(stub).ljust(STUB_SLOT, b"\0") + descriptor(payload, layout, total, first_light)
    assert len(header) + len(payload) == total
    return header, payload, layout


def pack(*args, **options):
    header, payload, layout = pack_parts(*args, **options)
    return header + bytes(payload), layout


def mapped(path):
    """The file's bytes without a copy in memory."""
    with path.open("rb") as file:
        return mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kernel", type=Path, required=True,
                        help="Route A XNU kernel Mach-O or ordinary-pointer kernel collection")
    parser.add_argument("--output", type=Path, required=True, help="kexec-loadable file to create")
    parser.add_argument("--report", type=Path, help="write the layout and digests as JSON")
    parser.add_argument("--seed-file", type=Path, help="256 bytes of entropy; default os.urandom")
    parser.add_argument("--ram-size", type=lambda v: int(v, 0), default=DEFAULT_RAM_SIZE,
                        help="bytes of the 0xc0000000 block given to XNU (default 2 GiB)")
    parser.add_argument("--ramdisk", type=Path, help="root filesystem image for /chosen/memory-map RAMDisk")
    parser.add_argument("--trust-cache", type=Path, help="XNU trust cache container for /chosen/memory-map TrustCache")
    parser.add_argument("--placeholder-boot-policy", action="store_true",
                        help="declare a placeholder boot-manifest-hash and the local SIP policy, which "
                             "Apple's Image4 kext and launchd need")
    parser.add_argument("--boot-uuid", help="UUID of the root volume, upper case, for kern.bootuuid")
    parser.add_argument("--owner-manifest", type=Path,
                        help="signed VROOT01 manifest of a RAM, UFS or SDCC2 root")
    parser.add_argument("--sd-root", action="store_true", help="read-only SDCC2 normal boot with rootdev=sd0")
    parser.add_argument("--sd-part-guid", help="APFS GPT unique GUID or boot-uuid with --boot-uuid; "
                        "with --sd-lba-range, the GUID of the exFAT partition that holds the file")
    parser.add_argument("--sd-lba-range", metavar="START:COUNT",
                        help="the root is a contiguous file at these 512-byte LBAs of the card")
    parser.add_argument("--sd-hash-table", action="store_true",
                        help="the manifest is one of hash_table.py: the root's hashes are at the end of --sd-lba-range")
    parser.add_argument("--ufs-root", action="store_true",
                        help="boot from read-only SM8250 UFS LUN0 (no RAMDisk in kexec payload; packs OwnerRootManifest "
                             "and TrustCache into /chosen/memory-map and ensures rd=ufs0 / rootdev=ufs0)")
    parser.add_argument("--ufs-normal-boot", action="store_true",
                        help="with --ufs-root: use rootdev=ufs0 (normal multi-user launchd boot without rd=) instead of rd=ufs0")
    parser.add_argument("--ufs-part-guid",
                        help="with --ufs-root: dedicated GPT partition GUID on UFS LUN0 (sets ADT /chosen/ufs-root-part-guid "
                             "and boot-arg ufs-root-part-guid=<UUID> so raw LUN0 Android partitions are never touched)")
    parser.add_argument("--ufs-lba-range",
                        help="with --ufs-root: explicit 4 KiB GPT partition LBA range <start>:<count> (verified against GPT)")
    parser.add_argument("--qemu-serial", action="store_true",
                        help="make the GENI UART the console. For QEMU only: on the tablet its clocks are "
                             "unknown after kexec, and an access may hang")
    parser.add_argument("--first-light", action="store_true",
                        help="let the loader arm the APSS watchdog and start the RAM log, for the kernel of "
                             "build_route_a_first_light.py; every boot then ends in a reset")
    parser.add_argument("--command-line", default=DEFAULT_COMMAND_LINE)
    parser.add_argument("--cross", default=os.environ.get("CROSS", "aarch64-linux-gnu-"))
    args = parser.parse_args()
    for path in (args.output, args.report):
        if path is not None and path.exists():
            raise SystemExit(f"refusing to overwrite {path}")
    kernel = args.kernel.read_bytes()
    seed = args.seed_file.read_bytes() if args.seed_file else os.urandom(256)
    header, payload, layout = pack_parts(kernel, seed, args.cross, first_light=args.first_light, ram_size=args.ram_size,
                                         command_line=args.command_line,
                                         manifest_hash=PLACEHOLDER_MANIFEST_HASH if args.placeholder_boot_policy else None,
                                         boot_uuid=args.boot_uuid, qemu_serial=args.qemu_serial,
                                         owner_manifest=args.owner_manifest.read_bytes() if args.owner_manifest else None,
                                         ufs_root=args.ufs_root,
                                         sd_root=args.sd_root, sd_part_guid=args.sd_part_guid,
                                         sd_lba_range=args.sd_lba_range, sd_hash_table=args.sd_hash_table,
                                         ufs_normal_boot=args.ufs_normal_boot,
                                         ufs_part_guid=args.ufs_part_guid,
                                         ufs_lba_range=args.ufs_lba_range,
                                         trust_cache=args.trust_cache.read_bytes() if args.trust_cache else None,
                                         ramdisk=mapped(args.ramdisk) if args.ramdisk else None)
    size = len(header) + len(payload)
    window = load_window(size, args.ram_size)
    with args.output.open("wb") as output:
        output.write(header)
        output.write(payload)
    digest = hashlib.sha256(header)
    digest.update(payload)
    report = {"schema": "route-a-tb371fc-hw-loader-pack-v1",
              "kernel_sha256": hashlib.sha256(kernel).hexdigest(),
              "seed_sha256": hashlib.sha256(seed).hexdigest(),
              "image_bytes": size, "image_sha256": digest.hexdigest(),
              "kexec_options": [f"--mem-min={window[0]:#x}", f"--mem-max={window[1] - 1:#x}"],
              "first_light": args.first_light, "qemu_only": args.qemu_serial, "layout": layout, "hardware_boot_verified": False}
    if args.report is not None:
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
