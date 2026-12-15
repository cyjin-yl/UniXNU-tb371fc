#!/usr/bin/env python3
"""Read-only macOS 27.3 userspace handoff preflight auditor and QEMU GDB observer.

Bridges the K2 -> U2 gap between BSD initialization and the first Apple
userspace EL0 instruction / syscall / exception:

1. Offline preflight (`audit-macho`, `check-trustcache`):
   - Validates ordinary ARM64 Mach-O executables (`launchd`) and dynamic linkers
     (`/usr/lib/dyld`), rejecting unconverted `arm64e` slices, FAT containers,
     malformed load commands, and corrupted code-directory page hashes.
   - Extracts `LC_MAIN` vs `LC_UNIXTHREAD`, `LC_LOAD_DYLINKER`/`LC_ID_DYLINKER`,
     `LC_BUILD_VERSION`, `LC_DYLD_CHAINED_FIXUPS`, and `LC_CODE_SIGNATURE`
     SHA-256 CodeDirectory metadata (`cdhash`, identifier, team ID, platform).
   - Verifies TrustCache v0/v1/v2 raw modules and multi-module boot containers
     (`TrustCache.bin`), enforcing XNU's sorted-entry binary-search invariant.

2. Live read-only GDB lifecycle observer (`UserspaceHandoffContract` +
   `UserspaceHandoffObserver`), pinned to XNU 12377.121.6 (`ac9718fb`):
   - `_vfs_mountroot` (entry + callee-saved frame-bound return `x0 == 0`)
   - `_load_init_program` (entry + return)
   - `_exec_mach_imgact` (entry + frame-bound return `x0 == 0`)
   - `_load_machfile` (entry + frame-bound return `LOAD_SUCCESS == 0`)
   - `_load_dylinker` (required for dynamic `launchd`, optional for static init)
   - `_vm_shared_region_enter` (optional shared-region attachment)
   - `_thread_bootstrap_return` (first return-to-EL0 boundary)
   - `_unix_syscall` (decodes `struct arm_saved_state` at `x0` verified against
     `osfmk/mach/arm/thread_status.h`: `ARM_SAVED_STATE64 = 21`, `x0..x3`,
     `x16` syscall number, user `pc`, `sp`, and EL0t `cpsr`)
   - `_sleh_synchronous` (decodes `ESR_EL1` EC/ISS and `FAR_EL1`)
   - `_panic` (captures a bounded diagnostic format string from `x0`)

Strictly read-only and fail-closed. Offline verification never claims AMFI
acceptance, and partial kernel or static owner-init observations never claim
Apple macOS userspace boot, desktop bring-up, or physical device boot.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import time
import uuid

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import probe_route_a_qemu_entry as entry
import route_a_fileset_image as image


NATIVE = "com.apple.kernel"
XNU_PINNED_COMMIT = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"

# Mach-O 64-bit constants.
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_MASK = 0x00FFFFFF
CPU_SUBTYPE_ARM64_ALL = 0
CPU_SUBTYPE_ARM64E = 2

MH_EXECUTE = 2
MH_DYLINKER = 7

LC_UNIXTHREAD = 0x5
LC_LOAD_DYLINKER = 0xE
LC_ID_DYLINKER = 0xF
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_BUILD_VERSION = 0x32
LC_MAIN = 0x80000028
LC_DYLD_CHAINED_FIXUPS = 0x80000034

ARM_THREAD_STATE64 = 6
ARM_THREAD_STATE64_COUNT = 68

PLATFORM_NAMES = {
    1: "PLATFORM_MACOS",
    2: "PLATFORM_IOS",
    3: "PLATFORM_TVOS",
    4: "PLATFORM_WATCHOS",
    5: "PLATFORM_BRIDGEOS",
    6: "PLATFORM_MACCATALYST",
    7: "PLATFORM_IOSSIMULATOR",
    11: "PLATFORM_XROS",
}

# Apple Code Signing SuperBlob / CodeDirectory constants.
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CSSLOT_ALTERNATE_CODEDIRECTORIES_LIMIT = 0x1005
CS_HASHTYPE_SHA1 = 1
CS_HASHTYPE_SHA256 = 2
CS_HASHTYPE_SHA256_TRUNCATED = 3
CS_HASHTYPE_SHA384 = 4
CS_HASH_SIZES = {
    CS_HASHTYPE_SHA1: 20,
    CS_HASHTYPE_SHA256: 32,
    CS_HASHTYPE_SHA256_TRUNCATED: 20,
    CS_HASHTYPE_SHA384: 48,
}

# TrustCache RawTypes.h module header and per-entry byte sizes.
TRUSTCACHE_HEADER_SIZE = 24  # uint32 version + 16B uuid + uint32 num_entries
TRUSTCACHE_ENTRY_SIZES = {
    0: 20,  # cdhash[20]
    1: 22,  # cdhash[20] + hash_type + flags
    2: 24,  # cdhash[20] + hash_type + flags + constraint_category + reserved
}

# Pinned XNU 12377.121.6 osfmk/mach/arm/thread_status.h layout:
#   struct arm_saved_state { arm_state_hdr_t ash; union { ... ss_64; } uss; };
ARM_SAVED_STATE64_FLAVOR = 21
ARM_SAVED_STATE64_BYTES = 0x128  # 8B ash + 288B ss_64 (without HAS_APPLE_PAC jophash)
ARM_SAVED_STATE64_MIN_COUNT = 72  # sizeof(arm_saved_state64 without PAC) / 4

# Mach load_return_t codes (bsd/kern/mach_loader.h).
LOAD_RETURN_NAMES = {
    0: "LOAD_SUCCESS",
    1: "LOAD_BADARCH",
    2: "LOAD_BADMACHO",
    3: "LOAD_SHLIB",
    4: "LOAD_FAILURE",
    5: "LOAD_NOSPACE",
    6: "LOAD_PROTECT",
    7: "LOAD_RESOURCE",
    8: "LOAD_ENOENT",
    9: "LOAD_IOERROR",
    10: "LOAD_DECRYPTFAIL",
    11: "LOAD_BADMACHO_UPSTREAM",
}

# Common BSD errno codes returned by vfs_mountroot / exec_mach_imgact.
BSD_ERRNO_NAMES = {
    0: "OK",
    1: "EPERM",
    2: "ENOENT",
    5: "EIO",
    8: "ENOEXEC",
    12: "ENOMEM",
    13: "EACCES",
    14: "EFAULT",
    19: "ENODEV",
    22: "EINVAL",
    45: "ENOTSUP",
    86: "EBADARCH",
    88: "EBADMACHO",
}

# AArch64 ESR_EL1 Exception Class (bits [31:26]) names relevant to EL0 bring-up.
ESR_EC_NAMES = {
    0x00: "UNKNOWN_REASON",
    0x0E: "ILLEGAL_EXECUTION_STATE",
    0x15: "SVC_AARCH64",
    0x1C: "FPAC",
    0x20: "INST_ABORT_LOWER_EL",
    0x21: "INST_ABORT_SAME_EL",
    0x22: "PC_ALIGNMENT_FAULT",
    0x24: "DATA_ABORT_LOWER_EL",
    0x25: "DATA_ABORT_SAME_EL",
    0x26: "SP_ALIGNMENT_FAULT",
    0x3C: "BRK_AARCH64",
}

REQUIRED_CORE_FUNCTIONS = (
    "_vfs_mountroot",
    "_load_init_program",
    "_exec_mach_imgact",
    "_load_machfile",
)
DYLINKER_FUNCTION = "_load_dylinker"
OPTIONAL_FUNCTIONS = (
    "_vm_shared_region_enter",
    "_thread_bootstrap_return",
    "_unix_syscall",
    "_sleh_synchronous",
    "_panic",
)

CALLEE_SAVED = tuple(f"x{n}" for n in range(19, 30))
REGISTERS = {
    "x0": (0, 8),
    "x1": (1, 8),
    "x2": (2, 8),
    "x3": (3, 8),
    "x16": (16, 8),
    **{f"x{n}": (n, 8) for n in range(19, 30)},
    "x30": (30, 8),
    "sp": (31, 8),
    "pc": (32, 8),
    "cpsr": (33, 4),
}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _format_version(packed):
    return f"{(packed >> 16) & 0xFFFF}.{(packed >> 8) & 0xFF}.{packed & 0xFF}"


def _parse_code_directory(raw_binary, cd_bytes):
    """Parse and verify a CodeDirectory blob and every sealed code page."""
    _require(len(cd_bytes) >= 44, "CodeDirectory truncated below fixed header")
    (
        magic,
        length,
        version,
        flags,
        hash_offset,
        ident_offset,
        n_special_slots,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
        platform,
        page_size_log2,
        _spare2,
    ) = struct.unpack_from(">9I4BI", cd_bytes, 0)
    _require(magic == CSMAGIC_CODEDIRECTORY, f"unexpected CodeDirectory magic: {hex(magic)}")
    _require(length == len(cd_bytes), f"CodeDirectory length mismatch: {length} != {len(cd_bytes)}")
    _require(hash_type in CS_HASH_SIZES, f"unsupported CodeDirectory hash type: {hash_type}")
    _require(hash_size == CS_HASH_SIZES[hash_type],
             f"CodeDirectory hash_size {hash_size} disagrees with hash_type {hash_type}")
    _require(1 <= page_size_log2 <= 20, f"unsupported CodeDirectory page_size_log2: {page_size_log2}")
    page_size = 1 << page_size_log2

    # Determine effective code limit (64-bit extension present in version >= 0x20300).
    team_offset = 0
    code_limit_64 = 0
    if version >= 0x20200 and len(cd_bytes) >= 52:
        team_offset = struct.unpack_from(">I", cd_bytes, 48)[0]
    if version >= 0x20300 and len(cd_bytes) >= 64:
        code_limit_64 = struct.unpack_from(">Q", cd_bytes, 56)[0]
    effective_limit = code_limit_64 if code_limit_64 else code_limit
    _require(0 < effective_limit <= len(raw_binary),
             f"CodeDirectory code_limit {effective_limit} outside binary length {len(raw_binary)}")
    expected_slots = (effective_limit + page_size - 1) // page_size
    _require(n_code_slots == expected_slots,
             f"CodeDirectory nCodeSlots {n_code_slots} != expected {expected_slots}")
    _require(hash_offset >= n_special_slots * hash_size, "CodeDirectory hash_offset underflows special slots")
    _require(hash_offset + n_code_slots * hash_size <= len(cd_bytes),
             "CodeDirectory code slots exceed blob length")

    # Extract NUL-terminated identifier and optional TeamID.
    _require(0 < ident_offset < len(cd_bytes), "invalid CodeDirectory ident_offset")
    ident_end = cd_bytes.find(b"\x00", ident_offset)
    _require(ident_end > ident_offset, "unterminated CodeDirectory identifier")
    identifier = cd_bytes[ident_offset:ident_end].decode("utf-8", errors="strict")

    team_id = None
    if team_offset:
        _require(team_offset < len(cd_bytes), "invalid CodeDirectory team_offset")
        team_end = cd_bytes.find(b"\x00", team_offset)
        _require(team_end >= team_offset, "unterminated CodeDirectory team_id")
        team_id = cd_bytes[team_offset:team_end].decode("utf-8", errors="strict") or None

    # Verify every single sealed code page hash.
    if hash_type == CS_HASHTYPE_SHA1:
        hasher = hashlib.sha1
    elif hash_type in (CS_HASHTYPE_SHA256, CS_HASHTYPE_SHA256_TRUNCATED):
        hasher = hashlib.sha256
    else:
        hasher = hashlib.sha384

    for page in range(n_code_slots):
        start = page * page_size
        end = min(start + page_size, effective_limit)
        expected = cd_bytes[hash_offset + page * hash_size:hash_offset + (page + 1) * hash_size]
        actual = hasher(raw_binary[start:end]).digest()[:hash_size]
        _require(actual == expected, f"CodeDirectory page {page} hash mismatch")

    cd_digest = hasher(cd_bytes).digest()
    return {
        "version": hex(version),
        "flags": hex(flags),
        "identifier": identifier,
        "team_id": team_id,
        "platform": platform,
        "hash_type": hash_type,
        "hash_size": hash_size,
        "page_size": page_size,
        "code_limit": effective_limit,
        "sealed_code_pages": n_code_slots,
        "special_slots": n_special_slots,
        "cdhash": cd_digest[:20].hex(),
        "cd_digest": cd_digest.hex(),
    }


def _parse_code_signature(raw_binary, sigoff, siglen):
    """Parse an embedded SuperBlob and prefer SHA-256 CodeDirectory like XNU."""
    _require(siglen >= 12 and sigoff + siglen <= len(raw_binary),
             "LC_CODE_SIGNATURE extent lies outside binary")
    blob = raw_binary[sigoff:sigoff + siglen]
    magic, length, count = struct.unpack_from(">3I", blob, 0)
    _require(magic == CSMAGIC_EMBEDDED_SIGNATURE, f"unexpected SuperBlob magic: {hex(magic)}")
    _require(length <= siglen and 12 + count * 8 <= length, "truncated SuperBlob index")

    candidates = []
    seen_slots = set()
    for idx in range(count):
        slot_type, offset = struct.unpack_from(">2I", blob, 12 + idx * 8)
        _require(slot_type not in seen_slots, f"duplicate SuperBlob slot: {hex(slot_type)}")
        seen_slots.add(slot_type)
        _require(offset + 8 <= length, f"SuperBlob entry {idx} offset out of range")
        sub_magic, sub_len = struct.unpack_from(">2I", blob, offset)
        _require(sub_len >= 8 and offset + sub_len <= length, f"SuperBlob entry {idx} length out of range")
        is_cd_slot = (
            slot_type == CSSLOT_CODEDIRECTORY
            or CSSLOT_ALTERNATE_CODEDIRECTORIES <= slot_type < CSSLOT_ALTERNATE_CODEDIRECTORIES_LIMIT
        )
        if is_cd_slot and sub_magic == CSMAGIC_CODEDIRECTORY:
            parsed = _parse_code_directory(raw_binary, blob[offset:offset + sub_len])
            parsed["slot"] = hex(slot_type)
            candidates.append(parsed)

    _require(candidates, "SuperBlob contains no valid CodeDirectory")
    # Prefer SHA-256 / SHA-256-truncated over SHA-1, matching XNU cs_find_cd priority.
    rank = {CS_HASHTYPE_SHA256: 3, CS_HASHTYPE_SHA384: 2, CS_HASHTYPE_SHA256_TRUNCATED: 1, CS_HASHTYPE_SHA1: 0}
    chosen = max(candidates, key=lambda item: (rank.get(item["hash_type"], -1), item["slot"] == "0x0"))
    return {
        "chosen": chosen,
        "code_directory_count": len(candidates),
        "all_cdhashes": [item["cdhash"] for item in candidates],
        "sigoff": sigoff,
        "siglen": siglen,
    }


def audit_macho_binary(data, *, expected_role="launchd", require_ordinary=True):
    """Audit a candidate userspace Mach-O binary (`launchd` or `dyld`)."""
    _require(isinstance(data, (bytes, bytearray)) and len(data) >= 32, "short Mach-O binary")
    magic = struct.unpack_from("<I", data, 0)[0]
    _require(magic not in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64),
             "FAT universal container is not a single extracted arm64 slice")
    _require(magic == MH_MAGIC_64, f"expected 64-bit Mach-O magic 0xfeedfacf, got {hex(magic)}")

    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<7I", data, 4)
    _require(cputype == CPU_TYPE_ARM64, f"expected CPU_TYPE_ARM64, got {hex(cputype)}")
    _require(reserved == 0, f"non-zero Mach-O header reserved field: {hex(reserved)}")

    masked_subtype = cpusubtype & CPU_SUBTYPE_MASK
    if require_ordinary:
        _require(masked_subtype == CPU_SUBTYPE_ARM64_ALL,
                 f"ordinary ARM64 subtype 0 required (found {hex(cpusubtype)}; arm64e must be converted first)")

    if expected_role == "launchd":
        _require(filetype == MH_EXECUTE, f"launchd candidate must be MH_EXECUTE (2), got {filetype}")
    elif expected_role == "dyld":
        _require(filetype == MH_DYLINKER, f"dyld candidate must be MH_DYLINKER (7), got {filetype}")
    elif expected_role != "any":
        raise ValueError("unsupported expected_role: " + str(expected_role))

    cmd_end = 32 + sizeofcmds
    _require(cmd_end <= len(data), "Mach-O load commands extend past EOF")

    pos = 32
    segments = {}
    dylinker_path = None
    dylinker_id = None
    lc_main = None
    unixthread_pc = None
    build_versions = []
    chained_fixups = None
    signature_span = None

    for _ in range(ncmds):
        _require(pos + 8 <= cmd_end, "truncated Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<2I", data, pos)
        _require(cmdsize >= 8 and cmdsize % 8 == 0 and pos + cmdsize <= cmd_end,
                 f"invalid load command {hex(cmd)} size {cmdsize}")

        if cmd == LC_SEGMENT_64:
            _require(cmdsize >= 72, "truncated LC_SEGMENT_64")
            segname = data[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="strict")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                "<4Q4I", data, pos + 24
            )
            _require(cmdsize == 72 + nsects * 80, f"segment {segname} size disagrees with section count")
            _require(segname not in segments, f"duplicate segment {segname}")
            _require(fileoff + filesize <= len(data), f"segment {segname} exceeds file bounds")
            segments[segname] = {
                "vmaddr": hex(vmaddr),
                "vmsize": hex(vmsize),
                "fileoff": fileoff,
                "filesize": filesize,
                "maxprot": maxprot,
                "initprot": initprot,
                "nsects": nsects,
                "flags": segflags,
            }
        elif cmd == LC_MAIN:
            _require(cmdsize == 24, "invalid LC_MAIN size")
            entryoff, stacksize = struct.unpack_from("<2Q", data, pos + 8)
            lc_main = {"entryoff": hex(entryoff), "stacksize": stacksize}
        elif cmd == LC_UNIXTHREAD:
            _require(cmdsize >= 16, "truncated LC_UNIXTHREAD")
            flavor, count = struct.unpack_from("<2I", data, pos + 8)
            _require(flavor == ARM_THREAD_STATE64 and count == ARM_THREAD_STATE64_COUNT and cmdsize == 288,
                     f"unsupported LC_UNIXTHREAD flavor={flavor} count={count} size={cmdsize}")
            regs = struct.unpack_from("<33QII", data, pos + 16)
            unixthread_pc = hex(regs[32])
        elif cmd in (LC_LOAD_DYLINKER, LC_ID_DYLINKER):
            _require(cmdsize >= 12, "truncated dylinker command")
            str_off = struct.unpack_from("<I", data, pos + 8)[0]
            _require(12 <= str_off < cmdsize, "invalid dylinker string offset")
            raw_str = data[pos + str_off:pos + cmdsize].split(b"\x00", 1)[0]
            _require(len(raw_str) > 0, "empty dylinker path")
            path_str = raw_str.decode("utf-8", errors="strict")
            if cmd == LC_LOAD_DYLINKER:
                dylinker_path = path_str
            else:
                dylinker_id = path_str
        elif cmd == LC_BUILD_VERSION:
            _require(cmdsize >= 24, "truncated LC_BUILD_VERSION")
            platform, minos, sdk, ntools = struct.unpack_from("<4I", data, pos + 8)
            _require(cmdsize == 24 + ntools * 8, "LC_BUILD_VERSION size disagrees with ntools")
            build_versions.append({
                "platform": platform,
                "platform_name": PLATFORM_NAMES.get(platform, f"PLATFORM_{platform}"),
                "minos": _format_version(minos),
                "sdk": _format_version(sdk),
            })
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            _require(cmdsize == 16, "invalid LC_DYLD_CHAINED_FIXUPS size")
            doff, dsize = struct.unpack_from("<2I", data, pos + 8)
            _require(doff + dsize <= len(data), "LC_DYLD_CHAINED_FIXUPS outside file")
            chained_fixups = {"dataoff": doff, "datasize": dsize}
        elif cmd == LC_CODE_SIGNATURE:
            _require(cmdsize == 16, "invalid LC_CODE_SIGNATURE size")
            sigoff, siglen = struct.unpack_from("<2I", data, pos + 8)
            signature_span = (sigoff, siglen)

        pos += cmdsize

    _require(pos == cmd_end, "load commands did not consume exact sizeofcmds")
    _require("__TEXT" in segments, "Mach-O lacks __TEXT segment")

    if filetype == MH_EXECUTE:
        _require(lc_main is not None or unixthread_pc is not None,
                 "MH_EXECUTE lacks both LC_MAIN and LC_UNIXTHREAD")
        if lc_main is not None:
            _require(dylinker_path is not None, "LC_MAIN executable requires LC_LOAD_DYLINKER")
            text_seg = segments["__TEXT"]
            _require(int(lc_main["entryoff"], 16) < text_seg["filesize"],
                     "LC_MAIN entryoff lies outside __TEXT")

    code_signature = None
    if signature_span is not None:
        code_signature = _parse_code_signature(data, signature_span[0], signature_span[1])

    # Classify honestly without claiming Apple platform trust or runtime execution.
    if filetype == MH_DYLINKER:
        classification = "dylinker"
    elif lc_main is not None and dylinker_path == "/usr/lib/dyld":
        has_macos = any(item["platform"] == 1 for item in build_versions)
        classification = "dynamic_macos_launchd_candidate" if has_macos else "dynamic_darwin_executable"
    elif unixthread_pc is not None and dylinker_path is None:
        classification = "static_unixthread_executable"
    else:
        classification = "other_executable"

    return {
        "schema": "route-a-macho-userspace-audit-v1",
        "ordinary_arm64": masked_subtype == CPU_SUBTYPE_ARM64_ALL,
        "cpusubtype": hex(cpusubtype),
        "filetype": filetype,
        "flags": hex(flags),
        "classification": classification,
        "segments": segments,
        "lc_main": lc_main,
        "unixthread_pc": unixthread_pc,
        "dylinker_path": dylinker_path,
        "dylinker_id": dylinker_id,
        "build_versions": build_versions,
        "chained_fixups": chained_fixups,
        "code_signature": code_signature,
        "file_bytes": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "amfi_trust_verified": False,
        "guest_executed": False,
        "apple_userspace_verified": False,
    }


def parse_trust_cache_module(data):
    """Parse a single TrustCache v0, v1, or v2 module and enforce sorted entries."""
    _require(len(data) >= TRUSTCACHE_HEADER_SIZE, "TrustCache module truncated below 24-byte header")
    version, raw_uuid, num_entries = struct.unpack_from("<I16sI", data, 0)
    _require(version in TRUSTCACHE_ENTRY_SIZES, f"unsupported TrustCache module version: {version}")
    entry_size = TRUSTCACHE_ENTRY_SIZES[version]
    expected_len = TRUSTCACHE_HEADER_SIZE + num_entries * entry_size
    _require(len(data) >= expected_len,
             f"TrustCache v{version} truncated: have {len(data)} bytes, need {expected_len}")

    entries = []
    prev = None
    pos = TRUSTCACHE_HEADER_SIZE
    for idx in range(num_entries):
        cdhash = data[pos:pos + 20]
        if prev is not None:
            _require(cdhash > prev, f"TrustCache v{version} entries not strictly sorted at index {idx}")
        prev = cdhash
        meta = {}
        if version >= 1:
            meta["hash_type"] = data[pos + 20]
            meta["flags"] = data[pos + 21]
        if version == 2:
            meta["constraint_category"] = data[pos + 22]
            meta["reserved"] = data[pos + 23]
        entries.append((cdhash, meta))
        pos += entry_size

    return {
        "version": version,
        "uuid": str(uuid.UUID(bytes=raw_uuid)),
        "num_entries": num_entries,
        "module_bytes": expected_len,
        "module_sha256": hashlib.sha256(data[:expected_len]).hexdigest(),
        "entries": entries,
    }


def parse_trust_cache_container(data):
    """Parse either a raw TrustCache module or a multi-module TrustCache.bin container."""
    _require(isinstance(data, (bytes, bytearray)) and len(data) >= 16, "TrustCache input too short")
    first_word = struct.unpack_from("<I", data, 0)[0]

    # Detect multi-module container: header = [count, off0, off1, ...] where off0 >= 4 + 4*count.
    is_container = False
    if 1 <= first_word <= 64 and len(data) >= 4 + 4 * first_word:
        offsets = list(struct.unpack_from(f"<{first_word}I", data, 4))
        min_off = 4 + 4 * first_word
        if (
            offsets[0] >= min_off
            and all(offsets[i] < offsets[i + 1] for i in range(len(offsets) - 1))
            and offsets[-1] + TRUSTCACHE_HEADER_SIZE <= len(data)
        ):
            # Confirm first module version is valid (0, 1, or 2) and header fits cleanly.
            mod0_ver = struct.unpack_from("<I", data, offsets[0])[0]
            if mod0_ver in TRUSTCACHE_ENTRY_SIZES:
                is_container = True

    modules = []
    if is_container:
        offsets = list(struct.unpack_from(f"<{first_word}I", data, 4))
        for idx, start in enumerate(offsets):
            end = offsets[idx + 1] if idx + 1 < len(offsets) else len(data)
            parsed = parse_trust_cache_module(data[start:end])
            parsed["module_index"] = idx
            parsed["container_offset"] = start
            modules.append(parsed)
    else:
        parsed = parse_trust_cache_module(data)
        parsed["module_index"] = 0
        parsed["container_offset"] = 0
        modules.append(parsed)

    return {
        "container": is_container,
        "module_count": len(modules),
        "modules": modules,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }


def verify_cdhash_in_trust_cache(tc_data, cdhash_hex):
    """Check whether a 20-byte hex cdhash exists in a parsed TrustCache module/container."""
    _require(isinstance(cdhash_hex, str) and re.fullmatch(r"[0-9a-fA-F]{40}", cdhash_hex),
             "cdhash must be a 40-hex-character (20-byte) digest")
    target = bytes.fromhex(cdhash_hex)
    parsed = parse_trust_cache_container(tc_data)

    matches = []
    for mod in parsed["modules"]:
        keys = [item[0] for item in mod["entries"]]
        idx = bisect.bisect_left(keys, target)
        if idx < len(keys) and keys[idx] == target:
            matches.append({
                "module_index": mod["module_index"],
                "module_version": mod["version"],
                "module_uuid": mod["uuid"],
                "entry_index": idx,
                **mod["entries"][idx][1],
            })

    return {
        "schema": "route-a-trustcache-lookup-v1",
        "cdhash": cdhash_hex.lower(),
        "found": bool(matches),
        "matches": matches,
        "container": parsed["container"],
        "module_count": parsed["module_count"],
        "trustcache_sha256": parsed["sha256"],
        "amfi_runtime_verified": False,
    }


def decode_esr_el1(esr):
    """Decode AArch64 ESR_EL1 Exception Class (EC) and ISS fields."""
    ec = (esr >> 26) & 0x3F
    il = (esr >> 25) & 0x1
    iss = esr & 0x01FFFFFF
    return {
        "raw": hex(esr),
        "ec": hex(ec),
        "ec_name": ESR_EC_NAMES.get(ec, f"EC_{ec:#x}"),
        "il": il,
        "iss": hex(iss),
    }


def decode_arm_saved_state64(raw_bytes):
    """Decode XNU `struct arm_saved_state` verified against osfmk/mach/arm/thread_status.h."""
    entry.require(len(raw_bytes) >= ARM_SAVED_STATE64_BYTES,
                  f"arm_saved_state buffer too short: {len(raw_bytes)} < {ARM_SAVED_STATE64_BYTES}")
    flavor, count = struct.unpack_from("<2I", raw_bytes, 0)
    entry.require(flavor == ARM_SAVED_STATE64_FLAVOR,
                  f"expected ARM_SAVED_STATE64 flavor {ARM_SAVED_STATE64_FLAVOR}, got {flavor}")
    entry.require(count >= ARM_SAVED_STATE64_MIN_COUNT,
                  f"unexpected ARM_SAVED_STATE64 count {count} < {ARM_SAVED_STATE64_MIN_COUNT}")
    x_regs = struct.unpack_from("<29Q", raw_bytes, 0x008)
    fp, lr, sp, pc = struct.unpack_from("<4Q", raw_bytes, 0x0F0)
    cpsr, _reserved, far, esr = struct.unpack_from("<2I2Q", raw_bytes, 0x110)
    el_mode = cpsr & 0x1F
    return {
        "flavor": flavor,
        "count": count,
        "x0": hex(x_regs[0]),
        "x1": hex(x_regs[1]),
        "x2": hex(x_regs[2]),
        "x3": hex(x_regs[3]),
        "x16": x_regs[16],
        "x16_hex": hex(x_regs[16]),
        "fp": hex(fp),
        "lr": hex(lr),
        "sp": hex(sp),
        "pc": hex(pc),
        "cpsr": hex(cpsr),
        "is_el0t": el_mode == 0,
        "far": hex(far),
        "esr": decode_esr_el1(esr),
    }


def register(remote, name):
    """Read a single validated AArch64 register using the GDB remote p<N> packet."""
    entry.require(name in REGISTERS, "unsupported userspace handoff register: " + name)
    number, size = REGISTERS[name]
    reply = remote.request(f"p{number:x}")
    entry.require(len(reply) == size * 2 and re.fullmatch(r"[0-9a-fA-F]+", reply),
                  "invalid selected userspace handoff register reply: " + name)
    return int.from_bytes(bytes.fromhex(reply), "little")


def capture_frame(remote):
    """Capture SP and callee-saved x19-x29 to bind a return stop to its exact entry frame."""
    return {name: register(remote, name) for name in ("sp", *CALLEE_SAVED)}


def _unique_owner(members, address, size, *, code):
    entry.require(address > 0 and 0 < size and address + size <= (1 << 64),
                  "invalid userspace handoff pointer")
    owners = [
        (name, item, section)
        for name, item in members.items()
        for section in item.sections
        if section["addr"] <= address
        and address + size <= section["addr"] + section["size"]
        and bool(section["flags"] & 0x80000400) == code
    ]
    entry.require(len(owners) == 1,
                  f"address {hex(address)} does not have a unique {'code' if code else 'memory'} section owner")
    name, item, section = owners[0]
    if code:
        item.offset(address, size)
    return name, item, section


class UserspaceHandoffContract:
    """Bind the K2 -> U2 userspace handoff symbols against the loaded kernel collection."""

    def __init__(self, data, root, native, records, *, require_dylinker=True):
        self.data = data
        self.root = root
        self.native = native
        self.require_dylinker = bool(require_dylinker)
        self.members = {name: image.member(data, root, name) for name in root.entries}
        entry.require(NATIVE in self.members, "collection lacks native kernel member")
        self.symbols = {}

        def bind_code_symbol(name, *, required):
            found = [rec for rec in records if rec["name"] == name and (rec["n_type"] & 0x0E) == 0x0E]
            if not found and not required:
                return
            entry.require(len(found) == 1, "userspace handoff symbol absent or ambiguous: " + name)
            symbol = found[0]
            entry.require(0 < symbol["n_sect"] <= len(native.sections),
                          "userspace handoff symbol section is invalid: " + name)
            section = native.sections[symbol["n_sect"] - 1]
            address = symbol["value"]
            entry.require(section["addr"] <= address and address + 4 <= section["addr"] + section["size"],
                          "userspace handoff symbol leaves its declared section: " + name)
            entry.require(bool(section["flags"] & 0x80000400),
                          "userspace handoff symbol is not in an executable code section: " + name)
            entry.require(address % 4 == 0, "userspace handoff symbol is unaligned: " + name)
            native.offset(address, 4)
            owner_name, _item, owner_sec = self.owner(address, 4, code=True)
            entry.require(owner_name == NATIVE and owner_sec["segment"] == "__TEXT_EXEC",
                          f"userspace handoff symbol {name} lies outside {NATIVE} __TEXT_EXEC")
            self.symbols[name] = address

        for name in REQUIRED_CORE_FUNCTIONS:
            bind_code_symbol(name, required=True)
        bind_code_symbol(DYLINKER_FUNCTION, required=self.require_dylinker)
        for name in OPTIONAL_FUNCTIONS:
            bind_code_symbol(name, required=False)
        entry.require(len(set(self.symbols.values())) == len(self.symbols),
                      "userspace handoff symbols alias")

    def owner(self, address, size, *, code):
        return _unique_owner(self.members, address, size, code=code)

    def instruction(self, address):
        entry.require(address % 4 == 0, "unaligned code address: " + hex(address))
        owner_name, item, _sec = self.owner(address, 4, code=True)
        entry.require(owner_name == NATIVE, "return address leaves com.apple.kernel: " + hex(address))
        offset = item.offset(address, 4)
        return int.from_bytes(self.data[offset:offset + 4], "little")

    def receipt(self):
        return {
            "xnu_pinned_commit": XNU_PINNED_COMMIT,
            "require_dylinker": self.require_dylinker,
            "symbols": {name: hex(addr) for name, addr in sorted(self.symbols.items())},
        }


class UserspaceHandoffObserver:
    """Read-only GDB observer for `_vfs_mountroot` -> `load_init_program` -> EL0."""

    def __init__(self, contract, window, record, read=entry.bounded_memory_read, *, breakpoint_kind="Z0", reserved=()):
        entry.require(breakpoint_kind in ("Z0", "Z1"), "unsupported breakpoint kind: " + str(breakpoint_kind))
        self.contract = contract
        self.window = window
        self.record = record
        self.read = read
        self.breakpoint_kind = breakpoint_kind
        self.installed = set()
        self.watches = {}
        self.reserved = frozenset(reserved)
        self.paused = False

        # Install entry breakpoints for all bound symbols.
        for name, addr in contract.symbols.items():
            entry.require(addr not in self.watches, "duplicate userspace handoff breakpoint: " + name)
            self.watches[addr] = {"name": name}

        self.record.update(
            schema="route-a-macos-userspace-handoff-v1",
            status="waiting_for_vfs_mountroot",
            contract=contract.receipt(),
            vfs_mountroot_entry_observed=False,
            vfs_mountroot_succeeded=False,
            load_init_program_entry_observed=False,
            exec_mach_imgact_entry_observed=False,
            exec_mach_imgact_succeeded=False,
            load_machfile_entry_observed=False,
            load_machfile_succeeded=False,
            load_dylinker_entry_observed=False,
            dynamic_dylinker_loaded=False,
            vm_shared_region_enter_observed=False,
            vm_shared_region_succeeded=False,
            thread_bootstrap_return_observed=False,
            first_el0_syscall_observed=False,
            first_el0_exception_observed=False,
            static_init_handoff_observed=False,
            dynamic_dylinker_handoff_observed=False,
            panic_observed=False,
            os_boot_verified=False,
            apple_userspace_verified=False,
            physical_device_boot_verified=False,
            breakpoints_removed=False,
            events=[],
        )

    def install(self, remote):
        for address in sorted(self.watches):
            self._add(remote, address)

    def _add(self, remote, address):
        entry.require(remote.request(f"{self.breakpoint_kind},{address:x},4") == "OK",
                      "failed to install userspace handoff breakpoint at " + hex(address))
        self.installed.add(address)

    def _remove(self, remote, address):
        rm_kind = self.breakpoint_kind.lower()
        entry.require(remote.request(f"{rm_kind},{address:x},4") == "OK",
                      "failed to remove userspace handoff breakpoint at " + hex(address))
        self.installed.discard(address)

    def _memory(self, remote, address, size, event):
        entry.require(0 < size <= 512 and address > 0 and address + size <= (1 << 64),
                      "userspace handoff memory read exceeds fixed diagnostic bound")
        if self.window is not None:
            start, end = self.window
            selected_window = self.window if (start <= address and address + size <= end) else (address, address + size)
        else:
            selected_window = (address, address + size)
        result = self.read(remote, address, size, selected_window)
        if isinstance(result, dict):
            entry.require(result.get("status") == "complete" and isinstance(result.get("data_hex"), str),
                          "userspace handoff bounded memory read failed: " + str(result.get("status")))
            raw = bytes.fromhex(result["data_hex"])
            entry.require(len(raw) == size,
                          f"userspace handoff bounded memory read length mismatch: {len(raw)} != {size}")
        else:
            raw = bytes(result)
        event.setdefault("memory_reads", []).append(
            {"address": hex(address), "size": size, "bytes": raw.hex()}
        )
        return raw

    def _verify_frame(self, remote, expected_frame, event, label):
        current = capture_frame(remote)
        event["return_frame"] = {k: hex(v) for k, v in current.items()}
        entry.require(current == expected_frame,
                      f"{label} return stop did not match captured caller SP/callee-saved frame")

    def _arm_return(self, remote, event, name, extra=None):
        returning = register(remote, "x30")
        frame = capture_frame(remote)
        event.update(return_address=hex(returning), frame={k: hex(v) for k, v in frame.items()})
        self.contract.instruction(returning)
        ret_name = f"{name}.return"
        entry.require(returning not in self.watches and returning not in self.reserved,
                      "userspace handoff return watch conflicts: " + hex(returning))
        payload = {"name": ret_name, "frame": frame}
        if extra:
            payload.update(extra)
        self._add(remote, returning)
        self.watches[returning] = payload
        return returning

    def _signed_i32(self, value):
        value &= 0xFFFFFFFF
        return value - 0x100000000 if value >= 0x80000000 else value

    def consume(self, remote, pc):
        # The dispatcher has already received a stopped-CPU reply, including
        # when this observer does not own the stop.
        self.paused = True
        target = self.watches.get(pc)
        if target is None:
            return False
        name = target["name"]
        event = {"event": name, "pc": hex(pc), "cpsr": hex(register(remote, "cpsr"))}
        self.record["events"].append(event)
        rearm_after_step = False

        try:
            entry.require(len(self.record["events"]) <= 256,
                          "too many userspace handoff observations")
            if name == "_vfs_mountroot":
                self._arm_return(remote, event, name)
                self.record.update(
                    vfs_mountroot_entry_observed=True,
                    status="vfs_mountroot_entered",
                )

            elif name == "_vfs_mountroot.return":
                self._verify_frame(remote, target["frame"], event, "_vfs_mountroot")
                ret = self._signed_i32(register(remote, "x0"))
                event.update(return_code=ret, errno_name=BSD_ERRNO_NAMES.get(ret, f"ERRNO_{ret}"))
                entry.require(ret == 0,
                              f"_vfs_mountroot failed with errno {ret} ({event['errno_name']})")
                self.record.update(
                    vfs_mountroot_succeeded=True,
                    status="vfs_mountroot_succeeded",
                )

            elif name == "_load_init_program":
                entry.require(self.record["vfs_mountroot_succeeded"],
                              "_load_init_program entered before _vfs_mountroot returned 0")
                event["proc_ptr"] = hex(register(remote, "x0"))
                self._arm_return(remote, event, name)
                self.record.update(
                    load_init_program_entry_observed=True,
                    status="load_init_program_entered",
                )

            elif name == "_load_init_program.return":
                self._verify_frame(remote, target["frame"], event, "_load_init_program")
                event["return_x0"] = hex(register(remote, "x0"))
                self.record["status"] = "load_init_program_returned"

            elif name == "_exec_mach_imgact":
                entry.require(self.record["load_init_program_entry_observed"],
                              "_exec_mach_imgact entered before _load_init_program")
                event["imgp_ptr"] = hex(register(remote, "x0"))
                self._arm_return(remote, event, name)
                self.record.update(
                    exec_mach_imgact_entry_observed=True,
                    status="exec_mach_imgact_entered",
                )

            elif name == "_exec_mach_imgact.return":
                self._verify_frame(remote, target["frame"], event, "_exec_mach_imgact")
                ret = self._signed_i32(register(remote, "x0"))
                event.update(return_code=ret, errno_name=BSD_ERRNO_NAMES.get(ret, f"ERRNO_{ret}"))
                entry.require(ret == 0,
                              f"_exec_mach_imgact failed with errno {ret} ({event['errno_name']})")
                if self.contract.require_dylinker:
                    entry.require(self.record["dynamic_dylinker_loaded"],
                                  "_exec_mach_imgact succeeded without loading /usr/lib/dyld (require_dylinker=True)")
                self.record.update(
                    exec_mach_imgact_succeeded=True,
                    static_init_handoff_observed=not self.record["dynamic_dylinker_loaded"],
                    dynamic_dylinker_handoff_observed=self.record["dynamic_dylinker_loaded"],
                    status="exec_mach_imgact_succeeded",
                )

            elif name == "_load_machfile":
                entry.require(self.record["exec_mach_imgact_entry_observed"],
                              "_load_machfile entered before _exec_mach_imgact")
                self._arm_return(remote, event, name)
                self.record.update(
                    load_machfile_entry_observed=True,
                    status="load_machfile_entered",
                )

            elif name == "_load_machfile.return":
                self._verify_frame(remote, target["frame"], event, "_load_machfile")
                ret = self._signed_i32(register(remote, "x0"))
                event.update(return_code=ret, load_return_name=LOAD_RETURN_NAMES.get(ret, f"LOAD_{ret}"))
                entry.require(ret == 0,
                              f"_load_machfile failed with {event['load_return_name']} ({ret})")
                self.record.update(
                    load_machfile_succeeded=True,
                    status="load_machfile_succeeded",
                )

            elif name == "_load_dylinker":
                entry.require(self.record["load_machfile_entry_observed"],
                              "_load_dylinker entered before _load_machfile")
                self._arm_return(remote, event, name)
                self.record.update(
                    load_dylinker_entry_observed=True,
                    status="load_dylinker_entered",
                )

            elif name == "_load_dylinker.return":
                self._verify_frame(remote, target["frame"], event, "_load_dylinker")
                ret = self._signed_i32(register(remote, "x0"))
                event.update(return_code=ret, load_return_name=LOAD_RETURN_NAMES.get(ret, f"LOAD_{ret}"))
                entry.require(ret == 0,
                              f"_load_dylinker failed with {event['load_return_name']} ({ret})")
                self.record.update(
                    dynamic_dylinker_loaded=True,
                    status="load_dylinker_succeeded",
                )

            elif name == "_vm_shared_region_enter":
                self._arm_return(remote, event, name)
                self.record.update(
                    vm_shared_region_enter_observed=True,
                    status="vm_shared_region_entered",
                )

            elif name == "_vm_shared_region_enter.return":
                self._verify_frame(remote, target["frame"], event, "_vm_shared_region_enter")
                ret = self._signed_i32(register(remote, "x0"))
                event["return_code"] = ret
                entry.require(ret == 0, f"_vm_shared_region_enter failed with kern_return_t {ret}")
                self.record.update(
                    vm_shared_region_succeeded=True,
                    status="vm_shared_region_succeeded",
                )

            elif name == "_thread_bootstrap_return":
                entry.require(self.record["vfs_mountroot_succeeded"] or self.record["exec_mach_imgact_succeeded"],
                              "_thread_bootstrap_return reached before root mount or PID 1 image activation")
                self.record.update(
                    thread_bootstrap_return_observed=True,
                    status="thread_bootstrap_return_observed",
                )

            elif name == "_unix_syscall":
                entry.require(self.record["exec_mach_imgact_succeeded"],
                              "_unix_syscall observed before PID 1 image activation succeeded")
                regs_ptr = register(remote, "x0")
                event["saved_state_ptr"] = hex(regs_ptr)
                raw_state = self._memory(remote, regs_ptr, ARM_SAVED_STATE64_BYTES, event)
                decoded = decode_arm_saved_state64(raw_state)
                event["saved_state64"] = decoded
                entry.require(decoded["is_el0t"],
                              f"_unix_syscall saved_state64 CPSR {decoded['cpsr']} is not EL0t")
                self.record.update(
                    first_el0_syscall_observed=True,
                    first_el0_syscall={
                        "x16": decoded["x16"],
                        "pc": decoded["pc"],
                        "sp": decoded["sp"],
                        "x0": decoded["x0"],
                        "x1": decoded["x1"],
                    },
                    status="first_el0_syscall_observed",
                )

            elif name == "_sleh_synchronous":
                ctx_ptr = register(remote, "x0")
                esr = register(remote, "x1")
                far = register(remote, "x2")
                decoded_esr = decode_esr_el1(esr)
                event.update(context_ptr=hex(ctx_ptr), esr=decoded_esr, far=hex(far))
                raw_state = self._memory(remote, ctx_ptr, ARM_SAVED_STATE64_BYTES, event)
                decoded = decode_arm_saved_state64(raw_state)
                event["saved_state64"] = decoded
                if decoded["is_el0t"]:
                    self.record.update(
                        first_el0_exception_observed=True,
                        first_el0_exception={
                            "ec": decoded_esr["ec"],
                            "ec_name": decoded_esr["ec_name"],
                            "iss": decoded_esr["iss"],
                            "pc": decoded["pc"],
                            "far": hex(far),
                        },
                        status="first_el0_exception_observed",
                    )
                else:
                    # Early kernel EL1 synchronous exceptions (e.g. copyio/probe faults) must not
                    # disarm observation before EL0 entry; re-arm after single-step.
                    self.record["el1_synchronous_skipped"] = self.record.get("el1_synchronous_skipped", 0) + 1
                    rearm_after_step = True

            elif name == "_panic":
                fmt_ptr = register(remote, "x0")
                event["panic_format_ptr"] = hex(fmt_ptr)
                snippet = b""
                if fmt_ptr:
                    try:
                        snippet = self._memory(remote, fmt_ptr, 128, event)
                    except (entry.EntryError, OSError, ValueError):
                        snippet = b""
                panic_text = snippet.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                event["panic_format_preview"] = panic_text
                self.record.update(
                    panic_observed=True,
                    panic_preview=panic_text,
                    status="kernel_panic_observed",
                )
                raise entry.EntryError(f"kernel panic reached during userspace handoff: {panic_text!r}")

            else:
                raise entry.EntryError("unknown userspace handoff event: " + name)

            event["verified"] = True
            self._remove(remote, pc)
            if not rearm_after_step:
                del self.watches[pc]
            self.paused = False
            stopped = remote.request("s")
            self.paused = stopped.startswith(("T05", "S05"))
            entry.require(self.paused, "userspace handoff instruction step failed")
            if rearm_after_step:
                self._add(remote, pc)
            return True
        except (entry.EntryError, OSError, ValueError) as exc:
            event["error"] = f"{type(exc).__name__}: {exc}"
            if self.record.get("status") != "kernel_panic_observed":
                self.record["status"] = "observation_failed"
            self.record["error"] = event["error"]
            raise

    def cleanup(self, remote):
        errors = []
        if self.paused and time.monotonic() < remote.deadline:
            for address in sorted(self.installed):
                try:
                    self._remove(remote, address)
                except (entry.EntryError, OSError, ValueError) as exc:
                    errors.append(f"{type(exc).__name__}: {exc}")
        self.record["breakpoints_removed"] = not self.installed
        if errors:
            self.record["cleanup_errors"] = errors
            raise entry.EntryError("userspace handoff breakpoint cleanup was incomplete")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_macho = sub.add_parser("audit-macho", help="Audit an offline Mach-O launchd or dyld binary")
    p_macho.add_argument("--binary", type=Path, required=True)
    p_macho.add_argument("--role", choices=("launchd", "dyld", "any"), default="launchd")
    p_macho.add_argument("--allow-arm64e", action="store_true",
                         help="Permit unconverted arm64e subtype for diagnostic inspection only")
    p_macho.add_argument("--trustcache", type=Path,
                         help="Optional TrustCache module or TrustCache.bin to check cdhash membership")
    p_macho.add_argument("--output", type=Path, help="Optional JSON report path")

    p_tc = sub.add_parser("check-trustcache", help="Verify a 20-byte hex cdhash inside a TrustCache")
    p_tc.add_argument("--trustcache", type=Path, required=True)
    p_tc.add_argument("--cdhash", required=True)
    p_tc.add_argument("--output", type=Path)

    args = parser.parse_args(argv)

    if args.command == "audit-macho":
        report = audit_macho_binary(
            args.binary.read_bytes(),
            expected_role=args.role,
            require_ordinary=not args.allow_arm64e,
        )
        report["binary_path"] = str(args.binary.resolve())
        if args.trustcache is not None:
            sig = report.get("code_signature")
            _require(sig is not None, "cannot check trustcache: binary lacks LC_CODE_SIGNATURE")
            report["trustcache_check"] = verify_cdhash_in_trust_cache(
                args.trustcache.read_bytes(),
                sig["chosen"]["cdhash"],
            )
        rendered = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered)
        print(rendered, end="")
        return 0

    if args.command == "check-trustcache":
        report = verify_cdhash_in_trust_cache(args.trustcache.read_bytes(), args.cdhash)
        rendered = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered)
        print(rendered, end="")
        return 0 if report["found"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
