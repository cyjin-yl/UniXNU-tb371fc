#!/usr/bin/env python3
"""Re-sign thin arm64 Mach-O CS_CodeDirectory blobs for 4 KiB (pageSize=12) XNU kernels.

Apple Silicon macOS 27.3 (26C5035r) Mach-O binaries carry SHA-256 CodeDirectories hashed
at 16 KiB granularity (pageSize=14). On 4 KiB-page arm64 targets such as Lenovo TB371FC
(SM8250 / Cortex-A77), XNU rejects those blobs inside cs_validate_csblob() with:
    disallowing unsupported code signature page shift: 14 (EBADEXEC = 85)

This module re-hashes an existing thin 64-bit little-endian Mach-O's code region at a
requested power-of-two page shift (default 12 = 4096 B), preserves all non-CodeDirectory
SuperBlob slots (Requirements, Entitlements XML/DER, Launch Constraints, etc.) verbatim,
updates __LINKEDIT and LC_CODE_SIGNATURE sizes before computing page digests, and builds
sorted v1 TrustCache image bundles containing the resulting 20-byte SHA-256 CDHashes.
Inputs with alternate CodeDirectory slots are rejected: this tool rebuilds only the
primary CodeDirectory, so preserving alternates would leave their page hashes stale.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import uuid

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSSLOT_CODEDIRECTORY = 0
# XNU ac9718fb1af618d5ce8678d0dc6e8a58f252216f, osfmk/kern/cs_blobs.h.
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CSSLOT_ALTERNATE_CODEDIRECTORY_MAX = 5
CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT = (
    CSSLOT_ALTERNATE_CODEDIRECTORIES + CSSLOT_ALTERNATE_CODEDIRECTORY_MAX
)
CS_HASH_TYPE_SHA256 = 2
CS_HASH_SIZE_SHA256 = 32
CS_VERSION_MIN = 0x20400
CS_CD_HEADER_V20400_SIZE = 88

TRUSTCACHE_ENTRY_SIZE = 22
TRUSTCACHE_HEADER_SIZE = 24
TRUSTCACHE_FLAG_HASH_TYPE_SHA256 = 2


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or (alignment & (alignment - 1)) != 0:
        raise ValueError(f"alignment must be a positive power of two, got {alignment}")
    return (value + alignment - 1) & ~(alignment - 1)


def _read_c_string(buf: bytes, offset: int) -> bytes:
    if offset < 0 or offset >= len(buf):
        raise ValueError(f"C-string offset {offset} out of range (len={len(buf)})")
    end = buf.find(b"\x00", offset)
    if end < 0:
        raise ValueError(f"unterminated C-string at offset {offset}")
    return buf[offset : end + 1]


def resign_macho_bytes(
    macho_bytes: bytes,
    *,
    page_shift: int = 12,
    linkedit_vm_align: int = 0x4000,
    strip_cms_slot: bool = False,
) -> tuple[bytes, dict[str, object]]:
    """Re-sign a thin 64-bit Mach-O's CS_CodeDirectory for ``page_shift``.

    Returns ``(new_bytes, metadata)`` where ``metadata["cdhash"]`` is the lowercase
    40-hex-character (20-byte truncated SHA-256) CodeDirectory hash suitable for v1
    TrustCache insertion and AMFI validation.
    """
    if page_shift not in (12, 14):
        raise ValueError(f"unsupported code signature page shift: {page_shift}")
    if len(macho_bytes) < 32:
        raise ValueError("input truncated before Mach-O 64-bit header")

    magic, _cputype, _cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = (
        struct.unpack_from("<8I", macho_bytes, 0)
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"expected thin MH_MAGIC_64 (0xfeedfacf), got {magic:#x}")
    if 32 + sizeofcmds > len(macho_bytes):
        raise ValueError("load commands extend beyond end of file")

    off = 32
    linkedit_cmd_off: int | None = None
    cs_cmd_off: int | None = None
    le_fileoff = 0
    le_filesize = 0
    cs_off = 0
    cs_sz = 0
    for _ in range(ncmds):
        if off + 8 > 32 + sizeofcmds:
            raise ValueError("truncated Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<2I", macho_bytes, off)
        if cmdsize < 8 or off + cmdsize > 32 + sizeofcmds:
            raise ValueError(f"invalid load command size {cmdsize} at offset {off:#x}")
        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise ValueError("truncated LC_SEGMENT_64 command")
            segname = macho_bytes[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            if segname == "__LINKEDIT":
                linkedit_cmd_off = off
                _vmaddr, _vmsize, le_fileoff, le_filesize = struct.unpack_from("<4Q", macho_bytes, off + 24)
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise ValueError("truncated LC_CODE_SIGNATURE command")
            cs_cmd_off = off
            cs_off, cs_sz = struct.unpack_from("<2I", macho_bytes, off + 8)
        off += cmdsize

    if linkedit_cmd_off is None:
        raise ValueError("missing __LINKEDIT segment")
    if cs_cmd_off is None:
        raise ValueError("missing LC_CODE_SIGNATURE command")
    if cs_off < le_fileoff or cs_off + cs_sz > len(macho_bytes):
        raise ValueError(f"LC_CODE_SIGNATURE [{cs_off:#x}, {cs_off + cs_sz:#x}) out of bounds")
    if cs_off + cs_sz != le_fileoff + le_filesize:
        raise ValueError("LC_CODE_SIGNATURE must sit at the end of __LINKEDIT")

    if cs_sz < 12:
        raise ValueError("truncated SuperBlob header")
    sb_magic, sb_len, sb_count = struct.unpack_from(">3I", macho_bytes, cs_off)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValueError(f"expected CSMAGIC_EMBEDDED_SIGNATURE, got {sb_magic:#x}")
    if sb_len > cs_sz or 12 + sb_count * 8 > sb_len:
        raise ValueError("SuperBlob index exceeds signature bounds")

    preserved_slots: list[tuple[int, bytes]] = []
    orig_cd: bytes | None = None
    for idx in range(sb_count):
        slot_id, blob_off = struct.unpack_from(">2I", macho_bytes, cs_off + 12 + idx * 8)
        if blob_off + 8 > sb_len:
            raise ValueError(f"SuperBlob slot {slot_id:#x} header out of bounds")
        _blob_magic, blob_len = struct.unpack_from(">2I", macho_bytes, cs_off + blob_off)
        if blob_len < 8 or blob_off + blob_len > sb_len:
            raise ValueError(f"SuperBlob slot {slot_id:#x} body out of bounds")
        blob = macho_bytes[cs_off + blob_off : cs_off + blob_off + blob_len]
        if slot_id == CSSLOT_CODEDIRECTORY:
            orig_cd = blob
        elif (
            CSSLOT_ALTERNATE_CODEDIRECTORIES
            <= slot_id
            < CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT
        ):
            raise ValueError(
                f"alternate CodeDirectory slot {slot_id:#x} is not supported for re-signing"
            )
        elif strip_cms_slot and slot_id == 0x10000:
            continue
        else:
            preserved_slots.append((slot_id, blob))

    if orig_cd is None:
        raise ValueError("SuperBlob missing primary CodeDirectory (slot 0)")
    if len(orig_cd) < CS_CD_HEADER_V20400_SIZE:
        raise ValueError(f"CodeDirectory too short ({len(orig_cd)} B)")

    (
        cd_magic,
        cd_len,
        cd_version,
        cd_flags,
        cd_hash_off,
        cd_ident_off,
        cd_nspec,
        cd_ncode,
        cd_code_limit,
        cd_hash_size,
        cd_hash_type,
        cd_platform,
        orig_page_shift,
        _cd_spare2,
    ) = struct.unpack_from(">9IBBBBI", orig_cd, 0)

    if cd_magic != CSMAGIC_CODEDIRECTORY:
        raise ValueError(f"expected CSMAGIC_CODEDIRECTORY, got {cd_magic:#x}")
    if cd_len != len(orig_cd):
        raise ValueError(f"CodeDirectory length mismatch ({cd_len} != {len(orig_cd)})")
    if cd_version < CS_VERSION_MIN:
        raise ValueError(f"unsupported CodeDirectory version {cd_version:#x} (< 0x20400)")
    if cd_hash_size != CS_HASH_SIZE_SHA256 or cd_hash_type != CS_HASH_TYPE_SHA256:
        raise ValueError(f"only SHA-256 CodeDirectories supported (type={cd_hash_type}, size={cd_hash_size})")
    if cd_code_limit != cs_off:
        raise ValueError(f"codeLimit {cd_code_limit:#x} != LC_CODE_SIGNATURE dataoff {cs_off:#x}")

    _scatter_off, team_off, _spare3, code_limit64, exec_base, exec_limit, exec_flags = (
        struct.unpack_from(">IIIQQQQ", orig_cd, 44)
    )
    if code_limit64 != 0:
        raise ValueError(f"codeLimit64 ({code_limit64:#x}) not supported for 32-bit cs_off")

    extra_hdr = orig_cd[CS_CD_HEADER_V20400_SIZE:cd_ident_off]
    if cd_ident_off < CS_CD_HEADER_V20400_SIZE:
        raise ValueError(f"identOffset {cd_ident_off} overlaps v0x20400 header")
    ident_bytes = _read_c_string(orig_cd, cd_ident_off)
    team_bytes = _read_c_string(orig_cd, team_off) if team_off else b""

    spec_bytes_len = cd_nspec * CS_HASH_SIZE_SHA256
    if cd_hash_off < spec_bytes_len or cd_hash_off + cd_ncode * CS_HASH_SIZE_SHA256 > len(orig_cd):
        raise ValueError("CodeDirectory special/code hash table out of bounds")
    spec_hashes = orig_cd[cd_hash_off - spec_bytes_len : cd_hash_off]

    page_bytes = 1 << page_shift
    new_ncode = (cs_off + page_bytes - 1) // page_bytes
    hdr_size = CS_CD_HEADER_V20400_SIZE + len(extra_hdr)
    new_ident_off = hdr_size
    new_team_off = (new_ident_off + len(ident_bytes)) if team_bytes else 0
    new_hash_off = new_ident_off + len(ident_bytes) + len(team_bytes) + spec_bytes_len
    new_cd_len = new_hash_off + new_ncode * CS_HASH_SIZE_SHA256

    blob_lengths = [new_cd_len, *(len(blob) for _, blob in preserved_slots)]
    sb_hdr_len = 12 + 8 * len(blob_lengths)
    new_sb_len = sb_hdr_len + sum(blob_lengths)
    new_cs_sz = align_up(new_sb_len, 16)

    # Update Mach-O __LINKEDIT and LC_CODE_SIGNATURE BEFORE hashing page 0.
    code_region = bytearray(macho_bytes[:cs_off])
    new_le_filesize = (cs_off - le_fileoff) + new_cs_sz
    new_le_vmsize = align_up(new_le_filesize, linkedit_vm_align)
    struct.pack_into("<2Q", code_region, linkedit_cmd_off + 32, new_le_vmsize, le_fileoff)
    struct.pack_into("<Q", code_region, linkedit_cmd_off + 48, new_le_filesize)
    struct.pack_into("<2I", code_region, cs_cmd_off + 8, cs_off, new_cs_sz)

    code_hashes = bytearray()
    for page_idx in range(new_ncode):
        start = page_idx * page_bytes
        end = min(start + page_bytes, cs_off)
        code_hashes.extend(hashlib.sha256(code_region[start:end]).digest())

    new_cd = bytearray()
    new_cd.extend(
        struct.pack(
            ">9IBBBBI",
            CSMAGIC_CODEDIRECTORY,
            new_cd_len,
            cd_version,
            cd_flags,
            new_hash_off,
            new_ident_off,
            cd_nspec,
            new_ncode,
            cs_off,
            CS_HASH_SIZE_SHA256,
            CS_HASH_TYPE_SHA256,
            cd_platform,
            page_shift,
            0,
        )
    )
    new_cd.extend(
        struct.pack(
            ">IIIQQQQ",
            0,
            new_team_off,
            0,
            0,
            exec_base,
            exec_limit,
            exec_flags,
        )
    )
    new_cd.extend(extra_hdr)
    new_cd.extend(ident_bytes)
    new_cd.extend(team_bytes)
    new_cd.extend(spec_hashes)
    new_cd.extend(code_hashes)
    assert len(new_cd) == new_cd_len

    all_slots = [(CSSLOT_CODEDIRECTORY, bytes(new_cd)), *preserved_slots]
    superblob = bytearray(struct.pack(">3I", CSMAGIC_EMBEDDED_SIGNATURE, new_sb_len, len(all_slots)))
    cur_off = sb_hdr_len
    for slot_id, blob in all_slots:
        superblob.extend(struct.pack(">2I", slot_id, cur_off))
        cur_off += len(blob)
    for _, blob in all_slots:
        superblob.extend(blob)
    superblob.extend(b"\x00" * (new_cs_sz - new_sb_len))

    out_bytes = bytes(code_region) + bytes(superblob)
    cdhash = hashlib.sha256(new_cd).digest()[:20].hex()
    meta: dict[str, object] = {
        "identifier": ident_bytes[:-1].decode("utf-8", "replace"),
        "orig_page_shift": orig_page_shift,
        "new_page_shift": page_shift,
        "orig_code_slots": cd_ncode,
        "new_code_slots": new_ncode,
        "special_slots": cd_nspec,
        "preserved_slot_ids": [slot_id for slot_id, _ in preserved_slots],
        "orig_bytes": len(macho_bytes),
        "new_bytes": len(out_bytes),
        "cdhash": cdhash,
    }
    return out_bytes, meta


def build_trustcache_v1(
    cdhashes_hex: list[str],
    *,
    cache_uuid: uuid.UUID | None = None,
    hash_type: int = TRUSTCACHE_FLAG_HASH_TYPE_SHA256,
    flags: int = 0,
) -> bytes:
    """Build a standalone sorted TrustCache v1 payload from 20-byte hex CDHashes."""
    unique: set[bytes] = set()
    for item in cdhashes_hex:
        raw = bytes.fromhex(item)
        if len(raw) != 20:
            raise ValueError(f"CDHash must be 20 bytes (40 hex chars), got {len(raw)} bytes")
        unique.add(raw)
    ordered = sorted(unique)
    uid = cache_uuid if cache_uuid is not None else uuid.uuid4()
    out = bytearray(struct.pack("<I16sI", 1, uid.bytes, len(ordered)))
    tail = bytes((hash_type & 0xFF, flags & 0xFF))
    for digest in ordered:
        out.extend(digest)
        out.extend(tail)
    return bytes(out)


def bundle_trustcaches(caches: list[bytes]) -> bytes:
    """Wrap one or more raw TrustCache v1 payloads in XNU's ADT TrustCache directory header."""
    if not caches:
        raise ValueError("at least one TrustCache payload is required")
    header_len = align_up(4 + 4 * len(caches), 16)
    offsets: list[int] = []
    body = bytearray()
    cur = header_len
    for cache in caches:
        offsets.append(cur)
        body.extend(cache)
        padded = align_up(len(cache), 16)
        body.extend(b"\x00" * (padded - len(cache)))
        cur += padded
    header = bytearray(struct.pack("<I", len(caches)))
    for offset in offsets:
        header.extend(struct.pack("<I", offset))
    header.extend(b"\x00" * (header_len - len(header)))
    return bytes(header) + bytes(body)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path, help="Input thin arm64 Mach-O file")
    parser.add_argument("--output", required=True, type=Path, help="Output re-signed Mach-O file")
    parser.add_argument("--page-shift", type=int, default=12, choices=(12, 14), help="Target CS page shift (default: 12 = 4 KiB)")
    parser.add_argument("--strip-cms", action="store_true", help="Drop CMS blob (slot 0x10000)")
    parser.add_argument("--report", type=Path, help="Optional JSON metadata output path")
    args = parser.parse_args(argv)

    out_bytes, meta = resign_macho_bytes(
        args.input.read_bytes(),
        page_shift=args.page_shift,
        strip_cms_slot=args.strip_cms,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(out_bytes)
    args.output.chmod(0o755)
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(meta, indent=2) + "\n")
    else:
        print(json.dumps(meta))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
