#!/usr/bin/env python3
"""Unit tests for scripts/route_a_macos_resign_4k.py."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import uuid

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import route_a_macos_resign_4k as r4k


def _build_synthetic_16k_macho(
    *,
    code_size: int = 0x5200,
    ident: bytes = b"com.apple.test.probe\x00",
    team: bytes = b"APPLETEST1\x00",
    include_cms: bool = True,
    alternate_slot: int | None = None,
) -> bytes:
    """Create a minimal valid thin 64-bit Mach-O carrying a 16 KiB CodeDirectory."""
    le_fileoff = 0x4000
    cs_off = code_size
    assert cs_off > le_fileoff

    ent_xml = struct.pack(">2I", 0xFADE7171, 16) + b"<plist/>"
    lc_blob = struct.pack(">2I", 0xFADE8181, 12) + b"DER!"
    extra_slots: list[tuple[int, bytes]] = [(5, ent_xml), (9, lc_blob)]
    if include_cms:
        extra_slots.append((0x10000, struct.pack(">2I", 0xFADE0B01, 12) + b"CMS!"))

    nspec = 9
    spec_hashes = bytearray(nspec * 32)
    spec_hashes[(nspec - 5) * 32 : (nspec - 4) * 32] = hashlib.sha256(ent_xml).digest()
    spec_hashes[(nspec - 9) * 32 : (nspec - 8) * 32] = hashlib.sha256(lc_blob).digest()

    page_shift = 14
    page_bytes = 1 << page_shift
    ncode = (cs_off + page_bytes - 1) // page_bytes
    ident_off = 88
    team_off = ident_off + len(ident) if team else 0
    hash_off = ident_off + len(ident) + len(team) + len(spec_hashes)
    cd_len = hash_off + ncode * 32

    # A SHA-384 alternate has a different rank from the SHA-256 primary in XNU.
    alt_hash_off = ident_off + len(ident) + len(team) + nspec * 48
    alt_cd_len = alt_hash_off + ncode * 48 if alternate_slot is not None else 0
    sb_hdr_len = 12 + 8 * (1 + len(extra_slots) + (alternate_slot is not None))
    sb_len = sb_hdr_len + cd_len + alt_cd_len + sum(len(b) for _, b in extra_slots)
    cs_sz = r4k.align_up(sb_len, 16)
    le_filesize = (cs_off - le_fileoff) + cs_sz
    le_vmsize = r4k.align_up(le_filesize, 0x4000)

    seg_cmd = bytearray(72)
    struct.pack_into("<2I", seg_cmd, 0, r4k.LC_SEGMENT_64, 72)
    seg_cmd[8:18] = b"__LINKEDIT"
    struct.pack_into("<4Q", seg_cmd, 24, 0x100004000, le_vmsize, le_fileoff, le_filesize)

    cs_cmd = struct.pack("<4I", r4k.LC_CODE_SIGNATURE, 16, cs_off, cs_sz)
    cmds = bytes(seg_cmd) + cs_cmd
    hdr = struct.pack("<8I", r4k.MH_MAGIC_64, 0x0100000C, 0, 2, 2, len(cmds), 0, 0)

    code_region = bytearray(cs_off)
    code_region[: len(hdr)] = hdr
    code_region[len(hdr) : len(hdr) + len(cmds)] = cmds
    for pos in range(0x1000, cs_off):
        code_region[pos] = (pos * 13 + 7) & 0xFF

    code_hashes = bytearray()
    for idx in range(ncode):
        start = idx * page_bytes
        end = min(start + page_bytes, cs_off)
        code_hashes.extend(hashlib.sha256(code_region[start:end]).digest())

    cd = bytearray()
    cd.extend(
        struct.pack(
            ">9IBBBBI",
            r4k.CSMAGIC_CODEDIRECTORY,
            cd_len,
            0x20400,
            0x2,
            hash_off,
            ident_off,
            nspec,
            ncode,
            cs_off,
            32,
            2,
            1,
            page_shift,
            0,
        )
    )
    cd.extend(struct.pack(">IIIQQQQ", 0, team_off, 0, 0, 0, 0x4000, 0x1))
    cd.extend(ident)
    cd.extend(team)
    cd.extend(spec_hashes)
    cd.extend(code_hashes)

    all_slots = [(0, bytes(cd))]
    if alternate_slot is not None:
        alt_cd = bytearray(struct.pack(
            ">9IBBBBI", r4k.CSMAGIC_CODEDIRECTORY, alt_cd_len, 0x20400, 0x2,
            alt_hash_off, ident_off, nspec, ncode, cs_off, 48, 4, 1, page_shift, 0,
        ))
        alt_cd.extend(struct.pack(">IIIQQQQ", 0, team_off, 0, 0, 0, 0, 0x4000, 0x1))
        alt_cd.extend(ident)
        alt_cd.extend(team)
        alt_specials = bytearray(nspec * 48)
        for slot_id, blob in ((5, ent_xml), (9, lc_blob)):
            start = (nspec - slot_id) * 48
            alt_specials[start : start + 48] = hashlib.sha384(blob).digest()
        alt_cd.extend(alt_specials)
        for idx in range(ncode):
            start = idx * page_bytes
            end = min(start + page_bytes, cs_off)
            alt_cd.extend(hashlib.sha384(code_region[start:end]).digest())
        all_slots.append((alternate_slot, bytes(alt_cd)))
    all_slots.extend(extra_slots)
    sb = bytearray(struct.pack(">3I", r4k.CSMAGIC_EMBEDDED_SIGNATURE, sb_len, len(all_slots)))
    cur = sb_hdr_len
    for slot_id, blob in all_slots:
        sb.extend(struct.pack(">2I", slot_id, cur))
        cur += len(blob)
    for _, blob in all_slots:
        sb.extend(blob)
    sb.extend(b"\x00" * (cs_sz - sb_len))
    return bytes(code_region) + bytes(sb)


class Resign4KTests(unittest.TestCase):
    def test_resigns_16k_to_4k_and_rehashes_updated_header(self) -> None:
        src = _build_synthetic_16k_macho(code_size=0x5200)
        out, meta = r4k.resign_macho_bytes(src, page_shift=12)

        self.assertEqual(meta["orig_page_shift"], 14)
        self.assertEqual(meta["new_page_shift"], 12)
        self.assertEqual(meta["orig_code_slots"], 2)
        self.assertEqual(meta["new_code_slots"], 6)
        self.assertEqual(meta["special_slots"], 9)
        self.assertEqual(meta["preserved_slot_ids"], [5, 9, 0x10000])
        self.assertEqual(meta["identifier"], "com.apple.test.probe")

        # Verify updated LC_SEGMENT_64(__LINKEDIT) and LC_CODE_SIGNATURE sizes.
        le_vmsize, le_fileoff, le_filesize = struct.unpack_from("<3Q", out, 32 + 32)
        cs_off, cs_sz = struct.unpack_from("<2I", out, 32 + 72 + 8)
        self.assertEqual(cs_off, 0x5200)
        self.assertEqual(len(out), cs_off + cs_sz)
        self.assertEqual(le_fileoff + le_filesize, len(out))
        self.assertEqual(le_vmsize % 0x4000, 0)

        # Verify SuperBlob + CodeDirectory hashes match the post-update code region.
        sb_magic, _sb_len, sb_cnt = struct.unpack_from(">3I", out, cs_off)
        self.assertEqual(sb_magic, r4k.CSMAGIC_EMBEDDED_SIGNATURE)
        self.assertEqual(sb_cnt, 4)
        slot0, off0 = struct.unpack_from(">2I", out, cs_off + 12)
        self.assertEqual(slot0, 0)
        cd_magic, cd_len = struct.unpack_from(">2I", out, cs_off + off0)
        self.assertEqual(cd_magic, r4k.CSMAGIC_CODEDIRECTORY)
        cd = out[cs_off + off0 : cs_off + off0 + cd_len]
        self.assertEqual(hashlib.sha256(cd).digest()[:20].hex(), meta["cdhash"])

        fields = struct.unpack_from(">9IBBBBI", cd, 0)
        hash_off, ncode, psize = fields[4], fields[7], fields[12]
        self.assertEqual(psize, 12)
        self.assertEqual(ncode, 6)
        for idx in range(ncode):
            start = idx * 4096
            end = min(start + 4096, cs_off)
            expected = hashlib.sha256(out[start:end]).digest()
            actual = cd[hash_off + idx * 32 : hash_off + (idx + 1) * 32]
            self.assertEqual(actual, expected, f"4K page {idx} digest mismatch")

    def test_strip_cms_drops_slot_10000_only(self) -> None:
        src = _build_synthetic_16k_macho(include_cms=True)
        _out, meta = r4k.resign_macho_bytes(src, page_shift=12, strip_cms_slot=True)
        self.assertEqual(meta["preserved_slot_ids"], [5, 9])

    def test_rejects_alternate_code_directories_with_and_without_cms_stripping(self) -> None:
        # Literal XNU slot range, independent of the production constants.
        for slot_id in (0x1000, 0x1001, 0x1002, 0x1003, 0x1004):
            src = _build_synthetic_16k_macho(alternate_slot=slot_id)
            cs_off = struct.unpack_from("<I", src, 32 + 72 + 8)[0]
            # Both input CodeDirectories cover the final header and code pages.
            for idx, hasher in enumerate((hashlib.sha256, hashlib.sha384)):
                _, offset = struct.unpack_from(">2I", src, cs_off + 12 + idx * 8)
                fields = struct.unpack_from(">9IBBBBI", src, cs_off + offset)
                hash_off, ncode, hash_size, page_shift = fields[4], fields[7], fields[9], fields[12]
                for page in range(ncode):
                    start = page << page_shift
                    end = min(start + (1 << page_shift), cs_off)
                    digest_off = cs_off + offset + hash_off + page * hash_size
                    self.assertEqual(src[digest_off : digest_off + hash_size], hasher(src[start:end]).digest())
            for strip_cms in (False, True):
                with self.subTest(slot=hex(slot_id), strip_cms=strip_cms):
                    with self.assertRaisesRegex(
                        ValueError, f"alternate CodeDirectory slot {slot_id:#x} is not supported",
                    ):
                        r4k.resign_macho_bytes(src, strip_cms_slot=strip_cms)

    def test_cli_rejects_alternate_before_writing_output_or_report(self) -> None:
        src = _build_synthetic_16k_macho(alternate_slot=0x1000)
        for strip_cms in (False, True):
            for preexisting in (False, True):
                with self.subTest(strip_cms=strip_cms, preexisting=preexisting), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    source = root / "input"
                    source.write_bytes(src)
                    output = root / "outputs" / "resigned"
                    report = root / "outputs" / "report.json"
                    if preexisting:
                        output.parent.mkdir()
                        output.write_bytes(b"retained output\n")
                        report.write_bytes(b"retained report\n")
                    argv = ["--input", str(source), "--output", str(output), "--report", str(report)]
                    if strip_cms:
                        argv.append("--strip-cms")
                    with self.assertRaisesRegex(ValueError, "alternate CodeDirectory slot 0x1000"):
                        r4k.main(argv)
                    if preexisting:
                        self.assertEqual(output.read_bytes(), b"retained output\n")
                        self.assertEqual(report.read_bytes(), b"retained report\n")
                    else:
                        self.assertFalse(output.parent.exists())
                    self.assertEqual(source.read_bytes(), src)

    def test_rejects_bad_magic_and_page_shift(self) -> None:
        with self.assertRaises(ValueError):
            r4k.resign_macho_bytes(b"\x00" * 64, page_shift=12)
        with self.assertRaises(ValueError):
            r4k.resign_macho_bytes(_build_synthetic_16k_macho(), page_shift=13)

    def test_trustcache_v1_sorted_dedup_and_bundle(self) -> None:
        uid = uuid.UUID("01020304-0506-0708-090a-0b0c0d0e0f10")
        h_hi = "ff" * 20
        h_lo = "01" * 20
        tc1 = r4k.build_trustcache_v1([h_hi, h_lo, h_hi], cache_uuid=uid)
        ver, raw_uid, count = struct.unpack_from("<I16sI", tc1, 0)
        self.assertEqual(ver, 1)
        self.assertEqual(raw_uid, uid.bytes)
        self.assertEqual(count, 2)
        self.assertEqual(tc1[24:44], bytes.fromhex(h_lo))
        self.assertEqual(tc1[44:46], b"\x02\x00")
        self.assertEqual(tc1[46:66], bytes.fromhex(h_hi))

        bundled = r4k.bundle_trustcaches([tc1, tc1])
        num, off0, off1 = struct.unpack_from("<3I", bundled, 0)
        self.assertEqual(num, 2)
        self.assertEqual(off0, 16)
        self.assertEqual(off1 % 16, 0)
        self.assertEqual(bundled[off0 : off0 + len(tc1)], tc1)
        self.assertEqual(bundled[off1 : off1 + len(tc1)], tc1)


if __name__ == "__main__":
    unittest.main()
