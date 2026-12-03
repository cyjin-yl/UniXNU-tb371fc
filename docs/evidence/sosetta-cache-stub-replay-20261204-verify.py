#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Independently reconstruct stub-only output and check a second translation.

This verifies the reported stub-only files, not image conversion, all source
files, Apple trust, runtime behavior, or a complete cache. The signing code is
the repository's Python implementation; no Rust writer code is called.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from arm64_lowering.pipeline import (  # noqa: E402
    resign_code_pages, validated_code_directory, verify_code_pages,
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify(input_dir, output_dir, report, replay):
    require(report["apply_pauth"] is True and replay["apply_pauth"] is True,
            "both passes must apply PAuth conversion")
    require([row["path"] for row in report["images"]]
            == [row["path"] for row in replay["images"]], "image selection changed")
    require(replay["total_stub_island_edits"] == 0, "second pass rewrote a stub")
    rows = report["subcaches"]
    require(len({row["filename"] for row in rows}) == len(rows), "duplicate file")
    verified = []
    mappings = 0
    for row in rows:
        if not row["stub_island_edits"]:
            continue
        name = row["filename"]
        require(Path(name).name == name and name not in (".", ".."), "unsafe file name")
        require(not any(row[key] for key in (
            "pauth_edits", "sosetta_inline", "sosetta_islands", "fips_seals_updated")),
            f"{name}: this verifier requires a stub-only file")
        original = (input_dir / name).read_bytes()
        output = (output_dir / name).read_bytes()
        expected = bytearray(original)
        require(original[:7] == b"dyld_v1", f"{name}: cache magic")
        signature_offset, signature_size = struct.unpack_from("<QQ", original, 0x28)
        offset, count = struct.unpack_from("<II", original, 0x138)
        require(offset + 56 * count <= len(original), f"{name}: mapping table bounds")
        edits = 0
        intervals = []
        for index in range(count):
            address, size, fileoff, _, _, flags, maxprot, initprot = struct.unpack_from(
                "<QQQQQQII", original, offset + 56 * index)
            if not flags & 8:
                continue
            mappings += 1
            header = 0x4000 if fileoff == 0 else 0
            require(maxprot == initprot == 5 and address % 16 == fileoff % 16 == size % 16 == 0,
                    f"{name}: RX stub geometry")
            require(size >= header and fileoff + size <= signature_offset,
                    f"{name}: stub extent")
            require(all(fileoff + size <= start or fileoff >= end for start, end in intervals),
                    f"{name}: overlapping stub mappings")
            intervals.append((fileoff, fileoff + size))
            for at in range(fileoff + header, fileoff + size, 16):
                a, b, c, d = struct.unpack_from("<4I", original, at)
                if (a & 0x9F00001F == 0x90000011 and b & 0xFF8003FF == 0x91000231
                        and (c, d) == (0xF9400230, 0xD71F0A11)):
                    struct.pack_into("<I", expected, at + 12, 0xD61F0200)
                    edits += 1
        require(edits == row["stub_island_edits"], f"{name}: edit count")
        signature = dict(offset=signature_offset, size=signature_size)
        verify_code_pages(original, signature)
        resign_code_pages(expected, validated_code_directory(original, signature))
        require(expected == output, f"{name}: bytes differ outside exact stub/hash changes")
        checked = verify_code_pages(output, signature)
        require(digest(output) == row["output_sha256"], f"{name}: report digest")
        verified.append(dict(filename=name, edits=edits,
                             pages=checked["code_pages_verified"],
                             input_sha256=digest(original), output_sha256=digest(output)))
    edits = sum(row["edits"] for row in verified)
    require(edits > 0 and edits == report["total_stub_island_edits"], "total edit count")
    first = report["code_closure"]["stub_islands"]
    second = replay["code_closure"]["stub_islands"]
    require(first["mappings"] == second["mappings"] == mappings, "stub mapping census")
    forms = first["entries_by_form"].copy()
    require(forms.pop("adrp_add_ldr_braa", 0) == edits, "original authenticated census")
    forms["adrp_add_ldr_br"] = forms.get("adrp_add_ldr_br", 0) + edits
    require(forms == second["entries_by_form"], "second-pass native stub census")
    return dict(schema="sosetta-stub-byte-and-replay-verification-v1", verified=True,
                stub_files=len(verified), stub_mappings=mappings, stub_edits=edits,
                code_pages=sum(row["pages"] for row in verified),
                all_output_bytes_match_independent_patch_and_signature=True,
                second_pass_stub_edits=0, second_pass_native_stub_census_verified=True,
                all_original_cache_files_rehashed=False, full_cache_translation_verified=False,
                apple_userspace_verified=False, os_boot_verified=False, files=verified)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--replay-report", type=Path, required=True)
    args = parser.parse_args()
    raw, replay_raw = args.report.read_bytes(), args.replay_report.read_bytes()
    result = verify(args.input_dir, args.output_dir, json.loads(raw), json.loads(replay_raw))
    result.update(verifier_sha256=digest(Path(__file__).read_bytes()),
                  signature_verifier_sha256=digest((ROOT / "scripts/arm64_lowering/pipeline.py").read_bytes()),
                  translation_report_sha256=digest(raw), replay_report_sha256=digest(replay_raw))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
