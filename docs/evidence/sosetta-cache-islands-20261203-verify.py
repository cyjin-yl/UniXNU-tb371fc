#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Check the stub islands of a cache-translate output against the input.

Run with --input-dir ORIGINAL --output-dir OUTPUT --report REPORT_JSON.

Only stdlib; no Sosetta code. For every cache file whose slide-mapping table
flags a mapping as a stub island, each 16-byte entry is read from the input
and classified here by bit tests of its own. Below the code signature the
output may differ from the input in one way only: the fourth word of an
authenticated stub, `braa x16, x17`, has become `br x16`. Every such stub must
have been rewritten, and the counts must be the ones the report gives.

The CodeDirectory page hashes of these files are not checked here; the
snapshot verifier beside this script does that for every file the report
names.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

MAIN = "dyld_shared_cache_arm64e"
STUBS = 1 << 3
BRAA_X16_X17, BR_X16, BRK_1 = 0xD71F0A11, 0xD61F0200, 0xD4200020


def require(condition, message):
    if not condition:
        raise ValueError(message)


def form(words):
    a, b, c, d = words
    if not any(words):
        return "zero"
    if a & 0x9F00001F == 0x90000010 and b & 0xFF8003FF == 0x91000210 and (c, d) == (BR_X16, BRK_1):
        return "adrp_add_br"
    if a & 0x9F00001F == 0x10000010 and b & 0xFFE0001F == 0xD2800011 and d == BR_X16:
        if c == 0x8B115610:
            return "adr_mov_add_br"
        if c == 0xCB115610:
            return "adr_mov_sub_br"
    if a & 0x9F00001F == 0x90000011 and b & 0xFF8003FF == 0x91000231 and (c, d) == (0xF9400230, BRAA_X16_X17):
        return "adrp_add_ldr_braa"
    return "other"


def islands(data, name):
    require(data[:7] == b"dyld_v1", f"{name}: cache magic")
    offset, count = struct.unpack_from("<II", data, 0x138)
    found = []
    for row in range(count):
        address, size, fileoff, _, _, flags, _, _ = struct.unpack_from("<QQQQQQII", data, offset + row * 56)
        if flags & STUBS:
            require(size % 16 == 0 and fileoff + size <= len(data), f"{name}: island extent")
            found.append((address, size, fileoff))
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    rows = {row["filename"]: row for row in report["subcaches"]}
    require(report["apply_pauth"] is True, "the report is not of a PAuth conversion")
    forms, files, rewritten, mappings, entry_bytes, island_only_changes = {}, [], 0, 0, 0, 0
    for source in sorted(args.input_dir.iterdir()):
        if not source.name.startswith(MAIN) or source.suffix in (".symbols", ".map", ".json"):
            continue
        original = source.read_bytes()
        found = islands(original, source.name)
        if not found:
            require(rows.get(source.name, {}).get("stub_island_edits", 0) == 0, f"{source.name}: island edits reported without an island")
            continue
        require(source.name in rows, f"{source.name}: holds a stub island and is not in the report")
        output = (args.output_dir / source.name).read_bytes()
        signature = struct.unpack_from("<Q", original, 0x28)[0]
        require(len(output) == len(original) and struct.unpack_from("<Q", output, 0x28)[0] == signature, f"{source.name}: layout changed")
        allowed, here = set(), 0
        for address, size, fileoff in found:
            mappings += 1
            header = 0x4000 if fileoff == 0 else 0
            require(size >= header and fileoff + size <= signature, f"{source.name}: island {address:#x} geometry")
            for at in range(fileoff, fileoff + header, 16):
                require(form(struct.unpack_from("<4I", original, at)) in ("zero", "other"), f"{source.name}: stub inside the header page at {at:#x}")
            for at in range(fileoff + header, fileoff + size, 16):
                kind = form(struct.unpack_from("<4I", original, at))
                forms[kind] = forms.get(kind, 0) + 1
                entry_bytes += 16
                require(kind != "other", f"{source.name}: entry of no known form at {at:#x} was written")
                if kind == "adrp_add_ldr_braa":
                    require(struct.unpack_from("<I", output, at + 12)[0] == BR_X16, f"{source.name}: stub at {at:#x} keeps its braa")
                    allowed.add(at + 12)
                    here += 1
        if not rows[source.name].get("pauth_edits") and not rows[source.name].get("sosetta_islands"):
            # A file with no image code in it: nothing but the stubs may change.
            changed = {at for at in range(0, signature, 4) if original[at:at + 4] != output[at:at + 4]}
            require(changed == allowed, f"{source.name}: {len(changed ^ allowed)} word(s) differ from the expected stub rewrites")
            island_only_changes += len(changed)
        else:
            for at in allowed:
                require(struct.unpack_from("<I", original, at)[0] == BRAA_X16_X17, f"{source.name}: unexpected original at {at:#x}")
        require(rows[source.name]["stub_island_edits"] == here, f"{source.name}: reported {rows[source.name]['stub_island_edits']} edits, found {here}")
        require(hashlib.sha256(output).hexdigest() == rows[source.name]["output_sha256"], f"{source.name}: output SHA-256")
        rewritten += here
        files.append(dict(name=source.name, entries_rewritten=here, output_sha256=rows[source.name]["output_sha256"]))
    require(rewritten == report["total_stub_island_edits"], "total stub island edits")
    require(sum(row["stub_island_edits"] for row in rows.values()) == rewritten, "per-file stub island edits")
    closure = report["code_closure"]["stub_islands"]
    require(closure["entries_by_form"] == dict(sorted(forms.items())) and closure["mappings"] == mappings, "the report's island census differs")
    json.dump(dict(schema="sosetta-stub-island-verification-v1", island_files=len(files), island_mappings=mappings,
                   entry_bytes=entry_bytes, entries_by_form=dict(sorted(forms.items())), authenticated_stubs_rewritten=rewritten,
                   words_changed_below_the_signature_in_island_only_files=island_only_changes,
                   verifier_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   translation_report_sha256=hashlib.sha256(args.report.read_bytes()).hexdigest(), files=files),
              sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
