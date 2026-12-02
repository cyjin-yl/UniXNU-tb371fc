#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Freeze public, authored Mach-O fixtures against the pinned Python pipeline.

The output is text JSON (hex encodings of authored bytes), never an Apple
payload. Regeneration is explicit and refuses to replace an existing file.
The Rust integration test compares complete output bytes and complete reports.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
REFERENCE_COMMIT = "b6c39fa4ea88124a2573a743f982a56046ba0756"
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

from test_route_a_pipeline import signed_fixture
from sosetta import target, translate

REFERENCE_PATHS = (
    "scripts/arm64_lowering",
    "scripts/route_a_zeta",
    "scripts/sosetta",
    "tests/test_route_a_pipeline.py",
    "configs/sosetta-targets.json",
)


def freeze() -> dict:
    changed = subprocess.check_output(
        ["git", "-C", str(ROOT), "diff", "--name-only", REFERENCE_COMMIT, "--", *REFERENCE_PATHS],
        text=True,
    ).splitlines()
    if changed:
        raise ValueError("Python reference changed from the pinned commit: " + ", ".join(changed))
    names = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only", REFERENCE_COMMIT, "--", *REFERENCE_PATHS],
        text=True,
    ).splitlines()
    source_digests = {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        for name in names if name.endswith((".py", ".json"))
    }
    llvm = shutil.which("llvm-mc")
    if llvm is None:
        raise ValueError("llvm-mc is required for the Python reference")
    target_cpu = target.load("sm8250-kryo585")
    specs = [
        ("mixed_inline_islands_shared_helpers",
         [0xD503233F, 0xD9400041, 0xD9408041, 0xD50330FF, 0xD53BE0C8, 0xDAC01820]
         + [0x1E7E00A3] * 30 + [0xD65F0BFF], "reject", True, False),
        ("exclusive_direct_callee",
         [0xC85F7C20, 0x94000004, 0xC8037C20, 0xD9408041, 0xD65F03C0,
          0x1E7E00A3, 0xD5033F5F, 0xD65F03C0], "report", False, False),
        ("exclusive_unresolved_return",
         [0xC85F7C20, 0x94000004, 0xC8037C20, 0xD9408041, 0xD65F03C0,
          0x1E7E00A3, 0xD65F03C0], "report", False, False),
        ("branch_skips_non_code_word",
         [0x14000002, 0xFFFFFFFF, 0xD65F0BFF], "reject", False, False),
        ("reachable_unknown_word_rejected",
         [0xD503233F, 0xFFFFFFFF, 0xD65F0BFF], "reject", False, True),
        ("branch_outside_code_rejected",
         [0xD503233F, 0x14000400, 0xD65F0BFF], "reject", False, True),
    ]
    cases = []
    for name, words, retained, share, must_reject in specs:
        data = signed_fixture(tuple(words))
        case = {
            "name": name,
            "words": [f"0x{word:08x}" for word in words],
            "input_hex": data.hex(),
            "input_sha256": hashlib.sha256(data).hexdigest(),
            "retained": retained,
            "share_helpers": share,
            "strip_cms_to_adhoc": False,
        }
        try:
            output, report = translate.translate_userland(
                data, target=target_cpu, plain_pointers=True,
                retained=retained, share_helpers=share,
            )
        except (translate.TranslationError, ValueError) as error:
            if not must_reject:
                raise
            case.update(result="rejected", python_error=str(error))
        else:
            if must_reject:
                raise AssertionError(f"{name}: Python unexpectedly accepted the negative fixture")
            case.update(result="translated", output_hex=output.hex(), report=report)
            section = report["sosetta"]
            if name == "mixed_inline_islands_shared_helpers":
                assert section["lowered"]["by_rule"]["fjcvtzs"] == 30
                assert len(section["lowered"]["shared_helpers"]) == 1
                assert section["lowered"]["islands"]
                assert section["retained"] == []
            elif name == "exclusive_direct_callee":
                assert section["lowered"]["by_rule"] == {"ldapurx": 1}
                assert section["retained"][0]["reasons"] == {"inside_exclusive_sequence": 1}
            elif name == "exclusive_unresolved_return":
                assert section["lowered"]["islands"] == []
                assert section["exclusive_state"]["unresolved_escape_blocks_islands"]
        cases.append(case)
    return {
        "schema": "sosetta-python-stage2-parity-v1",
        "scope": "authored public fixtures; host translation only",
        "reference": {
            "commit": REFERENCE_COMMIT,
            "source_sha256": source_digests,
            "capstone_version": importlib.metadata.version("capstone"),
            "llvm_mc_version": subprocess.check_output([llvm, "--version"], text=True).splitlines()[0],
        },
        "cases": cases,
        "os_boot_verified": False,
        "physical_device_tested": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    result = freeze()
    text = json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    with args.output.open("x") as stream:
        stream.write(text)
    print(json.dumps({
        "output": str(args.output),
        "cases": len(result["cases"]),
        "translated": sum(case["result"] == "translated" for case in result["cases"]),
        "rejected": sum(case["result"] == "rejected" for case in result["cases"]),
        "bytes": len(text.encode()),
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
