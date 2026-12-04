#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build the self-owned Sosetta PID1 input; do not execute it or grant trust."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "route_a_userspace_init"))
from build_static_macho import build, text_from_object
from verify_static_macho import verify

SOURCE = HERE / "route_a_init.S"
IDENTIFIER = "org.route-a.owner.init.11e00"
EXPECTED_CHECKS = 18
# Independent architectural word checks also reject the historical DAIFSet/SSBS typo.
EXPECTED_WORD_COUNTS = {
    0xD53B42A0: ("mrs x0, DIT", 8),
    0xD503415F: ("msr DIT, #1", 1),
    0xD503405F: ("msr DIT, #0", 2),
    0xD51B42A0: ("msr DIT, x0", 1),
    0xD53B42C0: ("mrs x0, SSBS", 8),
    0xD503413F: ("msr SSBS, #1", 1),
    0xD503403F: ("msr SSBS, #0", 1),
    0xD51B42C0: ("msr SSBS, x0", 2),
    0xD500401F: ("cfinv", 1),
}


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def audit_probe_code(code: bytes) -> dict:
    if not code or len(code) % 4:
        raise ValueError("empty or unaligned A64 code")
    words = struct.unpack(f"<{len(code) // 4}I", code)
    counts = Counter(words)
    if 0xD50341DF in counts:
        raise ValueError("DAIFSet is not MSR SSBS, #1")
    for word, (name, expected) in EXPECTED_WORD_COUNTS.items():
        if counts[word] != expected:
            raise ValueError(f"{name}: expected {expected} encoded sites, got {counts[word]}")
    traps = [word for word in words if word & 0xFFE0001F == 0xD4000001]
    if not traps or any(word != 0xD4001001 for word in traps):
        raise ValueError("only real Darwin svc #0x80 is allowed")
    return {
        "a64_code_bytes": len(code),
        "tested_instruction_sites": [
            {"word": f"0x{word:08x}", "instruction": name, "sites": counts[word]}
            for word, (name, _) in EXPECTED_WORD_COUNTS.items()
        ],
        "darwin_svc_sites": len(traps),
        "test_svc_present": False,
        "execution_path_verified": False,
    }


def build_probe(output: Path, clang: str) -> dict:
    compiler = shutil.which(clang)
    if compiler is None:
        raise ValueError(f"clang not found: {clang}")
    output = output.resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("generated input must be outside the source repository")
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "schema": "route-a-owned-sosetta-init-build-v1",
        "build_verified": False,
        "guest_executed": False,
        "full_xnu_runtime_verified": False,
        "apple_userspace_verified": False,
        "physical_device_executed": False,
        "source_sha256": sha(SOURCE.read_bytes()),
        "source": str(SOURCE.relative_to(ROOT)),
        "builder_sha256": sha(Path(__file__).read_bytes()),
        "static_writer_sha256": sha((HERE.parent / "route_a_userspace_init" /
                                     "build_static_macho.py").read_bytes()),
        "static_verifier_sha256": sha((HERE.parent / "route_a_userspace_init" /
                                       "verify_static_macho.py").read_bytes()),
        "expected_runtime_checks": EXPECTED_CHECKS,
        "commands": [],
    }

    def run(name: str, argv: list[str]) -> None:
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=30, check=False)
        (output / f"{name}.stdout").write_bytes(proc.stdout)
        (output / f"{name}.stderr").write_bytes(proc.stderr)
        report["commands"].append({
            "argv": argv, "returncode": proc.returncode,
            "stdout_sha256": sha(proc.stdout), "stderr_sha256": sha(proc.stderr),
        })
        if proc.returncode:
            raise ValueError(f"{name} exited {proc.returncode}: {proc.stderr.decode(errors='replace')}")

    try:
        report["compiler_sha256"] = sha(Path(compiler).resolve().read_bytes())
        run("clang-version", [compiler, "--version"])
        obj = output / "init.o"
        # Only assembly: the higher ISA enables the deliberate test mnemonics.
        # A live CPU may implement some of them; this does not prove a trap path.
        run("assemble", [compiler, "--target=arm64-apple-ios27.0", "-march=armv8.5-a",
                         "-c", str(SOURCE), "-o", str(obj)])
        obj_bytes = obj.read_bytes()
        payload, code_size = text_from_object(obj_bytes)
        report["instruction_audit"] = audit_probe_code(payload[:code_size])
        image, artifact = build(obj_bytes, IDENTIFIER)
        image_path = output / "launchd"
        image_path.write_bytes(image)
        image_path.chmod(0o755)
        artifact.update({"object_sha256": sha(obj_bytes), "sha256": sha(image), "bytes": len(image)})
        (output / "launchd.json").write_text(json.dumps(artifact, indent=2) + "\n")
        report["artifact"] = artifact
        report["verification"] = verify(image)
        rejected = []
        for name, offset in (("code", 0x4000), ("padding", 0x1000),
                             ("signature-hash", len(image) - 1)):
            changed = bytearray(image)
            changed[offset] ^= 1
            try:
                verify(bytes(changed))
            except ValueError:
                rejected.append(name)
            else:
                raise ValueError(f"independent verifier accepted changed {name}")
        report["negative_integrity_checks"] = rejected
        report["build_verified"] = True
    except Exception as exc:
        report["error"] = str(exc)
        raise
    finally:
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build_probe(args.output, args.clang)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
