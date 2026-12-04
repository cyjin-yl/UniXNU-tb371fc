#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Targeted binary rejection checks and optional real assembler integration."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "owned_sosetta_build", ROOT / "scripts/route_a_sosetta_userspace/build.py")
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


def instruction_fixture():
    # This is only a shape fixture for the rejection checks, never a build result.
    words = []
    for word, (_, count) in PROBE.EXPECTED_WORD_COUNTS.items():
        words.extend([word] * count)
    words.append(0xD4001001)  # Darwin svc #0x80
    return words


def packed(words):
    return struct.pack(f"<{len(words)}I", *words)


class OwnedSosettaInputTests(unittest.TestCase):
    def test_ssbs_typo_and_missing_undef_rejected(self):
        words = instruction_fixture()
        with self.subTest("historical DAIFSet word"):
            changed = words.copy()
            changed[changed.index(0xD503413F)] = 0xD50341DF
            with self.assertRaisesRegex(ValueError, "DAIFSet"):
                PROBE.audit_probe_code(packed(changed))
        with self.subTest("CFINV removed"):
            changed = words.copy()
            changed[changed.index(0xD500401F)] = 0xD503201F
            with self.assertRaisesRegex(ValueError, "cfinv"):
                PROBE.audit_probe_code(packed(changed))

    def test_synthetic_context_switch_svc_rejected(self):
        for word in (0xD40A0B81, 0xD4000001):  # svc #0x505c, svc #0
            with self.subTest(word=hex(word)):
                with self.assertRaisesRegex(ValueError, "Darwin"):
                    PROBE.audit_probe_code(packed(instruction_fixture() + [word]))

    def test_truncated_code_rejected(self):
        with self.assertRaisesRegex(ValueError, "unaligned"):
            PROBE.audit_probe_code(packed(instruction_fixture())[:-1])

    def test_actual_assembly_and_independent_signature_verification(self):
        clang = os.environ.get("ROUTE_A_SOSETTA_INIT_CLANG")
        if not clang:
            self.skipTest("set ROUTE_A_SOSETTA_INIT_CLANG to run real Mach-O assembly")
        with tempfile.TemporaryDirectory() as work:
            out = Path(work) / "candidate"
            report = PROBE.build_probe(out, clang)
            self.assertTrue(report["build_verified"])
            self.assertEqual(report["expected_runtime_checks"], 18)
            for key in ("guest_executed", "full_xnu_runtime_verified",
                        "apple_userspace_verified", "physical_device_executed"):
                self.assertIs(report[key], False, key)
            independent = PROBE.verify((out / "launchd").read_bytes())
            self.assertEqual(independent["cdhash"], report["artifact"]["cdhash"])
            self.assertEqual(report["negative_integrity_checks"],
                             ["code", "padding", "signature-hash"])
            saved = json.loads((out / "report.json").read_text())
            self.assertEqual(saved, report)
            with self.assertRaises(FileExistsError):
                PROBE.build_probe(out, clang)


if __name__ == "__main__":
    unittest.main()
