#!/usr/bin/env python3
"""Host and ADT integration tests for the TB371FC PM8150 SPMI RTC backend."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import route_a_macos_adt as macos_adt

PKG = SCRIPTS / "route_a_tb371fc_rtc"
SRC = PKG / "source" / "route_a_tb371fc_rtc.cpp"
TEST_SRC = PKG / "tests" / "test_tb371fc_rtc.cpp"
HOOK_PATCH = ROOT / "patches" / "route-a-tb371fc-rtc-hooks.patch"


def _find_cxx() -> str:
    for candidate in ("clang++", "c++", "g++"):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    raise unittest.SkipTest("no host C++17 compiler available")


class TestRouteATb371fcRtc(unittest.TestCase):
    def test_host_cpp_suite_passes_with_warnings_as_errors(self):
        cxx = _find_cxx()
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_rtc"
            compile_res = subprocess.run(
                [cxx, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2",
                 "-I", str(PKG / "tests"), str(TEST_SRC), "-o", str(binary)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(
                compile_res.returncode, 0,
                f"compile failed:\n{compile_res.stdout}\n{compile_res.stderr}",
            )
            run_res = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(
                run_res.returncode, 0,
                f"host test failed:\n{run_res.stdout}\n{run_res.stderr}",
            )
            payload = json.loads(run_res.stdout.strip())
            self.assertGreaterEqual(payload["passed"], 12)
            self.assertEqual(payload["scope"], "host_unit_tests_not_guest_boot")

    def test_disabled_guard_emits_zero_defined_symbols(self):
        cxx = _find_cxx()
        nm = shutil.which("nm") or shutil.which("llvm-nm")
        self.assertIsNotNone(nm, "nm or llvm-nm required to verify disabled guard")
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            res = subprocess.run(
                [cxx, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                 "-DXNU_ROUTE_A_TB371FC_RTC=0", "-c", str(SRC), "-o", str(obj)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            sym_res = subprocess.run(
                [nm, "--defined-only", "-g", str(obj)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(sym_res.returncode, 0, sym_res.stderr)
            self.assertEqual(sym_res.stdout.strip(), "")

    def test_adt_emits_exact_four_spmi_v5_apertures_matching_cpp_contract(self):
        seed = bytes((i * 7 + 3) & 0xFF for i in range(256))
        blob = macos_adt.make_macos_tb371fc_adt(seed, include_pm8150_rtc=True)
        summary = macos_adt.validate_macos_tb371fc_adt(blob, expect_pm8150_rtc=True)
        self.assertTrue(summary["pm8150_rtc_present"])

        tree = macos_adt.parse_adt(blob)
        arm_io = tree["children"]["arm-io"]
        spmi = arm_io["children"]["spmi-pmic-arb@c440000"]
        self.assertEqual(spmi["properties"]["compatible"], b"qcom,spmi-pmic-arb\0")
        self.assertEqual(struct.unpack("<I", spmi["properties"]["qcom,ee"])[0], 0)
        regs = struct.unpack("<8Q", spmi["properties"]["reg"])
        soc_base = 0x00100000
        resolved = [(regs[i] + soc_base, regs[i + 1]) for i in range(0, 8, 2)]
        self.assertEqual(
            resolved,
            [
                (0x0C440000, 0x1100),
                (0x0C600000, 0x2000000),
                (0x0E600000, 0x100000),
                (0x0C40A000, 0x26000),
            ],
        )
        rtc = spmi["children"]["pm8150-rtc@6000"]
        self.assertEqual(rtc["properties"]["compatible"], b"qcom,pm8941-rtc\0qcom,pm8150-rtc\0")
        self.assertEqual(struct.unpack("<I", rtc["properties"]["spmi-sid"])[0], 0)
        self.assertEqual(struct.unpack("<4Q", rtc["properties"]["reg"]), (0x6000, 0x100, 0x6100, 0x100))

    def test_hook_patch_targets_iokit_time_and_pe_utc_wrappers_only(self):
        patch_text = HOOK_PATCH.read_text()
        self.assertIn("+++ b/iokit/Kernel/IOStartIOKit.cpp", patch_text)
        self.assertIn("+++ b/iokit/Kernel/IOPlatformExpert.cpp", patch_text)
        self.assertIn("RouteATb371fcRTCInitialize", patch_text)
        self.assertIn("RouteATb371fcRTCGetUTC", patch_text)
        self.assertIn("RouteATb371fcRTCSetUTC", patch_text)
        self.assertIn("XNU_ROUTE_A_TB371FC_RTC", patch_text)
        self.assertNotIn("t.tv_sec = 0", patch_text)


if __name__ == "__main__":
    unittest.main()
