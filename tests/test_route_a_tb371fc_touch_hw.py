"""Host compilation, zero-symbol guard, and SPI14 Novatek touch alignment tests.

Exercises the read-only display-safe SPI14 + Novatek NT36532/NT36532E adaptation
layer and Tb371fcTouchReport decoder with `-std=c11 -O2 -Wall -Wextra -Werror`.
Verifies BOE/Tianma panel IDs, patch 0079 inverted-X/swapped-X-Y coordinate mapping,
patch 0069 checksum & NVT_DPR_SWITCH pen control handling, patch 0092 host commands,
and zero writes to GPIO56 reset or Novatek firmware/reset registers.
Does not claim live XNU kernel execution or physical tablet attachment.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GENI_SPI_C = ROOT / "package/QcomGeniSpi/GeniSpi.c"
TOUCH_REPORT_C = ROOT / "package/Tb371fcTouch/Tb371fcTouchReport.c"
TOUCH_PUBLISH_C = ROOT / "package/Tb371fcTouch/Tb371fcTouchPublish.c"
TOUCH_REPORT_TEST_C = ROOT / "tests/tb371fc_touch_report_test.c"
TOUCH_HW_DIR = ROOT / "scripts/route_a_tb371fc_touch_hw"
TOUCH_HW_C = TOUCH_HW_DIR / "source/tb371fc_touch_hw.c"
TOUCH_HW_TEST_C = TOUCH_HW_DIR / "tests/test_tb371fc_touch_hw.c"


class TestRouteATb371fcTouchHw(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guard_emits_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(TOUCH_HW_C), "-o", str(obj),
            ], tmp)
            nm_out = self._run(["nm", "--defined-only", str(obj)], tmp)
            self.assertEqual(nm_out.strip(), "", f"Expected zero defined symbols, got:\n{nm_out}")

    def test_existing_touch_report_c_suite_passes_without_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "tb371fc_touch_report_test"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                str(TOUCH_REPORT_C), str(TOUCH_PUBLISH_C), str(TOUCH_REPORT_TEST_C),
                "-o", str(binary),
            ], tmp)
            self._run([str(binary)], tmp)

    def test_host_c11_spi14_touch_hw_suite_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_touch_hw"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_TOUCH_HW=1",
                str(GENI_SPI_C), str(TOUCH_REPORT_C), str(TOUCH_HW_C), str(TOUCH_HW_TEST_C),
                "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC SPI14 Novatek NT36532", out)


if __name__ == "__main__":
    unittest.main()
