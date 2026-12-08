"""Host compilation, zero-symbol guard, and protocol tests for TB371FC TLMM + SE15/SE19 backends.

Exercises the SM8250 TLMM GPIO engine, TB371FC board sequencers, quad TFA9894,
ON Semi NB7VPQ904M, and DIO4480/FSA4480 backends with `-std=c++17 -O2 -Wall -Wextra -Werror`.
Does not claim live XNU kernel execution or physical hardware probing.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
I2C_SRC = ROOT / "scripts/route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.cpp"
TLMM_DIR = ROOT / "scripts/route_a_tb371fc_tlmm_periph"
TLMM_SRC = TLMM_DIR / "source/route_a_tb371fc_tlmm_periph.cpp"
TEST_SRC = TLMM_DIR / "tests/test_tb371fc_tlmm_periph.cpp"


class TestRouteATb371fcTlmmPeriph(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guard_emits_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(TLMM_SRC), "-o", str(obj),
            ], tmp)
            nm_out = self._run(["nm", "--defined-only", str(obj)], tmp)
            self.assertEqual(nm_out.strip(), "", f"Expected zero defined symbols, got:\n{nm_out}")

    def test_host_cpp_suite_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_tlmm_periph"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_I2C=1",
                "-DXNU_ROUTE_A_TB371FC_TLMM_PERIPH=1",
                str(I2C_SRC), str(TLMM_SRC), str(TEST_SRC),
                "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC SM8250 TLMM", out)


if __name__ == "__main__":
    unittest.main()
