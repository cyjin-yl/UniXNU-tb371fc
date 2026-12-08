"""Host compilation, zero-symbol guard, and protocol tests for TB371FC GENI I2C backends.

Verifies the SM8250 GENI I2C FIFO master and Mitsumi MM8013, Dual KTZ8866, and
Lenovo Keyboard Cover HID-over-I2C v1.0 translation unit on the host with
`-std=c++17 -O2 -Wall -Wextra -Werror`. Does not claim guest XNU execution or
physical I2C bus validation.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
I2C_DIR = ROOT / "scripts/route_a_tb371fc_i2c"
SOURCE = I2C_DIR / "source/route_a_tb371fc_i2c.cpp"
TEST_SRC = I2C_DIR / "tests/test_tb371fc_i2c.cpp"


class TestRouteATb371fcI2c(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guard_emits_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(SOURCE), "-o", str(obj),
            ], tmp)
            nm_out = self._run(["nm", "--defined-only", str(obj)], tmp)
            self.assertEqual(nm_out.strip(), "", f"Expected zero defined symbols, got:\n{nm_out}")

    def test_host_cpp_suite_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_i2c"
            self._run([
                "c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_I2C=1",
                str(SOURCE), str(TEST_SRC), "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC GENI I2C", out)


if __name__ == "__main__":
    unittest.main()
