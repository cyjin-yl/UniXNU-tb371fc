"""Host compilation, zero-symbol guard, and QCA6390 Bluetooth UART6 simulation tests.

Exercises the SM8250 GENI HS-UART6 + QCA6390 HCI/EDL probe & init layer with
`-std=c11 -O2 -Wall -Wextra -Werror`. Verifies GCC clock voting, TLMM GPIO16-19
qup6 + GPIO21 BT_EN + GPIO124 SW_CTRL handling, 115200 -> 3.2 Mbps baud switching,
QCA6390 EDL version / HCI reset framing, and DT local-bd-address placeholder handling
with zero hardcoded device MACs.
Does not claim live XNU kernel execution or physical tablet attachment.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BT_DIR = ROOT / "scripts/route_a_tb371fc_bt_qca"
BT_C = BT_DIR / "source/tb371fc_bt_qca6390.c"
BT_H = BT_DIR / "source/tb371fc_bt_qca6390.h"
BT_TEST_C = BT_DIR / "tests/test_tb371fc_bt_qca6390.c"


class TestRouteATb371fcBtQca6390(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guard_emits_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(BT_C), "-o", str(obj),
            ], tmp)
            nm_out = self._run(["nm", "--defined-only", str(obj)], tmp)
            self.assertEqual(nm_out.strip(), "", f"Expected zero defined symbols, got:\n{nm_out}")

    def test_host_c11_uart6_qca6390_suite_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_bt_qca6390"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_BT_QCA6390=1",
                str(BT_C), str(BT_TEST_C),
                "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC GENI UART6 QCA6390", out)

    def test_hardware_constants_align_with_sm8250_mainline_dts(self):
        hdr = BT_H.read_text()
        self.assertIn("0x00998000ULL", hdr)
        self.assertIn("0x009c0000ULL", hdr)
        self.assertIn("0x0001772cu", hdr)
        self.assertIn("TB371FC_BT_GPIO_BT_EN", hdr)
        self.assertIn("21u", hdr)
        self.assertIn("3200000u", hdr)


if __name__ == "__main__":
    unittest.main()
