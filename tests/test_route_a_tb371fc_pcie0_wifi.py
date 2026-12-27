"""Host compilation, zero-symbol guard, and SM8250 PCIe0 + QCA6390 Wi-Fi probe tests.

Exercises the read-only SM8250 PCIe0 RC, QMP Gen3x1 PHY, PARF/DBI/iATU, and
QCA6390 (17cb:1101) BAR + MHI/BHI probe layer with `-std=c11 -O2 -Wall -Wextra -Werror`.
Verifies link/PHY timeouts, invalid VID:DID rejection, BAR bounds validation,
MHI/BHI state decoding & SYS_ERR/RDDM interception, and zero writes to endpoint
MMIO/OTP/firmware registers.
Does not claim live XNU kernel execution or physical tablet attachment.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PCIE_DIR = ROOT / "scripts/route_a_tb371fc_pcie0_wifi"
PCIE_C = PCIE_DIR / "source/tb371fc_pcie0_wifi.c"
PCIE_H = PCIE_DIR / "source/tb371fc_pcie0_wifi.h"
PCIE_TEST_C = PCIE_DIR / "tests/test_tb371fc_pcie0_wifi.c"


class TestRouteATb371fcPcie0Wifi(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guard_emits_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(PCIE_C), "-o", str(obj),
            ], tmp)
            nm_out = self._run(["nm", "--defined-only", str(obj)], tmp)
            self.assertEqual(nm_out.strip(), "", f"Expected zero defined symbols, got:\n{nm_out}")

    def test_host_c11_pcie0_qca6390_suite_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_pcie0_wifi"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_PCIE0_WIFI=1",
                str(PCIE_C), str(PCIE_TEST_C),
                "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC SM8250 PCIe0 RC + QCA6390", out)

    def test_hardware_constants_align_with_sm8250_mainline_dts(self):
        hdr = PCIE_H.read_text()
        self.assertIn("0x01c00000ULL", hdr)
        self.assertIn("0x01c06000ULL", hdr)
        self.assertIn("0x60000000ULL", hdr)
        self.assertIn("0x60001000ULL", hdr)
        self.assertIn("0x60100000ULL", hdr)
        self.assertIn("0x60300000ULL", hdr)
        self.assertIn("0x17cbu", hdr)
        self.assertIn("0x1101u", hdr)
        self.assertIn("TB371FC_BHI_EXECENV                    0x0028u", hdr)
        self.assertIn("TB371FC_BHI_STATUS                     0x002cu", hdr)
        self.assertIn("TB371FC_BHI_ERRCODE                    0x0030u", hdr)
        self.assertIn("TB371FC_BHI_SERIALNU                   0x0040u", hdr)


if __name__ == "__main__":
    unittest.main()
