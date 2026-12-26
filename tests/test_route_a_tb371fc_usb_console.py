"""Host compilation, zero-symbol guard, and DWC3 CDC-ACM simulation tests for TB371FC USB console.

Exercises the SM8250 USB1 HS DWC3 CDC-ACM TX-only polling console driver with
`-std=c11 -O2 -Wall -Wextra -Werror`, verifies EP0 USB 2.0 + CDC-ACM enumeration,
host-side Bulk-IN frame decoding, bounded watchdog-safe timeouts, and boot-arg
opt-in gating (`tb371fc-usb-console=1`, off by default).
Does not claim live XNU kernel execution or physical tablet attachment.
"""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
USB_DIR = ROOT / "scripts/route_a_tb371fc_usb_console"
USB_SRC = USB_DIR / "source/tb371fc_usb_dwc3_cdc.c"
USB_HDR = USB_DIR / "source/tb371fc_usb_dwc3_cdc.h"
TEST_SRC = USB_DIR / "tests/test_tb371fc_usb_dwc3_cdc.c"
FIRST_LIGHT = ROOT / "scripts/route_a_first_light/boot_progress.c"


class TestRouteATb371fcUsbConsole(unittest.TestCase):
    def _run(self, argv, cwd):
        res = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res.stdout

    def test_disabled_guard_emits_zero_defined_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "disabled.o"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-c", str(USB_SRC), "-o", str(obj),
            ], tmp)
            nm_out = self._run(["nm", "--defined-only", str(obj)], tmp)
            self.assertEqual(nm_out.strip(), "", f"Expected zero defined symbols, got:\n{nm_out}")

    def test_host_c11_dwc3_cdc_simulation_passes_with_warnings_as_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "test_tb371fc_usb_dwc3_cdc"
            self._run([
                "cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DXNU_ROUTE_A_TB371FC_USB_CONSOLE=1",
                str(USB_SRC), str(TEST_SRC),
                "-o", str(binary),
            ], tmp)
            out = self._run([str(binary)], tmp)
            self.assertIn("PASS: TB371FC USB1 HS DWC3 CDC-ACM", out)

    def test_hardware_constants_align_with_sm8250_mainline_dts(self):
        hdr = USB_HDR.read_text()
        self.assertIn("0x0a600000ULL", hdr)
        self.assertIn("0x000f8800u", hdr)
        self.assertIn("0x088e3000ULL", hdr)
        self.assertIn("0x00100000ULL", hdr)
        self.assertIn("0x0f000u", hdr)
        self.assertIn("0x0f004u", hdr)
        self.assertIn("0x12000u", hdr)

    def test_first_light_boot_progress_gates_usb_console_off_by_default(self):
        src = FIRST_LIGHT.read_text()
        self.assertIn("tb371fc-usb-console=1", src)
        self.assertIn("tb371fc_usb_console_boot_arg_enabled", src)
        self.assertIn("tb371fc_usb_console_pe_kputc", src)


if __name__ == "__main__":
    unittest.main()
