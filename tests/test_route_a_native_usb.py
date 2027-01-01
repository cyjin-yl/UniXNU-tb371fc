# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The PCI function that stands for a USB controller, and the signatures by which its class's pure methods are recognised."""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import route_a_native_usb as usb

PROGRAM = r"""
#include "PciConfig.h"
#include <stdio.h>
int main()
{
    static Tb371fcPciConfig c;
    c.reset(0x0a800000, 0x8000);
    printf("%x %x %x\n", c.read(0), c.read(8), c.read(0x10));
    c.write(0x10, 0xffffffff, 0xffffffff);                      // how long is the window?
    printf("%x\n", c.read(0x10));
    c.write(0x10, 0x0a80, 0xffff0000);                          // only the lanes that are written
    c.write(0x10, 0x0a800000, 0xffff0000);
    c.write(0x10, 0, 0x0000ffff);
    c.write(0, 0, 0xffffffff);
    c.write(0x14, 0xffffffff, 0xffffffff);
    c.write(4, 6, 0xffff);
    printf("%x %x %x %x\n", c.read(0x10), c.read(0), c.read(0x14), c.read(4));
    printf("%x %x %x\n", c.read(0x800), c.read(0x10000), c.read(0x1000000));      // another device, another bus, an extended register
}
"""


class NativeUsb(unittest.TestCase):
    def test_configuration_space(self):
        compiler = shutil.which("clang++") or shutil.which("c++")
        self.assertTrue(compiler)
        with tempfile.TemporaryDirectory() as folder:
            source, program = pathlib.Path(folder, "t.cpp"), pathlib.Path(folder, "t")
            source.write_text(PROGRAM)
            subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", f"-I{ROOT}/package/Tb371fcUsbHost", str(source), "-o",
                            str(program)], check=True)
            lines = subprocess.run([str(program)], check=True, capture_output=True, text=True).stdout.splitlines()
        self.assertEqual(lines, ["abcd16c3 c033000 a800000", "ffff8000", "a800000 abcd16c3 0 6", "ffffffff ffffffff 0"])

    def test_signatures(self):
        self.assertEqual(usb.discriminator("_ZN11IOPCIBridge14ioDeviceMemoryEv"), 0x1b35)
        self.assertEqual(usb.discriminator("_ZN11IOPCIBridge12configRead32E17IOPCIAddressSpaceh"), 0xb211)


if __name__ == "__main__":
    unittest.main()
