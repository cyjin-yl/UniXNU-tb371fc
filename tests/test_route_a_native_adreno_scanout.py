"""The 2D engine's stream for the frame copy: the header is compiled for the host and its words are read back."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROGRAM = r"""
#include "NativeAdrenoScanout.h"
#include <stdio.h>
int main(void)
{
    uint32_t w[NativeAdrenoScanoutWords];
    NativeAdrenoScanoutBlit b = {0x12000000, 0x10000000, 0x1f001000, 23552, 11776, 2944, 1840, 0, 0, 0, 0, 2944, 1840, 1};
    size_t n = NativeAdrenoScanoutStream(&b, w);
    for (size_t i = 0; i < n; ++i) printf("%08x ", w[i]);
    b.width = 2945; printf("\n%zu", NativeAdrenoScanoutStream(&b, w));
    b.width = 2944; b.source_stride = 23550; printf(" %zu", NativeAdrenoScanoutStream(&b, w));
    b.source_stride = 23552; b.target_x = 1; printf(" %zu\n", NativeAdrenoScanoutStream(&b, w));
    return 0;
}
"""


class Scanout(unittest.TestCase):
    def test_full_panel(self):
        compiler = shutil.which("clang") or shutil.which("cc")
        self.assertTrue(compiler)
        with tempfile.TemporaryDirectory() as folder:
            source = pathlib.Path(folder, "t.c")
            source.write_text(PROGRAM)
            program = pathlib.Path(folder, "t")
            sources = [str(p) for p in (ROOT / "drivers/AdrenoPM4").glob("*.c")]
            subprocess.run([compiler, "-std=c11", "-Wall", "-Werror", f"-I{ROOT}/drivers/Adreno650", str(source), *sources,
                            "-o", str(program)], check=True)
            stream, refused = subprocess.run([str(program)], check=True, capture_output=True, text=True).stdout.splitlines()
        words = [int(w, 16) for w in stream.split()]
        registers, events = {}, []
        at = 0
        while at < len(words):
            head = words[at]
            if head >> 28 == 4:
                count = head & 0x7F
                for i in range(count):
                    registers[(head >> 8 & 0x3FFFF) + i] = words[at + 1 + i]
            else:
                self.assertEqual(head >> 28, 7)
                count = head & 0x3FFF
                events.append((head >> 16 & 0x7F, words[at + 1] if count else None))
            at += 1 + count
        self.assertEqual(at, len(words))
        self.assertEqual([registers[0x8C17 + i] for i in range(4)], [0x30 | 1 << 10, 0x10000000, 0, 11776 // 64])
        self.assertEqual([registers[0xB4C1 + i] for i in range(4)], [1840 << 15 | 2944, 0x12000000, 0, 23552 // 64 << 9])
        self.assertEqual(registers[0xB4C0] & 0xFF, 0x62)
        self.assertEqual([registers[0x8401 + i] for i in range(6)], [0, 2943 << 8, 0, 1839 << 8, 0, 1839 << 16 | 2943])
        self.assertEqual(events, [(0x65, 12), (0x26, None), (0x46, 0x3F), (0x2C, 3), (0x46, 0x1D), (0x26, None)])
        self.assertEqual(refused.split(), ["0", "0", "0"])


if __name__ == "__main__":
    unittest.main()
