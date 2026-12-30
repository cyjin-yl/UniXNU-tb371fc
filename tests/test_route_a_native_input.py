"""Fingers to pointer reports: Tb371fcPointer.h is compiled for the host and played through whole gestures."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROGRAM = r"""
#include "Tb371fcPointer.h"
#include <stdio.h>
#include <string.h>
static Tb371fcPointer p;
static uint64_t now = 1000;
static void at(unsigned ms, unsigned n, int x0, int y0, int x1, int y1)
{
    /* every 8 ms, as the driver does while a finger is down */
    for (unsigned t = 0; t < ms; t += 8, now += 8) {
        int32_t xs[2] = {x0, x1}, ys[2] = {y0, y1};
        Tb371fcPointerReport r;
        if (tb371fc_pointer_step(&p, n, xs, ys, now, &r) & 1) printf("%u,%d,%d,%u,%u ", r.buttons, r.wheel, r.pan, r.x, r.y);
    }
}
int main(void)
{
    at(16, 1, 1000, 2000, 0, 0); at(200, 0, 0, 0, 0, 0); puts("");                                              /* tap */
    at(100, 1, 1000, 2000, 0, 0); at(8, 1, 1010, 2000, 0, 0); at(8, 1, 3000, 2500, 0, 0); at(50, 0, 0, 0, 0, 0); puts(""); /* drag */
    at(16, 1, 5000, 5000, 0, 0); at(40, 2, 5000, 5000, 6000, 5000); at(16, 2, 5000, 6000, 6000, 6000);
    at(80, 1, 5000, 6000, 0, 0); at(50, 0, 0, 0, 0, 0); puts("");                                               /* scroll */
    at(8, 1, 7000, 7000, 0, 0); at(60, 2, 7000, 7000, 9000, 7000); at(200, 0, 0, 0, 0, 0); puts("");            /* two-finger tap */
    int32_t zero[2] = {0};
    Tb371fcPointerReport r;
    printf("%d\n", tb371fc_pointer_step(&p, 0, zero, zero, now, &r));
    return 0;
}
"""


class Pointer(unittest.TestCase):
    def test_gestures(self):
        compiler = shutil.which("clang") or shutil.which("cc")
        self.assertTrue(compiler)
        with tempfile.TemporaryDirectory() as folder:
            source, program = pathlib.Path(folder, "t.c"), pathlib.Path(folder, "t")
            source.write_text(PROGRAM)
            subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{ROOT}/package/Tb371fcInput", str(source), "-o",
                            str(program)], check=True)
            tap, drag, scroll, second, idle = subprocess.run([str(program)], check=True, capture_output=True,
                                                             text=True).stdout.splitlines()
        self.assertEqual(tap.split(), ["0,0,0,1000,2000", "1,0,0,1000,2000", "0,0,0,1000,2000"])
        # pressed where the finger came down; a tremble does not move it
        self.assertEqual(drag.split(), ["1,0,0,1000,2000", "1,0,0,3000,2500", "0,0,0,3000,2500"])
        # 1000 units are 56 pixels, 4 steps; no button, and the finger left behind does nothing
        self.assertEqual(scroll.split(), ["0,0,0,5000,5000", "0,-4,0,5000,5000"])
        self.assertEqual(second.split(), ["0,0,0,7000,7000", "2,0,0,7000,7000", "0,0,0,7000,7000"])
        self.assertEqual(idle, "0")


if __name__ == "__main__":
    unittest.main()
