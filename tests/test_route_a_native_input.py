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

PAD = r"""
#include "Tb371fcTouchpad.h"
#include <stdio.h>
static Tb371fcTouchpad p;
static Tb371fcTouchpadFrame raw;
static uint64_t now = 1000;
static int busy, behind;
static void put(const Tb371fcTouchpadReport *r) {printf("%u:%d,%d:%d,%d:%u ", r->buttons, r->dx, r->dy, r->wheel, r->pan, r->swipe);}
/* n fingers, 300 units apart, from x, y; the report as the cover sends it */
static void at(unsigned button, unsigned n, int x, int y)
{
    uint8_t wire[29] = {3, (uint8_t)(button | n << 4)};
    Tb371fcTouchpadFrame f;
    Tb371fcTouchpadReport r;
    for (unsigned i = 0; i < n; ++i) {
        const int fx = x + 300 * (int)i;
        const uint8_t c[5] = {(uint8_t)(3 | i << 4), (uint8_t)fx, (uint8_t)(fx >> 8), (uint8_t)y, (uint8_t)(y >> 8)};
        for (unsigned j = 0; j < 5; ++j) wire[4 + 5 * i + j] = c[j];
    }
    if (!tb371fc_touchpad_decode(wire, sizeof(wire), &f)) {puts("refused"); return;}
    f.scan = (uint16_t)(now * 10 - behind);
    raw = f;
    if (!tb371fc_touchpad_fresh(&p, &f, now)) {printf("old "); return;}
    busy = tb371fc_touchpad_step(&p, &f, now, &r);
    if (busy & 1) put(&r);
    now += 8;
}
static void quiet(void)
{
    int pan = 0, wheel = 0, steps = 0;
    Tb371fcTouchpadReport r;
    for (; busy & 2; ++steps, now += 8) {
        const int result = tb371fc_touchpad_step(&p, &p.last, now, &r);
        busy = result;
        if (!(result & 1)) continue;
        if (r.wheel || r.pan) {pan += r.pan; wheel += r.wheel;} else put(&r);
    }
    if (steps > 10) printf("| %d %d %d", wheel, pan, steps);
    puts("");
    now += 500;
}
int main(void)
{
    at(0, 1, 500, 500); at(0, 1, 505, 500); at(0, 0, 0, 0); quiet();                           /* tap */
    at(0, 2, 500, 500); at(0, 2, 503, 500); at(0, 0, 0, 0); quiet();                           /* two-finger tap */
    at(0, 1, 500, 500); at(0, 1, 540, 500); at(0, 1, 560, 510); at(0, 0, 0, 0); quiet();       /* move */
    at(0, 2, 500, 500); at(0, 2, 500, 540); at(0, 2, 500, 560); for (int i = 0; i < 30; ++i) at(0, 2, 500, 560);
    at(0, 1, 500, 560); at(0, 1, 560, 560); at(0, 0, 0, 0); quiet();                           /* scroll that stops, one finger stays */
    for (int i = 0; i < 12; ++i) at(0, 2, 500, 500 + 40 * i);
    puts(""); at(0, 0, 0, 0); quiet();                                                         /* a quick stroke runs out */
    at(1, 1, 500, 500); at(1, 2, 500, 500); at(1, 2, 540, 500); at(1, 2, 560, 500); at(0, 2, 560, 500); at(0, 0, 0, 0); quiet();  /* drag */
    at(0, 2, 500, 500); at(1, 2, 500, 500); at(0, 2, 500, 500); at(0, 0, 0, 0); quiet();       /* right button */
    for (int i = 0; i < 12; ++i) at(0, 3, 900 - 60 * i, 500);
    at(0, 0, 0, 0); quiet();                                                                   /* three fingers to the left */
    at(0, 1, 500, 500); at(0, 1, 600, 500); at(0, 1, 620, 500);
    behind = 200; at(0, 1, 500, 500); behind = 0;                                              /* an old report again */
    now += 60; at(0, 1, 300, 500); at(0, 1, 320, 500); at(0, 0, 0, 0); quiet();                /* lifted without a word */
    at(0, 1, 500, 500); at(0, 1, 600, 500); at(0, 1, 620, 500); at(0, 1, 2400, 1500); at(0, 1, 640, 500); at(0, 1, 660, 500);
    at(0, 0, 0, 0); quiet();                                                                   /* one frame from nowhere */
    at(0, 1, 500, 500); at(0, 1, 600, 500); at(0, 1, 620, 500); at(0, 1, 1100, 500);
    tb371fc_touchpad_step(&p, &raw, now, &(Tb371fcTouchpadReport){0}); at(0, 1, 800, 500); at(0, 1, 820, 500);
    at(0, 0, 0, 0); quiet();                                                                   /* and one that is not so far off */
    at(0, 1, 500, 500); at(0, 1, 600, 500); at(0, 1, 620, 500); at(0, 1, 1700, 500); at(0, 1, 1720, 500); at(0, 1, 1740, 500);
    at(0, 0, 0, 0); quiet();                                                                   /* the finger is really there */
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

    def test_touchpad(self):
        compiler = shutil.which("clang") or shutil.which("cc")
        with tempfile.TemporaryDirectory() as folder:
            source, program = pathlib.Path(folder, "t.c"), pathlib.Path(folder, "t")
            source.write_text(PAD)
            subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{ROOT}/package/Tb371fcInput", str(source), "-o",
                            str(program)], check=True)
            lines = subprocess.run([str(program)], check=True, capture_output=True, text=True).stdout.splitlines()
        tap, second, move, scroll, stroke, run_out, drag, right, swipe, back, jump, near, there = lines
        self.assertEqual(tap.split(), ["1:0,0:0,0:0", "0:0,0:0,0:0"])
        self.assertEqual(second.split(), ["2:0,0:0,0:0", "0:0,0:0,0:0"])
        self.assertEqual(move.split(), ["0:20,10:0,0:0"])
        # no run-out after the fingers stood still, and the one left over does not move the pointer
        self.assertEqual(scroll.split(), ["0:0,0:-20,0:0"])
        self.assertEqual(set(stroke.split()), {"0:0,0:-40,0:0"})
        wheel, pan, steps = (int(v) for v in run_out.split("|")[1].split())
        self.assertTrue(-2500 < wheel < -800 and not pan and steps < 300, run_out)
        self.assertEqual(drag.split(), ["1:0,0:0,0:0", "1:20,0:0,0:0", "0:0,0:0,0:0"])
        self.assertEqual(right.split(), ["2:0,0:0,0:0", "0:0,0:0,0:0"])
        self.assertEqual(swipe.split(), ["0:0,0:0,0:3"])
        self.assertEqual(back.split(), ["0:20,0:0,0:0", "old", "0:20,0:0,0:0"])
        self.assertEqual(jump.split(), ["0:20,0:0,0:0"] * 3)
        self.assertEqual(near.split(), ["0:20,0:0,0:0", "0:180,0:0,0:0", "0:20,0:0,0:0"])
        self.assertEqual(there.split(), ["0:20,0:0,0:0"] * 2)


if __name__ == "__main__":
    unittest.main()
