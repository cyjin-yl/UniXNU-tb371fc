#!/usr/bin/env python3
"""Host-only: the GPU level voted at power-on is the top one the speed fuse allows, in the table the GMU gets."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GMU = ROOT / "drivers/A650Gmu"
FIRMWARE = ROOT / "drivers/AdrenoFirmware"
PROBE = ROOT / "package/Tb371fcGpu/GpuProbe.cpp"

C = r'''
#undef NDEBUG
#include "A650Gmu.h"
#include <assert.h>
#include <string.h>

/* The HFI transport is AArch64 only: these stand-ins record the one message A650GmuPowerGx sends. */
static uint32_t sent_id, sent[3];
AdrenoHfiStatus AdrenoHfiExchange(AdrenoHfi *h, unsigned id, const uint32_t *p, size_t n, unsigned budget, int (*wait)(void *),
                                  uint32_t *out, size_t capacity, size_t *count, uint32_t *error) {
    (void)h; (void)budget; (void)wait; (void)out; (void)capacity;
    assert(n == 3); sent_id = id; memcpy(sent, p, sizeof sent); *count = 0; *error = 0;
    return AdrenoHfiSuccess;
}
AdrenoHfiStatus AdrenoHfiInitializeStopped(AdrenoHfi *h, volatile uint32_t *s, size_t n, uint64_t iova, void *c, int (*f)(void *)) {
    (void)h; (void)s; (void)n; (void)iova; (void)c; (void)f; return AdrenoHfiInvalid;
}
AdrenoHfiStatus AdrenoHfiPoll(AdrenoHfi *h, uint32_t *p, size_t n, size_t *w, uint32_t *e) {
    (void)h; (void)p; (void)n; (void)w; (void)e; return AdrenoHfiInvalid;
}
AdrenoHfiStatus AdrenoHfiSend(AdrenoHfi *h, unsigned id, const uint32_t *p, size_t n, uint32_t *header) {
    (void)h; (void)id; (void)p; (void)n; (void)header; return AdrenoHfiInvalid;
}
static int rd(void *c, unsigned w, size_t at, uint32_t *v) {(void)c; (void)w; (void)at; *v = 1u << 31; return 0;}   /* OOB ack, GX on */
static int wr(void *c, unsigned w, size_t at, uint32_t v) {(void)c; (void)w; (void)at; (void)v; return 0;}
static int barrier(void *c) {(void)c; return 0;}

/* An ARC level list with every level the table asks for, as 16-bit words. */
static const uint8_t arc[] = {0,0, 48,0, 64,0, 128,0, 144,0, 192,0, 224,0, 0,1, 64,1};

int main(void) {
    AdrenoHfiStartupConfig c;
    assert(A650GmuBuildStartup(arc, sizeof arc, arc, sizeof arc, arc, sizeof arc,
                               0x50000, 0x50004, 0x50008, 0x5000c, &c) == AdrenoHfiStartupSuccess);
    uint32_t id, words[159]; size_t count;
    assert(AdrenoHfiStartupEncode(&c, AdrenoHfiStagePerformance, &id, words, 159, &count) == AdrenoHfiStartupSuccess);
    /* The message's GPU entries are {vote, acd, kHz}: slowest first, so level 1 is 305 MHz and level 7 is 670 MHz. */
    static const uint32_t khz[8] = {0, 305000, 400000, 441600, 490000, 525000, 587000, 670000};
    assert(words[0] == 8);
    for (unsigned i = 0; i < 8; ++i) {
        assert(words[4 + 3 * i] == khz[i]);
        assert(A650GmuGpuHz(i) == khz[i] * 1000ull);
    }
    assert(A650GmuGpuHz(8) == 0);

    /* Linux: fuse -> bin -> opp-supported-hw. Unknown fuses count as bin 0; an unread fuse gets what every bin has. */
    static const struct {uint32_t fuse, top_khz;} bins[] = {
        {0, 587000}, {1, 670000}, {2, 670000}, {3, 525000}, {4, 587000}, {7, 587000}, {A650_GPU_FUSE_UNREAD, 525000}};
    for (unsigned i = 0; i < sizeof bins / sizeof *bins; ++i) {
        const unsigned top = A650GmuGpuLevel(bins[i].fuse, 0);
        assert(khz[top] == bins[i].top_khz);
        assert(A650GmuGpuLevel(bins[i].fuse, 1) == 1);      /* a lower request is kept */
        assert(A650GmuGpuLevel(bins[i].fuse, 7) == top);    /* a higher one is limited */
        assert(A650GmuGpuLevel(bins[i].fuse, 8) == top);

        /* The vote is {ack, table row, bandwidth}: the row must hold the clock we chose. */
        A650GmuDevice d; A650GmuGxResult r;
        memset(&d, 0, sizeof d);
        d.io = (A650GmuIo){0, {A650_GMU_CORE_BYTES, A650_GMU_RSCC_BYTES, A650_GMU_PDC_BYTES}, rd, wr, barrier};
        d.startup.completed = 1;
        assert(A650GmuPowerGx(&d, top, &r) == A650GmuSuccess && r.gx_on);
        assert(sent_id == 30 && sent[0] == 1 && words[4 + 3 * sent[1]] == bins[i].top_khz);
    }
    /* Byte 0x19b bits 7:5 of the word at 0x198; the other bytes do not count. */
    assert(A650_GPU_FUSE(0x40000000u) == 2 && A650_GPU_FUSE(0x3fffffffu) == 1 && A650_GPU_FUSE(0x00000020u) == 0);
    return 0;
}
'''


class GpuClockLevel(unittest.TestCase):
    def test_level_choice_and_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, binary = Path(tmp) / "level.c", Path(tmp) / "level"
            source.write_text(C)
            units = [GMU / "A650Gmu.c", *(p for p in sorted(FIRMWARE.glob("*.c")) if p.name != "AdrenoHfi.c")]
            subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(GMU), "-I",
                            str(FIRMWARE), str(source), *map(str, units), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_probe_votes_the_chosen_level(self):
        text = PROBE.read_text()
        body = text[text.index("void gxOn() {"):]
        body = body[:body.index("\n}\n")]
        self.assertIn("unsigned requested = 0;", body)
        self.assertIn("const unsigned perf = A650GmuGpuLevel(fuse, requested);", body)
        self.assertIn("A650GmuPowerGx(&gDevice, perf, &g)", body)
        self.assertEqual((GMU / "A650Gmu.h").read_bytes(), (PROBE.parent / "A650Gmu.h").read_bytes())


if __name__ == "__main__":
    unittest.main()
