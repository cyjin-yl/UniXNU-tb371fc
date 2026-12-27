# SPDX-License-Identifier: GPL-2.0-or-later
"""TB371FC full-frame copy, A650 2D blit and dual-mixer linear scanout.

Set ROUTE_A_SCANOUT_QEMU to a cyjin-yl/qemu-tb371fc source tree at
b1d84f5d5efbe820af6846669a54448e4ada13f1. No guest files or network needed.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from route_a_qemu_platform import HW_BOOT_VIDEO

# Standalone GPL-2.0-or-later DPU and MIT A650 sources. Compile in place, never vendor them.
PINS = {
    "hw/display/qcom-adreno-a2d.c": "57825d352a8e2bc74573245f389d5ba1b20b4825f2ab365ef1e0189899ac1802",
    "hw/display/qcom-adreno-raster.c": "2d1b2bf5a576a4e560638e8dc4f9025f63e143b8401540554b36f496ee01135a",
    "hw/display/qcom-dpu-linear-core.c": "b32377063b21234b9c6aec82498d6c9b6ae934679ac064f7dff736be8a8b0519",
    "hw/display/qcom-dpu-sspp.c": "515c080578c67509122c1bf842ab30d7fc1d6e79db7cfadc878ecd2966d1548c",
    "include/hw/display/qcom-adreno-a2d.h": "bae4e328a90a73db5e8300436bed8b688c1e6be21d36880ab99abf5cceebdb38",
    "include/hw/display/qcom-adreno-ir3.h": "37ad610ccaef0dd38f35f516ebd973ca53abbb55608762b85cddd708426735d8",
    "include/hw/display/qcom-adreno-raster.h": "dc4143a128daf8289226768ad366cd5c8f22a7b032e41c0d9d25274af4ac002c",
    "include/hw/display/qcom-adreno-sp.h": "a74a69a7c135ffae2df30683296710dbd35a12a63bcaae89443d87c757f9408d",
    "include/hw/display/qcom-dpu-linear.h": "5d8a04bedd9d7b4129ee95b2aa7f3fcd1139507e6df9ce4d4620f6a445a46874",
    "include/hw/display/qcom-dpu-sspp.h": "50ce723ccff2f5ffac60156d4a39a96e14c3303072cade8aa849c877432cd68f",
}


def clean_loop():
    # Run the frontend's address walk. Instrument only the two ARM operations.
    text = (ROOT / "drivers/AdrenoMetal/NativeBridgeMetalFrontend.mm").read_text()
    start = text.index("static void cleanToCoherency(uintptr_t start,size_t bytes) {")
    body = text[start:text.index("\n}", start) + 2]
    return body.replace('__asm__ volatile("dc cvac, %0"::"r"(at):"memory")', 'clean_line(at)').replace(
        '__asm__ volatile("dsb sy":::"memory")', 'finish_clean()')


CACHE = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "MobileFramebufferDpuFlip.h"

enum { W = 2944, H = 1840, ROW = W * 4, PITCH = ROW + 64, PIXELS = W * H };
static _Alignas(64) uint32_t cpu[H][PITCH / 4];
static uint8_t visible[H][PITCH];
static size_t cleaned;
static int ready;

static void clean_line(uintptr_t line) {
    assert(!ready && line == (uintptr_t)cpu + cleaned && cleaned < sizeof cpu);
    memcpy((uint8_t *)visible + cleaned, (void *)line, 64);
    cleaned += 64;
}
static void finish_clean(void) {
    assert(!ready && cleaned == sizeof cpu);
    ready = 1;
}
''' + clean_loop() + r'''

static uint32_t pattern(unsigned x, unsigned y) {
    /* Distinct RGB for each position, varying ignored X, including both sides of the seam. */
    return (x + y * W) ^ 0x00712b93u ^ ((x ^ y) << 24);
}
static void publish_source(void) {
    memset(cpu, 0xa5, sizeof cpu);
    for (unsigned y = 0; y < H; ++y)
        for (unsigned x = 0; x < W; ++x) cpu[y][x] = pattern(x, y);
    assert(memcmp(visible, cpu, ROW));
    cleanToCoherency((uintptr_t)cpu, sizeof cpu);
    assert(ready && !memcmp(visible, cpu, sizeof cpu));
}
'''

MODEL = r'''
#include "hw/display/qcom-adreno-a2d.h"
#include "hw/display/qcom-dpu-linear.h"
#define BOOT 0x9c000000u
#define FLIP 0xd0000000u
#define SRC  0x100000000ull
static uint32_t boot[H][W], gpu[H][PITCH / 4], regs[0xb4cd];
static uint8_t rgba[H][W][4];
static QcomDpuLinear hw;
static Tb371fcDpuState dpu;
static const Tb371fcRect full = {0, 0, W, H};

static bool reg_read(void *ctx, uint32_t reg, uint32_t *value) {
    if (!adreno_a2d_register_known(reg) || reg >= sizeof regs / sizeof *regs) return false;
    *value = ((uint32_t *)ctx)[reg];
    return true;
}
static bool gpu_read(void *ctx, uint64_t va, void *p, size_t n,
                     AdrenoSPAccessIntent intent, uint32_t *checked) {
    (void)ctx;
    if (!ready || intent != ADRENO_SP_DATA_READ || va < SRC || n > sizeof visible ||
        va - SRC > sizeof visible - n || (va - SRC) % PITCH + n > ROW) return false;
    memcpy(p, (uint8_t *)visible + (va - SRC), n);
    *checked = ADRENO_SP_CHECKED_READ;
    return true;
}
static bool gpu_write(void *ctx, uint64_t va, const void *p, size_t n,
                      AdrenoSPAccessIntent intent, uint32_t *checked, size_t *done) {
    (void)ctx;
    if (intent != ADRENO_SP_DATA_WRITE || va < FLIP || n > sizeof gpu ||
        va - FLIP > sizeof gpu - n || (va - FLIP) % PITCH + n > ROW) return false;
    memcpy((uint8_t *)gpu + (va - FLIP), p, n);
    *checked = ADRENO_SP_CHECKED_WRITE;
    *done = n;
    return true;
}
static void blit(void) {
    const AdrenoSPOps ops = {.read_reg = reg_read, .read_gpu = gpu_read, .write_gpu = gpu_write};
    AdrenoA2DResult result;
    memset(gpu, 0x5a, sizeof gpu);
    /* Linear FMT6_8_8_8_8_UNORM, no component swap. A2D pitches are in 64-byte units. */
    regs[0x8c00] = regs[0x8400] = 0xf00000 | (48 << 8);
    regs[0x8c17] = 48;
    regs[0x8c18] = FLIP;
    regs[0x8c1a] = PITCH >> 6;
    regs[0xacc0] = 0xf000 | (48 << 3);
    regs[0x8406] = ((H - 1) << 16) | (W - 1);
    regs[0x8402] = (W - 1) << 8;
    regs[0x8404] = (H - 1) << 8;
    regs[0xb4c0] = 0x500000 | 48;
    regs[0xb4c1] = (H << 15) | W;
    regs[0xb4c3] = SRC >> 32;
    regs[0xb4c4] = (PITCH >> 6) << 9;
    assert(adreno_a2d_blit(&ops, regs, &result) == ADRENO_A2D_COMPLETE);
    assert(result.pixels == PIXELS && result.bytes_written == sizeof boot);
    for (unsigned y = 0; y < H; ++y) {
        assert(!memcmp(gpu[y], cpu[y], ROW));
        for (unsigned x = W; x < PITCH / 4; ++x) assert(gpu[y][x] == 0x5a5a5a5a);
    }
}

static void program(unsigned off, uint32_t value) {
    assert(!qcom_dpu_linear_write(&hw, off, value));
}
static void setup(void) {
    qcom_dpu_linear_reset(&hw);
    program(0x12f4, 1); /* split video */
    for (unsigned i = 0; i < 2; ++i) {
        unsigned pipe = 0x5000 + 0x2000 * i, lm = 0x45000 + i * 0x1000;
        unsigned intf = 0x6b800 + 0x800 * i, ht = W / 2 + 4;
        program(pipe, (H << 16) | (W / 2));
        program(pipe + 0xc, (H << 16) | (W / 2));
        program(pipe + 0x10, i * W / 2);
        program(pipe + 0x14, BOOT + i * ROW / 2);
        program(pipe + 0x24, ROW);
        program(pipe + 0x30, 0x236ff);
        program(pipe + 0x34, 0x03020001);
        program(0x2000 + i * 4, (1u << 24) | (1u << (3 * i))); /* VIGi at base stage */
        program(lm, i << 31);
        program(lm + 4, (H << 16) | (W / 2));
        program(intf + 8, (ht << 16) | 1);
        program(intf + 0xc, ht * (H + 2));
        program(intf + 0x14, ht);
        program(intf + 0x1c, ht);
        program(intf + 0x24, ht * (H + 1) - 1);
        program(intf + 0x3c, ((W / 2 + 1) << 16) | 2);
        program(intf + 0x90, 0x213f);
        program(intf + 0xa8, 3);
        program(intf + 0x25c, i);
    }
    program(0x20f4, 6);
    program(0x2110, 6);
    program(0x2018, 0x800200c3u); /* INTF, CTL, LM0/1 and VIG0/1 */
    program(0x6b800, 1);
    program(0x6c000, 1);
}

static unsigned barriers;
static bool read32(void *ctx, uint32_t off, uint32_t *out) {
    return !qcom_dpu_linear_read(ctx, off, out);
}
static bool write32(void *ctx, uint32_t off, uint32_t value) {
    if (off == 0x2018) assert(barriers == 1 && value == 3);
    else assert(!barriers);
    return !qcom_dpu_linear_write(ctx, off, value);
}
static void barrier(void *ctx) {
    uint32_t pending;
    assert(read32(ctx, 0x2018, &pending));
    assert((pending & 3) == (barriers ? 3u : 0u));
    ++barriers;
}
static const Tb371fcDpuOps ops = {read32, write32, barrier};

static size_t dma_read(void *ctx, uint64_t address, void *out, size_t n) {
    const bool flip = address >= FLIP;
    const uint64_t offset = address - (flip ? FLIP : BOOT);
    const size_t pitch = flip ? PITCH : ROW;
    if (n != 4 || offset >= H * pitch || offset % pitch + n > ROW) return 0;
    if (ctx && address == *(uint64_t *)ctx) return 0;
    memcpy(out, (flip ? (uint8_t *)gpu : (uint8_t *)boot) + offset, n);
    return n;
}
static void scan(bool flipped, bool latch, bool fault) {
    QcomDpuLinearLayout layout;
    QcomDpuSsppResult result;
    const QcomDpuSsppOps dma = {.dma_read = dma_read};
    assert(!qcom_dpu_linear_layout(&hw, &layout));
    assert(layout.width == W && layout.height == H && layout.interfaces == 6);
    assert(layout.half_width[0] == W / 2 && layout.half_width[1] == W / 2);
    if (latch) qcom_dpu_linear_latch(&hw);
    uint64_t last = FLIP + (H - 1) * PITCH + ROW - 4;
    const int rc = qcom_dpu_linear_render(&hw, &dma, fault ? &last : NULL,
                                          &layout, &rgba[0][0][0], sizeof rgba, &result);
    if (fault) {
        assert(rc && result.fault_address == last && result.dma_bytes_read == sizeof boot - 4);
    } else {
        assert(!rc && result.dma_bytes_read == sizeof boot && result.pixels_read == PIXELS);
        for (unsigned y = 0; y < H; ++y) {
            for (unsigned x = 0; x < W; ++x) {
                uint32_t expected = pattern(x, y) ^ (flipped ? 0 : 0xffffffu);
                const uint8_t *pixel = rgba[y][x];
                assert(pixel[0] == (uint8_t)(expected >> 16) && pixel[1] == (uint8_t)(expected >> 8));
                assert(pixel[2] == (uint8_t)expected && pixel[3] == 255);
            }
        }
    }
    if (latch) qcom_dpu_linear_boundary(&hw, layout.interfaces, !rc);
}
int main(void) {
    for (unsigned y = 0; y < H; ++y)
        for (unsigned x = 0; x < W; ++x) boot[y][x] = pattern(x, y) ^ 0xffffffu;
    setup();
    scan(false, true, false);
    /* Same SRC_FORMAT, different UNPACK. A BGRA page flip would swap red and blue. */
    program(0x7034, 0x03010002);
    assert(!tb371fc_dpu_probe(&dpu, &ops, &hw, BOOT, ROW, W, H));
    program(0x7034, 0x03020001);
    assert(tb371fc_dpu_probe(&dpu, &ops, &hw, BOOT, ROW, W, H));
    publish_source();
    blit();
    assert(tb371fc_dpu_can_flip(&dpu, 1, 0x42475241, W, H, PITCH, FLIP, sizeof gpu, &full, &full));
    assert(tb371fc_dpu_commit_flip(&dpu, &ops, &hw, FLIP, PITCH));
    assert(barriers == 2 && tb371fc_dpu_flip_pending(&dpu, &ops, &hw));
    scan(false, false, false); /* queued addresses have no effect on active fetch */
    scan(true, true, false);
    assert(!tb371fc_dpu_flip_pending(&dpu, &ops, &hw));
    scan(true, true, true); /* last pixel fails, both counters still advance */
    uint32_t status;
    assert(read32(&hw, 0x1014, &status) && (status & 0x14000000u) == 0x14000000u);
    barriers = 0;
    assert(tb371fc_dpu_restore_boot_fb(&dpu, &ops, &hw));
    assert(barriers == 2 && tb371fc_dpu_flip_pending(&dpu, &ops, &hw));
    scan(true, false, false);
    scan(false, true, false);
    assert(!tb371fc_dpu_flip_pending(&dpu, &ops, &hw));
    for (unsigned i = 0; i < 2; ++i)
        assert(read32(&hw, 0x6b8ac + i * 0x800, &status) && status == 4);
    return 0;
}
'''


class ScanoutConsistency(unittest.TestCase):
    def compile_run(self, body, *extra):
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "scanout"
            subprocess.run(["cc", "-std=c11", "-O2", "-I", ROOT / "package/Tb371fcDisplay",
                            "-x", "c", "-", *extra, "-o", program], input=CACHE + body,
                           text=True, check=True, timeout=60)
            subprocess.run([program], check=True, timeout=30)

    def test_clean_and_cpu_copy_to_boot_mode(self):
        self.assertEqual(HW_BOOT_VIDEO, (0x9c000001, 1, 11776, 2944, 1840, 32))
        self.compile_run(r'''
int main(void) {
    static uint32_t panel[H][W];
    const Tb371fcRect full = {0, 0, W, H};
    publish_source();
    assert(tb371fc_copy_layer(&panel[0][0], ROW, W, H, (uint8_t *)cpu, sizeof cpu,
                              PITCH, W, H, 0x42475241, &full, &full, false));
    for (unsigned y = 0; y < H; ++y) assert(!memcmp(panel[y], visible[y], ROW));
    return 0;
}
''', "-Wall", "-Wextra", "-Werror")

    def test_a650_blit_dual_lm_flip_and_restore(self):
        tree = os.environ.get("ROUTE_A_SCANOUT_QEMU")
        if not tree:
            self.skipTest("set ROUTE_A_SCANOUT_QEMU to the pinned qemu-tb371fc sources")
        root = Path(tree)
        for name, digest in PINS.items():
            self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(), digest, name)
        self.compile_run(MODEL, "-I", root / "include", "-DQCOM_DPU_LINEAR_STANDALONE",
                         "-DQCOM_DPU_SSPP_STANDALONE", "-ffunction-sections", "-Wl,--gc-sections",
                         *(root / name for name in PINS if name.endswith(".c")), "-lm")


if __name__ == "__main__":
    unittest.main()
