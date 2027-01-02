# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The layer copy of the macOS display service, and the rules for imports bound by symbol name."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import route_a_native_display as display
import route_a_native_provider_imports as imports

COPY = r"""
#include "MobileFramebufferCopy.h"
#include <assert.h>
/* Scalar reference: round the scaled background channel, then saturate the sum. */
static uint32_t reference_over(uint32_t below, uint32_t pixel) {
    uint32_t out = 0;
    for (unsigned shift = 0; shift < 24; shift += 8) {
        uint32_t channel = ((pixel >> shift) & 255) +
            (((below >> shift) & 255) * (255 - (pixel >> 24)) + 127) / 255;
        out |= (channel > 255 ? 255 : channel) << shift;
    }
    return out;
}

static void test_blend(void) {
    /* Exhaust every combination of alpha, foreground and background channel.
       Permute each lane differently to expose a carry between packed channels. */
    for (uint32_t a = 0; a < 256; ++a)
        for (uint32_t bg = 0; bg < 256; ++bg)
            for (uint32_t fg = 0; fg < 256; ++fg) {
                uint32_t below = 0xcd000000u | (bg << 16) | ((bg ^ 85) << 8) | (255 - bg);
                uint32_t pixel = (a << 24) | ((fg ^ 170) << 16) | ((255 - fg) << 8) | fg;
                assert(tb371fc_over(below, pixel) == reference_over(below, pixel));
            }
}

static void test_patch_blend(void) {
    /* Padded source and panel rows. Vary both the vector count and the tail.
       The clipped overlay starts inside the patch and extends beyond its right edge. */
    enum {BGRA = 0x42475241, STRIDE = 83, WIDTH = 78, HEIGHT = 7, N = STRIDE * HEIGHT};
    uint32_t base[N], overlay[N], screen[N], scratch[N], expected[N];
    for (unsigned i = 0; i < N; ++i) {
        base[i] = 0x99000000u | ((i * 0xc58397u) & 0xffffffu);
        const uint32_t pixels[] = {0, 0xff123456u, 0x00ffffffu, 0x80800012u,
            0x01000001u, 0x7f00ffffu, 0xfe808080u, i * 0x319caf25u};
        overlay[i] = pixels[i % 8];
    }
    for (unsigned w = 1; w <= 67; ++w) {
        for (unsigned i = 0; i < N; ++i) expected[i] = screen[i] = scratch[i] = 0xdeadbeefu;
        const Tb371fcRect area = {3, 1, w + 2, 4};
        Tb371fcLayer layers[] = {
            {(const uint8_t *)base, sizeof base, STRIDE * 4, WIDTH, HEIGHT, BGRA,
             {0, 0, WIDTH, HEIGHT}, {0, 0, WIDTH, HEIGHT}},
            {(const uint8_t *)overlay, sizeof overlay, STRIDE * 4, WIDTH, HEIGHT, BGRA,
             {1, 2, w + 1, 3}, {5, 2, w + 1, 3}}
        };
        for (unsigned y = 1; y < 5; ++y)
            for (unsigned x = 3; x < w + 5; ++x) {
                unsigned i = STRIDE * y + x;
                expected[i] = y < 2 || x < 5 ? base[i] : reference_over(base[i], overlay[i - 4]);
            }
        unsigned room = area.width * area.height;
        assert(tb371fc_patch(screen, STRIDE * 4, WIDTH, HEIGHT, scratch, room, layers, 2, &area));
        for (unsigned i = 0; i < N; ++i) assert(screen[i] == expected[i]);
        assert(scratch[room] == 0xdeadbeefu);
        /* Invalid row extent must be rejected before any panel write. */
        layers[1].size--;
        screen[STRIDE + 3] = 0xaa;
        assert(!tb371fc_patch(screen, STRIDE * 4, WIDTH, HEIGHT, scratch, room, layers, 2, &area));
        assert(screen[STRIDE + 3] == 0xaa);
    }
}

int main(void) {
    test_blend();
    test_patch_blend();
    enum {BGRA = 0x42475241};
    uint32_t screen[4 * 3] = {0}, surface[3 * 2] = {0xff010203, 0x80400000, 0, 4, 5, 6};
    const Tb371fcRect all = {0, 0, 3, 2}, corner = {1, 1, 3, 2}, outside = {2, 1, 3, 2}, one = {1, 0, 1, 1}, scaled = {0, 0, 2, 2};
    #define COPY(format, stride, size, source, target, blend) tb371fc_copy_layer(screen, 16, 4, 3, (const uint8_t *)surface, \
        size, stride, 3, 2, format, &source, &target, blend)
    assert(COPY(BGRA, 12, 24, all, corner, false));
    assert(screen[4] == 0 && screen[5] == 0xff010203 && screen[7] == 0 && screen[9] == 4 && screen[11] == 6 && screen[3] == 0);
    /* Opaque overlays clear the X byte. Transparent black must also clear it.
       Pixels outside the target stay untouched. */
    screen[0] = 0x12345678;
    screen[5] = screen[7] = 0xdeadbeef;
    assert(COPY(BGRA, 12, 24, all, corner, true));
    assert(screen[5] == 0x00010203 && screen[7] == 0x00adbeef && screen[0] == 0x12345678 && screen[8] == 0);
    /* premultiplied: half of what is below stays */
    screen[0] = 0x00806040;
    assert(COPY(BGRA, 12, 24, one, one, false) && screen[1] == 0x80400000);
    screen[1] = 0x00806040;
    assert(COPY(BGRA, 12, 24, one, one, true) && screen[1] == 0x00803020);
    assert(!COPY(BGRA, 12, 24, all, outside, false) && !COPY(BGRA, 12, 24, all, scaled, false));
    assert(!COPY(BGRA, 12, 23, all, all, false) && !COPY(BGRA, 8, 24, all, all, false) && !COPY(BGRA + 1, 12, 24, all, all, false));
    /* half floats, red first: 0, 0.5, 1 and 2 */
    const uint64_t half[1] = {0x3c00400038000000ull};
    const Tb371fcRect pixel = {0, 0, 1, 1};
    assert(tb371fc_copy_layer(screen, 16, 4, 3, (const uint8_t *)half, 8, 8, 1, 1, 0x52476841, &pixel, &pixel, false));
    assert(screen[0] == 0xff0080ff && tb371fc_half(0x3bff) == 255 && tb371fc_half(0x1c04) == 1 && tb371fc_half(0xbc00) == 0);
    assert(tb371fc_copy_layer(screen, 16, 4, 3, (const uint8_t *)half, 8, 8, 1, 1, 0x52476841, &pixel, &pixel, true));
    assert(screen[0] == 0x000080ff);
    assert(tb371fc_swap_is_older(671, 674) && !tb371fc_swap_is_older(675, 674) && !tb371fc_swap_is_older(674, 674) && !tb371fc_swap_is_older(1, 674));
    assert(tb371fc_swap_is_older(0xffffffff, 1) && !tb371fc_swap_is_older(1, 0xffffffff));
    /* The pointer's area is shown with all its layers at once, and the GPU gets what is around it. */
    uint32_t below[4 * 3], arrow[4] = {0xff00aa00, 0, 0x80000000, 0xff0000bb}, scratch[12];
    for (unsigned i = 0; i < 12; ++i) {below[i] = 0x00101010 * (i + 1); screen[i] = 0x77;}
    Tb371fcLayer layers[2] = {{(const uint8_t *)below, sizeof below, 16, 4, 3, BGRA, {0, 0, 4, 3}, {0, 0, 4, 3}},
        {(const uint8_t *)arrow, sizeof arrow, 8, 2, 2, BGRA, {0, 0, 2, 2}, {2, 1, 2, 2}}};
    const Tb371fcRect area = {1, 1, 2, 9};
    assert(tb371fc_patch(screen, 16, 4, 3, scratch, 12, layers, 2, &area));
    assert(screen[5] == below[5] && screen[6] == 0x0000aa00 && screen[9] == below[9] && screen[10] == tb371fc_over(below[10], 0x80000000));
    assert(screen[4] == 0x77 && screen[7] == 0x77 && screen[1] == 0x77 && screen[11] == 0x77);
    assert(!tb371fc_patch(screen, 16, 4, 3, scratch, 3, layers, 2, &area));
    Tb371fcRect both;
    const Tb371fcRect old = {0, 0, 32, 32}, close = {3, 4, 32, 32}, far = {160, 160, 32, 32};
    assert(tb371fc_merge_patches(&old, &close, 65536, &both));
    assert(both.width == 35 && both.height == 36);
    assert(!tb371fc_merge_patches(&old, &close, 1024, &both));
    assert(!tb371fc_merge_patches(&old, &far, 65536, &both));
    assert(both.width * both.height == 36864);
    const Tb371fcRect none = {0};
    assert(tb371fc_merge_patches(&old, &none, 1024, &both));
    assert(both.width == 32 && both.height == 32);
    /* Moving a 2x2 pointer diagonally. Composing separately gives the same
       screen as drawing the whole region, including the gap. */
    const Tb371fcRect previous = {0, 0, 2, 2}, current = {2, 1, 2, 2};
    assert(!tb371fc_merge_patches(&previous, &current, 12, &both));
    uint32_t split[12];
    for (unsigned i = 0; i < 12; ++i) split[i] = below[i];
    split[0] = split[1] = split[4] = split[5] = 0xdeadbeef;
    assert(tb371fc_patch(split, 16, 4, 3, scratch, 4, layers, 2, &current));
    assert(tb371fc_patch(split, 16, 4, 3, scratch, 4, layers, 2, &previous));
    assert(tb371fc_patch(screen, 16, 4, 3, scratch, 12, layers, 2, &both));
    for (unsigned i = 0; i < 12; ++i) assert(split[i] == screen[i]);
    for (uint32_t x = 0; x < 6; ++x) for (uint32_t y = 0; y < 6; ++y) for (uint32_t w = 0; w < 5; ++w) {
        const Tb371fcRect full = {1, 1, 4, 3}, hole = {x, y, w, 2}, inside = tb371fc_rect_common(&full, &hole);
        Tb371fcRect parts[4];
        unsigned seen[8][8] = {{0}};
        for (unsigned i = tb371fc_rect_around(&full, &hole, parts); i--;)
            for (uint32_t r = 0; r < parts[i].height; ++r) for (uint32_t c = 0; c < parts[i].width; ++c) ++seen[parts[i].y + r][parts[i].x + c];
        for (uint32_t r = 0; r < inside.height; ++r) for (uint32_t c = 0; c < inside.width; ++c) ++seen[inside.y + r][inside.x + c];
        for (uint32_t r = 0; r < 8; ++r) for (uint32_t c = 0; c < 8; ++c) assert(seen[r][c] == (r >= 1 && r < 4 && c >= 1 && c < 5));
    }
    return 0;
}
"""



DPU_FLIP = r"""
#include "MobileFramebufferDpuFlip.h"
#include <assert.h>
#include <string.h>

typedef struct {
    uint32_t rev;
    uint32_t ctl_intf_active[6];
    uint32_t ctl_flush[6];
    uint32_t intf_timing_en[4];
    uint32_t intf_te[4];
    uint32_t intf_frames[4];
    uint32_t sspp[8][0x1f8 / 4];
    uint32_t barriers;
} FakeDpu;

static bool fake_read32(void *opaque, uint32_t off, uint32_t *out) {
    FakeDpu *f = (FakeDpu *)opaque;
    if (off == 0) { *out = f->rev; return true; }
    for (uint32_t c = 0; c < 6; ++c) {
        uint32_t b = 0x2000u + 0x200u * c;
        if (off == b + 0xf4u) { *out = f->ctl_intf_active[c]; return true; }
        if (off == b + 0x18u) { *out = f->ctl_flush[c]; return true; }
    }
    for (uint32_t i = 0; i < 4; ++i) {
        uint32_t b = 0x6b000u + 0x800u * i;
        if (off == b + 0x000u) { *out = f->intf_timing_en[i]; return true; }
        if (off == b + 0x26cu) { *out = f->intf_te[i]; return true; }
        if (off == b + 0xacu)  { *out = f->intf_frames[i]; return true; }
    }
    for (uint32_t p = 0; p < 8; ++p) {
        uint32_t b = tb371fc_dpu_pipe_base(p);
        if (off >= b && off < b + 0x1f8u) { *out = f->sspp[p][(off - b) / 4u]; return true; }
    }
    *out = 0;
    return true;
}

static bool fake_write32(void *opaque, uint32_t off, uint32_t val) {
    FakeDpu *f = (FakeDpu *)opaque;
    for (uint32_t c = 0; c < 6; ++c) {
        uint32_t b = 0x2000u + 0x200u * c;
        if (off == b + 0x18u) { f->ctl_flush[c] |= val; return true; }
    }
    for (uint32_t p = 0; p < 8; ++p) {
        uint32_t b = tb371fc_dpu_pipe_base(p);
        if (off >= b && off < b + 0x1f8u) { f->sspp[p][(off - b) / 4u] = val; return true; }
    }
    return false;
}

static void fake_barrier(void *opaque) { ((FakeDpu *)opaque)->barriers++; }

static void test_cadence(void) {
    const uint64_t half = 500000000;
    const uint32_t modes[] = {60, 90, 120, 144};
    for (unsigned mode = 0; mode < 4; ++mode) {
        Tb371fcCadence c = {0};
        const uint32_t hz = modes[mode], base = UINT32_MAX - 20;
        assert(tb371fc_cadence_sample(&c, 144, 0, true, base) == 60);
        assert(tb371fc_cadence_sample(&c, 144, half - 1, true, base + hz/2) == 60);
        assert(tb371fc_cadence_sample(&c, 144, half, true, base + hz/2) == 60);
        assert(tb371fc_cadence_sample(&c, 144, 2*half, true, base + hz) == hz);
        assert(tb371fc_cadence_sample(&c, 144, 3*half, true, base + hz + hz/2 + 1) == hz);
        assert(tb371fc_cadence_sample(&c, 144, 3*half + 1, false, 0) == 60);
        assert(tb371fc_cadence_sample(&c, 144, 4*half, true, 17) == 60);
    }
    Tb371fcCadence c = {0};
    for (uint32_t i = 0; i <= 3; ++i)
        assert(tb371fc_cadence_sample(&c, 120, i*half, true, i*72) == 60); /* above cap */
    assert(tb371fc_cadence_sample(&c, 144, 4*half, true, 288) == 60);
    assert(tb371fc_cadence_sample(&c, 144, 5*half, true, 360) == 144);
    assert(tb371fc_cadence_sample(&c, 144, 6*half, true, 360) == 60); /* stopped */
    assert(tb371fc_cadence_sample(&c, 144, 7*half, true, 420) == 60);
    assert(tb371fc_cadence_sample(&c, 144, 8*half, true, 480) == 120);
    assert(tb371fc_cadence_sample(&c, 144, 9*half, true, 3) == 60); /* reset */
    assert(tb371fc_cadence_sample(&c, 144, 10*half, true, 75) == 60);
    assert(tb371fc_cadence_sample(&c, 144, 11*half, true, 147) == 144);
    assert(tb371fc_cadence_sample(&c, 144, 16*half, true, 507) == 60); /* idle */
    assert(tb371fc_next_blank(0, 43, 10) == 53);
    assert(tb371fc_next_blank(40, 49, 10) == 50);
    assert(tb371fc_next_blank(40, 50, 10) == 60);
    assert(tb371fc_next_blank(40, 61, 10) == 70);
    assert(tb371fc_next_blank(40, 123, 10) == 133);
}

int main(void) {
    test_cadence();
    const Tb371fcDpuOps ops = {fake_read32, fake_write32, fake_barrier};
    FakeDpu hw;
    Tb371fcDpuState dpu;
    const uint32_t boot_pa = 0x9c000000u, w = 2944u, h = 1840u, stride = 2944u * 4u;

    /* 1. Unclocked / wrong-rev DPU must fail closed without touching registers. */
    memset(&hw, 0, sizeof(hw));
    assert(!tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h) && !dpu.active);
    hw.rev = 0xffffffffu;
    assert(!tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h) && !dpu.active);

    /* 2. Dual-SSPP split-LM 2944x1840 scanout (VIG0 left + VIG1 right base-offset). */
    memset(&hw, 0, sizeof(hw));
    hw.rev = TB371FC_DPU_REV_SM8250;
    hw.ctl_intf_active[0] = (1u << 1) | (1u << 2);
    hw.intf_te[1] = 1u;
    hw.intf_frames[1] = 42u;
    const uint32_t half_w = w / 2u;
    hw.sspp[0][0x00 / 4] = (h << 16) | half_w;
    hw.sspp[0][0x0c / 4] = (h << 16) | half_w;
    hw.sspp[0][0x14 / 4] = boot_pa;
    hw.sspp[0][0x24 / 4] = stride;
    hw.sspp[0][0x30 / 4] = TB371FC_DPU_LINEAR_8888_MASK;
    hw.sspp[0][0x34 / 4] = 0x03020001u;
    hw.sspp[1][0x00 / 4] = (h << 16) | half_w;
    hw.sspp[1][0x0c / 4] = (h << 16) | half_w;
    hw.sspp[1][0x14 / 4] = boot_pa + half_w * 4u;
    hw.sspp[1][0x24 / 4] = stride;
    hw.sspp[1][0x30 / 4] = TB371FC_DPU_LINEAR_8888_MASK;
    hw.sspp[1][0x34 / 4] = 0x03020001u;

    assert(tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h));
    assert(dpu.active && dpu.ctl_index == 0 && dpu.intf_index == 1 && dpu.pipe_count == 2);
    assert(dpu.flush_mask == (1u | 2u) && dpu.pipes[0].addr_delta == 0 && dpu.pipes[1].addr_delta == half_w * 4u);

    const Tb371fcRect full = {0, 0, w, h}, partial = {0, 0, w - 1, h};
    const uint64_t new_pa = 0xd0000000ull;
    const uint32_t new_stride = stride + 64u;
    assert(tb371fc_dpu_can_flip(&dpu, 1u, 0x42475241u, w, h, new_stride, new_pa, (uint64_t)new_stride * h, &full, &full));
    assert(!tb371fc_dpu_can_flip(&dpu, 3u, 0x42475241u, w, h, new_stride, new_pa, (uint64_t)new_stride * h, &full, &full));
    assert(!tb371fc_dpu_can_flip(&dpu, 1u, 0x52476841u, w, h, new_stride, new_pa, (uint64_t)new_stride * h, &full, &full));
    assert(!tb371fc_dpu_can_flip(&dpu, 1u, 0x42475241u, w, h, new_stride, new_pa, (uint64_t)new_stride * h, &partial, &partial));
    assert(!tb371fc_dpu_can_flip(&dpu, 1u, 0x42475241u, w, h, new_stride, new_pa, (uint64_t)new_stride * h - 1u, &full, &full));
    assert(!tb371fc_dpu_can_flip(&dpu, 1u, 0x42475241u, w, h, new_stride, 0x100000000ull, (uint64_t)new_stride * h, &full, &full));

    assert(tb371fc_dpu_commit_flip(&dpu, &ops, &hw, new_pa, new_stride));
    assert(hw.sspp[0][0x14 / 4] == (uint32_t)new_pa);
    assert(hw.sspp[1][0x14 / 4] == (uint32_t)new_pa + half_w * 4u);
    assert(hw.sspp[0][0x24 / 4] == new_stride && hw.sspp[1][0x24 / 4] == new_stride);
    assert(hw.ctl_flush[0] == (1u | 2u) && hw.barriers >= 2u);
    assert(tb371fc_dpu_flip_pending(&dpu, &ops, &hw));
    assert(dpu.flips_committed == 1u && dpu.last_flip_frame == 42u);

    hw.ctl_flush[0] = 0u;
    hw.intf_frames[1] = 43u;
    assert(!tb371fc_dpu_flip_pending(&dpu, &ops, &hw));
    uint32_t fc = 0;
    assert(tb371fc_dpu_frame_count(&dpu, &ops, &hw, &fc) && fc == 43u);

    assert(tb371fc_dpu_restore_boot_fb(&dpu, &ops, &hw));
    assert(hw.sspp[0][0x14 / 4] == boot_pa && hw.sspp[1][0x14 / 4] == boot_pa + half_w * 4u);
    assert(hw.sspp[0][0x24 / 4] == stride && hw.ctl_flush[0] == (1u | 2u));

    /* 3. Parallel multirect on DMA0 (rect 0 + rect 1 via SRC0_ADDR/SRC2_ADDR and YSTRIDE0 lo/hi). */
    memset(&hw, 0, sizeof(hw));
    hw.rev = TB371FC_DPU_REV_SM8250;
    hw.ctl_intf_active[1] = (1u << 1);
    hw.intf_te[1] = 1u;
    hw.sspp[4][0x170 / 4] = 3u;
    hw.sspp[4][0x00 / 4] = (h << 16) | half_w;
    hw.sspp[4][0x0c / 4] = (h << 16) | half_w;
    hw.sspp[4][0x14 / 4] = boot_pa;
    hw.sspp[4][0x30 / 4] = TB371FC_DPU_LINEAR_8888_MASK;
    hw.sspp[4][0x34 / 4] = 0x03020001u;
    hw.sspp[4][0x16c / 4] = (h << 16) | half_w;
    hw.sspp[4][0x160 / 4] = (h << 16) | half_w;
    hw.sspp[4][0x168 / 4] = half_w;
    hw.sspp[4][0x18 / 4] = boot_pa;
    hw.sspp[4][0x174 / 4] = TB371FC_DPU_LINEAR_8888_MASK;
    hw.sspp[4][0x24 / 4] = (stride << 16) | stride;
    hw.sspp[4][0x178 / 4] = 0x03010002u; /* RGBA on just the right rectangle */
    assert(!tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h) && !dpu.active);
    hw.sspp[4][0x178 / 4] = 0x03020001u;
    hw.sspp[4][0x168 / 4] = half_w - 1u; /* one column duplicated, final column missing */
    assert(!tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h) && !dpu.active);
    hw.sspp[4][0x168 / 4] = half_w;

    assert(tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h));
    assert(dpu.active && dpu.ctl_index == 1 && dpu.pipe_count == 2 && dpu.flush_mask == (1u << 11));
    assert(tb371fc_dpu_commit_flip(&dpu, &ops, &hw, new_pa, new_stride));
    assert(hw.sspp[4][0x14 / 4] == (uint32_t)new_pa && hw.sspp[4][0x18 / 4] == (uint32_t)new_pa);
    assert(hw.sspp[4][0x24 / 4] == ((new_stride << 16) | new_stride));
    assert(hw.ctl_flush[1] == (1u << 11));

    /* 4. TB371FC MIPI DSI video-mode ABL scanout: INTF_TIMING_ENGINE_EN=1, INTF_TE_ENABLE=0. */
    memset(&hw, 0, sizeof(hw));
    hw.rev = TB371FC_DPU_REV_SM8250;
    hw.ctl_intf_active[0] = (1u << 1) | (1u << 2);
    hw.intf_timing_en[1] = 1u; /* Video-mode timing engine active; CMD-mode TE_ENABLE remains 0 */
    hw.intf_te[1] = 0u;
    hw.sspp[0][0x00 / 4] = (h << 16) | half_w;
    hw.sspp[0][0x0c / 4] = (h << 16) | half_w;
    hw.sspp[0][0x14 / 4] = boot_pa;
    hw.sspp[0][0x24 / 4] = stride;
    hw.sspp[0][0x30 / 4] = TB371FC_DPU_LINEAR_8888_MASK;
    hw.sspp[0][0x34 / 4] = 0x03020001u;
    hw.sspp[1][0x00 / 4] = (h << 16) | half_w;
    hw.sspp[1][0x0c / 4] = (h << 16) | half_w;
    hw.sspp[1][0x14 / 4] = boot_pa + half_w * 4u;
    hw.sspp[1][0x24 / 4] = stride;
    hw.sspp[1][0x30 / 4] = TB371FC_DPU_LINEAR_8888_MASK;
    hw.sspp[1][0x34 / 4] = 0x03020001u;
    assert(tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h));
    assert(dpu.active && dpu.ctl_index == 0 && dpu.intf_index == 1 && dpu.pipe_count == 2);
    assert(tb371fc_dpu_commit_flip(&dpu, &ops, &hw, new_pa, stride));
    assert(tb371fc_dpu_restore_boot_fb(&dpu, &ops, &hw));

    /* Both timing engine and TE disabled must still fail closed. */
    hw.intf_timing_en[1] = 0u;
    assert(!tb371fc_dpu_probe(&dpu, &ops, &hw, boot_pa, stride, w, h) && !dpu.active);
    return 0;
}
"""


def refresh_program():
    """Run the actual registration guard and timing query with a simulated family."""
    source = (ROOT / display.SOURCE).read_text()
    start = source.index("#if TB371FC_IOMFB_REFRESH")
    report = source.index("        uint32_t reportRefresh")
    return r"""
#include "MobileFramebufferDpuFlip.h"
#include <cassert>
#include <cstdio>
#include <initializer_list>
#include <strings.h>
namespace host {
using uint64_t = unsigned long long;
static constexpr uint64_t second = 1000000000, fixed = 1ull<<32;
static constexpr unsigned clockHz = 19200000;
static uint64_t now;
static unsigned enable, sleeps;
void IOSleep(unsigned ms) {assert(ms == 510); ++sleeps; now += ms*1000000ull;}
uint64_t mach_absolute_time() {return now;}
void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) {*ns = t;}
void clock_interval_to_absolutetime_interval(unsigned ns, unsigned scale, uint64_t *out) {
    *out = uint64_t(ns)*scale*clockHz/second;
}
bool PE_parse_boot_argn(const char *key, unsigned *out, size_t size) {
    assert(!strcmp(key, "tb371fc-display-refresh") && size == sizeof(*out));
    *out = enable;
    return true;
}
#define IOLog printf
#define OSDynamicCast(type, obj) dynamic_cast<type *>(obj)
#define OSSafeReleaseNULL(obj) do {if (obj) --obj->refs; obj = nullptr;} while (0)
struct OSObject {virtual ~OSObject() = default; int refs = 0;};
struct OSNumber : OSObject {
    uint64_t n = 0;
    uint64_t unsigned64BitValue() const {return n;}
};
struct OSDictionary : OSObject {
    OSNumber values[6];
    int missing = -1;
    OSObject *getObject(const char *key) {
        const char *keys[] = {"displayMinRefreshInterval", "displayMinRefreshIntervalMachTime",
            "displayMaxRefreshInterval", "displayMaxRefreshIntervalMachTime", "displayRefreshStep", "displayRefreshStepMachTime"};
        for (int i = 0; i < 6; ++i) if (i != missing && !strcmp(key, keys[i])) return &values[i];
        return nullptr;
    }
};
namespace IOMFB {struct RefreshTimingAttributes {uint64_t word[6], guard;};}
struct IOMobileFramebufferLegacy {
    int result = 1;
    unsigned minimum = 60, maximum = 24;
    bool wrongTicks = false;
    unsigned refuse = 0;
    int corrupt = -1;
    unsigned publications = 0;
    OSDictionary dict;
    OSObject *property = nullptr;
    OSObject *getProperty(const char *key) const {assert(!strcmp(key, "IOMFBDisplayRefresh")); return property;}
    OSObject *copyProperty(const char *key) const {if (getProperty(key)) ++property->refs; return property;}
    void removeProperty(const char *key) {getProperty(key); property = nullptr;}
    virtual int get_timing_attributes_gated(IOMFB::RefreshTimingAttributes *out, bool single) const {
        if (result != 1) return result;
        const unsigned last = single ? minimum : maximum;
        out->word[0] = fixed/minimum;
        out->word[1] = (second/minimum)*clockHz/second + wrongTicks;
        out->word[2] = fixed/last;
        out->word[3] = (second/last)*clockHz/second;
        out->word[4] = 23;
        out->word[5] = 42;
        return 1;
    }
};
int legacy_query_timing(const IOMobileFramebufferLegacy *fb, IOMFB::RefreshTimingAttributes *out, bool single) {
    return fb->IOMobileFramebufferLegacy::get_timing_attributes_gated(out, single);
}
bool legacy_publish_refresh(IOMobileFramebufferLegacy *fb) {
    assert(!fb->property);
    ++fb->publications;
    IOMFB::RefreshTimingAttributes reply{};
    reply.guard = 99;
    if (fb->get_timing_attributes_gated(&reply, false) != 1) return false;
    assert(reply.guard == 99);
    for (int i = 0; i < 6; ++i) fb->dict.values[i].n = reply.word[i] + (fb->publications == 2 && i == fb->corrupt);
    fb->property = &fb->dict;
    return fb->publications != fb->refuse;
}
struct Driver : IOMobileFramebufferLegacy {
    unsigned width = 2944, height = 1840, rateLimit = 144, frameRegister = 7;
    uint64_t interval = 0;
    Tb371fcCadence cadence{};
    unsigned reads = 0, hz = 120, invalid = 0;
    bool change = false;
    bool dpuRead32(void *, unsigned reg, unsigned *frames) {
        assert(reg == frameRegister);
        if (++reads == invalid) return false;
        *frames = UINT32_MAX-9 + uint32_t(now*hz/second);
        if (change && reads == 3) *frames -= 15;
        return true;
    }
""" + source[start:source.index("    bool start_hardware()", start)] + r"""
    void start() {
#if TB371FC_IOMFB_REFRESH
        struct {unsigned v_width, v_height;} video = {2944,1840};
#endif
        sleeps = 0;
        now = 0;
""" + source[report:source.index('        IOLog("TB FB: %ux%u', report)] + r"""
    }
    void stop() {
#if TB371FC_IOMFB_REFRESH
        clearRefresh();
#endif
    }
};
void run() {
    Driver disabled;
    disabled.start();
    assert(!sleeps && !disabled.publications);
    enable = 1;
    Driver fb;
    fb.start();
#if TB371FC_IOMFB_REFRESH
    assert(fb.publications == 2 && fb.property == &fb.dict && fb.dict.refs == 0);
    assert(fb.cadence.hz == 120 && sleeps == 2 && fb.reads == 3);
    assert(fb.interval == (second / 120)*clockHz/second);
    IOMFB::RefreshTimingAttributes reply{};
    IOMobileFramebufferLegacy &family = fb;
    assert(family.get_timing_attributes_gated(&reply, true) == 1);
    assert(reply.word[0] == fixed/120 && reply.word[1] == fb.interval);
    assert(reply.word[2] == fixed/120 && reply.word[3] == fb.interval && !reply.word[4] && !reply.word[5]);
    fb.minimum = 90;
    assert(family.get_timing_attributes_gated(&reply, true) == 1 && reply.word[0] == fixed/90);
    fb.minimum = 60;
    fb.stop();
    assert(!fb.property && family.get_timing_attributes_gated(&reply, false) == 1);
    assert(reply.word[0] == fixed/60 && reply.word[2] == fixed/24 && reply.word[5] == 42);

    Driver existing;
    existing.property = &existing.dict;
    existing.start();
    existing.stop();
    assert(!existing.publications && !sleeps && existing.property == &existing.dict);
    for (unsigned hz : {90u, 144u}) {
        Driver other;
        other.hz = hz;
        other.start();
        assert(other.cadence.hz == hz && other.dict.values[0].n == fixed/hz);
        OSDictionary replacement;
        other.property = &replacement;
        other.stop();
        assert(other.property == &replacement && !replacement.refs);
    }
    for (int i = 0; i < 7; ++i) {
        Driver skip;
        if (i == 0) skip.width = 1472;
        if (i == 1) skip.rateLimit = 0;
        if (i == 2) skip.rateLimit = 90;
        if (i == 3) skip.hz = 60;
        if (i == 4) skip.hz = 0;
        if (i == 5) skip.invalid = 3;
        if (i == 6) skip.change = true;
        skip.start();
        assert(!skip.publications && !skip.property && !skip.interval);
        if (i <= 1) assert(!sleeps && !skip.reads);
    }
    for (int i = -7; i < 6; ++i) {
        Driver reject;
        if (i == -7) reject.dict.missing = 5;
        if (i == -6) reject.refuse = 1;
        if (i == -5) reject.result = 0;
        if (i == -4) reject.minimum = 90;
        if (i == -3) reject.maximum = 30;
        if (i == -2) reject.wrongTicks = true;
        if (i == -1) reject.refuse = 2;
        reject.corrupt = i;
        reject.start();
        assert(!reject.property && !reject.interval && !reject.dict.refs);
        assert(reject.publications == (i >= -1 ? 2u : 1u));
        IOMobileFramebufferLegacy &parent = reject;
        assert(parent.get_timing_attributes_gated(&reply, false) == reject.result);
        if (reject.result) assert(reply.word[0] == fixed/reject.minimum && reply.word[4] == 23);
    }
#else
    assert(!sleeps && !fb.publications && !fb.reads);
#endif
}
}
int main() {host::run();}
"""


class Display(unittest.TestCase):
    @patch.multiple(display, OWN=2, INHERITED={0: None, 1: None}, METHODS={}, PURE_METHODS={})
    def test_kernel_timing_override_binds_functions_without_parent_vtable(self):
        compiler = shutil.which("clang++")
        if not compiler:
            self.skipTest("no clang++")
        family = display.Family.__new__(display.Family)
        query, publish = display.TIMING_QUERY, display.PUBLISH_REFRESH
        family.size = lambda: 0x2400
        family.slots = [({display.PREFIX + "D1Ev"}, 0), ({display.PREFIX + "D0Ev"}, 0), ({query}, 0)]
        source = (ROOT / display.SOURCE).read_text()
        methods = source[source.index("#if TB371FC_IOMFB_REFRESH"):source.index("    bool readRefresh")]
        fixture = r"""
namespace {
struct Tb371fcMobileFramebuffer final : IOMobileFramebufferLegacy {
    Tb371fcMobileFramebuffer() : IOMobileFramebufferLegacy(nullptr) {}
""" + methods + r"""
public:
    bool begin() {modeTiming[0] = 1; return legacy_publish_refresh(this);}
#else
    bool begin() {return false;}
#endif
};
}
extern "C" void *create(bool *published) {
    auto *fb = new Tb371fcMobileFramebuffer;
    *published = fb->begin();
    return fb;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            iokit = Path(directory, "IOKit")
            iokit.mkdir()
            (iokit / "IOMemoryDescriptor.h").write_text("class IOMemoryDescriptor;\n")
            (iokit / "IOUserClient.h").write_text("class IOUserClient;\n")
            (iokit / "IOService.h").write_text("""
#include <stdint.h>
class OSMetaClass;
class IOService {public: virtual ~IOService();};
void clock_interval_to_absolutetime_interval(unsigned, unsigned, uint64_t *);
void IOLog(const char *, ...);
#define memcpy __builtin_memcpy
""")
            obj = Path(directory, "refresh.o")
            family.owner = {query: [(display.FAMILY, 16)]}
            for supported in (False, True):
                if supported:
                    family.owner[publish] = [(display.FAMILY, 32)]
                Path(directory, "generated.h").write_text(family.declaration())
                subprocess.run([compiler, "-target", "arm64-apple-ios27.0", "-std=c++17", "-O2", "-mkernel",
                                "-fno-rtti", "-fno-exceptions", "-ffreestanding", "-I", directory, "-include",
                                "generated.h", "-x", "c++", "-", "-c", "-o", obj], input=fixture, text=True, check=True)
                data = obj.read_bytes()
                self.assertEqual(family.check_vtable(data), [0, 1, 2] if supported else [0, 1])
                undefined = display.external_names(data, False)
                self.assertIn(query, undefined)
                self.assertEqual(publish in undefined, supported)
                self.assertNotIn(f"__ZTV{len(display.CLASS)}{display.CLASS}", undefined)

    def test_refresh_requires_both_family_symbols_and_unique_query_slot(self):
        family = display.Family.__new__(display.Family)
        query, publish = display.TIMING_QUERY, display.PUBLISH_REFRESH
        family.owner = {query: [(display.FAMILY, 16)], publish: [(display.FAMILY, 32)]}
        family.slots = [({display.CLASS if i in display.INHERITED else "unused"}, 0) for i in range(display.OWN)]
        family.slots.extend(({name}, 0) for name in display.METHODS)
        family.slots.extend(({display.PURE}, key) for key in display.PURE_METHODS)
        family.size = lambda: 0x2400
        self.assertFalse(family.supports_refresh())
        family.slots.append(({query}, 0))
        enabled = family.declaration()
        self.assertIn("#define TB371FC_IOMFB_REFRESH 1", enabled)
        self.assertIn("get_timing_attributes_gated(IOMFB::RefreshTimingAttributes *, bool) const", enabled)
        self.assertIn(publish, enabled)
        with self.assertRaisesRegex(display.crypto.BuildError, "bind directly"):
            family.contract({query, publish}, {query})
        family.slots.append(({query}, 0))
        self.assertFalse(family.supports_refresh())
        family.slots.pop()
        for owners in ([], [(display.SURFACE, 32)], [(display.FAMILY, 32), (display.FAMILY, 48)]):
            family.owner[publish] = owners
            inherited = family.declaration()
            self.assertIn("#define TB371FC_IOMFB_REFRESH 0", inherited)
            self.assertNotIn("legacy_publish_refresh", inherited)
            self.assertIn(f'__asm__("{query}")', inherited)

    def test_display_link_callback_tail(self):
        compiler = shutil.which("cc")
        if not compiler:
            self.skipTest("no C compiler")
        source = (ROOT / "scripts/route_a_native_metal/display_refresh_check.m").read_text()
        metrics = source[source.index("enum { capacity"):source.index("@interface RefreshObserver")]
        harness = r"""
#include <assert.h>
#include <stdint.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
""" + metrics + r"""
int main(void) {
    Sample samples[101] = {0};
    for (unsigned i = 0; i <= 100; ++i) {
        samples[i] = (Sample){i * 200000, 1.0/60, 1.0/120};
    }
    samples[100].arrival += 400000;
    assert(report(samples, 100, 1.0/24000000, 0, 21600000));
    assert(report(samples, 101, 1.0/24000000, 0, 20000000));
    assert(!report(samples, 101, 1.0/24000000, 0, 21600000));
    samples[100].arrival = samples[99].arrival;
    assert(report(samples, 101, 1.0/24000000, 0, 21600000));
    samples[0].period = NAN;
    assert(report(samples, 101, 1.0/24000000, 0, 21600000));
}
"""
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory, "metrics")
            subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", program],
                           input=harness, text=True, check=True)
            output = subprocess.check_output([program], text=True)
        self.assertIn("duration_ms=8.3333 target_minus_timestamp_ms=16.6667", output)
        self.assertIn("start_us=0 end_us=900000", output)
        self.assertIn("trailing_wait_ms=50.000", output)
        self.assertIn("hz=117.647", output)
        self.assertIn("p99_ms=8.333 max_ms=25.000 low_1pct_hz=40.000", output)

    def test_measured_refresh_publication(self):
        compiler = shutil.which("c++")
        if not compiler:
            self.skipTest("no C++ compiler")
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory, "refresh")
            for supported in (0, 1):
                subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2",
                                f"-DTB371FC_IOMFB_REFRESH={supported}", "-I", str(ROOT / Path(display.HEADER).parent),
                                "-x", "c++", "-", "-o", program], input=refresh_program(), text=True, check=True)
                log = subprocess.check_output([program], text=True)
                self.assertEqual(log.count("IOMFBDisplayRefresh verified 120 Hz"), supported)

    def test_layer_copy(self):
        compiler = shutil.which("cc")
        if not compiler:
            self.skipTest("no C compiler")
        with tempfile.TemporaryDirectory() as directory:
            source, program = Path(directory, "copy.c"), Path(directory, "copy")
            source.write_text(COPY)
            subprocess.run([compiler, "-std=c11", "-O2", "-Wall", "-Werror", "-I", str(ROOT / Path(display.HEADER).parent), str(source),
                            "-o", str(program)], check=True)
            subprocess.run([str(program)], check=True)

    def test_dpu_page_flip_helper(self):
        compiler = shutil.which("cc")
        if not compiler:
            self.skipTest("no C compiler")
        with tempfile.TemporaryDirectory() as directory:
            source, program = Path(directory, "dpu_flip.c"), Path(directory, "dpu_flip")
            source.write_text(DPU_FLIP)
            subprocess.run([compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-I", str(ROOT / Path(display.DPU_HEADER).parent), str(source),
                            "-o", str(program)], check=True)
            subprocess.run([str(program)], check=True)

    def test_method_names(self):
        self.assertEqual(display.method_name("__ZN25IOMobileFramebufferLegacy5startEP9IOService"), "start")
        self.assertEqual(display.method_name("__ZNK25IOMobileFramebufferLegacy12getMetaClassEv"), "getMetaClass")
        self.assertEqual(display.method_name("___cxa_pure_virtual"), "?")

    def test_named_contract_needs_functions_of_a_stated_provider(self):
        def contract(**changes):
            binding = dict(kind="function", provider="a.kext", target="0x1000", function_bytes=4, function_sha256="0" * 64,
                           evidence=dict(symbol="_f"))
            binding.update(changes)
            return json.dumps(dict(schema=imports.NAMED_SCHEMA, source_sha256="0" * 64, provider="a.kext",
                                   bindings={"_f": binding})).encode()
        self.assertEqual(imports.read_contract(contract())[0]["bindings"]["_f"]["provider"], "a.kext")
        for changes in (dict(provider=None), dict(kind="vtable", data_bytes=24, data_sha256="0" * 64), dict(evidence={})):
            with self.assertRaises(ValueError):
                imports.read_contract(contract(**changes))
        reviewed = json.loads(contract())
        reviewed["schema"] = "route-a-native-provider-imports-v1"
        with self.assertRaises(ValueError):
            imports.read_contract(json.dumps(reviewed).encode())

    def test_boot_video_base_flag_mask_consistency(self):
        # HW_BOOT_VIDEO sets bit 0 of v_baseAddr (0x9c000001) per XNU arm64 video_console.c.
        # Every Tb371fcDisplay consumer must mask & ~3ull before mapping or comparing physical addresses.
        display_dir = ROOT / "package/Tb371fcDisplay"
        for name in (
            "MobileFramebuffer.cpp",
            "DisplayLifecycle.cpp",
            "DisplaySupport.cpp",
            "NativeGOPPresenter.cpp",
            "NativeLegacyDisplay.cpp",
        ):
            src = (display_dir / name).read_text()
            self.assertIn("& ~3ull", src, f"{name} must mask boot_args.Video.v_baseAddr physical flag")
        self.assertIn("video.v_rowBytes > UINT32_MAX", (display_dir / "MobileFramebuffer.cpp").read_text())


if __name__ == "__main__":
    unittest.main()
