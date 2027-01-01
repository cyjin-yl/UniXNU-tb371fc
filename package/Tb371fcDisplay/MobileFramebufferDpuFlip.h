// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8250 DPU 6.0 hardware page-flip helper for Tb371fcMobileFramebuffer.
// Plain C, so both the kernel driver and host/QEMU-model tests run the exact same code.
// Register offsets match Linux v6.12 dpu_6_0_sm8250.h and qemu-tb371fc hw/display/qcom-dpu-linear-core.c
// (all offsets are relative to MDSS 0x0ae00000, including the +0x1000 MDP displacement).
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "MobileFramebufferCopy.h"

#define TB371FC_MDSS_BASE            UINT64_C(0x0ae00000)
#define TB371FC_MDSS_MMIO_SIZE       UINT64_C(0x00085000)
#define TB371FC_DPU_REV_SM8250       UINT32_C(0x60000000)

#define TB371FC_DPU_CTL_COUNT        6u
#define TB371FC_DPU_CTL_BASE         UINT32_C(0x00002000)
#define TB371FC_DPU_CTL_STRIDE       UINT32_C(0x00000200)
#define TB371FC_DPU_CTL_FLUSH        UINT32_C(0x00000018)
#define TB371FC_DPU_CTL_INTF_ACTIVE  UINT32_C(0x000000f4)

#define TB371FC_DPU_SSPP_COUNT       8u
#define TB371FC_DPU_SSPP_SRC_SIZE    UINT32_C(0x00000000)
#define TB371FC_DPU_SSPP_SRC_XY      UINT32_C(0x00000008)
#define TB371FC_DPU_SSPP_OUT_SIZE    UINT32_C(0x0000000c)
#define TB371FC_DPU_SSPP_OUT_XY      UINT32_C(0x00000010)
#define TB371FC_DPU_SSPP_SRC0_ADDR   UINT32_C(0x00000014)
#define TB371FC_DPU_SSPP_SRC2_ADDR   UINT32_C(0x00000018)
#define TB371FC_DPU_SSPP_YSTRIDE0    UINT32_C(0x00000024)
#define TB371FC_DPU_SSPP_SRC_FORMAT  UINT32_C(0x00000030)
#define TB371FC_DPU_SSPP_UNPACK      UINT32_C(0x00000034)
#define TB371FC_DPU_SSPP_OP_MODE     UINT32_C(0x00000038)
#define TB371FC_DPU_SSPP_OUT_SIZE_R1 UINT32_C(0x00000160)
#define TB371FC_DPU_SSPP_OUT_XY_R1   UINT32_C(0x00000164)
#define TB371FC_DPU_SSPP_SRC_XY_R1   UINT32_C(0x00000168)
#define TB371FC_DPU_SSPP_SRC_SIZE_R1 UINT32_C(0x0000016c)
#define TB371FC_DPU_SSPP_MULTIRECT   UINT32_C(0x00000170)
#define TB371FC_DPU_SSPP_FORMAT_R1   UINT32_C(0x00000174)
#define TB371FC_DPU_SSPP_UNPACK_R1   UINT32_C(0x00000178)
#define TB371FC_DPU_SSPP_OP_MODE_R1  UINT32_C(0x0000017c)

/* Linear 8-bit 4 B/pixel BGRA/XRGB format mask (matches qcom-dpu-sspp.c). */
#define TB371FC_DPU_LINEAR_8888_MASK UINT32_C(0x000236ff)
#define TB371FC_DPU_FMT_ALPHA_BIT    UINT32_C(0x00000100)
/* Linear XRGB/ARGB8888 in little-endian memory: C1_B, C0_G, C2_R, C3_A. */
#define TB371FC_DPU_UNPACK_BGRA      UINT32_C(0x03020001)

#define TB371FC_DPU_INTF_COUNT       4u
#define TB371FC_DPU_INTF_BASE        UINT32_C(0x0006b000)
#define TB371FC_DPU_INTF_STRIDE      UINT32_C(0x00000800)
#define TB371FC_DPU_INTF_TIMING_ENG_EN UINT32_C(0x00000000)
#define TB371FC_DPU_INTF_FRAME_COUNT UINT32_C(0x000000ac)
#define TB371FC_DPU_INTF_TE_ENABLE   UINT32_C(0x0000026c)

#define TB371FC_DPU_MAX_SCANOUT_PIPES 2u
#define TB371FC_DPU_DMA_LIMIT        UINT64_C(0x100000000)

typedef struct {
    bool (*read32)(void *opaque, uint32_t offset, uint32_t *out_value);
    bool (*write32)(void *opaque, uint32_t offset, uint32_t value);
    void (*barrier)(void *opaque);
} Tb371fcDpuOps;

typedef struct {
    uint32_t pipe_index;
    uint32_t rect_index;     /* 0 = primary rect (SRC0_ADDR / YSTRIDE0[15:0]), 1 = multirect (SRC2_ADDR / YSTRIDE0[31:16]) */
    uint32_t pipe_base;      /* MDSS-relative SSPP base */
    uint32_t flush_bit;      /* CTL_FLUSH bit for this SSPP */
    uint32_t addr_delta;     /* Byte offset from framebuffer base (0 for primary or src_x-split; x*4 for base-split right half) */
    uint32_t width;
    uint32_t height;
    uint32_t src_x;
    uint32_t src_y;
    uint32_t out_x;
    uint32_t out_y;
    uint32_t boot_addr;
    uint32_t boot_stride;
} Tb371fcDpuPipe;

typedef struct {
    bool active;
    uint32_t ctl_index;
    uint32_t ctl_base;
    uint32_t intf_index;
    uint32_t intf_base;
    uint32_t flush_mask;
    uint32_t panel_width;
    uint32_t panel_height;
    uint32_t boot_fb_pa;
    uint32_t boot_fb_stride;
    uint32_t current_pa;
    uint32_t current_stride;
    uint32_t pipe_count;
    Tb371fcDpuPipe pipes[TB371FC_DPU_MAX_SCANOUT_PIPES];
    uint64_t flips_committed;
    uint64_t cpu_fallbacks;
    uint32_t last_flip_frame;
} Tb371fcDpuState;

static inline uint32_t tb371fc_dpu_pipe_base(uint32_t idx) {
    static const uint32_t bases[TB371FC_DPU_SSPP_COUNT] = {
        0x5000u, 0x7000u, 0x9000u, 0xb000u, 0x25000u, 0x27000u, 0x29000u, 0x2b000u
    };
    return idx < TB371FC_DPU_SSPP_COUNT ? bases[idx] : 0u;
}

static inline uint32_t tb371fc_dpu_pipe_flush_bit(uint32_t idx) {
    static const uint32_t bits[TB371FC_DPU_SSPP_COUNT] = {0u, 1u, 2u, 18u, 11u, 12u, 24u, 25u};
    return idx < TB371FC_DPU_SSPP_COUNT ? (UINT32_C(1) << bits[idx]) : 0u;
}

static inline bool tb371fc_dpu_probe_rect(const Tb371fcDpuOps *ops, void *opaque,
                                          uint32_t pipe_idx, uint32_t rect_idx,
                                          uint32_t boot_fb_pa, uint32_t boot_fb_stride,
                                          uint32_t panel_width, uint32_t panel_height,
                                          Tb371fcDpuPipe *out_pipe) {
    const uint32_t base = tb371fc_dpu_pipe_base(pipe_idx);
    uint32_t src_size = 0, src_xy = 0, out_size = 0, out_xy = 0, addr = 0, stride_reg = 0, fmt = 0, op_mode = 0;
    const uint32_t off_src_size = rect_idx ? TB371FC_DPU_SSPP_SRC_SIZE_R1 : TB371FC_DPU_SSPP_SRC_SIZE;
    const uint32_t off_src_xy   = rect_idx ? TB371FC_DPU_SSPP_SRC_XY_R1   : TB371FC_DPU_SSPP_SRC_XY;
    const uint32_t off_out_size = rect_idx ? TB371FC_DPU_SSPP_OUT_SIZE_R1 : TB371FC_DPU_SSPP_OUT_SIZE;
    const uint32_t off_out_xy   = rect_idx ? TB371FC_DPU_SSPP_OUT_XY_R1   : TB371FC_DPU_SSPP_OUT_XY;
    const uint32_t off_addr     = rect_idx ? TB371FC_DPU_SSPP_SRC2_ADDR   : TB371FC_DPU_SSPP_SRC0_ADDR;
    const uint32_t off_fmt      = rect_idx ? TB371FC_DPU_SSPP_FORMAT_R1   : TB371FC_DPU_SSPP_SRC_FORMAT;
    const uint32_t off_unpack   = rect_idx ? TB371FC_DPU_SSPP_UNPACK_R1   : TB371FC_DPU_SSPP_UNPACK;
    uint32_t unpack = 0;
    const uint32_t off_op       = rect_idx ? TB371FC_DPU_SSPP_OP_MODE_R1  : TB371FC_DPU_SSPP_OP_MODE;

    if (!ops->read32(opaque, base + off_src_size, &src_size) ||
        !ops->read32(opaque, base + off_src_xy, &src_xy) ||
        !ops->read32(opaque, base + off_out_size, &out_size) ||
        !ops->read32(opaque, base + off_out_xy, &out_xy) ||
        !ops->read32(opaque, base + off_addr, &addr) ||
        !ops->read32(opaque, base + TB371FC_DPU_SSPP_YSTRIDE0, &stride_reg) ||
        !ops->read32(opaque, base + off_fmt, &fmt) ||
        !ops->read32(opaque, base + off_unpack, &unpack) ||
        !ops->read32(opaque, base + off_op, &op_mode)) {
        return false;
    }
    const uint32_t w = src_size & 0xffffu;
    const uint32_t h = src_size >> 16;
    const uint32_t sx = src_xy & 0xffffu;
    const uint32_t sy = src_xy >> 16;
    const uint32_t ox = out_xy & 0xffffu;
    const uint32_t oy = out_xy >> 16;
    const uint32_t stride = rect_idx ? (stride_reg >> 16) : (stride_reg & 0xffffu);

    /* Require linear 8-bit 4B/px format, unscaled, no flips/unsupported ops, matching stride & height. */
    if ((fmt & ~TB371FC_DPU_FMT_ALPHA_BIT) != TB371FC_DPU_LINEAR_8888_MASK) return false;
    if (unpack != TB371FC_DPU_UNPACK_BGRA) return false;
    if ((op_mode & ~UINT32_C(0x80000000)) != 0u) return false;
    if (!w || !h || src_size != out_size || h != panel_height || w > panel_width) return false;
    if (stride != boot_fb_stride || sy != 0u || oy != 0u) return false;
    if (addr < boot_fb_pa) return false;

    const uint32_t delta = addr - boot_fb_pa;
    /* Accept either base == boot_fb_pa (with src_x selecting horizontal slice) or
     * base == boot_fb_pa + byte_offset (within one row, 4-byte aligned, src_x == 0). */
    if (delta != 0u) {
        if (sx != 0u || (delta & 3u) != 0u || delta >= boot_fb_stride) return false;
        if (delta / 4u + w > panel_width) return false;
    } else if (sx + w > panel_width) {
        return false;
    }

    memset(out_pipe, 0, sizeof(*out_pipe));
    out_pipe->pipe_index = pipe_idx;
    out_pipe->rect_index = rect_idx;
    out_pipe->pipe_base = base;
    out_pipe->flush_bit = tb371fc_dpu_pipe_flush_bit(pipe_idx);
    out_pipe->addr_delta = delta;
    out_pipe->width = w;
    out_pipe->height = h;
    out_pipe->src_x = sx;
    out_pipe->src_y = sy;
    out_pipe->out_x = ox;
    out_pipe->out_y = oy;
    out_pipe->boot_addr = addr;
    out_pipe->boot_stride = stride;
    return true;
}

/* Probe an already-lit SM8250 DPU scanout configuration. Fail-closed: touches zero registers on write. */
static inline bool tb371fc_dpu_probe(Tb371fcDpuState *dpu, const Tb371fcDpuOps *ops, void *opaque,
                                     uint64_t boot_fb_pa, uint32_t boot_fb_stride,
                                     uint32_t panel_width, uint32_t panel_height) {
    memset(dpu, 0, sizeof(*dpu));
    if (!ops || !ops->read32 || !ops->write32 || !panel_width || !panel_height ||
        !boot_fb_pa || (boot_fb_pa & 3u) != 0u || (boot_fb_stride & 3u) != 0u ||
        boot_fb_stride < panel_width * 4u || boot_fb_stride > 0xffffu ||
        boot_fb_pa > TB371FC_DPU_DMA_LIMIT - (uint64_t)boot_fb_stride * panel_height) {
        return false;
    }

    uint32_t rev = 0;
    if (!ops->read32(opaque, 0u, &rev) || rev != TB371FC_DPU_REV_SM8250) {
        return false;
    }

    /* Locate an active CTL with at least one active timing-engine video interface. */
    bool found_ctl = false;
    uint32_t ctl_idx = 0, intf_idx = 0;
    for (uint32_t c = 0; c < TB371FC_DPU_CTL_COUNT && !found_ctl; ++c) {
        uint32_t intf_active = 0;
        if (!ops->read32(opaque, TB371FC_DPU_CTL_BASE + TB371FC_DPU_CTL_STRIDE * c + TB371FC_DPU_CTL_INTF_ACTIVE,
                         &intf_active) || !intf_active) {
            continue;
        }
        for (uint32_t i = 0; i < TB371FC_DPU_INTF_COUNT; ++i) {
            if (!(intf_active & (UINT32_C(1) << i))) continue;
            uint32_t timing_en = 0, te_en = 0;
            const uint32_t ibase = TB371FC_DPU_INTF_BASE + TB371FC_DPU_INTF_STRIDE * i;
            const bool vid_active = ops->read32(opaque, ibase + TB371FC_DPU_INTF_TIMING_ENG_EN, &timing_en) && (timing_en & 1u);
            const bool cmd_active = ops->read32(opaque, ibase + TB371FC_DPU_INTF_TE_ENABLE, &te_en) && (te_en & 1u);
            if (vid_active || cmd_active) {
                ctl_idx = c;
                intf_idx = i;
                found_ctl = true;
                break;
            }
        }
    }
    if (!found_ctl) return false;

    /* Discover active linear scanout SSPP pipe(s) referencing boot_fb_pa (single or dual-split/multirect). */
    uint32_t total_w = 0;
    for (uint32_t p = 0; p < TB371FC_DPU_SSPP_COUNT && dpu->pipe_count < TB371FC_DPU_MAX_SCANOUT_PIPES; ++p) {
        const uint32_t pbase = tb371fc_dpu_pipe_base(p);
        uint32_t mr = 0;
        if (!ops->read32(opaque, pbase + TB371FC_DPU_SSPP_MULTIRECT, &mr)) continue;
        if (mr & ~3u) continue; /* reject time-multiplexed or invalid multirect */

        const uint32_t max_r = (mr & 2u) ? 2u : 1u;
        for (uint32_t r = 0; r < max_r && dpu->pipe_count < TB371FC_DPU_MAX_SCANOUT_PIPES; ++r) {
            if (mr && !(mr & (1u << r))) continue;
            Tb371fcDpuPipe cand;
            if (tb371fc_dpu_probe_rect(ops, opaque, p, r, (uint32_t)boot_fb_pa, boot_fb_stride,
                                       panel_width, panel_height, &cand)) {
                dpu->pipes[dpu->pipe_count++] = cand;
                dpu->flush_mask |= cand.flush_bit;
                total_w += cand.width;
            }
        }
    }
    /* Width alone cannot distinguish a split from two copies of the same half. */
    bool complete = total_w == panel_width;
    if (complete && dpu->pipe_count == 2u) {
        const Tb371fcDpuPipe *a = &dpu->pipes[0], *b = &dpu->pipes[1];
        const uint32_t x0 = a->src_x + a->addr_delta / 4u, x1 = b->src_x + b->addr_delta / 4u;
        complete = (!x0 && x1 == a->width) || (!x1 && x0 == b->width);
    }
    if (!complete) {
        memset(dpu, 0, sizeof(*dpu));
        return false;
    }

    dpu->active = true;
    dpu->ctl_index = ctl_idx;
    dpu->ctl_base = TB371FC_DPU_CTL_BASE + TB371FC_DPU_CTL_STRIDE * ctl_idx;
    dpu->intf_index = intf_idx;
    dpu->intf_base = TB371FC_DPU_INTF_BASE + TB371FC_DPU_INTF_STRIDE * intf_idx;
    dpu->panel_width = panel_width;
    dpu->panel_height = panel_height;
    dpu->boot_fb_pa = (uint32_t)boot_fb_pa;
    dpu->boot_fb_stride = boot_fb_stride;
    dpu->current_pa = (uint32_t)boot_fb_pa;
    dpu->current_stride = boot_fb_stride;
    return true;
}

/* Check whether a single full-screen BGRA layer can be flipped directly in DPU hardware without CPU copy. */
static inline bool tb371fc_dpu_can_flip(const Tb371fcDpuState *dpu, unsigned active_layer_mask,
                                        uint32_t format, uint32_t surface_width, uint32_t surface_height,
                                        uint32_t stride, uint64_t surface_pa, uint64_t contig_len,
                                        const Tb371fcRect *source, const Tb371fcRect *target) {
    if (!dpu || !dpu->active) return false;
    if (active_layer_mask != 1u) return false; /* single layer 0 only; multi-layer blends use CPU copy */
    if (format != 0x42475241u /* BGRA */) return false;
    if (!source || !target) return false;
    if (source->x != 0u || source->y != 0u || target->x != 0u || target->y != 0u) return false;
    if (source->width != dpu->panel_width || source->height != dpu->panel_height ||
        target->width != dpu->panel_width || target->height != dpu->panel_height) return false;
    if (surface_width < dpu->panel_width || surface_height < dpu->panel_height) return false;
    if ((stride & 3u) != 0u || stride < dpu->panel_width * 4u || stride > 0xffffu) return false;
    const uint64_t needed = (uint64_t)stride * dpu->panel_height;
    if (contig_len < needed) return false;
    if (!surface_pa || (surface_pa & 3u) != 0u) return false;
    if (surface_pa > TB371FC_DPU_DMA_LIMIT || needed > TB371FC_DPU_DMA_LIMIT - surface_pa) return false;
    /* Verify every split pipe base + delta stays within 32-bit DMA bounds. */
    for (uint32_t i = 0; i < dpu->pipe_count; ++i) {
        if (dpu->pipes[i].addr_delta >= stride) return false;
    }
    return true;
}

static inline bool tb371fc_dpu_frame_count(const Tb371fcDpuState *dpu, const Tb371fcDpuOps *ops,
                                           void *opaque, uint32_t *out_frames) {
    if (!dpu || !dpu->active || !ops || !ops->read32 || !out_frames) return false;
    return ops->read32(opaque, dpu->intf_base + TB371FC_DPU_INTF_FRAME_COUNT, out_frames);
}

/* Derive the work-loop pacing limit from the already running interface.
 * Two consecutive 0.5–2 s samples must agree. One missing/invalid sample,
 * a counter reset or a long pause restores the conservative timer. */
typedef struct {
    uint64_t start_ns;
    uint32_t frames, candidate, hz;
    bool seeded;
} Tb371fcCadence;

static inline uint32_t tb371fc_cadence_sample(Tb371fcCadence *c, uint32_t limit, uint64_t now_ns,
                                                bool valid, uint32_t frames) {
    const uint64_t elapsed = now_ns - c->start_ns;
    if (!valid || !c->seeded || elapsed > UINT64_C(2000000000)) {
        c->seeded = valid;
        c->candidate = c->hz = 60;
    } else {
        if (elapsed < UINT64_C(500000000)) return c->hz;
        const uint32_t delta = frames - c->frames; /* 32-bit counter wrap */
        uint32_t observed = 60;
        const uint32_t rates[] = {90, 120, 144};
        for (unsigned i = 0; i < 3; ++i) {
            const uint32_t hz = rates[i];
            if (hz > limit) break;
            /* One boundary frame of uncertainty, plus half a frame for sampling jitter. */
            const uint32_t expected = (uint32_t)((elapsed * hz + 500000000u) / 1000000000u);
            if (delta >= expected - 1 && delta <= expected + 1) observed = hz;
        }
        c->hz = observed == c->candidate ? observed : 60;
        c->candidate = observed;
    }
    c->start_ns = now_ns;
    c->frames = frames;
    return c->hz;
}

/* Missed one deadline during a copy? Keep the original phase, skipping
 * expired deadlines in constant time instead of waiting another full tick. */
static inline uint64_t tb371fc_next_blank(uint64_t previous, uint64_t now, uint64_t period) {
    if (!previous || previous > now || now - previous >= period * 8u) return now + period;
    return now + (period - (now - previous) % period);
}

static inline bool tb371fc_dpu_flip_pending(const Tb371fcDpuState *dpu, const Tb371fcDpuOps *ops,
                                            void *opaque) {
    if (!dpu || !dpu->active || !ops || !ops->read32) return false;
    uint32_t pending = 0;
    if (!ops->read32(opaque, dpu->ctl_base + TB371FC_DPU_CTL_FLUSH, &pending)) return false;
    return (pending & dpu->flush_mask) != 0u;
}

/* Program SSPP SRC0_ADDR/SRC2_ADDR + YSTRIDE0 across all active pipes and trigger CTL_FLUSH. */
static inline bool tb371fc_dpu_commit_flip(Tb371fcDpuState *dpu, const Tb371fcDpuOps *ops, void *opaque,
                                           uint64_t new_fb_pa, uint32_t new_stride) {
    if (!dpu || !dpu->active || !ops || !ops->read32 || !ops->write32) return false;
    if (!new_fb_pa || (new_fb_pa & 3u) != 0u || (new_stride & 3u) != 0u ||
        new_stride < dpu->panel_width * 4u || new_stride > 0xffffu) return false;
    const uint64_t needed = (uint64_t)new_stride * dpu->panel_height;
    if (new_fb_pa > TB371FC_DPU_DMA_LIMIT || needed > TB371FC_DPU_DMA_LIMIT - new_fb_pa) return false;

    for (uint32_t i = 0; i < dpu->pipe_count; ++i) {
        const Tb371fcDpuPipe *p = &dpu->pipes[i];
        if (p->addr_delta >= new_stride) return false;
        const uint32_t addr_off = p->rect_index ? TB371FC_DPU_SSPP_SRC2_ADDR : TB371FC_DPU_SSPP_SRC0_ADDR;
        const uint32_t target_addr = (uint32_t)new_fb_pa + p->addr_delta;
        if (!ops->write32(opaque, p->pipe_base + addr_off, target_addr)) return false;

        uint32_t ystride = 0;
        if (!ops->read32(opaque, p->pipe_base + TB371FC_DPU_SSPP_YSTRIDE0, &ystride)) return false;
        if (p->rect_index) {
            ystride = (ystride & 0x0000ffffu) | (new_stride << 16);
        } else {
            ystride = (ystride & 0xffff0000u) | (new_stride & 0xffffu);
        }
        if (!ops->write32(opaque, p->pipe_base + TB371FC_DPU_SSPP_YSTRIDE0, ystride)) return false;
    }

    if (ops->barrier) ops->barrier(opaque);
    if (!ops->write32(opaque, dpu->ctl_base + TB371FC_DPU_CTL_FLUSH, dpu->flush_mask)) return false;
    if (ops->barrier) ops->barrier(opaque);

    uint32_t frames = 0;
    if (tb371fc_dpu_frame_count(dpu, ops, opaque, &frames)) {
        dpu->last_flip_frame = frames;
    }
    dpu->current_pa = (uint32_t)new_fb_pa;
    dpu->current_stride = new_stride;
    dpu->flips_committed++;
    return true;
}

static inline bool tb371fc_dpu_restore_boot_fb(Tb371fcDpuState *dpu, const Tb371fcDpuOps *ops, void *opaque) {
    if (!dpu || !dpu->active) return true;
    if (dpu->current_pa == dpu->boot_fb_pa && dpu->current_stride == dpu->boot_fb_stride) return true;
    return tb371fc_dpu_commit_flip(dpu, ops, opaque, dpu->boot_fb_pa, dpu->boot_fb_stride);
}
