// SPDX-License-Identifier: BSD-2-Clause-Patent
// One display layer to the boot framebuffer (XRGB8888). Plain C, so that the host test runs the same code.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif

typedef struct {uint32_t x, y, width, height;} Tb371fcRect;

static inline uint32_t tb371fc_over(uint32_t below, uint32_t pixel) {
    // Separate R and B in 16-bit lanes. Both scaled values fit in each lane,
    // including the rounding bias and the high-byte correction for division by 255.
    const uint32_t keep = 255 - (pixel >> 24);
    const uint32_t rb = 0x00ff00ffu;
    uint32_t scaled = (below & rb) * keep + 0x00800080u;
    scaled += (scaled >> 8) & rb;
    const uint32_t sum = (pixel & rb) + ((scaled >> 8) & rb);
    // Expand the ninth bit into a full channel for out-of-range (non-premultiplied) inputs.
    const uint32_t carry = sum & 0x01000100u;
    const uint32_t saturated = (sum | (carry - (carry >> 8))) & rb;
    const uint32_t g = ((pixel >> 8) & 255) + (((below >> 8 & 255) * keep + 127) / 255);
    return saturated | ((g > 255 ? 255 : g) << 8);
}

// A half float channel, 0 to 1, as 0 to 255 without floating point (this runs in the kernel). Brighter than 1 is 255.
static inline uint32_t tb371fc_half(uint32_t half) {
    const uint32_t exponent = half >> 10 & 31, mantissa = half & 1023;
    if (half & 0x8000 || exponent < 5) return 0;
    if (exponent >= 15) return 255;
    return ((1024 + mantissa) * 255 + (1u << (24 - exponent))) >> (25 - exponent);
}
static inline uint32_t tb371fc_half_pixel(uint64_t rgba) {
    return tb371fc_half(rgba >> 48 & 65535) << 24 | tb371fc_half(rgba & 65535) << 16 | tb371fc_half(rgba >> 16 & 65535) << 8 |
        tb371fc_half(rgba >> 32 & 65535);
}

// The GPU's surfaces are mapped without a cache, where one load costs much the same for 8 and for 64 bytes. The tablet spent
// seconds per frame on loads of single pixels. Returns how many pixels it did, a multiple of 8.
#if defined(__aarch64__) && defined(__ARM_NEON)
static inline uint8x8_t tb371fc_half8(uint16x8_t half) {
    const float32x4_t one = vdupq_n_f32(1.0f);
    const float16x8_t value = vreinterpretq_f16_u16(half);
    const uint32x4_t low = vcvtaq_u32_f32(vmulq_n_f32(vminnmq_f32(vcvt_f32_f16(vget_low_f16(value)), one), 255.0f));
    const uint32x4_t high = vcvtaq_u32_f32(vmulq_n_f32(vminnmq_f32(vcvt_high_f32_f16(value), one), 255.0f));
    return vmovn_u16(vcombine_u16(vmovn_u32(low), vmovn_u32(high)));
}
#endif
static inline uint32_t tb371fc_copy_row(volatile uint32_t *out, const uint8_t *line, uint32_t width, uint32_t bytes) {
    uint32_t x = 0;
#if defined(__aarch64__) && defined(__ARM_NEON)
    for (; width - x >= 8; x += 8) {
        if (bytes == 4) {
            vst1q_u8_x2((uint8_t *)(uintptr_t)(out + x), vld1q_u8_x2(line + 4ull * x));
        } else {
            const uint16x8x4_t in = vld4q_u16((const uint16_t *)(const void *)(line + 8ull * x));
            const uint8x8x4_t pixel = {{tb371fc_half8(in.val[2]), tb371fc_half8(in.val[1]), tb371fc_half8(in.val[0]),
                tb371fc_half8(in.val[3])}};
            vst4_u8((uint8_t *)(uintptr_t)(out + x), pixel);
        }
    }
#else
    (void)out; (void)line; (void)width; (void)bytes;
#endif
    return x;
}

// Refuses what it cannot show as asked: another format, scaling, or rectangles outside the surface or the screen.
static inline bool tb371fc_copy_layer(volatile uint32_t *screen, uint32_t screen_stride, uint32_t screen_width, uint32_t screen_height,
    const uint8_t *pixels, uint64_t size, uint32_t stride, uint32_t surface_width, uint32_t surface_height, uint32_t format,
    const Tb371fcRect *source, const Tb371fcRect *target, bool blend) {
    const uint32_t width = source->width, height = source->height;
    const uint32_t bytes = format == 0x42475241 /* BGRA */ ? 4 : format == 0x52476841 /* RGhA */ ? 8 : 0;
    if (!bytes || !width || !height || width != target->width || height != target->height ||
        source->x > surface_width || width > surface_width - source->x || source->y > surface_height ||
        height > surface_height - source->y || target->x > screen_width || width > screen_width - target->x ||
        target->y > screen_height || height > screen_height - target->y || stride % bytes || stride / bytes < surface_width ||
        (uint64_t)stride * surface_height > size) return false;
    for (uint32_t row = 0; row < height; ++row) {
        const uint8_t *line = pixels + (uint64_t)stride * (source->y + row) + (uint64_t)bytes * source->x;
        volatile uint32_t *out = screen + (uint64_t)(screen_stride / 4) * (target->y + row) + target->x;
        for (uint32_t x = blend ? 0 : tb371fc_copy_row(out, line, width, bytes); x < width; ++x) {
            const uint32_t pixel = bytes == 4 ? ((const uint32_t *)(const void *)line)[x] :
                tb371fc_half_pixel(((const uint64_t *)(const void *)line)[x]);
            // An opaque overlay completely replaces RGB and clears X. Avoid a volatile
            // read from the write-combined screen in this case. Layer zero keeps all bits.
            if (!blend) out[x] = pixel;
            else if ((pixel >> 24) == 255) out[x] = pixel & 0x00ffffffu;
            else out[x] = tb371fc_over(out[x], pixel);
        }
    }
    return true;
}
