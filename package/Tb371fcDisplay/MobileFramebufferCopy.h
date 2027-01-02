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

// Only the pointer patch's private, non-volatile scratch may be read and written in groups.
static inline uint32_t tb371fc_blend_scratch(uint32_t *out, const uint8_t *line, uint32_t width) {
    uint32_t x = 0;
#if defined(__aarch64__) && defined(__ARM_NEON) && defined(__AARCH64EL__)
    for (; width - x >= 8; x += 8) {
        const uint8x8x4_t pixel = vld4_u8(line + 4ull * x);
        const uint8x8_t keep = vmvn_u8(pixel.val[3]);
        uint8x8x4_t below = vld4_u8((const uint8_t *)(out + x));
        for (unsigned c = 0; c < 3; ++c) {
            // Round to nearest on division by 255, just as in tb371fc_over.
            const uint16x8_t scaled = vmlal_u8(vdupq_n_u16(128), below.val[c], keep);
            const uint16x8_t background = vshrq_n_u16(vsraq_n_u16(scaled, scaled, 8), 8);
            // Clamp malformed input without setting the sticky FPSR.QC saturation flag.
            const uint16x8_t sum = vaddw_u8(background, pixel.val[c]);
            below.val[c] = vmovn_u16(vminq_u16(sum, vdupq_n_u16(255)));
        }
        below.val[3] = vdup_n_u8(0);
        vst4_u8((uint8_t *)(out + x), below);
    }
#else
    (void)out; (void)line; (void)width;
#endif
    return x;
}

// Refuses what it cannot show as asked: another format, scaling, or rectangles outside the surface or the screen.
static inline bool tb371fc_copy_layer_to(volatile uint32_t *screen, uint32_t screen_stride, uint32_t screen_width, uint32_t screen_height,
    const uint8_t *pixels, uint64_t size, uint32_t stride, uint32_t surface_width, uint32_t surface_height, uint32_t format,
    const Tb371fcRect *source, const Tb371fcRect *target, bool blend, uint32_t *scratch) {
    const uint32_t width = source->width, height = source->height;
    const uint32_t bytes = format == 0x42475241 /* BGRA */ ? 4 : format == 0x52476841 /* RGhA */ ? 8 : 0;
    if (!bytes || !width || !height || width != target->width || height != target->height ||
        source->x > surface_width || width > surface_width - source->x || source->y > surface_height ||
        height > surface_height - source->y || target->x > screen_width || width > screen_width - target->x ||
        target->y > screen_height || height > screen_height - target->y || stride % bytes || stride / bytes < surface_width ||
        (uint64_t)stride * surface_height > size) return false;
    for (uint32_t row = 0; row < height; ++row) {
        const uint8_t *line = pixels + (uint64_t)stride * (source->y + row) + (uint64_t)bytes * source->x;
        const uint64_t offset = (uint64_t)(screen_stride / 4) * (target->y + row) + target->x;
        volatile uint32_t *out = screen + offset;
        uint32_t x = 0;
        if (!blend) x = tb371fc_copy_row(out, line, width, bytes);
        else if (scratch && bytes == 4) x = tb371fc_blend_scratch(scratch + offset, line, width);
        for (; x < width; ++x) {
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

static inline bool tb371fc_copy_layer(volatile uint32_t *screen, uint32_t screen_stride, uint32_t screen_width, uint32_t screen_height,
    const uint8_t *pixels, uint64_t size, uint32_t stride, uint32_t surface_width, uint32_t surface_height, uint32_t format,
    const Tb371fcRect *source, const Tb371fcRect *target, bool blend) {
    return tb371fc_copy_layer_to(screen, screen_stride, screen_width, screen_height, pixels, size, stride, surface_width,
        surface_height, format, source, target, blend, 0);
}

// Whether a swap was begun before `newest`. Far behind, the numbers have started anew with another WindowServer.
static inline bool tb371fc_swap_is_older(uint32_t swap, uint32_t newest) {return swap != newest && newest - swap < 64;}

static inline bool tb371fc_rect_empty(const Tb371fcRect *r) {return !r->width || !r->height;}
static inline Tb371fcRect tb371fc_rect_common(const Tb371fcRect *a, const Tb371fcRect *b) {
    const uint32_t x = a->x > b->x ? a->x : b->x, y = a->y > b->y ? a->y : b->y;
    const uint32_t ar = a->x + a->width, br = b->x + b->width, ab = a->y + a->height, bb = b->y + b->height;
    const uint32_t right = ar < br ? ar : br, bottom = ab < bb ? ab : bb;
    const Tb371fcRect none = {0, 0, 0, 0}, common = {x, y, right - x, bottom - y};
    return right > x && bottom > y ? common : none;
}
static inline Tb371fcRect tb371fc_rect_both(const Tb371fcRect *a, const Tb371fcRect *b) {
    if (tb371fc_rect_empty(a)) return *b;
    if (tb371fc_rect_empty(b)) return *a;
    const uint32_t x = a->x < b->x ? a->x : b->x, y = a->y < b->y ? a->y : b->y;
    const uint32_t ar = a->x + a->width, br = b->x + b->width, ab = a->y + a->height, bb = b->y + b->height;
    const Tb371fcRect both = {x, y, (ar > br ? ar : br) - x, (ab > bb ? ab : bb) - y};
    return both;
}

// A diagonal move can leave a large rectangle of unchanged pixels between
// two small cursor patches. The caller clips both rectangles to the panel.
static inline bool tb371fc_merge_patches(const Tb371fcRect *old_area, const Tb371fcRect *new_area,
                                        uint32_t room, Tb371fcRect *merged) {
    *merged = tb371fc_rect_both(old_area, new_area);
    const uint64_t combined = (uint64_t)merged->width * merged->height;
    const uint64_t separate = (uint64_t)old_area->width * old_area->height +
                              (uint64_t)new_area->width * new_area->height;
    return combined <= room && combined <= separate;
}

// What of `all` lies around `hole`, as up to four rectangles.
static inline unsigned tb371fc_rect_around(const Tb371fcRect *all, const Tb371fcRect *hole, Tb371fcRect out[4]) {
    const Tb371fcRect h = tb371fc_rect_common(all, hole);
    unsigned count = 0;
    if (tb371fc_rect_empty(&h)) {out[0] = *all; return 1;}
    const Tb371fcRect parts[4] = {
        {all->x, all->y, all->width, h.y - all->y},
        {all->x, h.y, h.x - all->x, h.height},
        {h.x + h.width, h.y, all->x + all->width - h.x - h.width, h.height},
        {all->x, h.y + h.height, all->width, all->y + all->height - h.y - h.height}};
    for (unsigned i = 0; i < 4; ++i) if (!tb371fc_rect_empty(&parts[i])) out[count++] = parts[i];
    return count;
}

typedef struct {const uint8_t *pixels; uint64_t size; uint32_t stride, width, height, format; Tb371fcRect source, target;} Tb371fcLayer;
// One area of the screen with all its layers, put together in `scratch` and only then shown: the pointer never leaves the screen for
// the time of a copy. The first layer has to cover the area.
static inline bool tb371fc_patch(volatile uint32_t *screen, uint32_t screen_stride, uint32_t screen_width, uint32_t screen_height,
    uint32_t *scratch, uint32_t room, const Tb371fcLayer *layers, unsigned count, const Tb371fcRect *area) {
    const Tb371fcRect whole = {0, 0, screen_width, screen_height}, a = tb371fc_rect_common(area, &whole);
    if (tb371fc_rect_empty(&a)) return true;
    if (!count || (uint64_t)a.width * a.height > room) return false;
    for (unsigned i = 0; i < count; ++i) {
        const Tb371fcLayer *l = &layers[i];
        if (l->source.width != l->target.width || l->source.height != l->target.height) return false;
        const Tb371fcRect part = tb371fc_rect_common(&a, &l->target);
        if (!i && (part.width != a.width || part.height != a.height)) return false;
        if (tb371fc_rect_empty(&part)) continue;
        const Tb371fcRect from = {l->source.x + (part.x - l->target.x), l->source.y + (part.y - l->target.y), part.width, part.height};
        const Tb371fcRect to = {part.x - a.x, part.y - a.y, part.width, part.height};
        if (!tb371fc_copy_layer_to(scratch, a.width * 4, a.width, a.height, l->pixels, l->size, l->stride, l->width, l->height, l->format,
                &from, &to, i != 0, scratch)) return false;
    }
    const Tb371fcRect from = {0, 0, a.width, a.height};
    return tb371fc_copy_layer(screen, screen_stride, screen_width, screen_height, (const uint8_t *)scratch, (uint64_t)a.width * a.height * 4,
        a.width * 4, a.width, a.height, 0x42475241, &from, &a, false);
}
