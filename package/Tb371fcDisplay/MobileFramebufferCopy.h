// SPDX-License-Identifier: BSD-2-Clause-Patent
// One display layer to the boot framebuffer (XRGB8888). Plain C, so that the host test runs the same code.
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {uint32_t x, y, width, height;} Tb371fcRect;

static inline uint32_t tb371fc_over(uint32_t below, uint32_t pixel) {
    const uint32_t keep = 255 - (pixel >> 24);
    uint32_t result = 0;
    for (unsigned shift = 0; shift < 24; shift += 8) {
        const uint32_t sum = (pixel >> shift & 255) + ((below >> shift & 255) * keep + 127) / 255;
        result |= (sum > 255 ? 255 : sum) << shift;
    }
    return result;
}

// Refuses what it cannot show as asked: another format, scaling, or rectangles outside the surface or the screen.
static inline bool tb371fc_copy_layer(volatile uint32_t *screen, uint32_t screen_stride, uint32_t screen_width, uint32_t screen_height,
    const uint8_t *pixels, uint64_t size, uint32_t stride, uint32_t surface_width, uint32_t surface_height, uint32_t format,
    const Tb371fcRect *source, const Tb371fcRect *target, bool blend) {
    const uint32_t width = source->width, height = source->height;
    if (format != 0x42475241 /* BGRA */ || !width || !height || width != target->width || height != target->height ||
        source->x > surface_width || width > surface_width - source->x || source->y > surface_height ||
        height > surface_height - source->y || target->x > screen_width || width > screen_width - target->x ||
        target->y > screen_height || height > screen_height - target->y || stride % 4 || stride / 4 < surface_width ||
        (uint64_t)stride * surface_height > size) return false;
    for (uint32_t row = 0; row < height; ++row) {
        const uint32_t *in = (const uint32_t *)(const void *)(pixels + (uint64_t)stride * (source->y + row)) + source->x;
        volatile uint32_t *out = screen + (uint64_t)(screen_stride / 4) * (target->y + row) + target->x;
        if (blend) for (uint32_t x = 0; x < width; ++x) out[x] = tb371fc_over(out[x], in[x]);
        else for (uint32_t x = 0; x < width; ++x) out[x] = in[x];
    }
    return true;
}
