/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The device's clock: which frame plays when. The kernel says so in steps of a period and up to some milliseconds late; the sound server wants
 * an even line, and on it the times of the multiples of `step`. */
#ifndef MAC_SOUND_CLOCK_H
#define MAC_SOUND_CLOCK_H

#include <stdint.h>

struct sound_clock {
    double ticks;                       /* of the host's clock in a frame, nominal */
    double frame, time;                 /* a point of the line */
    double zero, zero_time;             /* the last multiple of `step` that has passed */
    double step;
    uint64_t seen;
};

static inline void clock_start(struct sound_clock *c, double ticks, double step, uint64_t now)
{
    *c = (struct sound_clock){.ticks = ticks, .step = step, .time = (double)now, .zero_time = (double)now};
}
/* `frames` had been played at `at`. A single report moves the line by a small part of the difference, the first one completely. */
static inline void clock_see(struct sound_clock *c, uint64_t frames, uint64_t at)
{
    if (!at || frames <= c->seen) return;
    const double expected = c->time + ((double)frames - c->frame) * c->ticks, error = (double)at - expected;
    const int far = error > 4800 * c->ticks || error < -4800 * c->ticks;
    c->time = expected + (!c->seen || far ? error : error / 32);
    c->frame = (double)frames;
    c->seen = frames;
}
static inline void clock_zero(struct sound_clock *c, uint64_t now, double *sample, uint64_t *host)
{
    for (;;) {
        const double next = c->zero + c->step, time = c->time + (next - c->frame) * c->ticks;
        if (time > (double)now) break;
        c->zero = next;
        c->zero_time = time > c->zero_time ? time : c->zero_time + 1;
    }
    *sample = c->zero;
    *host = (uint64_t)c->zero_time;
}
#endif
