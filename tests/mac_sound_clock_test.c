// SPDX-License-Identifier: BSD-2-Clause-Patent
// The sound device's clock, fed as the kernel does it: in steps of a period, late by 0 to 5 ms, by a DSP that is 0.02 % fast.
#include "Clock.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    const double ticks = 19.2e6 / 48000, real = ticks / 1.0002, start = 1e9, lead = 3000;
    struct sound_clock c;
    clock_start(&c, ticks, 8192, (uint64_t)start);
    double sample = -1, last_sample = 0, last_time = start, worst = 0;
    uint64_t host = 0, seen = 0, seen_at = 0;
    srand(1);
    for (double now = start; now < start + 19.2e6 * 120; now += 96000) {        // every 5 ms for two minutes
        const double frames = (now - start - lead) / real;
        const uint64_t period = frames > 0 ? (uint64_t)frames / 512 * 512 : 0;
        if (period > seen) {seen = period; seen_at = (uint64_t)(start + lead + (double)period * real + rand() % 96000);}
        if (seen_at <= (uint64_t)now) clock_see(&c, seen, seen_at);
        clock_zero(&c, (uint64_t)now, &sample, &host);
        if (sample < last_sample || fmod(sample, 8192) != 0 || (double)host > now) {puts("not a clock"); return 1;}
        if (sample > last_sample) {
            const double error = (double)host - (start + lead + sample * real), rate = ((double)host - last_time) / (sample - last_sample) / real;
            if (now > start + 19.2e6 * 3) {
                if (fabs(error) > worst) worst = fabs(error);
                if (fabs(rate - 1) > 0.01) {printf("rate %f at %f\n", rate, sample); return 1;}
            }
            last_sample = sample;
            last_time = (double)host;
        }
    }
    if (worst > 96000 || sample < 48000 * 119.0) {printf("%f ticks off, at %f\n", worst, sample); return 1;}
    puts("OK");
    return 0;
}
