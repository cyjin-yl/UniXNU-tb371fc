/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Sound.c against a made-up sound program: the sizes and places of Linux's packed structures, the order, and what a refusal does. */
#include "Sound.h"
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static dsp_receive_t receiver;
static uint32_t log_of[64], sizes[64], count, refuse, silent, port_on, clock_on, stream_on, votes, asking;
static uint8_t sent[64][256];

static void answer(const uint8_t *to, uint32_t opcode, const uint32_t *body, uint32_t words)
{
    uint8_t p[64] = {0};
    memcpy(p, to, 20);
    p[0] = 0x80; p[1] = 1;                                      /* an answer; the tablet's DSP has 32 bytes before the contents */
    p[2] = (uint8_t)(32 + words * 4); p[3] = 0;
    p[4] = to[8]; p[5] = to[9]; p[8] = to[4]; p[9] = to[5];
    memcpy(p + 16, &opcode, 4);
    memset(p + 20, 0xee, 12);
    memcpy(p + 32, body, words * 4);
    receiver(NULL, NULL, p, 32 + words * 4);
}

void sound_host_ask(bool begin) {assert(asking == !begin); asking = begin;}
static uint32_t at_last(uint32_t offset) {uint32_t v; memcpy(&v, sent[count - 1] + offset, 4); return v;}

int dsp_send(struct dsp_channel *channel, const void *data, uint32_t size)
{
    uint32_t opcode, w;
    uint16_t half;
    const uint8_t *p = data;
    assert(channel == (void *)&count && size <= 256 && count < 64);
    memcpy(&half, p, 2); assert(half == 0x250);
    memcpy(&half, p + 2, 2); assert(half == size);
    assert(p[5] == 5 && p[9] == 4 && p[4] == p[8]);
    memcpy(&opcode, p + 16, 4);
    log_of[count] = opcode; sizes[count] = size; memcpy(sent[count], p, size); ++count;
    if (opcode == silent) return 0;
    if (opcode == refuse) {answer(p, 0x110e8, (uint32_t[]){opcode, 2}, 2); return 0;}
    switch (opcode) {
    case 0x1290c: assert(p[4] == 3); answer(p, 0x1290d, (uint32_t[]){1}, 1); return 0;
    case 0x10d92: assert(p[4] == 7); answer(p, 0x10d93, (uint32_t[]){0x77}, 1); return 0;
    case 0x10326: assert(p[4] == 8); answer(p, 0x10329, (uint32_t[]){0, 5}, 2); return 0;
    case 0x10dab: memcpy(&w, p + 28, 4); assert(w == 0x77);
        memcpy(&w, p + 20, 4);
        answer(p, 0x10d99, (uint32_t[]){w, 0}, 2); return 0;
    case 0x100f3: memcpy(&w, p + 20 + 44, 4); clock_on = w; break;
    case 0x100f4: assert(size == 32); ++votes; memcpy(&w, p + 20, 4); answer(p, 0x100f5, (uint32_t[]){0x90 + w}, 1); return 0;
    case 0x100f6: memcpy(&w, p + 20, 4); assert(at_last(24) == 0x90 + w); --votes; break;
    case 0x10dac: assert(p[7] == 2 && at_last(28) == 0x77 && at_last(32) == RECORD_PERIOD_BYTES);
        memcpy(&w, p + 20, 4);
        if (at_last(36) < 3) answer(p, 0x10d9a, (uint32_t[]){0, w}, 2);
        return 0;
    case 0x10db4: stream_on = 1; break;
    case 0x100e5: port_on = 1; break;
    case 0x100e6: port_on = 0; break;
    case 0x10db3: stream_on = 1; break;
    case 0x10bcd: stream_on = 0; break;
    default: break;
    }
    answer(p, 0x110e8, (uint32_t[]){opcode, 0}, 2);
    return 0;
}
void dsp_host_sleep(uint32_t us) {(void)us;}
void dsp_host_log(const char *format, ...) {va_list a; va_start(a, format); vprintf(format, a); va_end(a);}

static uint32_t at(unsigned i, uint32_t offset) {uint32_t v; memcpy(&v, sent[i] + 20 + offset, 4); return v;}

int main(void)
{
    static const uint32_t order[] = {0x100f3, 0x100ef, 0x100ef, 0x100e5, 0x10d92, 0x10db3, 0x10326, 0x10325, 0x10d98};
    /* what Linux 7.3.11 sends: header 20 and its packed structures; only the port's settings are longer there (a union) */
    static const uint32_t lengths[] = {20 + 16 + 12 + 20, 20 + 16 + 12 + 36, 20 + 16 + 12 + 28, 24, 20 + 8 + 12, 36, 48, 36, 44};
    void *context;
    unsigned i;

    assert(!sound_offered() && sound_wait_ready() == ENXIO);
    receiver = sound_offer((void *)&count, &context);
    assert(sound_offered() && sound_wait_ready() == 0 && count == 1);
    count = 0;
    assert(sound_open(0x180112345000ull) == 0 && count == 9);
    for (i = 0; i < 9; ++i) assert(log_of[i] == order[i] && sizes[i] == lengths[i]);
    assert(clock_on && port_on && stream_on);
    assert(at(0, 28 + 4) == 0x200 && at(0, 28 + 8) == 6144000 && at(0, 28 + 12) == 1);
    assert(at(1, 0) == (0x9000 | 48 << 16) && at(1, 28 + 8) == 48000 && at(1, 28 + 32) == 15);
    assert(at(2, 28 + 12) == (0 | 4 << 16) && at(2, 28 + 24) == 0xffffffff);
    assert(at(4, 8) == 0x12345000 && at(4, 12) == 0x1801 && at(4, 16) == 32768);
    assert(sent[5][6] == 1 && sent[5][7] == 1 && at(6, 0) == 1 << 16 && at(6, 20) == 0x05040201);
    assert(at(7, 8) == (1 | 1 << 16) && at(7, 12) == 5);
    count = 0;
    assert(sound_write(0) == 0 && sound_write(9) == 0 && sound_run() == 0 && sound_played() == 2);
    assert(at(1, 0) == 0x12345000 + SOUND_PERIOD_BYTES && at(1, 12) == SOUND_PERIOD_BYTES);
    count = 0;
    sound_close();
    assert(count == 5 && !clock_on && !port_on && !stream_on && sent[1][10] == 5);
    sound_close();
    assert(count == 5);

    for (i = 0; i < 9; ++i) {                                   /* a refusal at any step leaves nothing on */
        refuse = order[i];
        count = 0;
        assert(sound_open(0x1000) == EIO && !port_on && !stream_on && !clock_on);
    }
    refuse = 0;
    silent = 0x10db3;
    count = 0;
    assert(sound_open(0x1000) == ETIMEDOUT && !port_on && !clock_on);
    silent = 0;
    count = 0;
    assert(sound_open(0x1000) == 0);
    receiver(NULL, NULL, "x", 1);                               /* too short, and a wrong length: ignored */
    receiver(NULL, NULL, sent[0], 40);

    /* the recording, also with Linux's sizes: vote, clock; port, memory, stream, device, route, coding, all periods */
    static const uint32_t start[] = {0x100f4, 0x100f4, 0x100f3, 0x100f3};
    static const uint32_t steps[] = {0x100ef, 0x100e5, 0x10d92, 0x10db4, 0x10326, 0x10325, 0x10c10};
    static const uint32_t bytes[] = {20 + 16 + 12 + 16, 24, 40, 40, 48, 36, 20 + 36};
    count = 0;
    assert(!record_clocks_run() && record_clocks(true) == 0 && record_clocks_run() && count == 4 && votes == 2);
    for (i = 0; i < 4; ++i) assert(log_of[i] == start[i]);
    assert(at(0, 0) == 3 && at(1, 0) == 4 && at(2, 32) == 0x30c && at(3, 32) == 0x30d && at(3, 36) == 19200000);
    count = 0;
    assert(record_open(0x180112345000ull) == 0 && count == 7 + SOUND_PERIODS && record_filled() == 3);
    for (i = 0; i < 7; ++i) assert(log_of[i] == steps[i] && sizes[i] == bytes[i]);
    assert(at(0, 0) == (0xb037 | 28 << 16) && at(0, 32) == 48000 && at(0, 36) == 16 && at(0, 40) == (2 | 3 << 16));
    assert(at(4, 0) == 2 << 16 && at(5, 0) == 1 && at(5, 8) == (2 | 1 << 16) && at(6, 4) == 28 && at(6, 12) == 20);
    assert(record_run() == 0 && record_again(8) == 0 && record_filled() == 4);
    record_close();
    assert(record_clocks(false) == 0 && !votes && !clock_on && !stream_on && !record_clocks_run());
    count = 0;
    record_close();
    assert(count == 0);
    for (i = 0; i < 11; ++i) {
        refuse = i < 4 ? start[i] : steps[i - 4];
        count = 0;
        assert((record_clocks(true) || record_open(0x1000)) && !stream_on);
        refuse = 0;
        count = 0;
        assert(record_clocks(false) == 0 && !votes && !clock_on);
    }
    puts("OK");
    return 0;
}
