/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Dsp.c against a made-up DSP in the same memory, which speaks as Linux's qcom_glink_native.c expects it from the real one. */
#include "Dsp.h"
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {SIZE = 0x200000, PART = 0x100000, PART_SIZE = 0x20000, GLOBAL = 0x10000, ROOM = 4096};
static uint8_t *ram;
static struct dsp *dsp;
static struct dsp_memory memory;
static struct dsp_channel *channel;
static unsigned rings[3], locked, sending, got, slow;
static char last[4096];
static uint32_t last_size;
static void peer(void);

void dsp_host_ring(void *host, uint32_t signal) {assert(host == ram && signal < 3); ++rings[signal];}
bool dsp_host_lock(void *host) {assert(host == ram && !locked); locked = 1; return true;}
void dsp_host_unlock(void *host) {assert(host == ram && locked); locked = 0;}
void dsp_host_lock_sending(void *host) {assert(host == ram && !sending); sending = 1;}
void dsp_host_unlock_sending(void *host) {assert(host == ram && sending); sending = 0;}
void dsp_host_sleep(uint32_t us)
{
    (void)us;
    peer();
    if (!sending) {
        dsp_poll(dsp);                  /* the polling thread */
    }
}
void *dsp_host_alloc(size_t size) {return calloc(1, size);}
void dsp_host_free(void *p, size_t size) {memset(p, 0xee, size); free(p);}
void dsp_host_log(const char *format, ...) {va_list a; va_start(a, format); vprintf(format, a); va_end(a);}

static uint32_t *word(uint32_t at) {return (uint32_t *)(void *)(ram + at);}
static uint16_t *half(uint32_t at) {return (uint16_t *)(void *)(ram + at);}
static void partition(unsigned i, uint32_t at, uint32_t size, uint16_t a, uint16_t b)
{
    const uint32_t e = SIZE - 4096 + 32 + i * 48;
    *word(e) = *half(at + 4) = 0;
    *word(e) = at; *word(e + 4) = size; *half(e + 12) = a; *half(e + 14) = b; *word(e + 16) = 64;
    *word(at) = 0x54525024; *half(at + 4) = a; *half(at + 6) = b; *word(at + 8) = size; *word(at + 12) = 32; *word(at + 16) = size;
}

/* The other side: it reads what we wrote, one command at a time, and answers. */
static uint32_t *ends, credit, told;
static uint8_t *to, *from;
static char seen[70000];
static uint32_t seen_size, done[8], dones;

static void say(const void *a, uint32_t n, const void *b, uint32_t m)
{
    uint8_t flat[ROOM] = {0};
    memcpy(flat, a, n);
    if (m) {
        memcpy(flat + n, b, m);
    }
    for (uint32_t i = 0; i < ((n + m + 7) & ~7u); ++i) {
        from[(ends[3] + i) % ROOM] = flat[i];
    }
    ends[3] = (ends[3] + ((n + m + 7) & ~7u)) % ROOM;
}
static void word3(uint16_t command, uint16_t number, uint32_t value)
{
    const struct {uint16_t c, n; uint32_t v;} out = {command, number, value};
    say(&out, 8, NULL, 0);
}
static void intent(uint32_t id, uint32_t size)
{
    const uint32_t out[] = {5 | 7 << 16, 1, size, id};
    say(out, 16, NULL, 0);
}
static uint32_t hear(void *data, uint32_t at, uint32_t size)
{
    for (uint32_t i = 0; i < size; ++i) {
        ((uint8_t *)data)[i] = to[(ends[0] + at + i) % 16384];
    }
    return size;
}
static void peer(void)
{
    struct {uint16_t c, n; uint32_t v, a, b;} in;
    if (!ends || ends[0] == ends[1] || (slow && slow--)) {
        return;
    }
    hear(&in, 0, sizeof(in));
    uint32_t size = 8;
    switch (in.c) {
    case 0: word3(0, 1, 5); word3(1, 1, in.v); break;
    case 1: assert(in.n == 1 && in.v == 1); told |= 1; break;
    case 2: assert(in.n == 1 && in.v == 14); hear(last, 8, in.v); assert(!strcmp(last, "apr_audio_svc")); size += 16; word3(4, in.n, 0); told |= 4; break;
    case 4: assert(in.n == 7); told |= 2; break;
    case 5: assert(in.n == 1 && in.v == 1); size = 16; ++credit; break;
    case 6: case 14: assert(dones < 8); done[dones++] = in.v | (uint32_t)in.c << 16; break;
    case 7: assert(in.v == 40000 || in.v == 300); intent(in.v == 300 ? 90 : 91, in.v); word3(8, 7, 1); break;
    case 9: case 12:
        size = 16 + in.a;
        if (in.c == 9) {
            seen_size = 0;
        }
        seen_size += hear(seen + seen_size, 16, in.a);
        if (!in.b) {
            word3(in.v == 91 ? 6 : 14, 7, in.v);
        }
        break;
    case 8: assert(in.n == 1 && in.v == 1); told |= 8; break;
    case 11: assert(in.n == 7); break;
    default: assert(!"a command nobody sends");
    }
    ends[0] = (ends[0] + ((size + 7) & ~7u)) % 16384;
}

static void receive(void *context, struct dsp_channel *from_channel, const void *data, uint32_t size)
{
    assert(context == &got && from_channel == channel && size <= sizeof(last) && !sending);
    memcpy(last, data, size);
    last_size = size;
    ++got;
}
static dsp_receive_t offer(void *context, struct dsp_channel *offered, const char *name, void **receiver)
{
    assert(context == last);
    if (strcmp(name, "apr_audio_svc")) {
        return NULL;
    }
    channel = offered;
    *receiver = &got;
    return receive;
}
static void both(void) {for (unsigned i = 0; i < 60; ++i) {peer(); dsp_poll(dsp);}}

int main(void)
{
    const struct dsp_config config = {.name = "test", .processor = 2, .smp2p_in = 443, .smp2p_out = 429, .offer = offer, .context = last};
    uint32_t size, *in;
    setvbuf(stdout, NULL, _IONBF, 0);
    ram = aligned_alloc(4096, SIZE);
    memset(ram, 0, SIZE);
    assert(dsp_memory_open(&memory, ram, SIZE, ram) == ENODEV);
    *word(0x40 + 28) = 12 << 16;
    *word(SIZE - 4096) = 0x434f5424; *word(SIZE - 4092) = 1; *word(SIZE - 4088) = 3;
    partition(0, GLOBAL, 0x8000, 0xfffe, 0xfffe);
    partition(1, PART, PART_SIZE, 0, 2);
    partition(2, PART + PART_SIZE, PART_SIZE, 2, 9);
    *word(PART + PART_SIZE - 64) = 0xa5a5 | 480 << 16;      /* from the DSP: its ring grows from the end */
    *word(PART + PART_SIZE - 60) = ROOM;
    *word(PART + 16) = PART_SIZE - 64 - ROOM;
    assert(!dsp_memory_open(&memory, ram, SIZE, ram) && memory.items == 512 && memory.part[2] == PART && !memory.part[9]);
    assert(!dsp_memory_alloc(&memory, 5, 100, 20) && dsp_memory_get(&memory, 5, 100, &size) == ram + GLOBAL + 48 && size == 20);
    assert(dsp_memory_alloc(&memory, 5, 101, 0x7fff) == ENOMEM && !dsp_memory_get(&memory, 5, 101, &size));
    assert(dsp_memory_get(&memory, 2, 480, &size) == ram + PART + PART_SIZE - 64 - ROOM && size == ROOM);

    assert((dsp = dsp_create(&memory, &config, ram)) && rings[2] == 1 && rings[0] == 1);
    ends = dsp_memory_get(&memory, 2, 478, NULL);
    to = dsp_memory_get(&memory, 2, 479, NULL);
    from = dsp_memory_get(&memory, 2, 480, NULL);
    ends[0] = ends[3] = 0;
    const uint32_t *out = dsp_memory_get(&memory, 2, 429, &size);
    assert(out[0] == 0x504d5324 && out[1] == 0x101 && out[2] == 2 << 16 && out[3] == (1 << 16 | 16) && !strcmp((const char *)&out[5], "master-kernel"));
    assert(!dsp_poll(dsp) && !dsp_signals(dsp));

    assert(!dsp_memory_alloc(&memory, 2, 443, 340));
    in = dsp_memory_get(&memory, 2, 443, NULL);
    in[0] = 0x504d5324; in[1] = 0x101; in[3] = 1 << 16 | 16; in[4] = 1; strcpy((char *)&in[5], "slave-kernel");
    assert(dsp_poll(dsp) && out[4] == 2);                   /* a start is acknowledged */
    in[9] = DSP_READY | DSP_HANDOVER;
    assert(dsp_poll(dsp) && dsp_signals(dsp) == 6 && !dsp_poll(dsp));

    ends[3] = ROOM - 24;                                    /* everything after this goes round the end of the ring */
    ends[2] = ROOM - 24;
    both();
    assert(told == 1);
    {const uint32_t open[] = {2 | 9 << 16, 11}; say(open, 8, "fastrpcglin", 12);}
    both();
    assert(!channel);
    {const uint32_t open[] = {2 | 7 << 16, 14}; say(open, 8, "apr_audio_svc", 14);}
    both();
    assert(channel && dsp_channel_open(channel) && told == 7 && credit == 5);

    {const uint32_t data[] = {9 | 7 << 16, 3, 5, 0}; say(data, 16, "hello", 5);}
    both();
    assert(got == 1 && last_size == 5 && !memcmp(last, "hello", 5) && dones == 1 && done[0] == (3 | 14 << 16));
    word3(7, 7, 3000);                                      /* a larger buffer, used once, filled in two pieces */
    both();
    assert(credit == 6 && (told & 8));
    static char big[3000];
    memset(big, 'x', sizeof(big));
    {const uint32_t data[] = {9 | 7 << 16, 6, 2000, 1000}; say(data, 16, big, 2000);}
    both();
    assert(got == 1);
    {const uint32_t data[] = {12 | 7 << 16, 6, 1000, 0}; say(data, 16, big, 1000);}
    both();
    assert(got == 2 && last_size == 3000 && !memcmp(last, big, 3000) && dones == 2 && done[1] == (6 | 6 << 16));

    static const char small[300] = "small";
    assert(!dsp_send(channel, small, sizeof(small)));       /* the DSP is asked for a buffer first */
    both();
    assert(seen_size == 300 && !memcmp(seen, "small", 5));
    static char huge[40000];
    for (unsigned i = 0; i < sizeof(huge); ++i) {
        huge[i] = (char)(i * 7 + i / 251);
    }
    slow = 30;                                              /* larger than the ring, and a DSP that takes its time */
    assert(!dsp_send(channel, huge, sizeof(huge)));
    both();
    assert(seen_size == sizeof(huge) && !memcmp(seen, huge, sizeof(huge)));
    assert(!dsp_send(channel, "again", 6));                 /* the buffer of 300 is free again */
    both();
    assert(seen_size == 6);

    word3(3, 7, 0);
    both();
    assert(!dsp_channel_open(channel) && dsp_send(channel, "x", 1) == ENOTCONN);
    word3(99, 7, 0);                                        /* nonsense ends the ring, not the kernel */
    both();
    assert(!locked && !sending);
    puts("OK");
    return 0;
}
