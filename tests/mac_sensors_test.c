/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Hub.c against a made-up sensor DSP that speaks as Linux's QRTR, libqmi and libssc expect it. */
#include "Hub.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static uint8_t sent[8][512];
static size_t sizes[8];
static unsigned count, covers;
static bool closed;
static int post(const void *m, size_t n) {assert(count < 8 && n <= 512 && n % 4 == 0); memcpy(sent[count], m, n); sizes[count++] = n; return 0;}
static int offline(const void *m, size_t n) {(void)m; (void)n; return EPIPE;}
static void cover(bool c) {++covers; closed = c;}
static struct hub hub = {.send = post, .cover = cover};
static uint32_t word(unsigned i, unsigned at) {uint32_t v; memcpy(&v, sent[i] + at, 4); return v;}

static int say(unsigned version, uint32_t type, uint32_t from, uint32_t to, bool confirm, const void *data, uint32_t n)
{
    uint8_t exact[1024] = {0};
    uint32_t head = 32;
    if (version == 1) {
        const uint32_t h[] = {1, type, 9, from, confirm, n, 1, to};
        memcpy(exact, h, 32);
    } else {
        const uint16_t ports[] = {9, (uint16_t)from, 1, (uint16_t)to};
        const uint8_t h[] = {3, (uint8_t)type, confirm, 0};
        memcpy(exact, h, 4); memcpy(exact + 4, &n, 4); memcpy(exact + 8, ports, 8);
        head = 16;
    }
    memcpy(exact + head, data, n);
    return hub_receive(&hub, exact, head + ((n + 3) & ~3u));
}
static void service(uint32_t type, uint32_t number)
{
    const uint32_t p[] = {type, number, 1, 9, 77};
    assert(!say(1, type, 0xfffffffe, 0xfffffffe, false, p, 20));
}
/* An indication with one event. */
static int event(uint64_t low, uint64_t high, uint32_t what, const void *payload, uint8_t n, bool confirm)
{
    uint8_t m[200] = {4, 0, 0, 0x22, 0}, *p = m + 7;
    uint8_t *const tlv = p;
    *p++ = 1; *p++ = 8; *p++ = 0; memset(p, 0, 8); p += 8;              /* the client's id, before the report */
    *p++ = 2; p += 4;
    uint8_t *const pb = p;
    *p++ = 1 << 3 | 2; *p++ = 18; *p++ = 9; memcpy(p, &low, 8); p += 8; *p++ = 17; memcpy(p, &high, 8); p += 8;
    *p++ = 2 << 3 | 2; *p++ = (uint8_t)(5 + 9 + 2 + n);
    *p++ = 1 << 3 | 5; memcpy(p, &what, 4); p += 4;
    *p++ = 2 << 3 | 1; memset(p, 1, 8); p += 8;
    *p++ = 3 << 3 | 2; *p++ = n; memcpy(p, payload, n); p += n;
    pb[-2] = (uint8_t)(p - pb); pb[-4] = (uint8_t)(p - pb + 2);
    m[5] = (uint8_t)(p - tlv);
    return say(confirm ? 3 : 1, 1, 77, 0x4000, confirm, m, (uint32_t)(p - m));
}
static void hall(int state, int status) {const uint8_t b[] = {8, (uint8_t)state, 16, (uint8_t)status}; assert(!event(5, 6, 770, b, 4, false));}

int main(void)
{
    assert(!hub_hello(&hub) && count == 1 && sizes[0] == 52 && word(0, 4) == 2 && word(0, 12) == 0xfffffffe && word(0, 32) == 2);
    const uint32_t hello[5] = {2};
    assert(!say(1, 2, 0xfffffffe, 0xfffffffe, false, hello, 20) && count == 2);
    assert(!say(1, 2, 0xfffffffe, 0xfffffffe, false, hello, 20) && count == 2);         /* no endless greeting */
    service(4, 66);
    assert(!hub_ask(&hub) && count == 2);                               /* some other service */
    service(4, 400);
    assert(count == 3 && word(2, 4) == 1 && word(2, 12) == 0x4000 && word(2, 24) == 9 && word(2, 28) == 77);
    static const uint8_t find[] = {0, 1, 0, 0x20, 0, 54, 0, 1, 47, 0, 45, 0, 10, 18, 9, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
        17, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 21, 0, 2, 0, 0, 26, 4, 8, 1, 16, 0, 34, 12, 18, 10, 10, 4, 'h', 'a', 'l', 'l',
        16, 1, 24, 1, 0x10, 1, 0, 1};
    assert(word(2, 20) == sizeof(find) && !memcmp(sent[2] + 32, find, sizeof(find)));

    const uint8_t none[] = {10, 4, 'h', 'a', 'l', 'l'};
    assert(!event(0xababababababababull, 0xababababababababull, 768, none, 6, false) && count == 3 && !hub.found);
    assert(!hub_ask(&hub) && count == 4);                               /* it asks until there is one */
    uint8_t one[6 + 20] = {10, 4, 'h', 'a', 'l', 'l', 18, 18, 9, 5, 0, 0, 0, 0, 0, 0, 0, 17, 6};
    hub.send = offline;
    assert(event(0xababababababababull, 0xababababababababull, 768, one, 26, false) == EPIPE);
    assert(!hub.found && hub_ask(&hub) == EPIPE);
    hub.send = post;
    assert(!event(0xababababababababull, 0xababababababababull, 768, one, 26, true) && count == 6 && hub.found);
    assert(word(4, 4) == 1 && sent[4][32 + 12 + 21] == 2 && sent[4][32 + 12 + 22] == 2 && sent[4][32 + 12 + 3] == 5);  /* 514, for sensor 5:6 */
    assert(word(5, 4) == 7 && word(5, 32) == 7 && word(5, 36) == 1 && word(5, 40) == 0x4000 && word(5, 28) == 77);      /* go on */
    hall(1, 0);
    assert(!covers);                                                    /* not settled */
    hall(0, 3); assert(covers == 1 && !closed);
    hall(0, 3); assert(covers == 1);
    hall(1, 3); assert(covers == 2 && closed);
    const uint8_t invalid[] = {8, 2, 16, 3}, wrong_type[] = {10, 0, 16, 3}, truncated[] = {8, 0, 16, 3, 24};
    assert(event(5, 6, 770, invalid, sizeof(invalid), false) == EBADMSG);
    assert(event(5, 6, 770, wrong_type, sizeof(wrong_type), false) == EBADMSG);
    assert(event(5, 6, 770, truncated, sizeof(truncated), false) == EBADMSG);
    assert(covers == 2 && closed);
    const uint8_t other[] = {8, 0, 16, 3};
    assert(!event(5, 7, 770, other, 4, false) && covers == 2);          /* another sensor */
    service(5, 400);
    assert(covers == 3 && !closed && !hub.port);

    /* Garbage: every length of a good message, and wrong lengths inside. */
    service(4, 400);
    uint8_t m[52] = {1, 0, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 77, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0x40};
    for (size_t n = 0; n < sizeof(m); ++n) {
        uint8_t exact[52];
        memcpy(exact, m, n);
        assert(hub_receive(&hub, exact, n) == EBADMSG);
    }
    for (unsigned i = 32; i < 52; ++i) {
        for (unsigned v = 0; v < 256; ++v) {m[i] = (uint8_t)v; count = 0; (void)hub_receive(&hub, m, sizeof(m));}
    }
    puts("OK");
    return 0;
}
