/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Microphone.c against a made-up controller with a made-up codec behind it: a device that answers only after its reset, to its number and with a
 * running bus, and the two sets of port settings. */
#include "Microphone.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static uint32_t blocks[MIC_BLOCKS][0x4000];
static uint8_t codec[0x4000];
static uint32_t answer, answers, bank, broken, commands;
static bool reset, bus_was_reset, absent;
static uint64_t slept;

static uint32_t read_it(void *c, enum microphone_block block, uint32_t at)
{
    (void)c;
    assert(at % 4 == 0 && at / 4 < 0x4000);
    if (block == MIC_BUS) {
        const bool runs = (blocks[MIC_BUS][0x1044 / 4] & 2) && (blocks[MIC_TX][2] & 1) && (blocks[MIC_TX][0] & 1);
        switch (at) {
        case 0x14: return runs;
        case 0x30c: return answers << 16;
        case 0x318: assert(answers); --answers; return answer;
        case 0x1090: return runs && !reset && !absent ? 1u << 4 : 0;            /* number 2 */
        case 0x540: return 0x01170223;
        case 0x544: return 0x0d;
        }
    }
    return blocks[block][at / 4];
}
static void write_it(void *c, enum microphone_block block, uint32_t at, uint32_t value)
{
    (void)c;
    assert(at % 4 == 0 && at / 4 < 0x4000);
    if (block == MIC_TX && at == 8 && (value & 2)) bus_was_reset = true;
    if (block == MIC_BUS && at == 0x208) {blocks[MIC_BUS][0x200 / 4] &= ~value; return;}
    if (block == MIC_BUS && (at == 0x300 || at == 0x304)) {
        const uint32_t where = value & 0xffff, id = value >> 16 & 15, device = value >> 20 & 15, data = value >> 24;
        assert(where < sizeof(codec) && !reset);
        ++commands;
        if (at == 0x304) {
            assert(device == 2 && id < 15 && data == 1);
            if (broken && commands >= broken) return;
            answers = 1;
            answer = codec[where] | id << 8;
        } else if (device == 15) {
            assert(id == 15 && where == 0x70 && data == 0x0f && (blocks[MIC_BUS][0x105c / 4] & 0xff) == 0x0f);
            bank = 1;
            blocks[MIC_BUS][0x200 / 4] |= 1 << 10;
        } else {
            assert(device == 2 && id < 15);
            codec[where] = (uint8_t)data;
        }
        return;
    }
    blocks[block][at / 4] = value;
}
static void reset_it(void *c, bool on) {(void)c; reset = on; if (on) {memset(codec, 0, sizeof(codec)); codec[0x300e] = 0x20; bank = 0;}}
static void sleep_it(void *c, uint32_t us) {(void)c; slept += us;}
static const struct microphone_io io = {NULL, read_it, write_it, reset_it, sleep_it};

int main(void)
{
    const uint32_t *const tx = blocks[MIC_TX], *const bus = blocks[MIC_BUS];
    for (int run = 0; run < 2; ++run) {
        assert(microphone_start(&io) == 0 && bus_was_reset && bank == 1 && slept < 1000000);
        /* the controller's ports 2 and 3, second set: interval, offset, channel; lane */
        assert(bus[0x1264 / 4] == 0x01000101 && bus[0x1364 / 4] == 0x02000001 && bus[0x1268 / 4] == 0 && bus[0x1368 / 4] == 1);
        /* the codec's ports 1 and 2 say the same */
        assert(codec[0x132] == 1 && codec[0x134] == 1 && codec[0x138] == 0 && codec[0x130] == 1);
        assert(codec[0x232] == 1 && codec[0x234] == 0 && codec[0x238] == 1 && codec[0x230] == 2);
        assert(codec[0x300e] == 0x26 && codec[0x3011] == 6 && codec[0x300f] == 0 && codec[0x3022] == 0x50 && codec[0x3025] == 0x50);
        assert(codec[0x3410] == 1 && codec[0x3411] == 0x10 && codec[0x3408] == 0x18 && codec[0x3409] == 0xf0);
        assert(tx[0x100 / 4] == 1 && tx[0x104 / 4] == 1 && tx[0x108 / 4] == 4 && tx[0x10c / 4] == 1);
        assert(tx[0x400 / 4] == 0x24 && tx[0x480 / 4] == 0x24 && tx[0x40c / 4] == 12 && tx[0x48c / 4] == 12 && !(tx[0x404 / 4] & 0x60));
        assert(blocks[MIC_VA][0] == 1 && blocks[MIC_VA][1] == 1 && blocks[MIC_VA][0x20] == 2);
        microphone_stop(&io);
        assert(reset && !(tx[0x400 / 4] & 0x20) && !tx[0] && !bus[0x1044 / 4] && !blocks[MIC_VA][0]);
        bus_was_reset = false;
        slept = 0;
    }
    commands = 0;
    broken = 20;                                                /* the codec stops to answer: an error, and an end */
    assert(microphone_start(&io) == EIO && commands < 30);
    microphone_stop(&io);
    broken = 0;
    absent = true;
    assert(microphone_start(&io) == ENXIO);
    microphone_stop(&io);
    puts("OK");
    return 0;
}
