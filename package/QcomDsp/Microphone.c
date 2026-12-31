/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The way of the sound: microphone 1 on ADC1, microphone 5 on ADC4 of the codec; its SoundWire ports 1 and 2; the controller's ports 2 and 3;
 * decimators 0 and 1 of the TX macro at 48 kHz. Registers and order are those of Linux 7.3.11 (soundwire/qcom.c and stream.c, lpass-tx-macro.c,
 * lpass-va-macro.c, wcd938x.c), the choice of inputs and the gains those of tb371fc-mainline, which has them from the maker's settings.
 * Everything is set up anew at each start, from the codec's reset on. Interrupts are not used. */
#include "Microphone.h"
#include <sys/errno.h>

enum {
    /* the VA macro makes the frame clock for its neighbours; both macros start alike */
    CLOCK = 0x0, FRAMES = 0x4, BUS_CLOCK = 0x8, VA_TOP = 0x80, TX_9600 = 0x90, TX_AMIC0 = 0xd0, TX_AMIC1 = 0xd4, TX_INPUT = 0x100, TX_SEC7 = 0x42c,
    TX_PATH = 0x400, PATH = 0x0, CONFIG = 0x4, VOLUME = 0xc, GATE = 0x18,           /* of a decimator, 0x80 apart */
    RATE_48000 = 4, MUTE = 1 << 4, RUN = 1 << 5, CUT_150HZ = 2 << 5, CUT = 3 << 5,
    /* the SoundWire controller, version 1.5.1 */
    BUS_COMP = 0x4, BUS_STATUS = 0x14, BUS_EVENTS = 0x200, BUS_MASK = 0x204, BUS_CLEAR = 0x208, BUS_WRITE = 0x300, BUS_READ = 0x304, BUS_FLUSH = 0x308,
    BUS_FIFO = 0x30c, BUS_RETRY = 0x314, BUS_ANSWER = 0x318, BUS_NUMBERING = 0x500, BUS_NAME = 0x530, BUS_FRAME = 0x101c, BUS_RUN = 0x1044,
    BUS_CONFIG = 0x1048, BUS_DEVICES = 0x1090, BUS_PORT = 0x1124, BUS_LANE = 0x1128, BUS_BITS = 0x112c, BUS_COLUMNS = 0x1134,
    BANK = 0x40, FRAME_50_16 = 1 << 3 | 7, EVERYONE = 15, SENT = 1 << 10,
    /* the codec */
    ANA_BIAS = 0x3001, ANA_TX1 = 0x300e, ANA_TX2 = 0x300f, ANA_TX4 = 0x3011, ANA_MICB1 = 0x3022, ANA_MICB3 = 0x3025, SLEEP_CTL = 0x3103,
    AMIC_MUX = 0x3127, SWR_RATE = 0x3405, ANA_CLOCKS = 0x3408, DIG_CLOCKS = 0x3409, MODE_0_1 = 0x3410, MODE_2_3 = 0x3411, TX_CLOCKS = 0x3417,
    REQUEST = 0x3457, HIFI = 1, BIAS_1800 = 16 /* 1.0 V + 50 mV a step */, GAIN_9DB = 6, GAIN_12DB = 12,
};

static uint32_t get(const struct microphone_io *io, enum microphone_block block, uint32_t at) {return io->read(io->context, block, at);}
static void put(const struct microphone_io *io, enum microphone_block block, uint32_t at, uint32_t value) {io->write(io->context, block, at, value);}
static void change(const struct microphone_io *io, enum microphone_block block, uint32_t at, uint32_t mask, uint32_t value)
{
    put(io, block, at, (get(io, block, at) & ~mask) | value);
}
static void nap(const struct microphone_io *io, uint32_t microseconds) {io->sleep(io->context, microseconds);}

/* ---- the bus ---- */

struct bus {
    const struct microphone_io *io;
    uint32_t device, number;                                    /* the codec's; of the last command */
    int error;                                                  /* the first one stays, and nothing is sent after it */
};

static uint32_t command(struct bus *b, uint32_t device, uint32_t at, uint32_t data)
{
    if (device != EVERYONE) {
        b->number = (b->number + 1) % 15;
    }
    return at | (device == EVERYONE ? 15 : b->number) << 16 | device << 20 | data << 24;
}
static bool sent(struct bus *b)
{
    for (unsigned i = 0; get(b->io, MIC_BUS, BUS_FIFO) >> 8 & 31; ++i) {
        if (i == 30) {
            b->error = b->error ? b->error : EIO;
            return false;
        }
        nap(b->io, 100);
    }
    return true;
}
static void tell(struct bus *b, uint32_t at, uint32_t value)
{
    if (!b->error) {
        put(b->io, MIC_BUS, BUS_WRITE, command(b, b->device, at, value));
        (void)sent(b);
    }
}
static uint32_t ask(struct bus *b, uint32_t at)
{
    if (b->error) {
        return 0;
    }
    const uint32_t question = command(b, b->device, at, 1);
    for (unsigned i = 0; i < 3; ++i) {
        put(b->io, MIC_BUS, BUS_READ, question);
        nap(b->io, 250);
        for (unsigned wait = 0; wait < 30 && !(get(b->io, MIC_BUS, BUS_FIFO) >> 16 & 31); ++wait) {
            nap(b->io, 500);
        }
        if (get(b->io, MIC_BUS, BUS_FIFO) >> 16 & 31) {
            const uint32_t answer = get(b->io, MIC_BUS, BUS_ANSWER);
            if ((answer >> 8 & 15) == b->number) {
                return answer & 255;
            }
        }
        put(b->io, MIC_BUS, BUS_FLUSH, 1);
        nap(b->io, 500);
    }
    b->error = EIO;
    return 0;
}
static void amend(struct bus *b, uint32_t at, uint32_t mask, uint32_t value)
{
    const uint32_t before = ask(b, at);
    tell(b, at, (before & ~mask) | value);
}

static int bus_start(struct bus *b)
{
    const struct microphone_io *const io = b->io;
    unsigned i;

    put(io, MIC_BUS, BUS_FRAME, FRAME_50_16);
    put(io, MIC_BUS, BUS_NUMBERING, 1);
    put(io, MIC_BUS, BUS_MASK, 0x1ffff);
    change(io, MIC_BUS, BUS_CONFIG, 31u << 17, 31u << 17);
    put(io, MIC_BUS, BUS_RUN, 2);
    put(io, MIC_BUS, BUS_RETRY, 7 | 1u << 31);
    put(io, MIC_BUS, BUS_COMP, 1);
    put(io, MIC_BUS, BUS_COMP, 2);
    put(io, MIC_BUS, BUS_CLEAR, 0xffffffff);
    put(io, MIC_BUS, BUS_COMP, 3);
    for (i = 0; !(get(io, MIC_BUS, BUS_STATUS) & 1); ++i) {
        if (i == 100) {
            return ENODEV;
        }
        nap(io, 500);
    }
    /* The controller numbers the devices that report. A name has 48 bits: version 2 and a jumper's number, maker 0x0217, part 0x010d, class 0. */
    for (i = 0; i < 100; ++i) {
        const uint32_t devices = get(io, MIC_BUS, BUS_DEVICES);
        for (uint32_t device = 1; device <= 11; ++device) {
            if ((devices >> device * 2 & 3) && (get(io, MIC_BUS, BUS_NAME + 8 * device) & 0xfffffff0) == 0x01170220
                && (get(io, MIC_BUS, BUS_NAME + 4 + 8 * device) & 0xffff) == 0x0d) {
                b->device = device;
                return 0;
            }
        }
        nap(io, 1000);
    }
    return ENXIO;
}

/* Channel by channel: the codec's port and channel, the controller's port, where in the frame. sm8250.dtsi's port settings, and the codec's map. */
static const struct {uint8_t from, channel, to, offset, lane;} way[2] = {{1, 1 << 0, 2, 1, 0}, {2, 1 << 1, 3, 0, 1}};
enum {INTERVAL = 1};                                                                    /* every second bit slot */

/* The bus has two sets of settings; the unused one is filled, then everyone changes over at once. */
static void bus_carry(struct bus *b)
{
    const struct microphone_io *const io = b->io;
    for (unsigned i = 0; i < 2; ++i) {
        const uint32_t port = 0x100u * way[i].from, there = 0x100u * (way[i].to - 1u);
        put(io, MIC_BUS, BUS_BITS + there, 0);
        put(io, MIC_BUS, BUS_LANE + there + BANK, way[i].lane);
        put(io, MIC_BUS, BUS_COLUMNS + there + BANK, 0xf0);
        put(io, MIC_BUS, BUS_PORT + there + BANK, INTERVAL | (uint32_t)way[i].offset << 8 | (uint32_t)way[i].channel << 24);
        amend(b, port + 0x02, 15, 0);                           /* even flow, real data */
        tell(b, port + 0x03, 0);                                /* one bit a sample */
        tell(b, port + 0x32, INTERVAL);
        tell(b, port + 0x34, way[i].offset);
        tell(b, port + 0x38, way[i].lane);
        tell(b, port + 0x30, way[i].channel);
    }
    if (b->error) {
        return;
    }
    change(io, MIC_BUS, BUS_FRAME + BANK, 0xff, FRAME_50_16);
    put(io, MIC_BUS, BUS_CLEAR, SENT);
    put(io, MIC_BUS, BUS_WRITE, command(b, EVERYONE, 0x70, FRAME_50_16));
    for (unsigned i = 0; sent(b) && !(get(io, MIC_BUS, BUS_EVENTS) & SENT); ++i) {
        if (i == 100) {
            b->error = ETIMEDOUT;
            return;
        }
        nap(io, 1000);
    }
    put(io, MIC_BUS, BUS_CLEAR, SENT);
}

/* ---- the codec ---- */

static void codec_wake(struct bus *b)
{
    static const struct {uint16_t at; uint8_t mask, value;} settings[] = {
        {0x3132, 0xf0, 0x00}, {0x3140, 0x1f, 0x15}, {0x3141, 0x1f, 0x15}, {0x30dd, 0xc0, 0x80}, {0x345b, 0x02, 0x02}, {0x31e1, 0xff, 0x14},
        {0x31df, 0x1f, 0x08}, {0x34d0, 0xff, 0x55}, {0x34d1, 0xff, 0x44}, {0x34d2, 0xff, 0x11}, {0x34d3, 0xff, 0x00}, {0x34d4, 0xff, 0x00},
        {0x306b, 0xe0, 0xe0}, {0x306e, 0xe0, 0xe0}, {0x3071, 0xe0, 0xe0}, {0x3074, 0xe0, 0xe0}, {0x308f, 0x01, 0x00}, {0x30e2, 0xc0, 0xc0},
        {ANA_MICB1, 0x3f, BIAS_1800}, {ANA_MICB3, 0x3f, BIAS_1800},
    };
    amend(b, SLEEP_CTL, 0x0e, 0x0e);
    amend(b, SLEEP_CTL, 0x80, 0x80);
    nap(b->io, 1000);
    amend(b, SLEEP_CTL, 0x40, 0x40);
    nap(b->io, 1000);
    amend(b, 0x312a, 0x10, 0x00);
    amend(b, 0x3029, 0xf0, 0x80);
    amend(b, ANA_BIAS, 0x80, 0x80);
    amend(b, ANA_BIAS, 0x40, 0x40);
    nap(b->io, 10000);
    amend(b, ANA_BIAS, 0x40, 0x00);
    for (unsigned i = 0; i < sizeof(settings) / sizeof(settings[0]); ++i) {
        amend(b, settings[i].at, settings[i].mask, settings[i].value);
    }
}
static void codec_listen(struct bus *b)
{
    amend(b, ANA_TX1, 0x1f, GAIN_9DB);
    amend(b, ANA_TX4, 0x1f, GAIN_9DB);
    amend(b, AMIC_MUX, 0x20, 0);                                /* ADC4 hears input 5 */
    amend(b, DIG_CLOCKS, 0xf0, 0xf0);
    amend(b, ANA_CLOCKS, 0x10, 0x10);
    amend(b, TX_CLOCKS, 0x01, 0x01);
    amend(b, ANA_MICB1, 0xc0, 0x40);
    amend(b, ANA_MICB3, 0xc0, 0x40);
    nap(b->io, 1000);
    amend(b, REQUEST, 0x03, 0x02);
    amend(b, ANA_TX2, 0x40, 0x40);                              /* the first high-pass filters start charged */
    amend(b, ANA_TX4, 0x20, 0x20);
    amend(b, MODE_0_1, 0x0f, HIFI);
    amend(b, MODE_2_3, 0xf0, HIFI << 4);
    amend(b, DIG_CLOCKS, 0x90, 0x90);
    amend(b, ANA_TX2, 0x40, 0);
    amend(b, ANA_TX4, 0x20, 0);
    tell(b, SWR_RATE, 0);                                       /* 9.6 MHz, for either set */
    amend(b, ANA_CLOCKS, 0x18, 0x18);
}

/* ---- all of it ---- */

int microphone_start(const struct microphone_io *io)
{
    static const uint8_t from[2] = {1, 4};                      /* ADC1 and ADC4, counted from 1 */
    struct bus b = {io, 0, 0, 0};
    int error;

    /* Clock and data of the bus: function 1, 2 mA; the data lines keep their level. */
    put(io, MIC_PINS, 0x0000, 1 << 2);
    put(io, MIC_PINS, 0x1000, 1 << 2 | 2);
    put(io, MIC_PINS, 0x2000, 1 << 2 | 2);
    change(io, MIC_SLEW, 0xa000, 0x3f, 0x15);

    change(io, MIC_VA, CLOCK, 1, 1);
    change(io, MIC_VA, FRAMES, 3, 3);
    change(io, MIC_VA, FRAMES, 3, 1);
    change(io, MIC_VA, VA_TOP, 2, 2);
    change(io, MIC_TX, TX_9600, 1, 1);
    change(io, MIC_TX, CLOCK, 1, 1);
    change(io, MIC_TX, FRAMES, 1, 1);
    change(io, MIC_TX, BUS_CLOCK, 2, 2);
    change(io, MIC_TX, BUS_CLOCK, 1, 1);
    change(io, MIC_TX, BUS_CLOCK, 2, 0);
    change(io, MIC_TX, TX_SEC7, 0x3f, 0x0a);
    put(io, MIC_TX, TX_AMIC0, 0);
    put(io, MIC_TX, TX_AMIC1, 0);

    io->reset(io->context, true);
    nap(io, 20);
    io->reset(io->context, false);
    nap(io, 20);
    if ((error = bus_start(&b))) {
        return error;
    }
    codec_wake(&b);
    for (unsigned i = 0; i < 2; ++i) {
        const uint32_t path = TX_PATH + 0x80 * i;
        put(io, MIC_TX, TX_INPUT + 4 + 8 * i, 1);               /* from the bus */
        change(io, MIC_TX, TX_INPUT + 8 * i, 15, from[i]);
        change(io, MIC_TX, path + CONFIG, 1 << 7 | 3 << 1, 0);
        change(io, MIC_TX, path + PATH, 15 | MUTE, RATE_48000 | MUTE);
    }
    bus_carry(&b);
    codec_listen(&b);
    if (b.error) {
        return b.error;
    }
    for (unsigned i = 0; i < 2; ++i) {
        const uint32_t path = TX_PATH + 0x80 * i;
        change(io, MIC_TX, path + PATH, RUN, RUN);
        change(io, MIC_TX, path + CONFIG, CUT, CUT_150HZ);      /* until the start's step is gone */
        change(io, MIC_TX, path + GATE, 3, 2);
        change(io, MIC_TX, path + GATE, 3, 1);
        nap(io, 6000);
        put(io, MIC_TX, path + VOLUME, GAIN_12DB);
    }
    nap(io, 100000);
    for (unsigned i = 0; i < 2; ++i) {
        change(io, MIC_TX, TX_PATH + 0x80 * i + PATH, MUTE, 0);
    }
    nap(io, 200000);
    for (unsigned i = 0; i < 2; ++i) {
        const uint32_t path = TX_PATH + 0x80 * i;
        change(io, MIC_TX, path + CONFIG, CUT, 0);              /* 4 Hz */
        change(io, MIC_TX, path + GATE, 3, 2);
        change(io, MIC_TX, path + GATE, 3, 1);
    }
    return 0;
}

void microphone_stop(const struct microphone_io *io)
{
    for (unsigned i = 0; i < 2; ++i) {
        change(io, MIC_TX, TX_PATH + 0x80 * i + PATH, MUTE | RUN, MUTE);
    }
    io->reset(io->context, true);                               /* the codec, with the microphones' supply, is off */
    put(io, MIC_BUS, BUS_RUN, 0);
    change(io, MIC_TX, BUS_CLOCK, 1, 0);
    change(io, MIC_TX, FRAMES, 1, 0);
    change(io, MIC_TX, CLOCK, 1, 0);
    change(io, MIC_VA, CLOCK, 1, 0);
    change(io, MIC_VA, FRAMES, 1, 0);
    change(io, MIC_VA, VA_TOP, 2, 0);
}
