/* SPDX-License-Identifier: MIT
 * Host-only file, mock, and QTest adapters for the production SDCC2 driver.
 */
#define _FILE_OFFSET_BITS 64
#define _POSIX_C_SOURCE 200809L
#include "sdcc2.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fd, qtest;
static unsigned commands[64];
static unsigned calls;
static char reply[128];

static void receive(void)
{
    assert(fgets(reply, sizeof(reply), stdin) && !strncmp(reply, "OK", 2));
}

/* The pages the kernel's transport maps; it panics on any other. */
static void mapped(uint32_t address)
{
    static const uint32_t pages[] = {SDCC2_PAGES};
    for (unsigned i = 0; i < sizeof(pages) / sizeof(pages[0]); ++i)
        if (address - pages[i] < 4096U) return;
    assert(!"register outside the mapped pages");
}

static uint32_t load(uint32_t address, unsigned width)
{
    mapped(address);
    printf("read%c 0x%x\n", " bw l"[width], address);
    receive();
    return (uint32_t)strtoul(reply + 3, NULL, 0);
}

static void store(uint32_t address, unsigned width, uint32_t value)
{
    mapped(address);
    static uint32_t argument;
    if (address == 0x08804008) argument = value;
    if (address == 0x0880400c) {
        unsigned index = value >> 24;
        /* Strictly closed read-only whitelist: NO CMD24/CMD25/CMD38! Index 6 only as ACMD6 right after CMD55, or as CMD6 for high speed. */
        static unsigned previous;
        assert(index != 6 || previous == 55 || argument == 0x80fffff1);
        previous = index;
        assert(index < 64 && (index == 0 || index == 6 || index == 2 || index == 3 || index == 7 ||
               index == 8 || index == 9 || index == 12 || index == 13 || index == 17 ||
               index == 18 || index == 41 || index == 55));
        commands[index]++;
    }
    printf("write%c 0x%x 0x%x\n", " bw l"[width], address, value);
    receive();
}

static void delay(unsigned us)
{
    printf("clock_step %u\n", us * 1000);
    receive();
}

static struct sdcc2_host host = {.load = load, .store = store, .delay_us = delay};

/* The DMA area as the guest's memory holds it. */
static void sync_guest(struct sdcc2_host *h, size_t offset, size_t bytes, int to_device)
{
    printf("%s 0x%" PRIx64 " 0x%zx", to_device ? "write" : "read", h->dma_physical + offset, bytes);
    if (to_device) {
        printf(" 0x");
        for (size_t i = 0; i < bytes; ++i) printf("%02x", h->dma_area[offset + i]);
    }
    printf("\n");
    if (to_device) {
        receive();
        return;
    }
    char *line = malloc(bytes * 2 + 16);
    assert(line && fgets(line, (int)(bytes * 2 + 16), stdin) && !strncmp(line, "OK 0x", 5));
    for (size_t i = 0; i < bytes; ++i) {
        const char digits[3] = {line[5 + 2 * i], line[6 + 2 * i], 0};
        h->dma_area[offset + i] = (uint8_t)strtoul(digits, NULL, 16);
    }
    free(line);
}

static int raw(void *ctx, uint64_t offset, void *dst, size_t bytes)
{
    (void)ctx;
    calls++;
    if (qtest) return sdcc2_read(&host, offset, dst, bytes);
    return pread(fd, dst, bytes, (off_t)offset) == (ssize_t)bytes ? 0 : EIO;
}

/* ---- Self-contained mock controller for CMD18/CMD12, fallback & >4 GiB LBA ---- */
struct mock_sd {
    uint32_t status;
    uint32_t arg;
    uint32_t blkcnt;
    uint32_t cur_lba;
    uint32_t rem_blocks;
    uint32_t word_idx;
    uint32_t cmd_counts[64];
    uint32_t last_cmd18_lba;
    uint32_t last_cmd17_lba;
    uint32_t last_cmd18_trnmod;
    uint32_t last_cmd12_flags;
    uint32_t sw_rst_cmd_dat;
    int fail_fast; /* every data block fails until the root clock is XO again */
    int fail_cmd18_mode; /* 0 = ok, 1 = fail on CMD18 R1, 2 = fail mid-data block 2, 3 = fail CMD12 */
    int card_sending_data;
};

static struct mock_sd g_mock;

static uint32_t mock_pattern_word(uint32_t lba, uint32_t widx)
{
    return (lba * 0x9e3779b1U) ^ (widx * 0x01010101U) ^ 0x5a5a0000U;
}

static uint32_t mock_load(uint32_t addr, unsigned width)
{
    (void)width;
    switch (addr) {
    case 0x08804024U: /* PRESENT */
        return 0x00010000U; /* card inserted, CMD/DAT not inhibited */
    case 0x0880402fU: /* SW_RST */
        return 0U;
    case 0x08804030U: /* STATUS */
        return g_mock.status;
    case 0x0880402cU: /* CLOCK: internal clock stable */
        return 2U;
    case 0x08804010U: /* RESP0 */
        return 0x00000900U; /* ready_for_data, tran state, no R1 errors */
    case 0x08804020U: { /* DATA_PORT */
        uint32_t w = mock_pattern_word(g_mock.cur_lba, g_mock.word_idx++);
        if (g_mock.word_idx >= 128U) {
            g_mock.word_idx = 0U;
            g_mock.cur_lba++;
            if (g_mock.rem_blocks > 0U) g_mock.rem_blocks--;
            if (g_mock.fail_cmd18_mode == 2 && g_mock.card_sending_data && g_mock.rem_blocks == 2U) {
                g_mock.status = 0x00208000U; /* Data CRC error */
            } else if (g_mock.rem_blocks > 0U) {
                g_mock.status |= 0x20U; /* BRR for next block */
            } else {
                g_mock.status |= 0x02U; /* TC */
            }
        }
        return w;
    }
    default:
        return 0U;
    }
}

static void mock_store(uint32_t addr, unsigned width, uint32_t val)
{
    (void)width;
    if (addr == 0x00114010U && val == 1U) g_mock.fail_fast = 0;
    if (addr == 0x08804004U) {
        g_mock.blkcnt = val >> 16;
    } else if (addr == 0x08804008U) {
        g_mock.arg = val;
    } else if (addr == 0x0880402fU) {
        if ((val & 0x06U) == 0x06U) g_mock.sw_rst_cmd_dat++;
    } else if (addr == 0x08804030U) {
        g_mock.status &= ~val;
    } else if (addr == 0x0880400cU) {
        unsigned idx = val >> 24;
        assert(idx == 12U || idx == 17U || idx == 18U);
        g_mock.cmd_counts[idx]++;
        if (g_mock.fail_fast && idx != 12U) {
            g_mock.status = 0x00208000U;
            return;
        }
        if (idx == 18U) {
            assert(!g_mock.card_sending_data);
            g_mock.last_cmd18_lba = g_mock.arg;
            g_mock.last_cmd18_trnmod = val & 0xffffU;
            if (g_mock.fail_cmd18_mode == 1) {
                /* Card accepted CMD18 and entered sending-data state, but host hit a response fault. */
                g_mock.card_sending_data = 1;
                g_mock.status = 0x00018000U; /* CMD timeout/CRC error */
                return;
            }
            g_mock.card_sending_data = 1;
            g_mock.cur_lba = g_mock.arg;
            g_mock.rem_blocks = g_mock.blkcnt;
            g_mock.word_idx = 0U;
            g_mock.status = 0x21U; /* CC | BRR */
        } else if (idx == 12U) {
            g_mock.last_cmd12_flags = (val >> 16) & 0xffU;
            assert(g_mock.last_cmd12_flags == 0xdbU); /* SDHCI Abort Command Type (0xC0) | R1b (0x1b) */
            if (g_mock.fail_cmd18_mode == 3 && g_mock.cmd_counts[12] == 1U) {
                /* First CMD12 fails while card stays in sending-data state; retry Abort CMD12 must stop it. */
                g_mock.status = 0x00018000U;
                return;
            }
            g_mock.card_sending_data = 0;
            g_mock.rem_blocks = 0U;
            g_mock.status = 0x03U; /* CC | TC (R1b) */
        } else if (idx == 17U) {
            assert(!g_mock.card_sending_data);
            assert(g_mock.blkcnt == 1U);
            g_mock.last_cmd17_lba = g_mock.arg;
            g_mock.cur_lba = g_mock.arg;
            g_mock.rem_blocks = 1U;
            g_mock.word_idx = 0U;
            g_mock.status = 0x21U; /* CC | BRR */
        }
    }
}

static void mock_delay(unsigned us) { (void)us; }

static void verify_pattern(const uint8_t *buf, uint32_t start_lba, uint32_t blocks)
{
    for (uint32_t b = 0; b < blocks; ++b) {
        for (uint32_t w = 0; w < 128U; ++w) {
            const uint8_t *p = buf + (size_t)b * 512U + w * 4U;
            uint32_t got = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
            assert(got == mock_pattern_word(start_lba + b, w));
        }
    }
}

/* Writes: a card of 1 MiB in memory behind the ADMA2 descriptor. */
static struct {
    uint32_t arg, status, busy, mode;
    unsigned commands[64], spoil;
    uint8_t card[2048 * 512], area[SDCC2_DMA_BYTES];
} wr;

static uint32_t write_load(uint32_t a, unsigned width)
{
    (void)width;
    if (a == 0x08804024U) return 0x00010000U | (wr.busy ? (wr.busy--, 0U) : 0x00100000U);
    if (a == 0x08804030U) return wr.status;
    if (a == 0x08804010U) return 0x900U;
    return 0;
}

static void write_store(uint32_t a, unsigned width, uint32_t v)
{
    if (a == 0x08804008U) wr.arg = v;
    if (a == 0x08804004U) wr.mode = v;
    if (a == 0x08804030U) wr.status &= width == 2 ? ~(v & 0xffffU) : ~v;
    if (a != 0x0880400cU) return;
    const unsigned index = v >> 24, blocks = wr.mode >> 16;
    wr.commands[index]++;
    wr.status |= 1;
    if (index == 12) wr.busy = 600;
    if (index != 25) return;
    assert((v & 0xffffU) == 0x23U && (wr.mode & 0xfffU) == 512U && blocks && wr.arg + blocks <= 2048U);
    const uint8_t *d = wr.area + SDCC2_MAX_MULTI_BLOCKS * 512U;
    assert(d[0] == 0x23 && (uint32_t)(d[2] | d[3] << 8) == (blocks * 512U & 0xffffU));
    if (wr.spoil) {wr.spoil--; wr.status |= 0x00208000U; return;} /* the data's checksum */
    memcpy(wr.card + wr.arg * 512U, wr.area, blocks * 512U);
    wr.status |= 2;
}

static void write_sync(struct sdcc2_host *h, size_t offset, size_t bytes, int to_device) {(void)h; (void)offset; (void)bytes; (void)to_device;}

static int run_write_suite(void)
{
    static uint8_t data[300 * 512], zero[512];
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = (uint8_t)(i * 7 + i / 512 + 1);
    struct sdcc2_host h = {.load = write_load, .store = write_store, .delay_us = mock_delay, .sectors = 2048, .dma_area = wr.area, .dma_sync = write_sync};
    /* Without a window, and for each sector around it: refused before anything reaches the card. */
    assert(sdcc2_write(&h, 1000 * 512, data, 512) == EPERM);
    h.write_first = 1000; h.write_count = 300;
    assert(sdcc2_write(&h, 999 * 512, data, 1024) == EPERM && sdcc2_write(&h, 1299 * 512, data, 1024) == EPERM);
    assert(sdcc2_write(&h, 1300 * 512, data, 512) == EPERM && sdcc2_write(&h, 0, data, 512) == EPERM);
    assert(sdcc2_write(&h, 1000 * 512 + 1, data, 512) == EINVAL && sdcc2_write(&h, 1000 * 512, data, 0) == EINVAL);
    assert(!wr.commands[25]);
    assert(!sdcc2_write(&h, 1000 * 512, data, sizeof(data)));
    assert(!memcmp(wr.card + 1000 * 512, data, sizeof(data)) && !memcmp(wr.card + 999 * 512, zero, 512) && !memcmp(wr.card + 1300 * 512, zero, 512));
    assert(wr.commands[25] == 3 && wr.commands[12] == 3 && wr.commands[13] == 3);
    /* A chunk that fails is written again; one that always fails is an error, and never a success. */
    memset(wr.card, 0, sizeof(wr.card));
    wr.spoil = 2;
    assert(!sdcc2_write(&h, 1100 * 512, data, 1024) && !memcmp(wr.card + 1100 * 512, data, 1024));
    wr.spoil = 9;
    assert(sdcc2_write(&h, 1100 * 512, data, 512));
    /* A window that does not fit the card is none. */
    h.write_count = 2000;
    assert(sdcc2_write(&h, 1100 * 512, data, 512) == EPERM);
    return 0;
}

static int run_mock_suite(void)
{
    run_write_suite();
    /* 1. Multi-chunk (> 128 blocks) + trailing single block on a 256 GiB SDXC card at LBA > 0x00800000 (> 4 GiB). */
    const uint64_t card_256gib_sectors = (256ULL << 30) / 512ULL; /* 536,870,912 sectors */
    const uint32_t high_lba = 0x10000080U; /* 128 GiB + 64 KiB (>> 4 GiB, > 0x00800000) */
    const uint32_t nblocks = 129U; /* 128 via CMD18+CMD12 + 1 via CMD17 */
    uint8_t *buf = malloc((size_t)nblocks * 512U);
    assert(buf != NULL);

    memset(&g_mock, 0, sizeof(g_mock));
    struct sdcc2_host mh = {.load = mock_load, .store = mock_store, .delay_us = mock_delay, .sectors = card_256gib_sectors};
    assert(sdcc2_read(&mh, (uint64_t)high_lba * 512ULL, buf, (size_t)nblocks * 512U) == 0);
    verify_pattern(buf, high_lba, nblocks);
    assert(g_mock.cmd_counts[18] == 1U && g_mock.cmd_counts[12] == 1U && g_mock.cmd_counts[17] == 1U);
    assert(g_mock.last_cmd18_lba == high_lba);
    assert(g_mock.last_cmd18_trnmod == 0x0032U);
    assert(g_mock.last_cmd12_flags == 0xdbU);
    assert(g_mock.last_cmd17_lba == high_lba + 128U);
    assert((mh.flags & SDCC2_HOST_SINGLE_BLOCK_ONLY) == 0U);

    /* 2. Mid-transfer CMD18 data CRC failure -> CMD12 + SW_RST_CMD|DAT + automatic CMD17 fallback. */
    for (int mode = 1; mode <= 3; ++mode) {
        memset(&g_mock, 0, sizeof(g_mock));
        g_mock.fail_cmd18_mode = mode;
        mh.sectors = card_256gib_sectors;
        mh.flags = 0U;
        const uint32_t fb_lba = 0x00800100U; /* > 4 GiB */
        assert(sdcc2_read(&mh, (uint64_t)fb_lba * 512ULL, buf, 4U * 512U) == 0);
        verify_pattern(buf, fb_lba, 4U);
        assert(g_mock.cmd_counts[18] == 1U);
        assert(g_mock.cmd_counts[12] >= (mode == 3 ? 2U : 1U));
        assert(g_mock.last_cmd12_flags == 0xdbU);
        assert(g_mock.cmd_counts[17] == 4U);
        assert(g_mock.sw_rst_cmd_dat >= 2U);
        assert((mh.flags & SDCC2_HOST_SINGLE_BLOCK_ONLY) != 0U);
        assert(!g_mock.card_sending_data);
        /* Subsequent multi-block reads stay on CMD17 without retrying broken CMD18. */
        assert(sdcc2_read(&mh, (uint64_t)(fb_lba + 4U) * 512ULL, buf, 2U * 512U) == 0);
        verify_pattern(buf, fb_lba + 4U, 2U);
        assert(g_mock.cmd_counts[18] == 1U && g_mock.cmd_counts[17] == 6U);
    }

    /* 2b. Final physical sectors of 256 GiB card: last sector automatically uses CMD17 (avoids CMD12 OUT_OF_RANGE). */
    memset(&g_mock, 0, sizeof(g_mock));
    mh.sectors = card_256gib_sectors;
    mh.flags = 0U;
    const uint32_t tail4_lba = (uint32_t)(card_256gib_sectors - 4ULL);
    assert(sdcc2_read(&mh, (uint64_t)tail4_lba * 512ULL, buf, 4U * 512U) == 0);
    verify_pattern(buf, tail4_lba, 4U);
    assert(g_mock.cmd_counts[18] == 1U && g_mock.cmd_counts[12] == 1U && g_mock.cmd_counts[17] == 1U);
    assert(g_mock.last_cmd18_lba == tail4_lba && g_mock.last_cmd17_lba == tail4_lba + 3U);

    /* 2c. Reads that fail at 50 MHz go on at 19.2 MHz, with CMD18 again. */
    memset(&g_mock, 0, sizeof(g_mock));
    g_mock.fail_fast = 1;
    mh.sectors = card_256gib_sectors;
    mh.flags = SDCC2_HOST_WIDE_BUS | SDCC2_HOST_HIGH_SPEED;
    assert(sdcc2_read(&mh, (uint64_t)high_lba * 512ULL, buf, 4U * 512U) == 0);
    verify_pattern(buf, high_lba, 4U);
    assert(mh.flags == SDCC2_HOST_WIDE_BUS && g_mock.cmd_counts[18] == 2U && g_mock.cmd_counts[17] == 1U);

    /* 3. Bounds & 2 TiB / 32-bit LBA overflow rejection. */
    mh.sectors = (1ULL << 32) + 1ULL;
    assert(sdcc2_read(&mh, 0, buf, 512U) == EINVAL);
    mh.sectors = card_256gib_sectors;
    assert(sdcc2_read(&mh, card_256gib_sectors * 512ULL, buf, 512U) == EINVAL);
    assert(sdcc2_read(&mh, (card_256gib_sectors - 1ULL) * 512ULL, buf, 1024U) == EINVAL);
    assert(sdcc2_read(&mh, UINT64_MAX - 511ULL, buf, 512U) == EINVAL);

    free(buf);
    fprintf(stderr, "PASS: sdcc2 mock CMD18+CMD12, fallback, and >4GiB LBA suite\n");
    return 0;
}

/* A card and a controller that can signal with 1.8 V: only what sdcc2_init() asks for. */
static struct {
    uint32_t reg[0x300 / 4], arg, status, word, clock, root;
    unsigned commands[64], refuse, supply;
    int card_low, lines_low;
} uhs;

static uint32_t uhs_load(uint32_t a, unsigned width)
{
    (void)width;
    if (a == 0x00152018U) return 1;
    if (a == 0x00100000U) return 0x80000000U;
    if (a == 0x00114004U || a == 0x00114008U) return 1;
    if (a == 0x0011400cU) return 0;
    if (a == 0x0f90e004U) return 1;
    if (a - 0x08804000U >= 0x300U) return 0;
    switch (a - 0x08804000U) {
    case 0x20: return uhs.word++ == 4 ? uhs.arg & 15U : 0; /* CMD6: the function asked for */
    case 0x24: return 0x10000U | (uhs.lines_low ? 0 : 0x00f00000U);
    case 0x2c: return uhs.clock | 2U;
    case 0x2f: return 0;
    case 0x30: return uhs.status;
    case 0x240: return uhs.reg[0x3c / 4] >> 16 & 8U ? 4 : 0;
    }
    return uhs.reg[(a - 0x08804000U) / 4] >> (a & 3U) * 8;
}

static void uhs_store(uint32_t a, unsigned width, uint32_t v)
{
    if (a == 0x00114010U) uhs.root = v;
    const uint32_t off = a - 0x08804000U;
    if (off >= 0x300U) return;
    if (off == 0x30) {
        uhs.status &= ~v;
        return;
    }
    if (off == 0x2c) {
        if (!(uhs.clock & 4U) && (v & 4U) && uhs.card_low) {
            assert(uhs.supply == 1 && (uhs.reg[0x20c / 4] & 0x18000U) == 0x18000U);
            if (uhs.refuse != 2) uhs.lines_low = 0; /* the card saw the clock at the new voltage */
        }
        uhs.clock = v;
        return;
    }
    const uint32_t mask = (width == 4 ? 0xffffffffU : (1U << width * 8) - 1U) << (a & 3U) * 8;
    uhs.reg[off / 4] = (uhs.reg[off / 4] & ~mask) | (v << (a & 3U) * 8 & mask);
    if (off == 8) uhs.arg = v;
    if (off != 0xc) return;
    const unsigned index = v >> 24;
    uint32_t *response = &uhs.reg[4];
    uhs.commands[index]++;
    uhs.status = index == 6 && uhs.word == 0 && (v & 0x200000U) ? 0x23U : 1U;
    if (index == 8) *response = 0x1aa;
    else if (index == 55) *response = 0x20;
    else if (index == 41) *response = 0xc0ff8000U | (uhs.refuse == 1 ? 0 : uhs.arg & 1U << 24);
    else if (index == 11) uhs.card_low = uhs.lines_low = 1, *response = 0;
    else if (index == 3) *response = 0x00010000U;
    else if (index == 9) uhs.reg[7] = 1U << 22, uhs.reg[5] = 0xffU << 8;
    else if (index == 13) *response = 0x900;
    else *response = 0;
}

static int uhs_supply(struct sdcc2_host *h)
{
    (void)h;
    assert(!(uhs.clock & 4U)); /* the clock rests while the voltage changes */
    uhs.supply = 1;
    return 0;
}

/* refuse 1: a card without 1.8 V. 2: a card that never lets its lines go. */
static int run_uhs_suite(void)
{
    for (unsigned refuse = 0; refuse < 3; ++refuse) {
        memset(&uhs, 0, sizeof uhs);
        uhs.refuse = refuse;
        struct sdcc2_host h = {.load = uhs_load, .store = uhs_store, .delay_us = mock_delay, .io_1v8 = uhs_supply};
        const int err = sdcc2_init(&h);
        assert(uhs.commands[11] == (refuse != 1));
        if (refuse == 2) {
            assert(err == EIO && !h.sectors);
            continue;
        }
        assert(!err && h.sectors == 256U * 1024U && (h.flags & SDCC2_HOST_HIGH_SPEED));
        assert(!!(h.flags & SDCC2_HOST_1V8) == !refuse && uhs.supply == !refuse);
        assert(uhs.root == (refuse ? 0x60bU : 0x10bU) && (uhs.reg[0x3c / 4] >> 16) == (refuse ? 0 : 10U));
    }
    fprintf(stderr, "PASS: 1.8 V start, card without it, card that hangs\n");
    return 0;
}

static struct {
    unsigned step, polls, releases;
    uint32_t present, clock, vendor, ack;
    int rail_error, stuck_clock;
} halt;

static uint32_t halt_load(uint32_t addr, unsigned width)
{
    (void)width;
    mapped(addr);
    switch (addr) {
    case 0x08804024: return halt.present;
    case 0x0880402c: return halt.clock;
    case 0x08804240: return 5; /* BUS_OFF + IO_LOW */
    case 0x0880420c: return halt.vendor;
    case 0x0f9b7000: return 0xabcd3fffU;
    default: return 0;
    }
}

static void halt_store(uint32_t addr, unsigned width, uint32_t value)
{
    static const uint32_t order[] = {
        0x08804038, 0x08804034, 0x08804244, 0x0880402c, 0x08804029,
        0x0f54b004, 0x0f54b000, 0x0f9b7000
    };
    mapped(addr);
    if (halt.step < sizeof(order)/sizeof(*order)) {
        assert(addr == order[halt.step++]);
        if (addr == 0x0f9b7000) assert(value == 0xabcd3e00U);
        else if (addr == 0x0f54b000) assert(value == 512U);
        else assert(value == 0);
        if (addr == 0x0880402c && !halt.stuck_clock) halt.clock = value;
        if (addr == 0x08804029) assert(width == 1 && !halt.clock);
        return;
    }
    assert(halt.releases == 1);
    switch (addr) {
    case 0x0880420c:
        assert(!halt.rail_error && value == (halt.vendor | 0x18000U));
        halt.vendor = value;
        break;
    case 0x08804248: assert(value == 5); break;
    case 0x0880424c: halt.ack = value; break;
    default: assert(!"unexpected register during shutdown");
    }
}

static int halt_release(void)
{
    assert(halt.step == 8 && !halt.clock);
    ++halt.releases;
    return halt.rail_error;
}

static void halt_delay(unsigned us)
{
    assert(us == 2);
    ++halt.polls;
}

static int run_shutdown_suite(void)
{
    struct sdcc2_host h = {.load = halt_load, .store = halt_store, .delay_us = halt_delay};
    assert(sdcc2_shutdown(&h, halt_release) == ENODEV && !halt.step);
    for (unsigned scenario = 0; scenario < 6; ++scenario) {
        memset(&halt, 0, sizeof halt);
        halt.clock = 5;
        halt.vendor = scenario == 0 ? 0xa1cU : 0x18a1cU;
        halt.present = scenario == 1 ? 0 : 0x00110000U;
        halt.rail_error = scenario == 2 ? EIO : 0;
        if (scenario == 3) halt.present |= 2U;
        if (scenario == 4) halt.present &= ~0x00100000U;
        halt.stuck_clock = scenario == 5;
        h.sectors = 1024;
        h.write_count = 100;
        const int err = sdcc2_shutdown(&h, halt_release);
        if (scenario >= 3) {
            assert(err == ETIMEDOUT && !halt.releases && halt.polls == 50000);
            assert(halt.step == (halt.stuck_clock ? 4U : 0U));
            continue;
        }
        assert(err == halt.rail_error && halt.ack == (err ? 10U : 5U));
        assert(!h.sectors && !h.write_count && halt.releases == 1);
        assert(halt.vendor == 0x18a1cU);
        assert(sdcc2_shutdown(&h, halt_release) == ENODEV && halt.releases == 1);
    }
    fprintf(stderr, "PASS: SDCC2 shutdown, removal, failed votes, busy card and clock timeout\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "mock")) {
        return run_mock_suite() | run_uhs_suite() | run_shutdown_suite();
    }
    assert(argc == 4 || argc == 5);
    setbuf(stdout, NULL);
    qtest = !strcmp(argv[1], "qtest");
    fd = open(argv[2], O_RDONLY);
    assert(fd >= 0);
    uint64_t sectors = (uint64_t)lseek(fd, 0, SEEK_END) / 512;
    if (qtest) {
        int init = sdcc2_init(&host);
        fprintf(stderr, "init=%d sectors=%" PRIu64 " ACMD41=%u status=%x present=%x response=%x\n",
                init, host.sectors, commands[41], load(0x08804030, 4), load(0x08804024, 4), load(0x08804010, 4));
        assert(!init && host.sectors == sectors);
        /* Without a running GPLL0 (the cold clock profile) the bus stays at 19.2 MHz. */
        unsigned fast = load(0x00152018, 4) & load(0x00100000, 4) >> 31 & 1U;
        assert(commands[6] == 1U + fast && (host.flags & SDCC2_HOST_WIDE_BUS));
        assert(!!(host.flags & SDCC2_HOST_HIGH_SPEED) == fast);
        fprintf(stderr, "high speed=%u\n", fast);
    }
    uint8_t scratch[1024];
    struct route_a_ufs_slice_selector want = {.has_part_guid = 1};
    struct route_a_ufs_slice s;
    memset(&s, 0xff, sizeof(s));
    assert(!route_a_ufs_parse_uuid_to_gpt_guid(argv[3], want.part_guid_raw));
    if (argc == 5) {
        want.has_lba_range = 1;
        assert(!route_a_ufs_parse_lba_range(argv[4], &want.expected_start_lba, &want.expected_block_count));
    }
    int err = sdcc2_slice_open(raw, NULL, sectors, &want, scratch, &s);
    if (!strcmp(argv[1], "reject")) {
        assert(err && !s.valid);
        unsigned before = calls;
        assert(sdcc2_slice_read(&s, raw, NULL, 0, scratch, 512) && calls == before);
        return 0;
    }
    assert(!err && s.valid && s.block_size == 512 && s.block_count >= 8192);
    assert(!sdcc2_slice_read(&s, raw, NULL, 0, scratch, 512) && !memcmp(scratch, "SDCC2-BEGIN", 11));
    assert(!sdcc2_slice_read(&s, raw, NULL, s.byte_length - 512, scratch, 512));
    assert(!memcmp(scratch, "SDCC2-END", 9));

    /* Multi-block read (64 KiB + 2 KiB = 132 blocks spanning 2 CMD18+CMD12 chunks) verified byte-for-byte. */
    const size_t multi_bytes = 132U * 512U;
    uint8_t *got_multi = malloc(multi_bytes);
    uint8_t *exp_multi = malloc(multi_bytes);
    assert(got_multi != NULL && exp_multi != NULL);
    assert(!sdcc2_slice_read(&s, raw, NULL, 0, got_multi, multi_bytes));
    assert(pread(fd, exp_multi, multi_bytes, (off_t)s.byte_offset) == (ssize_t)multi_bytes);
    assert(memcmp(got_multi, exp_multi, multi_bytes) == 0);
    /* Also verify multi-block read at the end of the slice (including > 4 GiB offsets on large sparse cards). */
    const uint64_t tail_off = s.byte_length - 65536U;
    assert(!sdcc2_slice_read(&s, raw, NULL, tail_off, got_multi, 65536U));
    assert(pread(fd, exp_multi, 65536U, (off_t)(s.byte_offset + tail_off)) == 65536);
    assert(memcmp(got_multi, exp_multi, 65536U) == 0);
    if (qtest) { /* the same bytes through ADMA2, then the fall back to the data port */
        static uint8_t area[SDCC2_DMA_BYTES];
        host.dma_area = area;
        host.dma_physical = 0x84000000;
        host.dma_sync = sync_guest;
        memset(got_multi, 0, multi_bytes);
        assert(!sdcc2_slice_read(&s, raw, NULL, tail_off, got_multi, 65536U));
        assert(!memcmp(got_multi, exp_multi, 65536U) && !memcmp(area, exp_multi, 65536U) && host.dma_area == area);
        assert(!sdcc2_slice_read(&s, raw, NULL, tail_off + 512, got_multi, 1536U));
        assert(!memcmp(got_multi, exp_multi + 512, 1536U) && host.dma_area == area);
        host.dma_physical = 0; /* no memory there: the descriptor cannot be read */
        assert(!sdcc2_slice_read(&s, raw, NULL, tail_off, got_multi, 65536U));
        assert(!memcmp(got_multi, exp_multi, 65536U) && !host.dma_area);
        assert(!(load(0x08804028, 1) & 0x18));
        commands[18] -= 4;
        commands[12] -= 4;
        fprintf(stderr, "ADMA2 reads and the fall back verified\n");
    }
    free(got_multi);
    free(exp_multi);

    unsigned before = calls;
    assert(sdcc2_slice_read(&s, raw, NULL, s.byte_length - 512, scratch, 1024) == ERANGE);
    assert(sdcc2_slice_read(&s, raw, NULL, UINT64_MAX - 511, scratch, 512) == ERANGE);
    assert(sdcc2_slice_read(&s, raw, NULL, 1, scratch, 512) == EINVAL);
    assert(sdcc2_slice_read(&s, raw, NULL, 0, scratch, 513) == EINVAL);
    s.byte_offset = 0;
    assert(sdcc2_slice_read(&s, raw, NULL, 0, scratch, 512) == EINVAL);
    assert(calls == before);
    if (qtest) {
        assert((host.flags & SDCC2_HOST_SINGLE_BLOCK_ONLY) == 0U);
        assert(commands[18] == 3U && commands[12] == 3U);
        fprintf(stderr, "Verified %u CMD17 + %u CMD18/CMD12 reads, zero card writes\n",
                commands[17], commands[18]);
    }
    close(fd);
    return 0;
}
