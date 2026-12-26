/* SPDX-License-Identifier: MIT
 * TB371FC SM8250 SDCC2. SDHC/SDXC only, 3 V, 1-bit PIO at XO speed.
 * Keep the command set closed: no DMA, card writes, switch functions or erase.
 */
#include "sdcc2.h"
#ifdef KERNEL
#include <sys/errno.h>
#else
#include <errno.h>
#endif

#define GCC 0x00114000U
#define HC  0x08804000U
#define GPIO75 0x0f54b000U
#define PRESENT (HC + 0x24)
#define CLOCK (HC + 0x2c)
#define STATUS (HC + 0x30)
#define R1_ERRORS 0xfdffe008U
#define R1 0x1aU
#define R2 0x09U
#define R3 0x02U
#define DATA 0x20U

static int wait_bits(struct sdcc2_host *h, uint32_t addr, unsigned width,
                     uint32_t mask, uint32_t want)
{
    for (unsigned i = 0; i < 10000; ++i) {
        uint32_t v = h->load(addr, width);
        if (addr == STATUS && (v & 0xffff8000U)) return EIO; /* SDHCI error bits [31:15]; ignore bit 7 removal glitch during rail ramp */
        if ((v & mask) == want) return 0;
        h->delay_us(10);
    }
    return ETIMEDOUT;
}

static int set_clock(struct sdcc2_host *h, unsigned divider)
{
    h->store(CLOCK, 2, 0);
    h->store(CLOCK, 2, divider | 1);
    if (wait_bits(h, CLOCK, 2, 2, 2)) return ETIMEDOUT;
    h->store(CLOCK, 2, divider | 5);
    return 0;
}

static void power_ack(struct sdcc2_host *h)
{
    uint32_t flags = h->load(HC + 0x240, 4) & 15;
    if (!flags) return;
    h->store(HC + 0x248, 4, flags);
    if (flags & 3) {
        h->store(GPIO75, 4, 1U << 9);
        h->store(GPIO75 + 4, 4, flags & 2);
        if (flags & 2) h->delay_us(100000); /* BH201 redriver */
    }
    h->store(HC + 0x24c, 4, ((flags & 3) ? 1 : 0) | ((flags & 12) ? 4 : 0));
}

static int command(struct sdcc2_host *h, unsigned index, uint32_t arg, unsigned flags)
{
    if (wait_bits(h, PRESENT, 4, 3, 0)) return ETIMEDOUT;
    /* GPIO14 is the board's external detect when the host pin isn't routed. */
    if (!(h->load(PRESENT, 4) & 0x10000) && !(h->load(0x0f90e004, 4) & 1)) return ENODEV;
    h->store(STATUS, 4, 0xffffffffU);
    h->store(HC + 8, 4, arg);
    h->store(HC + 12, 4, (index << 24) | (flags << 16) | ((flags & DATA) ? 0x10 : 0));
    int err = wait_bits(h, STATUS, 4, 1, 1);
    if (err) return err;
    h->store(STATUS, 2, 1);
    if ((flags & R1) == R1 && index != 3 && index != 8 &&
        (h->load(HC + 16, 4) & R1_ERRORS)) return EIO;
    return 0;
}

static int command_r2(struct sdcc2_host *h, unsigned index, uint32_t arg)
{
    int err = command(h, index, arg, R2);
    if (!err) return 0;
    /* Real SM8250 SDXC cards can report an R2 CRC fault on CMD2/CMD9; reset CMD line and retry without CRC check. */
    h->store(HC + 0x2f, 1, 2);
    if (wait_bits(h, HC + 0x2f, 1, 2, 0)) return ETIMEDOUT;
    h->delay_us(1000);
    return command(h, index, arg, 0x01U);
}

int sdcc2_init(struct sdcc2_host *h)
{
    h->sectors = 0;
    h->store(GCC, 4, h->load(GCC, 4) & ~1U);
    h->delay_us(10);
    h->store(GCC + 16, 4, 1); /* bi_tcxo / 1 */
    h->store(GCC + 12, 4, h->load(GCC + 12, 4) | 1);
    if (wait_bits(h, GCC + 12, 4, 1, 0)) return ETIMEDOUT;
    for (unsigned off = 8; off; off -= 4) {
        h->store(GCC + off, 4, h->load(GCC + off, 4) | 1);
        if (wait_bits(h, GCC + off, 4, 0x80000001U, 1)) return ETIMEDOUT;
    }
    h->store(HC + 0x2f, 1, 1);
    if (wait_bits(h, HC + 0x2f, 1, 1, 0)) return ETIMEDOUT;
    power_ack(h);
    h->store(HC + 0x20c, 4, 0xa1c);
    h->store(HC + 0x244, 4, 15);
    h->store(HC + 0x29, 1, 0x0d); /* 3.0 V and power on */
    h->delay_us(100);
    power_ack(h);
    h->store(HC + 0x2e, 1, 14);
    h->store(HC + 0x38, 4, 0); /* polling only */
    h->store(HC + 0x34, 4, 0x03ff8083U | 0x20U);
    if (set_clock(h, 24U << 8)) return ETIMEDOUT; /* 19.2 MHz / 48 */
    h->delay_us(2000);
    if (command(h, 0, 0, 0) || command(h, 8, 0x1aa, R1) ||
        (h->load(HC + 16, 4) & 0xfff) != 0x1aa) return ENODEV;
    uint32_t ocr = 0;
    for (unsigned i = 0; i < 110; ++i) {
        if (command(h, 55, 0, R1) || !(h->load(HC + 16, 4) & 0x20) ||
            command(h, 41, 0x50300000U, R3)) return EIO;
        ocr = h->load(HC + 16, 4);
        if (ocr & 0x80000000U) break;
        h->delay_us(10000);
    }
    if ((ocr >> 30) != 3 || !(ocr & 0x00ff8000U)) return ENODEV;
    h->delay_us(5000);
    if (command_r2(h, 2, 0) || command(h, 3, 0, R1)) return EIO;
    uint32_t r6 = h->load(HC + 16, 4), rca = r6 & 0xffff0000U;
    if (!rca || (r6 & 0xe000) || command_r2(h, 9, rca)) return EIO;
    /* SDHCI strips the low 8 CRC/end bits from R2. CSD v2 C_SIZE is [69:48]. */
    if (((h->load(HC + 28, 4) >> 22) & 3) != 1) return ENOTSUP;
    uint64_t size = (h->load(HC + 20, 4) >> 8) & 0x3fffff;
    if (command(h, 7, rca, R1 | 1) || wait_bits(h, PRESENT, 4, 2, 0) ||
        set_clock(h, 0) || command(h, 13, rca, R1) ||
        (h->load(HC + 16, 4) & 0x1f00) != 0x900) return EIO;
    h->sectors = (size + 1) * 1024;
    return 0;
}

int sdcc2_read(struct sdcc2_host *h, uint64_t offset, void *dst, size_t bytes)
{
    uint8_t *out = dst;
    if (!dst || !bytes || (offset | bytes) & 511 || offset / 512 >= h->sectors ||
        bytes / 512 > h->sectors - offset / 512) return EINVAL;
    for (; bytes; bytes -= 512, offset += 512) {
        h->store(HC + 4, 4, 512 | (1U << 16));
        if (command(h, 17, (uint32_t)(offset / 512), R1 | DATA) ||
            wait_bits(h, STATUS, 4, 0x20, 0x20)) goto failed;
        h->store(STATUS, 2, 0x20);
        for (unsigned i = 0; i < 128; ++i) {
            uint32_t word = h->load(HC + 0x20, 4);
            for (unsigned j = 0; j < 4; j++) *out++ = (uint8_t)(word >> (8 * j));
        }
        if (wait_bits(h, STATUS, 4, 2, 2)) goto failed;
        h->store(STATUS, 2, 2);
    }
    return 0;
failed:
    h->sectors = 0;
    return EIO;
}
