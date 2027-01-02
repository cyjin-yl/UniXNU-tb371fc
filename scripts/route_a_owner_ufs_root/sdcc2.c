/* SPDX-License-Identifier: MIT
 * TB371FC SM8250 SDCC2. SDHC/SDXC only, 4-bit, high speed (3 V, 50 MHz) or SDR50 (1.8 V, 100 MHz).
 * Command whitelist: CMD0/2/3/7/8/9/11/12/13/17/18/41/55 and ACMD6, which store nothing, and CMD25 in sdcc2_write(), which
 * refuses every sector outside the window that the caller has set.
 * ACMD6 sets the bus width, CMD6 the bus speed and CMD11 the signal voltage of this session; they store
 * nothing on the card.
 * Data through ADMA2 where the caller gives an area for it, else through the data port.
 * No erase (CMD38).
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
#define PADS 0x0f9b7000U
#define PRESENT (HC + 0x24)
#define CLOCK (HC + 0x2c)
#define STATUS (HC + 0x30)
#define R1_ERRORS 0xfdffe008U
#define R1 0x1aU
#define R2 0x09U
#define R3 0x02U
#define DATA 0x20U
/* SDHCI Transfer Mode flags: single read vs multi-block read with explicit CMD12. */
#define TRNMOD_READ_SINGLE 0x0010U
#define TRNMOD_DMA 1U
#define TRNMOD_READ_MULTI  0x0032U /* MULTI (0x20) | READ (0x10) | BLK_CNT_EN (0x02) */
#define TRNMOD_WRITE_MULTI 0x0022U

static void note(struct sdcc2_host *h, const char *step)
{
    if (h->note) h->note(step);
}

static int wait_bits(struct sdcc2_host *h, uint32_t addr, unsigned width,
                     uint32_t mask, uint32_t want)
{
    for (unsigned i = 0; i < 50000; ++i) {
        uint32_t v = h->load(addr, width);
        if (addr == STATUS && (v & 0xffff8000U)) return EIO; /* SDHCI error bits [31:15]; ignore bit 7 removal glitch during rail ramp */
        if ((v & mask) == want) return 0;
        h->delay_us(2); /* a block takes 21 us at 50 MHz on four lines */
    }
    return ETIMEDOUT;
}

/* On the tablet, at the 400 kHz of the identification, the completion bit sometimes never comes although the response is
 * there and no error bit is set. The command line is free again then, which only the end of the command does. */
static int wait_command(struct sdcc2_host *h)
{
    for (unsigned i = 0; i < 50000; ++i) {
        uint32_t v = h->load(STATUS, 4);
        if (v & 0xffff8000U) return EIO;
        if (v & 1) return 0;
        if (i >= 1000 && !(h->load(PRESENT, 4) & 1)) { /* 2 ms at least; a command takes 0.4 ms */
            v = h->load(STATUS, 4);
            if (v & 0xffff8000U) return EIO;
            if (!(v & 1)) h->silent_commands++;
            return 0;
        }
        h->delay_us(2);
    }
    return ETIMEDOUT;
}

static void reset_cmd_dat(struct sdcc2_host *h)
{
    h->store(HC + 0x2f, 1, 0x06U); /* SW_RST_CMD | SW_RST_DAT */
    (void)wait_bits(h, HC + 0x2f, 1, 0x06U, 0);
    h->store(STATUS, 4, 0xffffffffU);
}

static int command(struct sdcc2_host *h, unsigned index, uint32_t arg, unsigned flags);

static int set_clock(struct sdcc2_host *h)
{
    h->store(CLOCK, 2, 0);
    h->store(CLOCK, 2, 1);
    if (wait_bits(h, CLOCK, 2, 2, 2)) return ETIMEDOUT;
    h->store(CLOCK, 2, 5);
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

/* Match sm8250 sdc2_sleep_state. GPIO75's output latch must already be
 * low when output enable takes effect, including on a warm handover. */
void sdcc2_isolate(struct sdcc2_host *h)
{
    h->store(GPIO75 + 4, 4, 0);
    h->store(GPIO75, 4, 1U << 9);
    h->store(PADS, 4, (h->load(PADS, 4) & ~0xdfffU) | 0x1e00U);
    (void)h->load(PADS, 4);
}

int sdcc2_shutdown(struct sdcc2_host *h, int (*release_rails)(void))
{
    if (!h || !h->load || !h->store || !h->delay_us || !release_rails) return EINVAL;
    if (!h->sectors) return ENODEV;
    /* CMD25 already waits for the card's CMD13 transfer/ready status.
     * Check the pins again before gating SDCLK. No new card commands here. */
    const uint32_t dat0 = (h->load(PRESENT, 4) & 0x10000U) || (h->load(0x0f90e004U, 4) & 1U)
        ? 0x00100000U : 0;
    if (wait_bits(h, PRESENT, 4, dat0 | 7U, dat0)) return ETIMEDOUT;
    h->write_count = h->sectors = 0;
    h->store(HC + 0x38, 4, 0);
    h->store(HC + 0x34, 4, 0);
    h->store(HC + 0x244, 4, 0);
    h->store(CLOCK, 2, 0);
    if (wait_bits(h, CLOCK, 2, 4, 0)) return ETIMEDOUT;
    h->store(HC + 0x29, 1, 0);
    for (unsigned i = 0; i < 100 && !(h->load(HC + 0x240, 4) & 1U); ++i) h->delay_us(100);
    sdcc2_isolate(h);
    const int err = release_rails();
    /* BUS_OFF implies IO_LOW on this controller. Never request 3 V on
     * a live UHS session, even if releasing a rail failed. */
    if (!err) h->store(HC + 0x20c, 4, h->load(HC + 0x20c, 4) | (3U << 15));
    const uint32_t pending = h->load(HC + 0x240, 4) & 15U;
    if (pending) {
        h->store(HC + 0x248, 4, pending);
        uint32_t ack = (pending & 3U) ? (err || (pending & 2U) ? 2U : 1U) : 0;
        if (pending & 12U) ack |= err || (pending & 8U) ? 8U : 4U;
        h->store(HC + 0x24c, 4, ack);
    }
    return err;
}

/* CMD11 and what follows, as in Linux' mmc_host_set_uhs_voltage(): the card pulls its lines low, the clock rests while both sides
 * change to 1.8 V, and the card lets the lines go when it has seen the clock again. On an error only a loss of power helps. */
static int low_voltage(struct sdcc2_host *h)
{
    note(h, "sdcc2 CMD11");
    int err = command(h, 11, 0, R1);
    if (err) return err;
    h->delay_us(1000);
    if (h->load(PRESENT, 4) & 0x00f00000U) return EIO;
    h->store(CLOCK, 2, 0);
    h->store(HC + 0x3e, 2, h->load(HC + 0x3e, 2) | 8U); /* SDHCI_CTRL_VDD_180 */
    /* The controller asks for the lower supply (IO_LOW). */
    for (unsigned i = 0; i < 100 && !(h->load(HC + 0x240, 4) & 4U); ++i) h->delay_us(100);
    if ((err = h->io_1v8(h))) return err;
    power_ack(h);
    h->store(HC + 0x20c, 4, h->load(HC + 0x20c, 4) | (3U << 15)); /* the pads' own switch: CORE_IO_PAD_PWR_SWITCH and its enable */
    h->delay_us(10000);
    if (!(h->load(HC + 0x3e, 2) & 8U) || set_clock(h)) return EIO;
    h->delay_us(2000);
    return (h->load(PRESENT, 4) & 0x00f00000U) == 0x00f00000U ? 0 : EIO;
}

static int command_xfer(struct sdcc2_host *h, unsigned index, uint32_t arg,
                        unsigned flags, uint16_t trnmod, uint32_t present_mask)
{
    h->last_command = (uint8_t)index; /* a refusal before the command is sent is this command's too */
    if (wait_bits(h, PRESENT, 4, present_mask, 0)) return ETIMEDOUT;
    /* GPIO14 is the board's external detect when the host pin isn't routed. */
    if (!(h->load(PRESENT, 4) & 0x10000) && !(h->load(0x0f90e004, 4) & 1)) return ENODEV;
    /* The controller takes the clear in its own clock domain. Without this check a command can take the
     * completion of the one before for its own, and its response register is then read too early. */
    unsigned tries = 0;
    do {
        h->store(STATUS, 4, 0xffffffffU);
        if (!(h->load(STATUS, 4) & 0xffff0003U)) break;
        h->delay_us(1);
    } while (++tries < 1000);
    if (tries == 1000) return ETIMEDOUT;
    h->store(HC + 8, 4, arg);
    h->store(HC + 12, 4, (index << 24) | (flags << 16) | (uint32_t)trnmod);
    int err = wait_command(h);
    if (!err) err = wait_bits(h, PRESENT, 4, 1, 0); /* the response is in */
    if (err) return err;
    if (!h->sectors) h->delay_us(50); /* 20 cycles of the 400 kHz clock, for the response register */
    h->store(STATUS, 2, 1);
    if ((flags & R1) == R1 && index != 3 && index != 8 &&
        (h->load(HC + 16, 4) & R1_ERRORS)) return EIO;
    return 0;
}

static int command(struct sdcc2_host *h, unsigned index, uint32_t arg, unsigned flags)
{
    return command_xfer(h, index, arg, flags, (flags & DATA) ? TRNMOD_READ_SINGLE : 0U, 3U);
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

static int stop_transmission(struct sdcc2_host *h)
{
    /* CMD12 STOP_TRANSMISSION (R1b) with SDHCI Abort Command Type (0xC0):
     * valid while DAT_INHIBIT=1 to abort an in-flight CMD18 transfer. */
    int err = command_xfer(h, 12, 0, 0xC0U | R1 | 1U, 0U, 1U);
    if (err) return err;
    err = wait_bits(h, PRESENT, 4, 2, 0);
    h->store(STATUS, 2, 2); /* clear any R1b TRSCMP */
    return err;
}

static void abort_multi(struct sdcc2_host *h)
{
    /* Reset host CMD/DAT state, send best-effort Abort CMD12 so the SD card
     * exits sending-data state even after a CMD18 or CMD12 response fault,
     * then reset host CMD/DAT state cleanly before CMD17 fallback. */
    reset_cmd_dat(h);
    (void)stop_transmission(h);
    reset_cmd_dat(h);
}

static int drain_block(struct sdcc2_host *h, uint8_t *out)
{
    int err = wait_bits(h, STATUS, 4, 0x20, 0x20);
    if (err) return err;
    h->store(STATUS, 2, 0x20);
    for (unsigned i = 0; i < 128; ++i) {
        uint32_t word = h->load(HC + 0x20, 4);
        for (unsigned j = 0; j < 4; ++j) *out++ = (uint8_t)(word >> (8 * j));
    }
    return 0;
}

/* Four data lines: 9.6 MB/s instead of 2.4. ACMD6 is sent only after an
 * accepted CMD55, so the card cannot take it for CMD6. A card that refuses
 * stays on one line. */
static int wide_bus(struct sdcc2_host *h, uint32_t rca)
{
    int err = command(h, 55, rca, R1);
    if (err) return err;
    if (!(h->load(HC + 16, 4) & 0x20)) return EIO;
    err = command(h, 6, 2, R1);
    if (err) return err;
    h->store(HC + 0x28, 1, h->load(HC + 0x28, 1) | 2U);
    return 0;
}

/* The root clock of SDCC2: bi_tcxo / 12 / 4 (400 kHz), bi_tcxo / 1 (19.2 MHz), gpll0_out_even / 6 (50 MHz)
 * or gpll0 / 6 (100 MHz),
 * as in Linux' ftbl_gcc_sdcc2_apps_clk_src. The card clock must be stopped. The controller has no divider of
 * its own (sdhci-msm.c: "MSM controller do not use clock divider"): with one programmed, a card would be
 * identified at the undivided rate. */
#define SOURCE_400KHZ 0x2017U
#define SOURCE_XO 0x001U
#define SOURCE_50MHZ 0x60bU
#define SOURCE_100MHZ 0x10bU

static int root_clock(struct sdcc2_host *h, uint32_t config)
{
    if (config == SOURCE_400KHZ) { /* M/N 1/4, half duty; the other two bypass the counter */
        h->store(GCC + 20, 4, 1);
        h->store(GCC + 24, 4, 0xfcU);
        h->store(GCC + 28, 4, 0xfbU);
    }
    h->store(GCC + 16, 4, config);
    h->store(GCC + 12, 4, h->load(GCC + 12, 4) | 1);
    return wait_bits(h, GCC + 12, 4, 1, 0);
}

static int slow_down(struct sdcc2_host *h)
{
    h->flags &= ~SDCC2_HOST_HIGH_SPEED;
    h->store(CLOCK, 2, 0);
    h->store(HC + 0x28, 1, h->load(HC + 0x28, 1) & ~4U);
    if (root_clock(h, SOURCE_XO) || set_clock(h)) return ETIMEDOUT;
    reset_cmd_dat(h);
    return 0;
}

/* CMD6, group 1 function 1, or 2 (SDR50) with 1.8 V. Needs GPLL0, which the boot chain leaves on
 * (vote bit 0) and which is locked (bit 31 of its mode). A card that stays in
 * default speed answers another function; then nothing changes. */
static int high_speed(struct sdcc2_host *h)
{
    const uint8_t want = h->flags & SDCC2_HOST_1V8 ? 2 : 1;
    uint8_t function = 0;
    if (h->flags & SDCC2_HOST_DEFAULT_SPEED) return ENOTSUP;
    note(h, "sdcc2 GPLL0 state");
    if (!(h->load(0x00152018U, 4) & 1U) || !(h->load(0x00100000U, 4) & 0x80000000U)) return ENOTSUP;
    note(h, "sdcc2 CMD6");
    h->store(HC + 4, 4, 64U | (1U << 16));
    int err = command(h, 6, 0x80fffff0U | want, R1 | DATA);
    if (!err) err = wait_bits(h, STATUS, 4, 0x20, 0x20);
    if (err) return err;
    h->store(STATUS, 2, 0x20);
    for (unsigned i = 0; i < 16; ++i) {
        uint32_t word = h->load(HC + 0x20, 4);
        if (i == 4) function = word & 15U; /* bits 379:376, byte 16 */
    }
    if ((err = wait_bits(h, STATUS, 4, 2, 2))) return err;
    h->store(STATUS, 2, 2);
    if (function != want) return ENOTSUP;
    h->delay_us(100); /* the card needs eight clocks */
    h->store(CLOCK, 2, 0);
    note(h, want == 2 ? "sdcc2 root clock 100 MHz" : "sdcc2 root clock 50 MHz");
    if (root_clock(h, want == 2 ? SOURCE_100MHZ : SOURCE_50MHZ)) return ETIMEDOUT;
    note(h, "sdcc2 DLL off");
    /* Up to 100 MHz the sampling DLL is off and the feedback clock is used. */
    h->store(HC + 0x200, 4, h->load(HC + 0x200, 4) | (1U << 30));
    h->store(HC + 0x200, 4, h->load(HC + 0x200, 4) | (1U << 29));
    h->store(HC + 0x28, 1, h->load(HC + 0x28, 1) | 4U);
    if (want == 2) h->store(HC + 0x3e, 2, (h->load(HC + 0x3e, 2) & ~7U) | 2U);
    note(h, "sdcc2 card clock");
    if ((err = set_clock(h))) return err;
    h->flags |= SDCC2_HOST_HIGH_SPEED;
    return 0;
}

static int read_single(struct sdcc2_host *h, uint32_t lba, uint8_t *out)
{
    h->store(HC + 4, 4, 512U | (1U << 16));
    if (command(h, 17, lba, R1 | DATA) || drain_block(h, out) ||
        wait_bits(h, STATUS, 4, 2, 2)) return EIO;
    h->store(STATUS, 2, 2);
    return 0;
}

/* ADMA2 with one 64-bit descriptor (12 bytes: attributes, length, address), as Linux uses this controller. */
static void dma_setup(struct sdcc2_host *h, uint32_t blocks)
{
    const size_t bytes = (size_t)blocks * 512U, table = SDCC2_MAX_MULTI_BLOCKS * 512U;
    uint8_t *descriptor = h->dma_area + table;
    descriptor[0] = 0x23; /* transfer, end, valid */
    descriptor[1] = 0;
    descriptor[2] = (uint8_t)bytes; /* 0 stands for 64 KiB */
    descriptor[3] = (uint8_t)(bytes >> 8);
    for (unsigned i = 0; i < 8; ++i) descriptor[4 + i] = (uint8_t)(h->dma_physical >> (8 * i));
    h->dma_sync(h, table, 12, 1);
    h->dma_sync(h, 0, bytes, 1);
    h->store(HC + 0x28, 1, h->load(HC + 0x28, 1) | 0x18U);
    h->store(HC + 0x58, 4, (uint32_t)(h->dma_physical + table));
    h->store(HC + 0x5c, 4, (uint32_t)((h->dma_physical + table) >> 32));
    h->store(HC + 4, 4, 512U | (blocks << 16));
}

static int read_multi_dma(struct sdcc2_host *h, uint32_t lba, uint32_t blocks, uint8_t *out)
{
    const size_t bytes = (size_t)blocks * 512U;
    dma_setup(h, blocks);
    if (h->wait_end) h->expect_end(h);
    int err = command_xfer(h, 18, lba, R1 | DATA, TRNMOD_READ_MULTI | TRNMOD_DMA, 3U);
    if (!err) {
        /* Or, at 25 MB/s with 50 MHz: sleep for most of the transfer, then poll. */
        if (h->wait_end) h->wait_end(h);
        else if (h->sleep_us && blocks >= 64U) h->sleep_us(blocks * (h->flags & SDCC2_HOST_1V8 ? 8U : 16U));
        err = wait_bits(h, STATUS, 4, 2, 2);
    }
    if (!err) {
        h->store(STATUS, 2, 2);
        err = stop_transmission(h);
    }
    h->store(HC + 0x28, 1, h->load(HC + 0x28, 1) & ~0x18U);
    if (err) {
        abort_multi(h);
        return err;
    }
    h->dma_sync(h, 0, bytes, 0);
    __builtin_memcpy(out, h->dma_area, bytes);
    return 0;
}

static int read_multi_chunk(struct sdcc2_host *h, uint32_t lba, uint32_t blocks, uint8_t *out)
{
    if (blocks < 2U || blocks > SDCC2_MAX_MULTI_BLOCKS) return EINVAL;
    if (h->dma_area) {
        if (!read_multi_dma(h, lba, blocks, out)) return 0;
        h->dma_area = 0;
    }
    h->store(HC + 4, 4, 512U | (blocks << 16));
    int err = command_xfer(h, 18, lba, R1 | DATA, TRNMOD_READ_MULTI, 3U);
    if (err) {
        abort_multi(h);
        return err;
    }
    for (uint32_t b = 0; b < blocks; ++b) {
        err = drain_block(h, out + (size_t)b * 512U);
        if (err) {
            abort_multi(h);
            return err;
        }
    }
    err = wait_bits(h, STATUS, 4, 2, 2);
    if (err) {
        abort_multi(h);
        return err;
    }
    h->store(STATUS, 2, 2);
    err = stop_transmission(h);
    if (err) {
        abort_multi(h);
        return err;
    }
    return 0;
}

int sdcc2_init(struct sdcc2_host *h)
{
    if (!h || !h->load || !h->store || !h->delay_us) return EINVAL;
    h->sectors = h->write_count = 0;
    h->flags &= ~(SDCC2_HOST_SINGLE_BLOCK_ONLY | SDCC2_HOST_WIDE_BUS | SDCC2_HOST_HIGH_SPEED |
                  SDCC2_HOST_1V8 | SDCC2_HOST_ACCESSIBLE);
    note(h, "sdcc2 controller reset");
    /* As Linux' sdhci_msm_gcc_reset(): a kernel that started this one while it used the card leaves the controller in the middle of
     * its work, and the card's clock then never gets stable. The reset needs four cycles of the sleep clock, 122 us. */
    h->store(GCC, 4, h->load(GCC, 4) | 1U);
    (void)h->load(GCC, 4);
    h->delay_us(200);
    h->store(GCC, 4, h->load(GCC, 4) & ~1U);
    (void)h->load(GCC, 4);
    h->delay_us(200);
    note(h, "sdcc2 clocks");
    if (root_clock(h, SOURCE_400KHZ)) return ETIMEDOUT;
    for (unsigned off = 8; off; off -= 4) {
        h->store(GCC + off, 4, h->load(GCC + off, 4) | 1);
        if (wait_bits(h, GCC + off, 4, 0x80000001U, 1)) return ETIMEDOUT;
    }
    /* 16 mA on all lines, pull-ups on command and data, as in the board's device tree: a kernel that ran before may have left 2 mA. */
    h->store(PADS, 4, (h->load(PADS, 4) & ~0xdfffU) | 0x1fffU);
    note(h, "sdcc2 host reset");
    h->store(HC + 0x2f, 1, 1);
    if (wait_bits(h, HC + 0x2f, 1, 1, 0)) return ETIMEDOUT;
    h->flags |= SDCC2_HOST_ACCESSIBLE;
    power_ack(h);
    h->store(HC + 0x20c, 4, 0xa1c);
    h->store(HC + 0x244, 4, 15);
    h->store(HC + 0x29, 1, 0x0d); /* 3.0 V and power on */
    /* The controller asks for the bus to be powered and wants an answer before anything else, as Linux'
     * sdhci_msm_check_power_status() has it. Nothing comes when the power was on already. */
    for (unsigned i = 0; i < 100 && !(h->load(HC + 0x240, 4) & 15U); ++i) h->delay_us(100);
    power_ack(h);
    h->store(HC + 0x2e, 1, 14);
    h->store(HC + 0x38, 4, 0); /* polling only */
    h->store(HC + 0x34, 4, 0x03ff8083U | 0x20U);
    note(h, "sdcc2 first clock");
    if (set_clock(h)) return ETIMEDOUT;
    h->delay_us(2000);
    if (command(h, 0, 0, 0) || command(h, 8, 0x1aa, R1) ||
        (h->load(HC + 16, 4) & 0xfff) != 0x1aa) return ENODEV;
    const uint32_t s18r = h->io_1v8 && !(h->flags & SDCC2_HOST_DEFAULT_SPEED) ? 1U << 24 : 0;
    uint32_t ocr = 0;
    for (unsigned i = 0; i < 110; ++i) {
        if (command(h, 55, 0, R1) || !(h->load(HC + 16, 4) & 0x20) ||
            command(h, 41, 0x50300000U | s18r, R3)) return EIO;
        ocr = h->load(HC + 16, 4);
        if (ocr & 0x80000000U) break;
        h->delay_us(10000);
    }
    if ((ocr >> 30) != 3 || !(ocr & 0x00ff8000U)) return ENODEV;
    h->delay_us(5000);
    if (ocr & s18r) {
        if (low_voltage(h)) return EIO;
        h->flags |= SDCC2_HOST_1V8;
    }
    if (command_r2(h, 2, 0) || command(h, 3, 0, R1)) return EIO;
    uint32_t r6 = h->load(HC + 16, 4), rca = r6 & 0xffff0000U;
    if (!rca || (r6 & 0xe000) || command_r2(h, 9, rca)) return EIO;
    /* SDHCI strips the low 8 CRC/end bits from R2. CSD v2 C_SIZE is [69:48]. */
    if (((h->load(HC + 28, 4) >> 22) & 3) != 1) return ENOTSUP;
    uint64_t size = (h->load(HC + 20, 4) >> 8) & 0x3fffff;
    h->store(CLOCK, 2, 0);
    if (root_clock(h, SOURCE_XO) || set_clock(h) ||
        command(h, 7, rca, R1 | 1) || wait_bits(h, PRESENT, 4, 2, 0) || command(h, 13, rca, R1) ||
        (h->load(HC + 16, 4) & 0x1f00) != 0x900) return EIO;
    if (wide_bus(h, rca)) {
        reset_cmd_dat(h);
        if (command(h, 13, rca, R1)) return EIO;
    } else {
        h->flags |= SDCC2_HOST_WIDE_BUS;
    }
    int fast = high_speed(h); /* ENOTSUP: nothing was changed */
    if ((fast && fast != ENOTSUP) || command(h, 13, rca, R1)) {
        if (slow_down(h) || command(h, 13, rca, R1)) return EIO;
    }
    note(h, "sdcc2 ready");
    h->address = rca;
    h->sectors = (size + 1) * 1024;
    return 0;
}

int sdcc2_read(struct sdcc2_host *h, uint64_t offset, void *dst, size_t bytes)
{
    if (!h || !dst || !bytes || ((offset | (uint64_t)bytes) & 511U) ||
        h->sectors == 0 || h->sectors > (1ULL << 32)) return EINVAL;
    uint64_t lba = offset / 512U;
    uint64_t rem = (uint64_t)bytes / 512U;
    if (lba >= h->sectors || rem > h->sectors - lba) return EINVAL;

    uint8_t *out = dst;
    while (rem > 0) {
        if (rem > 1 && !(h->flags & SDCC2_HOST_SINGLE_BLOCK_ONLY)) {
            uint32_t chunk = rem > SDCC2_MAX_MULTI_BLOCKS ? SDCC2_MAX_MULTI_BLOCKS : (uint32_t)rem;
            /* Avoid SD-spec CMD12 OUT_OF_RANGE on the final sector of the physical card. */
            if (lba + chunk == h->sectors && chunk > 1U) chunk -= 1U;
            if (chunk > 1U) {
                if (read_multi_chunk(h, (uint32_t)lba, chunk, out) == 0) {
                    out += (size_t)chunk * 512U;
                    lba += chunk;
                    rem -= chunk;
                    continue;
                }
                /* Multi-block failed: sticky fallback to single-block CMD17 for safety. */
                h->flags |= SDCC2_HOST_SINGLE_BLOCK_ONLY;
            }
        }
        if (read_single(h, (uint32_t)lba, out) != 0) {
            reset_cmd_dat(h);
            /* A bus that fails at 50 MHz gets one more start at 19.2 MHz. */
            if ((h->flags & SDCC2_HOST_HIGH_SPEED) && !slow_down(h)) {
                h->flags &= ~SDCC2_HOST_SINGLE_BLOCK_ONLY;
                continue;
            }
            h->sectors = 0;
            return EIO;
        }
        out += 512U;
        lba += 1U;
        rem -= 1U;
    }
    return 0;
}

/* A card may take a quarter of a second (SDXC: half) to store what it got. It holds data line 0 low for so long. */
static int wait_stored(struct sdcc2_host *h)
{
    for (unsigned i = 0; i < 100000; ++i) {
        const uint32_t v = h->load(PRESENT, 4);
        if ((v & 0x00100003U) == 0x00100000U) return 0;
        if (h->sleep_us && i >= 500U) {
            if (i >= 1500U) break;      /* a second */
            h->sleep_us(1000);
        } else {
            h->delay_us(10);
        }
    }
    return ETIMEDOUT;
}

static int write_chunk(struct sdcc2_host *h, uint32_t lba, uint32_t blocks, const uint8_t *src)
{
    const size_t bytes = (size_t)blocks * 512U;
    __builtin_memcpy(h->dma_area, src, bytes);
    dma_setup(h, blocks);
    if (h->wait_end) h->expect_end(h);
    int err = command_xfer(h, 25, lba, R1 | DATA, TRNMOD_WRITE_MULTI | TRNMOD_DMA, 3U);
    if (!err) {
        if (h->wait_end) h->wait_end(h);
        for (unsigned i = 0; i < 10; ++i) {     /* each up to 100 ms: the card may store between the blocks too */
            err = wait_bits(h, STATUS, 4, 2, 2);
            if (err != ETIMEDOUT) break;
        }
    }
    if (!err) {
        h->store(STATUS, 2, 2);
        /* CMD12 as in stop_transmission(), but the card may be busy for longer. */
        err = command_xfer(h, 12, 0, 0xC0U | R1 | 1U, 0U, 1U);
        if (!err) err = wait_stored(h);
        h->store(STATUS, 2, 2);
    }
    h->store(HC + 0x28, 1, h->load(HC + 0x28, 1) & ~0x18U);
    if (err) {
        abort_multi(h);
        (void)wait_stored(h);
        return err;
    }
    /* What went wrong while it stored is in the card's status only: no error, state "transfer", ready for data. */
    err = command(h, 13, h->address, R1);
    return err ? err : (h->load(HC + 16, 4) & 0x1f00U) == 0x900U ? 0 : EIO;
}

int sdcc2_write(struct sdcc2_host *h, uint64_t offset, const void *src, size_t bytes)
{
    if (!h || !src || !bytes || ((offset | (uint64_t)bytes) & 511U) || h->sectors == 0 || h->sectors > (1ULL << 32)) return EINVAL;
    uint64_t lba = offset / 512U, rem = (uint64_t)bytes / 512U;
    if (!h->write_count || h->write_first > h->sectors || h->write_count > h->sectors - h->write_first) return EPERM;
    if (lba < h->write_first || lba - h->write_first >= h->write_count || rem > h->write_count - (lba - h->write_first)) return EPERM;
    const uint8_t *from = src;
    while (rem > 0) {
        if (!h->dma_area) return ENOTSUP;
        const uint32_t chunk = rem > SDCC2_MAX_MULTI_BLOCKS ? SDCC2_MAX_MULTI_BLOCKS : (uint32_t)rem;
        int err = EIO;
        /* The same data at the same place again does no harm. */
        for (unsigned tries = 0; err && tries < 3; ++tries) err = write_chunk(h, (uint32_t)lba, chunk, from);
        if (err) return err;
        from += (size_t)chunk * 512U;
        lba += chunk;
        rem -= chunk;
    }
    return 0;
}
