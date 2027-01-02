/* SPDX-License-Identifier: MIT */
#ifndef ROUTE_A_SDCC2_H
#define ROUTE_A_SDCC2_H
#include "route_a_tb371fc_ufs_gpt_slice.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Sticky fallback set by sdcc2_read() if CMD18/CMD12 fails; cleared by sdcc2_init(). */
#define SDCC2_HOST_SINGLE_BLOCK_ONLY 1U
/* Set by sdcc2_init() when the card accepted four data lines. */
#define SDCC2_HOST_WIDE_BUS 2U
/* Set by sdcc2_init() while card and host run in high speed mode at 50 MHz. */
#define SDCC2_HOST_HIGH_SPEED 4U
/* Set by the caller before sdcc2_init() to stay at 19.2 MHz. */
#define SDCC2_HOST_DEFAULT_SPEED 8U
/* Set by sdcc2_init() when card and host signal with 1.8 V; the high speed is SDR50 at 100 MHz then. */
#define SDCC2_HOST_1V8 32U
/* The GCC clocks and SDHCI reset completed in this attempt. */
#define SDCC2_HOST_ACCESSIBLE 64U
/* 64 KiB per CMD18 transfer (matches ufs_normal_root kReadChunk, well under 16-bit BLKCNT). */
#define SDCC2_MAX_MULTI_BLOCKS 128U
/* The optional DMA area: 64 KiB of data, then one ADMA2 descriptor. */
#define SDCC2_DMA_BYTES (SDCC2_MAX_MULTI_BLOCKS * 512U + 64U)

/* MMIO operations. The controller is single-owner. */
struct sdcc2_host {
    uint32_t (*load)(uint32_t address, unsigned width);
    void (*store)(uint32_t address, unsigned width, uint32_t value);
    void (*delay_us)(unsigned usec);
    uint64_t sectors;
    uint32_t flags;
    void (*note)(const char *step); /* optional: called before a step that may stop the machine */
    /* Optional ADMA2: contiguous memory of SDCC2_DMA_BYTES that the controller can reach at dma_physical.
     * dma_sync() makes a part of it visible to the device, or the device's writes visible to the processor.
     * A failed transfer clears dma_area, and the data port is used from then on. */
    uint8_t *dma_area;
    uint64_t dma_physical;
    void (*dma_sync)(struct sdcc2_host *host, size_t offset, size_t bytes, int to_device);
    void (*sleep_us)(unsigned usec); /* optional: gives the processor away while a transfer runs */
    /* Optional: the end of a transfer as an interrupt. expect_end() is called before the transfer's command,
     * wait_end() after it; that returns at the end or an error of the transfer, or after about 100 ms. */
    void (*expect_end)(struct sdcc2_host *host);
    void (*wait_end)(struct sdcc2_host *host);
    int (*io_1v8)(struct sdcc2_host *host); /* optional: gives the card's lines 1.8 V. Without it the card stays at 3 V */
    uint8_t last_command;            /* for the report of a failed start */
    uint32_t silent_commands;        /* commands that ended without their completion bit */
    uint32_t address;                /* the card's relative address, shifted for an argument */
    /* The only sectors sdcc2_write() may change. None, until the caller has found the partition that is meant for it. */
    uint64_t write_first, write_count;
};

int sdcc2_init(struct sdcc2_host *host);
/* After the final I/O. The callback releases the two pre-mapped rail votes.
 * Neither path may sleep or allocate. A busy card keeps its clock and rails. */
int sdcc2_shutdown(struct sdcc2_host *host, int (*release_rails)(void));
void sdcc2_isolate(struct sdcc2_host *host);
int sdcc2_read(struct sdcc2_host *host, uint64_t offset, void *dst, size_t bytes);
/* Returns only after the card has stored the data and said so. EPERM outside the window. Needs the DMA area. */
int sdcc2_write(struct sdcc2_host *host, uint64_t offset, const void *src, size_t bytes);
/* The one partition of type APFS with the name SDCC2_DATA_NAME. ENOENT: there is none. Call it after sdcc2_slice_open(), which has
 * checked both copies of the table. */
#define SDCC2_DATA_NAME "tb371fc-macos-data"
int sdcc2_data_partition(route_a_ufs_raw_read_fn read, void *ctx, const struct route_a_ufs_slice *root, uint8_t scratch[512],
                         uint64_t *first, uint64_t *count);
int sdcc2_slice_open(route_a_ufs_raw_read_fn read, void *ctx, uint64_t sectors,
                     const struct route_a_ufs_slice_selector *selector, uint8_t scratch[1024],
                     struct route_a_ufs_slice *out);
int sdcc2_slice_read(const struct route_a_ufs_slice *slice, route_a_ufs_raw_read_fn read,
                     void *ctx, uint64_t offset, void *dst, size_t bytes);
int RouteASdcc2Open(uint64_t *sectors);
int RouteASdcc2Read(void *ctx, uint64_t offset, void *dst, size_t bytes);
/* Opens that partition for writing: 0 and its place, or an error and the card stays read-only. */
int RouteASdcc2OpenData(const struct route_a_ufs_slice *root, uint64_t *first, uint64_t *count);
int RouteASdcc2Write(uint64_t offset, const void *src, size_t bytes);
int RouteASdcc2Shutdown(void);

#ifdef __cplusplus
}
#endif
#endif
