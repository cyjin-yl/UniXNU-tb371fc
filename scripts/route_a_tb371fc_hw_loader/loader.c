// SPDX-License-Identifier: BSD-2-Clause-Patent
// Runs at EL1 with the MMU and caches off. No globals, no relocations.
// It writes the bootloader framebuffer, which is RAM, and, if the descriptor
// asks for it, the APSS watchdog and a RAM log.
typedef unsigned long u64;
typedef unsigned int u32;

#define STUB_SLOT 0x200000UL
#define DESCRIPTOR_BYTES 4096UL
#define MAGIC 0x3152444c57484254UL	/* "TBHWLDR1", little endian */
#define BAND_ROWS 64UL

/* Written by pack.py at STUB_SLOT; the payload follows at STUB_SLOT + 4096. */
struct descriptor {
	u64 magic;
	u64 destination;	/* physical address the payload must run from */
	u64 size;		/* payload bytes, a multiple of 8 */
	u64 entry;		/* XNU entry, physical; read by head.S */
	u64 boot_args;		/* boot_args, physical; read by head.S */
	u64 ram_base;		/* the RAM window boot_args gives to XNU */
	u64 ram_size;
	u64 checksum;		/* sum of the payload's 64-bit words */
	u64 fb_base;		/* XRGB8888 framebuffer */
	u64 fb_stride;		/* bytes per row */
	u64 fb_height;
	u64 total;		/* stub slot + descriptor page + payload */
	u64 watchdog;		/* APSS watchdog registers, or 0 to leave it alone */
	u64 watchdog_ticks;	/* time each loader stage gets, at most 0xfffff */
	u64 log;		/* persistent_ram console zone, or 0 */
};

/* One band per stage, stacked from the top of the panel. */
enum { ENTERED, ACCEPTED, INVALIDATED, COPIED, VERIFIED, FAILED, FAULTED };

static int add_overflow(u64 a, u64 b, u64 *out)
{
	*out = a + b;
	return *out < a;
}

static void band(const struct descriptor *d, u32 index, u32 colour)
{
	volatile u32 *row;
	u64 i, words, row_offset, fb_addr;

	if (d->magic != MAGIC || !d->fb_base || !d->fb_stride || (d->fb_stride & 3))
		return;
	if (((u64)index + 1UL) * BAND_ROWS > d->fb_height)
		return;
	row_offset = (u64)index * BAND_ROWS * d->fb_stride;
	if (add_overflow(d->fb_base, row_offset, &fb_addr))
		return;
	row = (volatile u32 *)fb_addr;
	words = BAND_ROWS * (d->fb_stride / 4UL);
	for (i = 0; i < words; i++)
		row[i] = colour;
}

/* qcom,apss-wdt-sm8250: RST 0x04, EN 0x08, BARK 0x10, BITE 0x14. */
static void watchdog(const struct descriptor *d)
{
	volatile u32 *reg = (volatile u32 *)d->watchdog;

	if (d->magic != MAGIC || !reg || !d->watchdog_ticks || d->watchdog_ticks > 0xfffffUL)
		return;
	reg[0x08 / 4] = 0;
	reg[0x04 / 4] = 1;
	reg[0x10 / 4] = (u32)d->watchdog_ticks;
	reg[0x14 / 4] = (u32)d->watchdog_ticks;
	reg[0x08 / 4] = 1;
	__asm__ volatile("dsb sy");
}

/*
 * The zone layout is Linux's persistent_ram_buffer: signature, start, size,
 * data. ENTERED empties it, and every stage adds one line that
 * scripts/route_a_first_light/boot_progress.c continues.
 */
static void log_stage(const struct descriptor *d, u32 stage)
{
	volatile u32 *head = (volatile u32 *)d->log;
	volatile unsigned char *text;
	u32 at;

	if (d->magic != MAGIC || !d->log)
		return;
	if (stage == ENTERED) {
		head[0] = 0x43474244U;	/* "DBGC" */
		head[1] = head[2] = 0;
	}
	at = head[2];
	if (head[0] != 0x43474244U || at > 0x100U)
		return;
	text = (volatile unsigned char *)(d->log + 12UL) + at;
	text[0] = 'S';
	text[1] = (unsigned char)('0' + stage);
	text[2] = '\n';
	head[1] = head[2] = at + 3;
	__asm__ volatile("dsb sy");
}

static void mark(const struct descriptor *d, u32 stage, u32 colour)
{
	watchdog(d);
	log_stage(d, stage);
	band(d, stage, colour);
}

static int overlaps(u64 start, u64 end, u64 other_start, u64 other_end)
{
	return start < other_end && other_start < end;
}

/*
 * kexec knows nothing about the framebuffer, and painting a band into this
 * file would destroy the stub or its payload. Only the red band is drawn, and
 * only where it misses the running stub, its stack and the descriptor.
 */
static void stop_overlap(const struct descriptor *d, u64 base)
{
	u64 red = d->fb_base + (u64)FAILED * BAND_ROWS * d->fb_stride;

	if (!overlaps(red, red + BAND_ROWS * d->fb_stride,
		      base, base + STUB_SLOT + DESCRIPTOR_BYTES))
		band(d, FAILED, 0xffff0000);
	for (;;)
		__asm__ volatile("wfi");
}

static void stop(const struct descriptor *d)
{
	mark(d, FAILED, 0xffff0000);	/* red */
	for (;;)
		__asm__ volatile("wfi");
}

/*
 * Linux may leave stale data-cache lines covering the payload destination.
 * With SCTLR_EL1.M/C off our uncached stores go straight to DRAM, and XNU
 * would otherwise observe stale cached lines once it turns caches on.
 * Invalidate only the destination payload span (already verified disjoint
 * from the running stub/source image) rather than issuing tens of millions of
 * uncached DC IVAC operations across the full multi-GiB RAM window.
 */
static void invalidate(u64 start, u64 size)
{
	u64 ctr, line, at, end;

	if (!size || add_overflow(start, size, &end))
		return;
	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	line = 4UL << ((ctr >> 16) & 15);
	at = start & ~(line - 1UL);
	for (;;) {
		__asm__ volatile("dc ivac, %0" : : "r"(at));
		if (end - at <= line)
			break;
		at += line;
	}
	__asm__ volatile("dsb sy");
}

struct descriptor *loader_main(u64 base)
{
	u64 desc_addr, payload_addr, stub_end, dst_end, ram_end, min_total;
	struct descriptor *d;
	const u64 *from;
	volatile u64 *to;
	u64 i, words, fb_size, fb_end, sum = 0;

	if (add_overflow(base, STUB_SLOT, &desc_addr) ||
	    add_overflow(desc_addr, DESCRIPTOR_BYTES, &payload_addr)) {
		for (;;)
			__asm__ volatile("wfi");
	}
	d = (struct descriptor *)desc_addr;
	from = (const u64 *)payload_addr;

	/* Before the first band: neither this file nor the payload's place may be on the panel. */
	if (d->magic == MAGIC && d->fb_base) {
		if (__builtin_mul_overflow(d->fb_stride, d->fb_height, &fb_size) ||
		    add_overflow(d->fb_base, fb_size, &fb_end) ||
		    add_overflow(base, d->total, &stub_end) ||
		    add_overflow(d->destination, d->size, &dst_end))
			for (;;)
				__asm__ volatile("wfi");
		if (overlaps(base, stub_end, d->fb_base, fb_end) ||
		    overlaps(d->destination, dst_end, d->fb_base, fb_end))
			stop_overlap(d, base);
	}

	mark(d, ENTERED, 0xff2060ff);		/* blue */
	if (d->magic != MAGIC || !d->size || (d->size & 7) || !d->ram_size)
		stop(d);
	if (add_overflow(STUB_SLOT + DESCRIPTOR_BYTES, d->size, &min_total) ||
	    d->total < min_total ||
	    add_overflow(base, d->total, &stub_end) ||
	    add_overflow(d->destination, d->size, &dst_end) ||
	    add_overflow(d->ram_base, d->ram_size, &ram_end))
		stop(d);
	/* The copy must not run over this stub or its own source. */
	if (base < dst_end && d->destination < stub_end)
		stop(d);
	if (d->destination < d->ram_base || dst_end > ram_end)
		stop(d);
	if (d->entry < d->destination || d->entry >= dst_end || (d->entry & 3) ||
	    d->boot_args < d->destination || d->boot_args >= dst_end)
		stop(d);
	mark(d, ACCEPTED, 0xffffd000);		/* yellow */

	invalidate(d->destination, d->size);
	mark(d, INVALIDATED, 0xffff8000);	/* orange */

	to = (volatile u64 *)d->destination;
	words = d->size / 8;
	for (i = 0; i < words; i++)
		to[i] = from[i];
	mark(d, COPIED, 0xff00d0d0);		/* cyan */

	for (i = 0; i < words; i++)
		sum += to[i];
	if (sum != d->checksum)
		stop(d);
	mark(d, VERIFIED, 0xff00c040);		/* green: entering XNU next */
	return d;
}

void loader_fault(u64 base)
{
	u64 desc_addr;

	if (!add_overflow(base, STUB_SLOT, &desc_addr))
		mark((struct descriptor *)desc_addr, FAULTED, 0xffff00ff);	/* magenta */
}
