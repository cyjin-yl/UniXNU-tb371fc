// SPDX-License-Identifier: BSD-2-Clause-Patent
// Runs at EL1 with the MMU and caches off. No globals, no relocations.
// The only device touched is the bootloader framebuffer, which is RAM.
typedef unsigned long u64;
typedef unsigned int u32;

#define STUB_SLOT 0x200000UL
#define MAGIC 0x3152444c57484254UL	/* "TBHWLDR1", little endian */
#define BAND_ROWS 64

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
};

/* One band per stage, stacked from the top of the panel. */
enum { ENTERED, ACCEPTED, INVALIDATED, COPIED, VERIFIED, FAILED, FAULTED };

static void band(const struct descriptor *d, u32 index, u32 colour)
{
	volatile u32 *row;
	u64 i, words;

	if (d->magic != MAGIC || (index + 1) * BAND_ROWS > d->fb_height)
		return;
	row = (volatile u32 *)(d->fb_base + index * BAND_ROWS * d->fb_stride);
	words = BAND_ROWS * d->fb_stride / 4;
	for (i = 0; i < words; i++)
		row[i] = colour;
}

static void stop(const struct descriptor *d)
{
	band(d, FAILED, 0xffff0000);	/* red */
	for (;;)
		__asm__ volatile("wfi");
}

/*
 * Linux leaves the data cache holding lines for memory it used. With the
 * cache off they are not consulted, but XNU would see them once it turns the
 * cache on. Drop every line covering the window XNU is given. DC IVAC
 * discards without writing back, so it cannot overwrite what is copied next.
 */
static void invalidate(u64 start, u64 size)
{
	u64 ctr, line, at;

	__asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
	line = 4UL << ((ctr >> 16) & 15);
	for (at = start & ~(line - 1); at < start + size; at += line)
		__asm__ volatile("dc ivac, %0" : : "r"(at));
	__asm__ volatile("dsb sy");
}

struct descriptor *loader_main(u64 base)
{
	struct descriptor *d = (struct descriptor *)(base + STUB_SLOT);
	const u64 *from = (const u64 *)(base + STUB_SLOT + 4096);
	volatile u64 *to;
	u64 i, words, sum = 0;

	band(d, ENTERED, 0xff2060ff);		/* blue */
	if (d->magic != MAGIC || (d->size & 7))
		stop(d);
	/* The copy must not run over this stub or its own source. */
	if (base < d->destination + d->size && d->destination < base + d->total)
		stop(d);
	if (d->destination < d->ram_base ||
	    d->destination + d->size > d->ram_base + d->ram_size)
		stop(d);
	band(d, ACCEPTED, 0xffffd000);		/* yellow */

	invalidate(d->ram_base, d->ram_size);
	band(d, INVALIDATED, 0xffff8000);	/* orange */

	to = (volatile u64 *)d->destination;
	words = d->size / 8;
	for (i = 0; i < words; i++)
		to[i] = from[i];
	band(d, COPIED, 0xff00d0d0);		/* cyan */

	for (i = 0; i < words; i++)
		sum += to[i];
	if (sum != d->checksum)
		stop(d);
	band(d, VERIFIED, 0xff00c040);		/* green: entering XNU next */
	return d;
}

void loader_fault(u64 base)
{
	band((struct descriptor *)(base + STUB_SLOT), FAULTED, 0xffff00ff);	/* magenta */
}
