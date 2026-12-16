// SPDX-License-Identifier: BSD-2-Clause-Patent
// Runs at EL1 with the MMU off. No globals, no relocations.
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

#define NVALUES 16
#define FB_BASE 0x9c000000UL	/* bootloader framebuffer, 2944x1840 XRGB */
#define FB_STRIDE 11776UL

static u32 be32(const u8 *p)
{
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

void probe_main(const u64 *values, u8 *dtb)
{
	/* "tbprobe=" built on the stack so no rodata relocation is needed. */
	const u8 key[8] = { 't', 'b', 'p', 'r', 'o', 'b', 'e', '=' };
	u32 size, i, j, v;
	volatile u32 *fb = (volatile u32 *)FB_BASE;

	/* Visible proof of execution: a green band across rows 0..47. */
	for (i = 0; i < 48 * (FB_STRIDE / 4); i++)
		fb[i] = 0xff00c040;

	if (be32(dtb) != 0xd00dfeed)
		return;
	size = be32(dtb + 4);
	for (i = 0; i + 8 + NVALUES * 17 <= size; i++) {
		for (j = 0; j < 8 && dtb[i + j] == key[j]; j++)
			;
		if (j != 8)
			continue;
		i += 8;
		for (v = 0; v < NVALUES; v++) {
			u64 x = values[v];
			for (j = 0; j < 16; j++) {
				u32 d = (x >> (60 - 4 * j)) & 15;
				dtb[i + v * 17 + j] = d < 10 ? '0' + d : 'a' + d - 10;
			}
		}
		return;
	}
}
