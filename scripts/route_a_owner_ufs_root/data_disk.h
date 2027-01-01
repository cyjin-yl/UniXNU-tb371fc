/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#pragma once
#include <stdint.h>
#include <sys/types.h>

/* The Data volume's disk: a partition of the card, or memory filled from the seed. The seed is what scripts/route_a_tb371fc_hw_loader/data_seed.py makes of an APFS image:
 * this header, the number of each block that is not zero (uint32_t, filled up to 4 KiB), then these blocks. */
struct tb_data_seed {
	char magic[8];          /* "TBDATA01" */
	uint32_t blocks;        /* the disk's size in 4 KiB blocks */
	uint32_t used;          /* how many follow */
};
#define TB_DATA_MAGIC "TBDATA01"
#define TB_DATA_BLOCK 4096u

#ifdef __cplusplus
extern "C" {
#endif
/* The seed is used only without the partition. Publishes the disk and waits for its APFS volume; `device` gets the path of the volume's block device. Returns errno. */
int tb_data_disk_open(const uint8_t *seed, size_t bytes, char *device, size_t size);
#ifdef __cplusplus
}
#endif
