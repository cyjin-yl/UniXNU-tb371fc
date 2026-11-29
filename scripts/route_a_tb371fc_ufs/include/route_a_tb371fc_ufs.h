/* SPDX-License-Identifier: MIT */
#ifndef ROUTE_A_TB371FC_UFS_H
#define ROUTE_A_TB371FC_UFS_H

#include <sys/types.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct route_a_ufs_media {
    uint32_t block_size;
    uint32_t lun;
    uint64_t block_count;
    uint64_t capacity_bytes;
};

/* Transport: LUN0, real SCSI capacity/read, positive errno on failure.
 * Read accepts 512-byte aligned offsets/lengths and slices native 4 KiB reads.
 * A failure never permits the caller to claim all requested bytes succeeded.
 */
int RouteATb371fcUfsOpen(struct route_a_ufs_media *media);
int RouteATb371fcUfsRead(uint64_t byte_offset, void *destination, size_t bytes);

/* BSD front end: explicit boot selection only, no registration on default boot.
 * Root returns errno and leaves outputs unchanged on failure. The IOKit hook
 * must terminate an explicitly selected, failed ufs0 boot instead of falling back.
 */
int RouteATb371fcUfsRootRequested(void);
int RouteATb371fcUfsBsdRoot(char *name, size_t name_size, dev_t *device,
                          uint32_t *flags);

#ifdef __cplusplus
}
#endif
#endif
