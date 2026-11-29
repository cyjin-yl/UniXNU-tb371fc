/* SPDX-License-Identifier: MIT */
#ifndef ROUTE_A_TB371FC_UFS_VERIFIED_H
#define ROUTE_A_TB371FC_UFS_VERIFIED_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* An explicitly built owner-policy kernel; the ordinary root path is unchanged. */
int RouteATb371fcUfsVerifiedOpen(uint64_t capacity_bytes);
int RouteATb371fcUfsVerifiedRead(uint64_t offset, void *output, size_t bytes);
int RouteATb371fcUfsVerifiedVolume(const char *volume_uuid);
int RouteATb371fcUfsVerifiedReady(void);
extern volatile uint32_t route_a_ufs_verified_state;
extern volatile uint32_t route_a_ufs_verified_status;
extern volatile uint64_t route_a_ufs_verified_blocks;
extern volatile uint64_t route_a_ufs_integrity_failures;
extern volatile uint64_t route_a_ufs_verified_io_failures;

#ifdef __cplusplus
}
#endif
#endif
