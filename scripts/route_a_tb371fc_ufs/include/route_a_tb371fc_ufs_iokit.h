/* SPDX-License-Identifier: MIT */
#ifndef ROUTE_A_TB371FC_UFS_IOKIT_H
#define ROUTE_A_TB371FC_UFS_IOKIT_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Publish one real IOBlockStorageDevice after the retained IOStorageFamily has
 * initialized. The output is a borrowed IOService pointer, kept alive for the
 * lifetime of the kernel. No BSD name or dev_t is fabricated here: the caller
 * must wait for the original IOMediaBSDClient to publish the descendant media.
 * This call does nothing unless rd=ufs0 and native-ufs-apfs-root=1 are present.
 */
int RouteATb371fcUfsBlockPublish(void **block_service);

/*
 * Resolve rd=ufs0 as an alias for the real whole IOMedia above this provider.
 * Success returns its original BSD client name/device number and a borrowed
 * IOService pointer retained for root life. The caller passes that pointer to
 * IOService::setRootMedia through IOFindBSDRoot's normal completion path.
 * Failure is errno; explicit selection must not fall back to another disk.
 */
int RouteATb371fcUfsIokitRoot(char *root_name, size_t root_name_size,
    dev_t *root_device, uint32_t *root_flags, void **root_service);

extern volatile uint32_t route_a_ufs_iokit_stage;
extern volatile uint32_t route_a_ufs_iokit_error;
extern volatile uint64_t route_a_ufs_iokit_reads;
extern volatile uint64_t route_a_ufs_iokit_read_failures;

#ifdef __cplusplus
}
#endif
#endif
