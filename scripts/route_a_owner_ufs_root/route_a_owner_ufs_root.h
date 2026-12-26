/* SPDX-License-Identifier: MIT
 * Declarations for the macOS 27 owner-verified UFS normal-boot bridge
 * (rootdev=ufs0 + optional read-only GPT partition slice) and unified
 * RAM/UFS post-mount hooks.
 */
#ifndef ROUTE_A_OWNER_UFS_ROOT_H
#define ROUTE_A_OWNER_UFS_ROOT_H

#include <sys/cdefs.h>
#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>

__BEGIN_DECLS

/* True iff native-ufs-apfs-root=1, rd= is absent, and rootdev=ufs0. */
int route_a_ufs_normal_root_requested(void);

/* True iff native-ufs-apfs-root=1 and either rd=ufs0 or (!rd && rootdev=ufs0). */
int route_a_ufs_any_root_requested(void);

/* Publish the read-only, VerifiedRoot-checked, GPT-slice-clamped
 * RouteATb371fcUfsBlock IOBlockStorageDevice. */
int RouteATb371fcUfsNormalBlockPublish(void **block_service);

/* Resolve rd=ufs0 or rootdev=ufs0 to the real whole IOMedia above
 * RouteATb371fcUfsBlock. Fail-closed: caller must panic on error. */
int RouteATb371fcUfsNormalIokitRoot(char *root_name, size_t root_name_size,
    dev_t *root_device, uint32_t *root_flags, void **root_service);

/* Copy the 16-byte authenticated APFS volume UUID from the verified UFS
 * OwnerRootManifest. Returns 0 on success or EAUTH if not ready. */
int route_a_ufs_normal_verified_volume_uuid(uint8_t uuid_out[16]);

/* Authorize the mounted read-only APFS root volume on the verified UFS block
 * provider (returns 1 iff accepted, 0 otherwise). */
int route_a_ufs_root_authorized(dev_t device);

/* Post-mount hook called from bsd_init.c after DEVFS when the owner root
 * policy accepted /: mounts writable tmpfs overlays, copies data templates,
 * and publishes IOPlatformUUID for rootdev=md0 or rootdev=ufs0 (skipped for
 * rd=ufs0 restore mode). */
void route_a_owner_root_post_mount(void);

extern volatile uint32_t route_a_ufs_normal_stage;
extern volatile uint32_t route_a_ufs_normal_error;
extern volatile uint32_t route_a_ufs_normal_slice_mode;
extern volatile uint64_t route_a_ufs_normal_slice_start_lba;
extern volatile uint64_t route_a_ufs_normal_slice_block_count;
extern volatile uint64_t route_a_ufs_normal_verified_blocks;
extern volatile uint64_t route_a_ufs_normal_integrity_failures;

__END_DECLS

#endif /* ROUTE_A_OWNER_UFS_ROOT_H */
