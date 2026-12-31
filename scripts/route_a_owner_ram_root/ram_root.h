/* SPDX-License-Identifier: MIT */
#ifndef ROUTE_A_RAM_ROOT_H
#define ROUTE_A_RAM_ROOT_H
#include <sys/cdefs.h>
#include <sys/types.h>
#include <stdint.h>
__BEGIN_DECLS
/* True only with the boot argument rootdev=md0. */
int route_a_ram_root_requested(void);
/* Write-protect memory device `unit` and check all of it against the signed
 * manifest; 0 or an errno. The caller must not fall back to another root. */
int route_a_ram_root_verify(int unit);
/* Authorize a mounted read-only APFS root on the verified memory device. */
int route_a_ram_root_authorized(dev_t device);
/* Mount writable tmpfs overlays (/private/var, /private/tmp, /Library, /Users, /Volumes),
 * copy /System/Library/Templates/Data entries, and publish IOPlatformUUID. */
void route_a_owner_root_mount_volumes_for_uuid(const uint8_t *volume_uuid);
void route_a_ram_root_volumes(void);
/* bsd/dev/memdev.c: refuse writes to a memory device for good. */
int mdevprotect(int devid);
/* machine_uuid.cpp: IOPlatformUUID from the UUID of the signed root volume. */
void route_a_publish_machine_uuid(const uint8_t *volume_uuid);
__END_DECLS
#endif
