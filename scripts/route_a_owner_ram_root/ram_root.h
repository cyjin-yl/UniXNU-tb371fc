/* SPDX-License-Identifier: MIT */
#ifndef ROUTE_A_RAM_ROOT_H
#define ROUTE_A_RAM_ROOT_H
#include <sys/cdefs.h>
#include <stdint.h>
__BEGIN_DECLS
/* True only with the boot argument rootdev=md0. */
int route_a_ram_root_requested(void);
/* Write-protect memory device `unit` and check all of it against the signed
 * manifest; 0 or an errno. The caller must not fall back to another root. */
int route_a_ram_root_verify(int unit);
/* bsd/dev/memdev.c: refuse writes to a memory device for good. */
int mdevprotect(int devid);
/* machine_uuid.cpp: IOPlatformUUID from the UUID of the signed root volume. */
void route_a_publish_machine_uuid(const uint8_t *volume_uuid);
__END_DECLS
#endif
