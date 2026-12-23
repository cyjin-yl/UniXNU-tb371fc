/* SPDX-License-Identifier: MIT */
#ifndef ROUTE_A_RAM_ROOT_H
#define ROUTE_A_RAM_ROOT_H
#include <sys/cdefs.h>
__BEGIN_DECLS
/* True only with the boot argument rootdev=md0. */
int route_a_ram_root_requested(void);
/* Write-protect memory device `unit` and check all of it against the signed
 * manifest; 0 or an errno. The caller must not fall back to another root. */
int route_a_ram_root_verify(int unit);
/* bsd/dev/memdev.c: refuse writes to a memory device for good. */
int mdevprotect(int devid);
__END_DECLS
#endif
