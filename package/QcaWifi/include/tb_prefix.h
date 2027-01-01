/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Included before every OpenBSD source. Symbols.generated.h gives all of its external names a prefix: xnu has many of them too. */
#pragma once
#include "Symbols.generated.h"
#include <sys/param.h>
#include <sys/systm.h>
const void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *));  /* net80211 has it unless it is a macro */
#undef curproc
#define curproc ((struct proc *)0)      /* OpenBSD keeps the CPU's structure in TPIDR_EL1, xnu the thread */
extern int tbw_trust_reorder;             /* debug.tb371fc_wifi_debug bit 30 */
