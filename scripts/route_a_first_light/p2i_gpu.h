/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TB371FC_FIRST_LIGHT_GPU_H
#define TB371FC_FIRST_LIGHT_GPU_H
#include <stdint.h>

/* A model with an RPMh profile can acknowledge votes without a running CM3.
 * Only attempt cold boot on the board with a live AON clock and GX off. */
static inline int p2i_cold_ready(uint32_t drv, int cx, int mx, uint32_t reset,
                                uint32_t init, uint32_t gx, uint32_t ticks)
{
    return drv == 0x20000u && !cx && !mx && reset == 1 && !init &&
           gx != UINT32_MAX && (gx & 0xc0u) == 0xc0u && ticks && ticks < 192000u;
}

/* Called after GMU startup, HFI vote, OOB ACK and the SPTPRAC check.
 * GPUCC completion is insufficient while CLAMP_IO or reset remains set. */
static inline int p2i_gx_accessible(int handshake, uint32_t gdscr, uint32_t domain)
{
    return handshake && gdscr != UINT32_MAX && (gdscr & (1u << 31)) && !(domain & 0x11u);
}

/* Do not take an existing context or an extended-ID stream. The ordinary
 * stream scan checks SMR.VALID, not S2CR.EXIDVALID. Both banks must fit. */
static inline int p2i_smmu_ready(uint32_t id0, uint32_t id1, uint32_t cr0,
                                uint32_t faults, unsigned valid)
{
    unsigned slots = id0 & 255u;
    return (id0 & (1u << 27)) && !(id0 & 0x100u) && slots >= 6 && slots <= 128 &&
           (id1 >> 28) <= 2 && (id1 & 255u) >= 2 && !(id1 & 0xff0000u) &&
           (cr0 & 0x40fu) == 0x406u && !faults && !valid;
}
#endif
