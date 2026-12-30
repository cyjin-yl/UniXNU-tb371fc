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

/* Stream matching without extended IDs, and room for both context banks. */
static inline int p2i_smmu_supported(uint32_t id0, uint32_t id1)
{
    unsigned slots = id0 & 255u, banks = id1 & 255u;
    return (id0 & (1u << 27)) && !(id0 & 0x100u) && slots >= 6 && slots <= 128 &&
           (id1 >> 28) <= 2 && banks >= 2 && banks <= 8 && !(id1 & 0xff0000u);
}

/* Only a freshly reset SMMU: no stream left, unmatched streams fault. */
static inline int p2i_smmu_ready(uint32_t id0, uint32_t id1, uint32_t cr0,
                                uint32_t faults, unsigned valid)
{
    return p2i_smmu_supported(id0, id1) && (cr0 & 0x40fu) == 0x406u && !faults && !valid;
}

/* CB_FSR: every fault bit. FORMAT (bits 10:9) names the table format and reads
 * 0x400 on the tablet for a healthy AArch64 context. */
#define P2I_CB_FSR_FAULT 0xc00001feu

/* The boot chain hands the GPU's SMMU over with stream entries of its own (on
 * the tablet two, SMR 0 = 0x84010000 with a faulting S2CR) and without global
 * fault reporting. This is the reset of Linux's arm_smmu_device_reset(), but
 * it refuses to start while anything could still translate: a context bank
 * with SCTLR.M set, or a valid stream that is not a faulting one.
 * Returns 0, or the step that refused (1 geometry, 2 bank in use, 3 stream in
 * use, 4 TLB sync timeout, 5 readback). Nothing is written before step 4. */
static inline int p2i_smmu_take_over(volatile uint32_t *smmu, uint32_t bytes,
                                     void (*delay_us)(void *, unsigned))
{
    const uint32_t id0 = smmu[0x20 / 4], id1 = smmu[0x24 / 4];
    if (!p2i_smmu_supported(id0, id1)) return 1;
    const unsigned slots = id0 & 255u, banks = id1 & 255u;
    const uint32_t first = 0x1000u << ((id1 >> 28) + 1);
    if (first + banks * 0x1000u > bytes) return 1;
    for (unsigned b = 0; b < banks; ++b)
        if (smmu[(first + b * 0x1000u) / 4] & 1u) return 2;
    for (unsigned i = 0; i < slots; ++i)
        if ((smmu[0x800 / 4 + i] & (1u << 31)) &&
            ((smmu[0xc00 / 4 + i] >> 16) & 3u) != 2u) return 3;
    smmu[0x48 / 4] = smmu[0x48 / 4];                    /* sGFSR */
    for (unsigned i = 0; i < slots; ++i) {
        smmu[0xc00 / 4 + i] = 2u << 16;                 /* S2CR: fault */
        smmu[0x800 / 4 + i] = 0;                        /* SMR: invalid */
    }
    for (unsigned b = 0; b < banks; ++b)
        smmu[(first + b * 0x1000u + 0x58) / 4] = P2I_CB_FSR_FAULT; /* CB FSR */
    smmu[0x6c / 4] = 0;                                 /* TLBIALLH */
    smmu[0x68 / 4] = 0;                                 /* TLBIALLNSNH */
    smmu[0x70 / 4] = 0;                                 /* sTLBGSYNC */
    unsigned left = 1000;
    while ((smmu[0x74 / 4] & 1u) && --left) delay_us(0, 1);
    if (!left) return 4;
    uint32_t cr0 = smmu[0];
    cr0 |= 0x400u | 0x36u | 0x1800u;   /* USFCFG, fault reports, VMIDPNE, PTM */
    cr0 &= ~(1u | 0x8u | 0x2000u | 0xc000u);    /* CLIENTPD, EXID, FB, BSU */
    smmu[0] = cr0;
    if ((smmu[0] & 0x40fu) != 0x406u || smmu[0x48 / 4]) return 5;
    for (unsigned i = 0; i < slots; ++i)
        if (smmu[0x800 / 4 + i] & (1u << 31)) return 5;
    return 0;
}
#endif
