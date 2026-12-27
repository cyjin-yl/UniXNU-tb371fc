/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, zero-allocation, strictly read-only SM8250 PCIe0 Root Complex +
 * QCA6390 Wi-Fi (17cb:1101) enumeration and MHI/BHI register probe layer.
 */
#include "tb371fc_pcie0_wifi.h"

#if defined(XNU_ROUTE_A_TB371FC_PCIE0_WIFI) && XNU_ROUTE_A_TB371FC_PCIE0_WIFI

#include <string.h>

_Static_assert(sizeof(tb371fc_mhi_chan_ctx_t) == 44u, "MHI 1.0 channel context must be 44 bytes");
_Static_assert(sizeof(tb371fc_mhi_event_ctx_t) == 44u, "MHI 1.0 event context must be 44 bytes");
_Static_assert(sizeof(tb371fc_mhi_cmd_ctx_t) == 44u, "MHI 1.0 command context must be 44 bytes");
_Static_assert(sizeof(tb371fc_mhi_tre_t) == 16u, "MHI 1.0 TRE must be 16 bytes");
_Static_assert(sizeof(tb371fc_bhi_vec_entry_t) == 16u, "BHIe vector entry must be 16 bytes");
_Static_assert(TB371FC_BHI_EXECENV == 0x0028u, "BHI_EXECENV must match drivers/bus/mhi/common.h (0x28)");
_Static_assert(TB371FC_BHI_STATUS == 0x002cu, "BHI_STATUS must match drivers/bus/mhi/common.h (0x2c)");
_Static_assert(TB371FC_BHI_ERRCODE == 0x0030u, "BHI_ERRCODE must match drivers/bus/mhi/common.h (0x30)");
_Static_assert(TB371FC_BHI_SERIALNU == 0x0040u, "BHI_SERIALNU must match drivers/bus/mhi/common.h (0x40)");

typedef struct tb371fc_qmp_phy_reg {
    uint16_t off;
    uint8_t val;
} tb371fc_qmp_phy_reg_t;

/* Upstream Linux 7.3.11 SM8250 Gen3x1 RC QMP PCIe0 PHY init table (95 writes). */
static const tb371fc_qmp_phy_reg_t kSm8250Gen3x1QmpPhyTbl[] = {
    /* serdes (0x000) */
    { 0x0094u, 0x08u }, { 0x0154u, 0x34u }, { 0x016cu, 0x08u }, { 0x0058u, 0x0fu },
    { 0x00a4u, 0x42u }, { 0x0110u, 0x24u }, { 0x011cu, 0x03u }, { 0x0118u, 0xb4u },
    { 0x010cu, 0x02u }, { 0x01bcu, 0x11u }, { 0x00bcu, 0x82u }, { 0x00d4u, 0x03u },
    { 0x00d0u, 0x55u }, { 0x00ccu, 0x55u }, { 0x00b0u, 0x1au }, { 0x00acu, 0x0au },
    { 0x00c4u, 0x68u }, { 0x00e0u, 0x02u }, { 0x00dcu, 0xaau }, { 0x00d8u, 0xabu },
    { 0x00b8u, 0x34u }, { 0x00b4u, 0x14u }, { 0x0158u, 0x01u }, { 0x0074u, 0x06u },
    { 0x007cu, 0x16u }, { 0x0084u, 0x36u }, { 0x0078u, 0x06u }, { 0x0080u, 0x16u },
    { 0x0088u, 0x36u }, { 0x01b0u, 0x1eu }, { 0x01acu, 0xcau }, { 0x01b8u, 0x18u },
    { 0x01b4u, 0xa2u }, { 0x0010u, 0x01u }, { 0x001cu, 0x31u }, { 0x0020u, 0x01u },
    { 0x0024u, 0xdeu }, { 0x0028u, 0x07u }, { 0x0030u, 0x4cu }, { 0x0034u, 0x06u },
    { 0x0048u, 0x90u },
    /* tx (0x200) */
    { 0x029cu, 0x12u }, { 0x0284u, 0x35u }, { 0x023cu, 0x11u },
    /* rx (0x400) */
    { 0x0408u, 0x0cu }, { 0x0414u, 0x03u }, { 0x04dcu, 0x1bu }, { 0x04fcu, 0x00u },
    { 0x04f8u, 0xc0u }, { 0x0460u, 0x30u }, { 0x04d4u, 0x04u }, { 0x04d8u, 0x07u },
    { 0x0434u, 0x7fu }, { 0x0444u, 0x70u }, { 0x04ecu, 0x0eu }, { 0x04f0u, 0x4au },
    { 0x04f4u, 0x0fu }, { 0x051cu, 0x03u }, { 0x0518u, 0x1cu }, { 0x0524u, 0x1eu },
    { 0x0510u, 0x17u }, { 0x0598u, 0xd4u }, { 0x059cu, 0x54u }, { 0x05a0u, 0xdbu },
    { 0x05a4u, 0x3bu }, { 0x05a8u, 0x31u }, { 0x0584u, 0x24u }, { 0x0578u, 0xffu },
    { 0x057cu, 0x7fu }, { 0x05bcu, 0x0cu }, { 0x0588u, 0xe4u }, { 0x058cu, 0xecu },
    { 0x0590u, 0x3bu }, { 0x0594u, 0x36u },
    /* pcs (0x800) */
    { 0x09a4u, 0x01u }, { 0x0988u, 0x77u }, { 0x0998u, 0x0bu },
    /* pcs_misc (0xc00) */
    { 0x0c90u, 0x00u }, { 0x0c40u, 0x01u }, { 0x0c48u, 0x01u }, { 0x0cb4u, 0x33u },
    { 0x0cbcu, 0x00u }, { 0x0ce0u, 0x58u }, { 0x0c1cu, 0xc1u },
    /* gen3x1 rc overrides */
    { 0x0050u, 0x07u }, { 0x0464u, 0x00u }, { 0x04e8u, 0x00u }, { 0x05b4u, 0x04u },
    { 0x0570u, 0x3fu }, { 0x0580u, 0x14u }, { 0x05b8u, 0x30u }, { 0x08dcu, 0x0du },
    { 0x09ecu, 0x12u }, { 0x0c50u, 0x00u }, { 0x0ca4u, 0x0fu },
};


static inline uint32_t mmio_rd(const tb371fc_pcie_mmio_ops_t *ops, uint32_t off) {
    return ops->read32(ops->ctx, off);
}

static inline void mmio_wr(const tb371fc_pcie_mmio_ops_t *ops, uint32_t off, uint32_t val) {
    ops->write32(ops->ctx, off, val);
}

static inline void mmio_delay(const tb371fc_pcie_mmio_ops_t *ops, unsigned int us) {
    if (ops->delay_us != NULL) {
        ops->delay_us(ops->ctx, us);
    }
}

static int cbcr_is_on(uint32_t val) {
    return ((val & TB371FC_PCIE0_GCC_CBCR_CLK_OFF) == 0u) ||
           ((val & TB371FC_PCIE0_GCC_CBCR_HW_CTL) != 0u);
}

static tb371fc_pcie_status_t enable_direct_branch(
    const tb371fc_pcie_mmio_ops_t *gcc,
    uint32_t cbcr_off,
    uint32_t budget) {
    uint32_t v = mmio_rd(gcc, cbcr_off);
    mmio_wr(gcc, cbcr_off, v | TB371FC_PCIE0_GCC_CBCR_CLK_ENABLE);
    for (uint32_t p = 0u; p < budget; ++p) {
        if (cbcr_is_on(mmio_rd(gcc, cbcr_off))) {
            return TB371FC_PCIE_OK;
        }
        mmio_delay(gcc, 1u);
    }
    return TB371FC_PCIE_ERR_TIMEOUT;
}

static tb371fc_pcie_status_t program_iatu_outbound(
    const tb371fc_pcie_mmio_ops_t *iatu,
    uint32_t region,
    uint32_t type,
    uint64_t cpu_base,
    uint64_t size,
    uint64_t pci_target,
    uint32_t budget) {
    if (size == 0ULL || cpu_base > UINT64_MAX - (size - 1ULL)) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    const uint32_t base = TB371FC_IATU_OUTBOUND_OFF(region);
    const uint64_t limit = cpu_base + size - 1ULL;

    mmio_wr(iatu, base + TB371FC_IATU_LWR_BASE_ADDR, (uint32_t)(cpu_base & 0xffffffffu));
    mmio_wr(iatu, base + TB371FC_IATU_UPPER_BASE_ADDR, (uint32_t)(cpu_base >> 32));
    mmio_wr(iatu, base + TB371FC_IATU_LIMIT_ADDR, (uint32_t)(limit & 0xffffffffu));
    mmio_wr(iatu, base + TB371FC_IATU_LWR_TARGET_ADDR, (uint32_t)(pci_target & 0xffffffffu));
    mmio_wr(iatu, base + TB371FC_IATU_UPPER_TARGET_ADDR, (uint32_t)(pci_target >> 32));
    mmio_wr(iatu, base + TB371FC_IATU_REGION_CTRL_1, type);
    mmio_wr(iatu, base + TB371FC_IATU_REGION_CTRL_2, TB371FC_IATU_CTRL2_ENABLE);

    for (uint32_t p = 0u; p < budget; ++p) {
        if ((mmio_rd(iatu, base + TB371FC_IATU_REGION_CTRL_2) & TB371FC_IATU_CTRL2_ENABLE) != 0u) {
            return TB371FC_PCIE_OK;
        }
        mmio_delay(iatu, 1u);
    }
    return TB371FC_PCIE_ERR_TIMEOUT;
}

tb371fc_pcie_status_t tb371fc_pcie0_validate_bar(
    uint32_t bar_lo,
    uint32_t bar_hi,
    uint64_t bar_size,
    tb371fc_pcie0_bar_info_t *out) {
    if (out == NULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));

    /* Reject I/O-space BARs, all-ones unmapped BARs, and undersized/non-power-of-two sizes. */
    if (bar_lo == 0xffffffffu || (bar_lo & 0x1u) != 0u) {
        return TB371FC_PCIE_ERR_BAR;
    }
    if (bar_size < TB371FC_QCA6390_MIN_BAR_SIZE || (bar_size & (bar_size - 1ULL)) != 0ULL) {
        return TB371FC_PCIE_ERR_BAR;
    }

    uint32_t mem_type = (bar_lo >> 1) & 0x3u;
    if (mem_type != 0u && mem_type != 2u) {
        return TB371FC_PCIE_ERR_BAR;
    }
    uint8_t is_64bit = (mem_type == 2u) ? 1u : 0u;
    uint64_t base = (uint64_t)(bar_lo & ~0xfu);
    if (is_64bit) {
        base |= ((uint64_t)bar_hi << 32);
    }

    /* Base must be nonzero, naturally aligned to bar_size, and inside SM8250 PCIe0 MMIO window. */
    if (base == 0ULL || (base & (bar_size - 1ULL)) != 0ULL) {
        return TB371FC_PCIE_ERR_BAR;
    }
    if (base > UINT64_MAX - bar_size) {
        return TB371FC_PCIE_ERR_BAR;
    }
    if (base < TB371FC_PCIE0_MMIO_PA || (base + bar_size) > TB371FC_PCIE0_MMIO_END) {
        return TB371FC_PCIE_ERR_BAR;
    }

    out->base = base;
    out->size = bar_size;
    out->is_64bit = is_64bit;
    out->prefetchable = ((bar_lo >> 3) & 1u) ? 1u : 0u;
    out->valid = 1u;
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_rc_train_link(
    tb371fc_pcie0_wifi_t *dev,
    const tb371fc_pcie0_config_t *cfg) {
    if (dev == NULL || cfg == NULL ||
        cfg->gcc.read32 == NULL || cfg->gcc.write32 == NULL ||
        cfg->tlmm.read32 == NULL || cfg->tlmm.write32 == NULL ||
        cfg->parf.read32 == NULL || cfg->parf.write32 == NULL ||
        cfg->phy.read32 == NULL || cfg->phy.write32 == NULL ||
        cfg->dbi.read32 == NULL || cfg->dbi.write32 == NULL ||
        cfg->iatu.read32 == NULL || cfg->iatu.write32 == NULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }

    memset(dev, 0, sizeof(*dev));
    dev->cfg = *cfg;
    if (dev->cfg.poll_budget == 0u) {
        dev->cfg.poll_budget = 4096u;
    }
    const uint32_t budget = dev->cfg.poll_budget;

    /* 1. Enable GCC PCIE_0_GDSC power domain and de-assert PCIe0/PHY resets. */
    {
        uint32_t gdscr = mmio_rd(&cfg->gcc, TB371FC_GCC_PCIE_0_GDSCR);
        mmio_wr(&cfg->gcc, TB371FC_GCC_PCIE_0_GDSCR, gdscr & ~TB371FC_PCIE0_GCC_GDSCR_SW_COLLAPSE);
        int pwr_ok = 0;
        for (uint32_t p = 0u; p < budget; ++p) {
            if ((mmio_rd(&cfg->gcc, TB371FC_GCC_PCIE_0_GDSCR) & TB371FC_PCIE0_GCC_GDSCR_PWR_ON) != 0u) {
                pwr_ok = 1;
                break;
            }
            mmio_delay(&cfg->gcc, 1u);
        }
        if (!pwr_ok) return TB371FC_PCIE_ERR_TIMEOUT;

        mmio_wr(&cfg->gcc, TB371FC_GCC_PCIE_0_BCR, 0u);
        mmio_wr(&cfg->gcc, TB371FC_GCC_PCIE_0_PHY_BCR, 0u);
        mmio_wr(&cfg->gcc, TB371FC_GCC_PCIE_0_NOCSR_COM_PHY_BCR, 0u);

        /* Enable APCS_VOTE_1 core PCIe0 clocks while preserving unrelated vote bits. */
        uint32_t v1 = mmio_rd(&cfg->gcc, TB371FC_PCIE0_GCC_APCS_VOTE_1_OFF);
        mmio_wr(&cfg->gcc, TB371FC_PCIE0_GCC_APCS_VOTE_1_OFF, v1 | TB371FC_PCIE0_GCC_VOTE1_CORE_MASK);

        const uint32_t voted_cbcrs[5] = {
            TB371FC_GCC_PCIE_0_SLV_Q2A_CBCR,
            TB371FC_GCC_PCIE_0_SLV_AXI_CBCR,
            TB371FC_GCC_PCIE_0_MSTR_AXI_CBCR,
            TB371FC_GCC_PCIE_0_CFG_AHB_CBCR,
            TB371FC_GCC_PCIE_0_AUX_CBCR,
        };
        for (size_t i = 0u; i < 5u; ++i) {
            int ok = 0;
            for (uint32_t p = 0u; p < budget; ++p) {
                if (cbcr_is_on(mmio_rd(&cfg->gcc, voted_cbcrs[i]))) {
                    ok = 1;
                    break;
                }
                mmio_delay(&cfg->gcc, 1u);
            }
            if (!ok) return TB371FC_PCIE_ERR_TIMEOUT;
        }

        const uint32_t direct_cbcrs[5] = {
            TB371FC_GCC_PCIE_PHY_AUX_CBCR,
            TB371FC_GCC_PCIE0_PHY_REFGEN_CBCR,
            TB371FC_GCC_PCIE_WIFI_CLKREF_EN,
            TB371FC_GCC_AGGRE_NOC_PCIE_TBU_CBCR,
            TB371FC_GCC_DDRSS_PCIE_SF_TBU_CBCR,
        };
        for (size_t i = 0u; i < 5u; ++i) {
            tb371fc_pcie_status_t st = enable_direct_branch(&cfg->gcc, direct_cbcrs[i], budget);
            if (st != TB371FC_PCIE_OK) return st;
        }
        dev->clocks_ready = 1u;
    }

    /* 2. Inspect / configure TLMM GPIOs (CLKREQ#, WAKE#, PERST#, opt-in WLAN_EN). */
    {
        uint32_t wake_off = tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_WAKE_N);
        dev->wake_n_state = (uint8_t)(mmio_rd(&cfg->tlmm, wake_off + 0x04u) & 1u);

        uint32_t clkreq_off = tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_CLKREQ_N);
        mmio_wr(&cfg->tlmm, clkreq_off + 0x00u,
                3u | (TB371FC_PCIE0_TLMM_CLKREQ_FUNC << 2)); /* pull-up, 2mA, pci_e0 */

        uint32_t wlan_off = tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_WLAN_EN);
        if (cfg->allow_power_toggle) {
            mmio_wr(&cfg->tlmm, wlan_off + 0x04u, (1u << 1));
            mmio_wr(&cfg->tlmm, wlan_off + 0x00u, 3u | (7u << 6) | (1u << 9));
            mmio_delay(&cfg->tlmm, 10000u);
            dev->wlan_en_state = 1u;
        } else {
            dev->wlan_en_state = (uint8_t)((mmio_rd(&cfg->tlmm, wlan_off + 0x04u) >> 1) & 1u);
        }
    }

    /* 3. Bring up QMP Gen3x1 PCIe0 PHY and enable PIPE clock. */
    {
        uint32_t cur_ltssm = mmio_rd(&cfg->parf, TB371FC_PARF_LTSSM) & TB371FC_PARF_LTSSM_STATE_MASK;
        int skip_reset = cfg->preserve_active_link && (cur_ltssm == TB371FC_PARF_LTSSM_L0);
        if (!skip_reset) {
            /* Assert PERST# (active-low GPIO79 -> output LOW) before PHY bringup. */
            uint32_t perst_off = tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_PERST_N);
            mmio_wr(&cfg->tlmm, perst_off + 0x04u, 0u);
            mmio_wr(&cfg->tlmm, perst_off + 0x00u, 1u | (1u << 9)); /* pull-down, OE=1 */

            /* SM8250 pcie-qcom.c v2.7.0 PARF RC & DBI/ATU address-window setup. */
            mmio_wr(&cfg->parf, TB371FC_PARF_DEVICE_TYPE, TB371FC_PARF_DEVICE_TYPE_RC);
            mmio_wr(&cfg->parf, TB371FC_PARF_PHY_CTRL,
                    mmio_rd(&cfg->parf, TB371FC_PARF_PHY_CTRL) & ~1u);
            mmio_wr(&cfg->parf, TB371FC_PARF_DBI_BASE_ADDR_V2, (uint32_t)TB371FC_PCIE0_DBI_PA);
            mmio_wr(&cfg->parf, TB371FC_PARF_DBI_BASE_ADDR_V2_HI, 0u);
            mmio_wr(&cfg->parf, TB371FC_PARF_ATU_BASE_ADDR, (uint32_t)TB371FC_PCIE0_IATU_PA);
            mmio_wr(&cfg->parf, TB371FC_PARF_ATU_BASE_ADDR_HI, 0u);
            mmio_wr(&cfg->parf, TB371FC_PARF_SLV_ADDR_SPACE_SIZE_V2, 0u);
            mmio_wr(&cfg->parf, TB371FC_PARF_SLV_ADDR_SPACE_SIZE_HI, TB371FC_PARF_SLV_ADDR_SPACE_SZ_HI_VAL);
            mmio_wr(&cfg->parf, TB371FC_PARF_SYS_CTRL,
                    mmio_rd(&cfg->parf, TB371FC_PARF_SYS_CTRL) & ~(1u << 29));
            mmio_wr(&cfg->parf, TB371FC_PARF_MHI_CLOCK_RESET_CTRL,
                    mmio_rd(&cfg->parf, TB371FC_PARF_MHI_CLOCK_RESET_CTRL) | (1u << 4));
            mmio_wr(&cfg->parf, TB371FC_PARF_PM_CTRL,
                    mmio_rd(&cfg->parf, TB371FC_PARF_PM_CTRL) & ~(1u << 5));
            mmio_wr(&cfg->parf, TB371FC_PARF_AXI_MSTR_WR_ADDR_HALT_V2,
                    mmio_rd(&cfg->parf, TB371FC_PARF_AXI_MSTR_WR_ADDR_HALT_V2) | (1u << 31));

            /* SM8250 QMP Gen3x1 PHY init (phy-qcom-qmp-pcie.c qmp_pcie_power_on):
             * SW_RESET=1 -> POWER_DOWN_CTRL=0x03 -> 95 calibrated SerDes/TX/RX/PCS writes. */
            mmio_wr(&cfg->phy, TB371FC_QMP_PHY_SW_RESET, 1u);
            mmio_wr(&cfg->phy, TB371FC_QMP_PHY_POWER_DOWN_CTRL, TB371FC_QMP_PHY_PWRDN_SW_REFCLK);
            for (size_t i = 0u; i < (sizeof(kSm8250Gen3x1QmpPhyTbl) / sizeof(kSm8250Gen3x1QmpPhyTbl[0])); ++i) {
                mmio_wr(&cfg->phy, kSm8250Gen3x1QmpPhyTbl[i].off, kSm8250Gen3x1QmpPhyTbl[i].val);
            }
        }

        /* Vote GCC_PCIE_0_PIPE_CLK (BRANCH_HALT_SKIP) BEFORE releasing SW_RESET and START_CTRL. */
        {
            uint32_t v1 = mmio_rd(&cfg->gcc, TB371FC_PCIE0_GCC_APCS_VOTE_1_OFF);
            mmio_wr(&cfg->gcc, TB371FC_PCIE0_GCC_APCS_VOTE_1_OFF, v1 | TB371FC_PCIE0_GCC_VOTE1_PIPE);
        }

        if (!skip_reset) {
            mmio_wr(&cfg->phy, TB371FC_QMP_PHY_SW_RESET, 0u);
            mmio_wr(&cfg->phy, TB371FC_QMP_PHY_START_CTRL, TB371FC_QMP_PHY_START_SERDES_PCS);
            mmio_delay(&cfg->phy, 1200u);
        }

        int phy_ok = 0;
        for (uint32_t p = 0u; p < budget; ++p) {
            if ((mmio_rd(&cfg->phy, TB371FC_QMP_PHY_PCS_STATUS) & TB371FC_QMP_PHY_STATUS_NOT_READY) == 0u) {
                phy_ok = 1;
                break;
            }
            mmio_delay(&cfg->phy, 10u);
        }
        if (!phy_ok) return TB371FC_PCIE_ERR_TIMEOUT;
        dev->phy_ready = 1u;

        /* Confirm GCC_PCIE_0_PIPE_CLK branch is active once QMP PHY supplies PIPE clock. */
        int pipe_ok = 0;
        for (uint32_t p = 0u; p < budget; ++p) {
            if (cbcr_is_on(mmio_rd(&cfg->gcc, TB371FC_GCC_PCIE_0_PIPE_CBCR))) {
                pipe_ok = 1;
                break;
            }
            mmio_delay(&cfg->gcc, 1u);
        }
        if (!pipe_ok) return TB371FC_PCIE_ERR_TIMEOUT;

        /* Release PERST# (HIGH) and enable LTSSM. */
        if (!skip_reset) {
            uint32_t perst_off = tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_PERST_N);
            mmio_wr(&cfg->tlmm, perst_off + 0x04u, (1u << 1)); /* PERST# de-asserted HIGH */
            mmio_delay(&cfg->tlmm, 1000u);
            mmio_wr(&cfg->parf, TB371FC_PARF_LTSSM, TB371FC_PARF_LTSSM_ENABLE);
        }
    }

    /* 4. Poll boundedly for PCIe L0 link up (PARF_LTSSM == L0 && XMLH/DLL active). */
    int linked = 0;
    for (uint32_t p = 0u; p < budget; ++p) {
        uint32_t ltssm = mmio_rd(&cfg->parf, TB371FC_PARF_LTSSM) & TB371FC_PARF_LTSSM_STATE_MASK;
        uint32_t dbg = mmio_rd(&cfg->dbi, TB371FC_DBI_PHY_DEBUG_R1);
        uint32_t lcs = mmio_rd(&cfg->dbi, TB371FC_DBI_LINK_CTL_STS);
        dev->ltssm_state = (uint8_t)ltssm;
        if (ltssm == TB371FC_PARF_LTSSM_L0 &&
            (dbg & TB371FC_DBI_PHY_DBG_XMLH_LINK_UP) != 0u &&
            (lcs & TB371FC_DBI_LINK_DLL_ACTIVE) != 0u) {
            dev->link_speed = (uint8_t)((lcs >> 16) & 0x0fu);
            dev->link_width = (uint8_t)((lcs >> 20) & 0x3fu);
            linked = 1;
            break;
        }
        mmio_delay(&cfg->parf, 10u);
    }
    if (!linked) {
        return TB371FC_PCIE_ERR_TIMEOUT;
    }

    /* 5. Verify RC identity and program Primary=0, Secondary=1, Subordinate=1. */
    uint32_t rc_id = mmio_rd(&cfg->dbi, TB371FC_DBI_VENDOR_DEVICE);
    dev->rc_vendor_id = (uint16_t)(rc_id & 0xffffu);
    dev->rc_device_id = (uint16_t)(rc_id >> 16);
    if (dev->rc_vendor_id != TB371FC_PCIE0_RC_VENDOR_ID) {
        return TB371FC_PCIE_ERR_NODEV;
    }
    mmio_wr(&cfg->dbi, TB371FC_DBI_BUS_NUMBERS, 0x00010100u);
    dev->link_up = 1u;
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_enumerate_qca6390(
    tb371fc_pcie0_wifi_t *dev,
    uint64_t expected_bar0_size) {
    if (dev == NULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    /* Clear any prior endpoint state up front so re-invocation never leaves stale ep_present=1. */
    dev->ep_present = 0u;
    dev->ep_command = 0u;
    dev->ep_vendor_id = 0u;
    dev->ep_device_id = 0u;
    dev->ep_class_rev = 0u;
    dev->ep_header_type = 0u;
    memset(&dev->bar0, 0, sizeof(dev->bar0));
    memset(&dev->mhi, 0, sizeof(dev->mhi));

    if (!dev->link_up || dev->cfg.cfg0.read32 == NULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    if (expected_bar0_size == 0ULL) {
        expected_bar0_size = TB371FC_QCA6390_DEFAULT_BAR_SIZE;
    }

    /* Program iATU outbound region 0 for CFG0 -> Bus 1 Dev 0 Fn 0. */
    tb371fc_pcie_status_t st = program_iatu_outbound(
        &dev->cfg.iatu,
        0u,
        TB371FC_IATU_TYPE_CFG0,
        TB371FC_PCIE0_CONF_PA,
        0x1000ULL,
        (1ULL << 24),
        dev->cfg.poll_budget);
    if (st != TB371FC_PCIE_OK) {
        return st;
    }

    /* Read endpoint PCI config header (read-only). */
    uint32_t vid_did = mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_VENDOR_DEVICE);
    dev->ep_vendor_id = (uint16_t)(vid_did & 0xffffu);
    dev->ep_device_id = (uint16_t)(vid_did >> 16);
    if (vid_did == 0xffffffffu ||
        dev->ep_vendor_id != TB371FC_QCA6390_VENDOR_ID ||
        dev->ep_device_id != TB371FC_QCA6390_DEVICE_ID) {
        return TB371FC_PCIE_ERR_NODEV;
    }

    /* Enforce fail-closed BME=0 (no unauthorized endpoint DMA in read-only mode). */
    uint32_t cmd_sts = mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_COMMAND_STATUS);
    dev->ep_command = (uint16_t)(cmd_sts & 0xffffu);
    if ((dev->ep_command & TB371FC_PCI_CMD_BUS_MASTER) != 0u) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    dev->ep_class_rev = mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_CLASS_REV);
    uint32_t hdr = mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_HEADER_TYPE);
    dev->ep_header_type = (uint8_t)((hdr >> 16) & 0x7fu);
    if (dev->ep_header_type != 0u) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    uint32_t subsys = mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_SUBSYS_ID);
    dev->ep_subsys_vendor = (uint16_t)(subsys & 0xffffu);
    dev->ep_subsys_device = (uint16_t)(subsys >> 16);
    dev->ep_cap_ptr = (uint8_t)(mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_CAP_PTR) & 0xfcu);

    /* Read and strictly validate BAR0 against SM8250 PCIe0 outbound MMIO range. */
    uint32_t bar_lo = mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_BAR0);
    uint32_t bar_hi = mmio_rd(&dev->cfg.cfg0, TB371FC_PCI_CFG_BAR1);
    st = tb371fc_pcie0_validate_bar(bar_lo, bar_hi, expected_bar0_size, &dev->bar0);
    if (st != TB371FC_PCIE_OK) {
        return st;
    }

    /* Map iATU outbound region 1 (MEM) to the validated BAR0 range. */
    st = program_iatu_outbound(
        &dev->cfg.iatu,
        1u,
        TB371FC_IATU_TYPE_MEM,
        dev->bar0.base,
        dev->bar0.size,
        dev->bar0.base,
        dev->cfg.poll_budget);
    if (st != TB371FC_PCIE_OK) {
        return st;
    }

    dev->ep_present = 1u;
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_probe_qca6390_mhi_readonly(
    tb371fc_pcie0_wifi_t *dev) {
    if (dev == NULL || !dev->ep_present || !dev->bar0.valid ||
        dev->cfg.ep_mmio.read32 == NULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }

    /* Strictly read-only MHI header snapshot (NEVER write MHICTRL, BHI_IMG*, or doorbells!). */
    const tb371fc_pcie_mmio_ops_t *m = &dev->cfg.ep_mmio;
    tb371fc_qca6390_mhi_info_t *info = &dev->mhi;
    memset(info, 0, sizeof(*info));

    info->mhistatus = mmio_rd(m, TB371FC_MHI_STATUS);
    if (info->mhistatus == 0xffffffffu) {
        return TB371FC_PCIE_ERR_IO; /* Link drop / non-responsive endpoint */
    }

    info->reglen = mmio_rd(m, TB371FC_MHI_REGLEN);
    info->version = mmio_rd(m, TB371FC_MHI_VER);
    info->ver_major = (uint8_t)((info->version >> 24) & 0xffu);
    info->ver_minor = (uint8_t)((info->version >> 16) & 0xffu);
    if (info->reglen == 0xffffffffu || info->version == 0xffffffffu ||
        info->reglen < 0x100u || (uint64_t)info->reglen > dev->bar0.size) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    info->cfg = mmio_rd(m, TB371FC_MHI_CFG);
    info->num_channels = (uint8_t)(info->cfg & 0xffu);
    info->num_hw_channels = (uint8_t)((info->cfg >> 8) & 0xffu);
    info->num_event_rings = (uint8_t)((info->cfg >> 16) & 0xffu);
    info->num_hw_event_rings = (uint8_t)((info->cfg >> 24) & 0xffu);

    info->chdboff = mmio_rd(m, TB371FC_MHI_CHDBOFF);
    info->erdboff = mmio_rd(m, TB371FC_MHI_ERDBOFF);
    info->bhioff = mmio_rd(m, TB371FC_MHI_BHIOFF);
    info->bhieoff = mmio_rd(m, TB371FC_MHI_BHIEOFF);
    info->mhictrl = mmio_rd(m, TB371FC_MHI_CTRL);

    info->ready = (info->mhistatus & TB371FC_MHI_STATUS_READY_BIT) ? 1u : 0u;
    info->mhi_state = (uint8_t)((info->mhistatus >> TB371FC_MHI_STATUS_STATE_SHIFT) &
                                TB371FC_MHI_STATUS_STATE_MASK);
    if ((info->mhistatus & TB371FC_MHI_STATUS_SYSERR_BIT) != 0u ||
        info->mhi_state == TB371FC_MHI_STATE_SYS_ERR) {
        info->sys_err_detected = 1u;
    }

    /* Validate BHIOFF strictly inside BAR0 before performing any BHI reads. */
    if (info->bhioff < 0x100u || (info->bhioff & 3u) != 0u ||
        (uint64_t)info->bhioff > dev->bar0.size ||
        (dev->bar0.size - (uint64_t)info->bhioff) < TB371FC_BHI_MIN_WINDOW_BYTES) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    uint32_t bhi = info->bhioff;
    info->bhi_ver_minor = mmio_rd(m, bhi + TB371FC_BHI_VERSION_MINOR);
    info->bhi_ver_major = mmio_rd(m, bhi + TB371FC_BHI_VERSION_MAJOR);
    info->bhi_status = mmio_rd(m, bhi + TB371FC_BHI_STATUS);
    info->bhi_errcode = mmio_rd(m, bhi + TB371FC_BHI_ERRCODE);
    /* Hardware privacy invariant: NEVER read or log BHI_SERIALNU (+0x40). */
    info->bhi_serial = 0u;
    info->bhi_execenv = mmio_rd(m, bhi + TB371FC_BHI_EXECENV);
    if (info->bhi_execenv == 0xffffffffu) {
        return TB371FC_PCIE_ERR_IO;
    }
    if ((dev->bar0.size - (uint64_t)bhi) >= (uint64_t)TB371FC_BHI_SOC_HW_VER + 4ULL) {
        info->bhi_soc_hw_ver = mmio_rd(m, bhi + TB371FC_BHI_SOC_HW_VER);
    }
    if (info->bhi_execenv == TB371FC_BHI_EE_RDDM) {
        info->rddm_detected = 1u;
    }
    info->bhi_valid = 1u;
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_wifi_probe_all(
    tb371fc_pcie0_wifi_t *dev,
    const tb371fc_pcie0_config_t *cfg,
    uint64_t expected_bar0_size) {
    tb371fc_pcie_status_t st = tb371fc_pcie0_rc_train_link(dev, cfg);
    if (st != TB371FC_PCIE_OK) return st;
    st = tb371fc_pcie0_enumerate_qca6390(dev, expected_bar0_size);
    if (st != TB371FC_PCIE_OK) return st;
    return tb371fc_pcie0_probe_qca6390_mhi_readonly(dev);
}

tb371fc_pcie_status_t tb371fc_pcie0_validate_mhi_ring(
    uint64_t rbase,
    uint64_t rlen,
    uint64_t rp,
    uint64_t wp) {
    if (rbase == 0ULL || rlen < TB371FC_MHI_MIN_RING_BYTES || rlen > TB371FC_MHI_MAX_RING_BYTES) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    if ((rlen & (rlen - 1ULL)) != 0ULL || (rlen % TB371FC_MHI_TRE_BYTES) != 0ULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    if ((rbase & (TB371FC_MHI_PAGE_ALIGN - 1ULL)) != 0ULL || (rbase & (rlen - 1ULL)) != 0ULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    if (rbase > UINT64_MAX - rlen) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    const uint64_t rend = rbase + rlen;
    if (rp < rbase || rp >= rend || wp < rbase || wp >= rend) {
        return TB371FC_PCIE_ERR_PROTO;
    }
    if (((rp - rbase) % TB371FC_MHI_TRE_BYTES) != 0ULL ||
        ((wp - rbase) % TB371FC_MHI_TRE_BYTES) != 0ULL) {
        return TB371FC_PCIE_ERR_PROTO;
    }
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_validate_mhi_contexts(
    const tb371fc_qca6390_mhi_info_t *mhi,
    uint64_t bar0_size,
    const tb371fc_mhi_cmd_ctx_t *cmd_ctx,
    const tb371fc_mhi_event_ctx_t *er_ctxs,
    size_t er_count,
    const tb371fc_mhi_chan_ctx_t *ch_ctxs,
    const uint8_t *ch_ids,
    size_t ch_count) {
    if (mhi == NULL || cmd_ctx == NULL || er_ctxs == NULL || er_count == 0u ||
        (ch_count > 0u && (ch_ctxs == NULL || ch_ids == NULL))) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    if (bar0_size < TB371FC_QCA6390_MIN_BAR_SIZE ||
        mhi->num_event_rings == 0u || er_count > (size_t)mhi->num_event_rings ||
        ch_count > (size_t)mhi->num_channels) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    /* Validate CHDBOFF and ERDBOFF doorbell arrays fit strictly within BAR0 (8B per doorbell). */
    const uint64_t chdb_span = (uint64_t)mhi->num_channels * 8ULL;
    const uint64_t erdb_span = (uint64_t)mhi->num_event_rings * 8ULL;
    if (mhi->chdboff < 0x100u || (mhi->chdboff & 7u) != 0u ||
        (uint64_t)mhi->chdboff > bar0_size || chdb_span > bar0_size - (uint64_t)mhi->chdboff) {
        return TB371FC_PCIE_ERR_PROTO;
    }
    if (mhi->erdboff < 0x100u || (mhi->erdboff & 7u) != 0u ||
        (uint64_t)mhi->erdboff > bar0_size || erdb_span > bar0_size - (uint64_t)mhi->erdboff) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    tb371fc_pcie_status_t st = tb371fc_pcie0_validate_mhi_ring(
        tb371fc_mhi_u64(cmd_ctx->rbase_lo, cmd_ctx->rbase_hi),
        tb371fc_mhi_u64(cmd_ctx->rlen_lo, cmd_ctx->rlen_hi),
        tb371fc_mhi_u64(cmd_ctx->rp_lo, cmd_ctx->rp_hi),
        tb371fc_mhi_u64(cmd_ctx->wp_lo, cmd_ctx->wp_hi));
    if (st != TB371FC_PCIE_OK) {
        return st;
    }

    for (size_t i = 0u; i < er_count; ++i) {
        if (er_ctxs[i].ertype != TB371FC_MHI_ERTYPE_VALID) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        st = tb371fc_pcie0_validate_mhi_ring(
            tb371fc_mhi_u64(er_ctxs[i].rbase_lo, er_ctxs[i].rbase_hi),
            tb371fc_mhi_u64(er_ctxs[i].rlen_lo, er_ctxs[i].rlen_hi),
            tb371fc_mhi_u64(er_ctxs[i].rp_lo, er_ctxs[i].rp_hi),
            tb371fc_mhi_u64(er_ctxs[i].wp_lo, er_ctxs[i].wp_hi));
        if (st != TB371FC_PCIE_OK) {
            return st;
        }
    }

    for (size_t i = 0u; i < ch_count; ++i) {
        if (ch_ids[i] >= mhi->num_channels) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        for (size_t prev = 0u; prev < i; ++prev) {
            if (ch_ids[prev] == ch_ids[i]) {
                return TB371FC_PCIE_ERR_PROTO; /* Duplicate channel ID */
            }
        }
        if (ch_ctxs[i].chtype != TB371FC_MHI_CHTYPE_OUTBOUND &&
            ch_ctxs[i].chtype != TB371FC_MHI_CHTYPE_INBOUND) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        if (ch_ctxs[i].erindex >= er_count) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        st = tb371fc_pcie0_validate_mhi_ring(
            tb371fc_mhi_u64(ch_ctxs[i].rbase_lo, ch_ctxs[i].rbase_hi),
            tb371fc_mhi_u64(ch_ctxs[i].rlen_lo, ch_ctxs[i].rlen_hi),
            tb371fc_mhi_u64(ch_ctxs[i].rp_lo, ch_ctxs[i].rp_hi),
            tb371fc_mhi_u64(ch_ctxs[i].wp_lo, ch_ctxs[i].wp_hi));
        if (st != TB371FC_PCIE_OK) {
            return st;
        }
    }

    /* Cross-ring DMA overlap check across cmd_ctx, er_ctxs[], and ch_ctxs[] (zero allocation). */
    const uint64_t cmd_b = tb371fc_mhi_u64(cmd_ctx->rbase_lo, cmd_ctx->rbase_hi);
    const uint64_t cmd_e = cmd_b + tb371fc_mhi_u64(cmd_ctx->rlen_lo, cmd_ctx->rlen_hi);
    for (size_t i = 0u; i < er_count; ++i) {
        const uint64_t eb = tb371fc_mhi_u64(er_ctxs[i].rbase_lo, er_ctxs[i].rbase_hi);
        const uint64_t ee = eb + tb371fc_mhi_u64(er_ctxs[i].rlen_lo, er_ctxs[i].rlen_hi);
        if (cmd_b < ee && eb < cmd_e) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        for (size_t prev = 0u; prev < i; ++prev) {
            const uint64_t pb = tb371fc_mhi_u64(er_ctxs[prev].rbase_lo, er_ctxs[prev].rbase_hi);
            const uint64_t pe = pb + tb371fc_mhi_u64(er_ctxs[prev].rlen_lo, er_ctxs[prev].rlen_hi);
            if (eb < pe && pb < ee) {
                return TB371FC_PCIE_ERR_PROTO;
            }
        }
    }
    for (size_t i = 0u; i < ch_count; ++i) {
        const uint64_t cb = tb371fc_mhi_u64(ch_ctxs[i].rbase_lo, ch_ctxs[i].rbase_hi);
        const uint64_t ce = cb + tb371fc_mhi_u64(ch_ctxs[i].rlen_lo, ch_ctxs[i].rlen_hi);
        if (cmd_b < ce && cb < cmd_e) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        for (size_t j = 0u; j < er_count; ++j) {
            const uint64_t eb = tb371fc_mhi_u64(er_ctxs[j].rbase_lo, er_ctxs[j].rbase_hi);
            const uint64_t ee = eb + tb371fc_mhi_u64(er_ctxs[j].rlen_lo, er_ctxs[j].rlen_hi);
            if (cb < ee && eb < ce) {
                return TB371FC_PCIE_ERR_PROTO;
            }
        }
        for (size_t prev = 0u; prev < i; ++prev) {
            const uint64_t pb = tb371fc_mhi_u64(ch_ctxs[prev].rbase_lo, ch_ctxs[prev].rbase_hi);
            const uint64_t pe = pb + tb371fc_mhi_u64(ch_ctxs[prev].rlen_lo, ch_ctxs[prev].rlen_hi);
            if (cb < pe && pb < ce) {
                return TB371FC_PCIE_ERR_PROTO;
            }
        }
    }
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_validate_bhi_vec_table(
    const tb371fc_bhi_vec_entry_t *entries,
    size_t count,
    uint64_t max_total_bytes,
    uint64_t *out_total_bytes) {
    if (entries == NULL || count == 0u || count > TB371FC_BHI_MAX_VEC_ENTRIES ||
        max_total_bytes == 0ULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    uint64_t total = 0ULL;
    for (size_t i = 0u; i < count; ++i) {
        const uint64_t addr = entries[i].dma_addr;
        const uint64_t sz = entries[i].size;
        if (addr == 0ULL || (addr & (TB371FC_MHI_PAGE_ALIGN - 1ULL)) != 0ULL || sz == 0ULL) {
            return TB371FC_PCIE_ERR_INVAL;
        }
        if (addr > UINT64_MAX - sz) {
            return TB371FC_PCIE_ERR_INVAL;
        }
        if (sz > max_total_bytes || total > max_total_bytes - sz) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        /* Reject overlapping DMA segments. */
        const uint64_t end_i = addr + sz;
        for (size_t prev = 0u; prev < i; ++prev) {
            const uint64_t a_p = entries[prev].dma_addr;
            const uint64_t e_p = a_p + entries[prev].size;
            if (addr < e_p && a_p < end_i) {
                return TB371FC_PCIE_ERR_PROTO;
            }
        }
        total += sz;
    }
    if (out_total_bytes != NULL) {
        *out_total_bytes = total;
    }
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_read_bhi_status_readonly(
    const tb371fc_pcie0_wifi_t *dev,
    tb371fc_bhi_status_snapshot_t *out) {
    if (dev == NULL || out == NULL || !dev->ep_present || !dev->bar0.valid ||
        !dev->mhi.bhi_valid || dev->cfg.ep_mmio.read32 == NULL) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    const tb371fc_pcie_mmio_ops_t *m = &dev->cfg.ep_mmio;
    const uint32_t bhi = dev->mhi.bhioff;
    if (bhi < 0x100u || (bhi & 3u) != 0u || (uint64_t)bhi > dev->bar0.size ||
        (dev->bar0.size - (uint64_t)bhi) < TB371FC_BHI_MIN_WINDOW_BYTES) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    /* Strictly read-only BHI snapshot: NEVER reads BHI_SERIALNU (+0x40), ZERO writes. */
    out->bhi_status_raw = mmio_rd(m, bhi + TB371FC_BHI_STATUS);
    out->bhi_errcode = mmio_rd(m, bhi + TB371FC_BHI_ERRCODE);
    out->bhi_execenv = mmio_rd(m, bhi + TB371FC_BHI_EXECENV);
    if (out->bhi_status_raw == 0xffffffffu || out->bhi_execenv == 0xffffffffu) {
        return TB371FC_PCIE_ERR_IO;
    }
    out->bhi_status_code = (uint8_t)((out->bhi_status_raw & TB371FC_BHI_STATUS_MASK) >> TB371FC_BHI_STATUS_SHIFT);
    out->valid = 1u;

    const uint32_t bhie = dev->mhi.bhieoff;
    if (bhie >= 0x100u && (bhie & 3u) == 0u && (uint64_t)bhie <= dev->bar0.size &&
        (dev->bar0.size - (uint64_t)bhie) >= TB371FC_BHIE_MIN_WINDOW_BYTES) {
        uint32_t lo = mmio_rd(m, bhie + TB371FC_BHIE_TXVECADDR_LOW);
        uint32_t hi = mmio_rd(m, bhie + TB371FC_BHIE_TXVECADDR_HIGH);
        uint32_t sz = mmio_rd(m, bhie + TB371FC_BHIE_TXVECSIZE);
        uint32_t st = mmio_rd(m, bhie + TB371FC_BHIE_TXVECSTATUS);
        if (lo != 0xffffffffu && hi != 0xffffffffu && sz != 0xffffffffu && st != 0xffffffffu) {
            out->bhie_txvec_addr = (uint64_t)lo | ((uint64_t)hi << 32);
            out->bhie_txvec_size = sz;
            out->bhie_txvec_status = st;
            out->bhie_valid = 1u;
        }
    }
    return TB371FC_PCIE_OK;
}

tb371fc_pcie_status_t tb371fc_pcie0_mhi_transition_allowed(
    tb371fc_mhi_state_t from,
    tb371fc_mhi_state_t to,
    uint32_t mhistatus,
    uint32_t bhi_execenv) {
    /* Fail closed immediately on SYS_ERR or RDDM crash dump execution environment. */
    if ((mhistatus & TB371FC_MHI_STATUS_SYSERR_BIT) != 0u ||
        from == TB371FC_MHI_STATE_SYS_ERR || to == TB371FC_MHI_STATE_SYS_ERR ||
        bhi_execenv == TB371FC_BHI_EE_RDDM) {
        return TB371FC_PCIE_ERR_PROTO;
    }
    const int ready = (mhistatus & TB371FC_MHI_STATUS_READY_BIT) != 0u;
    if (from == TB371FC_MHI_STATE_RESET && to == TB371FC_MHI_STATE_READY) {
        if (!ready) return TB371FC_PCIE_ERR_PROTO;
        if (bhi_execenv != TB371FC_BHI_EE_PBL &&
            bhi_execenv != TB371FC_BHI_EE_SBL &&
            bhi_execenv != TB371FC_BHI_EE_AMSS) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        return TB371FC_PCIE_OK;
    }
    if (from == TB371FC_MHI_STATE_READY && to == TB371FC_MHI_STATE_M0) {
        if (!ready) return TB371FC_PCIE_ERR_PROTO;
        if (bhi_execenv != TB371FC_BHI_EE_SBL && bhi_execenv != TB371FC_BHI_EE_AMSS) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        return TB371FC_PCIE_OK;
    }
    if (from == TB371FC_MHI_STATE_M0 && to == TB371FC_MHI_STATE_M0) {
        if (!ready) return TB371FC_PCIE_ERR_PROTO;
        if (bhi_execenv != TB371FC_BHI_EE_SBL &&
            bhi_execenv != TB371FC_BHI_EE_AMSS &&
            bhi_execenv != TB371FC_BHI_EE_WFW) {
            return TB371FC_PCIE_ERR_PROTO;
        }
        return TB371FC_PCIE_OK;
    }
    return TB371FC_PCIE_ERR_PROTO;
}

tb371fc_pcie_status_t tb371fc_pcie0_mhi_check_readiness_readonly(
    const tb371fc_pcie0_wifi_t *dev,
    tb371fc_mhi_readiness_t *out) {
    if (dev == NULL || out == NULL || !dev->ep_present) {
        return TB371FC_PCIE_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    out->bme_clear = ((dev->ep_command & TB371FC_PCI_CMD_BUS_MASTER) == 0u) ? 1u : 0u;
    out->bar0_valid = dev->bar0.valid ? 1u : 0u;
    out->mhi_ver_valid = (dev->mhi.ver_major >= 1u && dev->mhi.ver_major != 0xffu) ? 1u : 0u;
    out->bhi_valid = dev->mhi.bhi_valid ? 1u : 0u;
    out->sys_err_clear = (!dev->mhi.sys_err_detected &&
                          (dev->mhi.mhistatus & TB371FC_MHI_STATUS_SYSERR_BIT) == 0u &&
                          dev->mhi.mhi_state != TB371FC_MHI_STATE_SYS_ERR) ? 1u : 0u;
    out->rddm_clear = (!dev->mhi.rddm_detected &&
                       dev->mhi.bhi_execenv != TB371FC_BHI_EE_RDDM) ? 1u : 0u;
    out->current_state = (tb371fc_mhi_state_t)dev->mhi.mhi_state;
    out->next_allowed_state = out->current_state;

    if (!out->bme_clear || !out->bar0_valid || !out->mhi_ver_valid ||
        !out->bhi_valid || !out->sys_err_clear || !out->rddm_clear) {
        return TB371FC_PCIE_ERR_PROTO;
    }

    if (out->current_state == TB371FC_MHI_STATE_RESET &&
        tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_RESET, TB371FC_MHI_STATE_READY,
                                             dev->mhi.mhistatus, dev->mhi.bhi_execenv) == TB371FC_PCIE_OK) {
        out->next_allowed_state = TB371FC_MHI_STATE_READY;
        out->ready_for_authorized_bringup = 1u;
    } else if (out->current_state == TB371FC_MHI_STATE_READY &&
               tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_READY, TB371FC_MHI_STATE_M0,
                                                    dev->mhi.mhistatus, dev->mhi.bhi_execenv) == TB371FC_PCIE_OK) {
        out->next_allowed_state = TB371FC_MHI_STATE_M0;
        out->ready_for_authorized_bringup = 1u;
    } else if (out->current_state == TB371FC_MHI_STATE_M0 &&
               tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_M0,
                                                    dev->mhi.mhistatus, dev->mhi.bhi_execenv) == TB371FC_PCIE_OK) {
        out->next_allowed_state = TB371FC_MHI_STATE_M0;
        out->ready_for_authorized_bringup = 1u;
    }
    return TB371FC_PCIE_OK;
}

#endif /* XNU_ROUTE_A_TB371FC_PCIE0_WIFI */
