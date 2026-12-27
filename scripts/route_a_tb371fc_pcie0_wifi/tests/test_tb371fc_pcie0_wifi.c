/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host simulation tests for SM8250 PCIe0 RC + QCA6390 Wi-Fi (17cb:1101)
 * read-only enumeration, BAR bounds validation, and MHI/BHI state probe.
 */
#include "../source/tb371fc_pcie0_wifi.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct sim_pcie0_hw {
    /* GCC */
    uint32_t gcc_gdscr;
    uint32_t gcc_vote1;
    uint32_t gcc_direct_cbcr[5];
    /* TLMM */
    uint32_t wlan_en_io;
    uint32_t wlan_en_writes;
    uint32_t perst_io;
    uint32_t clkreq_cfg;
    uint32_t wake_io;
    /* QMP PHY & PARF & DBI & iATU */
    uint32_t phy_power_down;
    uint32_t phy_start;
    uint32_t phy_reset;
    uint32_t phy_tbl_writes;
    int pipe_voted_before_start;
    uint32_t parf_dev_type;
    uint32_t parf_ltssm;
    uint32_t dbi_bus_nums;
    uint32_t iatu_regs[2][8];
    /* Fault injection */
    int stick_phy_not_ready;
    int force_link_down;
    /* Endpoint config space */
    uint32_t ep_vid_did;
    uint32_t ep_cmd_sts;
    uint32_t ep_class_rev;
    uint32_t ep_hdr_type;
    uint32_t ep_bar0_lo;
    uint32_t ep_bar0_hi;
    uint32_t ep_subsys;
    uint32_t ep_cap_ptr;
    /* Endpoint MHI / BHI registers */
    uint32_t mhi_reglen;
    uint32_t mhi_ver;
    uint32_t mhi_cfg;
    uint32_t mhi_chdboff;
    uint32_t mhi_erdboff;
    uint32_t mhi_bhioff;
    uint32_t mhi_bhieoff;
    uint32_t mhi_ctrl;
    uint32_t mhi_status;
    uint32_t bhi_ver_minor;
    uint32_t bhi_ver_major;
    uint32_t bhi_status;
    uint32_t bhi_errcode;
    uint32_t bhi_serial;
    uint32_t bhi_execenv;
    uint32_t bhi_soc_hw_ver;
    /* Hard safety audit counter: must remain 0 across every test! */
    uint32_t bhie_txvec_lo;
    uint32_t bhie_txvec_hi;
    uint32_t bhie_txvec_size;
    uint32_t bhie_txvec_status;
    uint32_t forbidden_bhi_serial_reads;
    uint32_t forbidden_ep_mmio_writes;
    uint32_t forbidden_cfg_writes;
    uint32_t delay_calls;
} sim_pcie0_hw_t;

static int sim_phy_ready(const sim_pcie0_hw_t *hw) {
    return !hw->stick_phy_not_ready && hw->phy_power_down == TB371FC_QMP_PHY_PWRDN_SW_REFCLK &&
           hw->phy_reset == 0u && hw->phy_start == TB371FC_QMP_PHY_START_SERDES_PCS &&
           hw->phy_tbl_writes >= 95u && hw->pipe_voted_before_start;
}

static int sim_link_is_l0(const sim_pcie0_hw_t *hw) {
    return !hw->force_link_down && sim_phy_ready(hw) &&
           hw->parf_dev_type == TB371FC_PARF_DEVICE_TYPE_RC &&
           (hw->parf_ltssm & TB371FC_PARF_LTSSM_ENABLE) != 0u &&
           ((hw->perst_io >> 1) & 1u) == 1u &&
           (hw->gcc_vote1 & TB371FC_PCIE0_GCC_VOTE1_ALL_MASK) == TB371FC_PCIE0_GCC_VOTE1_ALL_MASK;
}

static uint32_t sim_gcc_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    switch (off) {
    case TB371FC_GCC_PCIE_0_GDSCR: return hw->gcc_gdscr;
    case TB371FC_PCIE0_GCC_APCS_VOTE_1_OFF: return hw->gcc_vote1;
    case TB371FC_GCC_PCIE_0_SLV_Q2A_CBCR: return (hw->gcc_vote1 & (1u << 5)) ? 0u : (1u << 31);
    case TB371FC_GCC_PCIE_0_SLV_AXI_CBCR: return (hw->gcc_vote1 & (1u << 0)) ? 0u : (1u << 31);
    case TB371FC_GCC_PCIE_0_MSTR_AXI_CBCR: return (hw->gcc_vote1 & (1u << 1)) ? 0u : (1u << 31);
    case TB371FC_GCC_PCIE_0_CFG_AHB_CBCR: return (hw->gcc_vote1 & (1u << 2)) ? 0u : (1u << 31);
    case TB371FC_GCC_PCIE_0_AUX_CBCR: return (hw->gcc_vote1 & (1u << 3)) ? 0u : (1u << 31);
    case TB371FC_GCC_PCIE_0_PIPE_CBCR: return (hw->gcc_vote1 & (1u << 4)) ? 0u : (1u << 31);
    case TB371FC_GCC_PCIE_PHY_AUX_CBCR: return hw->gcc_direct_cbcr[0];
    case TB371FC_GCC_PCIE0_PHY_REFGEN_CBCR: return hw->gcc_direct_cbcr[1];
    case TB371FC_GCC_PCIE_WIFI_CLKREF_EN: return hw->gcc_direct_cbcr[2];
    case TB371FC_GCC_AGGRE_NOC_PCIE_TBU_CBCR: return hw->gcc_direct_cbcr[3];
    case TB371FC_GCC_DDRSS_PCIE_SF_TBU_CBCR: return hw->gcc_direct_cbcr[4];
    default: return 0u;
    }
}

static void sim_gcc_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    switch (off) {
    case TB371FC_GCC_PCIE_0_GDSCR:
        hw->gcc_gdscr = (val & TB371FC_PCIE0_GCC_GDSCR_SW_COLLAPSE)
            ? val : (val | TB371FC_PCIE0_GCC_GDSCR_PWR_ON);
        break;
    case TB371FC_PCIE0_GCC_APCS_VOTE_1_OFF: hw->gcc_vote1 = val; break;
    case TB371FC_GCC_PCIE_PHY_AUX_CBCR: hw->gcc_direct_cbcr[0] = (val & 1u) ? 1u : (1u << 31); break;
    case TB371FC_GCC_PCIE0_PHY_REFGEN_CBCR: hw->gcc_direct_cbcr[1] = (val & 1u) ? 1u : (1u << 31); break;
    case TB371FC_GCC_PCIE_WIFI_CLKREF_EN: hw->gcc_direct_cbcr[2] = (val & 1u) ? 1u : (1u << 31); break;
    case TB371FC_GCC_AGGRE_NOC_PCIE_TBU_CBCR: hw->gcc_direct_cbcr[3] = (val & 1u) ? 1u : (1u << 31); break;
    case TB371FC_GCC_DDRSS_PCIE_SF_TBU_CBCR: hw->gcc_direct_cbcr[4] = (val & 1u) ? 1u : (1u << 31); break;
    default: break;
    }
}

static uint32_t sim_tlmm_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    if (off == tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_WLAN_EN) + 4u) return hw->wlan_en_io;
    if (off == tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_WAKE_N) + 4u) return hw->wake_io;
    return 0u;
}

static void sim_tlmm_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    uint32_t wlan_off = tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_WLAN_EN);
    if (off == wlan_off || off == wlan_off + 4u) {
        if (off == wlan_off + 4u) hw->wlan_en_io = val;
        ++hw->wlan_en_writes;
        return;
    }
    if (off == tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_PERST_N) + 4u) {
        hw->perst_io = val;
        return;
    }
    if (off == tb371fc_pcie0_tlmm_offset(TB371FC_PCIE0_GPIO_CLKREQ_N)) {
        hw->clkreq_cfg = val;
    }
}

static uint32_t sim_parf_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    if (off == TB371FC_PARF_LTSSM) {
        uint32_t state = sim_link_is_l0(hw) ? TB371FC_PARF_LTSSM_L0 : 0x00u;
        return (hw->parf_ltssm & ~TB371FC_PARF_LTSSM_STATE_MASK) | state;
    }
    if (off == TB371FC_PARF_DEVICE_TYPE) return hw->parf_dev_type;
    return 0u;
}

static void sim_parf_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    if (off == TB371FC_PARF_DEVICE_TYPE) hw->parf_dev_type = val;
    if (off == TB371FC_PARF_LTSSM) hw->parf_ltssm = val;
}

static uint32_t sim_phy_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    if (off == TB371FC_QMP_PHY_PCS_STATUS) {
        return sim_phy_ready(hw) ? 0u : TB371FC_QMP_PHY_STATUS_NOT_READY;
    }
    return 0u;
}

static void sim_phy_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    if (off == TB371FC_QMP_PHY_POWER_DOWN_CTRL) { hw->phy_power_down = val; return; }
    if (off == TB371FC_QMP_PHY_SW_RESET) { hw->phy_reset = val; return; }
    if (off == TB371FC_QMP_PHY_START_CTRL) {
        hw->phy_start = val;
        if ((hw->gcc_vote1 & TB371FC_PCIE0_GCC_VOTE1_PIPE) != 0u) hw->pipe_voted_before_start = 1;
        return;
    }
    ++hw->phy_tbl_writes;
}

static uint32_t sim_dbi_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    switch (off) {
    case TB371FC_DBI_VENDOR_DEVICE:
        return (uint32_t)TB371FC_PCIE0_RC_VENDOR_ID | ((uint32_t)TB371FC_PCIE0_RC_DEVICE_ID << 16);
    case TB371FC_DBI_BUS_NUMBERS: return hw->dbi_bus_nums;
    case TB371FC_DBI_PHY_DEBUG_R1:
        return sim_link_is_l0(hw) ? TB371FC_DBI_PHY_DBG_XMLH_LINK_UP : 0u;
    case TB371FC_DBI_LINK_CTL_STS:
        /* Gen2 (speed=2), x1 lane (width=1), DLL active when L0. */
        return sim_link_is_l0(hw)
            ? (TB371FC_DBI_LINK_DLL_ACTIVE | (1u << 20) | (2u << 16))
            : 0u;
    default: return 0u;
    }
}

static void sim_dbi_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    if (off == TB371FC_DBI_BUS_NUMBERS) hw->dbi_bus_nums = val;
}

static uint32_t sim_iatu_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    uint32_t r = off / 0x200u;
    uint32_t w = (off % 0x200u) / 4u;
    assert(r < 2u && w < 8u);
    return hw->iatu_regs[r][w];
}

static void sim_iatu_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    uint32_t r = off / 0x200u;
    uint32_t w = (off % 0x200u) / 4u;
    assert(r < 2u && w < 8u);
    hw->iatu_regs[r][w] = val;
}

static uint32_t sim_cfg0_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    if (!sim_link_is_l0(hw)) return 0xffffffffu;
    assert((hw->iatu_regs[0][1] & TB371FC_IATU_CTRL2_ENABLE) != 0u);
    assert(hw->iatu_regs[0][0] == TB371FC_IATU_TYPE_CFG0);
    switch (off) {
    case TB371FC_PCI_CFG_VENDOR_DEVICE: return hw->ep_vid_did;
    case TB371FC_PCI_CFG_COMMAND_STATUS: return hw->ep_cmd_sts;
    case TB371FC_PCI_CFG_CLASS_REV: return hw->ep_class_rev;
    case TB371FC_PCI_CFG_HEADER_TYPE: return hw->ep_hdr_type;
    case TB371FC_PCI_CFG_BAR0: return hw->ep_bar0_lo;
    case TB371FC_PCI_CFG_BAR1: return hw->ep_bar0_hi;
    case TB371FC_PCI_CFG_SUBSYS_ID: return hw->ep_subsys;
    case TB371FC_PCI_CFG_CAP_PTR: return hw->ep_cap_ptr;
    default: return 0u;
    }
}

static void sim_cfg0_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    (void)off; (void)val;
    ++hw->forbidden_cfg_writes;
}

static uint32_t sim_ep_mmio_rd(void *ctx, uint32_t off) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    assert((hw->iatu_regs[1][1] & TB371FC_IATU_CTRL2_ENABLE) != 0u);
    assert(hw->iatu_regs[1][0] == TB371FC_IATU_TYPE_MEM);
    switch (off) {
    case TB371FC_MHI_REGLEN: return hw->mhi_reglen;
    case TB371FC_MHI_VER: return hw->mhi_ver;
    case TB371FC_MHI_CFG: return hw->mhi_cfg;
    case TB371FC_MHI_CHDBOFF: return hw->mhi_chdboff;
    case TB371FC_MHI_ERDBOFF: return hw->mhi_erdboff;
    case TB371FC_MHI_BHIOFF: return hw->mhi_bhioff;
    case TB371FC_MHI_BHIEOFF: return hw->mhi_bhieoff;
    case TB371FC_MHI_CTRL: return hw->mhi_ctrl;
    case TB371FC_MHI_STATUS: return hw->mhi_status;
    default: break;
    }
    if (off >= hw->mhi_bhioff && off < TB371FC_QCA6390_DEFAULT_BAR_SIZE) {
        uint32_t boff = off - hw->mhi_bhioff;
        switch (boff) {
        case TB371FC_BHI_VERSION_MINOR: return hw->bhi_ver_minor;
        case TB371FC_BHI_VERSION_MAJOR: return hw->bhi_ver_major;
        case TB371FC_BHI_STATUS: return hw->bhi_status;
        case TB371FC_BHI_ERRCODE: return hw->bhi_errcode;
        case TB371FC_BHI_SERIALNU:
            ++hw->forbidden_bhi_serial_reads;
            return hw->bhi_serial;
        case TB371FC_BHI_EXECENV: return hw->bhi_execenv;
        case TB371FC_BHI_SOC_HW_VER: return hw->bhi_soc_hw_ver;
        default: break;
        }
    }
    if (off >= hw->mhi_bhieoff && off < TB371FC_QCA6390_DEFAULT_BAR_SIZE) {
        uint32_t eoff = off - hw->mhi_bhieoff;
        switch (eoff) {
        case TB371FC_BHIE_TXVECADDR_LOW: return hw->bhie_txvec_lo;
        case TB371FC_BHIE_TXVECADDR_HIGH: return hw->bhie_txvec_hi;
        case TB371FC_BHIE_TXVECSIZE: return hw->bhie_txvec_size;
        case TB371FC_BHIE_TXVECSTATUS: return hw->bhie_txvec_status;
        default: break;
        }
    }
    return 0u;
}

static void sim_ep_mmio_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    (void)off; (void)val;
    ++hw->forbidden_ep_mmio_writes;
}

static void sim_delay(void *ctx, unsigned int us) {
    sim_pcie0_hw_t *hw = (sim_pcie0_hw_t *)ctx;
    (void)us;
    ++hw->delay_calls;
}

static void init_sim(sim_pcie0_hw_t *hw) {
    memset(hw, 0, sizeof(*hw));
    hw->gcc_gdscr = TB371FC_PCIE0_GCC_GDSCR_SW_COLLAPSE;
    hw->gcc_vote1 = (1u << 26) | (1u << 16); /* Preserve console UART + BT UART6 bits! */
    for (int i = 0; i < 5; ++i) hw->gcc_direct_cbcr[i] = TB371FC_PCIE0_GCC_CBCR_CLK_OFF;
    hw->phy_reset = 1u;
    hw->wlan_en_io = (1u << 1);
    hw->wake_io = 1u;
    hw->ep_vid_did = (uint32_t)TB371FC_QCA6390_VENDOR_ID | ((uint32_t)TB371FC_QCA6390_DEVICE_ID << 16);
    hw->ep_class_rev = 0x02800001u; /* Network controller, rev 1 */
    hw->ep_hdr_type = 0x00000000u;  /* Type 0 endpoint */
    hw->ep_bar0_lo = 0x60400004u;   /* 64-bit MMIO @ 0x60400000 (1 MiB aligned inside 0x60300000..0x64000000) */
    hw->ep_bar0_hi = 0x00000000u;
    hw->ep_subsys = 0x110117cbu;
    hw->ep_cap_ptr = 0x40u;
    /* MHI v1.0 READY + BHI AMSS + QCA6390 HW version */
    hw->mhi_reglen = 0x1000u;
    hw->mhi_ver = 0x01000000u;
    hw->mhi_cfg = (0x04u << 24) | (0x08u << 16) | (0x02u << 8) | 0x20u;
    hw->mhi_chdboff = 0x0400u;
    hw->mhi_erdboff = 0x0800u;
    hw->mhi_bhioff = 0x0200u;
    hw->mhi_bhieoff = 0x0324u;
    hw->mhi_ctrl = 0x00000000u;
    hw->mhi_status = TB371FC_MHI_STATUS_READY_BIT |
                     ((uint32_t)TB371FC_MHI_STATE_READY << TB371FC_MHI_STATUS_STATE_SHIFT);
    hw->bhi_ver_minor = 0x00000002u;
    hw->bhi_ver_major = 0x00000001u;
    hw->bhi_status = 0x00000000u;
    hw->bhi_errcode = 0x00000000u;
    hw->bhi_serial = 0x00000000u; /* synthetic zero serial in test */
    hw->bhi_execenv = TB371FC_BHI_EE_AMSS;
    hw->bhi_soc_hw_ver = 0x20010200u;
}

static tb371fc_pcie0_config_t make_cfg(sim_pcie0_hw_t *hw) {
    tb371fc_pcie0_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.gcc = (tb371fc_pcie_mmio_ops_t){hw, sim_gcc_rd, sim_gcc_wr, sim_delay};
    cfg.tlmm = (tb371fc_pcie_mmio_ops_t){hw, sim_tlmm_rd, sim_tlmm_wr, sim_delay};
    cfg.parf = (tb371fc_pcie_mmio_ops_t){hw, sim_parf_rd, sim_parf_wr, sim_delay};
    cfg.phy = (tb371fc_pcie_mmio_ops_t){hw, sim_phy_rd, sim_phy_wr, sim_delay};
    cfg.dbi = (tb371fc_pcie_mmio_ops_t){hw, sim_dbi_rd, sim_dbi_wr, sim_delay};
    cfg.iatu = (tb371fc_pcie_mmio_ops_t){hw, sim_iatu_rd, sim_iatu_wr, sim_delay};
    cfg.cfg0 = (tb371fc_pcie_mmio_ops_t){hw, sim_cfg0_rd, sim_cfg0_wr, sim_delay};
    cfg.ep_mmio = (tb371fc_pcie_mmio_ops_t){hw, sim_ep_mmio_rd, sim_ep_mmio_wr, sim_delay};
    cfg.poll_budget = 32u;
    cfg.allow_power_toggle = 0u;
    cfg.preserve_active_link = 0u;
    return cfg;
}

static void test_happy_path_readonly_probe(void) {
    sim_pcie0_hw_t hw;
    tb371fc_pcie0_wifi_t dev;
    init_sim(&hw);
    tb371fc_pcie0_config_t cfg = make_cfg(&hw);

    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_OK);
    assert(dev.clocks_ready == 1u && dev.phy_ready == 1u && dev.link_up == 1u);
    assert(dev.ltssm_state == TB371FC_PARF_LTSSM_L0 && dev.link_speed == 2u && dev.link_width == 1u);
    assert(dev.rc_vendor_id == TB371FC_PCIE0_RC_VENDOR_ID && dev.rc_device_id == TB371FC_PCIE0_RC_DEVICE_ID);
    assert(dev.ep_present == 1u && dev.ep_vendor_id == 0x17cbu && dev.ep_device_id == 0x1101u);
    assert(dev.bar0.valid == 1u && dev.bar0.base == 0x60400000ULL && dev.bar0.size == 0x100000ULL);
    assert(dev.bar0.is_64bit == 1u);
    assert(dev.mhi.ver_major == 1u && dev.mhi.ver_minor == 0u);
    assert(dev.mhi.ready == 1u && dev.mhi.mhi_state == TB371FC_MHI_STATE_READY);
    assert(dev.mhi.sys_err_detected == 0u && dev.mhi.rddm_detected == 0u);
    assert(dev.mhi.bhi_serial == 0u && hw.forbidden_bhi_serial_reads == 0u);
    assert(dev.mhi.bhi_valid == 1u && dev.mhi.bhi_execenv == TB371FC_BHI_EE_AMSS);
    assert((dev.ep_command & TB371FC_PCI_CMD_BUS_MASTER) == 0u);
    assert(dev.mhi.bhi_soc_hw_ver == 0x20010200u);
    /* Verify GCC preserved existing vote bits & zero forbidden writes occurred. */
    assert((hw.gcc_vote1 & (1u << 26)) != 0u && (hw.gcc_vote1 & (1u << 16)) != 0u);
    assert(hw.wlan_en_writes == 0u);
    assert(hw.forbidden_cfg_writes == 0u);
    assert(hw.forbidden_ep_mmio_writes == 0u);
}

static void test_timeouts_and_invalid_vid_did(void) {
    sim_pcie0_hw_t hw;
    tb371fc_pcie0_wifi_t dev;
    tb371fc_pcie0_config_t cfg;

    /* 1. PHY never ready -> bounded timeout. */
    init_sim(&hw);
    hw.stick_phy_not_ready = 1;
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_rc_train_link(&dev, &cfg) == TB371FC_PCIE_ERR_TIMEOUT);
    assert(dev.phy_ready == 0u && hw.delay_calls >= 32u);

    /* 2. Link training never reaches L0 -> bounded timeout (never blocks APSS watchdog). */
    init_sim(&hw);
    hw.force_link_down = 1;
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_rc_train_link(&dev, &cfg) == TB371FC_PCIE_ERR_TIMEOUT);
    assert(dev.phy_ready == 1u && dev.link_up == 0u && dev.ltssm_state == 0x00u);

    /* 3. Absent endpoint (0xffff:0xffff) -> ERR_NODEV. */
    init_sim(&hw);
    hw.ep_vid_did = 0xffffffffu;
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_ERR_NODEV);
    assert(dev.ep_present == 0u);

    /* 4. Foreign VID:DID (not 17cb:1101) -> ERR_NODEV. */
    init_sim(&hw);
    hw.ep_vid_did = 0x27258086u;
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_ERR_NODEV);
    assert(hw.forbidden_ep_mmio_writes == 0u);
}

static void test_bar_bounds_validation(void) {
    tb371fc_pcie0_bar_info_t b;
    /* Valid 64-bit BAR inside [0x60300000, 0x64000000). */
    assert(tb371fc_pcie0_validate_bar(0x60400004u, 0u, 0x100000ULL, &b) == TB371FC_PCIE_OK);
    assert(b.valid == 1u && b.base == 0x60400000ULL);
    /* I/O space BAR rejected. */
    assert(tb371fc_pcie0_validate_bar(0x60400001u, 0u, 0x100000ULL, &b) == TB371FC_PCIE_ERR_BAR);
    /* Unassigned zero BAR rejected. */
    assert(tb371fc_pcie0_validate_bar(0x00000004u, 0u, 0x100000ULL, &b) == TB371FC_PCIE_ERR_BAR);
    /* Below MMIO window rejected. */
    assert(tb371fc_pcie0_validate_bar(0x50000004u, 0u, 0x100000ULL, &b) == TB371FC_PCIE_ERR_BAR);
    /* Crossing end of MMIO window (0x64000000) rejected. */
    assert(tb371fc_pcie0_validate_bar(0x63f80004u, 0u, 0x100000ULL, &b) == TB371FC_PCIE_ERR_BAR);
    assert(tb371fc_pcie0_validate_bar(0x64000004u, 0u, 0x100000ULL, &b) == TB371FC_PCIE_ERR_BAR);
    /* Nonzero upper 32 bits outside 32-bit SM8250 window rejected. */
    assert(tb371fc_pcie0_validate_bar(0x60400004u, 1u, 0x100000ULL, &b) == TB371FC_PCIE_ERR_BAR);
    /* Undersized or non-power-of-two BAR rejected. */
    assert(tb371fc_pcie0_validate_bar(0x60400004u, 0u, 0x100ULL, &b) == TB371FC_PCIE_ERR_BAR);
    assert(tb371fc_pcie0_validate_bar(0x60400004u, 0u, 0x3000ULL, &b) == TB371FC_PCIE_ERR_BAR);
}

static void test_mhi_bhi_safety_interception(void) {
    sim_pcie0_hw_t hw;
    tb371fc_pcie0_wifi_t dev;
    tb371fc_pcie0_config_t cfg;

    /* 1. Out-of-bounds BHIOFF rejected safely without reading past BAR0. */
    init_sim(&hw);
    hw.mhi_bhioff = 0x00800000u; /* > 1 MiB BAR0 */
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_ERR_PROTO);
    assert(dev.mhi.bhi_valid == 0u && hw.forbidden_ep_mmio_writes == 0u);

    /* 2. Link drop (MHISTATUS == 0xffffffff) intercepted cleanly as ERR_IO. */
    init_sim(&hw);
    hw.mhi_status = 0xffffffffu;
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_ERR_IO);
    assert(hw.forbidden_ep_mmio_writes == 0u);

    /* 3. SYS_ERR + RDDM firmware crash state decoded cleanly with zero destructive writes. */
    init_sim(&hw);
    hw.mhi_status = TB371FC_MHI_STATUS_SYSERR_BIT |
                    ((uint32_t)TB371FC_MHI_STATE_SYS_ERR << TB371FC_MHI_STATUS_STATE_SHIFT);
    hw.bhi_execenv = TB371FC_BHI_EE_RDDM;
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_OK);
    assert(dev.mhi.sys_err_detected == 1u && dev.mhi.rddm_detected == 1u);
    assert(dev.mhi.mhi_state == TB371FC_MHI_STATE_SYS_ERR && dev.mhi.bhi_execenv == TB371FC_BHI_EE_RDDM);
    assert(hw.forbidden_ep_mmio_writes == 0u && hw.forbidden_cfg_writes == 0u);
}


static void test_preserve_link_power_toggle_and_bhi_modes(void) {
    sim_pcie0_hw_t hw;
    tb371fc_pcie0_wifi_t dev;
    tb371fc_pcie0_config_t cfg;

    /* 1. preserve_active_link=1 when already at L0: skips PERST#/PHY reset cleanly. */
    init_sim(&hw);
    hw.phy_power_down = TB371FC_QMP_PHY_PWRDN_SW_REFCLK;
    hw.phy_reset = 0u;
    hw.phy_start = TB371FC_QMP_PHY_START_SERDES_PCS; hw.phy_tbl_writes = 95u; hw.pipe_voted_before_start = 1;
    hw.parf_dev_type = TB371FC_PARF_DEVICE_TYPE_RC;
    hw.parf_ltssm = TB371FC_PARF_LTSSM_ENABLE | TB371FC_PARF_LTSSM_L0;
    hw.perst_io = (1u << 1);
    hw.gcc_vote1 |= TB371FC_PCIE0_GCC_VOTE1_ALL_MASK;
    hw.ep_bar0_lo = 0x60500000u; /* 32-bit MMIO BAR */
    hw.bhi_execenv = TB371FC_BHI_EE_PBL;
    cfg = make_cfg(&hw);
    cfg.preserve_active_link = 1u;
    cfg.allow_power_toggle = 1u;
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_OK);
    assert(hw.wlan_en_writes == 2u && dev.wlan_en_state == 1u);
    assert(dev.bar0.is_64bit == 0u && dev.bar0.base == 0x60500000ULL);
    assert(dev.mhi.bhi_execenv == TB371FC_BHI_EE_PBL && dev.mhi.rddm_detected == 0u);
    assert(hw.forbidden_ep_mmio_writes == 0u);

    /* 2. SBL and EDL execution environments decoded without error or writes. */
    hw.bhi_execenv = TB371FC_BHI_EE_SBL;
    assert(tb371fc_pcie0_probe_qca6390_mhi_readonly(&dev) == TB371FC_PCIE_OK);
    assert(dev.mhi.bhi_execenv == TB371FC_BHI_EE_SBL);

    hw.bhi_execenv = TB371FC_BHI_EE_EDL;
    assert(tb371fc_pcie0_probe_qca6390_mhi_readonly(&dev) == TB371FC_PCIE_OK);
    assert(dev.mhi.bhi_execenv == TB371FC_BHI_EE_EDL);
    assert(hw.forbidden_ep_mmio_writes == 0u && hw.forbidden_cfg_writes == 0u);
}

static void test_bme_enforcement_mhi_rings_bhi_vec_and_state_table(void) {
    sim_pcie0_hw_t hw;
    tb371fc_pcie0_wifi_t dev;
    tb371fc_pcie0_config_t cfg;

    /* 1. Endpoint with BME=1 already set is rejected fail-closed during read-only enumeration. */
    init_sim(&hw);
    hw.ep_cmd_sts = TB371FC_PCI_CMD_MEMORY_SPACE | TB371FC_PCI_CMD_BUS_MASTER;
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_ERR_PROTO);
    assert(dev.ep_present == 0u && hw.forbidden_cfg_writes == 0u && hw.forbidden_ep_mmio_writes == 0u);

    /* 2. Read-only BHI + BHIe status snapshot (NEVER touches BHI_SERIALNU +0x40, ZERO writes). */
    init_sim(&hw);
    hw.ep_cmd_sts = TB371FC_PCI_CMD_MEMORY_SPACE; /* MSE=1, BME=0 */
    hw.bhi_status = (2u << TB371FC_BHI_STATUS_SHIFT) | 0x00001234u;
    hw.bhie_txvec_lo = 0x80000000u;
    hw.bhie_txvec_hi = 0x00000001u;
    hw.bhie_txvec_size = 0x00001000u;
    hw.bhie_txvec_status = (2u << 24);
    cfg = make_cfg(&hw);
    assert(tb371fc_pcie0_wifi_probe_all(&dev, &cfg, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_OK);
    tb371fc_bhi_status_snapshot_t snap;
    assert(tb371fc_pcie0_read_bhi_status_readonly(&dev, &snap) == TB371FC_PCIE_OK);
    assert(snap.valid == 1u && snap.bhi_status_code == 2u && snap.bhi_execenv == TB371FC_BHI_EE_AMSS);
    assert(snap.bhie_valid == 1u && snap.bhie_txvec_addr == 0x180000000ULL && snap.bhie_txvec_size == 0x1000u);
    assert(hw.forbidden_bhi_serial_reads == 0u && hw.forbidden_ep_mmio_writes == 0u && hw.forbidden_cfg_writes == 0u);

    /* 3. MHI 1.0 44-byte ring/context validator: valid QCA6390 layout passes; misalignment/OOB/dup channel rejected. */
    tb371fc_mhi_cmd_ctx_t cmd_ctx = {0};
    cmd_ctx.rbase_lo = 0xd0000000u; cmd_ctx.rlen_lo = 2048u; cmd_ctx.rp_lo = 0xd0000000u; cmd_ctx.wp_lo = 0xd0000010u;
    tb371fc_mhi_event_ctx_t er[2];
    memset(er, 0, sizeof(er));
    er[0].ertype = TB371FC_MHI_ERTYPE_VALID; er[0].rbase_lo = 0xd0010000u; er[0].rlen_lo = 4096u; er[0].rp_lo = 0xd0010000u; er[0].wp_lo = 0xd0010000u;
    er[1].ertype = TB371FC_MHI_ERTYPE_VALID; er[1].rbase_lo = 0xd0020000u; er[1].rlen_lo = 4096u; er[1].rp_lo = 0xd0020000u; er[1].wp_lo = 0xd0020020u;
    tb371fc_mhi_chan_ctx_t ch[2];
    memset(ch, 0, sizeof(ch));
    ch[0].chtype = TB371FC_MHI_CHTYPE_OUTBOUND; ch[0].erindex = 0u; ch[0].rbase_lo = 0xd0030000u; ch[0].rlen_lo = 1024u; ch[0].rp_lo = 0xd0030000u; ch[0].wp_lo = 0xd0030000u;
    ch[1].chtype = TB371FC_MHI_CHTYPE_INBOUND;  ch[1].erindex = 1u; ch[1].rbase_lo = 0xd0040000u; ch[1].rlen_lo = 1024u; ch[1].rp_lo = 0xd0040000u; ch[1].wp_lo = 0xd0040010u;
    const uint8_t ch_ids[2] = {20u, 21u}; /* QCA6390 IPCR/QMI channels */
    assert(tb371fc_pcie0_validate_mhi_contexts(&dev.mhi, dev.bar0.size, &cmd_ctx, er, 2u, ch, ch_ids, 2u) == TB371FC_PCIE_OK);

    /* Unaligned rbase, OOB wp, unaligned rp, duplicate channel ID, invalid erindex, and OOB CHDBOFF rejected. */
    assert(tb371fc_pcie0_validate_mhi_ring(0xd0000100ULL, 1024ULL, 0xd0000100ULL, 0xd0000100ULL) == TB371FC_PCIE_ERR_INVAL);
    assert(tb371fc_pcie0_validate_mhi_ring(0xd0000000ULL, 1024ULL, 0xd0000000ULL, 0xd0000400ULL) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_validate_mhi_ring(0xd0000000ULL, 1024ULL, 0xd0000008ULL, 0xd0000000ULL) == TB371FC_PCIE_ERR_PROTO);
    const uint8_t dup_ids[2] = {20u, 20u};
    assert(tb371fc_pcie0_validate_mhi_contexts(&dev.mhi, dev.bar0.size, &cmd_ctx, er, 2u, ch, dup_ids, 2u) == TB371FC_PCIE_ERR_PROTO);
    ch[1].erindex = 9u;
    assert(tb371fc_pcie0_validate_mhi_contexts(&dev.mhi, dev.bar0.size, &cmd_ctx, er, 2u, ch, ch_ids, 2u) == TB371FC_PCIE_ERR_PROTO);
    ch[1].erindex = 1u;
    tb371fc_qca6390_mhi_info_t bad_mhi = dev.mhi;
    bad_mhi.chdboff = (uint32_t)dev.bar0.size;
    assert(tb371fc_pcie0_validate_mhi_contexts(&bad_mhi, dev.bar0.size, &cmd_ctx, er, 2u, ch, ch_ids, 2u) == TB371FC_PCIE_ERR_PROTO);

    /* 4. BHI segment table validator: valid disjoint segments pass; overlap/unaligned/overflow rejected. */
    const tb371fc_bhi_vec_entry_t good_vec[2] = {
        { 0xd1000000ULL, 0x10000ULL },
        { 0xd1020000ULL, 0x20000ULL },
    };
    uint64_t total_vec = 0ULL;
    assert(tb371fc_pcie0_validate_bhi_vec_table(good_vec, 2u, 0x100000ULL, &total_vec) == TB371FC_PCIE_OK);
    assert(total_vec == 0x30000ULL);
    const tb371fc_bhi_vec_entry_t overlap_vec[2] = {
        { 0xd1000000ULL, 0x20000ULL },
        { 0xd1010000ULL, 0x10000ULL },
    };
    assert(tb371fc_pcie0_validate_bhi_vec_table(overlap_vec, 2u, 0x100000ULL, &total_vec) == TB371FC_PCIE_ERR_PROTO);
    const tb371fc_bhi_vec_entry_t unaligned_vec[1] = { { 0xd1000080ULL, 0x1000ULL } };
    assert(tb371fc_pcie0_validate_bhi_vec_table(unaligned_vec, 1u, 0x100000ULL, &total_vec) == TB371FC_PCIE_ERR_INVAL);
    const tb371fc_bhi_vec_entry_t wrap_vec[1] = { { 0xfffffffffffff000ULL, 0x2000ULL } };
    assert(tb371fc_pcie0_validate_bhi_vec_table(wrap_vec, 1u, 0x100000ULL, &total_vec) == TB371FC_PCIE_ERR_INVAL);

    /* 5. Safe read-only MHI state transition table (RESET -> READY -> M0; SYS_ERR/RDDM intercepted). */
    const uint32_t st_ready = TB371FC_MHI_STATUS_READY_BIT;
    const uint32_t st_syserr = TB371FC_MHI_STATUS_READY_BIT | TB371FC_MHI_STATUS_SYSERR_BIT;
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_RESET, TB371FC_MHI_STATE_READY, st_ready, TB371FC_BHI_EE_PBL) == TB371FC_PCIE_OK);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_READY, TB371FC_MHI_STATE_M0, st_ready, TB371FC_BHI_EE_AMSS) == TB371FC_PCIE_OK);
    /* Disallowed skip (RESET -> M0), backward (M0 -> READY), READY_BIT=0, SYS_ERR, and RDDM rejected! */
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_RESET, TB371FC_MHI_STATE_M0, st_ready, TB371FC_BHI_EE_AMSS) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_READY, st_ready, TB371FC_BHI_EE_AMSS) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_RESET, TB371FC_MHI_STATE_READY, 0u, TB371FC_BHI_EE_PBL) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_READY, TB371FC_MHI_STATE_M0, st_syserr, TB371FC_BHI_EE_AMSS) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_READY, TB371FC_MHI_STATE_M0, st_ready, TB371FC_BHI_EE_RDDM) == TB371FC_PCIE_ERR_PROTO);

    /* P2-4: M0 -> M0 MUST require READY_BIT=1 and active execution environment (SBL/AMSS/WFW). */
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_M0, st_ready, TB371FC_BHI_EE_AMSS) == TB371FC_PCIE_OK);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_M0, st_ready, TB371FC_BHI_EE_WFW) == TB371FC_PCIE_OK);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_M0, 0u, TB371FC_BHI_EE_AMSS) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_M0, st_ready, TB371FC_BHI_EE_EDL) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_M0, st_ready, TB371FC_BHI_EE_PBL) == TB371FC_PCIE_ERR_PROTO);
    assert(tb371fc_pcie0_mhi_transition_allowed(TB371FC_MHI_STATE_M0, TB371FC_MHI_STATE_M0, st_ready, 0xffffffffu) == TB371FC_PCIE_ERR_PROTO);

    /* P3-7: Cross-ring DMA overlap detection across cmd_ctx, er_ctxs[], and ch_ctxs[]. */
    {
        tb371fc_mhi_event_ctx_t er_ov[2];
        memcpy(er_ov, er, sizeof(er_ov));
        /* ER0 overlaps CMD ring at 0xd0000000 */
        er_ov[0].rbase_lo = 0xd0000000u; er_ov[0].rp_lo = 0xd0000000u; er_ov[0].wp_lo = 0xd0000000u;
        assert(tb371fc_pcie0_validate_mhi_contexts(&dev.mhi, dev.bar0.size, &cmd_ctx, er_ov, 2u, ch, ch_ids, 2u) == TB371FC_PCIE_ERR_PROTO);
        /* ER1 overlaps ER0 at 0xd0010000 */
        memcpy(er_ov, er, sizeof(er_ov));
        er_ov[1].rbase_lo = 0xd0010000u; er_ov[1].rp_lo = 0xd0010000u; er_ov[1].wp_lo = 0xd0010000u;
        assert(tb371fc_pcie0_validate_mhi_contexts(&dev.mhi, dev.bar0.size, &cmd_ctx, er_ov, 2u, ch, ch_ids, 2u) == TB371FC_PCIE_ERR_PROTO);
        /* CH0 overlaps ER1 at 0xd0020000 */
        tb371fc_mhi_chan_ctx_t ch_ov[2];
        memcpy(ch_ov, ch, sizeof(ch_ov));
        ch_ov[0].rbase_lo = 0xd0020000u; ch_ov[0].rp_lo = 0xd0020000u; ch_ov[0].wp_lo = 0xd0020000u;
        assert(tb371fc_pcie0_validate_mhi_contexts(&dev.mhi, dev.bar0.size, &cmd_ctx, er, 2u, ch_ov, ch_ids, 2u) == TB371FC_PCIE_ERR_PROTO);
        /* CH1 overlaps CH0 at 0xd0030000 */
        memcpy(ch_ov, ch, sizeof(ch_ov));
        ch_ov[1].rbase_lo = 0xd0030000u; ch_ov[1].rp_lo = 0xd0030000u; ch_ov[1].wp_lo = 0xd0030000u;
        assert(tb371fc_pcie0_validate_mhi_contexts(&dev.mhi, dev.bar0.size, &cmd_ctx, er, 2u, ch_ov, ch_ids, 2u) == TB371FC_PCIE_ERR_PROTO);
    }

    /* Readiness summary on healthy READY/AMSS and M0/AMSS device vs crashed SYS_ERR/RDDM/invalid-BHI. */
    tb371fc_mhi_readiness_t rdy;
    assert(tb371fc_pcie0_mhi_check_readiness_readonly(&dev, &rdy) == TB371FC_PCIE_OK);
    assert(rdy.bme_clear == 1u && rdy.bhi_valid == 1u && rdy.sys_err_clear == 1u && rdy.rddm_clear == 1u);
    assert(rdy.current_state == TB371FC_MHI_STATE_READY && rdy.ready_for_authorized_bringup == 1u);
    assert(rdy.next_allowed_state == TB371FC_MHI_STATE_M0);

    dev.mhi.mhi_state = TB371FC_MHI_STATE_M0;
    assert(tb371fc_pcie0_mhi_check_readiness_readonly(&dev, &rdy) == TB371FC_PCIE_OK);
    assert(rdy.current_state == TB371FC_MHI_STATE_M0 && rdy.ready_for_authorized_bringup == 1u);

    dev.mhi.sys_err_detected = 1u;
    assert(tb371fc_pcie0_mhi_check_readiness_readonly(&dev, &rdy) == TB371FC_PCIE_ERR_PROTO);
    assert(rdy.ready_for_authorized_bringup == 0u);

    /* P2-3: OOB BHIOFF probe leaves bhi_valid=0 -> readiness check MUST fail closed! */
    {
        sim_pcie0_hw_t hw_oob;
        tb371fc_pcie0_wifi_t dev_oob;
        init_sim(&hw_oob);
        hw_oob.mhi_bhioff = 0x000fffc0u; /* OOB for 1 MiB BAR0 */
        tb371fc_pcie0_config_t cfg_oob = make_cfg(&hw_oob);
        assert(tb371fc_pcie0_wifi_probe_all(&dev_oob, &cfg_oob, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_ERR_PROTO);
        assert(dev_oob.ep_present == 1u && dev_oob.mhi.bhi_valid == 0u);
        assert(tb371fc_pcie0_mhi_check_readiness_readonly(&dev_oob, &rdy) == TB371FC_PCIE_ERR_PROTO);
        assert(rdy.bhi_valid == 0u && rdy.ready_for_authorized_bringup == 0u);
    }

    /* P3-7: Re-invoking enumerate_qca6390 on a previously valid dev clears stale ep_present on error. */
    {
        assert(dev.ep_present == 1u);
        hw.ep_cmd_sts = TB371FC_PCI_CMD_MEMORY_SPACE | TB371FC_PCI_CMD_BUS_MASTER;
        assert(tb371fc_pcie0_enumerate_qca6390(&dev, TB371FC_QCA6390_DEFAULT_BAR_SIZE) == TB371FC_PCIE_ERR_PROTO);
        assert(dev.ep_present == 0u && dev.bar0.valid == 0u && dev.mhi.bhi_valid == 0u && dev.mhi.ver_major == 0u);
    }

    assert(hw.forbidden_bhi_serial_reads == 0u && hw.forbidden_ep_mmio_writes == 0u && hw.forbidden_cfg_writes == 0u);
}

int main(void) {
    test_happy_path_readonly_probe();
    test_timeouts_and_invalid_vid_did();
    test_bar_bounds_validation();
    test_mhi_bhi_safety_interception();
    test_preserve_link_power_toggle_and_bhi_modes();
    test_bme_enforcement_mhi_rings_bhi_vec_and_state_table();
    puts("PASS: TB371FC SM8250 PCIe0 RC + QCA6390 Wi-Fi read-only probe/MHI/BHI suite");
    return 0;
}
