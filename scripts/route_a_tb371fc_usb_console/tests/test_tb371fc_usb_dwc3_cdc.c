/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host simulation unit tests for SM8250 USB1 HS DWC3 CDC-ACM TX-only console.
 * Models GCC clocks, QSCRATCH, SNPS 7nm HS PHY, Synopsys DWC3 device core,
 * and a simulated USB 2.0 CDC-ACM host performing full enumeration + Bulk-IN capture.
 */
#include "../source/tb371fc_usb_dwc3_cdc.h"

#include <assert.h>
#include <stdalign.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct sim_ep {
    uint32_t par[3];
    uint32_t cmd;
    uint32_t cfg0;
    uint32_t cfg1;
    uint64_t active_trb_pa;
    uint8_t active;
    uint8_t stalled;
    uint32_t stall_seen;
    uint8_t rsc_idx;
} sim_ep_t;

typedef struct sim_usb_hw {
    /* GCC registers */
    uint32_t gcc_gdscr;
    uint32_t gcc_bcr_usb;
    uint32_t gcc_bcr_phy;
    uint32_t gcc_bcr_ahb;
    uint32_t gcc_cbcr[5];
    /* QSCRATCH & HS PHY */
    uint32_t qscratch_gcfg;
    uint32_t qscratch_hsctrl;
    uint32_t hsphy_regs[0x100];
    int hsphy_por_seen;
    /* DWC3 core */
    uint32_t snpsid;
    uint32_t gctl;
    uint32_t gusb2phycfg;
    uint32_t dcfg;
    uint32_t dctl;
    uint32_t devten;
    uint32_t dsts;
    uint32_t dalepena;
    uint64_t gevnt_addr;
    uint32_t gevnt_siz;
    uint32_t gevnt_count;
    uint32_t gevnt_wpos;
    sim_ep_t ep[32];
    /* Fault injection flags */
    int stick_csftrst;
    int stick_cmdact;
    uint32_t delay_calls;
    /* DMA arena mapping */
    tb371fc_usb_cdc_dma_t *dma;
    uint64_t dma_pa;
    /* Host-side capture buffer for Bulk-IN stream */
    uint8_t host_rx[8192];
    size_t host_rx_len;
    unsigned int host_bulk_packets;
} sim_usb_hw_t;

static void *sim_dma_ptr(sim_usb_hw_t *hw, uint64_t pa, size_t len) {
    assert(pa >= hw->dma_pa);
    uint64_t off = pa - hw->dma_pa;
    assert(off + len <= sizeof(*hw->dma));
    return (uint8_t *)hw->dma + off;
}

static void sim_push_event(sim_usb_hw_t *hw, uint32_t ev) {
    uint32_t size = hw->gevnt_siz & 0xfffcu;
    assert(size >= 4u && hw->gevnt_count + 4u <= size);
    uint32_t *slot = (uint32_t *)sim_dma_ptr(hw, hw->gevnt_addr + hw->gevnt_wpos, 4u);
    *slot = ev;
    hw->gevnt_wpos = (hw->gevnt_wpos + 4u) % size;
    hw->gevnt_count += 4u;
}

static void sim_push_dev_event(sim_usb_hw_t *hw, uint32_t type) {
    if ((hw->devten & (1u << type)) != 0u) {
        sim_push_event(hw, 1u | (type << 8));
    }
}

static void sim_push_ep_event(sim_usb_hw_t *hw, uint8_t ep, uint32_t type, uint32_t status) {
    sim_push_event(hw, ((uint32_t)ep << 1) | (type << 6) | (status << 12));
}

static uint32_t sim_gcc_rd(void *ctx, uint32_t off) {
    sim_usb_hw_t *hw = (sim_usb_hw_t *)ctx;
    switch (off) {
    case TB371FC_GCC_USB30_PRIM_GDSCR: return hw->gcc_gdscr;
    case TB371FC_GCC_USB30_PRIM_BCR: return hw->gcc_bcr_usb;
    case TB371FC_GCC_QUSB2PHY_PRIM_BCR: return hw->gcc_bcr_phy;
    case TB371FC_GCC_USB_PHY_CFG_AHB2PHY_BCR: return hw->gcc_bcr_ahb;
    case TB371FC_GCC_CFG_NOC_USB3_PRIM_AXI_CBCR: return hw->gcc_cbcr[0];
    case TB371FC_GCC_AGGRE_USB3_PRIM_AXI_CBCR: return hw->gcc_cbcr[1];
    case TB371FC_GCC_USB30_PRIM_MASTER_CBCR: return hw->gcc_cbcr[2];
    case TB371FC_GCC_USB30_PRIM_SLEEP_CBCR: return hw->gcc_cbcr[3];
    case TB371FC_GCC_USB30_PRIM_MOCK_UTMI_CBCR: return hw->gcc_cbcr[4];
    default: return 0u;
    }
}

static void sim_gcc_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_usb_hw_t *hw = (sim_usb_hw_t *)ctx;
    switch (off) {
    case TB371FC_GCC_USB30_PRIM_GDSCR:
        hw->gcc_gdscr = val;
        if ((val & TB371FC_GCC_GDSCR_SW_COLLAPSE) == 0u) {
            hw->gcc_gdscr |= TB371FC_GCC_GDSCR_PWR_ON;
        } else {
            hw->gcc_gdscr &= ~TB371FC_GCC_GDSCR_PWR_ON;
        }
        break;
    case TB371FC_GCC_USB30_PRIM_BCR: hw->gcc_bcr_usb = val; break;
    case TB371FC_GCC_QUSB2PHY_PRIM_BCR: hw->gcc_bcr_phy = val; break;
    case TB371FC_GCC_USB_PHY_CFG_AHB2PHY_BCR: hw->gcc_bcr_ahb = val; break;
    case TB371FC_GCC_CFG_NOC_USB3_PRIM_AXI_CBCR:
        hw->gcc_cbcr[0] = (val & 1u) ? (val & ~TB371FC_GCC_CBCR_CLK_OFF) : (val | TB371FC_GCC_CBCR_CLK_OFF);
        break;
    case TB371FC_GCC_AGGRE_USB3_PRIM_AXI_CBCR:
        hw->gcc_cbcr[1] = (val & 1u) ? (val & ~TB371FC_GCC_CBCR_CLK_OFF) : (val | TB371FC_GCC_CBCR_CLK_OFF);
        break;
    case TB371FC_GCC_USB30_PRIM_MASTER_CBCR:
        hw->gcc_cbcr[2] = (val & 1u) ? (val & ~TB371FC_GCC_CBCR_CLK_OFF) : (val | TB371FC_GCC_CBCR_CLK_OFF);
        break;
    case TB371FC_GCC_USB30_PRIM_SLEEP_CBCR:
        hw->gcc_cbcr[3] = (val & 1u) ? (val & ~TB371FC_GCC_CBCR_CLK_OFF) : (val | TB371FC_GCC_CBCR_CLK_OFF);
        break;
    case TB371FC_GCC_USB30_PRIM_MOCK_UTMI_CBCR:
        hw->gcc_cbcr[4] = (val & 1u) ? (val & ~TB371FC_GCC_CBCR_CLK_OFF) : (val | TB371FC_GCC_CBCR_CLK_OFF);
        break;
    default: break;
    }
}

static uint32_t sim_hsphy_rd(void *ctx, uint32_t off) {
    sim_usb_hw_t *hw = (sim_usb_hw_t *)ctx;
    assert((off & 3u) == 0u && off / 4u < 0x100u);
    return hw->hsphy_regs[off / 4u];
}

static void sim_hsphy_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_usb_hw_t *hw = (sim_usb_hw_t *)ctx;
    assert((off & 3u) == 0u && off / 4u < 0x100u);
    hw->hsphy_regs[off / 4u] = val;
    if (off == TB371FC_HSPHY_UTMI_CTRL5 && (val & TB371FC_HSPHY_UTMI_CTRL5_POR) != 0u) {
        hw->hsphy_por_seen = 1;
    }
}

static uint32_t sim_dwc3_rd(void *ctx, uint32_t off) {
    sim_usb_hw_t *hw = (sim_usb_hw_t *)ctx;
    if (off == TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_GENERAL_CFG) return hw->qscratch_gcfg;
    if (off == TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_HS_PHY_CTRL) return hw->qscratch_hsctrl;
    switch (off) {
    case TB371FC_DWC3_GSNPSID: return hw->snpsid;
    case TB371FC_DWC3_GCTL: return hw->gctl;
    case TB371FC_DWC3_GUSB2PHYCFG(0): return hw->gusb2phycfg;
    case TB371FC_DWC3_DCFG: return hw->dcfg;
    case TB371FC_DWC3_DCTL: return hw->dctl;
    case TB371FC_DWC3_DEVTEN: return hw->devten;
    case TB371FC_DWC3_DSTS: return hw->dsts;
    case TB371FC_DWC3_DALEPENA: return hw->dalepena;
    case TB371FC_DWC3_GEVNTADRLO(0): return (uint32_t)(hw->gevnt_addr & 0xffffffffu);
    case TB371FC_DWC3_GEVNTADRHI(0): return (uint32_t)(hw->gevnt_addr >> 32);
    case TB371FC_DWC3_GEVNTSIZ(0): return hw->gevnt_siz;
    case TB371FC_DWC3_GEVNTCOUNT(0): return hw->gevnt_count;
    default: break;
    }
    if (off >= 0xc800u && off < 0xca00u) {
        uint32_t ep = (off - 0xc800u) / 16u;
        uint32_t field = off & 15u;
        if (field == 0u) return hw->ep[ep].par[2];
        if (field == 4u) return hw->ep[ep].par[1];
        if (field == 8u) return hw->ep[ep].par[0];
        if (field == 12u) return hw->ep[ep].cmd;
    }
    return 0u;
}

static void sim_dwc3_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_usb_hw_t *hw = (sim_usb_hw_t *)ctx;
    if (off == TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_GENERAL_CFG) {
        hw->qscratch_gcfg = val;
        return;
    }
    if (off == TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_HS_PHY_CTRL) {
        hw->qscratch_hsctrl = val;
        return;
    }
    switch (off) {
    case TB371FC_DWC3_GCTL: hw->gctl = val; return;
    case TB371FC_DWC3_GUSB2PHYCFG(0): hw->gusb2phycfg = val; return;
    case TB371FC_DWC3_DCFG: hw->dcfg = val; return;
    case TB371FC_DWC3_DCTL:
        if ((val & TB371FC_DWC3_DCTL_CSFTRST) != 0u) {
            hw->dctl = hw->stick_csftrst ? TB371FC_DWC3_DCTL_CSFTRST : 0u;
        } else {
            hw->dctl = val;
        }
        return;
    case TB371FC_DWC3_DEVTEN: hw->devten = val; return;
    case TB371FC_DWC3_DALEPENA: hw->dalepena = val; return;
    case TB371FC_DWC3_GEVNTADRLO(0):
        hw->gevnt_addr = (hw->gevnt_addr & 0xffffffff00000000ULL) | val;
        hw->gevnt_wpos = 0u;
        return;
    case TB371FC_DWC3_GEVNTADRHI(0):
        hw->gevnt_addr = (hw->gevnt_addr & 0x00000000ffffffffULL) | ((uint64_t)val << 32);
        hw->gevnt_wpos = 0u;
        return;
    case TB371FC_DWC3_GEVNTSIZ(0): hw->gevnt_siz = val; return;
    case TB371FC_DWC3_GEVNTCOUNT(0): {
        uint32_t ack = val & 0xfffcu;
        assert(ack <= hw->gevnt_count);
        hw->gevnt_count -= ack;
        return;
    }
    default: break;
    }
    if (off >= 0xc800u && off < 0xca00u) {
        uint32_t ep = (off - 0xc800u) / 16u;
        uint32_t field = off & 15u;
        if (field == 0u) { hw->ep[ep].par[2] = val; return; }
        if (field == 4u) { hw->ep[ep].par[1] = val; return; }
        if (field == 8u) { hw->ep[ep].par[0] = val; return; }
        if (field == 12u) {
            if (hw->stick_cmdact) {
                hw->ep[ep].cmd = val | TB371FC_DWC3_DEPCMD_CMDACT;
                return;
            }
            uint32_t opcode = val & 0x0fu;
            uint32_t result = val & ~(TB371FC_DWC3_DEPCMD_CMDACT | (0xfu << 12));
            if (opcode == TB371FC_DWC3_DEPCMD_SETEPCONFIG) {
                hw->ep[ep].cfg0 = hw->ep[ep].par[0];
                hw->ep[ep].cfg1 = hw->ep[ep].par[1];
            } else if (opcode == TB371FC_DWC3_DEPCMD_STARTTRANSFER) {
                hw->ep[ep].active_trb_pa = ((uint64_t)hw->ep[ep].par[0] << 32) | hw->ep[ep].par[1];
                hw->ep[ep].active = 1u;
                hw->ep[ep].stalled = 0u;
                hw->ep[ep].rsc_idx = (uint8_t)(ep + 1u);
                result = (result & ~(0x7fu << 16)) | ((uint32_t)hw->ep[ep].rsc_idx << 16);
            } else if (opcode == TB371FC_DWC3_DEPCMD_ENDTRANSFER) {
                hw->ep[ep].active = 0u;
            } else if (opcode == TB371FC_DWC3_DEPCMD_SETSTALL) {
                hw->ep[ep].stalled = 1u;
                ++hw->ep[ep].stall_seen;
                hw->ep[ep].active = 0u;
            }
            hw->ep[ep].cmd = result;
        }
    }
}

static void sim_delay(void *ctx, unsigned int us) {
    sim_usb_hw_t *hw = (sim_usb_hw_t *)ctx;
    (void)us;
    ++hw->delay_calls;
}

/* Host helper: execute an EP0 control transfer and capture Data IN (or send Data OUT). */
static int host_control_xfer(
    sim_usb_hw_t *hw,
    tb371fc_usb_cdc_t *dev,
    const uint8_t setup[8],
    uint8_t *data_buf,
    size_t data_len,
    size_t *out_actual) {
    assert(hw->ep[TB371FC_DWC3_EP0_OUT].active);
    tb371fc_dwc3_trb_t *setup_trb = (tb371fc_dwc3_trb_t *)sim_dma_ptr(
        hw, hw->ep[TB371FC_DWC3_EP0_OUT].active_trb_pa, sizeof(tb371fc_dwc3_trb_t));
    assert((setup_trb->ctrl & (0x3fu << 4)) == TB371FC_DWC3_TRB_CTL_CONTROL_SETUP);
    uint64_t setup_pa = ((uint64_t)setup_trb->bph << 32) | setup_trb->bpl;
    memcpy(sim_dma_ptr(hw, setup_pa, 8u), setup, 8u);
    setup_trb->size = 0u;
    setup_trb->ctrl &= ~TB371FC_DWC3_TRB_HWO;
    hw->ep[TB371FC_DWC3_EP0_OUT].active = 0u;
    uint32_t stalls_before = hw->ep[TB371FC_DWC3_EP0_OUT].stall_seen;
    sim_push_ep_event(hw, TB371FC_DWC3_EP0_OUT, TB371FC_DWC3_DEPEVT_XFERCOMPLETE, 0u);
    assert(tb371fc_usb_cdc_poll(dev, 8u) == TB371FC_USB_OK);

    if (hw->ep[TB371FC_DWC3_EP0_OUT].stall_seen > stalls_before) {
        return -1; /* STALL */
    }

    uint16_t wLength = (uint16_t)setup[6] | ((uint16_t)setup[7] << 8);
    int dir_in = (setup[0] & 0x80u) != 0u;

    if (wLength == 0u) {
        /* 2-stage: Status IN on EP0_IN */
        assert(hw->ep[TB371FC_DWC3_EP0_IN].active);
        tb371fc_dwc3_trb_t *st_trb = (tb371fc_dwc3_trb_t *)sim_dma_ptr(
            hw, hw->ep[TB371FC_DWC3_EP0_IN].active_trb_pa, sizeof(tb371fc_dwc3_trb_t));
        assert((st_trb->ctrl & (0x3fu << 4)) == TB371FC_DWC3_TRB_CTL_CONTROL_STATUS2);
        st_trb->ctrl &= ~TB371FC_DWC3_TRB_HWO;
        hw->ep[TB371FC_DWC3_EP0_IN].active = 0u;
        sim_push_ep_event(hw, TB371FC_DWC3_EP0_IN, TB371FC_DWC3_DEPEVT_XFERCOMPLETE, 0u);
        assert(tb371fc_usb_cdc_poll(dev, 8u) == TB371FC_USB_OK);
        if (out_actual) *out_actual = 0u;
        return 0;
    }

    if (dir_in) {
        assert(hw->ep[TB371FC_DWC3_EP0_IN].active);
        tb371fc_dwc3_trb_t *dtrb = (tb371fc_dwc3_trb_t *)sim_dma_ptr(
            hw, hw->ep[TB371FC_DWC3_EP0_IN].active_trb_pa, sizeof(tb371fc_dwc3_trb_t));
        assert((dtrb->ctrl & (0x3fu << 4)) == TB371FC_DWC3_TRB_CTL_CONTROL_DATA);
        uint32_t xlen = dtrb->size & 0x00ffffffu;
        assert(xlen <= data_len);
        uint64_t bpa = ((uint64_t)dtrb->bph << 32) | dtrb->bpl;
        memcpy(data_buf, sim_dma_ptr(hw, bpa, xlen), xlen);
        dtrb->size = 0u;
        dtrb->ctrl &= ~TB371FC_DWC3_TRB_HWO;
        hw->ep[TB371FC_DWC3_EP0_IN].active = 0u;
        sim_push_ep_event(hw, TB371FC_DWC3_EP0_IN, TB371FC_DWC3_DEPEVT_XFERCOMPLETE, 0u);
        assert(tb371fc_usb_cdc_poll(dev, 8u) == TB371FC_USB_OK);

        /* Status OUT on EP0_OUT */
        assert(hw->ep[TB371FC_DWC3_EP0_OUT].active);
        tb371fc_dwc3_trb_t *strb = (tb371fc_dwc3_trb_t *)sim_dma_ptr(
            hw, hw->ep[TB371FC_DWC3_EP0_OUT].active_trb_pa, sizeof(tb371fc_dwc3_trb_t));
        assert((strb->ctrl & (0x3fu << 4)) == TB371FC_DWC3_TRB_CTL_CONTROL_STATUS3);
        strb->ctrl &= ~TB371FC_DWC3_TRB_HWO;
        hw->ep[TB371FC_DWC3_EP0_OUT].active = 0u;
        sim_push_ep_event(hw, TB371FC_DWC3_EP0_OUT, TB371FC_DWC3_DEPEVT_XFERCOMPLETE, 0u);
        assert(tb371fc_usb_cdc_poll(dev, 8u) == TB371FC_USB_OK);
        if (out_actual) *out_actual = xlen;
        return 0;
    } else {
        assert(hw->ep[TB371FC_DWC3_EP0_OUT].active);
        tb371fc_dwc3_trb_t *dtrb = (tb371fc_dwc3_trb_t *)sim_dma_ptr(
            hw, hw->ep[TB371FC_DWC3_EP0_OUT].active_trb_pa, sizeof(tb371fc_dwc3_trb_t));
        assert((dtrb->ctrl & (0x3fu << 4)) == TB371FC_DWC3_TRB_CTL_CONTROL_DATA);
        uint32_t xlen = dtrb->size & 0x00ffffffu;
        assert(xlen == data_len);
        uint64_t bpa = ((uint64_t)dtrb->bph << 32) | dtrb->bpl;
        memcpy(sim_dma_ptr(hw, bpa, xlen), data_buf, xlen);
        dtrb->size = 0u;
        dtrb->ctrl &= ~TB371FC_DWC3_TRB_HWO;
        hw->ep[TB371FC_DWC3_EP0_OUT].active = 0u;
        sim_push_ep_event(hw, TB371FC_DWC3_EP0_OUT, TB371FC_DWC3_DEPEVT_XFERCOMPLETE, 0u);
        assert(tb371fc_usb_cdc_poll(dev, 8u) == TB371FC_USB_OK);

        /* Status IN on EP0_IN */
        assert(hw->ep[TB371FC_DWC3_EP0_IN].active);
        tb371fc_dwc3_trb_t *strb = (tb371fc_dwc3_trb_t *)sim_dma_ptr(
            hw, hw->ep[TB371FC_DWC3_EP0_IN].active_trb_pa, sizeof(tb371fc_dwc3_trb_t));
        assert((strb->ctrl & (0x3fu << 4)) == TB371FC_DWC3_TRB_CTL_CONTROL_STATUS3);
        strb->ctrl &= ~TB371FC_DWC3_TRB_HWO;
        hw->ep[TB371FC_DWC3_EP0_IN].active = 0u;
        sim_push_ep_event(hw, TB371FC_DWC3_EP0_IN, TB371FC_DWC3_DEPEVT_XFERCOMPLETE, 0u);
        assert(tb371fc_usb_cdc_poll(dev, 8u) == TB371FC_USB_OK);
        if (out_actual) *out_actual = xlen;
        return 0;
    }
}

/* Host helper: drain all queued Bulk-IN packets into hw->host_rx. */
static void host_drain_bulk_in(sim_usb_hw_t *hw, tb371fc_usb_cdc_t *dev) {
    for (unsigned int guard = 0u; guard < 128u; ++guard) {
        assert(tb371fc_usb_cdc_poll(dev, 8u) == TB371FC_USB_OK);
        if (!hw->ep[TB371FC_DWC3_EP_BULK_IN].active) {
            break;
        }
        tb371fc_dwc3_trb_t *trb = (tb371fc_dwc3_trb_t *)sim_dma_ptr(
            hw, hw->ep[TB371FC_DWC3_EP_BULK_IN].active_trb_pa, sizeof(tb371fc_dwc3_trb_t));
        assert((trb->ctrl & TB371FC_DWC3_TRB_HWO) != 0u);
        assert((trb->ctrl & (0x3fu << 4)) == TB371FC_DWC3_TRB_CTL_NORMAL);
        uint32_t len = trb->size & 0x00ffffffu;
        assert(len > 0u && len <= TB371FC_USB_CDC_BULK_MPS_HS);
        assert(hw->host_rx_len + len <= sizeof(hw->host_rx));
        uint64_t bpa = ((uint64_t)trb->bph << 32) | trb->bpl;
        memcpy(hw->host_rx + hw->host_rx_len, sim_dma_ptr(hw, bpa, len), len);
        hw->host_rx_len += len;
        ++hw->host_bulk_packets;
        trb->size = 0u;
        trb->ctrl &= ~TB371FC_DWC3_TRB_HWO;
        hw->ep[TB371FC_DWC3_EP_BULK_IN].active = 0u;
        sim_push_ep_event(hw, TB371FC_DWC3_EP_BULK_IN, TB371FC_DWC3_DEPEVT_XFERCOMPLETE, 0u);
    }
}

static void init_sim_hw(sim_usb_hw_t *hw, tb371fc_usb_cdc_dma_t *dma, uint64_t dma_pa) {
    memset(hw, 0, sizeof(*hw));
    hw->dma = dma;
    hw->dma_pa = dma_pa;
    hw->snpsid = 0x5533310au;
    hw->gcc_gdscr = TB371FC_GCC_GDSCR_SW_COLLAPSE;
    for (int i = 0; i < 5; ++i) hw->gcc_cbcr[i] = TB371FC_GCC_CBCR_CLK_OFF;
    hw->dsts = TB371FC_DWC3_DCFG_HIGHSPEED;
}

static tb371fc_usb_cdc_config_t make_cfg(sim_usb_hw_t *hw, uint8_t crlf) {
    tb371fc_usb_cdc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.dwc3.ctx = hw;
    cfg.dwc3.read32 = sim_dwc3_rd;
    cfg.dwc3.write32 = sim_dwc3_wr;
    cfg.dwc3.delay_us = sim_delay;
    cfg.hsphy.ctx = hw;
    cfg.hsphy.read32 = sim_hsphy_rd;
    cfg.hsphy.write32 = sim_hsphy_wr;
    cfg.hsphy.delay_us = sim_delay;
    cfg.gcc.ctx = hw;
    cfg.gcc.read32 = sim_gcc_rd;
    cfg.gcc.write32 = sim_gcc_wr;
    cfg.gcc.delay_us = sim_delay;
    cfg.dma = hw->dma;
    cfg.dma_pa = hw->dma_pa;
    cfg.poll_budget = 64u;
    cfg.preserve_bootloader_phy = 0u;
    cfg.crlf_expand = crlf;
    return cfg;
}

static void test_boot_arg_gating(void) {
    assert(tb371fc_usb_console_boot_arg_enabled(NULL) == 0);
    assert(tb371fc_usb_console_boot_arg_enabled("") == 0);
    assert(tb371fc_usb_console_boot_arg_enabled("debug=0x144 -v") == 0);
    assert(tb371fc_usb_console_boot_arg_enabled("tb371fc-usb-console=0") == 0);
    assert(tb371fc_usb_console_boot_arg_enabled("not-tb371fc-usb-console=1") == 0);
    assert(tb371fc_usb_console_boot_arg_enabled("tb371fc-usb-console=10") == 0);
    assert(tb371fc_usb_console_boot_arg_enabled("tb371fc-usb-console=1") == 1);
    assert(tb371fc_usb_console_boot_arg_enabled("debug=0x144\ttb371fc-usb-console=1 -v") == 1);
    assert(tb371fc_usb_console_boot_arg_enabled("first-light-hang=3 tb371fc-usb-console=1") == 1);
}

static void test_full_cdc_acm_enumeration_and_tx_stream(void) {
    static alignas(64) tb371fc_usb_cdc_dma_t dma;
    const uint64_t dma_pa = 0x80400000ULL;
    sim_usb_hw_t hw;
    tb371fc_usb_cdc_t dev;

    init_sim_hw(&hw, &dma, dma_pa);
    tb371fc_usb_cdc_config_t cfg = make_cfg(&hw, 1u);
    assert(tb371fc_usb_cdc_init(&dev, &cfg) == TB371FC_USB_OK);

    /* Verify SM8250 GCC, QSCRATCH UTMI-as-pipe-clk, HS PHY, and DWC3 state. */
    assert((hw.gcc_gdscr & TB371FC_GCC_GDSCR_PWR_ON) != 0u);
    for (int i = 0; i < 5; ++i) assert((hw.gcc_cbcr[i] & TB371FC_GCC_CBCR_CLK_OFF) == 0u);
    assert((hw.qscratch_gcfg & TB371FC_QSCRATCH_GCFG_PIPE_UTMI_CLK_SEL) != 0u);
    assert((hw.qscratch_gcfg & TB371FC_QSCRATCH_GCFG_PIPE_UTMI_CLK_DIS) == 0u);
    assert(hw.hsphy_por_seen == 1);
    assert((hw.hsphy_regs[TB371FC_HSPHY_UTMI_CTRL5 / 4u] & TB371FC_HSPHY_UTMI_CTRL5_POR) == 0u);
    assert((hw.hsphy_regs[TB371FC_HSPHY_UTMI_CTRL0 / 4u] & TB371FC_HSPHY_UTMI_CTRL0_SLEEPM) != 0u);
    assert((hw.dctl & TB371FC_DWC3_DCTL_RUN_STOP) != 0u);
    assert((hw.gctl & TB371FC_DWC3_GCTL_PRTCAP_MASK) == TB371FC_DWC3_GCTL_PRTCAP_DEVICE);

    /* Enqueue early boot banner BEFORE host even connects (must buffer cleanly). */
    tb371fc_usb_console_attach(&dev);
    const char *early = "[0.001] LEVEL 0 arm_init entered\n";
    for (const char *p = early; *p; ++p) {
        tb371fc_usb_console_pe_kputc(*p);
    }
    assert(dev.tx_count == strlen(early) + 1u); /* \n -> \r\n */
    assert(dev.tx_in_flight == 0u);

    /* Host attaches: USBRST + CONNECTDONE (High-Speed). */
    sim_push_dev_event(&hw, TB371FC_DWC3_DEVT_USBRST);
    sim_push_dev_event(&hw, TB371FC_DWC3_DEVT_CONNECTDONE);
    assert(tb371fc_usb_cdc_poll(&dev, 8u) == TB371FC_USB_OK);
    assert(dev.connected == 1u && dev.high_speed == 1u && dev.bulk_in_mps == 512u);

    /* 1. GET_DESCRIPTOR(Device, 18) */
    uint8_t buf[128];
    size_t got = 0u;
    const uint8_t req_get_dev[8] = {0x80u, 0x06u, 0x00u, 0x01u, 0x00u, 0x00u, 18u, 0u};
    assert(host_control_xfer(&hw, &dev, req_get_dev, buf, sizeof(buf), &got) == 0);
    assert(got == 18u && buf[0] == 18u && buf[1] == 0x01u);
    assert(buf[2] == 0x00u && buf[3] == 0x02u); /* USB 2.0 */
    assert(buf[4] == 0x02u);                    /* CDC class */
    assert(buf[7] == 64u);                      /* EP0 MPS 64 */
    assert((uint16_t)(buf[8] | (buf[9] << 8)) == TB371FC_USB_CDC_VID);
    assert((uint16_t)(buf[10] | (buf[11] << 8)) == TB371FC_USB_CDC_PID);

    /* 2. SET_ADDRESS(7) */
    const uint8_t req_set_addr[8] = {0x00u, 0x05u, 7u, 0x00u, 0x00u, 0x00u, 0u, 0u};
    assert(host_control_xfer(&hw, &dev, req_set_addr, NULL, 0u, &got) == 0);
    assert(dev.dev_addr == 7u);
    assert(((hw.dcfg & TB371FC_DWC3_DCFG_DEVADDR_MASK) >> TB371FC_DWC3_DCFG_DEVADDR_SHIFT) == 7u);

    /* 3. GET_DESCRIPTOR(Configuration, 67) & full descriptor chain walk */
    const uint8_t req_get_cfg[8] = {0x80u, 0x06u, 0x00u, 0x02u, 0x00u, 0x00u, 67u, 0u};
    assert(host_control_xfer(&hw, &dev, req_get_cfg, buf, sizeof(buf), &got) == 0);
    assert(got == 67u && buf[0] == 9u && buf[1] == 0x02u);
    assert((uint16_t)(buf[2] | (buf[3] << 8)) == 67u);
    assert(buf[4] == 2u); /* 2 interfaces: Comm + Data */
    size_t pos = 0u;
    int seen_comm_if = 0, seen_data_if = 0, seen_acm = 0, seen_bulk_in = 0, seen_intr_in = 0;
    while (pos < got) {
        uint8_t dlen = buf[pos];
        uint8_t dtype = buf[pos + 1u];
        assert(dlen >= 2u && pos + dlen <= got);
        if (dtype == 0x04u) {
            if (buf[pos + 5u] == 0x02u && buf[pos + 6u] == 0x02u) seen_comm_if = 1;
            if (buf[pos + 5u] == 0x0au) seen_data_if = 1;
        } else if (dtype == 0x24u && buf[pos + 2u] == 0x02u) {
            seen_acm = 1;
        } else if (dtype == 0x05u) {
            uint8_t ep_addr = buf[pos + 2u];
            uint16_t mps = (uint16_t)(buf[pos + 4u] | (buf[pos + 5u] << 8));
            if (ep_addr == 0x81u && buf[pos + 3u] == 0x02u && mps == 512u) seen_bulk_in = 1;
            if (ep_addr == 0x82u && buf[pos + 3u] == 0x03u && mps == 16u) seen_intr_in = 1;
        }
        pos += dlen;
    }
    assert(pos == got && seen_comm_if && seen_data_if && seen_acm && seen_bulk_in && seen_intr_in);

    /* 4. GET_DESCRIPTOR(String 2 = "TB371FC USB Console") */
    const uint8_t req_get_str2[8] = {0x80u, 0x06u, 0x02u, 0x03u, 0x09u, 0x04u, 64u, 0u};
    assert(host_control_xfer(&hw, &dev, req_get_str2, buf, sizeof(buf), &got) == 0);
    assert(got == 2u + 19u * 2u && buf[1] == 0x03u);
    char decoded_prod[32] = {0};
    for (size_t i = 0u; i < 19u; ++i) decoded_prod[i] = (char)buf[2u + i * 2u];
    assert(strcmp(decoded_prod, "TB371FC USB Console") == 0);

    /* 5. SET_CONFIGURATION(1) -> enables Bulk-IN and immediately kicks buffered log! */
    const uint8_t req_set_cfg[8] = {0x00u, 0x09u, 1u, 0x00u, 0x00u, 0x00u, 0u, 0u};
    assert(host_control_xfer(&hw, &dev, req_set_cfg, NULL, 0u, &got) == 0);
    assert(dev.configured == 1u);
    assert((hw.dalepena & (1u << TB371FC_DWC3_EP_BULK_IN)) != 0u);
    assert((hw.dalepena & (1u << TB371FC_DWC3_EP_INTR_IN)) != 0u);

    /* 6. CDC SET_LINE_CODING (921600 8N1) + GET_LINE_CODING + SET_CONTROL_LINE_STATE */
    uint8_t lc_out[7] = {0x00u, 0x10u, 0x0eu, 0x00u, 0u, 0u, 8u}; /* 921600 LE */
    const uint8_t req_set_lc[8] = {0x21u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 7u, 0u};
    assert(host_control_xfer(&hw, &dev, req_set_lc, lc_out, 7u, &got) == 0);
    assert(dev.line_coding.dw_dte_rate == 921600u);

    uint8_t lc_in[7] = {0};
    const uint8_t req_get_lc[8] = {0xa1u, 0x21u, 0x00u, 0x00u, 0x00u, 0x00u, 7u, 0u};
    assert(host_control_xfer(&hw, &dev, req_get_lc, lc_in, 7u, &got) == 0);
    assert(got == 7u && memcmp(lc_in, lc_out, 7u) == 0);

    const uint8_t req_set_cls[8] = {0x21u, 0x22u, 0x03u, 0x00u, 0x00u, 0x00u, 0u, 0u};
    assert(host_control_xfer(&hw, &dev, req_set_cls, NULL, 0u, &got) == 0);
    assert(dev.control_line_state == 0x03u);

    /* 7. Stream multi-packet kernel console output (> 1200 bytes -> 3+ Bulk-IN packets). */
    char expected[4096];
    size_t exp_len = 0u;
    const char *early_crlf = "[0.001] LEVEL 0 arm_init entered\r\n";
    memcpy(expected + exp_len, early_crlf, strlen(early_crlf));
    exp_len += strlen(early_crlf);

    for (int line = 0; line < 30; ++line) {
        char msg[64];
        int n = snprintf(msg, sizeof(msg), "[0.%03d] vnguard stage %02d successfully\n", line + 10, line);
        assert(n > 0);
        tb371fc_usb_cdc_write(&dev, msg, (size_t)n);
        for (int k = 0; k < n; ++k) {
            if (msg[k] == '\n') expected[exp_len++] = '\r';
            expected[exp_len++] = msg[k];
        }
        host_drain_bulk_in(&hw, &dev);
    }
    host_drain_bulk_in(&hw, &dev);

    assert(hw.host_rx_len == exp_len);
    assert(memcmp(hw.host_rx, expected, exp_len) == 0);
    assert(hw.host_bulk_packets >= 3u);
    assert(dev.tx_bytes_sent == exp_len);
    assert(dev.tx_dropped_bytes == 0u);
    assert(dev.tx_count == 0u && dev.tx_in_flight == 0u);

    /* 8. Unsupported EP0 request -> STALL and recover cleanly back to Setup. */
    const uint8_t req_bad[8] = {0x80u, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 4u, 0u};
    assert(host_control_xfer(&hw, &dev, req_bad, buf, 4u, &got) == -1);
    assert(dev.ep0_stall_count == 1u);
    assert(hw.ep[TB371FC_DWC3_EP0_OUT].active == 1u);

    /* 9. Mid-stream USB bus reset recovers cleanly and resumes TX after re-config. */
    sim_push_dev_event(&hw, TB371FC_DWC3_DEVT_USBRST);
    sim_push_dev_event(&hw, TB371FC_DWC3_DEVT_CONNECTDONE);
    assert(tb371fc_usb_cdc_poll(&dev, 8u) == TB371FC_USB_OK);
    assert(dev.configured == 0u && dev.dev_addr == 0u && dev.bus_reset_count == 2u);
    assert(host_control_xfer(&hw, &dev, req_set_cfg, NULL, 0u, &got) == 0);
    assert(dev.configured == 1u);
    hw.host_rx_len = 0u;
    const char *after = "post-reset OK\n";
    tb371fc_usb_cdc_write(&dev, after, strlen(after));
    host_drain_bulk_in(&hw, &dev);
    assert(hw.host_rx_len == strlen("post-reset OK\r\n"));
    assert(memcmp(hw.host_rx, "post-reset OK\r\n", hw.host_rx_len) == 0);

    tb371fc_usb_console_attach(NULL);
}

static void test_watchdog_safety_and_fault_bounds(void) {
    static alignas(64) tb371fc_usb_cdc_dma_t dma;
    const uint64_t dma_pa = 0x80500000ULL;
    sim_usb_hw_t hw;
    tb371fc_usb_cdc_t dev;

    /* A. Disconnected host: writing > ring size never blocks, drops oldest cleanly. */
    init_sim_hw(&hw, &dma, dma_pa);
    tb371fc_usb_cdc_config_t cfg = make_cfg(&hw, 0u);
    assert(tb371fc_usb_cdc_init(&dev, &cfg) == TB371FC_USB_OK);
    for (unsigned int i = 0u; i < TB371FC_USB_CDC_TX_RING_BYTES + 256u; ++i) {
        tb371fc_usb_cdc_putc(&dev, (char)('A' + (i % 26u)));
    }
    assert(dev.tx_count == TB371FC_USB_CDC_TX_RING_BYTES);
    assert(dev.tx_dropped_bytes == 256u);
    uint32_t delays_before = hw.delay_calls;
    assert(tb371fc_usb_cdc_flush(&dev, 16u) == TB371FC_USB_ERR_TIMEOUT);
    assert(hw.delay_calls - delays_before == 16u);

    /* B. Stuck CSFTRST: init fails in bounded poll_budget, never loops forever. */
    init_sim_hw(&hw, &dma, dma_pa);
    hw.stick_csftrst = 1;
    cfg = make_cfg(&hw, 0u);
    cfg.poll_budget = 32u;
    assert(tb371fc_usb_cdc_init(&dev, &cfg) == TB371FC_USB_ERR_TIMEOUT);
    assert(dev.initialized == 0u && dev.faulted == 1u && dev.poll_timeouts == 1u);

    /* C. Stuck DEPCMD.CMDACT: init fails in bounded poll_budget. */
    init_sim_hw(&hw, &dma, dma_pa);
    hw.stick_cmdact = 1;
    cfg = make_cfg(&hw, 0u);
    cfg.poll_budget = 16u;
    assert(tb371fc_usb_cdc_init(&dev, &cfg) == TB371FC_USB_ERR_TIMEOUT);
    assert(dev.faulted == 1u && dev.poll_timeouts == 1u);

    /* D. Invalid GSNPSID rejected as ENODEV. */
    init_sim_hw(&hw, &dma, dma_pa);
    hw.snpsid = 0xffffffffu;
    cfg = make_cfg(&hw, 0u);
    assert(tb371fc_usb_cdc_init(&dev, &cfg) == TB371FC_USB_ERR_NODEV);

    /* E. Unaligned DMA PA rejected as EINVAL. */
    init_sim_hw(&hw, &dma, dma_pa + 4u);
    cfg = make_cfg(&hw, 0u);
    assert(tb371fc_usb_cdc_init(&dev, &cfg) == TB371FC_USB_ERR_INVAL);
}

int main(void) {
    test_boot_arg_gating();
    test_full_cdc_acm_enumeration_and_tx_stream();
    test_watchdog_safety_and_fault_bounds();
    puts("PASS: TB371FC USB1 HS DWC3 CDC-ACM polling console suite");
    return 0;
}
