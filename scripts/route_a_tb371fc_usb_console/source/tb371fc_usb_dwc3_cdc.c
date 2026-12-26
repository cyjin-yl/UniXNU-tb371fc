/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, zero-allocation, pure-polling SM8250 USB1 High-Speed DWC3
 * CDC-ACM TX-only kernel serial console driver for Lenovo TB371FC.
 */
#include "tb371fc_usb_dwc3_cdc.h"

#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE

#include <stddef.h>
#include <string.h>

/* USB 2.0 Standard Requests */
#define USB_REQ_GET_STATUS        0x00u
#define USB_REQ_CLEAR_FEATURE     0x01u
#define USB_REQ_SET_ADDRESS       0x05u
#define USB_REQ_GET_DESCRIPTOR    0x06u
#define USB_REQ_GET_CONFIGURATION 0x08u
#define USB_REQ_SET_CONFIGURATION 0x09u
#define USB_REQ_GET_INTERFACE     0x0au
#define USB_REQ_SET_INTERFACE     0x0bu

/* USB Descriptor Types */
#define USB_DT_DEVICE             0x01u
#define USB_DT_CONFIG             0x02u
#define USB_DT_STRING             0x03u
#define USB_DT_DEVICE_QUALIFIER   0x06u
#define USB_DT_OTHER_SPEED_CONFIG 0x07u

/* USB CDC-ACM Class Requests */
#define USB_CDC_REQ_SET_LINE_CODING        0x20u
#define USB_CDC_REQ_GET_LINE_CODING        0x21u
#define USB_CDC_REQ_SET_CONTROL_LINE_STATE 0x22u
#define USB_CDC_REQ_SEND_BREAK             0x23u

#define USB_REQ_TYPE_MASK         0x60u
#define USB_REQ_TYPE_STANDARD     0x00u
#define USB_REQ_TYPE_CLASS        0x20u
#define USB_REQ_DIR_IN            0x80u

static tb371fc_usb_cdc_t *g_console_dev = NULL;

/* ---------- Low-level MMIO & cache helpers ---------- */

static inline uint32_t mmio_rd(const tb371fc_usb_mmio_ops_t *ops, uint32_t off) {
    return ops->read32(ops->ctx, off);
}

static inline void mmio_wr(const tb371fc_usb_mmio_ops_t *ops, uint32_t off, uint32_t val) {
    ops->write32(ops->ctx, off, val);
    if (ops->barrier != NULL) {
        ops->barrier(ops->ctx);
    }
}

static inline void mmio_delay(const tb371fc_usb_mmio_ops_t *ops, unsigned int us) {
    if (ops->delay_us != NULL) {
        ops->delay_us(ops->ctx, us);
    }
}

static inline void dma_clean(const tb371fc_usb_cdc_t *dev, const void *ptr, size_t len) {
    if (dev->cfg.dwc3.cache_clean != NULL) {
        dev->cfg.dwc3.cache_clean(dev->cfg.dwc3.ctx, ptr, len);
    }
    if (dev->cfg.dwc3.barrier != NULL) {
        dev->cfg.dwc3.barrier(dev->cfg.dwc3.ctx);
    }
}

static inline void dma_invalidate(const tb371fc_usb_cdc_t *dev, void *ptr, size_t len) {
    if (dev->cfg.dwc3.cache_invalidate != NULL) {
        dev->cfg.dwc3.cache_invalidate(dev->cfg.dwc3.ctx, ptr, len);
    }
}

static inline uint64_t dma_addr_of(const tb371fc_usb_cdc_t *dev, size_t offset) {
    return dev->cfg.dma_pa + (uint64_t)offset;
}

static inline uint32_t dwc3_rd(const tb371fc_usb_cdc_t *dev, uint32_t off) {
    return mmio_rd(&dev->cfg.dwc3, off);
}

static inline void dwc3_wr(const tb371fc_usb_cdc_t *dev, uint32_t off, uint32_t val) {
    mmio_wr(&dev->cfg.dwc3, off, val);
}

static inline int is_ws(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* ---------- Boot-arg parser (default OFF) ---------- */

int tb371fc_usb_console_boot_arg_enabled(const char *cmdline) {
    static const char key[] = "tb371fc-usb-console=1";
    const size_t klen = sizeof(key) - 1u;
    if (cmdline == NULL) {
        return 0;
    }
    const char *p = cmdline;
    while (*p != '\0') {
        while (*p != '\0' && is_ws(*p)) {
            ++p;
        }
        const char *tok = p;
        while (*p != '\0' && !is_ws(*p)) {
            ++p;
        }
        if ((size_t)(p - tok) == klen && memcmp(tok, key, klen) == 0) {
            return 1;
        }
    }
    return 0;
}

/* ---------- USB 2.0 + CDC-ACM Descriptors ---------- */

static const uint8_t kDeviceDescriptor[18] = {
    18u,                                /* bLength */
    USB_DT_DEVICE,                      /* bDescriptorType */
    0x00u, 0x02u,                       /* bcdUSB = 2.00 */
    0x02u,                              /* bDeviceClass = CDC */
    0x00u,                              /* bDeviceSubClass */
    0x00u,                              /* bDeviceProtocol */
    64u,                                /* bMaxPacketSize0 */
    (uint8_t)(TB371FC_USB_CDC_VID & 0xffu),
    (uint8_t)(TB371FC_USB_CDC_VID >> 8),
    (uint8_t)(TB371FC_USB_CDC_PID & 0xffu),
    (uint8_t)(TB371FC_USB_CDC_PID >> 8),
    0x00u, 0x01u,                       /* bcdDevice = 1.00 */
    1u,                                 /* iManufacturer */
    2u,                                 /* iProduct */
    3u,                                 /* iSerialNumber */
    1u,                                 /* bNumConfigurations */
};

static const uint8_t kDeviceQualifierDescriptor[10] = {
    10u,                                /* bLength */
    USB_DT_DEVICE_QUALIFIER,            /* bDescriptorType */
    0x00u, 0x02u,                       /* bcdUSB = 2.00 */
    0x02u,                              /* bDeviceClass = CDC */
    0x00u,                              /* bDeviceSubClass */
    0x00u,                              /* bDeviceProtocol */
    64u,                                /* bMaxPacketSize0 */
    1u,                                 /* bNumConfigurations */
    0u,                                 /* bReserved */
};

static size_t build_config_descriptor(uint8_t *out, uint8_t desc_type, uint16_t bulk_mps) {
    /* 9 + 9 + 5 + 5 + 4 + 5 + 7 + 9 + 7 + 7 = 67 bytes */
    const uint8_t cfg[67] = {
        /* Configuration Descriptor (9) */
        9u, desc_type, 67u, 0u, 2u, 1u, 0u, 0xc0u, 0u,
        /* Interface 0: CDC Communication Class / ACM (9) */
        9u, 0x04u, 0u, 0u, 1u, 0x02u, 0x02u, 0x00u, 0u,
        /* CDC Header Functional Descriptor (5) */
        5u, 0x24u, 0x00u, 0x10u, 0x01u,
        /* CDC Call Management Functional Descriptor (5) */
        5u, 0x24u, 0x01u, 0x00u, 1u,
        /* CDC ACM Functional Descriptor (4): supports Line Coding + Control Line State */
        4u, 0x24u, 0x02u, 0x02u,
        /* CDC Union Functional Descriptor (5): control=0, data=1 */
        5u, 0x24u, 0x06u, 0u, 1u,
        /* Endpoint 0x82: Interrupt IN (7) */
        7u, 0x05u, 0x82u, 0x03u, 16u, 0u, 9u,
        /* Interface 1: CDC Data Class (9) */
        9u, 0x04u, 1u, 0u, 2u, 0x0au, 0x00u, 0x00u, 0u,
        /* Endpoint 0x81: Bulk IN (7) */
        7u, 0x05u, 0x81u, 0x02u, (uint8_t)(bulk_mps & 0xffu), (uint8_t)(bulk_mps >> 8), 0u,
        /* Endpoint 0x01: Bulk OUT (7, TX-only: kept un-armed) */
        7u, 0x05u, 0x01u, 0x02u, (uint8_t)(bulk_mps & 0xffu), (uint8_t)(bulk_mps >> 8), 0u,
    };
    memcpy(out, cfg, sizeof(cfg));
    return sizeof(cfg);
}

static size_t build_string_descriptor(uint8_t *out, size_t cap, uint8_t index) {
    if (index == 0u) {
        if (cap < 4u) return 0u;
        out[0] = 4u;
        out[1] = USB_DT_STRING;
        out[2] = 0x09u;
        out[3] = 0x04u;
        return 4u;
    }
    const char *s = NULL;
    if (index == 1u) {
        s = "UniXNU";
    } else if (index == 2u) {
        s = "TB371FC USB Console";
    } else if (index == 3u) {
        s = "TB371FC-0";
    } else {
        return 0u;
    }
    size_t slen = strlen(s);
    size_t total = 2u + slen * 2u;
    if (total > cap || total > 254u) {
        return 0u;
    }
    out[0] = (uint8_t)total;
    out[1] = USB_DT_STRING;
    for (size_t i = 0u; i < slen; ++i) {
        out[2u + i * 2u] = (uint8_t)s[i];
        out[3u + i * 2u] = 0u;
    }
    return total;
}

/* ---------- SM8250 GCC / QSCRATCH / HS PHY Bringup ---------- */

static tb371fc_usb_status_t enable_gcc_branch(
    const tb371fc_usb_mmio_ops_t *gcc,
    uint32_t cbcr_off,
    uint32_t budget) {
    uint32_t v = mmio_rd(gcc, cbcr_off);
    mmio_wr(gcc, cbcr_off, v | TB371FC_GCC_CBCR_CLK_ENABLE);
    for (uint32_t i = 0u; i < budget; ++i) {
        if ((mmio_rd(gcc, cbcr_off) & TB371FC_GCC_CBCR_CLK_OFF) == 0u) {
            return TB371FC_USB_OK;
        }
        mmio_delay(gcc, 1u);
    }
    return TB371FC_USB_ERR_TIMEOUT;
}

static tb371fc_usb_status_t bringup_sm8250_clocks_and_phy(tb371fc_usb_cdc_t *dev) {
    const uint32_t budget = dev->cfg.poll_budget;

    if (!dev->cfg.preserve_bootloader_phy &&
        dev->cfg.gcc.read32 != NULL && dev->cfg.gcc.write32 != NULL) {
        const tb371fc_usb_mmio_ops_t *gcc = &dev->cfg.gcc;

        /* 1. Enable USB30_PRIM GDSC power domain. */
        uint32_t gdscr = mmio_rd(gcc, TB371FC_GCC_USB30_PRIM_GDSCR);
        mmio_wr(gcc, TB371FC_GCC_USB30_PRIM_GDSCR, gdscr & ~TB371FC_GCC_GDSCR_SW_COLLAPSE);
        int gdsc_ok = 0;
        for (uint32_t i = 0u; i < budget; ++i) {
            if ((mmio_rd(gcc, TB371FC_GCC_USB30_PRIM_GDSCR) & TB371FC_GCC_GDSCR_PWR_ON) != 0u) {
                gdsc_ok = 1;
                break;
            }
            mmio_delay(gcc, 1u);
        }
        if (!gdsc_ok) {
            return TB371FC_USB_ERR_TIMEOUT;
        }

        /* 2. De-assert USB30_PRIM and QUSB2PHY_PRIM resets if asserted. */
        mmio_wr(gcc, TB371FC_GCC_USB30_PRIM_BCR, 0u);
        mmio_wr(gcc, TB371FC_GCC_QUSB2PHY_PRIM_BCR, 0u);
        mmio_wr(gcc, TB371FC_GCC_USB_PHY_CFG_AHB2PHY_BCR, 0u);

        /* 3. Enable required USB1 clock branches (matches sm8250.dtsi usb_1). */
        const uint32_t branches[5] = {
            TB371FC_GCC_CFG_NOC_USB3_PRIM_AXI_CBCR,
            TB371FC_GCC_AGGRE_USB3_PRIM_AXI_CBCR,
            TB371FC_GCC_USB30_PRIM_MASTER_CBCR,
            TB371FC_GCC_USB30_PRIM_SLEEP_CBCR,
            TB371FC_GCC_USB30_PRIM_MOCK_UTMI_CBCR,
        };
        for (size_t i = 0u; i < 5u; ++i) {
            tb371fc_usb_status_t st = enable_gcc_branch(gcc, branches[i], budget);
            if (st != TB371FC_USB_OK) {
                return st;
            }
        }
    }

    /*
     * 4. QSCRATCH qcom,select-utmi-as-pipe-clk sequence (tb371fc-mainline DTS):
     *    USB1 is HS-only in peripheral mode, so route UTMI clock to pipe_clk.
     */
    {
        uint32_t gcfg = dwc3_rd(dev, TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_GENERAL_CFG);
        gcfg |= TB371FC_QSCRATCH_GCFG_PIPE_UTMI_CLK_DIS;
        dwc3_wr(dev, TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_GENERAL_CFG, gcfg);
        mmio_delay(&dev->cfg.dwc3, 1u);
        gcfg |= TB371FC_QSCRATCH_GCFG_PIPE_UTMI_CLK_SEL |
                TB371FC_QSCRATCH_GCFG_PIPE3_PHYSTATUS_SW;
        dwc3_wr(dev, TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_GENERAL_CFG, gcfg);
        mmio_delay(&dev->cfg.dwc3, 1u);
        gcfg &= ~TB371FC_QSCRATCH_GCFG_PIPE_UTMI_CLK_DIS;
        dwc3_wr(dev, TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_GENERAL_CFG, gcfg);

        /* Assert software VBUS valid override for HS peripheral operation. */
        uint32_t hsctrl = dwc3_rd(dev, TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_HS_PHY_CTRL);
        hsctrl |= TB371FC_QSCRATCH_HS_UTMI_OTG_VBUS_VALID | TB371FC_QSCRATCH_HS_SW_SESSVLD_SEL;
        dwc3_wr(dev, TB371FC_USB1_QSCRATCH_OFF + TB371FC_QSCRATCH_HS_PHY_CTRL, hsctrl);
    }

    /* 5. Optional SNPS 7nm Femto v2 HS PHY bringup (0x088e3000). */
    if (!dev->cfg.preserve_bootloader_phy &&
        dev->cfg.hsphy.read32 != NULL && dev->cfg.hsphy.write32 != NULL) {
        const tb371fc_usb_mmio_ops_t *phy = &dev->cfg.hsphy;
        mmio_wr(phy, TB371FC_HSPHY_UTMI_CTRL0, TB371FC_HSPHY_UTMI_CTRL0_SLEEPM);
        mmio_wr(phy, TB371FC_HSPHY_UTMI_CTRL5, TB371FC_HSPHY_UTMI_CTRL5_POR);
        mmio_wr(phy, TB371FC_HSPHY_HS_PHY_CTRL_COMMON0,
                TB371FC_HSPHY_COMMON0_FSEL_19P2MHZ | TB371FC_HSPHY_COMMON0_RETENABLEN);
        mmio_wr(phy, TB371FC_HSPHY_HS_PHY_CTRL_COMMON1,
                TB371FC_HSPHY_COMMON1_VBUSVLDEXTSEL0 | TB371FC_HSPHY_COMMON1_PLLBTUNE);
        mmio_wr(phy, TB371FC_HSPHY_HS_PHY_CTRL_COMMON2, TB371FC_HSPHY_COMMON2_VREGBYPASS);
        mmio_wr(phy, TB371FC_HSPHY_HS_PHY_CTRL1, TB371FC_HSPHY_CTRL1_VBUSVLDEXT0);
        mmio_wr(phy, TB371FC_HSPHY_HS_PHY_CTRL2,
                TB371FC_HSPHY_CTRL2_SUSPEND_N | TB371FC_HSPHY_CTRL2_SUSPEND_N_SEL);
        mmio_wr(phy, TB371FC_HSPHY_REFCLK_SEL, TB371FC_HSPHY_REFCLK_SEL_DEFAULT);
        mmio_wr(phy, TB371FC_HSPHY_CFG0, TB371FC_HSPHY_CFG0_UTMI_PHY_OVERRIDE);
        mmio_delay(phy, 20u);
        mmio_wr(phy, TB371FC_HSPHY_UTMI_CTRL5, 0u);
        mmio_delay(phy, 20u);
    }

    return TB371FC_USB_OK;
}

/* ---------- DWC3 Endpoint Command & TRB Submission ---------- */

static tb371fc_usb_status_t dwc3_ep_cmd(
    tb371fc_usb_cdc_t *dev,
    uint8_t ep,
    uint32_t cmd,
    uint32_t par0,
    uint32_t par1,
    uint32_t par2,
    uint32_t *out_cmd_reg) {
    dwc3_wr(dev, TB371FC_DWC3_DEPCMDPAR2(ep), par2);
    dwc3_wr(dev, TB371FC_DWC3_DEPCMDPAR1(ep), par1);
    dwc3_wr(dev, TB371FC_DWC3_DEPCMDPAR0(ep), par0);
    dwc3_wr(dev, TB371FC_DWC3_DEPCMD(ep), cmd | TB371FC_DWC3_DEPCMD_CMDACT);

    const uint32_t budget = dev->cfg.poll_budget;
    for (uint32_t i = 0u; i < budget; ++i) {
        uint32_t reg = dwc3_rd(dev, TB371FC_DWC3_DEPCMD(ep));
        if ((reg & TB371FC_DWC3_DEPCMD_CMDACT) == 0u) {
            if (out_cmd_reg != NULL) {
                *out_cmd_reg = reg;
            }
            uint32_t status = (reg >> TB371FC_DWC3_DEPCMD_STATUS_SHIFT) &
                              TB371FC_DWC3_DEPCMD_STATUS_MASK;
            return (status == 0u) ? TB371FC_USB_OK : TB371FC_USB_ERR_IO;
        }
        mmio_delay(&dev->cfg.dwc3, 1u);
    }
    ++dev->poll_timeouts;
    dev->faulted = 1u;
    return TB371FC_USB_ERR_TIMEOUT;
}

static tb371fc_usb_status_t dwc3_configure_ep(
    tb371fc_usb_cdc_t *dev,
    uint8_t phys_ep,
    uint32_t ep_type_bits,
    uint16_t mps,
    uint8_t fifo_num,
    uint32_t action_bits,
    int enable_not_ready) {
    uint32_t par0 = ep_type_bits |
                    TB371FC_DWC3_DEPCFG_MPS(mps) |
                    TB371FC_DWC3_DEPCFG_FIFO_NUM(fifo_num) |
                    action_bits;
    uint32_t par1 = TB371FC_DWC3_DEPCFG_XFER_COMPLETE_EN |
                    TB371FC_DWC3_DEPCFG_EP_NUMBER(phys_ep);
    if (enable_not_ready) {
        par1 |= TB371FC_DWC3_DEPCFG_XFER_NOT_READY_EN;
    }
    tb371fc_usb_status_t st = dwc3_ep_cmd(
        dev, phys_ep, TB371FC_DWC3_DEPCMD_SETEPCONFIG, par0, par1, 0u, NULL);
    if (st != TB371FC_USB_OK) {
        return st;
    }
    if (action_bits == TB371FC_DWC3_DEPCFG_ACTION_INIT) {
        st = dwc3_ep_cmd(
            dev, phys_ep, TB371FC_DWC3_DEPCMD_SETTRANSFRESOURCE, 1u, 0u, 0u, NULL);
    }
    return st;
}

static tb371fc_usb_status_t dwc3_start_ep0_trb(
    tb371fc_usb_cdc_t *dev,
    uint8_t phys_ep,
    uint64_t buf_pa,
    uint32_t len,
    uint32_t trb_ctl) {
    tb371fc_dwc3_trb_t *trb = &dev->cfg.dma->ep0_trb;
    trb->bpl = (uint32_t)(buf_pa & 0xffffffffu);
    trb->bph = (uint32_t)(buf_pa >> 32);
    trb->size = len & 0x00ffffffu;
    trb->ctrl = trb_ctl | TB371FC_DWC3_TRB_HWO | TB371FC_DWC3_TRB_LST | TB371FC_DWC3_TRB_IOC;
    dma_clean(dev, trb, sizeof(*trb));

    uint64_t trb_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, ep0_trb));
    return dwc3_ep_cmd(
        dev,
        phys_ep,
        TB371FC_DWC3_DEPCMD_STARTTRANSFER,
        (uint32_t)(trb_pa >> 32),
        (uint32_t)(trb_pa & 0xffffffffu),
        0u,
        NULL);
}

static tb371fc_usb_status_t dwc3_arm_ep0_setup(tb371fc_usb_cdc_t *dev) {
    dev->ep0_stage = (uint8_t)TB371FC_EP0_SETUP;
    dev->ep0_dir_in = 0u;
    dev->ep0_pending_set_line_coding = 0u;
    uint64_t setup_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, setup_buf));
    return dwc3_start_ep0_trb(
        dev, TB371FC_DWC3_EP0_OUT, setup_pa, 8u, TB371FC_DWC3_TRB_CTL_CONTROL_SETUP);
}

static tb371fc_usb_status_t dwc3_stall_ep0(tb371fc_usb_cdc_t *dev) {
    ++dev->ep0_stall_count;
    (void)dwc3_ep_cmd(dev, TB371FC_DWC3_EP0_OUT, TB371FC_DWC3_DEPCMD_SETSTALL, 0u, 0u, 0u, NULL);
    return dwc3_arm_ep0_setup(dev);
}

static tb371fc_usb_status_t dwc3_start_ep0_status(tb371fc_usb_cdc_t *dev, int three_stage, int in_dir) {
    uint8_t ep = in_dir ? TB371FC_DWC3_EP0_IN : TB371FC_DWC3_EP0_OUT;
    uint32_t ctl = three_stage ? TB371FC_DWC3_TRB_CTL_CONTROL_STATUS3
                               : TB371FC_DWC3_TRB_CTL_CONTROL_STATUS2;
    dev->ep0_stage = (uint8_t)(in_dir ? TB371FC_EP0_STATUS_IN : TB371FC_EP0_STATUS_OUT);
    uint64_t buf_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, ep0_buf));
    return dwc3_start_ep0_trb(dev, ep, buf_pa, 0u, ctl);
}

static tb371fc_usb_status_t dwc3_enable_data_endpoints(tb371fc_usb_cdc_t *dev) {
    const uint16_t bulk_mps = (uint16_t)dev->bulk_in_mps;

    /* DEPSTARTCFG with XferRscIdx = 2 for non-EP0 endpoints (Synopsys DWC3 spec). */
    tb371fc_usb_status_t st = dwc3_ep_cmd(
        dev,
        TB371FC_DWC3_EP0_OUT,
        TB371FC_DWC3_DEPCMD_STARTCFG | (2u << TB371FC_DWC3_DEPCMD_PARAM_SHIFT),
        0u, 0u, 0u, NULL);
    if (st != TB371FC_USB_OK) {
        return st;
    }

    /* Configure EP1-IN (phys 3, Bulk IN, TX FIFO 1) and EP2-IN (phys 5, Intr IN, TX FIFO 2). */
    st = dwc3_configure_ep(
        dev, TB371FC_DWC3_EP_BULK_IN, TB371FC_DWC3_DEPCFG_EP_TYPE_BULK,
        bulk_mps, 1u, TB371FC_DWC3_DEPCFG_ACTION_INIT, 0);
    if (st != TB371FC_USB_OK) {
        return st;
    }
    st = dwc3_configure_ep(
        dev, TB371FC_DWC3_EP_INTR_IN, TB371FC_DWC3_DEPCFG_EP_TYPE_INTR,
        16u, 2u, TB371FC_DWC3_DEPCFG_ACTION_INIT, 0);
    if (st != TB371FC_USB_OK) {
        return st;
    }

    uint32_t dalepena = dwc3_rd(dev, TB371FC_DWC3_DALEPENA);
    dalepena |= (1u << TB371FC_DWC3_EP_BULK_IN) | (1u << TB371FC_DWC3_EP_INTR_IN);
    dwc3_wr(dev, TB371FC_DWC3_DALEPENA, dalepena);
    return TB371FC_USB_OK;
}

static void dwc3_disable_data_endpoints(tb371fc_usb_cdc_t *dev) {
    if (dev->tx_in_flight && dev->bulk_in_rsc_idx != 0u) {
        uint32_t cmd = TB371FC_DWC3_DEPCMD_ENDTRANSFER |
                       TB371FC_DWC3_DEPCMD_HIPRI_FORCERM |
                       ((uint32_t)dev->bulk_in_rsc_idx << TB371FC_DWC3_DEPCMD_PARAM_SHIFT);
        (void)dwc3_ep_cmd(dev, TB371FC_DWC3_EP_BULK_IN, cmd, 0u, 0u, 0u, NULL);
    }
    dev->tx_in_flight = 0u;
    dev->tx_in_flight_len = 0u;
    dev->bulk_in_rsc_idx = 0u;
    dwc3_wr(dev, TB371FC_DWC3_DALEPENA,
            (1u << TB371FC_DWC3_EP0_OUT) | (1u << TB371FC_DWC3_EP0_IN));
}

/* ---------- Bulk-IN TX ring kick ---------- */

static void dwc3_kick_bulk_in(tb371fc_usb_cdc_t *dev) {
    if (!dev->initialized || !dev->configured || dev->tx_in_flight || dev->faulted ||
        dev->tx_count == 0u) {
        return;
    }
    uint32_t chunk = dev->tx_count;
    if (chunk > dev->bulk_in_mps) {
        chunk = dev->bulk_in_mps;
    }
    if (chunk > TB371FC_USB_CDC_BULK_MPS_HS) {
        chunk = TB371FC_USB_CDC_BULK_MPS_HS;
    }

    for (uint32_t i = 0u; i < chunk; ++i) {
        dev->cfg.dma->bulk_in_buf[i] = dev->tx_ring[dev->tx_tail];
        dev->tx_tail = (dev->tx_tail + 1u) % TB371FC_USB_CDC_TX_RING_BYTES;
    }
    dev->tx_count -= chunk;
    dma_clean(dev, dev->cfg.dma->bulk_in_buf, chunk);

    uint64_t buf_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, bulk_in_buf));
    tb371fc_dwc3_trb_t *trb = &dev->cfg.dma->bulk_in_trb;
    trb->bpl = (uint32_t)(buf_pa & 0xffffffffu);
    trb->bph = (uint32_t)(buf_pa >> 32);
    trb->size = chunk;
    trb->ctrl = TB371FC_DWC3_TRB_CTL_NORMAL |
                TB371FC_DWC3_TRB_HWO |
                TB371FC_DWC3_TRB_LST |
                TB371FC_DWC3_TRB_IOC;
    dma_clean(dev, trb, sizeof(*trb));

    uint64_t trb_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, bulk_in_trb));
    uint32_t cmd_reg = 0u;
    tb371fc_usb_status_t st = dwc3_ep_cmd(
        dev,
        TB371FC_DWC3_EP_BULK_IN,
        TB371FC_DWC3_DEPCMD_STARTTRANSFER,
        (uint32_t)(trb_pa >> 32),
        (uint32_t)(trb_pa & 0xffffffffu),
        0u,
        &cmd_reg);
    if (st == TB371FC_USB_OK) {
        dev->tx_in_flight = 1u;
        dev->tx_in_flight_len = chunk;
        dev->bulk_in_rsc_idx = (uint8_t)((cmd_reg >> TB371FC_DWC3_DEPCMD_PARAM_SHIFT) & 0x7fu);
    } else {
        dev->tx_dropped_bytes += chunk;
    }
}

/* ---------- EP0 USB 2.0 + CDC-ACM Setup Handler ---------- */

static tb371fc_usb_status_t handle_ep0_setup(tb371fc_usb_cdc_t *dev) {
    dma_invalidate(dev, dev->cfg.dma->setup_buf, 8u);
    const uint8_t *s = dev->cfg.dma->setup_buf;
    const uint8_t bmRequestType = s[0];
    const uint8_t bRequest = s[1];
    const uint16_t wValue = (uint16_t)s[2] | ((uint16_t)s[3] << 8);
    const uint16_t wIndex = (uint16_t)s[4] | ((uint16_t)s[5] << 8);
    const uint16_t wLength = (uint16_t)s[6] | ((uint16_t)s[7] << 8);
    (void)wIndex;

    ++dev->ep0_setup_count;
    dev->ep0_dir_in = (bmRequestType & USB_REQ_DIR_IN) != 0u ? 1u : 0u;
    dev->ep0_pending_set_line_coding = 0u;

    uint8_t *buf = dev->cfg.dma->ep0_buf;
    size_t resp_len = 0u;
    int handled = 0;

    if ((bmRequestType & USB_REQ_TYPE_MASK) == USB_REQ_TYPE_STANDARD) {
        switch (bRequest) {
        case USB_REQ_GET_DESCRIPTOR: {
            uint8_t dtype = (uint8_t)(wValue >> 8);
            uint8_t dindex = (uint8_t)(wValue & 0xffu);
            if (dtype == USB_DT_DEVICE) {
                memcpy(buf, kDeviceDescriptor, sizeof(kDeviceDescriptor));
                resp_len = sizeof(kDeviceDescriptor);
                handled = 1;
            } else if (dtype == USB_DT_CONFIG) {
                resp_len = build_config_descriptor(buf, USB_DT_CONFIG, (uint16_t)dev->bulk_in_mps);
                handled = 1;
            } else if (dtype == USB_DT_OTHER_SPEED_CONFIG) {
                uint16_t other_mps = dev->high_speed ? TB371FC_USB_CDC_BULK_MPS_FS
                                                     : TB371FC_USB_CDC_BULK_MPS_HS;
                resp_len = build_config_descriptor(buf, USB_DT_OTHER_SPEED_CONFIG, other_mps);
                handled = 1;
            } else if (dtype == USB_DT_DEVICE_QUALIFIER) {
                memcpy(buf, kDeviceQualifierDescriptor, sizeof(kDeviceQualifierDescriptor));
                resp_len = sizeof(kDeviceQualifierDescriptor);
                handled = 1;
            } else if (dtype == USB_DT_STRING) {
                resp_len = build_string_descriptor(buf, TB371FC_USB_CDC_EP0_BUF_BYTES, dindex);
                handled = (resp_len > 0u);
            }
            break;
        }
        case USB_REQ_SET_ADDRESS: {
            if (wValue <= 127u && wLength == 0u) {
                dev->dev_addr = (uint8_t)wValue;
                uint32_t dcfg = dwc3_rd(dev, TB371FC_DWC3_DCFG);
                dcfg &= ~TB371FC_DWC3_DCFG_DEVADDR_MASK;
                dcfg |= ((uint32_t)dev->dev_addr << TB371FC_DWC3_DCFG_DEVADDR_SHIFT);
                dwc3_wr(dev, TB371FC_DWC3_DCFG, dcfg);
                handled = 1;
            }
            break;
        }
        case USB_REQ_SET_CONFIGURATION: {
            uint8_t cfg_val = (uint8_t)(wValue & 0xffu);
            if (cfg_val == 0u) {
                dwc3_disable_data_endpoints(dev);
                dev->configured = 0u;
                handled = 1;
            } else if (cfg_val == 1u) {
                dwc3_disable_data_endpoints(dev);
                if (dwc3_enable_data_endpoints(dev) == TB371FC_USB_OK) {
                    dev->configured = 1u;
                    handled = 1;
                }
            }
            break;
        }
        case USB_REQ_GET_CONFIGURATION:
            buf[0] = dev->configured ? 1u : 0u;
            resp_len = 1u;
            handled = 1;
            break;
        case USB_REQ_GET_STATUS:
            /* Self-powered (bit 0 = 1) for device, 0 for interface/endpoint. */
            buf[0] = ((bmRequestType & 0x1fu) == 0u) ? 0x01u : 0x00u;
            buf[1] = 0x00u;
            resp_len = 2u;
            handled = 1;
            break;
        case USB_REQ_CLEAR_FEATURE:
        case USB_REQ_SET_INTERFACE:
            handled = (wLength == 0u);
            break;
        case USB_REQ_GET_INTERFACE:
            buf[0] = 0u;
            resp_len = 1u;
            handled = 1;
            break;
        default:
            break;
        }
    } else if ((bmRequestType & USB_REQ_TYPE_MASK) == USB_REQ_TYPE_CLASS) {
        switch (bRequest) {
        case USB_CDC_REQ_SET_LINE_CODING:
            if (wLength == 7u && !dev->ep0_dir_in) {
                dev->ep0_pending_set_line_coding = 1u;
                dev->ep0_stage = (uint8_t)TB371FC_EP0_DATA_OUT;
                uint64_t buf_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, ep0_buf));
                return dwc3_start_ep0_trb(
                    dev, TB371FC_DWC3_EP0_OUT, buf_pa, 7u, TB371FC_DWC3_TRB_CTL_CONTROL_DATA);
            }
            break;
        case USB_CDC_REQ_GET_LINE_CODING:
            if (wLength >= 7u && dev->ep0_dir_in) {
                uint32_t rate = dev->line_coding.dw_dte_rate;
                buf[0] = (uint8_t)(rate & 0xffu);
                buf[1] = (uint8_t)((rate >> 8) & 0xffu);
                buf[2] = (uint8_t)((rate >> 16) & 0xffu);
                buf[3] = (uint8_t)((rate >> 24) & 0xffu);
                buf[4] = dev->line_coding.b_char_format;
                buf[5] = dev->line_coding.b_parity_type;
                buf[6] = dev->line_coding.b_data_bits;
                resp_len = 7u;
                handled = 1;
            }
            break;
        case USB_CDC_REQ_SET_CONTROL_LINE_STATE:
            dev->control_line_state = (uint8_t)(wValue & 0x03u);
            handled = 1;
            break;
        case USB_CDC_REQ_SEND_BREAK:
            handled = 1;
            break;
        default:
            break;
        }
    }

    if (!handled) {
        return dwc3_stall_ep0(dev);
    }

    if (wLength == 0u) {
        tb371fc_usb_status_t st = dwc3_start_ep0_status(dev, 0, 1);
        if (st == TB371FC_USB_OK && dev->configured) {
            dwc3_kick_bulk_in(dev);
        }
        return st;
    }

    if (resp_len > (size_t)wLength) {
        resp_len = (size_t)wLength;
    }
    if (resp_len > TB371FC_USB_CDC_EP0_BUF_BYTES) {
        resp_len = TB371FC_USB_CDC_EP0_BUF_BYTES;
    }
    dma_clean(dev, buf, resp_len);
    dev->ep0_stage = (uint8_t)TB371FC_EP0_DATA_IN;
    uint64_t buf_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, ep0_buf));
    return dwc3_start_ep0_trb(
        dev, TB371FC_DWC3_EP0_IN, buf_pa, (uint32_t)resp_len, TB371FC_DWC3_TRB_CTL_CONTROL_DATA);
}

static void handle_device_event(tb371fc_usb_cdc_t *dev, uint32_t ev) {
    uint32_t type = (ev >> 8) & 0x0fu;
    switch (type) {
    case TB371FC_DWC3_DEVT_DISCONN:
        dev->connected = 0u;
        dev->configured = 0u;
        dwc3_disable_data_endpoints(dev);
        break;
    case TB371FC_DWC3_DEVT_USBRST: {
        ++dev->bus_reset_count;
        dev->connected = 1u;
        dev->configured = 0u;
        dev->dev_addr = 0u;
        dev->control_line_state = 0u;
        dwc3_disable_data_endpoints(dev);
        uint32_t dcfg = dwc3_rd(dev, TB371FC_DWC3_DCFG);
        dcfg &= ~TB371FC_DWC3_DCFG_DEVADDR_MASK;
        dwc3_wr(dev, TB371FC_DWC3_DCFG, dcfg);
        (void)dwc3_arm_ep0_setup(dev);
        break;
    }
    case TB371FC_DWC3_DEVT_CONNECTDONE: {
        uint32_t dsts = dwc3_rd(dev, TB371FC_DWC3_DSTS);
        uint32_t spd = dsts & TB371FC_DWC3_DSTS_CONNECTSPD_MASK;
        dev->connected = 1u;
        dev->high_speed = (spd == TB371FC_DWC3_DCFG_HIGHSPEED) ? 1u : 0u;
        dev->bulk_in_mps = dev->high_speed ? TB371FC_USB_CDC_BULK_MPS_HS
                                           : TB371FC_USB_CDC_BULK_MPS_FS;
        (void)dwc3_configure_ep(
            dev, TB371FC_DWC3_EP0_OUT, TB371FC_DWC3_DEPCFG_EP_TYPE_CONTROL,
            64u, 0u, TB371FC_DWC3_DEPCFG_ACTION_MODIFY, 1);
        (void)dwc3_configure_ep(
            dev, TB371FC_DWC3_EP0_IN, TB371FC_DWC3_DEPCFG_EP_TYPE_CONTROL,
            64u, 0u, TB371FC_DWC3_DEPCFG_ACTION_MODIFY, 1);
        break;
    }
    default:
        break;
    }
}

static void handle_ep_event(tb371fc_usb_cdc_t *dev, uint32_t ev) {
    uint32_t ep = (ev >> 1) & 0x1fu;
    uint32_t type = (ev >> 6) & 0x0fu;

    if (ep == TB371FC_DWC3_EP_BULK_IN) {
        if (type == TB371FC_DWC3_DEPEVT_XFERCOMPLETE && dev->tx_in_flight) {
            dma_invalidate(dev, &dev->cfg.dma->bulk_in_trb, sizeof(tb371fc_dwc3_trb_t));
            uint32_t rem = dev->cfg.dma->bulk_in_trb.size & 0x00ffffffu;
            if (rem <= dev->tx_in_flight_len) { dev->tx_bytes_sent += (dev->tx_in_flight_len - rem); }
            dev->tx_in_flight = 0u;
            dev->tx_in_flight_len = 0u;
            ++dev->tx_transfers_completed;
            dwc3_kick_bulk_in(dev);
        }
        return;
    }

    if (ep != TB371FC_DWC3_EP0_OUT && ep != TB371FC_DWC3_EP0_IN) {
        return;
    }

    if (type == TB371FC_DWC3_DEPEVT_XFERCOMPLETE) {
        if (dev->ep0_stage == TB371FC_EP0_SETUP && ep == TB371FC_DWC3_EP0_OUT) {
            (void)handle_ep0_setup(dev);
        } else if (dev->ep0_stage == TB371FC_EP0_DATA_IN && ep == TB371FC_DWC3_EP0_IN) {
            (void)dwc3_start_ep0_status(dev, 1, 0);
        } else if (dev->ep0_stage == TB371FC_EP0_DATA_OUT && ep == TB371FC_DWC3_EP0_OUT) {
            if (dev->ep0_pending_set_line_coding) {
                dma_invalidate(dev, dev->cfg.dma->ep0_buf, 7u);
                const uint8_t *b = dev->cfg.dma->ep0_buf;
                dev->line_coding.dw_dte_rate =
                    (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
                    ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
                dev->line_coding.b_char_format = b[4];
                dev->line_coding.b_parity_type = b[5];
                dev->line_coding.b_data_bits = b[6];
                dev->ep0_pending_set_line_coding = 0u;
            }
            (void)dwc3_start_ep0_status(dev, 1, 1);
        } else if (dev->ep0_stage == TB371FC_EP0_STATUS_IN ||
                   dev->ep0_stage == TB371FC_EP0_STATUS_OUT) {
            (void)dwc3_arm_ep0_setup(dev);
            if (dev->configured) {
                dwc3_kick_bulk_in(dev);
            }
        }
    }
}

/* ---------- Public Driver API ---------- */

tb371fc_usb_status_t tb371fc_usb_cdc_init(
    tb371fc_usb_cdc_t *dev,
    const tb371fc_usb_cdc_config_t *cfg) {
    if (dev == NULL || cfg == NULL || cfg->dma == NULL ||
        cfg->dwc3.read32 == NULL || cfg->dwc3.write32 == NULL ||
        (cfg->dma_pa & 0x3fu) != 0u) {
        return TB371FC_USB_ERR_INVAL;
    }

    memset(dev, 0, sizeof(*dev));
    dev->cfg = *cfg;
    if (dev->cfg.poll_budget == 0u) {
        dev->cfg.poll_budget = TB371FC_USB_CDC_DEFAULT_POLL_BUDGET;
    }
    dev->bulk_in_mps = TB371FC_USB_CDC_BULK_MPS_HS;
    dev->high_speed = 1u;
    dev->line_coding.dw_dte_rate = 115200u;
    dev->line_coding.b_char_format = 0u; /* 1 stop bit */
    dev->line_coding.b_parity_type = 0u; /* none */
    dev->line_coding.b_data_bits = 8u;
    memset(dev->cfg.dma, 0, sizeof(*dev->cfg.dma));

    tb371fc_usb_status_t st = bringup_sm8250_clocks_and_phy(dev);
    if (st != TB371FC_USB_OK) {
        dev->faulted = 1u;
        return st;
    }

    /* Verify Synopsys DWC3 core ID (0x5533xxxx / 0x3331xxxx / 0x3332xxxx). */
    dev->snpsid = dwc3_rd(dev, TB371FC_DWC3_GSNPSID);
    uint32_t core_tag = dev->snpsid >> 16;
    if (core_tag != 0x5533u && core_tag != 0x3331u && core_tag != 0x3332u) {
        dev->faulted = 1u;
        return TB371FC_USB_ERR_NODEV;
    }

    /* Stop controller and issue bounded device soft reset. */
    uint32_t dctl = dwc3_rd(dev, TB371FC_DWC3_DCTL);
    dctl &= ~TB371FC_DWC3_DCTL_RUN_STOP;
    dwc3_wr(dev, TB371FC_DWC3_DCTL, dctl);
    dwc3_wr(dev, TB371FC_DWC3_DCTL, TB371FC_DWC3_DCTL_CSFTRST);

    int reset_done = 0;
    for (uint32_t i = 0u; i < dev->cfg.poll_budget; ++i) {
        if ((dwc3_rd(dev, TB371FC_DWC3_DCTL) & TB371FC_DWC3_DCTL_CSFTRST) == 0u) {
            reset_done = 1;
            break;
        }
        mmio_delay(&dev->cfg.dwc3, 1u);
    }
    if (!reset_done) {
        ++dev->poll_timeouts;
        dev->faulted = 1u;
        return TB371FC_USB_ERR_TIMEOUT;
    }

    /* Select Device mode in GCTL, disable clock gating for deterministic polling. */
    uint32_t gctl = dwc3_rd(dev, TB371FC_DWC3_GCTL);
    gctl &= ~(TB371FC_DWC3_GCTL_PRTCAP_MASK | TB371FC_DWC3_GCTL_CORESOFTRESET);
    gctl |= TB371FC_DWC3_GCTL_PRTCAP_DEVICE | TB371FC_DWC3_GCTL_DSBLCLKGTNG;
    dwc3_wr(dev, TB371FC_DWC3_GCTL, gctl);

    /* Keep USB2 PHY awake for polling mode (clear SUSPHY). */
    uint32_t phy2 = dwc3_rd(dev, TB371FC_DWC3_GUSB2PHYCFG(0));
    phy2 &= ~(TB371FC_DWC3_GUSB2PHYCFG_SUSPHY | TB371FC_DWC3_GUSB2PHYCFG_PHYSOFTRST);
    dwc3_wr(dev, TB371FC_DWC3_GUSB2PHYCFG(0), phy2);

    /* Configure High-Speed peripheral speed and device address 0. */
    uint32_t dcfg = dwc3_rd(dev, TB371FC_DWC3_DCFG);
    dcfg &= ~(TB371FC_DWC3_DCFG_SPEED_MASK | TB371FC_DWC3_DCFG_DEVADDR_MASK);
    dcfg |= TB371FC_DWC3_DCFG_HIGHSPEED | (4u << TB371FC_DWC3_DCFG_NUMP_SHIFT);
    dwc3_wr(dev, TB371FC_DWC3_DCFG, dcfg);

    /* Program Event Buffer 0 (interrupt masked for pure polling). */
    uint64_t ev_pa = dma_addr_of(dev, offsetof(tb371fc_usb_cdc_dma_t, event_ring));
    const uint32_t ev_bytes = TB371FC_USB_CDC_EVENT_RING_WORDS * 4u;
    dma_clean(dev, dev->cfg.dma->event_ring, ev_bytes);
    dwc3_wr(dev, TB371FC_DWC3_GEVNTADRLO(0), (uint32_t)(ev_pa & 0xffffffffu));
    dwc3_wr(dev, TB371FC_DWC3_GEVNTADRHI(0), (uint32_t)(ev_pa >> 32));
    dwc3_wr(dev, TB371FC_DWC3_GEVNTSIZ(0), ev_bytes | TB371FC_DWC3_GEVNTSIZ_INTMASK);
    dwc3_wr(dev, TB371FC_DWC3_GEVNTCOUNT(0), 0u);
    dev->ev_pos = 0u;

    /* Enable device events: Disconnect, USB Reset, Connect Done. */
    dwc3_wr(dev, TB371FC_DWC3_DEVTEN,
            TB371FC_DWC3_DEVTEN_DISCONNEVTEN |
            TB371FC_DWC3_DEVTEN_USBRSTEN |
            TB371FC_DWC3_DEVTEN_CONNECTDONEEN);

    /* Configure EP0-OUT (0) and EP0-IN (1). */
    st = dwc3_ep_cmd(dev, TB371FC_DWC3_EP0_OUT, TB371FC_DWC3_DEPCMD_STARTCFG, 0u, 0u, 0u, NULL);
    if (st != TB371FC_USB_OK) {
        return st;
    }
    st = dwc3_configure_ep(
        dev, TB371FC_DWC3_EP0_OUT, TB371FC_DWC3_DEPCFG_EP_TYPE_CONTROL,
        64u, 0u, TB371FC_DWC3_DEPCFG_ACTION_INIT, 1);
    if (st != TB371FC_USB_OK) {
        return st;
    }
    st = dwc3_configure_ep(
        dev, TB371FC_DWC3_EP0_IN, TB371FC_DWC3_DEPCFG_EP_TYPE_CONTROL,
        64u, 0u, TB371FC_DWC3_DEPCFG_ACTION_INIT, 1);
    if (st != TB371FC_USB_OK) {
        return st;
    }

    dwc3_wr(dev, TB371FC_DWC3_DALEPENA,
            (1u << TB371FC_DWC3_EP0_OUT) | (1u << TB371FC_DWC3_EP0_IN));

    st = dwc3_arm_ep0_setup(dev);
    if (st != TB371FC_USB_OK) {
        return st;
    }

    /* Connect D+ pull-up (RUN_STOP). */
    dwc3_wr(dev, TB371FC_DWC3_DCTL, TB371FC_DWC3_DCTL_RUN_STOP);
    dev->initialized = 1u;
    return TB371FC_USB_OK;
}

tb371fc_usb_status_t tb371fc_usb_cdc_poll(
    tb371fc_usb_cdc_t *dev,
    unsigned int max_events) {
    if (dev == NULL || !dev->initialized) {
        return TB371FC_USB_ERR_INVAL;
    }
    if (dev->faulted) {
        return TB371FC_USB_ERR_IO;
    }
    if (max_events == 0u) {
        max_events = 16u;
    }

    const uint32_t ring_bytes = TB371FC_USB_CDC_EVENT_RING_WORDS * 4u;
    unsigned int processed = 0u;
    while (processed < max_events) {
        uint32_t count = dwc3_rd(dev, TB371FC_DWC3_GEVNTCOUNT(0)) & TB371FC_DWC3_GEVNTCOUNT_MASK;
        if (count < 4u) {
            break;
        }
        uint32_t word_idx = dev->ev_pos / 4u;
        dma_invalidate(dev, &dev->cfg.dma->event_ring[word_idx], 4u);
        uint32_t ev = dev->cfg.dma->event_ring[word_idx];
        dev->ev_pos = (dev->ev_pos + 4u) % ring_bytes;
        dwc3_wr(dev, TB371FC_DWC3_GEVNTCOUNT(0), 4u);

        if ((ev & 1u) != 0u) {
            handle_device_event(dev, ev);
        } else {
            handle_ep_event(dev, ev);
        }
        ++processed;
    }

    if (dev->configured && !dev->tx_in_flight && dev->tx_count > 0u) {
        dwc3_kick_bulk_in(dev);
    }
    return dev->faulted ? TB371FC_USB_ERR_IO : TB371FC_USB_OK;
}

static void tx_ring_push(tb371fc_usb_cdc_t *dev, uint8_t b) {
    if (dev->tx_count >= TB371FC_USB_CDC_TX_RING_BYTES) {
        /* Drop oldest byte to preserve newest panic/boot lines without blocking. */
        dev->tx_tail = (dev->tx_tail + 1u) % TB371FC_USB_CDC_TX_RING_BYTES;
        --dev->tx_count;
        ++dev->tx_dropped_bytes;
    }
    dev->tx_ring[dev->tx_head] = b;
    dev->tx_head = (dev->tx_head + 1u) % TB371FC_USB_CDC_TX_RING_BYTES;
    ++dev->tx_count;
    ++dev->tx_bytes_enqueued;
}

void tb371fc_usb_cdc_putc(tb371fc_usb_cdc_t *dev, char c) {
    if (dev == NULL || !dev->initialized || dev->faulted) {
        return;
    }
    if (dev->cfg.crlf_expand && c == '\n') {
        tx_ring_push(dev, (uint8_t)'\r');
    }
    tx_ring_push(dev, (uint8_t)c);
    (void)tb371fc_usb_cdc_poll(dev, 4u);
}

size_t tb371fc_usb_cdc_write(tb371fc_usb_cdc_t *dev, const char *data, size_t len) {
    if (dev == NULL || data == NULL || !dev->initialized || dev->faulted) {
        return 0u;
    }
    for (size_t i = 0u; i < len; ++i) {
        if (dev->cfg.crlf_expand && data[i] == '\n') {
            tx_ring_push(dev, (uint8_t)'\r');
        }
        tx_ring_push(dev, (uint8_t)data[i]);
    }
    (void)tb371fc_usb_cdc_poll(dev, 8u);
    return len;
}

tb371fc_usb_status_t tb371fc_usb_cdc_flush(
    tb371fc_usb_cdc_t *dev,
    unsigned int max_polls) {
    if (dev == NULL || !dev->initialized) {
        return TB371FC_USB_ERR_INVAL;
    }
    if (max_polls == 0u) {
        max_polls = 64u;
    }
    for (unsigned int i = 0u; i < max_polls; ++i) {
        tb371fc_usb_status_t st = tb371fc_usb_cdc_poll(dev, 8u);
        if (st != TB371FC_USB_OK) {
            return st;
        }
        if (dev->tx_count == 0u && !dev->tx_in_flight) {
            return TB371FC_USB_OK;
        }
        mmio_delay(&dev->cfg.dwc3, 1u);
    }
    return TB371FC_USB_ERR_TIMEOUT;
}

void tb371fc_usb_console_attach(tb371fc_usb_cdc_t *dev) {
    g_console_dev = dev;
}

tb371fc_usb_cdc_t *tb371fc_usb_console_current(void) {
    return g_console_dev;
}

void tb371fc_usb_console_pe_kputc(char c) {
    if (g_console_dev != NULL) {
        tb371fc_usb_cdc_putc(g_console_dev, c);
    }
}

void tb371fc_usb_console_poll(unsigned int max_events) {
    if (g_console_dev != NULL) {
        (void)tb371fc_usb_cdc_poll(g_console_dev, max_events);
    }
}

#endif /* XNU_ROUTE_A_TB371FC_USB_CONSOLE */
