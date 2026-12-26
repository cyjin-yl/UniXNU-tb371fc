/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, zero-allocation, pure-polling SM8250 USB1 High-Speed DWC3
 * CDC-ACM TX-only kernel serial console driver for Lenovo TB371FC.
 *
 * Hardware map cross-checked against cyjin-yl/tb371fc-mainline (Linux 7.3.y
 * sm8250-lenovo-tb371fc.dts, patches 0002 & 0072) and sm8250.dtsi:
 *   - usb_1_dwc3 : 0x0a600000 (dr_mode = peripheral, maximum-speed = high-speed)
 *   - usb_1      : 0x0a6f8800 (QSCRATCH, qcom,select-utmi-as-pipe-clk)
 *   - usb_1_hsphy: 0x088e3000 (qcom,sm8250-usb-hs-phy, vdda-pll/18/33)
 *   - gcc        : 0x00100000 (USB30_PRIM_GDSC, MASTER/MOCK_UTMI/SLEEP/AXI/BCR)
 *
 * Design invariants for unattended First-Light bringup:
 *   - Zero dynamic memory allocation (static/caller-supplied DMA arena & TX ring).
 *   - Pure polling with strictly bounded loop budgets; never stalls APSS watchdog.
 *   - TX-only Bulk-IN data stream plus minimal EP0 USB 2.0 + CDC-ACM enumeration.
 *   - Explicitly gated by boot-arg "tb371fc-usb-console=1" (OFF by default).
 *   - Emits zero defined symbols unless compiled with -DXNU_ROUTE_A_TB371FC_USB_CONSOLE=1.
 */
#ifndef TB371FC_USB_DWC3_CDC_H
#define TB371FC_USB_DWC3_CDC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- SM8250 USB1 physical memory map (tb371fc-mainline DTS) ---------- */
#define TB371FC_USB1_DWC3_PA                   0x0a600000ULL
#define TB371FC_USB1_DWC3_SIZE                 0x00100000ULL
#define TB371FC_USB1_QSCRATCH_OFF              0x000f8800u
#define TB371FC_USB1_QSCRATCH_PA               (TB371FC_USB1_DWC3_PA + TB371FC_USB1_QSCRATCH_OFF)
#define TB371FC_USB1_QSCRATCH_SIZE             0x00000400ULL

#define TB371FC_USB1_HSPHY_PA                  0x088e3000ULL
#define TB371FC_USB1_HSPHY_SIZE                0x00000400ULL

#define TB371FC_USB1_GCC_PA                    0x00100000ULL
#define TB371FC_USB1_GCC_SIZE                  0x00090000ULL

/* SM8250 GCC USB30_PRIM clocks, resets, and GDSC offsets (gcc-sm8250.c). */
#define TB371FC_GCC_USB30_PRIM_BCR             0x0f000u
#define TB371FC_GCC_USB30_PRIM_GDSCR           0x0f004u
#define TB371FC_GCC_USB30_PRIM_MASTER_CBCR     0x0f010u
#define TB371FC_GCC_USB30_PRIM_SLEEP_CBCR      0x0f018u
#define TB371FC_GCC_USB30_PRIM_MOCK_UTMI_CBCR  0x0f01cu
#define TB371FC_GCC_USB30_PRIM_MASTER_RCG      0x0f020u
#define TB371FC_GCC_USB30_PRIM_MOCK_UTMI_RCG   0x0f038u
#define TB371FC_GCC_USB30_PRIM_MOCK_POSTDIV    0x0f050u
#define TB371FC_GCC_USB3_PRIM_PHY_AUX_CBCR     0x0f054u
#define TB371FC_GCC_USB3_PRIM_PHY_COM_AUX_CBCR 0x0f058u
#define TB371FC_GCC_USB3_PRIM_PHY_PIPE_CBCR    0x0f05cu
#define TB371FC_GCC_USB3_PRIM_PHY_PIPE_MUX     0x0f060u
#define TB371FC_GCC_USB3_PRIM_PHY_AUX_RCG      0x0f064u
#define TB371FC_GCC_CFG_NOC_USB3_PRIM_AXI_CBCR 0x0f07cu
#define TB371FC_GCC_AGGRE_USB3_PRIM_AXI_CBCR   0x0f080u
#define TB371FC_GCC_QUSB2PHY_PRIM_BCR          0x12000u
#define TB371FC_GCC_USB_PHY_CFG_AHB2PHY_BCR    0x6a000u

#define TB371FC_GCC_CBCR_CLK_ENABLE            (1u << 0)
#define TB371FC_GCC_CBCR_CLK_OFF               (1u << 31)
#define TB371FC_GCC_GDSCR_SW_COLLAPSE          (1u << 0)
#define TB371FC_GCC_GDSCR_PWR_ON               (1u << 31)
#define TB371FC_GCC_BCR_BLK_ARES               (1u << 0)

/* QSCRATCH offsets (relative to TB371FC_USB1_QSCRATCH_OFF). */
#define TB371FC_QSCRATCH_GENERAL_CFG           0x08u
#define TB371FC_QSCRATCH_HS_PHY_CTRL           0x10u
#define TB371FC_QSCRATCH_PWR_EVNT_IRQ_STAT     0x58u
#define TB371FC_QSCRATCH_PWR_EVNT_IRQ_MASK     0x5cu

#define TB371FC_QSCRATCH_GCFG_PIPE_UTMI_CLK_SEL  (1u << 0)
#define TB371FC_QSCRATCH_GCFG_PIPE3_PHYSTATUS_SW (1u << 3)
#define TB371FC_QSCRATCH_GCFG_PIPE_UTMI_CLK_DIS  (1u << 8)
#define TB371FC_QSCRATCH_HS_UTMI_OTG_VBUS_VALID  (1u << 20)
#define TB371FC_QSCRATCH_HS_SW_SESSVLD_SEL       (1u << 28)

/* SNPS 7nm Femto v2 HS PHY register offsets (phy-qcom-snps-femto-v2.c). */
#define TB371FC_HSPHY_UTMI_CTRL0               0x3cu
#define TB371FC_HSPHY_UTMI_CTRL5               0x50u
#define TB371FC_HSPHY_HS_PHY_CTRL_COMMON0      0x54u
#define TB371FC_HSPHY_HS_PHY_CTRL_COMMON1      0x58u
#define TB371FC_HSPHY_HS_PHY_CTRL_COMMON2      0x5cu
#define TB371FC_HSPHY_HS_PHY_CTRL1             0x60u
#define TB371FC_HSPHY_HS_PHY_CTRL2             0x64u
#define TB371FC_HSPHY_OVERRIDE_X0              0x6cu
#define TB371FC_HSPHY_OVERRIDE_X1              0x70u
#define TB371FC_HSPHY_OVERRIDE_X2              0x74u
#define TB371FC_HSPHY_OVERRIDE_X3              0x78u
#define TB371FC_HSPHY_CFG0                     0x94u
#define TB371FC_HSPHY_REFCLK_SEL               0xa0u

#define TB371FC_HSPHY_UTMI_CTRL0_SLEEPM        (1u << 0)
#define TB371FC_HSPHY_UTMI_CTRL5_POR           (1u << 1)
#define TB371FC_HSPHY_COMMON0_SIDDQ            (1u << 2)
#define TB371FC_HSPHY_COMMON0_RETENABLEN       (1u << 3)
#define TB371FC_HSPHY_COMMON0_FSEL_MASK        0x70u
#define TB371FC_HSPHY_COMMON0_FSEL_19P2MHZ     (0x2u << 4)
#define TB371FC_HSPHY_COMMON1_VBUSVLDEXTSEL0   (1u << 4)
#define TB371FC_HSPHY_COMMON1_PLLBTUNE         (1u << 5)
#define TB371FC_HSPHY_COMMON2_VREGBYPASS       (1u << 0)
#define TB371FC_HSPHY_CTRL1_VBUSVLDEXT0        (1u << 0)
#define TB371FC_HSPHY_CTRL2_SUSPEND_N          (1u << 2)
#define TB371FC_HSPHY_CTRL2_SUSPEND_N_SEL      (1u << 3)
#define TB371FC_HSPHY_CFG0_UTMI_PHY_OVERRIDE   (1u << 1)
#define TB371FC_HSPHY_REFCLK_SEL_DEFAULT       0x02u

/* TB371FC board HS PHY tuning values (tb371fc-mainline patch 0072). */
#define TB371FC_USB1_HS_DISCONNECT_BP          2156
#define TB371FC_USB1_SQUELCH_DETECTOR_BP       (-1560)
#define TB371FC_USB1_HS_AMPLITUDE_BP           2670
#define TB371FC_USB1_PRE_EMPHASIS_DURATION_BP  20000
#define TB371FC_USB1_PRE_EMPHASIS_AMPLITUDE_BP 40000
#define TB371FC_USB1_HS_RISE_FALL_TIME_BP      (-4100)
#define TB371FC_USB1_HS_OUTPUT_IMPEDANCE_UOHM  6100000

/* ---------- Synopsys DWC3 Core & Device Registers ---------- */
#define TB371FC_DWC3_GCTL                      0xc110u
#define TB371FC_DWC3_GSTS                      0xc118u
#define TB371FC_DWC3_GSNPSID                   0xc120u
#define TB371FC_DWC3_GUSB2PHYCFG(n)            (0xc200u + 4u * (n))
#define TB371FC_DWC3_GUSB3PIPECTL(n)           (0xc2c0u + 4u * (n))

#define TB371FC_DWC3_GEVNTADRLO(n)             (0xc400u + 0x10u * (n))
#define TB371FC_DWC3_GEVNTADRHI(n)             (0xc404u + 0x10u * (n))
#define TB371FC_DWC3_GEVNTSIZ(n)               (0xc408u + 0x10u * (n))
#define TB371FC_DWC3_GEVNTCOUNT(n)             (0xc40cu + 0x10u * (n))

#define TB371FC_DWC3_DCFG                      0xc700u
#define TB371FC_DWC3_DCTL                      0xc704u
#define TB371FC_DWC3_DEVTEN                    0xc708u
#define TB371FC_DWC3_DSTS                      0xc70cu
#define TB371FC_DWC3_DGCMDPAR                  0xc710u
#define TB371FC_DWC3_DGCMD                     0xc714u
#define TB371FC_DWC3_DALEPENA                  0xc720u

#define TB371FC_DWC3_DEPCMDPAR2(ep)            (0xc800u + 0x10u * (ep))
#define TB371FC_DWC3_DEPCMDPAR1(ep)            (0xc804u + 0x10u * (ep))
#define TB371FC_DWC3_DEPCMDPAR0(ep)            (0xc808u + 0x10u * (ep))
#define TB371FC_DWC3_DEPCMD(ep)                (0xc80cu + 0x10u * (ep))

/* GCTL fields */
#define TB371FC_DWC3_GCTL_DSBLCLKGTNG          (1u << 0)
#define TB371FC_DWC3_GCTL_CORESOFTRESET        (1u << 11)
#define TB371FC_DWC3_GCTL_PRTCAP_SHIFT         12u
#define TB371FC_DWC3_GCTL_PRTCAP_MASK          (3u << 12)
#define TB371FC_DWC3_GCTL_PRTCAP_DEVICE        (2u << 12)
#define TB371FC_DWC3_GCTL_U2RSTECN             (1u << 16)

/* GUSB2PHYCFG / GUSB3PIPECTL fields */
#define TB371FC_DWC3_GUSB2PHYCFG_PHYIF_8BIT    0u
#define TB371FC_DWC3_GUSB2PHYCFG_SUSPHY        (1u << 6)
#define TB371FC_DWC3_GUSB2PHYCFG_PHYSOFTRST    (1u << 31)
#define TB371FC_DWC3_GUSB3PIPECTL_SUSPHY       (1u << 17)
#define TB371FC_DWC3_GUSB3PIPECTL_PHYSOFTRST   (1u << 31)

/* DCFG / DCTL / DEVTEN / DSTS fields */
#define TB371FC_DWC3_DCFG_SPEED_MASK           0x7u
#define TB371FC_DWC3_DCFG_HIGHSPEED            0x0u
#define TB371FC_DWC3_DCFG_FULLSPEED            0x1u
#define TB371FC_DWC3_DCFG_DEVADDR_SHIFT        3u
#define TB371FC_DWC3_DCFG_DEVADDR_MASK         (0x7fu << 3)
#define TB371FC_DWC3_DCFG_NUMP_SHIFT           17u

#define TB371FC_DWC3_DCTL_CSFTRST              (1u << 30)
#define TB371FC_DWC3_DCTL_RUN_STOP             (1u << 31)

#define TB371FC_DWC3_DEVTEN_DISCONNEVTEN       (1u << 0)
#define TB371FC_DWC3_DEVTEN_USBRSTEN           (1u << 1)
#define TB371FC_DWC3_DEVTEN_CONNECTDONEEN      (1u << 2)

#define TB371FC_DWC3_DSTS_CONNECTSPD_MASK      0x7u
#define TB371FC_DWC3_DSTS_DEVCTRLHLT           (1u << 22)

#define TB371FC_DWC3_GEVNTSIZ_INTMASK          (1u << 31)
#define TB371FC_DWC3_GEVNTCOUNT_MASK           0xfffcu

/* DEPCMD opcodes & flags */
#define TB371FC_DWC3_DEPCMD_SETEPCONFIG        1u
#define TB371FC_DWC3_DEPCMD_SETTRANSFRESOURCE  2u
#define TB371FC_DWC3_DEPCMD_GETEPSTATE         3u
#define TB371FC_DWC3_DEPCMD_SETSTALL           4u
#define TB371FC_DWC3_DEPCMD_CLEARSTALL         5u
#define TB371FC_DWC3_DEPCMD_STARTTRANSFER      6u
#define TB371FC_DWC3_DEPCMD_UPDATETRANSFER     7u
#define TB371FC_DWC3_DEPCMD_ENDTRANSFER        8u
#define TB371FC_DWC3_DEPCMD_STARTCFG           9u

#define TB371FC_DWC3_DEPCMD_CMDIOC             (1u << 8)
#define TB371FC_DWC3_DEPCMD_CMDACT             (1u << 10)
#define TB371FC_DWC3_DEPCMD_HIPRI_FORCERM      (1u << 11)
#define TB371FC_DWC3_DEPCMD_STATUS_SHIFT       12u
#define TB371FC_DWC3_DEPCMD_STATUS_MASK        0xfu
#define TB371FC_DWC3_DEPCMD_PARAM_SHIFT        16u

/* DEPCFG PAR0/PAR1 fields */
#define TB371FC_DWC3_DEPCFG_EP_TYPE_CONTROL    (0u << 1)
#define TB371FC_DWC3_DEPCFG_EP_TYPE_BULK       (2u << 1)
#define TB371FC_DWC3_DEPCFG_EP_TYPE_INTR       (3u << 1)
#define TB371FC_DWC3_DEPCFG_MPS(n)             (((uint32_t)(n) & 0x7ffu) << 3)
#define TB371FC_DWC3_DEPCFG_FIFO_NUM(n)        (((uint32_t)(n) & 0x1fu) << 17)
#define TB371FC_DWC3_DEPCFG_ACTION_INIT        (0u << 30)
#define TB371FC_DWC3_DEPCFG_ACTION_MODIFY      (2u << 30)

#define TB371FC_DWC3_DEPCFG_XFER_COMPLETE_EN   (1u << 8)
#define TB371FC_DWC3_DEPCFG_XFER_NOT_READY_EN  (1u << 10)
#define TB371FC_DWC3_DEPCFG_EP_NUMBER(n)       (((uint32_t)(n) & 0x1fu) << 25)

/* Physical endpoint numbering in DWC3 */
#define TB371FC_DWC3_EP0_OUT                   0u
#define TB371FC_DWC3_EP0_IN                    1u
#define TB371FC_DWC3_EP_BULK_OUT               2u  /* Logical EP 1 OUT (unused TX-only) */
#define TB371FC_DWC3_EP_BULK_IN                3u  /* Logical EP 1 IN  (0x81) */
#define TB371FC_DWC3_EP_INTR_IN                5u  /* Logical EP 2 IN  (0x82) */

/* TRB Control bits */
#define TB371FC_DWC3_TRB_HWO                   (1u << 0)
#define TB371FC_DWC3_TRB_LST                   (1u << 1)
#define TB371FC_DWC3_TRB_CHN                   (1u << 2)
#define TB371FC_DWC3_TRB_CSP                   (1u << 3)
#define TB371FC_DWC3_TRB_CTL_SHIFT             4u
#define TB371FC_DWC3_TRB_CTL_NORMAL            (1u << 4)
#define TB371FC_DWC3_TRB_CTL_CONTROL_SETUP     (2u << 4)
#define TB371FC_DWC3_TRB_CTL_CONTROL_STATUS2   (3u << 4)
#define TB371FC_DWC3_TRB_CTL_CONTROL_STATUS3   (4u << 4)
#define TB371FC_DWC3_TRB_CTL_CONTROL_DATA      (5u << 4)
#define TB371FC_DWC3_TRB_IOC                   (1u << 11)

/* Event types */
#define TB371FC_DWC3_DEVT_DISCONN              0u
#define TB371FC_DWC3_DEVT_USBRST               1u
#define TB371FC_DWC3_DEVT_CONNECTDONE          2u

#define TB371FC_DWC3_DEPEVT_XFERCOMPLETE       1u
#define TB371FC_DWC3_DEPEVT_XFERINPROGRESS     2u
#define TB371FC_DWC3_DEPEVT_XFERNOTREADY       3u
#define TB371FC_DWC3_DEPEVT_EPCMDCMPLT         7u
#define TB371FC_DWC3_DEPEVT_STATUS_CTRL_DATA   1u
#define TB371FC_DWC3_DEPEVT_STATUS_CTRL_STATUS 2u

/* Static sizing constants (zero heap allocation). */
#define TB371FC_USB_CDC_EVENT_RING_WORDS       64u
#define TB371FC_USB_CDC_EP0_BUF_BYTES          128u
#define TB371FC_USB_CDC_BULK_MPS_HS            512u
#define TB371FC_USB_CDC_BULK_MPS_FS            64u
#define TB371FC_USB_CDC_TX_RING_BYTES          4096u
#define TB371FC_USB_CDC_DEFAULT_POLL_BUDGET    20000u

/* Clean open/test VID:PID (pid.codes test range; no Apple/personal IDs). */
#define TB371FC_USB_CDC_VID                    0x1209u
#define TB371FC_USB_CDC_PID                    0x371fu

/* Status codes (POSIX-aligned negative errnos). */
typedef enum tb371fc_usb_status {
    TB371FC_USB_OK = 0,
    TB371FC_USB_ERR_INVAL = -22,
    TB371FC_USB_ERR_TIMEOUT = -110,
    TB371FC_USB_ERR_IO = -5,
    TB371FC_USB_ERR_NODEV = -19,
    TB371FC_USB_ERR_BUSY = -16,
} tb371fc_usb_status_t;

typedef enum tb371fc_ep0_stage {
    TB371FC_EP0_SETUP = 0,
    TB371FC_EP0_DATA_IN = 1,
    TB371FC_EP0_DATA_OUT = 2,
    TB371FC_EP0_STATUS_IN = 3,
    TB371FC_EP0_STATUS_OUT = 4,
} tb371fc_ep0_stage_t;

/* 16-byte hardware Synopsys DWC3 Transfer Request Block. */
typedef struct tb371fc_dwc3_trb {
    uint32_t bpl;
    uint32_t bph;
    uint32_t size;
    uint32_t ctrl;
} tb371fc_dwc3_trb_t;

/*
 * Caller-owned DMA-coherent static arena (must be 64-byte aligned in memory).
 * Contains all hardware-touched structures so the driver performs zero mallocs.
 */
typedef struct tb371fc_usb_cdc_dma {
    uint32_t event_ring[TB371FC_USB_CDC_EVENT_RING_WORDS];
    tb371fc_dwc3_trb_t ep0_trb;
    tb371fc_dwc3_trb_t bulk_in_trb;
    uint8_t setup_buf[8];
    uint8_t pad0[8];
    uint8_t ep0_buf[TB371FC_USB_CDC_EP0_BUF_BYTES];
    uint8_t bulk_in_buf[TB371FC_USB_CDC_BULK_MPS_HS];
} tb371fc_usb_cdc_dma_t;

typedef struct tb371fc_usb_mmio_ops {
    void *ctx;
    uint32_t (*read32)(void *ctx, uint32_t offset);
    void (*write32)(void *ctx, uint32_t offset, uint32_t value);
    void (*delay_us)(void *ctx, unsigned int us);
    void (*barrier)(void *ctx);
    void (*cache_clean)(void *ctx, const void *addr, size_t len);
    void (*cache_invalidate)(void *ctx, void *addr, size_t len);
} tb371fc_usb_mmio_ops_t;

typedef struct tb371fc_usb_cdc_config {
    tb371fc_usb_mmio_ops_t dwc3;   /* required: 0x0a600000 (includes QSCRATCH @ +0xf8800) */
    tb371fc_usb_mmio_ops_t hsphy;  /* optional: 0x088e3000 */
    tb371fc_usb_mmio_ops_t gcc;    /* optional: 0x00100000 */
    tb371fc_usb_cdc_dma_t *dma;    /* required: 64B-aligned static DMA arena */
    uint64_t dma_pa;               /* required: physical/IOVA address of dma */
    uint32_t poll_budget;          /* 0 -> TB371FC_USB_CDC_DEFAULT_POLL_BUDGET */
    uint8_t preserve_bootloader_phy; /* 1: keep active bootloader HS PHY & clocks */
    uint8_t crlf_expand;           /* 1: translate '\n' to "\r\n" in putc */
} tb371fc_usb_cdc_config_t;

typedef struct tb371fc_usb_cdc_line_coding {
    uint32_t dw_dte_rate;
    uint8_t b_char_format;
    uint8_t b_parity_type;
    uint8_t b_data_bits;
} tb371fc_usb_cdc_line_coding_t;

typedef struct tb371fc_usb_cdc {
    tb371fc_usb_cdc_config_t cfg;
    uint32_t snpsid;
    uint32_t ev_pos;
    uint32_t bulk_in_mps;
    uint8_t initialized;
    uint8_t connected;
    uint8_t high_speed;
    uint8_t configured;
    uint8_t dev_addr;
    uint8_t control_line_state;
    uint8_t ep0_stage;
    uint8_t ep0_dir_in;
    uint8_t ep0_pending_set_line_coding;
    uint8_t tx_in_flight;
    uint8_t bulk_in_rsc_idx;
    uint8_t faulted;
    tb371fc_usb_cdc_line_coding_t line_coding;
    /* Static TX ring buffer (zero dynamic allocation). */
    uint8_t tx_ring[TB371FC_USB_CDC_TX_RING_BYTES];
    uint32_t tx_head;
    uint32_t tx_tail;
    uint32_t tx_count;
    uint32_t tx_in_flight_len;
    /* Telemetry counters. */
    uint32_t tx_bytes_enqueued;
    uint32_t tx_bytes_sent;
    uint32_t tx_dropped_bytes;
    uint32_t tx_transfers_completed;
    uint32_t ep0_setup_count;
    uint32_t ep0_stall_count;
    uint32_t bus_reset_count;
    uint32_t poll_timeouts;
} tb371fc_usb_cdc_t;

#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE

/* Pure token-bounded boot-arg parser for "tb371fc-usb-console=1" (default 0). */
int tb371fc_usb_console_boot_arg_enabled(const char *cmdline);

/* Initialize USB1 HS DWC3 controller into CDC-ACM peripheral mode (bounded polling). */
tb371fc_usb_status_t tb371fc_usb_cdc_init(
    tb371fc_usb_cdc_t *dev,
    const tb371fc_usb_cdc_config_t *cfg);

/* Drain up to max_events from DWC3 event ring 0 and advance EP0 / Bulk-IN state. */
tb371fc_usb_status_t tb371fc_usb_cdc_poll(
    tb371fc_usb_cdc_t *dev,
    unsigned int max_events);

/* Non-blocking TX enqueue + bounded poll kick; never blocks APSS watchdog. */
void tb371fc_usb_cdc_putc(tb371fc_usb_cdc_t *dev, char c);
size_t tb371fc_usb_cdc_write(tb371fc_usb_cdc_t *dev, const char *data, size_t len);

/* Bounded best-effort flush; stops after max_polls even if host is absent. */
tb371fc_usb_status_t tb371fc_usb_cdc_flush(
    tb371fc_usb_cdc_t *dev,
    unsigned int max_polls);

/* Global PE_kputc / First-Light console shim (NULL/disabled by default). */
void tb371fc_usb_console_attach(tb371fc_usb_cdc_t *dev);
tb371fc_usb_cdc_t *tb371fc_usb_console_current(void);
void tb371fc_usb_console_pe_kputc(char c);
void tb371fc_usb_console_poll(unsigned int max_events);

#endif /* XNU_ROUTE_A_TB371FC_USB_CONSOLE */

#ifdef __cplusplus
}
#endif

#endif /* TB371FC_USB_DWC3_CDC_H */
