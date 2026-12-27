/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, zero-allocation, strictly read-only SM8250 PCIe0 Root Complex +
 * QCA6390 Wi-Fi (ath11k, PCI VID:DID 17cb:1101) hardware probe, config-space
 * enumeration, BAR validator, and MHI/BHI state inspector for Lenovo TB371FC.
 *
 * Hardware map cross-checked against cyjin-yl/tb371fc-mainline (Linux 7.3.y
 * sm8250-lenovo-tb371fc.dts, patches 0002 & 0056), sm8250.dtsi, and
 * cyjin-yl/qemu-tb371fc (qcom-sm8250-pcie.c & qcom-sm8250-gcc-data.inc):
 *   - pcie0 PARF   : 0x01c00000 (0x3000)
 *   - pcie0 MHI    : 0x01c03000 (0x1000)
 *   - pcie0 QMP PHY: 0x01c06000 (0x1000, qcom,sm8250-qmp-gen3x1-pcie-phy)
 *   - pcie0 DBI    : 0x60000000 (0x0f1d), ELBI: 0x60000f20 (0x00a8)
 *   - pcie0 iATU   : 0x60001000 (0x1000)
 *   - pcie0 CONFIG : 0x60100000 (0x100000)
 *   - pcie0 IO     : 0x60200000 (0x100000)
 *   - pcie0 MMIO   : 0x60300000 (0x03d00000 -> [0x60300000, 0x64000000))
 *   - TLMM (NORTH) : GPIO20 WLAN_EN, GPIO79 PERST# (active-low),
 *                    GPIO80 CLKREQ# (pci_e0), GPIO81 WAKE# (active-high)
 *   - QCA6390 PMU  : vreg_s6a_0p95, vreg_s8c_1p35, vreg_s5a_1p9, vreg_s4a_1p8,
 *                    internal LDO8 vreg_pmu_pcie_0p9, LDO9 vreg_pmu_pcie_1p8
 *
 * Hard safety invariants:
 *   - Strictly bounded poll budgets everywhere; never stalls APSS watchdog.
 *   - Strictly read-only on QCA6390 MHI/BHI MMIO; NEVER writes BHI image
 *     download registers, doorbells, OTP/NVM, or firmware.
 *   - Emits zero defined symbols unless compiled with -DXNU_ROUTE_A_TB371FC_PCIE0_WIFI=1.
 */
#ifndef TB371FC_PCIE0_WIFI_H
#define TB371FC_PCIE0_WIFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- SM8250 PCIe0 physical address map (sm8250.dtsi) ---------- */
#define TB371FC_PCIE0_PARF_PA                  0x01c00000ULL
#define TB371FC_PCIE0_PARF_SIZE                0x00003000ULL
#define TB371FC_PCIE0_RC_MHI_PA                0x01c03000ULL
#define TB371FC_PCIE0_RC_MHI_SIZE              0x00001000ULL
#define TB371FC_PCIE0_PHY_PA                   0x01c06000ULL
#define TB371FC_PCIE0_PHY_SIZE                 0x00001000ULL
#define TB371FC_PCIE0_DBI_PA                   0x60000000ULL
#define TB371FC_PCIE0_DBI_SIZE                 0x00001000ULL
#define TB371FC_PCIE0_ELBI_PA                  0x60000f20ULL
#define TB371FC_PCIE0_ELBI_SIZE                0x000000a8ULL
#define TB371FC_PCIE0_IATU_PA                  0x60001000ULL
#define TB371FC_PCIE0_IATU_SIZE                0x00001000ULL
#define TB371FC_PCIE0_CONF_PA                  0x60100000ULL
#define TB371FC_PCIE0_CONF_SIZE                0x00100000ULL
#define TB371FC_PCIE0_IO_PA                    0x60200000ULL
#define TB371FC_PCIE0_IO_SIZE                  0x00100000ULL
#define TB371FC_PCIE0_MMIO_PA                  0x60300000ULL
#define TB371FC_PCIE0_MMIO_SIZE                0x03d00000ULL
#define TB371FC_PCIE0_MMIO_END                 (TB371FC_PCIE0_MMIO_PA + TB371FC_PCIE0_MMIO_SIZE)

#define TB371FC_PCIE0_SMMU_RC_SID              0x1c00u
#define TB371FC_PCIE0_SMMU_EP_SID              0x1c01u

/* ---------- SM8250 GCC PCIe0 clocks, resets, and GDSC (0x00100000) ---------- */
#define TB371FC_PCIE0_GCC_PA                   0x00100000ULL
#define TB371FC_PCIE0_GCC_APCS_VOTE_1_OFF      0x00052008u
#define TB371FC_PCIE0_GCC_VOTE1_SLV_AXI        (1u << 0)
#define TB371FC_PCIE0_GCC_VOTE1_MSTR_AXI       (1u << 1)
#define TB371FC_PCIE0_GCC_VOTE1_CFG_AHB        (1u << 2)
#define TB371FC_PCIE0_GCC_VOTE1_AUX            (1u << 3)
#define TB371FC_PCIE0_GCC_VOTE1_PIPE           (1u << 4)
#define TB371FC_PCIE0_GCC_VOTE1_SLV_Q2A        (1u << 5)
#define TB371FC_PCIE0_GCC_VOTE1_CORE_MASK      0x0000002fu /* all except PIPE (enabled after PHY) */
#define TB371FC_PCIE0_GCC_VOTE1_ALL_MASK       0x0000003fu

#define TB371FC_GCC_PCIE_0_BCR                 0x0006b000u
#define TB371FC_GCC_PCIE_0_GDSCR               0x0006b004u
#define TB371FC_GCC_PCIE_0_SLV_Q2A_CBCR        0x0006b010u
#define TB371FC_GCC_PCIE_0_SLV_AXI_CBCR        0x0006b014u
#define TB371FC_GCC_PCIE_0_MSTR_AXI_CBCR       0x0006b01cu
#define TB371FC_GCC_PCIE_0_CFG_AHB_CBCR        0x0006b024u
#define TB371FC_GCC_PCIE_0_AUX_CBCR            0x0006b028u
#define TB371FC_GCC_PCIE_0_PIPE_CBCR           0x0006b02cu
#define TB371FC_GCC_PCIE_0_LINK_DOWN_BCR       0x0006c014u
#define TB371FC_GCC_PCIE_0_PHY_BCR             0x0006c01cu
#define TB371FC_GCC_PCIE_0_NOCSR_COM_PHY_BCR   0x0006c020u
#define TB371FC_GCC_PCIE_PHY_AUX_CBCR          0x0006f004u
#define TB371FC_GCC_PCIE0_PHY_REFGEN_CBCR      0x0006f02cu
#define TB371FC_GCC_PCIE_WIFI_CLKREF_EN        0x0008c004u
#define TB371FC_GCC_DDRSS_PCIE_SF_TBU_CBCR     0x0008d058u
#define TB371FC_GCC_AGGRE_NOC_PCIE_TBU_CBCR    0x0009000cu

#define TB371FC_PCIE0_GCC_GDSCR_SW_COLLAPSE    (1u << 0)
#define TB371FC_PCIE0_GCC_GDSCR_PWR_ON         (1u << 31)
#define TB371FC_PCIE0_GCC_CBCR_CLK_ENABLE      (1u << 0)
#define TB371FC_PCIE0_GCC_CBCR_HW_CTL          (1u << 1)
#define TB371FC_PCIE0_GCC_CBCR_CLK_OFF         (1u << 31)

/* ---------- SM8250 TLMM PCIe0 & QCA6390 GPIOs (all NORTH tile 0x900000) ---------- */
#define TB371FC_PCIE0_TLMM_PA                  0x0f000000ULL
#define TB371FC_PCIE0_TLMM_TILE_NORTH          0x00900000u
#define TB371FC_PCIE0_TLMM_GPIO_STRIDE         0x00001000u
#define TB371FC_PCIE0_GPIO_WLAN_EN             20u
#define TB371FC_PCIE0_GPIO_PERST_N             79u
#define TB371FC_PCIE0_GPIO_CLKREQ_N            80u
#define TB371FC_PCIE0_GPIO_WAKE_N              81u
#define TB371FC_PCIE0_TLMM_CLKREQ_FUNC         1u /* pci_e0 */

/* ---------- PARF, QMP Gen3x1 PHY, DBI, and DWC iATU Registers ---------- */
#define TB371FC_PARF_SYS_CTRL                  0x0000u
#define TB371FC_PARF_PM_CTRL                   0x0020u
#define TB371FC_PARF_PHY_CTRL                  0x0040u
#define TB371FC_PARF_MHI_CLOCK_RESET_CTRL      0x0174u
#define TB371FC_PARF_LTSSM                     0x01b0u
#define TB371FC_PARF_DBI_BASE_ADDR             0x0350u
#define TB371FC_PARF_SLV_ADDR_SPACE_SIZE       0x0358u
#define TB371FC_PARF_DEVICE_TYPE               0x1000u

#define TB371FC_PARF_DEVICE_TYPE_RC            4u
#define TB371FC_PARF_LTSSM_ENABLE              (1u << 8)
#define TB371FC_PARF_LTSSM_STATE_MASK          0x3fu
#define TB371FC_PARF_LTSSM_L0                  0x11u

#define TB371FC_QMP_PHY_SW_RESET               0x0800u
#define TB371FC_QMP_PHY_PCS_STATUS             0x0814u
#define TB371FC_QMP_PHY_POWER_DOWN_CTRL        0x0840u
#define TB371FC_QMP_PHY_START_CTRL             0x0844u
#define TB371FC_QMP_PHY_PWRDN_SW_REFCLK       0x03u /* SW_PWRDN | REFCLK_DRV_DSBL */
#define TB371FC_QMP_PHY_START_SERDES_PCS      0x03u /* SERDES_START | PCS_START */
#define TB371FC_PARF_DBI_BASE_ADDR_V2         0x0350u
#define TB371FC_PARF_DBI_BASE_ADDR_V2_HI      0x0354u
#define TB371FC_PARF_SLV_ADDR_SPACE_SIZE_V2   0x0358u
#define TB371FC_PARF_SLV_ADDR_SPACE_SIZE_HI   0x035cu
#define TB371FC_PARF_ATU_BASE_ADDR            0x0634u
#define TB371FC_PARF_ATU_BASE_ADDR_HI         0x0638u
#define TB371FC_PARF_SLV_ADDR_SPACE_SZ_HI_VAL 0x80000000u
#define TB371FC_PARF_AXI_MSTR_WR_ADDR_HALT_V2 0x01a8u

#define TB371FC_QMP_PHY_STATUS_NOT_READY       (1u << 6)

#define TB371FC_DBI_VENDOR_DEVICE              0x0000u
#define TB371FC_DBI_COMMAND                    0x0004u
#define TB371FC_DBI_CLASS_REV                  0x0008u
#define TB371FC_DBI_BUS_NUMBERS                0x0018u
#define TB371FC_DBI_LINK_CTL_STS               0x0080u
#define TB371FC_DBI_PHY_DEBUG_R1               0x072cu
#define TB371FC_DBI_RO_WR_EN                   0x08bcu

#define TB371FC_DBI_LINK_DLL_ACTIVE            (1u << 29)
#define TB371FC_DBI_PHY_DBG_XMLH_LINK_UP       (1u << 4)
#define TB371FC_PCIE0_RC_VENDOR_ID             0x17cbu
#define TB371FC_PCIE0_RC_DEVICE_ID             0x0108u

/* DWC Unroll iATU Outbound Region registers (region n at n * 0x200). */
#define TB371FC_IATU_OUTBOUND_OFF(n)           ((uint32_t)(n) * 0x200u)
#define TB371FC_IATU_REGION_CTRL_1             0x0000u
#define TB371FC_IATU_REGION_CTRL_2             0x0004u
#define TB371FC_IATU_LWR_BASE_ADDR             0x0008u
#define TB371FC_IATU_UPPER_BASE_ADDR           0x000cu
#define TB371FC_IATU_LIMIT_ADDR                0x0010u
#define TB371FC_IATU_LWR_TARGET_ADDR           0x0014u
#define TB371FC_IATU_UPPER_TARGET_ADDR         0x0018u
#define TB371FC_IATU_TYPE_MEM                  0x0000u
#define TB371FC_IATU_TYPE_CFG0                 0x0004u
#define TB371FC_IATU_CTRL2_ENABLE              (1u << 31)

/* ---------- QCA6390 Endpoint & MHI/BHI Read-Only Registers ---------- */
#define TB371FC_QCA6390_VENDOR_ID              0x17cbu
#define TB371FC_QCA6390_DEVICE_ID              0x1101u
#define TB371FC_QCA6390_MIN_BAR_SIZE           0x00002000ULL
#define TB371FC_QCA6390_DEFAULT_BAR_SIZE       0x00100000ULL /* 1 MiB BAR0 */

#define TB371FC_PCI_CFG_VENDOR_DEVICE          0x0000u
#define TB371FC_PCI_CFG_COMMAND_STATUS         0x0004u
#define TB371FC_PCI_CMD_MEMORY_SPACE           (1u << 1)
#define TB371FC_PCI_CMD_BUS_MASTER             (1u << 2) /* MUST remain 0 (fail-closed) in read-only mode */
#define TB371FC_PCI_CFG_CLASS_REV              0x0008u
#define TB371FC_PCI_CFG_HEADER_TYPE            0x000cu
#define TB371FC_PCI_CFG_BAR0                   0x0010u
#define TB371FC_PCI_CFG_BAR1                   0x0014u
#define TB371FC_PCI_CFG_SUBSYS_ID              0x002cu
#define TB371FC_PCI_CFG_CAP_PTR                0x0034u

/* MHI register offsets (relative to QCA6390 BAR0, read-only). */
#define TB371FC_MHI_REGLEN                     0x0000u
#define TB371FC_MHI_VER                        0x0008u
#define TB371FC_MHI_CFG                        0x0010u
#define TB371FC_MHI_CHDBOFF                    0x0018u
#define TB371FC_MHI_ERDBOFF                    0x0020u
#define TB371FC_MHI_BHIOFF                     0x0028u
#define TB371FC_MHI_BHIEOFF                    0x002cu
#define TB371FC_MHI_CTRL                       0x0038u
#define TB371FC_MHI_STATUS                     0x0048u

#define TB371FC_MHI_STATUS_READY_BIT           (1u << 0)
#define TB371FC_MHI_STATUS_SYSERR_BIT          (1u << 2)
#define TB371FC_MHI_STATUS_STATE_SHIFT         8u
#define TB371FC_MHI_STATUS_STATE_MASK          0xffu

/* BHI register offsets (relative to BHIOFF, read-only). */
#define TB371FC_BHI_VERSION_MINOR              0x0000u
#define TB371FC_BHI_VERSION_MAJOR              0x0004u
#define TB371FC_BHI_IMGADDR_LOW                0x0008u /* NEVER WRITTEN by read-only probe */
#define TB371FC_BHI_IMGADDR_HIGH               0x000cu /* NEVER WRITTEN by read-only probe */
#define TB371FC_BHI_IMGSIZE                    0x0010u /* NEVER WRITTEN by read-only probe */
#define TB371FC_BHI_IMGTXDB                    0x0018u /* NEVER WRITTEN by read-only probe */
#define TB371FC_BHI_EXECENV                    0x0028u /* Linux drivers/bus/mhi/common.h BHI_EXECENV */
#define TB371FC_BHI_STATUS                     0x002cu /* Linux drivers/bus/mhi/common.h BHI_STATUS */
#define TB371FC_BHI_ERRCODE                    0x0030u /* Linux drivers/bus/mhi/common.h BHI_ERRCODE */
#define TB371FC_BHI_ERRDBG1                    0x0034u /* Linux drivers/bus/mhi/common.h BHI_ERRDBG1 */
#define TB371FC_BHI_ERRDBG2                    0x0038u /* Linux drivers/bus/mhi/common.h BHI_ERRDBG2 */
#define TB371FC_BHI_ERRDBG3                    0x003cu /* Linux drivers/bus/mhi/common.h BHI_ERRDBG3 */
#define TB371FC_BHI_SERIALNU                   0x0040u /* FORBIDDEN to read/log (hardware privacy invariant) */
#define TB371FC_BHI_MSMHWID0                   0x004cu /* Linux drivers/bus/mhi/common.h BHI_MSMHWID(0) */
#define TB371FC_BHI_SOC_HW_VER                 0x0224u
#define TB371FC_BHI_MIN_WINDOW_BYTES           0x0060u
#define TB371FC_BHI_STATUS_MASK                0xc0000000u
#define TB371FC_BHI_STATUS_SHIFT               30u

/* BHIe read-only vector/status offsets (drivers/bus/mhi/common.h; NEVER write DB/ADDR/SIZE!). */
#define TB371FC_BHIE_TXVECADDR_LOW             0x002cu
#define TB371FC_BHIE_TXVECADDR_HIGH            0x0030u
#define TB371FC_BHIE_TXVECSIZE                 0x0034u
#define TB371FC_BHIE_TXVECDB                   0x003cu /* NEVER WRITTEN */
#define TB371FC_BHIE_TXVECSTATUS               0x0044u
#define TB371FC_BHIE_RXVECADDR_LOW             0x0060u
#define TB371FC_BHIE_RXVECADDR_HIGH            0x0064u
#define TB371FC_BHIE_RXVECSIZE                 0x0068u
#define TB371FC_BHIE_RXVECDB                   0x0070u /* NEVER WRITTEN */
#define TB371FC_BHIE_RXVECSTATUS               0x0078u
#define TB371FC_BHIE_MIN_WINDOW_BYTES          0x0080u

/* MHI 1.0 specification ring/context constants (drivers/bus/mhi/host/internal.h). */
#define TB371FC_MHI_PAGE_ALIGN                 4096ULL
#define TB371FC_MHI_TRE_BYTES                  16u
#define TB371FC_MHI_MIN_RING_BYTES             256ULL   /* >= 16 TREs */
#define TB371FC_MHI_MAX_RING_BYTES             65536ULL /* <= 4096 TREs */
#define TB371FC_MHI_CHTYPE_OUTBOUND            1u
#define TB371FC_MHI_CHTYPE_INBOUND             2u
#define TB371FC_MHI_ERTYPE_VALID               1u
#define TB371FC_BHI_MAX_VEC_ENTRIES            256u

typedef enum tb371fc_mhi_state {
    TB371FC_MHI_STATE_RESET = 0u,
    TB371FC_MHI_STATE_READY = 1u,
    TB371FC_MHI_STATE_M0 = 2u,
    TB371FC_MHI_STATE_M1 = 3u,
    TB371FC_MHI_STATE_M2 = 4u,
    TB371FC_MHI_STATE_M3 = 5u,
    TB371FC_MHI_STATE_SYS_ERR = 0xffu,
} tb371fc_mhi_state_t;

typedef enum tb371fc_bhi_execenv {
    TB371FC_BHI_EE_PBL = 0u,
    TB371FC_BHI_EE_SBL = 1u,
    TB371FC_BHI_EE_AMSS = 2u,
    TB371FC_BHI_EE_RDDM = 3u,
    TB371FC_BHI_EE_WFW = 4u,
    TB371FC_BHI_EE_PTHRU = 5u,
    TB371FC_BHI_EE_EDL = 6u,
} tb371fc_bhi_execenv_t;

typedef enum tb371fc_pcie_status {
    TB371FC_PCIE_OK = 0,
    TB371FC_PCIE_ERR_INVAL = -22,
    TB371FC_PCIE_ERR_TIMEOUT = -110,
    TB371FC_PCIE_ERR_IO = -5,
    TB371FC_PCIE_ERR_NODEV = -19,
    TB371FC_PCIE_ERR_BAR = -34,
    TB371FC_PCIE_ERR_PROTO = -71,
} tb371fc_pcie_status_t;

typedef struct tb371fc_pcie_mmio_ops {
    void *ctx;
    uint32_t (*read32)(void *ctx, uint32_t offset);
    void (*write32)(void *ctx, uint32_t offset, uint32_t value);
    void (*delay_us)(void *ctx, unsigned int us);
} tb371fc_pcie_mmio_ops_t;

typedef struct tb371fc_pcie0_config {
    tb371fc_pcie_mmio_ops_t gcc;
    tb371fc_pcie_mmio_ops_t tlmm;
    tb371fc_pcie_mmio_ops_t parf;
    tb371fc_pcie_mmio_ops_t phy;
    tb371fc_pcie_mmio_ops_t dbi;
    tb371fc_pcie_mmio_ops_t iatu;
    tb371fc_pcie_mmio_ops_t cfg0;
    tb371fc_pcie_mmio_ops_t ep_mmio; /* Read-only window mapped to validated BAR0 */
    uint32_t poll_budget;
    uint8_t allow_power_toggle;      /* 0 = read-only WLAN_EN; 1 = assert WLAN_EN */
    uint8_t preserve_active_link;    /* 1 = skip PHY/PERST reset if link already L0 */
} tb371fc_pcie0_config_t;

typedef struct tb371fc_pcie0_bar_info {
    uint64_t base;
    uint64_t size;
    uint8_t is_64bit;
    uint8_t prefetchable;
    uint8_t valid;
} tb371fc_pcie0_bar_info_t;

typedef struct tb371fc_qca6390_mhi_info {
    uint32_t reglen;
    uint32_t version;
    uint8_t ver_major;
    uint8_t ver_minor;
    uint32_t cfg;
    uint8_t num_channels;
    uint8_t num_hw_channels;
    uint8_t num_event_rings;
    uint8_t num_hw_event_rings;
    uint32_t chdboff;
    uint32_t erdboff;
    uint32_t bhioff;
    uint32_t bhieoff;
    uint32_t mhictrl;
    uint32_t mhistatus;
    uint8_t ready;
    uint8_t mhi_state;
    uint8_t sys_err_detected;
    /* BHI read-only snapshot */
    uint8_t bhi_valid;
    uint32_t bhi_ver_minor;
    uint32_t bhi_ver_major;
    uint32_t bhi_status;
    uint32_t bhi_errcode;
    uint32_t bhi_serial; /* Always 0 (redacted; BHI_SERIALNU +0x40 is NEVER read) */
    uint32_t bhi_execenv;
    uint32_t bhi_soc_hw_ver;
    uint8_t rddm_detected;
} tb371fc_qca6390_mhi_info_t;

typedef struct tb371fc_pcie0_wifi {
    tb371fc_pcie0_config_t cfg;
    uint8_t clocks_ready;
    uint8_t phy_ready;
    uint8_t link_up;
    uint8_t ltssm_state;
    uint8_t link_speed;
    uint8_t link_width;
    uint8_t wlan_en_state;
    uint8_t wake_n_state;
    uint16_t rc_vendor_id;
    uint16_t rc_device_id;
    /* Enumerated QCA6390 endpoint identity */
    uint8_t ep_present;
    uint16_t ep_command; /* Verified BME=0 during read-only enumeration */
    uint16_t ep_vendor_id;
    uint16_t ep_device_id;
    uint32_t ep_class_rev;
    uint8_t ep_header_type;
    uint16_t ep_subsys_vendor;
    uint16_t ep_subsys_device;
    uint8_t ep_cap_ptr;
    tb371fc_pcie0_bar_info_t bar0;
    tb371fc_qca6390_mhi_info_t mhi;
} tb371fc_pcie0_wifi_t;

static inline uint32_t tb371fc_pcie0_tlmm_offset(unsigned int gpio) {
    if (gpio == TB371FC_PCIE0_GPIO_WLAN_EN ||
        gpio == TB371FC_PCIE0_GPIO_PERST_N ||
        gpio == TB371FC_PCIE0_GPIO_CLKREQ_N ||
        gpio == TB371FC_PCIE0_GPIO_WAKE_N) {
        return TB371FC_PCIE0_TLMM_TILE_NORTH + gpio * TB371FC_PCIE0_TLMM_GPIO_STRIDE;
    }
    return UINT32_MAX;
}

#if defined(XNU_ROUTE_A_TB371FC_PCIE0_WIFI) && XNU_ROUTE_A_TB371FC_PCIE0_WIFI

/* Strictly validate a decoded PCIe BAR against SM8250 PCIe0 outbound MMIO bounds. */
tb371fc_pcie_status_t tb371fc_pcie0_validate_bar(
    uint32_t bar_lo,
    uint32_t bar_hi,
    uint64_t bar_size,
    tb371fc_pcie0_bar_info_t *out);

/* Bring up SM8250 PCIe0 clocks, TLMM, QMP PHY, PARF RC, and bounded L0 link training. */
tb371fc_pcie_status_t tb371fc_pcie0_rc_train_link(
    tb371fc_pcie0_wifi_t *dev,
    const tb371fc_pcie0_config_t *cfg);

/* Enumerate Bus 1 Dev 0 Fn 0 via iATU CFG0, verify QCA6390 17cb:1101, validate BAR0. */
tb371fc_pcie_status_t tb371fc_pcie0_enumerate_qca6390(
    tb371fc_pcie0_wifi_t *dev,
    uint64_t expected_bar0_size);

/* Strictly read-only MHI + BHI register inspection with bounds & fault interception. */
tb371fc_pcie_status_t tb371fc_pcie0_probe_qca6390_mhi_readonly(
    tb371fc_pcie0_wifi_t *dev);

/* MHI 1.0 wire-exact 44-byte channel/event/command contexts (drivers/bus/mhi/common.h).
 * 64-bit addresses are split into lo/hi 32-bit words so the struct is strictly 44 bytes with
 * 4-byte natural alignment and zero unaligned-access UB in standard C11. */
typedef struct tb371fc_mhi_chan_ctx {
    uint32_t chcfg;
    uint32_t chtype;
    uint32_t erindex;
    uint32_t rbase_lo;
    uint32_t rbase_hi;
    uint32_t rlen_lo;
    uint32_t rlen_hi;
    uint32_t rp_lo;
    uint32_t rp_hi;
    uint32_t wp_lo;
    uint32_t wp_hi;
} tb371fc_mhi_chan_ctx_t;

typedef struct tb371fc_mhi_event_ctx {
    uint32_t intmod;
    uint32_t ertype;
    uint32_t msivec;
    uint32_t rbase_lo;
    uint32_t rbase_hi;
    uint32_t rlen_lo;
    uint32_t rlen_hi;
    uint32_t rp_lo;
    uint32_t rp_hi;
    uint32_t wp_lo;
    uint32_t wp_hi;
} tb371fc_mhi_event_ctx_t;

typedef struct tb371fc_mhi_cmd_ctx {
    uint32_t reserved0;
    uint32_t reserved1;
    uint32_t reserved2;
    uint32_t rbase_lo;
    uint32_t rbase_hi;
    uint32_t rlen_lo;
    uint32_t rlen_hi;
    uint32_t rp_lo;
    uint32_t rp_hi;
    uint32_t wp_lo;
    uint32_t wp_hi;
} tb371fc_mhi_cmd_ctx_t;

static inline uint64_t tb371fc_mhi_u64(uint32_t lo, uint32_t hi) {
    return (uint64_t)lo | ((uint64_t)hi << 32);
}

typedef struct tb371fc_mhi_tre {
    uint64_t ptr;
    uint32_t dword[2];
} tb371fc_mhi_tre_t;

typedef struct tb371fc_bhi_vec_entry {
    uint64_t dma_addr;
    uint64_t size;
} tb371fc_bhi_vec_entry_t;

typedef struct tb371fc_bhi_status_snapshot {
    uint8_t valid;
    uint8_t bhie_valid;
    uint8_t bhi_status_code;
    uint32_t bhi_status_raw;
    uint32_t bhi_errcode;
    uint32_t bhi_execenv;
    uint64_t bhie_txvec_addr;
    uint32_t bhie_txvec_size;
    uint32_t bhie_txvec_status;
} tb371fc_bhi_status_snapshot_t;

typedef struct tb371fc_mhi_readiness {
    uint8_t bme_clear;
    uint8_t bar0_valid;
    uint8_t mhi_ver_valid;
    uint8_t bhi_valid;
    uint8_t sys_err_clear;
    uint8_t rddm_clear;
    uint8_t ready_for_authorized_bringup;
    tb371fc_mhi_state_t current_state;
    tb371fc_mhi_state_t next_allowed_state;
} tb371fc_mhi_readiness_t;

/* End-to-end read-only bringup: train RC link -> enumerate QCA6390 -> inspect MHI/BHI. */
tb371fc_pcie_status_t tb371fc_pcie0_wifi_probe_all(
    tb371fc_pcie0_wifi_t *dev,
    const tb371fc_pcie0_config_t *cfg,
    uint64_t expected_bar0_size);

/* Pure zero-allocation MHI 1.0 ring/context & BHI segment table validators (no MMIO writes). */
tb371fc_pcie_status_t tb371fc_pcie0_validate_mhi_ring(
    uint64_t rbase,
    uint64_t rlen,
    uint64_t rp,
    uint64_t wp);

tb371fc_pcie_status_t tb371fc_pcie0_validate_mhi_contexts(
    const tb371fc_qca6390_mhi_info_t *mhi,
    uint64_t bar0_size,
    const tb371fc_mhi_cmd_ctx_t *cmd_ctx,
    const tb371fc_mhi_event_ctx_t *er_ctxs,
    size_t er_count,
    const tb371fc_mhi_chan_ctx_t *ch_ctxs,
    const uint8_t *ch_ids,
    size_t ch_count);

tb371fc_pcie_status_t tb371fc_pcie0_validate_bhi_vec_table(
    const tb371fc_bhi_vec_entry_t *entries,
    size_t count,
    uint64_t max_total_bytes,
    uint64_t *out_total_bytes);

/* Read-only BHI/BHIe status snapshot (NEVER reads BHI_SERIALNU +0x40; ZERO writes). */
tb371fc_pcie_status_t tb371fc_pcie0_read_bhi_status_readonly(
    const tb371fc_pcie0_wifi_t *dev,
    tb371fc_bhi_status_snapshot_t *out);

/* Read-only MHI state transition table (RESET -> READY -> M0; intercepts SYS_ERR/RDDM). */
tb371fc_pcie_status_t tb371fc_pcie0_mhi_transition_allowed(
    tb371fc_mhi_state_t from,
    tb371fc_mhi_state_t to,
    uint32_t mhistatus,
    uint32_t bhi_execenv);

tb371fc_pcie_status_t tb371fc_pcie0_mhi_check_readiness_readonly(
    const tb371fc_pcie0_wifi_t *dev,
    tb371fc_mhi_readiness_t *out);

#endif /* XNU_ROUTE_A_TB371FC_PCIE0_WIFI */

#ifdef __cplusplus
}
#endif

#endif /* TB371FC_PCIE0_WIFI_H */
