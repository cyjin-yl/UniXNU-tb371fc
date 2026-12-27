/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, zero-allocation SM8250 GENI HS-UART6 + QCA6390 Bluetooth
 * probe & HCI initialization layer for Lenovo TB371FC.
 *
 * Hardware map cross-checked against cyjin-yl/tb371fc-mainline (Linux 7.3.y
 * sm8250-lenovo-tb371fc.dts, patches 0002, 0010, 0011) and sm8250.dtsi:
 *   - uart6 (hsuart0) : 0x00998000 (QUPv3 wrapper 0 SE6, 0x4000, GIC SPI 607)
 *   - QUP0 wrapper    : 0x009c0000 (HW version 0x20050000)
 *   - GCC clocks      : 0x00100000 (APCS_VOTE_1 0x52008: W0 M/S AHB, CORE/2X, S6)
 *   - TLMM pins       : GPIO16-19 (qup6, NORTH tile), GPIO21 (BT_EN), GPIO124 (SW_CTRL)
 *   - DT MAC property : bluetooth/local-bd-address (6-byte LSB-first placeholder;
 *                       NEVER hardcode any real device MAC address).
 *
 * Emits zero defined symbols unless compiled with -DXNU_ROUTE_A_TB371FC_BT_QCA6390=1.
 */
#ifndef TB371FC_BT_QCA6390_H
#define TB371FC_BT_QCA6390_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- SM8250 UART6 / QUP0 / GCC / TLMM hardware constants ---------- */
#define TB371FC_BT_UART_SE_PA                  0x00998000ULL
#define TB371FC_BT_UART_SE_SIZE                0x00004000ULL
#define TB371FC_BT_QUP0_WRAP_PA                0x009c0000ULL
#define TB371FC_BT_QUP0_WRAP_SIZE              0x00002000ULL
#define TB371FC_BT_UART_GIC_SPI                607u

#define TB371FC_BT_GCC_PA                      0x00100000ULL
#define TB371FC_BT_GCC_APCS_VOTE_1_OFF         0x00052008u
#define TB371FC_BT_GCC_VOTE1_W0_M_AHB          (1u << 6)
#define TB371FC_BT_GCC_VOTE1_W0_S_AHB          (1u << 7)
#define TB371FC_BT_GCC_VOTE1_W0_CORE           (1u << 8)
#define TB371FC_BT_GCC_VOTE1_W0_CORE_2X        (1u << 9)
#define TB371FC_BT_GCC_VOTE1_W0_S6             (1u << 16)
#define TB371FC_BT_GCC_VOTE1_UART6_MASK        (TB371FC_BT_GCC_VOTE1_W0_M_AHB | \
                                                TB371FC_BT_GCC_VOTE1_W0_S_AHB | \
                                                TB371FC_BT_GCC_VOTE1_W0_CORE | \
                                                TB371FC_BT_GCC_VOTE1_W0_CORE_2X | \
                                                TB371FC_BT_GCC_VOTE1_W0_S6)

#define TB371FC_BT_GCC_CBCR_W0_M_AHB           0x00017004u
#define TB371FC_BT_GCC_CBCR_W0_S_AHB           0x00017008u
#define TB371FC_BT_GCC_CBCR_W0_S6              0x0001772cu
#define TB371FC_BT_GCC_RCG_W0_S6               0x00017730u
#define TB371FC_BT_GCC_CBCR_W0_CORE            0x00023000u
#define TB371FC_BT_GCC_CBCR_W0_CORE_2X         0x00023008u
#define TB371FC_BT_GCC_CBCR_CLK_OFF            (1u << 31)

#define TB371FC_BT_TLMM_PA                     0x0f000000ULL
#define TB371FC_BT_TLMM_TILE_NORTH             0x00900000u
#define TB371FC_BT_TLMM_GPIO_STRIDE            0x00001000u
#define TB371FC_BT_GPIO_UART6_CTS              16u
#define TB371FC_BT_GPIO_UART6_RFR              17u
#define TB371FC_BT_GPIO_UART6_TX               18u
#define TB371FC_BT_GPIO_UART6_RX               19u
#define TB371FC_BT_GPIO_BT_EN                  21u
#define TB371FC_BT_GPIO_SW_CTRL                124u
#define TB371FC_BT_TLMM_QUP6_FUNC              1u
#define TB371FC_BT_TLMM_DRIVE_16MA             7u

/* GENI UART register offsets */
#define TB371FC_GENI_STATUS                    0x0040u
#define TB371FC_GENI_SER_M_CLK_CFG             0x0048u
#define TB371FC_GENI_SER_S_CLK_CFG             0x004cu
#define TB371FC_GENI_FW_REVISION_RO            0x0068u
#define TB371FC_GENI_DMA_MODE_EN               0x0258u
#define TB371FC_GENI_UART_TX_TRANS_CFG         0x025cu
#define TB371FC_GENI_TX_PACKING_CFG0           0x0260u
#define TB371FC_GENI_TX_PACKING_CFG1           0x0264u
#define TB371FC_GENI_UART_TX_WORD_LEN          0x0268u
#define TB371FC_GENI_UART_TX_STOP_BIT_LEN      0x026cu
#define TB371FC_GENI_UART_TX_TRANS_LEN         0x0270u
#define TB371FC_GENI_UART_RX_TRANS_CFG         0x0280u
#define TB371FC_GENI_RX_PACKING_CFG0           0x0284u
#define TB371FC_GENI_RX_PACKING_CFG1           0x0288u
#define TB371FC_GENI_UART_RX_WORD_LEN          0x028cu
#define TB371FC_GENI_UART_RX_STALE_CNT         0x0294u
#define TB371FC_GENI_UART_TX_PARITY_CFG        0x02a4u
#define TB371FC_GENI_UART_RX_PARITY_CFG        0x02a8u
#define TB371FC_GENI_UART_MANUAL_RFR           0x02acu
#define TB371FC_GENI_M_CMD0                    0x0600u
#define TB371FC_GENI_M_IRQ_STATUS              0x0610u
#define TB371FC_GENI_M_IRQ_EN                  0x0614u
#define TB371FC_GENI_M_IRQ_CLEAR               0x0618u
#define TB371FC_GENI_S_CMD0                    0x0630u
#define TB371FC_GENI_S_IRQ_STATUS              0x0640u
#define TB371FC_GENI_S_IRQ_EN                  0x0644u
#define TB371FC_GENI_S_IRQ_CLEAR               0x0648u
#define TB371FC_GENI_TX_FIFO                   0x0700u
#define TB371FC_GENI_RX_FIFO                   0x0780u
#define TB371FC_GENI_TX_FIFO_STATUS            0x0800u
#define TB371FC_GENI_RX_FIFO_STATUS            0x0804u
#define TB371FC_GENI_HW_PARAM_0                0x0e24u
#define TB371FC_QUPV3_HW_VER_REG               0x0004u

#define TB371FC_GENI_PROTO_UART                2u
#define TB371FC_GENI_STATUS_M_ACTIVE           (1u << 0)
#define TB371FC_GENI_STATUS_S_ACTIVE           (1u << 12)
#define TB371FC_GENI_SER_CLK_EN                (1u << 0)
#define TB371FC_GENI_CLK_DIV_SHIFT             4u
#define TB371FC_GENI_UART_START_TX             (1u << 27)
#define TB371FC_GENI_UART_START_READ           (1u << 27)
#define TB371FC_GENI_UART_CTS_DISABLE          (1u << 1)
#define TB371FC_GENI_UART_MANUAL_RFR_EN        (1u << 0)
#define TB371FC_GENI_UART_MANUAL_RFR_HIGH      (1u << 1)
#define TB371FC_GENI_IRQ_CMD_DONE              (1u << 0)
#define TB371FC_GENI_RX_LAST_VALID_SHIFT       28u
#define TB371FC_GENI_RX_LAST                   (1u << 31)
#define TB371FC_GENI_RX_WORD_COUNT_MASK        0x0fffffffu
#define TB371FC_GENI_UART_OVERSAMPLING         16u

/* HCI H4 & QCA6390 Vendor Specific Command constants */
#define TB371FC_HCI_H4_CMD                     0x01u
#define TB371FC_HCI_H4_EVT                     0x04u
#define TB371FC_HCI_EVT_CMD_COMPLETE           0x0eu
#define TB371FC_HCI_EVT_VENDOR                 0xffu

#define TB371FC_HCI_OP_RESET                   0x0c03u
#define TB371FC_HCI_OP_READ_LOCAL_VERSION      0x1001u
#define TB371FC_HCI_OP_READ_BD_ADDR            0x1009u
#define TB371FC_QCA_OP_EDL_PATCH               0xfc00u
#define TB371FC_QCA_OP_WRITE_BD_ADDR           0xfc14u
#define TB371FC_QCA_OP_SET_BAUDRATE            0xfc48u

#define TB371FC_QCA_EDL_PATCH_VER_REQ_CMD      0x00u
#define TB371FC_QCA_EDL_GET_APPVER_CMD         0x19u
#define TB371FC_QCA_EDL_PATCH_TLV_REQ_CMD      0x1eu
#define TB371FC_QCA_EDL_GET_BUILD_INFO_CMD     0x20u
#define TB371FC_QCA_EDL_CMD_REQ_RES_EVT        0x00u
#define TB371FC_QCA_EDL_APPVER_EVT             0x02u
#define TB371FC_QCA_EDL_TVL_DNLD_RES_EVT       0x04u

/* QCA6390 / Hastings TLV firmware framing (btqca.h, zero embedded firmware/MACs). */
#define TB371FC_QCA_TLV_HEADER_BYTES           4u
#define TB371FC_QCA_TLV_PATCH_META_BYTES       24u /* sizeof(struct tlv_type_patch) */
#define TB371FC_QCA_TLV_NVM_HDR_BYTES          12u /* sizeof(struct tlv_type_nvm) */
#define TB371FC_QCA_TLV_TYPE_PATCH             0x01u
#define TB371FC_QCA_TLV_TYPE_NVM               0x02u
#define TB371FC_QCA_TLV_TYPE_ELF               0x03u
#define TB371FC_QCA_TLV_NVM_TAG_BDADDR         0x0002u
#define TB371FC_QCA_EDL_MAX_CHUNK_BYTES        243u
#define TB371FC_QCA_EDL_H4_HEADER_BYTES        6u /* H4(1) + op(2) + plen(1) + subcmd(1) + chunk_len(1) */
#define TB371FC_QCA_EDL_MAX_H4_PACKET_BYTES    (TB371FC_QCA_EDL_H4_HEADER_BYTES + TB371FC_QCA_EDL_MAX_CHUNK_BYTES)
#define TB371FC_QCA_TLV_SKIP_EVT_NONE          0x00u
#define TB371FC_QCA_TLV_SKIP_EVT_VSE           0x01u
#define TB371FC_QCA_TLV_SKIP_EVT_CC            0x02u
#define TB371FC_QCA_TLV_SKIP_EVT_VSE_CC        0x03u

#define TB371FC_BT_BAUD_INIT                   115200u
#define TB371FC_BT_BAUD_OPERATIONAL            3200000u
#define TB371FC_QCA6390_SOC_ID_MASK            0xffff0000u
#define TB371FC_QCA6390_SOC_ID_PREFIX          0x400a0000u /* Real TB371FC QCA6390 rev 2.0: 0x400a0200 */

typedef enum tb371fc_bt_status {
    TB371FC_BT_OK = 0,
    TB371FC_BT_ERR_INVAL = -22,
    TB371FC_BT_ERR_TIMEOUT = -110,
    TB371FC_BT_ERR_IO = -5,
    TB371FC_BT_ERR_NODEV = -19,
    TB371FC_BT_ERR_PROTO = -71,
    TB371FC_BT_ERR_HCI_STATUS = -74,
    TB371FC_BT_ERR_NOADDR = -99,
} tb371fc_bt_status_t;

typedef struct tb371fc_bt_mmio_ops {
    void *ctx;
    uint32_t (*read32)(void *ctx, uint32_t offset);
    void (*write32)(void *ctx, uint32_t offset, uint32_t value);
    void (*delay_us)(void *ctx, unsigned int us);
} tb371fc_bt_mmio_ops_t;

typedef struct tb371fc_bt_config {
    tb371fc_bt_mmio_ops_t gcc;
    tb371fc_bt_mmio_ops_t tlmm;
    tb371fc_bt_mmio_ops_t uart_se;
    tb371fc_bt_mmio_ops_t qup0_wrap;
    uint32_t se_src_clk_hz;     /* e.g. 102400000 Hz or 51200000 Hz */
    uint32_t poll_budget;
    uint8_t allow_bt_en_toggle; /* 0 = strict read-only GPIO probe; 1 = assert BT_EN */
    uint8_t enable_hw_flow_ctrl;/* 1 = enable CTS/RFR flow control */
} tb371fc_bt_config_t;

typedef struct tb371fc_bt_qca_version {
    uint32_t product_id;
    uint16_t patch_version;
    uint16_t rom_version;
    uint32_t soc_id;
} tb371fc_bt_qca_version_t;

typedef enum tb371fc_bt_baud_sm_state {
    TB371FC_BT_BAUD_SM_IDLE = 0u,
    TB371FC_BT_BAUD_SM_CMD_SENT = 1u,
    TB371FC_BT_BAUD_SM_FLOW_PAUSED = 2u,
    TB371FC_BT_BAUD_SM_DIV_PROGRAMMED = 3u,
    TB371FC_BT_BAUD_SM_FLOW_RESUMED = 4u,
    TB371FC_BT_BAUD_SM_COMPLETE = 5u,
    TB371FC_BT_BAUD_SM_FAILED = 6u,
} tb371fc_bt_baud_sm_state_t;

typedef struct tb371fc_bt_baud_sm {
    tb371fc_bt_baud_sm_state_t state;
    uint32_t prev_baud;
    uint32_t target_baud;
    uint32_t prev_div;
    uint32_t target_div;
    uint8_t vendor_baud_code;
    uint8_t flow_ctrl_enabled;
    uint8_t rolled_back;
} tb371fc_bt_baud_sm_t;

typedef struct tb371fc_bt_qca_tlv_info {
    uint8_t valid;
    uint8_t tlv_type;
    uint8_t dnld_mode;
    uint8_t has_nvm_bdaddr_tag;
    uint32_t tlv_length;
    uint32_t total_bytes;
    uint32_t patch_data_len;
    uint16_t product_id;
    uint16_t rom_build;
    uint16_t patch_version;
    uint32_t entry_addr;
    uint32_t chunk_count;
    uint32_t nvm_tag_count;
} tb371fc_bt_qca_tlv_info_t;

typedef struct tb371fc_bt_bdaddr {
    /* Stored LSB-first, matching DT local-bd-address & HCI wire order. */
    uint8_t bytes[6];
    uint8_t valid;
    uint8_t is_placeholder;
} tb371fc_bt_bdaddr_t;

typedef struct tb371fc_bt_qca {
    tb371fc_bt_config_t cfg;
    uint8_t initialized;
    uint8_t clocks_ready;
    uint8_t uart_proto;
    uint8_t bt_en_state;
    uint8_t sw_ctrl_state;
    uint32_t wrapper_version;
    uint32_t fifo_depth;
    uint32_t current_baud;
    uint32_t current_clk_div;
    /* Internal unpacked RX byte stash for 4-byte GENI FIFO words. */
    uint32_t rx_word;
    uint8_t rx_word_rem;
    tb371fc_bt_qca_version_t version;
} tb371fc_bt_qca_t;

static inline uint32_t tb371fc_bt_tlmm_offset(unsigned int gpio) {
    if ((gpio >= TB371FC_BT_GPIO_UART6_CTS && gpio <= TB371FC_BT_GPIO_UART6_RX) ||
        gpio == TB371FC_BT_GPIO_BT_EN || gpio == TB371FC_BT_GPIO_SW_CTRL) {
        return TB371FC_BT_TLMM_TILE_NORTH + gpio * TB371FC_BT_TLMM_GPIO_STRIDE;
    }
    return UINT32_MAX;
}

#if defined(XNU_ROUTE_A_TB371FC_BT_QCA6390) && XNU_ROUTE_A_TB371FC_BT_QCA6390

/* Map baud rate to QCA6390 vendor baud code (-1 if unsupported). */
int tb371fc_bt_qca_baud_code(uint32_t baud);

/* Compute GENI UART clock divider for target baud from SE source clock. */
tb371fc_bt_status_t tb371fc_bt_uart_compute_div(
    uint32_t src_clk_hz,
    uint32_t baud,
    uint32_t *out_div);

/* Validate 6-byte LSB-first BD_ADDR (rejects all-zero placeholder, QCA default, multicast/broadcast). */
tb371fc_bt_status_t tb371fc_bt_validate_bdaddr(
    const uint8_t lsb_bytes[6],
    tb371fc_bt_bdaddr_t *out);

/* Locate and validate 6-byte local-bd-address property inside an FDT/DTB blob. */
tb371fc_bt_status_t tb371fc_bt_parse_fdt_bdaddr(
    const uint8_t *dtb,
    size_t dtb_len,
    tb371fc_bt_bdaddr_t *out);

/* Bring up GCC clocks, TLMM pins, and GENI UART6; optionally assert BT_EN. */
tb371fc_bt_status_t tb371fc_bt_qca_probe(
    tb371fc_bt_qca_t *dev,
    const tb371fc_bt_config_t *cfg);

/* Program GENI UART6 baud rate divider (SER_M_CLK_CFG / SER_S_CLK_CFG). */
tb371fc_bt_status_t tb371fc_bt_uart_set_baud(
    tb371fc_bt_qca_t *dev,
    uint32_t baud);

/* Raw H4 packet TX/RX over GENI UART6 (bounded polling). */
tb371fc_bt_status_t tb371fc_bt_hci_send_cmd(
    tb371fc_bt_qca_t *dev,
    uint16_t opcode,
    const uint8_t *params,
    uint8_t param_len);

tb371fc_bt_status_t tb371fc_bt_hci_recv_event(
    tb371fc_bt_qca_t *dev,
    uint8_t *out_evt_code,
    uint8_t *out_payload,
    size_t payload_cap,
    uint8_t *out_payload_len);

/* High-level QCA6390 HCI/EDL sequences. */
tb371fc_bt_status_t tb371fc_bt_qca_read_version(
    tb371fc_bt_qca_t *dev,
    tb371fc_bt_qca_version_t *out);

tb371fc_bt_status_t tb371fc_bt_qca_baud_switch_run(
    tb371fc_bt_qca_t *dev,
    uint32_t target_baud,
    tb371fc_bt_baud_sm_t *sm_out);

tb371fc_bt_status_t tb371fc_bt_qca_set_baudrate(
    tb371fc_bt_qca_t *dev,
    uint32_t target_baud);

/* QCA6390/Hastings TLV parser, chunked EDL packetizer (0xFC00), and reply validator. */
tb371fc_bt_status_t tb371fc_bt_qca_tlv_parse(
    const uint8_t *blob,
    size_t blob_len,
    tb371fc_bt_qca_tlv_info_t *out);

tb371fc_bt_status_t tb371fc_bt_qca_edl_build_packet(
    const uint8_t *blob,
    size_t blob_len,
    size_t offset,
    uint8_t *out_h4_buf,
    size_t out_cap,
    size_t *out_h4_len,
    size_t *out_chunk_len);

tb371fc_bt_status_t tb371fc_bt_qca_edl_validate_reply(
    uint8_t evt_code,
    const uint8_t *payload,
    uint8_t payload_len,
    uint8_t dnld_mode);

tb371fc_bt_status_t tb371fc_bt_qca_hci_reset(tb371fc_bt_qca_t *dev);

tb371fc_bt_status_t tb371fc_bt_qca_write_bdaddr(
    tb371fc_bt_qca_t *dev,
    const tb371fc_bt_bdaddr_t *addr);

#endif /* XNU_ROUTE_A_TB371FC_BT_QCA6390 */

#ifdef __cplusplus
}
#endif

#endif /* TB371FC_BT_QCA6390_H */
