/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, zero-allocation SM8250 GENI HS-UART6 + QCA6390 Bluetooth
 * probe & HCI initialization layer for Lenovo TB371FC.
 */
#include "tb371fc_bt_qca6390.h"

#if defined(XNU_ROUTE_A_TB371FC_BT_QCA6390) && XNU_ROUTE_A_TB371FC_BT_QCA6390

#include <string.h>

#define FDT_MAGIC      0xd00dfeedU
#define FDT_BEGIN_NODE 1u
#define FDT_END_NODE   2u
#define FDT_PROP       3u
#define FDT_NOP        4u
#define FDT_END        9u

static inline uint32_t be32_at(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint16_t le16_at(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t le24_at(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static inline uint32_t le32_at(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint32_t mmio_rd(const tb371fc_bt_mmio_ops_t *ops, uint32_t off) {
    return ops->read32(ops->ctx, off);
}

static inline void mmio_wr(const tb371fc_bt_mmio_ops_t *ops, uint32_t off, uint32_t val) {
    ops->write32(ops->ctx, off, val);
}

static inline void mmio_delay(const tb371fc_bt_mmio_ops_t *ops, unsigned int us) {
    if (ops->delay_us != NULL) {
        ops->delay_us(ops->ctx, us);
    }
}

/* Exact Linux drivers/bluetooth/btqca.h enum qca_baudrate encoding for QCA6390. */
int tb371fc_bt_qca_baud_code(uint32_t baud) {
    switch (baud) {
    case 115200u:  return 0x00; /* QCA_BAUDRATE_115200 */
    case 57600u:   return 0x01; /* QCA_BAUDRATE_57600 */
    case 38400u:   return 0x02; /* QCA_BAUDRATE_38400 */
    case 19200u:   return 0x03; /* QCA_BAUDRATE_19200 */
    case 9600u:    return 0x04; /* QCA_BAUDRATE_9600 */
    case 230400u:  return 0x05; /* QCA_BAUDRATE_230400 */
    case 1000000u: return 0x0b; /* QCA_BAUDRATE_1000000 */
    case 2000000u: return 0x0d; /* QCA_BAUDRATE_2000000 */
    case 3000000u: return 0x0e; /* QCA_BAUDRATE_3000000 */
    case 3200000u: return 0x11; /* QCA_BAUDRATE_3200000 (17) */
    default:       return -1;
    }
}

tb371fc_bt_status_t tb371fc_bt_uart_compute_div(
    uint32_t src_clk_hz,
    uint32_t baud,
    uint32_t *out_div) {
    if (src_clk_hz == 0u || baud == 0u || out_div == NULL) {
        return TB371FC_BT_ERR_INVAL;
    }
    uint64_t denom = (uint64_t)baud * (uint64_t)TB371FC_GENI_UART_OVERSAMPLING;
    if (denom == 0ULL || src_clk_hz < denom) {
        return TB371FC_BT_ERR_INVAL;
    }
    uint64_t div = ((uint64_t)src_clk_hz + denom / 2ULL) / denom;
    if (div == 0ULL || div > 0xfffULL) {
        return TB371FC_BT_ERR_INVAL;
    }
    *out_div = (uint32_t)div;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_validate_bdaddr(
    const uint8_t lsb_bytes[6],
    tb371fc_bt_bdaddr_t *out) {
    if (lsb_bytes == NULL || out == NULL) {
        return TB371FC_BT_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    memcpy(out->bytes, lsb_bytes, 6u);

    /* Reject all-zero DT placeholder (tb371fc-mainline patch 0011). */
    int all_zero = 1;
    int all_ff = 1;
    for (size_t i = 0u; i < 6u; ++i) {
        if (lsb_bytes[i] != 0x00u) all_zero = 0;
        if (lsb_bytes[i] != 0xffu) all_ff = 0;
    }
    if (all_zero) {
        out->is_placeholder = 1u;
        return TB371FC_BT_ERR_NOADDR;
    }
    if (all_ff) {
        return TB371FC_BT_ERR_NOADDR;
    }
    /* Reject QCA6390 unconfigured NVM default (00:00:00:00:5a:ad in either byte order). */
    if ((lsb_bytes[0] == 0xadu && lsb_bytes[1] == 0x5au &&
         lsb_bytes[2] == 0x00u && lsb_bytes[3] == 0x00u &&
         lsb_bytes[4] == 0x00u && lsb_bytes[5] == 0x00u) ||
        (lsb_bytes[0] == 0x00u && lsb_bytes[1] == 0x00u &&
         lsb_bytes[2] == 0x00u && lsb_bytes[3] == 0x00u &&
         lsb_bytes[4] == 0x5au && lsb_bytes[5] == 0xadu)) {
        out->is_placeholder = 1u;
        return TB371FC_BT_ERR_NOADDR;
    }
    /* Reject multicast OUI (bit 0 of MSB byte in LSB-first BD_ADDR). */
    if ((lsb_bytes[5] & 0x01u) != 0u) {
        return TB371FC_BT_ERR_NOADDR;
    }

    out->valid = 1u;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_parse_fdt_bdaddr(
    const uint8_t *dtb,
    size_t dtb_len,
    tb371fc_bt_bdaddr_t *out) {
    if (dtb == NULL || out == NULL || dtb_len < 40u) {
        return TB371FC_BT_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (be32_at(dtb) != FDT_MAGIC) {
        return TB371FC_BT_ERR_INVAL;
    }
    uint32_t totalsize = be32_at(dtb + 4u);
    uint32_t off_struct = be32_at(dtb + 8u);
    uint32_t off_strings = be32_at(dtb + 12u);
    uint32_t size_strings = be32_at(dtb + 32u);
    uint32_t size_struct = be32_at(dtb + 36u);
    if (totalsize > dtb_len || off_struct >= totalsize || off_strings >= totalsize ||
        off_struct + size_struct > totalsize || off_strings + size_strings > totalsize ||
        (off_struct & 3u) != 0u) {
        return TB371FC_BT_ERR_INVAL;
    }

    size_t pos = off_struct;
    const size_t end = (size_t)off_struct + size_struct;
    while (pos + 4u <= end) {
        uint32_t tok = be32_at(dtb + pos);
        pos += 4u;
        if (tok == FDT_BEGIN_NODE) {
            while (pos < end && dtb[pos] != 0u) ++pos;
            if (pos >= end) return TB371FC_BT_ERR_INVAL;
            pos = (pos + 4u) & ~(size_t)3u;
        } else if (tok == FDT_PROP) {
            if (pos + 8u > end) return TB371FC_BT_ERR_INVAL;
            uint32_t plen = be32_at(dtb + pos);
            uint32_t nameoff = be32_at(dtb + pos + 4u);
            pos += 8u;
            if (pos + plen > end || nameoff >= size_strings) {
                return TB371FC_BT_ERR_INVAL;
            }
            const char *pname = (const char *)(dtb + off_strings + nameoff);
            size_t max_name = size_strings - nameoff;
            size_t nlen = 0u;
            while (nlen < max_name && pname[nlen] != '\0') ++nlen;
            if (nlen == sizeof("local-bd-address") - 1u &&
                memcmp(pname, "local-bd-address", nlen) == 0 &&
                plen == 6u) {
                return tb371fc_bt_validate_bdaddr(dtb + pos, out);
            }
            pos = (pos + plen + 3u) & ~(size_t)3u;
        } else if (tok == FDT_END_NODE || tok == FDT_NOP) {
            continue;
        } else if (tok == FDT_END) {
            break;
        } else {
            return TB371FC_BT_ERR_INVAL;
        }
    }
    return TB371FC_BT_ERR_NODEV;
}

tb371fc_bt_status_t tb371fc_bt_uart_set_baud(
    tb371fc_bt_qca_t *dev,
    uint32_t baud) {
    if (dev == NULL || !dev->clocks_ready) {
        return TB371FC_BT_ERR_INVAL;
    }
    uint32_t div = 0u;
    tb371fc_bt_status_t st = tb371fc_bt_uart_compute_div(dev->cfg.se_src_clk_hz, baud, &div);
    if (st != TB371FC_BT_OK) {
        return st;
    }
    uint32_t clk_cfg = TB371FC_GENI_SER_CLK_EN | (div << TB371FC_GENI_CLK_DIV_SHIFT);
    mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_SER_M_CLK_CFG, clk_cfg);
    mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_SER_S_CLK_CFG, clk_cfg);
    dev->current_baud = baud;
    dev->current_clk_div = div;
    return TB371FC_BT_OK;
}

static tb371fc_bt_status_t uart_tx_bytes(
    tb371fc_bt_qca_t *dev,
    const uint8_t *buf,
    size_t len) {
    const tb371fc_bt_mmio_ops_t *se = &dev->cfg.uart_se;
    const uint32_t budget = dev->cfg.poll_budget;

    for (size_t i = 0u; i < len; ++i) {
        int ready = 0;
        for (uint32_t p = 0u; p < budget; ++p) {
            if ((mmio_rd(se, TB371FC_GENI_STATUS) & TB371FC_GENI_STATUS_M_ACTIVE) == 0u) {
                ready = 1;
                break;
            }
            mmio_delay(se, 1u);
        }
        if (!ready) return TB371FC_BT_ERR_TIMEOUT;

        mmio_wr(se, TB371FC_GENI_M_IRQ_CLEAR, TB371FC_GENI_IRQ_CMD_DONE);
        mmio_wr(se, TB371FC_GENI_UART_TX_TRANS_LEN, 1u);
        mmio_wr(se, TB371FC_GENI_M_CMD0, TB371FC_GENI_UART_START_TX);
        mmio_wr(se, TB371FC_GENI_TX_FIFO, (uint32_t)buf[i]);

        int done = 0;
        for (uint32_t p = 0u; p < budget; ++p) {
            uint32_t irq = mmio_rd(se, TB371FC_GENI_M_IRQ_STATUS);
            if ((irq & TB371FC_GENI_IRQ_CMD_DONE) != 0u &&
                (mmio_rd(se, TB371FC_GENI_STATUS) & TB371FC_GENI_STATUS_M_ACTIVE) == 0u) {
                done = 1;
                break;
            }
            mmio_delay(se, 1u);
        }
        if (!done) return TB371FC_BT_ERR_TIMEOUT;
    }
    return TB371FC_BT_OK;
}

static tb371fc_bt_status_t uart_rx_byte(tb371fc_bt_qca_t *dev, uint8_t *out) {
    const tb371fc_bt_mmio_ops_t *se = &dev->cfg.uart_se;
    if (dev->rx_word_rem == 0u) {
        const uint32_t budget = dev->cfg.poll_budget;
        uint32_t rxfs = 0u;
        int got = 0;
        for (uint32_t p = 0u; p < budget; ++p) {
            rxfs = mmio_rd(se, TB371FC_GENI_RX_FIFO_STATUS);
            if ((rxfs & TB371FC_GENI_RX_WORD_COUNT_MASK) != 0u) {
                got = 1;
                break;
            }
            mmio_delay(se, 1u);
        }
        if (!got) return TB371FC_BT_ERR_TIMEOUT;

        uint32_t words = rxfs & TB371FC_GENI_RX_WORD_COUNT_MASK;
        uint8_t valid = 4u;
        if (words == 1u && (rxfs & TB371FC_GENI_RX_LAST) != 0u) {
            uint8_t last = (uint8_t)((rxfs >> TB371FC_GENI_RX_LAST_VALID_SHIFT) & 7u);
            if (last > 4u) return TB371FC_BT_ERR_IO;
            if (last != 0u) valid = last;
        }
        dev->rx_word = mmio_rd(se, TB371FC_GENI_RX_FIFO);
        dev->rx_word_rem = valid;
        if (words == 1u && (rxfs & TB371FC_GENI_RX_LAST) != 0u) {
            mmio_wr(se, TB371FC_GENI_S_IRQ_CLEAR, (1u << 27));
        }
    }
    *out = (uint8_t)(dev->rx_word & 0xffu);
    dev->rx_word >>= 8;
    --dev->rx_word_rem;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_qca_probe(
    tb371fc_bt_qca_t *dev,
    const tb371fc_bt_config_t *cfg) {
    if (dev == NULL || cfg == NULL ||
        cfg->gcc.read32 == NULL || cfg->gcc.write32 == NULL ||
        cfg->tlmm.read32 == NULL || cfg->tlmm.write32 == NULL ||
        cfg->uart_se.read32 == NULL || cfg->uart_se.write32 == NULL ||
        cfg->qup0_wrap.read32 == NULL) {
        return TB371FC_BT_ERR_INVAL;
    }

    memset(dev, 0, sizeof(*dev));
    dev->cfg = *cfg;
    if (dev->cfg.se_src_clk_hz == 0u) {
        dev->cfg.se_src_clk_hz = 102400000u; /* Divides cleanly for 3.2 Mbps (div=2) and 115200 (div=56) */
    }
    if (dev->cfg.poll_budget == 0u) {
        dev->cfg.poll_budget = 4096u;
    }

    /* 1. Enable GCC QUPv3 Wrapper 0 + SE6 UART clocks (preserve all other APCS_VOTE_1 bits). */
    {
        uint32_t v1 = mmio_rd(&cfg->gcc, TB371FC_BT_GCC_APCS_VOTE_1_OFF);
        mmio_wr(&cfg->gcc, TB371FC_BT_GCC_APCS_VOTE_1_OFF, v1 | TB371FC_BT_GCC_VOTE1_UART6_MASK);
        int ok = 0;
        for (uint32_t p = 0u; p < dev->cfg.poll_budget; ++p) {
            uint32_t m_ahb = mmio_rd(&cfg->gcc, TB371FC_BT_GCC_CBCR_W0_M_AHB);
            uint32_t s_ahb = mmio_rd(&cfg->gcc, TB371FC_BT_GCC_CBCR_W0_S_AHB);
            uint32_t core = mmio_rd(&cfg->gcc, TB371FC_BT_GCC_CBCR_W0_CORE);
            uint32_t core2x = mmio_rd(&cfg->gcc, TB371FC_BT_GCC_CBCR_W0_CORE_2X);
            uint32_t s6 = mmio_rd(&cfg->gcc, TB371FC_BT_GCC_CBCR_W0_S6);
            int ahb_ok = (((m_ahb & TB371FC_BT_GCC_CBCR_CLK_OFF) == 0u) || ((m_ahb & 2u) != 0u)) &&
                         (((s_ahb & TB371FC_BT_GCC_CBCR_CLK_OFF) == 0u) || ((s_ahb & 2u) != 0u));
            if (ahb_ok &&
                (core & TB371FC_BT_GCC_CBCR_CLK_OFF) == 0u &&
                (core2x & TB371FC_BT_GCC_CBCR_CLK_OFF) == 0u &&
                (s6 & TB371FC_BT_GCC_CBCR_CLK_OFF) == 0u) {
                ok = 1;
                break;
            }
            mmio_delay(&cfg->gcc, 1u);
        }
        if (!ok) {
            return TB371FC_BT_ERR_TIMEOUT;
        }
        dev->clocks_ready = 1u;
    }

    /* 2. Configure TLMM GPIO16..19 for qup6 UART; read SW_CTRL (GPIO124) & BT_EN (GPIO21). */
    for (unsigned int g = TB371FC_BT_GPIO_UART6_CTS; g <= TB371FC_BT_GPIO_UART6_RX; ++g) {
        uint32_t off = tb371fc_bt_tlmm_offset(g);
        mmio_wr(&cfg->tlmm, off + 0x00u, (TB371FC_BT_TLMM_QUP6_FUNC << 2));
    }
    {
        uint32_t sw_off = tb371fc_bt_tlmm_offset(TB371FC_BT_GPIO_SW_CTRL);
        dev->sw_ctrl_state = (uint8_t)(mmio_rd(&cfg->tlmm, sw_off + 0x04u) & 1u);

        uint32_t en_off = tb371fc_bt_tlmm_offset(TB371FC_BT_GPIO_BT_EN);
        if (cfg->allow_bt_en_toggle) {
            /* Match DTS bt_en_state: output-high, 16 mA, pull-up (3). */
            mmio_wr(&cfg->tlmm, en_off + 0x04u, (1u << 1));
            mmio_wr(&cfg->tlmm, en_off + 0x00u,
                    3u | (TB371FC_BT_TLMM_DRIVE_16MA << 6) | (1u << 9));
            mmio_delay(&cfg->tlmm, 10000u);
            dev->bt_en_state = 1u;
        } else {
            dev->bt_en_state = (uint8_t)((mmio_rd(&cfg->tlmm, en_off + 0x04u) >> 1) & 1u);
        }
    }

    /* 3. Verify QUPv3 wrapper 0 & GENI SE6 UART firmware protocol. */
    dev->wrapper_version = mmio_rd(&cfg->qup0_wrap, TB371FC_QUPV3_HW_VER_REG);
    uint32_t fw_rev = mmio_rd(&cfg->uart_se, TB371FC_GENI_FW_REVISION_RO);
    dev->uart_proto = (uint8_t)((fw_rev >> 8) & 0xffu);
    if (dev->uart_proto != TB371FC_GENI_PROTO_UART) {
        return TB371FC_BT_ERR_NODEV;
    }
    uint32_t hwp0 = mmio_rd(&cfg->uart_se, TB371FC_GENI_HW_PARAM_0);
    dev->fifo_depth = (hwp0 >> 16) & 0x3fu;

    /* 4. Configure GENI UART6 in 8N1 FIFO polling mode at 115200 baud. */
    const tb371fc_bt_mmio_ops_t *se = &cfg->uart_se;
    mmio_wr(se, TB371FC_GENI_M_IRQ_EN, 0u);
    mmio_wr(se, TB371FC_GENI_S_IRQ_EN, 0u);
    mmio_wr(se, TB371FC_GENI_DMA_MODE_EN, 0u);
    mmio_wr(se, TB371FC_GENI_UART_TX_WORD_LEN, 8u);
    mmio_wr(se, TB371FC_GENI_UART_RX_WORD_LEN, 8u);
    mmio_wr(se, TB371FC_GENI_UART_TX_STOP_BIT_LEN, 0u);
    mmio_wr(se, TB371FC_GENI_UART_TX_PARITY_CFG, 0u);
    mmio_wr(se, TB371FC_GENI_UART_RX_PARITY_CFG, 0u);
    mmio_wr(se, TB371FC_GENI_UART_TX_TRANS_CFG,
            cfg->enable_hw_flow_ctrl ? 0u : TB371FC_GENI_UART_CTS_DISABLE);
    mmio_wr(se, TB371FC_GENI_UART_RX_TRANS_CFG, 0u);
    mmio_wr(se, TB371FC_GENI_UART_RX_STALE_CNT, 160u);
    mmio_wr(se, TB371FC_GENI_TX_PACKING_CFG0, 0x4380eu);
    mmio_wr(se, TB371FC_GENI_TX_PACKING_CFG1, 0xc3e0eu);
    mmio_wr(se, TB371FC_GENI_RX_PACKING_CFG0, 0x4380eu);
    mmio_wr(se, TB371FC_GENI_RX_PACKING_CFG1, 0xc3e0eu);
    mmio_wr(se, TB371FC_GENI_M_IRQ_CLEAR, 0xffffffffu);
    mmio_wr(se, TB371FC_GENI_S_IRQ_CLEAR, 0xffffffffu);

    tb371fc_bt_status_t st = tb371fc_bt_uart_set_baud(dev, TB371FC_BT_BAUD_INIT);
    if (st != TB371FC_BT_OK) {
        return st;
    }

    if ((mmio_rd(se, TB371FC_GENI_STATUS) & TB371FC_GENI_STATUS_S_ACTIVE) == 0u) {
        mmio_wr(se, TB371FC_GENI_S_CMD0, TB371FC_GENI_UART_START_READ);
    }
    dev->initialized = 1u;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_hci_send_cmd(
    tb371fc_bt_qca_t *dev,
    uint16_t opcode,
    const uint8_t *params,
    uint8_t param_len) {
    if (dev == NULL || !dev->initialized || (param_len > 0u && params == NULL)) {
        return TB371FC_BT_ERR_INVAL;
    }
    uint8_t hdr[4] = {
        TB371FC_HCI_H4_CMD,
        (uint8_t)(opcode & 0xffu),
        (uint8_t)(opcode >> 8),
        param_len,
    };
    tb371fc_bt_status_t st = uart_tx_bytes(dev, hdr, sizeof(hdr));
    if (st != TB371FC_BT_OK) return st;
    if (param_len > 0u) {
        st = uart_tx_bytes(dev, params, param_len);
    }
    return st;
}

tb371fc_bt_status_t tb371fc_bt_hci_recv_event(
    tb371fc_bt_qca_t *dev,
    uint8_t *out_evt_code,
    uint8_t *out_payload,
    size_t payload_cap,
    uint8_t *out_payload_len) {
    if (dev == NULL || !dev->initialized || out_evt_code == NULL ||
        out_payload == NULL || out_payload_len == NULL) {
        return TB371FC_BT_ERR_INVAL;
    }
    uint8_t h4 = 0u, evt = 0u, plen = 0u;
    tb371fc_bt_status_t st = uart_rx_byte(dev, &h4);
    if (st != TB371FC_BT_OK) return st;
    if (h4 != TB371FC_HCI_H4_EVT) return TB371FC_BT_ERR_PROTO;
    st = uart_rx_byte(dev, &evt);
    if (st != TB371FC_BT_OK) return st;
    st = uart_rx_byte(dev, &plen);
    if (st != TB371FC_BT_OK) return st;
    if ((size_t)plen > payload_cap) return TB371FC_BT_ERR_PROTO;
    for (uint8_t i = 0u; i < plen; ++i) {
        st = uart_rx_byte(dev, &out_payload[i]);
        if (st != TB371FC_BT_OK) return st;
    }
    *out_evt_code = evt;
    *out_payload_len = plen;
    return TB371FC_BT_OK;
}

static tb371fc_bt_status_t expect_cmd_complete(tb371fc_bt_qca_t *dev, uint16_t opcode) {
    uint8_t evt = 0u, plen = 0u;
    uint8_t buf[32] = {0};
    tb371fc_bt_status_t st = tb371fc_bt_hci_recv_event(dev, &evt, buf, sizeof(buf), &plen);
    if (st != TB371FC_BT_OK) return st;
    if (evt != TB371FC_HCI_EVT_CMD_COMPLETE || plen < 4u) return TB371FC_BT_ERR_PROTO;
    uint16_t got_op = (uint16_t)buf[1] | ((uint16_t)buf[2] << 8);
    if (got_op != opcode) return TB371FC_BT_ERR_PROTO;
    if (buf[3] != 0x00u) return TB371FC_BT_ERR_HCI_STATUS;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_qca_read_version(
    tb371fc_bt_qca_t *dev,
    tb371fc_bt_qca_version_t *out) {
    if (dev == NULL || out == NULL || !dev->initialized) {
        return TB371FC_BT_ERR_INVAL;
    }
    const uint8_t sub = TB371FC_QCA_EDL_GET_APPVER_CMD;
    tb371fc_bt_status_t st = tb371fc_bt_hci_send_cmd(dev, TB371FC_QCA_OP_EDL_PATCH, &sub, 1u);
    if (st != TB371FC_BT_OK) return st;

    uint8_t evt = 0u, plen = 0u;
    uint8_t buf[32] = {0};
    st = tb371fc_bt_hci_recv_event(dev, &evt, buf, sizeof(buf), &plen);
    if (st != TB371FC_BT_OK) return st;
    const uint8_t *ver_base = NULL;
    if (evt == TB371FC_HCI_EVT_CMD_COMPLETE && plen >= 18u) {
        /* Real TB371FC QCA6390 ROM replies with Command Complete (0x0e) for 0xfc00/0x19:
         * [0]=ncmd, [1..2]=0xfc00, [3]=status(0), [4]=0x19(subcmd), [5]=0x0c(len),
         * [6..9]=product_id, [10..11]=patch_ver, [12..13]=rom_ver, [14..17]=soc_id (0x400a0200). */
        uint16_t got_op = (uint16_t)buf[1] | ((uint16_t)buf[2] << 8);
        if (got_op != TB371FC_QCA_OP_EDL_PATCH || buf[3] != 0x00u ||
            buf[4] != TB371FC_QCA_EDL_GET_APPVER_CMD || buf[5] < 12u) {
            return TB371FC_BT_ERR_PROTO;
        }
        ver_base = &buf[6];
    } else if (evt == TB371FC_HCI_EVT_VENDOR && plen >= 14u &&
               buf[0] == TB371FC_QCA_EDL_APPVER_EVT) {
        ver_base = &buf[2];
    } else {
        return TB371FC_BT_ERR_PROTO;
    }

    out->product_id = (uint32_t)ver_base[0] | ((uint32_t)ver_base[1] << 8) |
                      ((uint32_t)ver_base[2] << 16) | ((uint32_t)ver_base[3] << 24);
    out->patch_version = (uint16_t)ver_base[4] | ((uint16_t)ver_base[5] << 8);
    out->rom_version = (uint16_t)ver_base[6] | ((uint16_t)ver_base[7] << 8);
    out->soc_id = (uint32_t)ver_base[8] | ((uint32_t)ver_base[9] << 8) |
                  ((uint32_t)ver_base[10] << 16) | ((uint32_t)ver_base[11] << 24);
    dev->version = *out;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_qca_baud_switch_run(
    tb371fc_bt_qca_t *dev,
    uint32_t target_baud,
    tb371fc_bt_baud_sm_t *sm_out) {
    tb371fc_bt_baud_sm_t local_sm;
    tb371fc_bt_baud_sm_t *sm = (sm_out != NULL) ? sm_out : &local_sm;
    memset(sm, 0, sizeof(*sm));
    sm->state = TB371FC_BT_BAUD_SM_IDLE;

    if (dev == NULL || !dev->initialized) {
        sm->state = TB371FC_BT_BAUD_SM_FAILED;
        return TB371FC_BT_ERR_INVAL;
    }
    sm->prev_baud = dev->current_baud;
    sm->prev_div = dev->current_clk_div;
    sm->target_baud = target_baud;
    sm->flow_ctrl_enabled = dev->cfg.enable_hw_flow_ctrl ? 1u : 0u;

    /* Pre-validate both QCA vendor baud code AND GENI UART clock divider before touching hardware. */
    int code = tb371fc_bt_qca_baud_code(target_baud);
    uint32_t target_div = 0u;
    if (code < 0 ||
        tb371fc_bt_uart_compute_div(dev->cfg.se_src_clk_hz, target_baud, &target_div) != TB371FC_BT_OK) {
        sm->state = TB371FC_BT_BAUD_SM_FAILED;
        return TB371FC_BT_ERR_INVAL;
    }
    sm->vendor_baud_code = (uint8_t)code;
    sm->target_div = target_div;

    /* Step 1: Send QCA_SET_BAUDRATE (0xFC48) at current baud. */
    tb371fc_bt_status_t st = tb371fc_bt_hci_send_cmd(
        dev, TB371FC_QCA_OP_SET_BAUDRATE, &sm->vendor_baud_code, 1u);
    if (st != TB371FC_BT_OK) {
        sm->state = TB371FC_BT_BAUD_SM_FAILED;
        return st;
    }
    sm->state = TB371FC_BT_BAUD_SM_CMD_SENT;

    /* Step 2: Pause RX via MANUAL_RFR high and allow controller settle time (hci_qca.c). */
    mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_UART_MANUAL_RFR,
            TB371FC_GENI_UART_MANUAL_RFR_EN | TB371FC_GENI_UART_MANUAL_RFR_HIGH);
    mmio_delay(&dev->cfg.uart_se, 10000u);
    sm->state = TB371FC_BT_BAUD_SM_FLOW_PAUSED;

    /* Step 3: Reprogram GENI HS-UART6 SER_M/S_CLK_CFG divider and TX flow control. */
    st = tb371fc_bt_uart_set_baud(dev, target_baud);
    if (st != TB371FC_BT_OK) {
        mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_UART_MANUAL_RFR, 0u);
        dev->initialized = 0u;
        dev->rx_word = 0u;
        dev->rx_word_rem = 0u;
        sm->state = TB371FC_BT_BAUD_SM_FAILED;
        return st;
    }
    mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_UART_TX_TRANS_CFG,
            dev->cfg.enable_hw_flow_ctrl ? 0u : TB371FC_GENI_UART_CTS_DISABLE);
    sm->state = TB371FC_BT_BAUD_SM_DIV_PROGRAMMED;

    /* Step 4: Release MANUAL_RFR to resume RX at target baud. */
    mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_UART_MANUAL_RFR, 0u);
    sm->state = TB371FC_BT_BAUD_SM_FLOW_RESUMED;

    /* Step 5: Expect Command Complete (0x0E) for 0xFC48 at target baud.
     * - Explicit controller rejection (TB371FC_BT_ERR_HCI_STATUS): controller confirmed the
     *   baud change was rejected, so restore prev_baud and keep dev->initialized = 1.
     * - Ambiguous failure (TB371FC_BT_ERR_TIMEOUT, TB371FC_BT_ERR_PROTO, etc.): controller
     *   may already have switched to target_baud while the reply was lost/corrupted; roll back
     *   local divider best-effort AND fail-closed by invalidating dev->initialized and RX stash
     *   so callers must re-probe/reset before issuing further HCI commands. */
    st = expect_cmd_complete(dev, TB371FC_QCA_OP_SET_BAUDRATE);
    if (st != TB371FC_BT_OK) {
        if (sm->prev_baud != 0u && tb371fc_bt_uart_set_baud(dev, sm->prev_baud) == TB371FC_BT_OK) {
            sm->rolled_back = 1u;
        }
        if (st != TB371FC_BT_ERR_HCI_STATUS) {
            dev->initialized = 0u;
            dev->rx_word = 0u;
            dev->rx_word_rem = 0u;
        }
        sm->state = TB371FC_BT_BAUD_SM_FAILED;
        return st;
    }
    sm->state = TB371FC_BT_BAUD_SM_COMPLETE;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_qca_set_baudrate(
    tb371fc_bt_qca_t *dev,
    uint32_t target_baud) {
    return tb371fc_bt_qca_baud_switch_run(dev, target_baud, NULL);
}

tb371fc_bt_status_t tb371fc_bt_qca_tlv_parse(
    const uint8_t *blob,
    size_t blob_len,
    tb371fc_bt_qca_tlv_info_t *out) {
    if (blob == NULL || out == NULL || blob_len < TB371FC_QCA_TLV_HEADER_BYTES ||
        blob_len > 0x01000000u) {
        return TB371FC_BT_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));

    /* QCA6390 / Hastings ELF rampatch format (btqca.c ELF_TYPE_PATCH: "\x7fELF", >= 7 bytes). */
    if (blob[0] == 0x7fu && blob[1] == (uint8_t)'E' &&
        blob[2] == (uint8_t)'L' && blob[3] == (uint8_t)'F') {
        if (blob_len < 7u) {
            return TB371FC_BT_ERR_PROTO;
        }
        out->tlv_type = TB371FC_QCA_TLV_TYPE_ELF;
        out->dnld_mode = TB371FC_QCA_TLV_SKIP_EVT_VSE_CC;
        out->tlv_length = (uint32_t)blob_len;
        out->total_bytes = (uint32_t)blob_len;
        out->chunk_count = (uint32_t)(((blob_len - 1u) / TB371FC_QCA_EDL_MAX_CHUNK_BYTES) + 1u);
        out->valid = 1u;
        return TB371FC_BT_OK;
    }

    const uint8_t tlv_type = blob[0];
    const uint32_t tlv_len = le24_at(blob + 1u);
    if (tlv_len == 0u || (size_t)tlv_len > blob_len - TB371FC_QCA_TLV_HEADER_BYTES) {
        return TB371FC_BT_ERR_PROTO;
    }
    const size_t total = TB371FC_QCA_TLV_HEADER_BYTES + (size_t)tlv_len;
    if (total != blob_len) {
        return TB371FC_BT_ERR_PROTO; /* Reject trailing garbage */
    }

    if (tlv_type == TB371FC_QCA_TLV_TYPE_PATCH) {
        if (tlv_len < TB371FC_QCA_TLV_PATCH_META_BYTES) {
            return TB371FC_BT_ERR_PROTO;
        }
        /* Exact Linux btqca.h struct tlv_type_patch (24 bytes after 4-byte tlv_type_hdr):
         * [4..7]=total_size, [8..11]=data_length, [12]=format_version, [13]=signature,
         * [14]=download_mode, [15]=reserved1, [16..17]=product_id, [18..19]=rom_build,
         * [20..21]=patch_version, [22..23]=reserved2, [24..27]=entry */
        const uint32_t hdr_total = le32_at(blob + 4u);
        const uint32_t patch_len = le32_at(blob + 8u);
        const uint8_t dw_cfg = blob[14];
        if (dw_cfg > TB371FC_QCA_TLV_SKIP_EVT_VSE_CC) {
            return TB371FC_BT_ERR_PROTO;
        }
        if (patch_len > tlv_len - TB371FC_QCA_TLV_PATCH_META_BYTES) {
            return TB371FC_BT_ERR_PROTO;
        }
        if (hdr_total != 0u && hdr_total != tlv_len) {
            return TB371FC_BT_ERR_PROTO;
        }
        out->dnld_mode = dw_cfg;
        out->patch_data_len = patch_len;
        out->product_id = le16_at(blob + 16u);
        out->rom_build = le16_at(blob + 18u);
        out->patch_version = le16_at(blob + 20u);
        out->entry_addr = le32_at(blob + 24u);
    } else if (tlv_type == TB371FC_QCA_TLV_TYPE_NVM) {
        /* Exact Linux btqca.h struct tlv_type_nvm: 12-byte hdr [tag_id:2][tag_len:2][rsv1:4][rsv2:4] + data. */
        size_t pos = TB371FC_QCA_TLV_HEADER_BYTES;
        uint32_t tags = 0u;
        while (pos < total) {
            if (total - pos < TB371FC_QCA_TLV_NVM_HDR_BYTES) {
                return TB371FC_BT_ERR_PROTO;
            }
            const uint16_t tag_id = le16_at(blob + pos);
            const uint16_t tag_len = le16_at(blob + pos + 2u);
            pos += TB371FC_QCA_TLV_NVM_HDR_BYTES;
            if ((size_t)tag_len > total - pos) {
                return TB371FC_BT_ERR_PROTO;
            }
            if (tag_id == TB371FC_QCA_TLV_NVM_TAG_BDADDR) {
                if (tag_len != 6u) {
                    return TB371FC_BT_ERR_PROTO;
                }
                tb371fc_bt_bdaddr_t check;
                if (tb371fc_bt_validate_bdaddr(blob + pos, &check) != TB371FC_BT_OK) {
                    return TB371FC_BT_ERR_NOADDR;
                }
                out->has_nvm_bdaddr_tag = 1u;
            }
            pos += (size_t)tag_len;
            ++tags;
        }
        if (tags == 0u) {
            return TB371FC_BT_ERR_PROTO;
        }
        out->nvm_tag_count = tags;
        out->dnld_mode = TB371FC_QCA_TLV_SKIP_EVT_NONE;
    } else {
        return TB371FC_BT_ERR_PROTO;
    }

    out->tlv_type = tlv_type;
    out->tlv_length = tlv_len;
    out->total_bytes = (uint32_t)total;
    out->chunk_count = (uint32_t)(((total - 1u) / TB371FC_QCA_EDL_MAX_CHUNK_BYTES) + 1u);
    out->valid = 1u;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_qca_edl_build_packet(
    const uint8_t *blob,
    size_t blob_len,
    size_t offset,
    uint8_t *out_h4_buf,
    size_t out_cap,
    size_t *out_h4_len,
    size_t *out_chunk_len) {
    if (blob == NULL || out_h4_buf == NULL || out_h4_len == NULL ||
        out_chunk_len == NULL || blob_len == 0u || offset >= blob_len) {
        return TB371FC_BT_ERR_INVAL;
    }
    const size_t rem = blob_len - offset;
    const size_t chunk = (rem > TB371FC_QCA_EDL_MAX_CHUNK_BYTES)
        ? TB371FC_QCA_EDL_MAX_CHUNK_BYTES : rem;
    const size_t pkt_len = TB371FC_QCA_EDL_H4_HEADER_BYTES + chunk;
    if (out_cap < pkt_len) {
        return TB371FC_BT_ERR_INVAL;
    }

    out_h4_buf[0] = TB371FC_HCI_H4_CMD;
    out_h4_buf[1] = (uint8_t)(TB371FC_QCA_OP_EDL_PATCH & 0xffu);
    out_h4_buf[2] = (uint8_t)(TB371FC_QCA_OP_EDL_PATCH >> 8);
    out_h4_buf[3] = (uint8_t)(2u + chunk); /* subcmd(1) + chunk_len(1) + payload */
    out_h4_buf[4] = TB371FC_QCA_EDL_PATCH_TLV_REQ_CMD;
    out_h4_buf[5] = (uint8_t)chunk;
    memcpy(out_h4_buf + TB371FC_QCA_EDL_H4_HEADER_BYTES, blob + offset, chunk);

    *out_h4_len = pkt_len;
    *out_chunk_len = chunk;
    return TB371FC_BT_OK;
}

tb371fc_bt_status_t tb371fc_bt_qca_edl_validate_reply(
    uint8_t evt_code,
    const uint8_t *payload,
    uint8_t payload_len,
    uint8_t dnld_mode) {
    if (payload == NULL || dnld_mode > TB371FC_QCA_TLV_SKIP_EVT_VSE_CC) {
        return TB371FC_BT_ERR_INVAL;
    }
    if (evt_code == TB371FC_HCI_EVT_CMD_COMPLETE) {
        if ((dnld_mode & TB371FC_QCA_TLV_SKIP_EVT_CC) != 0u) {
            return TB371FC_BT_ERR_PROTO;
        }
        /* QCA6390 (>= WCN3991) CC payload: [ncmd, 0x00, 0xFC, cresp=0x00, rtype=0x1E]. */
        if (payload_len != 5u) {
            return TB371FC_BT_ERR_PROTO;
        }
        uint16_t op = (uint16_t)payload[1] | ((uint16_t)payload[2] << 8);
        if (op != TB371FC_QCA_OP_EDL_PATCH) {
            return TB371FC_BT_ERR_PROTO;
        }
        if (payload[3] != TB371FC_QCA_EDL_CMD_REQ_RES_EVT ||
            payload[4] != TB371FC_QCA_EDL_PATCH_TLV_REQ_CMD) {
            return TB371FC_BT_ERR_IO;
        }
        return TB371FC_BT_OK;
    }
    if (evt_code == TB371FC_HCI_EVT_VENDOR) {
        if ((dnld_mode & TB371FC_QCA_TLV_SKIP_EVT_VSE) != 0u) {
            return TB371FC_BT_ERR_PROTO;
        }
        /* Legacy VSE payload: edl_event_hdr { cresp=0x00, rtype=0x04 } + tlv_seg_resp { result=0x00 }. */
        if (payload_len != 3u) {
            return TB371FC_BT_ERR_PROTO;
        }
        if (payload[0] != TB371FC_QCA_EDL_CMD_REQ_RES_EVT ||
            payload[1] != TB371FC_QCA_EDL_TVL_DNLD_RES_EVT) {
            return TB371FC_BT_ERR_PROTO;
        }
        return (payload[2] == 0x00u) ? TB371FC_BT_OK : TB371FC_BT_ERR_IO;
    }
    return TB371FC_BT_ERR_PROTO;
}

tb371fc_bt_status_t tb371fc_bt_qca_hci_reset(tb371fc_bt_qca_t *dev) {
    if (dev == NULL || !dev->initialized) {
        return TB371FC_BT_ERR_INVAL;
    }
    tb371fc_bt_status_t st = tb371fc_bt_hci_send_cmd(dev, TB371FC_HCI_OP_RESET, NULL, 0u);
    if (st != TB371FC_BT_OK) return st;
    return expect_cmd_complete(dev, TB371FC_HCI_OP_RESET);
}

tb371fc_bt_status_t tb371fc_bt_qca_write_bdaddr(
    tb371fc_bt_qca_t *dev,
    const tb371fc_bt_bdaddr_t *addr) {
    if (dev == NULL || addr == NULL || !dev->initialized || !addr->valid) {
        return TB371FC_BT_ERR_INVAL;
    }
    tb371fc_bt_bdaddr_t check;
    tb371fc_bt_status_t st = tb371fc_bt_validate_bdaddr(addr->bytes, &check);
    if (st != TB371FC_BT_OK) return st;

    st = tb371fc_bt_hci_send_cmd(dev, TB371FC_QCA_OP_WRITE_BD_ADDR, addr->bytes, 6u);
    if (st != TB371FC_BT_OK) return st;
    return expect_cmd_complete(dev, TB371FC_QCA_OP_WRITE_BD_ADDR);
}

#endif /* XNU_ROUTE_A_TB371FC_BT_QCA6390 */
