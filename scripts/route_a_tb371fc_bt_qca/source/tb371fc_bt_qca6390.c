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

int tb371fc_bt_qca_baud_code(uint32_t baud) {
    switch (baud) {
    case 115200u:  return 0x00;
    case 57600u:   return 0x01;
    case 38400u:   return 0x02;
    case 19200u:   return 0x03;
    case 9600u:    return 0x04;
    case 230400u:  return 0x05;
    case 1000000u: return 0x06;
    case 2000000u: return 0x08;
    case 3000000u: return 0x09;
    case 3200000u: return 0x0b;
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
    if (got_op != opcode || buf[3] != 0x00u) return TB371FC_BT_ERR_IO;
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

tb371fc_bt_status_t tb371fc_bt_qca_set_baudrate(
    tb371fc_bt_qca_t *dev,
    uint32_t target_baud) {
    if (dev == NULL || !dev->initialized) {
        return TB371FC_BT_ERR_INVAL;
    }
    int code = tb371fc_bt_qca_baud_code(target_baud);
    if (code < 0) {
        return TB371FC_BT_ERR_INVAL;
    }
    uint8_t bcode = (uint8_t)code;
    tb371fc_bt_status_t st = tb371fc_bt_hci_send_cmd(dev, TB371FC_QCA_OP_SET_BAUDRATE, &bcode, 1u);
    if (st != TB371FC_BT_OK) return st;

    /* Pause RX flow during local UART divider switch (hci_qca sequence). */
    mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_UART_MANUAL_RFR,
            TB371FC_GENI_UART_MANUAL_RFR_EN | TB371FC_GENI_UART_MANUAL_RFR_HIGH);
    st = tb371fc_bt_uart_set_baud(dev, target_baud);
    mmio_wr(&dev->cfg.uart_se, TB371FC_GENI_UART_MANUAL_RFR, 0u);
    if (st != TB371FC_BT_OK) return st;

    return expect_cmd_complete(dev, TB371FC_QCA_OP_SET_BAUDRATE);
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
