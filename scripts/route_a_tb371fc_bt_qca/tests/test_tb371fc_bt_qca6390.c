/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host simulation tests for SM8250 GENI HS-UART6 + QCA6390 Bluetooth probe/init.
 * Uses only synthetic locally-administered test MACs (02:00:00:00:00:01); never
 * embeds any real hardware address.
 */
#include "../source/tb371fc_bt_qca6390.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct sim_bt_hw {
    /* GCC */
    uint32_t gcc_vote1;
    /* TLMM */
    uint32_t tlmm_uart_cfg[4];
    uint32_t bt_en_cfg;
    uint32_t bt_en_io;
    uint32_t sw_ctrl_io;
    uint32_t bt_en_writes;
    /* GENI UART6 */
    uint32_t m_clk_cfg;
    uint32_t s_clk_cfg;
    uint32_t manual_rfr;
    uint32_t s_cmd;
    uint32_t m_irq;
    uint8_t tx_accum[64];
    size_t tx_len;
    uint8_t rx_fifo[128];
    size_t rx_head;
    size_t rx_tail;
    /* Captured QCA6390 controller state */
    uint8_t programmed_bdaddr[6];
    uint8_t baud_switched_code;
    unsigned int hci_resets;
    unsigned int delay_calls;
    unsigned int delay_us_total;
    unsigned int delay_at_baud_clk_switch;
    int baud_reply_mode; /* 0=CC status 0, 1=CC HCI status 0x01, 2=timeout/no reply, 3=wrong opcode (ERR_PROTO) */
    int appver_reply_mode; /* 0=vendor 0xff, 1=cmd_complete 0x0e valid, 2=bad sublen, 3=bad status, 4=bad op, 5=bad subcmd, 6=short plen */
} sim_bt_hw_t;

static void sim_rx_push(sim_bt_hw_t *hw, const uint8_t *data, size_t len) {
    for (size_t i = 0u; i < len; ++i) {
        assert(hw->rx_tail < sizeof(hw->rx_fifo));
        hw->rx_fifo[hw->rx_tail++] = data[i];
    }
}

static void sim_qca_process_tx(sim_bt_hw_t *hw) {
    if (hw->tx_len < 4u) return;
    assert(hw->tx_accum[0] == TB371FC_HCI_H4_CMD);
    uint16_t op = (uint16_t)hw->tx_accum[1] | ((uint16_t)hw->tx_accum[2] << 8);
    uint8_t plen = hw->tx_accum[3];
    if (hw->tx_len < (size_t)(4u + plen)) return;

    if (op == TB371FC_QCA_OP_EDL_PATCH && plen == 1u &&
        hw->tx_accum[4] == TB371FC_QCA_EDL_GET_APPVER_CMD) {
        if (hw->appver_reply_mode == 0) {
            /* Vendor event 0xFF, len=14, subevt=0x02, QCA6390 SoC ID 0x400a0200 */
            const uint8_t rsp[17] = {
                TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_VENDOR, 14u,
                TB371FC_QCA_EDL_APPVER_EVT, 0x00u,
                0x08u, 0x00u, 0x00u, 0x00u, /* product_id = 8 */
                0x01u, 0x02u,               /* patch_ver = 0x0201 */
                0x00u, 0x02u,               /* rom_ver = 0x0200 */
                0x00u, 0x02u, 0x0au, 0x40u, /* soc_id = 0x400a0200 (QCA6390) */
            };
            sim_rx_push(hw, rsp, sizeof(rsp));
        } else {
            /* Real TB371FC QCA6390 ROM Command Complete (0x0e) reply for 0xfc00/0x19 */
            uint8_t rsp[21] = {
                TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_CMD_COMPLETE, 18u,
                0x01u,                                  /* ncmd */
                0x00u, 0xfcu,                           /* opcode = 0xfc00 */
                0x00u,                                  /* status = 0 */
                TB371FC_QCA_EDL_GET_APPVER_CMD,         /* subcmd = 0x19 */
                0x0cu,                                  /* payload len = 12 */
                0x08u, 0x00u, 0x00u, 0x00u,             /* product_id = 8 */
                0x01u, 0x02u,                           /* patch_ver = 0x0201 */
                0x00u, 0x02u,                           /* rom_ver = 0x0200 */
                0x00u, 0x02u, 0x0au, 0x40u,             /* soc_id = 0x400a0200 */
            };
            size_t rlen = sizeof(rsp);
            if (hw->appver_reply_mode == 2) rsp[8] = 11u;      /* buf[5] < 12 */
            else if (hw->appver_reply_mode == 3) rsp[6] = 1u;  /* status != 0 */
            else if (hw->appver_reply_mode == 4) rsp[4] = 3u;  /* wrong opcode */
            else if (hw->appver_reply_mode == 5) rsp[7] = 0u;  /* wrong subcmd */
            else if (hw->appver_reply_mode == 6) { rsp[2] = 17u; rlen = 20u; } /* plen < 18 */
            sim_rx_push(hw, rsp, rlen);
        }
    } else if (op == TB371FC_QCA_OP_SET_BAUDRATE && plen == 1u) {
        hw->baud_switched_code = hw->tx_accum[4];
        if (hw->baud_reply_mode == 0) {
            const uint8_t rsp[7] = {
                TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_CMD_COMPLETE, 4u,
                1u, (uint8_t)(op & 0xffu), (uint8_t)(op >> 8), 0x00u,
            };
            sim_rx_push(hw, rsp, sizeof(rsp));
        } else if (hw->baud_reply_mode == 1) {
            const uint8_t rsp[7] = {
                TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_CMD_COMPLETE, 4u,
                1u, (uint8_t)(op & 0xffu), (uint8_t)(op >> 8), 0x01u,
            };
            sim_rx_push(hw, rsp, sizeof(rsp));
        } else if (hw->baud_reply_mode == 3) {
            const uint8_t rsp[7] = {
                TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_CMD_COMPLETE, 4u,
                1u, 0x03u, 0x0cu, 0x00u, /* mismatched opcode -> ERR_PROTO */
            };
            sim_rx_push(hw, rsp, sizeof(rsp));
        } /* baud_reply_mode == 2: suppress reply to force timeout */
    } else if (op == TB371FC_HCI_OP_RESET && plen == 0u) {
        ++hw->hci_resets;
        const uint8_t rsp[7] = {
            TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_CMD_COMPLETE, 4u,
            1u, (uint8_t)(op & 0xffu), (uint8_t)(op >> 8), 0x00u,
        };
        sim_rx_push(hw, rsp, sizeof(rsp));
    } else if (op == TB371FC_QCA_OP_WRITE_BD_ADDR && plen == 6u) {
        memcpy(hw->programmed_bdaddr, hw->tx_accum + 4u, 6u);
        const uint8_t rsp[7] = {
            TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_CMD_COMPLETE, 4u,
            1u, (uint8_t)(op & 0xffu), (uint8_t)(op >> 8), 0x00u,
        };
        sim_rx_push(hw, rsp, sizeof(rsp));
    }
    hw->tx_len = 0u;
}

static uint32_t sim_gcc_rd(void *ctx, uint32_t off) {
    sim_bt_hw_t *hw = (sim_bt_hw_t *)ctx;
    if (off == TB371FC_BT_GCC_APCS_VOTE_1_OFF) return hw->gcc_vote1;
    int all_on = (hw->gcc_vote1 & TB371FC_BT_GCC_VOTE1_UART6_MASK) == TB371FC_BT_GCC_VOTE1_UART6_MASK;
    return all_on ? 0u : TB371FC_BT_GCC_CBCR_CLK_OFF;
}

static void sim_gcc_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_bt_hw_t *hw = (sim_bt_hw_t *)ctx;
    if (off == TB371FC_BT_GCC_APCS_VOTE_1_OFF) hw->gcc_vote1 = val;
}

static uint32_t sim_tlmm_rd(void *ctx, uint32_t off) {
    sim_bt_hw_t *hw = (sim_bt_hw_t *)ctx;
    if (off == tb371fc_bt_tlmm_offset(TB371FC_BT_GPIO_SW_CTRL) + 4u) return hw->sw_ctrl_io;
    if (off == tb371fc_bt_tlmm_offset(TB371FC_BT_GPIO_BT_EN) + 4u) return hw->bt_en_io;
    return 0u;
}

static void sim_tlmm_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_bt_hw_t *hw = (sim_bt_hw_t *)ctx;
    if (off == tb371fc_bt_tlmm_offset(TB371FC_BT_GPIO_BT_EN)) {
        hw->bt_en_cfg = val;
        ++hw->bt_en_writes;
        return;
    }
    if (off == tb371fc_bt_tlmm_offset(TB371FC_BT_GPIO_BT_EN) + 4u) {
        hw->bt_en_io = val;
        ++hw->bt_en_writes;
        return;
    }
    for (unsigned int i = 0u; i < 4u; ++i) {
        if (off == tb371fc_bt_tlmm_offset(TB371FC_BT_GPIO_UART6_CTS + i)) {
            hw->tlmm_uart_cfg[i] = val;
            return;
        }
    }
}

static uint32_t sim_wrap_rd(void *ctx, uint32_t off) {
    (void)ctx;
    return (off == TB371FC_QUPV3_HW_VER_REG) ? 0x20050000u : 0u;
}

static uint32_t sim_uart_rd(void *ctx, uint32_t off) {
    sim_bt_hw_t *hw = (sim_bt_hw_t *)ctx;
    switch (off) {
    case TB371FC_GENI_FW_REVISION_RO: return 0x00000201u;
    case TB371FC_GENI_HW_PARAM_0: return (16u << 16);
    case TB371FC_GENI_STATUS: return (hw->s_cmd != 0u) ? TB371FC_GENI_STATUS_S_ACTIVE : 0u;
    case TB371FC_GENI_M_IRQ_STATUS: return hw->m_irq;
    case TB371FC_GENI_RX_FIFO_STATUS: {
        size_t rem = hw->rx_tail - hw->rx_head;
        if (rem == 0u) return 0u;
        uint32_t words = (uint32_t)((rem + 3u) / 4u);
        uint32_t last_bytes = (uint32_t)(rem % 4u);
        uint32_t last = (rem <= 4u) ? TB371FC_GENI_RX_LAST : 0u;
        return words | last | ((last_bytes & 7u) << TB371FC_GENI_RX_LAST_VALID_SHIFT);
    }
    case TB371FC_GENI_RX_FIFO: {
        uint32_t w = 0u;
        for (unsigned int b = 0u; b < 4u && hw->rx_head < hw->rx_tail; ++b) {
            w |= (uint32_t)hw->rx_fifo[hw->rx_head++] << (8u * b);
        }
        return w;
    }
    default: return 0u;
    }
}

static void sim_uart_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_bt_hw_t *hw = (sim_bt_hw_t *)ctx;
    switch (off) {
    case TB371FC_GENI_SER_M_CLK_CFG:
        if (hw->baud_switched_code != 0u && hw->delay_at_baud_clk_switch == 0u) {
            hw->delay_at_baud_clk_switch = hw->delay_us_total;
        }
        hw->m_clk_cfg = val;
        break;
    case TB371FC_GENI_SER_S_CLK_CFG: hw->s_clk_cfg = val; break;
    case TB371FC_GENI_UART_MANUAL_RFR: hw->manual_rfr = val; break;
    case TB371FC_GENI_S_CMD0: hw->s_cmd = val; break;
    case TB371FC_GENI_M_IRQ_CLEAR: hw->m_irq &= ~val; break;
    case TB371FC_GENI_TX_FIFO:
        assert(hw->tx_len < sizeof(hw->tx_accum));
        hw->tx_accum[hw->tx_len++] = (uint8_t)(val & 0xffu);
        hw->m_irq |= TB371FC_GENI_IRQ_CMD_DONE;
        sim_qca_process_tx(hw);
        break;
    default: break;
    }
}

static void sim_delay(void *ctx, unsigned int us) {
    sim_bt_hw_t *hw = (sim_bt_hw_t *)ctx;
    if (hw != NULL) {
        ++hw->delay_calls;
        hw->delay_us_total += us;
    }
}

/* Build a minimal valid FDT containing bluetooth/local-bd-address. */
static size_t build_test_fdt(uint8_t *buf, size_t cap, const uint8_t bdaddr[6]) {
    assert(cap >= 128u);
    memset(buf, 0, 128u);
    const char *prop_name = "local-bd-address";
    const uint32_t off_struct = 40u;
    const uint32_t size_struct = 36u;
    const uint32_t off_strings = 76u;
    const uint32_t size_strings = (uint32_t)strlen(prop_name) + 1u;
    const uint32_t total = off_strings + size_strings;

    uint32_t hdr[10] = {
        0xd00dfeedU, total, off_struct, off_strings, 0u,
        17u, 16u, 0u, size_strings, size_struct
    };
    for (int i = 0; i < 10; ++i) {
        buf[i * 4 + 0] = (uint8_t)(hdr[i] >> 24);
        buf[i * 4 + 1] = (uint8_t)(hdr[i] >> 16);
        buf[i * 4 + 2] = (uint8_t)(hdr[i] >> 8);
        buf[i * 4 + 3] = (uint8_t)(hdr[i] & 0xffu);
    }
    uint8_t *p = buf + off_struct;
    /* FDT_BEGIN_NODE "" */
    p[3] = 1u; p += 4;
    p += 4; /* empty node name + align */
    /* FDT_PROP len=6, nameoff=0 */
    p[3] = 3u; p += 4;
    p[3] = 6u; p += 4;
    p += 4; /* nameoff=0 */
    memcpy(p, bdaddr, 6u); p += 8;
    /* FDT_END_NODE */
    p[3] = 2u; p += 4;
    /* FDT_END */
    p[3] = 9u; p += 4;
    assert((size_t)(p - (buf + off_struct)) == size_struct);
    memcpy(buf + off_strings, prop_name, size_strings);
    return total;
}

static void test_dt_bdaddr_placeholder_and_validation(void) {
    uint8_t fdt[128];
    tb371fc_bt_bdaddr_t addr;

    /* 1. All-zero placeholder from tb371fc-mainline patch 0011 -> ERR_NOADDR + is_placeholder=1. */
    const uint8_t zero[6] = {0, 0, 0, 0, 0, 0};
    size_t flen = build_test_fdt(fdt, sizeof(fdt), zero);
    assert(tb371fc_bt_parse_fdt_bdaddr(fdt, flen, &addr) == TB371FC_BT_ERR_NOADDR);
    assert(addr.valid == 0u && addr.is_placeholder == 1u);

    /* 2. QCA6390 unconfigured NVM default 00:00:00:00:5a:ad -> ERR_NOADDR + is_placeholder=1. */
    const uint8_t qca_def[6] = {0xadu, 0x5au, 0x00u, 0x00u, 0x00u, 0x00u};
    flen = build_test_fdt(fdt, sizeof(fdt), qca_def);
    assert(tb371fc_bt_parse_fdt_bdaddr(fdt, flen, &addr) == TB371FC_BT_ERR_NOADDR);
    assert(addr.is_placeholder == 1u);

    /* 3. Multicast & broadcast rejected. */
    const uint8_t mcast[6] = {0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x03u}; /* MSB bit 0 set */
    assert(tb371fc_bt_validate_bdaddr(mcast, &addr) == TB371FC_BT_ERR_NOADDR);
    const uint8_t bcast[6] = {0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu};
    assert(tb371fc_bt_validate_bdaddr(bcast, &addr) == TB371FC_BT_ERR_NOADDR);

    /* 4. Valid synthetic locally-administered unicast address 02:00:00:00:00:01 (LSB-first). */
    const uint8_t synth[6] = {0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u};
    flen = build_test_fdt(fdt, sizeof(fdt), synth);
    assert(tb371fc_bt_parse_fdt_bdaddr(fdt, flen, &addr) == TB371FC_BT_OK);
    assert(addr.valid == 1u && addr.is_placeholder == 0u);
    assert(memcmp(addr.bytes, synth, 6u) == 0);
}

static void test_uart6_probe_and_qca6390_hci_init(void) {
    sim_bt_hw_t hw;
    memset(&hw, 0, sizeof(hw));
    hw.gcc_vote1 = (1u << 26); /* Preserve existing wrap1_s4 console UART vote bit! */
    hw.sw_ctrl_io = 1u;

    tb371fc_bt_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.gcc = (tb371fc_bt_mmio_ops_t){&hw, sim_gcc_rd, sim_gcc_wr, sim_delay};
    cfg.tlmm = (tb371fc_bt_mmio_ops_t){&hw, sim_tlmm_rd, sim_tlmm_wr, sim_delay};
    cfg.uart_se = (tb371fc_bt_mmio_ops_t){&hw, sim_uart_rd, sim_uart_wr, sim_delay};
    cfg.qup0_wrap = (tb371fc_bt_mmio_ops_t){&hw, sim_wrap_rd, NULL, sim_delay};
    cfg.se_src_clk_hz = 102400000u;
    cfg.poll_budget = 64u;
    cfg.allow_bt_en_toggle = 0u; /* Read-only GPIO21 check first */
    cfg.enable_hw_flow_ctrl = 1u;

    tb371fc_bt_qca_t dev;
    assert(tb371fc_bt_qca_probe(&dev, &cfg) == TB371FC_BT_OK);
    assert(hw.bt_en_writes == 0u);
    assert((hw.gcc_vote1 & (1u << 26)) != 0u);
    assert((hw.gcc_vote1 & TB371FC_BT_GCC_VOTE1_UART6_MASK) == TB371FC_BT_GCC_VOTE1_UART6_MASK);
    assert(dev.uart_proto == TB371FC_GENI_PROTO_UART && dev.wrapper_version == 0x20050000u);
    assert(dev.sw_ctrl_state == 1u && dev.current_baud == TB371FC_BT_BAUD_INIT);
    for (int i = 0; i < 4; ++i) {
        assert(hw.tlmm_uart_cfg[i] == (TB371FC_BT_TLMM_QUP6_FUNC << 2));
    }

    /* Opt-in BT_EN assert + full QCA6390 EDL version / 3.2M baud switch / HCI Reset / Write BD_ADDR. */
    cfg.allow_bt_en_toggle = 1u;
    assert(tb371fc_bt_qca_probe(&dev, &cfg) == TB371FC_BT_OK);
    assert(hw.bt_en_writes == 2u && dev.bt_en_state == 1u);

    tb371fc_bt_qca_version_t ver;
    assert(tb371fc_bt_qca_read_version(&dev, &ver) == TB371FC_BT_OK);
    assert((ver.soc_id & TB371FC_QCA6390_SOC_ID_MASK) == TB371FC_QCA6390_SOC_ID_PREFIX);
    assert(ver.soc_id == 0x400a0200u && ver.rom_version == 0x0200u && ver.patch_version == 0x0201u);

    assert(tb371fc_bt_qca_set_baudrate(&dev, TB371FC_BT_BAUD_OPERATIONAL) == TB371FC_BT_OK);
    assert(hw.baud_switched_code == 0x11u);
    assert(dev.current_baud == 3200000u && dev.current_clk_div == 2u);
    assert(hw.m_clk_cfg == (TB371FC_GENI_SER_CLK_EN | (2u << TB371FC_GENI_CLK_DIV_SHIFT)));
    assert(hw.manual_rfr == 0u);

    assert(tb371fc_bt_qca_hci_reset(&dev) == TB371FC_BT_OK);
    assert(hw.hci_resets == 1u);

    /* Write synthetic locally-administered BD_ADDR parsed from DT. */
    tb371fc_bt_bdaddr_t addr;
    const uint8_t synth[6] = {0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u};
    assert(tb371fc_bt_validate_bdaddr(synth, &addr) == TB371FC_BT_OK);
    assert(tb371fc_bt_qca_write_bdaddr(&dev, &addr) == TB371FC_BT_OK);
    assert(memcmp(hw.programmed_bdaddr, synth, 6u) == 0);
}

static void test_qca6390_cmd_complete_version_reply(void) {
    sim_bt_hw_t hw;
    memset(&hw, 0, sizeof(hw));
    hw.gcc_vote1 = (1u << 26);
    hw.sw_ctrl_io = 1u;
    hw.appver_reply_mode = 1;

    tb371fc_bt_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.gcc = (tb371fc_bt_mmio_ops_t){&hw, sim_gcc_rd, sim_gcc_wr, sim_delay};
    cfg.tlmm = (tb371fc_bt_mmio_ops_t){&hw, sim_tlmm_rd, sim_tlmm_wr, sim_delay};
    cfg.uart_se = (tb371fc_bt_mmio_ops_t){&hw, sim_uart_rd, sim_uart_wr, sim_delay};
    cfg.qup0_wrap = (tb371fc_bt_mmio_ops_t){&hw, sim_wrap_rd, NULL, sim_delay};
    cfg.se_src_clk_hz = 102400000u;
    cfg.poll_budget = 64u;
    cfg.allow_bt_en_toggle = 1u;
    cfg.enable_hw_flow_ctrl = 1u;

    tb371fc_bt_qca_t dev;
    assert(tb371fc_bt_qca_probe(&dev, &cfg) == TB371FC_BT_OK);

    /* 1. Valid Command Complete (0x0e) reply with buf[5] == 12 parses all fields. */
    tb371fc_bt_qca_version_t ver;
    memset(&ver, 0, sizeof(ver));
    assert(tb371fc_bt_qca_read_version(&dev, &ver) == TB371FC_BT_OK);
    assert(ver.product_id == 8u);
    assert(ver.patch_version == 0x0201u);
    assert(ver.rom_version == 0x0200u);
    assert(ver.soc_id == 0x400a0200u);
    assert((ver.soc_id & TB371FC_QCA6390_SOC_ID_MASK) == TB371FC_QCA6390_SOC_ID_PREFIX);

    /* 2. Malformed Command Complete replies (buf[5] < 12, nonzero status, wrong op/subcmd, short plen) fail closed. */
    for (int mode = 2; mode <= 6; ++mode) {
        hw.appver_reply_mode = mode;
        hw.rx_head = hw.rx_tail = 0u;
        memset(&ver, 0, sizeof(ver));
        assert(tb371fc_bt_qca_read_version(&dev, &ver) == TB371FC_BT_ERR_PROTO);
    }
}

static void test_qca6390_baud_state_machine_and_bounds(void) {
    sim_bt_hw_t hw;
    memset(&hw, 0, sizeof(hw));
    hw.gcc_vote1 = (1u << 26);
    hw.sw_ctrl_io = 1u;

    tb371fc_bt_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.gcc = (tb371fc_bt_mmio_ops_t){&hw, sim_gcc_rd, sim_gcc_wr, sim_delay};
    cfg.tlmm = (tb371fc_bt_mmio_ops_t){&hw, sim_tlmm_rd, sim_tlmm_wr, sim_delay};
    cfg.uart_se = (tb371fc_bt_mmio_ops_t){&hw, sim_uart_rd, sim_uart_wr, sim_delay};
    cfg.qup0_wrap = (tb371fc_bt_mmio_ops_t){&hw, sim_wrap_rd, NULL, sim_delay};
    cfg.se_src_clk_hz = 102400000u;
    cfg.poll_budget = 64u;
    cfg.allow_bt_en_toggle = 1u;
    cfg.enable_hw_flow_ctrl = 1u;

    tb371fc_bt_qca_t dev;
    assert(tb371fc_bt_qca_probe(&dev, &cfg) == TB371FC_BT_OK);

    /* 1. Out-of-range / unsupported baudrates rejected cleanly before touching UART. */
    tb371fc_bt_baud_sm_t sm;
    assert(tb371fc_bt_qca_baud_switch_run(&dev, 0u, &sm) == TB371FC_BT_ERR_INVAL);
    assert(sm.state == TB371FC_BT_BAUD_SM_FAILED && dev.current_baud == TB371FC_BT_BAUD_INIT);
    assert(tb371fc_bt_qca_baud_switch_run(&dev, 4000000u, &sm) == TB371FC_BT_ERR_INVAL);
    assert(sm.state == TB371FC_BT_BAUD_SM_FAILED && hw.baud_switched_code == 0u);
    assert(tb371fc_bt_qca_baud_switch_run(&dev, 921600u, &sm) == TB371FC_BT_ERR_INVAL);
    assert(dev.current_baud == TB371FC_BT_BAUD_INIT);

    /* Verify exact Linux btqca.h enum qca_baudrate vendor codes. */
    assert(tb371fc_bt_qca_baud_code(115200u) == 0x00);
    assert(tb371fc_bt_qca_baud_code(1000000u) == 0x0b);
    assert(tb371fc_bt_qca_baud_code(2000000u) == 0x0d);
    assert(tb371fc_bt_qca_baud_code(3000000u) == 0x0e);
    assert(tb371fc_bt_qca_baud_code(3200000u) == 0x11);

    /* 2. Valid 115200 -> 3.2 Mbps state-machine transition with settle delay & flow-control pause/resume. */
    const unsigned int delay_before = hw.delay_us_total;
    assert(tb371fc_bt_qca_baud_switch_run(&dev, TB371FC_BT_BAUD_OPERATIONAL, &sm) == TB371FC_BT_OK);
    assert(sm.state == TB371FC_BT_BAUD_SM_COMPLETE);
    assert(sm.prev_baud == 115200u && sm.target_baud == 3200000u);
    assert(sm.target_div == 2u && sm.vendor_baud_code == 0x11u && sm.flow_ctrl_enabled == 1u);
    assert(hw.delay_at_baud_clk_switch > delay_before); /* settle delay occurred before UART divider switch */
    assert(sm.rolled_back == 0u && hw.manual_rfr == 0u);

    /* 3. Explicit controller rejection (HCI status != 0) rolls back & keeps dev.initialized=1;
     *    ambiguous failures (ERR_TIMEOUT, ERR_PROTO) roll back local divider AND fail-closed
     *    by setting dev.initialized=0 and rx_word_rem=0 so subsequent HCI calls return ERR_INVAL. */
    for (int mode = 1; mode <= 3; ++mode) {
        memset(&hw, 0, sizeof(hw));
        hw.gcc_vote1 = (1u << 26);
        hw.sw_ctrl_io = 1u;
        hw.baud_reply_mode = mode;
        assert(tb371fc_bt_qca_probe(&dev, &cfg) == TB371FC_BT_OK);
        const uint32_t init_mclk = hw.m_clk_cfg;
        const uint32_t init_baud = dev.current_baud;
        tb371fc_bt_status_t r = tb371fc_bt_qca_baud_switch_run(&dev, TB371FC_BT_BAUD_OPERATIONAL, &sm);
        tb371fc_bt_status_t want = (mode == 1) ? TB371FC_BT_ERR_HCI_STATUS
                                 : (mode == 2) ? TB371FC_BT_ERR_TIMEOUT
                                               : TB371FC_BT_ERR_PROTO;
        assert(r == want);
        assert(sm.state == TB371FC_BT_BAUD_SM_FAILED);
        assert(sm.rolled_back == 1u);
        assert(dev.current_baud == init_baud);
        assert(hw.m_clk_cfg == init_mclk);
        assert(hw.manual_rfr == 0u);
        if (mode == 1) {
            assert(dev.initialized == 1u);
            assert(tb371fc_bt_qca_hci_reset(&dev) == TB371FC_BT_OK);
        } else {
            assert(dev.initialized == 0u && dev.rx_word_rem == 0u);
            assert(tb371fc_bt_hci_send_cmd(&dev, TB371FC_HCI_OP_RESET, NULL, 0u) == TB371FC_BT_ERR_INVAL);
            assert(tb371fc_bt_qca_hci_reset(&dev) == TB371FC_BT_ERR_INVAL);
        }
    }
}

static void test_qca6390_tlv_parser_edl_packetizer_and_replies(void) {
    /* 1. Synthetic QCA rampatch TLV spanning 3 EDL chunks (4B hdr + 24B tlv_type_patch + 500B data = 528B). */
    uint8_t patch[528];
    memset(patch, 0, sizeof(patch));
    const uint32_t tlv_len = (uint32_t)(sizeof(patch) - 4u); /* 524 */
    patch[0] = TB371FC_QCA_TLV_TYPE_PATCH;
    patch[1] = (uint8_t)(tlv_len & 0xffu);
    patch[2] = (uint8_t)((tlv_len >> 8) & 0xffu);
    patch[3] = (uint8_t)((tlv_len >> 16) & 0xffu);
    /* total_size = 524, data_length = 500, download_mode = SKIP_EVT_NONE,
     * product_id = 0x0200, rom_build = 0x0201, patch_version = 0x0010, entry = 0x00010000 */
    patch[4] = (uint8_t)(tlv_len & 0xffu);
    patch[5] = (uint8_t)((tlv_len >> 8) & 0xffu);
    patch[8] = (uint8_t)(500u & 0xffu);
    patch[9] = (uint8_t)(500u >> 8);
    patch[14] = TB371FC_QCA_TLV_SKIP_EVT_NONE;
    patch[16] = 0x00u; patch[17] = 0x02u; /* product_id */
    patch[18] = 0x01u; patch[19] = 0x02u; /* rom_build */
    patch[20] = 0x10u; patch[21] = 0x00u; /* patch_version */
    patch[24] = 0x00u; patch[25] = 0x00u; patch[26] = 0x01u; patch[27] = 0x00u; /* entry */
    for (size_t i = 28u; i < sizeof(patch); ++i) {
        patch[i] = (uint8_t)((i * 19u + 7u) & 0xffu);
    }

    tb371fc_bt_qca_tlv_info_t info;
    assert(tb371fc_bt_qca_tlv_parse(patch, sizeof(patch), &info) == TB371FC_BT_OK);
    assert(info.valid == 1u && info.tlv_type == TB371FC_QCA_TLV_TYPE_PATCH);
    assert(info.tlv_length == 524u && info.total_bytes == 528u && info.patch_data_len == 500u);
    assert(info.product_id == 0x0200u && info.rom_build == 0x0201u && info.patch_version == 0x0010u);
    assert(info.entry_addr == 0x00010000u && info.chunk_count == 3u); /* 243 + 243 + 42 */

    /* ELF rampatch header ("\x7fELF", >= 7B) sets SKIP_EVT_VSE_CC; truncated ELF rejected. */
    const uint8_t elf_ok[16] = {0x7fu, 'E', 'L', 'F', 1u, 1u, 1u, 0u};
    assert(tb371fc_bt_qca_tlv_parse(elf_ok, sizeof(elf_ok), &info) == TB371FC_BT_OK);
    assert(info.tlv_type == TB371FC_QCA_TLV_TYPE_ELF && info.dnld_mode == TB371FC_QCA_TLV_SKIP_EVT_VSE_CC);
    assert(tb371fc_bt_qca_tlv_parse(elf_ok, 6u, &info) == TB371FC_BT_ERR_PROTO);

    /* Chunked EDL H4 packetizer round-trip across all 3 chunks (243 + 243 + 42 = 528 bytes). */
    uint8_t pkt[TB371FC_QCA_EDL_MAX_H4_PACKET_BYTES];
    size_t off = 0u, chunks = 0u;
    while (off < sizeof(patch)) {
        size_t h4_len = 0u, clen = 0u;
        assert(tb371fc_bt_qca_edl_build_packet(patch, sizeof(patch), off, pkt, sizeof(pkt), &h4_len, &clen) == TB371FC_BT_OK);
        assert(pkt[0] == TB371FC_HCI_H4_CMD && pkt[1] == 0x00u && pkt[2] == 0xfcu);
        assert(pkt[3] == (uint8_t)(2u + clen) && pkt[4] == TB371FC_QCA_EDL_PATCH_TLV_REQ_CMD && pkt[5] == (uint8_t)clen);
        assert(h4_len == TB371FC_QCA_EDL_H4_HEADER_BYTES + clen);
        assert(memcmp(pkt + 6u, patch + off, clen) == 0);
        off += clen;
        ++chunks;
    }
    assert(chunks == 3u && off == sizeof(patch));
    size_t dummy_len = 0u, dummy_chunk = 0u;
    assert(tb371fc_bt_qca_edl_build_packet(patch, sizeof(patch), sizeof(patch), pkt, sizeof(pkt), &dummy_len, &dummy_chunk) == TB371FC_BT_ERR_INVAL);
    assert(tb371fc_bt_qca_edl_build_packet(patch, sizeof(patch), 0u, pkt, 10u, &dummy_len, &dummy_chunk) == TB371FC_BT_ERR_INVAL);

    /* 2. Malicious / truncated / trailing-garbage / bad-dw_cfg TLV blobs rejected fail-closed. */
    assert(tb371fc_bt_qca_tlv_parse(patch, 3u, &info) == TB371FC_BT_ERR_INVAL);
    assert(tb371fc_bt_qca_tlv_parse(patch, sizeof(patch) - 1u, &info) == TB371FC_BT_ERR_PROTO);
    uint8_t bad_patch[532];
    memcpy(bad_patch, patch, sizeof(patch));
    bad_patch[528] = 0xaa;
    assert(tb371fc_bt_qca_tlv_parse(bad_patch, sizeof(bad_patch), &info) == TB371FC_BT_ERR_PROTO); /* trailing byte */
    bad_patch[14] = 0x05u; /* invalid dw_cfg */
    assert(tb371fc_bt_qca_tlv_parse(bad_patch, sizeof(patch), &info) == TB371FC_BT_ERR_PROTO);
    bad_patch[14] = 0x00u;
    bad_patch[8] = 0xffu; bad_patch[9] = 0xffu; /* patch_data_len > tlv_len - 24 */
    assert(tb371fc_bt_qca_tlv_parse(bad_patch, sizeof(patch), &info) == TB371FC_BT_ERR_PROTO);

    /* 3. Synthetic NVM TLV with 2 12-byte-header sub-TLVs (tag 0x001b + synthetic locally-administered BD_ADDR tag 0x0002). */
    uint8_t nvm[4 + (12 + 2) + (12 + 6)];
    memset(nvm, 0, sizeof(nvm));
    const uint32_t nvm_len = (uint32_t)(sizeof(nvm) - 4u);
    nvm[0] = TB371FC_QCA_TLV_TYPE_NVM;
    nvm[1] = (uint8_t)nvm_len;
    /* Tag 0 at offset 4: tag_id=0x001b, tag_len=2, reserve1=0, reserve2=0, data=[0x11, 0x22] */
    nvm[4] = 0x1bu; nvm[5] = 0x00u; nvm[6] = 2u; nvm[7] = 0u; nvm[16] = 0x11u; nvm[17] = 0x22u;
    /* Tag 1 at offset 18: tag_id=0x0002, tag_len=6, reserve1=0, reserve2=0, data=[01,00,00,00,00,02] */
    nvm[18] = 0x02u; nvm[19] = 0x00u; nvm[20] = 6u; nvm[21] = 0u;
    nvm[30] = 0x01u; nvm[31] = 0x00u; nvm[32] = 0x00u; nvm[33] = 0x00u; nvm[34] = 0x00u; nvm[35] = 0x02u;
    assert(tb371fc_bt_qca_tlv_parse(nvm, sizeof(nvm), &info) == TB371FC_BT_OK);
    assert(info.nvm_tag_count == 2u && info.has_nvm_bdaddr_tag == 1u);

    /* NVM with all-zero placeholder BD_ADDR tag rejected as ERR_NOADDR; truncated tag rejected as ERR_PROTO. */
    memset(nvm + 30u, 0, 6u);
    assert(tb371fc_bt_qca_tlv_parse(nvm, sizeof(nvm), &info) == TB371FC_BT_ERR_NOADDR);
    nvm[20] = 99u; /* tag_len exceeds remaining TLV */
    assert(tb371fc_bt_qca_tlv_parse(nvm, sizeof(nvm), &info) == TB371FC_BT_ERR_PROTO);

    /* 4. EDL reply validator (QCA6390 CC 0x0E [ncmd,op_lo,op_hi,cresp=0x00,rtype=0x1E] + legacy VSE 0xFF). */
    const uint8_t cc_ok[5] = {1u, 0x00u, 0xfcu, TB371FC_QCA_EDL_CMD_REQ_RES_EVT, TB371FC_QCA_EDL_PATCH_TLV_REQ_CMD};
    const uint8_t cc_err[5] = {1u, 0x00u, 0xfcu, 0x01u, TB371FC_QCA_EDL_PATCH_TLV_REQ_CMD};
    const uint8_t cc_wrong_op[5] = {1u, 0x03u, 0x0cu, 0x00u, TB371FC_QCA_EDL_PATCH_TLV_REQ_CMD};
    const uint8_t vse_ok[3] = {TB371FC_QCA_EDL_CMD_REQ_RES_EVT, TB371FC_QCA_EDL_TVL_DNLD_RES_EVT, 0x00u};
    const uint8_t vse_err[3] = {TB371FC_QCA_EDL_CMD_REQ_RES_EVT, TB371FC_QCA_EDL_TVL_DNLD_RES_EVT, 0x12u};
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_CMD_COMPLETE, cc_ok, 5u, TB371FC_QCA_TLV_SKIP_EVT_NONE) == TB371FC_BT_OK);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_CMD_COMPLETE, cc_err, 5u, TB371FC_QCA_TLV_SKIP_EVT_NONE) == TB371FC_BT_ERR_IO);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_CMD_COMPLETE, cc_wrong_op, 5u, TB371FC_QCA_TLV_SKIP_EVT_NONE) == TB371FC_BT_ERR_PROTO);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_CMD_COMPLETE, cc_ok, 5u, TB371FC_QCA_TLV_SKIP_EVT_CC) == TB371FC_BT_ERR_PROTO);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_CMD_COMPLETE, cc_ok, 4u, TB371FC_QCA_TLV_SKIP_EVT_NONE) == TB371FC_BT_ERR_PROTO);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_VENDOR, vse_ok, 3u, TB371FC_QCA_TLV_SKIP_EVT_NONE) == TB371FC_BT_OK);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_VENDOR, vse_err, 3u, TB371FC_QCA_TLV_SKIP_EVT_NONE) == TB371FC_BT_ERR_IO);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_VENDOR, vse_ok, 3u, TB371FC_QCA_TLV_SKIP_EVT_VSE) == TB371FC_BT_ERR_PROTO);
    assert(tb371fc_bt_qca_edl_validate_reply(TB371FC_HCI_EVT_VENDOR, vse_ok, 2u, TB371FC_QCA_TLV_SKIP_EVT_NONE) == TB371FC_BT_ERR_PROTO);
}

int main(void) {
    test_dt_bdaddr_placeholder_and_validation();
    test_uart6_probe_and_qca6390_hci_init();
    test_qca6390_cmd_complete_version_reply();
    test_qca6390_baud_state_machine_and_bounds();
    test_qca6390_tlv_parser_edl_packetizer_and_replies();
    puts("PASS: TB371FC GENI UART6 QCA6390 Bluetooth probe/init/TLV suite");
    return 0;
}
