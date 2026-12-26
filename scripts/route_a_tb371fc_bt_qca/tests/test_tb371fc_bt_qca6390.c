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
        const uint8_t rsp[7] = {
            TB371FC_HCI_H4_EVT, TB371FC_HCI_EVT_CMD_COMPLETE, 4u,
            1u, (uint8_t)(op & 0xffu), (uint8_t)(op >> 8), 0x00u,
        };
        sim_rx_push(hw, rsp, sizeof(rsp));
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
    case TB371FC_GENI_SER_M_CLK_CFG: hw->m_clk_cfg = val; break;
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
    (void)ctx; (void)us;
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
    assert(hw.baud_switched_code == 0x0bu);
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

int main(void) {
    test_dt_bdaddr_placeholder_and_validation();
    test_uart6_probe_and_qca6390_hci_init();
    test_qca6390_cmd_complete_version_reply();
    puts("PASS: TB371FC GENI UART6 QCA6390 Bluetooth probe/init suite");
    return 0;
}
