/* SPDX-License-Identifier: MIT */
/*
 * Host unit tests for Route A TB371FC SM8250 Board Hardware Bring-Up.
 * Verifies:
 *  1. GCC APCS vote read-modify-write preserves wrap1_s4 UART console bit 26.
 *  2. All 9 QUPv3 GENI I2C SEs come online when their GCC CBCRs unhalt.
 *  3. TLMM strap GPIOs (Panel ID GPIO82, Speaker Vendor GPIO71) read cleanly.
 *  4. Partial-population mode (SE3 MM8013 populated, remaining 8 buses empty):
 *     MM8013 snapshot decodes cleanly while all unattached slaves return NACK (-3).
 *  5. Full-population mode (all 9 buses / 13 slaves responding):
 *     MM8013, Dual KTZ8866, PS5169 (0x6987), Keyboard HID (0x17ef:0x6175),
 *     Quad TFA9894 (TDM slots 0..3 -> 0x34/0x37/0x36/0x35), NB7VPQ904M,
 *     DIO4480 (0xf1), CTN730, and SMB1396 all report OK with exact values.
 */
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

#include "../source/route_a_tb371fc_board_hw.h"
#include "../../route_a_tb371fc_tlmm_periph/source/route_a_tb371fc_tlmm_periph.h"

namespace {

constexpr uint32_t kUartWrap1S4Bit = (1u << 26);

struct FakeGcc {
    uint32_t vote1 = kUartWrap1S4Bit | TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB;
    uint32_t vote2 = 0u;

    static uint32_t read32(void *ctx, uint32_t off) {
        auto *g = static_cast<FakeGcc *>(ctx);
        if (off == TB371FC_GCC_APCS_VOTE_1_OFF) return g->vote1;
        if (off == TB371FC_GCC_APCS_VOTE_2_OFF) return g->vote2;
        struct Entry { uint32_t cbcr; uint32_t vote_off; uint32_t bits; };
        static const Entry kTable[] = {
            { TB371FC_GCC_CBCR_W0_S1, TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W0_M_AHB | TB371FC_GCC_VOTE1_W0_S_AHB | TB371FC_GCC_VOTE1_W0_S1 },
            { TB371FC_GCC_CBCR_W0_S3, TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W0_M_AHB | TB371FC_GCC_VOTE1_W0_S_AHB | TB371FC_GCC_VOTE1_W0_S3 },
            { TB371FC_GCC_CBCR_W0_S5, TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W0_M_AHB | TB371FC_GCC_VOTE1_W0_S_AHB | TB371FC_GCC_VOTE1_W0_S5 },
            { TB371FC_GCC_CBCR_W1_S1, TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB | TB371FC_GCC_VOTE1_W1_S1 },
            { TB371FC_GCC_CBCR_W1_S3, TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB | TB371FC_GCC_VOTE1_W1_S3 },
            { TB371FC_GCC_CBCR_W1_S5, TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB | TB371FC_GCC_VOTE1_W1_S5 },
            { TB371FC_GCC_CBCR_W2_S1, TB371FC_GCC_APCS_VOTE_2_OFF, TB371FC_GCC_VOTE2_W2_M_AHB | TB371FC_GCC_VOTE2_W2_S_AHB | TB371FC_GCC_VOTE2_W2_S1 },
            { TB371FC_GCC_CBCR_W2_S2, TB371FC_GCC_APCS_VOTE_2_OFF, TB371FC_GCC_VOTE2_W2_M_AHB | TB371FC_GCC_VOTE2_W2_S_AHB | TB371FC_GCC_VOTE2_W2_S2 },
            { TB371FC_GCC_CBCR_W2_S5, TB371FC_GCC_APCS_VOTE_2_OFF, TB371FC_GCC_VOTE2_W2_M_AHB | TB371FC_GCC_VOTE2_W2_S_AHB | TB371FC_GCC_VOTE2_W2_S5 },
        };
        for (const auto &e : kTable) {
            if (e.cbcr == off) {
                uint32_t v = (e.vote_off == TB371FC_GCC_APCS_VOTE_1_OFF) ? g->vote1 : g->vote2;
                return ((v & e.bits) == e.bits) ? 0u : TB371FC_GCC_CBCR_CLK_OFF;
            }
        }
        return TB371FC_GCC_CBCR_CLK_OFF;
    }

    static void write32(void *ctx, uint32_t off, uint32_t val) {
        auto *g = static_cast<FakeGcc *>(ctx);
        if (off == TB371FC_GCC_APCS_VOTE_1_OFF) g->vote1 = val;
        if (off == TB371FC_GCC_APCS_VOTE_2_OFF) g->vote2 = val;
    }
};

struct FakeTlmm {
    std::map<uint32_t, uint32_t> regs;

    void set_pin_input(uint32_t gpio, int level) {
        uint32_t off = tb371fc_tlmm_gpio_offset(gpio);
        regs[off + TB371FC_TLMM_GPIO_IN_OUT_OFF] = level ? TB371FC_TLMM_IO_IN : 0u;
    }

    static uint32_t read32(void *ctx, uint32_t off) {
        auto *t = static_cast<FakeTlmm *>(ctx);
        auto it = t->regs.find(off);
        return (it != t->regs.end()) ? it->second : 0u;
    }

    static void write32(void *ctx, uint32_t off, uint32_t val) {
        auto *t = static_cast<FakeTlmm *>(ctx);
        t->regs[off] = val;
    }
};

struct FakeGeniBus {
    uint32_t tx_len = 0u;
    uint32_t rx_len = 0u;
    uint32_t irq_status = 0u;
    uint32_t cur_op = 0u;
    uint8_t cur_addr = 0u;
    std::vector<uint8_t> tx_bytes;
    std::vector<uint8_t> rx_bytes;
    size_t rx_cursor = 0u;

    /* Map (addr7, reg_key) -> response bytes; reg_key=0xffff means pure read. */
    std::map<std::pair<uint8_t, uint32_t>, std::vector<uint8_t>> responses;

    void add_resp(uint8_t addr7, uint32_t reg_key, std::vector<uint8_t> data) {
        responses[{addr7, reg_key}] = std::move(data);
    }

    void execute_if_ready() {
        if (cur_op == 0u) return;
        if ((cur_op == GENI_I2C_OP_WRITE || cur_op == GENI_I2C_OP_WRITE_READ) &&
            tx_bytes.size() < tx_len) {
            return;
        }
        uint32_t key = 0xffffu;
        if (tx_len == 1u) {
            key = tx_bytes[0];
        } else if (tx_len == 2u) {
            key = (static_cast<uint32_t>(tx_bytes[0]) << 8) | tx_bytes[1];
        }
        auto it = responses.find({cur_addr, key});
        if (it == responses.end()) {
            irq_status = GENI_M_IRQ_CMD_FAILURE | GENI_M_IRQ_NACK;
            cur_op = 0u;
            tx_bytes.clear();
            return;
        }
        rx_bytes = it->second;
        rx_cursor = 0u;
        irq_status = GENI_M_IRQ_CMD_DONE | (rx_bytes.empty() ? 0u : GENI_M_IRQ_RX_FIFO_LAST);
        cur_op = 0u;
        tx_bytes.clear();
    }

    static uint32_t read32(void *ctx, uint32_t off) {
        auto *b = static_cast<FakeGeniBus *>(ctx);
        if (off == GENI_SE_STATUS_OFF) return 0u;
        if (off == GENI_SE_TX_FIFO_STATUS_OFF) return 0u;
        if (off == GENI_SE_M_IRQ_STATUS_OFF) return b->irq_status;
        if (off == GENI_SE_RX_FIFO_STATUS_OFF) {
            size_t rem = (b->rx_cursor < b->rx_bytes.size()) ? (b->rx_bytes.size() - b->rx_cursor) : 0u;
            return static_cast<uint32_t>((rem + 3u) / 4u);
        }
        if (off == GENI_SE_RX_FIFOn_OFF) {
            uint32_t word = 0u;
            for (unsigned i = 0u; i < 4u && b->rx_cursor < b->rx_bytes.size(); ++i) {
                word |= static_cast<uint32_t>(b->rx_bytes[b->rx_cursor++]) << (8u * i);
            }
            return word;
        }
        return 0u;
    }

    static void write32(void *ctx, uint32_t off, uint32_t val) {
        auto *b = static_cast<FakeGeniBus *>(ctx);
        if (off == GENI_I2C_TX_TRANS_LEN_OFF) b->tx_len = val;
        else if (off == GENI_I2C_RX_TRANS_LEN_OFF) b->rx_len = val;
        else if (off == GENI_SE_M_IRQ_CLEAR_OFF) b->irq_status &= ~val;
        else if (off == GENI_SE_M_CMD0_OFF) {
            b->cur_op = val >> 27;
            b->cur_addr = static_cast<uint8_t>((val >> 9) & 0x7fu);
            b->tx_bytes.clear();
            b->rx_bytes.clear();
            b->rx_cursor = 0u;
            b->execute_if_ready();
        } else if (off == GENI_SE_TX_FIFOn_OFF) {
            for (unsigned i = 0u; i < 4u && b->tx_bytes.size() < b->tx_len; ++i) {
                b->tx_bytes.push_back(static_cast<uint8_t>((val >> (8u * i)) & 0xffu));
            }
            b->execute_if_ready();
        }
    }
};

void populate_mm8013(FakeGeniBus &se3) {
    auto add_u16 = [&](uint8_t reg, uint16_t v) {
        se3.add_resp(TB371FC_MM8013_I2C_ADDR, reg,
                     {static_cast<uint8_t>(v & 0xffu), static_cast<uint8_t>(v >> 8)});
    };
    add_u16(0x06u, 3001u);               /* 26.95 degC = 26950 mC */
    add_u16(0x08u, 4128u);               /* 4128 mV */
    add_u16(0x0au, 0x0000u);             /* flags */
    add_u16(0x0cu, 9980u);               /* full charge mAh */
    add_u16(0x0eu, 8184u);               /* remaining mAh */
    add_u16(0x14u, static_cast<uint16_t>(static_cast<int16_t>(-450))); /* avg -450 mA */
    add_u16(0x2au, 42u);                 /* 42 cycles */
    add_u16(0x2cu, 82u);                 /* 82% SOC */
    add_u16(0x30u, 4400u);               /* 4400 mV charge target */
    add_u16(0x3cu, 98u);                 /* 98% SOH */
    add_u16(0x72u, static_cast<uint16_t>(static_cast<int16_t>(-420))); /* inst -420 mA */
}

void test_partial_mm8013_only_honest_nack() {
    FakeGcc gcc;
    FakeTlmm tlmm;
    tlmm.set_pin_input(TB371FC_GPIO_PANEL_ID, 0);
    tlmm.set_pin_input(TB371FC_GPIO_SPEAKER_ID, 1); /* QS */

    FakeGeniBus buses[TB371FC_BUS_COUNT];
    populate_mm8013(buses[TB371FC_BUS_IDX_SE3]);

    tb371fc_mmio_ops_t gcc_ops = { FakeGcc::read32, FakeGcc::write32, nullptr, &gcc };
    tb371fc_mmio_ops_t tlmm_ops = { FakeTlmm::read32, FakeTlmm::write32, nullptr, &tlmm };
    tb371fc_mmio_ops_t bus_ops[TB371FC_BUS_COUNT];
    tb371fc_board_hw_bus_ops_t all = {};
    all.gcc = &gcc_ops;
    all.tlmm = &tlmm_ops;
    for (unsigned i = 0u; i < TB371FC_BUS_COUNT; ++i) {
        bus_ops[i] = { FakeGeniBus::read32, FakeGeniBus::write32, nullptr, &buses[i] };
        all.geni_i2c[i] = &bus_ops[i];
    }

    tb371fc_board_hw_telemetry_t t = {};
    tb371fc_board_hw_probe_all(&all, &t);

    assert(t.init_state == RA_TB371FC_BOARD_HW_READY);
    assert((gcc.vote1 & kUartWrap1S4Bit) != 0u);
    assert(t.gcc_clocks_mask == 0x1ffu);
    assert(t.tlmm_ready == 1u);
    assert(t.panel_id_gpio82 == 0);
    assert(t.speaker_vendor_gpio71 == static_cast<int>(TB371FC_SPEAKER_VENDOR_QS));
    assert(t.i2c_buses_online_mask == 0x1ffu);
    assert(t.i2c_slaves_present_mask == TB371FC_SLAVE_BIT_MM8013);

    assert(t.mm8013_status == TB371FC_I2C_OK);
    assert(t.mm8013_voltage_mv == 4128u);
    assert(t.mm8013_temp_milli_c == 26950);
    assert(t.mm8013_soc_percent == 82u);
    assert(t.mm8013_soh_percent == 98u);
    assert(t.mm8013_full_charge_mah == 9980u);
    assert(t.mm8013_remaining_mah == 8184u);
    assert(t.mm8013_design_mah == TB371FC_BATTERY_DESIGN_MAH);
    assert(t.mm8013_avg_current_ma == -450);
    assert(t.mm8013_inst_current_ma == -420);
    assert(t.mm8013_cycle_count == 42u);
    assert(t.mm8013_charge_voltage_mv == 4400u);

    /* Unattached buses must honestly report NACK (-3). */
    assert(t.ktz_a_status == TB371FC_I2C_ERR_NACK);
    assert(t.ktz_b_status == TB371FC_I2C_ERR_NACK);
    assert(t.ps5169_status == TB371FC_I2C_ERR_NACK);
    assert(t.kbd_hid_status == TB371FC_I2C_ERR_NACK);
    assert(t.tfa9894_present_mask == 0u);
    assert(t.nb7vpq904m_status == TB371FC_I2C_ERR_NACK);
    assert(t.dio4480_status == TB371FC_I2C_ERR_NACK);
    assert(t.ctn730_status == TB371FC_I2C_ERR_NACK);
    assert(t.smb1396_status == TB371FC_I2C_ERR_NACK);
}

void test_full_9bus_13slave_population() {
    FakeGcc gcc;
    FakeTlmm tlmm;
    tlmm.set_pin_input(TB371FC_GPIO_PANEL_ID, 1);
    tlmm.set_pin_input(TB371FC_GPIO_SPEAKER_ID, 0); /* YC */

    FakeGeniBus buses[TB371FC_BUS_COUNT];
    populate_mm8013(buses[TB371FC_BUS_IDX_SE3]);

    /* SE5 & SE11: KTZ8866 A & B (brightness = 1024 -> LSB=0x00, MSB=0x80, BL_EN=0x3f). */
    buses[TB371FC_BUS_IDX_SE5].add_resp(TB371FC_KTZ8866_I2C_ADDR, 0x04u, {0x00u});
    buses[TB371FC_BUS_IDX_SE5].add_resp(TB371FC_KTZ8866_I2C_ADDR, 0x05u, {0x80u});
    buses[TB371FC_BUS_IDX_SE5].add_resp(TB371FC_KTZ8866_I2C_ADDR, 0x08u, {0x3fu});
    buses[TB371FC_BUS_IDX_SE11].add_resp(TB371FC_KTZ8866_I2C_ADDR, 0x04u, {0x07u});
    buses[TB371FC_BUS_IDX_SE11].add_resp(TB371FC_KTZ8866_I2C_ADDR, 0x05u, {0xffu});
    buses[TB371FC_BUS_IDX_SE11].add_resp(TB371FC_KTZ8866_I2C_ADDR, 0x08u, {0x3fu});

    /* SE9: Parade PS5169 (0x28): chip ID 0x6987, chip rev 0x0002. */
    buses[TB371FC_BUS_IDX_SE9].add_resp(TB371FC_PS5169_I2C_ADDR, TB371FC_PS5169_REG_CHIP_ID, {0x87u, 0x69u});
    buses[TB371FC_BUS_IDX_SE9].add_resp(TB371FC_PS5169_I2C_ADDR, TB371FC_PS5169_REG_CHIP_REV, {0x02u, 0x00u});

    /* SE13: Lenovo Keyboard Cover HID-over-I2C v1.0 (30-byte descriptor @ reg 0x0001 LE -> tx {0x01, 0x00}). */
    std::vector<uint8_t> hid_desc(30u, 0u);
    hid_desc[0] = 30u; hid_desc[1] = 0u;       /* wHIDDescLength = 30 */
    hid_desc[2] = 0x00u; hid_desc[3] = 0x01u;  /* bcdVersion = 0x0100 */
    hid_desc[4] = 65u; hid_desc[5] = 0u;       /* wReportDescLength */
    hid_desc[6] = 0x02u; hid_desc[7] = 0x00u;  /* wReportDescRegister */
    hid_desc[8] = 0x03u; hid_desc[9] = 0x00u;  /* wInputRegister */
    hid_desc[10] = 11u; hid_desc[11] = 0u;     /* wMaxInputLength */
    hid_desc[12] = 0x04u; hid_desc[13] = 0x00u;/* wOutputRegister */
    hid_desc[14] = 6u; hid_desc[15] = 0u;      /* wMaxOutputLength */
    hid_desc[16] = 0x05u; hid_desc[17] = 0x00u;/* wCommandRegister */
    hid_desc[18] = 0x06u; hid_desc[19] = 0x00u;/* wDataRegister */
    hid_desc[20] = 0xefu; hid_desc[21] = 0x17u;/* wVendorID = 0x17ef */
    hid_desc[22] = 0x75u; hid_desc[23] = 0x61u;/* wProductID = 0x6175 */
    hid_desc[24] = 0x01u; hid_desc[25] = 0x00u;/* wVersionID */
    buses[TB371FC_BUS_IDX_SE13].add_resp(TB371FC_KBD_HID_I2C_ADDR, 0x0100u, hid_desc);

    /* SE15: Quad TFA9894 (0x34, 0x37, 0x36, 0x35 -> BE 0x1a94) + NB7VPQ904M (0x1c -> ver 0x11). */
    const uint8_t tfa_addrs[4] = {0x34u, 0x37u, 0x36u, 0x35u};
    for (uint8_t a : tfa_addrs) {
        buses[TB371FC_BUS_IDX_SE15].add_resp(a, 0x03u, {0x1au, 0x94u});
    }
    buses[TB371FC_BUS_IDX_SE15].add_resp(TB371FC_NB7VPQ904M_I2C_ADDR, TB371FC_NB7_REG_CHIP_VERSION, {0x11u});

    /* SE19: DIO4480 (0x42 -> 0xf1). */
    buses[TB371FC_BUS_IDX_SE19].add_resp(TB371FC_FSA4480_I2C_ADDR, 0x00u, {TB371FC_DIO4480_DEVICE_ID});

    /* SE1: CTN730 (0x28 -> 2-byte event header). */
    buses[TB371FC_BUS_IDX_SE1].add_resp(TB371FC_CTN730_I2C_ADDR, 0xffffu, {0x80u, 0x03u});

    /* SE16: SMB1396 (0x34 -> REVID subtype reg 0x0105 -> 0x37). */
    buses[TB371FC_BUS_IDX_SE16].add_resp(TB371FC_SMB1396_I2C_ADDR, 0x0105u, {0x37u});

    tb371fc_mmio_ops_t gcc_ops = { FakeGcc::read32, FakeGcc::write32, nullptr, &gcc };
    tb371fc_mmio_ops_t tlmm_ops = { FakeTlmm::read32, FakeTlmm::write32, nullptr, &tlmm };
    tb371fc_mmio_ops_t bus_ops[TB371FC_BUS_COUNT];
    tb371fc_board_hw_bus_ops_t all = {};
    all.gcc = &gcc_ops;
    all.tlmm = &tlmm_ops;
    all.enable_board_power_gpios = 1;
    for (unsigned i = 0u; i < TB371FC_BUS_COUNT; ++i) {
        bus_ops[i] = { FakeGeniBus::read32, FakeGeniBus::write32, nullptr, &buses[i] };
        all.geni_i2c[i] = &bus_ops[i];
    }

    tb371fc_board_hw_telemetry_t t = {};
    tb371fc_board_hw_probe_all(&all, &t);

    assert(t.i2c_buses_online_mask == 0x1ffu);
    assert(t.i2c_slaves_present_mask == 0x1fffu);
    assert(t.panel_id_gpio82 == 1);
    assert(t.speaker_vendor_gpio71 == static_cast<int>(TB371FC_SPEAKER_VENDOR_YC));
    assert(t.ktz_a_status == TB371FC_I2C_OK && t.ktz_a_brightness == 1024u);
    assert(t.ktz_b_status == TB371FC_I2C_OK && t.ktz_b_brightness == 2047u);
    assert(t.ps5169_status == TB371FC_I2C_OK && t.ps5169_chip_id == TB371FC_PS5169_CHIP_ID_VAL && t.ps5169_chip_rev == 2u);
    assert(t.kbd_hid_status == TB371FC_I2C_OK && t.kbd_hid_vid == TB371FC_KBD_HID_VENDOR_ID && t.kbd_hid_pid == TB371FC_KBD_HID_PRODUCT_ID);
    assert(t.tfa9894_present_mask == 0x0fu);
    for (unsigned i = 0u; i < 4u; ++i) {
        assert(t.tfa9894_status[i] == TB371FC_I2C_OK);
        assert(t.tfa9894_rev[i] == TB371FC_TFA9894_REVISION_ID);
    }
    assert(t.nb7vpq904m_status == TB371FC_I2C_OK && t.nb7vpq904m_version == 0x11u);
    assert(t.dio4480_status == TB371FC_I2C_OK && t.dio4480_device_id == TB371FC_DIO4480_DEVICE_ID);
    assert(t.ctn730_status == TB371FC_I2C_OK);
    assert(t.smb1396_status == TB371FC_I2C_OK && t.smb1396_subtype == 0x37u);
}

}  // namespace

int main() {
    test_partial_mm8013_only_honest_nack();
    test_full_9bus_13slave_population();
    std::puts("PASS: TB371FC SM8250 BoardHW GCC + TLMM + 9-bus GENI I2C suite");
    return 0;
}
