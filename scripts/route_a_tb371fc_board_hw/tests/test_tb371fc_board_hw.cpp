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
extern "C" {
#include "../../../package/QcomGeniSpi/GeniSpi.h"
}

namespace {

constexpr uint32_t kUartWrap1S4Bit = (1u << 26);

struct FakeGcc {
    uint32_t vote1 = kUartWrap1S4Bit | TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB;
    uint32_t vote2 = 0u;
    uint32_t gpu_cfg_ahb = 0u;

    static uint32_t read32(void *ctx, uint32_t off) {
        auto *g = static_cast<FakeGcc *>(ctx);
        if (off == TB371FC_GCC_APCS_VOTE_1_OFF) return g->vote1;
        if (off == TB371FC_GCC_APCS_VOTE_2_OFF) return g->vote2;
        if (off == TB371FC_GCC_GPU_CFG_AHB_CBCR) return g->gpu_cfg_ahb;
        if (off == TB371FC_GCC_CBCR_W2_M_AHB || off == TB371FC_GCC_CBCR_W2_S_AHB ||
            off == TB371FC_GCC_CBCR_W2_S0 || off == TB371FC_GCC_CBCR_W2_CORE ||
            off == TB371FC_GCC_CBCR_W2_CORE_2X) {
            return ((g->vote2 & TB371FC_GCC_VOTE2_W2_SPI14_MASK) == TB371FC_GCC_VOTE2_W2_SPI14_MASK)
                       ? 0u : TB371FC_GCC_CBCR_CLK_OFF;
        }
        if (off == 0x1e014u) return 0u; /* XO 19.2 MHz */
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
        if (off == TB371FC_GCC_GPU_CFG_AHB_CBCR) g->gpu_cfg_ahb = val;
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
            const uint32_t tail = static_cast<uint32_t>(rem & 3u);
            return static_cast<uint32_t>((rem + 3u) / 4u) |
                   (rem ? (1u << 31) | (tail << 28) : 0u);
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
    assert(t.kbd_report_status == TB371FC_I2C_ERR_NACK && t.kbd_report_length == 0u);

    // Authored data exercises the length measured on the composite cover.
    auto &kbd = buses[TB371FC_BUS_IDX_SE13];
    std::vector<uint8_t> report(604u);
    for (size_t j = 0; j < report.size(); ++j) report[j] = static_cast<uint8_t>(j * 37u);
    hid_desc[4] = 0x5cu;
    hid_desc[5] = 0x02u;
    hid_desc[10] = 32u;
    kbd.add_resp(TB371FC_KBD_HID_I2C_ADDR, 0x0100u, hid_desc);
    kbd.add_resp(TB371FC_KBD_HID_I2C_ADDR, 0x0200u, report);
    tb371fc_board_hw_probe_all(&all, &t);
    assert(t.kbd_report_status == TB371FC_I2C_OK && t.kbd_report_length == report.size());
    assert(t.kbd_max_input_length == 32u);
    for (size_t j = 0; j < report.size(); ++j) assert(t.kbd_report_descriptor[j] == report[j]);

    hid_desc[6] = hid_desc[8];  // Report register aliases the input register.
    kbd.add_resp(TB371FC_KBD_HID_I2C_ADDR, 0x0100u, hid_desc);
    tb371fc_board_hw_probe_all(&all, &t);
    assert(t.kbd_report_status == TB371FC_I2C_ERR_PROTOCOL && t.kbd_report_length == 0u);
    assert(kbd.rx_len == TB371FC_KBD_HID_DESC_LEN);
    hid_desc[6] = 0x02u;
    kbd.add_resp(TB371FC_KBD_HID_I2C_ADDR, 0x0100u, hid_desc);

    for (size_t n = 600u; n < 604u; ++n) {
        report.resize(n);
        kbd.add_resp(TB371FC_KBD_HID_I2C_ADDR, 0x0200u, report);
        tb371fc_board_hw_probe_all(&all, &t);
        assert(t.kbd_hid_status == TB371FC_I2C_OK && t.kbd_report_status == TB371FC_I2C_ERR_PROTOCOL);
        assert(t.kbd_report_length == 0u);
        for (auto byte : t.kbd_report_descriptor) assert(byte == 0u);
    }

    hid_desc[5] = 4u;  // 1116 bytes exceeds the board buffer.
    kbd.add_resp(TB371FC_KBD_HID_I2C_ADDR, 0x0100u, hid_desc);
    tb371fc_board_hw_probe_all(&all, &t);
    assert(t.kbd_hid_status == TB371FC_I2C_OK && t.kbd_report_status == TB371FC_I2C_ERR_RANGE);
    assert(t.kbd_report_length == 0u && kbd.rx_len == TB371FC_KBD_HID_DESC_LEN);
}

struct FakeSpmi {
    std::map<unsigned, uint32_t> apid_ppid;
    std::map<unsigned, uint32_t> apid_owner;
    std::map<std::pair<unsigned, uint8_t>, uint8_t> regs;
    uint8_t last_wdata = 0u;
    uint8_t last_rdata = 0u;
    uint8_t adc5_selected_ch = 0u;

    static uint32_t core_rd(void *ctx, uint32_t off) {
        auto *s = static_cast<FakeSpmi *>(ctx);
        if (off == 0x00u) return 0x50000000u;
        if (off == 0x04u) return 32u;
        if (off >= 0x900u && off < 0x900u + 32u * 4u) {
            unsigned apid = (off - 0x900u) / 4u;
            auto it = s->apid_ppid.find(apid);
            return (it != s->apid_ppid.end()) ? (it->second << 8) : 0u;
        }
        return 0u;
    }
    static uint32_t cfg_rd(void *ctx, uint32_t off) {
        auto *s = static_cast<FakeSpmi *>(ctx);
        if (off >= 0x700u && off < 0x700u + 32u * 4u) {
            unsigned apid = (off - 0x700u) / 4u;
            auto it = s->apid_owner.find(apid);
            return (it != s->apid_owner.end()) ? it->second : 1u;
        }
        return 0u;
    }
    static uint32_t obs_rd(void *ctx, uint32_t off) {
        auto *s = static_cast<FakeSpmi *>(ctx);
        uint32_t reg = off & 0x7fu;
        if (reg == 0x08u) return 1u; /* DONE */
        if (reg == 0x18u) return s->last_rdata;
        return 0u;
    }
    static void obs_wr(void *ctx, uint32_t off, uint32_t val) {
        auto *s = static_cast<FakeSpmi *>(ctx);
        if ((off & 0x7fu) == 0x00u) {
            unsigned apid = off / 0x80u;
            uint8_t reg = static_cast<uint8_t>((val >> 4) & 0xffu);
            auto it = s->regs.find({apid, reg});
            s->last_rdata = (it != s->regs.end()) ? it->second : 0u;
        }
    }
    static uint32_t chnl_rd(void * /*ctx*/, uint32_t off) {
        if ((off & 0xffffu) == 0x08u) return 1u;
        return 0u;
    }
    static void chnl_wr(void *ctx, uint32_t off, uint32_t val) {
        auto *s = static_cast<FakeSpmi *>(ctx);
        uint32_t reg = off & 0xffffu;
        if (reg == 0x10u) {
            s->last_wdata = static_cast<uint8_t>(val & 0xffu);
        } else if (reg == 0x00u) {
            unsigned apid = off / TB371FC_SPMI_CHNLS_APID_STRIDE;
            uint8_t preg = static_cast<uint8_t>((val >> 4) & 0xffu);
            s->regs[{apid, preg}] = s->last_wdata;
            if (preg == 0x44u) s->adc5_selected_ch = s->last_wdata;
            if (preg == 0x47u && (s->last_wdata & 0x80u)) {
                s->regs[{apid, 0x08u}] = 0x01u; /* EOC */
                uint16_t code = (s->adc5_selected_ch == 0x06u) ? 0x24bfu : 0x4c44u;
                s->regs[{apid, 0x50u}] = static_cast<uint8_t>(code & 0xffu);
                s->regs[{apid, 0x51u}] = static_cast<uint8_t>(code >> 8);
            }
        }
    }
};

struct FakeGeniSpiTouch {
    uint32_t tx_len = 0u, rx_len = 0u, m_irq = 0u, cur_op = 0u;
    uint32_t nvt_page = 0u;
    std::vector<uint8_t> tx, rx;
    size_t rx_pos = 0u;

    void run_cmd() {
        if (cur_op == 0u) return;
        if (tx.size() < tx_len) return;
        rx.assign(rx_len, 0u);
        rx_pos = 0u;
        if (!tx.empty()) {
            uint8_t b0 = tx[0];
            if ((b0 & 0x80u) != 0u) {
                uint8_t off7 = static_cast<uint8_t>(b0 & 0x7fu);
                if (off7 == 0x7fu && tx.size() >= 3u) {
                    nvt_page = (static_cast<uint32_t>(tx[1]) << 15) | (static_cast<uint32_t>(tx[2]) << 7);
                }
            } else {
                uint32_t addr = nvt_page | static_cast<uint32_t>(b0 & 0x7fu);
                static const uint8_t trim[6] = {0xffu, 0xffu, 0xffu, 0x32u, 0x65u, 0x03u};
                if (addr == 0x1FB104u && rx.size() >= 8u) {
                    for (unsigned i = 0u; i < 6u; ++i) rx[2u + i] = trim[i];
                } else if (addr == 0x1FB12Cu && rx.size() >= 3u) {
                    rx[2u] = 0x01u; /* single chip */
                }
            }
        }
        m_irq = GENI_M_CMD_DONE | (rx.empty() ? 0u : GENI_M_RX_FIFO_LAST);
        cur_op = 0u;
        tx.clear();
    }

    static uint32_t se_rd(void *ctx, uint32_t off) {
        auto *s = static_cast<FakeGeniSpiTouch *>(ctx);
        if (off == GENI_FW_REVISION_RO) return (GENI_PROTO_SPI << GENI_FW_PROTO_SHIFT);
        if (off == SE_HW_PARAM_0) return (32u << 24) | (16u << 16);
        if (off == SE_GENI_M_IRQ_STATUS) return s->m_irq;
        if (off == SE_GENI_RX_FIFO_STATUS) {
            size_t rem = (s->rx_pos < s->rx.size()) ? (s->rx.size() - s->rx_pos) : 0u;
            return static_cast<uint32_t>((rem + 3u) / 4u);
        }
        if (off == SE_GENI_RX_FIFOn) {
            uint32_t w = 0u;
            for (unsigned i = 0u; i < 4u && s->rx_pos < s->rx.size(); ++i) {
                w |= static_cast<uint32_t>(s->rx[s->rx_pos++]) << (8u * i);
            }
            return w;
        }
        return 0u;
    }
    static void se_wr(void *ctx, uint32_t off, uint32_t val) {
        auto *s = static_cast<FakeGeniSpiTouch *>(ctx);
        if (off == SE_SPI_TX_TRANS_LEN) s->tx_len = val;
        else if (off == SE_SPI_RX_TRANS_LEN) s->rx_len = val;
        else if (off == SE_GENI_M_IRQ_CLEAR) s->m_irq &= ~val;
        else if (off == SE_GENI_M_CMD0) {
            s->cur_op = val >> 27;
            s->tx.clear();
            s->rx.clear();
            s->rx_pos = 0u;
            s->run_cmd();
        } else if (off == SE_GENI_TX_FIFOn) {
            for (unsigned i = 0u; i < 4u && s->tx.size() < s->tx_len; ++i) {
                s->tx.push_back(static_cast<uint8_t>((val >> (8u * i)) & 0xffu));
            }
            s->run_cmd();
        }
    }
    static uint32_t wrap_rd(void *, uint32_t off) {
        return (off == QUPV3_HW_VER_REG) ? 0x02040000u : 0u;
    }
    static void wrap_wr(void *, uint32_t, uint32_t) {}
};

struct FakeSimpleRegs {
    std::map<uint32_t, uint32_t> regs;
    bool cx_refuse_power = false;
    unsigned cx_level = 0u;
    unsigned read_count = 0u;

    static uint32_t rd(void *ctx, uint32_t off) {
        auto *r = static_cast<FakeSimpleRegs *>(ctx);
        ++r->read_count;
        auto it = r->regs.find(off);
        return (it != r->regs.end()) ? it->second : 0u;
    }
    static void wr(void *ctx, uint32_t off, uint32_t val) {
        auto *r = static_cast<FakeSimpleRegs *>(ctx);
        if (off == TB371FC_GPUCC_CX_GDSCR_OFF) {
            r->regs[off] = (!r->cx_refuse_power && r->cx_level != 0u && (val & 1u) == 0u) ? (1u << 31) : val;
        } else if (off == TB371FC_GPUCC_SMMU_VOTE_OFF) {
            r->regs[off] = (val & 1u) ? 1u : (1u << 31);
        } else {
            r->regs[off] = val;
        }
    }
};

struct FakeRscc {
    std::map<uint32_t, uint32_t> regs;
    unsigned cx_level = 0u;
    bool refuse_vote = false;
    FakeSimpleRegs *gpucc = nullptr;
    std::vector<uint32_t> votes;
    std::vector<uint32_t> msgids;

    static uint32_t rd(void *ctx, uint32_t off) {
        auto *r = static_cast<FakeRscc *>(ctx);
        if (off == TB371FC_RPMH_TCS0_STATUS) return 1u; /* IDLE */
        auto it = r->regs.find(off);
        return (it != r->regs.end()) ? it->second : 0u;
    }
    static void wr(void *ctx, uint32_t off, uint32_t val) {
        auto *r = static_cast<FakeRscc *>(ctx);
        if (off == TB371FC_RPMH_TCS0_CMD_DATA) r->cx_level = val;
        if (off == TB371FC_RPMH_TCS0_IRQ_CLEAR) {
            r->regs[TB371FC_RPMH_TCS0_IRQ_STATUS] = 0u;
            return;
        }
        if (off == TB371FC_RPMH_TCS0_CONTROL && (val & TB371FC_RPMH_AMC_TRIGGER) != 0u) {
            auto msgid = r->regs.find(TB371FC_RPMH_TCS0_CMD_MSGID);
            auto address = r->regs.find(TB371FC_RPMH_TCS0_CMD_ADDRESS);
            bool valid_command = msgid != r->regs.end() &&
                msgid->second == 0x00010008u &&
                address != r->regs.end() &&
                address->second == TB371FC_RPMH_CX_ARC_ADDRESS;
            if (!r->refuse_vote && valid_command) {
                r->votes.push_back(r->cx_level);
                r->msgids.push_back(msgid->second);
                r->regs[TB371FC_RPMH_TCS0_IRQ_STATUS] = 1u;
                if (r->gpucc != nullptr) r->gpucc->cx_level = r->cx_level;
            }
        }
        r->regs[off] = val;
    }
};

void test_stage6e_spmi_buttons_adc5_spi_touch_smmu_gpu() {
    FakeGcc gcc;
    FakeTlmm tlmm;
    FakeSpmi spmi;
    spmi.apid_ppid[2] = TB371FC_SPMI_PPID_PM8150_PON;   spmi.apid_owner[2] = 0u;
    spmi.apid_ppid[5] = TB371FC_SPMI_PPID_PM8150_GPIO6; spmi.apid_owner[5] = 0u;
    spmi.apid_ppid[16] = TB371FC_SPMI_PPID_PM8150B_ADC5; spmi.apid_owner[16] = 0u;
    spmi.apid_ppid[18] = TB371FC_SPMI_PPID_PM8150_ADC5;  spmi.apid_owner[18] = 0u;
    spmi.apid_ppid[19] = TB371FC_SPMI_PPID_PM8150L_ADC5; spmi.apid_owner[19] = 0u;
    spmi.regs[{5, 0x04u}] = 0x10u; /* GPIO type */
    spmi.regs[{5, 0x05u}] = 0x10u; /* LV subtype */
    spmi.regs[{5, 0x40u}] = 0x00u; /* input */
    spmi.regs[{5, 0x46u}] = 0x80u; /* enabled */
    spmi.regs[{2, 0x10u}] = 0x00u; /* PON released */
    spmi.regs[{5, 0x10u}] = 0x01u; /* GPIO6 high = released */
    for (unsigned apid : {16u, 18u, 19u}) {
        spmi.regs[{apid, 0x04u}] = 0x08u;
        spmi.regs[{apid, 0x05u}] = 0x09u;
    }

    FakeGeniSpiTouch spi14;
    FakeSimpleRegs apps_smmu, qfprom, gpucc, kgsl_smmu;
    FakeRscc rscc;
    rscc.gpucc = &gpucc;
    apps_smmu.regs[0x20u] = 0xf8780080u;
    apps_smmu.regs[0x3cu] = 0x00000021u;
    qfprom.regs[TB371FC_QFPROM_GPU_SPEED_WORD_OFF] = 0x00000020u;
    gpucc.regs[TB371FC_GPUCC_CX_GDSCR_OFF] = 0x00000001u;
    gpucc.regs[TB371FC_GPUCC_SMMU_VOTE_OFF] = (1u << 31);
    kgsl_smmu.regs[0x20u] = 0xf8780020u;
    kgsl_smmu.regs[0x3cu] = 0x00000021u;

    tb371fc_mmio_ops_t gcc_ops = { FakeGcc::read32, FakeGcc::write32, nullptr, &gcc };
    tb371fc_mmio_ops_t tlmm_ops = { FakeTlmm::read32, FakeTlmm::write32, nullptr, &tlmm };
    tb371fc_mmio_ops_t sc_ops = { FakeSpmi::core_rd, nullptr, nullptr, &spmi };
    tb371fc_mmio_ops_t sg_ops = { FakeSpmi::cfg_rd, nullptr, nullptr, &spmi };
    tb371fc_mmio_ops_t so_ops = { FakeSpmi::obs_rd, FakeSpmi::obs_wr, nullptr, &spmi };
    tb371fc_mmio_ops_t sw_ops = { FakeSpmi::chnl_rd, FakeSpmi::chnl_wr, nullptr, &spmi };
    tb371fc_mmio_ops_t se_ops = { FakeGeniSpiTouch::se_rd, FakeGeniSpiTouch::se_wr, nullptr, &spi14 };
    tb371fc_mmio_ops_t wr_ops = { FakeGeniSpiTouch::wrap_rd, FakeGeniSpiTouch::wrap_wr, nullptr, &spi14 };
    tb371fc_mmio_ops_t as_ops = { FakeSimpleRegs::rd, FakeSimpleRegs::wr, nullptr, &apps_smmu };
    tb371fc_mmio_ops_t qf_ops = { FakeSimpleRegs::rd, FakeSimpleRegs::wr, nullptr, &qfprom };
    tb371fc_mmio_ops_t gc_ops = { FakeSimpleRegs::rd, FakeSimpleRegs::wr, nullptr, &gpucc };
    tb371fc_mmio_ops_t ks_ops = { FakeSimpleRegs::rd, FakeSimpleRegs::wr, nullptr, &kgsl_smmu };
    tb371fc_mmio_ops_t rs_ops = { FakeRscc::rd, FakeRscc::wr, nullptr, &rscc };

    tb371fc_board_hw_bus_ops_t all = {};
    all.gcc = &gcc_ops;
    all.tlmm = &tlmm_ops;
    all.enable_board_power_gpios = 1;
    all.spmi_core = &sc_ops;
    all.spmi_config = &sg_ops;
    all.spmi_observer = &so_ops;
    all.spmi_chnls = &sw_ops;
    all.spi14_se = &se_ops;
    all.spi14_wrapper = &wr_ops;
    all.apps_smmu = &as_ops;
    all.qfprom = &qf_ops;
    all.gpucc = &gc_ops;
    all.kgsl_smmu = &ks_ops;
    all.gpu_rscc = &rs_ops;

    tb371fc_board_hw_telemetry_t t = {};
    tb371fc_board_hw_probe_all(&all, &t);

    assert(t.spmi_arb_version == 0x50000000u);
    assert(t.btn_status == 0 && t.btn_pon_apid == 2 && t.btn_gpio6_apid == 5 && t.btn_mask == 0u);
    assert(t.adc5_present_mask == 0x7u && t.adc5_pm8150_subtype == 0x09u);
    assert(t.adc5_die_temp_raw == 0x24bfu && t.adc5_vph_pwr_raw == 0x4c44u);
    assert(t.spi14_clk_ready == 1u && t.spi14_status == 0 && t.spi14_proto == 1u && t.spi14_fifo_depth == 16u);
    assert(t.touch_status == 0 && t.touch_trim_id == 0x036532u && t.touch_cascade == 0u);
    assert(t.apps_smmu_idr0 == 0xf8780080u && t.apps_smmu_idr7 == 0x21u);
    assert(t.qfprom_gpu_speed_bin == 0x20u);
    assert(t.kgsl_gpu_cx_on == 1u && t.kgsl_smmu_idr0 == 0xf8780020u && t.kgsl_smmu_idr7 == 0x21u);
    assert(t.rpmh_cx_vote_level == 1u && t.rpmh_cx_vote_ok == 1u);
    assert(t.gpu_cx_off_verified == 1u && t.gpu_cx_final_on == 1u);
    assert(t.gpu_cx_probe_status == RA_TB371FC_BOARD_HW_READY);
    assert(rscc.votes == std::vector<uint32_t>({1u, 0u, 1u}));
    assert(rscc.msgids == std::vector<uint32_t>({0x00010008u, 0x00010008u, 0x00010008u}));

    /* Safety check: if GPU CX GDSC refuses to power on, KGSL SMMU must NEVER be touched! */
    gpucc.cx_refuse_power = true;
    gpucc.regs[TB371FC_GPUCC_CX_GDSCR_OFF] = 0x00000001u;
    kgsl_smmu.read_count = 0u;
    tb371fc_board_hw_telemetry_t t2 = {};
    tb371fc_board_hw_probe_all(&all, &t2);
    assert(t2.kgsl_gpu_cx_on == 0u && t2.kgsl_smmu_idr0 == 0u && kgsl_smmu.read_count == 0u);
    assert(t2.gpu_cx_off_verified == 0u && t2.gpu_cx_probe_status != 0);

    /* A missing RPMh aperture must fail closed before touching GDSCR/SMMU. */
    gpucc.cx_refuse_power = false;
    kgsl_smmu.read_count = 0u;
    auto saved_rscc = all.gpu_rscc;
    all.gpu_rscc = nullptr;
    tb371fc_board_hw_telemetry_t t3 = {};
    tb371fc_board_hw_probe_all(&all, &t3);
    assert(t3.gpu_cx_probe_status == RA_TB371FC_BOARD_HW_NOT_ATTEMPTED);
    assert(kgsl_smmu.read_count == 0u);
    all.gpu_rscc = saved_rscc;

    /* A rejected RPMh transaction must never reach the KGSL SMMU. */
    rscc.refuse_vote = true;
    rscc.votes.clear();
    kgsl_smmu.read_count = 0u;
    tb371fc_board_hw_telemetry_t t4 = {};
    tb371fc_board_hw_probe_all(&all, &t4);
    assert(t4.kgsl_gpu_cx_on == 0u && t4.rpmh_cx_vote_ok == 0u);
    assert(kgsl_smmu.read_count == 0u);
}

void test_display_sample() {
    tb371fc_live_display_t live = {};
    live.fb_rowbytes = 11776;
    live.fb_height = 1840;
    constexpr uint64_t pa = TB371FC_MACOS_PE_VIDEO_FB_PA;
    assert(tb371fc_board_test_prefix(&live, pa, 0, 0) == 262144 && live.display_bridge_present);
    assert(tb371fc_board_test_prefix(&live, pa | 1, 0, 262144) == 262144);
    assert(tb371fc_board_test_prefix(&live, pa | 3, 0, 0) == 262144);
    assert(!tb371fc_board_test_prefix(&live, pa | 2, 0, 0));
    assert(!tb371fc_board_test_prefix(&live, pa, 4, 0));
    assert(!tb371fc_board_test_prefix(&live, pa, 0, 262143));
    assert(!tb371fc_board_test_prefix(&live, pa + 4097, 0, 0));
    assert(!tb371fc_board_test_prefix(&live, 0xfffffff000008000ULL, 0, 0));
    assert(!live.display_bridge_present);
    live.fb_rowbytes = 2048;
    live.fb_height = 3;
    assert(tb371fc_board_test_prefix(&live, pa, 0, 6144) == 4096);

    tb371fc_live_display_t sample = {};
    const auto related = [](const char *name) {
        if (!std::strcmp(name, "IODisplayWrangler") || !std::strcmp(name, "IOCoreSurfaceRoot")) return 1;
        return !std::strcmp(name, "IOGPU") ? 0 : -1;
    };
    constexpr unsigned int related_bits = TB371FC_APPLE_SUBSYS_WRANGLER | TB371FC_APPLE_SUBSYS_CORE_SURFACE;
    const uint32_t words[] = {0xff000000u, 0u, 0x00ffffffu, 1u, 0x00ffffffu, 0u};
    tb371fc_board_test_display(&sample, related, words, 16u, 2u, 2u, 12u);
    assert(sample.apple_subsystems_mask == (related_bits | TB371FC_APPLE_SUBSYS_IOGPU));
    assert(sample.apple_services_active_mask == related_bits);
    assert(sample.fb_sampled_pixels == 3u && sample.fb_nonzero_samples == 1u);

    const auto actual = [](const char *name) {
        if (!std::strcmp(name, "IOFramebuffer") || !std::strcmp(name, "IOSurfaceRoot")) return 1;
        return !std::strcmp(name, "IOMobileFramebuffer") ? 0 : -1;
    };
    tb371fc_board_test_display(&sample, actual, words, 12u, 2u, 2u, 12u);
    const unsigned int present = TB371FC_APPLE_SUBSYS_IOFRAMEBUFFER | TB371FC_APPLE_SUBSYS_IOSURFACE;
    assert(sample.apple_subsystems_mask == (present | TB371FC_APPLE_SUBSYS_IOMFB));
    assert(sample.apple_services_active_mask == present);
    assert(sample.fb_sampled_pixels == 2u && !sample.fb_nonzero_samples);
    tb371fc_board_test_display(&sample, actual, nullptr, 12u, 2u, 2u, 12u);
    assert(!sample.fb_sampled_pixels && !sample.fb_nonzero_samples);
    tb371fc_board_test_display(&sample, actual, words, sizeof(words), 2u, 2u, 4u);
    assert(!sample.fb_sampled_pixels && !sample.fb_nonzero_samples);

    std::vector<uint32_t> full(65536u, 0xff000000u);
    full.back() = 0xff000001u;
    tb371fc_board_test_display(&sample, actual, full.data(), 262144u, 2944u, 1840u, 11776u);
    assert(sample.fb_sampled_pixels == 65536u && sample.fb_nonzero_samples == 1u);
    // Portrait scanout, padded to 1856 pixels. Word 1840 belongs to padding.
    full[1840] = 1u;
    tb371fc_board_test_display(&sample, actual, full.data(), 262144u, 1840u, 2944u, 7424u);
    assert(sample.fb_sampled_pixels == 65536u - 35u * 16u && sample.fb_nonzero_samples == 1u);
}

}  // namespace

int main() {
    test_display_sample();
    test_partial_mm8013_only_honest_nack();
    test_full_9bus_13slave_population();
    test_stage6e_spmi_buttons_adc5_spi_touch_smmu_gpu();
    std::puts("PASS: TB" "371FC BoardHW GCC + TLMM + 9-bus GENI I2C + Stage 6F suite");
    return 0;
}
