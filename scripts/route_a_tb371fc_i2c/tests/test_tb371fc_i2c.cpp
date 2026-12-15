/* SPDX-License-Identifier: MIT */
/*
 * Host unit test suite for Route A TB371FC SM8250 GENI I2C master and
 * MM8013 fuel gauge, dual KTZ8866 backlight, and Lenovo Keyboard Cover
 * HID-over-I2C v1.0 backends.
 *
 * Exercises an exact 16-word (64-byte) SM8250 GENI I2C FIFO hardware double
 * including multi-word FIFO backpressure (65-byte report descriptor read),
 * RX_FIFO_STATUS upper status bits (bit 31 RX_LAST + bits 30:28 LAST_BYTE_VALID),
 * NACK / illegal / busy / timeout abort handling, and peripheral protocol checks.
 */
#include "../source/route_a_tb371fc_i2c.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__,   \
                         msg);                                               \
            ++g_failures;                                                    \
            return;                                                          \
        }                                                                    \
    } while (0)

struct FakeSlave {
    virtual ~FakeSlave() = default;
    virtual bool on_transfer(
        uint32_t opcode,
        const std::vector<uint8_t> &tx,
        size_t rx_len,
        std::vector<uint8_t> &rx) = 0;
};

struct FakeGeniI2cController {
    uint32_t dma_mode = 1u;
    uint32_t tx_pack0 = 0u, tx_pack1 = 0u;
    uint32_t rx_pack0 = 0u, rx_pack1 = 0u;
    uint32_t clk_cfg = 0u, scl_counters = 0u;
    uint32_t tx_len = 0u, rx_len = 0u;
    uint32_t irq_status = 0u;
    uint32_t se_status = 0u;
    uint32_t tx_wm = 0u, rx_wm = 0u;
    uint32_t abort_count = 0u;
    bool force_timeout = false;

    uint8_t slave_addr = 0u;
    FakeSlave *slave = nullptr;

    /* Active transaction state (simulates 16-word = 64-byte RX FIFO backpressure). */
    bool active = false;
    uint32_t cur_op = 0u;
    uint8_t cur_addr = 0u;
    std::vector<uint8_t> tx_collected;
    std::vector<uint8_t> rx_pending;
    size_t rx_delivered_to_fifo = 0u;
    std::vector<uint32_t> rx_fifo;

    void refill_rx_fifo() {
        while (rx_fifo.size() < GENI_I2C_FIFO_DEPTH_WORDS &&
               rx_delivered_to_fifo < rx_pending.size()) {
            uint32_t word = 0u;
            for (uint32_t b = 0u; b < 4u && rx_delivered_to_fifo < rx_pending.size(); ++b) {
                word |= static_cast<uint32_t>(rx_pending[rx_delivered_to_fifo++]) << (b * 8u);
            }
            rx_fifo.push_back(word);
        }
        if (rx_delivered_to_fifo >= rx_pending.size() && !force_timeout) {
            irq_status |= GENI_M_IRQ_CMD_DONE | GENI_M_IRQ_RX_FIFO_LAST;
            active = false;
            se_status &= ~1u;
        } else if (!rx_fifo.empty()) {
            irq_status |= GENI_M_IRQ_RX_FIFO_WM;
        }
    }

    void start_transfer() {
        if (force_timeout) {
            return;
        }
        if (cur_addr != slave_addr || slave == nullptr) {
            irq_status |= GENI_M_IRQ_CMD_FAILURE | GENI_M_IRQ_NACK;
            active = false;
            se_status &= ~1u;
            return;
        }
        rx_pending.clear();
        rx_delivered_to_fifo = 0u;
        rx_fifo.clear();
        size_t want_rx = (cur_op == GENI_I2C_OP_READ || cur_op == GENI_I2C_OP_WRITE_READ) ? rx_len : 0u;
        if (!slave->on_transfer(cur_op, tx_collected, want_rx, rx_pending) ||
            rx_pending.size() != want_rx) {
            irq_status |= GENI_M_IRQ_CMD_FAILURE | GENI_M_IRQ_NACK;
            active = false;
            se_status &= ~1u;
            return;
        }
        if (want_rx == 0u) {
            irq_status |= GENI_M_IRQ_CMD_DONE;
            active = false;
            se_status &= ~1u;
        } else {
            refill_rx_fifo();
        }
    }

    uint32_t read32(uint32_t off) {
        switch (off) {
            case GENI_SE_STATUS_OFF: return se_status;
            case GENI_SE_M_IRQ_STATUS_OFF: return irq_status;
            case GENI_SE_TX_FIFO_STATUS_OFF: return 0u;
            case GENI_SE_RX_FIFO_STATUS_OFF: {
                uint32_t wc = static_cast<uint32_t>(rx_fifo.size());
                /* Set realistic SM8250 RX_LAST (bit 31) + RX_LAST_BYTE_VALID (bits 30:28)
                 * when final bytes are in FIFO, verifying driver masks with 0x0fffffff. */
                uint32_t top = 0u;
                if (wc > 0u && rx_delivered_to_fifo >= rx_pending.size()) {
                    uint32_t rem = static_cast<uint32_t>(rx_pending.size() % 4u);
                    top = (1u << 31) | ((rem & 0x7u) << 28);
                }
                return top | (wc & GENI_I2C_RX_FIFO_WC_MASK);
            }
            case GENI_SE_RX_FIFOn_OFF: {
                if (rx_fifo.empty()) return 0u;
                uint32_t w = rx_fifo.front();
                rx_fifo.erase(rx_fifo.begin());
                if (active && rx_delivered_to_fifo < rx_pending.size()) {
                    refill_rx_fifo();
                }
                return w;
            }
            default: return 0u;
        }
    }

    void write32(uint32_t off, uint32_t val) {
        switch (off) {
            case GENI_SE_DMA_MODE_EN_OFF: dma_mode = val; break;
            case GENI_SE_TX_PACKING_CFG0_OFF: tx_pack0 = val; break;
            case GENI_SE_TX_PACKING_CFG1_OFF: tx_pack1 = val; break;
            case GENI_SE_RX_PACKING_CFG0_OFF: rx_pack0 = val; break;
            case GENI_SE_RX_PACKING_CFG1_OFF: rx_pack1 = val; break;
            case GENI_SER_M_CLK_CFG_OFF: clk_cfg = val; break;
            case GENI_I2C_SCL_COUNTERS_OFF: scl_counters = val; break;
            case GENI_I2C_TX_TRANS_LEN_OFF: tx_len = val; break;
            case GENI_I2C_RX_TRANS_LEN_OFF: rx_len = val; break;
            case GENI_SE_TX_WATERMARK_OFF: tx_wm = val; break;
            case GENI_SE_RX_WATERMARK_OFF: rx_wm = val; break;
            case GENI_SE_M_IRQ_CLEAR_OFF: irq_status &= ~val; break;
            case GENI_SE_M_CMD_CTRL_REG_OFF:
                if ((val & GENI_I2C_CMD_ABORT) != 0u) {
                    ++abort_count;
                    active = false;
                    se_status &= ~1u;
                    irq_status |= GENI_M_IRQ_CMD_ABORT;
                }
                break;
            case GENI_SE_M_CMD0_OFF: {
                if (active) {
                    irq_status |= GENI_M_IRQ_CMD_OVERRUN;
                    return;
                }
                uint32_t op = val >> 27;
                uint8_t addr = static_cast<uint8_t>((val >> 9) & 0x7fu);
                if (op < 1u || op > 4u || (val & 0x07ff01fbu) != 0u || addr == 0u ||
                    dma_mode != 0u ||
                    tx_pack0 != GENI_I2C_PACK_CFG0 || tx_pack1 != GENI_I2C_PACK_CFG1 ||
                    rx_pack0 != GENI_I2C_PACK_CFG0 || rx_pack1 != GENI_I2C_PACK_CFG1 ||
                    (clk_cfg & 1u) == 0u || ((clk_cfg >> 4) & 0xfffu) == 0u ||
                    (scl_counters & 0x3ffu) == 0u) {
                    irq_status |= GENI_M_IRQ_CMD_FAILURE | GENI_M_IRQ_ILLEGAL_CMD;
                    return;
                }
                active = true;
                se_status |= 1u;
                cur_op = op;
                cur_addr = addr;
                tx_collected.clear();
                if (op == GENI_I2C_OP_READ || op == GENI_I2C_OP_STOP_ONLY) {
                    start_transfer();
                }
                break;
            }
            case GENI_SE_TX_FIFOn_OFF: {
                if (!active) break;
                for (uint32_t b = 0u; b < 4u && tx_collected.size() < tx_len; ++b) {
                    tx_collected.push_back(static_cast<uint8_t>((val >> (b * 8u)) & 0xffu));
                }
                if (tx_collected.size() == tx_len) {
                    start_transfer();
                }
                break;
            }
            default: break;
        }
    }

    tb371fc_mmio_ops_t ops() {
        tb371fc_mmio_ops_t o = {};
        o.ctx = this;
        o.read32 = [](void *c, uint32_t off) -> uint32_t {
            return static_cast<FakeGeniI2cController *>(c)->read32(off);
        };
        o.write32 = [](void *c, uint32_t off, uint32_t val) {
            static_cast<FakeGeniI2cController *>(c)->write32(off, val);
        };
        o.delay_us = [](void *, uint32_t) {};
        return o;
    }
};

struct FakeMm8013 : FakeSlave {
    uint16_t regs[256] = {};
    bool present[256] = {};

    FakeMm8013() {
        auto set = [&](uint8_t r, uint16_t v) { regs[r] = v; present[r] = true; };
        set(0x06, 3015u);   /* 28.35 C -> 28350 mC */
        set(0x08, 4215u);   /* 4215 mV */
        set(0x0a, 0x0001u); /* DSG */
        set(0x0c, 10050u);  /* FullChargeCapacity mAh */
        set(0x0e, 8241u);   /* RemainingCapacity mAh */
        set(0x14, static_cast<uint16_t>(static_cast<int16_t>(-420)));
        set(0x2a, 47u);     /* Cycles */
        set(0x2c, 82u);     /* SOC 82% */
        set(0x30, 4400u);   /* ChargeVoltage 4400 mV */
        set(0x3c, 98u);     /* SOH 98% */
        set(0x72, static_cast<uint16_t>(static_cast<int16_t>(-395)));
    }

    bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                     size_t rx_len, std::vector<uint8_t> &rx) override {
        if (op == GENI_I2C_OP_WRITE_READ && tx.size() == 1u && rx_len == 2u) {
            uint8_t reg = tx[0];
            if (!present[reg]) return false;
            rx.push_back(static_cast<uint8_t>(regs[reg] & 0xffu));
            rx.push_back(static_cast<uint8_t>((regs[reg] >> 8) & 0xffu));
            return true;
        }
        if (op == GENI_I2C_OP_WRITE && tx.size() == 3u && tx[0] == 0x30u) {
            regs[0x30] = static_cast<uint16_t>(tx[1]) | (static_cast<uint16_t>(tx[2]) << 8);
            present[0x30] = true;
            return true;
        }
        return false;
    }
};

struct FakeKtz8866 : FakeSlave {
    uint8_t lsb = 0x07u, msb = 0xffu, en = 0x3fu;
    bool corrupt_readback = false;

    bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                     size_t rx_len, std::vector<uint8_t> &rx) override {
        if (op == GENI_I2C_OP_WRITE && tx.size() == 2u) {
            if (tx[0] == 0x04u) { lsb = tx[1] & 0x07u; return true; }
            if (tx[0] == 0x05u) { msb = tx[1]; return true; }
            if (tx[0] == 0x08u) { en = tx[1]; return true; }
            return false;
        }
        if (op == GENI_I2C_OP_WRITE_READ && tx.size() == 1u && rx_len == 1u) {
            if (tx[0] == 0x04u) { rx.push_back(corrupt_readback ? (lsb ^ 1u) : lsb); return true; }
            if (tx[0] == 0x05u) { rx.push_back(msb); return true; }
            if (tx[0] == 0x08u) { rx.push_back(en); return true; }
            return false;
        }
        return false;
    }
};

struct FakeKbdHid : FakeSlave {
    uint8_t hid_desc[30] = {};
    uint8_t report_desc[65] = {};
    uint8_t power_state = 1u;
    bool reset_pending = false;
    uint8_t last_led_mask = 0u;
    uint8_t queued_report[10] = {10u, 0u, 0x02u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u};

    std::vector<uint8_t> composite_frame;
    unsigned int composite_reads = 0u;

    FakeKbdHid() {
        auto wr16 = [&](size_t off, uint16_t v) {
            hid_desc[off] = static_cast<uint8_t>(v & 0xffu);
            hid_desc[off + 1u] = static_cast<uint8_t>((v >> 8) & 0xffu);
        };
        wr16(0, 30u);
        wr16(2, 0x0100u);
        wr16(4, 65u);
        wr16(6, 0x0002u);
        wr16(8, 0x0003u);
        wr16(10, 10u);
        wr16(12, 0x0004u);
        wr16(14, 3u);
        wr16(16, 0x0005u);
        wr16(18, 0x0006u);
        wr16(20, TB371FC_KBD_HID_VENDOR_ID);
        wr16(22, TB371FC_KBD_HID_PRODUCT_ID);
        wr16(24, 0x0100u);
        for (size_t i = 0; i < sizeof(report_desc); ++i) {
            report_desc[i] = static_cast<uint8_t>(0xa0u + (i & 0x3fu));
        }
        report_desc[0] = 0x05u;  /* Usage Page (Generic Desktop) */
        report_desc[1] = 0x01u;
        report_desc[64] = 0xc0u; /* End Collection */
    }

    bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                     size_t rx_len, std::vector<uint8_t> &rx) override {
        if (op == GENI_I2C_OP_WRITE_READ && tx.size() == 2u) {
            uint16_t reg = static_cast<uint16_t>(tx[0]) | (static_cast<uint16_t>(tx[1]) << 8);
            if (reg == 0x0001u && rx_len == 30u) {
                rx.assign(hid_desc, hid_desc + 30u);
                return true;
            }
            if (reg == 0x0002u && rx_len == 604u) {
                rx.resize(rx_len);
                for (size_t j = 0; j < rx_len; ++j) rx[j] = static_cast<uint8_t>(j * 13u);
                return true;
            }
            if (reg == 0x0002u && rx_len == 65u) {
                rx.assign(report_desc, report_desc + 65u);
                return true;
            }
            return false;
        }
        if (op == GENI_I2C_OP_WRITE && tx.size() == 4u) {
            uint16_t reg = static_cast<uint16_t>(tx[0]) | (static_cast<uint16_t>(tx[1]) << 8);
            uint16_t cmd = static_cast<uint16_t>(tx[2]) | (static_cast<uint16_t>(tx[3]) << 8);
            if (reg == 0x0005u && (cmd & 0x0f00u) == 0x0800u) {
                power_state = static_cast<uint8_t>(cmd & 0x03u);
                return true;
            }
            if (reg == 0x0005u && cmd == 0x0100u) {
                reset_pending = true;
                return true;
            }
            return false;
        }
        if (op == GENI_I2C_OP_WRITE && tx.size() == 5u) {
            uint16_t reg = static_cast<uint16_t>(tx[0]) | (static_cast<uint16_t>(tx[1]) << 8);
            uint16_t len = static_cast<uint16_t>(tx[2]) | (static_cast<uint16_t>(tx[3]) << 8);
            if (reg == 0x0004u && len == 3u) {
                last_led_mask = tx[4];
                return true;
            }
            return false;
        }
        if (op == GENI_I2C_OP_READ) {
            if (reset_pending && rx_len == 2u) {
                reset_pending = false;
                rx.push_back(0x00u);
                rx.push_back(0x00u);
                return true;
            }
            if (rx_len == 32u && !composite_frame.empty()) {
                ++composite_reads;
                rx = composite_frame;
                rx.resize(rx_len, 0xa5u);  // Padding belongs to the transport only.
                return true;
            }
            if (rx_len == 10u) {
                if (reset_pending) {
                    reset_pending = false;
                    rx.assign(10u, 0x00u);
                } else {
                    rx.assign(queued_report, queued_report + 10u);
                }
                return true;
            }
        }
        return false;
    }
};

constexpr uint32_t kClkCfg400k = (10u << 4) | 1u;
constexpr uint32_t kScl400k = 0x00000018u;

void test_init_guards_and_nack_timeout() {
    FakeGeniI2cController hw;
    tb371fc_mmio_ops_t ops = hw.ops();
    tb371fc_geni_i2c_t bus = {};

    CHECK(tb371fc_geni_i2c_init(&bus, &ops, 0u, kScl400k, 64u) == TB371FC_I2C_ERR_INVALID,
          "disabled clk_cfg rejected");
    CHECK(tb371fc_geni_i2c_init(&bus, &ops, kClkCfg400k, 0u, 64u) == TB371FC_I2C_ERR_INVALID,
          "zero scl_counters rejected");
    CHECK(tb371fc_geni_i2c_init(&bus, &ops, kClkCfg400k, kScl400k, 64u) == TB371FC_I2C_OK,
          "valid init succeeds");

    /* Missing slave triggers NACK. */
    uint8_t b = 0x08u, out[2] = {};
    CHECK(tb371fc_geni_i2c_write_read(&bus, 0x55u, &b, 1u, out, 2u) == TB371FC_I2C_ERR_NACK,
          "empty bus returns NACK");

    /* Busy SE_STATUS fails closed. */
    hw.se_status = 1u;
    CHECK(tb371fc_geni_i2c_write(&bus, 0x55u, &b, 1u, 0) == TB371FC_I2C_ERR_BUSY,
          "busy status returns ERR_BUSY");
    hw.se_status = 0u;

    /* Timeout triggers M_CMD_CTRL abort. */
    hw.force_timeout = true;
    CHECK(tb371fc_geni_i2c_write(&bus, 0x55u, &b, 1u, 0) == TB371FC_I2C_ERR_TIMEOUT,
          "stuck controller times out");
    CHECK(hw.abort_count == 1u, "timeout issued M_CMD_CTRL abort");
}

void test_mm8013_fuel_gauge() {
    FakeGeniI2cController hw;
    FakeMm8013 gauge;
    hw.slave_addr = TB371FC_MM8013_I2C_ADDR;
    hw.slave = &gauge;
    tb371fc_mmio_ops_t ops = hw.ops();
    tb371fc_geni_i2c_t bus = {};
    CHECK(tb371fc_geni_i2c_init(&bus, &ops, kClkCfg400k, kScl400k, 256u) == TB371FC_I2C_OK,
          "se3 init");

    tb371fc_mm8013_snapshot_t snap = {};
    CHECK(tb371fc_mm8013_read_snapshot(&bus, &snap) == TB371FC_I2C_OK, "mm8013 snapshot ok");
    CHECK(snap.temp_milli_c == 28350, "temp conversion exact (301.5K = 28.35C)");
    CHECK(snap.voltage_mv == 4215u, "voltage 4215 mV");
    CHECK(snap.soc_percent == 82u && snap.soh_percent == 98u, "SOC/SOH match");
    CHECK(snap.avg_current_ma == -420 && snap.inst_current_ma == -395, "signed discharge currents");
    CHECK(snap.design_capacity_mah == 10200u, "TB371FC 10200 mAh design capacity");

    /* Charge voltage write range guard + roundtrip. */
    CHECK(tb371fc_mm8013_write_charge_voltage(&bus, 3000u) == TB371FC_I2C_ERR_RANGE,
          "low charge voltage rejected");
    CHECK(tb371fc_mm8013_write_charge_voltage(&bus, 4600u) == TB371FC_I2C_ERR_RANGE,
          "high charge voltage rejected");
    CHECK(tb371fc_mm8013_write_charge_voltage(&bus, 4350u) == TB371FC_I2C_OK,
          "valid charge voltage written");
    uint16_t cv = 0u;
    CHECK(tb371fc_mm8013_read_word(&bus, 0x30u, &cv) == TB371FC_I2C_OK && cv == 4350u,
          "charge voltage readback matches");

    /* Out-of-range SOC (>100%) fails closed. */
    gauge.regs[0x2c] = 105u;
    CHECK(tb371fc_mm8013_read_snapshot(&bus, &snap) == TB371FC_I2C_ERR_RANGE,
          "SOC > 100 rejected");
}

void test_dual_ktz8866_backlight() {
    FakeGeniI2cController hw_a, hw_b;
    FakeKtz8866 ktz_a, ktz_b;
    hw_a.slave_addr = TB371FC_KTZ8866_I2C_ADDR; hw_a.slave = &ktz_a;
    hw_b.slave_addr = TB371FC_KTZ8866_I2C_ADDR; hw_b.slave = &ktz_b;
    tb371fc_mmio_ops_t ops_a = hw_a.ops(), ops_b = hw_b.ops();
    tb371fc_geni_i2c_t bus_a = {}, bus_b = {};
    CHECK(tb371fc_geni_i2c_init(&bus_a, &ops_a, kClkCfg400k, kScl400k, 256u) == TB371FC_I2C_OK, "se5 init");
    CHECK(tb371fc_geni_i2c_init(&bus_b, &ops_b, kClkCfg400k, kScl400k, 256u) == TB371FC_I2C_OK, "se11 init");

    CHECK(tb371fc_ktz8866_set_brightness_dual(&bus_a, &bus_b, 2048u, 1) == TB371FC_I2C_ERR_RANGE,
          "brightness > 2047 rejected");
    CHECK(tb371fc_ktz8866_set_brightness_dual(&bus_a, &bus_b, 1365u, 1) == TB371FC_I2C_OK,
          "dual brightness 1365 set + verified");
    uint16_t ba = 0u, bb = 0u;
    uint8_t ea = 0u, eb = 0u;
    CHECK(tb371fc_ktz8866_read_brightness_single(&bus_a, &ba, &ea) == TB371FC_I2C_OK && ba == 1365u && ea == 0x3fu,
          "KTZ A readback exact");
    CHECK(tb371fc_ktz8866_read_brightness_single(&bus_b, &bb, &eb) == TB371FC_I2C_OK && bb == 1365u && eb == 0x3fu,
          "KTZ B readback exact");

    /* Readback mismatch fails closed. */
    ktz_b.corrupt_readback = true;
    CHECK(tb371fc_ktz8866_set_brightness_dual(&bus_a, &bus_b, 512u, 1) == TB371FC_I2C_ERR_PROTOCOL,
          "corrupt KTZ readback detected");
}

void test_lenovo_keyboard_cover_hid_over_i2c() {
    FakeGeniI2cController hw;
    FakeKbdHid kbd;
    hw.slave_addr = TB371FC_KBD_HID_I2C_ADDR;
    hw.slave = &kbd;
    tb371fc_mmio_ops_t ops = hw.ops();
    tb371fc_geni_i2c_t bus = {};
    CHECK(tb371fc_geni_i2c_init(&bus, &ops, kClkCfg400k, kScl400k, 512u) == TB371FC_I2C_OK, "se13 init");

    tb371fc_kbd_hid_desc_t desc = {};
    CHECK(tb371fc_kbd_hid_read_descriptor(&bus, &desc) == TB371FC_I2C_OK, "30B HID descriptor read");
    CHECK(desc.vendor_id == 0x17efu && desc.product_id == 0x6175u && desc.report_desc_length == 65u,
          "Lenovo VID:PID 17ef:6175 & 65B report descriptor length verified");

    CHECK(tb371fc_kbd_hid_set_power(&bus, &desc, 0u) == TB371FC_I2C_OK && kbd.power_state == 0u,
          "SET_POWER(ON) applied");
    CHECK(tb371fc_kbd_hid_reset(&bus, &desc) == TB371FC_I2C_OK && !kbd.reset_pending,
          "RESET + 0x0000 sentinel verified");

    /* 65-byte report descriptor crosses 64-byte (16-word) GENI RX FIFO boundary! */
    uint8_t rdesc[65] = {};
    size_t rlen = 0u;
    CHECK(tb371fc_kbd_hid_read_report_descriptor(&bus, &desc, rdesc, sizeof(rdesc), &rlen) == TB371FC_I2C_OK,
          "65B multi-FIFO report descriptor read succeeded");
    CHECK(rlen == 65u && rdesc[0] == 0x05u && rdesc[1] == 0x01u && rdesc[64] == 0xc0u,
          "65B report descriptor first & 65th byte exact across FIFO backpressure");

    /* Boot keyboard input report + LED output report. */
    tb371fc_kbd_boot_report_t rep = {};
    int is_sentinel = 1;
    CHECK(tb371fc_kbd_hid_read_boot_input(&bus, &desc, &rep, &is_sentinel) == TB371FC_I2C_OK,
          "boot input report read");
    CHECK(is_sentinel == 0 && rep.modifiers == 0x02u && rep.keys[0] == 0x04u,
          "Shift+A HID boot report exact");

    CHECK(tb371fc_kbd_hid_write_led_output(&bus, &desc, 0x02u) == TB371FC_I2C_OK &&
              kbd.last_led_mask == 0x02u,
          "CapsLock LED output written");
    CHECK(tb371fc_kbd_hid_write_led_output(&bus, &desc, 0x40u) == TB371FC_I2C_ERR_RANGE,
          "invalid LED bits rejected");

    /* Larger descriptor, then a composite frame shorter than the read. */
    desc.report_desc_length = 604u;
    uint8_t composite_desc[604] = {};
    CHECK(tb371fc_kbd_hid_read_report_descriptor(&bus, &desc, composite_desc, 603u, &rlen)
              == TB371FC_I2C_ERR_RANGE && rlen == 0u, "clear length on report map overflow");
    CHECK(tb371fc_kbd_hid_read_report_descriptor(&bus, &desc, composite_desc, sizeof(composite_desc), &rlen)
              == TB371FC_I2C_OK && rlen == sizeof(composite_desc), "604-byte multi-FIFO map");
    for (size_t j = 0; j < rlen; ++j) {
        CHECK(composite_desc[j] == static_cast<uint8_t>(j * 13u), "map across FIFO boundaries");
    }

    desc.max_input_len = 32u;  // Authored capacity, distinct from the logical frame sizes.
    uint8_t frame[32] = {};
    size_t n = 99u;
    kbd.composite_frame = {11u, 0u, 4u, 2u, 0u, 4u, 0u, 0u, 0u, 0u, 0u};
    CHECK(tb371fc_kbd_hid_read_input(&bus, &desc, frame, 31u, &n) == TB371FC_I2C_ERR_RANGE
              && n == 0u, "undersized input buffer");
    CHECK(tb371fc_kbd_hid_read_boot_input(&bus, &desc, &rep, &is_sentinel)
              == TB371FC_I2C_ERR_PROTOCOL && kbd.composite_reads == 0u, "do not consume composite input");
    CHECK(tb371fc_kbd_hid_read_input(&bus, &desc, frame, sizeof(frame), &n) == TB371FC_I2C_OK
              && n == 11u && frame[2] == 4u && frame[5] == 4u, "keep keyboard report ID");
    kbd.composite_frame.assign(31u, 0u);
    kbd.composite_frame[0] = 31u;
    kbd.composite_frame[2] = 3u;
    kbd.composite_frame[30] = 0x71u;
    CHECK(tb371fc_kbd_hid_read_input(&bus, &desc, frame, sizeof(frame), &n) == TB371FC_I2C_OK
              && n == 31u && frame[2] == 3u && frame[30] == 0x71u, "preserve touchpad tail");
    kbd.composite_frame = {6u, 0u, 5u, 0u, 0u, 0u};
    CHECK(tb371fc_kbd_hid_read_input(&bus, &desc, frame, sizeof(frame), &n) == TB371FC_I2C_OK
              && n == 6u && frame[2] == 5u, "consumer frame excludes padding");
    for (uint8_t invalid : {1u, 2u, 33u}) {
        kbd.composite_frame = {invalid, 0u};
        n = 99u;
        CHECK(tb371fc_kbd_hid_read_input(&bus, &desc, frame, sizeof(frame), &n)
                  == TB371FC_I2C_ERR_PROTOCOL && n == 0u, "invalid frame length");
    }
    kbd.composite_frame = {0u, 0u};
    CHECK(tb371fc_kbd_hid_read_input(&bus, &desc, frame, sizeof(frame), &n) == TB371FC_I2C_OK
              && n == 0u, "reset sentinel returns no report");

    /* Wrong VID fails closed. */
    kbd.hid_desc[20] = 0xffu;
    CHECK(tb371fc_kbd_hid_read_descriptor(&bus, &desc) == TB371FC_I2C_ERR_PROTOCOL,
          "foreign HID vendor ID rejected");
}

}  // namespace

int main() {
    test_init_guards_and_nack_timeout();
    test_mm8013_fuel_gauge();
    test_dual_ktz8866_backlight();
    test_lenovo_keyboard_cover_hid_over_i2c();
    if (g_failures != 0) {
        std::fprintf(stderr, "TB371FC GENI I2C host suite FAILED (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("PASS: TB371FC GENI I2C + MM8013 + Dual KTZ8866 + Lenovo KBD HID host suite (4/4 groups)\n");
    return 0;
}
