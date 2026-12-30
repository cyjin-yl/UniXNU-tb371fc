/* SPDX-License-Identifier: MIT */
/*
 * Route A TB371FC Qualcomm SM8250 QUPv3 GENI I2C FIFO master and board
 * peripheral backends:
 *   - Mitsumi MM8013C06 fuel gauge (SE3 0x0098c000, 0x55)
 *   - Dual Kinetic KTZ8866 LCD backlight (SE5 0x00994000 / SE11 0x00a8c000, 0x11)
 *   - Lenovo Keyboard Cover HID-over-I2C v1.0 (SE13 0x00a94000, 0x60)
 */
#include "route_a_tb371fc_i2c.h"

#if defined(XNU_ROUTE_A_TB371FC_I2C) && XNU_ROUTE_A_TB371FC_I2C

namespace {

constexpr uint32_t kDefaultPollBudget = 4096u;
constexpr uint32_t kMm8013RegTemp = 0x06u;
constexpr uint32_t kMm8013RegVoltage = 0x08u;
constexpr uint32_t kMm8013RegFlags = 0x0au;
constexpr uint32_t kMm8013RegFullChargeCap = 0x0cu;
constexpr uint32_t kMm8013RegRemainingCap = 0x0eu;
constexpr uint32_t kMm8013RegAvgCurrent = 0x14u;
constexpr uint32_t kMm8013RegCycleCount = 0x2au;
constexpr uint32_t kMm8013RegSoc = 0x2cu;
constexpr uint32_t kMm8013RegChargeVoltage = 0x30u;
constexpr uint32_t kMm8013RegSoh = 0x3cu;
constexpr uint32_t kMm8013RegCurrent = 0x72u;

constexpr uint8_t kKtzRegBrtLsb = 0x04u;
constexpr uint8_t kKtzRegBrtMsb = 0x05u;
constexpr uint8_t kKtzRegBlEn = 0x08u;
constexpr uint8_t kKtzBlEnOn = 0x7fu;   // six sinks and BL_EN, bit 6: without it the panel is dark (Linux ktz8866.c)
constexpr uint8_t kKtzBlEnOff = 0x00u;

constexpr uint16_t kHidOpReset = 0x0100u;
constexpr uint16_t kHidOpSetPower = 0x0800u;

inline uint32_t mmio_read(const tb371fc_geni_i2c_t *bus, uint32_t off) {
    return bus->ops.read32(bus->ops.ctx, off);
}

inline void mmio_write(const tb371fc_geni_i2c_t *bus, uint32_t off, uint32_t val) {
    bus->ops.write32(bus->ops.ctx, off, val);
}

inline void mmio_delay(const tb371fc_geni_i2c_t *bus, uint32_t us) {
    if (bus->ops.delay_us != nullptr) {
        bus->ops.delay_us(bus->ops.ctx, us);
    }
}

inline uint16_t rd_le16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

void geni_abort_command(const tb371fc_geni_i2c_t *bus) {
    mmio_write(bus, GENI_SE_M_CMD_CTRL_REG_OFF, GENI_I2C_CMD_ABORT);
    for (uint32_t i = 0; i < 64u; ++i) {
        uint32_t irq = mmio_read(bus, GENI_SE_M_IRQ_STATUS_OFF);
        if ((irq & (GENI_M_IRQ_CMD_ABORT | GENI_M_IRQ_CMD_DONE)) != 0u) {
            mmio_write(bus, GENI_SE_M_IRQ_CLEAR_OFF, irq);
            break;
        }
        mmio_delay(bus, 1u);
    }
}

tb371fc_i2c_status_t geni_classify_error(uint32_t irq) {
    if ((irq & GENI_M_IRQ_NACK) != 0u) {
        return TB371FC_I2C_ERR_NACK;
    }
    if ((irq & GENI_M_IRQ_ILLEGAL_CMD) != 0u) {
        return TB371FC_I2C_ERR_ILLEGAL;
    }
    if ((irq & GENI_M_IRQ_CMD_OVERRUN) != 0u) {
        return TB371FC_I2C_ERR_BUSY;
    }
    return TB371FC_I2C_ERR_FAILURE;
}

tb371fc_i2c_status_t geni_drain_rx(
    const tb371fc_geni_i2c_t *bus,
    uint8_t *rx,
    size_t rx_len,
    size_t *rx_pos) {
    if (rx == nullptr || rx_pos == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint32_t status = mmio_read(bus, GENI_SE_RX_FIFO_STATUS_OFF);
    uint32_t words = status & GENI_I2C_RX_FIFO_WC_MASK;
    /* RX_LAST_BYTE_VALID == 0 denotes a full word. A word-aligned
     * request can still end with padding after a short transfer. */
    const uint32_t tail = (status & (1u << 31)) ? (status >> 28) & 7u : 0u;
    while (words > 0u && *rx_pos < rx_len) {
        uint32_t word = mmio_read(bus, GENI_SE_RX_FIFOn_OFF);
        uint32_t valid = (words == 1u && tail != 0u) ? tail : 4u;
        if (valid > 4u) valid = 0u;
        for (uint32_t b = 0; b < valid && *rx_pos < rx_len; ++b) {
            rx[(*rx_pos)++] = static_cast<uint8_t>((word >> (b * 8u)) & 0xffu);
        }
        --words;
    }
    return TB371FC_I2C_OK;
}

void geni_feed_tx(
    const tb371fc_geni_i2c_t *bus,
    const uint8_t *tx,
    size_t tx_len,
    size_t *tx_pos) {
    if (tx == nullptr || tx_pos == nullptr || *tx_pos >= tx_len) {
        return;
    }
    uint32_t used = mmio_read(bus, GENI_SE_TX_FIFO_STATUS_OFF) & GENI_I2C_RX_FIFO_WC_MASK;
    uint32_t free_words = (used < GENI_I2C_FIFO_DEPTH_WORDS)
        ? (GENI_I2C_FIFO_DEPTH_WORDS - used)
        : 0u;
    while (free_words > 0u && *tx_pos < tx_len) {
        uint32_t word = 0u;
        for (uint32_t b = 0; b < 4u && *tx_pos < tx_len; ++b) {
            word |= static_cast<uint32_t>(tx[(*tx_pos)++]) << (b * 8u);
        }
        mmio_write(bus, GENI_SE_TX_FIFOn_OFF, word);
        --free_words;
    }
}

tb371fc_i2c_status_t geni_execute(
    tb371fc_geni_i2c_t *bus,
    uint32_t opcode,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    uint8_t *rx,
    size_t rx_len,
    int stretch) {
    if (bus == nullptr || !bus->initialized) {
        return TB371FC_I2C_ERR_INVALID;
    }
    if (addr7 == 0u || addr7 > 0x7fu) {
        return TB371FC_I2C_ERR_INVALID;
    }
    if (tx_len > 0xffffu || rx_len > 0xffffu) {
        return TB371FC_I2C_ERR_RANGE;
    }
    if ((tx_len > 0u && tx == nullptr) || (rx_len > 0u && rx == nullptr)) {
        return TB371FC_I2C_ERR_INVALID;
    }

    if ((mmio_read(bus, GENI_SE_STATUS_OFF) & 1u) != 0u) {
        return TB371FC_I2C_ERR_BUSY;
    }

    /* Clear stale IRQ status and program FIFO lengths before M_CMD0. */
    uint32_t stale = mmio_read(bus, GENI_SE_M_IRQ_STATUS_OFF);
    if (stale != 0u) {
        mmio_write(bus, GENI_SE_M_IRQ_CLEAR_OFF, stale);
    }

    if (opcode == GENI_I2C_OP_WRITE || opcode == GENI_I2C_OP_WRITE_READ) {
        mmio_write(bus, GENI_I2C_TX_TRANS_LEN_OFF, static_cast<uint32_t>(tx_len));
    }
    if (opcode == GENI_I2C_OP_READ || opcode == GENI_I2C_OP_WRITE_READ) {
        mmio_write(bus, GENI_I2C_RX_TRANS_LEN_OFF, static_cast<uint32_t>(rx_len));
    }

    uint32_t cmd = (opcode << 27)
                 | ((static_cast<uint32_t>(addr7) & 0x7fu) << 9)
                 | (stretch ? GENI_I2C_PARAM_STRETCH : 0u);
    mmio_write(bus, GENI_SE_M_CMD0_OFF, cmd);

    size_t tx_pos = 0u;
    size_t rx_pos = 0u;
    const uint32_t err_mask = GENI_M_IRQ_NACK
                            | GENI_M_IRQ_ILLEGAL_CMD
                            | GENI_M_IRQ_CMD_FAILURE
                            | GENI_M_IRQ_CMD_OVERRUN;

    /* Prime TX FIFO immediately after issuing M_CMD0. */
    geni_feed_tx(bus, tx, tx_len, &tx_pos);

    for (uint32_t iter = 0u; iter < bus->poll_budget; ++iter) {
        if (tx_pos < tx_len) {
            geni_feed_tx(bus, tx, tx_len, &tx_pos);
        }
        if (rx_pos < rx_len) {
            geni_drain_rx(bus, rx, rx_len, &rx_pos);
        }

        uint32_t irq = mmio_read(bus, GENI_SE_M_IRQ_STATUS_OFF);
        if ((irq & err_mask) != 0u) {
            mmio_write(bus, GENI_SE_M_IRQ_CLEAR_OFF, irq);
            return geni_classify_error(irq);
        }
        if ((irq & GENI_M_IRQ_CMD_DONE) != 0u) {
            /* Final RX drain in case remaining words landed alongside M_DONE. */
            if (rx_pos < rx_len) {
                geni_drain_rx(bus, rx, rx_len, &rx_pos);
            }
            mmio_write(bus, GENI_SE_M_IRQ_CLEAR_OFF, irq);
            if (tx_pos != tx_len || rx_pos != rx_len) {
                return TB371FC_I2C_ERR_PROTOCOL;
            }
            return TB371FC_I2C_OK;
        }
        if ((irq & (GENI_M_IRQ_RX_FIFO_WM | GENI_M_IRQ_RX_FIFO_LAST | GENI_M_IRQ_TX_FIFO_WM)) != 0u) {
            mmio_write(bus, GENI_SE_M_IRQ_CLEAR_OFF,
                       irq & (GENI_M_IRQ_RX_FIFO_WM | GENI_M_IRQ_RX_FIFO_LAST | GENI_M_IRQ_TX_FIFO_WM));
        }
        mmio_delay(bus, 1u);
    }

    geni_abort_command(bus);
    return TB371FC_I2C_ERR_TIMEOUT;
}

}  // namespace

extern "C" {

tb371fc_i2c_status_t tb371fc_geni_i2c_init(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_mmio_ops_t *ops,
    uint32_t clk_cfg,
    uint32_t scl_counters,
    uint32_t poll_budget) {
    if (bus == nullptr || ops == nullptr ||
        ops->read32 == nullptr || ops->write32 == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    if ((clk_cfg & 1u) == 0u || ((clk_cfg >> 4) & 0xfffu) == 0u ||
        (scl_counters & 0x3ffu) == 0u) {
        return TB371FC_I2C_ERR_INVALID;
    }

    bus->ops = *ops;
    bus->poll_budget = (poll_budget != 0u) ? poll_budget : kDefaultPollBudget;
    bus->clk_cfg = clk_cfg;
    bus->scl_counters = scl_counters;
    bus->initialized = 0;

    /* Program SM8250 GENI FIFO mode, 8-bit 4B/word packing, clock, and watermarks. */
    mmio_write(bus, GENI_SE_DMA_MODE_EN_OFF, 0u);
    mmio_write(bus, GENI_SE_TX_PACKING_CFG0_OFF, GENI_I2C_PACK_CFG0);
    mmio_write(bus, GENI_SE_TX_PACKING_CFG1_OFF, GENI_I2C_PACK_CFG1);
    mmio_write(bus, GENI_SE_RX_PACKING_CFG0_OFF, GENI_I2C_PACK_CFG0);
    mmio_write(bus, GENI_SE_RX_PACKING_CFG1_OFF, GENI_I2C_PACK_CFG1);
    mmio_write(bus, GENI_SER_M_CLK_CFG_OFF, clk_cfg);
    mmio_write(bus, GENI_I2C_SCL_COUNTERS_OFF, scl_counters);
    mmio_write(bus, GENI_SE_TX_WATERMARK_OFF, 1u);
    mmio_write(bus, GENI_SE_RX_WATERMARK_OFF, 1u);

    uint32_t pending = mmio_read(bus, GENI_SE_M_IRQ_STATUS_OFF);
    if (pending != 0u) {
        mmio_write(bus, GENI_SE_M_IRQ_CLEAR_OFF, pending);
    }

    bus->initialized = 1;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_geni_i2c_write(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    int stretch) {
    if (tx_len == 0u) {
        return TB371FC_I2C_ERR_INVALID;
    }
    return geni_execute(bus, GENI_I2C_OP_WRITE, addr7, tx, tx_len, nullptr, 0u, stretch);
}

tb371fc_i2c_status_t tb371fc_geni_i2c_read(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    uint8_t *rx,
    size_t rx_len) {
    if (rx_len == 0u) {
        return TB371FC_I2C_ERR_INVALID;
    }
    return geni_execute(bus, GENI_I2C_OP_READ, addr7, nullptr, 0u, rx, rx_len, 0);
}

tb371fc_i2c_status_t tb371fc_geni_i2c_write_read(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    uint8_t *rx,
    size_t rx_len) {
    if (tx_len == 0u || rx_len == 0u) {
        return TB371FC_I2C_ERR_INVALID;
    }
    return geni_execute(bus, GENI_I2C_OP_WRITE_READ, addr7, tx, tx_len, rx, rx_len, 0);
}

/* --- Mitsumi MM8013C06 fuel gauge (GENI SE3 0x0098c000, I2C 0x55) --- */

tb371fc_i2c_status_t tb371fc_mm8013_read_word(
    tb371fc_geni_i2c_t *bus,
    uint8_t reg,
    uint16_t *out_word) {
    if (out_word == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t rx[2] = {0u, 0u};
    tb371fc_i2c_status_t st = tb371fc_geni_i2c_write_read(
        bus, TB371FC_MM8013_I2C_ADDR, &reg, 1u, rx, sizeof(rx));
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    *out_word = rd_le16(rx);
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_mm8013_write_charge_voltage(
    tb371fc_geni_i2c_t *bus,
    uint16_t mv) {
    /* Fail-closed voltage window: 3500 mV .. 4500 mV for 1S Li-ion pack. */
    if (mv < 3500u || mv > 4500u) {
        return TB371FC_I2C_ERR_RANGE;
    }
    uint8_t tx[3] = {
        static_cast<uint8_t>(kMm8013RegChargeVoltage),
        static_cast<uint8_t>(mv & 0xffu),
        static_cast<uint8_t>((mv >> 8) & 0xffu),
    };
    return tb371fc_geni_i2c_write(bus, TB371FC_MM8013_I2C_ADDR, tx, sizeof(tx), 0);
}

tb371fc_i2c_status_t tb371fc_mm8013_read_snapshot(
    tb371fc_geni_i2c_t *bus,
    tb371fc_mm8013_snapshot_t *out) {
    if (out == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    tb371fc_mm8013_snapshot_t snap = {};
    uint16_t avg_raw = 0u;
    uint16_t cur_raw = 0u;
    tb371fc_i2c_status_t st;

    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegTemp, &snap.raw_temp_dk)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegVoltage, &snap.voltage_mv)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegFlags, &snap.flags)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegFullChargeCap, &snap.full_charge_mah)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegRemainingCap, &snap.remaining_mah)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegAvgCurrent, &avg_raw)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegCycleCount, &snap.cycle_count)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegSoc, &snap.soc_percent)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegChargeVoltage, &snap.charge_voltage_mv)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegSoh, &snap.soh_percent)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_mm8013_read_word(bus, kMm8013RegCurrent, &cur_raw)) != TB371FC_I2C_OK) return st;

    if (snap.soc_percent > 100u || snap.soh_percent > 100u) {
        return TB371FC_I2C_ERR_RANGE;
    }
    snap.temp_milli_c = static_cast<int32_t>(snap.raw_temp_dk) * 100 - 273150;
    snap.avg_current_ma = static_cast<int16_t>(avg_raw);
    snap.inst_current_ma = static_cast<int16_t>(cur_raw);
    snap.design_capacity_mah = TB371FC_BATTERY_DESIGN_MAH;
    *out = snap;
    return TB371FC_I2C_OK;
}

/* --- Dual Kinetic KTZ8866 backlight (SE5 / SE11, I2C 0x11) --- */

tb371fc_i2c_status_t tb371fc_ktz8866_set_brightness_single(
    tb371fc_geni_i2c_t *bus,
    uint16_t brightness,
    int enable) {
    if (brightness > TB371FC_KTZ8866_MAX_BRIGHTNESS) {
        return TB371FC_I2C_ERR_RANGE;
    }
    const uint8_t lsb = static_cast<uint8_t>(brightness & 0x07u);
    const uint8_t msb = static_cast<uint8_t>((brightness >> 3) & 0xffu);
    const uint8_t en = (enable && brightness > 0u) ? kKtzBlEnOn : kKtzBlEnOff;

    uint8_t cmd_lsb[2] = {kKtzRegBrtLsb, lsb};
    uint8_t cmd_msb[2] = {kKtzRegBrtMsb, msb};
    uint8_t cmd_en[2] = {kKtzRegBlEn, en};

    tb371fc_i2c_status_t st;
    if ((st = tb371fc_geni_i2c_write(bus, TB371FC_KTZ8866_I2C_ADDR, cmd_lsb, 2u, 0)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_geni_i2c_write(bus, TB371FC_KTZ8866_I2C_ADDR, cmd_msb, 2u, 0)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_geni_i2c_write(bus, TB371FC_KTZ8866_I2C_ADDR, cmd_en, 2u, 0)) != TB371FC_I2C_OK) return st;

    uint16_t rb_brt = 0u;
    uint8_t rb_en = 0u;
    if ((st = tb371fc_ktz8866_read_brightness_single(bus, &rb_brt, &rb_en)) != TB371FC_I2C_OK) {
        return st;
    }
    if (rb_brt != brightness || rb_en != en) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_ktz8866_read_brightness_single(
    tb371fc_geni_i2c_t *bus,
    uint16_t *out_brightness,
    uint8_t *out_enable) {
    if (out_brightness == nullptr || out_enable == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t lsb = 0u, msb = 0u, en = 0u;
    tb371fc_i2c_status_t st;
    if ((st = tb371fc_geni_i2c_write_read(bus, TB371FC_KTZ8866_I2C_ADDR, &kKtzRegBrtLsb, 1u, &lsb, 1u)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_geni_i2c_write_read(bus, TB371FC_KTZ8866_I2C_ADDR, &kKtzRegBrtMsb, 1u, &msb, 1u)) != TB371FC_I2C_OK) return st;
    if ((st = tb371fc_geni_i2c_write_read(bus, TB371FC_KTZ8866_I2C_ADDR, &kKtzRegBlEn, 1u, &en, 1u)) != TB371FC_I2C_OK) return st;
    *out_brightness = static_cast<uint16_t>((static_cast<uint16_t>(msb) << 3) | (lsb & 0x07u));
    *out_enable = en;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_ktz8866_set_brightness_dual(
    tb371fc_geni_i2c_t *bus_a,
    tb371fc_geni_i2c_t *bus_b,
    uint16_t brightness,
    int enable) {
    if (bus_a == nullptr || bus_b == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    tb371fc_i2c_status_t st = tb371fc_ktz8866_set_brightness_single(bus_a, brightness, enable);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    return tb371fc_ktz8866_set_brightness_single(bus_b, brightness, enable);
}

/* --- Lenovo Keyboard Cover HID-over-I2C v1.0 (GENI SE13, I2C 0x60) --- */

tb371fc_i2c_status_t tb371fc_kbd_hid_read_descriptor(
    tb371fc_geni_i2c_t *bus,
    tb371fc_kbd_hid_desc_t *out_desc) {
    if (out_desc == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t tx[2];
    wr_le16(tx, TB371FC_KBD_HID_DESC_REG);
    uint8_t raw[TB371FC_KBD_HID_DESC_LEN] = {};
    tb371fc_i2c_status_t st = tb371fc_geni_i2c_write_read(
        bus, TB371FC_KBD_HID_I2C_ADDR, tx, sizeof(tx), raw, sizeof(raw));
    if (st != TB371FC_I2C_OK) {
        return st;
    }

    tb371fc_kbd_hid_desc_t d = {};
    d.hid_desc_length = rd_le16(raw + 0);
    d.bcd_version = rd_le16(raw + 2);
    d.report_desc_length = rd_le16(raw + 4);
    d.report_desc_reg = rd_le16(raw + 6);
    d.input_reg = rd_le16(raw + 8);
    d.max_input_len = rd_le16(raw + 10);
    d.output_reg = rd_le16(raw + 12);
    d.max_output_len = rd_le16(raw + 14);
    d.command_reg = rd_le16(raw + 16);
    d.data_reg = rd_le16(raw + 18);
    d.vendor_id = rd_le16(raw + 20);
    d.product_id = rd_le16(raw + 22);
    d.version_id = rd_le16(raw + 24);

    if (d.hid_desc_length != TB371FC_KBD_HID_DESC_LEN ||
        d.bcd_version != TB371FC_KBD_HID_BCD_VERSION ||
        d.report_desc_length == 0u ||
        d.vendor_id != TB371FC_KBD_HID_VENDOR_ID ||
        d.product_id != TB371FC_KBD_HID_PRODUCT_ID) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    *out_desc = d;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_kbd_hid_set_power(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t power_state) {
    if (desc == nullptr || power_state > 1u) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t tx[4];
    wr_le16(tx + 0, desc->command_reg);
    wr_le16(tx + 2, static_cast<uint16_t>(kHidOpSetPower | (power_state & 0x03u)));
    return tb371fc_geni_i2c_write(bus, TB371FC_KBD_HID_I2C_ADDR, tx, sizeof(tx), 0);
}

tb371fc_i2c_status_t tb371fc_kbd_hid_reset(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc) {
    if (desc == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    uint8_t tx[4];
    wr_le16(tx + 0, desc->command_reg);
    wr_le16(tx + 2, kHidOpReset);
    tb371fc_i2c_status_t st = tb371fc_geni_i2c_write(
        bus, TB371FC_KBD_HID_I2C_ADDR, tx, sizeof(tx), 0);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    /* HID-over-I2C v1.0 requires a 2-byte 0x0000 sentinel read after RESET. */
    uint8_t sentinel[2] = {0xffu, 0xffu};
    st = tb371fc_geni_i2c_read(bus, TB371FC_KBD_HID_I2C_ADDR, sentinel, sizeof(sentinel));
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    if (rd_le16(sentinel) != 0x0000u) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_kbd_hid_read_report_descriptor(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len) {
    if (out_len == nullptr) return TB371FC_I2C_ERR_INVALID;
    *out_len = 0u;
    if (desc == nullptr || out_buf == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    if (desc->report_desc_length == 0u || desc->report_desc_length > out_cap) {
        return TB371FC_I2C_ERR_RANGE;
    }
    /* Probing a report map must not consume an input or other register. */
    const uint16_t reg = desc->report_desc_reg;
    if (reg == TB371FC_KBD_HID_DESC_REG || reg == desc->input_reg ||
        reg == desc->command_reg || reg == desc->data_reg ||
        (desc->max_output_len != 0u && reg == desc->output_reg)) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    uint8_t tx[2];
    wr_le16(tx, reg);
    tb371fc_i2c_status_t st = tb371fc_geni_i2c_write_read(
        bus, TB371FC_KBD_HID_I2C_ADDR, tx, sizeof(tx), out_buf, desc->report_desc_length);
    if (st != TB371FC_I2C_OK) {
        return st;
    }
    *out_len = desc->report_desc_length;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_kbd_hid_read_input(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t *wire, size_t capacity, size_t *wire_len) {
    if (wire_len == nullptr) return TB371FC_I2C_ERR_INVALID;
    *wire_len = 0u;
    if (desc == nullptr || wire == nullptr) return TB371FC_I2C_ERR_INVALID;
    const size_t limit = desc->max_input_len;
    if (limit < 3u) return TB371FC_I2C_ERR_PROTOCOL;
    if (limit > capacity) return TB371FC_I2C_ERR_RANGE;
    const auto st = tb371fc_geni_i2c_read(bus, TB371FC_KBD_HID_I2C_ADDR, wire, limit);
    if (st != TB371FC_I2C_OK) return st;
    const size_t n = rd_le16(wire);
    if (n != 0u && (n < 3u || n > limit)) return TB371FC_I2C_ERR_PROTOCOL;
    *wire_len = n;
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_kbd_hid_read_boot_input(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    tb371fc_kbd_boot_report_t *out_report,
    int *out_is_reset_sentinel) {
    if (desc == nullptr || out_report == nullptr || out_is_reset_sentinel == nullptr) {
        return TB371FC_I2C_ERR_INVALID;
    }
    // Do not consume a report belonging to another collection.
    uint8_t raw[10] = {};
    if (desc->max_input_len != sizeof(raw)) return TB371FC_I2C_ERR_PROTOCOL;
    size_t total_len = 0u;
    const auto st = tb371fc_kbd_hid_read_input(bus, desc, raw, sizeof(raw), &total_len);
    if (st != TB371FC_I2C_OK) return st;
    if (total_len == 0x0000u) {
        *out_is_reset_sentinel = 1;
        *out_report = {};
        return TB371FC_I2C_OK;
    }
    if (total_len != 10u) {
        return TB371FC_I2C_ERR_PROTOCOL;
    }
    *out_is_reset_sentinel = 0;
    out_report->modifiers = raw[2];
    out_report->reserved = raw[3];
    for (size_t i = 0; i < 6u; ++i) {
        out_report->keys[i] = raw[4u + i];
    }
    return TB371FC_I2C_OK;
}

tb371fc_i2c_status_t tb371fc_kbd_hid_write_led_output(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t led_mask) {
    if (desc == nullptr || (led_mask & ~0x1fu) != 0u) {
        return TB371FC_I2C_ERR_RANGE;
    }
    /* HID-over-I2C Output Register write: [wOutputRegister LE16][len LE16 = 3][1B LED mask]. */
    uint8_t tx[5];
    wr_le16(tx + 0, desc->output_reg);
    wr_le16(tx + 2, 3u);
    tx[4] = led_mask;
    return tb371fc_geni_i2c_write(bus, TB371FC_KBD_HID_I2C_ADDR, tx, sizeof(tx), 0);
}

}  // extern "C"

#endif /* XNU_ROUTE_A_TB371FC_I2C */
