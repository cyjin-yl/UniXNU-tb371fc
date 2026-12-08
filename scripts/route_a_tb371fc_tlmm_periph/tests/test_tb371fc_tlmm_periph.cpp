/* SPDX-License-Identifier: MIT */
/*
 * Host unit test suite for Route A TB371FC SM8250 TLMM GPIO Engine,
 * board reset/power sequencers, quad TFA9894 smart amps, ON Semi NB7VPQ904M
 * Type-C/DP redriver (coexisting on SE15), and DIO4480/FSA4480 SBU switch.
 */
#include "../source/route_a_tb371fc_tlmm_periph.h"

#include <cstdio>
#include <cstring>
#include <map>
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

struct FakeTlmm {
    std::map<uint32_t, uint32_t> regs;
    uint64_t total_delay_us = 0u;
    std::vector<std::pair<uint32_t, uint32_t>> writes;

    uint32_t read32(uint32_t off) {
        auto it = regs.find(off);
        return it == regs.end() ? 0u : it->second;
    }

    void write32(uint32_t off, uint32_t val) {
        regs[off] = val;
        writes.push_back({off, val});
    }

    void set_input_pin(uint32_t gpio, int level) {
        uint32_t off = tb371fc_tlmm_gpio_offset(gpio) + TB371FC_TLMM_GPIO_IN_OUT_OFF;
        if (level) regs[off] |= TB371FC_TLMM_IO_IN;
        else regs[off] &= ~TB371FC_TLMM_IO_IN;
    }

    tb371fc_mmio_ops_t ops() {
        tb371fc_mmio_ops_t o = {};
        o.ctx = this;
        o.read32 = [](void *c, uint32_t off) -> uint32_t {
            return static_cast<FakeTlmm *>(c)->read32(off);
        };
        o.write32 = [](void *c, uint32_t off, uint32_t val) {
            static_cast<FakeTlmm *>(c)->write32(off, val);
        };
        o.delay_us = [](void *c, uint32_t us) {
            static_cast<FakeTlmm *>(c)->total_delay_us += us;
        };
        return o;
    }
};

struct FakeSlave {
    virtual ~FakeSlave() = default;
    virtual bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                             size_t rx_len, std::vector<uint8_t> &rx) = 0;
};

struct MultiSlaveGeniBus {
    uint32_t dma_mode = 1u, tx_pack0 = 0u, tx_pack1 = 0u, rx_pack0 = 0u, rx_pack1 = 0u;
    uint32_t clk_cfg = 0u, scl_counters = 0u, tx_len = 0u, rx_len = 0u, irq_status = 0u;
    std::map<uint8_t, FakeSlave *> slaves;
    uint32_t cur_op = 0u;
    uint8_t cur_addr = 0u;
    uint64_t total_delay_us = 0u;
    std::vector<uint8_t> tx_buf, rx_buf;
    std::vector<uint32_t> rx_fifo;

    void finish() {
        auto it = slaves.find(cur_addr);
        if (it == slaves.end()) {
            irq_status |= GENI_M_IRQ_CMD_FAILURE | GENI_M_IRQ_NACK;
            return;
        }
        rx_buf.clear();
        rx_fifo.clear();
        size_t want_rx = (cur_op == GENI_I2C_OP_READ || cur_op == GENI_I2C_OP_WRITE_READ) ? rx_len : 0u;
        if (!it->second->on_transfer(cur_op, tx_buf, want_rx, rx_buf) || rx_buf.size() != want_rx) {
            irq_status |= GENI_M_IRQ_CMD_FAILURE | GENI_M_IRQ_NACK;
            return;
        }
        for (size_t i = 0; i < rx_buf.size(); i += 4u) {
            uint32_t w = 0u;
            for (size_t b = 0; b < 4u && i + b < rx_buf.size(); ++b) {
                w |= static_cast<uint32_t>(rx_buf[i + b]) << (b * 8u);
            }
            rx_fifo.push_back(w);
        }
        irq_status |= GENI_M_IRQ_CMD_DONE;
    }

    uint32_t read32(uint32_t off) {
        switch (off) {
            case GENI_SE_M_IRQ_STATUS_OFF: return irq_status;
            case GENI_SE_RX_FIFO_STATUS_OFF: return static_cast<uint32_t>(rx_fifo.size());
            case GENI_SE_RX_FIFOn_OFF: {
                if (rx_fifo.empty()) return 0u;
                uint32_t w = rx_fifo.front();
                rx_fifo.erase(rx_fifo.begin());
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
            case GENI_SE_M_IRQ_CLEAR_OFF: irq_status &= ~val; break;
            case GENI_SE_M_CMD0_OFF:
                cur_op = val >> 27;
                cur_addr = static_cast<uint8_t>((val >> 9) & 0x7fu);
                tx_buf.clear();
                if (cur_op == GENI_I2C_OP_READ) finish();
                break;
            case GENI_SE_TX_FIFOn_OFF:
                for (uint32_t b = 0; b < 4u && tx_buf.size() < tx_len; ++b) {
                    tx_buf.push_back(static_cast<uint8_t>((val >> (b * 8u)) & 0xffu));
                }
                if (tx_buf.size() == tx_len) finish();
                break;
            default: break;
        }
    }

    tb371fc_mmio_ops_t ops() {
        tb371fc_mmio_ops_t o = {};
        o.ctx = this;
        o.read32 = [](void *c, uint32_t off) -> uint32_t {
            return static_cast<MultiSlaveGeniBus *>(c)->read32(off);
        };
        o.write32 = [](void *c, uint32_t off, uint32_t val) {
            static_cast<MultiSlaveGeniBus *>(c)->write32(off, val);
        };
        o.delay_us = [](void *c, uint32_t us) {
            static_cast<MultiSlaveGeniBus *>(c)->total_delay_us += us;
        };
        return o;
    }
};

struct FakeTfa9894 : FakeSlave {
    uint16_t ctl0 = 0x0001u, ctl1 = 0x0000u, rev = 0x1a94u;
    uint16_t status0 = 0x0000u, status2 = 0x0000u, status4 = 0x0000u;

    void recompute() {
        if ((ctl0 & 0x0001u) == 0u && (ctl1 & 0x0004u) != 0u && (ctl0 & 0x0008u) != 0u) {
            status0 = 0x0001u | 0x0002u | 0x0040u | 0x0800u | 0x1000u | 0x2000u;
            status2 = 0x004fu;
            status4 = static_cast<uint16_t>(9u << 3);  /* MANSTATE = 9 (operating) */
        } else {
            status0 = 0x0001u;
            status2 = 0x0000u;
            status4 = 0x0000u;
        }
    }

    bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                     size_t rx_len, std::vector<uint8_t> &rx) override {
        if (op == GENI_I2C_OP_WRITE && tx.size() == 3u) {
            uint16_t v = (static_cast<uint16_t>(tx[1]) << 8) | tx[2];
            if (tx[0] == 0x00u) {
                if ((v & 0x0002u) != 0u) { ctl0 = 0x0001u; ctl1 = 0x0000u; }
                else { ctl0 = v; }
                recompute();
                return true;
            }
            if (tx[0] == 0x01u) { ctl1 = v; recompute(); return true; }
            return false;
        }
        if (op == GENI_I2C_OP_WRITE_READ && tx.size() == 1u && rx_len == 2u) {
            uint16_t v = 0u;
            switch (tx[0]) {
                case 0x00u: v = ctl0; break;
                case 0x01u: v = ctl1; break;
                case 0x03u: v = rev; break;
                case 0x10u: v = status0; break;
                case 0x12u: v = status2; break;
                case 0x14u: v = status4; break;
                default: return false;
            }
            rx.push_back(static_cast<uint8_t>(v >> 8));
            rx.push_back(static_cast<uint8_t>(v & 0xffu));
            return true;
        }
        return false;
    }
};

struct FakeNb7vpq904m : FakeSlave {
    uint8_t regs[0x20] = {};
    FakeNb7vpq904m() { regs[0x17] = 0x12u; }

    bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                     size_t rx_len, std::vector<uint8_t> &rx) override {
        if (op == GENI_I2C_OP_WRITE && tx.size() == 2u && tx[0] < 0x20u && tx[0] != 0x17u) {
            regs[tx[0]] = tx[1];
            return true;
        }
        if (op == GENI_I2C_OP_WRITE_READ && tx.size() == 1u && tx[0] < 0x20u && rx_len == 1u) {
            rx.push_back(regs[tx[0]]);
            return true;
        }
        return false;
    }
};

struct FakeDio4480 : FakeSlave {
    uint8_t regs[0x20] = {};
    FakeDio4480(uint8_t id) {
        regs[0x00] = id;
        regs[0x04] = 0x98u;
        regs[0x05] = 0x18u;
    }

    uint8_t status0() const {
        if ((regs[0x04] & 0x80u) == 0u) return 0u;
        uint8_t s = 0u;
        if (regs[0x04] & 0x10u) s |= (regs[0x05] & 0x10u) ? 1u : 2u;
        if (regs[0x04] & 0x08u) s |= static_cast<uint8_t>(((regs[0x05] & 0x08u) ? 1u : 2u) << 2);
        return s;
    }

    bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                     size_t rx_len, std::vector<uint8_t> &rx) override {
        if (op == GENI_I2C_OP_WRITE && tx.size() == 2u && (tx[0] == 0x04u || tx[0] == 0x05u)) {
            regs[tx[0]] = tx[1];
            return true;
        }
        if (op == GENI_I2C_OP_WRITE_READ && tx.size() == 1u && rx_len == 1u) {
            if (tx[0] == 0x00u || tx[0] == 0x04u || tx[0] == 0x05u) { rx.push_back(regs[tx[0]]); return true; }
            if (tx[0] == 0x06u) { rx.push_back(status0()); return true; }
            if (tx[0] == 0x07u) { rx.push_back(regs[0x04] & 0x60u ? 0x1bu : 0x00u); return true; }
        }
        return false;
    }
};

struct FakePs5169 : FakeSlave {
    uint8_t regs[0x100] = {};
    std::vector<std::pair<uint8_t, uint8_t>> writes;
    FakePs5169() {
        regs[0xacu] = 0x87u;  /* LE chip ID 0x6987 */
        regs[0xadu] = 0x69u;
        regs[0xaeu] = 0x02u;  /* LE chip rev 0x0002 */
        regs[0xafu] = 0x00u;
    }

    bool on_transfer(uint32_t op, const std::vector<uint8_t> &tx,
                     size_t rx_len, std::vector<uint8_t> &rx) override {
        if (op == GENI_I2C_OP_WRITE && tx.size() == 2u) {
            if (tx[0] >= 0xacu && tx[0] <= 0xafu) return false;
            regs[tx[0]] = tx[1];
            writes.push_back({tx[0], tx[1]});
            return true;
        }
        if (op == GENI_I2C_OP_WRITE_READ && tx.size() == 1u && tx[0] + rx_len <= 0x100u) {
            for (size_t i = 0u; i < rx_len; ++i) rx.push_back(regs[tx[0] + i]);
            return true;
        }
        return false;
    }
};

constexpr uint32_t kClkCfg = (10u << 4) | 1u;
constexpr uint32_t kScl = 0x18u;

void test_tlmm_tile_map_and_board_sequencers() {
    /* Verify exact North (0x9), South (0x5), West (0x1) SM8250 tile offsets. */
    CHECK(tb371fc_tlmm_gpio_offset(20u) == 0x914000u, "GPIO20 WLAN_EN in NORTH tile");
    CHECK(tb371fc_tlmm_gpio_offset(54u) == 0x536000u, "GPIO54 KTZ8866_HWEN in SOUTH tile");
    CHECK(tb371fc_tlmm_gpio_offset(69u) == 0x545000u, "GPIO69 PANEL_RESET_N in SOUTH tile");
    CHECK(tb371fc_tlmm_gpio_offset(81u) == 0x951000u, "GPIO81 PCIE1_WAKE in NORTH tile");
    CHECK(tb371fc_tlmm_gpio_offset(114u) == 0x972000u, "GPIO114 KBD_RESET_N in NORTH tile");
    CHECK(tb371fc_tlmm_gpio_offset(160u) == 0x1a0000u, "GPIO160 CTN730_ENABLE in WEST tile");
    CHECK(tb371fc_tlmm_gpio_offset(180u) == UINT32_MAX, "GPIO >= 180 rejected");

    FakeTlmm hw;
    tb371fc_mmio_ops_t ops = hw.ops();
    tb371fc_tlmm_t tlmm = {};
    CHECK(tb371fc_tlmm_init(&tlmm, &ops) == TB371FC_I2C_OK, "tlmm init");

    CHECK(tb371fc_board_enable_ktz8866_hwen(&tlmm, 1) == TB371FC_I2C_OK, "KTZ HWEN on");
    CHECK(hw.total_delay_us >= 200u, "KTZ startup delay >= 200 us");
    CHECK((hw.read32(0x536000u + 4u) & TB371FC_TLMM_IO_OUT) != 0u, "GPIO54 driven high");

    hw.total_delay_us = 0u;
    CHECK(tb371fc_board_power_sequence_kbd_cover(&tlmm) == TB371FC_I2C_OK, "kbd power sequence");
    CHECK(hw.total_delay_us >= 130000u, "kbd reset + 120ms post-deassert delay honored");
    CHECK((hw.read32(0x972000u + 4u) & TB371FC_TLMM_IO_OUT) != 0u, "GPIO114 deasserted high");
    CHECK((hw.read32(0x96c000u + 4u) & TB371FC_TLMM_IO_OUT) != 0u, "GPIO108 wake high");

    hw.set_input_pin(TB371FC_GPIO_PANEL_ID, 1);
    int panel_id = -1;
    CHECK(tb371fc_board_reset_panel_and_read_id(&tlmm, &panel_id) == TB371FC_I2C_OK && panel_id == 1,
          "panel reset + GPIO82 ID read");

    /* Verify Round 7 speaker-ID (GPIO71) and corrected right-side TFA9894 slot/GPIO mapping. */
    hw.set_input_pin(TB371FC_GPIO_SPEAKER_ID, 1);
    tb371fc_speaker_vendor_t vendor = TB371FC_SPEAKER_VENDOR_YC;
    CHECK(tb371fc_board_read_speaker_id(&tlmm, &vendor) == TB371FC_I2C_OK &&
              vendor == TB371FC_SPEAKER_VENDOR_QS,
          "GPIO71 HIGH maps to QS (tfa98xx_QS.cnt)");
    hw.set_input_pin(TB371FC_GPIO_SPEAKER_ID, 0);
    CHECK(tb371fc_board_read_speaker_id(&tlmm, &vendor) == TB371FC_I2C_OK &&
              vendor == TB371FC_SPEAKER_VENDOR_YC,
          "GPIO71 LOW maps to YC (tfa98xx_YC.cnt)");
    CHECK(tb371fc_tfa9894_slot_desc(0u)->addr7 == 0x34u && tb371fc_tfa9894_slot_desc(0u)->reset_gpio == 115u,
          "TFA slot 0 = 0x34 pri_l GPIO115");
    CHECK(tb371fc_tfa9894_slot_desc(1u)->addr7 == 0x37u && tb371fc_tfa9894_slot_desc(1u)->reset_gpio == 116u,
          "TFA slot 1 = 0x37 pri_r GPIO116 (swapped fix)");
    CHECK(tb371fc_tfa9894_slot_desc(2u)->addr7 == 0x36u && tb371fc_tfa9894_slot_desc(2u)->reset_gpio == 118u,
          "TFA slot 2 = 0x36 sec_l GPIO118");
    CHECK(tb371fc_tfa9894_slot_desc(3u)->addr7 == 0x35u && tb371fc_tfa9894_slot_desc(3u)->reset_gpio == 117u,
          "TFA slot 3 = 0x35 sec_r GPIO117 (swapped fix)");
    CHECK(tb371fc_tfa9894_slot_desc(4u) == nullptr, "TFA slot >= 4 rejected");
}

void test_se15_coexistence_quad_tfa9894_and_nb7vpq904m() {
    FakeTlmm tlmm_hw;
    tb371fc_mmio_ops_t tops = tlmm_hw.ops();
    tb371fc_tlmm_t tlmm = {};
    CHECK(tb371fc_tlmm_init(&tlmm, &tops) == TB371FC_I2C_OK, "tlmm init");

    MultiSlaveGeniBus se15_hw;
    FakeTfa9894 amps[4];
    FakeNb7vpq904m nb7;
    for (uint8_t i = 0; i < 4u; ++i) {
        se15_hw.slaves[static_cast<uint8_t>(0x34u + i)] = &amps[i];
    }
    se15_hw.slaves[0x1cu] = &nb7;

    tb371fc_mmio_ops_t bops = se15_hw.ops();
    tb371fc_geni_i2c_t bus = {};
    CHECK(tb371fc_geni_i2c_init(&bus, &bops, kClkCfg, kScl, 256u) == TB371FC_I2C_OK, "se15 init");

    /* Bring up all 4 TFA9894 channels on SE15 (0x34..0x37). */
    tb371fc_tfa9894_status_t st[4] = {};
    CHECK(tb371fc_tfa9894_bringup_quad(&tlmm, &bus, st) == TB371FC_I2C_OK, "quad TFA9894 bringup ok");
    for (int i = 0; i < 4; ++i) {
        CHECK(st[i].revision == 0x1a94u && st[i].manstate == 9u, "each TFA9894 operating MANSTATE=9");
    }

    /* Configure NB7VPQ904M on the EXACT SAME SE15 bus (0x1c) across USB & DP modes! */
    uint8_t ver = 0u;
    CHECK(tb371fc_nb7vpq904m_read_version(&bus, &ver) == TB371FC_I2C_OK && ver == 0x12u,
          "NB7VPQ904M chip version read on SE15");
    CHECK(tb371fc_nb7vpq904m_configure(&bus, TB371FC_NB7_MODE_USB_CC1) == TB371FC_I2C_OK,
          "NB7 USB CC1 configured");
    CHECK(nb7.regs[0x00] == 0xcb && nb7.regs[0x09] == 0x02u,
          "NB7 USB CC1 GEN_DEV_SET=0xcb (CHIP_EN|CHNC|CHND|OP_USB) AUX=0x02");

    CHECK(tb371fc_nb7vpq904m_configure(&bus, TB371FC_NB7_MODE_DP_4LANE_CC2) == TB371FC_I2C_OK,
          "NB7 DP 4-lane CC2 configured");
    CHECK(nb7.regs[0x00] == 0xf5u && nb7.regs[0x09] == 0x01u,
          "NB7 DP 4-lane CC2 GEN_DEV_SET=0xf5 AUX=0x01");
    /* Channel A EQ must be 0x6<<1 = 0x0c, Channel B EQ must be 0x4<<1 = 0x08. */
    CHECK((nb7.regs[0x01] & 0x0eu) == 0x0cu && (nb7.regs[0x03] & 0x0eu) == 0x08u,
          "NB7 DP EQ settings match Linux 6.12 nb7vpq904m.c");

    /* Wrong TFA9894 revision fails closed. */
    amps[2].rev = 0xdead;
    CHECK(tb371fc_tfa9894_bringup_channel(&bus, 0x36u, &st[2]) == TB371FC_I2C_ERR_PROTOCOL,
          "foreign TFA9894 revision rejected");
}

void test_se19_dio4480_and_fsa4480() {
    MultiSlaveGeniBus se19_hw;
    FakeDio4480 dio(TB371FC_DIO4480_DEVICE_ID);
    se19_hw.slaves[0x42u] = &dio;
    tb371fc_mmio_ops_t bops = se19_hw.ops();
    tb371fc_geni_i2c_t bus = {};
    CHECK(tb371fc_geni_i2c_init(&bus, &bops, kClkCfg, kScl, 256u) == TB371FC_I2C_OK, "se19 init");

    uint8_t id = 0u;
    CHECK(tb371fc_dio4480_probe(&bus, &id) == TB371FC_I2C_OK && id == 0xf1u, "DIO4480 0xf1 probed");
    CHECK(tb371fc_dio4480_set_mode(&bus, TB371FC_SBU_MODE_DP_FLIPPED) == TB371FC_I2C_OK,
          "DIO4480 DP flipped configured");
    CHECK(dio.regs[0x04] == 0xf8u && dio.regs[0x05] == 0x78u, "DIO4480 enable/select match");

    /* ONsemi FSA4480 (0x09) also accepted; unknown ID (0x55) fails closed. */
    dio.regs[0x00] = TB371FC_FSA4480_DEVICE_ID;
    CHECK(tb371fc_dio4480_probe(&bus, &id) == TB371FC_I2C_OK && id == 0x09u, "FSA4480 0x09 probed");
    dio.regs[0x00] = 0x55u;
    CHECK(tb371fc_dio4480_probe(&bus, &id) == TB371FC_I2C_ERR_PROTOCOL, "unknown SBU switch rejected");
}

void test_se9_ps5169_stock_sequences() {
    MultiSlaveGeniBus se9_hw;
    FakePs5169 ps;
    se9_hw.slaves[TB371FC_PS5169_I2C_ADDR] = &ps;
    tb371fc_mmio_ops_t bops = se9_hw.ops();
    tb371fc_geni_i2c_t bus = {};
    CHECK(tb371fc_geni_i2c_init(&bus, &bops, kClkCfg, kScl, 256u) == TB371FC_I2C_OK, "se9 init");

    uint16_t chip_id = 0u, chip_rev = 0u;
    CHECK(tb371fc_ps5169_probe(&bus, &chip_id, &chip_rev) == TB371FC_I2C_OK &&
              chip_id == 0x6987u && chip_rev == 0x0002u,
          "PS5169 LE chip ID 0x6987 & rev read");

    /* Exact 28-tuple default_seq: 27 I2C writes + 10 ms soft-reset delay. */
    CHECK(tb371fc_ps5169_init_default(&bus) == TB371FC_I2C_OK, "PS5169 default_seq init");
    CHECK(ps.writes.size() == 27u, "PS5169 default_seq emits exactly 27 register writes");
    CHECK(se9_hw.total_delay_us == 10000u, "PS5169 soft reset waits 10 ms");
    CHECK(ps.writes[0].first == 0x9du && ps.writes[0].second == 0x80u, "soft reset assert 0x9d=0x80");
    CHECK(ps.writes[1].first == 0x9du && ps.writes[1].second == 0x00u, "soft reset release 0x9d=0x00");
    CHECK(ps.regs[0x40u] == 0x80u && ps.regs[0x04u] == 0x44u && ps.regs[0xa0u] == 0x02u,
          "PS5169 base safe regs 0x40/0x04/0xa0");
    CHECK(ps.regs[0x51u] == 0x87u && ps.regs[0x75u] == 0x0cu && ps.regs[0x78u] == 0x7cu,
          "PS5169 board EQ tuning regs written");

    /* All 9 exact stock mode-transition sequences (incl. 0x8d/0x90 50-ohm LFPS). */
    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_USB) == TB371FC_I2C_OK, "USB");
    CHECK(ps.regs[0x40u] == 0xc0u && ps.regs[0x8du] == 0x01u && ps.regs[0x90u] == 0x01u, "USB + LFPS");
    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_USB_FLIP) == TB371FC_I2C_OK, "USB_FLIP");
    CHECK(ps.regs[0x40u] == 0xd0u && ps.regs[0x8du] == 0x01u && ps.regs[0x90u] == 0x01u, "USB_FLIP + LFPS");
    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_USB_REMOVE) == TB371FC_I2C_OK, "USB_REMOVE");
    CHECK(ps.regs[0x40u] == 0x80u && ps.regs[0x8du] == 0x00u && ps.regs[0x90u] == 0x00u, "USB_REMOVE clears LFPS");

    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_DP) == TB371FC_I2C_OK, "DP");
    CHECK(ps.regs[0x40u] == 0xa0u && ps.regs[0xa0u] == 0x00u && ps.regs[0xa1u] == 0x04u, "DP 4-lane normal");
    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_DP_FLIP) == TB371FC_I2C_OK, "DP_FLIP");
    CHECK(ps.regs[0x40u] == 0xb0u && ps.regs[0xa0u] == 0x00u && ps.regs[0xa1u] == 0x04u, "DP 4-lane flip");
    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_DP_REMOVE) == TB371FC_I2C_OK, "DP_REMOVE");
    CHECK(ps.regs[0x40u] == 0x80u && ps.regs[0xa0u] == 0x02u && ps.regs[0xa1u] == 0x00u, "DP_REMOVE");

    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_USB_AND_DP) == TB371FC_I2C_OK, "USB_AND_DP");
    CHECK(ps.regs[0x40u] == 0xe0u && ps.regs[0x8du] == 0x01u && ps.regs[0x90u] == 0x01u &&
              ps.regs[0xa0u] == 0x00u && ps.regs[0xa1u] == 0x04u,
          "USB+DP normal");
    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_USB_AND_DP_FLIP) == TB371FC_I2C_OK, "USB_AND_DP_FLIP");
    CHECK(ps.regs[0x40u] == 0xf0u, "USB+DP flipped");
    ps.writes.clear();
    CHECK(tb371fc_ps5169_set_mode(&bus, TB371FC_PS5169_MODE_USB_AND_DP_REMOVE) == TB371FC_I2C_OK, "USB_AND_DP_REMOVE");
    CHECK(ps.writes.size() == 5u && ps.writes[0].first == 0x40u && ps.writes[1].first == 0xa0u &&
              ps.writes[2].first == 0x8du && ps.writes[3].first == 0x90u && ps.writes[4].first == 0xa1u &&
              ps.regs[0x40u] == 0x80u && ps.regs[0xa0u] == 0x02u && ps.regs[0x8du] == 0x00u &&
              ps.regs[0x90u] == 0x00u && ps.regs[0xa1u] == 0x00u,
          "USB+DP remove matches stock write order 0x40,0xa0,0x8d,0x90,0xa1");

    /* Foreign chip ID fails closed without issuing soft reset or writes. */
    ps.regs[0xacu] = 0x00u;
    ps.writes.clear();
    CHECK(tb371fc_ps5169_init_default(&bus) == TB371FC_I2C_ERR_PROTOCOL && ps.writes.empty(),
          "foreign PS5169 chip ID rejected before writing");
}

}  // namespace

int main() {
    test_tlmm_tile_map_and_board_sequencers();
    test_se15_coexistence_quad_tfa9894_and_nb7vpq904m();
    test_se19_dio4480_and_fsa4480();
    test_se9_ps5169_stock_sequences();
    if (g_failures != 0) {
        std::fprintf(stderr, "TB371FC TLMM/Peripherals suite FAILED (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("PASS: TB371FC SM8250 TLMM + Quad TFA9894 + PS5169 + NB7VPQ904M + DIO4480/FSA4480 suite (4/4 groups)\n");
    return 0;
}
