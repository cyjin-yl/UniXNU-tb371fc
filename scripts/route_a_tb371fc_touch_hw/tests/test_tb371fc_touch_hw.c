/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host simulation tests for SM8250 SPI14 Novatek NT36532/NT36532E read-only
 * hardware adaptation layer (tb371fc-mainline patches 0001-23, 0069, 0079, 0092).
 */
#include "../source/tb371fc_touch_hw.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct sim_touch_hw {
    /* GCC */
    uint32_t gcc_vote2;
    uint32_t gcc_rcg_cfg;
    uint32_t gcc_rcg_m;
    uint32_t gcc_rcg_n;
    uint32_t gcc_dfs_ctrl;
    uint32_t gcc_dfs_cfg[8];
    /* TLMM */
    uint32_t tlmm_spi_cfg[4];
    uint32_t tlmm_panel_cfg;
    uint32_t panel_id_gpio82;
    uint32_t irq_gpio68;
    uint32_t forbidden_reset_gpio38_writes;
    uint32_t forbidden_reset_gpio56_writes;
    uint32_t forbidden_reset_gpio69_writes;
    /* GENI SPI14 */
    uint32_t se_status;
    uint32_t se_m_irq;
    uint32_t se_tx_len;
    uint32_t se_rx_len;
    uint32_t se_clk_cfg;
    uint32_t se_word_len;
    uint32_t se_cpha;
    uint32_t se_cpol;
    uint32_t se_demux;
    uint8_t tx_buf[256];
    uint32_t tx_pos;
    uint8_t rx_buf[256];
    uint32_t rx_pos;
    uint32_t rx_total;
    /* Simulated Novatek NT36532 slave */
    uint32_t nvt_page;
    uint8_t trim_id[6];
    uint8_t enb_casc;
    uint8_t fw_info[36];
    uint8_t report_payload[TB371FC_TOUCH_PAYLOAD_BYTES];
    uint8_t host_cmd_status;
    uint8_t last_host_cmd;
    uint8_t last_host_arg;
    uint32_t host_cmd_ack_polls_left;
    uint32_t forbidden_eng_rst_writes;
    uint32_t forbidden_swrst_writes;
    uint32_t forbidden_fw_writes;
} sim_touch_hw_t;

static uint32_t sim_gcc_rd(void *ctx, uint32_t off) {
    sim_touch_hw_t *hw = (sim_touch_hw_t *)ctx;
    switch (off) {
    case TB371FC_TOUCH_GCC_VOTE: return hw->gcc_vote2;
    case TB371FC_TOUCH_M_AHB_CBCR:
    case TB371FC_TOUCH_S_AHB_CBCR:
    case TB371FC_TOUCH_S0_CBCR:
    case TB371FC_TOUCH_CORE_CBCR:
    case TB371FC_TOUCH_CORE_2X_CBCR:
        return ((hw->gcc_vote2 & TB371FC_TOUCH_GCC_VOTE_MASK) == TB371FC_TOUCH_GCC_VOTE_MASK)
            ? 0u : (1u << 31);
    case TB371FC_TOUCH_S0_RCG + 0x04u: return hw->gcc_rcg_cfg;
    case TB371FC_TOUCH_S0_RCG + 0x08u: return hw->gcc_rcg_m;
    case TB371FC_TOUCH_S0_RCG + 0x0cu: return hw->gcc_rcg_n;
    case TB371FC_TOUCH_S0_RCG + 0x14u: return hw->gcc_dfs_ctrl;
    default:
        if (off >= TB371FC_TOUCH_S0_RCG + 0x1cu && off < TB371FC_TOUCH_S0_RCG + 0x3cu && ((off - (TB371FC_TOUCH_S0_RCG + 0x1cu)) & 3u) == 0u) {
            return hw->gcc_dfs_cfg[(off - (TB371FC_TOUCH_S0_RCG + 0x1cu)) / 4u];
        }
        return 0u;
    }
}

static void sim_gcc_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_touch_hw_t *hw = (sim_touch_hw_t *)ctx;
    if (off == TB371FC_TOUCH_GCC_VOTE) {
        hw->gcc_vote2 = val;
    }
}

static uint32_t sim_tlmm_rd(void *ctx, uint32_t off) {
    sim_touch_hw_t *hw = (sim_touch_hw_t *)ctx;
    uint32_t panel_base = tb371fc_touch_tlmm_ctl(TB371FC_TOUCH_GPIO_PANEL_ID);
    uint32_t irq_base = tb371fc_touch_tlmm_ctl(TB371FC_TOUCH_GPIO_IRQ);
    if (off == panel_base) return hw->tlmm_panel_cfg;
    if (off == panel_base + 4u) return hw->panel_id_gpio82 & 1u;
    if (off == irq_base + 4u) return hw->irq_gpio68 & 1u;
    return 0u;
}

static void sim_tlmm_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_touch_hw_t *hw = (sim_touch_hw_t *)ctx;
    uint32_t rst_base = tb371fc_touch_tlmm_ctl(TB371FC_TOUCH_GPIO_RESET);
    if (off >= rst_base && off < rst_base + 0x1000u) {
        ++hw->forbidden_reset_gpio56_writes;
        return;
    }
    /* Guard BOTH shared display reset GPIO69 (0x45 hex) and decimal GPIO38 on all tiles! */
    const uint32_t gpio38_s = TB371FC_TOUCH_TILE_SOUTH + TB371FC_TOUCH_GPIO_SHARED_GUARD * TB371FC_TOUCH_GPIO_STRIDE;
    const uint32_t gpio38_n = TB371FC_TOUCH_TILE_NORTH + TB371FC_TOUCH_GPIO_SHARED_GUARD * TB371FC_TOUCH_GPIO_STRIDE;
    const uint32_t gpio69_s = TB371FC_TOUCH_TILE_SOUTH + TB371FC_TOUCH_GPIO_DISPLAY_RESET * TB371FC_TOUCH_GPIO_STRIDE;
    const uint32_t gpio69_n = TB371FC_TOUCH_TILE_NORTH + TB371FC_TOUCH_GPIO_DISPLAY_RESET * TB371FC_TOUCH_GPIO_STRIDE;
    if ((off >= gpio38_s && off < gpio38_s + TB371FC_TOUCH_GPIO_STRIDE) ||
        (off >= gpio38_n && off < gpio38_n + TB371FC_TOUCH_GPIO_STRIDE)) {
        ++hw->forbidden_reset_gpio38_writes;
        return;
    }
    if ((off >= gpio69_s && off < gpio69_s + TB371FC_TOUCH_GPIO_STRIDE) ||
        (off >= gpio69_n && off < gpio69_n + TB371FC_TOUCH_GPIO_STRIDE)) {
        ++hw->forbidden_reset_gpio69_writes;
        return;
    }
    uint32_t panel_base = tb371fc_touch_tlmm_ctl(TB371FC_TOUCH_GPIO_PANEL_ID);
    if (off == panel_base) {
        hw->tlmm_panel_cfg = val;
        return;
    }
    for (unsigned int i = 0u; i < 4u; ++i) {
        if (off == tb371fc_touch_tlmm_ctl(TB371FC_TOUCH_GPIO_SPI_FIRST + i)) {
            hw->tlmm_spi_cfg[i] = val;
            return;
        }
    }
}

static uint32_t sim_wrap_rd(void *ctx, uint32_t off) {
    (void)ctx;
    return (off == QUPV3_HW_VER_REG) ? 0x20050000u : 0u;
}

static void sim_wrap_wr(void *ctx, uint32_t off, uint32_t val) {
    (void)ctx; (void)off; (void)val;
}

static void sim_nvt_execute_xfer(sim_touch_hw_t *hw, uint32_t len, int has_rx) {
    assert(len >= 1u && len <= sizeof(hw->tx_buf));
    uint8_t cmd0 = hw->tx_buf[0];
    int is_write = (cmd0 & 0x80u) != 0u;
    uint8_t off7 = cmd0 & 0x7fu;

    if (is_write) {
        if (off7 == 0x7fu && len >= 3u) {
            hw->nvt_page = ((uint32_t)hw->tx_buf[1] << 15) | ((uint32_t)hw->tx_buf[2] << 7);
            return;
        }
        uint32_t full_addr = hw->nvt_page + off7;
        if (full_addr == TB371FC_TOUCH_ENG_RST_ADDR) {
            ++hw->forbidden_eng_rst_writes;
        } else if (full_addr == TB371FC_TOUCH_SWRST_N8_ADDR) {
            ++hw->forbidden_swrst_writes;
        } else if (full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532 + 0x50u ||
                   full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532E + 0x50u) {
            hw->last_host_cmd = (len >= 2u) ? hw->tx_buf[1] : 0u;
            hw->last_host_arg = (len >= 3u) ? hw->tx_buf[2] : 0u;
            hw->host_cmd_status = (hw->host_cmd_ack_polls_left > 0u) ? 0x01u : 0x00u;
        } else {
            ++hw->forbidden_fw_writes;
        }
        return;
    }

    if (!has_rx) return;
    memset(hw->rx_buf, 0, len);
    uint32_t full_addr = hw->nvt_page + off7;
    size_t dlen = (len >= 2u) ? (len - 2u) : 0u;
    if (full_addr == TB371FC_TOUCH_TRIM_ADDR && dlen <= 6u) {
        memcpy(hw->rx_buf + 2u, hw->trim_id, dlen);
    } else if (full_addr == TB371FC_TOUCH_ENB_CASC_ADDR && dlen >= 1u) {
        hw->rx_buf[2] = hw->enb_casc;
    } else if ((full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532 + 0x78u ||
                full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532E + 0x78u) &&
               dlen <= sizeof(hw->fw_info)) {
        memcpy(hw->rx_buf + 2u, hw->fw_info, dlen);
    } else if ((full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532 + 0x50u ||
                full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532E + 0x50u) &&
               dlen >= 1u) {
        if (hw->host_cmd_ack_polls_left > 0u) {
            --hw->host_cmd_ack_polls_left;
            hw->rx_buf[2] = (hw->host_cmd_ack_polls_left == 0u) ? 0x00u : 0x01u;
        } else {
            hw->rx_buf[2] = hw->host_cmd_status;
        }
    } else if ((full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532 ||
                full_addr == TB371FC_TOUCH_EVENT_BUF_NT36532E) &&
               dlen <= TB371FC_TOUCH_PAYLOAD_BYTES) {
        memcpy(hw->rx_buf + 2u, hw->report_payload, dlen);
    }
    hw->rx_pos = 0u;
    hw->rx_total = len;
}

static uint32_t sim_spi_rd(void *ctx, uint32_t off) {
    sim_touch_hw_t *hw = (sim_touch_hw_t *)ctx;
    switch (off) {
    case GENI_FW_REVISION_RO: return (GENI_PROTO_SPI << GENI_FW_PROTO_SHIFT) | 0x01u;
    case SE_HW_PARAM_0: return (16u << 16) | (32u << 24); /* 16 words x 32 bits */
    case GENI_IF_DISABLE_RO: return 0u;
    case SE_GENI_STATUS: return hw->se_status;
    case SE_GENI_M_IRQ_STATUS: return hw->se_m_irq;
    case SE_GENI_TX_FIFO_STATUS: return 0u;
    case SE_GENI_RX_FIFO_STATUS: {
        uint32_t rem = (hw->rx_pos < hw->rx_total) ? (hw->rx_total - hw->rx_pos) : 0u;
        if (rem == 0u) return 0u;
        uint32_t words = (rem + 3u) / 4u;
        uint32_t last_bytes = rem % 4u;
        uint32_t last_flag = (rem <= 4u) ? (1u << 31) : 0u;
        return words | last_flag | ((last_bytes & 7u) << 28);
    }
    case SE_GENI_RX_FIFOn: {
        uint32_t w = 0u;
        for (unsigned int b = 0u; b < 4u && hw->rx_pos < hw->rx_total; ++b) {
            w |= (uint32_t)hw->rx_buf[hw->rx_pos++] << (8u * b);
        }
        return w;
    }
    default: return 0u;
    }
}

static void sim_spi_wr(void *ctx, uint32_t off, uint32_t val) {
    sim_touch_hw_t *hw = (sim_touch_hw_t *)ctx;
    switch (off) {
    case GENI_SER_M_CLK_CFG: hw->se_clk_cfg = val; break;
    case SE_SPI_WORD_LEN: hw->se_word_len = val; break;
    case SE_SPI_CPHA: hw->se_cpha = val; break;
    case SE_SPI_CPOL: hw->se_cpol = val; break;
    case SE_SPI_DEMUX_SEL: hw->se_demux = val; break;
    case SE_SPI_TX_TRANS_LEN: hw->se_tx_len = val; break;
    case SE_SPI_RX_TRANS_LEN: hw->se_rx_len = val; break;
    case SE_GENI_M_IRQ_CLEAR: hw->se_m_irq &= ~val; break;
    case SE_GENI_M_CMD0: {
        uint32_t opcode = (val >> GENI_M_OPCODE_SHIFT) & 0x1fu;
        hw->tx_pos = 0u;
        hw->rx_pos = 0u;
        hw->rx_total = 0u;
        hw->se_status = GENI_STATUS_M_ACTIVE;
        hw->se_m_irq = GENI_M_TX_FIFO_WATERMARK;
        if (opcode == GENI_M_CMD_RX_ONLY) {
            hw->se_m_irq = GENI_M_CMD_DONE;
            hw->se_status = 0u;
        }
        break;
    }
    case SE_GENI_TX_FIFOn: {
        for (unsigned int b = 0u; b < 4u && hw->tx_pos < hw->se_tx_len; ++b) {
            hw->tx_buf[hw->tx_pos++] = (uint8_t)((val >> (8u * b)) & 0xffu);
        }
        if (hw->tx_pos >= hw->se_tx_len) {
            sim_nvt_execute_xfer(hw, hw->se_tx_len, hw->se_rx_len > 0u);
            hw->se_status = 0u;
            hw->se_m_irq = GENI_M_CMD_DONE | (hw->rx_total > 0u ? GENI_M_RX_FIFO_LAST : 0u);
        }
        break;
    }
    default: break;
    }
}

static void sim_delay(void *ctx, unsigned int us) {
    (void)ctx; (void)us;
}

static void fill_checksum(uint8_t payload[TB371FC_TOUCH_PAYLOAD_BYTES]) {
    uint8_t sum = 0u;
    for (unsigned int i = 0u; i < 64u; ++i) {
        sum = (uint8_t)(sum + payload[i]);
    }
    payload[64] = (uint8_t)(0u - sum);
}

static void set_slot(uint8_t payload[TB371FC_TOUCH_PAYLOAD_BYTES], unsigned int slot,
                     uint8_t id, uint8_t state, uint16_t x, uint16_t y,
                     uint8_t width, uint8_t pressure) {
    unsigned int pos = 6u * slot;
    payload[pos + 0u] = (uint8_t)((id << 3) | (state & 7u));
    payload[pos + 1u] = (uint8_t)(x >> 8);
    payload[pos + 2u] = (uint8_t)(x & 0xffu);
    payload[pos + 3u] = (uint8_t)(y >> 8);
    payload[pos + 4u] = (uint8_t)(y & 0xffu);
    payload[pos + 5u] = width;
    payload[98u + slot] = pressure;
}

static void init_sim(sim_touch_hw_t *hw, uint32_t panel_id, uint8_t is_e) {
    memset(hw, 0, sizeof(*hw));
    hw->gcc_vote2 = (1u << 5); /* Pre-existing SE15 vote bit must be preserved! */
    hw->gcc_rcg_cfg = 0u;      /* 19.2 MHz CXO */
    hw->panel_id_gpio82 = panel_id;
    hw->irq_gpio68 = 1u;
    hw->trim_id[0] = is_e ? 0x0eu : 0x05u;
    hw->trim_id[3] = 0x32u;
    hw->trim_id[4] = 0x65u;
    hw->trim_id[5] = 0x03u;
    hw->enb_casc = 0x00u;      /* bit 0 clear => cascade chip */
    /* Valid live firmware info block: b[0] + b[1] == 0xff */
    hw->fw_info[0] = 0x67u;
    hw->fw_info[1] = 0x98u;
    hw->fw_info[2] = 36u;
    hw->fw_info[3] = 56u;
    hw->fw_info[4] = (uint8_t)(18400u >> 8);
    hw->fw_info[5] = (uint8_t)(18400u & 0xffu);
    hw->fw_info[6] = (uint8_t)(29440u >> 8);
    hw->fw_info[7] = (uint8_t)(29440u & 0xffu);
    hw->fw_info[34] = 0x68u;
    hw->fw_info[35] = 0x60u;
}

static tb371fc_touch_hw_config_t make_cfg(sim_touch_hw_t *hw) {
    tb371fc_touch_hw_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.gcc = (tb371fc_touch_mmio_ops_t){hw, sim_gcc_rd, sim_gcc_wr, sim_delay};
    cfg.tlmm = (tb371fc_touch_mmio_ops_t){hw, sim_tlmm_rd, sim_tlmm_wr, sim_delay};
    cfg.spi_se = (tb371fc_touch_mmio_ops_t){hw, sim_spi_rd, sim_spi_wr, sim_delay};
    cfg.spi_wrap = (tb371fc_touch_mmio_ops_t){hw, sim_wrap_rd, sim_wrap_wr, sim_delay};
    cfg.poll_budget = 32u;
    return cfg;
}

int main(void) {
    /* 1. BOE panel (GPIO82=0) + NT36532E cascade: read-only probe, ZERO reset/FW writes! */
    sim_touch_hw_t hw;
    tb371fc_touch_hw_t dev;
    init_sim(&hw, TB371FC_TOUCH_PANEL_BOE, 1u);
    tb371fc_touch_hw_config_t cfg = make_cfg(&hw);
    assert(tb371fc_touch_hw_init_readonly(&dev, &cfg) == TB371FC_TOUCH_HW_OK);
    assert(dev.panel_vendor == TB371FC_TOUCH_PANEL_BOE);
    assert(strcmp(tb371fc_touch_hw_panel_firmware_name(dev.panel_vendor),
                  "lenovo/tb371fc/novatek_ts_fw_boe_6.bin") == 0);
    assert(dev.is_nt36532e == 1u && dev.cascade == 1u);
    assert(dev.event_buf_addr == TB371FC_TOUCH_EVENT_BUF_NT36532E);
    assert(dev.selected_spi_hz == 9600000u);
    assert(dev.fw_info.valid == 1u && dev.fw_info.pid == 0x6068u);
    assert(dev.fw_info.abs_x_max == 18400u && dev.fw_info.abs_y_max == 29440u);
    /* Verify GCC preserved pre-existing bit 5 and configured TLMM GPIO40..43 qup14 6mA. */
    assert((hw.gcc_vote2 & (1u << 5)) != 0u);
    assert((hw.gcc_vote2 & TB371FC_TOUCH_GCC_VOTE_MASK) == TB371FC_TOUCH_GCC_VOTE_MASK);
    for (int i = 0; i < 4; ++i) {
        assert(hw.tlmm_spi_cfg[i] == ((TB371FC_TOUCH_QUP14_FUNC << 2) | (TB371FC_TOUCH_DRIVE_6MA << 6)));
    }
    /* HARD SAFETY INVARIANTS: ZERO reset GPIO56, ZERO ENG_RST, ZERO SWRST, ZERO FW writes! */
    assert(hw.forbidden_reset_gpio56_writes == 0u);
    assert(hw.forbidden_eng_rst_writes == 0u);
    assert(hw.forbidden_swrst_writes == 0u);
    assert(hw.forbidden_fw_writes == 0u);

    /* 2. Tianma panel (GPIO82=1) + NT36532 cascade + patch 0079 inverted-X / swapped-X-Y corners. */
    init_sim(&hw, TB371FC_TOUCH_PANEL_TIANMA, 0u);
    cfg = make_cfg(&hw);
    assert(tb371fc_touch_hw_init_readonly(&dev, &cfg) == TB371FC_TOUCH_HW_OK);
    assert(dev.panel_vendor == TB371FC_TOUCH_PANEL_TIANMA);
    assert(strcmp(tb371fc_touch_hw_panel_firmware_name(dev.panel_vendor),
                  "lenovo/tb371fc/novatek_ts_tm_fw_6.bin") == 0);
    assert(dev.event_buf_addr == TB371FC_TOUCH_EVENT_BUF_NT36532);

    /* Place 3 contacts: portrait (0,0), (18400,29440), (9200,14720) + active stylus. */
    memset(hw.report_payload, 0, sizeof(hw.report_payload));
    set_slot(hw.report_payload, 0u, 1u, 1u, 0u, 0u, 4u, 50u);
    set_slot(hw.report_payload, 1u, 2u, 2u, 18400u, 29440u, 8u, 90u);
    set_slot(hw.report_payload, 2u, 3u, 1u, 9200u, 14720u, 6u, 70u);
    /* Active passive-pen stylus block at report[66..78] => payload[65..77] */
    hw.report_payload[65] = 0x01u; /* format id */
    hw.report_payload[66] = (uint8_t)(9200u >> 8);
    hw.report_payload[67] = (uint8_t)(9200u & 0xffu);
    hw.report_payload[68] = (uint8_t)(14720u >> 8);
    hw.report_payload[69] = (uint8_t)(14720u & 0xffu);
    hw.report_payload[70] = 0x04u; /* pressure 1024, big endian */
    hw.report_payload[71] = 0x00u;
    hw.report_payload[72] = (uint8_t)(-15);
    hw.report_payload[73] = 20u;
    hw.report_payload[76] = 0x03u; /* btn1 + btn2 */
    hw.report_payload[77] = 85u;   /* battery 85% */
    fill_checksum(hw.report_payload);

    tb371fc_touch_hw_sample_t sample;
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_OK && sample.count == 3u);
    /* Portrait (0,0) => Landscape X=0, Y=1839 (inverted X, swapped X/Y per patch 0079) */
    assert(sample.contacts[0].landscape_px_x == 0u && sample.contacts[0].landscape_px_y == 1839u);
    /* Portrait (18400,29440) => Landscape X=2943, Y=0 */
    assert(sample.contacts[1].landscape_px_x == 2943u && sample.contacts[1].landscape_px_y == 0u);
    /* Portrait (9200,14720) => Landscape X=1472, Y=920 */
    assert(sample.contacts[2].landscape_px_x == 1472u && sample.contacts[2].landscape_px_y == 920u);
    /* The pen has the units of the fingers (super-resolution 10) */
    assert(sample.stylus.present == 1u && sample.stylus.pressure == 1024u);
    assert(sample.stylus.landscape_px_x == 1472u && sample.stylus.landscape_px_y == 920u);
    assert(sample.stylus.btn1 == 1u && sample.stylus.btn2 == 1u && sample.stylus.battery == 85u);
    assert(sample.stylus.tilt_x == -15 && sample.stylus.tilt_y == 20);

    /* 3. Patch 0069: damaged checksum dropped; NVT_DPR_SWITCH pen control recognized cleanly. */
    hw.report_payload[64] ^= 0x01u;
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_INVALID && sample.count == 0u);

    memset(hw.report_payload, 0, sizeof(hw.report_payload));
    hw.report_payload[0] = (uint8_t)(30u << 3) | 1u; /* id=30 */
    hw.report_payload[1] = 5u;
    hw.report_payload[2] = TB371FC_TOUCH_PEN_MODE_ENTERED;
    fill_checksum(hw.report_payload);
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_PEN_CONTROL);
    assert(sample.pen_control_valid == 1u && sample.pen_mode == TB371FC_TOUCH_PEN_MODE_ENTERED);

    /* 4. Patch 0069 & 0092: opt-in charger, orientation, and edge-filter host commands. */
    assert(tb371fc_touch_hw_set_charger(&dev, 1) == TB371FC_TOUCH_HW_OK);
    assert(hw.last_host_cmd == TB371FC_NVT_CMD_CHARGER_ON);
    assert(tb371fc_touch_hw_set_charger(&dev, 0) == TB371FC_TOUCH_HW_OK);
    assert(hw.last_host_cmd == TB371FC_NVT_CMD_CHARGER_OFF);

    hw.host_cmd_ack_polls_left = 2u;
    assert(tb371fc_touch_hw_set_orientation(&dev, 270) == TB371FC_TOUCH_HW_OK);
    assert(hw.last_host_cmd == TB371FC_NVT_CMD_EDGE_REJECT_270);
    assert(tb371fc_touch_hw_set_orientation(&dev, 45) == TB371FC_TOUCH_HW_ERR_INVAL);

    hw.host_cmd_ack_polls_left = 1u;
    assert(tb371fc_touch_hw_set_edge_filter(&dev, 3) == TB371FC_TOUCH_HW_OK);
    assert(hw.last_host_cmd == TB371FC_NVT_CMD_EDGE_FILTER && hw.last_host_arg == 3u);
    assert(tb371fc_touch_hw_set_edge_filter(&dev, 4) == TB371FC_TOUCH_HW_ERR_INVAL);

    /* 5. Real-hardware Tianma trim (20 00 00 32 65 03) + DFS + 10-finger zero-alloc HID bridge! */
    init_sim(&hw, TB371FC_TOUCH_PANEL_TIANMA, 0u);
    hw.trim_id[0] = 0x20u; hw.trim_id[1] = 0x00u; hw.trim_id[2] = 0x00u;
    hw.trim_id[3] = 0x32u; hw.trim_id[4] = 0x65u; hw.trim_id[5] = 0x03u;
    hw.gcc_dfs_ctrl = 1u;
    hw.gcc_dfs_cfg[0] = (1u << 8) | 19u; /* 600 MHz * 2 / 20 = 60 MHz -> div 7 = 8.57 MHz */
    hw.gcc_dfs_cfg[1] = (1u << 8) | 19u; /* 60 MHz -> div 7 = 8.57 MHz */
    hw.gcc_dfs_cfg[2] = 0u;              /* 19.2 MHz CXO -> div 2 = 9.6 MHz (best <= 9.6 MHz) */
    cfg = make_cfg(&hw);
    assert(tb371fc_touch_hw_init_readonly(&dev, &cfg) == TB371FC_TOUCH_HW_OK);
    assert(dev.panel_vendor == TB371FC_TOUCH_PANEL_TIANMA);
    assert(dev.is_nt36532e == 0u && dev.event_buf_addr == TB371FC_TOUCH_EVENT_BUF_NT36532);
    assert(dev.selected_clk_level == 2u && dev.selected_spi_hz == 9600000u);

    tb371fc_touch_hid_bridge_t bridge;
    tb371fc_touch_hid_bridge_init(&bridge);
    uint8_t hid_rep[TB371FC_TOUCH_HID_REPORT_BYTES];
    uint8_t emitted = 0u;

    /* 5a. 10 simultaneous fingers (IDs 1..10) -> all 10 decoded & packed into 62-byte Report ID 3. */
    memset(hw.report_payload, 0, sizeof(hw.report_payload));
    for (unsigned int f = 0u; f < 10u; ++f) {
        uint16_t nx = (uint16_t)(f * 2000u);
        uint16_t ny = (uint16_t)(f * 3200u);
        set_slot(hw.report_payload, f, (uint8_t)(f + 1u), (f & 1u) ? 2u : 1u,
                 nx, ny, (uint8_t)(4u + f), (uint8_t)(40u + f * 5u));
    }
    fill_checksum(hw.report_payload);
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_OK && sample.count == 10u);
    assert(tb371fc_touch_hid_bridge_encode(&bridge, &sample, hid_rep, &emitted) == TB371FC_TOUCH_HW_OK);
    assert(emitted == 1u && hid_rep[0] == TB371FC_TOUCH_HID_REPORT_ID && hid_rep[61] == 10u);
    assert(bridge.max_concurrent_fingers == 10u && bridge.multi_finger_frames == 1u && bridge.lift_events == 0u);
    for (unsigned int f = 0u; f < 10u; ++f) {
        const uint8_t *slot_p = hid_rep + 1u + f * 6u;
        assert(slot_p[0] == TB371FC_TOUCH_HID_FLAG_TIP_DOWN && slot_p[1] == (uint8_t)(f + 1u));
    }
    /* Verify sample -> Tb371fcTouchFrame conversion preserves all 10 contacts. */
    Tb371fcTouchFrame frame_out;
    assert(tb371fc_touch_hw_sample_to_frame(&sample, &frame_out) == TB371FC_TOUCH_HW_OK);
    assert(frame_out.count == 10u && frame_out.contacts[9].id == 10u && frame_out.contacts[9].x == 18000u);

    /* 5b. Lift IDs 2, 5, 9 with slot compaction -> 7 down + 3 explicit Tip-Up by ID (total 10 slots). */
    memset(hw.report_payload, 0, sizeof(hw.report_payload));
    unsigned int packed = 0u;
    for (unsigned int f = 0u; f < 10u; ++f) {
        uint8_t id = (uint8_t)(f + 1u);
        if (id == 2u || id == 5u || id == 9u) continue;
        set_slot(hw.report_payload, packed++, id, 2u,
                 (uint16_t)(f * 2000u), (uint16_t)(f * 3200u), 6u, 50u);
    }
    fill_checksum(hw.report_payload);
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_OK && sample.count == 7u);
    assert(tb371fc_touch_hid_bridge_encode(&bridge, &sample, hid_rep, &emitted) == TB371FC_TOUCH_HW_OK);
    assert(emitted == 1u && hid_rep[61] == 10u && bridge.lift_events == 3u);
    assert(hid_rep[1u + 7u * 6u + 0u] == TB371FC_TOUCH_HID_FLAG_TIP_UP && hid_rep[1u + 7u * 6u + 1u] == 2u);
    assert(hid_rep[1u + 8u * 6u + 0u] == TB371FC_TOUCH_HID_FLAG_TIP_UP && hid_rep[1u + 8u * 6u + 1u] == 5u);
    assert(hid_rep[1u + 9u * 6u + 0u] == TB371FC_TOUCH_HID_FLAG_TIP_UP && hid_rep[1u + 9u * 6u + 1u] == 9u);

    /* 5c. Floating MISO all-0xFF damaged report -> dropped cleanly, held 7 fingers untouched! */
    memset(hw.report_payload, 0xff, sizeof(hw.report_payload));
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_INVALID);
    assert(tb371fc_touch_hid_bridge_encode(&bridge, &sample, hid_rep, &emitted) == TB371FC_TOUCH_HW_OK);
    assert(emitted == 0u && bridge.dropped_frames == 1u);

    /* 5d. ESD watchdog recovery frame (0xFD x 6) -> releases all 7 remaining held fingers cleanly! */
    memset(hw.report_payload, 0, sizeof(hw.report_payload));
    memset(hw.report_payload, 0xfdu, 6u);
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_RECOVERY && sample.recovery_kind == 2u);
    assert(tb371fc_touch_hid_bridge_encode(&bridge, &sample, hid_rep, &emitted) == TB371FC_TOUCH_HW_OK);
    assert(emitted == 1u && hid_rep[61] == 7u && bridge.recovery_frames == 1u && bridge.lift_events == 10u);
    for (unsigned int s = 0u; s < 7u; ++s) {
        assert(hid_rep[1u + s * 6u + 0u] == TB371FC_TOUCH_HID_FLAG_TIP_UP);
    }

    /* 5e. Subsequent all-zero idle frame emits nothing (no spurious empty reports). */
    memset(hw.report_payload, 0, sizeof(hw.report_payload));
    fill_checksum(hw.report_payload);
    assert(tb371fc_touch_hw_poll_report(&dev, &sample) == TB371FC_TOUCH_HW_OK);
    assert(sample.decode_status == TB371FC_TOUCH_DECODE_OK && sample.count == 0u);
    assert(tb371fc_touch_hid_bridge_encode(&bridge, &sample, hid_rep, &emitted) == TB371FC_TOUCH_HW_OK);
    assert(emitted == 0u);

    /* Final hard safety invariant re-check across entire test run! */
    assert(hw.forbidden_reset_gpio38_writes == 0u);
    assert(hw.forbidden_reset_gpio56_writes == 0u);
    assert(hw.forbidden_reset_gpio69_writes == 0u);
    assert(hw.forbidden_eng_rst_writes == 0u);
    assert(hw.forbidden_swrst_writes == 0u);
    assert(hw.forbidden_fw_writes == 0u);

    puts("PASS: TB371FC SPI14 Novatek NT36532 read-only hardware alignment suite");
    return 0;
}
