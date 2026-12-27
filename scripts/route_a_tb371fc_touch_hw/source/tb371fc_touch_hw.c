/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, read-only & display-safe SM8250 SPI14 Novatek NT36532/NT36532E
 * touch hardware adaptation layer for Lenovo TB371FC.
 */
#include "tb371fc_touch_hw.h"

#if defined(XNU_ROUTE_A_TB371FC_TOUCH_HW) && XNU_ROUTE_A_TB371FC_TOUCH_HW

#include <string.h>

#define NVT_EVENT_HOST_CMD 0x50u
#define NVT_EVENT_FWINFO   0x78u
#define NVT_FWINFO_BYTES   36u

static uint32_t geni_rd(void *ctx, uint32_t reg) {
    const tb371fc_touch_mmio_ops_t *ops = (const tb371fc_touch_mmio_ops_t *)ctx;
    return ops->read32(ops->ctx, reg);
}

static void geni_wr(void *ctx, uint32_t reg, uint32_t val) {
    const tb371fc_touch_mmio_ops_t *ops = (const tb371fc_touch_mmio_ops_t *)ctx;
    ops->write32(ops->ctx, reg, val);
}

static void geni_delay(void *ctx, unsigned int us) {
    const tb371fc_touch_mmio_ops_t *ops = (const tb371fc_touch_mmio_ops_t *)ctx;
    if (ops->delay_us != NULL) {
        ops->delay_us(ops->ctx, us);
    }
}

static uint64_t rcg_rate_hz(uint32_t cfg, uint32_t m, uint32_t n) {
    unsigned int src = (cfg >> 8) & 7u;
    unsigned int hid = cfg & 31u;
    unsigned int mode = (cfg >> 12) & 3u;
    uint64_t hz = (src == 0u) ? 19200000ULL
                : (src == 1u) ? 600000000ULL
                : (src == 6u) ? 300000000ULL
                              : 0ULL;
    if (hid != 0u) {
        hz = (hz * 2ULL) / (hid + 1u);
    }
    if (mode != 0u) {
        m &= 0xffffu;
        n = ((~n) & 0xffffu) + m;
        if (n == 0u) return 0ULL;
        hz = (hz * m) / n;
    }
    return hz;
}

static tb371fc_touch_hw_status_t nvt_set_page_ro(tb371fc_touch_hw_t *dev, uint32_t addr) {
    dev->tx_scratch[0] = 0xffu | 0x80u;
    dev->tx_scratch[1] = (uint8_t)((addr >> 15) & 0xffu);
    dev->tx_scratch[2] = (uint8_t)((addr >> 7) & 0xffu);
    return geni_spi_transfer(&dev->spi, dev->tx_scratch, NULL, 3u, 0u) == 0
        ? TB371FC_TOUCH_HW_OK : TB371FC_TOUCH_HW_ERR_IO;
}

static tb371fc_touch_hw_status_t nvt_read_mem(
    tb371fc_touch_hw_t *dev,
    uint32_t addr,
    uint8_t *out,
    size_t len) {
    if (len == 0u || len > sizeof(dev->tx_scratch) - 2u) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    tb371fc_touch_hw_status_t st = nvt_set_page_ro(dev, addr);
    if (st != TB371FC_TOUCH_HW_OK) {
        return st;
    }
    memset(dev->tx_scratch, 0, len + 2u);
    memset(dev->rx_scratch, 0, len + 2u);
    dev->tx_scratch[0] = (uint8_t)(addr & 0x7fu);
    if (geni_spi_transfer(&dev->spi, dev->tx_scratch, dev->rx_scratch, len + 2u, 0u) != 0) {
        return TB371FC_TOUCH_HW_ERR_IO;
    }
    memcpy(out, dev->rx_scratch + 2u, len);
    return TB371FC_TOUCH_HW_OK;
}

static tb371fc_touch_hw_status_t nvt_write_host_cmd(
    tb371fc_touch_hw_t *dev,
    uint8_t cmd,
    int has_arg,
    uint8_t arg,
    int wait_ack) {
    if (dev == NULL || !dev->initialized) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    const uint32_t reg_addr = dev->event_buf_addr + NVT_EVENT_HOST_CMD;
    tb371fc_touch_hw_status_t st = nvt_set_page_ro(dev, reg_addr);
    if (st != TB371FC_TOUCH_HW_OK) {
        return st;
    }

    const size_t xlen = has_arg ? 3u : 2u;
    const unsigned int retries = wait_ack ? 5u : 1u;
    for (unsigned int attempt = 0u; attempt < retries; ++attempt) {
        dev->tx_scratch[0] = (uint8_t)((reg_addr & 0x7fu) | 0x80u);
        dev->tx_scratch[1] = cmd;
        dev->tx_scratch[2] = arg;
        if (geni_spi_transfer(&dev->spi, dev->tx_scratch, NULL, xlen, 0u) != 0) {
            return TB371FC_TOUCH_HW_ERR_IO;
        }
        if (!wait_ack) {
            return TB371FC_TOUCH_HW_OK;
        }
        for (unsigned int poll = 0u; poll < 4u; ++poll) {
            if (dev->cfg.spi_se.delay_us != NULL) {
                dev->cfg.spi_se.delay_us(dev->cfg.spi_se.ctx, 5000u);
            }
            uint8_t status = 0xffu;
            st = nvt_read_mem(dev, reg_addr, &status, 1u);
            if (st != TB371FC_TOUCH_HW_OK) {
                return st;
            }
            if (status == 0x00u) {
                return TB371FC_TOUCH_HW_OK;
            }
        }
    }
    return TB371FC_TOUCH_HW_ERR_TIMEOUT;
}

const char *tb371fc_touch_hw_panel_firmware_name(uint8_t panel_vendor) {
    return (panel_vendor == TB371FC_TOUCH_PANEL_TIANMA)
        ? "lenovo/tb371fc/novatek_ts_tm_fw_6.bin"
        : "lenovo/tb371fc/novatek_ts_fw_boe_6.bin";
}

tb371fc_touch_hw_status_t tb371fc_touch_hw_init_readonly(
    tb371fc_touch_hw_t *dev,
    const tb371fc_touch_hw_config_t *cfg) {
    if (dev == NULL || cfg == NULL ||
        cfg->gcc.read32 == NULL || cfg->gcc.write32 == NULL ||
        cfg->tlmm.read32 == NULL || cfg->tlmm.write32 == NULL ||
        cfg->spi_se.read32 == NULL || cfg->spi_se.write32 == NULL ||
        cfg->spi_wrap.read32 == NULL) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }

    memset(dev, 0, sizeof(*dev));
    dev->cfg = *cfg;
    if (dev->cfg.poll_budget == 0u) {
        dev->cfg.poll_budget = 256u;
    }

    /* 1. Read Panel-ID GPIO82 (0=BOE, 1=Tianma) & IRQ GPIO68 (NEVER touch GPIO56 reset!). */
    {
        uint32_t panel_off = tb371fc_touch_tlmm_ctl(TB371FC_TOUCH_GPIO_PANEL_ID);
        uint32_t irq_off = tb371fc_touch_tlmm_ctl(TB371FC_TOUCH_GPIO_IRQ);
        uint32_t panel_cfg = cfg->tlmm.read32(cfg->tlmm.ctx, panel_off + 0x00u);
        /* Ensure input mode without altering unrelated bits. */
        cfg->tlmm.write32(cfg->tlmm.ctx, panel_off + 0x00u, panel_cfg & ~((15u << 2) | (1u << 9)));
        dev->panel_vendor = (uint8_t)(cfg->tlmm.read32(cfg->tlmm.ctx, panel_off + 0x04u) & 1u);
        dev->irq_asserted = (uint8_t)(cfg->tlmm.read32(cfg->tlmm.ctx, irq_off + 0x04u) & 1u);
    }

    /* 2. Enable GCC Wrapper-2 S0 clocks (preserving all other vote bits). */
    {
        uint32_t vote = cfg->gcc.read32(cfg->gcc.ctx, TB371FC_TOUCH_GCC_VOTE);
        cfg->gcc.write32(cfg->gcc.ctx, TB371FC_TOUCH_GCC_VOTE, vote | TB371FC_TOUCH_GCC_VOTE_MASK);
        int clks_ready = 0;
        for (uint32_t poll = 0u; poll < dev->cfg.poll_budget; ++poll) {
            uint32_t m_ahb = cfg->gcc.read32(cfg->gcc.ctx, TB371FC_TOUCH_M_AHB_CBCR);
            uint32_t s_ahb = cfg->gcc.read32(cfg->gcc.ctx, TB371FC_TOUCH_S_AHB_CBCR);
            uint32_t s0 = cfg->gcc.read32(cfg->gcc.ctx, TB371FC_TOUCH_S0_CBCR);
            uint32_t core = cfg->gcc.read32(cfg->gcc.ctx, TB371FC_TOUCH_CORE_CBCR);
            uint32_t core2x = cfg->gcc.read32(cfg->gcc.ctx, TB371FC_TOUCH_CORE_2X_CBCR);
            int ahb_ok = (((m_ahb & (1u << 31)) == 0u) || ((m_ahb & 2u) != 0u)) &&
                         (((s_ahb & (1u << 31)) == 0u) || ((s_ahb & 2u) != 0u));
            if (ahb_ok && ((s0 & (1u << 31)) == 0u) &&
                ((core & (1u << 31)) == 0u) && ((core2x & (1u << 31)) == 0u)) {
                clks_ready = 1;
                break;
            }
            if (cfg->gcc.delay_us != NULL) {
                cfg->gcc.delay_us(cfg->gcc.ctx, 1u);
            }
        }
        if (!clks_ready) {
            return TB371FC_TOUCH_HW_ERR_TIMEOUT;
        }
    }

    /* 3. Configure TLMM GPIO40..43 for QUP14 SPI (func 1, 6 mA, bias disable). */
    for (unsigned int g = TB371FC_TOUCH_GPIO_SPI_FIRST;
         g < TB371FC_TOUCH_GPIO_SPI_FIRST + TB371FC_TOUCH_GPIO_SPI_COUNT; ++g) {
        uint32_t off = tb371fc_touch_tlmm_ctl(g);
        cfg->tlmm.write32(
            cfg->tlmm.ctx, off + 0x00u,
            (TB371FC_TOUCH_QUP14_FUNC << 2) | (TB371FC_TOUCH_DRIVE_6MA << 6));
    }

    /* 4. Initialize GENI SPI14 in pure PIO polling mode, SPI_MODE_0, CS0, <= 9.6 MHz. */
    dev->spi.se.ctx = &dev->cfg.spi_se;
    dev->spi.se.rd = geni_rd;
    dev->spi.se.wr = geni_wr;
    dev->spi.se.delay_us = geni_delay;
    dev->spi.wrapper.ctx = &dev->cfg.spi_wrap;
    dev->spi.wrapper.rd = geni_rd;
    dev->spi.wrapper.wr = geni_wr;
    dev->spi.wrapper.delay_us = geni_delay;
    dev->spi.poll_limit = 200000u;
    dev->spi.poll_only = 2;
    dev->spi.allow_fifo_disabled = 1;

    if (geni_spi_init(&dev->spi) != 0) {
        return TB371FC_TOUCH_HW_ERR_NODEV;
    }

    /* Select highest valid clock rate <= 9.6 MHz from GCC Wrapper-2 S0 RCG (supports DFS table). */
    const uint32_t dfs_ctrl = cfg->gcc.read32(cfg->gcc.ctx, TB371FC_TOUCH_S0_RCG + 0x14u);
    const unsigned int dfs_enabled = (dfs_ctrl & 1u) != 0u ? 1u : 0u;
    const unsigned int oversamp = dev->spi.oversampling ? dev->spi.oversampling : 1u;
    uint64_t best_src_hz = 0ULL;
    uint32_t best_spi_hz = 0u;
    uint32_t best_level = 0u;
    const unsigned int levels = dfs_enabled ? 8u : 1u;
    for (unsigned int lvl = 0u; lvl < levels; ++lvl) {
        const uint32_t off_cfg = dfs_enabled ? (TB371FC_TOUCH_S0_RCG + 0x1cu + 4u * lvl) : (TB371FC_TOUCH_S0_RCG + 0x04u);
        const uint32_t off_m   = dfs_enabled ? (TB371FC_TOUCH_S0_RCG + 0x5cu + 4u * lvl) : (TB371FC_TOUCH_S0_RCG + 0x08u);
        const uint32_t off_n   = dfs_enabled ? (TB371FC_TOUCH_S0_RCG + 0x9cu + 4u * lvl) : (TB371FC_TOUCH_S0_RCG + 0x0cu);
        const uint64_t hz = rcg_rate_hz(
            cfg->gcc.read32(cfg->gcc.ctx, off_cfg),
            cfg->gcc.read32(cfg->gcc.ctx, off_m),
            cfg->gcc.read32(cfg->gcc.ctx, off_n));
        if (hz == 0ULL) continue;
        const uint64_t denom = (uint64_t)oversamp * (uint64_t)TB371FC_TOUCH_SPI_MAX_HZ;
        uint64_t div = (hz + denom - 1ULL) / denom;
        if (div == 0ULL) div = 1ULL;
        if (div > 0xfffULL) continue;
        const uint32_t actual = (uint32_t)(hz / ((uint64_t)oversamp * div));
        if (actual > best_spi_hz && actual <= TB371FC_TOUCH_SPI_MAX_HZ) {
            best_spi_hz = actual;
            best_src_hz = hz;
            best_level = lvl;
        }
    }
    if (best_src_hz == 0ULL) {
        best_src_hz = 19200000ULL;
        const uint64_t denom = (uint64_t)oversamp * (uint64_t)TB371FC_TOUCH_SPI_MAX_HZ;
        uint64_t div = (best_src_hz + denom - 1ULL) / denom;
        if (div == 0ULL) div = 1ULL;
        best_spi_hz = (uint32_t)(best_src_hz / ((uint64_t)oversamp * div));
        best_level = 0u;
    }
    dev->selected_clk_level = best_level;
    dev->selected_spi_hz = best_spi_hz;
    if (geni_spi_set_clock(&dev->spi, TB371FC_TOUCH_SPI_MAX_HZ, (unsigned int)best_src_hz, best_level) != 0 ||
        geni_spi_setup(&dev->spi, 0u, 0u) != 0) {
        return TB371FC_TOUCH_HW_ERR_IO;
    }

    /*
     * 5. Non-destructive read-only Novatek chip trim + cascade identification.
     *    NEVER pulses GPIO56 reset, NEVER writes 0x7FFF80 (ENG_RST) or 0x1FB43E (SWRST_N8).
     */
    tb371fc_touch_hw_status_t st = nvt_read_mem(dev, TB371FC_TOUCH_TRIM_ADDR, dev->trim_id, 6u);
    if (st != TB371FC_TOUCH_HW_OK) {
        return st;
    }
    if (dev->trim_id[3] != 0x32u || dev->trim_id[4] != 0x65u || dev->trim_id[5] != 0x03u) {
        return TB371FC_TOUCH_HW_ERR_CHIP;
    }
    dev->is_nt36532e = (dev->trim_id[0] == 0x0eu) ? 1u : 0u;

    uint8_t casc = 0xffu;
    st = nvt_read_mem(dev, TB371FC_TOUCH_ENB_CASC_ADDR, &casc, 1u);
    if (st != TB371FC_TOUCH_HW_OK) {
        return st;
    }
    dev->cascade = ((casc & 0x01u) == 0u) ? 1u : 0u;
    dev->event_buf_addr = (dev->is_nt36532e && dev->cascade)
        ? TB371FC_TOUCH_EVENT_BUF_NT36532E
        : TB371FC_TOUCH_EVENT_BUF_NT36532;

    /* 6. Read live running firmware info block (non-fatal if FW not yet booted). */
    uint8_t fwb[NVT_FWINFO_BYTES] = {0};
    st = nvt_read_mem(dev, dev->event_buf_addr + NVT_EVENT_FWINFO, fwb, sizeof(fwb));
    if (st == TB371FC_TOUCH_HW_OK && (uint8_t)(fwb[0] + fwb[1]) == 0xffu) {
        dev->fw_info.valid = 1u;
        dev->fw_info.fw_ver = fwb[0];
        dev->fw_info.x_num = fwb[2];
        dev->fw_info.y_num = fwb[3];
        dev->fw_info.abs_x_max = (uint16_t)(((uint16_t)fwb[4] << 8) | fwb[5]);
        dev->fw_info.abs_y_max = (uint16_t)(((uint16_t)fwb[6] << 8) | fwb[7]);
        dev->fw_info.fw_type = fwb[13];
        dev->fw_info.pid = (uint16_t)(((uint16_t)fwb[35] << 8) | fwb[34]);
    }

    dev->initialized = 1u;
    return TB371FC_TOUCH_HW_OK;
}

tb371fc_touch_hw_status_t tb371fc_touch_hw_poll_report(
    tb371fc_touch_hw_t *dev,
    tb371fc_touch_hw_sample_t *out) {
    if (dev == NULL || out == NULL || !dev->initialized) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));

    uint8_t report[TB371FC_TOUCH_REPORT_BYTES] = {0};
    tb371fc_touch_hw_status_t st = nvt_read_mem(
        dev, dev->event_buf_addr, report + 1u, TB371FC_TOUCH_PAYLOAD_BYTES);
    if (st != TB371FC_TOUCH_HW_OK) {
        return st;
    }

    int rec = tb371fc_touch_recovery(report, sizeof(report));
    if (rec != 0) {
        out->decode_status = TB371FC_TOUCH_DECODE_RECOVERY;
        out->recovery_kind = (uint8_t)rec;
        return TB371FC_TOUCH_HW_OK;
    }

    uint8_t pen_mode = 0u;
    if (tb371fc_touch_is_pen_control(report, sizeof(report), &pen_mode)) {
        out->decode_status = TB371FC_TOUCH_DECODE_PEN_CONTROL;
        out->pen_control_valid = 1u;
        out->pen_mode = pen_mode;
        return TB371FC_TOUCH_HW_OK;
    }

    Tb371fcTouchFrame frame = {0};
    int dec = tb371fc_touch_decode(report, sizeof(report), &frame);
    out->decode_status = dec;
    if (dec != TB371FC_TOUCH_DECODE_OK) {
        return TB371FC_TOUCH_HW_OK;
    }

    out->count = frame.count;
    for (unsigned int i = 0u; i < frame.count && i < TB371FC_TOUCH_CONTACTS; ++i) {
        tb371fc_touch_hw_contact_px_t *dst = &out->contacts[i];
        dst->id = frame.contacts[i].id;
        dst->native_x = frame.contacts[i].x;
        dst->native_y = frame.contacts[i].y;
        dst->width = frame.contacts[i].width;
        dst->pressure = frame.contacts[i].pressure;
        tb371fc_touch_to_panel_px(dst->native_x, dst->native_y,
                                  &dst->landscape_px_x, &dst->landscape_px_y);
        tb371fc_touch_to_hid(dst->native_x, dst->native_y, &dst->hid_x, &dst->hid_y);
    }

    (void)tb371fc_touch_decode_stylus(report, sizeof(report), &out->stylus);
    return TB371FC_TOUCH_HW_OK;
}

tb371fc_touch_hw_status_t tb371fc_touch_hw_set_charger(tb371fc_touch_hw_t *dev, int on) {
    return nvt_write_host_cmd(
        dev, on ? TB371FC_NVT_CMD_CHARGER_ON : TB371FC_NVT_CMD_CHARGER_OFF, 0, 0u, 0);
}

tb371fc_touch_hw_status_t tb371fc_touch_hw_set_orientation(tb371fc_touch_hw_t *dev, int degrees) {
    uint8_t cmd;
    switch (degrees) {
    case 0: cmd = TB371FC_NVT_CMD_EDGE_REJECT_0; break;
    case 90: cmd = TB371FC_NVT_CMD_EDGE_REJECT_90; break;
    case 180: cmd = TB371FC_NVT_CMD_EDGE_REJECT_180; break;
    case 270: cmd = TB371FC_NVT_CMD_EDGE_REJECT_270; break;
    default: return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    return nvt_write_host_cmd(dev, cmd, 0, 0u, 1);
}

tb371fc_touch_hw_status_t tb371fc_touch_hw_set_edge_filter(tb371fc_touch_hw_t *dev, int level) {
    if (level < 0 || level > 3) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    return nvt_write_host_cmd(dev, TB371FC_NVT_CMD_EDGE_FILTER, 1, (uint8_t)level, 1);
}

uint16_t tb371fc_touch_hid_scale_axis(uint16_t value, uint16_t maximum) {
    if (maximum <= 1u) {
        return 0u;
    }
    if (value >= maximum) {
        value = (uint16_t)(maximum - 1u);
    }
    return (uint16_t)(((uint32_t)value * TB371FC_TOUCH_HID_AXIS_MAX) / (uint32_t)(maximum - 1u));
}

void tb371fc_touch_hid_bridge_init(tb371fc_touch_hid_bridge_t *bridge) {
    if (bridge == NULL) {
        return;
    }
    memset(bridge, 0, sizeof(*bridge));
    for (unsigned int i = 0u; i < TB371FC_TOUCH_CONTACTS; ++i) {
        bridge->prev_ids[i] = -1;
    }
}

tb371fc_touch_hw_status_t tb371fc_touch_hid_bridge_encode(
    tb371fc_touch_hid_bridge_t *bridge,
    const tb371fc_touch_hw_sample_t *sample,
    uint8_t report_out[TB371FC_TOUCH_HID_REPORT_BYTES],
    uint8_t *emitted_out) {
    if (bridge == NULL || sample == NULL || report_out == NULL || emitted_out == NULL) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    memset(report_out, 0, TB371FC_TOUCH_HID_REPORT_BYTES);
    *emitted_out = 0u;

    /* Damaged or pen-control frames never corrupt active finger tracking. */
    if (sample->decode_status == TB371FC_TOUCH_DECODE_INVALID) {
        ++bridge->dropped_frames;
        return TB371FC_TOUCH_HW_OK;
    }
    if (sample->decode_status == TB371FC_TOUCH_DECODE_PEN_CONTROL) {
        return TB371FC_TOUCH_HW_OK;
    }

    report_out[0] = TB371FC_TOUCH_HID_REPORT_ID;
    unsigned int slot = 0u;
    unsigned int down_count = 0u;
    int16_t next_ids[TB371FC_TOUCH_CONTACTS];
    uint16_t next_x[TB371FC_TOUCH_CONTACTS];
    uint16_t next_y[TB371FC_TOUCH_CONTACTS];
    for (unsigned int i = 0u; i < TB371FC_TOUCH_CONTACTS; ++i) {
        next_ids[i] = -1;
        next_x[i] = 0u;
        next_y[i] = 0u;
    }

    if (sample->decode_status == TB371FC_TOUCH_DECODE_RECOVERY) {
        ++bridge->recovery_frames;
        /* Safely release all held fingers on ESD/watchdog recovery so no touch sticks. */
    } else if (sample->decode_status == TB371FC_TOUCH_DECODE_OK) {
        const unsigned int count = (sample->count <= TB371FC_TOUCH_CONTACTS)
            ? sample->count : TB371FC_TOUCH_CONTACTS;
        for (unsigned int i = 0u; i < count && slot < TB371FC_TOUCH_CONTACTS; ++i) {
            const tb371fc_touch_hw_contact_px_t *c = &sample->contacts[i];
            const uint16_t x = tb371fc_touch_hid_scale_axis(c->hid_x, TB371FC_HID_INPUT_X_MAX);
            const uint16_t y = tb371fc_touch_hid_scale_axis(c->hid_y, TB371FC_HID_INPUT_Y_MAX);
            uint8_t *f = report_out + 1u + slot * TB371FC_TOUCH_HID_FINGER_BYTES;
            f[0] = TB371FC_TOUCH_HID_FLAG_TIP_DOWN;
            f[1] = c->id;
            f[2] = (uint8_t)(x & 0xffu);
            f[3] = (uint8_t)(x >> 8);
            f[4] = (uint8_t)(y & 0xffu);
            f[5] = (uint8_t)(y >> 8);
            next_ids[slot] = (int16_t)c->id;
            next_x[slot] = x;
            next_y[slot] = y;
            ++slot;
        }
        down_count = slot;
        if (down_count >= 2u) {
            ++bridge->multi_finger_frames;
        }
        if (down_count > bridge->max_concurrent_fingers) {
            bridge->max_concurrent_fingers = down_count;
        }
    } else {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }

    /* Emit explicit Tip-Up (matched by Contact ID, never slot index) for lifted fingers. */
    for (unsigned int j = 0u; j < TB371FC_TOUCH_CONTACTS; ++j) {
        const int16_t id = bridge->prev_ids[j];
        if (id < 0) {
            continue;
        }
        int kept = 0;
        for (unsigned int i = 0u; i < down_count; ++i) {
            if (next_ids[i] == id) {
                kept = 1;
                break;
            }
        }
        if (kept || slot >= TB371FC_TOUCH_CONTACTS) {
            continue;
        }
        uint8_t *f = report_out + 1u + slot * TB371FC_TOUCH_HID_FINGER_BYTES;
        f[0] = TB371FC_TOUCH_HID_FLAG_TIP_UP;
        f[1] = (uint8_t)(id & 0xff);
        f[2] = (uint8_t)(bridge->prev_x[j] & 0xffu);
        f[3] = (uint8_t)(bridge->prev_x[j] >> 8);
        f[4] = (uint8_t)(bridge->prev_y[j] & 0xffu);
        f[5] = (uint8_t)(bridge->prev_y[j] >> 8);
        ++slot;
        ++bridge->lift_events;
    }

    for (unsigned int j = 0u; j < TB371FC_TOUCH_CONTACTS; ++j) {
        bridge->prev_ids[j] = (j < down_count) ? next_ids[j] : -1;
        bridge->prev_x[j] = (j < down_count) ? next_x[j] : 0u;
        bridge->prev_y[j] = (j < down_count) ? next_y[j] : 0u;
    }

    if (slot == 0u) {
        return TB371FC_TOUCH_HW_OK;
    }
    report_out[TB371FC_TOUCH_HID_REPORT_BYTES - 1u] = (uint8_t)slot;
    ++bridge->seq;
    ++bridge->reports_emitted;
    *emitted_out = 1u;
    return TB371FC_TOUCH_HW_OK;
}

tb371fc_touch_hw_status_t tb371fc_touch_hw_sample_to_frame(
    const tb371fc_touch_hw_sample_t *sample,
    Tb371fcTouchFrame *frame_out) {
    if (sample == NULL || frame_out == NULL) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    memset(frame_out, 0, sizeof(*frame_out));
    if (sample->decode_status == TB371FC_TOUCH_DECODE_RECOVERY) {
        return TB371FC_TOUCH_HW_OK; /* empty frame releases held contacts */
    }
    if (sample->decode_status != TB371FC_TOUCH_DECODE_OK) {
        return TB371FC_TOUCH_HW_ERR_INVAL;
    }
    const unsigned int count = (sample->count <= TB371FC_TOUCH_CONTACTS)
        ? sample->count : TB371FC_TOUCH_CONTACTS;
    frame_out->count = (uint8_t)count;
    for (unsigned int i = 0u; i < count; ++i) {
        frame_out->contacts[i].id = sample->contacts[i].id;
        frame_out->contacts[i].x = sample->contacts[i].native_x;
        frame_out->contacts[i].y = sample->contacts[i].native_y;
        frame_out->contacts[i].width = sample->contacts[i].width;
        frame_out->contacts[i].pressure = sample->contacts[i].pressure;
    }
    return TB371FC_TOUCH_HW_OK;
}

#endif /* XNU_ROUTE_A_TB371FC_TOUCH_HW */
