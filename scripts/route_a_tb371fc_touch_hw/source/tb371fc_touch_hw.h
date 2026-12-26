/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Clean-room, read-only & display-safe SM8250 SPI14 Novatek NT36532/NT36532E
 * touch hardware adaptation layer for Lenovo TB371FC.
 *
 * Strictly aligns UniXNU QcomGeniSpi + Tb371fcTouch with cyjin-yl/tb371fc-mainline
 * (sm8250-lenovo-tb371fc.dts & patches 0001-23, 0069, 0078, 0079, 0092):
 *   - SPI14 SE base 0x00880000, QUPv3 wrapper 2 0x008c0000, <= 9.6 MHz SPI Mode 0
 *   - GCC APCS_VOTE_2 (0x52010) bits 0x1f + W2_M_AHB/S_AHB/S0/CORE/CORE_2X
 *   - TLMM GPIO40-43 (qup14, 6mA, bias disable), GPIO68 (IRQ), GPIO82 (BOE=0/Tianma=1)
 *   - NEVER toggles GPIO56 reset, NEVER writes ENG_RST (0x7fff80) or SWRST (0x1fb43e),
 *     NEVER downloads firmware (preserves running shared display panel & SRAM FW).
 *   - Emits zero defined symbols unless compiled with -DXNU_ROUTE_A_TB371FC_TOUCH_HW=1.
 */
#ifndef TB371FC_TOUCH_HW_H
#define TB371FC_TOUCH_HW_H

#include <stddef.h>
#include <stdint.h>

#include "../../../package/QcomGeniSpi/GeniSpi.h"
#include "../../../package/Tb371fcTouch/Tb371fcTouchBoard.h"
#include "../../../package/Tb371fcTouch/Tb371fcTouchReport.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum tb371fc_touch_hw_status {
    TB371FC_TOUCH_HW_OK = 0,
    TB371FC_TOUCH_HW_ERR_INVAL = -22,
    TB371FC_TOUCH_HW_ERR_TIMEOUT = -110,
    TB371FC_TOUCH_HW_ERR_IO = -5,
    TB371FC_TOUCH_HW_ERR_NODEV = -19,
    TB371FC_TOUCH_HW_ERR_CHIP = -6,
    TB371FC_TOUCH_HW_ERR_FW = -71,
} tb371fc_touch_hw_status_t;

typedef struct tb371fc_touch_mmio_ops {
    void *ctx;
    uint32_t (*read32)(void *ctx, uint32_t offset);
    void (*write32)(void *ctx, uint32_t offset, uint32_t value);
    void (*delay_us)(void *ctx, unsigned int us);
} tb371fc_touch_mmio_ops_t;

typedef struct tb371fc_touch_hw_config {
    tb371fc_touch_mmio_ops_t gcc;
    tb371fc_touch_mmio_ops_t tlmm;
    tb371fc_touch_mmio_ops_t spi_se;
    tb371fc_touch_mmio_ops_t spi_wrap;
    uint32_t poll_budget;
} tb371fc_touch_hw_config_t;

typedef struct tb371fc_touch_hw_fw_info {
    uint8_t valid;
    uint8_t fw_ver;
    uint8_t x_num;
    uint8_t y_num;
    uint16_t abs_x_max;
    uint16_t abs_y_max;
    uint8_t fw_type;
    uint16_t pid;
} tb371fc_touch_hw_fw_info_t;

typedef struct tb371fc_touch_hw_contact_px {
    uint8_t id;
    uint16_t native_x;
    uint16_t native_y;
    uint16_t landscape_px_x;
    uint16_t landscape_px_y;
    uint16_t hid_x;
    uint16_t hid_y;
    uint8_t width;
    uint8_t pressure;
} tb371fc_touch_hw_contact_px_t;

typedef struct tb371fc_touch_hw_sample {
    int decode_status; /* TB371FC_TOUCH_DECODE_* */
    uint8_t recovery_kind;
    uint8_t pen_control_valid;
    uint8_t pen_mode;
    uint8_t count;
    tb371fc_touch_hw_contact_px_t contacts[TB371FC_TOUCH_CONTACTS];
    Tb371fcStylusState stylus;
} tb371fc_touch_hw_sample_t;

typedef struct tb371fc_touch_hw {
    tb371fc_touch_hw_config_t cfg;
    struct geni_spi spi;
    uint8_t initialized;
    uint8_t panel_vendor;       /* TB371FC_TOUCH_PANEL_BOE or _TIANMA */
    uint8_t irq_asserted;
    uint8_t trim_id[6];
    uint8_t is_nt36532e;
    uint8_t cascade;
    uint32_t event_buf_addr;
    uint32_t selected_clk_level;
    uint32_t selected_spi_hz;
    tb371fc_touch_hw_fw_info_t fw_info;
    uint8_t tx_scratch[128];
    uint8_t rx_scratch[128];
} tb371fc_touch_hw_t;

#if defined(XNU_ROUTE_A_TB371FC_TOUCH_HW) && XNU_ROUTE_A_TB371FC_TOUCH_HW

/* Read-only, display-safe bringup: clocks, SPI14 pinctrl, panel-ID, trim & FW info. */
tb371fc_touch_hw_status_t tb371fc_touch_hw_init_readonly(
    tb371fc_touch_hw_t *dev,
    const tb371fc_touch_hw_config_t *cfg);

/* Non-destructive SPI read & decode of live touch/pen report with 0079 axis mapping. */
tb371fc_touch_hw_status_t tb371fc_touch_hw_poll_report(
    tb371fc_touch_hw_t *dev,
    tb371fc_touch_hw_sample_t *out);

/* Opt-in Novatek host commands from tb371fc-mainline patches 0069 & 0092 (never auto-sent). */
tb371fc_touch_hw_status_t tb371fc_touch_hw_set_charger(tb371fc_touch_hw_t *dev, int on);
tb371fc_touch_hw_status_t tb371fc_touch_hw_set_orientation(tb371fc_touch_hw_t *dev, int degrees);
tb371fc_touch_hw_status_t tb371fc_touch_hw_set_edge_filter(tb371fc_touch_hw_t *dev, int level);

/* Return canonical firmware filename for detected BOE/Tianma panel strap. */
const char *tb371fc_touch_hw_panel_firmware_name(uint8_t panel_vendor);

#endif /* XNU_ROUTE_A_TB371FC_TOUCH_HW */

#ifdef __cplusplus
}
#endif

#endif /* TB371FC_TOUCH_HW_H */
