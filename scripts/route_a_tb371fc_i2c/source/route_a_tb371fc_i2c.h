/* SPDX-License-Identifier: MIT */
/*
 * Route A TB371FC Qualcomm SM8250 QUPv3 GENI I2C FIFO Master +
 * Mitsumi MM8013C06 Battery Fuel Gauge (SE3 0x0098c000, 0x55),
 * Dual Kinetic KTZ8866 LCD Backlight (SE5 0x00994000 / SE11 0x00a8c000, 0x11),
 * and Lenovo Keyboard Cover HID-over-I2C v1.0 (SE13 0x00a94000, 0x60).
 *
 * Register contracts match:
 *   - Physical Lenovo TB371FC (Snapdragon 870 / SM8250) DT & sysfs
 *   - Linux 6.12 i2c-qcom-geni.c / mm8013.c / ktz8866.c / i2c-hid-core.c
 *   - cyjin-yl/qemu-tb371fc qcom-sm8250-geni-i2c.c, mm8013-reference.c,
 *     ktz8866-reference.c, and tb371fc-kbd-hid-reference.c
 *
 * Freestanding C++17 (no STL, no heap allocation). Emits zero defined symbols
 * unless compiled with -DXNU_ROUTE_A_TB371FC_I2C=1.
 */
#ifndef ROUTE_A_TB371FC_I2C_H
#define ROUTE_A_TB371FC_I2C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* TB371FC physical SM8250 QUPv3 GENI I2C MMIO bases (4 KiB aperture each). */
#define TB371FC_GENI_I2C_SE1_CTN730_PA     0x00984000ULL
#define TB371FC_GENI_I2C_SE3_MM8013_PA     0x0098c000ULL
#define TB371FC_GENI_I2C_SE5_KTZ_A_PA      0x00994000ULL
#define TB371FC_GENI_I2C_SE9_PS5169_PA     0x00a84000ULL
#define TB371FC_GENI_I2C_SE11_KTZ_B_PA     0x00a8c000ULL
#define TB371FC_GENI_I2C_SE13_KBD_HID_PA   0x00a94000ULL
#define TB371FC_GENI_I2C_SE15_AUDIO_DP_PA  0x00884000ULL
#define TB371FC_GENI_I2C_SE16_SMB1396_PA   0x00888000ULL
#define TB371FC_GENI_I2C_SE19_FSA4480_PA   0x00894000ULL
#define TB371FC_GENI_I2C_WINDOW_SIZE       0x00004000ULL

/* TB371FC 7-bit I2C addresses. */
#define TB371FC_CTN730_I2C_ADDR            0x28u
#define TB371FC_MM8013_I2C_ADDR            0x55u
#define TB371FC_KTZ8866_I2C_ADDR           0x11u
#define TB371FC_PS5169_I2C_ADDR            0x28u
#define TB371FC_KBD_HID_I2C_ADDR           0x60u
#define TB371FC_NB7VPQ904M_I2C_ADDR        0x1cu
#define TB371FC_RTC6226_I2C_ADDR           0x64u
#define TB371FC_SMB1396_I2C_ADDR           0x34u
#define TB371FC_FSA4480_I2C_ADDR           0x42u

/* Lenovo TB371FC pack & accessory identities. */
#define TB371FC_BATTERY_DESIGN_MAH         10200u
#define TB371FC_KTZ8866_MAX_BRIGHTNESS     2047u
#define TB371FC_KBD_HID_VENDOR_ID          0x17efu
#define TB371FC_KBD_HID_PRODUCT_ID         0x6175u
#define TB371FC_KBD_HID_DESC_REG           0x0001u
#define TB371FC_KBD_HID_DESC_LEN           30u
#define TB371FC_KBD_HID_BCD_VERSION        0x0100u

/* SM8250 QUPv3 GENI I2C register offsets (aligned with qcom-sm8250-geni-i2c.c). */
#define GENI_SE_STATUS_OFF                 0x040u
#define GENI_SER_M_CLK_CFG_OFF             0x048u
#define GENI_SE_DMA_MODE_EN_OFF            0x258u
#define GENI_SE_TX_PACKING_CFG0_OFF        0x260u
#define GENI_SE_TX_PACKING_CFG1_OFF        0x264u
#define GENI_I2C_TX_TRANS_LEN_OFF          0x26cu
#define GENI_I2C_RX_TRANS_LEN_OFF          0x270u
#define GENI_I2C_SCL_COUNTERS_OFF          0x278u
#define GENI_SE_RX_PACKING_CFG0_OFF        0x284u
#define GENI_SE_RX_PACKING_CFG1_OFF        0x288u
#define GENI_SE_M_CMD0_OFF                 0x600u
#define GENI_SE_M_CMD_CTRL_REG_OFF         0x604u
#define GENI_SE_M_IRQ_STATUS_OFF           0x610u
#define GENI_SE_M_IRQ_EN_OFF               0x614u
#define GENI_SE_M_IRQ_CLEAR_OFF            0x618u
#define GENI_SE_TX_FIFOn_OFF               0x700u
#define GENI_SE_RX_FIFOn_OFF               0x780u
#define GENI_SE_TX_FIFO_STATUS_OFF         0x800u
#define GENI_SE_RX_FIFO_STATUS_OFF         0x804u
#define GENI_SE_TX_WATERMARK_OFF           0x80cu
#define GENI_SE_RX_WATERMARK_OFF           0x810u

/* Exact SM8250 packing constants for 8-bit 4-bytes-per-word FIFO mode. */
#define GENI_I2C_PACK_CFG0                 0x0007f8feu
#define GENI_I2C_PACK_CFG1                 0x000ffefeu
#define GENI_I2C_FIFO_DEPTH_WORDS          16u
#define GENI_I2C_RX_FIFO_WC_MASK           0x0fffffffu

/* GENI M_CMD0 opcodes & parameter bits. */
#define GENI_I2C_OP_WRITE                  1u
#define GENI_I2C_OP_READ                   2u
#define GENI_I2C_OP_WRITE_READ             3u
#define GENI_I2C_OP_STOP_ONLY              4u
#define GENI_I2C_PARAM_STRETCH             (1u << 2)
#define GENI_I2C_CMD_ABORT                 (1u << 1)
#define GENI_I2C_CMD_CANCEL                (1u << 0)

/* GENI M_IRQ_STATUS bits (exact SM8250 layout). */
#define GENI_M_IRQ_CMD_DONE                (1u << 0)
#define GENI_M_IRQ_CMD_OVERRUN             (1u << 1)
#define GENI_M_IRQ_ILLEGAL_CMD             (1u << 2)
#define GENI_M_IRQ_CMD_FAILURE             (1u << 3)
#define GENI_M_IRQ_CMD_CANCEL              (1u << 4)
#define GENI_M_IRQ_CMD_ABORT               (1u << 5)
#define GENI_M_IRQ_GP_IRQ_0                (1u << 9)
#define GENI_M_IRQ_NACK                    (1u << 10)
#define GENI_M_IRQ_RX_FIFO_WM              (1u << 26)
#define GENI_M_IRQ_RX_FIFO_LAST            (1u << 27)
#define GENI_M_IRQ_TX_FIFO_WM              (1u << 30)

typedef enum tb371fc_i2c_status {
    TB371FC_I2C_OK = 0,
    TB371FC_I2C_ERR_INVALID = -1,
    TB371FC_I2C_ERR_BUSY = -2,
    TB371FC_I2C_ERR_NACK = -3,
    TB371FC_I2C_ERR_ILLEGAL = -4,
    TB371FC_I2C_ERR_FAILURE = -5,
    TB371FC_I2C_ERR_TIMEOUT = -6,
    TB371FC_I2C_ERR_PROTOCOL = -7,
    TB371FC_I2C_ERR_RANGE = -8,
} tb371fc_i2c_status_t;

typedef struct tb371fc_mmio_ops {
    uint32_t (*read32)(void *ctx, uint32_t offset);
    void (*write32)(void *ctx, uint32_t offset, uint32_t value);
    void (*delay_us)(void *ctx, uint32_t us);
    void *ctx;
} tb371fc_mmio_ops_t;

typedef struct tb371fc_geni_i2c {
    tb371fc_mmio_ops_t ops;
    uint32_t poll_budget;
    uint32_t clk_cfg;
    uint32_t scl_counters;
    int initialized;
} tb371fc_geni_i2c_t;

/* Mitsumi MM8013C06 battery telemetry snapshot (IOPMPowerSource-aligned). */
typedef struct tb371fc_mm8013_snapshot {
    uint16_t raw_temp_dk;          /* 0x06: 0.1 Kelvin */
    int32_t temp_milli_c;          /* converted milli-degC */
    uint16_t voltage_mv;           /* 0x08: mV */
    uint16_t flags;                /* 0x0a: status flags */
    uint16_t full_charge_mah;      /* 0x0c: mAh */
    uint16_t remaining_mah;        /* 0x0e: mAh */
    int16_t avg_current_ma;        /* 0x14: signed mA */
    uint16_t cycle_count;          /* 0x2a */
    uint16_t soc_percent;          /* 0x2c: 0..100 */
    uint16_t charge_voltage_mv;    /* 0x30: mV */
    uint16_t soh_percent;          /* 0x3c: 0..100 */
    int16_t inst_current_ma;       /* 0x72: signed mA */
    uint16_t design_capacity_mah;  /* 10200 mAh */
} tb371fc_mm8013_snapshot_t;

/* Parsed HID-over-I2C v1.0 30-byte descriptor. */
typedef struct tb371fc_kbd_hid_desc {
    uint16_t hid_desc_length;
    uint16_t bcd_version;
    uint16_t report_desc_length;
    uint16_t report_desc_reg;
    uint16_t input_reg;
    uint16_t max_input_len;
    uint16_t output_reg;
    uint16_t max_output_len;
    uint16_t command_reg;
    uint16_t data_reg;
    uint16_t vendor_id;
    uint16_t product_id;
    uint16_t version_id;
} tb371fc_kbd_hid_desc_t;

typedef struct tb371fc_kbd_boot_report {
    uint8_t modifiers;
    uint8_t reserved;
    uint8_t keys[6];
} tb371fc_kbd_boot_report_t;

#if defined(XNU_ROUTE_A_TB371FC_I2C) && XNU_ROUTE_A_TB371FC_I2C

/* Core SM8250 GENI I2C master engine. */
tb371fc_i2c_status_t tb371fc_geni_i2c_init(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_mmio_ops_t *ops,
    uint32_t clk_cfg,
    uint32_t scl_counters,
    uint32_t poll_budget);

tb371fc_i2c_status_t tb371fc_geni_i2c_write(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    int stretch);

tb371fc_i2c_status_t tb371fc_geni_i2c_read(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    uint8_t *rx,
    size_t rx_len);

tb371fc_i2c_status_t tb371fc_geni_i2c_write_read(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    uint8_t *rx,
    size_t rx_len);

/* Mitsumi MM8013C06 fuel gauge (SE3 0x0098c000, addr 0x55). */
tb371fc_i2c_status_t tb371fc_mm8013_read_word(
    tb371fc_geni_i2c_t *bus,
    uint8_t reg,
    uint16_t *out_word);

tb371fc_i2c_status_t tb371fc_mm8013_write_charge_voltage(
    tb371fc_geni_i2c_t *bus,
    uint16_t mv);

tb371fc_i2c_status_t tb371fc_mm8013_read_snapshot(
    tb371fc_geni_i2c_t *bus,
    tb371fc_mm8013_snapshot_t *out);

/* Dual Kinetic KTZ8866 backlight (SE5 0x00994000 & SE11 0x00a8c000, addr 0x11). */
tb371fc_i2c_status_t tb371fc_ktz8866_set_brightness_single(
    tb371fc_geni_i2c_t *bus,
    uint16_t brightness,
    int enable);

tb371fc_i2c_status_t tb371fc_ktz8866_read_brightness_single(
    tb371fc_geni_i2c_t *bus,
    uint16_t *out_brightness,
    uint8_t *out_enable);

tb371fc_i2c_status_t tb371fc_ktz8866_set_brightness_dual(
    tb371fc_geni_i2c_t *bus_a,
    tb371fc_geni_i2c_t *bus_b,
    uint16_t brightness,
    int enable);

/* Lenovo Keyboard Cover HID-over-I2C v1.0 (SE13 0x00a94000, addr 0x60). */
tb371fc_i2c_status_t tb371fc_kbd_hid_read_descriptor(
    tb371fc_geni_i2c_t *bus,
    tb371fc_kbd_hid_desc_t *out_desc);

tb371fc_i2c_status_t tb371fc_kbd_hid_set_power(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t power_state);

tb371fc_i2c_status_t tb371fc_kbd_hid_reset(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc);

tb371fc_i2c_status_t tb371fc_kbd_hid_read_report_descriptor(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

/* Read wMaxInputLength. On success the first *wire_len bytes contain the
 * frame including its LE16 length and any Report ID. Zero means RESET.
 * Never consume the buffer on error or treat transport padding as data. */
tb371fc_i2c_status_t tb371fc_kbd_hid_read_input(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t *wire, size_t capacity, size_t *wire_len);

/* Use only with an unnumbered boot keyboard layout. */
tb371fc_i2c_status_t tb371fc_kbd_hid_read_boot_input(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    tb371fc_kbd_boot_report_t *out_report,
    int *out_is_reset_sentinel);

tb371fc_i2c_status_t tb371fc_kbd_hid_write_led_output(
    tb371fc_geni_i2c_t *bus,
    const tb371fc_kbd_hid_desc_t *desc,
    uint8_t led_mask);

#endif /* XNU_ROUTE_A_TB371FC_I2C */

#ifdef __cplusplus
}
#endif

#endif /* ROUTE_A_TB371FC_I2C_H */
