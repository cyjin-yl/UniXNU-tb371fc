/* SPDX-License-Identifier: MIT */
/*
 * Route A TB371FC Qualcomm SM8250 TLMM GPIO Engine (0x0f000000, 180 pins) +
 * Board Power/Reset Sequencers + Quad NXP TFA9894 Smart Amps (SE15 0x34..0x37) +
 * ON Semi NB7VPQ904M Type-C/DP Redriver (SE15 0x1c) +
 * DIO4480/FSA4480 Type-C SBU Switch (SE19 0x42).
 *
 * Tile table matches Linux v6.12.114 drivers/pinctrl/qcom/pinctrl-sm8250.c
 * (SHA-256 a9f70c0a1e59a076b071492a7fc8c285c9c2c7f1b5a5f1f48099dbb1469cc5a5)
 * and cyjin-yl/qemu-tb371fc hw/gpio/qcom-tb371fc-tlmm-map.h.
 *
 * Freestanding C++17 (no STL, no dynamic allocation). Emits zero defined
 * symbols unless compiled with -DXNU_ROUTE_A_TB371FC_TLMM_PERIPH=1.
 */
#ifndef ROUTE_A_TB371FC_TLMM_PERIPH_H
#define ROUTE_A_TB371FC_TLMM_PERIPH_H

#include "../../route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TB371FC_TLMM_PA                  0x0f000000ULL
#define TB371FC_TLMM_SIZE                0x01000000ULL
#define TB371FC_TLMM_GPIO_COUNT          180u

/* SM8250 per-pin TLMM register offsets within a pin's 4 KiB slot. */
#define TB371FC_TLMM_GPIO_CFG_OFF        0x00u
#define TB371FC_TLMM_GPIO_IN_OUT_OFF     0x04u
#define TB371FC_TLMM_GPIO_INTR_CFG_OFF   0x08u
#define TB371FC_TLMM_GPIO_INTR_STS_OFF   0x0cu

/* GPIO_CFG bits: pull [1:0], func [5:2], drv [8:6], oe [9]. */
#define TB371FC_TLMM_CFG_OE              (1u << 9)
#define TB371FC_TLMM_IO_IN               (1u << 0)
#define TB371FC_TLMM_IO_OUT              (1u << 1)

/* Exact TB371FC board GPIO assignments (cross-checked with mainline DTS + live DT). */
#define TB371FC_GPIO_WLAN_EN             20u
#define TB371FC_GPIO_BT_EN               21u
#define TB371FC_GPIO_KTZ8866_HWEN        54u
#define TB371FC_GPIO_TOUCH_RESET_N       56u
#define TB371FC_GPIO_TOUCH_IRQ           68u
#define TB371FC_GPIO_PANEL_RESET_N       69u
#define TB371FC_GPIO_PCIE1_WAKE          81u
#define TB371FC_GPIO_PANEL_ID            82u
#define TB371FC_GPIO_CTN730_RESET        84u
#define TB371FC_GPIO_KBD_WAKE            108u
#define TB371FC_GPIO_KBD_IRQ_N           110u
#define TB371FC_GPIO_CTN730_IRQ          111u
#define TB371FC_GPIO_KBD_RESET_N         114u
#define TB371FC_GPIO_TFA_PRI_L_RST       115u
#define TB371FC_GPIO_TFA_SEC_R_RST       116u
#define TB371FC_GPIO_TFA_PRI_R_RST       117u
#define TB371FC_GPIO_TFA_SEC_L_RST       118u
#define TB371FC_GPIO_CTN730_ENABLE       160u

/* Quad NXP TFA9894 N1A1 constants (GENI SE15 0x00884000, 0x34..0x37). */
#define TB371FC_TFA9894_BASE_ADDR        0x34u
#define TB371FC_TFA9894_COUNT            4u
#define TB371FC_TFA9894_REVISION_ID      0x1a94u

/* ON Semi NB7VPQ904M constants (GENI SE15 0x00884000, 0x1c). */
#define TB371FC_NB7_REG_GEN_DEV_SET      0x00u
#define TB371FC_NB7_REG_AUX_CC           0x09u
#define TB371FC_NB7_REG_CHIP_VERSION     0x17u

/* DIO4480 / FSA4480 Type-C SBU switch constants (GENI SE19 0x00894000, 0x42). */
#define TB371FC_DIO4480_DEVICE_ID        0xf1u
#define TB371FC_FSA4480_DEVICE_ID        0x09u

typedef struct tb371fc_tlmm {
    tb371fc_mmio_ops_t ops;
    int initialized;
} tb371fc_tlmm_t;

typedef enum tb371fc_nb7_mode {
    TB371FC_NB7_MODE_SAFE = 0,
    TB371FC_NB7_MODE_USB_CC1 = 1,
    TB371FC_NB7_MODE_USB_CC2 = 2,
    TB371FC_NB7_MODE_DP_4LANE_CC1 = 3,
    TB371FC_NB7_MODE_DP_4LANE_CC2 = 4,
    TB371FC_NB7_MODE_DP_2LANE_USB_CC1 = 5,
    TB371FC_NB7_MODE_DP_2LANE_USB_CC2 = 6,
} tb371fc_nb7_mode_t;

typedef enum tb371fc_sbu_mode {
    TB371FC_SBU_MODE_USB_DEFAULT = 0,
    TB371FC_SBU_MODE_DP_NORMAL = 1,
    TB371FC_SBU_MODE_DP_FLIPPED = 2,
    TB371FC_SBU_MODE_ANALOG_AUDIO = 3,
} tb371fc_sbu_mode_t;

typedef struct tb371fc_tfa9894_status {
    uint16_t revision;
    uint16_t flags0;
    uint16_t flags2;
    uint16_t flags4;
    uint8_t manstate;
} tb371fc_tfa9894_status_t;

#if defined(XNU_ROUTE_A_TB371FC_TLMM_PERIPH) && XNU_ROUTE_A_TB371FC_TLMM_PERIPH

/* SM8250 TLMM core API. */
uint32_t tb371fc_tlmm_gpio_offset(uint32_t gpio);

tb371fc_i2c_status_t tb371fc_tlmm_init(
    tb371fc_tlmm_t *tlmm,
    const tb371fc_mmio_ops_t *ops);

tb371fc_i2c_status_t tb371fc_tlmm_set_output(
    tb371fc_tlmm_t *tlmm,
    uint32_t gpio,
    int level);

tb371fc_i2c_status_t tb371fc_tlmm_set_input(
    tb371fc_tlmm_t *tlmm,
    uint32_t gpio,
    uint32_t pull_code);

tb371fc_i2c_status_t tb371fc_tlmm_get_input(
    tb371fc_tlmm_t *tlmm,
    uint32_t gpio,
    int *out_level);

/* TB371FC board-specific TLMM hardware sequencers. */
tb371fc_i2c_status_t tb371fc_board_enable_ktz8866_hwen(tb371fc_tlmm_t *tlmm, int enable);
tb371fc_i2c_status_t tb371fc_board_power_sequence_kbd_cover(tb371fc_tlmm_t *tlmm);
tb371fc_i2c_status_t tb371fc_board_reset_quad_tfa9894(tb371fc_tlmm_t *tlmm);
tb371fc_i2c_status_t tb371fc_board_reset_panel_and_read_id(tb371fc_tlmm_t *tlmm, int *out_panel_id);

/* Quad NXP TFA9894 smart amplifiers (SE15, 0x34..0x37, big-endian 16-bit regs). */
tb371fc_i2c_status_t tb371fc_tfa9894_read_reg(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    uint8_t reg,
    uint16_t *out_val);

tb371fc_i2c_status_t tb371fc_tfa9894_write_reg(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    uint8_t reg,
    uint16_t val);

tb371fc_i2c_status_t tb371fc_tfa9894_bringup_channel(
    tb371fc_geni_i2c_t *bus,
    uint8_t addr7,
    tb371fc_tfa9894_status_t *out_status);

tb371fc_i2c_status_t tb371fc_tfa9894_bringup_quad(
    tb371fc_tlmm_t *tlmm,
    tb371fc_geni_i2c_t *bus,
    tb371fc_tfa9894_status_t out_status[TB371FC_TFA9894_COUNT]);

/* ON Semi NB7VPQ904M Type-C/DP redriver (SE15, 0x1c, Linux 6.12 nb7vpq904m.c). */
tb371fc_i2c_status_t tb371fc_nb7vpq904m_read_version(
    tb371fc_geni_i2c_t *bus,
    uint8_t *out_version);

tb371fc_i2c_status_t tb371fc_nb7vpq904m_configure(
    tb371fc_geni_i2c_t *bus,
    tb371fc_nb7_mode_t mode);

/* DIO4480 / FSA4480 Type-C SBU audio/DP switch (SE19, 0x42). */
tb371fc_i2c_status_t tb371fc_dio4480_probe(
    tb371fc_geni_i2c_t *bus,
    uint8_t *out_device_id);

tb371fc_i2c_status_t tb371fc_dio4480_set_mode(
    tb371fc_geni_i2c_t *bus,
    tb371fc_sbu_mode_t mode);

#endif /* XNU_ROUTE_A_TB371FC_TLMM_PERIPH */

#ifdef __cplusplus
}
#endif

#endif /* ROUTE_A_TB371FC_TLMM_PERIPH_H */
