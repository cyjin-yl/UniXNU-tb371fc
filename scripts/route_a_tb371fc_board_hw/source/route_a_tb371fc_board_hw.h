/* SPDX-License-Identifier: MIT */
/*
 * Route A TB371FC SM8250 Board Hardware Bring-Up & BSD Sysctl Telemetry Contract.
 *
 * Bridges route_a_tb371fc_i2c + route_a_tb371fc_tlmm_periph into XNU IOKit and
 * exposes honest, read-only live hardware probe telemetry under hw.tb371fc.*.
 *
 * Emits zero defined symbols unless compiled with -DXNU_ROUTE_A_TB371FC_BOARD_HW=1.
 */
#ifndef ROUTE_A_TB371FC_BOARD_HW_H
#define ROUTE_A_TB371FC_BOARD_HW_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SM8250 GCC physical base and QUPv3 APCS branch vote / CBCR register offsets. */
#define TB371FC_GCC_PA                      0x00100000ULL
#define TB371FC_GCC_WINDOW_SIZE             0x00080000ULL

#define TB371FC_GCC_APCS_VOTE_1_OFF         0x52008u
#define TB371FC_GCC_APCS_VOTE_2_OFF         0x52010u

/* APCS_CLOCK_BRANCH_ENA_VOTE_1 (0x52008) bits (Linux gcc-sm8250.c). */
#define TB371FC_GCC_VOTE1_W0_M_AHB          (1u << 6)
#define TB371FC_GCC_VOTE1_W0_S_AHB          (1u << 7)
#define TB371FC_GCC_VOTE1_W0_S1             (1u << 11)  /* SE1  CTN730  */
#define TB371FC_GCC_VOTE1_W0_S3             (1u << 13)  /* SE3  MM8013  */
#define TB371FC_GCC_VOTE1_W0_S5             (1u << 15)  /* SE5  KTZ-A   */
#define TB371FC_GCC_VOTE1_W1_M_AHB          (1u << 20)
#define TB371FC_GCC_VOTE1_W1_S_AHB          (1u << 21)
#define TB371FC_GCC_VOTE1_W1_S1             (1u << 23)  /* SE9  PS5169  */
#define TB371FC_GCC_VOTE1_W1_S3             (1u << 25)  /* SE11 KTZ-B   */
#define TB371FC_GCC_VOTE1_W1_S5             (1u << 27)  /* SE13 KBD-HID */

/* APCS_CLOCK_BRANCH_ENA_VOTE_2 (0x52010) bits (Linux gcc-sm8250.c). */
#define TB371FC_GCC_VOTE2_W2_S_AHB          (1u << 1)
#define TB371FC_GCC_VOTE2_W2_M_AHB          (1u << 2)
#define TB371FC_GCC_VOTE2_W2_S1             (1u << 5)   /* SE15 Audio/DP */
#define TB371FC_GCC_VOTE2_W2_S2             (1u << 6)   /* SE16 SMB1396  */
#define TB371FC_GCC_VOTE2_W2_S5             (1u << 9)   /* SE19 DIO4480  */

/* SM8250 QUPv3 SE CBCR offsets (BIT(31) == CLK_OFF). */
#define TB371FC_GCC_CBCR_CLK_OFF            (1u << 31)
#define TB371FC_GCC_CBCR_W0_S1              0x1713cu
#define TB371FC_GCC_CBCR_W0_S3              0x1739cu
#define TB371FC_GCC_CBCR_W0_S5              0x175fcu
#define TB371FC_GCC_CBCR_W1_S1              0x1813cu
#define TB371FC_GCC_CBCR_W1_S3              0x1839cu
#define TB371FC_GCC_CBCR_W1_S5              0x185fcu
#define TB371FC_GCC_CBCR_W2_S1              0x1e13cu
#define TB371FC_GCC_CBCR_W2_S2              0x1e26cu
#define TB371FC_GCC_CBCR_W2_S5              0x1e5fcu

/* SM8250 GCC Wrapper 2 S0 (GENI SPI SE14 Touch) & GPU CFG AHB offsets. */
#define TB371FC_GCC_VOTE2_W2_SPI14_MASK     0x0000001fu
#define TB371FC_GCC_CBCR_W2_M_AHB           0x1e004u
#define TB371FC_GCC_CBCR_W2_S_AHB           0x1e008u
#define TB371FC_GCC_CBCR_W2_S0              0x1e00cu
#define TB371FC_GCC_RCG_W2_S0               0x1e010u
#define TB371FC_GCC_CBCR_W2_CORE            0x23270u
#define TB371FC_GCC_CBCR_W2_CORE_2X         0x23278u
#define TB371FC_GCC_GPU_CFG_AHB_CBCR        0x71004u

/* SM8250 GENI SPI SE14 (Novatek NT36532 Touch) & QUP Wrapper 2. */
#define TB371FC_GENI_SPI14_SE_PA            0x00880000ULL
#define TB371FC_GENI_SPI14_SE_SIZE          0x00004000ULL
#define TB371FC_GENI_QUP2_WRAPPER_PA        0x008c0000ULL
#define TB371FC_GENI_QUP2_WRAPPER_SIZE      0x00002000ULL
#define TB371FC_TOUCH_SPI_MAX_HZ            9600000u

/* SM8250 SPMI PMIC Arbiter v5 (EE0 observer read-only + EE0 RW channels). */
#define TB371FC_SPMI_CORE_PA                0x0c440000ULL
#define TB371FC_SPMI_CORE_SIZE              0x00002000ULL
#define TB371FC_SPMI_CONFIG_PA              0x0c40a000ULL
#define TB371FC_SPMI_CONFIG_SIZE            0x00001000ULL
#define TB371FC_SPMI_CHNLS_PA               0x0c600000ULL
#define TB371FC_SPMI_CHNLS_SIZE             0x00200000ULL
#define TB371FC_SPMI_CHNLS_APID_STRIDE      0x00010000u
#define TB371FC_SPMI_CHNLS_MAX_MAPPED_APIDS 32u
#define TB371FC_SPMI_OBSERVER_PA            0x0e600000ULL
#define TB371FC_SPMI_OBSERVER_SIZE          0x00010000ULL
#define TB371FC_SPMI_PPID_PM8150_PON        0x008u
#define TB371FC_SPMI_PPID_PM8150_GPIO6      0x0c5u
#define TB371FC_SPMI_PPID_PM8150_ADC5       0x031u
#define TB371FC_SPMI_PPID_PM8150B_ADC5      0x231u
#define TB371FC_SPMI_PPID_PM8150L_ADC5      0x431u

/* SM8250 Apps SMMUv500, QFPROM GPU Fuse, GPUCC, & KGSL GPU SMMUv500. */
#define TB371FC_APPS_SMMU_PA                0x15000000ULL
#define TB371FC_APPS_SMMU_SIZE              0x00001000ULL
#define TB371FC_QFPROM_PA                   0x00784000ULL
#define TB371FC_QFPROM_SIZE                 0x00001000ULL
#define TB371FC_QFPROM_GPU_SPEED_WORD_OFF   0x00000198u
#define TB371FC_GPUCC_PA                    0x03d90000ULL
#define TB371FC_GPUCC_SIZE                  0x00009000ULL
#define TB371FC_GPUCC_CX_GDSCR_OFF          0x0000106cu
#define TB371FC_GPUCC_SMMU_VOTE_OFF         0x00005000u
#define TB371FC_KGSL_SMMU_PA                0x03da0000ULL
#define TB371FC_KGSL_SMMU_SIZE              0x00001000ULL

/* Stage 6F: GPU RSC/RSCC RPMh TCS0 and the macOS PE_Video RAM scanout base. */
#define TB371FC_GPU_RSCC_PA                 0x03de0000ULL
#define TB371FC_GPU_RSCC_SIZE               0x00010000u
#define TB371FC_RPMH_CX_ARC_ADDRESS         0x0003e010u
/* Linux RPMh MSG_WRITE is BIT(16); write8 is MSG_WRITE | 8. */
#define TB371FC_RPMH_CMD_WRITE8             0x00010008u
#define TB371FC_RPMH_TCS0_BASE              0x00000d00u
#define TB371FC_RPMH_TCS0_IRQ_ENABLE        TB371FC_RPMH_TCS0_BASE
#define TB371FC_RPMH_TCS0_IRQ_STATUS        (TB371FC_RPMH_TCS0_BASE + 4u)
#define TB371FC_RPMH_TCS0_IRQ_CLEAR         (TB371FC_RPMH_TCS0_BASE + 8u)
#define TB371FC_RPMH_TCS0_CMD_MSGID         (TB371FC_RPMH_TCS0_BASE + 0x30u)
#define TB371FC_RPMH_TCS0_CMD_ADDRESS       (TB371FC_RPMH_TCS0_BASE + 0x34u)
#define TB371FC_RPMH_TCS0_CMD_DATA          (TB371FC_RPMH_TCS0_BASE + 0x38u)
#define TB371FC_RPMH_TCS0_CONTROL           (TB371FC_RPMH_TCS0_BASE + 0x14u)
#define TB371FC_RPMH_TCS0_STATUS            (TB371FC_RPMH_TCS0_BASE + 0x18u)
#define TB371FC_RPMH_TCS0_CMD_ENABLE        (TB371FC_RPMH_TCS0_BASE + 0x1cu)
#define TB371FC_RPMH_AMC_ENABLE             (1u << 16)
#define TB371FC_RPMH_AMC_TRIGGER            (1u << 24)
#define TB371FC_MACOS_PE_VIDEO_FB_PA        0x0be000000ULL

/* ADC5 present bitmask (PM8150 / PM8150B / PM8150L). */
#define TB371FC_ADC5_BIT_PM8150             (1u << 0)
#define TB371FC_ADC5_BIT_PM8150B            (1u << 1)
#define TB371FC_ADC5_BIT_PM8150L            (1u << 2)

/* SM8250 TLMM 3-tile compact MMIO sub-windows (relative to 0x0f000000). */
#define TB371FC_TLMM_WEST_OFF               0x00185000u
#define TB371FC_TLMM_WEST_SIZE              0x00030000u
#define TB371FC_TLMM_NORTH_OFF              0x00500000u
#define TB371FC_TLMM_NORTH_SIZE             0x00086000u
#define TB371FC_TLMM_SOUTH_OFF              0x00904000u
#define TB371FC_TLMM_SOUTH_SIZE             0x0007a000u

/* 9 TB371FC stock GENI I2C bus indices. */
#define TB371FC_BUS_IDX_SE1                 0u
#define TB371FC_BUS_IDX_SE3                 1u
#define TB371FC_BUS_IDX_SE5                 2u
#define TB371FC_BUS_IDX_SE9                 3u
#define TB371FC_BUS_IDX_SE11                4u
#define TB371FC_BUS_IDX_SE13                5u
#define TB371FC_BUS_IDX_SE15                6u
#define TB371FC_BUS_IDX_SE16                7u
#define TB371FC_BUS_IDX_SE19                8u
#define TB371FC_BUS_COUNT                   9u

/* Bitmask definitions for i2c_slaves_present_mask. */
#define TB371FC_SLAVE_BIT_MM8013            (1u << 0)
#define TB371FC_SLAVE_BIT_KTZ_A             (1u << 1)
#define TB371FC_SLAVE_BIT_KTZ_B             (1u << 2)
#define TB371FC_SLAVE_BIT_PS5169            (1u << 3)
#define TB371FC_SLAVE_BIT_KBD_HID           (1u << 4)
#define TB371FC_SLAVE_BIT_TFA_SLOT0         (1u << 5)
#define TB371FC_SLAVE_BIT_TFA_SLOT1         (1u << 6)
#define TB371FC_SLAVE_BIT_TFA_SLOT2         (1u << 7)
#define TB371FC_SLAVE_BIT_TFA_SLOT3         (1u << 8)
#define TB371FC_SLAVE_BIT_NB7VPQ904M        (1u << 9)
#define TB371FC_SLAVE_BIT_DIO4480           (1u << 10)
#define TB371FC_SLAVE_BIT_CTN730            (1u << 11)
#define TB371FC_SLAVE_BIT_SMB1396           (1u << 12)

/* Bitmask definitions for apple_subsystems_mask & apple_services_active_mask. */
#define TB371FC_APPLE_SUBSYS_IOSURFACE      (1u << 0)  /* IOSurfaceRoot */
#define TB371FC_APPLE_SUBSYS_IOHID_SYSTEM   (1u << 1)  /* IOHIDSystem */
#define TB371FC_APPLE_SUBSYS_IOHID_RESOURCE (1u << 2)  /* IOHIDResource */
#define TB371FC_APPLE_SUBSYS_IOFRAMEBUFFER  (1u << 3)  /* IOFramebuffer */
#define TB371FC_APPLE_SUBSYS_IOAUDIO        (1u << 4)  /* IOAudioEngine */
#define TB371FC_APPLE_SUBSYS_IOMFB          (1u << 5)  /* IOMobileFramebuffer */
#define TB371FC_APPLE_SUBSYS_IOUSBHOST      (1u << 6)  /* IOUSBHostController */

#define TB371FC_APPLE_SUBSYS_WRANGLER       (1u << 7)  /* IODisplayWrangler */
#define TB371FC_APPLE_SUBSYS_CORE_SURFACE   (1u << 8)  /* IOCoreSurfaceRoot */
#define TB371FC_APPLE_SUBSYS_IOGPU          (1u << 9)  /* IOGPU */

/* Per-reader storage. The original telemetry layout remains unchanged. */
typedef struct tb371fc_live_display {
    unsigned int fb_width, fb_height, fb_rowbytes, fb_depth;
    unsigned int fb_nonzero_samples, fb_sampled_pixels;
    unsigned int display_bridge_present;
    unsigned int apple_subsystems_mask, apple_services_active_mask;
} tb371fc_live_display_t;

/* Board hardware bring-up state machine values. */
#define RA_TB371FC_BOARD_HW_NOT_ATTEMPTED   0u
#define RA_TB371FC_BOARD_HW_READY           1u
#define RA_TB371FC_BOARD_HW_NOT_THIS_BOARD  2u
#define RA_TB371FC_BOARD_HW_MAP_FAILED      3u
#define RA_TB371FC_BOARD_HW_INITIALIZING    4u

/*
 * Plain C telemetry snapshot published via read-only BSD sysctls (hw.tb371fc.*).
 * Fields use standard int / unsigned int for exact XNU SYSCTL_INT / SYSCTL_UINT ABI.
 */
typedef struct tb371fc_board_hw_telemetry {
    unsigned int init_state;
    unsigned int gcc_clocks_mask;
    unsigned int tlmm_ready;
    int panel_id_gpio82;
    int speaker_vendor_gpio71;

    unsigned int i2c_buses_online_mask;
    unsigned int i2c_slaves_present_mask;

    /* SE3 (0x0098c000 @ 0x55): Mitsumi MM8013C06 battery fuel gauge. */
    int mm8013_status;
    unsigned int mm8013_voltage_mv;
    int mm8013_temp_milli_c;
    unsigned int mm8013_soc_percent;
    unsigned int mm8013_soh_percent;
    unsigned int mm8013_full_charge_mah;
    unsigned int mm8013_remaining_mah;
    unsigned int mm8013_design_mah;
    int mm8013_avg_current_ma;
    int mm8013_inst_current_ma;
    unsigned int mm8013_cycle_count;
    unsigned int mm8013_charge_voltage_mv;

    /* SE5 / SE11 (@ 0x11): Dual Kinetic KTZ8866 LCD backlight. */
    int ktz_a_status;
    unsigned int ktz_a_brightness;
    int ktz_b_status;
    unsigned int ktz_b_brightness;

    /* SE9 (@ 0x28): Parade PS5169 Type-C/DP redriver. */
    int ps5169_status;
    unsigned int ps5169_chip_id;
    unsigned int ps5169_chip_rev;

    /* SE13 (@ 0x60): Lenovo Keyboard Cover HID-over-I2C v1.0. */
    int kbd_hid_status;
    unsigned int kbd_hid_vid;
    unsigned int kbd_hid_pid;

    /* SE15 (@ 0x34, 0x37, 0x36, 0x35): Quad NXP TFA9894 smart amplifiers. */
    int tfa9894_status[4];
    unsigned int tfa9894_rev[4];
    unsigned int tfa9894_present_mask;

    /* SE15 (@ 0x1c): ON Semi NB7VPQ904M redriver. */
    int nb7vpq904m_status;
    unsigned int nb7vpq904m_version;

    /* SE19 (@ 0x42): DIO4480 / FSA4480 Type-C SBU switch. */
    int dio4480_status;
    unsigned int dio4480_device_id;

    /* SE1 (@ 0x28): NXP CTN730 stylus wireless charger. */
    int ctn730_status;

    /* SE16 (@ 0x34): Qualcomm SMB1396 secondary charger (REVID subtype @ 0x0105). */
    int smb1396_status;
    unsigned int smb1396_subtype;

    /* Live PE_Video boot framebuffer & loaded Apple macOS 27.3 IOKit subsystems. */
    unsigned int fb_width;
    unsigned int fb_height;
    unsigned int fb_rowbytes;
    unsigned int fb_depth;
    unsigned int fb_nonzero_samples;
    unsigned int apple_subsystems_mask;
    unsigned int apple_services_active_mask;

    /* Stage 6E: PM8150 SPMI Buttons (observer read-only) & PM8150/B/L ADC5. */
    unsigned int spmi_arb_version;
    unsigned int spmi_max_apids;
    int btn_status;
    int btn_pon_apid;
    int btn_gpio6_apid;
    unsigned int btn_gpio6_type;
    unsigned int btn_mask;
    unsigned int adc5_present_mask;
    unsigned int adc5_pm8150_subtype;
    unsigned int adc5_die_temp_raw;
    unsigned int adc5_vph_pwr_raw;

    /* Stage 6E: SM8250 GENI SPI SE14 & Novatek NT36532 Touchscreen. */
    unsigned int spi14_clk_ready;
    int spi14_status;
    unsigned int spi14_proto;
    unsigned int spi14_fifo_depth;
    unsigned int spi14_hz;
    int touch_status;
    unsigned int touch_trim_id;
    unsigned int touch_cascade;

    /* Stage 6E: Apps SMMUv500, QFPROM GPU Fuse, & Staged KGSL GPU SMMUv500. */
    unsigned int apps_smmu_idr0;
    unsigned int apps_smmu_idr7;
    unsigned int qfprom_gpu_speed_bin;
    unsigned int kgsl_gpu_cx_on;
    unsigned int kgsl_smmu_idr0;
    unsigned int kgsl_smmu_idr7;

    /* Stage 6F: explicit RPMh GPU-DRV CX vote/on/off/final-on proof. */
    unsigned int rpmh_cx_vote_level;
    unsigned int rpmh_cx_vote_ok;
    unsigned int gpu_cx_off_verified;
    unsigned int gpu_cx_final_on;
    unsigned int gpu_cx_probe_status;
    /* Stage 6F: PE_Video-to-QEMU firmware framebuffer scanout bridge. */
    unsigned int display_bridge_present;

    /* Bounded SE13 report map. Its presence does not imply an input event. */
    int kbd_report_status;
    unsigned int kbd_report_length;
    unsigned int kbd_max_input_length;
    uint8_t kbd_report_descriptor[1024];
} tb371fc_board_hw_telemetry_t;

#if defined(XNU_ROUTE_A_TB371FC_BOARD_HW) && XNU_ROUTE_A_TB371FC_BOARD_HW

extern tb371fc_board_hw_telemetry_t g_route_a_tb371fc_board_hw;

int RouteATb371fcBoardHwInitialize(void);
void RouteATb371fcBoardHwRefreshLive(void);
void RouteATb371fcBoardHwReadDisplay(tb371fc_live_display_t *sample, int read_pixels);

#if defined(ROUTE_A_TB371FC_BOARD_HW_HOST_TEST)
#include "../../route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.h"

unsigned int tb371fc_board_test_prefix(tb371fc_live_display_t *t, uint64_t address,
                                       uint64_t offset, uint64_t length);
void tb371fc_board_test_display(tb371fc_live_display_t *out, int (*instances)(const char *),
                                const volatile uint32_t *words, unsigned int bytes,
                                unsigned int width, unsigned int height, unsigned int stride);

typedef struct tb371fc_board_hw_bus_ops {
    const tb371fc_mmio_ops_t *gcc;
    const tb371fc_mmio_ops_t *tlmm;
    const tb371fc_mmio_ops_t *geni_i2c[TB371FC_BUS_COUNT];
    int enable_board_power_gpios;
    /* Optional Stage 6E apertures (NULL skips cleanly). */
    const tb371fc_mmio_ops_t *spmi_core;
    const tb371fc_mmio_ops_t *spmi_config;
    const tb371fc_mmio_ops_t *spmi_observer;
    const tb371fc_mmio_ops_t *spmi_chnls;
    const tb371fc_mmio_ops_t *spi14_se;
    const tb371fc_mmio_ops_t *spi14_wrapper;
    const tb371fc_mmio_ops_t *apps_smmu;
    const tb371fc_mmio_ops_t *qfprom;
    const tb371fc_mmio_ops_t *gpucc;
    const tb371fc_mmio_ops_t *kgsl_smmu;
    const tb371fc_mmio_ops_t *gpu_rscc;
} tb371fc_board_hw_bus_ops_t;

void tb371fc_board_hw_probe_all(
    const tb371fc_board_hw_bus_ops_t *bus_ops,
    tb371fc_board_hw_telemetry_t *out);
#endif /* ROUTE_A_TB371FC_BOARD_HW_HOST_TEST */

#endif /* XNU_ROUTE_A_TB371FC_BOARD_HW */

#ifdef __cplusplus
}
#endif

#endif /* ROUTE_A_TB371FC_BOARD_HW_H */
