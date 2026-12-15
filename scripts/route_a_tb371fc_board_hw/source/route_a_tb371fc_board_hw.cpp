/* SPDX-License-Identifier: MIT */
/*
 * Route A TB371FC SM8250 Board Hardware Bring-Up Implementation.
 *
 * Maps SM8250 GCC, 3-tile TLMM, and all 9 stock QUPv3 GENI I2C apertures in
 * XNU IOKit (or injected host ops during unit testing), enables QUPv3 clock
 * branches non-destructively, reads TLMM strap GPIOs (Panel ID GPIO82, Speaker
 * Vendor GPIO71), and probes all TB371FC I2C peripherals read-only.
 */
#include "route_a_tb371fc_board_hw.h"

#if defined(XNU_ROUTE_A_TB371FC_BOARD_HW) && XNU_ROUTE_A_TB371FC_BOARD_HW

#include "../../route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.h"
#include "../../route_a_tb371fc_tlmm_periph/source/route_a_tb371fc_tlmm_periph.h"
extern "C" {
#include "../../../package/QcomGeniSpi/GeniSpi.h"
#include "../../../package/NovatekProtocol/NvtProtocol.h"
}

#if !defined(ROUTE_A_TB371FC_BOARD_HW_HOST_TEST)
#ifndef IOKIT_ENABLE_SHARED_PTR
#define IOKIT_ENABLE_SHARED_PTR 1
#endif
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>
#endif

extern "C" {
tb371fc_board_hw_telemetry_t g_route_a_tb371fc_board_hw = {};
}

namespace {

/* SM8250 400 kHz Fast-Mode I2C over 19.2 MHz XO: divider=1, cycle=48 (19.2e6 / 48 = 400 kHz). */
constexpr uint32_t kGeniI2cFastModeClkCfg = (1u << 4) | 1u;
constexpr uint32_t kGeniI2cFastModeSclCounters = (15u << 20) | (20u << 10) | 48u;
constexpr uint32_t kGeniI2cPollBudget = 4096u;
constexpr uint8_t kTfaRegRevision = 0x03u;

struct GeniBusDesc {
    uint32_t bus_idx;
    uint32_t se_id;
    uint64_t pa;
    uint32_t cbcr_off;
    uint32_t vote_off;
    uint32_t vote_bits;
};

constexpr GeniBusDesc kGeniBuses[TB371FC_BUS_COUNT] = {
    { TB371FC_BUS_IDX_SE1,  1u,  TB371FC_GENI_I2C_SE1_CTN730_PA,   TB371FC_GCC_CBCR_W0_S1,
      TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W0_M_AHB | TB371FC_GCC_VOTE1_W0_S_AHB | TB371FC_GCC_VOTE1_W0_S1 },
    { TB371FC_BUS_IDX_SE3,  3u,  TB371FC_GENI_I2C_SE3_MM8013_PA,   TB371FC_GCC_CBCR_W0_S3,
      TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W0_M_AHB | TB371FC_GCC_VOTE1_W0_S_AHB | TB371FC_GCC_VOTE1_W0_S3 },
    { TB371FC_BUS_IDX_SE5,  5u,  TB371FC_GENI_I2C_SE5_KTZ_A_PA,    TB371FC_GCC_CBCR_W0_S5,
      TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W0_M_AHB | TB371FC_GCC_VOTE1_W0_S_AHB | TB371FC_GCC_VOTE1_W0_S5 },
    { TB371FC_BUS_IDX_SE9,  9u,  TB371FC_GENI_I2C_SE9_PS5169_PA,   TB371FC_GCC_CBCR_W1_S1,
      TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB | TB371FC_GCC_VOTE1_W1_S1 },
    { TB371FC_BUS_IDX_SE11, 11u, TB371FC_GENI_I2C_SE11_KTZ_B_PA,   TB371FC_GCC_CBCR_W1_S3,
      TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB | TB371FC_GCC_VOTE1_W1_S3 },
    { TB371FC_BUS_IDX_SE13, 13u, TB371FC_GENI_I2C_SE13_KBD_HID_PA, TB371FC_GCC_CBCR_W1_S5,
      TB371FC_GCC_APCS_VOTE_1_OFF, TB371FC_GCC_VOTE1_W1_M_AHB | TB371FC_GCC_VOTE1_W1_S_AHB | TB371FC_GCC_VOTE1_W1_S5 },
    { TB371FC_BUS_IDX_SE15, 15u, TB371FC_GENI_I2C_SE15_AUDIO_DP_PA, TB371FC_GCC_CBCR_W2_S1,
      TB371FC_GCC_APCS_VOTE_2_OFF, TB371FC_GCC_VOTE2_W2_M_AHB | TB371FC_GCC_VOTE2_W2_S_AHB | TB371FC_GCC_VOTE2_W2_S1 },
    { TB371FC_BUS_IDX_SE16, 16u, TB371FC_GENI_I2C_SE16_SMB1396_PA, TB371FC_GCC_CBCR_W2_S2,
      TB371FC_GCC_APCS_VOTE_2_OFF, TB371FC_GCC_VOTE2_W2_M_AHB | TB371FC_GCC_VOTE2_W2_S_AHB | TB371FC_GCC_VOTE2_W2_S2 },
    { TB371FC_BUS_IDX_SE19, 19u, TB371FC_GENI_I2C_SE19_FSA4480_PA, TB371FC_GCC_CBCR_W2_S5,
      TB371FC_GCC_APCS_VOTE_2_OFF, TB371FC_GCC_VOTE2_W2_M_AHB | TB371FC_GCC_VOTE2_W2_S_AHB | TB371FC_GCC_VOTE2_W2_S5 },
};

void reset_telemetry_defaults(tb371fc_board_hw_telemetry_t *out) {
    out->gcc_clocks_mask = 0u;
    out->tlmm_ready = 0u;
    out->panel_id_gpio82 = -1;
    out->speaker_vendor_gpio71 = -1;
    out->i2c_buses_online_mask = 0u;
    out->i2c_slaves_present_mask = 0u;

    out->mm8013_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->mm8013_voltage_mv = 0u;
    out->mm8013_temp_milli_c = 0;
    out->mm8013_soc_percent = 0u;
    out->mm8013_soh_percent = 0u;
    out->mm8013_full_charge_mah = 0u;
    out->mm8013_remaining_mah = 0u;
    out->mm8013_design_mah = 0u;
    out->mm8013_avg_current_ma = 0;
    out->mm8013_inst_current_ma = 0;
    out->mm8013_cycle_count = 0u;
    out->mm8013_charge_voltage_mv = 0u;

    out->ktz_a_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->ktz_a_brightness = 0u;
    out->ktz_b_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->ktz_b_brightness = 0u;

    out->ps5169_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->ps5169_chip_id = 0u;
    out->ps5169_chip_rev = 0u;

    out->kbd_hid_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->kbd_hid_vid = 0u;
    out->kbd_hid_pid = 0u;
    out->kbd_report_status = TB371FC_I2C_ERR_INVALID;
    out->kbd_report_length = 0u;
    out->kbd_max_input_length = 0u;
    for (auto &byte : out->kbd_report_descriptor) byte = 0u;

    for (unsigned i = 0u; i < TB371FC_TFA9894_COUNT; ++i) {
        out->tfa9894_status[i] = static_cast<int>(TB371FC_I2C_ERR_INVALID);
        out->tfa9894_rev[i] = 0u;
    }
    out->tfa9894_present_mask = 0u;

    out->nb7vpq904m_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->nb7vpq904m_version = 0u;

    out->dio4480_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->dio4480_device_id = 0u;

    out->ctn730_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->smb1396_status = static_cast<int>(TB371FC_I2C_ERR_INVALID);
    out->smb1396_subtype = 0u;

    out->fb_width = 0u;
    out->fb_height = 0u;
    out->fb_rowbytes = 0u;
    out->fb_depth = 0u;
    out->fb_nonzero_samples = 0u;
    out->apple_subsystems_mask = 0u;
    out->apple_services_active_mask = 0u;

    out->spmi_arb_version = 0u;
    out->spmi_max_apids = 0u;
    out->btn_status = -19;
    out->btn_pon_apid = -1;
    out->btn_gpio6_apid = -1;
    out->btn_gpio6_type = 0u;
    out->btn_mask = 0u;
    out->adc5_present_mask = 0u;
    out->adc5_pm8150_subtype = 0u;
    out->adc5_die_temp_raw = 0u;
    out->adc5_vph_pwr_raw = 0u;

    out->spi14_clk_ready = 0u;
    out->spi14_status = -19;
    out->spi14_proto = 0u;
    out->spi14_fifo_depth = 0u;
    out->spi14_hz = 0u;
    out->touch_status = -19;
    out->touch_trim_id = 0u;
    out->touch_cascade = 0u;

    out->apps_smmu_idr0 = 0u;
    out->apps_smmu_idr7 = 0u;
    out->qfprom_gpu_speed_bin = 0u;
    out->kgsl_gpu_cx_on = 0u;
    out->kgsl_smmu_idr0 = 0u;
    out->kgsl_smmu_idr7 = 0u;

    out->rpmh_cx_vote_level = 0u;
    out->rpmh_cx_vote_ok = 0u;
    out->gpu_cx_off_verified = 0u;
    out->gpu_cx_final_on = 0u;
    out->gpu_cx_probe_status = RA_TB371FC_BOARD_HW_NOT_ATTEMPTED;
    out->display_bridge_present = 0u;
}

void enable_qupv3_gcc_clocks(
    const tb371fc_mmio_ops_t *gcc,
    unsigned int *out_mask) {
    *out_mask = 0u;
    if (gcc == nullptr || gcc->read32 == nullptr || gcc->write32 == nullptr) {
        return;
    }

    uint32_t v1_add = 0u;
    uint32_t v2_add = 0u;
    for (unsigned i = 0u; i < TB371FC_BUS_COUNT; ++i) {
        if (kGeniBuses[i].vote_off == TB371FC_GCC_APCS_VOTE_1_OFF) {
            v1_add |= kGeniBuses[i].vote_bits;
        } else {
            v2_add |= kGeniBuses[i].vote_bits;
        }
    }

    /* Preserve all existing vote bits (including wrap1_s4 console UART bit 26). */
    uint32_t cur1 = gcc->read32(gcc->ctx, TB371FC_GCC_APCS_VOTE_1_OFF);
    gcc->write32(gcc->ctx, TB371FC_GCC_APCS_VOTE_1_OFF, cur1 | v1_add);
    uint32_t cur2 = gcc->read32(gcc->ctx, TB371FC_GCC_APCS_VOTE_2_OFF);
    gcc->write32(gcc->ctx, TB371FC_GCC_APCS_VOTE_2_OFF, cur2 | v2_add);

    unsigned int mask = 0u;
    for (unsigned i = 0u; i < TB371FC_BUS_COUNT; ++i) {
        for (unsigned poll = 0u; poll < 64u; ++poll) {
            uint32_t cbcr = gcc->read32(gcc->ctx, kGeniBuses[i].cbcr_off);
            if ((cbcr & TB371FC_GCC_CBCR_CLK_OFF) == 0u) {
                mask |= (1u << i);
                break;
            }
            if (gcc->delay_us != nullptr) {
                gcc->delay_us(gcc->ctx, 1u);
            }
        }
    }
    *out_mask = mask;
}

bool init_geni_bus(
    const tb371fc_mmio_ops_t *ops,
    tb371fc_geni_i2c_t *bus) {
    if (ops == nullptr || ops->read32 == nullptr || ops->write32 == nullptr) {
        return false;
    }
    return tb371fc_geni_i2c_init(
        bus,
        ops,
        kGeniI2cFastModeClkCfg,
        kGeniI2cFastModeSclCounters,
        kGeniI2cPollBudget) == TB371FC_I2C_OK;
}

void probe_board_hw_core(
    const tb371fc_mmio_ops_t *gcc,
    const tb371fc_mmio_ops_t *tlmm_ops,
    const tb371fc_mmio_ops_t *const geni_ops[TB371FC_BUS_COUNT],
    int enable_board_power_gpios,
    tb371fc_board_hw_telemetry_t *out) {
    reset_telemetry_defaults(out);

    /* 1. Enable SM8250 GCC QUPv3 wrapper + I2C SE clock branches. */
    enable_qupv3_gcc_clocks(gcc, &out->gcc_clocks_mask);

    /* 2. Probe SM8250 TLMM board strap GPIOs (and opt-in power/reset sequencers). */
    if (tlmm_ops != nullptr && tlmm_ops->read32 != nullptr && tlmm_ops->write32 != nullptr) {
        tb371fc_tlmm_t tlmm = {};
        if (tb371fc_tlmm_init(&tlmm, tlmm_ops) == TB371FC_I2C_OK) {
            out->tlmm_ready = 1u;
            int panel_id = -1;
            if (tb371fc_tlmm_get_input(&tlmm, TB371FC_GPIO_PANEL_ID, &panel_id) == TB371FC_I2C_OK) {
                out->panel_id_gpio82 = panel_id;
            }
            tb371fc_speaker_vendor_t vendor = TB371FC_SPEAKER_VENDOR_YC;
            if (tb371fc_board_read_speaker_id(&tlmm, &vendor) == TB371FC_I2C_OK) {
                out->speaker_vendor_gpio71 = static_cast<int>(vendor);
            }
            if (enable_board_power_gpios) {
                /* Opt-in via tb371fc-board-power-enable=1: drive board enable/reset rails. */
                (void)tb371fc_board_enable_ktz8866_hwen(&tlmm, 1);
                (void)tb371fc_board_power_sequence_kbd_cover(&tlmm);
                (void)tb371fc_board_reset_quad_tfa9894(&tlmm);
                (void)tb371fc_tlmm_set_output(&tlmm, TB371FC_GPIO_CTN730_RESET, 0);
                (void)tb371fc_tlmm_set_output(&tlmm, TB371FC_GPIO_CTN730_ENABLE, 1);
            }
        }
    }

    /* 3. Probe all 9 TB371FC GENI I2C buses whose GCC clock unhalted. */
    /* SE3: Mitsumi MM8013C06 battery fuel gauge (0x0098c000 @ 0x55). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE3)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE3], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE3);
            tb371fc_mm8013_snapshot_t snap = {};
            tb371fc_i2c_status_t st = tb371fc_mm8013_read_snapshot(&bus, &snap);
            out->mm8013_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_MM8013;
                out->mm8013_voltage_mv = snap.voltage_mv;
                out->mm8013_temp_milli_c = snap.temp_milli_c;
                out->mm8013_soc_percent = snap.soc_percent;
                out->mm8013_soh_percent = snap.soh_percent;
                out->mm8013_full_charge_mah = snap.full_charge_mah;
                out->mm8013_remaining_mah = snap.remaining_mah;
                out->mm8013_design_mah = snap.design_capacity_mah;
                out->mm8013_avg_current_ma = snap.avg_current_ma;
                out->mm8013_inst_current_ma = snap.inst_current_ma;
                out->mm8013_cycle_count = snap.cycle_count;
                out->mm8013_charge_voltage_mv = snap.charge_voltage_mv;
            }
        }
    }

    /* SE5: Kinetic KTZ8866 backlight A (0x00994000 @ 0x11). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE5)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE5], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE5);
            uint16_t brt = 0u;
            uint8_t en = 0u;
            tb371fc_i2c_status_t st = tb371fc_ktz8866_read_brightness_single(&bus, &brt, &en);
            out->ktz_a_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_KTZ_A;
                out->ktz_a_brightness = brt;
            }
        }
    }

    /* SE11: Kinetic KTZ8866 backlight B (0x00a8c000 @ 0x11). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE11)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE11], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE11);
            uint16_t brt = 0u;
            uint8_t en = 0u;
            tb371fc_i2c_status_t st = tb371fc_ktz8866_read_brightness_single(&bus, &brt, &en);
            out->ktz_b_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_KTZ_B;
                out->ktz_b_brightness = brt;
            }
        }
    }

    /* SE9: Parade PS5169 Type-C/DP redriver (0x00a84000 @ 0x28). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE9)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE9], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE9);
            uint16_t cid = 0u;
            uint16_t rev = 0u;
            tb371fc_i2c_status_t st = tb371fc_ps5169_probe(&bus, &cid, &rev);
            out->ps5169_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_PS5169;
                out->ps5169_chip_id = cid;
                out->ps5169_chip_rev = rev;
            }
        }
    }

    /* SE13: Lenovo Keyboard Cover HID-over-I2C v1.0 (0x00a94000 @ 0x60). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE13)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE13], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE13);
            tb371fc_kbd_hid_desc_t desc = {};
            tb371fc_i2c_status_t st = tb371fc_kbd_hid_read_descriptor(&bus, &desc);
            out->kbd_hid_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_KBD_HID;
                out->kbd_hid_vid = desc.vendor_id;
                out->kbd_hid_pid = desc.product_id;
                out->kbd_max_input_length = desc.max_input_len;
                // Read only the report map while the SE13 mapping is live.
                // At 400 kHz a 604-byte map alone takes about 13.6 ms. Allow
                // 9 clocks/byte plus four address/register bytes, rounded up
                // in one-us poll steps, on this new transaction only.
                size_t n = 0u;
                if (desc.report_desc_length <= sizeof(out->kbd_report_descriptor)) {
                    bus.poll_budget += ((desc.report_desc_length + 4u) * 45u + 1u) / 2u;
                }
                st = tb371fc_kbd_hid_read_report_descriptor(
                    &bus, &desc, out->kbd_report_descriptor,
                    sizeof(out->kbd_report_descriptor), &n);
                out->kbd_report_status = static_cast<int>(st);
                if (st == TB371FC_I2C_OK) {
                    out->kbd_report_length = static_cast<unsigned int>(n);
                } else {
                    for (auto &byte : out->kbd_report_descriptor) byte = 0u;
                }
            }
        }
    }

    /* SE15: Quad NXP TFA9894 (TDM slots 0..3: 0x34, 0x37, 0x36, 0x35) + NB7VPQ904M (0x1c). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE15)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE15], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE15);
            for (uint8_t slot = 0u; slot < TB371FC_TFA9894_COUNT; ++slot) {
                const tb371fc_tfa9894_channel_desc_t *ch = tb371fc_tfa9894_slot_desc(slot);
                if (ch == nullptr) {
                    continue;
                }
                uint16_t rev = 0u;
                tb371fc_i2c_status_t st = tb371fc_tfa9894_read_reg(&bus, ch->addr7, kTfaRegRevision, &rev);
                out->tfa9894_status[slot] = static_cast<int>(st);
                if (st == TB371FC_I2C_OK) {
                    out->tfa9894_rev[slot] = rev;
                    out->tfa9894_present_mask |= (1u << slot);
                    out->i2c_slaves_present_mask |= (TB371FC_SLAVE_BIT_TFA_SLOT0 << slot);
                }
            }
            uint8_t ver = 0u;
            tb371fc_i2c_status_t nb_st = tb371fc_nb7vpq904m_read_version(&bus, &ver);
            out->nb7vpq904m_status = static_cast<int>(nb_st);
            if (nb_st == TB371FC_I2C_OK) {
                out->nb7vpq904m_version = ver;
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_NB7VPQ904M;
            }
        }
    }

    /* SE19: DIO4480 / FSA4480 Type-C SBU switch (0x00894000 @ 0x42). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE19)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE19], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE19);
            uint8_t dev_id = 0u;
            tb371fc_i2c_status_t st = tb371fc_dio4480_probe(&bus, &dev_id);
            out->dio4480_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->dio4480_device_id = dev_id;
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_DIO4480;
            }
        }
    }

    /* SE1: NXP CTN730 stylus wireless charger (0x00984000 @ 0x28, read-safe 2-byte header). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE1)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE1], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE1);
            uint8_t hdr[2] = {0u, 0u};
            tb371fc_i2c_status_t st = tb371fc_geni_i2c_read(&bus, TB371FC_CTN730_I2C_ADDR, hdr, sizeof(hdr));
            out->ctn730_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_CTN730;
            }
        }
    }

    /* SE16: Qualcomm SMB1396 secondary charger (0x00888000 @ 0x34, QPNP REVID subtype 0x0105). */
    if ((out->gcc_clocks_mask & (1u << TB371FC_BUS_IDX_SE16)) != 0u) {
        tb371fc_geni_i2c_t bus = {};
        if (init_geni_bus(geni_ops[TB371FC_BUS_IDX_SE16], &bus)) {
            out->i2c_buses_online_mask |= (1u << TB371FC_BUS_IDX_SE16);
            uint8_t reg_addr[2] = {0x01u, 0x05u};
            uint8_t val = 0u;
            tb371fc_i2c_status_t st = tb371fc_geni_i2c_write_read(
                &bus, TB371FC_SMB1396_I2C_ADDR, reg_addr, sizeof(reg_addr), &val, 1u);
            out->smb1396_status = static_cast<int>(st);
            if (st == TB371FC_I2C_OK) {
                out->smb1396_subtype = val;
                out->i2c_slaves_present_mask |= TB371FC_SLAVE_BIT_SMB1396;
            }
        }
    }
}

/* ---------- Stage 6E: SPMI Buttons + ADC5, GENI SPI14 + NT36532 Touch, SMMU/QFPROM/GPU ---------- */

constexpr uint32_t kSpmiArbCmdOff = 0x00u;
constexpr uint32_t kSpmiArbStatusOff = 0x08u;
constexpr uint32_t kSpmiArbWdata0Off = 0x10u;
constexpr uint32_t kSpmiArbRdata0Off = 0x18u;
constexpr uint32_t kSpmiExtWritelOp = 0u;
constexpr uint32_t kSpmiExtReadlOp = 1u;

int spmi_find_apid(
    const tb371fc_mmio_ops_t *core,
    const tb371fc_mmio_ops_t *config,
    unsigned int max_apids,
    unsigned int ppid,
    bool *out_ee0_owned) {
    int best = -1;
    bool owned = false;
    for (unsigned int i = 0u; i < max_apids; ++i) {
        uint32_t entry = core->read32(core->ctx, 0x900u + 4u * i);
        if (entry == 0u || ((entry >> 8) & 0xfffu) != ppid) {
            continue;
        }
        bool is_ee0 = (config->read32(config->ctx, 0x700u + 4u * i) & 7u) == 0u;
        if (best < 0 || is_ee0) {
            best = static_cast<int>(i);
            owned = is_ee0;
        }
    }
    if (out_ee0_owned != nullptr) {
        *out_ee0_owned = owned;
    }
    return best;
}

int spmi_obs_read8(
    const tb371fc_mmio_ops_t *obs,
    unsigned int apid,
    uint8_t reg,
    uint8_t *out_val) {
    if (obs == nullptr || obs->read32 == nullptr || obs->write32 == nullptr || apid >= 512u) {
        return -22;
    }
    const uint32_t base = apid * 0x80u;
    obs->write32(obs->ctx, base + kSpmiArbCmdOff,
        (kSpmiExtReadlOp << 27) | (static_cast<uint32_t>(reg) << 4));
    for (unsigned int poll = 0u; poll < 1000u; ++poll) {
        uint32_t st = obs->read32(obs->ctx, base + kSpmiArbStatusOff);
        if ((st & 1u) != 0u) {
            if ((st & 0xeu) != 0u) {
                return -5;
            }
            *out_val = static_cast<uint8_t>(obs->read32(obs->ctx, base + kSpmiArbRdata0Off) & 0xffu);
            return 0;
        }
        if (obs->delay_us != nullptr) {
            obs->delay_us(obs->ctx, 1u);
        }
    }
    return -110;
}

int spmi_chnl_write8(
    const tb371fc_mmio_ops_t *chnls,
    unsigned int apid,
    uint8_t reg,
    uint8_t val) {
    if (chnls == nullptr || chnls->read32 == nullptr || chnls->write32 == nullptr ||
        apid >= TB371FC_SPMI_CHNLS_MAX_MAPPED_APIDS) {
        return -22;
    }
    const uint32_t base = apid * TB371FC_SPMI_CHNLS_APID_STRIDE;
    chnls->write32(chnls->ctx, base + kSpmiArbWdata0Off, static_cast<uint32_t>(val));
    chnls->write32(chnls->ctx, base + kSpmiArbCmdOff,
        (kSpmiExtWritelOp << 27) | (static_cast<uint32_t>(reg) << 4));
    for (unsigned int poll = 0u; poll < 1000u; ++poll) {
        uint32_t st = chnls->read32(chnls->ctx, base + kSpmiArbStatusOff);
        if ((st & 1u) != 0u) {
            return ((st & 0xeu) != 0u) ? -5 : 0;
        }
        if (chnls->delay_us != nullptr) {
            chnls->delay_us(chnls->ctx, 1u);
        }
    }
    return -110;
}

int adc5_sample_channel(
    const tb371fc_mmio_ops_t *obs,
    const tb371fc_mmio_ops_t *chnls,
    unsigned int apid,
    uint8_t channel,
    uint16_t *out_raw) {
    int rc = spmi_chnl_write8(chnls, apid, 0x44u, channel); /* ADC5_USR_CH_SEL_CTL */
    if (rc == 0) rc = spmi_chnl_write8(chnls, apid, 0x46u, 0x80u); /* ADC5_USR_EN_CTL1 */
    if (rc == 0) rc = spmi_chnl_write8(chnls, apid, 0x47u, 0x80u); /* ADC5_USR_CONV_REQ */
    if (rc != 0) return rc;
    uint8_t st = 0u;
    for (unsigned int poll = 0u; poll < 100u; ++poll) {
        rc = spmi_obs_read8(obs, apid, 0x08u, &st); /* ADC5_USR_STATUS1 */
        if (rc != 0) return rc;
        if ((st & 0x01u) != 0u) break;
        if (obs->delay_us != nullptr) obs->delay_us(obs->ctx, 10u);
    }
    if ((st & 0x01u) == 0u) return -110;
    uint8_t d0 = 0u, d1 = 0u;
    rc = spmi_obs_read8(obs, apid, 0x50u, &d0);
    if (rc == 0) rc = spmi_obs_read8(obs, apid, 0x51u, &d1);
    if (rc != 0) return rc;
    *out_raw = static_cast<uint16_t>(d0) | (static_cast<uint16_t>(d1) << 8);
    return 0;
}

void probe_spmi_buttons_and_adc5(
    const tb371fc_mmio_ops_t *core,
    const tb371fc_mmio_ops_t *config,
    const tb371fc_mmio_ops_t *obs,
    const tb371fc_mmio_ops_t *chnls,
    int enable_board_power_gpios,
    tb371fc_board_hw_telemetry_t *out) {
    if (core == nullptr || core->read32 == nullptr ||
        config == nullptr || config->read32 == nullptr ||
        obs == nullptr || obs->read32 == nullptr || obs->write32 == nullptr) {
        return;
    }
    uint32_t ver = core->read32(core->ctx, 0x00u);
    uint32_t count = core->read32(core->ctx, 0x04u) & 0x7ffu;
    out->spmi_arb_version = ver;
    out->spmi_max_apids = count;
    if (ver < 0x50000000u || ver >= 0x70000000u || count == 0u || count > 512u) {
        return;
    }

    /* 1. Read-only PM8150 Buttons observer probe (PON PPID 0x008 + GPIO6 PPID 0x0c5). */
    int pon_apid = spmi_find_apid(core, config, count, TB371FC_SPMI_PPID_PM8150_PON, nullptr);
    int gpio6_apid = spmi_find_apid(core, config, count, TB371FC_SPMI_PPID_PM8150_GPIO6, nullptr);
    out->btn_pon_apid = pon_apid;
    out->btn_gpio6_apid = gpio6_apid;
    if (pon_apid >= 0 && gpio6_apid >= 0) {
        uint8_t type = 0u, subtype = 0u, mode = 0u, en = 0u, pon_rt = 0u, gpio_rt = 0u;
        int rc = spmi_obs_read8(obs, static_cast<unsigned int>(gpio6_apid), 0x04u, &type);
        if (rc == 0) rc = spmi_obs_read8(obs, static_cast<unsigned int>(gpio6_apid), 0x05u, &subtype);
        if (rc == 0) rc = spmi_obs_read8(obs, static_cast<unsigned int>(gpio6_apid), 0x40u, &mode);
        if (rc == 0) rc = spmi_obs_read8(obs, static_cast<unsigned int>(gpio6_apid), 0x46u, &en);
        out->btn_gpio6_type = type;
        bool low_voltage = (subtype >= 0x10u && subtype <= 0x13u);
        unsigned int dir = low_voltage ? (mode & 3u) : ((mode >> 4) & 7u);
        if (rc == 0 && type == 0x10u && (en & 0x80u) != 0u && dir == 0u) {
            rc = spmi_obs_read8(obs, static_cast<unsigned int>(pon_apid), 0x10u, &pon_rt);
            if (rc == 0) rc = spmi_obs_read8(obs, static_cast<unsigned int>(gpio6_apid), 0x10u, &gpio_rt);
            if (rc == 0) {
                out->btn_mask = ((pon_rt & 1u) ? 2u : 0u) |
                                ((pon_rt & 2u) ? 8u : 0u) |
                                ((gpio_rt & 1u) ? 0u : 4u);
                out->btn_status = 0;
            } else {
                out->btn_status = rc;
            }
        } else {
            out->btn_status = (rc != 0) ? rc : -22;
        }
    }

    /* 2. PM8150 / PM8150B / PM8150L SPMI ADC5 probe (REVID read-only; opt-in EE0 sample). */
    struct Adc5Target { unsigned int ppid; unsigned int bit; };
    static const Adc5Target kAdc5Targets[3] = {
        { TB371FC_SPMI_PPID_PM8150_ADC5,  TB371FC_ADC5_BIT_PM8150  },
        { TB371FC_SPMI_PPID_PM8150B_ADC5, TB371FC_ADC5_BIT_PM8150B },
        { TB371FC_SPMI_PPID_PM8150L_ADC5, TB371FC_ADC5_BIT_PM8150L },
    };
    for (unsigned int i = 0u; i < 3u; ++i) {
        bool ee0_owned = false;
        int apid = spmi_find_apid(core, config, count, kAdc5Targets[i].ppid, &ee0_owned);
        if (apid < 0) continue;
        uint8_t ptype = 0u, psub = 0u;
        if (spmi_obs_read8(obs, static_cast<unsigned int>(apid), 0x04u, &ptype) == 0 &&
            spmi_obs_read8(obs, static_cast<unsigned int>(apid), 0x05u, &psub) == 0 &&
            ptype == 0x08u && psub == 0x09u) {
            out->adc5_present_mask |= kAdc5Targets[i].bit;
            if (kAdc5Targets[i].bit == TB371FC_ADC5_BIT_PM8150) {
                out->adc5_pm8150_subtype = psub;
                if (enable_board_power_gpios && ee0_owned && chnls != nullptr) {
                    uint16_t raw_die = 0u, raw_vph = 0u;
                    if (adc5_sample_channel(obs, chnls, static_cast<unsigned int>(apid), 0x06u, &raw_die) == 0) {
                        out->adc5_die_temp_raw = raw_die;
                    }
                    if (adc5_sample_channel(obs, chnls, static_cast<unsigned int>(apid), 0x83u, &raw_vph) == 0) {
                        out->adc5_vph_pwr_raw = raw_vph;
                    }
                }
            }
        }
    }
}

uint32_t geni_spi_mmio_rd(void *ctx, uint32_t reg) {
    const auto *ops = static_cast<const tb371fc_mmio_ops_t *>(ctx);
    return ops->read32(ops->ctx, reg);
}

void geni_spi_mmio_wr(void *ctx, uint32_t reg, uint32_t val) {
    const auto *ops = static_cast<const tb371fc_mmio_ops_t *>(ctx);
    ops->write32(ops->ctx, reg, val);
}

void geni_spi_mmio_delay(void *ctx, unsigned int us) {
    const auto *ops = static_cast<const tb371fc_mmio_ops_t *>(ctx);
    if (ops->delay_us != nullptr) {
        ops->delay_us(ops->ctx, us);
    }
}

uint64_t rcg_clock_rate_hz(uint32_t cfg, uint32_t m, uint32_t n) {
    unsigned int src = (cfg >> 8) & 7u;
    unsigned int hid = cfg & 31u;
    unsigned int mode = (cfg >> 12) & 3u;
    uint64_t hz = (src == 0u) ? 19200000ULL : (src == 1u) ? 600000000ULL : (src == 6u) ? 300000000ULL : 0ULL;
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

struct NvtProbeCtx {
    struct geni_spi *spi;
    tb371fc_tlmm_t *tlmm;
    const tb371fc_mmio_ops_t *delay_ops;
};

int nvt_spi_xfer(void *ctx, const uint8_t *tx, uint8_t *rx, size_t len) {
    auto *p = static_cast<NvtProbeCtx *>(ctx);
    return geni_spi_transfer(p->spi, tx, rx, len, 0u);
}

void nvt_delay_ms(void *ctx, unsigned int ms) {
    auto *p = static_cast<NvtProbeCtx *>(ctx);
    if (p->delay_ops != nullptr && p->delay_ops->delay_us != nullptr) {
        for (unsigned int i = 0u; i < ms; ++i) {
            p->delay_ops->delay_us(p->delay_ops->ctx, 1000u);
        }
    }
}

void nvt_reset_gpio56(void *ctx, int asserted) {
    auto *p = static_cast<NvtProbeCtx *>(ctx);
    if (p->tlmm != nullptr && p->tlmm->initialized) {
        /* Active-low reset on GPIO56: asserted=1 drives LOW, asserted=0 drives HIGH. */
        (void)tb371fc_tlmm_set_output(p->tlmm, TB371FC_GPIO_TOUCH_RESET_N, asserted ? 0 : 1);
    }
}

void probe_spi14_and_touch(
    const tb371fc_mmio_ops_t *gcc,
    const tb371fc_mmio_ops_t *tlmm_ops,
    const tb371fc_mmio_ops_t *spi_se,
    const tb371fc_mmio_ops_t *spi_wrap,
    int enable_board_power_gpios,
    tb371fc_board_hw_telemetry_t *out) {
    if (gcc == nullptr || gcc->read32 == nullptr || gcc->write32 == nullptr ||
        spi_se == nullptr || spi_se->read32 == nullptr || spi_se->write32 == nullptr ||
        spi_wrap == nullptr || spi_wrap->read32 == nullptr) {
        return;
    }

    uint32_t v2 = gcc->read32(gcc->ctx, TB371FC_GCC_APCS_VOTE_2_OFF);
    gcc->write32(gcc->ctx, TB371FC_GCC_APCS_VOTE_2_OFF, v2 | TB371FC_GCC_VOTE2_W2_SPI14_MASK);

    auto ahb_on = [](uint32_t v) { return ((v & TB371FC_GCC_CBCR_CLK_OFF) == 0u) || ((v & 2u) != 0u); };
    bool clks_on = false;
    for (unsigned int poll = 0u; poll < 256u; ++poll) {
        clks_on = ahb_on(gcc->read32(gcc->ctx, TB371FC_GCC_CBCR_W2_M_AHB)) &&
                  ahb_on(gcc->read32(gcc->ctx, TB371FC_GCC_CBCR_W2_S_AHB)) &&
                  ((gcc->read32(gcc->ctx, TB371FC_GCC_CBCR_W2_S0) & TB371FC_GCC_CBCR_CLK_OFF) == 0u) &&
                  ((gcc->read32(gcc->ctx, TB371FC_GCC_CBCR_W2_CORE) & TB371FC_GCC_CBCR_CLK_OFF) == 0u) &&
                  ((gcc->read32(gcc->ctx, TB371FC_GCC_CBCR_W2_CORE_2X) & TB371FC_GCC_CBCR_CLK_OFF) == 0u);
        if (clks_on) break;
        if (gcc->delay_us != nullptr) gcc->delay_us(gcc->ctx, 1u);
    }
    if (!clks_on) {
        out->spi14_status = -110;
        return;
    }
    out->spi14_clk_ready = 1u;

    /* Configure TLMM GPIO40..43 for QUP14 SPI (func 1, 6 mA) if TLMM is available. */
    tb371fc_tlmm_t tlmm = {};
    if (tlmm_ops != nullptr && tlmm_ops->read32 != nullptr && tlmm_ops->write32 != nullptr &&
        tb371fc_tlmm_init(&tlmm, tlmm_ops) == TB371FC_I2C_OK) {
        for (uint32_t gpio = 40u; gpio <= 43u; ++gpio) {
            uint32_t off = tb371fc_tlmm_gpio_offset(gpio);
            if (off != 0xffffffffu) {
                tlmm_ops->write32(tlmm_ops->ctx, off + TB371FC_TLMM_GPIO_CFG_OFF, (1u << 2) | (2u << 6));
            }
        }
    }

    struct geni_spi spi = {};
    spi.se = { const_cast<tb371fc_mmio_ops_t *>(spi_se), geni_spi_mmio_rd, geni_spi_mmio_wr, geni_spi_mmio_delay };
    spi.wrapper = { const_cast<tb371fc_mmio_ops_t *>(spi_wrap), geni_spi_mmio_rd, geni_spi_mmio_wr, geni_spi_mmio_delay };
    spi.poll_limit = 200000u;
    spi.poll_only = 2;
    spi.allow_fifo_disabled = 1;
    int rc = geni_spi_init(&spi);
    out->spi14_status = rc;
    out->spi14_proto = spi.info.protocol;
    out->spi14_fifo_depth = spi.info.tx_fifo_depth;
    if (rc != 0) {
        return;
    }

    bool dfs = (gcc->read32(gcc->ctx, TB371FC_GCC_RCG_W2_S0 + 0x14u) & 1u) != 0u;
    unsigned int best_hz = 0u, best_lvl = 0u;
    uint64_t best_src = 19200000ULL;
    for (unsigned int i = 0u; i < (dfs ? 8u : 1u); ++i) {
        uint32_t cfg_off = dfs ? (0x1e02cu + 4u * i) : 0x1e014u;
        uint32_t m_off = dfs ? (0x1e06cu + 4u * i) : 0x1e018u;
        uint32_t n_off = dfs ? (0x1e0acu + 4u * i) : 0x1e01cu;
        uint64_t hz = rcg_clock_rate_hz(
            gcc->read32(gcc->ctx, cfg_off),
            gcc->read32(gcc->ctx, m_off),
            gcc->read32(gcc->ctx, n_off));
        if (hz == 0ULL) continue;
        uint64_t denom = static_cast<uint64_t>(spi.oversampling) * TB371FC_TOUCH_SPI_MAX_HZ;
        uint64_t div = (hz + denom - 1ULL) / denom;
        if (div == 0ULL || div > 0xfffULL) continue;
        unsigned int actual = static_cast<unsigned int>(hz / (spi.oversampling * div));
        if (actual > best_hz && actual <= TB371FC_TOUCH_SPI_MAX_HZ) {
            best_hz = actual;
            best_lvl = i;
            best_src = hz;
        }
    }
    if (best_hz == 0u) {
        best_src = 19200000ULL;
        best_lvl = 0u;
        best_hz = TB371FC_TOUCH_SPI_MAX_HZ;
    }
    rc = geni_spi_set_clock(&spi, TB371FC_TOUCH_SPI_MAX_HZ, static_cast<unsigned int>(best_src), best_lvl);
    if (rc == 0) {
        rc = geni_spi_setup(&spi, 0u, 0u);
    }
    out->spi14_status = rc;
    if (rc != 0) {
        return;
    }
    out->spi14_hz = best_hz;

    if (enable_board_power_gpios) {
        uint8_t scratch[64] = {};
        uint8_t rxbuf[64] = {};
        NvtProbeCtx nctx = { &spi, tlmm.initialized ? &tlmm : nullptr, gcc };
        struct nvt_bus nbus = { &nctx, nvt_spi_xfer, nvt_delay_ms, nvt_reset_gpio56 };
        struct nvt_chip chip = {};
        chip.bus = &nbus;
        chip.scratch = scratch;
        chip.rxbuf = rxbuf;
        int nrc = nvt_identify(&chip);
        out->touch_status = nrc;
        if (nrc == 0) {
            out->touch_trim_id = (static_cast<unsigned int>(chip.id[5]) << 16) |
                                 (static_cast<unsigned int>(chip.id[4]) << 8) |
                                 static_cast<unsigned int>(chip.id[3]);
            out->touch_cascade = chip.cascade ? 1u : 0u;
        }
    }
}

/* Stage 6F: drive the GPU DRV TCS0 AMC path to res.cx.lvl (ARC resource). */
int rpmh_vote_cx_level(const tb371fc_mmio_ops_t *rscc, uint32_t level) {
    if (rscc == nullptr || rscc->read32 == nullptr || rscc->write32 == nullptr) {
        return -22;
    }
    /* Never overwrite a transaction owned by another client. */
    if (rscc->read32(rscc->ctx, TB371FC_RPMH_TCS0_STATUS) == 0u) {
        return -16;
    }
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_IRQ_CLEAR, 1u);
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_IRQ_ENABLE, 1u);
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_CMD_DATA, level);
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_CMD_ADDRESS, TB371FC_RPMH_CX_ARC_ADDRESS);
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_CMD_MSGID, TB371FC_RPMH_CMD_WRITE8);
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_CMD_ENABLE, 1u);
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_CONTROL,
                  TB371FC_RPMH_AMC_ENABLE | TB371FC_RPMH_AMC_TRIGGER);
    for (unsigned int poll = 0u; poll < 1000u; ++poll) {
        uint32_t status = rscc->read32(rscc->ctx, TB371FC_RPMH_TCS0_STATUS);
        uint32_t irq = rscc->read32(rscc->ctx, TB371FC_RPMH_TCS0_IRQ_STATUS);
        if (status != 0u && (irq & 1u) != 0u) {
            rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_CONTROL, 0u);
            rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_IRQ_ENABLE, 0u);
            return 0;
        }
        if (rscc->delay_us != nullptr) rscc->delay_us(rscc->ctx, 1u);
    }
    /* Disabling cancels AMC, but cannot undo an already-completed vote. */
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_CONTROL, 0u);
    rscc->write32(rscc->ctx, TB371FC_RPMH_TCS0_IRQ_ENABLE, 0u);
    return -110;
}

bool gpu_cx_power_is(const tb371fc_mmio_ops_t *gpucc, bool on) {
    uint32_t gdscr = gpucc->read32(gpucc->ctx, TB371FC_GPUCC_CX_GDSCR_OFF);
    return ((gdscr & (1u << 31)) != 0u) == on;
}

bool gpu_cx_set_power(const tb371fc_mmio_ops_t *gpucc, bool on) {
    gpucc->write32(gpucc->ctx, TB371FC_GPUCC_CX_GDSCR_OFF, on ? 0u : 1u);
    if (gpucc->delay_us != nullptr) gpucc->delay_us(gpucc->ctx, 50u);
    for (unsigned int poll = 0u; poll < 256u; ++poll) {
        if (gpu_cx_power_is(gpucc, on)) return true;
        if (gpucc->delay_us != nullptr) gpucc->delay_us(gpucc->ctx, 5u);
    }
    return false;
}

bool kgsl_smmu_clock_set(const tb371fc_mmio_ops_t *gpucc, bool on) {
    uint32_t vote = gpucc->read32(gpucc->ctx, TB371FC_GPUCC_SMMU_VOTE_OFF);
    gpucc->write32(gpucc->ctx, TB371FC_GPUCC_SMMU_VOTE_OFF, on ? (vote | 1u) : (vote & ~1u));
    for (unsigned int poll = 0u; poll < 256u; ++poll) {
        uint32_t status = gpucc->read32(gpucc->ctx, TB371FC_GPUCC_SMMU_VOTE_OFF);
        if (((status & (1u << 31)) != 0u) != on) return true;
        if (gpucc->delay_us != nullptr) gpucc->delay_us(gpucc->ctx, 1u);
    }
    return false;
}

void probe_smmu_qfprom_and_gpu(
    const tb371fc_mmio_ops_t *gcc,
    const tb371fc_mmio_ops_t *apps_smmu,
    const tb371fc_mmio_ops_t *qfprom,
    const tb371fc_mmio_ops_t *gpucc,
    const tb371fc_mmio_ops_t *kgsl_smmu,
    const tb371fc_mmio_ops_t *gpu_rscc,
    int enable_gpu_power_probe,
    tb371fc_board_hw_telemetry_t *out) {
    if (apps_smmu != nullptr && apps_smmu->read32 != nullptr) {
        out->apps_smmu_idr0 = apps_smmu->read32(apps_smmu->ctx, 0x20u);
        out->apps_smmu_idr7 = apps_smmu->read32(apps_smmu->ctx, 0x3cu);
    }
    if (qfprom != nullptr && qfprom->read32 != nullptr) {
        out->qfprom_gpu_speed_bin = qfprom->read32(qfprom->ctx, TB371FC_QFPROM_GPU_SPEED_WORD_OFF);
    }
    if (!enable_gpu_power_probe ||
        gcc == nullptr || gcc->read32 == nullptr || gcc->write32 == nullptr ||
        gpucc == nullptr || gpucc->read32 == nullptr || gpucc->write32 == nullptr ||
        kgsl_smmu == nullptr || kgsl_smmu->read32 == nullptr ||
        gpu_rscc == nullptr || gpu_rscc->read32 == nullptr || gpu_rscc->write32 == nullptr) {
        return;
    }
    out->gpu_cx_probe_status = RA_TB371FC_BOARD_HW_INITIALIZING;

    /* Staged GPU power/clock gate: RPMh vote precedes every CX/GDSCR access. */
    uint32_t ahb = gcc->read32(gcc->ctx, TB371FC_GCC_GPU_CFG_AHB_CBCR);
    gcc->write32(gcc->ctx, TB371FC_GCC_GPU_CFG_AHB_CBCR, ahb | 1u);
    if ((gcc->read32(gcc->ctx, TB371FC_GCC_GPU_CFG_AHB_CBCR) & 1u) == 0u) {
        out->gpu_cx_probe_status = -5;
        return;
    }

    out->rpmh_cx_vote_level = 1u;
    int rc = rpmh_vote_cx_level(gpu_rscc, out->rpmh_cx_vote_level);
    if (rc != 0 || !gpu_cx_set_power(gpucc, true)) {
        out->gpu_cx_probe_status = (rc != 0) ? rc : -5;
        goto restore_final_on;
    }
    out->rpmh_cx_vote_ok = 1u;
    if (!kgsl_smmu_clock_set(gpucc, true)) {
        out->gpu_cx_probe_status = -5;
        goto restore_final_on;
    }

    /* Access only while both digital CX and the SMMU clock are established. */
    out->kgsl_smmu_idr0 = kgsl_smmu->read32(kgsl_smmu->ctx, 0x20u);
    out->kgsl_smmu_idr7 = kgsl_smmu->read32(kgsl_smmu->ctx, 0x3cu);

    if (!kgsl_smmu_clock_set(gpucc, false)) {
        out->gpu_cx_probe_status = -5;
        goto restore_final_on;
    }
    out->rpmh_cx_vote_level = 0u;
    rc = rpmh_vote_cx_level(gpu_rscc, out->rpmh_cx_vote_level);
    if (rc != 0 || !gpu_cx_set_power(gpucc, false) ||
        !gpu_cx_power_is(gpucc, false)) {
        out->gpu_cx_probe_status = (rc != 0) ? rc : -5;
        goto restore_final_on;
    }
    out->gpu_cx_off_verified = 1u;

restore_final_on:
    /* Best-effort final vote; report failure rather than claiming success. */
    rc = rpmh_vote_cx_level(gpu_rscc, 1u);
    out->rpmh_cx_vote_level = 1u;
    if (rc != 0 || !gpu_cx_set_power(gpucc, true) || !kgsl_smmu_clock_set(gpucc, true)) {
        out->gpu_cx_probe_status = (rc != 0) ? rc : -5;
        out->kgsl_gpu_cx_on = 0u;
        out->gpu_cx_final_on = 0u;
        out->kgsl_smmu_idr0 = 0u;
        out->kgsl_smmu_idr7 = 0u;
        return;
    }
    out->kgsl_gpu_cx_on = 1u;
    out->gpu_cx_final_on = 1u;
    if (out->gpu_cx_probe_status == RA_TB371FC_BOARD_HW_INITIALIZING) {
        out->gpu_cx_probe_status = RA_TB371FC_BOARD_HW_READY;
    }
}

/* A metaclass can be loaded with zero instances. Neither fact establishes
 * IOService registration, a working framebuffer or a logged-in session. */
void query_subsystems(tb371fc_live_display_t *t, int (*instances)(const char *)) {
    struct SubsysProbe {
        const char *primary;
        const char *active_class;
        unsigned int bit;
    };
    static const SubsysProbe kProbes[] = {
        { "IOSurfaceRoot",       nullptr,                 TB371FC_APPLE_SUBSYS_IOSURFACE },
        { "IOHIDSystem",         nullptr,                 TB371FC_APPLE_SUBSYS_IOHID_SYSTEM },
        { "IOHIDResource",       nullptr,                 TB371FC_APPLE_SUBSYS_IOHID_RESOURCE },
        { "IOFramebuffer",       nullptr,                 TB371FC_APPLE_SUBSYS_IOFRAMEBUFFER },
        { "IOAudioEngine",       "IOAudioDevice",         TB371FC_APPLE_SUBSYS_IOAUDIO },
        { "IOMobileFramebuffer", nullptr,                 TB371FC_APPLE_SUBSYS_IOMFB },
        { "IOUSBHostController", "AppleUSBHostResources", TB371FC_APPLE_SUBSYS_IOUSBHOST },
        { "IODisplayWrangler",   nullptr,                 TB371FC_APPLE_SUBSYS_WRANGLER },
        { "IOCoreSurfaceRoot",   nullptr,                 TB371FC_APPLE_SUBSYS_CORE_SURFACE },
        { "IOGPU",                nullptr,                 TB371FC_APPLE_SUBSYS_IOGPU },
    };
    unsigned int loaded_mask = 0u;
    unsigned int active_mask = 0u;
    for (const auto &p : kProbes) {
        const int primary = instances(p.primary);
        const int alternate = p.active_class ? instances(p.active_class) : -1;
        if (primary >= 0 || alternate >= 0) loaded_mask |= p.bit;
        if (primary > 0 || alternate > 0) active_mask |= p.bit;
    }
    t->apple_subsystems_mask = loaded_mask;
    t->apple_services_active_mask = active_mask;
}

// On arm64 a later console may report a virtual address. Map only the
// established firmware buffer, either untagged at boot or explicitly
// marked physical per initialize_screen() in XNU video_console.c.
unsigned int scanout_prefix(tb371fc_live_display_t *t, uint64_t address, uint64_t offset,
                            uint64_t length) {
    const uint64_t base = (address & 1u) ? (address & ~3ULL) : address;
    t->display_bridge_present = base == TB371FC_MACOS_PE_VIDEO_FB_PA;
    if (!t->display_bridge_present || offset) return 0;
    const uint64_t total = static_cast<uint64_t>(t->fb_rowbytes) * t->fb_height;
    const unsigned int bytes = total > 262144ULL ? 262144u : static_cast<unsigned int>(total & ~4095ULL);
    if (length && bytes > length) return 0;
    return bytes;
}

void count_visible_pixels(tb371fc_live_display_t *t, const volatile uint32_t *pixels,
                          unsigned int bytes) {
    if (!pixels || !t->fb_width || !t->fb_height || (t->fb_rowbytes & 3u) ||
        t->fb_rowbytes / 4u < t->fb_width) return;
    const unsigned int pitch = t->fb_rowbytes / 4u;
    const unsigned int words = bytes / 4u;
    /* Include the visible prefix of a partial final row. Ignore alpha and padding. */
    for (unsigned int y = 0u; y < t->fb_height; ++y) {
        const uint64_t start = static_cast<uint64_t>(y) * pitch;
        if (start >= words) break;
        const unsigned int remaining = words - static_cast<unsigned int>(start);
        const unsigned int visible = remaining < t->fb_width ? remaining : t->fb_width;
        for (unsigned int x = 0u; x < visible; ++x) {
            if (pixels[start + x] & 0x00ffffffu) ++t->fb_nonzero_samples;
        }
        t->fb_sampled_pixels += visible;
    }
}

#if !defined(ROUTE_A_TB371FC_BOARD_HW_HOST_TEST)

bool prop_equals(DTEntry entry, const char *name, const char *expected, unsigned int expected_size) {
    const void *value = nullptr;
    unsigned int size = 0u;
    if (SecureDTGetProperty(entry, name, &value, &size) != kSuccess ||
        value == nullptr || size != expected_size) {
        return false;
    }
    const unsigned char *bytes = static_cast<const unsigned char *>(value);
    for (unsigned int i = 0u; i < size; ++i) {
        if (bytes[i] != static_cast<unsigned char>(expected[i])) {
            return false;
        }
    }
    return true;
}

bool prop_strlist_contains(DTEntry entry, const char *name, const char *needle, unsigned int needle_len) {
    const void *value = nullptr;
    unsigned int size = 0u;
    if (SecureDTGetProperty(entry, name, &value, &size) != kSuccess ||
        value == nullptr || size == 0u) {
        return false;
    }
    const unsigned char *bytes = static_cast<const unsigned char *>(value);
    if (bytes[size - 1u] != 0u) {
        return false;
    }
    unsigned int pos = 0u;
    while (pos < size) {
        unsigned int end = pos;
        while (end < size && bytes[end] != 0u) {
            ++end;
        }
        if (end - pos == needle_len) {
            bool match = true;
            for (unsigned int i = 0u; i < needle_len; ++i) {
                if (bytes[pos + i] != static_cast<unsigned char>(needle[i])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return true;
            }
        }
        pos = end + 1u;
    }
    return false;
}

OSPtr<IOMemoryMap> map_mmio_window(uint64_t physical, vm_size_t length) {
    auto desc = IOMemoryDescriptor::withPhysicalAddress(physical, length, kIODirectionInOut);
    if (!desc) {
        return OSPtr<IOMemoryMap>();
    }
    auto mapping = desc->map(kIOMapInhibitCache);
    if (!mapping || mapping->getVirtualAddress() == 0u || mapping->getLength() != length) {
        return OSPtr<IOMemoryMap>();
    }
    return mapping;
}

struct LinearMmioCtx {
    vm_offset_t base;
    uint32_t limit;
};

uint32_t linear_read32(void *ctx, uint32_t offset) {
    const auto *m = static_cast<const LinearMmioCtx *>(ctx);
    if (m == nullptr || m->base == 0u || (offset & 3u) != 0u || offset + 4u > m->limit) {
        return 0u;
    }
    __asm__ volatile("dmb sy" ::: "memory");
    uint32_t v = *reinterpret_cast<volatile uint32_t *>(m->base + offset);
    __asm__ volatile("dmb sy" ::: "memory");
    return v;
}

void linear_write32(void *ctx, uint32_t offset, uint32_t value) {
    const auto *m = static_cast<const LinearMmioCtx *>(ctx);
    if (m == nullptr || m->base == 0u || (offset & 3u) != 0u || offset + 4u > m->limit) {
        return;
    }
    __asm__ volatile("dmb sy" ::: "memory");
    *reinterpret_cast<volatile uint32_t *>(m->base + offset) = value;
    __asm__ volatile("dmb sy" ::: "memory");
}

void xnu_delay_us(void * /*ctx*/, uint32_t us) {
    if (us > 0u) {
        IODelay(us);
    }
}

struct TlmmTilesCtx {
    vm_offset_t west_va;
    vm_offset_t north_va;
    vm_offset_t south_va;
};

vm_offset_t tlmm_translate(const TlmmTilesCtx *t, uint32_t offset) {
    if (t == nullptr || (offset & 3u) != 0u) {
        return 0u;
    }
    if (offset >= TB371FC_TLMM_WEST_OFF &&
        offset + 4u <= TB371FC_TLMM_WEST_OFF + TB371FC_TLMM_WEST_SIZE) {
        return t->west_va + (offset - TB371FC_TLMM_WEST_OFF);
    }
    if (offset >= TB371FC_TLMM_NORTH_OFF &&
        offset + 4u <= TB371FC_TLMM_NORTH_OFF + TB371FC_TLMM_NORTH_SIZE) {
        return t->north_va + (offset - TB371FC_TLMM_NORTH_OFF);
    }
    if (offset >= TB371FC_TLMM_SOUTH_OFF &&
        offset + 4u <= TB371FC_TLMM_SOUTH_OFF + TB371FC_TLMM_SOUTH_SIZE) {
        return t->south_va + (offset - TB371FC_TLMM_SOUTH_OFF);
    }
    return 0u;
}

uint32_t tlmm_read32(void *ctx, uint32_t offset) {
    vm_offset_t addr = tlmm_translate(static_cast<const TlmmTilesCtx *>(ctx), offset);
    if (addr == 0u) {
        return 0u;
    }
    __asm__ volatile("dmb sy" ::: "memory");
    uint32_t v = *reinterpret_cast<volatile uint32_t *>(addr);
    __asm__ volatile("dmb sy" ::: "memory");
    return v;
}

void tlmm_write32(void *ctx, uint32_t offset, uint32_t value) {
    vm_offset_t addr = tlmm_translate(static_cast<const TlmmTilesCtx *>(ctx), offset);
    if (addr == 0u) {
        return;
    }
    __asm__ volatile("dmb sy" ::: "memory");
    *reinterpret_cast<volatile uint32_t *>(addr) = value;
    __asm__ volatile("dmb sy" ::: "memory");
}

void publish_board_hw_service(tb371fc_board_hw_telemetry_t *t) {
    IOService *resources = IOService::getResourceService();
    if (resources == nullptr) {
        return;
    }
    IOService *svc = new IOService;
    if (svc == nullptr || !svc->init()) {
        if (svc != nullptr) {
            svc->release();
        }
        return;
    }
    svc->setName("RouteA TB371FC SM8250 Board Hardware");
    svc->setProperty("BoardModel", "lenovo,tb371fc");
    if (t->kbd_hid_status == TB371FC_I2C_OK) {
        svc->setProperty("KeyboardHIDMaxInputLength", static_cast<uint64_t>(t->kbd_max_input_length), 32);
        if (t->kbd_report_status != TB371FC_I2C_OK) {
            IOLog("RouteA SE13 HID report descriptor read failed (%d)\n", t->kbd_report_status);
        } else if (!svc->setProperty("KeyboardHIDReportDescriptor",
                                     t->kbd_report_descriptor, t->kbd_report_length)) {
            IOLog("RouteA SE13 HID report descriptor publication failed\n");
        }
    }
    svc->setProperty("GCCClocksEnabledMask", static_cast<uint64_t>(t->gcc_clocks_mask), 32);
    svc->setProperty("TLMMReady", static_cast<uint64_t>(t->tlmm_ready), 32);
    svc->setProperty("PanelIDGPIO82", static_cast<uint64_t>(static_cast<uint32_t>(t->panel_id_gpio82)), 32);
    svc->setProperty("SpeakerVendorGPIO71", static_cast<uint64_t>(static_cast<uint32_t>(t->speaker_vendor_gpio71)), 32);
    svc->setProperty("I2CBusesOnlineMask", static_cast<uint64_t>(t->i2c_buses_online_mask), 32);
    svc->setProperty("I2CSlavesPresentMask", static_cast<uint64_t>(t->i2c_slaves_present_mask), 32);
    svc->setProperty("MM8013VoltageMV", static_cast<uint64_t>(t->mm8013_voltage_mv), 32);
    svc->setProperty("MM8013SocPercent", static_cast<uint64_t>(t->mm8013_soc_percent), 32);
    svc->setProperty("FramebufferWidth", static_cast<uint64_t>(t->fb_width), 32);
    svc->setProperty("FramebufferHeight", static_cast<uint64_t>(t->fb_height), 32);
    svc->setProperty("AppleSubsystemsMask", static_cast<uint64_t>(t->apple_subsystems_mask), 32);
    svc->setProperty("AppleServicesActiveMask", static_cast<uint64_t>(t->apple_services_active_mask), 32);
    svc->setProperty("SPMIArbiterVersion", static_cast<uint64_t>(t->spmi_arb_version), 32);
    svc->setProperty("PM8150ButtonsStatus", static_cast<uint64_t>(static_cast<uint32_t>(t->btn_status)), 32);
    svc->setProperty("PM8150ButtonsMask", static_cast<uint64_t>(t->btn_mask), 32);
    svc->setProperty("ADC5PresentMask", static_cast<uint64_t>(t->adc5_present_mask), 32);
    svc->setProperty("ADC5DieTempRaw", static_cast<uint64_t>(t->adc5_die_temp_raw), 32);
    svc->setProperty("ADC5VphPwrRaw", static_cast<uint64_t>(t->adc5_vph_pwr_raw), 32);
    svc->setProperty("GENISPI14Status", static_cast<uint64_t>(static_cast<uint32_t>(t->spi14_status)), 32);
    svc->setProperty("TouchNT36532Status", static_cast<uint64_t>(static_cast<uint32_t>(t->touch_status)), 32);
    svc->setProperty("TouchNT36532TrimID", static_cast<uint64_t>(t->touch_trim_id), 32);
    svc->setProperty("AppsSMMUIDR0", static_cast<uint64_t>(t->apps_smmu_idr0), 32);
    svc->setProperty("QFPROMGpuSpeedBin", static_cast<uint64_t>(t->qfprom_gpu_speed_bin), 32);
    svc->setProperty("KGSLGpuCxOn", static_cast<uint64_t>(t->kgsl_gpu_cx_on), 32);
    svc->setProperty("KGSLSMMUIDR0", static_cast<uint64_t>(t->kgsl_smmu_idr0), 32);
    svc->setProperty("RPMhCXVoteLevel", static_cast<uint64_t>(t->rpmh_cx_vote_level), 32);
    svc->setProperty("RPMhCXVoteOK", static_cast<uint64_t>(t->rpmh_cx_vote_ok), 32);
    svc->setProperty("GPUCXOffVerified", static_cast<uint64_t>(t->gpu_cx_off_verified), 32);
    svc->setProperty("GPUCXFinalOn", static_cast<uint64_t>(t->gpu_cx_final_on), 32);
    svc->setProperty("GPUCXProbeStatus", static_cast<uint64_t>(t->gpu_cx_probe_status), 32);
    svc->setProperty("DisplayBridgePresent", static_cast<uint64_t>(t->display_bridge_present), 32);
    if (svc->attach(resources)) {
        svc->registerService();
    } else {
        svc->release();
    }
}

int instance_state(const char *name) {
    auto sym = OSSymbol::withCString(name);
    const auto *meta = sym ? OSMetaClass::copyMetaClassWithName(sym.get()) : nullptr;
    if (!meta) return -1;
    const int active = meta->getInstanceCount() ? 1 : 0;
    meta->releaseMetaClass();
    return active;
}

void read_live_display(tb371fc_live_display_t *t, bool read_pixels) {
    *t = {};
    query_subsystems(t, instance_state);
    PE_Video video = {};
    if (PE_current_console(&video) || !video.v_baseAddr || !video.v_width || !video.v_height ||
        video.v_width > 16384u || video.v_height > 16384u || video.v_depth != 32u ||
        video.v_rowBytes < video.v_width * 4u || (video.v_rowBytes & 3u) ||
        static_cast<uint64_t>(video.v_rowBytes) > UINT32_MAX) return;
    t->fb_width = static_cast<unsigned int>(video.v_width);
    t->fb_height = static_cast<unsigned int>(video.v_height);
    t->fb_rowbytes = static_cast<unsigned int>(video.v_rowBytes);
    t->fb_depth = 32u;
    const unsigned int bytes = scanout_prefix(t, video.v_baseAddr, video.v_offset, video.v_length);
    if (!read_pixels || !bytes) return;
    auto desc = IOMemoryDescriptor::withPhysicalAddress(
        static_cast<IOPhysicalAddress>(TB371FC_MACOS_PE_VIDEO_FB_PA), bytes, kIODirectionIn);
    auto map = desc ? desc->map(kIOMapInhibitCache) : OSPtr<IOMemoryMap>();
    if (map && map->getVirtualAddress() && map->getLength() == bytes) {
        count_visible_pixels(t, reinterpret_cast<const volatile uint32_t *>(map->getVirtualAddress()),
                             static_cast<unsigned int>(bytes));
    }
}

void refresh_live_fb_and_subsystems(tb371fc_board_hw_telemetry_t *t) {
    tb371fc_live_display_t live = {};
    read_live_display(&live, true);
    t->fb_width = live.fb_width;
    t->fb_height = live.fb_height;
    t->fb_rowbytes = live.fb_rowbytes;
    t->fb_depth = live.fb_depth;
    t->fb_nonzero_samples = live.fb_nonzero_samples;
    t->display_bridge_present = live.display_bridge_present;
    t->apple_subsystems_mask = live.apple_subsystems_mask;
    t->apple_services_active_mask = live.apple_services_active_mask;
}

#endif /* !ROUTE_A_TB371FC_BOARD_HW_HOST_TEST */

}  // namespace

extern "C" {

#if defined(ROUTE_A_TB371FC_BOARD_HW_HOST_TEST)
void RouteATb371fcBoardHwRefreshLive(void) {}

unsigned int tb371fc_board_test_prefix(tb371fc_live_display_t *t, uint64_t address,
                                       uint64_t offset, uint64_t length) {
    return scanout_prefix(t, address, offset, length);
}

void tb371fc_board_test_display(tb371fc_live_display_t *out, int (*instances)(const char *),
                                const volatile uint32_t *words, unsigned int bytes,
                                unsigned int width, unsigned int height, unsigned int stride) {
    *out = {};
    out->fb_width = width;
    out->fb_height = height;
    out->fb_rowbytes = stride;
    query_subsystems(out, instances);
    count_visible_pixels(out, words, bytes);
}

void tb371fc_board_hw_probe_all(
    const tb371fc_board_hw_bus_ops_t *bus_ops,
    tb371fc_board_hw_telemetry_t *out) {
    if (bus_ops == nullptr || out == nullptr) {
        return;
    }
    probe_board_hw_core(
        bus_ops->gcc,
        bus_ops->tlmm,
        bus_ops->geni_i2c,
        bus_ops->enable_board_power_gpios,
        out);
    probe_spmi_buttons_and_adc5(
        bus_ops->spmi_core,
        bus_ops->spmi_config,
        bus_ops->spmi_observer,
        bus_ops->spmi_chnls,
        bus_ops->enable_board_power_gpios,
        out);
    probe_spi14_and_touch(
        bus_ops->gcc,
        bus_ops->tlmm,
        bus_ops->spi14_se,
        bus_ops->spi14_wrapper,
        bus_ops->enable_board_power_gpios,
        out);
    probe_smmu_qfprom_and_gpu(
        bus_ops->gcc,
        bus_ops->apps_smmu,
        bus_ops->qfprom,
        bus_ops->gpucc,
        bus_ops->kgsl_smmu,
        bus_ops->gpu_rscc,
        bus_ops->enable_board_power_gpios,
        out);
    out->init_state = RA_TB371FC_BOARD_HW_READY;
}
#else
void RouteATb371fcBoardHwReadDisplay(tb371fc_live_display_t *sample, int read_pixels) {
    read_live_display(sample, read_pixels != 0);
}

void RouteATb371fcBoardHwRefreshLive(void) {
    refresh_live_fb_and_subsystems(&g_route_a_tb371fc_board_hw);
}

int RouteATb371fcBoardHwInitialize(void) {
    unsigned int expected = RA_TB371FC_BOARD_HW_NOT_ATTEMPTED;
    if (!__atomic_compare_exchange_n(
            &g_route_a_tb371fc_board_hw.init_state,
            &expected,
            RA_TB371FC_BOARD_HW_INITIALIZING,
            false,
            __ATOMIC_ACQ_REL,
            __ATOMIC_ACQUIRE)) {
        return static_cast<int>(expected);
    }

    DTEntry root = nullptr;
    DTEntry arm_io = nullptr;
    static const char board_compat[] = "lenovo,tb371fc";
    static const char bus_type[] = "qcom,sm8250";
    if (SecureDTLookupEntry(nullptr, "/", &root) != kSuccess ||
        !prop_strlist_contains(root, "compatible", board_compat, sizeof(board_compat) - 1u) ||
        SecureDTLookupEntry(nullptr, "/arm-io", &arm_io) != kSuccess ||
        !prop_equals(arm_io, "device_type", bus_type, sizeof(bus_type))) {
        __atomic_store_n(&g_route_a_tb371fc_board_hw.init_state, RA_TB371FC_BOARD_HW_NOT_THIS_BOARD, __ATOMIC_RELEASE);
        return static_cast<int>(RA_TB371FC_BOARD_HW_NOT_THIS_BOARD);
    }

    auto gcc_map = map_mmio_window(TB371FC_GCC_PA, TB371FC_GCC_WINDOW_SIZE);
    auto west_map = map_mmio_window(TB371FC_TLMM_PA + TB371FC_TLMM_WEST_OFF, TB371FC_TLMM_WEST_SIZE);
    auto north_map = map_mmio_window(TB371FC_TLMM_PA + TB371FC_TLMM_NORTH_OFF, TB371FC_TLMM_NORTH_SIZE);
    auto south_map = map_mmio_window(TB371FC_TLMM_PA + TB371FC_TLMM_SOUTH_OFF, TB371FC_TLMM_SOUTH_SIZE);
    if (!gcc_map || !west_map || !north_map || !south_map) {
        __atomic_store_n(&g_route_a_tb371fc_board_hw.init_state, RA_TB371FC_BOARD_HW_MAP_FAILED, __ATOMIC_RELEASE);
        IOLog("RouteA TB371FC BoardHW: GCC/TLMM MMIO map failed\n");
        return static_cast<int>(RA_TB371FC_BOARD_HW_MAP_FAILED);
    }

    LinearMmioCtx gcc_ctx = { gcc_map->getVirtualAddress(), static_cast<uint32_t>(TB371FC_GCC_WINDOW_SIZE) };
    tb371fc_mmio_ops_t gcc_ops = { linear_read32, linear_write32, xnu_delay_us, &gcc_ctx };

    TlmmTilesCtx tlmm_ctx = {
        west_map->getVirtualAddress(),
        north_map->getVirtualAddress(),
        south_map->getVirtualAddress(),
    };
    tb371fc_mmio_ops_t tlmm_ops = { tlmm_read32, tlmm_write32, xnu_delay_us, &tlmm_ctx };

    OSPtr<IOMemoryMap> bus_maps[TB371FC_BUS_COUNT];
    LinearMmioCtx bus_ctxs[TB371FC_BUS_COUNT] = {};
    tb371fc_mmio_ops_t bus_ops_storage[TB371FC_BUS_COUNT] = {};
    const tb371fc_mmio_ops_t *bus_ops_ptrs[TB371FC_BUS_COUNT] = {};

    for (unsigned i = 0u; i < TB371FC_BUS_COUNT; ++i) {
        bus_maps[i] = map_mmio_window(kGeniBuses[i].pa, TB371FC_GENI_I2C_WINDOW_SIZE);
        if (bus_maps[i]) {
            bus_ctxs[i] = {
                bus_maps[i]->getVirtualAddress(),
                static_cast<uint32_t>(TB371FC_GENI_I2C_WINDOW_SIZE),
            };
            bus_ops_storage[i] = { linear_read32, linear_write32, xnu_delay_us, &bus_ctxs[i] };
            bus_ops_ptrs[i] = &bus_ops_storage[i];
        }
    }

    unsigned int power_en = 0u;
    (void)PE_parse_boot_argn("tb371fc-board-power-enable", &power_en, sizeof(power_en));
    unsigned int gpu_probe_en = 0u;
    (void)PE_parse_boot_argn("tb371fc-gpu-power-probe", &gpu_probe_en, sizeof(gpu_probe_en));

    probe_board_hw_core(&gcc_ops, &tlmm_ops, bus_ops_ptrs, power_en == 1u ? 1 : 0, &g_route_a_tb371fc_board_hw);

    /* Stage 6E: SPMI Buttons + ADC5, GENI SPI14 + NT36532 Touch, Apps/KGSL SMMU + QFPROM. */
    auto spmi_core_map = map_mmio_window(TB371FC_SPMI_CORE_PA, TB371FC_SPMI_CORE_SIZE);
    auto spmi_cfg_map = map_mmio_window(TB371FC_SPMI_CONFIG_PA, TB371FC_SPMI_CONFIG_SIZE);
    auto spmi_obs_map = map_mmio_window(TB371FC_SPMI_OBSERVER_PA, TB371FC_SPMI_OBSERVER_SIZE);
    auto spmi_chnl_map = map_mmio_window(TB371FC_SPMI_CHNLS_PA, TB371FC_SPMI_CHNLS_SIZE);
    if (spmi_core_map && spmi_cfg_map && spmi_obs_map) {
        LinearMmioCtx sc_ctx = { spmi_core_map->getVirtualAddress(), static_cast<uint32_t>(TB371FC_SPMI_CORE_SIZE) };
        LinearMmioCtx sg_ctx = { spmi_cfg_map->getVirtualAddress(), static_cast<uint32_t>(TB371FC_SPMI_CONFIG_SIZE) };
        LinearMmioCtx so_ctx = { spmi_obs_map->getVirtualAddress(), static_cast<uint32_t>(TB371FC_SPMI_OBSERVER_SIZE) };
        LinearMmioCtx sw_ctx = {
            spmi_chnl_map ? spmi_chnl_map->getVirtualAddress() : 0u,
            static_cast<uint32_t>(TB371FC_SPMI_CHNLS_SIZE),
        };
        tb371fc_mmio_ops_t sc_ops = { linear_read32, linear_write32, xnu_delay_us, &sc_ctx };
        tb371fc_mmio_ops_t sg_ops = { linear_read32, linear_write32, xnu_delay_us, &sg_ctx };
        tb371fc_mmio_ops_t so_ops = { linear_read32, linear_write32, xnu_delay_us, &so_ctx };
        tb371fc_mmio_ops_t sw_ops = { linear_read32, linear_write32, xnu_delay_us, &sw_ctx };
        probe_spmi_buttons_and_adc5(
            &sc_ops, &sg_ops, &so_ops, spmi_chnl_map ? &sw_ops : nullptr,
            power_en == 1u ? 1 : 0, &g_route_a_tb371fc_board_hw);
    }

    auto spi14_se_map = map_mmio_window(TB371FC_GENI_SPI14_SE_PA, TB371FC_GENI_SPI14_SE_SIZE);
    auto spi14_wrap_map = map_mmio_window(TB371FC_GENI_QUP2_WRAPPER_PA, TB371FC_GENI_QUP2_WRAPPER_SIZE);
    if (spi14_se_map && spi14_wrap_map) {
        LinearMmioCtx se_ctx = { spi14_se_map->getVirtualAddress(), static_cast<uint32_t>(TB371FC_GENI_SPI14_SE_SIZE) };
        LinearMmioCtx wr_ctx = { spi14_wrap_map->getVirtualAddress(), static_cast<uint32_t>(TB371FC_GENI_QUP2_WRAPPER_SIZE) };
        tb371fc_mmio_ops_t se_ops = { linear_read32, linear_write32, xnu_delay_us, &se_ctx };
        tb371fc_mmio_ops_t wr_ops = { linear_read32, linear_write32, xnu_delay_us, &wr_ctx };
        probe_spi14_and_touch(&gcc_ops, &tlmm_ops, &se_ops, &wr_ops, power_en == 1u ? 1 : 0, &g_route_a_tb371fc_board_hw);
    }

    auto apps_smmu_map = map_mmio_window(TB371FC_APPS_SMMU_PA, TB371FC_APPS_SMMU_SIZE);
    auto qfprom_map = map_mmio_window(TB371FC_QFPROM_PA, TB371FC_QFPROM_SIZE);
    auto gpucc_map = map_mmio_window(TB371FC_GPUCC_PA, TB371FC_GPUCC_SIZE);
    auto kgsl_smmu_map = map_mmio_window(TB371FC_KGSL_SMMU_PA, TB371FC_KGSL_SMMU_SIZE);
    auto gpu_rscc_map = map_mmio_window(TB371FC_GPU_RSCC_PA, TB371FC_GPU_RSCC_SIZE);
    LinearMmioCtx as_ctx = { apps_smmu_map ? apps_smmu_map->getVirtualAddress() : 0u, static_cast<uint32_t>(TB371FC_APPS_SMMU_SIZE) };
    LinearMmioCtx qf_ctx = { qfprom_map ? qfprom_map->getVirtualAddress() : 0u, static_cast<uint32_t>(TB371FC_QFPROM_SIZE) };
    LinearMmioCtx gc_ctx = { gpucc_map ? gpucc_map->getVirtualAddress() : 0u, static_cast<uint32_t>(TB371FC_GPUCC_SIZE) };
    LinearMmioCtx ks_ctx = { kgsl_smmu_map ? kgsl_smmu_map->getVirtualAddress() : 0u, static_cast<uint32_t>(TB371FC_KGSL_SMMU_SIZE) };
    LinearMmioCtx rs_ctx = { gpu_rscc_map ? gpu_rscc_map->getVirtualAddress() : 0u, static_cast<uint32_t>(TB371FC_GPU_RSCC_SIZE) };
    tb371fc_mmio_ops_t as_ops = { linear_read32, linear_write32, xnu_delay_us, &as_ctx };
    tb371fc_mmio_ops_t qf_ops = { linear_read32, linear_write32, xnu_delay_us, &qf_ctx };
    tb371fc_mmio_ops_t gc_ops = { linear_read32, linear_write32, xnu_delay_us, &gc_ctx };
    tb371fc_mmio_ops_t ks_ops = { linear_read32, linear_write32, xnu_delay_us, &ks_ctx };
    tb371fc_mmio_ops_t rs_ops = { linear_read32, linear_write32, xnu_delay_us, &rs_ctx };
    probe_smmu_qfprom_and_gpu(
        &gcc_ops,
        apps_smmu_map ? &as_ops : nullptr,
        qfprom_map ? &qf_ops : nullptr,
        gpucc_map ? &gc_ops : nullptr,
        kgsl_smmu_map ? &ks_ops : nullptr,
        gpu_rscc_map ? &rs_ops : nullptr,
        gpu_probe_en == 1u ? 1 : 0,
        &g_route_a_tb371fc_board_hw);

    refresh_live_fb_and_subsystems(&g_route_a_tb371fc_board_hw);
    __atomic_store_n(&g_route_a_tb371fc_board_hw.init_state, RA_TB371FC_BOARD_HW_READY, __ATOMIC_RELEASE);

    publish_board_hw_service(&g_route_a_tb371fc_board_hw);

    const tb371fc_board_hw_telemetry_t *t = &g_route_a_tb371fc_board_hw;
    IOLog("RouteA TB371FC BoardHW: gcc=0x%x tlmm=%u panel_id=%d spk_vendor=%d buses=0x%x slaves=0x%x fb=%ux%ux%u(lit=%u) apple=0x%x/0x%x\n",
          t->gcc_clocks_mask, t->tlmm_ready, t->panel_id_gpio82, t->speaker_vendor_gpio71,
          t->i2c_buses_online_mask, t->i2c_slaves_present_mask,
          t->fb_width, t->fb_height, t->fb_depth, t->fb_nonzero_samples,
          t->apple_subsystems_mask, t->apple_services_active_mask);
    IOLog("RouteA TB371FC MM8013: st=%d v=%umV soc=%u%% soh=%u%% temp=%dmC full=%umAh rem=%umAh avg=%dmA cyc=%u chg=%umV\n",
          t->mm8013_status, t->mm8013_voltage_mv, t->mm8013_soc_percent, t->mm8013_soh_percent,
          t->mm8013_temp_milli_c, t->mm8013_full_charge_mah, t->mm8013_remaining_mah,
          t->mm8013_avg_current_ma, t->mm8013_cycle_count, t->mm8013_charge_voltage_mv);
    IOLog("RouteA TB371FC I2C: ktz=(%d,%d) ps5169=%d(0x%04x) kbd=%d(%04x:%04x) tfa_mask=0x%x nb7=%d dio=%d ctn=%d smb=%d\n",
          t->ktz_a_status, t->ktz_b_status, t->ps5169_status, t->ps5169_chip_id,
          t->kbd_hid_status, t->kbd_hid_vid, t->kbd_hid_pid, t->tfa9894_present_mask,
          t->nb7vpq904m_status, t->dio4480_status, t->ctn730_status, t->smb1396_status);
    IOLog("RouteA TB371FC Stage6E: spmi=%08x btn=%d(pon=%d,g6=%d,m=0x%x) adc5=0x%x(die=0x%x,vph=0x%x) spi14=%d(p=%u,d=%u,hz=%u) touch=%d(trim=0x%06x) smmu=(%08x/%08x) qfprom=%08x kgsl=%u(%08x/%08x)\n",
          t->spmi_arb_version, t->btn_status, t->btn_pon_apid, t->btn_gpio6_apid, t->btn_mask,
          t->adc5_present_mask, t->adc5_die_temp_raw, t->adc5_vph_pwr_raw,
          t->spi14_status, t->spi14_proto, t->spi14_fifo_depth, t->spi14_hz,
          t->touch_status, t->touch_trim_id,
          t->apps_smmu_idr0, t->apps_smmu_idr7, t->qfprom_gpu_speed_bin,
          t->kgsl_gpu_cx_on, t->kgsl_smmu_idr0, t->kgsl_smmu_idr7);
    IOLog("RouteA TB371FC Stage6F: rpmh_level=%u vote_ok=%u cx_off=%u cx_final_on=%u cx_status=%d display_bridge=%u\n",
          t->rpmh_cx_vote_level, t->rpmh_cx_vote_ok, t->gpu_cx_off_verified,
          t->gpu_cx_final_on, static_cast<int>(t->gpu_cx_probe_status), t->display_bridge_present);

    return static_cast<int>(RA_TB371FC_BOARD_HW_READY);
}
#endif

}  // extern "C"

#endif /* XNU_ROUTE_A_TB371FC_BOARD_HW */
