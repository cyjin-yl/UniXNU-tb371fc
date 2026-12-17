/* SPDX-License-Identifier: MIT */
/*
 * Read-only BSD sysctl subtree (hw.tb371fc.*) exposing live SM8250 board
 * hardware probe telemetry collected by RouteATb371fcBoardHwInitialize().
 *
 * Emits zero defined symbols unless compiled with -DXNU_ROUTE_A_TB371FC_BOARD_HW=1.
 */
#include "route_a_tb371fc_board_hw.h"

#if defined(XNU_ROUTE_A_TB371FC_BOARD_HW) && XNU_ROUTE_A_TB371FC_BOARD_HW

#include <libkern/libkern.h>
#include <sys/sysctl.h>

SYSCTL_DECL(_hw);

SYSCTL_NODE(_hw, OID_AUTO, tb371fc, CTLFLAG_RD | CTLFLAG_LOCKED, 0,
    "Lenovo TB371FC SM8250 board hardware telemetry");

#define TB371FC_SYSCTL_RO_UINT(name, field, desc) \
    SYSCTL_UINT(_hw_tb371fc, OID_AUTO, name, CTLFLAG_RD | CTLFLAG_LOCKED | CTLFLAG_ANYBODY, \
        &g_route_a_tb371fc_board_hw.field, 0, desc)

#define TB371FC_SYSCTL_RO_INT(name, field, desc) \
    SYSCTL_INT(_hw_tb371fc, OID_AUTO, name, CTLFLAG_RD | CTLFLAG_LOCKED | CTLFLAG_ANYBODY, \
        &g_route_a_tb371fc_board_hw.field, 0, desc)

TB371FC_SYSCTL_RO_UINT(init_state, init_state, "Board hardware bring-up state (1=ready)");
TB371FC_SYSCTL_RO_UINT(gcc_clocks_mask, gcc_clocks_mask, "SM8250 GCC QUPv3 I2C SE unhalted clock bitmask");
TB371FC_SYSCTL_RO_UINT(tlmm_ready, tlmm_ready, "SM8250 TLMM 3-tile GPIO engine ready");
TB371FC_SYSCTL_RO_INT(panel_id, panel_id_gpio82, "TB371FC Panel ID strap (TLMM GPIO82)");
TB371FC_SYSCTL_RO_INT(speaker_vendor, speaker_vendor_gpio71, "TB371FC Speaker vendor strap (GPIO71: 0=YC, 1=QS)");
TB371FC_SYSCTL_RO_UINT(i2c_buses_online_mask, i2c_buses_online_mask, "9-bit online GENI I2C SE bitmask");
TB371FC_SYSCTL_RO_UINT(i2c_slaves_present_mask, i2c_slaves_present_mask, "Responding I2C slave bitmask");

TB371FC_SYSCTL_RO_INT(mm8013_status, mm8013_status, "MM8013C06 probe status (0=OK, -3=NACK)");
TB371FC_SYSCTL_RO_UINT(mm8013_voltage_mv, mm8013_voltage_mv, "MM8013C06 battery voltage (mV)");
TB371FC_SYSCTL_RO_INT(mm8013_temp_mc, mm8013_temp_milli_c, "MM8013C06 battery temperature (milli-degC)");
TB371FC_SYSCTL_RO_UINT(mm8013_soc_pct, mm8013_soc_percent, "MM8013C06 state of charge (%)");
TB371FC_SYSCTL_RO_UINT(mm8013_soh_pct, mm8013_soh_percent, "MM8013C06 state of health (%)");
TB371FC_SYSCTL_RO_UINT(mm8013_full_mah, mm8013_full_charge_mah, "MM8013C06 full charge capacity (mAh)");
TB371FC_SYSCTL_RO_UINT(mm8013_rem_mah, mm8013_remaining_mah, "MM8013C06 remaining capacity (mAh)");
TB371FC_SYSCTL_RO_UINT(mm8013_design_mah, mm8013_design_mah, "MM8013C06 design capacity (mAh)");
TB371FC_SYSCTL_RO_INT(mm8013_avg_ma, mm8013_avg_current_ma, "MM8013C06 average current (mA)");
TB371FC_SYSCTL_RO_INT(mm8013_inst_ma, mm8013_inst_current_ma, "MM8013C06 instantaneous current (mA)");
TB371FC_SYSCTL_RO_UINT(mm8013_cycles, mm8013_cycle_count, "MM8013C06 battery cycle count");
TB371FC_SYSCTL_RO_UINT(mm8013_chg_mv, mm8013_charge_voltage_mv, "MM8013C06 charge voltage target (mV)");

TB371FC_SYSCTL_RO_INT(ktz_a_status, ktz_a_status, "KTZ8866 A (SE5 0x11) probe status");
TB371FC_SYSCTL_RO_UINT(ktz_a_brightness, ktz_a_brightness, "KTZ8866 A brightness (0..2047)");
TB371FC_SYSCTL_RO_INT(ktz_b_status, ktz_b_status, "KTZ8866 B (SE11 0x11) probe status");
TB371FC_SYSCTL_RO_UINT(ktz_b_brightness, ktz_b_brightness, "KTZ8866 B brightness (0..2047)");

TB371FC_SYSCTL_RO_INT(ps5169_status, ps5169_status, "PS5169 (SE9 0x28) probe status");
TB371FC_SYSCTL_RO_UINT(ps5169_chip_id, ps5169_chip_id, "PS5169 chip ID (expected 0x6987)");
TB371FC_SYSCTL_RO_UINT(ps5169_chip_rev, ps5169_chip_rev, "PS5169 chip revision");

TB371FC_SYSCTL_RO_INT(kbd_hid_status, kbd_hid_status, "Keyboard HID (SE13 0x60) probe status");
TB371FC_SYSCTL_RO_UINT(kbd_hid_vid, kbd_hid_vid, "Keyboard HID vendor ID (0x17ef)");
TB371FC_SYSCTL_RO_UINT(kbd_hid_pid, kbd_hid_pid, "Keyboard HID product ID (0x6175)");

TB371FC_SYSCTL_RO_UINT(tfa9894_present_mask, tfa9894_present_mask, "Quad TFA9894 TDM slot 0..3 present bitmask");
TB371FC_SYSCTL_RO_INT(nb7_status, nb7vpq904m_status, "NB7VPQ904M (SE15 0x1c) probe status");
TB371FC_SYSCTL_RO_UINT(nb7_version, nb7vpq904m_version, "NB7VPQ904M chip version");
TB371FC_SYSCTL_RO_INT(dio4480_status, dio4480_status, "DIO4480/FSA4480 (SE19 0x42) probe status");
TB371FC_SYSCTL_RO_UINT(dio4480_device_id, dio4480_device_id, "DIO4480/FSA4480 device ID");
TB371FC_SYSCTL_RO_INT(ctn730_status, ctn730_status, "CTN730 (SE1 0x28) probe status");
TB371FC_SYSCTL_RO_INT(smb1396_status, smb1396_status, "SMB1396 (SE16 0x34) probe status");
TB371FC_SYSCTL_RO_UINT(smb1396_subtype, smb1396_subtype, "SMB1396 QPNP REVID subtype (0x0105)");

static int
sysctl_tb371fc_live_uint(
    struct sysctl_oid *oidp,
    __unused void *arg1,
    int arg2,
    struct sysctl_req *req)
{
    tb371fc_live_display_t sample = {0};
    const int pixels = arg2 == __builtin_offsetof(tb371fc_live_display_t, fb_nonzero_samples) ||
        arg2 == __builtin_offsetof(tb371fc_live_display_t, fb_sampled_pixels);
    RouteATb371fcBoardHwReadDisplay(&sample, pixels);
    unsigned int val;
    /* arg2 is the offset of a fixed unsigned field supplied by SYSCTL_PROC. */
    memcpy(&val, (const unsigned char *)&sample + arg2, sizeof(val));
    return sysctl_handle_int(oidp, &val, 0, req);
}

#define TB371FC_SYSCTL_LIVE_UINT(name, field, desc) \
    SYSCTL_PROC(_hw_tb371fc, OID_AUTO, name, \
        CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED | CTLFLAG_ANYBODY, \
        NULL, __builtin_offsetof(tb371fc_live_display_t, field), sysctl_tb371fc_live_uint, "IU", desc)

TB371FC_SYSCTL_LIVE_UINT(fb_width, fb_width, "PE_Video boot framebuffer width (pixels)");
TB371FC_SYSCTL_LIVE_UINT(fb_height, fb_height, "PE_Video boot framebuffer height (pixels)");
TB371FC_SYSCTL_LIVE_UINT(fb_rowbytes, fb_rowbytes, "PE_Video boot framebuffer stride (bytes)");
TB371FC_SYSCTL_LIVE_UINT(fb_depth, fb_depth, "PE_Video boot framebuffer bits per pixel");
TB371FC_SYSCTL_LIVE_UINT(fb_nonzero_samples, fb_nonzero_samples, "Visible non-zero RGB pixels within the first 256 KiB of PE_Video");
TB371FC_SYSCTL_LIVE_UINT(fb_sampled_pixels, fb_sampled_pixels, "Visible pixels sampled on this read (zero if unavailable)");
TB371FC_SYSCTL_LIVE_UINT(apple_subsystems_mask, apple_subsystems_mask, "Loaded Apple macOS 27.3 IOKit subsystem metaclass bitmask");
TB371FC_SYSCTL_LIVE_UINT(apple_services_active_mask, apple_services_active_mask, "Apple IOKit class instance bitmask, independent of service readiness");

TB371FC_SYSCTL_RO_UINT(spmi_arb_version, spmi_arb_version, "SM8250 SPMI PMIC Arbiter v5 version register");
TB371FC_SYSCTL_RO_UINT(spmi_max_apids, spmi_max_apids, "SM8250 SPMI PMIC Arbiter APID count");
TB371FC_SYSCTL_RO_INT(btn_status, btn_status, "PM8150 SPMI buttons observer probe status (0=OK)");
TB371FC_SYSCTL_RO_INT(btn_pon_apid, btn_pon_apid, "PM8150 PON (PPID 0x008) SPMI APID");
TB371FC_SYSCTL_RO_INT(btn_gpio6_apid, btn_gpio6_apid, "PM8150 GPIO6 (PPID 0x0c5) SPMI APID");
TB371FC_SYSCTL_RO_UINT(btn_gpio6_type, btn_gpio6_type, "PM8150 GPIO6 REVID peripheral type (0x10)");
TB371FC_SYSCTL_RO_UINT(btn_mask, btn_mask, "PM8150 decoded button state bitmask (bit1=PWR, bit2=VOL_UP, bit3=VOL_DN)");
TB371FC_SYSCTL_RO_UINT(adc5_present_mask, adc5_present_mask, "SPMI ADC5 present bitmask (bit0=PM8150, bit1=PM8150B, bit2=PM8150L)");
TB371FC_SYSCTL_RO_UINT(adc5_pm8150_subtype, adc5_pm8150_subtype, "PM8150 ADC5 REVID subtype (expected 0x09)");
TB371FC_SYSCTL_RO_UINT(adc5_die_temp_raw, adc5_die_temp_raw, "PM8150 ADC5 channel 0x06 DIE_TEMP raw 16-bit code");
TB371FC_SYSCTL_RO_UINT(adc5_vph_pwr_raw, adc5_vph_pwr_raw, "PM8150 ADC5 channel 0x83 VPH_PWR raw 16-bit code");

TB371FC_SYSCTL_RO_UINT(spi14_clk_ready, spi14_clk_ready, "SM8250 GCC wrapper-2 S0 SPI14 clock unhalted");
TB371FC_SYSCTL_RO_INT(spi14_status, spi14_status, "GENI SPI SE14 init status (0=OK)");
TB371FC_SYSCTL_RO_UINT(spi14_proto, spi14_proto, "GENI SPI SE14 firmware protocol (1=SPI)");
TB371FC_SYSCTL_RO_UINT(spi14_fifo_depth, spi14_fifo_depth, "GENI SPI SE14 TX FIFO depth");
TB371FC_SYSCTL_RO_UINT(spi14_hz, spi14_hz, "GENI SPI SE14 configured bus clock (Hz)");
TB371FC_SYSCTL_RO_INT(touch_status, touch_status, "Novatek NT36532 nvt_identify status (0=OK)");
TB371FC_SYSCTL_RO_UINT(touch_trim_id, touch_trim_id, "Novatek NT36532 chip trim ID ((id[5]<<16)|(id[4]<<8)|id[3] = 0x036532)");
TB371FC_SYSCTL_RO_UINT(touch_cascade, touch_cascade, "Novatek NT36532 cascade mode flag");

TB371FC_SYSCTL_RO_UINT(apps_smmu_idr0, apps_smmu_idr0, "SM8250 Apps SMMUv500 (0x15000000) IDR0");
TB371FC_SYSCTL_RO_UINT(apps_smmu_idr7, apps_smmu_idr7, "SM8250 Apps SMMUv500 (0x15000000) IDR7");
TB371FC_SYSCTL_RO_UINT(qfprom_gpu_speed_bin, qfprom_gpu_speed_bin, "SM8250 QFPROM GPU speed-bin word (0x00784198)");
TB371FC_SYSCTL_RO_UINT(kgsl_gpu_cx_on, kgsl_gpu_cx_on, "SM8250 GPUCC CX GDSC + SMMU clock verified ON");
TB371FC_SYSCTL_RO_UINT(kgsl_smmu_idr0, kgsl_smmu_idr0, "SM8250 KGSL GPU SMMUv500 (0x03da0000) IDR0");
TB371FC_SYSCTL_RO_UINT(kgsl_smmu_idr7, kgsl_smmu_idr7, "SM8250 KGSL GPU SMMUv500 (0x03da0000) IDR7");

/* Stage 6F: RPMh vote and verified digital CX power cycle. */
TB371FC_SYSCTL_RO_UINT(rpmh_cx_vote_level, rpmh_cx_vote_level, "GPU DRV TCS0 res.cx.lvl final ARC vote (0 or 1)");
TB371FC_SYSCTL_RO_UINT(rpmh_cx_vote_ok, rpmh_cx_vote_ok, "GPU DRV TCS0 AMC vote completed and IRQ observed");
TB371FC_SYSCTL_RO_UINT(gpu_cx_off_verified, gpu_cx_off_verified, "CX GDSC power-off sampled after zero ARC vote");
TB371FC_SYSCTL_RO_UINT(gpu_cx_final_on, gpu_cx_final_on, "CX GDSC and SMMU clock verified ON after final restore");
TB371FC_SYSCTL_RO_UINT(gpu_cx_probe_status, gpu_cx_probe_status, "Stage 6F GPU probe status (1=OK, negative=errno, 0=not attempted)");
TB371FC_SYSCTL_LIVE_UINT(display_bridge_present, display_bridge_present, "PE_Video base matches QEMU firmware framebuffer at 0xbe000000");

#endif /* XNU_ROUTE_A_TB371FC_BOARD_HW */
