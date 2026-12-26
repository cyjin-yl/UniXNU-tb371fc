"""First-light image contracts and host C11 regression tests; none of this starts XNU or touches a tablet."""
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "scripts/route_a_tb371fc_hw_loader"),
                str(ROOT / "scripts/route_a_first_light")]
import build_route_a_first_light
import first_light_check
import pack
import recovery_image
import route_a_qemu_platform as platforms

SOURCE_PATH = ROOT / "scripts/route_a_first_light/boot_progress.c"
HW_PROBES_PATH = ROOT / "scripts/route_a_first_light/hw_probes.h"
SOURCE = SOURCE_PATH.read_text()


def constant(name):
    return int(re.search(rf"#define {name}\s+(\w+?)[uUL]*\s", SOURCE).group(1), 0)


HOST_HARNESS = r"""
#define XNU_BOOT_PROGRESS 1
#define XNU_ROUTE_A_TB371FC_USB_CONSOLE 1

#include <assert.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Mock registers, MMIO apertures, and telemetry ---- */
static uint8_t mock_fb[2944u * 1840u * 4u];
static uint8_t mock_log[0x40000u];
static uint8_t mock_wdt[0x1000u];
static uint8_t mock_dwc3[0x100000u];
static uint8_t mock_smmu[0x100000u];
static uint8_t mock_gcc[0x80000u];
static uint8_t mock_spmi_core[0x2000u];
static uint8_t mock_spmi_cnfg[0x2000u];
static uint8_t mock_spmi_obs[0x10000u];
static uint8_t mock_spmi_chnl[0x1000u];
static uint8_t mock_sdcc2_gcc[0x1000u];
static uint8_t mock_sdcc2_hc[0x1000u];
static uint8_t mock_gpio14[0x1000u];
static uint8_t mock_gpio75[0x1000u];
static uint8_t mock_ufs_hc[0x3000u];

uint8_t bootstrap_pagetables[0x4000u];
unsigned char iso_font[256 * 16];
unsigned int kernel_debugger_entry_count = 0;

static uint64_t mock_cntvct = 1000000ULL;
static int mock_usb_cdc_init_calls = 0;
static int mock_usb_cdc_attach_calls = 0;
static int mock_usb_console_poll_calls = 0;
static unsigned int mock_usb_console_poll_last_max = 0;
static int mock_usb_cdc_init_rc = 0;
static int mock_usb_halt_seen_before_init = 0;
static int mock_smmu_bypass_seen_before_init = 0;
static int mock_complete_jmp_enabled = 0;
static jmp_buf mock_complete_jmp;

static uint64_t host_rsr64(const char *reg) {
    if (strcmp(reg, "CNTFRQ_EL0") == 0) return 19200000ULL;
    if (strcmp(reg, "CNTVCT_EL0") == 0) {
        mock_cntvct += 200ULL;
        return mock_cntvct;
    }
    return 0ULL;
}

static void host_wsr64(const char *reg, uint64_t val) { (void)reg; (void)val; }
static void host_wsr(const char *reg, uint64_t val) { (void)reg; (void)val; }
static void host_dsb(int kind) { (void)kind; }
static void host_dmb(int kind) { (void)kind; }
static void host_isb(int kind) { (void)kind; }
static uint64_t host_at_s1e1w(uintptr_t va) {
    if (va == (uintptr_t)mock_fb || va == (uintptr_t)mock_log || va == (uintptr_t)mock_wdt) {
        return 0ULL;
    }
    return 1ULL;
}
static void host_tlbi_vmalle1(void) {}
static void host_yield(void) {}
static void host_dc_cvac(uintptr_t p) { (void)p; }
static void host_dc_civac(uintptr_t p) { (void)p; }

static uintptr_t mock_ml_io_map(uint64_t phys, uint64_t size) {
    (void)size;
    switch (phys) {
    case 0x9c000000ULL: return (uintptr_t)mock_fb;
    case 0x1f9000000ULL: return (uintptr_t)mock_log;
    case 0x17c10000ULL: return (uintptr_t)mock_wdt;
    case 0x0a600000ULL: return (uintptr_t)mock_dwc3;
    case 0x15000000ULL: return (uintptr_t)mock_smmu;
    case 0x00100000ULL: return (uintptr_t)mock_gcc;
    case 0x0c440000ULL: return (uintptr_t)mock_spmi_core;
    case 0x0c40a000ULL: return (uintptr_t)mock_spmi_cnfg;
    case 0x0e600000ULL: return (uintptr_t)mock_spmi_obs;
    case 0x0c600000ULL: return (uintptr_t)mock_spmi_chnl;
    case 0x00114000ULL: return (uintptr_t)mock_sdcc2_gcc;
    case 0x08804000ULL: return (uintptr_t)mock_sdcc2_hc;
    case 0x0f90e000ULL: return (uintptr_t)mock_gpio14;
    case 0x0f54b000ULL: return (uintptr_t)mock_gpio75;
    case 0x01d84000ULL: return (uintptr_t)mock_ufs_hc;
    default: return 0;
    }
}

uintptr_t ml_io_map(uint64_t phys, uint64_t size) { return mock_ml_io_map(phys, size); }
uintptr_t ml_io_map_wcomb(uint64_t phys, uint64_t size) { return mock_ml_io_map(phys, size); }
uint64_t ml_vtophys(uintptr_t va) { return (uint64_t)va; }

/* Include production boot_progress_host.c directly so static helpers are testable. */
#include "boot_progress_host.c"

/* Mock implementations for tb371fc_usb_dwc3_cdc.h symbols */
int tb371fc_usb_console_boot_arg_enabled(const char *cmdline) {
    return has_boot_arg(cmdline, "tb371fc-usb-console=1") ? 1 : 0;
}

tb371fc_usb_status_t tb371fc_usb_cdc_init(
    tb371fc_usb_cdc_t *dev,
    const tb371fc_usb_cdc_config_t *cfg) {
    (void)dev; (void)cfg;
    mock_usb_cdc_init_calls++;
    uint32_t dctl = *(volatile uint32_t *)(mock_dwc3 + TB371FC_DWC3_DCTL);
    mock_usb_halt_seen_before_init = ((dctl & TB371FC_DWC3_DCTL_RUN_STOP) == 0u);
    uint32_t smr0 = *(volatile uint32_t *)(mock_smmu + 0x800u);
    mock_smmu_bypass_seen_before_init = ((smr0 & 0x80007fffu) == 0x80000000u);
    return (tb371fc_usb_status_t)mock_usb_cdc_init_rc;
}

void tb371fc_usb_console_attach(tb371fc_usb_cdc_t *dev) {
    (void)dev;
    mock_usb_cdc_attach_calls++;
}

void tb371fc_usb_console_pe_kputc(char c) { (void)c; }

void tb371fc_usb_console_poll(unsigned int max_events) {
    mock_usb_console_poll_calls++;
    mock_usb_console_poll_last_max = max_events;
    if (mock_complete_jmp_enabled) {
        mock_complete_jmp_enabled = 0;
        longjmp(mock_complete_jmp, 1);
    }
}

static void reset_all(void) {
    memset(mock_fb, 0, sizeof(mock_fb));
    memset(mock_log, 0, sizeof(mock_log));
    memset(mock_wdt, 0, sizeof(mock_wdt));
    memset(mock_dwc3, 0, sizeof(mock_dwc3));
    memset(mock_smmu, 0, sizeof(mock_smmu));
    memset(mock_gcc, 0, sizeof(mock_gcc));
    memset(mock_spmi_core, 0, sizeof(mock_spmi_core));
    memset(mock_spmi_cnfg, 0, sizeof(mock_spmi_cnfg));
    memset(mock_spmi_obs, 0, sizeof(mock_spmi_obs));
    memset(mock_spmi_chnl, 0, sizeof(mock_spmi_chnl));
    memset(mock_sdcc2_gcc, 0, sizeof(mock_sdcc2_gcc));
    memset(mock_sdcc2_hc, 0, sizeof(mock_sdcc2_hc));
    memset(mock_gpio14, 0, sizeof(mock_gpio14));
    memset(mock_gpio75, 0, sizeof(mock_gpio75));
    memset(mock_ufs_hc, 0, sizeof(mock_ufs_hc));
    memset(&progress, 0, sizeof(progress));
    progress.hang = -1;
    memset(&dwc3_con, 0, sizeof(dwc3_con));
    dwc3_con.line_coding[0] = 0x00; dwc3_con.line_coding[1] = 0xc2;
    dwc3_con.line_coding[2] = 0x01; dwc3_con.line_coding[6] = 0x08;
    hw_probe_selected = HW_PROBE_NONE;
    hw_probe_skip_uart6 = false;
    mock_usb_cdc_init_calls = 0;
    mock_usb_cdc_attach_calls = 0;
    mock_usb_console_poll_calls = 0;
    mock_usb_console_poll_last_max = 0;
    mock_usb_cdc_init_rc = 0;
    mock_usb_halt_seen_before_init = 0;
    mock_smmu_bypass_seen_before_init = 0;
    mock_complete_jmp_enabled = 0;
}

static void wr32(uint8_t *base, uint32_t off, uint32_t v) {
    *(volatile uint32_t *)(base + off) = v;
}
static uint32_t rd32(uint8_t *base, uint32_t off) {
    return *(volatile uint32_t *)(base + off);
}

static void setup_valid_smmu(unsigned num_smrg, unsigned num_cb, unsigned page_exp) {
    memset(mock_smmu, 0, sizeof(mock_smmu));
    wr32(mock_smmu, 0x20u, num_smrg);
    wr32(mock_smmu, 0x24u, ((page_exp & 7u) << 28) | num_cb);
}

static boot_args make_boot_args(const char *cmdline) {
    boot_args a;
    memset(&a, 0, sizeof(a));
    a.Video.v_baseAddr = FB_PHYS;
    a.Video.v_rowBytes = FB_STRIDE;
    a.Video.v_width = FB_WIDTH;
    a.Video.v_height = FB_HEIGHT;
    snprintf(a.CommandLine, sizeof(a.CommandLine), "%s", cmdline);
    return a;
}

static void test_has_boot_arg_boundaries(void) {
    assert(has_boot_arg("dwc3-console=1", "dwc3-console=1") == true);
    assert(has_boot_arg("debug=1 dwc3-console=1 probe-hw=ufs", "dwc3-console=1") == true);
    assert(has_boot_arg("debug=1 probe-hw=ufs", "probe-hw=ufs") == true);
    assert(has_boot_arg("no-dwc3-console=1", "dwc3-console=1") == false);
    assert(has_boot_arg("debug=1 no-dwc3-console=1", "dwc3-console=1") == false);
    assert(has_boot_arg("no-probe-hw=ufs", "probe-hw=ufs") == false);
    assert(has_boot_arg("dwc3-console=10", "dwc3-console=1") == false);
    assert(parse_hw_probe("no-probe-hw=ufs") == HW_PROBE_NONE);
    assert(parse_hw_probe("x=1 probe-hw=ufs y=2") == HW_PROBE_UFS);
}

static void test_smmu_geometry_smcf_and_tlbsync(void) {
    /* 1. PAGESIZE=1 (64 KiB pages, IDR1 bit 31) must fail closed in both helpers */
    reset_all();
    wr32(mock_smmu, 0x20u, 32u);
    wr32(mock_smmu, 0x24u, (1u << 31) | (4u << 28) | 16u);
    assert(dwc3_smmu_bypass_usb1() == false);
    assert(ufs_smmu_bypass_sid((uintptr_t)mock_smmu, 0x00e0u) == false);

    /* 2. Out-of-bounds (pages + cbs) * 4096 > 0x100000 must fail closed */
    reset_all();
    wr32(mock_smmu, 0x20u, 32u);
    wr32(mock_smmu, 0x24u, (7u << 28) | 1u);
    assert(dwc3_smmu_bypass_usb1() == false);
    assert(ufs_smmu_bypass_sid((uintptr_t)mock_smmu, 0x00e0u) == false);

    /* 3. cbs == 0 or cbs > 128 must fail closed */
    reset_all();
    wr32(mock_smmu, 0x20u, 32u);
    wr32(mock_smmu, 0x24u, (4u << 28) | 0u);
    assert(dwc3_smmu_bypass_usb1() == false);
    assert(ufs_smmu_bypass_sid((uintptr_t)mock_smmu, 0x00e0u) == false);
    wr32(mock_smmu, 0x24u, (4u << 28) | 129u);
    assert(dwc3_smmu_bypass_usb1() == false);
    assert(ufs_smmu_bypass_sid((uintptr_t)mock_smmu, 0x00e0u) == false);

    /* 4. Masked SMR matching target SID must fail closed (prevent ARM SMMUv2 SMCF!) */
    reset_all();
    setup_valid_smmu(32u, 16u, 4u);
    wr32(mock_smmu, 0x800u + 4u * 5u, 0x80000000u | (0x000fu << 16) | 0x0003u);
    wr32(mock_smmu, 0xc00u + 4u * 5u, 2u);
    assert(dwc3_smmu_bypass_usb1() == false);
    assert(rd32(mock_smmu, 0x800u) == 0u);

    wr32(mock_smmu, 0x800u + 4u * 6u, 0x80000000u | (0x000fu << 16) | 0x00e5u);
    wr32(mock_smmu, 0xc00u + 4u * 6u, 3u);
    assert(ufs_smmu_bypass_sid((uintptr_t)mock_smmu, 0x00e0u) == false);
    assert(rd32(mock_smmu, 0x800u) == 0u);

    /* 5. CB_TLBSTATUS (+0x7f4) SACTIVE stuck at 1 must fail closed before updating S2CR/SMR */
    reset_all();
    setup_valid_smmu(32u, 16u, 4u);
    uint32_t cb15_off = (32u + 15u) * 4096u;
    wr32(mock_smmu, cb15_off + 0x7f4u, 1u);
    assert(dwc3_smmu_bypass_usb1() == false);
    assert(rd32(mock_smmu, 0x800u) == 0u);
    assert(ufs_smmu_bypass_sid((uintptr_t)mock_smmu, 0x00e0u) == false);
    assert(rd32(mock_smmu, 0x800u) == 0u);

    /* 6. Happy path: CB_TLBSTATUS SACTIVE=0 -> programs exclusive VA64 bypass CB and SMR */
    wr32(mock_smmu, cb15_off + 0x7f4u, 0u);
    assert(dwc3_smmu_bypass_usb1() == true);
    assert(rd32(mock_smmu, 0x1800u + 4u * 15u) == 1u);
    assert(rd32(mock_smmu, 0x1000u + 4u * 15u) == (1u << 16));
    assert(rd32(mock_smmu, cb15_off) == 0u);
    assert(rd32(mock_smmu, 0xc00u) == 15u);
    assert(rd32(mock_smmu, 0x800u) == (0x80000000u | USB1_SMMU_SID));
}

static void test_console_mutual_exclusion_and_polling(void) {
    /* 1. Both flags present: dwc3-console=1 wins, tb371fc-usb-console=1 skipped strictly */
    reset_all();
    setup_valid_smmu(32u, 16u, 4u);
    wr32(mock_dwc3, DWC3_GSNPSID, 0x3331180au);
    wr32(mock_dwc3, DWC3_DSTS, (1u << 22));
    boot_args ba = make_boot_args("dwc3-console=1 tb371fc-usb-console=1");
    boot_progress_early(&ba);
    assert(dwc3_con.enabled == true);
    assert(progress.usb_console == false);
    boot_progress_stage("arm_vm_init returned");
    /* dwc3_console_init ran (read GSNPSID) and failed-closed on RAM CSFTRST timeout;
     * tb371fc_usb_cdc_init must STILL never be called when dwc3-console=1 is set. */
    assert(dwc3_con.gsnpsid == 0x3331180au);
    assert(dwc3_con.ready == false);
    assert(mock_usb_cdc_init_calls == 0);
    assert(progress.usb_console == false);

    /* 2. Only tb371fc-usb-console=1 with SMMU bypass failure -> fail-closed */
    reset_all();
    wr32(mock_smmu, 0x20u, 32u);
    wr32(mock_smmu, 0x24u, (1u << 31) | (4u << 28) | 16u);
    wr32(mock_dwc3, DWC3_GSNPSID, 0x3331180au);
    wr32(mock_dwc3, DWC3_DSTS, (1u << 22));
    ba = make_boot_args("tb371fc-usb-console=1");
    boot_progress_early(&ba);
    assert(progress.usb_console == true);
    boot_progress_stage("arm_vm_init returned");
    assert(progress.usb_console == false);
    assert(mock_usb_cdc_init_calls == 0);

    /* 3. Only tb371fc-usb-console=1 with valid SMMU -> halts DWC3, bypasses SMMU, polls in poll() and complete() */
    reset_all();
    setup_valid_smmu(32u, 16u, 4u);
    wr32(mock_dwc3, DWC3_GSNPSID, 0x3331180au);
    wr32(mock_dwc3, DWC3_DCTL, TB371FC_DWC3_DCTL_RUN_STOP);
    wr32(mock_dwc3, DWC3_DSTS, TB371FC_DWC3_DSTS_DEVCTRLHLT);
    ba = make_boot_args("tb371fc-usb-console=1");
    boot_progress_early(&ba);
    boot_progress_stage("arm_vm_init returned");
    assert(progress.usb_console == true);
    assert(mock_usb_cdc_init_calls == 1);
    assert(mock_usb_cdc_attach_calls == 1);
    assert(mock_usb_halt_seen_before_init == 1);
    assert(mock_smmu_bypass_seen_before_init == 1);

    boot_progress_poll();
    assert(mock_usb_console_poll_calls == 1);
    assert(mock_usb_console_poll_last_max == 8u);

    mock_complete_jmp_enabled = 1;
    if (setjmp(mock_complete_jmp) == 0) {
        boot_progress_complete("usb-test", 4u);
        assert(0 && "boot_progress_complete should have polled usb console");
    }
    assert(mock_usb_console_poll_calls == 2);
    assert(mock_usb_console_poll_last_max == 8u);
}

static void test_complete_prints_adjusted_wdt_seconds(void) {
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    progress.fb = (uintptr_t)mock_fb;
    progress.wdt = (uintptr_t)mock_wdt;
    dwc3_con.enabled = true;
    dwc3_con.ready = false;
    progress.usb_console = true;
    mock_complete_jmp_enabled = 1;
    if (setjmp(mock_complete_jmp) == 0) {
        boot_progress_complete("wdt-check", 5u);
        assert(0);
    }
    uint32_t log_size = rd32(mock_log, 8u);
    assert(log_size > 0 && log_size < LOG_CAPACITY);
    char buf[4096];
    uint32_t n = log_size < sizeof(buf) - 1 ? log_size : (uint32_t)(sizeof(buf) - 1);
    memcpy(buf, mock_log + LOG_DATA, n);
    buf[n] = '\0';
    assert(strstr(buf, "(bounded WDT 15s)") != NULL);
    assert(rd32(mock_wdt, WDT_BITE) == 15u * WDT_HZ);
}

static void test_dwc3_startxfer_failure_and_set_line_coding(void) {
    reset_all();
    dwc3_con.enabled = true;
    dwc3_con.ready = true;
    dwc3_con.configured = true;
    dwc3_con.dtr = true;
    dwc3_con.reg = (uintptr_t)mock_dwc3;
    dwc3_con.dma_va = (uintptr_t)(mock_log + DWC3_DMA_OFF);
    dwc3_con.dma_pa = (uint64_t)dwc3_con.dma_va;

    wr32(mock_log, 0u, LOG_SIGNATURE);
    wr32(mock_log, 4u, 5u);
    wr32(mock_log, 8u, 5u);
    memcpy(mock_log + 12u, "hello", 5u);

    /* In plain RAM mock, DWC3_DEPCMD retains ACT=1 -> dwc3_cmd times out -> returns false */
    dwc3_pump_tx((uintptr_t)mock_log);
    assert(dwc3_con.tx_busy == false);
    assert(dwc3_con.tx_pending_len == 0u);

    dwc3_queue_rx_sink();
    assert(dwc3_con.rx_busy == false);

    /* SET_LINE_CODING with wLen=3 must STALL EP0 and NOT touch line_coding */
    uint8_t orig_lc[7];
    memcpy(orig_lc, dwc3_con.line_coding, 7u);
    uint8_t *setup = (uint8_t *)(dwc3_con.dma_va + DWC3_SETUP_OFF);
    uint8_t *ep0buf = (uint8_t *)(dwc3_con.dma_va + DWC3_EP0BUF_OFF);
    memset(ep0buf, 0xaa, 16u);
    setup[0] = 0x21u;
    setup[1] = 0x20u;
    setup[2] = 0u; setup[3] = 0u; setup[4] = 0u; setup[5] = 0u;
    setup[6] = 3u; setup[7] = 0u;
    dwc3_con.ep0_phase = EP0_SETUP;
    dwc3_handle_setup();
    assert(dwc3_con.ep0_phase == EP0_SETUP);
    assert(memcmp(dwc3_con.line_coding, orig_lc, 7u) == 0);

    /* SET_LINE_CODING with wLen=7 enters EP0_DATA_OUT and copies 7 bytes on XferComplete */
    setup[6] = 7u; setup[7] = 0u;
    uint8_t new_lc[7] = { 0x80, 0x25, 0x00, 0x00, 0x00, 0x00, 0x08 };
    memcpy(ep0buf, new_lc, 7u);
    dwc3_handle_setup();
    assert(dwc3_con.ep0_phase == EP0_DATA_OUT);
    uint32_t *evring = (uint32_t *)(dwc3_con.dma_va + DWC3_EV_OFF);
    evring[0] = (0u << 1) | (1u << 6);
    dwc3_con.ev_pos = 0u;
    wr32(mock_dwc3, DWC3_GEVNTCOUNT0, 4u);
    dwc3_console_poll(0u);
    assert(dwc3_con.ep0_phase == EP0_WAIT_STATUS3_IN);
    assert(memcmp(dwc3_con.line_coding, new_lc, 7u) == 0);
}

static void test_hw_probes_p3_guards(void) {
    /* 1. ufs_submit_ro rejects data_bytes > 0x1000 */
    reset_all();
    uint32_t ocs = 0;
    assert(ufs_submit_ro((uintptr_t)mock_ufs_hc, (uintptr_t)(mock_log + 0x30000u),
                         (uint64_t)(uintptr_t)(mock_log + 0x30000u), 2u, 0x1001u, &ocs) == -22);

    /* 2. probe_run_spmi skips SMMU SMR/CB scan on out-of-bounds IDR1 without crashing */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    wr32(mock_smmu, 0x20u, 64u);
    wr32(mock_smmu, 0x24u, (1u << 31) | (7u << 28) | 64u);
    wr32(mock_smmu, 0x800u, 0x80000000u);
    wr32(mock_spmi_core, 0x00u, 0x50000000u);
    wr32(mock_spmi_core, 0x04u, 4u);
    wr32(mock_spmi_core, 0x900u, (0x031u << 8) | 1u);
    wr32(mock_spmi_cnfg, 0x700u, 0u);
    wr32(mock_spmi_obs, 0x08u, 0x03u);
    probe_run_spmi();
    uint32_t log_size = rd32(mock_log, 8u);
    assert(log_size > 0 && log_size < LOG_CAPACITY);
    char buf[8192];
    uint32_t n = log_size < sizeof(buf) - 1 ? log_size : (uint32_t)(sizeof(buf) - 1);
    memcpy(buf, mock_log + LOG_DATA, n);
    buf[n] = '\0';
    assert(strstr(buf, "unsupported/out-of-bounds geometry") != NULL);
}

int main(void) {
    test_has_boot_arg_boundaries();
    test_smmu_geometry_smcf_and_tlbsync();
    test_console_mutual_exclusion_and_polling();
    test_complete_prints_adjusted_wdt_seconds();
    test_dwc3_startxfer_failure_and_set_line_coding();
    test_hw_probes_p3_guards();
    printf("PASS: first-light host C11 regression tests\n");
    return 0;
}
"""


class FirstLight(unittest.TestCase):
    def test_loader_and_kernel_agree_and_no_boot_can_outlive_the_watchdog(self):
        self.assertEqual((constant("WDT_PHYS"), constant("WDT_HZ"), constant("LOG_PHYS"), constant("LOG_BYTES")),
                         (pack.WATCHDOG, pack.WATCHDOG_HZ, pack.RAM_LOG, pack.RAM_LOG_BYTES))
        self.assertEqual((constant("FB_PHYS"), constant("FB_STRIDE")), (platforms.HW_FB_BASE, 11776))
        seconds = [int(value) for value in re.findall(r'\{ "[^"]+", 0x\w+, (\d+) \}', SOURCE)]
        self.assertEqual(len(seconds), constant("LEVELS"))
        for value in (*seconds, constant("PANIC_SECONDS"), pack.WATCHDOG_SECONDS):
            self.assertTrue(0 < value * pack.WATCHDOG_HZ <= 0xFFFFF)
        # The log lies in a range that Android reserves, so no XNU window contains it.
        self.assertEqual(pack.reserved_overlap(pack.RAM_LOG, pack.RAM_LOG + pack.RAM_LOG_BYTES),
                         (0x1F8C00000, 0x200000000))

    def test_recovery_image_reads_back_and_refuses_the_end_of_the_partition(self):
        image = bytearray(b"\x1f\x20\x03\xd5" * 0x4000)
        struct.pack_into("<QQ", image, 8, 0, len(image))
        image[56:60] = b"ARM\x64"
        dtb = struct.pack(">2I", 0xD00DFEED, 64) + bytes(56)
        boot = recovery_image.wrap(bytes(image), dtb)
        facts = recovery_image.check(boot)
        self.assertEqual((facts["kernel_bytes"], facts["bytes"] % 4096), (len(image), 0))
        with self.assertRaisesRegex(ValueError, "AVB footer"):
            recovery_image.check(boot + bytes(recovery_image.LIMIT))
        with self.assertRaisesRegex(ValueError, "own size"):
            recovery_image.wrap(bytes(image) + bytes(8), dtb)

    def test_build_refuses_an_mmu_probe_whose_answer_is_not_read(self):
        # at s1e1w, x8; isb; mrs x8, par_el1
        good = struct.pack("<4I", 0xD5087828, 0xD5033FDF, 0xD5387408, 0xD65F03C0)
        self.assertEqual(build_route_a_first_light.check_mmu_probe(good), 1)
        # what Darwin's assembler made of "at ...; isb; mrs ...": the tbnz follows at once
        with self.assertRaises(Exception):
            build_route_a_first_light.check_mmu_probe(struct.pack("<4I", 0xD5087828, 0x370001E8, 0, 0))

    def test_ram_log_is_read_in_order_after_it_wrapped(self):
        zone = struct.pack("<3I", 0x43474244, 3, 8) + b"fghabcde"
        self.assertEqual(first_light_check.ram_log(zone), "abcdefgh")
        self.assertIsNone(first_light_check.ram_log(bytes(20)))

    def test_phase2a_header_patching_validates_all_anchors(self):
        valid = (
            b"#ifndef _KERN_BOOT_PROGRESS_H_\n"
            b"#if defined(XNU_BOOT_PROGRESS) && XNU_BOOT_PROGRESS\n"
            b"void boot_progress_early(const void *);\n"
            b"#else\n"
            b"#define boot_progress_early(...) ((void)0)\n"
            b"#endif\n"
            b"#endif\n"
        )
        patched = build_route_a_first_light.patch_phase2a_header(valid).decode("utf-8")
        self.assertIn("void boot_progress_complete(const char *, unsigned);", patched)
        self.assertIn("#define boot_progress_complete(...) ((void)0)", patched)
        self.assertIn('extern "C" {', patched)
        self.assertTrue(patched.endswith("#ifdef __cplusplus\n}\n#endif\n#endif\n"))
        with self.assertRaises(Exception):
            build_route_a_first_light.patch_phase2a_header(b"#else\n#endif\n")
        with self.assertRaises(Exception):
            build_route_a_first_light.patch_phase2a_header(
                b"#if defined(XNU_BOOT_PROGRESS) && XNU_BOOT_PROGRESS\n#endif\n"
            )
        with self.assertRaises(Exception):
            build_route_a_first_light.patch_phase2a_header(
                b"#if defined(XNU_BOOT_PROGRESS) && XNU_BOOT_PROGRESS\n#else\n"
            )

    def test_hw_probes_check_utrlrsr_start_adc5_reads_and_csd_version(self):
        hw = HW_PROBES_PATH.read_text()
        self.assertIn("PROBE-UFS: UTRLRSR start timeout", hw)
        self.assertIn("if (data_bytes > 0x1000u) return -22;", hw)
        self.assertIn("if (csd_ver != 1u)", hw)
        self.assertIn("rc = spmi_obs_r8(obs, (unsigned)pm8150_adc_apid, 0x50u, &d0);", hw)
        self.assertIn("rc = spmi_obs_r8(obs, (unsigned)pm8150_adc_apid, 0x51u, &d1);", hw)

    def test_host_c11_first_light_smmu_console_and_probe_regressions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            inc = tmp / "inc"
            for sub in ("kern", "machine", "arm64", "pexpert"):
                (inc / sub).mkdir(parents=True)
            (inc / "kern/boot_progress.h").write_text(
                "#include <stdint.h>\n"
                "void boot_progress_early(const void *);\n"
                "int boot_progress_active(void);\n"
                "void boot_progress_early_panic(const char *, unsigned long);\n"
                "void boot_progress_putc(char);\n"
                "void boot_progress_stage(const char *);\n"
                "void boot_progress_init(void);\n"
                "void boot_progress_start(void);\n"
                "void boot_progress_bind(uintptr_t, unsigned, unsigned, unsigned, unsigned);\n"
                "void boot_progress_irq(uint64_t, uint64_t, uint64_t);\n"
                "void boot_progress_complete(const char *, unsigned);\n"
                "void boot_progress_poll(void);\n"
                "void boot_progress_user_breakpoint(void *, unsigned);\n"
                "void boot_progress_user_abort(void *, unsigned, uint64_t);\n"
                "void boot_progress_critical_exit(int, char *, unsigned long);\n"
                "void boot_progress_process_stage(int, const char *, const char *);\n"
                "void boot_progress_exit(int, const char *, int, unsigned, uint64_t);\n"
            )
            (inc / "machine/atomic.h").write_text("#include <stdint.h>\n")
            (inc / "arm64/proc_reg.h").write_text(
                "#include <stdint.h>\n"
                "#define DSB_SY 0\n#define DSB_ISH 0\n#define DMB_ISHLD 0\n#define ISB_SY 0\n"
                "#define ARM_TTE_TYPE_BLOCK 1ULL\n#define ARM_TTE_VALID 1ULL\n"
                "#define ARM_TTE_BLOCK_AF 0ULL\n#define ARM_TTE_BLOCK_AP(x) 0ULL\n"
                "#define AP_RWNA 0ULL\n#define ARM_TTE_BLOCK_NX 0ULL\n"
                "#define ARM_TTE_BLOCK_PNX 0ULL\n#define ARM_TTE_BLOCK_ATTRINDX(x) 0ULL\n"
                "#define CACHE_ATTRINDX_DISABLE 0ULL\n"
                "#define __builtin_arm_dsb(x) host_dsb(x)\n"
                "#define __builtin_arm_dmb(x) host_dmb(x)\n"
                "#define __builtin_arm_isb(x) host_isb(x)\n"
                "#define __builtin_arm_rsr64(x) host_rsr64(x)\n"
                "#define __builtin_arm_wsr64(x, y) host_wsr64(x, y)\n"
                "#define __builtin_arm_wsr(x, y) host_wsr(x, y)\n"
            )
            (inc / "machine/machine_routines.h").write_text(
                "#include <stdint.h>\n"
                "typedef uintptr_t vm_offset_t;\n"
                "uintptr_t ml_io_map(uint64_t phys, uint64_t size);\n"
                "uintptr_t ml_io_map_wcomb(uint64_t phys, uint64_t size);\n"
                "uint64_t ml_vtophys(vm_offset_t va);\n"
            )
            (inc / "pexpert/pexpert.h").write_text("/* mock */\n")
            (inc / "pexpert/boot.h").write_text(
                "typedef struct {\n"
                "    struct { unsigned long v_baseAddr, v_rowBytes, v_width, v_height; } Video;\n"
                "    char CommandLine[1024];\n"
                "} boot_args;\n"
            )

            # Stub only the arm64-only inline assembly instructions for x86_64 host execution;
            # all C logic, dwc3_console.h, and hw_probes.h are compiled verbatim from the repo.
            bp_src = SOURCE_PATH.read_text()
            replacements = [
                (
                    '__asm__ volatile ("at s1e1w, %1\\n\\tisb\\n\\tmrs %0, par_el1" : "=r" (par) : "r" (va) : "memory");',
                    'par = host_at_s1e1w(va);',
                ),
                (
                    '__asm__ volatile ("tlbi vmalle1\\n\\tdsb ish\\n\\tisb");',
                    'host_tlbi_vmalle1();',
                ),
                (
                    '__asm__ volatile ("yield");',
                    'host_yield();',
                ),
                (
                    '__asm__ volatile ("dc cvac, %0" :: "r" (p) : "memory");',
                    'host_dc_cvac(p);',
                ),
                (
                    '__asm__ volatile ("dc civac, %0" :: "r" (p) : "memory");',
                    'host_dc_civac(p);',
                ),
                (
                    '#include "../route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.h"',
                    f'#include "{ROOT / "scripts/route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.h"}"',
                ),
            ]
            for old, new in replacements:
                self.assertIn(old, bp_src)
                bp_src = bp_src.replace(old, new, 1)

            (tmp / "boot_progress_host.c").write_text(bp_src)
            harness = tmp / "harness.c"
            harness.write_text(HOST_HARNESS)
            binary = tmp / "test_first_light_host"
            cc = shutil.which("cc") or "gcc"
            res = subprocess.run(
                [
                    cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-function",
                    "-I", str(inc),
                    "-I", str(ROOT / "scripts/route_a_first_light"),
                    str(harness), "-o", str(binary),
                ],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("PASS: first-light host C11 regression tests", run.stdout)


if __name__ == "__main__":
    unittest.main()
