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
static uint8_t mock_usb_gcc[0x1000u];
static uint8_t mock_smmu[0x100000u];
static uint8_t mock_gcc[0x100000u];
static uint8_t mock_spmi_core[0x2000u];
static uint8_t mock_spmi_cnfg[0x2000u];
static uint8_t mock_spmi_obs[0x10000u];
static uint8_t mock_spmi_chnl[0x1000u];
static uint8_t mock_sdcc2_gcc[0x1000u];
static uint8_t mock_sdcc2_hc[0x1000u];
static uint8_t mock_gpio14[0x1000u];
static uint8_t mock_gpio75[0x1000u];
static uint8_t mock_ufs_hc[0x3000u];
static uint8_t mock_ufs_phy[0x1000u];
static uint8_t mock_cmd_db[0x20000u];
static uint8_t mock_apps_rsc[0x10000u];
static uint8_t mock_gpucc[0x9000u];
static uint8_t mock_kgsl_smmu[0x1000u];
static uint8_t mock_gmu[0x30000u];
static uint8_t mock_tlmm[0xd00000u];
static uint8_t mock_qup0[0x2000u];
static uint8_t mock_se6[0x4000u];
static uint8_t mock_parf[0x3000u];
static uint8_t mock_pcie_phy[0x1000u];
static uint8_t mock_pcie_dbi[0x2000u];
static uint8_t mock_pcie_cfg0[0x2000u];
static uint8_t mock_pcie_ep_mmio[0x100000u];
static uint8_t mock_rbbm[0x4000u];
static uint8_t mock_qfprom[0x1000u];
static uint8_t mock_rscc[0x10000u];
static uint8_t mock_pdc[0x10000u];
static uint64_t mock_last_ep_map_size = 0ULL;
static int mock_gmu_aon_tick = 0;

static int mock_ufs_utrlrsr_stuck_on = 0;
static int mock_ufs_utrlrsr_stuck_off = 0;
static int mock_ufs_uccs_timeout = 0;
static int mock_ufs_query_respond = 0;
static unsigned mock_ufs_dbr_writes = 0;
static uint8_t mock_ufs_rsp_buf[512];
static int mock_sdcc2_auto_rcg = 0;
static int mock_sdcc2_auto_cbcr = 0;
static int mock_sdcc2_auto_cmd = 0;
static uint32_t mock_sdcc2_csd3_val = 0;
static unsigned mock_sdcc2_cmd7_seen = 0;
static unsigned mock_sdcc2_cmd17_seen = 0;
static int mock_gpu_rcg_auto = 0;
static uint32_t mock_gpu_rcg_last_cmd = 0;
static uint32_t mock_gpu_rcg_last_cfg = 0;
static unsigned mock_gpu_rcg_log_n = 0;
static uint32_t mock_gpu_rcg_log_off[32];
static uint32_t mock_gpu_rcg_log_val[32];
static int mock_dwc3_auto = 0;
static int mock_dwc3_gevt_sticky_fff = 0;
static uint32_t mock_dwc3_ev_count = 0;
static unsigned mock_dwc3_gevt_acks = 0;
static unsigned mock_dwc3_tx_submits = 0;
static int mock_dwc3_inject_on_tx_start = 0;
static uint32_t mock_dwc3_inject_ev[8];
static unsigned mock_dwc3_inject_n = 0;
static int mock_gcc_gpu_cfg_ahb_stuck_off = 0;
static int mock_pcie_auto_link = 0;

uint8_t bootstrap_pagetables[0x4000u];
unsigned char iso_font[256 * 16];
unsigned int kernel_debugger_entry_count = 0;
int disableConsoleOutput = 0;
void *current_proc(void) { return 0; }
int proc_pid(void *proc) { (void)proc; return 0; }
char *proc_best_name(void *proc) { (void)proc; return ""; }
struct tty *km_tty[1];
void cons_cinput(char c) { (void)c; }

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
        if (mock_gmu_aon_tick) {
            volatile uint32_t *aon = (volatile uint32_t *)(mock_gmu + 0x14220u);
            *aon += 200u;
        }
        return mock_cntvct;
    }
    return 0ULL;
}

static void host_wsr64(const char *reg, uint64_t val) { (void)reg; (void)val; }
static void host_wsr(const char *reg, uint64_t val) { (void)reg; (void)val; }
static void host_dsb(int kind) {
    (void)kind;
    if (mock_ufs_utrlrsr_stuck_on) {
        volatile uint32_t *rsr = (volatile uint32_t *)(mock_ufs_hc + 0x60u);
        if ((*rsr & 1u) == 0u) *rsr = 1u;
    }
    if (mock_ufs_utrlrsr_stuck_off) {
        volatile uint32_t *rsr = (volatile uint32_t *)(mock_ufs_hc + 0x60u);
        if ((*rsr & 1u) != 0u) *rsr = 0u;
    }
    if (mock_ufs_uccs_timeout) {
        volatile uint32_t *is_reg = (volatile uint32_t *)(mock_ufs_hc + 0x20u);
        *is_reg &= ~(1u << 10); /* W1C: IS.UCCS never latches */
    }
    if (mock_ufs_query_respond) {
        volatile uint32_t *dbr = (volatile uint32_t *)(mock_ufs_hc + 0x58u);
        if ((*dbr & 1u) != 0u) {
            mock_ufs_dbr_writes++;
            *dbr = 0u;
            volatile uint32_t *utrd = (volatile uint32_t *)(mock_log + 0x30000u);
            utrd[2] = 0u; /* OCS = SUCCESS */
            memcpy(mock_log + 0x30000u + 0x1000u + 512u, mock_ufs_rsp_buf, sizeof(mock_ufs_rsp_buf));
        }
    }
    if (mock_sdcc2_auto_rcg) {
        volatile uint32_t *rcg = (volatile uint32_t *)(mock_sdcc2_gcc + 12u);
        if (*rcg & 1u) *rcg &= ~1u;
    }
    if (mock_sdcc2_auto_cbcr) {
        for (unsigned off = 4u; off <= 8u; off += 4u) {
            volatile uint32_t *cbcr = (volatile uint32_t *)(mock_sdcc2_gcc + off);
            if (*cbcr & 1u) *cbcr &= ~(1u << 31);
        }
    }
    if (mock_sdcc2_auto_cmd) {
        if (mock_sdcc2_hc[0x2fu] & 1u) mock_sdcc2_hc[0x2fu] = 0u;
        volatile uint16_t *clk = (volatile uint16_t *)(mock_sdcc2_hc + 0x2cu);
        if (*clk & 1u) *clk |= 2u;
        volatile uint32_t *isr = (volatile uint32_t *)(mock_sdcc2_hc + 0x30u);
        volatile uint32_t *cmd = (volatile uint32_t *)(mock_sdcc2_hc + 0x0cu);
        if (*isr == 0xffffffffu) {
            *isr = 0u;           /* W1C clear before next command */
            *cmd = 0xffffffffu;  /* arm sentinel so even CMD0 (0x0) triggers */
        } else if (*cmd != 0xffffffffu && *isr == 0u) {
            uint32_t cv = *cmd;
            unsigned idx = (cv >> 24) & 0x3fu;
            *isr = 1u; /* CMD complete */
            if (idx == 8u)       *(volatile uint32_t *)(mock_sdcc2_hc + 0x10u) = 0x1aau;
            else if (idx == 55u) *(volatile uint32_t *)(mock_sdcc2_hc + 0x10u) = 0x20u;
            else if (idx == 41u) *(volatile uint32_t *)(mock_sdcc2_hc + 0x10u) = 0xc0000000u;
            else if (idx == 3u)  *(volatile uint32_t *)(mock_sdcc2_hc + 0x10u) = 0x12340000u;
            else if (idx == 9u) {
                *(volatile uint32_t *)(mock_sdcc2_hc + 0x1cu) = mock_sdcc2_csd3_val;
                *(volatile uint32_t *)(mock_sdcc2_hc + 0x18u) = 0u;
                *(volatile uint32_t *)(mock_sdcc2_hc + 0x14u) = 0x00100000u;
                *(volatile uint32_t *)(mock_sdcc2_hc + 0x10u) = 0u;
            }
            if (idx == 7u)  mock_sdcc2_cmd7_seen++;
            if (idx == 17u) mock_sdcc2_cmd17_seen++;
            *cmd = 0xffffffffu;
        }
    }
    if (mock_gpu_rcg_auto) {
        volatile uint32_t *cmd = (volatile uint32_t *)(mock_gpucc + 0x1120u);
        volatile uint32_t *cfg = (volatile uint32_t *)(mock_gpucc + 0x1124u);
        uint32_t cv = *cmd, gv = *cfg;
        if (cv != mock_gpu_rcg_last_cmd) {
            if (mock_gpu_rcg_log_n < 32u) {
                mock_gpu_rcg_log_off[mock_gpu_rcg_log_n] = 0x1120u;
                mock_gpu_rcg_log_val[mock_gpu_rcg_log_n] = cv;
                mock_gpu_rcg_log_n++;
            }
            if (cv & (1u << 1)) cv &= ~(1u << 31); /* ROOT_EN clears ROOT_OFF */
            if (cv & 1u) cv &= ~1u;                /* UPDATE self-clears */
            *cmd = cv;
            mock_gpu_rcg_last_cmd = cv;
        }
        if (gv != mock_gpu_rcg_last_cfg) {
            if (mock_gpu_rcg_log_n < 32u) {
                mock_gpu_rcg_log_off[mock_gpu_rcg_log_n] = 0x1124u;
                mock_gpu_rcg_log_val[mock_gpu_rcg_log_n] = gv;
                mock_gpu_rcg_log_n++;
            }
            mock_gpu_rcg_last_cfg = gv;
        }
    }
    if (mock_dwc3_auto) {
        /* Complete any active DEPCMD synchronously and optionally inject burst events on EP3 STARTXFER. */
        for (unsigned ep = 0u; ep < 8u; ep++) {
            volatile uint32_t *cmd = (volatile uint32_t *)(mock_dwc3 + 0xc80cu + ep * 0x10u);
            uint32_t v = *cmd;
            if (v & (1u << 10)) {
                *cmd = v & ~((1u << 10) | (0xfu << 12));
                if (ep == 3u && (v & 0xfu) == 6u) {
                    mock_dwc3_tx_submits++;
                    if (mock_dwc3_inject_on_tx_start && mock_dwc3_inject_n > 0u) {
                        uint32_t *ring = (uint32_t *)(mock_log + 0x38000u);
                        for (unsigned k = 0u; k < mock_dwc3_inject_n; k++) {
                            ring[k] = mock_dwc3_inject_ev[k];
                        }
                        mock_dwc3_ev_count = mock_dwc3_inject_n * 4u;
                        *(volatile uint32_t *)(mock_dwc3 + 0xc40cu) = mock_dwc3_ev_count | 0x80000000u;
                        mock_dwc3_inject_on_tx_start = 0;
                    }
                }
            }
        }
        volatile uint32_t *gevt = (volatile uint32_t *)(mock_dwc3 + 0xc40cu);
        if (mock_dwc3_gevt_sticky_fff) {
            if ((*gevt & 0x80000000u) == 0u && *gevt != 0u) {
                mock_dwc3_gevt_acks++;
                *gevt = 0xffffffffu;
            }
        } else if ((*gevt & 0x80000000u) == 0u && *gevt != 0u) {
            uint32_t ack = *gevt;
            mock_dwc3_gevt_acks++;
            if (mock_dwc3_ev_count >= ack) mock_dwc3_ev_count -= ack;
            else mock_dwc3_ev_count = 0u;
            *gevt = mock_dwc3_ev_count | 0x80000000u;
        }
    }
    if (mock_gcc_gpu_cfg_ahb_stuck_off) {
        *(volatile uint32_t *)(mock_gcc + 0x71004u) &= ~1u;
    }
    if (mock_pcie_auto_link) {
        volatile uint32_t *aux_rcg = (volatile uint32_t *)(mock_gcc + 0x6b038u);
        if (*aux_rcg & 1u) *aux_rcg &= ~1u;
        volatile uint32_t *ref_rcg = (volatile uint32_t *)(mock_gcc + 0x6f014u);
        if (*ref_rcg & 1u) *ref_rcg &= ~1u;
        volatile uint32_t *ltssm = (volatile uint32_t *)(mock_parf + 0x01b0u);
        if (*ltssm & (1u << 8)) *ltssm |= 0x11u;
    }
}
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
    case 0x0a6f8000ULL: return (uintptr_t)mock_dwc3 + 0xf8000u;
    case 0x0010f000ULL: return (uintptr_t)mock_usb_gcc;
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
    case 0x01d87000ULL: return (uintptr_t)mock_ufs_phy;
    case 0x80860000ULL: return (uintptr_t)mock_cmd_db;
    case 0x18220000ULL: return (uintptr_t)mock_apps_rsc;
    case 0x03d90000ULL: return (uintptr_t)mock_gpucc;
    case 0x03da0000ULL: return (uintptr_t)mock_kgsl_smmu;
    case 0x03d6a000ULL: return (uintptr_t)mock_gmu;
    case 0x0f000000ULL: return (uintptr_t)mock_tlmm;
    case 0x009c0000ULL: return (uintptr_t)mock_qup0;
    case 0x00998000ULL: return (uintptr_t)mock_se6;
    case 0x01c00000ULL: return (uintptr_t)mock_parf;
    case 0x01c06000ULL: return (uintptr_t)mock_pcie_phy;
    case 0x60000000ULL: return (uintptr_t)mock_pcie_dbi;
    case 0x60100000ULL: return (uintptr_t)mock_pcie_cfg0;
    case 0x60300000ULL: mock_last_ep_map_size = size; return (uintptr_t)mock_pcie_ep_mmio;
    case 0x60400000ULL: mock_last_ep_map_size = size; return (uintptr_t)mock_pcie_ep_mmio;
    case 0x63e00000ULL: mock_last_ep_map_size = size; return (uintptr_t)mock_pcie_ep_mmio;
    case 0x03d00000ULL: return (uintptr_t)mock_rbbm;
    case 0x00784000ULL: return (uintptr_t)mock_qfprom;
    case 0x03de0000ULL: return (uintptr_t)mock_rscc;
    case 0x0b290000ULL: return (uintptr_t)mock_pdc;
    default: return 0;
    }
}

uintptr_t ml_io_map(uint64_t phys, uint64_t size) { return mock_ml_io_map(phys, size); }
uintptr_t ml_io_map_wcomb(uint64_t phys, uint64_t size) { return mock_ml_io_map(phys, size); }
uint64_t ml_vtophys(uintptr_t va) { return (uint64_t)va; }

/* Include production boot_progress_host.c directly so static helpers are testable. */
#include "boot_progress_host.c"
#include "p2i_gpu.h"

static void no_delay(void *ctx, unsigned us) { (void)ctx; (void)us; }
static void test_p2i_gates(void) {
    assert(p2i_cold_ready(0x20000, 0, 0, 1, 0, 0xc0, 19200));
    assert(!p2i_cold_ready(0x20700, 0, 0, 1, 0, 0xc0, 19200));
    assert(!p2i_cold_ready(0x20000, -1, 0, 1, 0, 0xc0, 19200));
    assert(!p2i_cold_ready(0x20000, 0, -1, 1, 0, 0xc0, 19200));
    assert(!p2i_cold_ready(0x20000, 0, 0, 0, 0, 0xc0, 19200));
    assert(!p2i_cold_ready(0x20000, 0, 0, 1, 1, 0xc0, 19200));
    assert(!p2i_cold_ready(0x20000, 0, 0, 1, 0, 0, 19200));
    assert(!p2i_cold_ready(0x20000, 0, 0, 1, 0, UINT32_MAX, 19200));
    assert(!p2i_cold_ready(0x20000, 0, 0, 1, 0, 0xc0, 0));
    assert(!p2i_cold_ready(0x20000, 0, 0, 1, 0, 0x40, 19200));
    assert(!p2i_cold_ready(0x20000, 0, 0, 1, 0, 0x80, 19200));
    assert(p2i_gx_accessible(1, 1u << 31, 0));
    assert(!p2i_gx_accessible(0, 1u << 31, 0));
    assert(!p2i_gx_accessible(1, 1u << 31, 1));
    assert(!p2i_gx_accessible(1, 1u << 31, 0x10));
    assert(!p2i_gx_accessible(1, 0, 0));
    assert(!p2i_gx_accessible(1, UINT32_MAX, 0));
    assert(argument_seconds("-v first-light-run=180 x", "first-light-run=") == 180);
    assert(argument_seconds("dwc3-console=1 dwc3-wait=10", "dwc3-wait=") == 10 && argument_seconds("first-light-run=99999", "first-light-run=") == 3600);
    assert(!argument_seconds("-v xfirst-light-run=9", "first-light-run=") && !argument_seconds("-v first-light-run=", "first-light-run="));
    const uint32_t id = (1u << 27) | 16u;
    assert(p2i_smmu_ready(id, 0x20000008, 0x406, 0, 0));
    assert(!p2i_smmu_ready(id | 0x100, 0x20000008, 0x406, 0, 0));
    assert(!p2i_smmu_ready(id, 0x30000008, 0x406, 0, 0));
    assert(!p2i_smmu_ready(id, 0x20000001, 0x406, 0, 0));
    assert(!p2i_smmu_ready(id, 0x20000008, 0x407, 0, 0));
    assert(!p2i_smmu_ready(id, 0x20000008, 0x406, 1, 0));
    assert(!p2i_smmu_ready(id, 0x20000008, 0x406, 0, 1));

    /* The state read on the tablet on 2026-12-30, then the refusals. */
    static uint32_t smmu[0x10000 / 4];
    for (int c = 0; c < 4; ++c) {
        memset(smmu, 0, sizeof smmu);
        smmu[0] = 0x00200400; smmu[0x20 / 4] = 0x4c017e06; smmu[0x24 / 4] = 0x20000005;
        smmu[0x800 / 4] = 0x84010000; smmu[0xc00 / 4] = 0x00020000;
        smmu[0x804 / 4] = 0x84000005; smmu[0xc04 / 4] = 0x00020000;
        if (c == 1) smmu[(0x8000 + 4 * 0x1000) / 4] = 1;
        if (c == 2) smmu[0xc04 / 4] = 0x00000001;
        if (c == 3) smmu[0x24 / 4] = 0x20000009;
        const int why = p2i_smmu_take_over(smmu, sizeof smmu, no_delay);
        assert(why == (c == 0 ? 0 : c == 1 ? 2 : c == 2 ? 3 : 1));
        if (c) { assert(smmu[0] == 0x00200400 && smmu[0x800 / 4] == 0x84010000); continue; }
        assert(p2i_smmu_ready(smmu[0x20 / 4], smmu[0x24 / 4], smmu[0], smmu[0x48 / 4], 0));
        assert(!smmu[0x800 / 4] && !smmu[0x804 / 4] && smmu[0xc00 / 4] == 0x20000);
    }
}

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
    memset(mock_usb_gcc, 0, sizeof(mock_usb_gcc));
    *(volatile uint32_t *)(mock_usb_gcc + 4u) = (1u << 31) | 1u; /* powered */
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
    memset(mock_ufs_phy, 0, sizeof(mock_ufs_phy));
    memset(mock_cmd_db, 0, sizeof(mock_cmd_db));
    memset(mock_apps_rsc, 0, sizeof(mock_apps_rsc));
    memset(mock_gpucc, 0, sizeof(mock_gpucc));
    memset(mock_kgsl_smmu, 0, sizeof(mock_kgsl_smmu));
    memset(mock_gmu, 0, sizeof(mock_gmu));
    memset(mock_tlmm + 0x900000u, 0, 0x80000u);
    memset(mock_qup0, 0, sizeof(mock_qup0));
    memset(mock_se6, 0, sizeof(mock_se6));
    memset(mock_parf, 0, sizeof(mock_parf));
    memset(mock_pcie_phy, 0, sizeof(mock_pcie_phy));
    memset(mock_pcie_dbi, 0, sizeof(mock_pcie_dbi));
    memset(mock_pcie_cfg0, 0, sizeof(mock_pcie_cfg0));
    memset(mock_pcie_ep_mmio, 0, 0x1000u);
    memset(mock_rbbm, 0, sizeof(mock_rbbm));
    memset(mock_qfprom, 0, sizeof(mock_qfprom));
    memset(mock_rscc, 0, sizeof(mock_rscc));
    memset(mock_pdc, 0, sizeof(mock_pdc));
    mock_last_ep_map_size = 0ULL;
    mock_gmu_aon_tick = 0;
    memset(mock_ufs_rsp_buf, 0, sizeof(mock_ufs_rsp_buf));
    mock_dwc3_auto = 0;
    mock_dwc3_gevt_sticky_fff = 0;
    mock_dwc3_ev_count = 0;
    mock_dwc3_gevt_acks = 0;
    mock_dwc3_tx_submits = 0;
    mock_dwc3_inject_on_tx_start = 0;
    mock_dwc3_inject_n = 0;
    mock_gcc_gpu_cfg_ahb_stuck_off = 0;
    mock_pcie_auto_link = 0;
    hw_probe_gx_enable = false;
    mock_ufs_utrlrsr_stuck_on = 0;
    mock_ufs_utrlrsr_stuck_off = 0;
    mock_ufs_uccs_timeout = 0;
    mock_ufs_query_respond = 0;
    mock_ufs_dbr_writes = 0;
    mock_sdcc2_auto_rcg = 0;
    mock_sdcc2_auto_cbcr = 0;
    mock_sdcc2_auto_cmd = 0;
    mock_sdcc2_csd3_val = 0;
    mock_sdcc2_cmd7_seen = 0;
    mock_sdcc2_cmd17_seen = 0;
    mock_gpu_rcg_auto = 0;
    mock_gpu_rcg_last_cmd = 0;
    mock_gpu_rcg_last_cfg = 0;
    mock_gpu_rcg_log_n = 0;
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
    /* The port that Linux left without a cable is on again: switch, clocks and "VBUS is there". */
    assert(*(volatile uint32_t *)(mock_usb_gcc + 0x04u) == (1u << 31));
    assert(*(volatile uint32_t *)(mock_usb_gcc + 0x10u) == 1u);
    assert(*(volatile uint32_t *)(mock_dwc3 + 0xf8810u) == ((1u << 20) | (1u << 28)));

    /* No power: the controller is not read. */
    reset_all();
    *(volatile uint32_t *)(mock_usb_gcc + 4u) = 1u;
    wr32(mock_dwc3, DWC3_GSNPSID, 0x3331180au);
    ba = make_boot_args("dwc3-console=1");
    boot_progress_early(&ba);
    boot_progress_stage("arm_vm_init returned");
    assert(dwc3_con.gsnpsid == 0u && dwc3_con.ready == false);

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

    dwc3_queue_rx();
    assert(dwc3_con.rx_busy == false);

    /* What the host types comes out in order; the TRB's size counts down from 512. */
    assert(dwc3_console_getc() == -1);
    volatile struct dwc3_trb *rx = (volatile struct dwc3_trb *)(dwc3_con.dma_va + DWC3_TRB_EP1OUT_OFF);
    memcpy((void *)(dwc3_con.dma_va + DWC3_RXBUF_OFF), "ps\n", 3u);
    rx->size = 512u - 3u;
    dwc3_handle_event((2u << 1) | (1u << 6));
    assert(dwc3_console_getc() == 'p' && dwc3_console_getc() == 's' && dwc3_console_getc() == '\n');
    assert(dwc3_console_getc() == -1);
    rx->size = 0u;
    for (int i = 0; i < 3; i++) dwc3_take_rx();
    assert(dwc3_con.rx_in - dwc3_con.rx_out == sizeof(dwc3_con.rx));
    dwc3_con.rx_out = dwc3_con.rx_in;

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

static void setup_request(uint8_t type, uint8_t request, uint16_t value, uint16_t index, uint16_t size) {
    const uint8_t bytes[8] = {type, request, value & 0xff, value >> 8, index & 0xff, index >> 8, size & 0xff, size >> 8};
    memcpy((void *)(dwc3_con.dma_va + DWC3_SETUP_OFF), bytes, sizeof(bytes));
    dwc3_handle_setup();
}

static void test_dwc3_usb_ethernet(void) {
    const uint8_t *ep0buf, *config;
    uint8_t frame[DWC3_NET_FRAME], back[DWC3_NET_FRAME];
    unsigned interfaces = 0, endpoints = 0;

    reset_all();
    memset(&dwc3_net, 0, sizeof(dwc3_net));
    dwc3_con.reg = (uintptr_t)mock_dwc3;
    dwc3_con.ready = true;
    dwc3_con.dma_va = (uintptr_t)(mock_log + DWC3_DMA_OFF);
    ep0buf = (const uint8_t *)(dwc3_con.dma_va + DWC3_EP0BUF_OFF);
    mock_dwc3_auto = 1;

    /* Without the argument the console's own descriptors stay. */
    setup_request(0x80u, 6u, 0x0200u, 0u, 255u);
    assert(memcmp(ep0buf, dwc3_cfg_desc, sizeof(dwc3_cfg_desc)) == 0);
    assert(!dwc3_net_send(frame, 64u));

    dwc3_net.wanted = true;
    setup_request(0x80u, 6u, 0x0200u, 0u, 255u);
    config = ep0buf;
    assert(config[2] + 256 * config[3] == sizeof(dwc3_net_cfg_desc));
    unsigned at = 0;
    for (; at < sizeof(dwc3_net_cfg_desc) && config[at]; at += config[at]) {
        interfaces += config[at + 1] == 4 && config[at + 3] == 0;
        endpoints += config[at + 1] == 5;
    }
    assert(at == sizeof(dwc3_net_cfg_desc) && interfaces == config[4] && endpoints == 5);

    /* Traffic starts with the setting that has the endpoints. */
    setup_request(0x00u, 9u, 1u, 0u, 0u);
    assert(dwc3_con.configured && !dwc3_net.up);
    setup_request(0x01u, 11u, 1u, 3u, 0u);
    assert(dwc3_net.up && dwc3_net.rx_busy);

    /* To the host: a frame of whole packets gets one byte more, so that it ends. */
    for (unsigned i = 0; i < sizeof(frame); i++) frame[i] = (uint8_t)(i * 7u);
    volatile struct dwc3_trb *out = (volatile struct dwc3_trb *)(dwc3_con.dma_va + DWC3_TRB_EP3IN_OFF);
    assert(dwc3_net_send(frame, 1024u) && dwc3_net_send(frame, 60u));
    dwc3_net_pump_tx();
    assert(dwc3_net.tx_busy && out->size == 1025u);
    assert(memcmp((void *)(dwc3_con.dma_va + DWC3_NETTX_OFF), frame, 1024u) == 0);
    dwc3_handle_event((7u << 1) | (1u << 6));
    dwc3_net_pump_tx();
    assert(dwc3_net.sent == 1u && out->size == 60u);
    dwc3_handle_event((7u << 1) | (1u << 6));
    while (dwc3_net_send(frame, 60u)) {}
    assert(dwc3_net.to_host.in - dwc3_net.to_host.out == DWC3_NET_SLOTS);

    /* From the host, then a frame that is too short to be one. */
    volatile struct dwc3_trb *in = (volatile struct dwc3_trb *)(dwc3_con.dma_va + DWC3_TRB_EP3OUT_OFF);
    memcpy((void *)(dwc3_con.dma_va + DWC3_NETRX_OFF), frame, 1514u);
    in->size = 2048u - 1514u;
    dwc3_handle_event((6u << 1) | (1u << 6));
    assert(dwc3_net.rx_busy && in->size == 2048u);
    in->size = 2048u - 5u;
    dwc3_handle_event((6u << 1) | (1u << 6));
    assert(dwc3_net_receive(back) == 1514u && memcmp(back, frame, 1514u) == 0);
    assert(dwc3_net_receive(back) == 0u && dwc3_net.dropped == 1u);

    /* The cable goes: no traffic until the host chooses the setting again. */
    dwc3_handle_event(1u);
    assert(!dwc3_net.up && !dwc3_net_send(frame, 60u));
    memset(&dwc3_net, 0, sizeof(dwc3_net));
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

static void cdb_put_u16(uint8_t *db, uint32_t off, uint16_t v) {
    db[off + 0u] = (uint8_t)(v & 0xffu);
    db[off + 1u] = (uint8_t)((v >> 8) & 0xffu);
}

static void cdb_put_u32(uint8_t *db, uint32_t off, uint32_t v) {
    cdb_put_u16(db, off + 0u, (uint16_t)(v & 0xffffu));
    cdb_put_u16(db, off + 2u, (uint16_t)((v >> 16) & 0xffffu));
}

static void cdb_put_hdr(uint8_t *db, unsigned slot, uint16_t slv, uint16_t hdr_off, uint16_t dat_off, uint16_t cnt) {
    uint32_t ho = 8u + slot * 16u;
    cdb_put_u16(db, ho + 0u, slv);
    cdb_put_u16(db, ho + 2u, hdr_off);
    cdb_put_u16(db, ho + 4u, dat_off);
    cdb_put_u16(db, ho + 6u, cnt);
}

static void cdb_put_entry(uint8_t *db, uint16_t hdr_off, unsigned idx,
                          const char *name, uint32_t addr, uint16_t aux_len, uint16_t aux_off) {
    uint32_t eo = SM8250_CMD_DB_DATA_OFF + (uint32_t)hdr_off + idx * 24u;
    memset(db + eo, 0, 24u);
    size_t n = strlen(name);
    if (n > 8u) n = 8u;
    memcpy(db + eo, name, n);
    cdb_put_u32(db, eo + 16u, addr);
    cdb_put_u16(db, eo + 20u, aux_len);
    cdb_put_u16(db, eo + 22u, aux_off);
}

static void setup_standard_cmd_db_and_rsc(void) {
    cdb_put_u32(mock_cmd_db, 0u, 1u);
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    /* Slot 0: VRM (slv=4), 7 entries */
    cdb_put_hdr(mock_cmd_db, 0u, 4u, 0u, 0x1000u, 7u);
    cdb_put_entry(mock_cmd_db, 0u, 0u, "ldoc9",  0x40040u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 1u, "ldoc6",  0x40080u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 2u, "ldoa5",  0x40100u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 3u, "ldoa9",  0x40140u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 4u, "ldoa6",  0x40180u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 5u, "smpa4",  0x401c0u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 6u, "ldoa17", 0x40200u, 0u, 0u);
    /* Slot 1: ARC (slv=3), 2 entries */
    cdb_put_hdr(mock_cmd_db, 1u, 3u, 0x0400u, 0x1200u, 2u);
    cdb_put_entry(mock_cmd_db, 0x0400u, 0u, "qphy.lvl", 0x30020u, 4u, 0u);
    cdb_put_entry(mock_cmd_db, 0x0400u, 1u, "cx.lvl",   0x30040u, 4u, 4u);
    /* Apps RSC DRV2 TCS0 idle + IRQ_STATUS bit 0 ready */
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x18u, 1u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x04u, 1u);
}

static void read_mock_ram_log(char *buf, size_t buf_sz) {
    uint32_t log_size = rd32(mock_log, 8u);
    if (log_size > LOG_CAPACITY) log_size = LOG_CAPACITY;
    size_t n = log_size < buf_sz - 1u ? log_size : buf_sz - 1u;
    memcpy(buf, mock_log + LOG_DATA, n);
    buf[n] = '\0';
}

static void test_rpmh_cmd_db_lookup_bounds_and_validation(void) {
    reset_all();
    struct cmd_db_res res;
    /* Null pointer & invalid magic */
    assert(cmd_db_lookup(0u, "ldoc9", &res) == false);
    assert(cmd_db_lookup((uintptr_t)mock_cmd_db, "ldoc9", &res) == false);

    /* Valid magic + valid entries + 8-char boundary + addr==0 rejection */
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    cdb_put_hdr(mock_cmd_db, 0u, 4u, 0u, 0x100u, 3u);
    cdb_put_entry(mock_cmd_db, 0u, 0u, "ldoc9",    0x40040u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 1u, "exact8ch", 0x40080u, 8u, 0x10u);
    cdb_put_entry(mock_cmd_db, 0u, 2u, "zero_vrm", 0u,       0u, 0u);
    assert(cmd_db_lookup((uintptr_t)mock_cmd_db, "ldoc9", &res) == true);
    assert(res.addr == 0x40040u && res.slv_id == 4u);
    assert(cmd_db_lookup((uintptr_t)mock_cmd_db, "exact8ch", &res) == true);
    assert(res.addr == 0x40080u && res.aux_len == 8u && res.aux_off == SM8250_CMD_DB_DATA_OFF + 0x110u);
    assert(cmd_db_lookup((uintptr_t)mock_cmd_db, "exact8chX", &res) == false);
    /* P3-2: addr == 0 must be rejected */
    assert(cmd_db_lookup((uintptr_t)mock_cmd_db, "zero_vrm", &res) == false);

    /* Out-of-bounds header table */
    reset_all();
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    cdb_put_hdr(mock_cmd_db, 0u, 4u, 0xfff0u, 0u, 4000u);
    assert(cmd_db_lookup((uintptr_t)mock_cmd_db, "ldoc9", &res) == false);

    /* Out-of-bounds aux payload */
    reset_all();
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    cdb_put_hdr(mock_cmd_db, 0u, 4u, 0u, 0xff00u, 1u);
    cdb_put_entry(mock_cmd_db, 0u, 0u, "badaux", 0x40040u, 0x200u, 0xff00u);
    assert(cmd_db_lookup((uintptr_t)mock_cmd_db, "badaux", &res) == false);

    /* P3-2: wrong slv_id (BCM=5 instead of VRM=4) must not trigger RPMh vote in probe_run_sdcc2_rpmh */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    cdb_put_hdr(mock_cmd_db, 0u, 5u, 0u, 0x100u, 2u); /* slv=5 (BCM), NOT VRM(4) */
    cdb_put_entry(mock_cmd_db, 0u, 0u, "ldoc9", 0x40040u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 1u, "ldoc6", 0x40080u, 0u, 0u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x18u, 1u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x04u, 1u);
    probe_run_sdcc2_rpmh();
    assert(rd32(mock_apps_rsc, SM8250_RSC_TCS_BASE + SM8250_RSC_CMD_BASE + 0x04u) == 0u);
}

static void test_rpmh_drv2_amc_cmd_status_bit0_and_timeout_cleanup(void) {
    uint32_t resp = 0u;
    /* Null rsc rejected */
    assert(rpmh_drv2_amc_cmd(0u, SM8250_RSC_MSG_WRITE8, 0x40040u, 1u, &resp) == -22);

    /* P3-1: non-zero upper bits with bit 0 == 0 MUST be treated as busy (EBUSY = -16) */
    reset_all();
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0u * SM8250_RSC_TCS_STRIDE + 0x18u, 0x00000002u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 1u * SM8250_RSC_TCS_STRIDE + 0x18u, 0x80000000u);
    assert(rpmh_drv2_amc_cmd((uintptr_t)mock_apps_rsc, SM8250_RSC_MSG_WRITE8, 0x40040u, 2960u, &resp) == -16);
    assert(rd32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x1cu) == 0u);

    /* Picks TCS1 when TCS0 has bit0==0 (0x2) and TCS1 has bit0==1 (0x3); timeout cleans up CMD_ENABLE & CONTROL */
    reset_all();
    uint32_t tb1 = SM8250_RSC_TCS_BASE + SM8250_RSC_TCS_STRIDE;
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x18u, 0x00000002u);
    wr32(mock_apps_rsc, tb1 + 0x18u, 0x00000003u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x04u, 0u); /* IRQ never asserts -> timeout */
    assert(rpmh_drv2_amc_cmd((uintptr_t)mock_apps_rsc, SM8250_RSC_MSG_WRITE8, 0x40040u, 2960u, &resp) == -110);
    assert(rd32(mock_apps_rsc, tb1 + SM8250_RSC_CMD_BASE + 0x04u) == 0x40040u);
    assert(rd32(mock_apps_rsc, tb1 + 0x1cu) == 0u);
    assert(rd32(mock_apps_rsc, tb1 + 0x14u) == 0u);

    /* Completion path reads resp_out and clears CMD_ENABLE & CONTROL */
    reset_all();
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x18u, 0x00000001u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x04u, 1u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + SM8250_RSC_CMD_BASE + 0x10u, 0xfeedbeefu);
    assert(rpmh_drv2_amc_cmd((uintptr_t)mock_apps_rsc, SM8250_RSC_MSG_READ8, 0x40040u, 0u, &resp) == 0);
    assert(resp == 0xfeedbeefu);
    assert(rd32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x1cu) == 0u);
    assert(rd32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x14u) == 0u);
}

static void test_ufs_query_read_desc_bounds_and_tag(void) {
    reset_all();
    uintptr_t dma_va = (uintptr_t)(mock_log + 0x30000u);
    uint64_t dma_pa = LOG_PHYS + 0x30000UL;
    uint8_t out[512];
    unsigned got_len = 99u;

    /* P2-4: reject NULL out, out_max == 0, and out_max > 480 with -22 */
    assert(ufs_query_read_desc((uintptr_t)mock_ufs_hc, dma_va, dma_pa, 0u, 0u, 10u, NULL, 64u, &got_len) == -22);
    assert(ufs_query_read_desc((uintptr_t)mock_ufs_hc, dma_va, dma_pa, 0u, 0u, 10u, out, 0u, &got_len) == -22);
    assert(ufs_query_read_desc((uintptr_t)mock_ufs_hc, dma_va, dma_pa, 0u, 0u, 10u, out, 481u, &got_len) == -22);

    /* P2-4: reject response with mismatched tag (rsp[3] != tag) */
    mock_ufs_query_respond = 1;
    memset(mock_ufs_rsp_buf, 0, sizeof(mock_ufs_rsp_buf));
    mock_ufs_rsp_buf[0] = 0x36u;
    mock_ufs_rsp_buf[3] = 77u; /* wrong tag (request tag = 10) */
    mock_ufs_rsp_buf[6] = 0u;
    mock_ufs_rsp_buf[11] = 4u;
    mock_ufs_rsp_buf[32] = 0xdeu;
    assert(ufs_query_read_desc((uintptr_t)mock_ufs_hc, dma_va, dma_pa, 0u, 0u, 10u, out, 64u, &got_len) < 0);

    /* Matching tag copies payload accurately */
    mock_ufs_rsp_buf[3] = 10u;
    mock_ufs_rsp_buf[32] = 0xdeu; mock_ufs_rsp_buf[33] = 0xadu;
    mock_ufs_rsp_buf[34] = 0xbeu; mock_ufs_rsp_buf[35] = 0xefu;
    memset(out, 0, sizeof(out));
    assert(ufs_query_read_desc((uintptr_t)mock_ufs_hc, dma_va, dma_pa, 0u, 0u, 10u, out, 480u, &got_len) == 0);
    assert(got_len == 4u && out[0] == 0xdeu && out[1] == 0xadu && out[2] == 0xbeu && out[3] == 0xefu);
}

static void test_storage_ro_final_clock_gdscr_and_utrlrsr_guards(void) {
    char logbuf[16384];

    /* 1. P2-3: SDCC2 RCG timeout must skip all 0x08804000 HC MMIO accesses */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    mock_sdcc2_hc[0x2fu] = 0x55u;
    wr32(mock_sdcc2_hc, 0x20cu, 0xdeadbeefu);
    probe_run_storage_ro_final();
    assert(mock_sdcc2_hc[0x2fu] == 0x55u);
    assert(rd32(mock_sdcc2_hc, 0x20cu) == 0xdeadbeefu);

    /* 2. P2-3: SDCC2 CBCR CLK_OFF timeout must skip all 0x08804000 HC MMIO accesses */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    mock_sdcc2_auto_rcg = 1;
    wr32(mock_sdcc2_gcc, 8u, 0x80000000u); /* CLK_OFF stays 1 */
    mock_sdcc2_hc[0x2fu] = 0x55u;
    wr32(mock_sdcc2_hc, 0x20cu, 0xdeadbeefu);
    probe_run_storage_ro_final();
    assert(mock_sdcc2_hc[0x2fu] == 0x55u);
    assert(rd32(mock_sdcc2_hc, 0x20cu) == 0xdeadbeefu);

    /* 3. P2-3: SDCC2 HC SW Reset timeout must skip subsequent 0x08804000 MMIO accesses */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    mock_sdcc2_auto_rcg = 1;
    mock_sdcc2_auto_cbcr = 1;
    wr32(mock_sdcc2_hc, 0x20cu, 0xdeadbeefu);
    probe_run_storage_ro_final();
    assert(rd32(mock_sdcc2_hc, 0x20cu) == 0xdeadbeefu);

    /* 4. P2-3: UFS GDSCR.PWR_ON==0 must skip all UFS HC MMIO accesses */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    wr32(mock_gcc, 0x77004u, 0u);          /* GDSCR.PWR_ON == 0 */
    wr32(mock_gcc, 0x77018u, 0u);          /* AHB CLK_OFF == 0 */
    wr32(mock_gcc, 0x77010u, 0u);          /* AXI CLK_OFF == 0 */
    wr32(mock_ufs_hc, 0x24u, 0x11223344u); /* sentinel */
    probe_run_storage_ro_final();
    assert(rd32(mock_ufs_hc, 0x24u) == 0x11223344u);

    /* 5. P2-3: UFS AXI CLK_OFF==1 must skip all UFS HC MMIO accesses */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    wr32(mock_gcc, 0x77004u, 1u << 31);    /* GDSCR.PWR_ON == 1 */
    wr32(mock_gcc, 0x77018u, 0u);          /* AHB CLK_OFF == 0 */
    wr32(mock_gcc, 0x77010u, 1u << 31);    /* AXI CLK_OFF == 1 */
    wr32(mock_ufs_hc, 0x24u, 0x11223344u); /* sentinel */
    probe_run_storage_ro_final();
    assert(rd32(mock_ufs_hc, 0x24u) == 0x11223344u);

    /* 6. P2-2: UTRLDBR != 0 or UTMRLDBR != 0 must fail-closed before SMMU bypass & UTRLBA */
    for (int which = 0; which < 2; which++) {
        reset_all();
        progress.on = true;
        progress.log = (uintptr_t)mock_log;
        setup_standard_cmd_db_and_rsc();
        setup_valid_smmu(64u, 64u, 0u);
        wr32(mock_gcc, 0x77004u, 1u << 31);
        wr32(mock_ufs_hc, 0x34u, 1u);
        wr32(mock_ufs_phy, 0xd80u, 1u);
        wr32(mock_ufs_hc, 0x30u, 0x0fu);
        wr32(mock_ufs_hc, which == 0 ? 0x58u : 0x78u, 1u); /* busy doorbell */
        wr32(mock_ufs_hc, 0x50u, 0x12345678u);
        probe_run_storage_ro_final();
        assert(rd32(mock_smmu, 0x800u) == 0u);
        assert(rd32(mock_ufs_hc, 0x50u) == 0x12345678u);
    }

    /* 7. P2-2: UTRLRSR stop timeout must fail-closed before SMMU bypass & UTRLBA */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    setup_valid_smmu(64u, 64u, 0u);
    wr32(mock_gcc, 0x77004u, 1u << 31);
    wr32(mock_ufs_hc, 0x34u, 1u);
    wr32(mock_ufs_phy, 0xd80u, 1u);
    wr32(mock_ufs_hc, 0x30u, 0x0fu);
    wr32(mock_ufs_hc, 0x60u, 1u);
    mock_ufs_utrlrsr_stuck_on = 1;
    wr32(mock_ufs_hc, 0x50u, 0x12345678u);
    probe_run_storage_ro_final();
    assert(rd32(mock_smmu, 0x800u) == 0u);
    assert(rd32(mock_ufs_hc, 0x50u) == 0x12345678u);

    /* 8. P2-2: UTRLRSR start timeout must NOT call ufs_submit_ro() */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    setup_valid_smmu(64u, 64u, 0u);
    wr32(mock_gcc, 0x77004u, 1u << 31);
    wr32(mock_ufs_hc, 0x34u, 1u);
    wr32(mock_ufs_phy, 0xd80u, 1u);
    wr32(mock_ufs_hc, 0x30u, 0x0fu);
    mock_ufs_utrlrsr_stuck_off = 1;
    mock_ufs_query_respond = 1;
    probe_run_storage_ro_final();
    assert(mock_ufs_dbr_writes == 0u);
    read_mock_ram_log(logbuf, sizeof(logbuf));
    assert(strstr(logbuf, "UTRLRSR start timeout") != NULL);

    /* 9. P3-4 & P3-5: DME_LINK_STARTUP UCRDY timeout skips UICCMD=0x16, and GPU RCG aligns with GpuPowerBoard.h */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    wr32(mock_gcc, 0x77004u, 1u << 31);
    wr32(mock_ufs_hc, 0x34u, 1u);
    wr32(mock_ufs_phy, 0xd80u, 1u);
    wr32(mock_ufs_hc, 0x30u, 0x00u); /* HCS.UCRDY == 0 */
    wr32(mock_ufs_hc, 0x90u, 0x5a5a5a5au);
    wr32(mock_gpucc, 0x106cu, 1u << 31); /* CX PWR_ON */
    wr32(mock_gpucc, 0x1120u, 1u << 31); /* ROOT_OFF=1 initially */
    wr32(mock_gpucc, 0x1124u, 0xa0000000u); /* unrelated upper bits to preserve via RMW */
    mock_gpu_rcg_last_cmd = 1u << 31;
    mock_gpu_rcg_last_cfg = 0xa0000000u;
    mock_gpu_rcg_auto = 1;
    probe_run_ufs_gpu_rpmh();
    assert(rd32(mock_ufs_hc, 0x90u) == 0x5a5a5a5au);
    assert(mock_gpu_rcg_log_n >= 4u);
    /* Step 1: set ROOT_EN without UPDATE */
    assert(mock_gpu_rcg_log_off[0] == 0x1120u && (mock_gpu_rcg_log_val[0] & 3u) == 2u);
    /* Step 2: RMW CFG_RCGR preserving 0xa0000000 and setting sel=6, hid=2 */
    assert(mock_gpu_rcg_log_off[1] == 0x1124u && mock_gpu_rcg_log_val[1] == (0xa0000000u | (6u << 8) | 2u));
    /* Step 3: set UPDATE */
    assert(mock_gpu_rcg_log_off[2] == 0x1120u && (mock_gpu_rcg_log_val[2] & 1u) == 1u);
    /* Step 4: clear ROOT_EN */
    assert((rd32(mock_gpucc, 0x1120u) & (1u << 1)) == 0u);

    /* 10. P3-4: DME_LINK_STARTUP IS.UCCS timeout logs UCCS timeout and does not claim res=00 */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    wr32(mock_gcc, 0x77004u, 1u << 31);
    wr32(mock_ufs_hc, 0x34u, 1u);
    wr32(mock_ufs_phy, 0xd80u, 1u);
    wr32(mock_ufs_hc, 0x30u, 0x08u); /* UCRDY=1, link not yet up; IS.UCCS stays 0 */
    mock_ufs_uccs_timeout = 1;
    probe_run_ufs_gpu_rpmh();
    read_mock_ram_log(logbuf, sizeof(logbuf));
    assert(strstr(logbuf, "UCCS timeout") != NULL);
    assert(strstr(logbuf, "]: res=") == NULL);

    /* 11. P2-2: probe_run_ufs_gpu_rpmh UTRLDBR busy & UTRLRSR start timeout fail-closed */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    setup_valid_smmu(64u, 64u, 0u);
    wr32(mock_gcc, 0x77004u, 1u << 31);
    wr32(mock_ufs_hc, 0x34u, 1u);
    wr32(mock_ufs_phy, 0xd80u, 1u);
    wr32(mock_ufs_hc, 0x30u, 0x0fu);
    wr32(mock_ufs_hc, 0x58u, 1u); /* UTRLDBR busy */
    wr32(mock_ufs_hc, 0x50u, 0x22334455u);
    probe_run_ufs_gpu_rpmh();
    assert(rd32(mock_smmu, 0x800u) == 0u);
    assert(rd32(mock_ufs_hc, 0x50u) == 0x22334455u);

    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    setup_valid_smmu(64u, 64u, 0u);
    wr32(mock_gcc, 0x77004u, 1u << 31);
    wr32(mock_ufs_hc, 0x34u, 1u);
    wr32(mock_ufs_phy, 0xd80u, 1u);
    wr32(mock_ufs_hc, 0x30u, 0x0fu);
    mock_ufs_utrlrsr_stuck_off = 1;
    mock_ufs_query_respond = 1;
    probe_run_ufs_gpu_rpmh();
    assert(mock_ufs_dbr_writes == 0u);

    /* 12. P3-3: SDCC2 RPMh probe rejects non-v2.0 CSD (csd_ver != 1) before CMD7/CMD17 */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_standard_cmd_db_and_rsc();
    mock_sdcc2_auto_rcg = 1;
    mock_sdcc2_auto_cbcr = 1;
    mock_sdcc2_auto_cmd = 1;
    mock_sdcc2_csd3_val = 0u; /* csd_ver == 0 (CSD v1.0, not v2.0) */
    probe_run_sdcc2_rpmh();
    assert(mock_sdcc2_cmd7_seen == 0u && mock_sdcc2_cmd17_seen == 0u);
    read_mock_ram_log(logbuf, sizeof(logbuf));
    assert(strstr(logbuf, "unsupported CSD_VER=0") != NULL);
}

static void setup_dwc3_burst_ready(uint32_t log_bytes) {
    dwc3_con.enabled = true;
    dwc3_con.ready = true;
    dwc3_con.configured = true;
    dwc3_con.dtr = true;
    dwc3_con.reg = (uintptr_t)mock_dwc3;
    dwc3_con.dma_va = (uintptr_t)(mock_log + DWC3_DMA_OFF);
    dwc3_con.dma_pa = (uint64_t)dwc3_con.dma_va;
    dwc3_con.ev_pos = 0u;
    dwc3_con.ep0_phase = EP0_SETUP;
    wr32(mock_log, 0u, LOG_SIGNATURE);
    wr32(mock_log, 4u, log_bytes);
    wr32(mock_log, 8u, log_bytes);
    memset(mock_log + 12u, 'A', log_bytes);
    dwc3_con.log_written = log_bytes;
    dwc3_con.log_origin = 0u;
}

static void test_dwc3_burst_drain_events_reentrancy_clamp_and_idle_exit(void) {
    /* 1. Re-entrancy guard: if polling==true, dwc3_console_poll returns immediately. */
    reset_all();
    setup_dwc3_burst_ready(512u);
    mock_dwc3_auto = 1;
    mock_dwc3_ev_count = 4u;
    wr32(mock_dwc3, DWC3_GEVNTCOUNT0, 4u);
    dwc3_con.polling = true;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(dwc3_con.ev_pos == 0u);
    assert(mock_dwc3_gevt_acks == 0u);
    assert(mock_dwc3_tx_submits == 0u);
    dwc3_con.polling = false;

    /* 2. P1: EP0 control event arriving mid-burst MUST be dispatched (never dropped). */
    reset_all();
    setup_dwc3_burst_ready(1024u);
    mock_dwc3_auto = 1;
    uint8_t *setup = (uint8_t *)(dwc3_con.dma_va + DWC3_SETUP_OFF);
    setup[0] = 0x00u; /* Standard Device OUT */
    setup[1] = 0x05u; /* SET_ADDRESS */
    setup[2] = 0x2au; setup[3] = 0x00u; /* addr = 0x2a */
    setup[6] = 0x00u; setup[7] = 0x00u;
    mock_dwc3_inject_on_tx_start = 1;
    mock_dwc3_inject_ev[0] = (0u << 1) | (1u << 6); /* EP0 OUT XferComplete */
    mock_dwc3_inject_n = 1u;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(dwc3_con.polling == false);
    assert(dwc3_con.ep0_events == 1u);
    assert(dwc3_con.ep0_phase == EP0_WAIT_STATUS2_IN);
    assert(((rd32(mock_dwc3, DWC3_DCFG) >> 3) & 0x7fu) == 0x2au);

    /* 3. P1: Device USBRST arriving mid-burst MUST reset state and break immediately. */
    reset_all();
    setup_dwc3_burst_ready(2048u);
    mock_dwc3_auto = 1;
    mock_dwc3_inject_on_tx_start = 1;
    mock_dwc3_inject_ev[0] = (3u << 1) | (1u << 6); /* EP1-IN Bulk XferComplete */
    mock_dwc3_inject_ev[1] = 1u | (1u << 8);        /* Device USBRST */
    mock_dwc3_inject_n = 2u;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(dwc3_con.configured == false);
    assert(dwc3_con.dtr == false);
    assert(dwc3_con.log_sent == 0u);
    assert(mock_dwc3_tx_submits == 1u); /* Stopped immediately, did NOT pump packet 2 */

    /* 4. P1: Device DISCONNEVT arriving mid-burst MUST drop configured/dtr and break. */
    reset_all();
    setup_dwc3_burst_ready(2048u);
    mock_dwc3_auto = 1;
    mock_dwc3_inject_on_tx_start = 1;
    mock_dwc3_inject_ev[0] = (3u << 1) | (1u << 6); /* EP1-IN Bulk XferComplete */
    mock_dwc3_inject_ev[1] = 1u | (0u << 8);        /* Device DISCONNEVT */
    mock_dwc3_inject_n = 2u;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(dwc3_con.configured == false);
    assert(dwc3_con.dtr == false);
    assert(mock_dwc3_tx_submits == 1u);

    /* 5. P1: EP0 SET_CONTROL_LINE_STATE (DTR=0) mid-burst MUST clear dtr and break. */
    reset_all();
    setup_dwc3_burst_ready(2048u);
    mock_dwc3_auto = 1;
    setup = (uint8_t *)(dwc3_con.dma_va + DWC3_SETUP_OFF);
    setup[0] = 0x21u; /* CDC Class Interface OUT */
    setup[1] = 0x22u; /* SET_CONTROL_LINE_STATE */
    setup[2] = 0x00u; setup[3] = 0x00u; /* DTR=0 */
    setup[6] = 0x00u; setup[7] = 0x00u;
    mock_dwc3_inject_on_tx_start = 1;
    mock_dwc3_inject_ev[0] = (3u << 1) | (1u << 6); /* EP1-IN Bulk XferComplete */
    mock_dwc3_inject_ev[1] = (0u << 1) | (1u << 6); /* EP0 SETUP XferComplete */
    mock_dwc3_inject_n = 2u;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(dwc3_con.dtr == false);
    assert(mock_dwc3_tx_submits == 1u);

    /* 6. P2-1: Fake 0xffffffff GEVNTCOUNT0 MUST be clamped/budgeted and exit boundedly. */
    reset_all();
    setup_dwc3_burst_ready(2048u);
    mock_dwc3_auto = 1;
    mock_dwc3_gevt_sticky_fff = 1;
    wr32(mock_dwc3, DWC3_GEVNTCOUNT0, 0xffffffffu);
    uint64_t t0 = mock_cntvct;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(mock_dwc3_gevt_acks <= 32u + 10u * 32u);
    assert((mock_cntvct - t0) < 76800ULL);

    /* 7. P2-1: Idle early-exit when host pauses Bulk-IN (well below 4 ms / 76800 ticks). */
    reset_all();
    setup_dwc3_burst_ready(2048u);
    mock_dwc3_auto = 1;
    t0 = mock_cntvct;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(dwc3_con.tx_busy == true);
    assert(mock_dwc3_tx_submits == 1u);
    assert((mock_cntvct - t0) < 19200ULL); /* < 1 ms (vs 76800 ticks for 4 ms spin) */

    /* 8. P3-4: Invalid RAM log signature MUST skip burst loop completely. */
    reset_all();
    setup_dwc3_burst_ready(2048u);
    wr32(mock_log, 0u, 0xdeadbeefu); /* corrupt signature */
    mock_dwc3_auto = 1;
    t0 = mock_cntvct;
    dwc3_console_poll((uintptr_t)mock_log);
    assert(mock_dwc3_tx_submits == 0u);
    assert(mock_cntvct == t0);
}

static void setup_p2d_cmd_db_and_rsc(int include_cx, int include_gfx, int real_drv2) {
    cdb_put_u32(mock_cmd_db, 0u, 1u);
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    cdb_put_hdr(mock_cmd_db, 0u, SM8250_CMD_DB_SLV_VRM, 0u, 0x1000u, 6u);
    cdb_put_entry(mock_cmd_db, 0u, 0u, "smpa4", 0x40040u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 1u, "smpa5", 0x40080u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 2u, "smpa6", 0x400c0u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 3u, "smpc8", 0x40100u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 4u, "ldoa5", 0x40140u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 5u, "ldoa9", 0x40180u, 0u, 0u);

    unsigned arc_cnt = 2u + (include_cx ? 1u : 0u) + (include_gfx ? 1u : 0u);
    cdb_put_hdr(mock_cmd_db, 1u, SM8250_CMD_DB_SLV_ARC, 0x0400u, 0x1200u, (uint16_t)arc_cnt);
    unsigned idx = 0u;
    cdb_put_entry(mock_cmd_db, 0x0400u, idx++, "qphy.lvl", 0x30020u, 4u, 0u);
    cdb_put_entry(mock_cmd_db, 0x0400u, idx++, "mx.lvl",   0x30060u, 4u, 4u);
    if (include_cx)  cdb_put_entry(mock_cmd_db, 0x0400u, idx++, "cx.lvl",  0x30040u, 4u, 8u);
    if (include_gfx) cdb_put_entry(mock_cmd_db, 0x0400u, idx++, "gfx.lvl", 0x30080u, 4u, 12u);

    if (real_drv2) wr32(mock_apps_rsc, 0x0000u, 0x00020000u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x18u, 1u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x04u, 1u);
}

static void setup_p2d_pcie_link_up(uint32_t bar0, uint32_t bar1, uint32_t ep_cmd) {
    mock_pcie_auto_link = 1;
    wr32(mock_gcc, 0x6b004u, (1u << 31)); /* PCIE_0_GDSC PWR_ON */
    wr32(mock_gcc, 0x0000u, (1u << 31));  /* GPLL0 locked */
    wr32(mock_gcc, 0x0004u, 0x1fu);
    wr32(mock_pcie_dbi, 0x072cu, (1u << 4));
    wr32(mock_pcie_dbi, 0x0080u, (1u << 29));
    wr32(mock_pcie_dbi, 0x0020u, 0u);
    wr32(mock_pcie_cfg0, 0x00u, 0x110117cbu); /* QCA6390 VID:DID */
    wr32(mock_pcie_cfg0, 0x04u, ep_cmd);
    wr32(mock_pcie_cfg0, 0x10u, bar0);
    wr32(mock_pcie_cfg0, 0x14u, bar1);
}

static void test_p2d_probes_gpu_pcie0_and_cmddb_fail_closed(void) {
    /* GX feedback with CM3 held in reset must never release the clamp or touch RBBM. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_cmd_db_and_rsc(1, 1, 1);
    mock_gpu_rcg_auto = 1;
    wr32(mock_gpucc, 0x106cu, 1u << 31);
    wr32(mock_gpucc, 0x100cu, 1u << 31);
    wr32(mock_gpucc, 0x1010u, 1u << 16);
    wr32(mock_gpucc, 0x1508u, 0x11u);
    wr32(mock_gmu, 0x14000u, 1u);
    wr32(mock_gmu, 0x14220u, 0x346e2u);
    probe_run_p2d_all();
    assert(rd32(mock_gpucc, 0x1508u) == 0x11u);
    assert(strstr((const char *)(mock_log + 12u), "aon_l=0x000346e2 rbbm=skipped_no_firmware"));

    /* 1. P3-3: cmd_db_lookup_slv MUST ignore entries under wrong slave ID (BCM=5). */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    cdb_put_hdr(mock_cmd_db, 0u, 5u, 0u, 0x100u, 2u); /* BCM=5, neither VRM nor ARC */
    cdb_put_entry(mock_cmd_db, 0u, 0u, "smpa4",  0x40040u, 0u, 0u);
    cdb_put_entry(mock_cmd_db, 0u, 1u, "cx.lvl", 0x30040u, 0u, 0u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x18u, 1u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x04u, 1u);
    probe_run_p2d_all();
    assert(rd32(mock_apps_rsc, SM8250_RSC_TCS_BASE + SM8250_RSC_CMD_BASE + 0x04u) == 0u);

    /* 2. P2-2: cx_on==0 MUST gate GPUCC RCG (0x1120/0x1124) and all CBCR writes. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_cmd_db_and_rsc(1, 1, 1);
    wr32(mock_gpucc, 0x106cu, 1u); /* SW_COLLAPSE=1, PWR_ON=0 -> cx_on stays 0 */
    wr32(mock_gpucc, 0x1120u, 0x80000000u);
    wr32(mock_gpucc, 0x1124u, 0x12345678u);
    wr32(mock_gpucc, 0x1098u, 0x80000000u);
    wr32(mock_gpucc, 0x1078u, 0x80000000u);
    wr32(mock_gpucc, 0x109cu, 0x80000000u);
    wr32(mock_gpucc, 0x1064u, 0x80000000u);
    wr32(mock_gpucc, 0x5000u, 0x80000000u);
    probe_run_p2d_all();
    assert(rd32(mock_gpucc, 0x1120u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1124u) == 0x12345678u);
    assert(rd32(mock_gpucc, 0x1098u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1078u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x109cu) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1064u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x5000u) == 0x80000000u);

    /* 3. P2-2: cx_on==1 with ROOT_OFF==1 stuck MUST gate 0x1124, UPDATE, and all CBCRs. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_cmd_db_and_rsc(1, 1, 1);
    wr32(mock_gpucc, 0x106cu, (1u << 31)); /* cx_on == 1 */
    wr32(mock_gpucc, 0x1120u, (1u << 31)); /* ROOT_OFF == 1 stuck */
    wr32(mock_gpucc, 0x1124u, 0x12345678u);
    wr32(mock_gpucc, 0x1098u, 0x80000000u);
    wr32(mock_gpucc, 0x1078u, 0x80000000u);
    wr32(mock_gpucc, 0x109cu, 0x80000000u);
    wr32(mock_gpucc, 0x1064u, 0x80000000u);
    wr32(mock_gpucc, 0x5000u, 0x80000000u);
    probe_run_p2d_all();
    assert((rd32(mock_gpucc, 0x1120u) & 3u) == 0u); /* UPDATE never set, ROOT_EN cleared */
    assert(rd32(mock_gpucc, 0x1124u) == 0x12345678u);
    assert(rd32(mock_gpucc, 0x1098u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1078u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x109cu) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1064u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x5000u) == 0x80000000u);

    /* 4. P2-2: Real DRV2 with r_cx != 0 MUST NOT uncollapse CX_GDSCR (0x106c). */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_cmd_db_and_rsc(0 /* no cx.lvl */, 1, 1);
    wr32(mock_gpucc, 0x106cu, 1u);
    probe_run_p2d_all();
    assert(rd32(mock_gpucc, 0x106cu) == 1u);

    /* 5. P2-2: Real DRV2 with gcc_gpu_cfg_ahb_clk (0x71004 bit 0 == 0) MUST NOT uncollapse CX_GDSCR. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_cmd_db_and_rsc(1, 1, 1);
    mock_gcc_gpu_cfg_ahb_stuck_off = 1;
    wr32(mock_gpucc, 0x106cu, 1u);
    probe_run_p2d_all();
    assert(rd32(mock_gpucc, 0x106cu) == 1u);

    /* 6. P2-2: Real DRV2 with r_gfx != 0 MUST NOT uncollapse GX_GDSCR (0x100c). */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_cmd_db_and_rsc(1, 0 /* no gfx.lvl */, 1);
    wr32(mock_gpucc, 0x106cu, (1u << 31)); /* cx_on == 1 */
    wr32(mock_gpucc, 0x1120u, 0u);         /* ROOT_OFF == 0 */
    wr32(mock_gpucc, 0x100cu, 1u);         /* GX SW_COLLAPSE == 1 */
    probe_run_p2d_all();
    assert(rd32(mock_gpucc, 0x100cu) == 1u);

    /* 7. P2-3: PCIe0 BAR0 > 0x63e00000 or unaligned to 2 MiB MUST be reassigned to 0x60400000,
     *    RC MEM base/limit written, and EP cmd forced to MSE=1, BME=0. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_pcie_link_up(0x63e80004u /* 64-bit, > 0x63e00000 & unaligned */, 0u, 0x0004u /* BME=1, MSE=0 */);
    probe_run_p2d_all();
    assert(rd32(mock_pcie_cfg0, 0x10u) == 0x60400000u);
    assert(rd32(mock_pcie_dbi, 0x0020u) == 0x63f06030u);
    assert(rd32(mock_pcie_cfg0, 0x04u) == 0x0002u); /* MSE=1, BME=0 */
    assert(rd32(mock_pcie_dbi, 0x1000u + 0x200u + 0x08u) == 0x60400000u); /* iATU1 lower base */

    /* 8. P2-3: PCIe0 BAR0 = 0x60300000 (not 2 MiB aligned) MUST be rejected and reassigned. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_pcie_link_up(0x60300004u, 0u, 0x0004u);
    probe_run_p2d_all();
    assert(rd32(mock_pcie_cfg0, 0x10u) == 0x60400000u);
    assert(rd32(mock_pcie_dbi, 0x0020u) == 0x63f06030u);
    assert(rd32(mock_pcie_cfg0, 0x04u) == 0x0002u);

    /* 9. P2-3: Valid 2 MiB-aligned BAR0 = 0x63e00000 kept, yet RC MEM base/limit & MSE=1/BME=0 ALWAYS set. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    hw_probe_skip_uart6 = true;
    setup_p2d_pcie_link_up(0x63e00004u, 0u, 0x0005u /* IO=1, BME=1, MSE=0 */);
    probe_run_p2d_all();
    assert(rd32(mock_pcie_cfg0, 0x10u) == 0x63e00004u); /* preserved */
    assert(rd32(mock_pcie_dbi, 0x0020u) == 0x63f06030u);
    assert(rd32(mock_pcie_cfg0, 0x04u) == 0x0003u); /* IO=1, MSE=1, BME=0 */
    assert(rd32(mock_pcie_dbi, 0x1000u + 0x200u + 0x08u) == 0x63e00000u);
}


static void setup_p2f_pcie_link_up(uint32_t bar0, uint32_t bar1, uint32_t ep_cmd) {
    setup_p2d_cmd_db_and_rsc(1, 0, 1);
    wr32(mock_gcc, 0x0000u, (1u << 31)); /* GPLL0 locked */
    wr32(mock_gcc, 0x0004u, 0x1fu);      /* GPLL0_L non-zero */
    wr32(mock_gcc, 0x6b004u, (1u << 31)); /* PCIE_0_GDSC on */
    wr32(mock_gcc, 0x71004u, 0u);
    mock_pcie_auto_link = 1;
    wr32(mock_pcie_dbi, 0x0000u, 0x010817cbu);
    wr32(mock_pcie_dbi, 0x072cu, (1u << 4));
    wr32(mock_pcie_dbi, 0x0080u, (1u << 29));
    wr32(mock_pcie_cfg0, 0x00u, 0x110117cbu); /* QCA6390 */
    wr32(mock_pcie_cfg0, 0x04u, ep_cmd);
    wr32(mock_pcie_cfg0, 0x10u, bar0);
    wr32(mock_pcie_cfg0, 0x14u, bar1);
    /* Populate MHI + BHI registers at bhioff=0x200 inside mock_pcie_ep_mmio. */
    wr32(mock_pcie_ep_mmio, 0x00u, 0x00000200u);
    wr32(mock_pcie_ep_mmio, 0x08u, 0x01000000u);
    wr32(mock_pcie_ep_mmio, 0x10u, 0x00020202u);
    wr32(mock_pcie_ep_mmio, 0x28u, 0x00000200u); /* BHIOFF = 0x200 */
    wr32(mock_pcie_ep_mmio, 0x38u, 0x00000000u);
    wr32(mock_pcie_ep_mmio, 0x48u, 0x00000000u);
    wr32(mock_pcie_ep_mmio, 0x200u + 0x00u, 0x0001u);      /* BHI_VERSION_MINOR */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x04u, 0x0002u);      /* BHI_VERSION_MAJOR */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x28u, 0x00000002u);  /* BHI_EXECENV = AMSS (common.h) */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x2cu, 0x11112222u);  /* BHI_STATUS (common.h) */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x30u, 0x33334444u);  /* BHI_ERRCODE (common.h) */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x34u, 0xbad00034u);  /* BHI_ERRDBG1 (not ERRCODE) */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x40u, 0x5ec7e740u);  /* BHI_SERIALNU (MUST NEVER print) */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x4cu, 0xbad0004cu);  /* BHI_MSMHWID(0) (not EXECENV) */
    wr32(mock_pcie_ep_mmio, 0x200u + 0x224u, 0x400a0200u); /* BHI_SOC_HW_VER */
}

static void test_p2f_probes_bar0_bme_bhi_gpucc_gmu_and_cmddb(void) {
    /* 1. P2-4: cmd_db_lookup_slv must reject wrong slave IDs (e.g. smpa4 under ARC, cx.lvl under VRM). */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    cdb_put_u32(mock_cmd_db, 0u, 1u);
    cdb_put_u32(mock_cmd_db, 4u, SM8250_CMD_DB_MAGIC);
    cdb_put_hdr(mock_cmd_db, 0u, SM8250_CMD_DB_SLV_ARC, 0u, 0x1000u, 1u);
    cdb_put_entry(mock_cmd_db, 0u, 0u, "smpa4", 0x30099u, 0u, 0u);
    cdb_put_hdr(mock_cmd_db, 1u, SM8250_CMD_DB_SLV_VRM, 0x0400u, 0x1200u, 1u);
    cdb_put_entry(mock_cmd_db, 0x0400u, 0u, "cx.lvl", 0x40099u, 0u, 0u);
    wr32(mock_apps_rsc, 0x0000u, 0x00020000u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x18u, 1u);
    wr32(mock_apps_rsc, SM8250_RSC_TCS_BASE + 0x04u, 1u);
    probe_run_p2f_pcie_gpu();
    assert(rd32(mock_apps_rsc, SM8250_RSC_TCS_BASE + SM8250_RSC_CMD_BASE + 0x04u) == 0u);

    /* 2. P2-4: GCC GPU CFG_AHB stuck off MUST gate all GPUCC accesses. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2d_cmd_db_and_rsc(1, 0, 1);
    mock_gcc_gpu_cfg_ahb_stuck_off = 1;
    wr32(mock_gpucc, 0x106cu, 1u);
    wr32(mock_gpucc, 0x1124u, 0x12345678u);
    probe_run_p2f_pcie_gpu();
    assert(rd32(mock_gpucc, 0x106cu) == 1u);
    assert(rd32(mock_gpucc, 0x1124u) == 0x12345678u);

    /* 3. P2-4: Real DRV2 with r_cx != 0 MUST NOT uncollapse CX_GDSCR. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2d_cmd_db_and_rsc(0 /* omit cx.lvl */, 0, 1);
    wr32(mock_gpucc, 0x106cu, 1u);
    probe_run_p2f_pcie_gpu();
    assert(rd32(mock_gpucc, 0x106cu) == 1u);

    /* 4. P2-4: cx_on==0 MUST gate 0x1120/0x1124 and all GPUCC CBCR writes. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2d_cmd_db_and_rsc(1, 0, 1);
    wr32(mock_gpucc, 0x106cu, 1u); /* PWR_ON=0 -> cx_on=0 */
    wr32(mock_gpucc, 0x1120u, 0x80000000u);
    wr32(mock_gpucc, 0x1124u, 0x12345678u);
    wr32(mock_gpucc, 0x1098u, 0x80000000u);
    wr32(mock_gpucc, 0x1078u, 0x80000000u);
    wr32(mock_gpucc, 0x109cu, 0x80000000u);
    wr32(mock_gpucc, 0x1064u, 0x80000000u);
    wr32(mock_gpucc, 0x5000u, 0x80000000u);
    probe_run_p2f_pcie_gpu();
    assert(rd32(mock_gpucc, 0x1120u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1124u) == 0x12345678u);
    assert(rd32(mock_gpucc, 0x1098u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1078u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x109cu) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1064u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x5000u) == 0x80000000u);

    /* 5. P2-4: cx_on==1 with ROOT_OFF==1 stuck MUST gate 0x1124, UPDATE, and CBCRs. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2d_cmd_db_and_rsc(1, 0, 1);
    wr32(mock_gpucc, 0x106cu, (1u << 31));
    wr32(mock_gpucc, 0x1120u, (1u << 31)); /* ROOT_OFF stuck */
    wr32(mock_gpucc, 0x1124u, 0x12345678u);
    wr32(mock_gpucc, 0x1098u, 0x80000000u);
    wr32(mock_gpucc, 0x1078u, 0x80000000u);
    probe_run_p2f_pcie_gpu();
    assert((rd32(mock_gpucc, 0x1120u) & 3u) == 0u);
    assert(rd32(mock_gpucc, 0x1124u) == 0x12345678u);
    assert(rd32(mock_gpucc, 0x1098u) == 0x80000000u);
    assert(rd32(mock_gpucc, 0x1078u) == 0x80000000u);

    /* 6. P2-5: GMU_SPTPRAC_PWR_CLK_STATUS is 0x14340 and GMU_ALWAYS_ON_COUNTER_L is 0x14220 (NOT 0x14220/0x25200). */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2d_cmd_db_and_rsc(1, 0, 1);
    mock_gpu_rcg_auto = 1;
    mock_gmu_aon_tick = 1;
    wr32(mock_gpucc, 0x106cu, (1u << 31));
    wr32(mock_gpucc, 0x1078u, 1u);
    wr32(mock_gpucc, 0x1098u, 1u);
    wr32(mock_gmu, 0x14340u, 0x000346c0u); /* SPTPRAC: gx_off=3 */
    wr32(mock_gmu, 0x14220u, 0x00010000u); /* ALWAYS_ON_COUNTER_L (ticks on CNTVCT!) */
    wr32(mock_gmu, 0x25200u, 0xdeadbeefu); /* Wrong legacy offset (frozen) */
    probe_run_p2f_pcie_gpu();
    {
        const char *log_txt = (const char *)(mock_log + 12u);
        assert(strstr(log_txt, "sptprac=0x000346c0 gx_off=3") != NULL);
        assert(strstr(log_txt, "aon_dt=0") == NULL); /* Must observe non-zero tick from 0x14220! */
    }
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2d_cmd_db_and_rsc(1, 0, 0);
    mock_gpu_rcg_auto = 1;
    wr32(mock_gpucc, 0x106cu, 1u << 31);
    wr32(mock_gmu, 0x14340u, 0u);
    probe_run_p2f_pcie_gpu();
    assert(strstr((const char *)(mock_log + 12u), "sptprac=unknown gx_off=unknown"));


    /* 7. P2-3: Unaligned 64-bit BAR0 (0x60300004) rejected -> reassigned to 2 MiB-aligned 0x60400000,
     *    RC MEM base/limit=0x63f06030, MSE=1/BME=0, 1 MiB ep map, and exact common.h BHI offsets (+0x28=EE/+0x2c=ST/+0x30=ERR/+0x224, no +0x40). */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2f_pcie_link_up(0x60300004u, 0u, 0x0004u /* BME=1, MSE=0 */);
    probe_run_p2f_pcie_gpu();
    assert(rd32(mock_pcie_cfg0, 0x10u) == 0x60400000u);
    assert(rd32(mock_pcie_dbi, 0x0020u) == 0x63f06030u);
    assert(rd32(mock_pcie_cfg0, 0x04u) == 0x0002u); /* MSE=1, BME=0 */
    assert(rd32(mock_pcie_dbi, 0x1000u + 0x200u + 0x08u) == 0x60400000u);
    assert(mock_last_ep_map_size == 0x00100000ULL);
    {
        const char *log_txt = (const char *)(mock_log + 12u);
        assert(strstr(log_txt, "st=0x11112222 err=0x33334444 ee=0x00000002 hwver=0x400a0200") != NULL);
        assert(strstr(log_txt, "5ec7e740") == NULL); /* BHI_SERIALNU NEVER printed */
        assert(strstr(log_txt, "bad00034") == NULL); /* BHI_ERRDBG1 not misread as ERRCODE */
        assert(strstr(log_txt, "bad0004c") == NULL); /* BHI_MSMHWID0 not misread as EXECENV */
    }

    /* 8. P2-3: 32-bit valid BAR0 (0x63e00000) ignores non-zero bar1, keeps BAR0, unconditionally sets RC MEM & MSE=1/BME=0. */
    reset_all();
    progress.on = true;
    progress.log = (uintptr_t)mock_log;
    setup_p2f_pcie_link_up(0x63e00000u /* 32-bit BAR */, 0xdeadbeefu, 0x0005u /* IO=1, BME=1, MSE=0 */);
    probe_run_p2f_pcie_gpu();
    assert(rd32(mock_pcie_cfg0, 0x10u) == 0x63e00000u);
    assert(rd32(mock_pcie_dbi, 0x0020u) == 0x63f06030u);
    assert(rd32(mock_pcie_cfg0, 0x04u) == 0x0003u); /* IO=1, MSE=1, BME=0 */
    assert(rd32(mock_pcie_dbi, 0x1000u + 0x200u + 0x08u) == 0x63e00000u);
    assert(mock_last_ep_map_size == 0x00100000ULL);
}

int main(void) {
    test_has_boot_arg_boundaries();
    test_smmu_geometry_smcf_and_tlbsync();
    test_console_mutual_exclusion_and_polling();
    test_complete_prints_adjusted_wdt_seconds();
    test_dwc3_startxfer_failure_and_set_line_coding();
    test_dwc3_usb_ethernet();
    test_hw_probes_p3_guards();
    test_rpmh_cmd_db_lookup_bounds_and_validation();
    test_rpmh_drv2_amc_cmd_status_bit0_and_timeout_cleanup();
    test_ufs_query_read_desc_bounds_and_tag();
    test_storage_ro_final_clock_gdscr_and_utrlrsr_guards();
    test_dwc3_burst_drain_events_reentrancy_clamp_and_idle_exit();
    test_p2d_probes_gpu_pcie0_and_cmddb_fail_closed();
    test_p2i_gates();
    test_p2f_probes_bar0_bme_bhi_gpucc_gmu_and_cmddb();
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

    def test_source_manifest_file_count_matches_entries(self):
        import json
        manifest = json.loads((ROOT / "upstream/source-manifest.json").read_text())
        self.assertEqual(manifest["file_count"], len(manifest["files"]))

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
                "int boot_progress_net_state(void);\n"
                "int boot_progress_net_send(const void *, uint32_t);\n"
                "uint32_t boot_progress_net_receive(void *);\n"
                "void boot_progress_user_breakpoint(void *, unsigned);\n"
                "void boot_progress_user_abort(void *, unsigned, uint64_t);\n"
                "void boot_progress_critical_exit(int, char *, unsigned long);\n"
                "void boot_progress_process_stage(int, const char *, const char *);\n"
                "void boot_progress_exit(int, const char *, int, unsigned, uint64_t);\n"
            )
            (inc / "kern/clock.h").write_text(
                "#define NSEC_PER_MSEC 1000000\n#define clock_interval_to_deadline(n, unit, out) (*(out) = 0)\n")
            (inc / "kern/sched_prim.h").write_text(
                "#define THREAD_UNINT 0\ntypedef void *event_t;\ntypedef int wait_result_t;\n"
                "#define assert_wait_deadline(event, how, when) ((void)(event), (void)(when))\n"
                "#define thread_block_parameter(next, value) ((void)(value))\n")
            (inc / "kern/thread.h").write_text(
                "typedef void *thread_t;\n#define KERN_SUCCESS 0\n#define thread_deallocate(thread) ((void)(thread))\n"
                "#define kernel_thread_start(run, value, out) ((void)(run), *(out) = 0, 1)\n")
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
                bp_src = bp_src.replace(old, new)

            (tmp / "boot_progress_host.c").write_text(bp_src)
            harness = tmp / "harness.c"
            harness.write_text(HOST_HARNESS)
            binary = tmp / "test_first_light_host"
            compilers = []
            if shutil.which("gcc"):
                compilers.append("gcc")
            for cand in ("clang", "clang-21", "clang-18"):
                if shutil.which(cand):
                    compilers.append(cand)
                    break
            if not compilers:
                compilers = [shutil.which("cc") or "gcc"]
            for cc in compilers:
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
                self.assertEqual(res.returncode, 0, f"{cc}: " + res.stdout + res.stderr)
                run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode, 0, f"{cc}: " + run.stdout + run.stderr)
                self.assertIn("PASS: first-light host C11 regression tests", run.stdout)


    def test_sdcc2_transport_cmddb_rpmh_and_r2_fallback(self):
        sdcc2_dir = ROOT / "scripts/route_a_owner_ufs_root"
        transport_src = (sdcc2_dir / "sdcc2_transport.cpp").read_text()
        # Extract the exact cmd-db + RPMh AMC helpers verbatim from sdcc2_transport.cpp.
        start = transport_src.index("static uint16_t cdb_le16(")
        end = transport_src.index("static bool sdcc2_rails(")
        helpers = transport_src[start:end].replace(
            '__asm__ volatile("dmb osh" ::: "memory");',
            'host_dmb_osh();',
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # 1) Host test for sdcc2_transport.cpp cdb_lookup_addr + rpmh_amc_write.
            (tmp / "sdcc2_rpmh_helpers.inc").write_text(helpers)
            rpmh_harness = tmp / "test_sdcc2_rpmh.c"
            rpmh_harness.write_text(
                "#include <assert.h>\n"
                "#include <errno.h>\n"
                "#include <stdbool.h>\n"
                "#include <stdint.h>\n"
                "#include <stdio.h>\n"
                "#include <string.h>\n"
                "static uint8_t mock_db[0x20000u];\n"
                "static uint8_t mock_rsc[0x10000u];\n"
                "static int mock_rsc_complete = 0;\n"
                "static unsigned mock_delay_calls = 0;\n"
                "static void IODelay(unsigned us) { assert(us == 2); mock_delay_calls++; }\n"
                "static void host_dmb_osh(void) {\n"
                "    if (mock_rsc_complete) {\n"
                "        volatile uint32_t *ctrl = (volatile uint32_t *)(mock_rsc + 0x0d00u + 0x14u);\n"
                "        if (*ctrl & (1u << 24)) {\n"
                "            *(volatile uint32_t *)(mock_rsc + 0x0d00u + 0x04u) |= 1u;\n"
                "            *(volatile uint32_t *)(mock_rsc + 0x0d00u + 0x18u) |= 1u;\n"
                "        }\n"
                "    }\n"
                "}\n"
                '#include "sdcc2_rpmh_helpers.inc"\n'
                "static void put16(uint8_t *b, uint32_t o, uint16_t v) { b[o]=(uint8_t)v; b[o+1]=(uint8_t)(v>>8); }\n"
                "static void put32(uint8_t *b, uint32_t o, uint32_t v) { put16(b,o,(uint16_t)v); put16(b,o+2,(uint16_t)(v>>16)); }\n"
                "int main(void) {\n"
                "    memset(mock_db, 0, sizeof(mock_db));\n"
                "    put32(mock_db, 4u, 0x0c0330dbu);\n"
                "    /* Section 0: ARC (slv=3) with decoy ldoc9 -> MUST be ignored by VRM filter */\n"
                "    put16(mock_db, 8u + 0u, 3u); put16(mock_db, 8u + 2u, 0u); put16(mock_db, 8u + 6u, 1u);\n"
                "    memcpy(mock_db + 144u, \"ldoc9\", 5u); put32(mock_db, 144u + 16u, 0x30099u);\n"
                "    /* Section 1: VRM (slv=4) with zero-addr decoy + real ldoc9 (5-byte) + real 8-byte name */\n"
                "    put16(mock_db, 24u + 0u, 4u); put16(mock_db, 24u + 2u, 0x100u); put16(mock_db, 24u + 6u, 3u);\n"
                "    memcpy(mock_db + 144u + 0x100u + 0u, \"ldoz0\", 5u); put32(mock_db, 144u + 0x100u + 16u, 0u);\n"
                "    memcpy(mock_db + 144u + 0x100u + 24u, \"ldoc9\", 5u); put32(mock_db, 144u + 0x100u + 24u + 16u, 0x401c0u);\n"
                "    memcpy(mock_db + 144u + 0x100u + 48u, \"ldo12345\", 8u); put32(mock_db, 144u + 0x100u + 48u + 16u, 0x40200u);\n"
                "    /* Tight-packed 5-byte name with non-zero byte at index 8 (proves old name[8]==0 UB bug fails!) */\n"
                "    const char tight[12] = {'l','d','o','c','9','\\0','A','B','X','\\0','\\0','\\0'};\n"
                "    uint32_t addr = 0u;\n"
                "    assert(cdb_lookup_addr((uintptr_t)mock_db, tight, &addr) && addr == 0x401c0u);\n"
                "    assert(!cdb_lookup_addr((uintptr_t)mock_db, \"ldoz0\", &addr)); /* zero addr rejected */\n"
                "    assert(cdb_lookup_addr((uintptr_t)mock_db, \"ldo12345\", &addr) && addr == 0x40200u);\n"
                "    assert(!cdb_lookup_addr((uintptr_t)mock_db, \"ldo123456\", &addr)); /* 9-char rejected */\n"
                "    /* rpmh_amc_write: upper bits in STATUS (bit 0 = 0) must NOT count as idle! */\n"
                "    memset(mock_rsc, 0, sizeof(mock_rsc));\n"
                "    put32(mock_rsc, 0x0d00u + 0x18u, 0x00000002u);\n"
                "    put32(mock_rsc, 0x0d00u + 0x02a0u + 0x18u, 0x00000002u);\n"
                "    assert(rpmh_amc_write((uintptr_t)mock_rsc, 0x401c0u, 2960u) == EBUSY);\n"
                "    assert(mock_delay_calls == 0);\n"
                "    /* rpmh_amc_write: timeout MUST clear IRQ status bit at kTcsBase + 0x08! */\n"
                "    memset(mock_rsc, 0, sizeof(mock_rsc));\n"
                "    put32(mock_rsc, 0x0d00u + 0x18u, 0x00000001u); /* TCS0 idle, never sets IRQ status */\n"
                "    put32(mock_rsc, 0x0d00u + 0x08u, 0u);\n"
                "    mock_rsc_complete = 0;\n"
                "    assert(rpmh_amc_write((uintptr_t)mock_rsc, 0x401c0u, 2960u) == ETIMEDOUT);\n"
                "    assert(mock_delay_calls == 50000);\n"
                "    assert((*(volatile uint32_t *)(mock_rsc + 0x0d00u + 0x08u) & 1u) == 1u);\n"
                "    /* rpmh_amc_write: happy path succeeds with bit 0 set */\n"
                "    memset(mock_rsc, 0, sizeof(mock_rsc));\n"
                "    put32(mock_rsc, 0x0d00u + 0x18u, 0x00000001u);\n"
                "    mock_rsc_complete = 1;\n"
                "    mock_delay_calls = 0;\n"
                "    assert(rpmh_amc_write((uintptr_t)mock_rsc, 0x401c0u, 2960u) == 0);\n"
                "    assert(mock_delay_calls == 0);\n"
                "    printf(\"PASS: sdcc2_transport cdb_lookup_addr & rpmh_amc_write\\n\");\n"
                "    return 0;\n"
                "}\n"
            )
            # Compile with C11 when pure C11-compatible, or C++17 fallback if legacy casts are present (e.g. unfixed 1eb4883b).
            has_cpp = any(tok in helpers for tok in ("constexpr", "static_cast", "reinterpret_cast"))
            if has_cpp:
                c_compilers = []
                for cand in ("g++", "clang++", "clang++-21", "clang++-18"):
                    if shutil.which(cand):
                        c_compilers.append((cand, "-std=c++17", "-x", "c++"))
            else:
                c_compilers = []
                if shutil.which("gcc"):
                    c_compilers.append(("gcc", "-std=c11", "-x", "c"))
                for cand in ("clang", "clang-21", "clang-18"):
                    if shutil.which(cand):
                        c_compilers.append((cand, "-std=c11", "-x", "c"))
                        break
            self.assertTrue(c_compilers, "no host compiler available")
            for cc, std_flag, x_flag, lang in c_compilers:
                bin_path = tmp / f"test_sdcc2_rpmh_{Path(cc).name}"
                res = subprocess.run(
                    [cc, std_flag, "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                     x_flag, lang, str(rpmh_harness), "-o", str(bin_path)],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(res.returncode, 0, f"{cc}: " + res.stdout + res.stderr)
                run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, 0, f"{cc}: " + run.stdout + run.stderr)
                self.assertIn("PASS: sdcc2_transport cdb_lookup_addr & rpmh_amc_write", run.stdout)

            # 2) Host C11 test for sdcc2.c command_r2() CRC fallback & STATUS bit-7 ignore.
            sdcc2_harness = tmp / "test_sdcc2_r2.c"
            sdcc2_harness.write_text(
                "#include <assert.h>\n"
                "#include <stdint.h>\n"
                "#include <stdio.h>\n"
                "#include <string.h>\n"
                '#include "sdcc2.h"\n'
                "static uint32_t g_cmd_arg = 0, g_status = 0, g_resp[4], g_clk = 0;\n"
                "static unsigned g_cmd2_calls = 0, g_sw_rst_cmd_calls = 0, g_cmd2_retry_flags = 0;\n"
                "static uint32_t mock_load(uint32_t reg, unsigned width) {\n"
                "    (void)width;\n"
                "    if (reg == 0x00114000u + 12u) return 0u; /* RCG updated */\n"
                "    if (reg == 0x00114000u + 4u || reg == 0x00114000u + 8u) return 1u; /* CBCR on */\n"
                "    if (reg == 0x08804000u + 0x24u) return 0x00010000u; /* PRESENT: card inserted, idle */\n"
                "    if (reg == 0x08804000u + 0x2cu) return g_clk | 2u; /* clock stable */\n"
                "    if (reg == 0x08804000u + 0x2fu) return 0u; /* reset self-cleared */\n"
                "    if (reg == 0x08804000u + 0x30u) return g_status;\n"
                "    if (reg == 0x08804000u + 0x10u) return g_resp[0];\n"
                "    if (reg == 0x08804000u + 0x14u) return g_resp[1];\n"
                "    if (reg == 0x08804000u + 0x18u) return g_resp[2];\n"
                "    if (reg == 0x08804000u + 0x1cu) return g_resp[3];\n"
                "    return 0u;\n"
                "}\n"
                "static void mock_store(uint32_t reg, unsigned width, uint32_t val) {\n"
                "    (void)width;\n"
                "    if (reg == 0x08804000u + 0x2cu) { g_clk = val; return; }\n"
                "    if (reg == 0x08804000u + 0x2fu && (val & 2u)) { g_sw_rst_cmd_calls++; g_status = 0u; return; }\n"
                "    if (reg == 0x08804000u + 0x30u) { g_status &= ~val; return; }\n"
                "    if (reg == 0x08804000u + 8u) { g_cmd_arg = val; return; }\n"
                "    if (reg == 0x08804000u + 12u) {\n"
                "        unsigned idx = (val >> 24) & 0x3fu;\n"
                "        unsigned flags = (val >> 16) & 0xffu;\n"
                "        g_resp[0] = g_resp[1] = g_resp[2] = g_resp[3] = 0u;\n"
                "        if (idx == 8u) { g_resp[0] = 0x1aau; g_status = 0x81u; /* bit 7 glitch + CMD complete */ }\n"
                "        else if (idx == 55u) { g_resp[0] = 0x20u; g_status = 1u; }\n"
                "        else if (idx == 41u) { assert(g_cmd_arg == 0x50300000u); g_resp[0] = 0xc0300000u; g_status = 1u; }\n"
                "        else if (idx == 2u) {\n"
                "            g_cmd2_calls++;\n"
                "            if (g_cmd2_calls == 1u) { assert(flags == 0x09u); g_status = 0x00028000u; /* R2 CRC error */ }\n"
                "            else { g_cmd2_retry_flags = flags; g_status = 1u; }\n"
                "        } else if (idx == 3u) { g_resp[0] = 0x12340000u; g_status = 1u; }\n"
                "        else if (idx == 9u) {\n"
                "            /* CSD v2: C_SIZE = 8191 -> (8191 + 1) * 1024 = 8388608 sectors (4 GiB) */\n"
                "            g_resp[3] = (1u << 22); /* CSD_STRUCTURE=1 at shifted bit [127:126] -> resp[3] bits [23:22] */\n"
                "            g_resp[1] = (8191u << 8);\n"
                "            g_status = 1u;\n"
                "        } else if (idx == 13u) { g_resp[0] = 0x900u; g_status = 1u; }\n        else { g_status = 1u; }\n"
                "    }\n"
                "}\n"
                "static void mock_delay(unsigned us) { (void)us; }\n"
                "int main(void) {\n"
                "    struct sdcc2_host h = { .load = mock_load, .store = mock_store, .delay_us = mock_delay };\n"
                "    assert(sdcc2_init(&h) == 0);\n"
                "    assert(g_cmd2_calls == 2u);\n"
                "    assert(g_sw_rst_cmd_calls == 1u);\n"
                "    assert(g_cmd2_retry_flags == 0x01u);\n"
                "    assert(h.sectors == 8388608ULL);\n"
                "    printf(\"PASS: sdcc2 command_r2 CRC fallback & STATUS bit-7 mask\\n\");\n"
                "    return 0;\n"
                "}\n"
            )
            c11_compilers = []
            if shutil.which("gcc"):
                c11_compilers.append("gcc")
            for cand in ("clang", "clang-21", "clang-18"):
                if shutil.which(cand):
                    c11_compilers.append(cand)
                    break
            for cc in c11_compilers:
                bin_path = tmp / f"test_sdcc2_r2_{Path(cc).name}"
                res = subprocess.run(
                    [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                     "-I", str(sdcc2_dir), str(sdcc2_dir / "sdcc2.c"), str(sdcc2_harness),
                     "-o", str(bin_path)],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(res.returncode, 0, f"{cc}: " + res.stdout + res.stderr)
                run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, 0, f"{cc}: " + run.stdout + run.stderr)
                self.assertIn("PASS: sdcc2 command_r2 CRC fallback & STATUS bit-7 mask", run.stdout)

if __name__ == "__main__":
    unittest.main()
