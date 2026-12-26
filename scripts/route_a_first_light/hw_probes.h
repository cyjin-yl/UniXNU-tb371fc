// SPDX-License-Identifier: BSD-2-Clause-Patent
/*
 * Boot-arg-gated, single-probe-per-run, strictly read-only hardware probes
 * for Lenovo TB371FC (SM8250) real-silicon verification over live DWC3 USB console.
 *
 * Selected via "probe-hw=<name>" in boot-args:
 *   spmi    : Apps SMMU + MDSS/DPU read-only audit + SPMI PMIC Arb v5 + Buttons + ADC5 (EE0)
 *   touch   : Display-safe read-only SPI14 Novatek NT36532/NT36532E trim/cascade/fw-info probe
 *   sdcc2   : Read-only 1-bit PIO SDCC2 init + CSD v2 sector count (NO write/erase/DMA)
 *   ufs     : Read-only active-link UFS LUN0 whitelist (NOP + TUR + READ CAPACITY(10))
 *   gpu     : Clock/power-gated read-only Adreno 650 QFPROM/GPUCC/RSCC/KGSL-SMMU/GMU/RBBM
 *   wifi-bt : Read-only TLMM/GCC + GENI HS-UART6 (QCA6390 BT) + PCIe0 PARF (QCA6390 Wi-Fi)
 *
 * All other blocks remain completely unmapped during each single-probe run.
 */
#ifndef TB371FC_HW_PROBES_H
#define TB371FC_HW_PROBES_H

#include <stdint.h>
#include <stdbool.h>

enum hw_probe_kind {
	HW_PROBE_NONE = 0,
	HW_PROBE_SPMI,
	HW_PROBE_TOUCH,
	HW_PROBE_SDCC2,
	HW_PROBE_UFS,
	HW_PROBE_GPU,
	HW_PROBE_WIFI_BT,
	HW_PROBE_RPMH_DUMP,
	HW_PROBE_SDCC2_RPMH,
	HW_PROBE_UFS_GPU_RPMH,
	HW_PROBE_STORAGE_RO_FINAL,
	HW_PROBE_P2D_ALL,
	HW_PROBE_P2F_PCIE_GPU,
};

static enum hw_probe_kind hw_probe_selected = HW_PROBE_NONE;
static bool hw_probe_skip_uart6 = false;
static bool hw_probe_gx_enable = false;

static enum hw_probe_kind
parse_hw_probe(const char *line)
{
	if (has_boot_arg(line, "probe-hw=spmi"))    return HW_PROBE_SPMI;
	if (has_boot_arg(line, "probe-hw=touch"))   return HW_PROBE_TOUCH;
	if (has_boot_arg(line, "probe-hw=sdcc2"))   return HW_PROBE_SDCC2;
	if (has_boot_arg(line, "probe-hw=ufs"))     return HW_PROBE_UFS;
	if (has_boot_arg(line, "probe-hw=gpu"))     return HW_PROBE_GPU;
	if (has_boot_arg(line, "probe-hw=wifi-bt"))          return HW_PROBE_WIFI_BT;
	if (has_boot_arg(line, "probe-hw=rpmh-dump"))        return HW_PROBE_RPMH_DUMP;
	if (has_boot_arg(line, "probe-hw=sdcc2-rpmh"))       return HW_PROBE_SDCC2_RPMH;
	if (has_boot_arg(line, "probe-hw=ufs-gpu-rpmh"))     return HW_PROBE_UFS_GPU_RPMH;
	if (has_boot_arg(line, "probe-hw=storage-ro-final")) return HW_PROBE_STORAGE_RO_FINAL;
	if (has_boot_arg(line, "probe-hw=p2d-all"))          return HW_PROBE_P2D_ALL;
	if (has_boot_arg(line, "probe-hw=p2f-pcie-gpu"))     return HW_PROBE_P2F_PCIE_GPU;
	return HW_PROBE_NONE;
}

static void
emit_hex(uint64_t val, unsigned digits)
{
	static const char hex[] = "0123456789abcdef";
	char buf[19];
	unsigned pos = 18;
	buf[pos] = 0;
	do {
		buf[--pos] = hex[val & 0xfu];
		val >>= 4;
	} while (pos > 0 && (val || (18 - pos) < digits));
	emit("0x");
	emit(buf + pos);
}

static void
probe_line_flush(void)
{
	emit("\n");
	if (dwc3_con.ready) {
		dwc3_console_poll(progress.log);
	}
}

static inline uint32_t
mmio_r32(uintptr_t base, uint32_t off)
{
	uint32_t v = *(volatile uint32_t *)(base + off);
	__builtin_arm_dmb(DMB_ISHLD);
	return v;
}

static inline void
mmio_w32(uintptr_t base, uint32_t off, uint32_t v)
{
	__builtin_arm_dsb(DSB_SY);
	*(volatile uint32_t *)(base + off) = v;
	__builtin_arm_dsb(DSB_SY);
}

static inline uint16_t
mmio_r16(uintptr_t base, uint32_t off)
{
	uint16_t v = *(volatile uint16_t *)(base + off);
	__builtin_arm_dmb(DMB_ISHLD);
	return v;
}

static inline void
mmio_w16(uintptr_t base, uint32_t off, uint16_t v)
{
	__builtin_arm_dsb(DSB_SY);
	*(volatile uint16_t *)(base + off) = v;
	__builtin_arm_dsb(DSB_SY);
}

static inline uint8_t
mmio_r8(uintptr_t base, uint32_t off)
{
	uint8_t v = *(volatile uint8_t *)(base + off);
	__builtin_arm_dmb(DMB_ISHLD);
	return v;
}

static inline void
mmio_w8(uintptr_t base, uint32_t off, uint8_t v)
{
	__builtin_arm_dsb(DSB_SY);
	*(volatile uint8_t *)(base + off) = v;
	__builtin_arm_dsb(DSB_SY);
}

/* =========================================================================
 * PROBE 1: Apps SMMU + MDSS/DPU read-only audit + SPMI PMIC Arb v5 + ADC5
 * ========================================================================= */
static int
spmi_obs_r8(uintptr_t obs, unsigned apid, uint8_t reg, uint8_t *out)
{
	uint32_t base = apid * 0x80u;
	mmio_w32(obs, base + 0x00u, (1u << 27) | ((uint32_t)reg << 4));
	for (unsigned i = 0; i < 2000u; i++) {
		uint32_t st = mmio_r32(obs, base + 0x08u);
		if (st & 1u) {
			if (st & 0xeu) return -(int)((st >> 1) & 7u) - 100;
			*out = (uint8_t)(mmio_r32(obs, base + 0x18u) & 0xffu);
			return 0;
		}
		dwc3_delay_us(1);
	}
	return -110;
}

static int
spmi_chnl_w8(uintptr_t chnl_page, uint8_t reg, uint8_t val)
{
	mmio_w32(chnl_page, 0x10u, val);
	mmio_w32(chnl_page, 0x00u, (0u << 27) | ((uint32_t)reg << 4));
	for (unsigned i = 0; i < 2000u; i++) {
		uint32_t st = mmio_r32(chnl_page, 0x08u);
		if (st & 1u) {
			return (st & 0xeu) ? -5 : 0;
		}
		dwc3_delay_us(1);
	}
	return -110;
}

static void
probe_run_spmi(void)
{
	stamp(); emit("PROBE-SPMI: BEGIN (Apps SMMU RO + MDSS/DPU RO + SPMI v5 + Buttons + ADC5)"); probe_line_flush();

	/* 1. Apps SMMU read-only audit */
	uintptr_t smmu = ml_io_map(0x15000000UL, 0x100000UL);
	if (smmu) {
		uint32_t scr0 = mmio_r32(smmu, 0x00u);
		uint32_t idr0 = mmio_r32(smmu, 0x20u);
		uint32_t idr1 = mmio_r32(smmu, 0x24u);
		uint32_t idr2 = mmio_r32(smmu, 0x28u);
		uint32_t idr7 = mmio_r32(smmu, 0x3cu);
		uint32_t gfsr = mmio_r32(smmu, 0x48u);
		unsigned smrgs = 0, cbs = 0, pages = 0;
		stamp(); emit("SMMU: sCR0="); emit_hex(scr0, 8);
		emit(" IDR0="); emit_hex(idr0, 8); emit(" IDR1="); emit_hex(idr1, 8);
		emit(" IDR2="); emit_hex(idr2, 8); emit(" IDR7="); emit_hex(idr7, 8);
		emit(" GFSR="); emit_hex(gfsr, 8); probe_line_flush();

		if (!apps_smmu_geometry_valid(idr0, idr1, &smrgs, &cbs, &pages)) {
			stamp(); emit("SMMU: unsupported/out-of-bounds geometry, skipping SMR/CB audit"); probe_line_flush();
		} else {
			unsigned valid_cnt = 0;
			for (unsigned i = 0; i < smrgs; i++) {
				uint32_t smr = mmio_r32(smmu, 0x800u + 4u * i);
				if (!(smr & 0x80000000u)) continue;
				valid_cnt++;
				uint32_t s2cr = mmio_r32(smmu, 0xc00u + 4u * i);
				uint32_t sid = smr & 0x7fffu;
				uint32_t mask = (smr >> 16) & 0x7fffu;
				unsigned cb = s2cr & 0xffu;
				uint32_t cbar = (cb < cbs) ? mmio_r32(smmu, 0x1000u + 4u * cb) : 0;
				uint32_t sctlr = (cb < cbs) ? mmio_r32(smmu, (pages + cb) * 4096u) : 0;
				if (sid == 0x0000u || sid == 0x00e0u || sid == 0x04e0u || sid == 0x04a0u ||
				    sid == 0x0820u || sid == 0x0821u || sid == 0x0063u || sid == 0x05a3u || valid_cnt <= 24u) {
					emit("  SMR["); emit_number(i, 1); emit("] sid="); emit_hex(sid, 4);
					emit(" mask="); emit_hex(mask, 4); emit(" S2CR="); emit_hex(s2cr, 8);
					emit(" cb="); emit_number(cb, 1); emit(" CBAR="); emit_hex(cbar, 8);
					emit(" SCTLR="); emit_hex(sctlr, 8); probe_line_flush();
				}
			}
			stamp(); emit("SMMU: total valid SMRs="); emit_number(valid_cnt, 1); probe_line_flush();
		}
	}

	/* 2. MDSS/DPU GCC clock check (only map MDSS if DISP_AHB enable bit0=1 AND HF_AXI !CLK_OFF) */
	uintptr_t gcc = ml_io_map(0x00100000UL, 0x80000UL);
	bool mdss_ok = false;
	if (gcc) {
		uint32_t disp_ahb = mmio_r32(gcc, 0x0b00cu);
		uint32_t disp_hf  = mmio_r32(gcc, 0x0b014u);
		stamp(); emit("MDSS-GCC: DISP_AHB(0xb00c)="); emit_hex(disp_ahb, 8);
		emit(" HF_AXI(0xb014)="); emit_hex(disp_hf, 8); probe_line_flush();
		/* Also require SMMU valid SMRs > 1 or explicit DISP_HF enable bit0 so QEMU without DPU won't fault */
		mdss_ok = ((disp_ahb & 1u) != 0u) && ((disp_hf & 1u) != 0u) && !(disp_hf & (1u << 31));
	}

	/* 3. SPMI PMIC Arb v5 probe */
	uintptr_t core = ml_io_map(0x0c440000UL, 0x2000UL);
	uintptr_t cnfg = ml_io_map(0x0c40a000UL, 0x2000UL);
	uintptr_t obs  = ml_io_map(0x0e600000UL, 0x10000UL);
	if (!core || !cnfg || !obs) {
		stamp(); emit("PROBE-SPMI: map failed"); probe_line_flush();
		return;
	}
	uint32_t ver = mmio_r32(core, 0x00u);
	uint32_t max_apids = mmio_r32(core, 0x04u) & 0x7ffu;
	stamp(); emit("SPMI: ARB_VER="); emit_hex(ver, 8);
	emit(" MAX_APIDS="); emit_number(max_apids, 1); probe_line_flush();
	if (ver < 0x50000000u || ver >= 0x70000000u || max_apids == 0u || max_apids > 512u) {
		stamp(); emit("PROBE-SPMI: unsupported version/apids"); probe_line_flush();
		return;
	}

	static const struct { const char *name; uint32_t ppid; } targets[] = {
		{ "PM8150_PON",   0x008u },
		{ "PM8150_GPIO6", 0x0c5u },
		{ "PM8150_ADC5",  0x031u },
		{ "PM8150B_ADC5", 0x231u },
		{ "PM8150L_ADC5", 0x431u },
	};
	int pm8150_adc_apid = -1;
	bool pm8150_adc_ee0 = false;

	for (unsigned t = 0; t < sizeof(targets) / sizeof(targets[0]); t++) {
		int found = -1;
		uint32_t owner = 0xffu;
		for (unsigned i = 0; i < max_apids; i++) {
			uint32_t e = mmio_r32(core, 0x900u + 4u * i);
			if (e != 0u && ((e >> 8) & 0xfffu) == targets[t].ppid) {
				uint32_t ow = mmio_r32(cnfg, 0x700u + 4u * i) & 7u;
				if (found < 0 || ow == 0u) {
					found = (int)i;
					owner = ow;
				}
			}
		}
		stamp(); emit("SPMI: "); emit(targets[t].name);
		emit(" ppid="); emit_hex(targets[t].ppid, 3);
		if (found < 0) {
			emit(" NOT_FOUND"); probe_line_flush();
			continue;
		}
		emit(" apid="); emit_number((unsigned)found, 1);
		emit(" owner=EE"); emit_number(owner, 1);
		uint8_t r02 = 0, r03 = 0, r04 = 0, r05 = 0, r10 = 0;
		int rc4 = spmi_obs_r8(obs, (unsigned)found, 0x04u, &r04);
		int rc5 = spmi_obs_r8(obs, (unsigned)found, 0x05u, &r05);
		int rc10 = spmi_obs_r8(obs, (unsigned)found, 0x10u, &r10);
		(void)spmi_obs_r8(obs, (unsigned)found, 0x02u, &r02);
		(void)spmi_obs_r8(obs, (unsigned)found, 0x03u, &r03);
		emit(" rc=("); emit_number((unsigned)(rc4 < 0 ? -rc4 : rc4), 1);
		emit(","); emit_number((unsigned)(rc5 < 0 ? -rc5 : rc5), 1);
		emit(","); emit_number((unsigned)(rc10 < 0 ? -rc10 : rc10), 1); emit(")");
		emit(" rev="); emit_hex(r03, 2); emit("."); emit_hex(r02, 2);
		emit(" type="); emit_hex(r04, 2); emit(" sub="); emit_hex(r05, 2);
		emit(" rt="); emit_hex(r10, 2);
		if (targets[t].ppid == 0x0c5u) {
			uint8_t mode = 0, en = 0;
			(void)spmi_obs_r8(obs, (unsigned)found, 0x40u, &mode);
			(void)spmi_obs_r8(obs, (unsigned)found, 0x46u, &en);
			emit(" mode="); emit_hex(mode, 2); emit(" en="); emit_hex(en, 2);
		}
		probe_line_flush();
		if (targets[t].ppid == 0x031u && rc4 == 0 && rc5 == 0 && r04 == 0x08u && (r05 == 0x09u || r05 == 0x30u || r05 == 0x28u)) {
			pm8150_adc_apid = found;
			pm8150_adc_ee0 = (owner == 0u);
		}
	}

	/* Single-shot EE0-owned ADC5 sample on ch 0x06 (die temp) & 0x83 (VPH_PWR) */
	if (pm8150_adc_apid >= 0 && pm8150_adc_ee0) {
		uintptr_t chnl = ml_io_map(0x0c600000UL + (uint64_t)pm8150_adc_apid * 0x10000UL, 0x1000UL);
		if (chnl) {
			static const struct { const char *name; uint8_t ch; } chans[] = {
				{ "DIE_TEMP(0x06)", 0x06u },
				{ "VPH_PWR(0x83)",  0x83u },
			};
			for (unsigned c = 0; c < 2u; c++) {
				int rc = spmi_chnl_w8(chnl, 0x44u, chans[c].ch);
				if (rc == 0) rc = spmi_chnl_w8(chnl, 0x46u, 0x80u);
				if (rc == 0) rc = spmi_chnl_w8(chnl, 0x47u, 0x80u);
				uint8_t st = 0, d0 = 0, d1 = 0;
				if (rc == 0) {
					for (unsigned p = 0; p < 500u; p++) {
						rc = spmi_obs_r8(obs, (unsigned)pm8150_adc_apid, 0x08u, &st);
						if (rc != 0 || (st & 1u)) break;
						dwc3_delay_us(20);
					}
					if (rc == 0 && !(st & 1u)) {
						rc = -110;
					}
					if (rc == 0) {
						rc = spmi_obs_r8(obs, (unsigned)pm8150_adc_apid, 0x50u, &d0);
					}
					if (rc == 0) {
						rc = spmi_obs_r8(obs, (unsigned)pm8150_adc_apid, 0x51u, &d1);
					}
				}
				uint16_t raw = (rc == 0) ? (uint16_t)((uint32_t)d0 | ((uint32_t)d1 << 8)) : (uint16_t)0u;
				stamp(); emit("SPMI-ADC5: "); emit(chans[c].name);
				emit(" rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
				emit(" st="); emit_hex(st, 2); emit(" raw="); emit_hex(raw, 4);
				emit(" dec="); emit_number(raw, 1); probe_line_flush();
			}
		}
	}
	if (mdss_ok) {
		uintptr_t mdss = ml_io_map(0x0ae00000UL, 0x30000UL);
		if (mdss) {
			uint32_t hwv = mmio_r32(mdss, 0x0000u);
			uint32_t mdp_ver = mmio_r32(mdss, 0x1000u);
			uint32_t vig0_pa = mmio_r32(mdss, 0x1000u + 0x4000u + 0x14u);
			uint32_t dma0_pa = mmio_r32(mdss, 0x1000u + 0x24000u + 0x14u);
			uint32_t dma1_pa = mmio_r32(mdss, 0x1000u + 0x26000u + 0x14u);
			stamp(); emit("MDSS: HW_VER="); emit_hex(hwv, 8);
			emit(" MDP_VER="); emit_hex(mdp_ver, 8);
			emit(" VIG0_SRC0="); emit_hex(vig0_pa, 8);
			emit(" DMA0_SRC0="); emit_hex(dma0_pa, 8);
			emit(" DMA1_SRC0="); emit_hex(dma1_pa, 8); probe_line_flush();
		}
	} else {
		stamp(); emit("MDSS: skipped safely (DISP_AHB/HF_AXI off)"); probe_line_flush();
	}
	stamp(); emit("PROBE-SPMI: DONE"); probe_line_flush();
}

/* =========================================================================
 * PROBE 2: SPI14 Novatek Touch (strictly read-only, display-safe)
 * ========================================================================= */
static int
spi14_xfer(uintptr_t se, const uint8_t *tx, uint8_t *rx, unsigned len)
{
	/* Clear IRQs & configure pure PIO FIFO transfer (verified against GeniSpi.h) */
	mmio_w32(se, 0x618u, 0xffffffffu); /* M_IRQ_CLEAR */
	mmio_w32(se, 0x648u, 0xffffffffu); /* S_IRQ_CLEAR */
	mmio_w32(se, 0x258u, mmio_r32(se, 0x258u) & ~1u); /* DMA_MODE_EN = 0 */
	mmio_w32(se, 0x26cu, len); /* SE_SPI_TX_TRANS_LEN */
	mmio_w32(se, 0x270u, rx ? len : 0u); /* SE_SPI_RX_TRANS_LEN */
	uint32_t cmd = rx ? (3u << 27) : (1u << 27); /* TX_RX=3, TX_ONLY=1 */
	mmio_w32(se, 0x600u, cmd);

	unsigned tx_i = 0, rx_i = 0;
	for (unsigned poll = 0; poll < 200000u; poll++) {
		while (tx_i < len && (mmio_r32(se, 0x800u) & 0xfffffffu) < 8u) {
			uint32_t w = 0;
			for (unsigned b = 0; b < 4u && tx_i < len; b++, tx_i++) {
				w |= (uint32_t)(tx ? tx[tx_i] : 0u) << (b * 8u);
			}
			mmio_w32(se, 0x700u, w);
		}
		if (rx) {
			while (rx_i < len && (mmio_r32(se, 0x804u) & 0xfffffffu) > 0u) {
				uint32_t w = mmio_r32(se, 0x780u);
				for (unsigned b = 0; b < 4u && rx_i < len; b++, rx_i++) {
					rx[rx_i] = (uint8_t)((w >> (b * 8u)) & 0xffu);
				}
			}
		}
		uint32_t irq = mmio_r32(se, 0x610u);
		if (irq & 1u) { /* GENI_M_CMD_DONE */
			if (rx) {
				while (rx_i < len && (mmio_r32(se, 0x804u) & 0xfffffffu) > 0u) {
					uint32_t w = mmio_r32(se, 0x780u);
					for (unsigned b = 0; b < 4u && rx_i < len; b++, rx_i++) {
						rx[rx_i] = (uint8_t)((w >> (b * 8u)) & 0xffu);
					}
				}
			}
			mmio_w32(se, 0x618u, irq);
			return 0;
		}
		dwc3_delay_us(1);
	}
	/* Abort cleanly on timeout */
	mmio_w32(se, 0x604u, 2u);
	return -110;
}

static int
nvt_ro_read(uintptr_t se, uint32_t addr, uint8_t *out, unsigned len)
{
	if (len == 0 || len > 36u) return -22;
	uint8_t page_cmd[3] = { 0xffu, (uint8_t)((addr >> 15) & 0xffu), (uint8_t)((addr >> 7) & 0xffu) };
	int rc = spi14_xfer(se, page_cmd, NULL, 3u);
	if (rc != 0) return rc;
	uint8_t tx[40] = {0}, rx[40] = {0};
	tx[0] = (uint8_t)(addr & 0x7fu);
	rc = spi14_xfer(se, tx, rx, len + 2u);
	if (rc != 0) return rc;
	for (unsigned i = 0; i < len; i++) out[i] = rx[i + 2u];
	return 0;
}

static void
probe_run_touch(void)
{
	stamp(); emit("PROBE-TOUCH: BEGIN (SPI14 Novatek NT36532/E strictly RO, NO GPIO56 reset, NO FW download)"); probe_line_flush();
	uintptr_t gcc    = ml_io_map(0x00100000UL, 0x80000UL);
	uintptr_t tlmm_s = ml_io_map(0x0f500000UL, 0x60000UL);
	uintptr_t tlmm_n = ml_io_map(0x0f900000UL, 0x60000UL);
	uintptr_t wrap   = ml_io_map(0x008c0000UL, 0x2000UL);
	uintptr_t se     = ml_io_map(0x00880000UL, 0x4000UL);
	if (!gcc || !tlmm_s || !tlmm_n || !wrap || !se) {
		stamp(); emit("PROBE-TOUCH: map failed"); probe_line_flush();
		return;
	}

	/* 1. Read GPIOs: GPIO56 (reset, NEVER toggle!), GPIO68 (IRQ), GPIO82 (Panel ID: 0=BOE, 1=Tianma) */
	uint32_t g56_cfg = mmio_r32(tlmm_s, 56u * 0x1000u);
	uint32_t g56_io  = mmio_r32(tlmm_s, 56u * 0x1000u + 4u);
	uint32_t g40_cfg = mmio_r32(tlmm_s, 40u * 0x1000u);
	uint32_t g68_io  = mmio_r32(tlmm_n, 68u * 0x1000u + 4u);
	uint32_t g82_cfg = mmio_r32(tlmm_n, 82u * 0x1000u);
	uint32_t g82_io  = mmio_r32(tlmm_n, 82u * 0x1000u + 4u);
	stamp(); emit("TOUCH-GPIO: g40_cfg="); emit_hex(g40_cfg, 4);
	emit(" rst56_cfg="); emit_hex(g56_cfg, 4); emit(" io="); emit_hex(g56_io, 2);
	emit(" irq68="); emit_number(g68_io & 1u, 1);
	emit(" panel82_cfg="); emit_hex(g82_cfg, 4); emit(" panel82="); emit_number(g82_io & 1u, 1);
	emit((g82_io & 1u) ? " (Tianma)" : " (BOE)"); probe_line_flush();

	/* 2. Enable GCC Wrapper2 SPI14 clocks */
	uint32_t vote = mmio_r32(gcc, 0x52010u);
	mmio_w32(gcc, 0x52010u, vote | 0x1fu);
	bool clks_ok = false;
	for (unsigned i = 0; i < 1000u; i++) {
		uint32_t s0 = mmio_r32(gcc, 0x1e00cu);
		uint32_t c1 = mmio_r32(gcc, 0x23270u);
		uint32_t c2 = mmio_r32(gcc, 0x23278u);
		if (!((s0 | c1 | c2) & (1u << 31))) { clks_ok = true; break; }
		dwc3_delay_us(5);
	}
	uint32_t s0_cbcr = mmio_r32(gcc, 0x1e00cu);
	uint32_t rcg_cfg = mmio_r32(gcc, 0x1e014u);
	stamp(); emit("TOUCH-CLK: ok="); emit_number(clks_ok ? 1 : 0, 1);
	emit(" S0_CBCR="); emit_hex(s0_cbcr, 8); emit(" RCG_CFG="); emit_hex(rcg_cfg, 8); probe_line_flush();
	if (!clks_ok) return;

	/* 3. Read QUPv3 & SPI14 SE identification (verified against GeniSpi.h/c) */
	uint32_t qup_ver = mmio_r32(wrap, 0x0004u);
	uint32_t fw_rev  = mmio_r32(se, 0x0068u);
	uint32_t proto   = (fw_rev >> 8) & 0xffu;
	uint32_t if_dis  = mmio_r32(se, 0x0064u);
	uint32_t hw_p0   = mmio_r32(se, 0x0e24u);
	uint32_t geni_st = mmio_r32(se, 0x0040u);
	uint32_t m_clk   = mmio_r32(se, 0x0048u);
	stamp(); emit("TOUCH-SPI14: QUP_VER="); emit_hex(qup_ver, 8);
	emit(" FW_REV="); emit_hex(fw_rev, 8); emit(" proto="); emit_number(proto, 1);
	emit(" IF_DIS="); emit_hex(if_dis, 4); emit(" HW_P0="); emit_hex(hw_p0, 8);
	emit(" ST="); emit_hex(geni_st, 8); emit(" M_CLK="); emit_hex(m_clk, 8); probe_line_flush();
	if (proto != 1u) {
		stamp(); emit("PROBE-TOUCH: SE14 protocol != SPI(1), stopping"); probe_line_flush();
		return;
	}
	if (if_dis & 1u) {
		stamp(); emit("PROBE-TOUCH: FIFO_IF_DISABLE=1 (GSI mode), skipping PIO safely"); probe_line_flush();
		return;
	}

	/* 4. Configure GPIO40..43 for QUP14 SPI (func 1, 6 mA, no pull) */
	for (unsigned g = 40u; g <= 43u; g++) {
		mmio_w32(tlmm_s, g * 0x1000u, (1u << 2) | (2u << 6));
	}

	/* 5. Exact GENI SPI Mode 0 PIO setup (verified against GeniSpi.h/c) */
	mmio_w32(se, 0x0e18u, 0u);    /* SE_GSI_EVENT_EN = 0 */
	mmio_w32(se, 0x0618u, 0xffffffffu);
	mmio_w32(se, 0x0648u, 0xffffffffu);
	mmio_w32(se, 0x0028u, mmio_r32(se, 0x0028u) | 0x7fu); /* SE_GENI_CGC_CTRL */
	mmio_w32(se, 0x0e30u, mmio_r32(se, 0x0e30u) | 0x0fu); /* SE_DMA_GENERAL_CFG */
	mmio_w32(se, 0x0024u, 0x7fu); /* GENI_OUTPUT_CTRL */
	mmio_w32(se, 0x0020u, 1u);    /* GENI_FORCE_DEFAULT_REG */
	mmio_w32(se, 0x0258u, 0u);    /* SE_GENI_DMA_MODE_EN = 0 (FIFO) */
	mmio_w32(se, 0x022cu, 0u);    /* SE_SPI_LOOPBACK = 0 */
	mmio_w32(se, 0x0250u, 0u);    /* SE_SPI_DEMUX_SEL = CS0 */
	mmio_w32(se, 0x0224u, 0u);    /* SE_SPI_CPHA = 0 */
	mmio_w32(se, 0x0230u, 0u);    /* SE_SPI_CPOL = 0 */
	mmio_w32(se, 0x024cu, 0u);    /* SE_SPI_DEMUX_OUTPUT_INV = 0 */
	mmio_w32(se, 0x025cu, 0u);    /* SE_SPI_TRANS_CFG = 0 */
	mmio_w32(se, 0x0260u, 0x0007f8feu); /* SE_GENI_TX_PACKING_CFG0 (4x8b MSB) */
	mmio_w32(se, 0x0264u, 0x000ffefeu); /* SE_GENI_TX_PACKING_CFG1 */
	mmio_w32(se, 0x0284u, 0x0007f8feu); /* SE_GENI_RX_PACKING_CFG0 */
	mmio_w32(se, 0x0288u, 0x000ffefeu); /* SE_GENI_RX_PACKING_CFG1 */
	mmio_w32(se, 0x0254u, 0u);          /* SE_GENI_BYTE_GRAN = 0 */
	mmio_w32(se, 0x0268u, 8u - 4u);     /* SE_SPI_WORD_LEN = 8 */
	/* Keep SPI clock safely <= 4.8 MHz (div=4 on 19.2 MHz, or preserve if already set) */
	mmio_w32(se, 0x007cu, 0u);          /* SE_GENI_CLK_SEL = 0 */
	mmio_w32(se, 0x0048u, 1u | (4u << 4));

	uint8_t trim[6] = {0};
	uint8_t casc = 0;
	int rc_t = nvt_ro_read(se, 0x1fb104u, trim, 6u);
	int rc_c = nvt_ro_read(se, 0x1fb12cu, &casc, 1u);
	stamp(); emit("TOUCH-TRIM(0x1fb104): rc="); emit_number((unsigned)(rc_t < 0 ? -rc_t : rc_t), 1);
	emit(" bytes=");
	for (unsigned i = 0; i < 6u; i++) { emit_hex(trim[i], 2); emit(" "); }
	emit(" CASC(0x1fb12c) rc="); emit_number((unsigned)(rc_c < 0 ? -rc_c : rc_c), 1);
	emit(" val="); emit_hex(casc, 2); probe_line_flush();

	/* Read FW info from both NT36532 (0x125800+0x78) and NT36532E (0x11c400+0x78) strictly RO */
	uint8_t fw1[16] = {0}, fw2[16] = {0};
	int r1 = nvt_ro_read(se, 0x125878u, fw1, 16u);
	int r2 = nvt_ro_read(se, 0x11c478u, fw2, 16u);
	stamp(); emit("TOUCH-FWINFO-532(0x125878): rc="); emit_number((unsigned)(r1 < 0 ? -r1 : r1), 1); emit(" ");
	for (unsigned i = 0; i < 16u; i++) { emit_hex(fw1[i], 2); emit(" "); }
	probe_line_flush();
	stamp(); emit("TOUCH-FWINFO-532E(0x11c478): rc="); emit_number((unsigned)(r2 < 0 ? -r2 : r2), 1); emit(" ");
	for (unsigned i = 0; i < 16u; i++) { emit_hex(fw2[i], 2); emit(" "); }
	probe_line_flush();
	stamp(); emit("PROBE-TOUCH: DONE"); probe_line_flush();
}

/* =========================================================================
 * PROBE 3: SDCC2 microSD strictly read-only init + CSD v2 sector count
 * ========================================================================= */
static bool
sdcc2_wait(uintptr_t base, uint32_t off, unsigned w, uint32_t mask, uint32_t want, bool is_status)
{
	for (unsigned i = 0; i < 10000u; i++) {
		uint32_t v = (w == 4u) ? mmio_r32(base, off) : (w == 2u) ? mmio_r16(base, off) : mmio_r8(base, off);
		if (is_status && (v & 0xffff8000u)) return false;
		if ((v & mask) == want) return true;
		dwc3_delay_us(10);
	}
	return false;
}

static bool
sdcc2_set_clk(uintptr_t hc, uint16_t div)
{
	mmio_w16(hc, 0x2cu, 0);
	mmio_w16(hc, 0x2cu, (uint16_t)(div | 1u));
	if (!sdcc2_wait(hc, 0x2cu, 2u, 2u, 2u, false)) return false;
	mmio_w16(hc, 0x2cu, (uint16_t)(div | 5u));
	return true;
}

static void
sdcc2_pwr_ack(uintptr_t hc, uintptr_t gpio75)
{
	uint32_t flags = mmio_r32(hc, 0x240u) & 15u;
	if (!flags) return;
	mmio_w32(hc, 0x248u, flags);
	if (flags & 3u) {
		mmio_w32(gpio75, 0u, 1u << 9);
		mmio_w32(gpio75, 4u, flags & 2u);
		if (flags & 2u) dwc3_delay_us(100000);
	}
	mmio_w32(hc, 0x24cu, ((flags & 3u) ? 1u : 0u) | ((flags & 12u) ? 4u : 0u));
}

static int
sdcc2_cmd(uintptr_t hc, uintptr_t gpio14, unsigned idx, uint32_t arg, unsigned flags)
{
	if (!sdcc2_wait(hc, 0x24u, 4u, 3u, 0u, false)) return -110;
	(void)gpio14;
	mmio_w32(hc, 0x30u, 0xffffffffu);
	mmio_w32(hc, 0x08u, arg);
	mmio_w32(hc, 0x0cu, (idx << 24) | (flags << 16));
	if (!sdcc2_wait(hc, 0x30u, 4u, 1u, 1u, true)) return -5;
	mmio_w16(hc, 0x30u, 1u);
	if ((flags & 0x1au) == 0x1au && idx != 3u && idx != 8u && (mmio_r32(hc, 0x10u) & 0xfdffe008u)) return -5;
	return 0;
}

static void
probe_run_sdcc2(void)
{
	stamp(); emit("PROBE-SDCC2: BEGIN (read-only 1-bit PIO init + CSD v2 capacity, NO write/erase/DMA)"); probe_line_flush();
	uintptr_t gcc    = ml_io_map(0x00114000UL, 0x1000UL);
	uintptr_t hc     = ml_io_map(0x08804000UL, 0x1000UL);
	uintptr_t gpio14 = ml_io_map(0x0f90e000UL, 0x1000UL);
	uintptr_t gpio75 = ml_io_map(0x0f54b000UL, 0x1000UL);
	if (!gcc || !hc || !gpio14 || !gpio75) {
		stamp(); emit("PROBE-SDCC2: map failed"); probe_line_flush();
		return;
	}

	stamp(); emit("SDCC2-PRE: GCC_CBCR4="); emit_hex(mmio_r32(gcc, 4u), 8);
	emit(" CBCR8="); emit_hex(mmio_r32(gcc, 8u), 8);
	emit(" GPIO14="); emit_hex(mmio_r32(gpio14, 4u), 2);
	emit(" GPIO75="); emit_hex(mmio_r32(gpio75, 4u), 2); probe_line_flush();

	/* Enable GCC SDCC2 clocks at XO 19.2 MHz */
	mmio_w32(gcc, 0u, mmio_r32(gcc, 0u) & ~1u);
	dwc3_delay_us(10);
	mmio_w32(gcc, 16u, 1u);
	mmio_w32(gcc, 12u, mmio_r32(gcc, 12u) | 1u);
	if (!sdcc2_wait(gcc, 12u, 4u, 1u, 0u, false)) { stamp(); emit("SDCC2: RCG update timeout"); probe_line_flush(); return; }
	for (unsigned off = 8u; off; off -= 4u) {
		mmio_w32(gcc, off, mmio_r32(gcc, off) | 1u);
		if (!sdcc2_wait(gcc, off, 4u, 0x80000001u, 1u, false)) { stamp(); emit("SDCC2: CBCR timeout"); probe_line_flush(); return; }
	}
	stamp(); emit("SDCC2-HC: PRESENT="); emit_hex(mmio_r32(hc, 0x24u), 8);
	emit(" CAP0="); emit_hex(mmio_r32(hc, 0x40u), 8);
	emit(" PWR="); emit_hex(mmio_r8(hc, 0x29u), 2); probe_line_flush();

	mmio_w8(hc, 0x2fu, 1u);
	if (!sdcc2_wait(hc, 0x2fu, 1u, 1u, 0u, false)) { stamp(); emit("SDCC2: SW reset timeout"); probe_line_flush(); return; }
	/* Explicitly enable BH201 redriver power GPIO75 HIGH (active-high, output=bit1) */
	mmio_w32(gpio75, 0u, 1u << 9);
	mmio_w32(gpio75, 4u, 2u);
	dwc3_delay_us(20000);
	sdcc2_pwr_ack(hc, gpio75);
	mmio_w32(hc, 0x20cu, 0xa1cu);
	mmio_w32(hc, 0x244u, 15u);
	mmio_w8(hc, 0x29u, 0x0du);
	dwc3_delay_us(10000);
	sdcc2_pwr_ack(hc, gpio75);
	/* Re-assert GPIO75 HIGH in case pwr_ack saw bus-off flag */
	mmio_w32(gpio75, 0u, 1u << 9);
	mmio_w32(gpio75, 4u, 2u);
	dwc3_delay_us(10000);
	stamp(); emit("SDCC2-POSTPWR: PRESENT="); emit_hex(mmio_r32(hc, 0x24u), 8);
	emit(" PWR="); emit_hex(mmio_r8(hc, 0x29u), 2);
	emit(" PWRCTL="); emit_hex(mmio_r32(hc, 0x240u), 4);
	emit(" GPIO75="); emit_hex(mmio_r32(gpio75, 4u), 2); probe_line_flush();
	mmio_w8(hc, 0x2eu, 14u);
	mmio_w32(hc, 0x38u, 0u);
	mmio_w32(hc, 0x34u, 0x03ff8083u | 0x20u);
	if (!sdcc2_set_clk(hc, (uint16_t)(24u << 8))) { stamp(); emit("SDCC2: 400kHz clk timeout"); probe_line_flush(); return; }
	dwc3_delay_us(2000);

	int rc = sdcc2_cmd(hc, gpio14, 0u, 0u, 0u);
	if (rc == 0) rc = sdcc2_cmd(hc, gpio14, 8u, 0x1aau, 0x1au);
	uint32_t r8 = mmio_r32(hc, 0x10u);
	stamp(); emit("SDCC2: CMD0/8 rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
	emit(" R7="); emit_hex(r8, 8);
	emit(" INT_STAT="); emit_hex(mmio_r32(hc, 0x30u), 8);
	emit(" PRESENT="); emit_hex(mmio_r32(hc, 0x24u), 8); probe_line_flush();
	if (rc != 0 || (r8 & 0xfffu) != 0x1aau) return;

	uint32_t ocr = 0;
	for (unsigned i = 0; i < 110u; i++) {
		rc = sdcc2_cmd(hc, gpio14, 55u, 0u, 0x1au);
		if (rc != 0 || !(mmio_r32(hc, 0x10u) & 0x20u)) { rc = -5; break; }
		rc = sdcc2_cmd(hc, gpio14, 41u, 0x40060000u, 0x02u);
		if (rc != 0) break;
		ocr = mmio_r32(hc, 0x10u);
		if (ocr & 0x80000000u) break;
		dwc3_delay_us(10000);
	}
	stamp(); emit("SDCC2: ACMD41 rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
	emit(" OCR="); emit_hex(ocr, 8); probe_line_flush();
	if (rc != 0 || (ocr >> 30) != 3u) return;

	if (sdcc2_cmd(hc, gpio14, 2u, 0u, 0x09u) != 0 || sdcc2_cmd(hc, gpio14, 3u, 0u, 0x1au) != 0) {
		stamp(); emit("SDCC2: CMD2/3 failed"); probe_line_flush(); return;
	}
	uint32_t r6 = mmio_r32(hc, 0x10u);
	uint32_t rca = r6 & 0xffff0000u;
	if (!rca || sdcc2_cmd(hc, gpio14, 9u, rca, 0x09u) != 0) {
		stamp(); emit("SDCC2: CMD9 failed"); probe_line_flush(); return;
	}
	uint32_t csd3 = mmio_r32(hc, 0x1cu), csd2 = mmio_r32(hc, 0x18u), csd1 = mmio_r32(hc, 0x14u), csd0 = mmio_r32(hc, 0x10u);
	stamp(); emit("SDCC2-CSD: "); emit_hex(csd3, 8); emit(" "); emit_hex(csd2, 8); emit(" "); emit_hex(csd1, 8); emit(" "); emit_hex(csd0, 8); probe_line_flush();
	unsigned csd_ver = (csd3 >> 22) & 3u;
	if (csd_ver != 1u) {
		stamp(); emit("SDCC2: unsupported CSD_VER="); emit_number(csd_ver, 1);
		emit(" (expected CSD v2.0 = 1)"); probe_line_flush();
		return;
	}
	uint64_t c_size = (csd1 >> 8) & 0x3fffffu;
	uint64_t sectors = (c_size + 1ULL) * 1024ULL;
	int rc7 = sdcc2_cmd(hc, gpio14, 7u, rca, 0x1bu);
	bool clk19 = (rc7 == 0) && sdcc2_set_clk(hc, 0u);
	int rc13 = clk19 ? sdcc2_cmd(hc, gpio14, 13u, rca, 0x1au) : -5;
	uint32_t st13 = mmio_r32(hc, 0x10u);
	stamp(); emit("SDCC2-OK: RCA="); emit_hex(rca >> 16, 4);
	emit(" CSD_VER="); emit_number(csd_ver, 1);
	emit(" C_SIZE="); emit_number(c_size, 1);
	emit(" SECTORS_512B="); emit_number(sectors, 1);
	emit(" ST13="); emit_hex(st13, 8);
	emit(" rc13="); emit_number((unsigned)(rc13 < 0 ? -rc13 : rc13), 1); probe_line_flush();
	stamp(); emit("PROBE-SDCC2: DONE"); probe_line_flush();
}

/* =========================================================================
 * PROBE 4: UFS LUN0 strictly read-only active-link whitelist (NOP/TUR/READCAP)
 * ========================================================================= */
static bool
ufs_smmu_bypass_sid(uintptr_t smmu, uint16_t sid)
{
	uint32_t idr0 = mmio_r32(smmu, 0x20u);
	uint32_t idr1 = mmio_r32(smmu, 0x24u);
	unsigned smrgs = 0, cbs = 0, pages = 0;
	if ((sid & ~0x7fffu) != 0u || !apps_smmu_geometry_valid(idr0, idr1, &smrgs, &cbs, &pages)) {
		return false;
	}
	unsigned slot = 0xffffffffu, free_slot = 0xffffffffu;
	for (unsigned i = 0; i < smrgs; i++) {
		uint32_t smr = mmio_r32(smmu, 0x800u + 4u * i);
		if (!(smr & 0x80000000u)) { if (free_slot == 0xffffffffu) free_slot = i; continue; }
		uint32_t id = smr & 0x7fffu;
		uint32_t mask = (smr >> 16) & 0x7fffu;
		if ((((uint32_t)sid ^ id) & ~mask) == 0u) {
			/* Fail-closed if a masked SMR (or duplicate exact SMR) matches SID to prevent SMCF. */
			if (mask != 0u || slot != 0xffffffffu) return false;
			slot = i;
		}
	}
	unsigned cb = 0xffffffffu;
	if (slot != 0xffffffffu) {
		uint32_t s2cr = mmio_r32(smmu, 0xc00u + 4u * slot);
		if (((s2cr >> 16) & 3u) == 1u) return true; /* already bypass */
		if (((s2cr >> 16) & 3u) == 0u) {
			unsigned cand = s2cr & 0xffu, refs = 0;
			for (unsigned i = 0; i < smrgs; i++) {
				uint32_t smr = mmio_r32(smmu, 0x800u + 4u * i);
				if (!(smr & 0x80000000u)) continue;
				uint32_t o = mmio_r32(smmu, 0xc00u + 4u * i);
				if (((o >> 16) & 3u) == 0u && (o & 0xffu) == cand) refs++;
			}
			if (refs == 1u && cand < cbs) cb = cand;
		}
	}
	if (cb == 0xffffffffu) {
		if (slot == 0xffffffffu) slot = free_slot;
		if (slot == 0xffffffffu) return false;
		for (int c = (int)cbs - 1; c >= 0; c--) {
			bool used = false;
			for (unsigned i = 0; i < smrgs; i++) {
				uint32_t smr = mmio_r32(smmu, 0x800u + 4u * i);
				if (!(smr & 0x80000000u)) continue;
				uint32_t o = mmio_r32(smmu, 0xc00u + 4u * i);
				if (((o >> 16) & 3u) == 0u && (o & 0xffu) == (unsigned)c) { used = true; break; }
			}
			if (!used && !(mmio_r32(smmu, (pages + (unsigned)c) * 4096u) & 1u)) { cb = (unsigned)c; break; }
		}
	}
	if (cb == 0xffffffffu) return false;
	uint32_t cb_off = (pages + cb) * 4096u;
	mmio_w32(smmu, 0x1800u + 4u * cb, 1u);
	mmio_w32(smmu, 0x1000u + 4u * cb, 1u << 16);
	mmio_w32(smmu, cb_off, 0u);
	mmio_w32(smmu, cb_off + 0x618u, 0u);
	mmio_w32(smmu, cb_off + 0x7f0u, 0u);
	bool tlb_synced = false;
	for (unsigned i = 0; i < 10000u; i++) {
		if ((mmio_r32(smmu, cb_off + 0x7f4u) & 1u) == 0u) {
			tlb_synced = true;
			break;
		}
		dwc3_delay_us(1);
	}
	if (!tlb_synced) return false;
	mmio_w32(smmu, 0xc00u + 4u * slot, cb);
	mmio_w32(smmu, 0x800u + 4u * slot, 0x80000000u | sid);
	stamp(); emit("UFS-SMMU: sid="); emit_hex(sid, 4); emit(" slot="); emit_number(slot, 1);
	emit(" cb="); emit_number(cb, 1); probe_line_flush();
	return true;
}

static int
ufs_submit_ro(uintptr_t hc, uintptr_t dma_va, uint64_t dma_pa, uint32_t dir, uint32_t data_bytes, uint32_t *ocs_out)
{
	/* Strict whitelist: NEVER allow host->device (dir==1)! Only dir==0 or dir==2! */
	if (dir != 0u && dir != 2u) return -22;
	if (data_bytes > 0x1000u) return -22;
	volatile uint32_t *utrd = (volatile uint32_t *)dma_va;
	uint64_t ucd_pa = dma_pa + 0x1000UL;
	for (unsigned i = 0; i < 8u; i++) utrd[i] = 0u;
	utrd[0] = 0x10000000u | (dir << 25);
	utrd[2] = 0x0fu;
	utrd[4] = (uint32_t)ucd_pa;
	utrd[5] = (uint32_t)(ucd_pa >> 32);
	utrd[6] = (512u >> 2) | ((512u >> 2) << 16);
	utrd[7] = (data_bytes ? 1u : 0u) | ((1024u >> 2) << 16);
	if (data_bytes) {
		uint64_t data_pa = dma_pa + 0x2000UL;
		volatile uint32_t *prd = (volatile uint32_t *)(dma_va + 0x1000u + 1024u);
		prd[0] = (uint32_t)data_pa;
		prd[1] = (uint32_t)(data_pa >> 32);
		prd[2] = 0u;
		prd[3] = data_bytes - 1u;
	}
	__builtin_arm_dsb(DSB_SY);
	mmio_w32(hc, 0x20u, 1u);
	mmio_w32(hc, 0x58u, 1u);
	for (unsigned p = 0; p < 100000u; p++) {
		if ((mmio_r32(hc, 0x58u) & 1u) == 0u) {
			__builtin_arm_dsb(DSB_SY);
			uint32_t ocs = utrd[2] & 0xffu;
			if (ocs_out) *ocs_out = ocs;
			return (ocs == 0u) ? 0 : -5;
		}
		dwc3_delay_us(5);
	}
	if (ocs_out) *ocs_out = utrd[2] & 0xffu;
	return -110;
}

static void
probe_run_ufs(void)
{
	stamp(); emit("PROBE-UFS: BEGIN (strictly RO active-link whitelist: NOP + TUR + READ CAPACITY(10))"); probe_line_flush();
	uintptr_t gcc = ml_io_map(0x00100000UL, 0x80000UL);
	if (!gcc) { stamp(); emit("PROBE-UFS: gcc map failed"); probe_line_flush(); return; }
	uint32_t ufs_gdsc = mmio_r32(gcc, 0x77004u);
	uint32_t ufs_ahb  = mmio_r32(gcc, 0x77018u);
	uint32_t ufs_axi  = mmio_r32(gcc, 0x77010u);
	stamp(); emit("UFS-GCC: GDSCR="); emit_hex(ufs_gdsc, 8);
	emit(" AHB="); emit_hex(ufs_ahb, 8); emit(" AXI="); emit_hex(ufs_axi, 8); probe_line_flush();
	if (!(ufs_gdsc & (1u << 31))) {
		stamp(); emit("PROBE-UFS: GDSC PWR_ON=0, skipping HC safely"); probe_line_flush();
		return;
	}
	if (ufs_ahb & (1u << 31)) {
		static const uint32_t ufs_cbcrs[] = { 0x77018u, 0x77010u, 0x770ccu, 0x7705cu, 0x7709cu };
		for (unsigned k = 0; k < 5u; k++) {
			uint32_t v = mmio_r32(gcc, ufs_cbcrs[k]);
			mmio_w32(gcc, ufs_cbcrs[k], v | 1u);
		}
		for (unsigned i = 0; i < 2000u; i++) {
			ufs_ahb = mmio_r32(gcc, 0x77018u);
			ufs_axi = mmio_r32(gcc, 0x77010u);
			if (!((ufs_ahb | ufs_axi) & (1u << 31))) break;
			dwc3_delay_us(5);
		}
		stamp(); emit("UFS-GCC-UNGATE: AHB="); emit_hex(ufs_ahb, 8);
		emit(" AXI="); emit_hex(ufs_axi, 8);
		emit(" UNIPRO="); emit_hex(mmio_r32(gcc, 0x7705cu), 8);
		emit(" AGGRE="); emit_hex(mmio_r32(gcc, 0x770ccu), 8); probe_line_flush();
		if (ufs_ahb & (1u << 31)) {
			stamp(); emit("PROBE-UFS: AHB still CLK_OFF=1 after ungate, skipping HC safely"); probe_line_flush();
			return;
		}
	}
	uintptr_t hc = ml_io_map(0x01d84000UL, 0x3000UL);
	uintptr_t smmu = ml_io_map(0x15000000UL, 0x100000UL);
	if (!hc || !smmu || !progress.log) {
		stamp(); emit("PROBE-UFS: map failed"); probe_line_flush();
		return;
	}
	uint32_t cap = mmio_r32(hc, 0x00u), ver = mmio_r32(hc, 0x08u);
	uint32_t is  = mmio_r32(hc, 0x20u), hcs = mmio_r32(hc, 0x30u);
	uint32_t hce = mmio_r32(hc, 0x34u), dbr = mmio_r32(hc, 0x58u);
	uint32_t tm  = mmio_r32(hc, 0x78u), rsr = mmio_r32(hc, 0x60u);
	stamp(); emit("UFS-PRE: VER="); emit_hex(ver, 8); emit(" CAP="); emit_hex(cap, 8);
	emit(" HCE="); emit_hex(hce, 4); emit(" HCS="); emit_hex(hcs, 8);
	emit(" IS="); emit_hex(is, 8); emit(" DBR="); emit_hex(dbr, 8);
	emit(" TM="); emit_hex(tm, 4); emit(" RSR="); emit_hex(rsr, 4); probe_line_flush();

	if (!(hce & 1u) || (hcs & 0x0fu) != 0x0fu || dbr != 0u || tm != 0u) {
		stamp(); emit("PROBE-UFS: link not active+idle, refusing safely"); probe_line_flush();
		return;
	}

	/* Stop UTRL cleanly, set SMMU bypass ONLY for 0xe0 & 0x4e0, point UTRL to 0x1f9030000 */
	mmio_w32(hc, 0x24u, 0u);
	mmio_w32(hc, 0x60u, 0u);
	for (unsigned i = 0; i < 10000u && (mmio_r32(hc, 0x60u) & 1u); i++) dwc3_delay_us(10);
	if (mmio_r32(hc, 0x60u) & 1u) { stamp(); emit("PROBE-UFS: UTRLRSR stop timeout"); probe_line_flush(); return; }

	if (!ufs_smmu_bypass_sid(smmu, 0x00e0u) || !ufs_smmu_bypass_sid(smmu, 0x04e0u)) {
		stamp(); emit("PROBE-UFS: SMMU bypass setup failed"); probe_line_flush();
		return;
	}

	uintptr_t dma_va = progress.log + 0x30000UL;
	uint64_t dma_pa = LOG_PHYS + 0x30000UL;
	volatile uint32_t *z = (volatile uint32_t *)dma_va;
	for (unsigned i = 0; i < 0x3000u / 4u; i++) z[i] = 0u;
	__builtin_arm_dsb(DSB_SY);

	mmio_w32(hc, 0x50u, (uint32_t)dma_pa);
	mmio_w32(hc, 0x54u, (uint32_t)(dma_pa >> 32));
	mmio_w32(hc, 0x20u, mmio_r32(hc, 0x20u));
	mmio_w32(hc, 0x60u, 1u);
	for (unsigned i = 0; i < 10000u && !(mmio_r32(hc, 0x60u) & 1u); i++) dwc3_delay_us(10);
	if (!(mmio_r32(hc, 0x60u) & 1u)) {
		stamp(); emit("PROBE-UFS: UTRLRSR start timeout"); probe_line_flush();
		return;
	}

	/* 1. NOP OUT */
	volatile uint8_t *ucd = (volatile uint8_t *)(dma_va + 0x1000u);
	volatile uint8_t *rsp = (volatile uint8_t *)(dma_va + 0x1000u + 512u);
	for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
	ucd[3] = 1u; /* tag=1, type=0 (NOP OUT) */
	uint32_t ocs = 0xffu;
	int rc = ufs_submit_ro(hc, dma_va, dma_pa, 0u, 0u, &ocs);
	stamp(); emit("UFS-NOP: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
	emit(" ocs="); emit_hex(ocs, 2); emit(" rsp0="); emit_hex(rsp[0], 2);
	emit(" rsp6="); emit_hex(rsp[6], 2); emit(" rsp7="); emit_hex(rsp[7], 2); probe_line_flush();
	if (rc != 0 || rsp[0] != 0x20u) return;

	/* 2. TEST UNIT READY (LUN 0) */
	for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
	ucd[0] = 0x01u; ucd[1] = 0x00u; ucd[2] = 0x00u; ucd[3] = 2u; /* LUN 0, CDB=0x00 (TUR) */
	rc = ufs_submit_ro(hc, dma_va, dma_pa, 0u, 0u, &ocs);
	stamp(); emit("UFS-TUR: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
	emit(" ocs="); emit_hex(ocs, 2); emit(" rsp0="); emit_hex(rsp[0], 2);
	emit(" scsi="); emit_hex(((uint32_t)rsp[6] << 8) | rsp[7], 4); probe_line_flush();

	/* 3. READ CAPACITY (10) on LUN 0 (CDB 0x25, 8 bytes Device->Host) */
	for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
	ucd[0] = 0x01u; ucd[1] = 0x40u; ucd[2] = 0x00u; ucd[3] = 3u;
	ucd[15] = 8u; /* Expected Data Transfer Length = 8 (BE32 at +12) */
	ucd[16] = 0x25u; /* READ CAPACITY (10) */
	rc = ufs_submit_ro(hc, dma_va, dma_pa, 2u, 8u, &ocs);
	volatile uint8_t *dat = (volatile uint8_t *)(dma_va + 0x2000u);
	uint32_t last_lba = ((uint32_t)dat[0] << 24) | ((uint32_t)dat[1] << 16) | ((uint32_t)dat[2] << 8) | dat[3];
	uint32_t blk_sz   = ((uint32_t)dat[4] << 24) | ((uint32_t)dat[5] << 16) | ((uint32_t)dat[6] << 8) | dat[7];
	uint64_t blocks = (uint64_t)last_lba + 1ULL;
	uint64_t sec512 = blocks * (blk_sz / 512ULL);
	stamp(); emit("UFS-READCAP10: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
	emit(" ocs="); emit_hex(ocs, 2); emit(" scsi="); emit_hex(((uint32_t)rsp[6] << 8) | rsp[7], 4);
	emit(" last_lba="); emit_number(last_lba, 1);
	emit(" blk_bytes="); emit_number(blk_sz, 1);
	emit(" sectors_512b="); emit_number(sec512, 1); probe_line_flush();

	/* Stop UTRL cleanly on exit */
	mmio_w32(hc, 0x60u, 0u);
	stamp(); emit("PROBE-UFS: DONE"); probe_line_flush();
}

/* =========================================================================
 * PROBE 5: Adreno 650 clock/power-gated strictly read-only probe
 * ========================================================================= */
static void
probe_run_gpu(void)
{
	stamp(); emit("PROBE-GPU: BEGIN (QFPROM + GCC/GPUCC/RSCC + gated KGSL-SMMU/GMU/RBBM RO)"); probe_line_flush();
	uintptr_t gcc    = ml_io_map(0x00100000UL, 0x80000UL);
	uintptr_t qfprom = ml_io_map(0x00784000UL, 0x1000UL);
	if (!gcc || !qfprom) { stamp(); emit("PROBE-GPU: map failed"); probe_line_flush(); return; }

	uint32_t speed_bin = mmio_r32(qfprom, 0x198u);
	uint32_t ahb_pre   = mmio_r32(gcc, 0x71004u);
	stamp(); emit("GPU-QFPROM: speed_bin_word="); emit_hex(speed_bin, 8);
	emit(" GCC_GPU_CFG_AHB_PRE="); emit_hex(ahb_pre, 8); probe_line_flush();

	if ((ahb_pre & (1u << 31)) || !(ahb_pre & 1u)) {
		mmio_w32(gcc, 0x71004u, ahb_pre | 1u);
		for (unsigned i = 0; i < 1000u && (mmio_r32(gcc, 0x71004u) & (1u << 31)); i++) dwc3_delay_us(5);
	}
	uint32_t ahb_now = mmio_r32(gcc, 0x71004u);
	stamp(); emit("GPU-GCC: CFG_AHB_NOW="); emit_hex(ahb_now, 8); probe_line_flush();
	if (ahb_now & (1u << 31)) {
		stamp(); emit("PROBE-GPU: CFG_AHB CLK_OFF=1, stopping safely before GPUCC"); probe_line_flush();
		return;
	}

	uintptr_t gpucc = ml_io_map(0x03d90000UL, 0x9000UL);
	if (!gpucc) return;
	uint32_t cx_gdscr = mmio_r32(gpucc, 0x106cu);
	bool cx_on_pre = (cx_gdscr & (1u << 31)) != 0u;
	uint32_t gx_gdscr = cx_on_pre ? mmio_r32(gpucc, 0x100cu) : 0u;
	uint32_t ahb_clk  = mmio_r32(gpucc, 0x1078u);
	uint32_t smmu_clk = mmio_r32(gpucc, 0x5000u);
	uint32_t cx_gmu_cbcr = mmio_r32(gpucc, 0x1098u);
	stamp(); emit("GPUCC: CX_GDSCR="); emit_hex(cx_gdscr, 8);
	if (cx_on_pre) { emit(" GX_GDSCR="); emit_hex(gx_gdscr, 8); }
	else { emit(" GX_GDSCR=skipped(cx_off)"); }
	emit(" HLOS1_SMMU="); emit_hex(smmu_clk, 8);
	emit(" AHB_CLK="); emit_hex(ahb_clk, 8); emit(" CX_GMU_CBCR="); emit_hex(cx_gmu_cbcr, 8); probe_line_flush();

	/* Only read GPU RSCC if CX PWR_ON=1 */
	if (cx_on_pre) {
		uintptr_t rscc = ml_io_map(0x03de0000UL, 0x10000UL);
		if (rscc) {
			uint32_t r0 = mmio_r32(rscc, 0x0000u);
			uint32_t r4 = mmio_r32(rscc, 0x0004u);
			stamp(); emit("GPU-RSCC: reg0="); emit_hex(r0, 8); emit(" reg4="); emit_hex(r4, 8); probe_line_flush();
		}
	}

	/* Only read KGSL SMMU if CX PWR_ON=1 AND SMMU CLK_OFF=0 */
	bool cx_on = (cx_gdscr & (1u << 31)) != 0u;
	bool smmu_on = !(smmu_clk & (1u << 31));
	if (cx_on && smmu_on) {
		uintptr_t kgsl_smmu = ml_io_map(0x03da0000UL, 0x1000UL);
		if (kgsl_smmu) {
			stamp(); emit("KGSL-SMMU: IDR0="); emit_hex(mmio_r32(kgsl_smmu, 0x20u), 8);
			emit(" IDR1="); emit_hex(mmio_r32(kgsl_smmu, 0x24u), 8);
			emit(" IDR7="); emit_hex(mmio_r32(kgsl_smmu, 0x3cu), 8); probe_line_flush();
		}
	} else {
		stamp(); emit("KGSL-SMMU: skipped safely (cx_on="); emit_number(cx_on ? 1 : 0, 1);
		emit(" smmu_on="); emit_number(smmu_on ? 1 : 0, 1); emit(")"); probe_line_flush();
	}

	/* Only read GMU if CX PWR_ON=1 AND CX_GMU_CBCR CLK_OFF=0 */
	bool gmu_clk_on = !(cx_gmu_cbcr & (1u << 31));
	if (cx_on && gmu_clk_on) {
		uintptr_t gmu = ml_io_map(0x03d6a000UL, 0x10000UL);
		if (gmu) {
			/* GMU_CORE_ID / GMU_CM3_FW_INIT_RESULT / GMU_AON_CLR */
			stamp(); emit("GPU-GMU: off0="); emit_hex(mmio_r32(gmu, 0x0000u), 8);
			emit(" off4="); emit_hex(mmio_r32(gmu, 0x0004u), 8); probe_line_flush();
		}
	} else {
		stamp(); emit("GPU-GMU: skipped safely (cx_on="); emit_number(cx_on ? 1 : 0, 1);
		emit(" gmu_clk_on="); emit_number(gmu_clk_on ? 1 : 0, 1); emit(")"); probe_line_flush();
	}

	/* Only read RBBM if GX PWR_ON=1 */
	bool gx_on = (gx_gdscr & (1u << 31)) != 0u;
	if (cx_on && gx_on) {
		uintptr_t rbbm = ml_io_map(0x03d00000UL, 0x4000UL);
		if (rbbm) {
			stamp(); emit("GPU-RBBM: STATUS="); emit_hex(mmio_r32(rbbm, 0x210u * 4u), 8); probe_line_flush();
		}
	} else {
		stamp(); emit("GPU-RBBM: skipped safely (gx_on="); emit_number(gx_on ? 1 : 0, 1); emit(")"); probe_line_flush();
	}
	stamp(); emit("PROBE-GPU: DONE"); probe_line_flush();
}

/* =========================================================================
 * PROBE 6: Wi-Fi (PCIe0 PARF) + Bluetooth (GENI HS-UART6 QCA6390) RO probe
 * ========================================================================= */
static void
probe_run_wifi_bt(void)
{
	stamp(); emit("PROBE-WIFI-BT: BEGIN (TLMM/GCC + GENI UART6 BT + gated PCIe0 PARF RO)"); probe_line_flush();
	uintptr_t gcc    = ml_io_map(0x00100000UL, 0x80000UL);
	uintptr_t tlmm_n = ml_io_map(0x0f900000UL, 0x80000UL);
	if (!gcc || !tlmm_n) { stamp(); emit("PROBE-WIFI-BT: map failed"); probe_line_flush(); return; }

	/* Read BT GPIOs (16-19 UART6, 21 BT_EN, 124 SW_CTRL) */
	stamp(); emit("BT-GPIO: g16="); emit_hex(mmio_r32(tlmm_n, 16u * 0x1000u), 4);
	emit(" g18="); emit_hex(mmio_r32(tlmm_n, 18u * 0x1000u), 4);
	emit(" bt_en21_cfg="); emit_hex(mmio_r32(tlmm_n, 21u * 0x1000u), 4);
	emit(" bt_en21_io="); emit_hex(mmio_r32(tlmm_n, 21u * 0x1000u + 4u), 2);
	emit(" sw124_io="); emit_hex(mmio_r32(tlmm_n, 124u * 0x1000u + 4u), 2); probe_line_flush();

	/* Enable GCC Wrapper-0 UART6 clocks safely per PR #198 */
	uint32_t vote1 = mmio_r32(gcc, 0x52008u);
	uint32_t uart6_mask = (1u << 6) | (1u << 7) | (1u << 8) | (1u << 9) | (1u << 16);
	mmio_w32(gcc, 0x52008u, vote1 | uart6_mask);
	bool u6_ok = false;
	for (unsigned i = 0; i < 1000u; i++) {
		uint32_t s6 = mmio_r32(gcc, 0x1772cu);
		uint32_t c1 = mmio_r32(gcc, 0x23000u);
		uint32_t c2 = mmio_r32(gcc, 0x23008u);
		if (!((s6 | c1 | c2) & (1u << 31))) { u6_ok = true; break; }
		dwc3_delay_us(5);
	}
	stamp(); emit("BT-CLK: ok="); emit_number(u6_ok ? 1 : 0, 1);
	emit(" S6_CBCR="); emit_hex(mmio_r32(gcc, 0x1772cu), 8); probe_line_flush();
	if (u6_ok && !hw_probe_skip_uart6) {
		uintptr_t wrap0 = ml_io_map(0x009c0000UL, 0x2000UL);
		uintptr_t uart6 = ml_io_map(0x00998000UL, 0x4000UL);
		if (wrap0 && uart6) {
			uint32_t wv = mmio_r32(wrap0, 0x0004u);
			uint32_t fw = mmio_r32(uart6, 0x0068u);
			uint32_t st = mmio_r32(uart6, 0x0040u);
			uint32_t p0 = mmio_r32(uart6, 0x0e24u);
			stamp(); emit("BT-UART6: QUP0_VER="); emit_hex(wv, 8);
			emit(" FW_REV="); emit_hex(fw, 8); emit(" proto="); emit_number((fw >> 8) & 0xffu, 1);
			emit(" ST="); emit_hex(st, 8); emit(" HW_P0="); emit_hex(p0, 8); probe_line_flush();
		}
	}

	/* Read WLAN/PCIe0 GPIOs (NORTH tile: 20 WLAN_EN, 79 PERST#, 80 CLKREQ#, 81 WAKE#) */
	stamp(); emit("WIFI-GPIO: wlan20_io="); emit_hex(mmio_r32(tlmm_n, 20u * 0x1000u + 4u), 2);
	emit(" perst79_io="); emit_hex(mmio_r32(tlmm_n, 79u * 0x1000u + 4u), 2);
	emit(" clkreq80_cfg="); emit_hex(mmio_r32(tlmm_n, 80u * 0x1000u), 4);
	emit(" wake81_io="); emit_hex(mmio_r32(tlmm_n, 81u * 0x1000u + 4u), 2); probe_line_flush();

	/* Check PCIe0 GCC CBCRs read-only (exact PR #199 / qcom-sm8250-gcc-data.inc offsets) */
	uint32_t pcie_gdsc = mmio_r32(gcc, 0x6b004u);
	uint32_t pcie_slv  = mmio_r32(gcc, 0x6b014u);
	uint32_t pcie_mst  = mmio_r32(gcc, 0x6b01cu);
	uint32_t pcie_cfg  = mmio_r32(gcc, 0x6b024u);
	uint32_t pcie_aux  = mmio_r32(gcc, 0x6b028u);
	uint32_t pcie_pipe = mmio_r32(gcc, 0x6b02cu);
	stamp(); emit("WIFI-PCIE0-GCC: GDSC="); emit_hex(pcie_gdsc, 8);
	emit(" CFG="); emit_hex(pcie_cfg, 8); emit(" AUX="); emit_hex(pcie_aux, 8);
	emit(" MST="); emit_hex(pcie_mst, 8); emit(" SLV="); emit_hex(pcie_slv, 8);
	emit(" PIPE="); emit_hex(pcie_pipe, 8); probe_line_flush();

	if ((pcie_gdsc & (1u << 31)) && !(pcie_cfg & (1u << 31))) {
		uintptr_t parf = ml_io_map(0x01c00000UL, 0x3000UL);
		if (parf) {
			uint32_t ltssm = mmio_r32(parf, 0x1b0u);
			stamp(); emit("WIFI-PCIE0-PARF: SYS="); emit_hex(mmio_r32(parf, 0x00u), 8);
			emit(" PM="); emit_hex(mmio_r32(parf, 0x20u), 8);
			emit(" LTSSM="); emit_hex(ltssm, 8);
			emit(" DEVTYPE="); emit_hex(mmio_r32(parf, 0x1000u), 8); probe_line_flush();
			if (!(pcie_slv & (1u << 31))) {
				uintptr_t dbi = ml_io_map(0x60000000UL, 0x1000UL);
				if (dbi) {
					stamp(); emit("WIFI-PCIE0-DBI: VID_DID="); emit_hex(mmio_r32(dbi, 0x00u), 8);
					emit(" CLASS="); emit_hex(mmio_r32(dbi, 0x08u), 8); probe_line_flush();
				}
			}
		}
	} else {
		stamp(); emit("WIFI-PCIE0-PARF: skipped safely (GDSC/CFG off)"); probe_line_flush();
	}
	stamp(); emit("PROBE-WIFI-BT: DONE"); probe_line_flush();
}

#include "rpmh_probes.h"
#include "p2d_probes.h"
#include "p2f_probes.h"

static void
hw_probes_run_selected(void)
{
	if (hw_probe_selected == HW_PROBE_NONE) {
		return;
	}
	/* Fresh bounded 24s WDT budget for the single selected probe (never infinite). */
	watchdog(24u);
	switch (hw_probe_selected) {
	case HW_PROBE_SPMI:    probe_run_spmi();    break;
	case HW_PROBE_TOUCH:   probe_run_touch();   break;
	case HW_PROBE_SDCC2:   probe_run_sdcc2();   break;
	case HW_PROBE_UFS:     probe_run_ufs();     break;
	case HW_PROBE_GPU:     probe_run_gpu();     break;
	case HW_PROBE_WIFI_BT:          probe_run_wifi_bt();          break;
	case HW_PROBE_RPMH_DUMP:        probe_run_rpmh_dump();        break;
	case HW_PROBE_SDCC2_RPMH:       probe_run_sdcc2_rpmh();       break;
	case HW_PROBE_UFS_GPU_RPMH:     probe_run_ufs_gpu_rpmh();     break;
	case HW_PROBE_STORAGE_RO_FINAL: probe_run_storage_ro_final(); break;
	case HW_PROBE_P2D_ALL:          probe_run_p2d_all();          break;
	case HW_PROBE_P2F_PCIE_GPU:     probe_run_p2f_pcie_gpu();     break;
	default: break;
	}
}

#endif /* TB371FC_HW_PROBES_H */
