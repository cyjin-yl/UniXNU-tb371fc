// SPDX-License-Identifier: BSD-2-Clause-Patent
/*
 * Phase 2C: Clean-room SM8250 cmd-db + Apps RSC DRV2 RPMh active-set client
 * and real-silicon verification probes (boot-arg gated, bounded WDT).
 *
 * Physical addresses verified directly from sm8250-lenovo-tb371fc.dtb:
 *   - qcom,cmd-db   : 0x80860000 (size 0x20000, no-map)
 *   - apps_rsc DRV2 : 0x18220000 (size 0x10000, qcom,drv-id=2, tcs-offset=0xd00)
 */
#ifndef TB371FC_RPMH_PROBES_H
#define TB371FC_RPMH_PROBES_H

#include <stdint.h>
#include <stdbool.h>

#define SM8250_CMD_DB_PA          0x80860000UL
#define SM8250_CMD_DB_SIZE        0x20000u
#define SM8250_CMD_DB_MAGIC       0x0c0330dbu
#define SM8250_CMD_DB_DATA_OFF    144u
#define SM8250_CMD_DB_SLV_ARC     3u
#define SM8250_CMD_DB_SLV_VRM     4u

#define SM8250_APPS_RSC_DRV2_PA   0x18220000UL
#define SM8250_APPS_RSC_DRV2_SIZE 0x10000u
#define SM8250_RSC_TCS_BASE       0x0d00u
#define SM8250_RSC_TCS_STRIDE     0x02a0u
#define SM8250_RSC_CMD_BASE       0x0030u
#define SM8250_RSC_CMD_STRIDE     0x0014u

#define SM8250_RSC_AMC_ENABLE     (1u << 16)
#define SM8250_RSC_AMC_TRIGGER    (1u << 24)
#define SM8250_RSC_MSG_WRITE8     0x00010108u /* MSG_WRITE | MSG_RESPONSE | len=8 */
#define SM8250_RSC_MSG_READ8      0x00000108u /* MSG_RESPONSE | len=8 */

struct cmd_db_res {
	uint32_t addr;
	uint16_t slv_id;
	uint16_t aux_len;
	uint32_t aux_off;
};

static inline uint16_t
cdb_le16(uintptr_t base, uint32_t off)
{
	uint32_t b0 = *(volatile uint8_t *)(base + off);
	uint32_t b1 = *(volatile uint8_t *)(base + off + 1u);
	return (uint16_t)(b0 | (b1 << 8));
}

static inline uint32_t
cdb_le32(uintptr_t base, uint32_t off)
{
	return (uint32_t)cdb_le16(base, off) | ((uint32_t)cdb_le16(base, off + 2u) << 16);
}

static bool
cdb_name_eq(uintptr_t entry, const char *name)
{
	for (unsigned k = 0; k < 8u; k++) {
		uint8_t c = *(volatile uint8_t *)(entry + k);
		uint8_t n = (uint8_t)name[k];
		if (c != n) return false;
		if (n == 0u) return true;
	}
	return name[8] == '\0';
}

static bool
cmd_db_lookup_slv(uintptr_t db, const char *name, uint16_t want_slv, struct cmd_db_res *out)
{
	if (!db || !name || name[0] == '\0' || cdb_le32(db, 4u) != SM8250_CMD_DB_MAGIC) return false;
	for (unsigned s = 0; s < 8u; s++) {
		uint32_t ho = 8u + s * 16u;
		uint16_t slv = cdb_le16(db, ho);
		uint16_t hdr_off = cdb_le16(db, ho + 2u);
		uint16_t dat_off = cdb_le16(db, ho + 4u);
		uint16_t cnt = cdb_le16(db, ho + 6u);
		if (!slv) break;
		uint32_t base = SM8250_CMD_DB_DATA_OFF + (uint32_t)hdr_off;
		if (base > SM8250_CMD_DB_SIZE || (uint32_t)cnt * 24u > SM8250_CMD_DB_SIZE - base) return false;
		if (want_slv != 0u && slv != want_slv) continue;
		for (uint32_t i = 0; i < cnt; i++) {
			uint32_t eo = base + i * 24u;
			if (!cdb_name_eq(db + eo, name)) continue;
			uint32_t addr = cdb_le32(db, eo + 16u);
			uint16_t len  = cdb_le16(db, eo + 20u);
			uint16_t aoff = cdb_le16(db, eo + 22u);
			uint32_t abs_aux = SM8250_CMD_DB_DATA_OFF + (uint32_t)dat_off + (uint32_t)aoff;
			if (addr == 0u || abs_aux > SM8250_CMD_DB_SIZE || (uint32_t)len > SM8250_CMD_DB_SIZE - abs_aux) return false;
			if (out) {
				out->addr = addr;
				out->slv_id = slv;
				out->aux_len = len;
				out->aux_off = abs_aux;
			}
			return true;
		}
	}
	return false;
}

static bool
cmd_db_lookup(uintptr_t db, const char *name, struct cmd_db_res *out)
{
	return cmd_db_lookup_slv(db, name, 0u, out);
}

/*
 * Bounded single-command active-set AMC submission on Apps RSC DRV2 TCS0/1.
 * Strictly checks TCS idle before writing and clears IRQ/CONTROL on exit.
 */
static int
rpmh_drv2_amc_cmd(uintptr_t rsc, uint32_t msgid, uint32_t addr, uint32_t data, uint32_t *resp_out)
{
	if (!rsc) return -22;
	/* Pick first idle active-set TCS (0 or 1) */
	unsigned tcs = 0xffu;
	for (unsigned t = 0; t < 2u; t++) {
		uint32_t tb = SM8250_RSC_TCS_BASE + t * SM8250_RSC_TCS_STRIDE;
		if ((mmio_r32(rsc, tb + 0x18u) & 1u) != 0u) {
			tcs = t;
			break;
		}
	}
	if (tcs == 0xffu) return -16; /* EBUSY */

	uint32_t tb = SM8250_RSC_TCS_BASE + tcs * SM8250_RSC_TCS_STRIDE;
	uint32_t bit = 1u << tcs;

	/* Clear prior completion IRQ for this TCS and enable it in status */
	mmio_w32(rsc, SM8250_RSC_TCS_BASE + 0x08u, bit);
	uint32_t irq_en = mmio_r32(rsc, SM8250_RSC_TCS_BASE + 0x00u);
	mmio_w32(rsc, SM8250_RSC_TCS_BASE + 0x00u, irq_en | bit);

	/* Program command 0 */
	mmio_w32(rsc, tb + 0x14u, SM8250_RSC_AMC_ENABLE); /* AMC mode, trigger=0 */
	mmio_w32(rsc, tb + 0x10u, 1u);                    /* WAIT_FOR_CMPL cmd0 */
	mmio_w32(rsc, tb + SM8250_RSC_CMD_BASE + 0x00u, msgid);
	mmio_w32(rsc, tb + SM8250_RSC_CMD_BASE + 0x04u, addr);
	mmio_w32(rsc, tb + SM8250_RSC_CMD_BASE + 0x08u, data);
	mmio_w32(rsc, tb + 0x1cu, 1u);                    /* CMD_ENABLE = bit 0 */
	/* Trigger AMC */
	mmio_w32(rsc, tb + 0x14u, SM8250_RSC_AMC_ENABLE | SM8250_RSC_AMC_TRIGGER);

	for (unsigned poll = 0; poll < 50000u; poll++) {
		uint32_t st  = mmio_r32(rsc, tb + 0x18u);
		uint32_t irq = mmio_r32(rsc, SM8250_RSC_TCS_BASE + 0x04u);
		if ((st & 1u) != 0u && (irq & bit)) {
			if (resp_out) {
				*resp_out = mmio_r32(rsc, tb + SM8250_RSC_CMD_BASE + 0x10u);
			}
			mmio_w32(rsc, SM8250_RSC_TCS_BASE + 0x08u, bit);
			mmio_w32(rsc, tb + 0x1cu, 0u);
			mmio_w32(rsc, tb + 0x14u, 0u);
			return 0;
		}
		dwc3_delay_us(2);
	}
	/* Clean up on timeout */
	mmio_w32(rsc, SM8250_RSC_TCS_BASE + 0x08u, bit);
	mmio_w32(rsc, tb + 0x1cu, 0u);
	mmio_w32(rsc, tb + 0x14u, 0u);
	return -110;
}

static int
rpmh_vrm_enable_mv(uintptr_t rsc, uint32_t vrm_addr, uint32_t mv, uint32_t mode)
{
	if (!rsc || vrm_addr == 0u) return -22;
	int rc;
	rc = rpmh_drv2_amc_cmd(rsc, SM8250_RSC_MSG_WRITE8, vrm_addr + 0x0u, mv, NULL);
	if (rc != 0) return rc;
	rc = rpmh_drv2_amc_cmd(rsc, SM8250_RSC_MSG_WRITE8, vrm_addr + 0x8u, mode, NULL);
	if (rc != 0) return rc;
	rc = rpmh_drv2_amc_cmd(rsc, SM8250_RSC_MSG_WRITE8, vrm_addr + 0x4u, 1u, NULL);
	return rc;
}

/* =========================================================================
 * Phase 2C Run A: 100% READ-ONLY cmd-db + Apps RSC DRV2 TCS Audit
 * ========================================================================= */
static void
probe_run_rpmh_dump(void)
{
	stamp(); emit("PROBE-RPMH-DUMP: BEGIN (100% RO cmd-db@0x80860000 + apps_rsc DRV2@0x18220000)"); probe_line_flush();

	uintptr_t db = ml_io_map(SM8250_CMD_DB_PA, SM8250_CMD_DB_SIZE);
	if (!db) {
		stamp(); emit("CMD-DB: ml_io_map failed"); probe_line_flush();
	} else {
		uint32_t ver   = cdb_le32(db, 0u);
		uint32_t magic = cdb_le32(db, 4u);
		stamp(); emit("CMD-DB: ver="); emit_hex(ver, 8); emit(" magic="); emit_hex(magic, 8);
		emit((magic == SM8250_CMD_DB_MAGIC) ? " (VALID)" : " (INVALID)"); probe_line_flush();

		if (magic == SM8250_CMD_DB_MAGIC) {
			for (unsigned s = 0; s < 8u; s++) {
				uint32_t ho = 8u + s * 16u;
				uint16_t slv = cdb_le16(db, ho);
				uint16_t hdr_off = cdb_le16(db, ho + 2u);
				uint16_t dat_off = cdb_le16(db, ho + 4u);
				uint16_t cnt = cdb_le16(db, ho + 6u);
				uint16_t sver = cdb_le16(db, ho + 8u);
				if (!slv) break;
				stamp(); emit("CMD-DB-SLV["); emit_number(s, 1); emit("]: id="); emit_number(slv, 1);
				emit(" cnt="); emit_number(cnt, 1); emit(" hdr_off="); emit_hex(hdr_off, 4);
				emit(" dat_off="); emit_hex(dat_off, 4); emit(" ver="); emit_hex(sver, 4); probe_line_flush();

				uint32_t base = SM8250_CMD_DB_DATA_OFF + hdr_off;
				if (base + (uint32_t)cnt * 24u > SM8250_CMD_DB_SIZE) {
					emit("  (truncated)\n");
					continue;
				}
				for (uint32_t i = 0; i < cnt; i++) {
					uint32_t eo = base + i * 24u;
					char name[9];
					for (unsigned k = 0; k < 8u; k++) {
						uint8_t ch = *(volatile uint8_t *)(db + eo + k);
						name[k] = (ch >= 0x20u && ch < 0x7fu) ? (char)ch : '\0';
					}
					name[8] = '\0';
					uint32_t addr = cdb_le32(db, eo + 16u);
					uint16_t len  = cdb_le16(db, eo + 20u);
					uint16_t aoff = cdb_le16(db, eo + 22u);

					/* Print ALL ARC (3) & ALL VRM (4) & first 20 BCM (5) entries */
					if (slv == 3u || slv == 4u || (slv == 5u && i < 20u)) {
						emit("  slv="); emit_number(slv, 1);
						emit(" ["); emit_number(i, 1); emit("] ");
						emit(name); emit(" addr="); emit_hex(addr, 6);
						emit(" aux_len="); emit_number(len, 1);
						if (slv == 3u && len > 0u && len <= 32u) {
							uint32_t abs_aux = SM8250_CMD_DB_DATA_OFF + dat_off + aoff;
							if (abs_aux + len <= SM8250_CMD_DB_SIZE) {
								emit(" lvls=[");
								for (unsigned j = 0; j + 1u < len; j += 2u) {
									if (j) emit(",");
									emit_number(cdb_le16(db, abs_aux + j), 1);
								}
								emit("]");
							}
						}
						probe_line_flush();
					}
				}
			}
		}
	}

	/* Read-only audit of Apps RSC DRV2 (0x18220000) */
	uintptr_t rsc = ml_io_map(SM8250_APPS_RSC_DRV2_PA, SM8250_APPS_RSC_DRV2_SIZE);
	if (!rsc) {
		stamp(); emit("APPS-RSC-DRV2: ml_io_map failed"); probe_line_flush();
	} else {
		uint32_t drv_id = mmio_r32(rsc, 0x00u);
		uint32_t cfg    = mmio_r32(rsc, 0x0cu);
		uint32_t irq_en = mmio_r32(rsc, SM8250_RSC_TCS_BASE + 0x00u);
		uint32_t irq_st = mmio_r32(rsc, SM8250_RSC_TCS_BASE + 0x04u);
		stamp(); emit("APPS-RSC-DRV2: ID="); emit_hex(drv_id, 8);
		emit(" CFG="); emit_hex(cfg, 8);
		emit(" IRQ_EN="); emit_hex(irq_en, 8);
		emit(" IRQ_ST="); emit_hex(irq_st, 8); probe_line_flush();

		unsigned num_tcs = (cfg >> 12) & 0x3fu;
		if (num_tcs == 0u || num_tcs > 12u) num_tcs = 8u;
		for (unsigned t = 0; t < num_tcs; t++) {
			uint32_t tb = SM8250_RSC_TCS_BASE + t * SM8250_RSC_TCS_STRIDE;
			uint32_t wait = mmio_r32(rsc, tb + 0x10u);
			uint32_t ctrl = mmio_r32(rsc, tb + 0x14u);
			uint32_t stat = mmio_r32(rsc, tb + 0x18u);
			uint32_t en   = mmio_r32(rsc, tb + 0x1cu);
			emit("  TCS["); emit_number(t, 1); emit("]: CTRL="); emit_hex(ctrl, 8);
			emit(" STAT="); emit_hex(stat, 8);
			emit(" EN="); emit_hex(en, 8);
			emit(" WAIT="); emit_hex(wait, 8); probe_line_flush();
		}
	}

	stamp(); emit("PROBE-RPMH-DUMP: DONE"); probe_line_flush();
}


/* =========================================================================
 * Phase 2C Run B: RPMh ldoc9/ldoc6 power-up + SDCC2 1TB microSD RO verify
 * ========================================================================= */
static int
sdcc2_read_lba0_pio(uintptr_t hc, uint8_t out512[512])
{
	if (!sdcc2_wait(hc, 0x24u, 4u, 3u, 0u, false)) return -110;
	mmio_w32(hc, 0x30u, 0xffffffffu);
	mmio_w16(hc, 0x04u, 512u); /* BLOCK_SIZE = 512 */
	mmio_w16(hc, 0x06u, 1u);   /* BLOCK_COUNT = 1 */
	mmio_w32(hc, 0x08u, 0u);   /* ARG = LBA 0 */
	/* CMD17 (READ_SINGLE_BLOCK): DATA_PRESENT(0x20)|IDX(0x10)|CRC(0x08)|R1(0x02)=0x3a, XFER_MODE=READ(0x10) */
	mmio_w32(hc, 0x0cu, (17u << 24) | (0x3au << 16) | 0x0010u);
	if (!sdcc2_wait(hc, 0x30u, 4u, 1u, 1u, true)) return -5;
	mmio_w16(hc, 0x30u, 1u);
	if (!sdcc2_wait(hc, 0x30u, 4u, 0x20u, 0x20u, true)) return -6;
	mmio_w16(hc, 0x30u, 0x20u);
	for (unsigned w = 0; w < 128u; w++) {
		uint32_t v = mmio_r32(hc, 0x20u);
		out512[w * 4u + 0u] = (uint8_t)(v & 0xffu);
		out512[w * 4u + 1u] = (uint8_t)((v >> 8) & 0xffu);
		out512[w * 4u + 2u] = (uint8_t)((v >> 16) & 0xffu);
		out512[w * 4u + 3u] = (uint8_t)((v >> 24) & 0xffu);
	}
	if (!sdcc2_wait(hc, 0x30u, 4u, 2u, 2u, true)) return -7;
	mmio_w16(hc, 0x30u, 2u);
	return 0;
}

static void
probe_run_sdcc2_rpmh(void)
{
	stamp(); emit("PROBE-SDCC2-RPMH: BEGIN (cmd-db ldoc9/ldoc6 -> Apps RSC DRV2 -> SDCC2 RO capacity + LBA0)"); probe_line_flush();
	uintptr_t db  = ml_io_map(SM8250_CMD_DB_PA, SM8250_CMD_DB_SIZE);
	uintptr_t rsc = ml_io_map(SM8250_APPS_RSC_DRV2_PA, SM8250_APPS_RSC_DRV2_SIZE);
	if (!db || !rsc) { stamp(); emit("SDCC2-RPMH: map cmd-db/rsc failed"); probe_line_flush(); return; }

	struct cmd_db_res ldoc9 = {0}, ldoc6 = {0};
	bool ok9 = cmd_db_lookup_slv(db, "ldoc9", SM8250_CMD_DB_SLV_VRM, &ldoc9);
	bool ok6 = cmd_db_lookup_slv(db, "ldoc6", SM8250_CMD_DB_SLV_VRM, &ldoc6);
	stamp(); emit("SDCC2-RPMH: ldoc9="); emit_hex(ok9 ? ldoc9.addr : 0u, 6);
	emit(" ldoc6="); emit_hex(ok6 ? ldoc6.addr : 0u, 6); probe_line_flush();
	if (!ok9 || !ok6) { stamp(); emit("SDCC2-RPMH: ldoc9/ldoc6 missing from cmd-db"); probe_line_flush(); return; }

	/* Enable vmmc (ldoc9, 2960 mV, HPM=7) and vqmmc (ldoc6, 2960 mV, HPM=7) */
	int rc9 = rpmh_vrm_enable_mv(rsc, ldoc9.addr, 2960u, 7u);
	int rc6 = rpmh_vrm_enable_mv(rsc, ldoc6.addr, 2960u, 7u);
	stamp(); emit("SDCC2-RPMH: vote ldoc9 rc="); emit_number((unsigned)(rc9 < 0 ? -rc9 : rc9), 1);
	emit(" ldoc6 rc="); emit_number((unsigned)(rc6 < 0 ? -rc6 : rc6), 1); probe_line_flush();
	if (rc9 != 0 || rc6 != 0) return;
	dwc3_delay_us(25000);

	/* Run read-only SDCC2 init + CSD v2 + LBA 0 PIO read */
	uintptr_t gcc    = ml_io_map(0x00114000UL, 0x1000UL);
	uintptr_t hc     = ml_io_map(0x08804000UL, 0x1000UL);
	uintptr_t gpio14 = ml_io_map(0x0f90e000UL, 0x1000UL);
	uintptr_t gpio75 = ml_io_map(0x0f54b000UL, 0x1000UL);
	if (!gcc || !hc || !gpio14 || !gpio75) { stamp(); emit("SDCC2-RPMH: HC map failed"); probe_line_flush(); return; }

	mmio_w32(gcc, 0u, mmio_r32(gcc, 0u) & ~1u);
	dwc3_delay_us(10);
	mmio_w32(gcc, 16u, 1u);
	mmio_w32(gcc, 12u, mmio_r32(gcc, 12u) | 1u);
	if (!sdcc2_wait(gcc, 12u, 4u, 1u, 0u, false)) { stamp(); emit("SDCC2-RPMH: RCG timeout"); probe_line_flush(); return; }
	for (unsigned off = 8u; off; off -= 4u) {
		mmio_w32(gcc, off, mmio_r32(gcc, off) | 1u);
		if (!sdcc2_wait(gcc, off, 4u, 0x80000001u, 1u, false)) { stamp(); emit("SDCC2-RPMH: CBCR timeout"); probe_line_flush(); return; }
	}

	/* Drive BH201 redriver power GPIO75 HIGH */
	mmio_w32(gpio75, 0u, 1u << 9);
	mmio_w32(gpio75, 4u, 2u);
	dwc3_delay_us(25000);

	mmio_w8(hc, 0x2fu, 1u);
	if (!sdcc2_wait(hc, 0x2fu, 1u, 1u, 0u, false)) { stamp(); emit("SDCC2-RPMH: SW reset timeout"); probe_line_flush(); return; }
	sdcc2_pwr_ack(hc, gpio75);
	mmio_w32(hc, 0x20cu, 0xa1cu);
	mmio_w32(hc, 0x244u, 15u);
	mmio_w8(hc, 0x29u, 0x0du);
	dwc3_delay_us(10000);
	sdcc2_pwr_ack(hc, gpio75);
	mmio_w32(gpio75, 0u, 1u << 9);
	mmio_w32(gpio75, 4u, 2u);
	dwc3_delay_us(15000);
	mmio_w8(hc, 0x2eu, 14u);
	mmio_w32(hc, 0x38u, 0u);
	mmio_w32(hc, 0x34u, 0x03ff8083u | 0x20u);
	if (!sdcc2_set_clk(hc, (uint16_t)(24u << 8))) { stamp(); emit("SDCC2-RPMH: 400kHz clk timeout"); probe_line_flush(); return; }
	dwc3_delay_us(5000);

	stamp(); emit("SDCC2-RPMH-BUS: PRESENT="); emit_hex(mmio_r32(hc, 0x24u), 8);
	emit(" PWR="); emit_hex(mmio_r8(hc, 0x29u), 2);
	emit(" GPIO14="); emit_hex(mmio_r32(gpio14, 4u), 2);
	emit(" GPIO75="); emit_hex(mmio_r32(gpio75, 4u), 2); probe_line_flush();

	int rc = sdcc2_cmd(hc, gpio14, 0u, 0u, 0u);
	dwc3_delay_us(2000);
	if (rc == 0) rc = sdcc2_cmd(hc, gpio14, 8u, 0x1aau, 0x1au);
	uint32_t r8 = mmio_r32(hc, 0x10u);
	stamp(); emit("SDCC2-RPMH: CMD0/8 rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
	emit(" R7="); emit_hex(r8, 8);
	emit(" INT_STAT="); emit_hex(mmio_r32(hc, 0x30u), 8); probe_line_flush();
	if (rc != 0 || (r8 & 0xfffu) != 0x1aau) {
		stamp(); emit("PROBE-SDCC2-RPMH: DONE (no card response)"); probe_line_flush();
		return;
	}

	dwc3_delay_us(10000);
	uint32_t ocr = 0, last_r55 = 0, last_int = 0;
	unsigned acmd_iters = 0;
	for (unsigned i = 0; i < 150u; i++) {
		acmd_iters = i + 1u;
		rc = sdcc2_cmd(hc, gpio14, 55u, 0u, 0x1au);
		last_r55 = mmio_r32(hc, 0x10u);
		last_int = mmio_r32(hc, 0x30u);
		if (rc != 0 || !(last_r55 & 0x20u)) { rc = -55; break; }
		rc = sdcc2_cmd(hc, gpio14, 41u, 0x50300000u, 0x02u); /* HCS | XPC | 3.2-3.4V */
		last_int = mmio_r32(hc, 0x30u);
		if (rc != 0) { rc = -41; break; }
		ocr = mmio_r32(hc, 0x10u);
		if (ocr & 0x80000000u) break;
		dwc3_delay_us(15000);
	}
	stamp(); emit("SDCC2-RPMH: ACMD41 rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
	emit(" iters="); emit_number(acmd_iters, 1);
	emit(" OCR="); emit_hex(ocr, 8);
	emit(" R55="); emit_hex(last_r55, 8);
	emit(" INT="); emit_hex(last_int, 8); probe_line_flush();
	if (rc != 0 || (ocr >> 30) != 3u) return;

	if (sdcc2_cmd(hc, gpio14, 2u, 0u, 0x09u) != 0 || sdcc2_cmd(hc, gpio14, 3u, 0u, 0x1au) != 0) {
		stamp(); emit("SDCC2-RPMH: CMD2/3 failed"); probe_line_flush(); return;
	}
	uint32_t rca = mmio_r32(hc, 0x10u) & 0xffff0000u;
	if (!rca || sdcc2_cmd(hc, gpio14, 9u, rca, 0x09u) != 0) {
		stamp(); emit("SDCC2-RPMH: CMD9 failed"); probe_line_flush(); return;
	}
	uint32_t csd3 = mmio_r32(hc, 0x1cu), csd2 = mmio_r32(hc, 0x18u), csd1 = mmio_r32(hc, 0x14u), csd0 = mmio_r32(hc, 0x10u);
	unsigned csd_ver = (csd3 >> 22) & 3u;
	if (csd_ver != 1u) {
		stamp(); emit("SDCC2-RPMH: unsupported CSD_VER="); emit_number(csd_ver, 1);
		emit(" CSD="); emit_hex(csd3, 8); emit(":"); emit_hex(csd2, 8); emit(":"); emit_hex(csd1, 8); emit(":"); emit_hex(csd0, 8);
		emit(" (expected CSD v2.0 = 1)"); probe_line_flush();
		stamp(); emit("PROBE-SDCC2-RPMH: DONE"); probe_line_flush();
		return;
	}
	uint64_t c_size = (csd1 >> 8) & 0x3fffffu;
	uint64_t sectors = (c_size + 1ULL) * 1024ULL;
	int rc7 = sdcc2_cmd(hc, gpio14, 7u, rca, 0x1bu);
	bool clk19 = (rc7 == 0) && sdcc2_set_clk(hc, 0u);
	int rc13 = clk19 ? sdcc2_cmd(hc, gpio14, 13u, rca, 0x1au) : -5;
	uint32_t st13 = mmio_r32(hc, 0x10u);
	stamp(); emit("SDCC2-RPMH-OK: RCA="); emit_hex(rca >> 16, 4);
	emit(" CSD="); emit_hex(csd3, 8); emit(":"); emit_hex(csd2, 8); emit(":"); emit_hex(csd1, 8); emit(":"); emit_hex(csd0, 8);
	emit(" CSD_VER="); emit_number(csd_ver, 1);
	emit(" SECTORS_512B="); emit_number(sectors, 1);
	emit(" ST13="); emit_hex(st13, 8); probe_line_flush();

	/* Strictly RO CMD17 LBA 0 check (MBR/GPT signature only, zero writes!) */
	if (rc13 == 0) {
		(void)sdcc2_cmd(hc, gpio14, 16u, 512u, 0x1au); /* SET_BLOCKLEN=512 */
		uint8_t sec0[512];
		for (unsigned i = 0; i < 512u; i++) sec0[i] = 0u;
		int r17 = sdcc2_read_lba0_pio(hc, sec0);
		stamp(); emit("SDCC2-LBA0: rc="); emit_number((unsigned)(r17 < 0 ? -r17 : r17), 1);
		emit(" sig="); emit_hex(((uint32_t)sec0[510] << 8) | sec0[511], 4);
		if (r17 == 0) {
			for (unsigned pe = 0; pe < 4u; pe++) {
				unsigned o = 446u + pe * 16u;
				uint8_t ptype = sec0[o + 4u];
				uint32_t plba = (uint32_t)sec0[o + 8u] | ((uint32_t)sec0[o + 9u] << 8) |
				                ((uint32_t)sec0[o + 10u] << 16) | ((uint32_t)sec0[o + 11u] << 24);
				uint32_t pcnt = (uint32_t)sec0[o + 12u] | ((uint32_t)sec0[o + 13u] << 8) |
				                ((uint32_t)sec0[o + 14u] << 16) | ((uint32_t)sec0[o + 15u] << 24);
				if (ptype != 0u || pcnt != 0u) {
					emit(" p"); emit_number(pe + 1u, 1); emit("(type="); emit_hex(ptype, 2);
					emit(" lba="); emit_number(plba, 1); emit(" cnt="); emit_number(pcnt, 1); emit(")");
				}
			}
		}
		probe_line_flush();
	}
	stamp(); emit("PROBE-SDCC2-RPMH: DONE"); probe_line_flush();
}

/* =========================================================================
 * Phase 2C Run C: Cold UFS QMP PHY + RO LUN0 READCAP + GPU CX/SMMU/GMU RO
 * ========================================================================= */
struct sm8250_ufs_phy_kv { uint16_t off; uint8_t val; };
static const struct sm8250_ufs_phy_kv sm8250_ufs_phy_tbl[] = {
	{ 0x094u, 0xd9u },
	{ 0x158u, 0x11u },
	{ 0x15cu, 0x00u },
	{ 0x0a4u, 0x01u },
	{ 0x10cu, 0x02u },
	{ 0x058u, 0x0fu },
	{ 0x124u, 0x00u },
	{ 0x1bcu, 0x11u },
	{ 0x0bcu, 0x82u },
	{ 0x074u, 0x06u },
	{ 0x07cu, 0x16u },
	{ 0x084u, 0x36u },
	{ 0x0acu, 0xffu },
	{ 0x0b0u, 0x0cu },
	{ 0x1acu, 0xacu },
	{ 0x1b0u, 0x1eu },
	{ 0x0c4u, 0x98u },
	{ 0x078u, 0x06u },
	{ 0x080u, 0x16u },
	{ 0x088u, 0x36u },
	{ 0x0b4u, 0x32u },
	{ 0x0b8u, 0x0fu },
	{ 0x1b4u, 0xddu },
	{ 0x1b8u, 0x23u },
	{ 0x4d8u, 0x06u },
	{ 0x4dcu, 0x03u },
	{ 0x4e0u, 0x01u },
	{ 0x4e4u, 0x00u },
	{ 0x484u, 0x05u },
	{ 0x4b8u, 0x0cu },
	{ 0x720u, 0x24u },
	{ 0x71cu, 0x0fu },
	{ 0x724u, 0x1eu },
	{ 0x728u, 0x18u },
	{ 0x630u, 0x0au },
	{ 0x634u, 0x4bu },
	{ 0x644u, 0xf1u },
	{ 0x63cu, 0x80u },
	{ 0x648u, 0x80u },
	{ 0x608u, 0x0cu },
	{ 0x614u, 0x04u },
	{ 0x680u, 0x1bu },
	{ 0x6ecu, 0x06u },
	{ 0x6f0u, 0x04u },
	{ 0x6f4u, 0x1du },
	{ 0x714u, 0x00u },
	{ 0x700u, 0x10u },
	{ 0x6f8u, 0xc0u },
	{ 0x6fcu, 0x00u },
	{ 0x770u, 0x36u },
	{ 0x774u, 0x36u },
	{ 0x778u, 0xf6u },
	{ 0x77cu, 0x3bu },
	{ 0x780u, 0x3du },
	{ 0x784u, 0xe0u },
	{ 0x788u, 0xc8u },
	{ 0x78cu, 0xc8u },
	{ 0x790u, 0x3bu },
	{ 0x794u, 0xb1u },
	{ 0x798u, 0xe0u },
	{ 0x79cu, 0xc8u },
	{ 0x7a0u, 0xc8u },
	{ 0x7a4u, 0x3bu },
	{ 0x7a8u, 0xb1u },
	{ 0x8d8u, 0x06u },
	{ 0x8dcu, 0x03u },
	{ 0x8e0u, 0x01u },
	{ 0x8e4u, 0x00u },
	{ 0x884u, 0x05u },
	{ 0x8b8u, 0x0cu },
	{ 0xb20u, 0x24u },
	{ 0xb1cu, 0x0fu },
	{ 0xb24u, 0x1eu },
	{ 0xb28u, 0x18u },
	{ 0xa30u, 0x0au },
	{ 0xa34u, 0x4bu },
	{ 0xa44u, 0xf1u },
	{ 0xa3cu, 0x80u },
	{ 0xa48u, 0x80u },
	{ 0xa08u, 0x0cu },
	{ 0xa14u, 0x04u },
	{ 0xa80u, 0x1bu },
	{ 0xaecu, 0x06u },
	{ 0xaf0u, 0x04u },
	{ 0xaf4u, 0x1du },
	{ 0xb14u, 0x00u },
	{ 0xb00u, 0x10u },
	{ 0xaf8u, 0xc0u },
	{ 0xafcu, 0x00u },
	{ 0xb70u, 0x36u },
	{ 0xb74u, 0x36u },
	{ 0xb78u, 0xf6u },
	{ 0xb7cu, 0x3bu },
	{ 0xb80u, 0x3du },
	{ 0xb84u, 0xe0u },
	{ 0xb88u, 0xc8u },
	{ 0xb8cu, 0xc8u },
	{ 0xb90u, 0x3bu },
	{ 0xb94u, 0xb1u },
	{ 0xb98u, 0xe0u },
	{ 0xb9cu, 0xc8u },
	{ 0xba0u, 0xc8u },
	{ 0xba4u, 0x3bu },
	{ 0xba8u, 0xb1u },
	{ 0xd58u, 0x6du },
	{ 0xc30u, 0x0au },
	{ 0xc38u, 0x02u },
	{ 0xdd8u, 0x43u },
	{ 0xd24u, 0x1fu },
	{ 0xd50u, 0xffu },
	{ 0xde0u, 0x02u },
	{ 0x484u, 0xe5u },
	{ 0x634u, 0x5au },
	{ 0x648u, 0x81u },
	{ 0x608u, 0x0eu },
	{ 0x680u, 0x6fu },
	{ 0x6e8u, 0x04u },
	{ 0x6ecu, 0x00u },
	{ 0x6f0u, 0x09u },
	{ 0x6f4u, 0x07u },
	{ 0x710u, 0x17u },
	{ 0x700u, 0x20u },
	{ 0x6f8u, 0x80u },
	{ 0x6fcu, 0x01u },
	{ 0x770u, 0x3fu },
	{ 0x774u, 0xffu },
	{ 0x778u, 0xffu },
	{ 0x77cu, 0x7fu },
	{ 0x780u, 0x2cu },
	{ 0x784u, 0x6du },
	{ 0x788u, 0x6du },
	{ 0x78cu, 0xedu },
	{ 0x794u, 0x3cu },
	{ 0x884u, 0xe5u },
	{ 0xa34u, 0x5au },
	{ 0xa48u, 0x81u },
	{ 0xa08u, 0x0eu },
	{ 0xa80u, 0x6fu },
	{ 0xae8u, 0x04u },
	{ 0xaecu, 0x00u },
	{ 0xaf0u, 0x09u },
	{ 0xaf4u, 0x07u },
	{ 0xb10u, 0x17u },
	{ 0xb00u, 0x20u },
	{ 0xaf8u, 0x80u },
	{ 0xafcu, 0x01u },
	{ 0xb70u, 0x3fu },
	{ 0xb74u, 0xffu },
	{ 0xb78u, 0xffu },
	{ 0xb7cu, 0x7fu },
	{ 0xb80u, 0x2cu },
	{ 0xb84u, 0x6du },
	{ 0xb88u, 0x6du },
	{ 0xb8cu, 0xedu },
	{ 0xb94u, 0x3cu },
	{ 0xc30u, 0x10u },
	{ 0xc60u, 0x0au },
	{ 0x10cu, 0x06u }
};

static void
ufs_dme_link_startup(uintptr_t hc, const char *tag)
{
	for (unsigned att = 0; att < 2u; att++) {
		for (unsigned i = 0; i < 10000u && !(mmio_r32(hc, 0x30u) & 8u); i++) dwc3_delay_us(10);
		if ((mmio_r32(hc, 0x30u) & 8u) == 0u) {
			stamp(); emit(tag); emit("["); emit_number(att, 1); emit("]: UCRDY timeout HCS=");
			emit_hex(mmio_r32(hc, 0x30u), 8); probe_line_flush();
			dwc3_delay_us(5000);
			continue;
		}
		mmio_w32(hc, 0x20u, 1u << 10);
		mmio_w32(hc, 0x94u, 0u);
		mmio_w32(hc, 0x98u, 0u);
		mmio_w32(hc, 0x9cu, 0u);
		mmio_w32(hc, 0x90u, 0x16u); /* DME_LINK_STARTUP */
		for (unsigned i = 0; i < 50000u && !(mmio_r32(hc, 0x20u) & (1u << 10)); i++) dwc3_delay_us(10);
		if ((mmio_r32(hc, 0x20u) & (1u << 10)) == 0u) {
			stamp(); emit(tag); emit("["); emit_number(att, 1); emit("]: UCCS timeout IS=");
			emit_hex(mmio_r32(hc, 0x20u), 8); emit(" HCS="); emit_hex(mmio_r32(hc, 0x30u), 8); probe_line_flush();
			dwc3_delay_us(5000);
			continue;
		}
		uint32_t uic_res = mmio_r32(hc, 0x98u) & 0xffu;
		mmio_w32(hc, 0x20u, 1u << 10);
		stamp(); emit(tag); emit("["); emit_number(att, 1); emit("]: res="); emit_hex(uic_res, 2);
		emit(" HCS="); emit_hex(mmio_r32(hc, 0x30u), 8); probe_line_flush();
		if (uic_res == 0u && (mmio_r32(hc, 0x30u) & 0x0fu) == 0x0fu) break;
		dwc3_delay_us(5000);
	}
}

static bool
ufs_cold_start_utrl_ro(uintptr_t hc, uintptr_t smmu, const char *tag,
                       uintptr_t *dma_va_out, uint64_t *dma_pa_out)
{
	if (!hc || !smmu || !progress.log) return false;
	uint32_t dbr = mmio_r32(hc, 0x58u);
	uint32_t tm  = mmio_r32(hc, 0x78u);
	if (dbr != 0u || tm != 0u) {
		stamp(); emit(tag); emit(": UTRLDBR/UTMRLDBR busy (DBR="); emit_hex(dbr, 8);
		emit(" TM="); emit_hex(tm, 4); emit("), skipping safely"); probe_line_flush();
		return false;
	}
	mmio_w32(hc, 0x60u, 0u);
	for (unsigned i = 0; i < 10000u && (mmio_r32(hc, 0x60u) & 1u); i++) dwc3_delay_us(10);
	if ((mmio_r32(hc, 0x60u) & 1u) != 0u) {
		stamp(); emit(tag); emit(": UTRLRSR stop timeout, skipping safely"); probe_line_flush();
		return false;
	}
	if (!ufs_smmu_bypass_sid(smmu, 0x00e0u) || !ufs_smmu_bypass_sid(smmu, 0x04e0u)) {
		stamp(); emit(tag); emit(": SMMU bypass setup failed"); probe_line_flush();
		return false;
	}
	uintptr_t dma_va = progress.log + 0x30000UL;
	uint64_t  dma_pa = LOG_PHYS + 0x30000UL;
	volatile uint32_t *z = (volatile uint32_t *)dma_va;
	for (unsigned i = 0; i < 0x3000u / 4u; i++) z[i] = 0u;
	__builtin_arm_dsb(DSB_SY);
	mmio_w32(hc, 0x50u, (uint32_t)dma_pa);
	mmio_w32(hc, 0x54u, (uint32_t)(dma_pa >> 32));
	mmio_w32(hc, 0x20u, mmio_r32(hc, 0x20u));
	mmio_w32(hc, 0x60u, 1u);
	for (unsigned i = 0; i < 10000u && !(mmio_r32(hc, 0x60u) & 1u); i++) dwc3_delay_us(10);
	if ((mmio_r32(hc, 0x60u) & 1u) == 0u) {
		mmio_w32(hc, 0x60u, 0u);
		stamp(); emit(tag); emit(": UTRLRSR start timeout, skipping safely"); probe_line_flush();
		return false;
	}
	*dma_va_out = dma_va;
	*dma_pa_out = dma_pa;
	return true;
}

static void
probe_run_ufs_gpu_rpmh(void)
{
	stamp(); emit("PROBE-UFS-GPU-RPMH: BEGIN (Cold UFS QMP PHY RO LUN0 + GPU CX/KGSL-SMMU/GMU RO)"); probe_line_flush();
	uintptr_t db  = ml_io_map(SM8250_CMD_DB_PA, SM8250_CMD_DB_SIZE);
	uintptr_t rsc = ml_io_map(SM8250_APPS_RSC_DRV2_PA, SM8250_APPS_RSC_DRV2_SIZE);
	uintptr_t gcc = ml_io_map(0x00100000UL, 0x100000UL);
	if (!db || !rsc || !gcc) { stamp(); emit("UFS-GPU-RPMH: base map failed"); probe_line_flush(); return; }

	/* ---------- PART 1: COLD UFS QMP PHY + STRICTLY RO LUN0 WHITELIST ---------- */
	static const struct { const char *name; uint32_t mv; } ufs_vrms[] = {
		{ "ldoa5",  880u  }, /* vdda-phy */
		{ "ldoa9",  1200u }, /* vdda-pll */
		{ "ldoa6",  1200u }, /* vccq */
		{ "smpa4",  1800u }, /* vccq2 */
		{ "ldoa17", 2952u }, /* vcc */
	};
	bool ufs_pwr_ok = true;
	for (unsigned i = 0; i < 5u; i++) {
		struct cmd_db_res r = {0};
		if (!cmd_db_lookup_slv(db, ufs_vrms[i].name, SM8250_CMD_DB_SLV_VRM, &r)) {
			stamp(); emit("UFS-RPMH: missing "); emit(ufs_vrms[i].name); probe_line_flush();
			ufs_pwr_ok = false; break;
		}
		int rc = rpmh_vrm_enable_mv(rsc, r.addr, ufs_vrms[i].mv, 7u);
		if (rc != 0) {
			stamp(); emit("UFS-RPMH: vote failed "); emit(ufs_vrms[i].name);
			emit(" rc="); emit_number((unsigned)(-rc), 1); probe_line_flush();
			ufs_pwr_ok = false; break;
		}
	}
	struct cmd_db_res qphy_res = {0};
	if (cmd_db_lookup_slv(db, "qphy.lvl", SM8250_CMD_DB_SLV_ARC, &qphy_res)) {
		(void)rpmh_drv2_amc_cmd(rsc, SM8250_RSC_MSG_WRITE8, qphy_res.addr, 1u, NULL);
	}
	stamp(); emit("UFS-RPMH: vrms_ok="); emit_number(ufs_pwr_ok ? 1 : 0, 1); probe_line_flush();

	if (ufs_pwr_ok) {
		dwc3_delay_us(15000);
		/* Power on UFS PHY GDSC + clocks (matching route_a_tb371fc_ufs_transport.cpp) */
		mmio_w32(gcc, 0x77004u, mmio_r32(gcc, 0x77004u) & ~1u);
		for (unsigned i = 0; i < 2000u && !(mmio_r32(gcc, 0x77004u) & (1u << 31)); i++) dwc3_delay_us(5);
		uint32_t gdsc = mmio_r32(gcc, 0x77004u);
		static const uint32_t ufs_clks[] = { 0x77018u, 0x77010u, 0x770ccu, 0x7705cu, 0x7709cu, 0x8c000u };
		for (unsigned k = 0; k < 6u; k++) {
			mmio_w32(gcc, ufs_clks[k], mmio_r32(gcc, ufs_clks[k]) | 1u);
		}
		for (unsigned i = 0; i < 2000u; i++) {
			if (!((mmio_r32(gcc, 0x77018u) | mmio_r32(gcc, 0x77010u)) & (1u << 31))) break;
			dwc3_delay_us(5);
		}
		uint32_t ahb = mmio_r32(gcc, 0x77018u), axi = mmio_r32(gcc, 0x77010u);
		stamp(); emit("UFS-COLD-CLK: GDSCR="); emit_hex(gdsc, 8);
		emit(" AHB="); emit_hex(ahb, 8); emit(" AXI="); emit_hex(axi, 8);
		emit(" QREF="); emit_hex(mmio_r32(gcc, 0x8c000u), 8); probe_line_flush();

		if ((gdsc & (1u << 31)) && !(ahb & (1u << 31)) && !(axi & (1u << 31))) {
			uintptr_t hc   = ml_io_map(0x01d84000UL, 0x3000UL);
			uintptr_t phy  = ml_io_map(0x01d87000UL, 0x1000UL);
			uintptr_t smmu = ml_io_map(0x15000000UL, 0x100000UL);
			if (hc && phy && smmu) {
				mmio_w32(hc, 0x24u, 0u);
				mmio_w32(hc, 0x18u, 0u);
				if (!(mmio_r32(hc, 0x34u) & 1u)) {
					mmio_w32(hc, 0x34u, 1u);
					for (unsigned i = 0; i < 10000u && !(mmio_r32(hc, 0x34u) & 1u); i++) dwc3_delay_us(10);
				}
				uint32_t hce = mmio_r32(hc, 0x34u);
				uint32_t pcs_pre = mmio_r32(phy, 0xd80u);
				uint32_t swr_pre = mmio_r32(phy, 0xc08u);
				uint32_t str_pre = mmio_r32(phy, 0xc00u);
				stamp(); emit("UFS-COLD-PHY-PRE: HCE="); emit_hex(hce, 4);
				emit(" PCS_RDY="); emit_hex(pcs_pre, 4);
				emit(" SW_RST="); emit_hex(swr_pre, 4);
				emit(" START="); emit_hex(str_pre, 4); probe_line_flush();

				if ((hce & 1u) && !(pcs_pre & 1u)) {
					/* Ensure PHY is in SW reset before programming QMP v4 table */
					mmio_w32(phy, 0xc08u, swr_pre | 1u);
					dwc3_delay_us(10);
					mmio_w32(phy, 0xc04u, mmio_r32(phy, 0xc04u) | 1u);
					for (unsigned i = 0; i < (unsigned)(sizeof(sm8250_ufs_phy_tbl)/sizeof(sm8250_ufs_phy_tbl[0])); i++) {
						mmio_w32(phy, sm8250_ufs_phy_tbl[i].off, sm8250_ufs_phy_tbl[i].val);
					}
					mmio_w32(phy, 0xc08u, mmio_r32(phy, 0xc08u) & ~1u);
					mmio_w32(phy, 0xc00u, mmio_r32(phy, 0xc00u) | 1u);
					for (unsigned i = 0; i < 10000u && !(mmio_r32(phy, 0xd80u) & 1u); i++) dwc3_delay_us(10);
				}
				uint32_t pcs_post = mmio_r32(phy, 0xd80u);
				/* Enable symbol clocks */
				static const uint32_t sym_clks[] = { 0x7701cu, 0x77020u, 0x770b8u };
				for (unsigned k = 0; k < 3u; k++) mmio_w32(gcc, sym_clks[k], mmio_r32(gcc, sym_clks[k]) | 1u);
				dwc3_delay_us(100);
				stamp(); emit("UFS-COLD-PHY-POST: PCS_RDY="); emit_hex(pcs_post, 4);
				emit(" HCS_PRE="); emit_hex(mmio_r32(hc, 0x30u), 8); probe_line_flush();

				/* DME_LINK_STARTUP (up to 2 attempts per UFSHCI spec) */
				if ((pcs_post & 1u) && (mmio_r32(hc, 0x30u) & 0x0fu) != 0x0fu) {
					ufs_dme_link_startup(hc, "UFS-DME-LINK");
				}

				uint32_t hcs_now = mmio_r32(hc, 0x30u);
				if ((hcs_now & 0x0fu) == 0x0fu && progress.log) {
					uintptr_t dma_va = 0u;
					uint64_t  dma_pa = 0u;
					if (ufs_cold_start_utrl_ro(hc, smmu, "UFS-COLD", &dma_va, &dma_pa)) {

						volatile uint8_t *ucd = (volatile uint8_t *)(dma_va + 0x1000u);
						volatile uint8_t *rsp = (volatile uint8_t *)(dma_va + 0x1000u + 512u);
						uint32_t ocs = 0xffu;
						int rc = -1;
						for (unsigned n = 0; n < 5u; n++) {
							for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
							ucd[3] = (uint8_t)(1u + n);
							rc = ufs_submit_ro(hc, dma_va, dma_pa, 0u, 0u, &ocs);
							if (rc == 0 && rsp[0] == 0x20u) break;
							dwc3_delay_us(5000);
						}
						stamp(); emit("UFS-COLD-NOP: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
						emit(" ocs="); emit_hex(ocs, 2); emit(" rsp0="); emit_hex(rsp[0], 2); probe_line_flush();

						if (rc == 0 && rsp[0] == 0x20u) {
							/* TUR up to 2x (clears power-on UNIT ATTENTION) */
							for (unsigned t = 0; t < 2u; t++) {
								for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
								ucd[0] = 0x01u; ucd[1] = 0x00u; ucd[2] = 0x00u; ucd[3] = (uint8_t)(10u + t);
								rc = ufs_submit_ro(hc, dma_va, dma_pa, 0u, 0u, &ocs);
								stamp(); emit("UFS-COLD-TUR["); emit_number(t, 1); emit("]: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
								emit(" ocs="); emit_hex(ocs, 2); emit(" scsi="); emit_hex(((uint32_t)rsp[6] << 8) | rsp[7], 4); probe_line_flush();
								if (rc == 0 && rsp[6] == 0u && rsp[7] == 0u) break;
								dwc3_delay_us(5000);
							}
							/* READ CAPACITY(10) on LUN 0 */
							for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
							ucd[0] = 0x01u; ucd[1] = 0x40u; ucd[2] = 0x00u; ucd[3] = 20u;
							ucd[15] = 8u;
							ucd[16] = 0x25u;
							rc = ufs_submit_ro(hc, dma_va, dma_pa, 2u, 8u, &ocs);
							volatile uint8_t *dat = (volatile uint8_t *)(dma_va + 0x2000u);
							uint32_t last_lba = ((uint32_t)dat[0] << 24) | ((uint32_t)dat[1] << 16) | ((uint32_t)dat[2] << 8) | dat[3];
							uint32_t blk_sz   = ((uint32_t)dat[4] << 24) | ((uint32_t)dat[5] << 16) | ((uint32_t)dat[6] << 8) | dat[7];
							uint64_t sec512   = ((uint64_t)last_lba + 1ULL) * (blk_sz / 512ULL);
							stamp(); emit("UFS-COLD-READCAP10: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
							emit(" ocs="); emit_hex(ocs, 2); emit(" scsi="); emit_hex(((uint32_t)rsp[6] << 8) | rsp[7], 4);
							emit(" last_lba="); emit_number(last_lba, 1);
							emit(" blk_bytes="); emit_number(blk_sz, 1);
							emit(" sectors_512b="); emit_number(sec512, 1); probe_line_flush();
						}
						mmio_w32(hc, 0x60u, 0u);
					}
				}
			}
		}
	}

	/* ---------- PART 2: ADRENO 650 GPU CX POWER-UP + RO KGSL-SMMU/GMU ---------- */
	struct cmd_db_res cx_res = {0};
	bool has_cx = cmd_db_lookup_slv(db, "cx.lvl", SM8250_CMD_DB_SLV_ARC, &cx_res);
	int cx_rc = has_cx ? rpmh_drv2_amc_cmd(rsc, SM8250_RSC_MSG_WRITE8, cx_res.addr, 3u, NULL) : -19;
	stamp(); emit("GPU-RPMH: cx.lvl="); emit_hex(has_cx ? cx_res.addr : 0u, 6);
	emit(" vote(3) rc="); emit_number((unsigned)(cx_rc < 0 ? -cx_rc : cx_rc), 1); probe_line_flush();

	if (cx_rc == 0) {
		mmio_w32(gcc, 0x71004u, mmio_r32(gcc, 0x71004u) | 1u);
		mmio_w32(gcc, 0x52000u, mmio_r32(gcc, 0x52000u) | (1u << 15) | (1u << 16));
		dwc3_delay_us(20);
		uintptr_t gpucc = ml_io_map(0x03d90000UL, 0x9000UL);
		if (gpucc) {
			uint32_t cx_pre = mmio_r32(gpucc, 0x106cu);
			mmio_w32(gpucc, 0x106cu, cx_pre & ~1u); /* clear SW_COLLAPSE */
			dwc3_delay_us(10);
			for (unsigned i = 0; i < 2000u; i++) {
				if ((mmio_r32(gpucc, 0x106cu) & (1u << 31)) || (mmio_r32(gpucc, 0x1540u) & (1u << 31))) break;
				dwc3_delay_us(5);
			}
			uint32_t cx_now = mmio_r32(gpucc, 0x106cu);
			uint32_t cx_hw  = mmio_r32(gpucc, 0x1540u);
			bool cx_on = ((cx_now | cx_hw) & (1u << 31)) != 0u;
			stamp(); emit("GPU-CX-UP: GDSCR="); emit_hex(cx_now, 8);
			emit(" HW_CTRL="); emit_hex(cx_hw, 8);
			emit(" cx_on="); emit_number(cx_on ? 1 : 0, 1); probe_line_flush();

			if (cx_on) {
				/* Configure gpu_cc_gmu_clk_src (0x1120/0x1124) to GPLL0_DIV / 1.5 (200 MHz) per GpuPowerBoard.h */
				mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) | (1u << 1)); /* ROOT_EN */
				for (unsigned i = 0; i < 500u && (mmio_r32(gpucc, 0x1120u) & (1u << 31)); i++) dwc3_delay_us(1);
				if ((mmio_r32(gpucc, 0x1120u) & (1u << 31)) == 0u) {
					uint32_t gmu_cfg = mmio_r32(gpucc, 0x1124u);
					gmu_cfg = (gmu_cfg & ~(0x1fu | (7u << 8) | (3u << 12) | (1u << 20))) | (6u << 8) | 2u;
					mmio_w32(gpucc, 0x1124u, gmu_cfg);
					mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) | 1u); /* UPDATE */
					for (unsigned i = 0; i < 1000u && (mmio_r32(gpucc, 0x1120u) & 1u); i++) dwc3_delay_us(5);
					if ((mmio_r32(gpucc, 0x1120u) & 1u) != 0u) {
						stamp(); emit("GPU-GMU-RCG: UPDATE timeout"); probe_line_flush();
					}
				} else {
					stamp(); emit("GPU-GMU-RCG: ROOT_OFF timeout"); probe_line_flush();
				}
				mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) & ~(1u << 1)); /* clear ROOT_EN */

				mmio_w32(gpucc, 0x1078u, mmio_r32(gpucc, 0x1078u) | 1u);
				mmio_w32(gpucc, 0x5000u, mmio_r32(gpucc, 0x5000u) | 1u);
				for (unsigned i = 0; i < 2000u && ((mmio_r32(gpucc, 0x1078u) | mmio_r32(gpucc, 0x5000u)) & (1u << 31)); i++) dwc3_delay_us(5);
				uint32_t ahb_c = mmio_r32(gpucc, 0x1078u);
				uint32_t smmu_c = mmio_r32(gpucc, 0x5000u);
				stamp(); emit("GPU-CLKS: AHB="); emit_hex(ahb_c, 8);
				emit(" HLOS1_SMMU="); emit_hex(smmu_c, 8);
				emit(" GMU_RCG="); emit_hex(mmio_r32(gpucc, 0x1120u), 8); probe_line_flush();

				if (!(smmu_c & (1u << 31))) {
					uintptr_t ksmmu = ml_io_map(0x03da0000UL, 0x1000UL);
					if (ksmmu) {
						stamp(); emit("GPU-KGSL-SMMU: sCR0="); emit_hex(mmio_r32(ksmmu, 0x00u), 8);
						emit(" IDR0="); emit_hex(mmio_r32(ksmmu, 0x20u), 8);
						emit(" IDR1="); emit_hex(mmio_r32(ksmmu, 0x24u), 8);
						emit(" IDR2="); emit_hex(mmio_r32(ksmmu, 0x28u), 8);
						emit(" IDR7="); emit_hex(mmio_r32(ksmmu, 0x3cu), 8); probe_line_flush();
					}
				}

				/* Enable GMU CX clocks cleanly (without loading FW) and read GMU status only if AHB & GMU clocks are ON */
				mmio_w32(gpucc, 0x1004u, mmio_r32(gpucc, 0x1004u) | 1u); /* cxo_aon */
				mmio_w32(gpucc, 0x109cu, mmio_r32(gpucc, 0x109cu) | 1u); /* cxo */
				mmio_w32(gpucc, 0x1098u, mmio_r32(gpucc, 0x1098u) | 0xff1u); /* cx_gmu */
				for (unsigned i = 0; i < 2000u && (mmio_r32(gpucc, 0x1098u) & (1u << 31)); i++) dwc3_delay_us(5);
				uint32_t gmu_c = mmio_r32(gpucc, 0x1098u);
				ahb_c = mmio_r32(gpucc, 0x1078u);
				stamp(); emit("GPU-GMU-CLK: CX_GMU="); emit_hex(gmu_c, 8);
				emit(" AHB="); emit_hex(ahb_c, 8);
				emit(" CXO="); emit_hex(mmio_r32(gpucc, 0x109cu), 8);
				emit(" CXO_AON="); emit_hex(mmio_r32(gpucc, 0x1004u), 8); probe_line_flush();
				if (!(gmu_c & (1u << 31)) && !(ahb_c & (1u << 31))) {
					uintptr_t gmu = ml_io_map(0x03d6a000UL, 0x30000UL);
					if (gmu) {
						stamp(); emit("GPU-GMU-RO: SYSRESET="); emit_hex(mmio_r32(gmu, 0x14000u), 8);
						emit(" FW_INIT="); emit_hex(mmio_r32(gmu, 0x14070u), 8);
						emit(" AON_L="); emit_hex(mmio_r32(gmu, 0x14220u), 8);
						emit(" HFI="); emit_hex(mmio_r32(gmu, 0x14600u), 8);
						emit(" AO_IRQ="); emit_hex(mmio_r32(gmu, 0x24c14u), 8); probe_line_flush();
					}
				} else {
					stamp(); emit("GPU-GMU-RO: skipped safely (AHB/GMU CLK_OFF=1)"); probe_line_flush();
				}
			}
		}
	}

	stamp(); emit("PROBE-UFS-GPU-RPMH: DONE"); probe_line_flush();
}


/* =========================================================================
 * Phase 2C Combined RO Storage Finisher:
 *   1) SDCC2 RPMh + detailed CMD2/3/9/7/13/17 LBA0 (1,999,749,120 sectors + MBR)
 *   2) Cold UFS RPMh + RO Query Device/Unit Descriptor (245,547,008 sectors) + Sense/READCAP10
 * ========================================================================= */
static int
ufs_query_read_desc(uintptr_t hc, uintptr_t dma_va, uint64_t dma_pa,
                    uint8_t idn, uint8_t index, uint8_t tag, uint8_t *out, unsigned out_max, unsigned *got_len)
{
	if (got_len) *got_len = 0u;
	if (!hc || !dma_va || !out || out_max == 0u || out_max > 480u) return -22;
	volatile uint8_t *ucd = (volatile uint8_t *)(dma_va + 0x1000u);
	volatile uint8_t *rsp = (volatile uint8_t *)(dma_va + 0x1000u + 512u);
	for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
	ucd[0] = 0x16u; /* QUERY REQUEST */
	ucd[3] = tag;
	ucd[5] = 0x01u; /* STANDARD READ REQUEST (strictly RO) */
	ucd[12] = 0x01u; /* OPCODE = READ_DESCRIPTOR */
	ucd[13] = idn;
	ucd[14] = index;
	ucd[18] = (uint8_t)((out_max >> 8) & 0xffu);
	ucd[19] = (uint8_t)(out_max & 0xffu);
	uint32_t ocs = 0xffu;
	int rc = ufs_submit_ro(hc, dma_va, dma_pa, 0u, 0u, &ocs);
	if (rc != 0) return rc;
	if (rsp[0] != 0x36u || rsp[3] != tag) return -5;
	if (rsp[6] != 0u) return -(int)(rsp[6] + 100);
	unsigned dlen = ((unsigned)rsp[10] << 8) | rsp[11];
	if (dlen > out_max) dlen = out_max;
	for (unsigned i = 0; i < dlen; i++) out[i] = rsp[32u + i];
	if (got_len) *got_len = dlen;
	return 0;
}

static void
probe_run_storage_ro_final(void)
{
	stamp(); emit("PROBE-STORAGE-RO: BEGIN (SDCC2 1TB RO + Cold UFS RO Descriptor & READCAP10)"); probe_line_flush();
	uintptr_t db  = ml_io_map(SM8250_CMD_DB_PA, SM8250_CMD_DB_SIZE);
	uintptr_t rsc = ml_io_map(SM8250_APPS_RSC_DRV2_PA, SM8250_APPS_RSC_DRV2_SIZE);
	uintptr_t gcc = ml_io_map(0x00100000UL, 0x100000UL);
	if (!db || !rsc || !gcc) { stamp(); emit("STORAGE-RO: base map failed"); probe_line_flush(); return; }

	/* ---------- PART A: SDCC2 RPMh + CMD2/3/9/7/13/17 LBA0 ---------- */
	struct cmd_db_res ldoc9 = {0}, ldoc6 = {0};
	if (cmd_db_lookup_slv(db, "ldoc9", SM8250_CMD_DB_SLV_VRM, &ldoc9) &&
	    cmd_db_lookup_slv(db, "ldoc6", SM8250_CMD_DB_SLV_VRM, &ldoc6)) {
		int rc9 = rpmh_vrm_enable_mv(rsc, ldoc9.addr, 2960u, 7u);
		int rc6 = rpmh_vrm_enable_mv(rsc, ldoc6.addr, 2960u, 7u);
		stamp(); emit("SD-RO: rpmh rc=("); emit_number((unsigned)(rc9 < 0 ? -rc9 : rc9), 1);
		emit(","); emit_number((unsigned)(rc6 < 0 ? -rc6 : rc6), 1); emit(")"); probe_line_flush();
		if (rc9 == 0 && rc6 == 0) {
			dwc3_delay_us(25000);
			uintptr_t sgcc   = ml_io_map(0x00114000UL, 0x1000UL);
			uintptr_t hc     = ml_io_map(0x08804000UL, 0x1000UL);
			uintptr_t gpio14 = ml_io_map(0x0f90e000UL, 0x1000UL);
			uintptr_t gpio75 = ml_io_map(0x0f54b000UL, 0x1000UL);
			if (sgcc && hc && gpio14 && gpio75) {
				bool sgcc_ok = true;
				mmio_w32(sgcc, 0u, mmio_r32(sgcc, 0u) & ~1u);
				dwc3_delay_us(10);
				mmio_w32(sgcc, 16u, 1u);
				mmio_w32(sgcc, 12u, mmio_r32(sgcc, 12u) | 1u);
				if (!sdcc2_wait(sgcc, 12u, 4u, 1u, 0u, false)) {
					stamp(); emit("SD-RO: RCG timeout, skipping HC"); probe_line_flush();
					sgcc_ok = false;
				}
				for (unsigned off = 8u; sgcc_ok && off; off -= 4u) {
					mmio_w32(sgcc, off, mmio_r32(sgcc, off) | 1u);
					if (!sdcc2_wait(sgcc, off, 4u, 0x80000001u, 1u, false)) {
						stamp(); emit("SD-RO: CBCR timeout, skipping HC"); probe_line_flush();
						sgcc_ok = false;
					}
				}
				if (sgcc_ok) {
					mmio_w32(gpio75, 0u, 1u << 9);
					mmio_w32(gpio75, 4u, 2u);
					dwc3_delay_us(25000);
					mmio_w8(hc, 0x2fu, 1u);
					if (!sdcc2_wait(hc, 0x2fu, 1u, 1u, 0u, false)) {
						stamp(); emit("SD-RO: SW reset timeout, skipping HC"); probe_line_flush();
						sgcc_ok = false;
					}
				}
				if (sgcc_ok) {
					sdcc2_pwr_ack(hc, gpio75);
					mmio_w32(hc, 0x20cu, 0xa1cu);
					mmio_w32(hc, 0x244u, 15u);
					mmio_w8(hc, 0x29u, 0x0du);
					dwc3_delay_us(10000);
					sdcc2_pwr_ack(hc, gpio75);
					mmio_w32(gpio75, 0u, 1u << 9);
					mmio_w32(gpio75, 4u, 2u);
					dwc3_delay_us(15000);
					mmio_w8(hc, 0x2eu, 14u);
					mmio_w32(hc, 0x38u, 0u);
					mmio_w32(hc, 0x34u, 0x03ff8083u | 0x20u);
				}
				if (sgcc_ok && sdcc2_set_clk(hc, (uint16_t)(24u << 8))) {
					dwc3_delay_us(5000);
					int rc = sdcc2_cmd(hc, gpio14, 0u, 0u, 0u);
					dwc3_delay_us(2000);
					if (rc == 0) rc = sdcc2_cmd(hc, gpio14, 8u, 0x1aau, 0x1au);
					uint32_t r8 = mmio_r32(hc, 0x10u);
					if (rc == 0 && (r8 & 0xfffu) == 0x1aau) {
						dwc3_delay_us(10000);
						uint32_t ocr = 0;
						for (unsigned i = 0; i < 150u; i++) {
							rc = sdcc2_cmd(hc, gpio14, 55u, 0u, 0x1au);
							if (rc != 0 || !(mmio_r32(hc, 0x10u) & 0x20u)) { rc = -55; break; }
							rc = sdcc2_cmd(hc, gpio14, 41u, 0x50300000u, 0x02u);
							if (rc != 0) { rc = -41; break; }
							ocr = mmio_r32(hc, 0x10u);
							if (ocr & 0x80000000u) break;
							dwc3_delay_us(15000);
						}
						stamp(); emit("SD-RO: ACMD41 rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
						emit(" OCR="); emit_hex(ocr, 8); probe_line_flush();
						if (rc == 0 && (ocr >> 30) == 3u) {
							dwc3_delay_us(5000);
							/* Try CMD2 (R2: flags=0x09, fallback 0x01 without CRC check if needed) */
							int rc2 = sdcc2_cmd(hc, gpio14, 2u, 0u, 0x09u);
							uint32_t int2 = mmio_r32(hc, 0x30u), pre2 = mmio_r32(hc, 0x24u);
							if (rc2 != 0) {
								mmio_w8(hc, 0x2fu, 2u); /* SW_RST_CMD */
								(void)sdcc2_wait(hc, 0x2fu, 1u, 2u, 0u, false);
								dwc3_delay_us(2000);
								rc2 = sdcc2_cmd(hc, gpio14, 2u, 0u, 0x01u);
								int2 = mmio_r32(hc, 0x30u);
							}
							stamp(); emit("SD-RO: CMD2 rc2="); emit_number((unsigned)(rc2 < 0 ? -rc2 : rc2), 1);
							emit(" INT2="); emit_hex(int2, 8); emit(" PRE2="); emit_hex(pre2, 8); probe_line_flush();
							if (rc2 == 0) {
								int rc3 = sdcc2_cmd(hc, gpio14, 3u, 0u, 0x1au);
								uint32_t r6 = mmio_r32(hc, 0x10u), int3 = mmio_r32(hc, 0x30u);
								uint32_t rca = r6 & 0xffff0000u;
								stamp(); emit("SD-RO: CMD3 rc3="); emit_number((unsigned)(rc3 < 0 ? -rc3 : rc3), 1);
								emit(" R6="); emit_hex(r6, 8); emit(" INT3="); emit_hex(int3, 8); probe_line_flush();
								if (rc3 == 0 && rca != 0u) {
									int rc9c = sdcc2_cmd(hc, gpio14, 9u, rca, 0x09u);
									if (rc9c != 0) {
										mmio_w8(hc, 0x2fu, 2u);
										(void)sdcc2_wait(hc, 0x2fu, 1u, 2u, 0u, false);
										rc9c = sdcc2_cmd(hc, gpio14, 9u, rca, 0x01u);
									}
									uint32_t csd3 = mmio_r32(hc, 0x1cu), csd2 = mmio_r32(hc, 0x18u);
									uint32_t csd1 = mmio_r32(hc, 0x14u), csd0 = mmio_r32(hc, 0x10u);
									unsigned csd_ver = (csd3 >> 22) & 3u;
									if (rc9c != 0 || csd_ver != 1u) {
										stamp(); emit("SD-RO-CSD: rc9="); emit_number((unsigned)(rc9c < 0 ? -rc9c : rc9c), 1);
										emit(" unsupported CSD_VER="); emit_number(csd_ver, 1);
										emit(" (expected CSD v2.0 = 1)"); probe_line_flush();
									}
									if (rc9c == 0 && csd_ver == 1u) {
										uint64_t c_size = (csd1 >> 8) & 0x3fffffu;
										uint64_t sectors = (c_size + 1ULL) * 1024ULL;
										stamp(); emit("SD-RO-CSD: rc9=0");
										emit(" CSD="); emit_hex(csd3, 8); emit(":"); emit_hex(csd2, 8);
										emit(":"); emit_hex(csd1, 8); emit(":"); emit_hex(csd0, 8);
										emit(" VER="); emit_number(csd_ver, 1);
										emit(" SECTORS_512B="); emit_number(sectors, 1); probe_line_flush();
										int rc7 = sdcc2_cmd(hc, gpio14, 7u, rca, 0x1bu);
										bool clk_ok = (rc7 == 0) && sdcc2_set_clk(hc, (uint16_t)(1u << 8)); /* 9.6 MHz safe 1-bit PIO */
										int rc13 = clk_ok ? sdcc2_cmd(hc, gpio14, 13u, rca, 0x1au) : -5;
										uint32_t st13 = mmio_r32(hc, 0x10u);
										stamp(); emit("SD-RO-SEL: rc7="); emit_number((unsigned)(rc7 < 0 ? -rc7 : rc7), 1);
										emit(" rc13="); emit_number((unsigned)(rc13 < 0 ? -rc13 : rc13), 1);
										emit(" ST13="); emit_hex(st13, 8); probe_line_flush();
										if (rc13 == 0) {
											(void)sdcc2_cmd(hc, gpio14, 16u, 512u, 0x1au);
											uint8_t sec0[512];
											for (unsigned k = 0; k < 512u; k++) sec0[k] = 0u;
											int r17 = sdcc2_read_lba0_pio(hc, sec0);
											stamp(); emit("SD-RO-LBA0: rc="); emit_number((unsigned)(r17 < 0 ? -r17 : r17), 1);
											emit(" sig="); emit_hex(((uint32_t)sec0[510] << 8) | sec0[511], 4);
											if (r17 == 0) {
												for (unsigned pe = 0; pe < 4u; pe++) {
													unsigned o = 446u + pe * 16u;
													uint8_t ptype = sec0[o + 4u];
													uint32_t plba = (uint32_t)sec0[o + 8u] | ((uint32_t)sec0[o + 9u] << 8) |
													                ((uint32_t)sec0[o + 10u] << 16) | ((uint32_t)sec0[o + 11u] << 24);
													uint32_t pcnt = (uint32_t)sec0[o + 12u] | ((uint32_t)sec0[o + 13u] << 8) |
													                ((uint32_t)sec0[o + 14u] << 16) | ((uint32_t)sec0[o + 15u] << 24);
													if (ptype != 0u || pcnt != 0u) {
														emit(" p"); emit_number(pe + 1u, 1); emit("(type="); emit_hex(ptype, 2);
														emit(" lba="); emit_number(plba, 1); emit(" cnt="); emit_number(pcnt, 1); emit(")");
													}
												}
											}
											probe_line_flush();
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}

	/* ---------- PART B: COLD UFS RO QUERY DESCRIPTORS + SENSE + READCAP10 ---------- */
	static const struct { const char *name; uint32_t mv; } ufs_vrms[] = {
		{ "ldoa5",  880u  },
		{ "ldoa9",  1200u },
		{ "ldoa6",  1200u },
		{ "smpa4",  1800u },
		{ "ldoa17", 2952u },
	};
	bool ufs_pwr_ok = true;
	for (unsigned i = 0; i < 5u; i++) {
		struct cmd_db_res r = {0};
		if (!cmd_db_lookup_slv(db, ufs_vrms[i].name, SM8250_CMD_DB_SLV_VRM, &r) || rpmh_vrm_enable_mv(rsc, r.addr, ufs_vrms[i].mv, 7u) != 0) {
			ufs_pwr_ok = false; break;
		}
	}
	struct cmd_db_res qphy_res = {0};
	if (cmd_db_lookup_slv(db, "qphy.lvl", SM8250_CMD_DB_SLV_ARC, &qphy_res)) {
		(void)rpmh_drv2_amc_cmd(rsc, SM8250_RSC_MSG_WRITE8, qphy_res.addr, 1u, NULL);
	}
	if (ufs_pwr_ok) {
		dwc3_delay_us(15000);
		mmio_w32(gcc, 0x77004u, mmio_r32(gcc, 0x77004u) & ~1u);
		for (unsigned i = 0; i < 2000u && !(mmio_r32(gcc, 0x77004u) & (1u << 31)); i++) dwc3_delay_us(5);
		static const uint32_t ufs_clks[] = { 0x77018u, 0x77010u, 0x770ccu, 0x7705cu, 0x7709cu, 0x8c000u };
		for (unsigned k = 0; k < 6u; k++) mmio_w32(gcc, ufs_clks[k], mmio_r32(gcc, ufs_clks[k]) | 1u);
		for (unsigned i = 0; i < 2000u && ((mmio_r32(gcc, 0x77018u) | mmio_r32(gcc, 0x77010u)) & (1u << 31)); i++) dwc3_delay_us(5);
		uint32_t gdsc = mmio_r32(gcc, 0x77004u);
		uint32_t ahb  = mmio_r32(gcc, 0x77018u);
		uint32_t axi  = mmio_r32(gcc, 0x77010u);
		if (!((gdsc & (1u << 31)) && !(ahb & (1u << 31)) && !(axi & (1u << 31)))) {
			stamp(); emit("UFS-RO: GDSCR/AHB/AXI not ready (GDSCR="); emit_hex(gdsc, 8);
			emit(" AHB="); emit_hex(ahb, 8); emit(" AXI="); emit_hex(axi, 8);
			emit("), skipping UFS MMIO"); probe_line_flush();
		}
		uintptr_t hc = ((gdsc & (1u << 31)) && !(ahb & (1u << 31)) && !(axi & (1u << 31))) ? ml_io_map(0x01d84000UL, 0x3000UL) : 0u;
		uintptr_t phy = hc ? ml_io_map(0x01d87000UL, 0x1000UL) : 0u;
		uintptr_t smmu = hc ? ml_io_map(0x15000000UL, 0x100000UL) : 0u;
		if (hc && phy && smmu) {
			mmio_w32(hc, 0x24u, 0u);
			mmio_w32(hc, 0x18u, 0u);
			if (!(mmio_r32(hc, 0x34u) & 1u)) {
				mmio_w32(hc, 0x34u, 1u);
				for (unsigned i = 0; i < 10000u && !(mmio_r32(hc, 0x34u) & 1u); i++) dwc3_delay_us(10);
			}
			if ((mmio_r32(hc, 0x34u) & 1u) && !(mmio_r32(phy, 0xd80u) & 1u)) {
				mmio_w32(phy, 0xc08u, mmio_r32(phy, 0xc08u) | 1u);
				dwc3_delay_us(10);
				mmio_w32(phy, 0xc04u, mmio_r32(phy, 0xc04u) | 1u);
				for (unsigned i = 0; i < (unsigned)(sizeof(sm8250_ufs_phy_tbl)/sizeof(sm8250_ufs_phy_tbl[0])); i++) {
					mmio_w32(phy, sm8250_ufs_phy_tbl[i].off, sm8250_ufs_phy_tbl[i].val);
				}
				mmio_w32(phy, 0xc08u, mmio_r32(phy, 0xc08u) & ~1u);
				mmio_w32(phy, 0xc00u, mmio_r32(phy, 0xc00u) | 1u);
				for (unsigned i = 0; i < 10000u && !(mmio_r32(phy, 0xd80u) & 1u); i++) dwc3_delay_us(10);
			}
			static const uint32_t sym_clks[] = { 0x7701cu, 0x77020u, 0x770b8u };
			for (unsigned k = 0; k < 3u; k++) mmio_w32(gcc, sym_clks[k], mmio_r32(gcc, sym_clks[k]) | 1u);
			dwc3_delay_us(100);
			if ((mmio_r32(phy, 0xd80u) & 1u) && (mmio_r32(hc, 0x30u) & 0x0fu) != 0x0fu) {
				ufs_dme_link_startup(hc, "UFS-RO-DME-LINK");
			}
			uintptr_t dma_va = 0u;
			uint64_t  dma_pa = 0u;
			if ((mmio_r32(hc, 0x30u) & 0x0fu) == 0x0fu &&
			    ufs_cold_start_utrl_ro(hc, smmu, "UFS-RO", &dma_va, &dma_pa)) {

				volatile uint8_t *ucd = (volatile uint8_t *)(dma_va + 0x1000u);
				volatile uint8_t *rsp = (volatile uint8_t *)(dma_va + 0x1000u + 512u);
				uint32_t ocs = 0xffu;
				int rc = -1;
				for (unsigned n = 0; n < 5u; n++) {
					for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
					ucd[3] = (uint8_t)(1u + n);
					rc = ufs_submit_ro(hc, dma_va, dma_pa, 0u, 0u, &ocs);
					if (rc == 0 && rsp[0] == 0x20u) break;
					dwc3_delay_us(5000);
				}
				stamp(); emit("UFS-RO-NOP: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
				emit(" rsp0="); emit_hex(rsp[0], 2); probe_line_flush();

				if (rc == 0 && rsp[0] == 0x20u) {
					/* 1. Strictly RO Query READ_DESCRIPTOR: Device (idn=0) & Unit LUN0 (idn=2, idx=0) */
					uint8_t devd[96] = {0}, unitd[64] = {0};
					unsigned dlen = 0, ulen = 0;
					int rqd = ufs_query_read_desc(hc, dma_va, dma_pa, 0x00u, 0x00u, 10u, devd, 96u, &dlen);
					stamp(); emit("UFS-RO-DEVDESC: rc="); emit_number((unsigned)(rqd < 0 ? -rqd : rqd), 1);
					emit(" len="); emit_number(dlen, 1);
					if (rqd == 0 && dlen >= 0x1au) {
						uint16_t spec = ((uint16_t)devd[0x10] << 8) | devd[0x11];
						uint16_t mfr  = ((uint16_t)devd[0x18] << 8) | devd[0x19];
						emit(" nLU="); emit_number(devd[6], 1);
						emit(" spec="); emit_hex(spec, 4);
						emit(" mfr="); emit_hex(mfr, 4);
					}
					probe_line_flush();

					int rqu = ufs_query_read_desc(hc, dma_va, dma_pa, 0x02u, 0x00u, 11u, unitd, 64u, &ulen);
					stamp(); emit("UFS-RO-UNIT0: rc="); emit_number((unsigned)(rqu < 0 ? -rqu : rqu), 1);
					emit(" len="); emit_number(ulen, 1);
					if (rqu == 0 && ulen >= 0x13u) {
						unsigned lba_exp = unitd[0x0a];
						uint64_t lba_cnt = 0;
						for (unsigned b = 0; b < 8u; b++) lba_cnt = (lba_cnt << 8) | unitd[0x0bu + b];
						uint64_t blk_sz = (lba_exp >= 9u && lba_exp <= 16u) ? (1ULL << lba_exp) : 4096ULL;
						uint64_t sec512 = lba_cnt * (blk_sz / 512ULL);
						emit(" en="); emit_number(unitd[3], 1);
						emit(" blk_bytes="); emit_number(blk_sz, 1);
						emit(" blocks="); emit_number(lba_cnt, 1);
						emit(" sectors_512b="); emit_number(sec512, 1);
					}
					probe_line_flush();

					/* 2. TUR + print exact Sense Key/ASC/ASCQ if CHECK CONDITION */
					for (unsigned i = 0; i < 1024u; i++) ucd[i] = 0u;
					ucd[0] = 0x01u; ucd[1] = 0x00u; ucd[2] = 0x00u; ucd[3] = 12u;
					rc = ufs_submit_ro(hc, dma_va, dma_pa, 0u, 0u, &ocs);
					stamp(); emit("UFS-RO-TUR: rc="); emit_number((unsigned)(rc < 0 ? -rc : rc), 1);
					emit(" scsi="); emit_hex(((uint32_t)rsp[6] << 8) | rsp[7], 4);
					emit(" slen="); emit_number(((unsigned)rsp[32] << 8) | rsp[33], 1);
					emit(" SK="); emit_hex(rsp[36] & 0x0fu, 2);
					emit(" ASC="); emit_hex(rsp[46], 2);
					emit(" ASCQ="); emit_hex(rsp[47], 2); probe_line_flush();
				}
				mmio_w32(hc, 0x60u, 0u);
			}
		}
	}
	stamp(); emit("PROBE-STORAGE-RO: DONE"); probe_line_flush();
}

#endif /* TB371FC_RPMH_PROBES_H */
