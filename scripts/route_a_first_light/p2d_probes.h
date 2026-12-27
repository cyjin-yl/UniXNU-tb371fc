/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Phase 2D batched real-silicon hardware bring-up probes for Lenovo TB371FC:
 *   1) QCA6390 PMU rails (via live cmd-db + Apps RSC DRV2) + BT_EN (GPIO21) +
 *      GENI HS-UART6 (0x00998000, 115200 8N1) QCA EDL version & HCI_Reset probe
 *      (never reads or prints any Bluetooth MAC / BD_ADDR).
 *   2) PCIe0 RC (0x01c00000) + QMP Gen3x1 PHY (0x01c06000, full SM8250 init
 *      sequence) + WLAN_EN (GPIO20) + PERST# (GPIO79) + link training +
 *      strictly read-only QCA6390 (17cb:1101) config-space & MHI/BHI probe
 *      (never writes BHI/OTP/firmware; never reads/prints BHI_SERIALNU).
 *   3) Adreno 650 GPU CX + GX (gfx.lvl + GX_GDSCR 0x100c / CFG 0x1010 /
 *      DOMAIN 0x1508, gated on probe-gx=1 or real DRV2 v2.0) + QFPROM speed-bin
 *      + strictly read-only RBBM_STATUS / CP_ALWAYS_ON_COUNTER when GX is ON.
 */
#ifndef TB371FC_P2D_PROBES_H
#define TB371FC_P2D_PROBES_H

struct p2d_phy_reg {
	uint16_t off;
	uint8_t val;
};

/* Verified SM8250 QMP Gen3x1 PCIe0 PHY digital init table (99 writes). */
static const struct p2d_phy_reg p2d_pcie0_phy_seq[] = {
	{ 0x840, 0x03 }, { 0x094, 0x08 }, { 0x154, 0x34 }, { 0x16c, 0x08 },
	{ 0x058, 0x0f }, { 0x0a4, 0x42 }, { 0x110, 0x24 }, { 0x11c, 0x03 },
	{ 0x118, 0xb4 }, { 0x10c, 0x02 }, { 0x1bc, 0x11 }, { 0x0bc, 0x82 },
	{ 0x0d4, 0x03 }, { 0x0d0, 0x55 }, { 0x0cc, 0x55 }, { 0x0b0, 0x1a },
	{ 0x0ac, 0x0a }, { 0x0c4, 0x68 }, { 0x0e0, 0x02 }, { 0x0dc, 0xaa },
	{ 0x0d8, 0xab }, { 0x0b8, 0x34 }, { 0x0b4, 0x14 }, { 0x158, 0x01 },
	{ 0x074, 0x06 }, { 0x07c, 0x16 }, { 0x084, 0x36 }, { 0x078, 0x06 },
	{ 0x080, 0x16 }, { 0x088, 0x36 }, { 0x1b0, 0x1e }, { 0x1ac, 0xca },
	{ 0x1b8, 0x18 }, { 0x1b4, 0xa2 }, { 0x050, 0x07 }, { 0x010, 0x01 },
	{ 0x01c, 0x31 }, { 0x020, 0x01 }, { 0x024, 0xde }, { 0x028, 0x07 },
	{ 0x030, 0x4c }, { 0x034, 0x06 }, { 0x29c, 0x12 }, { 0x284, 0x35 },
	{ 0x23c, 0x11 }, { 0x51c, 0x03 }, { 0x518, 0x1c }, { 0x524, 0x1e },
	{ 0x4e8, 0x00 }, { 0x4ec, 0x0e }, { 0x4f0, 0x4a }, { 0x4f4, 0x0f },
	{ 0x5b4, 0x04 }, { 0x434, 0x7f }, { 0x444, 0x70 }, { 0x510, 0x17 },
	{ 0x4d4, 0x04 }, { 0x4d8, 0x07 }, { 0x598, 0xd4 }, { 0x59c, 0x54 },
	{ 0x5a0, 0xdb }, { 0x5a4, 0x3b }, { 0x5a8, 0x31 }, { 0x584, 0x24 },
	{ 0x588, 0xe4 }, { 0x58c, 0xec }, { 0x590, 0x3b }, { 0x594, 0x36 },
	{ 0x570, 0x3f }, { 0x574, 0x3f }, { 0x578, 0xff }, { 0x57c, 0x7f },
	{ 0x580, 0x14 }, { 0x4fc, 0x00 }, { 0x4f8, 0xc0 }, { 0x460, 0x30 },
	{ 0x464, 0x00 }, { 0x5bc, 0x0c }, { 0x4dc, 0x1b }, { 0x408, 0x0c },
	{ 0x414, 0x03 }, { 0x5b8, 0x30 }, { 0x9a4, 0x01 }, { 0xc90, 0x00 },
	{ 0xc40, 0x01 }, { 0xc48, 0x01 }, { 0xc50, 0x00 }, { 0xcb4, 0x33 },
	{ 0xcbc, 0x00 }, { 0xce0, 0x58 }, { 0xca4, 0x0f }, { 0x048, 0x90 },
	{ 0xc1c, 0xc1 }, { 0x988, 0x77 }, { 0x998, 0x0b }, { 0x8dc, 0x0d },
	{ 0x9ec, 0x12 }, { 0x800, 0x00 }, { 0x844, 0x03 },
};

static int
p2d_gcc_rcg_update(uintptr_t gcc, uint32_t rcgr_off, uint32_t cfg,
                   int has_mnd, uint32_t m_val, uint32_t n_val, uint32_t d_val)
{
	mmio_w32(gcc, rcgr_off + 0x04u, cfg);
	if (has_mnd) {
		mmio_w32(gcc, rcgr_off + 0x08u, m_val);
		mmio_w32(gcc, rcgr_off + 0x0cu, n_val);
		mmio_w32(gcc, rcgr_off + 0x10u, d_val);
	}
	uint32_t cmd = mmio_r32(gcc, rcgr_off);
	mmio_w32(gcc, rcgr_off, cmd | 1u);
	for (unsigned i = 0; i < 2000u; i++) {
		if ((mmio_r32(gcc, rcgr_off) & 1u) == 0u) return 0;
		dwc3_delay_us(5);
	}
	return -1;
}

static int
p2d_gcc_wait_cbcr(uintptr_t gcc, uint32_t off)
{
	for (unsigned i = 0; i < 4000u; i++) {
		uint32_t v = mmio_r32(gcc, off);
		if ((v & (1u << 31)) == 0u || (v & 2u) != 0u) return 0;
		dwc3_delay_us(5);
	}
	return -1;
}

static int
p2d_iatu_out(uintptr_t iatu, uint32_t region, uint32_t type,
             uint64_t cpu_base, uint64_t size, uint64_t target)
{
	uint32_t base = region * 0x200u;
	uint64_t limit = cpu_base + size - 1ULL;
	mmio_w32(iatu, base + 0x08u, (uint32_t)(cpu_base & 0xffffffffu));
	mmio_w32(iatu, base + 0x0cu, (uint32_t)(cpu_base >> 32));
	mmio_w32(iatu, base + 0x10u, (uint32_t)(limit & 0xffffffffu));
	mmio_w32(iatu, base + 0x14u, (uint32_t)(target & 0xffffffffu));
	mmio_w32(iatu, base + 0x18u, (uint32_t)(target >> 32));
	mmio_w32(iatu, base + 0x00u, type);
	mmio_w32(iatu, base + 0x04u, (1u << 31));
	for (unsigned i = 0; i < 2000u; i++) {
		if (mmio_r32(iatu, base + 0x04u) & (1u << 31)) return 0;
		dwc3_delay_us(5);
	}
	return -1;
}

static int
p2d_uart_tx(uintptr_t se, const uint8_t *buf, unsigned len)
{
	mmio_w32(se, 0x0618u, 0xffffffffu); /* M_IRQ_CLEAR */
	mmio_w32(se, 0x0270u, len);         /* UART_TX_TRANS_LEN */
	mmio_w32(se, 0x0600u, 0x08000000u); /* M_CMD0: UART_START_TX */
	for (unsigned pos = 0; pos < len; pos += 4u) {
		uint32_t w = 0u;
		for (unsigned b = 0; b < 4u && (pos + b) < len; b++) {
			w |= ((uint32_t)buf[pos + b]) << (b * 8u);
		}
		int sp = 0;
		for (unsigned p = 0; p < 5000u; p++) {
			if ((mmio_r32(se, 0x0800u) & 0x0fffffffu) < 16u) { sp = 1; break; }
			dwc3_delay_us(10);
		}
		if (!sp) return -1;
		mmio_w32(se, 0x0700u, w); /* TX_FIFOn */
	}
	for (unsigned p = 0; p < 10000u; p++) {
		if (mmio_r32(se, 0x0610u) & 1u) { /* M_CMD_DONE */
			mmio_w32(se, 0x0618u, 1u);
			return 0;
		}
		dwc3_delay_us(10);
	}
	return -2;
}

static unsigned
p2d_uart_rx_drain(uintptr_t se, uint8_t *out, unsigned cap, unsigned wait_ms)
{
	unsigned got = 0u;
	unsigned idle_loops = 0u;
	unsigned max_loops = wait_ms * 10u; /* 100 us per loop */
	for (unsigned p = 0; p < max_loops && got < cap; p++) {
		uint32_t rxfs = mmio_r32(se, 0x0804u);
		uint32_t words = rxfs & 0x0fffffffu;
		if (words > 0u) {
			unsigned valid = 4u;
			if (words == 1u && (rxfs & (1u << 31))) {
				unsigned last = (rxfs >> 28) & 7u;
				if (last > 0u && last <= 4u) valid = last;
			}
			uint32_t w = mmio_r32(se, 0x0780u);
			if (words == 1u && (rxfs & (1u << 31))) {
				mmio_w32(se, 0x0648u, (1u << 27)); /* clear RX_FIFO_LAST */
			}
			for (unsigned b = 0; b < valid && got < cap; b++) {
				out[got++] = (uint8_t)((w >> (b * 8u)) & 0xffu);
			}
			idle_loops = 0u;
			continue;
		}
		if (got > 0u && ++idle_loops >= 300u) break; /* 30 ms quiet after reply */
		dwc3_delay_us(100);
	}
	return got;
}

static void
probe_run_p2d_all(void)
{
	stamp(); emit("PROBE-P2D-ALL: START"); probe_line_flush();

	uintptr_t cdb   = ml_io_map(0x80860000UL, 0x20000UL);
	uintptr_t drv2  = ml_io_map(0x18220000UL, 0x10000UL);
	uintptr_t gcc   = ml_io_map(0x00100000UL, 0xb0000UL);
	uintptr_t tlmm  = ml_io_map(0x0f000000UL, 0xd00000UL);
	if (!cdb || !drv2 || !gcc || !tlmm) {
		stamp(); emit("P2D: map failed"); probe_line_flush();
		return;
	}

	uint32_t drv_id = mmio_r32(drv2, 0x0000u);
	int is_real_drv2 = (drv_id == 0x00020000u);
	int do_gx = hw_probe_gx_enable || is_real_drv2;

	/* =====================================================================
	 * 0. Shared QCA6390 PMU & PCIe0 QMP PHY RPMh Rails (live cmd-db lookup)
	 * ===================================================================== */
	struct cmd_db_res tmp;
	uint32_t a_s4a  = cmd_db_lookup_slv(cdb, "smpa4",    SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_s5a  = cmd_db_lookup_slv(cdb, "smpa5",    SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_s6a  = cmd_db_lookup_slv(cdb, "smpa6",    SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_s8c  = cmd_db_lookup_slv(cdb, "smpc8",    SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_l5a  = cmd_db_lookup_slv(cdb, "ldoa5",    SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_l9a  = cmd_db_lookup_slv(cdb, "ldoa9",    SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_qphy = cmd_db_lookup_slv(cdb, "qphy.lvl", SM8250_CMD_DB_SLV_ARC, &tmp) ? tmp.addr : 0u;
	uint32_t a_cx   = cmd_db_lookup_slv(cdb, "cx.lvl",   SM8250_CMD_DB_SLV_ARC, &tmp) ? tmp.addr : 0u;
	uint32_t a_mx   = cmd_db_lookup_slv(cdb, "mx.lvl",   SM8250_CMD_DB_SLV_ARC, &tmp) ? tmp.addr : 0u;
	uint32_t a_gfx  = cmd_db_lookup_slv(cdb, "gfx.lvl",  SM8250_CMD_DB_SLV_ARC, &tmp) ? tmp.addr : 0u;

	int r_s4a = a_s4a ? rpmh_vrm_enable_mv(drv2, a_s4a, 1800u, 7u) : -1;
	int r_s6a = a_s6a ? rpmh_vrm_enable_mv(drv2, a_s6a,  952u, 7u) : -1;
	int r_s8c = a_s8c ? rpmh_vrm_enable_mv(drv2, a_s8c, 1352u, 7u) : -1;
	int r_s5a = a_s5a ? rpmh_vrm_enable_mv(drv2, a_s5a, 1904u, 7u) : -1;
	int r_l5a = a_l5a ? rpmh_vrm_enable_mv(drv2, a_l5a,  880u, 7u) : -1;
	int r_l9a = a_l9a ? rpmh_vrm_enable_mv(drv2, a_l9a, 1200u, 7u) : -1;
	int r_qphy = a_qphy ? rpmh_drv2_amc_cmd(drv2, SM8250_RSC_MSG_WRITE8, a_qphy, 1u, NULL) : -1;

	stamp(); emit("P2D-RAILS: DRV_ID="); emit_hex(drv_id, 8);
	emit(" s4a="); emit_hex(a_s4a, 6); emit("/"); emit_number((unsigned)(r_s4a < 0 ? -r_s4a : r_s4a), 1);
	emit(" s6a="); emit_hex(a_s6a, 6); emit("/"); emit_number((unsigned)(r_s6a < 0 ? -r_s6a : r_s6a), 1);
	emit(" s8c="); emit_hex(a_s8c, 6); emit("/"); emit_number((unsigned)(r_s8c < 0 ? -r_s8c : r_s8c), 1);
	emit(" s5a="); emit_hex(a_s5a, 6); emit("/"); emit_number((unsigned)(r_s5a < 0 ? -r_s5a : r_s5a), 1);
	emit(" l5a="); emit_hex(a_l5a, 6); emit("/"); emit_number((unsigned)(r_l5a < 0 ? -r_l5a : r_l5a), 1);
	emit(" l9a="); emit_hex(a_l9a, 6); emit("/"); emit_number((unsigned)(r_l9a < 0 ? -r_l9a : r_l9a), 1);
	emit(" qphy="); emit_hex(a_qphy, 6); emit("/"); emit_number((unsigned)(r_qphy < 0 ? -r_qphy : r_qphy), 1);
	probe_line_flush();
	dwc3_delay_us(15000);

	/* =====================================================================
	 * 1. QCA6390 Bluetooth UART6 (0x00998000) + BT_EN (GPIO21) + HCI Probe
	 * ===================================================================== */
	{
		uintptr_t qup0 = ml_io_map(0x009c0000UL, 0x2000UL);
		uintptr_t se6  = ml_io_map(0x00998000UL, 0x4000UL);

		/* Enable GCC QUP0 wrapper + SE6 clocks. */
		uint32_t v1 = mmio_r32(gcc, 0x52008u);
		mmio_w32(gcc, 0x52008u, v1 | (1u << 6) | (1u << 7) | (1u << 8) | (1u << 9) | (1u << 16));
		uint32_t rcg_pre = mmio_r32(gcc, 0x17730u);
		uint32_t cfg_pre = mmio_r32(gcc, 0x17734u);
		uint32_t m_pre   = mmio_r32(gcc, 0x17738u);
		uint32_t n_pre   = mmio_r32(gcc, 0x1773cu);
		/* Set SE6 RCG to exact 7,372,800 Hz from 19.2 MHz TCXO: M=48, N=125. */
		int rcg_rc = p2d_gcc_rcg_update(gcc, 0x17730u, (2u << 12), 1, 0x0030u, 0xffb2u, 0xff82u);
		int c_ok = (p2d_gcc_wait_cbcr(gcc, 0x17004u) == 0 &&
		            p2d_gcc_wait_cbcr(gcc, 0x17008u) == 0 &&
		            p2d_gcc_wait_cbcr(gcc, 0x23000u) == 0 &&
		            p2d_gcc_wait_cbcr(gcc, 0x23008u) == 0 &&
		            p2d_gcc_wait_cbcr(gcc, 0x1772cu) == 0);

		/* Configure TLMM GPIO16..19 (NORTH tile) for qup6 UART, toggle BT_EN (GPIO21). */
		const uint32_t north = 0x00900000u;
		mmio_w32(tlmm, north + 16u * 0x1000u, (1u << 2) | 1u); /* CTS: pull-down */
		mmio_w32(tlmm, north + 17u * 0x1000u, (1u << 2) | 0u); /* RFR */
		mmio_w32(tlmm, north + 18u * 0x1000u, (1u << 2) | 0u); /* TX */
		mmio_w32(tlmm, north + 19u * 0x1000u, (1u << 2) | 3u); /* RX: pull-up */

		uint32_t sw_pre = mmio_r32(tlmm, north + 124u * 0x1000u + 4u) & 1u;
		/* Clean BT_EN pulse LOW 10 ms -> HIGH 120 ms (16 mA pull-up output). */
		mmio_w32(tlmm, north + 21u * 0x1000u + 4u, 0u);
		mmio_w32(tlmm, north + 21u * 0x1000u + 0u, 3u | (7u << 6) | (1u << 9));
		dwc3_delay_us(10000);
		mmio_w32(tlmm, north + 21u * 0x1000u + 4u, (1u << 1));
		dwc3_delay_us(120000);
		uint32_t sw_post = mmio_r32(tlmm, north + 124u * 0x1000u + 4u) & 1u;
		uint32_t cts_in  = mmio_r32(tlmm, north + 16u * 0x1000u + 4u) & 1u;

		uint32_t hwver = (!hw_probe_skip_uart6 && qup0) ? mmio_r32(qup0, 0x0004u) : 0u;
		uint32_t fwrev = (!hw_probe_skip_uart6 && se6 && c_ok) ? mmio_r32(se6, 0x0068u) : 0u;
		uint32_t proto = (fwrev >> 8) & 0xffu;

		stamp(); emit("P2D-BT-INIT: clk_ok="); emit_number((unsigned)c_ok, 1);
		emit(" rcg_rc="); emit_number((unsigned)(rcg_rc < 0 ? -rcg_rc : rcg_rc), 1);
		emit(" rcg_pre="); emit_hex(rcg_pre, 8); emit("/"); emit_hex(cfg_pre, 8);
		emit(" mn_pre="); emit_hex(m_pre, 4); emit("/"); emit_hex(n_pre, 4);
		emit(" wrap="); emit_hex(hwver, 8); emit(" fw="); emit_hex(fwrev, 8);
		emit(" sw="); emit_number(sw_pre, 1); emit("->"); emit_number(sw_post, 1);
		emit(" cts="); emit_number(cts_in, 1); probe_line_flush();

		if (!hw_probe_skip_uart6 && se6 && c_ok && proto == 2u) {
			/* Cancel any lingering M/S commands from prior OS before reconfig. */
			if (mmio_r32(se6, 0x0040u) & 1u) {
				mmio_w32(se6, 0x0604u, 1u); /* M_CMD_CTRL_REG cancel */
				dwc3_delay_us(1000);
			}
			if (mmio_r32(se6, 0x0040u) & (1u << 12)) {
				mmio_w32(se6, 0x0634u, 1u); /* S_CMD_CTRL_REG cancel */
				dwc3_delay_us(1000);
			}
			mmio_w32(se6, 0x0614u, 0u);
			mmio_w32(se6, 0x0644u, 0u);
			mmio_w32(se6, 0x0258u, 0u);          /* FIFO mode */
			mmio_w32(se6, 0x0268u, 8u);          /* TX_WORD_LEN = 8 */
			mmio_w32(se6, 0x028cu, 8u);          /* RX_WORD_LEN = 8 */
			mmio_w32(se6, 0x026cu, 0u);          /* 1 stop bit */
			mmio_w32(se6, 0x02a4u, 0u);          /* no parity */
			mmio_w32(se6, 0x02a8u, 0u);
			mmio_w32(se6, 0x025cu, 0x2u);        /* TX_TRANS_CFG: CTS_DISABLE for bring-up */
			mmio_w32(se6, 0x0280u, 0u);          /* RX_TRANS_CFG */
			mmio_w32(se6, 0x0294u, 160u);        /* RX_STALE_CNT */
			mmio_w32(se6, 0x0260u, 0x4380eu);
			mmio_w32(se6, 0x0264u, 0xc3e0eu);
			mmio_w32(se6, 0x0284u, 0x4380eu);
			mmio_w32(se6, 0x0288u, 0xc3e0eu);
			mmio_w32(se6, 0x02acu, 0u);          /* MANUAL_RFR: assert RFR LOW (ready) */
			mmio_w32(se6, 0x0048u, (4u << 4) | 1u); /* 7.3728MHz / (16*4) = 115200 */
			mmio_w32(se6, 0x004cu, (4u << 4) | 1u);
			mmio_w32(se6, 0x0618u, 0xffffffffu);
			mmio_w32(se6, 0x0648u, 0xffffffffu);
			/* Start RX before TX. */
			mmio_w32(se6, 0x0630u, 0x08000000u);
			dwc3_delay_us(2000);

			/* 1) QCA EDL GET_APPVER: 01 00 fc 01 19 */
			const uint8_t cmd_ver[5] = { 0x01u, 0x00u, 0xfcu, 0x01u, 0x19u };
			uint8_t rx1[32] = {0};
			int tx1 = p2d_uart_tx(se6, cmd_ver, sizeof(cmd_ver));
			unsigned n1 = p2d_uart_rx_drain(se6, rx1, sizeof(rx1), 250u);
			stamp(); emit("P2D-BT-APPVER: tx="); emit_number((unsigned)(tx1 < 0 ? -tx1 : tx1), 1);
			emit(" rx_n="); emit_number(n1, 1);
			if (n1 > 0u) {
				emit(" hex=");
				for (unsigned i = 0; i < n1 && i < 24u; i++) emit_hex(rx1[i], 2);
			}
			probe_line_flush();

			/* 2) Standard HCI_Reset: 01 03 0c 00 */
			const uint8_t cmd_rst[4] = { 0x01u, 0x03u, 0x0cu, 0x00u };
			uint8_t rx2[32] = {0};
			int tx2 = p2d_uart_tx(se6, cmd_rst, sizeof(cmd_rst));
			unsigned n2 = p2d_uart_rx_drain(se6, rx2, sizeof(rx2), 250u);
			stamp(); emit("P2D-BT-RESET: tx="); emit_number((unsigned)(tx2 < 0 ? -tx2 : tx2), 1);
			emit(" rx_n="); emit_number(n2, 1);
			if (n2 > 0u) {
				emit(" hex=");
				for (unsigned i = 0; i < n2 && i < 24u; i++) emit_hex(rx2[i], 2);
			}
			probe_line_flush();
		}
	}

	/* =====================================================================
	 * 2. PCIe0 RC (0x01c00000) + QMP Gen3x1 PHY + QCA6390 (17cb:1101) RO
	 * ===================================================================== */
	{
		const uint32_t north = 0x00900000u;
		uintptr_t parf = ml_io_map(0x01c00000UL, 0x3000UL);
		uintptr_t phy  = ml_io_map(0x01c06000UL, 0x1000UL);
		uintptr_t dbi  = ml_io_map(0x60000000UL, 0x2000UL); /* DBI + iATU at +0x1000 */
		uintptr_t cfg0 = ml_io_map(0x60100000UL, 0x2000UL);

		/* Assert WLAN_EN (GPIO20) HIGH (16 mA pull-up) and PERST# (GPIO79) LOW. */
		mmio_w32(tlmm, north + 79u * 0x1000u + 4u, 0u);
		mmio_w32(tlmm, north + 79u * 0x1000u + 0u, 1u | (1u << 9)); /* pull-down OE */
		mmio_w32(tlmm, north + 80u * 0x1000u + 0u, 3u | (1u << 2)); /* CLKREQ# pci_e0 */
		uint32_t wake_in = mmio_r32(tlmm, north + 81u * 0x1000u + 4u) & 1u;

		mmio_w32(tlmm, north + 20u * 0x1000u + 4u, (1u << 1));
		mmio_w32(tlmm, north + 20u * 0x1000u + 0u, 3u | (7u << 6) | (1u << 9));
		dwc3_delay_us(100000); /* 100 ms for QCA6390 PMU WLAN LDOs */

		/* GCC PCIE_0_GDSC + resets + clocks. */
		uint32_t gdscr = mmio_r32(gcc, 0x6b004u);
		mmio_w32(gcc, 0x6b004u, gdscr & ~1u);
		int gdsc_ok = 0;
		for (unsigned i = 0; i < 4000u; i++) {
			if (mmio_r32(gcc, 0x6b004u) & (1u << 31)) { gdsc_ok = 1; break; }
			dwc3_delay_us(5);
		}
		/* Pulse resets cleanly then release. */
		mmio_w32(gcc, 0x6b000u, 1u);
		mmio_w32(gcc, 0x6c01cu, 1u);
		mmio_w32(gcc, 0x6c020u, 1u);
		dwc3_delay_us(100);
		mmio_w32(gcc, 0x6b000u, 0u);
		mmio_w32(gcc, 0x6c01cu, 0u);
		mmio_w32(gcc, 0x6c020u, 0u);
		dwc3_delay_us(100);

		/* Ensure GPLL0 is voted ON (0x52018 bit 0) before switching refgen to GPLL0. */
		mmio_w32(gcc, 0x52018u, mmio_r32(gcc, 0x52018u) | 1u);
		for (unsigned i = 0; i < 1000u; i++) {
			if (mmio_r32(gcc, 0x0000u) & (1u << 31)) break;
			dwc3_delay_us(5);
		}
		/* Configure aux (1 MHz: 19.2 * 5 / 96) and refgen (100 MHz: GPLL0 / 6). */
		int aux_rcg = p2d_gcc_rcg_update(gcc, 0x6b038u, (2u << 12), 1, 5u, 0xffa4u, 0xff9fu);
		int gpll0_ok = ((mmio_r32(gcc, 0x0000u) & (1u << 31)) != 0u && (mmio_r32(gcc, 0x0004u) & 0xffffu) != 0u);
		int ref_rcg = p2d_gcc_rcg_update(gcc, 0x6f014u, gpll0_ok ? ((1u << 8) | 11u) : 0u, 0, 0, 0, 0);

		uint32_t v1 = mmio_r32(gcc, 0x52008u);
		mmio_w32(gcc, 0x52008u, v1 | 0x2fu); /* slv, mstr, cfg, aux, slv_q2a */
		const uint32_t dir_clks[5] = { 0x6f004u, 0x6f02cu, 0x8c004u, 0x9000cu, 0x8d058u };
		for (unsigned i = 0; i < 5u; i++) {
			mmio_w32(gcc, dir_clks[i], mmio_r32(gcc, dir_clks[i]) | 1u);
		}
		int pcie_clks_ok = (p2d_gcc_wait_cbcr(gcc, 0x6b010u) == 0 &&
		                    p2d_gcc_wait_cbcr(gcc, 0x6b014u) == 0 &&
		                    p2d_gcc_wait_cbcr(gcc, 0x6b01cu) == 0 &&
		                    p2d_gcc_wait_cbcr(gcc, 0x6b024u) == 0 &&
		                    p2d_gcc_wait_cbcr(gcc, 0x6b028u) == 0 &&
		                    p2d_gcc_wait_cbcr(gcc, 0x6f004u) == 0 &&
		                    p2d_gcc_wait_cbcr(gcc, 0x6f02cu) == 0 &&
		                    p2d_gcc_wait_cbcr(gcc, 0x8c004u) == 0);

		stamp(); emit("P2D-PCIE-CLK: gdsc="); emit_number((unsigned)gdsc_ok, 1);
		emit(" clks="); emit_number((unsigned)pcie_clks_ok, 1);
		emit(" rcg="); emit_number((unsigned)(aux_rcg == 0), 1);
		emit("/"); emit_number((unsigned)(ref_rcg == 0), 1);
		emit(" wake="); emit_number(wake_in, 1); probe_line_flush();

		if (parf && phy && dbi && cfg0 && gdsc_ok && pcie_clks_ok) {
			/* PARF pre-PHY setup. */
			mmio_w32(parf, 0x0040u, 0u);          /* PARF_PHY_CTRL: power on */
			mmio_w32(parf, 0x0020u, 0u);          /* PARF_PM_CTRL */
			mmio_w32(parf, 0x0174u, (1u << 4));   /* MHI_CLOCK_RESET_CTRL */
			mmio_w32(parf, 0x1000u, 4u);          /* PARF_DEVICE_TYPE = RC */
			mmio_w32(parf, 0x0358u, 0x04000000u); /* SLV_ADDR_SPACE_SIZE */
			mmio_w32(parf, 0x0350u, 0x00000000u); /* DBI_BASE_ADDR */

			/* Program full 99-register SM8250 QMP Gen3x1 PCIe0 PHY sequence. */
			for (unsigned i = 0; i < (sizeof(p2d_pcie0_phy_seq) / sizeof(p2d_pcie0_phy_seq[0])); i++) {
				mmio_w32(phy, p2d_pcie0_phy_seq[i].off, p2d_pcie0_phy_seq[i].val);
			}

			int phy_rdy = 0;
			uint32_t pcs_st = 0u;
			for (unsigned i = 0; i < 5000u; i++) {
				pcs_st = mmio_r32(phy, 0x0814u);
				if ((pcs_st & (1u << 6)) == 0u) { phy_rdy = 1; break; }
				dwc3_delay_us(10);
			}

			/* Vote PIPE clock after PHY is ready. */
			int pipe_ok = 0;
			if (phy_rdy) {
				mmio_w32(gcc, 0x52008u, mmio_r32(gcc, 0x52008u) | (1u << 4));
				pipe_ok = (p2d_gcc_wait_cbcr(gcc, 0x6b02cu) == 0);
			}

			/* De-assert PERST# (GPIO79 HIGH), configure DBI, enable LTSSM. */
			uint32_t rc_id = 0u, ltssm = 0u, dbg_r1 = 0u, lcs = 0u;
			int link_up = 0;
			if (phy_rdy && pipe_ok) {
				mmio_w32(tlmm, north + 79u * 0x1000u + 4u, (1u << 1));
				dwc3_delay_us(20000);

				rc_id = mmio_r32(dbi, 0x0000u);
				mmio_w32(dbi, 0x0018u, 0x00010100u); /* Pri=0, Sec=1, Sub=1 */
				mmio_w32(dbi, 0x0004u, mmio_r32(dbi, 0x0004u) | 0x06u);
				mmio_w32(parf, 0x01b0u, (1u << 8));  /* PARF_LTSSM_ENABLE */

				for (unsigned i = 0; i < 2000u; i++) {
					ltssm  = mmio_r32(parf, 0x01b0u);
					dbg_r1 = mmio_r32(dbi, 0x072cu);
					lcs    = mmio_r32(dbi, 0x0080u);
					if ((ltssm & 0x3fu) == 0x11u &&
					    (dbg_r1 & (1u << 4)) != 0u &&
					    (lcs & (1u << 29)) != 0u) {
						link_up = 1;
						break;
					}
					dwc3_delay_us(100);
				}
			}

			stamp(); emit("P2D-PCIE-LINK: phy_rdy="); emit_number((unsigned)phy_rdy, 1);
			emit(" pcs="); emit_hex(pcs_st, 4);
			emit(" pipe="); emit_number((unsigned)pipe_ok, 1);
			emit(" rc="); emit_hex(rc_id, 8);
			emit(" ltssm="); emit_hex(ltssm, 4);
			emit(" dbg="); emit_hex(dbg_r1, 8);
			emit(" lcs="); emit_hex(lcs, 8);
			emit(" up="); emit_number((unsigned)link_up, 1); probe_line_flush();

			if (link_up) {
				uintptr_t iatu = dbi + 0x1000UL;
				int i0 = p2d_iatu_out(iatu, 0u, 4u /* CFG0 */, 0x60100000ULL, 0x1000ULL, (1ULL << 24));
				uint32_t ep_id = 0xffffffffu, ep_cmd = 0u, ep_cls = 0u, ep_hdr = 0u;
				uint32_t ep_bar0 = 0u, ep_bar1 = 0u, ep_sub = 0u;
				if (i0 == 0) {
					ep_id   = mmio_r32(cfg0, 0x00u);
					ep_cmd  = mmio_r32(cfg0, 0x04u);
					ep_cls  = mmio_r32(cfg0, 0x08u);
					ep_hdr  = mmio_r32(cfg0, 0x0cu);
					ep_bar0 = mmio_r32(cfg0, 0x10u);
					ep_bar1 = mmio_r32(cfg0, 0x14u);
					ep_sub  = mmio_r32(cfg0, 0x2cu);
				}
				stamp(); emit("P2D-PCIE-EP: iatu0="); emit_number((unsigned)(i0 == 0), 1);
				emit(" vid_did="); emit_hex(ep_id, 8);
				emit(" cmd="); emit_hex(ep_cmd, 8);
				emit(" cls="); emit_hex(ep_cls, 8);
				emit(" hdr="); emit_hex(ep_hdr, 8);
				emit(" bar0="); emit_hex(ep_bar0, 8);
				emit(" bar1="); emit_hex(ep_bar1, 8);
				emit(" sub="); emit_hex(ep_sub, 8); probe_line_flush();

				if (ep_id == 0x110117cbu) {
					uint64_t bar_base = (uint64_t)(ep_bar0 & ~0xfu);
					if ((ep_bar0 & 0x6u) == 0x4u) bar_base |= ((uint64_t)ep_bar1 << 32);
					if (bar_base < 0x60300000ULL || bar_base > 0x63e00000ULL ||
					    (bar_base & 0x1fffffULL) != 0ULL) {
						/* Assign 2 MiB-aligned BAR0 inside SM8250 PCIe0 outbound MMIO window. */
						bar_base = 0x60400000ULL;
						mmio_w32(cfg0, 0x10u, (uint32_t)bar_base);
						if ((ep_bar0 & 0x6u) == 0x4u) mmio_w32(cfg0, 0x14u, 0u);
					}
					/* Always configure RC MEM base/limit and enforce MSE=1, BME=0. */
					mmio_w32(dbi, 0x0020u, 0x63f06030u);
					mmio_w32(cfg0, 0x04u, (ep_cmd & 0xfffbu) | 0x02u);
					int i1 = p2d_iatu_out(iatu, 1u, 0u /* MEM */, bar_base, 0x00200000ULL, bar_base);
					uintptr_t ep_mmio = (i1 == 0) ? ml_io_map(bar_base, 0x00100000UL) : 0;
					if (ep_mmio) {
						uint32_t reglen = mmio_r32(ep_mmio, 0x00u);
						uint32_t mver   = mmio_r32(ep_mmio, 0x08u);
						uint32_t mcfg   = mmio_r32(ep_mmio, 0x10u);
						uint32_t bhioff = mmio_r32(ep_mmio, 0x28u);
						uint32_t mctrl  = mmio_r32(ep_mmio, 0x38u);
						uint32_t mstat  = mmio_r32(ep_mmio, 0x48u);
						stamp(); emit("P2D-QCA-MHI: bar="); emit_hex(bar_base, 8);
						emit(" len="); emit_hex(reglen, 8);
						emit(" ver="); emit_hex(mver, 8);
						emit(" cfg="); emit_hex(mcfg, 8);
						emit(" bhioff="); emit_hex(bhioff, 4);
						emit(" ctrl="); emit_hex(mctrl, 8);
						emit(" stat="); emit_hex(mstat, 8); probe_line_flush();

						if (bhioff >= 0x100u && bhioff <= 0x000ff000u && (bhioff & 3u) == 0u) {
							uint32_t bmin  = mmio_r32(ep_mmio, bhioff + 0x00u);
							uint32_t bmaj  = mmio_r32(ep_mmio, bhioff + 0x04u);
							uint32_t bexe  = mmio_r32(ep_mmio, bhioff + 0x28u); /* BHI_EXECENV */
							uint32_t bst   = mmio_r32(ep_mmio, bhioff + 0x2cu); /* BHI_STATUS */
							uint32_t berr  = mmio_r32(ep_mmio, bhioff + 0x30u); /* BHI_ERRCODE */
							uint32_t bhwv  = mmio_r32(ep_mmio, bhioff + 0x224u);
							/* Privacy: NEVER read or print BHI_SERIALNU (+0x40). */
							stamp(); emit("P2D-QCA-BHI: ver="); emit_hex(bmaj, 4);
							emit("."); emit_hex(bmin, 4);
							emit(" st="); emit_hex(bst, 8);
							emit(" err="); emit_hex(berr, 8);
							emit(" ee="); emit_hex(bexe, 8);
							emit(" hwver="); emit_hex(bhwv, 8); probe_line_flush();
						}
					}
				}
			}
		}
	}

	/* =====================================================================
	 * 3. Adreno 650 GPU CX + GX (gfx.lvl + GX_GDSCR) + QFPROM + RO RBBM
	 * ===================================================================== */
	{
		uintptr_t gpucc  = ml_io_map(0x03d90000UL, 0x9000UL);
		uintptr_t gmu    = ml_io_map(0x03d6a000UL, 0x30000UL);
		uintptr_t rbbm   = ml_io_map(0x03d00000UL, 0x4000UL);
		uintptr_t qfprom = ml_io_map(0x00784000UL, 0x1000UL);

		uint32_t sb_raw = (qfprom && do_gx) ? mmio_r32(qfprom, 0x198u) : 0u;
		uint32_t sb_val = (sb_raw >> 29) & 0x7u; /* byte 0x19b bits [7:5] */

		int r_cx  = a_cx  ? rpmh_drv2_amc_cmd(drv2, SM8250_RSC_MSG_WRITE8, a_cx, 3u, NULL) : -1;
		int r_mx  = a_mx  ? rpmh_drv2_amc_cmd(drv2, SM8250_RSC_MSG_WRITE8, a_mx, 5u, NULL) : -1;
		int r_gfx = a_gfx ? rpmh_drv2_amc_cmd(drv2, SM8250_RSC_MSG_WRITE8, a_gfx, 2u, NULL) : -1; /* 64 LOW_SVS */

		/* GCC GPU CFG_AHB + GPLL0 votes + MEMNOC/AXI. */
		mmio_w32(gcc, 0x71004u, mmio_r32(gcc, 0x71004u) | 1u);
		mmio_w32(gcc, 0x52000u, mmio_r32(gcc, 0x52000u) | (1u << 15) | (1u << 16));
		mmio_w32(gcc, 0x71154u, mmio_r32(gcc, 0x71154u) | 1u);
		mmio_w32(gcc, 0x7100cu, mmio_r32(gcc, 0x7100cu) | 1u);
		dwc3_delay_us(50);

		uint32_t cx_gdscr = 0u, ahb_c = 0x80000000u, gmu_c = 0x80000000u, gx_gmu_c = 0x80000000u;
		int cx_on = 0;
		int rcg_root_on = 0;
		int gcc_cfg_ahb_on = ((mmio_r32(gcc, 0x71004u) & 1u) != 0u);
		if (gpucc && gcc_cfg_ahb_on && (!is_real_drv2 || r_cx == 0)) {
			/* Power on CX_GDSCR. */
			mmio_w32(gpucc, 0x106cu, mmio_r32(gpucc, 0x106cu) & ~1u);
			for (unsigned i = 0; i < 1000u; i++) {
				cx_gdscr = mmio_r32(gpucc, 0x106cu);
				if ((cx_gdscr & (1u << 31)) || (mmio_r32(gpucc, 0x1540u) & (1u << 31))) {
					cx_on = 1; break;
				}
				dwc3_delay_us(10);
			}
			if (cx_on) {
				/* Configure gpu_cc_gmu_clk_src to 200 MHz (GPLL0_DIV / 1.5: sel=6, hid=2). */
				mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) | 2u);
				for (unsigned i = 0; i < 500u; i++) {
					if ((mmio_r32(gpucc, 0x1120u) & (1u << 31)) == 0u) {
						rcg_root_on = 1;
						break;
					}
					dwc3_delay_us(2);
				}
				if (rcg_root_on) {
					uint32_t gcfg = mmio_r32(gpucc, 0x1124u);
					mmio_w32(gpucc, 0x1124u, (gcfg & ~0x0010371fu) | (6u << 8) | 2u);
					mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) | 1u);
					for (unsigned i = 0; i < 500u; i++) {
						if ((mmio_r32(gpucc, 0x1120u) & 1u) == 0u) break;
						dwc3_delay_us(2);
					}
					mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) & ~2u);

					mmio_w32(gpucc, 0x1098u, (mmio_r32(gpucc, 0x1098u) & ~0xff0u) | 0xff0u | 1u);
					mmio_w32(gpucc, 0x1078u, mmio_r32(gpucc, 0x1078u) | 1u);
					mmio_w32(gpucc, 0x109cu, mmio_r32(gpucc, 0x109cu) | 1u);
					mmio_w32(gpucc, 0x1064u, mmio_r32(gpucc, 0x1064u) | 1u);
					mmio_w32(gpucc, 0x5000u, mmio_r32(gpucc, 0x5000u) | 1u);
					dwc3_delay_us(200);
					ahb_c    = mmio_r32(gpucc, 0x1078u);
					gmu_c    = mmio_r32(gpucc, 0x1098u);
					gx_gmu_c = mmio_r32(gpucc, 0x1064u);
				} else {
					mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) & ~2u);
				}
			}
		}

		stamp(); emit("P2D-GPU-CX: sb="); emit_number(sb_val, 1);
		emit(" cx_rc="); emit_number((unsigned)(r_cx < 0 ? -r_cx : r_cx), 1);
		emit(" mx_rc="); emit_number((unsigned)(r_mx < 0 ? -r_mx : r_mx), 1);
		emit(" gfx_rc="); emit_number((unsigned)(r_gfx < 0 ? -r_gfx : r_gfx), 1);
		emit(" cx_on="); emit_number((unsigned)cx_on, 1);
		emit(" ahb="); emit_hex(ahb_c, 8);
		emit(" gmu="); emit_hex(gmu_c, 8);
		emit(" gx_gmu="); emit_hex(gx_gmu_c, 8);
		emit(" do_gx="); emit_number((unsigned)do_gx, 1); probe_line_flush();

		if (gpucc && cx_on && rcg_root_on && do_gx && (!is_real_drv2 || r_gfx == 0)) {
			uint32_t gx_pre  = mmio_r32(gpucc, 0x100cu);
			uint32_t cfg_pre = mmio_r32(gpucc, 0x1010u);
			uint32_t dom_pre = mmio_r32(gpucc, 0x1508u);
			/* Release GX SW_COLLAPSE, wait for PWR_ON / CFG_POWER_UP_COMPLETE, clear CLAMP_IO. */
			mmio_w32(gpucc, 0x100cu, gx_pre & ~1u);
			uint32_t gx_post = 0u, cfg_post = 0u;
			int gx_on = 0;
			for (unsigned i = 0; i < 1000u; i++) {
				gx_post  = mmio_r32(gpucc, 0x100cu);
				cfg_post = mmio_r32(gpucc, 0x1010u);
				if ((gx_post & (1u << 31)) || (cfg_post & (1u << 16))) {
					gx_on = 1; break;
				}
				dwc3_delay_us(10);
			}
			uint32_t dom_post = dom_pre;
			if (gx_on) {
				mmio_w32(gpucc, 0x1508u, dom_pre & ~0x11u); /* clear CLAMP_IO & RESET */
				dwc3_delay_us(50);
				dom_post = mmio_r32(gpucc, 0x1508u);
			}
			uint32_t gmu_gx_st = (gmu && !(ahb_c & (1u << 31)) && !(gmu_c & (1u << 31)))
			                     ? mmio_r32(gmu, 0x14220u) : 0xffffffffu;

			stamp(); emit("P2D-GPU-GX: pre="); emit_hex(gx_pre, 8);
			emit("/"); emit_hex(cfg_pre, 8); emit("/"); emit_hex(dom_pre, 4);
			emit(" post="); emit_hex(gx_post, 8);
			emit("/"); emit_hex(cfg_post, 8); emit("/"); emit_hex(dom_post, 4);
			emit(" gmu_gx="); emit_hex(gmu_gx_st, 8);
			emit(" gx_on="); emit_number((unsigned)gx_on, 1); probe_line_flush();

			/* STRICT GATE: read RBBM only when GX is confirmed powered ON and AHB is ON. */
			if (rbbm && gx_on && !(ahb_c & (1u << 31)) && (dom_post & 1u) == 0u) {
				uint32_t r_st0 = mmio_r32(rbbm, 0x0840u); /* RBBM_STATUS (0x0210*4) */
				uint32_t r_st1 = mmio_r32(rbbm, 0x0844u); /* RBBM_STATUS1 */
				uint32_t r_st2 = mmio_r32(rbbm, 0x0848u); /* RBBM_STATUS2 */
				uint32_t r_st3 = mmio_r32(rbbm, 0x084cu); /* RBBM_STATUS3 */
				uint32_t r_int = mmio_r32(rbbm, 0x0804u); /* RBBM_INT_0_STATUS */
				uint32_t aon_lo1 = mmio_r32(rbbm, 0x2600u); /* CP_ALWAYS_ON_COUNTER_LO */
				uint32_t aon_hi1 = mmio_r32(rbbm, 0x2604u); /* CP_ALWAYS_ON_COUNTER_HI */
				dwc3_delay_us(1000);
				uint32_t aon_lo2 = mmio_r32(rbbm, 0x2600u);
				stamp(); emit("P2D-GPU-RBBM: ST0="); emit_hex(r_st0, 8);
				emit(" ST1="); emit_hex(r_st1, 8);
				emit(" ST2="); emit_hex(r_st2, 8);
				emit(" ST3="); emit_hex(r_st3, 8);
				emit(" INT0="); emit_hex(r_int, 8);
				emit(" AON="); emit_hex(aon_hi1, 8); emit(":"); emit_hex(aon_lo1, 8);
				emit("->"); emit_hex(aon_lo2, 8); probe_line_flush();
			}
		}
	}

	stamp(); emit("PROBE-P2D-ALL: DONE"); probe_line_flush();
}

#endif /* TB371FC_P2D_PROBES_H */
