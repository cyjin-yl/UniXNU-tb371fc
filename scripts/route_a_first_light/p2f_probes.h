/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Phase 2F batched real-silicon hardware bring-up probe (probe-hw=p2f-pcie-gpu):
 *   1) Calibrated SM8250 PCIe0 RC (0x01c00000) + QMP Gen3x1 PHY (0x01c06000)
 *      following upstream Linux 7.3.11 phy-qcom-qmp-pcie.c & pcie-qcom.c v2.7.0:
 *      - Live cmd-db RPMh rails (smpa4/5/6, smpc8, ldoa5 880mV, ldoa9 1200mV;
 *        omits unused qphy.lvl)
 *      - 19.2 MHz aux_clk (BI_TCXO/1 per ftbl_gcc_pcie_0_aux_clk_src) &
 *        100 MHz refgen_clk (GPLL0/6)
 *      - Exact v2.7.0 PARF DBI/ATU/SLV_ADDR_SPACE_SIZE + BCR reset ordering
 *      - Exact QMP v4 power_on order: 0x840=0x03 -> 95 calibrated SM8250 Gen3x1
 *        SerDes/TX/RX/PCS/PCS_MISC writes -> enable GCC_PCIE_0_PIPE_CLK BEFORE
 *        SW_RESET=0 & START_CTRL=0x03 -> poll PCS_STATUS1 bit 6 == 0
 *      - Strictly read-only QCA6390 (17cb:1101) CFG0 + BAR0 MHI/BHI probe
 *        (MEM_SPACE_EN only, zero DMA/BusMaster, zero MHI/BHI/OTP writes,
 *        NEVER reads/prints BHI_SERIALNU).
 *   2) Adreno 650 GPU CX + strictly read-only GMU / RSCC (0x03de0000) /
 *      PDC (0x0b290000) telemetry. Only the opt-in Phase 2I path can
 *      start firmware and access GX after the power handshake.
 */
#ifndef TB371FC_P2F_PROBES_H
#define TB371FC_P2F_PROBES_H

/* Exact 95-entry upstream Linux 7.3.11 SM8250 Gen3x1 RC QMP PCIe0 PHY table
 * (sm8250_qmp_pcie_* + sm8250_qmp_gen3x1_pcie_* from phy-qcom-qmp-pcie.c). */
static const struct p2d_phy_reg p2f_sm8250_gen3x1_phy_tbl[] = {
	/* sm8250_qmp_pcie_serdes_tbl (base 0x000) */
	{ 0x0094u, 0x08u }, { 0x0154u, 0x34u }, { 0x016cu, 0x08u }, { 0x0058u, 0x0fu },
	{ 0x00a4u, 0x42u }, { 0x0110u, 0x24u }, { 0x011cu, 0x03u }, { 0x0118u, 0xb4u },
	{ 0x010cu, 0x02u }, { 0x01bcu, 0x11u }, { 0x00bcu, 0x82u }, { 0x00d4u, 0x03u },
	{ 0x00d0u, 0x55u }, { 0x00ccu, 0x55u }, { 0x00b0u, 0x1au }, { 0x00acu, 0x0au },
	{ 0x00c4u, 0x68u }, { 0x00e0u, 0x02u }, { 0x00dcu, 0xaau }, { 0x00d8u, 0xabu },
	{ 0x00b8u, 0x34u }, { 0x00b4u, 0x14u }, { 0x0158u, 0x01u }, { 0x0074u, 0x06u },
	{ 0x007cu, 0x16u }, { 0x0084u, 0x36u }, { 0x0078u, 0x06u }, { 0x0080u, 0x16u },
	{ 0x0088u, 0x36u }, { 0x01b0u, 0x1eu }, { 0x01acu, 0xcau }, { 0x01b8u, 0x18u },
	{ 0x01b4u, 0xa2u }, { 0x0010u, 0x01u }, { 0x001cu, 0x31u }, { 0x0020u, 0x01u },
	{ 0x0024u, 0xdeu }, { 0x0028u, 0x07u }, { 0x0030u, 0x4cu }, { 0x0034u, 0x06u },
	{ 0x0048u, 0x90u },
	/* sm8250_qmp_pcie_tx_tbl (base 0x200) */
	{ 0x029cu, 0x12u }, { 0x0284u, 0x35u }, { 0x023cu, 0x11u },
	/* sm8250_qmp_pcie_rx_tbl (base 0x400) */
	{ 0x0408u, 0x0cu }, { 0x0414u, 0x03u }, { 0x04dcu, 0x1bu }, { 0x04fcu, 0x00u },
	{ 0x04f8u, 0xc0u }, { 0x0460u, 0x30u }, { 0x04d4u, 0x04u }, { 0x04d8u, 0x07u },
	{ 0x0434u, 0x7fu }, { 0x0444u, 0x70u }, { 0x04ecu, 0x0eu }, { 0x04f0u, 0x4au },
	{ 0x04f4u, 0x0fu }, { 0x051cu, 0x03u }, { 0x0518u, 0x1cu }, { 0x0524u, 0x1eu },
	{ 0x0510u, 0x17u }, { 0x0598u, 0xd4u }, { 0x059cu, 0x54u }, { 0x05a0u, 0xdbu },
	{ 0x05a4u, 0x3bu }, { 0x05a8u, 0x31u }, { 0x0584u, 0x24u }, { 0x0578u, 0xffu },
	{ 0x057cu, 0x7fu }, { 0x05bcu, 0x0cu }, { 0x0588u, 0xe4u }, { 0x058cu, 0xecu },
	{ 0x0590u, 0x3bu }, { 0x0594u, 0x36u },
	/* sm8250_qmp_pcie_pcs_tbl (base 0x800) */
	{ 0x09a4u, 0x01u }, { 0x0988u, 0x77u }, { 0x0998u, 0x0bu },
	/* sm8250_qmp_pcie_pcs_misc_tbl (base 0xc00) */
	{ 0x0c90u, 0x00u }, { 0x0c40u, 0x01u }, { 0x0c48u, 0x01u }, { 0x0cb4u, 0x33u },
	{ 0x0cbcu, 0x00u }, { 0x0ce0u, 0x58u }, { 0x0c1cu, 0xc1u },
	/* sm8250_qmp_gen3x1_pcie_* RC overrides */
	{ 0x0050u, 0x07u }, { 0x0464u, 0x00u }, { 0x04e8u, 0x00u }, { 0x05b4u, 0x04u },
	{ 0x0570u, 0x3fu }, { 0x0580u, 0x14u }, { 0x05b8u, 0x30u }, { 0x08dcu, 0x0du },
	{ 0x09ecu, 0x12u }, { 0x0c50u, 0x00u }, { 0x0ca4u, 0x0fu },
};

#ifdef TB371FC_FIRST_LIGHT_GPU
#include "p2i_gpu.h"
extern int tb371fc_first_light_gpu(void (*row)(const char *));
static void p2i_gpu_row(const char *row)
{
	stamp(); emit("P2I: "); emit(row); probe_line_flush();
}
#endif

static void
probe_run_p2f_pcie_gpu(void)
{
	stamp(); emit("PROBE-P2F-PCIE-GPU: START"); probe_line_flush();

	uintptr_t cdb   = ml_io_map(0x80860000UL, 0x20000UL);
	uintptr_t drv2  = ml_io_map(0x18220000UL, 0x10000UL);
	uintptr_t gcc   = ml_io_map(0x00100000UL, 0xb0000UL);
	uintptr_t tlmm  = ml_io_map(0x0f000000UL, 0xd00000UL);
	if (!cdb || !drv2 || !gcc || !tlmm) {
		stamp(); emit("P2F: base map failed"); probe_line_flush();
		return;
	}

	uint32_t drv_id = mmio_r32(drv2, 0x0000u);
	int is_real_drv2 = (drv_id == 0x00020000u);

	/* 0. Enable QCA6390 PMU & PCIe0 QMP PHY RPMh rails (NO unused qphy.lvl). */
	struct cmd_db_res tmp;
	uint32_t a_s4a = cmd_db_lookup_slv(cdb, "smpa4", SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_s5a = cmd_db_lookup_slv(cdb, "smpa5", SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_s6a = cmd_db_lookup_slv(cdb, "smpa6", SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_s8c = cmd_db_lookup_slv(cdb, "smpc8", SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_l5a = cmd_db_lookup_slv(cdb, "ldoa5", SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_l9a = cmd_db_lookup_slv(cdb, "ldoa9", SM8250_CMD_DB_SLV_VRM, &tmp) ? tmp.addr : 0u;
	uint32_t a_cx  = cmd_db_lookup_slv(cdb, "cx.lvl", SM8250_CMD_DB_SLV_ARC, &tmp) ? tmp.addr : 0u;
	uint32_t a_mx  = cmd_db_lookup_slv(cdb, "mx.lvl", SM8250_CMD_DB_SLV_ARC, &tmp) ? tmp.addr : 0u;

	int r_s4a = a_s4a ? rpmh_vrm_enable_mv(drv2, a_s4a, 1800u, 7u) : -1;
	int r_s6a = a_s6a ? rpmh_vrm_enable_mv(drv2, a_s6a,  952u, 7u) : -1;
	int r_s8c = a_s8c ? rpmh_vrm_enable_mv(drv2, a_s8c, 1352u, 7u) : -1;
	int r_s5a = a_s5a ? rpmh_vrm_enable_mv(drv2, a_s5a, 1904u, 7u) : -1;
	int r_l5a = a_l5a ? rpmh_vrm_enable_mv(drv2, a_l5a,  880u, 7u) : -1;
	int r_l9a = a_l9a ? rpmh_vrm_enable_mv(drv2, a_l9a, 1200u, 7u) : -1;

	stamp(); emit("P2F-RAILS: DRV_ID="); emit_hex(drv_id, 8);
	emit(" s4a="); emit_number((unsigned)(r_s4a < 0 ? -r_s4a : r_s4a), 1);
	emit(" s6a="); emit_number((unsigned)(r_s6a < 0 ? -r_s6a : r_s6a), 1);
	emit(" s8c="); emit_number((unsigned)(r_s8c < 0 ? -r_s8c : r_s8c), 1);
	emit(" s5a="); emit_number((unsigned)(r_s5a < 0 ? -r_s5a : r_s5a), 1);
	emit(" l5a="); emit_number((unsigned)(r_l5a < 0 ? -r_l5a : r_l5a), 1);
	emit(" l9a="); emit_number((unsigned)(r_l9a < 0 ? -r_l9a : r_l9a), 1);
	probe_line_flush();
	dwc3_delay_us(15000);

	/* =====================================================================
	 * 1. Calibrated SM8250 PCIe0 RC + Gen3x1 QMP PHY + QCA6390 RO Probe
	 * ===================================================================== */
	{
		const uint32_t north = 0x00900000u;
		uintptr_t parf = ml_io_map(0x01c00000UL, 0x3000UL);
		uintptr_t phy  = ml_io_map(0x01c06000UL, 0x1000UL);
		uintptr_t dbi  = ml_io_map(0x60000000UL, 0x2000UL);
		uintptr_t cfg0 = ml_io_map(0x60100000UL, 0x2000UL);

		/* Assert PERST# (GPIO79 LOW), configure CLKREQ# (GPIO80 pci_e0),
		 * and drive WLAN_EN (GPIO20 HIGH) with 100ms T_PVPERL/PMU settle. */
		mmio_w32(tlmm, north + 79u * 0x1000u + 4u, 0u);
		mmio_w32(tlmm, north + 79u * 0x1000u + 0u, 1u | (1u << 9));
		mmio_w32(tlmm, north + 80u * 0x1000u + 0u, 3u | (1u << 2));
		uint32_t wake_in = mmio_r32(tlmm, north + 81u * 0x1000u + 4u) & 1u;

		mmio_w32(tlmm, north + 20u * 0x1000u + 4u, (1u << 1));
		mmio_w32(tlmm, north + 20u * 0x1000u + 0u, 3u | (7u << 6) | (1u << 9));
		dwc3_delay_us(100000);

		/* Enable PCIE_0_GDSC. */
		uint32_t gdscr = mmio_r32(gcc, 0x6b004u);
		mmio_w32(gcc, 0x6b004u, gdscr & ~1u);
		int gdsc_ok = 0;
		for (unsigned i = 0; i < 4000u; i++) {
			if (mmio_r32(gcc, 0x6b004u) & (1u << 31)) { gdsc_ok = 1; break; }
			dwc3_delay_us(5);
		}

		/* Ensure GPLL0 is voted ON before refgen 100 MHz switch. */
		mmio_w32(gcc, 0x52018u, mmio_r32(gcc, 0x52018u) | 1u);
		for (unsigned i = 0; i < 1000u; i++) {
			if (mmio_r32(gcc, 0x0000u) & (1u << 31)) break;
			dwc3_delay_us(5);
		}
		/* Configure aux_clk_src = 19.2 MHz (BI_TCXO/1, mnd=0 per ftbl_gcc_pcie_0_aux_clk_src)
		 * and refgen_clk_src = 100 MHz (GPLL0 / 6: src=1, hid=11). */
		int aux_rcg = p2d_gcc_rcg_update(gcc, 0x6b038u, 1u, 0, 0, 0, 0);
		uint32_t gpll0_mode = mmio_r32(gcc, 0x0000u);
		uint32_t gpll0_l    = mmio_r32(gcc, 0x0004u);
		int gpll0_ok = ((gpll0_mode & (1u << 31)) != 0u && (gpll0_l & 0xffffu) != 0u);
		int ref_rcg = p2d_gcc_rcg_update(gcc, 0x6f014u, gpll0_ok ? ((1u << 8) | 11u) : 1u, 0, 0, 0, 0);

		/* Enable RC core clocks + TBU clocks BEFORE pulsing GCC_PCIE_0_BCR (qcom_pcie_init_2_7_0). */
		uint32_t v1 = mmio_r32(gcc, 0x52008u);
		mmio_w32(gcc, 0x52008u, v1 | 0x2fu); /* slv, mstr, cfg, aux, slv_q2a */
		mmio_w32(gcc, 0x9000cu, mmio_r32(gcc, 0x9000cu) | 1u);
		mmio_w32(gcc, 0x8d058u, mmio_r32(gcc, 0x8d058u) | 1u);

		int rc_clks_ok = (p2d_gcc_wait_cbcr(gcc, 0x6b010u) == 0 &&
		                  p2d_gcc_wait_cbcr(gcc, 0x6b014u) == 0 &&
		                  p2d_gcc_wait_cbcr(gcc, 0x6b01cu) == 0 &&
		                  p2d_gcc_wait_cbcr(gcc, 0x6b024u) == 0 &&
		                  p2d_gcc_wait_cbcr(gcc, 0x6b028u) == 0);

		/* Pulse GCC_PCIE_0_BCR (1.5ms assert, 1.5ms post-deassert per qcom_pcie_init_2_7_0). */
		mmio_w32(gcc, 0x6b000u, 1u);
		dwc3_delay_us(1500);
		mmio_w32(gcc, 0x6b000u, 0u);
		dwc3_delay_us(1500);

		/* Pulse GCC_PCIE_0_PHY_BCR (0x6c01c) and de-assert auxiliary PHY BCRs
		 * (including GCC_PCIE_0_PHY_NOCSR_COM_PHY_BCR at 0x6c028 on real SM8250). */
		mmio_w32(gcc, 0x6c01cu, 1u);
		dwc3_delay_us(300);
		mmio_w32(gcc, 0x6c01cu, 0u);
		mmio_w32(gcc, 0x6c020u, 0u);
		if (is_real_drv2) {
			mmio_w32(gcc, 0x6c028u, 0u); /* GCC_PCIE_0_PHY_NOCSR_COM_PHY_BCR */
			mmio_w32(gcc, 0x6f000u, 0u);
			mmio_w32(gcc, 0x6f00cu, 0u);
			mmio_w32(gcc, 0x6f010u, 0u);
		}
		dwc3_delay_us(200);

		/* Enable PHY clocks: phy_aux (0x6f004), phy_refgen (0x6f02c), wifi_clkref_en (0x8c004). */
		mmio_w32(gcc, 0x6f004u, mmio_r32(gcc, 0x6f004u) | 1u);
		mmio_w32(gcc, 0x6f02cu, mmio_r32(gcc, 0x6f02cu) | 1u);
		mmio_w32(gcc, 0x8c004u, mmio_r32(gcc, 0x8c004u) | 1u);
		int phy_clks_ok = (p2d_gcc_wait_cbcr(gcc, 0x6f004u) == 0 &&
		                   p2d_gcc_wait_cbcr(gcc, 0x6f02cu) == 0 &&
		                   p2d_gcc_wait_cbcr(gcc, 0x8c004u) == 0);

		stamp(); emit("P2F-PCIE-CLK: gdsc="); emit_number((unsigned)gdsc_ok, 1);
		emit(" rc="); emit_number((unsigned)rc_clks_ok, 1);
		emit(" phy="); emit_number((unsigned)phy_clks_ok, 1);
		emit(" rcg="); emit_number((unsigned)(aux_rcg == 0), 1);
		emit("/"); emit_number((unsigned)(ref_rcg == 0), 1);
		emit(" gpll0="); emit_number((unsigned)gpll0_ok, 1);
		emit(" aux_cfg="); emit_hex(mmio_r32(gcc, 0x6b03cu), 4);
		emit(" ref_cfg="); emit_hex(mmio_r32(gcc, 0x6f018u), 4);
		emit(" wake="); emit_number(wake_in, 1); probe_line_flush();

		if (parf && phy && dbi && cfg0 && gdsc_ok && rc_clks_ok && phy_clks_ok) {
			/* PARF init (qcom_pcie_init_2_7_0). */
			mmio_w32(parf, 0x1000u, 4u); /* PARF_DEVICE_TYPE = RC */
			mmio_w32(parf, 0x0040u, mmio_r32(parf, 0x0040u) & ~1u); /* PARF_PHY_CTRL */
			if (is_real_drv2) {
				mmio_w32(parf, 0x0350u, 0x60000000u); /* PARF_DBI_BASE_ADDR_V2 */
				mmio_w32(parf, 0x0354u, 0x00000000u); /* PARF_DBI_BASE_ADDR_V2_HI */
				mmio_w32(parf, 0x0634u, 0x60001000u); /* PARF_ATU_BASE_ADDR */
				mmio_w32(parf, 0x0638u, 0x00000000u); /* PARF_ATU_BASE_ADDR_HI */
				mmio_w32(parf, 0x0358u, 0x00000000u); /* PARF_SLV_ADDR_SPACE_SIZE_V2 */
				mmio_w32(parf, 0x035cu, 0x80000000u); /* PARF_SLV_ADDR_SPACE_SIZE_V2_HI */
				mmio_w32(parf, 0x0000u, mmio_r32(parf, 0x0000u) & ~(1u << 29)); /* SYS_CTRL */
				mmio_w32(parf, 0x0174u, mmio_r32(parf, 0x0174u) | (1u << 4));   /* MHI_CLK_RST */
				mmio_w32(parf, 0x0020u, mmio_r32(parf, 0x0020u) & ~(1u << 5));  /* PM_CTRL */
				mmio_w32(parf, 0x01a8u, mmio_r32(parf, 0x01a8u) | (1u << 31));  /* WR_ADDR_HALT_V2 */
			} else {
				mmio_w32(parf, 0x0358u, 0x04000000u);
				mmio_w32(parf, 0x0350u, 0x00000000u);
				mmio_w32(parf, 0x0000u, 0u);
				mmio_w32(parf, 0x0174u, (1u << 4));
				mmio_w32(parf, 0x0020u, 0u);
				mmio_w32(parf, 0x01a8u, (1u << 31));
			}

			/* QMP v4 power_on (exact upstream Linux phy-qcom-qmp-pcie.c order):
			 *   1) Ensure SW_RESET=1, set POWER_DOWN_CONTROL = SW_PWRDN|REFCLK_DRV_DSBL (0x03)
			 *   2) Program 95 calibrated SM8250 Gen3x1 registers
			 *   3) Enable GCC_PCIE_0_PIPE_CLK BEFORE SW_RESET=0 & START_CTRL=0x03
			 *   4) Clear SW_RESET=0, set START_CTRL=0x03, sleep 1.5ms, poll PCS_STATUS1 bit 6 == 0 */
			mmio_w32(phy, 0x0800u, 1u);
			mmio_w32(phy, 0x0840u, 0x03u);
			for (unsigned i = 0; i < (sizeof(p2f_sm8250_gen3x1_phy_tbl) / sizeof(p2f_sm8250_gen3x1_phy_tbl[0])); i++) {
				mmio_w32(phy, p2f_sm8250_gen3x1_phy_tbl[i].off, p2f_sm8250_gen3x1_phy_tbl[i].val);
			}
			if (!is_real_drv2) {
				/* QEMU qcom-sm8250-pcie-phy.inc also requires RX_MODE_00_HIGH (0x574=0x3f). */
				mmio_w32(phy, 0x0574u, 0x3fu);
			}

			/* Enable PIPE clock vote BEFORE releasing SW_RESET and starting SerDes/PCS! */
			mmio_w32(gcc, 0x52008u, mmio_r32(gcc, 0x52008u) | (1u << 4));
			dwc3_delay_us(50);

			mmio_w32(phy, 0x0800u, 0x00u); /* SW_RESET = 0 */
			mmio_w32(phy, 0x0844u, 0x03u); /* SERDES_START | PCS_START */
			dwc3_delay_us(1500);

			int phy_rdy = 0;
			uint32_t pcs_st = 0u;
			for (unsigned i = 0; i < 1000u; i++) {
				pcs_st = mmio_r32(phy, 0x0814u);
				if ((pcs_st & (1u << 6)) == 0u) { phy_rdy = 1; break; }
				dwc3_delay_us(200);
			}
			uint32_t pipe_cbcr = mmio_r32(gcc, 0x6b02cu);
			int pipe_ok = ((pipe_cbcr & (1u << 31)) == 0u || (pipe_cbcr & 2u) != 0u);

			stamp(); emit("P2F-PCIE-PHY: rdy="); emit_number((unsigned)phy_rdy, 1);
			emit(" pcs="); emit_hex(pcs_st, 4);
			emit(" pipe_cbcr="); emit_hex(pipe_cbcr, 8);
			if (is_real_drv2) {
				emit(" cmn="); emit_hex(mmio_r32(phy, 0x0140u), 2);
				emit(" rsm="); emit_hex(mmio_r32(phy, 0x0144u), 2);
				emit(" crdy="); emit_hex(mmio_r32(phy, 0x0178u), 2);
				emit(" sdet="); emit_hex(mmio_r32(phy, 0x0068u), 2);
				emit(" pcs2="); emit_hex(mmio_r32(phy, 0x0818u), 2);
			}
			probe_line_flush();

			/* De-assert PERST# (GPIO79 HIGH), configure RC DBI, enable LTSSM. */
			uint32_t rc_id = 0u, ltssm = 0u, dbg_r1 = 0u, lcs = 0u;
			int link_up = 0;
			if (phy_rdy) {
				mmio_w32(tlmm, north + 79u * 0x1000u + 4u, (1u << 1));
				dwc3_delay_us(25000);

				rc_id = mmio_r32(dbi, 0x0000u);
				mmio_w32(dbi, 0x0018u, 0x00010100u); /* Pri=0, Sec=1, Sub=1 */
				mmio_w32(dbi, 0x0004u, mmio_r32(dbi, 0x0004u) | 0x06u);
				mmio_w32(parf, 0x01b0u, mmio_r32(parf, 0x01b0u) | (1u << 8)); /* LTSSM_EN */

				for (unsigned i = 0; i < 2500u; i++) {
					ltssm  = mmio_r32(parf, 0x01b0u);
					dbg_r1 = mmio_r32(dbi, 0x072cu);
					lcs    = mmio_r32(dbi, 0x0080u);
					if ((ltssm & 0x3fu) == 0x11u &&
					    (dbg_r1 & (1u << 4)) != 0u &&
					    (lcs & (1u << 29)) != 0u) {
						link_up = 1;
						break;
					}
					dwc3_delay_us(200);
				}
			}

			stamp(); emit("P2F-PCIE-LINK: pipe_ok="); emit_number((unsigned)pipe_ok, 1);
			emit(" rc="); emit_hex(rc_id, 8);
			emit(" ltssm="); emit_hex(ltssm, 4);
			emit(" dbg="); emit_hex(dbg_r1, 8);
			emit(" lcs="); emit_hex(lcs, 8);
			emit(" spd="); emit_number((lcs >> 16) & 0xfu, 1);
			emit(" wid="); emit_number((lcs >> 20) & 0x3fu, 1);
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
				stamp(); emit("P2F-PCIE-EP: iatu0="); emit_number((unsigned)(i0 == 0), 1);
				emit(" vid_did="); emit_hex(ep_id, 8);
				emit(" cmd="); emit_hex(ep_cmd, 8);
				emit(" cls="); emit_hex(ep_cls, 8);
				emit(" hdr="); emit_hex(ep_hdr, 8);
				emit(" bar0="); emit_hex(ep_bar0, 8);
				emit(" bar1="); emit_hex(ep_bar1, 8);
				emit(" sub="); emit_hex(ep_sub, 8); probe_line_flush();

				/* Strictly read-only MHI/BHI probe for QCA6390 (17cb:1101):
				 * MEM_SPACE_EN only (NO BusMaster/DMA), ZERO writes to MHI/BHI/OTP,
				 * and NEVER reads/prints BHI_SERIALNU (+0x40). */
				if (i0 == 0 && ep_id == 0x110117cbu) {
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
					uintptr_t mhi = (i1 == 0) ? ml_io_map((unsigned long)bar_base, 0x00100000UL) : 0;
					if (mhi) {
						uint32_t m_len = mmio_r32(mhi, 0x00u);
						uint32_t m_ver = mmio_r32(mhi, 0x08u);
						uint32_t m_cfg = mmio_r32(mhi, 0x10u);
						uint32_t b_off = mmio_r32(mhi, 0x28u);
						uint32_t m_ctl = mmio_r32(mhi, 0x38u);
						uint32_t m_sts = mmio_r32(mhi, 0x48u);
						stamp(); emit("P2F-QCA6390-MHI: bar="); emit_hex(bar_base, 8);
						emit(" len="); emit_hex(m_len, 8);
						emit(" ver="); emit_hex(m_ver, 8);
						emit(" cfg="); emit_hex(m_cfg, 8);
						emit(" bhioff="); emit_hex(b_off, 4);
						emit(" ctl="); emit_hex(m_ctl, 8);
						emit(" sts="); emit_hex(m_sts, 8); probe_line_flush();
						if (b_off >= 0x100u && b_off <= 0x000ff000u && (b_off & 3u) == 0u) {
							uint32_t b_min = mmio_r32(mhi, b_off + 0x00u);
							uint32_t b_maj = mmio_r32(mhi, b_off + 0x04u);
							uint32_t b_env = mmio_r32(mhi, b_off + 0x28u); /* BHI_EXECENV (common.h) */
							uint32_t b_sts = mmio_r32(mhi, b_off + 0x2cu); /* BHI_STATUS (common.h) */
							uint32_t b_err = mmio_r32(mhi, b_off + 0x30u); /* BHI_ERRCODE (common.h) */
							uint32_t b_hwv = mmio_r32(mhi, b_off + 0x224u); /* BHI_SOC_HW_VER */
							/* Privacy: NEVER read or print BHI_SERIALNU (+0x40). */
							stamp(); emit("P2F-QCA6390-BHI: ver="); emit_hex(b_maj, 4);
							emit("."); emit_hex(b_min, 4);
							emit(" st="); emit_hex(b_sts, 8);
							emit(" err="); emit_hex(b_err, 8);
							emit(" ee="); emit_hex(b_env, 8);
							emit(" hwver="); emit_hex(b_hwv, 8); probe_line_flush();
						}
					}
				}
			}
		}
	}

	/* =====================================================================
	 * 2. Adreno 650 GPU CX + Strictly RO GMU / RSCC / PDC Telemetry
	 *    (Zero firmware load, zero unpowered 0x03d00000 RBBM access!)
	 * ===================================================================== */
	{
		uintptr_t gpucc = ml_io_map(0x03d90000UL, 0x9000UL);
		uintptr_t gmu   = ml_io_map(0x03d6a000UL, 0x30000UL);
		int r_cx = a_cx ? rpmh_drv2_amc_cmd(drv2, SM8250_RSC_MSG_WRITE8, a_cx, 3u, NULL) : -1;
		int r_mx = a_mx ? rpmh_drv2_amc_cmd(drv2, SM8250_RSC_MSG_WRITE8, a_mx, 5u, NULL) : -1;

		mmio_w32(gcc, 0x71004u, mmio_r32(gcc, 0x71004u) | 1u);
		mmio_w32(gcc, 0x52000u, mmio_r32(gcc, 0x52000u) | (1u << 15) | (1u << 16));
		mmio_w32(gcc, 0x71154u, mmio_r32(gcc, 0x71154u) | 1u);
		mmio_w32(gcc, 0x7100cu, mmio_r32(gcc, 0x7100cu) | 1u);
		dwc3_delay_us(500);

		int cx_on = 0;
		int rcg_root_on = 0;
		uint32_t ahb_c = 0x80000000u, gmu_c = 0x80000000u;
		int gcc_cfg_ahb_on = ((mmio_r32(gcc, 0x71004u) & 1u) != 0u);
		if (gpucc && gcc_cfg_ahb_on && (!is_real_drv2 || r_cx == 0)) {
			uint32_t cx = mmio_r32(gpucc, 0x106cu);
			mmio_w32(gpucc, 0x106cu, cx & ~1u);
			for (unsigned i = 0; i < 1000u; i++) {
				if ((mmio_r32(gpucc, 0x106cu) & (1u << 31)) || (mmio_r32(gpucc, 0x1540u) & (1u << 31))) { cx_on = 1; break; }
				dwc3_delay_us(10);
			}
			if (cx_on) {
				/* Configure gpu_cc_gmu_clk_src to 200 MHz (GPLL0_DIV/1.5: sel=6, hid=2). */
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
					ahb_c = mmio_r32(gpucc, 0x1078u);
					gmu_c = mmio_r32(gpucc, 0x1098u);
				} else {
					mmio_w32(gpucc, 0x1120u, mmio_r32(gpucc, 0x1120u) & ~2u);
				}
			}
		}

		uint32_t sptprac = 0xffffffffu, cm3_rst = 0xffffffffu, cm3_init = 0xffffffffu;
		uint32_t rscc_ack = 0xffffffffu, ao_int = 0xffffffffu, aon1 = 0u, aon2 = 0u;
		if (gmu && cx_on && rcg_root_on && !(ahb_c & (1u << 31)) && !(gmu_c & (1u << 31))) {
			/* Relative to GMU base 0x03d6a000:
			 *   0x14340 = 0x50d0 * 4 = GMU_SPTPRAC_PWR_CLK_STATUS
			 *   0x14220 = 0x5088 * 4 = GMU_ALWAYS_ON_COUNTER_L */
			/* The reference profile rejects SPTPRAC. Never decode a refused read. */
			if (is_real_drv2) {
				sptprac  = mmio_r32(gmu, 0x14340u);
				cm3_rst  = mmio_r32(gmu, 0x14000u);
				cm3_init = mmio_r32(gmu, 0x14070u);
				rscc_ack = mmio_r32(gmu, 0x24c20u);
				ao_int   = mmio_r32(gmu, 0x24c14u);
				aon1     = mmio_r32(gmu, 0x14220u);
				dwc3_delay_us(1000);
				aon2     = mmio_r32(gmu, 0x14220u);
			}
		}

		stamp(); emit("P2F-GPU-GMU: cx_rc="); emit_number((unsigned)(r_cx < 0 ? -r_cx : r_cx), 1);
		emit(" mx_rc="); emit_number((unsigned)(r_mx < 0 ? -r_mx : r_mx), 1);
		emit(" cx_on="); emit_number((unsigned)cx_on, 1);
		if (sptprac == 0xffffffffu) {
			emit(" sptprac=unknown gx_off=unknown");
		} else {
			emit(" sptprac="); emit_hex(sptprac, 8);
			emit(" gx_off="); emit_number((sptprac >> 6) & 3u, 1);
		}
		emit(" cm3_rst="); emit_hex(cm3_rst, 8);
		emit(" fw_init="); emit_hex(cm3_init, 8);
		emit(" rscc_ack="); emit_hex(rscc_ack, 8);
		emit(" ao_int="); emit_hex(ao_int, 8);
		emit(" aon_dt="); emit_number(aon2 - aon1, 1); probe_line_flush();

		if (is_real_drv2 && cx_on) {
			uintptr_t rscc = ml_io_map(0x03de0000UL, 0x10000UL);
			uintptr_t pdc  = ml_io_map(0x0b290000UL, 0x10000UL);
			if (rscc && pdc) {
				uint32_t r_st0  = mmio_r32(rscc, 0x0010u); /* RSCC_RSC_STATUS0_DRV0 */
				uint32_t r_pdc  = mmio_r32(rscc, 0x0020u); /* RSCC_PDC_SEQ_START_ADDR */
				uint32_t r_slv  = mmio_r32(rscc, 0x002cu); /* RSCC_PDC_SLAVE_ID_DRV0 */
				uint32_t r_busy = mmio_r32(rscc, 0x0404u); /* RSCC_SEQ_BUSY_DRV0 */
				uint32_t p_en   = mmio_r32(pdc,  0x4500u); /* PDC_GPU_ENABLE_PDC */
				uint32_t p_seq  = mmio_r32(pdc,  0x4520u); /* PDC_GPU_SEQ_START_ADDR */
				stamp(); emit("P2F-GPU-RSCC-PDC: r_st0="); emit_hex(r_st0, 8);
				emit(" r_pdc="); emit_hex(r_pdc, 8);
				emit(" r_slv="); emit_hex(r_slv, 8);
				emit(" r_busy="); emit_hex(r_busy, 8);
				emit(" pdc_en="); emit_hex(p_en, 8);
				emit(" pdc_seq="); emit_hex(p_seq, 8); probe_line_flush();
			}
		}
#ifdef TB371FC_FIRST_LIGHT_GPU
		if (hw_probe_selected == HW_PROBE_P2I_GPU) {
			stamp(); emit("P2I-GPU: ");
			if (!p2i_cold_ready(drv_id, r_cx, r_mx, cm3_rst, cm3_init, sptprac, aon2 - aon1)) {
				emit("cold boot prerequisites absent, no GMU or CP start");
				probe_line_flush();
			} else {
				emit("cold start"); probe_line_flush();
				int passed = tb371fc_first_light_gpu(p2i_gpu_row);
				stamp(); emit(passed ? "P2I-GPU: CP marker verified" : "P2I-GPU: stopped");
				probe_line_flush();
			}
		} else
#endif
		{
			stamp(); emit("P2F-GPU-GX-BOUNDARY: rbbm=skipped_no_firmware"); probe_line_flush();
		}
	}

	stamp(); emit("PROBE-P2F-PCIE-GPU: DONE"); probe_line_flush();
}

#endif /* TB371FC_P2F_PROBES_H */
