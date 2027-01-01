// SPDX-License-Identifier: BSD-2-Clause-Patent
/*
 * Minimal polling Synopsys DWC3 High-Speed USB CDC-ACM console
 * for unattended real-hardware bring-up on Lenovo TB371FC (SM8250).
 *
 * Design invariants:
 * - Zero IRQs (GEVNTSIZ.INTMASK=1), pure bounded non-blocking polling.
 * - Never touches or feeds APSS watchdog.
 * - Never modifies global SMMU sCR0 or any stream other than USB1 SID 0x0000.
 * - Only activates when boot-arg "dwc3-console=1" is present and GSNPSID matches
 *   DWC3/DWC31 (0x5533xxxx / 0x3331xxxx).
 * - Boot-arg "usb-ethernet=1" adds a second function, a CDC-ECM network card; without it the descriptors are
 *   those of the console alone.
 * - DMA rings/buffers live in the upper 32 KiB of the reserved non-cacheable
 *   RAM log aperture (0x1f9038000..0x1f9040000), zero cache aliasing.
 */
#ifndef TB371FC_DWC3_CONSOLE_H
#define TB371FC_DWC3_CONSOLE_H

#include <stdint.h>
#include <stdbool.h>

#define DWC3_PHYS           0x0a600000UL
#define DWC3_SIZE           0x10000UL
#define APPS_SMMU_PHYS      0x15000000UL
#define APPS_SMMU_SIZE      0x100000UL
#define USB1_SMMU_SID       0x0000u

/* Upper 32 KiB of LOG_PHYS (0x1f9000000 + 0x38000) for coherent uncached DMA. */
#define DWC3_DMA_OFF        0x38000UL
#define DWC3_LOG_CAPACITY   (0x30000u - 12u)    /* LOG_CAPACITY of boot_progress.c */
#define DWC3_EV_OFF         0x0000u   /* 4 KiB event ring (1024 x 4 B) */
#define DWC3_EV_SIZE        4096u
#define DWC3_SETUP_OFF      0x1000u   /* 8 B setup packet */
#define DWC3_EP0BUF_OFF     0x1100u   /* 512 B EP0 data buffer */
#define DWC3_TRB_EP0_OFF    0x1400u   /* 16 B EP0 TRB */
#define DWC3_TRB_EP1IN_OFF  0x1440u   /* 16 B EP1-IN TRB */
#define DWC3_TRB_EP1OUT_OFF 0x1480u   /* 16 B EP1-OUT TRB */
#define DWC3_TRB_EP3OUT_OFF 0x14c0u   /* 16 B network frame from the host */
#define DWC3_TRB_EP3IN_OFF  0x1500u   /* 16 B network frame to the host */
#define DWC3_NETTX_OFF      0x3000u   /* 2 KiB, one frame each */
#define DWC3_NETRX_OFF      0x3800u
#define DWC3_TXBUF_OFF      0x2000u   /* 512 B Bulk-IN staging buffer */
#define DWC3_RXBUF_OFF      0x2400u   /* 512 B Bulk-OUT buffer */

/* Synopsys DWC3 register offsets */
#define DWC3_GCTL           0xc110u
#define DWC3_GSTS           0xc118u
#define DWC3_GSNPSID        0xc120u
#define DWC3_GUSB2PHYCFG0   0xc200u
#define DWC3_GUSB3PIPECTL0  0xc2c0u
#define DWC3_GEVNTADRLO0    0xc400u
#define DWC3_GEVNTADRHI0    0xc404u
#define DWC3_GEVNTSIZ0      0xc408u
#define DWC3_GEVNTCOUNT0    0xc40cu
#define DWC3_DCFG           0xc700u
#define DWC3_DCTL           0xc704u
#define DWC3_DEVTEN         0xc708u
#define DWC3_DSTS           0xc70cu
#define DWC3_DALEPENA       0xc720u
#define DWC3_DEPCMDPAR2(n)  (0xc800u + (n) * 0x10u)
#define DWC3_DEPCMDPAR1(n)  (0xc804u + (n) * 0x10u)
#define DWC3_DEPCMDPAR0(n)  (0xc808u + (n) * 0x10u)
#define DWC3_DEPCMD(n)      (0xc80cu + (n) * 0x10u)

#define DWC3_DEPCMD_SETEPCONFIG   1u
#define DWC3_DEPCMD_SETTRANSFRSC  2u
#define DWC3_DEPCMD_SETSTALL      4u
#define DWC3_DEPCMD_CLEARSTALL    5u
#define DWC3_DEPCMD_STARTXFER     6u
#define DWC3_DEPCMD_ENDXFER       8u
#define DWC3_DEPCMD_STARTCFG      9u
#define DWC3_DEPCMD_ACT           (1u << 10)
#define DWC3_DEPCMD_PARAM(x)      (((uint32_t)(x) & 0xffffu) << 16)

#define DWC3_TRB_HWO              (1u << 0)
#define DWC3_TRB_LST              (1u << 1)
#define DWC3_TRB_IOC              (1u << 11)
#define DWC3_TRBCTL_NORMAL        (1u << 4)
#define DWC3_TRBCTL_SETUP         (2u << 4)
#define DWC3_TRBCTL_STATUS2       (3u << 4)
#define DWC3_TRBCTL_STATUS3       (4u << 4)
#define DWC3_TRBCTL_DATA          (5u << 4)

struct dwc3_trb {
	uint32_t bpl;
	uint32_t bph;
	uint32_t size;
	uint32_t ctrl;
};

enum ep0_phase {
	EP0_SETUP = 0,
	EP0_DATA_IN,
	EP0_DATA_OUT,
	EP0_WAIT_STATUS2_IN,
	EP0_WAIT_STATUS3_IN,
	EP0_WAIT_STATUS3_OUT,
	EP0_STATUS_IN,
	EP0_STATUS_OUT,
};

/* Ethernet frames between the poll and the network interface. One thread writes `in`, another one `out`. */
#define DWC3_NET_SLOTS 64u
#define DWC3_NET_FRAME 1536u
struct dwc3_net_ring {
	uint32_t in, out;
	uint16_t size[DWC3_NET_SLOTS];
	uint8_t frame[DWC3_NET_SLOTS][DWC3_NET_FRAME];
};
static struct {
	bool wanted;                    /* boot-arg usb-ethernet=1 */
	bool up;                        /* the host chose the setting with the two endpoints */
	bool tx_busy, rx_busy;
	uint8_t tx_rsc, rx_rsc;
	uint32_t sent, received, dropped;
	struct dwc3_net_ring to_host, from_host;
} dwc3_net;

static struct {
	bool enabled;
	bool ready;
	bool configured;
	bool dtr;
	bool tx_busy;
	bool rx_busy;
	volatile bool polling;
	uintptr_t reg;
	uintptr_t dma_va;
	uint64_t dma_pa;
	uint32_t ev_pos;
	enum ep0_phase ep0_phase;
	uint8_t ep0_rsc;
	uint8_t ep1in_rsc;
	uint8_t ep1out_rsc;
	uint32_t tx_pending_len;
	uint32_t log_written, log_sent; /* bytes since the start; the log itself keeps the last ones, as a ring */
	uint32_t log_origin;            /* where in the ring byte 0 went */
	const uint8_t *picture;         /* binary data that goes out after the log, see boot_progress_picture() */
	uint32_t picture_size, picture_sent;
	bool picture_pending;           /* the packet on its way is part of the picture */
	uint8_t ep0_pending_len;
	uint8_t ep0_setup_req;
	uint8_t ep0_setup_type;
	uint16_t ep0_setup_val;
	uint16_t ep0_setup_len;
	uint8_t line_coding[7];
	uint32_t gsnpsid;
	uint32_t smmu_slot;
	uint32_t smmu_cb;
	uint32_t smmu_old_sctlr;
	bool halted;                    /* it stopped by itself before the reset */
	uint32_t step;                  /* how far dwc3_console_init() came: 9 is done */
	uint32_t found[6];              /* before anything was changed: power switch, core and UTMI clock, VBUS override, DCTL, DSTS */
	uint32_t tx_packets;
	uint8_t rx[1024];               /* what the host typed: the poll fills it, one thread empties it */
	uint32_t rx_in, rx_out;
	uint32_t ep0_events;
} dwc3_con = {
	.line_coding = { 0x00, 0xc2, 0x01, 0x00, 0x00, 0x00, 0x08 }, /* 115200 8N1 */
};

/* USB 2.0 High-Speed CDC-ACM descriptors (VID=0x1209 PID=0x371f). */
static const uint8_t dwc3_dev_desc[18] = {
	18, 1,             /* bLength, DEVICE */
	0x00, 0x02,        /* bcdUSB 2.00 */
	0x02, 0x00, 0x00,  /* bDeviceClass=CDC, SubClass=0, Protocol=0 */
	64,                /* bMaxPacketSize0 */
	0x09, 0x12,        /* idVendor = 0x1209 */
	0x1f, 0x37,        /* idProduct = 0x371f */
	0x00, 0x01,        /* bcdDevice = 1.00 */
	1, 2, 3,           /* iManufacturer, iProduct, iSerialNumber */
	1                  /* bNumConfigurations */
};

static const uint8_t dwc3_qual_desc[10] = {
	10, 6,             /* bLength, DEVICE_QUALIFIER */
	0x00, 0x02,        /* bcdUSB 2.00 */
	0x02, 0x00, 0x00,
	64, 1, 0
};

/* Total length = 9 + 9 + 5 + 5 + 4 + 5 + 7 + 9 + 7 + 7 = 67 bytes (not multiple of 64). */
static const uint8_t dwc3_cfg_desc[67] = {
	/* Configuration Descriptor */
	9, 2, 67, 0, 2, 1, 0, 0xc0, 50,
	/* Interface 0: CDC Control (ACM) */
	9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 0,
	/* CDC Header Functional Descriptor */
	5, 0x24, 0x00, 0x10, 0x01,
	/* CDC Call Management Functional Descriptor */
	5, 0x24, 0x01, 0x00, 0x01,
	/* CDC ACM Functional Descriptor */
	4, 0x24, 0x02, 0x02,
	/* CDC Union Functional Descriptor */
	5, 0x24, 0x06, 0x00, 0x01,
	/* Endpoint 2 IN (0x82): Interrupt, 16 B */
	7, 5, 0x82, 0x03, 16, 0, 9,
	/* Interface 1: CDC Data */
	9, 4, 1, 0, 2, 0x0a, 0x00, 0x00, 0,
	/* Endpoint 1 OUT (0x01): Bulk, 512 B */
	7, 5, 0x01, 0x02, 0x00, 0x02, 0,
	/* Endpoint 1 IN (0x81): Bulk, 512 B */
	7, 5, 0x81, 0x02, 0x00, 0x02, 0,
};

/* The same console next to a network card: a device of several functions, each with its association. */
static const uint8_t dwc3_net_dev_desc[18] = {
	18, 1, 0x00, 0x02, 0xef, 0x02, 0x01, 64, 0x09, 0x12, 0x1f, 0x37, 0x01, 0x01, 1, 2, 3, 1
};
static const uint8_t dwc3_net_qual_desc[10] = { 10, 6, 0x00, 0x02, 0xef, 0x02, 0x01, 64, 1, 0 };
static const uint8_t dwc3_net_cfg_desc[147] = {
	9, 2, 147, 0, 4, 1, 0, 0xc0, 50,
	8, 11, 0, 2, 0x02, 0x02, 0x01, 0,       /* interfaces 0 and 1: the console, as in dwc3_cfg_desc */
	9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 0,
	5, 0x24, 0x00, 0x10, 0x01,
	5, 0x24, 0x01, 0x00, 0x01,
	4, 0x24, 0x02, 0x02,
	5, 0x24, 0x06, 0x00, 0x01,
	7, 5, 0x82, 0x03, 16, 0, 9,
	9, 4, 1, 0, 2, 0x0a, 0x00, 0x00, 0,
	7, 5, 0x01, 0x02, 0x00, 0x02, 0,
	7, 5, 0x81, 0x02, 0x00, 0x02, 0,
	8, 11, 2, 2, 0x02, 0x06, 0x00, 0,       /* interfaces 2 and 3: Ethernet */
	9, 4, 2, 0, 0, 0x02, 0x06, 0x00, 0,
	5, 0x24, 0x00, 0x20, 0x01,
	5, 0x24, 0x06, 0x02, 0x03,
	13, 0x24, 0x0f, 4, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0,     /* string 4 is the host's address, 1514 bytes a frame */
	9, 4, 3, 0, 0, 0x0a, 0x00, 0x00, 0,     /* setting 0 has no endpoints: no traffic */
	9, 4, 3, 1, 2, 0x0a, 0x00, 0x00, 0,
	7, 5, 0x03, 0x02, 0x00, 0x02, 0,
	7, 5, 0x83, 0x02, 0x00, 0x02, 0,
};

static const uint8_t dwc3_str0[4] = { 4, 3, 0x09, 0x04 };
static const char dwc3_str1[] = "TB371FC";
static const char dwc3_str2[] = "TB371FC XNU Console";
static const char dwc3_str3[] = "XNU-P2A";
/* Two made-up, locally administered addresses: ...:01 for the host, ...:02 for macOS. */
static const char dwc3_str4[] = "025442373101";

static inline uint32_t
dwc3_r32(uint32_t off)
{
	return *(volatile uint32_t *)(dwc3_con.reg + off);
}

static inline void
dwc3_w32(uint32_t off, uint32_t val)
{
	*(volatile uint32_t *)(dwc3_con.reg + off) = val;
	__builtin_arm_dsb(DSB_SY);
}

static void
dwc3_delay_us(uint64_t us)
{
	uint64_t freq = __builtin_arm_rsr64("CNTFRQ_EL0");
	uint64_t ticks = (freq / 1000000ULL) * us;
	uint64_t end = __builtin_arm_rsr64("CNTVCT_EL0") + (ticks ? ticks : 1);
	while (__builtin_arm_rsr64("CNTVCT_EL0") < end) {
		__asm__ volatile ("nop");
	}
}

static bool
dwc3_cmd(unsigned ep, uint32_t cmd, uint32_t p0, uint32_t p1, uint32_t p2, uint32_t *out_cmd)
{
	dwc3_w32(DWC3_DEPCMDPAR2(ep), p2);
	dwc3_w32(DWC3_DEPCMDPAR1(ep), p1);
	dwc3_w32(DWC3_DEPCMDPAR0(ep), p0);
	dwc3_w32(DWC3_DEPCMD(ep), cmd | DWC3_DEPCMD_ACT);
	for (unsigned i = 0; i < 20000; i++) {
		uint32_t v = dwc3_r32(DWC3_DEPCMD(ep));
		if (!(v & DWC3_DEPCMD_ACT)) {
			if (out_cmd) {
				*out_cmd = v;
			}
			return ((v >> 12) & 0xf) == 0;
		}
		dwc3_delay_us(1);
	}
	return false;
}

static bool
dwc3_submit_trb(unsigned ep, uint32_t trb_off, uint64_t buf_pa, uint32_t len, uint32_t ctrl, uint8_t *rsc_out)
{
	volatile struct dwc3_trb *trb = (volatile struct dwc3_trb *)(dwc3_con.dma_va + trb_off);
	uint64_t trb_pa = dwc3_con.dma_pa + trb_off;
	uint32_t res = 0;

	trb->bpl = (uint32_t)buf_pa;
	trb->bph = (uint32_t)(buf_pa >> 32);
	trb->size = len & 0xffffffu;
	__builtin_arm_dsb(DSB_SY);
	trb->ctrl = ctrl | DWC3_TRB_HWO | DWC3_TRB_LST | DWC3_TRB_IOC;
	__builtin_arm_dsb(DSB_SY);
	if (dwc3_cmd(ep, DWC3_DEPCMD_STARTXFER, (uint32_t)(trb_pa >> 32), (uint32_t)trb_pa, 0, &res)) {
		if (rsc_out) {
			*rsc_out = (uint8_t)((res >> 16) & 0x7fu);
		}
		return true;
	}
	return false;
}

static void
dwc3_ep0_queue_setup(void)
{
	dwc3_con.ep0_phase = EP0_SETUP;
	(void)dwc3_submit_trb(0, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_SETUP_OFF,
	                      8u, DWC3_TRBCTL_SETUP, &dwc3_con.ep0_rsc);
}

static inline bool
apps_smmu_geometry_valid(uint32_t idr0, uint32_t idr1,
                         unsigned *smrgs_out, unsigned *cbs_out, unsigned *pages_out)
{
	unsigned smrgs = idr0 & 0xffu;
	unsigned cbs = idr1 & 0xffu;
	unsigned pages = 1u << (((idr1 >> 28) & 7u) + 1u);
	if ((idr1 & (1u << 31)) != 0u ||
	    smrgs == 0u || smrgs > 128u ||
	    cbs == 0u || cbs > 128u ||
	    (unsigned long)(pages + cbs) * 4096UL > APPS_SMMU_SIZE) {
		return false;
	}
	if (smrgs_out) *smrgs_out = smrgs;
	if (cbs_out) *cbs_out = cbs;
	if (pages_out) *pages_out = pages;
	return true;
}

/*
 * Give one stream of the applications SMMU a context bank of its own that does not translate. The bank's
 * number (0xff: the stream already bypassed) and old SCTLR and the stream's slot go to the pointers.
 * attributes: SCTLR's fields for the memory type of the accesses (MTCFG, MemAttr, SHCFG, RACFG, WACFG); 0 keeps the device's own.
 */
static bool
apps_smmu_bypass(uint32_t sid, uint32_t attributes, uint32_t *slot, uint32_t *bank, uint32_t *old_sctlr)
{
	uintptr_t smmu = ml_io_map(APPS_SMMU_PHYS, APPS_SMMU_SIZE);
	if (!smmu) {
		return false;
	}
	volatile uint32_t *r = (volatile uint32_t *)smmu;
	uint32_t idr0 = r[0x20 / 4];
	uint32_t idr1 = r[0x24 / 4];
	unsigned num_smrg = 0, num_cb = 0, pages = 0;
	if (!apps_smmu_geometry_valid(idr0, idr1, &num_smrg, &num_cb, &pages)) {
		return false;
	}

	unsigned match_slot = 0xffffffffu;
	unsigned free_slot = 0xffffffffu;
	for (unsigned i = 0; i < num_smrg; i++) {
		uint32_t smr = r[(0x800 + 4 * i) / 4];
		if (!(smr & 0x80000000u)) {
			if (free_slot == 0xffffffffu) {
				free_slot = i;
			}
			continue;
		}
		uint32_t id = smr & 0x7fffu;
		uint32_t mask = (smr >> 16) & 0x7fffu;
		if (((sid ^ id) & ~mask) == 0u) {
			/* Fail-closed if a masked SMR (or duplicate exact SMR) matches SID to prevent SMCF. */
			if (mask != 0u || match_slot != 0xffffffffu) {
				return false;
			}
			match_slot = i;
		}
	}

	unsigned cb = 0xffffffffu;
	if (match_slot != 0xffffffffu) {
		uint32_t s2cr = r[(0xc00 + 4 * match_slot) / 4];
		if (((s2cr >> 16) & 3u) == 0) {
			unsigned cand = s2cr & 0xffu;
			/* Ensure no other valid SMR shares this context bank. */
			unsigned refs = 0;
			for (unsigned i = 0; i < num_smrg; i++) {
				uint32_t smr = r[(0x800 + 4 * i) / 4];
				if (!(smr & 0x80000000u)) continue;
				uint32_t os2 = r[(0xc00 + 4 * i) / 4];
				if (((os2 >> 16) & 3u) == 0 && (os2 & 0xffu) == cand) {
					refs++;
				}
			}
			if (refs == 1 && cand < num_cb) {
				cb = cand;
			}
		} else if (((s2cr >> 16) & 3u) == 1) {
			/* Already S2CR bypass. */
			*slot = match_slot;
			*bank = 0xffu;
			return true;
		}
	}

	if (cb == 0xffffffffu) {
		if (free_slot == 0xffffffffu && match_slot == 0xffffffffu) {
			return false;
		}
		/* Find an unused context bank from top down. */
		for (int cand = (int)num_cb - 1; cand >= 0; cand--) {
			bool used = false;
			for (unsigned i = 0; i < num_smrg; i++) {
				uint32_t smr = r[(0x800 + 4 * i) / 4];
				if (!(smr & 0x80000000u)) continue;
				uint32_t os2 = r[(0xc00 + 4 * i) / 4];
				if (((os2 >> 16) & 3u) == 0 && (os2 & 0xffu) == (unsigned)cand) {
					used = true;
					break;
				}
			}
			if (!used) {
				uint32_t sctlr = r[((pages + (unsigned)cand) * 4096u) / 4];
				if (!(sctlr & 1u)) {
					cb = (unsigned)cand;
					break;
				}
			}
		}
		if (cb == 0xffffffffu) {
			return false;
		}
		if (match_slot == 0xffffffffu) {
			match_slot = free_slot;
		}
	}

	uintptr_t cb_off = (uintptr_t)(pages + cb) * 4096u;
	*slot = match_slot;
	*bank = cb;
	*old_sctlr = r[cb_off / 4];

	/* Configure ONLY this stream's exclusive context bank as VA64 stage-1 bypass (SCTLR.M=0). */
	r[(0x1800 + 4 * cb) / 4] = 1u;          /* CBA2R: VA64=1 */
	r[(0x1000 + 4 * cb) / 4] = (1u << 16);  /* CBAR: TYPE=1 (S1_TRANS_S2_BYPASS) */
	r[cb_off / 4] = attributes;             /* SCTLR: M=0 (bypass) */
	__builtin_arm_dsb(DSB_SY);
	r[(cb_off + 0x618) / 4] = 0u;           /* CB_TLBIALL */
	__builtin_arm_dsb(DSB_SY);
	r[(cb_off + 0x7f0) / 4] = 0u;           /* CB_TLBSYNC */
	__builtin_arm_dsb(DSB_SY);
	bool tlb_synced = false;
	for (unsigned i = 0; i < 10000u; i++) {
		if ((r[(cb_off + 0x7f4) / 4] & 1u) == 0u) {
			tlb_synced = true;
			break;
		}
		dwc3_delay_us(1);
	}
	if (!tlb_synced) {
		return false;
	}
	r[(0xc00 + 4 * match_slot) / 4] = cb;   /* S2CR: TYPE=0 (TRANS), CBNDX=cb */
	__builtin_arm_dsb(DSB_SY);
	r[(0x800 + 4 * match_slot) / 4] = 0x80000000u | sid;
	__builtin_arm_dsb(DSB_SY);
	return true;
}

static bool
dwc3_smmu_bypass_usb1(void)
{
	return apps_smmu_bypass(USB1_SMMU_SID, 0, &dwc3_con.smmu_slot, &dwc3_con.smmu_cb, &dwc3_con.smmu_old_sctlr);
}

static void
dwc3_configure_ep0(uint32_t mps, bool modify)
{
	uint32_t action = modify ? (2u << 30) : 0u;
	if (!modify) {
		dwc3_cmd(0, DWC3_DEPCMD_STARTCFG | DWC3_DEPCMD_PARAM(0), 0, 0, 0, NULL);
	}
	/* phys 0 = EP0 OUT (usb_ep=0) */
	dwc3_cmd(0, DWC3_DEPCMD_SETEPCONFIG,
	         action | (0u << 1) | (mps << 3) | (0u << 17),
	         (0u) | (1u << 8) | (1u << 10) | (0u << 25),
	         0, NULL);
	/* phys 1 = EP0 IN (usb_ep=1) */
	dwc3_cmd(1, DWC3_DEPCMD_SETEPCONFIG,
	         action | (0u << 1) | (mps << 3) | (0u << 17),
	         (0u) | (1u << 8) | (1u << 10) | (1u << 25),
	         0, NULL);
	if (!modify) {
		dwc3_cmd(0, DWC3_DEPCMD_SETTRANSFRSC, 1u, 0, 0, NULL);
		dwc3_cmd(1, DWC3_DEPCMD_SETTRANSFRSC, 1u, 0, 0, NULL);
		dwc3_w32(DWC3_DALEPENA, 0x3u);
	}
}

/* The TRB's size field counts down from 512. What does not fit is lost, as on a serial port. */
static void
dwc3_take_rx(void)
{
	volatile struct dwc3_trb *trb = (volatile struct dwc3_trb *)(dwc3_con.dma_va + DWC3_TRB_EP1OUT_OFF);
	volatile uint8_t *data = (volatile uint8_t *)(dwc3_con.dma_va + DWC3_RXBUF_OFF);
	uint32_t left = trb->size & 0xffffffu;
	uint32_t in = dwc3_con.rx_in;
	for (uint32_t i = 0; left <= 512u && i < 512u - left &&
	    in - __atomic_load_n(&dwc3_con.rx_out, __ATOMIC_ACQUIRE) < sizeof(dwc3_con.rx); i++) {
		dwc3_con.rx[in++ % sizeof(dwc3_con.rx)] = data[i];
	}
	__atomic_store_n(&dwc3_con.rx_in, in, __ATOMIC_RELEASE);
}

/* The next character from the host, or -1. For one caller only. */
static int
dwc3_console_getc(void)
{
	uint32_t out = dwc3_con.rx_out;
	if (out == __atomic_load_n(&dwc3_con.rx_in, __ATOMIC_ACQUIRE)) {
		return -1;
	}
	int c = dwc3_con.rx[out % sizeof(dwc3_con.rx)];
	__atomic_store_n(&dwc3_con.rx_out, out + 1u, __ATOMIC_RELEASE);
	return c;
}

static void
dwc3_queue_rx(void)
{
	if (!dwc3_con.configured || dwc3_con.rx_busy) {
		return;
	}
	dwc3_con.rx_busy = true;
	if (!dwc3_submit_trb(2, DWC3_TRB_EP1OUT_OFF, dwc3_con.dma_pa + DWC3_RXBUF_OFF,
	                     512u, DWC3_TRBCTL_NORMAL, &dwc3_con.ep1out_rsc)) {
		dwc3_con.rx_busy = false;
	}
}

/* The host's frames. A frame ends with a short packet, so one transfer holds one frame. */
static void
dwc3_net_queue_rx(void)
{
	if (!dwc3_net.up || dwc3_net.rx_busy) {
		return;
	}
	dwc3_net.rx_busy = dwc3_submit_trb(6, DWC3_TRB_EP3OUT_OFF, dwc3_con.dma_pa + DWC3_NETRX_OFF,
	                                   2048u, DWC3_TRBCTL_NORMAL, &dwc3_net.rx_rsc);
}

static void
dwc3_net_take_rx(void)
{
	volatile struct dwc3_trb *trb = (volatile struct dwc3_trb *)(dwc3_con.dma_va + DWC3_TRB_EP3OUT_OFF);
	const uint32_t left = trb->size & 0xffffffu, size = left <= 2048u ? 2048u - left : 0u;
	struct dwc3_net_ring *ring = &dwc3_net.from_host;
	const uint32_t in = ring->in;

	if (size < 14u || size > DWC3_NET_FRAME ||
	    in - __atomic_load_n(&ring->out, __ATOMIC_ACQUIRE) >= DWC3_NET_SLOTS) {
		dwc3_net.dropped++;
		return;
	}
	volatile const uint64_t *src = (volatile const uint64_t *)(dwc3_con.dma_va + DWC3_NETRX_OFF);
	uint64_t *dst = (uint64_t *)(void *)ring->frame[in % DWC3_NET_SLOTS];
	for (uint32_t i = 0; i < (size + 7u) / 8u; i++) {
		dst[i] = src[i];
	}
	ring->size[in % DWC3_NET_SLOTS] = (uint16_t)size;
	dwc3_net.received++;
	__atomic_store_n(&ring->in, in + 1u, __ATOMIC_RELEASE);
}

static void
dwc3_net_pump_tx(void)
{
	struct dwc3_net_ring *ring = &dwc3_net.to_host;
	const uint32_t out = ring->out;

	if (!dwc3_net.up || dwc3_net.tx_busy || out == __atomic_load_n(&ring->in, __ATOMIC_ACQUIRE)) {
		return;
	}
	uint32_t size = ring->size[out % DWC3_NET_SLOTS];
	const uint64_t *src = (const uint64_t *)(const void *)ring->frame[out % DWC3_NET_SLOTS];
	volatile uint64_t *dst = (volatile uint64_t *)(dwc3_con.dma_va + DWC3_NETTX_OFF);
	for (uint32_t i = 0; i < (size + 7u) / 8u; i++) {
		dst[i] = src[i];
	}
	if (size % 512u == 0u) {
		size++;         /* no full last packet: the host would wait for more. IP ignores the extra byte. */
	}
	__builtin_arm_dsb(DSB_SY);
	dwc3_net.tx_busy = dwc3_submit_trb(7, DWC3_TRB_EP3IN_OFF, dwc3_con.dma_pa + DWC3_NETTX_OFF,
	                                   size, DWC3_TRBCTL_NORMAL, &dwc3_net.tx_rsc);
}

static void
dwc3_net_stop(void)
{
	if (dwc3_net.tx_busy) {
		dwc3_cmd(7, DWC3_DEPCMD_ENDXFER | DWC3_DEPCMD_PARAM(dwc3_net.tx_rsc), 0, 0, 0, NULL);
	}
	if (dwc3_net.rx_busy) {
		dwc3_cmd(6, DWC3_DEPCMD_ENDXFER | DWC3_DEPCMD_PARAM(dwc3_net.rx_rsc), 0, 0, 0, NULL);
	}
	dwc3_net.up = dwc3_net.tx_busy = dwc3_net.rx_busy = false;
}

/* For the network interface, one caller each. */
static bool
dwc3_net_send(const void *frame, uint32_t size)
{
	struct dwc3_net_ring *ring = &dwc3_net.to_host;
	const uint32_t in = ring->in;

	if (!dwc3_net.up || size > DWC3_NET_FRAME - 1u ||
	    in - __atomic_load_n(&ring->out, __ATOMIC_ACQUIRE) >= DWC3_NET_SLOTS) {
		return false;
	}
	memcpy(ring->frame[in % DWC3_NET_SLOTS], frame, size);
	ring->size[in % DWC3_NET_SLOTS] = (uint16_t)size;
	__atomic_store_n(&ring->in, in + 1u, __ATOMIC_RELEASE);
	return true;
}

static uint32_t
dwc3_net_receive(void *frame)
{
	struct dwc3_net_ring *ring = &dwc3_net.from_host;
	const uint32_t out = ring->out;

	if (out == __atomic_load_n(&ring->in, __ATOMIC_ACQUIRE)) {
		return 0;
	}
	const uint32_t size = ring->size[out % DWC3_NET_SLOTS];
	memcpy(frame, ring->frame[out % DWC3_NET_SLOTS], size);
	__atomic_store_n(&ring->out, out + 1u, __ATOMIC_RELEASE);
	return size;
}

static void
dwc3_configure_data_eps(void)
{
	/* Allocate resources starting at index 2 for data & notification endpoints. */
	dwc3_cmd(0, DWC3_DEPCMD_STARTCFG | DWC3_DEPCMD_PARAM(2), 0, 0, 0, NULL);
	/* phys 2 = EP1 OUT (Bulk, MPS 512, usb_ep = 2) */
	dwc3_cmd(2, DWC3_DEPCMD_SETEPCONFIG,
	         (2u << 1) | (512u << 3) | (0u << 17),
	         (0u) | (1u << 8) | (2u << 25),
	         0, NULL);
	dwc3_cmd(2, DWC3_DEPCMD_SETTRANSFRSC, 1u, 0, 0, NULL);
	/* phys 3 = EP1 IN (Bulk, MPS 512, FIFO 1, usb_ep = 3) */
	dwc3_cmd(3, DWC3_DEPCMD_SETEPCONFIG,
	         (2u << 1) | (512u << 3) | (1u << 17),
	         (0u) | (1u << 8) | (3u << 25),
	         0, NULL);
	dwc3_cmd(3, DWC3_DEPCMD_SETTRANSFRSC, 1u, 0, 0, NULL);
	/* phys 5 = EP2 IN (Interrupt, MPS 16, FIFO 2, usb_ep = 5) */
	dwc3_cmd(5, DWC3_DEPCMD_SETEPCONFIG,
	         (3u << 1) | (16u << 3) | (2u << 17),
	         (0u) | (1u << 8) | (5u << 25),
	         0, NULL);
	dwc3_cmd(5, DWC3_DEPCMD_SETTRANSFRSC, 1u, 0, 0, NULL);

	uint32_t active = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) | (1u << 5);
	if (dwc3_net.wanted) {
		dwc3_net_stop();
		/* phys 6 = EP3 OUT, phys 7 = EP3 IN (Bulk, MPS 512, FIFO 3) */
		dwc3_cmd(6, DWC3_DEPCMD_SETEPCONFIG, (2u << 1) | (512u << 3), (1u << 8) | (6u << 25), 0, NULL);
		dwc3_cmd(6, DWC3_DEPCMD_SETTRANSFRSC, 1u, 0, 0, NULL);
		dwc3_cmd(7, DWC3_DEPCMD_SETEPCONFIG, (2u << 1) | (512u << 3) | (3u << 17), (1u << 8) | (7u << 25), 0, NULL);
		dwc3_cmd(7, DWC3_DEPCMD_SETTRANSFRSC, 1u, 0, 0, NULL);
		active |= (1u << 6) | (1u << 7);
	}
	dwc3_w32(DWC3_DALEPENA, active);
	dwc3_con.configured = true;
	dwc3_con.tx_busy = false;
	dwc3_con.rx_busy = false;
	dwc3_queue_rx();
}

static uint8_t
dwc3_build_str_desc(volatile uint8_t *dst, const char *s)
{
	uint8_t n = 0;
	while (s[n] && n < 60) {
		dst[2 + 2 * n] = (uint8_t)s[n];
		dst[2 + 2 * n + 1] = 0;
		n++;
	}
	uint8_t len = (uint8_t)(2 + 2 * n);
	dst[0] = len;
	dst[1] = 3;
	return len;
}

static void
dwc3_handle_setup(void)
{
	volatile uint8_t *s = (volatile uint8_t *)(dwc3_con.dma_va + DWC3_SETUP_OFF);
	volatile uint8_t *buf = (volatile uint8_t *)(dwc3_con.dma_va + DWC3_EP0BUF_OFF);
	uint8_t bmReq = s[0], bReq = s[1];
	uint16_t wVal = (uint16_t)s[2] | ((uint16_t)s[3] << 8);
	uint16_t wIdx = (uint16_t)s[4] | ((uint16_t)s[5] << 8);
	uint16_t wLen = (uint16_t)s[6] | ((uint16_t)s[7] << 8);

	dwc3_con.ep0_setup_type = bmReq;
	dwc3_con.ep0_setup_req = bReq;
	dwc3_con.ep0_setup_val = wVal;
	dwc3_con.ep0_setup_len = wLen;

	/* Standard Device/Interface/Endpoint requests */
	if ((bmReq & 0x60u) == 0x00u) {
		if (bReq == 6u && (bmReq & 0x80u)) { /* GET_DESCRIPTOR */
			uint8_t dtype = (uint8_t)(wVal >> 8);
			uint8_t dindex = (uint8_t)(wVal & 0xffu);
			const uint8_t *src = NULL;
			uint16_t dlen = 0;
			if (dtype == 1u) { src = dwc3_dev_desc; dlen = sizeof(dwc3_dev_desc); }
			else if (dtype == 2u) { src = dwc3_cfg_desc; dlen = sizeof(dwc3_cfg_desc); }
			else if (dtype == 6u) { src = dwc3_qual_desc; dlen = sizeof(dwc3_qual_desc); }
			if (dwc3_net.wanted && dtype == 1u) { src = dwc3_net_dev_desc; }
			if (dwc3_net.wanted && dtype == 2u) { src = dwc3_net_cfg_desc; dlen = sizeof(dwc3_net_cfg_desc); }
			if (dwc3_net.wanted && dtype == 6u) { src = dwc3_net_qual_desc; }
			if (dtype == 3u) {
				if (dindex == 0u) { src = dwc3_str0; dlen = sizeof(dwc3_str0); }
				else if (dindex == 1u) { dlen = dwc3_build_str_desc(buf, dwc3_str1); }
				else if (dindex == 2u) { dlen = dwc3_build_str_desc(buf, dwc3_str2); }
				else if (dindex == 3u) { dlen = dwc3_build_str_desc(buf, dwc3_str3); }
				else if (dindex == 4u && dwc3_net.wanted) { dlen = dwc3_build_str_desc(buf, dwc3_str4); }
			}
			if (dlen > 0) {
				if (src) {
					for (uint16_t i = 0; i < dlen; i++) buf[i] = src[i];
				}
				if (dlen > wLen) dlen = wLen;
				dwc3_con.ep0_pending_len = (uint8_t)dlen;
				dwc3_con.ep0_phase = EP0_DATA_IN;
				dwc3_submit_trb(1, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
				                dlen, DWC3_TRBCTL_DATA, &dwc3_con.ep0_rsc);
				return;
			}
			/* Unsupported descriptor (e.g. BOS/OS string): stall EP0 OUT to end control. */
			dwc3_cmd(0, DWC3_DEPCMD_SETSTALL, 0, 0, 0, NULL);
			dwc3_ep0_queue_setup();
			return;
		}
		if (bReq == 5u && wLen == 0) { /* SET_ADDRESS */
			uint32_t dcfg = dwc3_r32(DWC3_DCFG);
			dcfg = (dcfg & ~(0x7fu << 3)) | (((uint32_t)wVal & 0x7fu) << 3);
			dwc3_w32(DWC3_DCFG, dcfg);
			dwc3_con.ep0_phase = EP0_WAIT_STATUS2_IN;
			return;
		}
		if (bReq == 9u && wLen == 0) { /* SET_CONFIGURATION */
			if ((wVal & 0xffu) == 1u) {
				dwc3_configure_data_eps();
			} else {
				dwc3_con.configured = false;
				dwc3_w32(DWC3_DALEPENA, 0x3u);
			}
			dwc3_con.ep0_phase = EP0_WAIT_STATUS2_IN;
			return;
		}
		if (bReq == 0u && (bmReq & 0x80u) && wLen >= 2) { /* GET_STATUS */
			buf[0] = 0; buf[1] = 0;
			dwc3_con.ep0_phase = EP0_DATA_IN;
			dwc3_submit_trb(1, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
			                2u, DWC3_TRBCTL_DATA, &dwc3_con.ep0_rsc);
			return;
		}
		if (bReq == 8u && (bmReq & 0x80u) && wLen >= 1) { /* GET_CONFIGURATION */
			buf[0] = dwc3_con.configured ? 1u : 0u;
			dwc3_con.ep0_phase = EP0_DATA_IN;
			dwc3_submit_trb(1, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
			                1u, DWC3_TRBCTL_DATA, &dwc3_con.ep0_rsc);
			return;
		}
		if (dwc3_net.wanted && bmReq == 0x01u && bReq == 11u && wIdx == 3u && wLen == 0) { /* SET_INTERFACE */
			dwc3_net_stop();
			dwc3_net.up = dwc3_con.configured && wVal == 1u;
			dwc3_net_queue_rx();
			dwc3_con.ep0_phase = EP0_WAIT_STATUS2_IN;
			return;
		}
		if (wLen == 0) { /* CLEAR_FEATURE / SET_INTERFACE / etc. */
			dwc3_con.ep0_phase = EP0_WAIT_STATUS2_IN;
			return;
		}
	}

	/* CDC Class Requests */
	if ((bmReq & 0x60u) == 0x20u) {
		if (bReq == 0x20u && !(bmReq & 0x80u) && wLen == 7u) { /* SET_LINE_CODING */
			dwc3_con.ep0_phase = EP0_DATA_OUT;
			(void)dwc3_submit_trb(0, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
			                      7u, DWC3_TRBCTL_DATA, &dwc3_con.ep0_rsc);
			return;
		}
		if (bReq == 0x21u && (bmReq & 0x80u) && wLen >= 7u) { /* GET_LINE_CODING */
			for (unsigned i = 0; i < 7; i++) buf[i] = dwc3_con.line_coding[i];
			dwc3_con.ep0_phase = EP0_DATA_IN;
			dwc3_submit_trb(1, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
			                7u, DWC3_TRBCTL_DATA, &dwc3_con.ep0_rsc);
			return;
		}
		if (bReq == 0x22u && wLen == 0) { /* SET_CONTROL_LINE_STATE */
			dwc3_con.dtr = (wVal & 1u) != 0;
			dwc3_con.ep0_phase = EP0_WAIT_STATUS2_IN;
			return;
		}
		if (dwc3_net.wanted && bReq == 0x43u && wLen == 0) { /* SET_ETHERNET_PACKET_FILTER: everything goes to the host */
			dwc3_con.ep0_phase = EP0_WAIT_STATUS2_IN;
			return;
		}
	}

	/* Default: stall */
	dwc3_cmd(0, DWC3_DEPCMD_SETSTALL, 0, 0, 0, NULL);
	dwc3_ep0_queue_setup();
}

static void
dwc3_pump_tx(uintptr_t log_va)
{
	if (!dwc3_con.ready || !dwc3_con.configured || dwc3_con.tx_busy || !log_va) {
		return;
	}
	/* Wait until host opens ttyACM (DTR=1) OR after we have waited long enough?
	 * Actually Linux cdc_acm submits bulk-IN URBs as soon as /dev/ttyACM0 is opened,
	 * which also sets DTR=1 via SET_CONTROL_LINE_STATE! Queuing the first packet right
	 * after DTR=1 ensures ZERO early bytes are lost before host opens ttyACM0!
	 */
	if (!dwc3_con.dtr) {
		return;
	}
	uint32_t sig = *(volatile uint32_t *)log_va;
	const uint32_t written = __atomic_load_n(&dwc3_con.log_written, __ATOMIC_ACQUIRE), capacity = DWC3_LOG_CAPACITY;
	if (sig != 0x43474244u) {
		return;
	}
	if (written - dwc3_con.log_sent > capacity) {
		dwc3_con.log_sent = written - capacity; /* overwritten before the host took it */
	}
	/* A picture starts when the log is out, and nothing comes between its bytes. */
	const uint8_t *picture = __atomic_load_n(&dwc3_con.picture, __ATOMIC_ACQUIRE);
	bool from_picture = picture && (dwc3_con.picture_sent || dwc3_con.log_sent == written);
	if (!from_picture && dwc3_con.log_sent == written) {
		return;
	}
	uint32_t chunk = from_picture ? dwc3_con.picture_size - dwc3_con.picture_sent : written - dwc3_con.log_sent;
	uint32_t at = (dwc3_con.log_origin + dwc3_con.log_sent) % capacity;
	if (!from_picture && chunk > capacity - at) {
		chunk = capacity - at;
	}
	if (chunk > 512u) {
		chunk = 512u;
	}
	volatile const uint8_t *src = from_picture ? picture + dwc3_con.picture_sent :
	    (volatile const uint8_t *)(log_va + 12u + at);
	volatile uint8_t *dst = (volatile uint8_t *)(dwc3_con.dma_va + DWC3_TXBUF_OFF);
	for (uint32_t i = 0; i < chunk; i++) {
		dst[i] = src[i];
	}
	__builtin_arm_dsb(DSB_SY);
	dwc3_con.tx_busy = true;
	dwc3_con.tx_pending_len = chunk;
	dwc3_con.picture_pending = from_picture;
	if (!dwc3_submit_trb(3, DWC3_TRB_EP1IN_OFF, dwc3_con.dma_pa + DWC3_TXBUF_OFF,
	                     chunk, DWC3_TRBCTL_NORMAL, &dwc3_con.ep1in_rsc)) {
		dwc3_con.tx_busy = false;
		dwc3_con.tx_pending_len = 0u;
	}
}

static void
dwc3_handle_event(uint32_t ev)
{
	if (ev & 1u) {
		/* Device-specific event */
		uint32_t type = (ev >> 8) & 0x1fu;
		if (type == 1u) { /* USBRST */
			if (dwc3_con.tx_busy) {
				dwc3_cmd(3, DWC3_DEPCMD_ENDXFER | DWC3_DEPCMD_PARAM(dwc3_con.ep1in_rsc), 0, 0, 0, NULL);
			}
			if (dwc3_con.rx_busy) {
				dwc3_cmd(2, DWC3_DEPCMD_ENDXFER | DWC3_DEPCMD_PARAM(dwc3_con.ep1out_rsc), 0, 0, 0, NULL);
			}
			dwc3_net_stop();
			dwc3_w32(DWC3_DCFG, dwc3_r32(DWC3_DCFG) & ~(0x7fu << 3));
			dwc3_w32(DWC3_DALEPENA, 0x3u);
			dwc3_con.configured = false;
			dwc3_con.dtr = false;
			dwc3_con.tx_busy = false;
			dwc3_con.rx_busy = false;
			dwc3_con.log_sent = 0; /* Re-stream full log from S0 on reconnect! */
			dwc3_con.picture_sent = 0;
			if (dwc3_con.ep0_phase != EP0_SETUP) {
				dwc3_ep0_queue_setup();
			}
		} else if (type == 2u) { /* CONNECTDONE */
			uint32_t spd = dwc3_r32(DWC3_DSTS) & 7u;
			uint32_t mps = (spd == 4u) ? 512u : 64u;
			dwc3_configure_ep0(mps, true);
		} else if (type == 0u) { /* DISCONNEVT */
			dwc3_net.up = dwc3_net.tx_busy = dwc3_net.rx_busy = false;
			dwc3_con.configured = false;
			dwc3_con.dtr = false;
			dwc3_con.tx_busy = false;
			dwc3_con.rx_busy = false;
		}
	} else {
		/* Endpoint-specific event */
		unsigned ep = (ev >> 1) & 0x1fu;
		unsigned etype = (ev >> 6) & 0xfu;
		if (ep <= 1u) {
			dwc3_con.ep0_events++;
			if (etype == 1u) { /* XferComplete on EP0 */
				if (dwc3_con.ep0_phase == EP0_SETUP && ep == 0u) {
					dwc3_handle_setup();
				} else if (dwc3_con.ep0_phase == EP0_DATA_IN && ep == 1u) {
					dwc3_con.ep0_phase = EP0_WAIT_STATUS3_OUT;
				} else if (dwc3_con.ep0_phase == EP0_DATA_OUT && ep == 0u) {
					if (dwc3_con.ep0_setup_req == 0x20u &&
					    (dwc3_con.ep0_setup_type & 0x60u) == 0x20u) {
						volatile uint8_t *buf = (volatile uint8_t *)(dwc3_con.dma_va + DWC3_EP0BUF_OFF);
						unsigned n = dwc3_con.ep0_setup_len < 7u ? dwc3_con.ep0_setup_len : 7u;
						for (unsigned i = 0; i < n; i++) dwc3_con.line_coding[i] = buf[i];
					}
					dwc3_con.ep0_phase = EP0_WAIT_STATUS3_IN;
				} else if (dwc3_con.ep0_phase == EP0_STATUS_IN || dwc3_con.ep0_phase == EP0_STATUS_OUT) {
					dwc3_ep0_queue_setup();
				}
			} else if (etype == 3u) { /* XferNotReady on EP0 */
				unsigned ev_status = (ev >> 12) & 0xfu;
				if (ev_status == 2u) { /* Control Status */
					if (dwc3_con.ep0_phase == EP0_WAIT_STATUS2_IN && ep == 1u) {
						dwc3_con.ep0_phase = EP0_STATUS_IN;
						dwc3_submit_trb(1, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
						                0u, DWC3_TRBCTL_STATUS2, &dwc3_con.ep0_rsc);
					} else if (dwc3_con.ep0_phase == EP0_WAIT_STATUS3_IN && ep == 1u) {
						dwc3_con.ep0_phase = EP0_STATUS_IN;
						dwc3_submit_trb(1, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
						                0u, DWC3_TRBCTL_STATUS3, &dwc3_con.ep0_rsc);
					} else if (dwc3_con.ep0_phase == EP0_WAIT_STATUS3_OUT && ep == 0u) {
						dwc3_con.ep0_phase = EP0_STATUS_OUT;
						dwc3_submit_trb(0, DWC3_TRB_EP0_OFF, dwc3_con.dma_pa + DWC3_EP0BUF_OFF,
						                0u, DWC3_TRBCTL_STATUS3, &dwc3_con.ep0_rsc);
					}
				}
			}
		} else if (ep == 3u && etype == 1u) { /* Bulk-IN XferComplete */
			dwc3_con.tx_busy = false;
			if (!dwc3_con.picture_pending) {
				dwc3_con.log_sent += dwc3_con.tx_pending_len;
			} else if ((dwc3_con.picture_sent += dwc3_con.tx_pending_len) >= dwc3_con.picture_size) {
				__atomic_store_n(&dwc3_con.picture, (const uint8_t *)0, __ATOMIC_RELEASE);
			}
			dwc3_con.tx_pending_len = 0;
			dwc3_con.tx_packets++;
		} else if (ep == 2u && etype == 1u) { /* Bulk-OUT XferComplete */
			dwc3_con.rx_busy = false;
			dwc3_take_rx();
			dwc3_queue_rx();
		} else if (ep == 6u && etype == 1u && dwc3_net.rx_busy) {
			dwc3_net.rx_busy = false;
			dwc3_net_take_rx();
			dwc3_net_queue_rx();
		} else if (ep == 7u && etype == 1u && dwc3_net.tx_busy) {
			dwc3_net.tx_busy = false;
			dwc3_net.sent++;
			__atomic_store_n(&dwc3_net.to_host.out, dwc3_net.to_host.out + 1u, __ATOMIC_RELEASE);
		}
	}
}

static void
dwc3_console_poll(uintptr_t log_va)
{
	if (!dwc3_con.ready) {
		return;
	}
	if (__atomic_test_and_set(&dwc3_con.polling, __ATOMIC_ACQUIRE)) {
		return;
	}
	uint32_t count = dwc3_r32(DWC3_GEVNTCOUNT0) & 0xfffcu;
	if (count > DWC3_EV_SIZE) count = DWC3_EV_SIZE;
	unsigned budget = 32u;
	while (count >= 4u && budget-- > 0u) {
		uint32_t ev = *(volatile uint32_t *)(dwc3_con.dma_va + DWC3_EV_OFF + dwc3_con.ev_pos);
		dwc3_con.ev_pos = (dwc3_con.ev_pos + 4u) % DWC3_EV_SIZE;
		dwc3_w32(DWC3_GEVNTCOUNT0, 4u);
		count -= 4u;
		dwc3_handle_event(ev);
	}
	dwc3_net_pump_tx();
	dwc3_pump_tx(log_va);
	if (dwc3_con.configured && dwc3_con.dtr && log_va &&
	    *(volatile uint32_t *)log_va == 0x43474244u) {
		/* Burst-drain pending log packets (HS bulk IN ~15 us) with 4 ms cap & idle early exit. */
		uint64_t frq = __builtin_arm_rsr64("CNTFRQ_EL0");
		if (!frq) frq = 19200000ULL;
		uint64_t t_end = __builtin_arm_rsr64("CNTVCT_EL0") + (frq * 4ULL) / 1000ULL;
		unsigned idle_waits = 0u;
		for (unsigned burst = 0; burst < 128u && __builtin_arm_rsr64("CNTVCT_EL0") < t_end; burst++) {
			if (!dwc3_con.configured || !dwc3_con.dtr) break;
			if (*(volatile uint32_t *)log_va != 0x43474244u) break;
			if (dwc3_con.log_sent == dwc3_con.log_written && !dwc3_con.tx_busy && !dwc3_con.picture) break;
			uint32_t prev_tx = dwc3_con.tx_packets;
			uint32_t c2 = dwc3_r32(DWC3_GEVNTCOUNT0) & 0xfffcu;
			if (c2 > DWC3_EV_SIZE) c2 = DWC3_EV_SIZE;
			unsigned ev_budget = 32u;
			while (c2 >= 4u && ev_budget-- > 0u && __builtin_arm_rsr64("CNTVCT_EL0") < t_end) {
				uint32_t ev2 = *(volatile uint32_t *)(dwc3_con.dma_va + DWC3_EV_OFF + dwc3_con.ev_pos);
				dwc3_con.ev_pos = (dwc3_con.ev_pos + 4u) % DWC3_EV_SIZE;
				dwc3_w32(DWC3_GEVNTCOUNT0, 4u);
				c2 -= 4u;
				dwc3_handle_event(ev2);
				if (!dwc3_con.configured || !dwc3_con.dtr) break;
			}
			if (!dwc3_con.configured || !dwc3_con.dtr) break;
			dwc3_net_pump_tx();
			dwc3_pump_tx(log_va);
			if (dwc3_con.tx_packets != prev_tx) {
				idle_waits = 0u;
				if (dwc3_con.tx_busy) dwc3_delay_us(20);
			} else if (dwc3_con.tx_busy) {
				if (++idle_waits >= 8u) break;
				dwc3_delay_us(20);
			} else {
				break;
			}
		}
	}
	__atomic_clear(&dwc3_con.polling, __ATOMIC_RELEASE);
}

/*
 * The Linux before this kernel stops the port when the cable is out: dwc3-qcom takes back the "VBUS is there" it gives
 * the controller instead of a pin, and with runtime power management the clocks go. Turn on what is off (gcc-sm8250.c)
 * and say again that VBUS is there (dwc3-qcom.c), so that a cable that comes later is seen. Nothing is reset.
 * False: no power or clock; then the controller's registers must not be read.
 */
static bool
dwc3_port_on(void)
{
	volatile uint32_t *gcc = (volatile uint32_t *)ml_io_map(0x0010f000UL, 0x1000);
	volatile uint32_t *wrapper = (volatile uint32_t *)ml_io_map(0x0a6f8000UL, 0x1000);
	static const uint16_t branches[] = {0x7c, 0x80, 0x18, 0x1c, 0x10};      /* NoC, aggregate, sleep, mock UTMI, core */
	if (!gcc || !wrapper) {
		return false;
	}
	dwc3_con.step = 1;
	dwc3_con.found[0] = gcc[0x04 / 4];
	dwc3_con.found[1] = gcc[0x10 / 4];
	dwc3_con.found[2] = gcc[0x1c / 4];
	gcc[0x04 / 4] &= ~1u;                                                   /* the power switch: not collapsed */
	for (unsigned i = 0; i < 1000 && !(gcc[0x04 / 4] & (1u << 31)); i++) {
		dwc3_delay_us(10);
	}
	if (!(gcc[0x04 / 4] & (1u << 31))) {
		return false;
	}
	for (unsigned i = 0; i < sizeof(branches) / sizeof(branches[0]); i++) {
		gcc[branches[i] / 4] |= 1u;
	}
	for (unsigned i = 0; i < 1000 && (gcc[0x10 / 4] & (1u << 31)); i++) {
		dwc3_delay_us(10);
	}
	if (gcc[0x10 / 4] & (1u << 31)) {
		return false;
	}
	dwc3_con.found[3] = wrapper[0x810 / 4];
	wrapper[0x810 / 4] |= (1u << 20) | (1u << 28);                          /* UTMI_OTG_VBUS_VALID, SW_SESSVLD_SEL */
	wrapper[0x830 / 4] |= 1u << 24;                                         /* LANE0_PWR_PRESENT */
	(void)wrapper[0x830 / 4];
	__builtin_arm_dsb(DSB_SY);
	return true;
}

static bool
dwc3_console_init(uintptr_t log_va, uint64_t log_pa)
{
	if (!dwc3_con.enabled || dwc3_con.ready || !log_va || !dwc3_port_on()) {
		return false;
	}
	dwc3_con.step = 2;
	dwc3_con.reg = ml_io_map(DWC3_PHYS, DWC3_SIZE);
	if (!dwc3_con.reg) {
		return false;
	}
	uint32_t id = dwc3_r32(DWC3_GSNPSID);
	dwc3_con.gsnpsid = id;
	uint32_t hi = id >> 16;
	if (hi != 0x5533u && hi != 0x3331u) {
		return false;
	}

	dwc3_con.step = 3;
	dwc3_con.found[4] = dwc3_r32(DWC3_DCTL);
	dwc3_con.found[5] = dwc3_r32(DWC3_DSTS);

	/*
	 * 1. Stop the controller. It halts only when nobody owes it an answer: not while events wait in the last owner's
	 * buffer, and not while a transfer is open, and a host program that talks to the port (ModemManager) keeps both
	 * going until the last moment. Take the events, and when it still does not halt reset it all
	 * the same: the reset below ends everything the device side does.
	 */
	dwc3_w32(DWC3_DCTL, dwc3_r32(DWC3_DCTL) & ~(1u << 31));
	for (unsigned i = 0; i < 50000 && !(dwc3_r32(DWC3_DSTS) & (1u << 22)); i++) {
		uint32_t waiting = dwc3_r32(DWC3_GEVNTCOUNT0) & 0xfffcu;
		if (waiting) {
			dwc3_w32(DWC3_GEVNTCOUNT0, waiting);
		}
		dwc3_delay_us(1);
	}
	dwc3_con.halted = (dwc3_r32(DWC3_DSTS) & (1u << 22)) != 0;
	dwc3_con.step = 4;
	/* Clear pending event count and soft-reset device core. */
	dwc3_w32(DWC3_DCTL, (1u << 30));
	bool reset_done = false;
	for (unsigned i = 0; i < 100000; i++) {
		if (!(dwc3_r32(DWC3_DCTL) & (1u << 30))) {
			reset_done = true;
			break;
		}
		dwc3_delay_us(1);
	}
	if (!reset_done) {
		return false;
	}
	dwc3_con.step = 5;
	/* Brief disconnect pulse (~40 ms) so host xHCI detects clean re-enumeration. */
	dwc3_delay_us(40000);

	/* 2. Ensure USB1 SID 0x0000 uses an exclusive VA64 stage-1 bypass bank. */
	if (!dwc3_smmu_bypass_usb1()) {
		return false;
	}

	/* 3. Zero coherent DMA aperture (upper 32 KiB of LOG_PHYS). */
	dwc3_con.dma_va = log_va + DWC3_DMA_OFF;
	dwc3_con.dma_pa = log_pa + DWC3_DMA_OFF;
	volatile uint32_t *z = (volatile uint32_t *)dwc3_con.dma_va;
	for (unsigned i = 0; i < (0x8000u / 4u); i++) {
		z[i] = 0u;
	}
	__builtin_arm_dsb(DSB_SY);

	/* 4. Configure GCTL (Device mode, disable clock gating), PHY quirks. */
	uint32_t gctl = dwc3_r32(DWC3_GCTL);
	gctl &= ~((3u << 12) | (3u << 4));
	gctl |= (2u << 12) | (1u << 0); /* PRTCAPDIR=Device, DSBLCLKGTNG=1 */
	dwc3_w32(DWC3_GCTL, gctl);
	dwc3_w32(DWC3_GUSB2PHYCFG0, dwc3_r32(DWC3_GUSB2PHYCFG0) & ~((1u << 6) | (1u << 8)));
	dwc3_w32(DWC3_GUSB3PIPECTL0, dwc3_r32(DWC3_GUSB3PIPECTL0) & ~(1u << 17));

	/* 5. Event Buffer 0 (4 KiB, INTMASK=1 for pure polling). */
	uint64_t ev_pa = dwc3_con.dma_pa + DWC3_EV_OFF;
	dwc3_con.ev_pos = 0;
	dwc3_w32(DWC3_GEVNTADRLO0, (uint32_t)ev_pa);
	dwc3_w32(DWC3_GEVNTADRHI0, (uint32_t)(ev_pa >> 32));
	dwc3_w32(DWC3_GEVNTSIZ0, DWC3_EV_SIZE | (1u << 31));
	uint32_t stale = dwc3_r32(DWC3_GEVNTCOUNT0) & 0xfffcu;
	if (stale) dwc3_w32(DWC3_GEVNTCOUNT0, stale);

	/* 6. DCFG: High Speed (0), addr=0, NUMP=4, LPMCAP=0. */
	uint32_t dcfg = dwc3_r32(DWC3_DCFG);
	dcfg &= ~((7u << 0) | (0x7fu << 3) | (0x1fu << 17) | (1u << 22));
	dcfg |= (0u << 0) | (4u << 17);
	dwc3_w32(DWC3_DCFG, dcfg);

	/* 7. Enable USBRST, CONNECTDONE, DISCONNEVT. */
	dwc3_w32(DWC3_DEVTEN, (1u << 0) | (1u << 1) | (1u << 2));

	/* 8. Configure EP0 and arm Setup TRB. */
	dwc3_configure_ep0(64u, false);
	dwc3_ep0_queue_setup();

	/* 9. Run controller (pull up D+ for High-Speed enumeration). */
	dwc3_w32(DWC3_DCTL, dwc3_r32(DWC3_DCTL) | (1u << 31));
	dwc3_con.step = 9;
	dwc3_con.ready = true;
	return true;
}

/* The console's state in words, without a console: kern.tb_usb of package/Tb371fcInput/InputTestSysctl.c. */
extern int snprintf(char *text, size_t size, const char *format, ...);
int boot_progress_usb_state(char *text, size_t size);
int
boot_progress_usb_state(char *text, size_t size)
{
	const uint32_t *f = dwc3_con.found;
	if (dwc3_con.step < 3) {
		return snprintf(text, size, "step %u found power %08x core %08x utmi %08x", dwc3_con.step, f[0], f[1], f[2]);
	}
	return snprintf(text, size, "step %u halted %d configured %d found power %08x core %08x utmi %08x vbus %08x dctl %08x dsts %08x; "
	    "now dctl %08x dsts %08x gctl %08x phy %08x gsts %08x", dwc3_con.step, dwc3_con.halted, dwc3_con.configured, f[0], f[1], f[2], f[3], f[4], f[5],
	    dwc3_r32(DWC3_DCTL), dwc3_r32(DWC3_DSTS), dwc3_r32(DWC3_GCTL), dwc3_r32(DWC3_GUSB2PHYCFG0), dwc3_r32(DWC3_GSTS));
}

#endif /* TB371FC_DWC3_CONSOLE_H */
