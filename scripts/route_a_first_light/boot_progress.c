// SPDX-License-Identifier: MIT
/*
 * First-light evidence for a TB371FC without a serial port.
 *
 * The bootloader leaves its framebuffer on the panel. This file writes the
 * kernel console there in 16x32 cells, one coloured block per boot level, and
 * keeps the same text in RAM. Each new level gives the APSS watchdog a new,
 * finite time. Nothing ever feeds it periodically, so every boot ends in a
 * reset, and the length of the boot tells the level even without a picture.
 *
 * Nothing here runs unless boot_args describes exactly the TB371FC panel.
 */
#include <kern/boot_progress.h>
#include <kern/clock.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#if defined(XNU_BOOT_PROGRESS) && XNU_BOOT_PROGRESS
#include <stdbool.h>
#include <machine/atomic.h>
#include <arm64/proc_reg.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <pexpert/boot.h>
#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
#include "../route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.h"
#endif
#include "dwc3_console.h"

#define FB_PHYS         0x9c000000UL
#define FB_WIDTH        2944u
#define FB_HEIGHT       1840u
#define FB_STRIDE       11776u
#define FB_BYTES        (((unsigned long)FB_HEIGHT * FB_STRIDE + 0xfff) & ~0xfffUL)

/* A persistent_ram console zone, the layout Linux ramoops writes and reads. */
#define LOG_PHYS        0x1f9000000UL
#define LOG_BYTES       0x40000u
#define LOG_SIGNATURE   0x43474244u     /* "DBGC" */
#define LOG_DATA        12u
#define LOG_CAPACITY    (0x30000u - LOG_DATA)

/* qcom,apss-wdt-sm8250: Linux drivers/watchdog/qcom-wdt.c, reg_offset_data_kpss. */
#define WDT_PHYS        0x17c10000UL
#define WDT_RST         0x04
#define WDT_EN          0x08
#define WDT_BARK        0x10
#define WDT_BITE        0x14
#define WDT_HZ          32765u          /* bite is 20 bits wide: 32 s at most */

#define LEVEL_TOP    448u            /* the row of level blocks, below the loader's bands */
#define PANIC_TOP       384u
#define BLOCK_ROWS      64u
#define TEXT_TOP        512u
#define CELL_W          16u
#define CELL_H          32u
#define COLUMNS         (FB_WIDTH / CELL_W)
#define LINES           ((FB_HEIGHT - TEXT_TOP) / CELL_H)

#define LEVELS          8
#define LEVEL_TIMER     5
/* Characters, not pointers: level 0 is drawn before arm_init applies any fixup. */
static const struct { char stage[24]; uint32_t colour; unsigned seconds; } levels[LEVELS] = {
	{ "arm_init entered", 0xff2060ff, 16 },
	{ "arm_vm_init enter", 0xffffd000, 16 },
	{ "arm_vm_init returned", 0xffff8000, 16 },
	{ "vm_mem_bootstrap", 0xff00d0d0, 16 },
	{ "load_context - done", 0xff00c040, 24 },
	{ "first timer interrupt", 0xffffffff, 24 },
	{ "PE_init_iokit", 0xffa040ff, 24 },
	{ "bsd_init enter", 0xffff80c0, 24 },
};
#define PANIC_SECONDS   32
#define RUN_SECONDS_MAX 3600u

static struct {
	uintptr_t fb, log, wdt;
	uint64_t identity;              /* TTBR0_EL1 while the three addresses are physical */
	bool on, panicked, completed, usb_console;
	bool graphics;                  /* the window server has the panel: no text on it */
	unsigned x, y, reached;         /* reached: one bit per level */
	int hang;                       /* first-light-hang=N, a test aid; -1 without it */
	unsigned run;                   /* first-light-run=SECONDS after bsd_init, 0 without it: then nothing feeds the watchdog */
	bool forever;                   /* first-light-run=forever, for a system that is used: a stopped kernel still ends in a reset */
	unsigned wait;                  /* dwc3-wait=SECONDS for a host that reads the USB console */
	unsigned profile;               /* first-light-profile=SECONDS between two lines, 0 without it */
	uint64_t run_end, next_feed;    /* CNTVCT values */
} progress = { .hang = -1 };

extern uint8_t bootstrap_pagetables[];
extern unsigned char iso_font[];                /* video_console.c: 16 rows of 8 bits, bit 0 leftmost */
extern unsigned int kernel_debugger_entry_count;
extern int disableConsoleOutput;                /* serial_console.c */
extern void *current_proc(void);
extern int proc_pid(void *proc);
extern char *proc_best_name(void *proc);
extern void cons_cinput(char c);                /* bsd/dev/arm/km.c */
extern struct tty *km_tty[1];

/*
 * The addresses change when arm_vm_init replaces the bootstrap tables, and a
 * panic in between must not fault again. AT only asks the MMU. The separators must
 * be newlines: Darwin's assembler takes ';' as the start of a comment.
 */
static bool
writable(uintptr_t va)
{
	uint64_t par;

	if (!va) {
		return false;
	}
	__asm__ volatile ("at s1e1w, %1\n\tisb\n\tmrs %0, par_el1" : "=r" (par) : "r" (va) : "memory");
	return !(par & 1);
}

/*
 * arm_vm_init replaces the identity map long before it returns; pmap_bootstrap
 * runs in between. A panic there gets the map back, or nobody would see it.
 */
static void
restore_identity(void)
{
	if (progress.fb != FB_PHYS || writable(progress.fb)) {
		return;
	}
	__builtin_arm_dsb(DSB_ISH);
	__builtin_arm_wsr64("TTBR0_EL1", progress.identity);
	__builtin_arm_isb(ISB_SY);
	__asm__ volatile ("tlbi vmalle1\n\tdsb ish\n\tisb");
}

static inline uint32_t
read32(uintptr_t at)
{
	return *(volatile uint32_t *)at;
}

static inline void
write32(uintptr_t at, uint32_t value)
{
	*(volatile uint32_t *)at = value;
}

#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
static tb371fc_usb_cdc_dma_t usb_console_dma __attribute__((aligned(64)));
static tb371fc_usb_cdc_t usb_console_dev;

static uint32_t
usb_mmio_rd(void *ctx, uint32_t off)
{
	return read32((uintptr_t)ctx + off);
}

static void
usb_mmio_wr(void *ctx, uint32_t off, uint32_t value)
{
	write32((uintptr_t)ctx + off, value);
	__builtin_arm_dsb(DSB_SY);
}

static void
usb_mmio_delay(void *ctx, unsigned int us)
{
	(void)ctx;
	uint64_t ticks = (__builtin_arm_rsr64("CNTFRQ_EL0") / 1000000ULL) * us;
	uint64_t end = __builtin_arm_rsr64("CNTVCT_EL0") + (ticks ? ticks : 1ULL);
	while (__builtin_arm_rsr64("CNTVCT_EL0") < end) {
		__asm__ volatile ("yield");
	}
}

static void
usb_mmio_barrier(void *ctx)
{
	(void)ctx;
	__builtin_arm_dsb(DSB_SY);
}

static void
usb_cache_clean(void *ctx, const void *addr, size_t len)
{
	(void)ctx;
	uintptr_t p = (uintptr_t)addr & ~63UL;
	uintptr_t end = (uintptr_t)addr + len;
	for (; p < end; p += 64UL) {
		__asm__ volatile ("dc cvac, %0" :: "r" (p) : "memory");
	}
	__builtin_arm_dsb(DSB_SY);
}

static void
usb_cache_invalidate(void *ctx, void *addr, size_t len)
{
	(void)ctx;
	uintptr_t p = (uintptr_t)addr & ~63UL;
	uintptr_t end = (uintptr_t)addr + len;
	for (; p < end; p += 64UL) {
		__asm__ volatile ("dc civac, %0" :: "r" (p) : "memory");
	}
	__builtin_arm_dsb(DSB_SY);
}

static void
usb_console_start(void)
{
	uintptr_t dwc3_va;
	uint64_t dma_pa;
	tb371fc_usb_cdc_config_t cfg;
	uint32_t snpsid, core_tag, dctl;
	bool halted = false;

	if (!progress.usb_console || dwc3_con.enabled) {
		progress.usb_console = false;
		return;
	}
	dwc3_va = ml_io_map(TB371FC_USB1_DWC3_PA, TB371FC_USB1_DWC3_SIZE);
	dma_pa = (uint64_t)ml_vtophys((vm_offset_t)&usb_console_dma);
	if (!dwc3_va || !dma_pa) {
		progress.usb_console = false;
		return;
	}
	snpsid = usb_mmio_rd((void *)dwc3_va, TB371FC_DWC3_GSNPSID);
	core_tag = snpsid >> 16;
	if (core_tag != 0x5533u && core_tag != 0x3331u && core_tag != 0x3332u) {
		progress.usb_console = false;
		return;
	}
	/* Halt any active DWC3 DMA cleanly before switching USB1 SID 0x0000 to SMMU bypass. */
	dctl = usb_mmio_rd((void *)dwc3_va, TB371FC_DWC3_DCTL);
	usb_mmio_wr((void *)dwc3_va, TB371FC_DWC3_DCTL, dctl & ~TB371FC_DWC3_DCTL_RUN_STOP);
	for (unsigned i = 0; i < 50000u; i++) {
		if (usb_mmio_rd((void *)dwc3_va, TB371FC_DWC3_DSTS) & TB371FC_DWC3_DSTS_DEVCTRLHLT) {
			halted = true;
			break;
		}
		usb_mmio_delay(NULL, 1u);
	}
	if (!halted) {
		progress.usb_console = false;
		return;
	}
	/* Real SM8250 kexec leaves Apps SMMU active with USB1 SID=0x0000 in Stage-1 (cb=12 SCTLR=0x67). */
	if (!dwc3_smmu_bypass_usb1()) {
		progress.usb_console = false;
		return;
	}
	cfg = (tb371fc_usb_cdc_config_t){
		.dwc3 = {
			.ctx = (void *)dwc3_va,
			.read32 = usb_mmio_rd,
			.write32 = usb_mmio_wr,
			.delay_us = usb_mmio_delay,
			.barrier = usb_mmio_barrier,
			.cache_clean = usb_cache_clean,
			.cache_invalidate = usb_cache_invalidate,
		},
		.dma = &usb_console_dma,
		.dma_pa = dma_pa,
		.poll_budget = 8192u,
		.preserve_bootloader_phy = 1u,
		.crlf_expand = 1u,
	};
	if (tb371fc_usb_cdc_init(&usb_console_dev, &cfg) == TB371FC_USB_OK) {
		tb371fc_usb_console_attach(&usb_console_dev);
	} else {
		progress.usb_console = false;
	}
}
#endif

static void
watchdog(unsigned seconds)
{
	if (!writable(progress.wdt)) {
		return;
	}
	write32(progress.wdt + WDT_EN, 0);
	write32(progress.wdt + WDT_RST, 1);
	write32(progress.wdt + WDT_BARK, seconds * WDT_HZ);
	write32(progress.wdt + WDT_BITE, seconds * WDT_HZ);
	write32(progress.wdt + WDT_EN, 1);
	__builtin_arm_dsb(DSB_SY);
}

static void
log_byte(char c)
{
	uint32_t start, size;

	if (!writable(progress.log)) {
		return;
	}
	start = read32(progress.log + 4);
	size = read32(progress.log + 8);
	if (read32(progress.log) != LOG_SIGNATURE || size > LOG_CAPACITY || start > size) {
		write32(progress.log, LOG_SIGNATURE);
		start = size = 0;
	}
	if (start == LOG_CAPACITY) {
		start = 0;
	}
	*(volatile char *)(progress.log + LOG_DATA + start) = c;
	write32(progress.log + 4, start + 1);
	write32(progress.log + 8, size < LOG_CAPACITY ? size + 1 : size);
	if (!dwc3_con.log_written) {
		dwc3_con.log_origin = start;
	}
	__atomic_store_n(&dwc3_con.log_written, dwc3_con.log_written + 1, __ATOMIC_RELEASE);
}

static void
rectangle(unsigned left, unsigned top, unsigned width, unsigned height, uint32_t colour)
{
	if (!writable(progress.fb)) {
		return;
	}
	for (unsigned row = top; row < top + height; row++) {
		volatile uint32_t *pixel = (volatile uint32_t *)(progress.fb + (uintptr_t)row * FB_STRIDE) + left;
		for (unsigned i = 0; i < width; i++) {
			pixel[i] = colour;
		}
	}
}

static void
panel_line(void)
{
	/* Wrap instead of scrolling: moving 20 MB of uncached memory per line is slow. */
	progress.x = 0;
	progress.y = (progress.y + 1) % LINES;
	rectangle(0, TEXT_TOP + progress.y * CELL_H, FB_WIDTH, CELL_H, 0);
	rectangle(0, TEXT_TOP + (progress.y + 1) % LINES * CELL_H, FB_WIDTH, CELL_H, 0);
}

static void
panel_char(char c)
{
	const unsigned char *glyph;
	uintptr_t cell;

	if (!writable(progress.fb)) {
		return;
	}
	if (c == '\n') {
		panel_line();
		return;
	}
	if (c == '\t') {
		c = ' ';
	}
	if (c < 32 || c > 126) {
		return;
	}
	if (progress.x == COLUMNS) {
		panel_line();
	}
	glyph = iso_font + (unsigned)c * (CELL_H / 2);
	cell = progress.fb + (uintptr_t)(TEXT_TOP + progress.y * CELL_H) * FB_STRIDE + progress.x * CELL_W * 4;
	for (unsigned row = 0; row < CELL_H; row++) {
		volatile uint32_t *pixel = (volatile uint32_t *)(cell + (uintptr_t)row * FB_STRIDE);
		for (unsigned i = 0; i < CELL_W; i++) {
			pixel[i] = (glyph[row / 2] >> (i / 2)) & 1 ? 0xffffffff : 0xff000000;
		}
	}
	progress.x++;
}

/*
 * One processor at a time: two of them would lose log bytes and move the cursor off the panel. The
 * other processors start after bsd_init; before that, exclusives may not work yet and are not needed.
 * The wait is bounded, because a processor that a panic stopped may hold the lock.
 */
static void
put_char(char c)
{
	static bool busy;
	const bool lock = progress.reached >> (LEVELS - 1);
	uint64_t daif = 0;
	bool held = false;
	if (lock) {
		daif = __builtin_arm_rsr64("DAIF");
		__builtin_arm_wsr64("DAIFSet", 0x7);
		uint64_t end = __builtin_arm_rsr64("CNTVCT_EL0") + __builtin_arm_rsr64("CNTFRQ_EL0") / 1000;
		while (!(held = !__atomic_test_and_set(&busy, __ATOMIC_ACQUIRE)) && __builtin_arm_rsr64("CNTVCT_EL0") < end) {
			__asm__ volatile ("yield");
		}
	}
	log_byte(c);
	if (!progress.graphics) {
		panel_char(c);
	}
	if (held) {
		__atomic_clear(&busy, __ATOMIC_RELEASE);
	}
	if (lock) {
		__builtin_arm_wsr64("DAIF", daif);
	}
}

static void
emit(const char *text)
{
	for (; *text; text++) {
		put_char(*text);
#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
		if (progress.usb_console) {
			tb371fc_usb_console_pe_kputc(*text);
		}
#endif
	}
}

static void
emit_number(unsigned long value, unsigned digits)
{
	char text[24];
	unsigned at = sizeof(text) - 1;

	text[at] = 0;
	do {
		text[--at] = (char)('0' + value % 10);
		value /= 10;
	} while (at > 0 && (value || sizeof(text) - 1 - at < digits));
	emit(text + at);
}

static void
draw_levels(void)
{
	for (unsigned i = 0; i < LEVELS; i++) {
		rectangle(i * (FB_WIDTH / LEVELS) + 8, LEVEL_TOP + 4, FB_WIDTH / LEVELS - 16, BLOCK_ROWS - 8,
		    progress.reached & (1u << i) ? levels[i].colour : 0xff303030);
	}
	if (progress.panicked) {
		rectangle(0, PANIC_TOP, FB_WIDTH, BLOCK_ROWS, 0xffff0000);
	} else if (progress.completed) {
		rectangle(0, PANIC_TOP, FB_WIDTH, BLOCK_ROWS, 0xff00c040);
	}
}

static void
stamp(void)
{
	unsigned long ms = __builtin_arm_rsr64("CNTVCT_EL0") / (__builtin_arm_rsr64("CNTFRQ_EL0") / 1000);

	if (progress.x) {
		emit("\n");
	}
	emit("[");
	emit_number(ms / 1000, 1);
	emit(".");
	emit_number(ms % 1000, 3);
	emit("] ");
}

static void
reach(int level)
{
	if (progress.reached & (1u << level)) {
		return;
	}
	progress.reached |= 1u << level;
	watchdog(levels[level].seconds);
	if (level == LEVELS - 1 && (progress.run || progress.forever) && progress.wdt != WDT_PHYS) {
		progress.run_end = progress.forever ? UINT64_MAX :
		    __builtin_arm_rsr64("CNTVCT_EL0") + progress.run * __builtin_arm_rsr64("CNTFRQ_EL0");
	}
	draw_levels();
	stamp();
	emit("LEVEL ");
	emit_number((unsigned long)level, 1);
	emit(" ");
	emit(levels[level].stage);
	emit("\n");
	if (progress.hang == level) {
		emit("first-light-hang: stopping here; the watchdog must end this boot\n");
		__builtin_arm_wsr("DAIFSet", 0xf);
		for (;;) {
			__asm__ volatile ("nop");
		}
	}
}

/*
 * This kernel ends at trust_cache_init without Apple's Image4 kext, a moment
 * before its first timer deadline. Wait for that deadline, because the timer
 * interrupt is what differs most between QEMU and the tablet.
 */
static void
wait_for_timer(void)
{
	uint64_t end = __builtin_arm_rsr64("CNTVCT_EL0") + 3 * __builtin_arm_rsr64("CNTFRQ_EL0");

	while (!(*(volatile unsigned *)&progress.reached & (1u << LEVEL_TIMER))) {
		if (__builtin_arm_rsr64("CNTVCT_EL0") > end) {
			stamp();
			emit("NO TIMER INTERRUPT within 3 s; DAIF ");
			emit_number(__builtin_arm_rsr64("DAIF") >> 6, 1);
			emit(", CNTV_CTL ");
			emit_number(__builtin_arm_rsr64("CNTV_CTL_EL0"), 1);
			emit(", ISR ");
			emit_number(__builtin_arm_rsr64("ISR_EL1") >> 6, 1);
			emit(", PMR ");  /* 0: EL3 left the priority mask closed */
			emit_number(__builtin_arm_rsr64("ICC_PMR_EL1"), 1);
			emit("\n");
			return;
		}
	}
}

static bool
same(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

static bool
has_boot_arg(const char *line, const char *needle)
{
	const char *start = line;

	if (!line || !needle || !*needle) {
		return false;
	}
	for (; *line; line++) {
		if (line != start && line[-1] != ' ') {
			continue;
		}
		unsigned i = 0;
		while (needle[i] && line[i] == needle[i]) {
			i++;
		}
		if (!needle[i] && (line[i] == '\0' || line[i] == ' ')) {
			return true;
		}
	}
	return false;
}

#include "hw_probes.h"

/* The number after "name=" in the boot-args, at most RUN_SECONDS_MAX, or 0. */
static unsigned
argument_seconds(const char *line, const char *name)
{
	for (const char *p = line; *p; p++) {
		unsigned i = 0, value = 0;
		if (p != line && p[-1] != ' ') {
			continue;
		}
		while (name[i] && p[i] == name[i]) {
			i++;
		}
		if (name[i]) {
			continue;
		}
		for (p += i; *p >= '0' && *p <= '9' && value <= RUN_SECONDS_MAX; p++) {
			value = value * 10 + (unsigned)(*p - '0');
		}
		return value > RUN_SECONDS_MAX ? RUN_SECONDS_MAX : value;
	}
	return 0;
}

/*
 * User space needs longer than one watchdog period. The timer interrupt renews
 * it once a second, only until the run's end: a stopped kernel, a panic and a
 * run without the argument still end in a reset.
 */
static void
feed(void)
{
	uint64_t now = __builtin_arm_rsr64("CNTVCT_EL0");

	if (!progress.run_end || progress.panicked || progress.completed || now < progress.next_feed ||
	    now >= progress.run_end) {
		return;
	}
	progress.next_feed = now + __builtin_arm_rsr64("CNTFRQ_EL0");
	/* No AT here: it would change PAR_EL1 under the interrupted code. */
	write32(progress.wdt + WDT_RST, 1);
}

static int
hang_level(const char *line)
{
	static const char name[] = "first-light-hang=";

	for (; *line; line++) {
		unsigned i = 0;
		while (name[i] && line[i] == name[i]) {
			i++;
		}
		if (!name[i] && line[i] >= '0' && line[i] < '0' + LEVELS) {
			return line[i] - '0';
		}
	}
	return -1;
}

/*
 * First statement of arm_init: only the bootstrap tables of start.s exist. Its
 * identity map gets three 1 GiB device blocks for the panel, the RAM log and
 * the watchdog. Device memory is never read speculatively, so the secure
 * ranges inside those blocks stay untouched. arm_vm_init drops the map.
 */
void
boot_progress_early(const void *boot_arguments)
{
	const boot_args *args = boot_arguments;
	volatile uint64_t *l1 = (volatile uint64_t *)(uintptr_t)bootstrap_pagetables;
	const uintptr_t blocks[] = { WDT_PHYS, FB_PHYS, LOG_PHYS };

	/* Bit 0 of the address only says that it is physical. */
	if ((args->Video.v_baseAddr & ~3UL) != FB_PHYS || args->Video.v_rowBytes != FB_STRIDE ||
	    args->Video.v_width != FB_WIDTH || args->Video.v_height != FB_HEIGHT) {
		return;
	}
	for (unsigned i = 0; i < sizeof(blocks) / sizeof(blocks[0]); i++) {
		if (l1[blocks[i] >> 30] == 0) {
			l1[blocks[i] >> 30] = (blocks[i] & ~0x3fffffffUL) | ARM_TTE_TYPE_BLOCK | ARM_TTE_VALID |
			    ARM_TTE_BLOCK_AF | ARM_TTE_BLOCK_AP(AP_RWNA) | ARM_TTE_BLOCK_NX | ARM_TTE_BLOCK_PNX |
			    ARM_TTE_BLOCK_ATTRINDX(CACHE_ATTRINDX_DISABLE);
		}
	}
	__builtin_arm_dsb(DSB_ISH);
	__builtin_arm_isb(ISB_SY);
	progress.fb = FB_PHYS;
	progress.log = LOG_PHYS;
	progress.wdt = WDT_PHYS;
	progress.identity = __builtin_arm_rsr64("TTBR0_EL1");
	progress.hang = hang_level(args->CommandLine);
	progress.run = argument_seconds(args->CommandLine, "first-light-run=");
	progress.forever = has_boot_arg(args->CommandLine, "first-light-run=forever");
	progress.wait = argument_seconds(args->CommandLine, "dwc3-wait=");
	progress.profile = argument_seconds(args->CommandLine, "first-light-profile=");
	dwc3_con.enabled = has_boot_arg(args->CommandLine, "dwc3-console=1");
	dwc3_net.wanted = dwc3_con.enabled && has_boot_arg(args->CommandLine, "usb-ethernet=1");
#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
	/* Opt-in only: requires explicit tb371fc-usb-console=1 boot-arg; default OFF.
	 * Strictly mutually exclusive with dwc3-console=1 (both drive USB1 DWC3 at 0x0a600000). */
	progress.usb_console = !dwc3_con.enabled &&
	    (tb371fc_usb_console_boot_arg_enabled(args->CommandLine) != 0);
#endif
	hw_probe_selected = parse_hw_probe(args->CommandLine);
	hw_probe_skip_uart6 = has_boot_arg(args->CommandLine, "qemu-no-uart6=1");
	hw_probe_gx_enable = has_boot_arg(args->CommandLine, "probe-gx=1");
	progress.on = true;
	rectangle(0, TEXT_TOP, FB_WIDTH, FB_HEIGHT - TEXT_TOP, 0);
	reach(0);
}

int
boot_progress_active(void)
{
	return progress.on;
}

static void
panicked(void)
{
	progress.panicked = true;
	progress.graphics = false;
	restore_identity();
	watchdog(PANIC_SECONDS);
	draw_levels();
	stamp();
	emit("PANIC\n");
}

/*
 * XNU keeps a panic to itself until PE_init_printf, that is during all of
 * arm_vm_init: it stores the text and spins.
 */
void
boot_progress_early_panic(const char *text, unsigned long caller)
{
	static const char digit[] = "0123456789abcdef";
	char hex[17];

	if (!progress.on || progress.panicked) {
		return;
	}
	panicked();
	for (int i = 0; i < 16; i++) {
		hex[i] = digit[(caller >> (60 - 4 * i)) & 15];
	}
	hex[16] = 0;
	emit("early panic, caller 0x");
	emit(hex);
	emit(": ");
	for (; *text; text++) {
		boot_progress_putc(*text);
	}
	emit("\n");
}

void
boot_progress_putc(char c)
{
	if (!progress.on) {
		return;
	}
	if (kernel_debugger_entry_count > 0 && !progress.panicked) {
		panicked();
	}
	if (c == '\r') {
		return;
	}
	put_char(c);
#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
	if (progress.usb_console) {
		tb371fc_usb_console_pe_kputc(c);
	}
#endif
	if (c == '\n' && dwc3_con.ready) {
		dwc3_console_poll(progress.log);
	}
}

/* What the host types goes to the console's tty, as serial_keyboard_poll() does for a serial port. */
static void
console_input(void *unused, wait_result_t result)
{
	uint64_t next;
	(void)result;
	for (int c; km_tty[0] && (c = dwc3_console_getc()) >= 0;) {
		cons_cinput((char)c);
	}
	clock_interval_to_deadline(16, NSEC_PER_MSEC, &next);
	assert_wait_deadline((event_t)&dwc3_con.rx, THREAD_UNINT, next);
	thread_block_parameter(console_input, unused);
}

void
boot_progress_stage(const char *stage)
{
	if (!progress.on) {
		return;
	}
	if (same(stage, "arm_vm_init returned")) {
		/* The identity map is gone; these are the kernel's own mappings. */
		progress.fb = ml_io_map_wcomb(FB_PHYS, FB_BYTES);
		progress.log = ml_io_map(LOG_PHYS, LOG_BYTES);
		progress.wdt = ml_io_map(WDT_PHYS, 0x1000);
		if (dwc3_con.enabled) {
			progress.usb_console = false;
			bool ok = dwc3_console_init(progress.log, LOG_PHYS);
			stamp();
			emit(ok ? "DWC3: console ready (HS CDC-ACM, SMMU slot=" : "DWC3: init skipped/failed (GSNPSID=");
			emit_number(ok ? dwc3_con.smmu_slot : dwc3_con.gsnpsid, 1);
			if (ok) {
				emit(" cb=");
				emit_number(dwc3_con.smmu_cb, 1);
				emit(" old_sctlr=");
				emit_number(dwc3_con.smmu_old_sctlr, 1);
			}
			emit(")\n");
			/*
			 * A machine that stops within seconds of this point has not sent a byte yet: the host needs
			 * five seconds to open the port. From here on every line goes out before the next step.
			 */
			uint64_t frequency = __builtin_arm_rsr64("CNTFRQ_EL0");
			uint64_t end = __builtin_arm_rsr64("CNTVCT_EL0") + frequency * (progress.wait > 12u ? 12u : progress.wait);
			watchdog(PANIC_SECONDS);
			while (ok && !dwc3_con.dtr && __builtin_arm_rsr64("CNTVCT_EL0") < end) {
				dwc3_console_poll(progress.log);
			}
		}
#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
		else {
			usb_console_start();
		}
#endif
	}
	for (int i = 0; i < LEVELS; i++) {
		if (same(stage, levels[i].stage)) {
			reach(i);
			thread_t thread;
			if (i == LEVELS - 1 && dwc3_con.ready &&
			    kernel_thread_start(console_input, NULL, &thread) == KERN_SUCCESS) {
				thread_deallocate(thread);
			}
			return;
		}
	}
	stamp();
	emit(stage);
	if (progress.x) {
		emit("\n");
	}
	if (dwc3_con.ready) {
		dwc3_console_poll(progress.log);
	}
	if (same(stage, "trust_cache_init")) {
		wait_for_timer();
	}
}

void
boot_progress_init(void)
{
	boot_progress_stage("PE_init_platform returned");
}

void
boot_progress_start(void)
{
	boot_progress_stage("clock service ready");
}

void
boot_progress_bind(uintptr_t base, unsigned width, unsigned height, unsigned row_bytes, unsigned depth)
{
	(void)base; (void)width; (void)height; (void)row_bytes; (void)depth;
	if (progress.on) {
		/* The video console has just cleared the panel through its own mapping. */
		draw_levels();
	}
}

/*
 * first-light-profile=SECONDS: every interrupt is a sample of what it interrupted. A line per period has the samples of
 * each processor, then the busiest processes (pid:name samples/in the kernel), then the busiest 64-byte pieces of the
 * kernel. Each processor writes only its own table, and a line may miss a sample or two.
 */
#define PROFILE_CPUS    8u
#define PROFILE_PIDS    12u
#define PROFILE_PLACES  24u
static struct {
	uint32_t total;
	struct { int pid; uint32_t count, kernel; char name[12]; } task[PROFILE_PIDS];
	struct { uint64_t pc; uint32_t count; } place[PROFILE_PLACES];
} profile[PROFILE_CPUS];
static uint64_t profile_next;

static void
profile_print(void)
{
	static const char digit[] = "0123456789abcdef";

	stamp();
	emit("PROFILE cpu");
	for (unsigned c = 0; c < PROFILE_CPUS; c++) {
		emit(" ");
		emit_number(profile[c].total, 1);
	}
	for (unsigned n = 0; n < 10; n++) {
		unsigned cpu = 0, at = 0;
		uint32_t best = 0;
		for (unsigned i = 0; i < PROFILE_CPUS * PROFILE_PIDS; i++) {
			if (profile[i / PROFILE_PIDS].task[i % PROFILE_PIDS].count > best) {
				cpu = i / PROFILE_PIDS;
				at = i % PROFILE_PIDS;
				best = profile[cpu].task[at].count;
			}
		}
		if (!best) {
			break;
		}
		emit(n ? " " : " | ");
		emit_number((unsigned long)profile[cpu].task[at].pid, 1);
		emit(":");
		emit(profile[cpu].task[at].name);
		emit("@");
		emit_number(cpu, 1);
		emit(" ");
		emit_number(best, 1);
		emit("/");
		emit_number(profile[cpu].task[at].kernel, 1);
		profile[cpu].task[at].count = 0;
	}
	for (unsigned n = 0; n < 10; n++) {
		uint64_t pc = 0;
		uint32_t best = 0, sum = 0;
		char hex[11];
		for (unsigned i = 0; i < PROFILE_CPUS * PROFILE_PLACES; i++) {
			if (profile[i / PROFILE_PLACES].place[i % PROFILE_PLACES].count > best) {
				pc = profile[i / PROFILE_PLACES].place[i % PROFILE_PLACES].pc;
				best = profile[i / PROFILE_PLACES].place[i % PROFILE_PLACES].count;
			}
		}
		if (!best) {
			break;
		}
		for (unsigned i = 0; i < PROFILE_CPUS * PROFILE_PLACES; i++) {
			if (profile[i / PROFILE_PLACES].place[i % PROFILE_PLACES].pc == pc) {
				sum += profile[i / PROFILE_PLACES].place[i % PROFILE_PLACES].count;
				profile[i / PROFILE_PLACES].place[i % PROFILE_PLACES].count = 0;
			}
		}
		for (unsigned i = 0; i < 10; i++) {
			hex[i] = digit[(pc >> (36 - 4 * i)) & 15];
		}
		hex[10] = 0;
		emit(n ? " " : " | ");
		emit(hex);
		emit(" ");
		emit_number(sum, 1);
	}
	emit("\n");
	for (unsigned c = 0; c < PROFILE_CPUS; c++) {
		profile[c].total = 0;
		for (unsigned i = 0; i < PROFILE_PIDS; i++) {
			profile[c].task[i].count = profile[c].task[i].kernel = 0;
		}
		for (unsigned i = 0; i < PROFILE_PLACES; i++) {
			profile[c].place[i].count = 0;
		}
	}
}

static void
profile_sample(uint64_t pc, uint64_t cpsr)
{
	const unsigned cpu = (__builtin_arm_rsr64("MPIDR_EL1") >> 8) & 7u;
	const bool kernel = (cpsr & 0xcu) != 0;
	uint64_t now = __builtin_arm_rsr64("CNTVCT_EL0"), due = __atomic_load_n(&profile_next, __ATOMIC_RELAXED);
	void *proc = current_proc();
	int pid = proc ? proc_pid(proc) : -1;

	profile[cpu].total++;
	for (unsigned i = 0; i < PROFILE_PIDS; i++) {
		if (!profile[cpu].task[i].count) {
			const char *name = proc ? proc_best_name(proc) : "";
			unsigned k = 0;
			for (; name && k < 11 && name[k] > 32 && name[k] < 127; k++) {
				profile[cpu].task[i].name[k] = name[k];
			}
			profile[cpu].task[i].name[k] = 0;
			profile[cpu].task[i].pid = pid;
			profile[cpu].task[i].kernel = 0;
		}
		if (profile[cpu].task[i].pid == pid) {
			profile[cpu].task[i].count++;
			profile[cpu].task[i].kernel += kernel;
			break;
		}
	}
	for (unsigned i = 0; kernel && i < PROFILE_PLACES; i++) {
		if (!profile[cpu].place[i].count) {
			profile[cpu].place[i].pc = pc & ~63ULL;
		}
		if (profile[cpu].place[i].pc == (pc & ~63ULL)) {
			profile[cpu].place[i].count++;
			break;
		}
	}
	if (now >= due && __atomic_compare_exchange_n(&profile_next, &due,
	    now + progress.profile * __builtin_arm_rsr64("CNTFRQ_EL0"), false, __ATOMIC_RELAXED, __ATOMIC_RELAXED) && due) {
		profile_print();
	}
}

void
boot_progress_irq(uint64_t pc, uint64_t cpsr, uint64_t sp)
{
	(void)sp;
	if (progress.on) {
		reach(LEVEL_TIMER);
		feed();
		if (progress.profile && progress.reached >> (LEVELS - 1)) {
			profile_sample(pc, cpsr);
		}
		if (dwc3_con.ready) {
			/* The video console stops all output when graphics start, but the USB console can go on. */
			if (disableConsoleOutput) {
				progress.graphics = true;
				disableConsoleOutput = 0;
			}
			dwc3_console_poll(progress.log);
		}
	}
}

void
boot_progress_complete(const char *reason, unsigned seconds)
{
	if (!progress.on) {
		return;
	}
	if (seconds < 1u) {
		seconds = 1u;
	} else if (seconds > 32u) {
		seconds = 32u;
	}
	hw_probes_run_selected();
	if (dwc3_con.enabled && seconds < 15u) {
		seconds = 15u;
	}
	progress.completed = true;
	draw_levels();
	stamp();
	emit("PHASE2A COMPLETE: ");
	emit(reason ? reason : "done");
	emit(" (bounded WDT ");
	emit_number(seconds, 1);
	emit("s)\n");
	watchdog(seconds);
	__builtin_arm_wsr("DAIFSet", 0xf);
	for (;;) {
		if (dwc3_con.ready) {
			dwc3_console_poll(progress.log);
		}
#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
		if (progress.usb_console) {
			tb371fc_usb_console_poll(8u);
		}
#endif
		for (volatile int k = 0; k < 128; k++) {
			__asm__ volatile ("nop");
		}
	}
}

/* For a driver that hands physical addresses to its device: that stream no longer goes through a page table. */
int
apps_smmu_bypass_stream(unsigned stream)
{
	uint32_t slot, bank, old;
	return progress.on && apps_smmu_bypass(stream, 0, &slot, &bank, &old);
}

/* Sends size bytes over the USB console, for a screenshot. The caller keeps them until a call with size 0 says true. */
int
boot_progress_picture(const void *data, uint32_t size)
{
	if (!progress.on || !dwc3_con.ready) {
		return 0;
	}
	if (__atomic_load_n(&dwc3_con.picture, __ATOMIC_ACQUIRE)) {
		return 0;
	}
	if (size) {
		dwc3_con.picture_sent = 0;
		dwc3_con.picture_size = size;
		__atomic_store_n(&dwc3_con.picture, (const uint8_t *)data, __ATOMIC_RELEASE);
	}
	return 1;
}

/* The same for a device whose accesses must be coherent although it does not say so itself. */
bool
boot_progress_smmu_bypass(uint32_t stream, uint32_t attributes)
{
	uint32_t slot, bank, old;
	return progress.on && !(attributes & 1) && apps_smmu_bypass(stream, attributes, &slot, &bank, &old) && bank != 0xffu;
}

/* The network card beside the USB console: -1 none, 0 not connected, 1 connected. Then whole Ethernet frames, one caller for each way. */
int
boot_progress_net_state(void)
{
	return progress.on && dwc3_con.ready && dwc3_net.wanted ? dwc3_net.up : -1;
}

int
boot_progress_net_send(const void *frame, uint32_t size)
{
	return dwc3_net_send(frame, size);
}

uint32_t
boot_progress_net_receive(void *frame)
{
	return dwc3_net_receive(frame);
}

void boot_progress_poll(void) {
	if (dwc3_con.ready) {
		dwc3_console_poll(progress.log);
	}
#if defined(XNU_ROUTE_A_TB371FC_USB_CONSOLE) && XNU_ROUTE_A_TB371FC_USB_CONSOLE
	if (progress.usb_console) {
		tb371fc_usb_console_poll(8u);
	}
#endif
}
void boot_progress_user_breakpoint(void *state, unsigned esr) { (void)state; (void)esr; }
void boot_progress_user_abort(void *state, unsigned esr, uint64_t far) { (void)state; (void)esr; (void)far; }
void boot_progress_critical_exit(int pid, char *name, unsigned long code) { (void)pid; (void)name; (void)code; }
void boot_progress_process_stage(int pid, const char *name, const char *stage) { (void)pid; (void)name; (void)stage; }
void
boot_progress_exit(int pid, const char *name, int code, unsigned namespace, uint64_t reason)
{
	(void)pid; (void)name; (void)code; (void)namespace; (void)reason;
}
#endif
