/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The part of OpenBSD's kernel that dev/ic/qwx.c, dev/pci/if_qwx_pci.c, net80211 and uipc_mbuf.c call, on top of Host.h.
 * It is built against OpenBSD's own headers, so the driver's sources stay as they are. */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/device.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/mutex.h>
#include <sys/percpu.h>
#include <sys/pool.h>
#include <sys/refcnt.h>
#include <sys/rwlock.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stdarg.h>
#include <sys/task.h>
#include <sys/timeout.h>
#include <machine/bus.h>
#include <machine/intr.h>
#include <uvm/uvm_extern.h>
#include <crypto/md5.h>
#include <crypto/sha1.h>
#include <crypto/sha2.h>
#include <crypto/hmac.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <net80211/ieee80211_var.h>
#include <net80211/ieee80211_ioctl.h>
#include <dev/pci/pcireg.h>
#include <dev/pci/pcivar.h>
#include "Host.h"

int hz = 100, tick = 10000, ticks, cold, ncpus = 1;
const char *panicstr;
int db_active;
long nmbclust = 16384;
struct ifnet_head ifnetlist = TAILQ_HEAD_INITIALIZER(ifnetlist);
const struct kmem_pa_mode kp_dma_contig, kp_mbuf_contig;
struct pool_allocator pool_allocator_multi = {.pa_pagesz = 65536};

/* ---- text ---- */

/* enough of printf(9): %b is not used by these sources */
int vsnprintf(char *out, size_t size, const char *format, va_list ap)
{
	size_t used = 0;
#define PUT(c) do {if (used + 1 < size) out[used] = (c); used++;} while (0)
	for (; *format; format++) {
		if (*format != '%') {
			PUT(*format);
			continue;
		}
		int left = 0, zero = 0, alternate = 0, plus = 0, width = 0, precision = -1, longs = 0, shorts = 0, negative = 0;
		char digits[32], letter;
		const char *text;
		int length;
		for (format++;; format++) {
			if (*format == '-') left = 1;
			else if (*format == '0') zero = 1;
			else if (*format == '#') alternate = 1;
			else if (*format == '+' || *format == ' ') plus = *format;
			else break;
		}
		if (*format == '*') {
			width = va_arg(ap, int);
			format++;
		}
		for (; *format >= '0' && *format <= '9'; format++) width = width * 10 + *format - '0';
		if (*format == '.') {
			precision = 0;
			if (*++format == '*') {
				precision = va_arg(ap, int);
				format++;
			}
			for (; *format >= '0' && *format <= '9'; format++) precision = precision * 10 + *format - '0';
		}
		for (;; format++) {
			if (*format == 'l' || *format == 'z' || *format == 'j' || *format == 't') longs++;
			else if (*format == 'h') shorts++;
			else break;
		}
		if (!(letter = *format)) break;
		if (letter == 's') {
			text = va_arg(ap, const char *);
			if (!text) text = "(null)";
			length = precision < 0 ? strlen(text) : strnlen(text, precision);
			zero = 0;
		} else if (letter == 'c') {
			digits[0] = va_arg(ap, int);
			text = digits;
			length = 1;
			zero = 0;
		} else if (letter == 'd' || letter == 'i' || letter == 'u' || letter == 'x' || letter == 'X' || letter == 'o' || letter == 'p') {
			const unsigned base = letter == 'o' ? 8 : letter == 'x' || letter == 'X' || letter == 'p' ? 16 : 10;
			unsigned long value = letter == 'p' || longs ? va_arg(ap, unsigned long) : va_arg(ap, unsigned int);
			if (letter == 'd' || letter == 'i') {
				const long number = longs ? (long)value : (int)value;
				negative = number < 0;
				value = negative ? -(unsigned long)number : (unsigned long)number;
			}
			if (shorts) value = shorts > 1 ? (uint8_t)value : (uint16_t)value;
			char *digit = digits + sizeof(digits);
			do *--digit = (letter == 'X' ? "0123456789ABCDEF" : "0123456789abcdef")[value % base]; while (value /= base);
			while (digits + sizeof(digits) - digit < precision && digit > digits + 4) *--digit = '0';
			const int front = (negative || (plus && base == 10) ? 1 : 0) + ((alternate && base == 16) || letter == 'p' ? 2 : 0);
			while (zero && !left && digits + sizeof(digits) - digit + front < width && digit > digits + 4) *--digit = '0';
			if (front >= 2) {
				*--digit = 'x';
				*--digit = '0';
			}
			if (front & 1) *--digit = negative ? '-' : plus;
			text = digit;
			length = digits + sizeof(digits) - digit;
		} else {
			PUT(letter);
			continue;
		}
		for (int i = length; !left && i < width; i++) PUT(' ');
		for (int i = 0; i < length; i++) PUT(text[i]);
		for (int i = length; left && i < width; i++) PUT(' ');
	}
	if (size) out[used < size ? used : size - 1] = 0;
#undef PUT
	return used;
}

int snprintf(char *out, size_t size, const char *format, ...)
{
	va_list ap;
	va_start(ap, format);
	const int used = vsnprintf(out, size, format, ap);
	va_end(ap);
	return used;
}

static void say(const char *format, va_list ap)
{
	static char line[512];          /* the driver prints a line in pieces; the lock is held */
	static size_t used;
	used += vsnprintf(line + used, sizeof(line) - used, format, ap);
	if (used >= sizeof(line) - 1 || (used && line[used - 1] == '\n')) {
		tbw_log(line);
		used = 0;
	}
}

int printf(const char *format, ...)
{
	va_list ap;
	va_start(ap, format);
	say(format, ap);
	va_end(ap);
	return 0;
}

void log(int level, const char *format, ...)
{
	va_list ap;
	va_start(ap, format);
	say(format, ap);
	va_end(ap);
}

void panic(const char *format, ...)
{
	char text[256];
	va_list ap;
	va_start(ap, format);
	vsnprintf(text, sizeof(text), format, ap);
	va_end(ap);
	tbw_panic(text);
}

void __assert(const char *kind, const char *file, int line, const char *failed)
{
	panic("Wi-Fi: %sassertion \"%s\" failed: %s:%d", kind, failed, file, line);
}

char *ether_sprintf(u_char *a)
{
	static char text[18];
	snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5]);
	return text;
}

/* ---- memory ---- */

struct block {size_t size; size_t pad;};

void *malloc(size_t size, int type, int flags)
{
	struct block *b = tbw_alloc(size + sizeof(*b));
	if (!b) {
		if (!(flags & (M_NOWAIT | M_CANFAIL))) panic("Wi-Fi: no memory for %zu bytes", size);
		return NULL;
	}
	b->size = size + sizeof(*b);
	return b + 1;
}

void *mallocarray(size_t count, size_t size, int type, int flags)
{
	return size && count > SIZE_MAX / size ? NULL : malloc(count * size, type, flags);
}

void free(void *memory, int type, size_t size)
{
	if (memory) {
		struct block *b = (struct block *)memory - 1;
		tbw_free(b, b->size);
	}
}

/* What the card reads and writes comes from one contiguous arena: buffers of the pools in pieces of 64 KiB, everything else by itself.
 * A piece's use is one byte per page: 0 free, 1 first page, 2 further page. */
#define ARENA_PAGE 4096ul
static uint8_t *arena, *pages;
static uint64_t arena_physical;
static size_t arena_pages, arena_used;

static void *arena_get(size_t size, size_t align)
{
	const size_t count = howmany(size, ARENA_PAGE), step = align > ARENA_PAGE ? align / ARENA_PAGE : 1;
	size_t first = roundup(arena_physical, align > ARENA_PAGE ? align : ARENA_PAGE) - arena_physical;
	for (first /= ARENA_PAGE; count && first + count <= arena_pages; first += step) {
		size_t run = 0;
		while (run < count && !pages[first + run]) run++;
		if (run == count) {
			memset(pages + first, 2, count);
			pages[first] = 1;
			arena_used += count;
			return memset(arena + first * ARENA_PAGE, 0, count * ARENA_PAGE);
		}
		if (step == 1) first += run;
	}
	return NULL;
}

static void arena_put(void *memory)
{
	size_t page = ((uint8_t *)memory - arena) / ARENA_PAGE;
	KASSERT(page < arena_pages && pages[page] == 1);
	do {
		pages[page++] = 0;
		arena_used--;
	} while (page < arena_pages && pages[page] == 2);
}

static uint64_t physical(const void *memory)
{
	const size_t offset = (const uint8_t *)memory - arena;
	if (offset >= arena_pages * ARENA_PAGE) panic("Wi-Fi: %p is no memory for the card", memory);
	return arena_physical + offset;
}

/* pool(9): items never go back to the arena. pr_crange tells buffers for the card from the rest. */
struct item {struct item *next;};
#define pool_free_list(p) (*(struct item **)&(p)->pr_cache)

void pool_init(struct pool *p, size_t size, u_int align, int ipl, int flags, const char *name, struct pool_allocator *allocator)
{
	memset(p, 0, sizeof(*p));
	if (align < 16) align = 16;
	p->pr_size = roundup(MAX(size, sizeof(struct item)), align);
	p->pr_wchan = name;
}

void pool_cache_init(struct pool *p) {}
void pool_wakeup(struct pool *p) {}
void pool_set_constraints(struct pool *p, const struct kmem_pa_mode *mode) {p->pr_crange = mode;}

void *pool_get(struct pool *p, int flags)
{
	if (!pool_free_list(p)) {
		const size_t slab = MAX(p->pr_size, 65536);
		uint8_t *memory = p->pr_crange ? arena_get(slab, 65536) : tbw_alloc(slab);
		if (!memory) {
			if (!(flags & (PR_NOWAIT | PR_LIMITFAIL))) panic("Wi-Fi: no memory for %s", p->pr_wchan);
			p->pr_nfail++;
			return NULL;
		}
		for (size_t at = 0; at + p->pr_size <= slab; at += p->pr_size) {
			struct item *i = (struct item *)(memory + at);
			i->next = pool_free_list(p);
			pool_free_list(p) = i;
		}
	}
	struct item *i = pool_free_list(p);
	pool_free_list(p) = i->next;
	i->next = NULL;
	p->pr_nout++;
	return flags & PR_ZERO ? memset(i, 0, p->pr_size) : i;
}

void pool_put(struct pool *p, void *memory)
{
	struct item *i = memory;
	i->next = pool_free_list(p);
	pool_free_list(p) = i;
	p->pr_nout--;
}

struct cpumem *counters_alloc_ncpus(struct cpumem *cm, unsigned int count) {return cm;}

/* ---- bus_dma(9), bus_space(9): PCIe is coherent on this chip, so a sync is only a barrier ---- */

static int dmamap_create(bus_dma_tag_t t, bus_size_t size, int segments, bus_size_t largest, bus_size_t boundary, int flags, bus_dmamap_t *out)
{
	bus_dmamap_t map = malloc(sizeof(*map) + segments * sizeof(bus_dma_segment_t), M_DEVBUF, M_NOWAIT | M_ZERO);
	if (!map) return ENOMEM;
	map->_dm_size = size;
	map->_dm_segcnt = segments;
	map->_dm_maxsegsz = largest;
	*out = map;
	return 0;
}

static void dmamap_destroy(bus_dma_tag_t t, bus_dmamap_t map) {free(map, M_DEVBUF, 0);}

static int add_segment(bus_dmamap_t map, uint64_t address, const void *memory, size_t size)
{
	bus_dma_segment_t *last = map->dm_nsegs ? &map->dm_segs[map->dm_nsegs - 1] : NULL;
	if (!size) return 0;
	if (last && last->ds_addr + last->ds_len == address && last->ds_len + size <= map->_dm_maxsegsz) {
		last->ds_len += size;
	} else {
		if (map->dm_nsegs == map->_dm_segcnt || size > map->_dm_maxsegsz) return EFBIG;
		map->dm_segs[map->dm_nsegs++] = (bus_dma_segment_t){.ds_addr = address, .ds_len = size, ._ds_paddr = address,
			._ds_vaddr = (vaddr_t)memory};
	}
	map->dm_mapsize += size;
	return 0;
}

static int dmamap_load(bus_dma_tag_t t, bus_dmamap_t map, void *memory, bus_size_t size, struct proc *p, int flags)
{
	map->dm_nsegs = map->dm_mapsize = 0;
	return size > map->_dm_size ? EINVAL : add_segment(map, physical(memory), memory, size);
}

static int dmamap_load_mbuf(bus_dma_tag_t t, bus_dmamap_t map, struct mbuf *m, int flags)
{
	int error = 0;
	map->dm_nsegs = map->dm_mapsize = 0;
	if (m->m_pkthdr.len > map->_dm_size) return EINVAL;
	for (; m && !error; m = m->m_next) {
		if (m->m_len) error = add_segment(map, physical(mtod(m, void *)), mtod(m, void *), m->m_len);
	}
	if (error) map->dm_nsegs = map->dm_mapsize = 0;
	return error;
}

static int dmamap_load_raw(bus_dma_tag_t t, bus_dmamap_t map, bus_dma_segment_t *segments, int count, bus_size_t size, int flags)
{
	int error = 0;
	map->dm_nsegs = map->dm_mapsize = 0;
	for (int i = 0; i < count && !error && size; i++) {
		const bus_size_t part = MIN(size, segments[i].ds_len);
		error = add_segment(map, segments[i].ds_addr, (void *)segments[i]._ds_vaddr, part);
		size -= part;
	}
	return error;
}

static void dmamap_unload(bus_dma_tag_t t, bus_dmamap_t map) {map->dm_nsegs = map->dm_mapsize = 0;}
static void dmamap_sync(bus_dma_tag_t t, bus_dmamap_t map, bus_addr_t at, bus_size_t size, int what) {__asm volatile("dsb sy" ::: "memory");}

static int dmamem_alloc_range(bus_dma_tag_t t, bus_size_t size, bus_size_t align, bus_size_t boundary, bus_dma_segment_t *segments, int count,
	int *used, int flags, bus_addr_t low, bus_addr_t high)
{
	void *memory = arena_get(size, align);
	if (!memory) return ENOMEM;
	segments[0] = (bus_dma_segment_t){.ds_addr = physical(memory), .ds_len = size, ._ds_paddr = physical(memory), ._ds_vaddr = (vaddr_t)memory};
	*used = 1;
	if (segments[0].ds_addr < low || segments[0].ds_addr + size - 1 > high) {
		arena_put(memory);
		return ENOMEM;
	}
	return 0;
}

static int dmamem_alloc(bus_dma_tag_t t, bus_size_t size, bus_size_t align, bus_size_t boundary, bus_dma_segment_t *segments, int count,
	int *used, int flags)
{
	return dmamem_alloc_range(t, size, align, boundary, segments, count, used, flags, 0, ~0ul);
}

static void dmamem_free(bus_dma_tag_t t, bus_dma_segment_t *segments, int count) {arena_put((void *)segments[0]._ds_vaddr);}
static int dmamem_map(bus_dma_tag_t t, bus_dma_segment_t *segments, int count, size_t size, caddr_t *memory, int flags)
{
	*memory = (caddr_t)segments[0]._ds_vaddr;
	return 0;
}
static void dmamem_unmap(bus_dma_tag_t t, caddr_t memory, size_t size) {}

static struct bus_dma_tag dma = {
	._dmamap_create = dmamap_create, ._dmamap_destroy = dmamap_destroy, ._dmamap_load = dmamap_load, ._dmamap_load_mbuf = dmamap_load_mbuf,
	._dmamap_load_raw = dmamap_load_raw, ._dmamap_unload = dmamap_unload, ._dmamap_sync = dmamap_sync, ._dmamem_alloc = dmamem_alloc,
	._dmamem_alloc_range = dmamem_alloc_range, ._dmamem_free = dmamem_free, ._dmamem_map = dmamem_map, ._dmamem_unmap = dmamem_unmap,
	._dma_mask = ~0ul,
};

static uint32_t space_read_4(bus_space_tag_t t, bus_space_handle_t h, bus_size_t at) {return tbw_pci_read(at);}
/* The driver remembers which registers the card's window (0x310c) shows, and a reset of the card (bit 0 of 0x3008) moves the window behind
 * its back. When a start fails it stops the card twice, and the second time would read a place that is not there. */
static void space_write_4(bus_space_tag_t t, bus_space_handle_t h, bus_size_t at, uint32_t value)
{
	static uint32_t window, reset;
	tbw_pci_write(at, value);
	if (at == 0x310c) window = value;
	if (at == 0x3008) {
		if ((reset & 1) && !(value & 1) && window) {
			tbw_delay(10000);
			tbw_pci_write(0x310c, window);
			(void)tbw_pci_read(0x310c);
		}
		reset = value;
	}
}
static struct bus_space space = {._space_read_4 = space_read_4, ._space_write_4 = space_write_4};

/* ---- the card on PCI ---- */

static struct {int (*function)(void *); void *argument;} vector[32];

static pcireg_t conf_read(void *v, pcitag_t tag, int offset) {return tbw_pci_config_read(offset);}
static void conf_write(void *v, pcitag_t tag, int offset, pcireg_t value) {tbw_pci_config_write(offset, value);}

int pci_get_capability(pci_chipset_tag_t pc, pcitag_t tag, int id, int *offset, pcireg_t *value)
{
	int at = PCI_CAPLIST_PTR(pci_conf_read(pc, tag, PCI_CAPLISTPTR_REG));
	if (!(pci_conf_read(pc, tag, PCI_COMMAND_STATUS_REG) & PCI_STATUS_CAPLIST_SUPPORT)) return 0;
	for (int left = 48; at >= 0x40 && left; left--) {
		const pcireg_t reg = pci_conf_read(pc, tag, at &= ~3);
		if (PCI_CAPLIST_CAP(reg) == id) {
			if (offset) *offset = at;
			if (value) *value = reg;
			return 1;
		}
		at = PCI_CAPLIST_NEXT(reg);
	}
	return 0;
}

int pci_matchbyid(struct pci_attach_args *pa, const struct pci_matchid *ids, int count)
{
	for (; count--; ids++) {
		if (PCI_VENDOR(pa->pa_id) == ids->pm_vid && PCI_PRODUCT(pa->pa_id) == ids->pm_pid) return 1;
	}
	return 0;
}

int pci_set_powerstate(pci_chipset_tag_t pc, pcitag_t tag, int state)
{
	int offset;
	if (!pci_get_capability(pc, tag, PCI_CAP_PWRMGMT, &offset, NULL)) return 0;
	const pcireg_t reg = pci_conf_read(pc, tag, offset + PCI_PMCSR);
	if ((reg & PCI_PMCSR_STATE_MASK) != state) {
		pci_conf_write(pc, tag, offset + PCI_PMCSR, (reg & ~PCI_PMCSR_STATE_MASK) | state);
		delay(10000);
	}
	return reg & PCI_PMCSR_STATE_MASK;
}

pcireg_t pci_mapreg_type(pci_chipset_tag_t pc, pcitag_t tag, int reg) {return PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT;}

int pci_mapreg_map(struct pci_attach_args *pa, int reg, pcireg_t type, int flags, bus_space_tag_t *t, bus_space_handle_t *h, bus_addr_t *base,
	bus_size_t *size, bus_size_t most)
{
	uint32_t bytes;
	const uint64_t bar = tbw_pci_bar(&bytes);
	if (!bar || reg != PCI_MAPREG_START) return EINVAL;
	*t = &space;
	*h = 0;
	if (base) *base = bar;
	if (size) *size = bytes;
	return 0;
}

int pci_intr_enable_msivec(struct pci_attach_args *pa, int count)
{
	int offset;
	pcireg_t reg;
	if (!pci_get_capability(pa->pa_pc, pa->pa_tag, PCI_CAP_MSI, &offset, &reg)) return ENODEV;
	if (1 << (reg >> 17 & 7) < count) return ENODEV;
	pci_conf_write(pa->pa_pc, pa->pa_tag, offset, (reg & ~(7 << 20)) | (ffs(count) - 1) << 20);
	return 0;
}

static int intr_map_msivec(struct pci_attach_args *pa, int number, pci_intr_handle_t *ih)
{
	*ih = (pci_intr_handle_t){.ih_pc = pa->pa_pc, .ih_tag = pa->pa_tag, .ih_intrpin = number, .ih_type = PCI_MSI};
	return number < nitems(vector) ? 0 : EINVAL;
}
static int intr_map_msi(struct pci_attach_args *pa, pci_intr_handle_t *ih) {return intr_map_msivec(pa, 0, ih);}
static const char *intr_string(void *v, pci_intr_handle_t ih) {return "msi";}

static void *intr_establish(void *v, pci_intr_handle_t ih, int level, struct cpu_info *ci, int (*function)(void *), void *argument, char *name)
{
	int offset;
	pcireg_t reg;
	if (vector[ih.ih_intrpin].function || !pci_get_capability(ih.ih_pc, ih.ih_tag, PCI_CAP_MSI, &offset, &reg)) return NULL;
	vector[ih.ih_intrpin].argument = argument;
	vector[ih.ih_intrpin].function = function;
	const uint64_t address = tbw_msi_address();
	pci_conf_write(ih.ih_pc, ih.ih_tag, offset + PCI_MSI_MA, address);
	if (reg & PCI_MSI_MC_C64) {
		pci_conf_write(ih.ih_pc, ih.ih_tag, offset + PCI_MSI_MAU32, address >> 32);
		pci_conf_write(ih.ih_pc, ih.ih_tag, offset + PCI_MSI_MD64, 0);
	} else {
		pci_conf_write(ih.ih_pc, ih.ih_tag, offset + PCI_MSI_MD32, 0);
	}
	pci_conf_write(ih.ih_pc, ih.ih_tag, offset, reg | PCI_MSI_MC_MSIE);
	return &vector[ih.ih_intrpin];
}
static void intr_disestablish(void *v, void *cookie) {((typeof(&vector[0]))cookie)->function = NULL;}

static struct machine_pci_chipset chipset = {
	.pc_conf_read = conf_read, .pc_conf_write = conf_write, .pc_intr_map = intr_map_msi, .pc_intr_map_msi = intr_map_msi,
	.pc_intr_map_msivec = intr_map_msivec, .pc_intr_string = intr_string, .pc_intr_establish = intr_establish,
	.pc_intr_disestablish = intr_disestablish,
};

/* The board file has several entries for this chip; the device tree of the tablet names no variant for it. */
int OF_getprop(int node, char *name, void *buffer, int size) {return -1;}

int loadfirmware(const char *name, u_char **data, size_t *size)
{
	void *image;
	if (tbw_firmware(name, &image, size)) return ENOENT;
	*data = malloc(*size, M_DEVBUF, M_NOWAIT);
	if (*data) memcpy(*data, image, *size);
	tbw_free(image, *size);
	return *data ? 0 : ENOMEM;
}

/* ---- one lock, two threads ---- */

static int raise(int level) {return 0;}
static void restore(int level) {}
struct arm_intr_func arm_intr_func = {.raise = raise, .lower = raise, .x = restore, .setipl = restore};

void __mtx_init(struct mutex *m, int level) {memset(m, 0, sizeof(*m));}
void mtx_enter(struct mutex *m) {}
void mtx_leave(struct mutex *m) {}
void _rw_init_flags(struct rwlock *l, const char *name, int flags, const struct lock_type *type, int trace)
{
	memset(l, 0, sizeof(*l));
	l->rwl_name = name;
}
int rw_enter(struct rwlock *l, int flags)
{
	while (l->rwl_owner) {
		if (flags & RW_NOSLEEP) return EBUSY;
		tbw_sleep(l, 0);
	}
	l->rwl_owner = RWLOCK_WRLOCK;
	return 0;
}
void rw_enter_write(struct rwlock *l) {rw_enter(l, RW_WRITE);}
void rw_exit(struct rwlock *l)
{
	l->rwl_owner = 0;
	tbw_wakeup(l);
}

int tsleep_nsec(const volatile void *channel, int priority, const char *name, uint64_t nanoseconds)
{
	if (tbw_sleep(channel, nanoseconds == INFSLP ? 0 : MAX(nanoseconds, 1))) return EWOULDBLOCK;
	/* qwx_service_ready_ext_event() wakes the waiter of an older firmware, such as the QCA6390's, but does not set what it waits for;
	 * only the handler of the newer "ext2" event does. Linux's ath11k completes in both. */
	if (!strcmp(name, "qwxwmirdy")) *(volatile int *)channel = 1;
	return 0;
}
void wakeup(const volatile void *channel) {tbw_wakeup(channel);}
void delay(u_int microseconds) {tbw_delay(microseconds);}

void refcnt_init(struct refcnt *r) {r->r_refs = 1;}
void refcnt_take(struct refcnt *r) {r->r_refs++;}
int refcnt_rele(struct refcnt *r)
{
	KASSERT(r->r_refs);
	return --r->r_refs == 0;
}
void refcnt_rele_wake(struct refcnt *r)
{
	if (refcnt_rele(r)) tbw_wakeup(r);
}
u_int refcnt_read(const struct refcnt *r) {return r->r_refs;}
void refcnt_finalize(struct refcnt *r, const char *name)
{
	r->r_refs--;
	while (r->r_refs) tbw_sleep(r, 0);
}

/* All task queues are one. A task may sleep, so timers and interrupts have a thread of their own. */
struct taskq;
static TAILQ_HEAD(, task) tasks = TAILQ_HEAD_INITIALIZER(tasks);
struct taskq *const systq = (struct taskq *)&tasks;
struct taskq *taskq_create(const char *name, unsigned int threads, int level, unsigned int flags) {return (struct taskq *)&tasks;}
void task_set(struct task *t, void (*function)(void *), void *argument) {*t = (struct task){.t_func = function, .t_arg = argument};}
int task_add(struct taskq *q, struct task *t)
{
	if (t->t_flags & TASK_ONQUEUE) return 0;
	t->t_flags |= TASK_ONQUEUE;
	TAILQ_INSERT_TAIL(&tasks, t, t_entry);
	tbw_wakeup(&tasks);
	return 1;
}
int task_del(struct taskq *q, struct task *t)
{
	if (!(t->t_flags & TASK_ONQUEUE)) return 0;
	t->t_flags &= ~TASK_ONQUEUE;
	TAILQ_REMOVE(&tasks, t, t_entry);
	return 1;
}

/* to_list links the timers that run, to_abstime is the time. The driver has a few dozen at most. */
static struct circq timers = {.next = &timers, .prev = &timers};
#define timer_of(c) ((struct timeout *)((char *)(c) - offsetof(struct timeout, to_list)))

void timeout_set(struct timeout *t, void (*function)(void *), void *argument)
{
	*t = (struct timeout){.to_func = function, .to_arg = argument, .to_flags = TIMEOUT_INITIALIZED};
}
void timeout_set_proc(struct timeout *t, void (*function)(void *), void *argument) {timeout_set(t, function, argument);}
int timeout_del(struct timeout *t)
{
	if (!(t->to_flags & TIMEOUT_ONQUEUE)) return 0;
	t->to_list.prev->next = t->to_list.next;
	t->to_list.next->prev = t->to_list.prev;
	t->to_flags &= ~TIMEOUT_ONQUEUE;
	return 1;
}
static uint64_t timers_until;                   /* how long the thread below sleeps */
static int timer_add(struct timeout *t, uint64_t nanoseconds)
{
	const int was = timeout_del(t);
	const uint64_t when = tbw_uptime() + nanoseconds;
	t->to_abstime = (struct timespec){.tv_sec = when / 1000000000, .tv_nsec = when % 1000000000};
	t->to_list = (struct circq){.next = &timers, .prev = timers.prev};
	timers.prev->next = &t->to_list;
	timers.prev = &t->to_list;
	if (when < timers_until) tbw_wakeup(&timers);
	t->to_flags = (t->to_flags & ~TIMEOUT_TRIGGERED) | TIMEOUT_ONQUEUE;
	return !was;
}
int timeout_add(struct timeout *t, int n) {return timer_add(t, (uint64_t)n * 1000000000 / hz);}
int timeout_add_sec(struct timeout *t, int n) {return timer_add(t, (uint64_t)n * 1000000000);}
int timeout_add_msec(struct timeout *t, uint64_t n) {return timer_add(t, n * 1000000);}
int timeout_add_usec(struct timeout *t, uint64_t n) {return timer_add(t, n * 1000);}

static void run_timers(void)
{
	const uint64_t now = tbw_uptime();
	for (int left = 256; left; left--) {            /* from the start each time: a function may change the list */
		struct circq *c = timers.next;
		while (c != &timers && timer_of(c)->to_abstime.tv_sec * 1000000000ull + timer_of(c)->to_abstime.tv_nsec > now) c = c->next;
		if (c == &timers) return;
		struct timeout *t = timer_of(c);
		timeout_del(t);
		t->to_flags |= TIMEOUT_TRIGGERED;
		t->to_func(t->to_arg);
	}
}

static struct ifnet *card;

static void interrupt_thread(void *unused)
{
	uint64_t second = tbw_uptime();
	tbw_lock();
	for (;;) {
		const uint32_t pending = tbw_msi_pending();
		for (int i = 0; i < nitems(vector); i++) {
			if ((pending & 1u << i) && vector[i].function) vector[i].function(vector[i].argument);
		}
		ticks = tbw_uptime() / (1000000000 / hz);
		run_timers();
		if (tbw_uptime() - second >= 1000000000) {
			second += 1000000000;
			if (card && card->if_timer && !--card->if_timer && card->if_watchdog) card->if_watchdog(card);
		}
		const uint64_t now = tbw_uptime();
		timers_until = now + (pending ? 50000 : 100000000);
		for (struct circq *c = timers.next; c != &timers; c = c->next) {
			const uint64_t when = timer_of(c)->to_abstime.tv_sec * 1000000000ull + timer_of(c)->to_abstime.tv_nsec;
			if (when < timers_until) timers_until = when;
		}
		if (timers_until > now) tbw_wait(&timers, timers_until - now);
		else tbw_wait(&timers, 1000);
		timers_until = 0;
	}
}

static void task_thread(void *unused)
{
	tbw_lock();
	for (;;) {
		struct task *t = TAILQ_FIRST(&tasks);
		if (!t) {
			tbw_sleep(&tasks, 0);
			continue;
		}
		ticks = tbw_uptime() / (1000000000 / hz);
		const struct task copy = *t;            /* the function may free it */
		task_del(systq, t);
		copy.t_func(copy.t_arg);
	}
}

/* ---- time, random numbers, small functions ---- */

uint64_t getnsecuptime(void) {return tbw_uptime();}
time_t getuptime(void) {return tbw_uptime() / 1000000000;}
void getmicrouptime(struct timeval *t)
{
	const uint64_t now = tbw_uptime();
	*t = (struct timeval){.tv_sec = now / 1000000000, .tv_usec = now / 1000 % 1000000};
}
void microtime(struct timeval *t)
{
	uint64_t seconds;
	uint32_t micro;
	tbw_time(&seconds, &micro);
	*t = (struct timeval){.tv_sec = seconds, .tv_usec = micro};
}
void microboottime(struct timeval *t)
{
	struct timeval up;
	microtime(t);
	getmicrouptime(&up);
	timersub(t, &up, t);
}
int ratecheck(struct timeval *last, const struct timeval *least)
{
	struct timeval now, since;
	getmicrouptime(&now);
	timersub(&now, last, &since);
	if (!timercmp(&since, least, >=) && (last->tv_sec || last->tv_usec)) return 0;
	*last = now;
	return 1;
}

void arc4random_buf(void *buffer, size_t size) {tbw_random(buffer, size);}
u_int32_t arc4random(void)
{
	uint32_t value;
	tbw_random(&value, sizeof(value));
	return value;
}
u_int32_t arc4random_uniform(u_int32_t bound)
{
	uint32_t value, least = bound < 2 ? 0 : -bound % bound;
	if (bound < 2) return 0;
	do value = arc4random(); while (value < least);
	return value % bound;
}

int suser(struct proc *p) {return 0;}           /* Host.c lets only root in */
int copyin(const void *from, void *to, size_t size)
{
	memcpy(to, from, size);
	return 0;
}
int copyout(const void *from, void *to, size_t size)
{
	memcpy(to, from, size);
	return 0;
}
int sysctl_int(void *old, size_t *oldsize, void *new, size_t newsize, int *value) {return EOPNOTSUPP;}
int sysctl_rdint(void *old, size_t *oldsize, void *new, int value) {return EOPNOTSUPP;}
u_int32_t ether_crc32_le_update(u_int32_t crc, const u_int8_t *data, size_t size)
{
	while (size--) {
		crc ^= *data++;
		for (int i = 0; i < 8; i++) crc = crc >> 1 ^ (crc & 1 ? 0xedb88320 : 0);
	}
	return crc;
}
void explicit_bzero(void *memory, size_t size)
{
	memset(memory, 0, size);
	__asm__ volatile("" : : "r"(memory) : "memory");
}
const void *bsearch(const void *key, const void *base, size_t count, size_t size, int (*compare)(const void *, const void *))
{
	while (count) {
		const char *middle = (const char *)base + count / 2 * size;
		const int order = compare(key, middle);
		if (!order) return middle;
		if (order > 0) {
			base = middle + size;
			count--;
		}
		count /= 2;
	}
	return NULL;
}
int ffs(int v) {return __builtin_ffs(v);}
int fls(int v) {return v ? 32 - __builtin_clz(v) : 0;}

/* ---- the interface ---- */

u_int8_t etherbroadcastaddr[ETHER_ADDR_LEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, etheranyaddr[ETHER_ADDR_LEN];

void if_attach(struct ifnet *ifp)
{
	card = ifp;
	ifp->if_snd.ifq_if = ifp;
	ifp->if_snd.ifq_maxlen = 512;
	ml_init(&ifp->if_snd.ifq_free);         /* the packets that wait */
	TAILQ_INSERT_TAIL(&ifnetlist, ifp, if_list);
}
void ether_ifattach(struct ifnet *ifp)
{
	ifp->if_type = IFT_ETHER;
	ifp->if_addrlen = ETHER_ADDR_LEN;
	ifp->if_hdrlen = ETHER_HDR_LEN;
	ifp->if_mtu = ETHERMTU;
}
void ether_ifdetach(struct ifnet *ifp) {}
int if_setlladdr(struct ifnet *ifp, const uint8_t *address)
{
	memcpy(((struct arpcom *)ifp)->ac_enaddr, address, ETHER_ADDR_LEN);
	return 0;
}
int if_addgroup(struct ifnet *ifp, const char *name) {return 0;}
void if_deactivate(struct ifnet *ifp) {}
void if_link_state_change(struct ifnet *ifp) {tbw_link(LINK_STATE_IS_UP(ifp->if_link_state));}
void rtm_80211info(struct ifnet *ifp, struct if_ieee80211_data *data) {}
int ether_output(struct ifnet *ifp, struct mbuf *m, struct sockaddr *to, struct rtentry *route)
{
	m_freem(m);
	return EOPNOTSUPP;
}
int ether_ioctl(struct ifnet *ifp, struct arpcom *ac, u_long command, caddr_t data) {return ENOTTY;}
int ether_addmulti(struct ifreq *r, struct arpcom *ac) {return 0;}      /* the card passes all multicast frames of its network */
int ether_delmulti(struct ifreq *r, struct arpcom *ac) {return 0;}

int ifq_enqueue(struct ifqueue *q, struct mbuf *m)
{
	if (q->ifq_len >= q->ifq_maxlen) {
		q->ifq_qdrops++;
		m_freem(m);
		return ENOBUFS;
	}
	ml_enqueue(&q->ifq_free, m);
	q->ifq_len++;
	return 0;
}
struct mbuf *ifq_dequeue(struct ifqueue *q)
{
	struct mbuf *m = ml_dequeue(&q->ifq_free);
	if (m) q->ifq_len--;
	return m;
}
void ifq_set_oactive(struct ifqueue *q) {q->ifq_oactive = 1;}
void if_start(struct ifnet *ifp)
{
	if ((ifp->if_flags & IFF_RUNNING) && !ifq_is_oactive(&ifp->if_snd)) ifp->if_start(ifp);
}
int if_enqueue(struct ifnet *ifp, struct mbuf *m)
{
	const int error = ifq_enqueue(&ifp->if_snd, m);
	if (!error) if_start(ifp);
	return error;
}
void if_input(struct ifnet *ifp, struct mbuf_list *list)
{
	static uint8_t frame[4096];
	struct mbuf *m;
	while ((m = ml_dequeue(list))) {
		const int size = m->m_pkthdr.len;
		if (size >= ETHER_HDR_LEN && size <= sizeof(frame)) {
			m_copydata(m, 0, size, frame);
			tbw_receive(frame, size);
		}
		m_freem(m);
	}
}

/* ---- what the kernel does with the card ---- */

extern const struct cfattach qwx_pci_ca;
static void (*later)(struct device *);
void config_mountroot(struct device *self, void (*function)(struct device *)) {later = function;}

extern uint32_t qwx_debug;
/* Bit 31: net80211 tells of every network why it does not take it, and of its states. That has the networks' addresses. */
void tbw_debug(uint32_t which)
{
	qwx_debug = which & 0x7fffffff;
	if (!card) return;
	if (which >> 31) card->if_flags |= IFF_DEBUG;
	else card->if_flags &= ~IFF_DEBUG;
}

int tbw_start(void)
{
	static struct pci_attach_args pa = {.pa_memt = &space, .pa_iot = &space, .pa_dmat = &dma, .pa_pc = &chipset};
	size_t size;
	if (!(arena = tbw_dma_arena(&size, &arena_physical))) return ENOMEM;
	arena_pages = size / ARENA_PAGE;
	if (!(pages = tbw_alloc(arena_pages))) return ENOMEM;
	tbw_lock();
	mbinit();
	pa.pa_id = tbw_pci_config_read(PCI_ID_REG);
	pa.pa_class = tbw_pci_config_read(PCI_CLASS_REG);
	/* The driver's attach knows the QCA6390; its list of cards has it under "#if notyet": OpenBSD has not tried it. */
	if (pa.pa_id != 0x110117cb && !qwx_pci_ca.ca_match(NULL, NULL, &pa)) {
		printf("Wi-Fi: unknown card %08x\n", pa.pa_id);
		tbw_unlock();
		return ENODEV;
	}
	struct device *self = malloc(qwx_pci_ca.ca_devsize, M_DEVBUF, M_NOWAIT | M_ZERO);
	if (!self) {
		tbw_unlock();
		return ENOMEM;
	}
	strlcpy(self->dv_xname, "qwx0", sizeof(self->dv_xname));
	printf("qwx0 at pci");
	int error = tbw_thread(interrupt_thread, NULL);
	if (!error) error = tbw_thread(task_thread, NULL);
	if (!error) {
		qwx_pci_ca.ca_attach(NULL, self, &pa);
		if (later) later(self);
		else error = EIO;
	}
	tbw_unlock();
	return error;
}

const uint8_t *tbw_address(void)
{
	const uint8_t *address = card ? ((struct ieee80211com *)card)->ic_myaddr : NULL;
	return address && memcmp(address, etheranyaddr, ETHER_ADDR_LEN) ? address : NULL;
}

int tbw_send(const void *frame, uint32_t size)
{
	struct mbuf *m;
	if (!card || card->if_link_state != LINK_STATE_UP || size < ETHER_HDR_LEN || size > MCLBYTES - ETHER_ALIGN) return ENETDOWN;
	if (!(m = MCLGETL(NULL, M_DONTWAIT, MCLBYTES))) return ENOBUFS;
	m->m_data += ETHER_ALIGN;
	m->m_len = m->m_pkthdr.len = size;
	memcpy(mtod(m, void *), frame, size);
	return if_enqueue(card, m);
}

int tbw_up(int up)
{
	if (!card) return ENXIO;
	if (up) card->if_flags |= IFF_UP;
	else card->if_flags &= ~IFF_UP;
	return card->if_ioctl(card, SIOCSIFFLAGS, NULL);
}

/* PBKDF2 with HMAC-SHA1, 4096 rounds, 32 bytes: the key of WPA2 from name and password */
static void wpa_key(const char *password, const uint8_t *name, uint32_t length, uint8_t key[32])
{
	for (uint32_t block = 1; block <= 2; block++) {
		HMAC_SHA1_CTX c;
		uint8_t round[SHA1_DIGEST_LENGTH], sum[SHA1_DIGEST_LENGTH];
		const uint8_t number[4] = {0, 0, 0, block};
		for (int i = 0; i < 4096; i++) {
			HMAC_SHA1_Init(&c, password, strlen(password));
			if (i) {
				HMAC_SHA1_Update(&c, round, sizeof(round));
			} else {
				HMAC_SHA1_Update(&c, name, length);
				HMAC_SHA1_Update(&c, number, sizeof(number));
			}
			HMAC_SHA1_Final(round, &c);
			for (int j = 0; j < sizeof(sum); j++) sum[j] = i ? sum[j] ^ round[j] : round[j];
		}
		memcpy(key + (block - 1) * 20, sum, block == 1 ? 20 : 12);
		explicit_bzero(&c, sizeof(c));
		explicit_bzero(round, sizeof(round));
		explicit_bzero(sum, sizeof(sum));
	}
}

int tbw_join_key(const uint8_t *name, uint32_t length, const uint8_t psk[32])
{
	struct ieee80211_nwid id = {.i_len = length};
	struct ieee80211_wpapsk key = {0};
	struct ieee80211_wpaparams wpa = {0};
	struct ifreq request = {.ifr_data = (caddr_t)&id};
	int error;
	if (!card) return ENXIO;
	if (!length || length > IEEE80211_NWID_LEN) return EINVAL;
	memcpy(id.i_nwid, name, length);
	if ((error = card->if_ioctl(card, SIOCS80211NWID, (caddr_t)&request))) return error;
	if (psk) {
		key.i_enabled = 1;
		memcpy(key.i_psk, psk, sizeof(key.i_psk));
	}
	/* A key alone is not enough: without this the card looks for a network without encryption, as ifconfig(8) knows. */
	wpa.i_enabled = psk != NULL;
	wpa.i_protos = IEEE80211_WPA_PROTO_WPA2;
	wpa.i_akms = IEEE80211_WPA_AKM_PSK | IEEE80211_WPA_AKM_SHA256_PSK;
	error = card->if_ioctl(card, SIOCS80211WPAPARMS, (caddr_t)&wpa);
	if (!error) error = card->if_ioctl(card, SIOCS80211WPAPSK, (caddr_t)&key);
	explicit_bzero(&key, sizeof(key));
	return error ? error : tbw_up(1);
}
int tbw_joined(void) {return card && card->if_link_state == LINK_STATE_UP;}

int tbw_join(const char *name, const char *password)
{
	const size_t length = password ? strlen(password) : 0, name_length = strnlen(name, IEEE80211_NWID_LEN + 1);
	uint8_t key[32];
	if (length && (length < 8 || length > 63)) return EINVAL;
	if (name_length > IEEE80211_NWID_LEN) return EINVAL;
	if (length) wpa_key(password, (const uint8_t *)name, name_length, key);
	const int error = tbw_join_key((const uint8_t *)name, name_length, length ? key : NULL);
	explicit_bzero(key, sizeof(key));
	return error;
}

static void describe(struct ieee80211com *ic, struct ieee80211_node *ni, struct tbw_network *network)
{
	memset(network, 0, sizeof(*network));
	memcpy(network->address, ni->ni_bssid, sizeof(network->address));
	network->name_length = MIN(ni->ni_esslen, sizeof(network->name));
	memcpy(network->name, ni->ni_essid, network->name_length);
	network->rate_count = MIN(ni->ni_rates.rs_nrates, sizeof(network->rates));
	memcpy(network->rates, ni->ni_rates.rs_rates, network->rate_count);
	network->channel = ieee80211_chan2ieee(ic, ni->ni_chan);
	network->five_ghz = IEEE80211_IS_CHAN_5GHZ(ni->ni_chan);
	network->high_throughput = (ni->ni_flags & IEEE80211_NODE_HT) != 0;
	network->signal = (int8_t)ni->ni_rssi;
	network->beacon_interval = ni->ni_intval;
	network->capabilities = ni->ni_capinfo;
	if (ni->ni_rsnie && ni->ni_rsnie[1] <= sizeof(network->element) - 2) {
		network->element_length = 2 + ni->ni_rsnie[1];
		memcpy(network->element, ni->ni_rsnie, network->element_length);
	}
}

int tbw_network(uint32_t index, struct tbw_network *network)
{
	if (!tbw_powered()) return ENXIO;
	if (tbw_scanning()) return EBUSY;
	struct ieee80211com *ic = (struct ieee80211com *)card;
	struct ieee80211_node *ni;
	RBT_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
		if (!ni->ni_chan || ni->ni_chan == IEEE80211_CHAN_ANYC || index--) continue;
		describe(ic, ni, network);
		return 0;
	}
	return ENOENT;
}

int tbw_current(struct tbw_network *network)
{
	struct ieee80211com *ic = (struct ieee80211com *)card;
	if (!card || ic->ic_state != IEEE80211_S_RUN || !ic->ic_bss) return ENXIO;
	describe(ic, ic->ic_bss, network);
	return 0;
}

int tbw_state(void) {return card ? ((struct ieee80211com *)card)->ic_state : 0;}
int tbw_powered(void) {return card && (card->if_flags & IFF_UP);}

uint32_t tbw_channel(uint32_t index, int *five_ghz, int *passive)
{
	struct ieee80211com *ic = (struct ieee80211com *)card;
	for (uint32_t i = 1; card && i <= IEEE80211_CHAN_MAX; i++) {
		const struct ieee80211_channel *channel = &ic->ic_channels[i];
		if (!channel->ic_flags || index--) continue;
		*five_ghz = IEEE80211_IS_CHAN_5GHZ(channel);
		*passive = (channel->ic_flags & IEEE80211_CHAN_PASSIVE) != 0;
		return i;
	}
	return 0;
}

/* Without a network net80211 scans all the time; then the next round counts. With one, the card looks at the other channels in between.
 * The driver has that, but sets no ic_bgscan_start, and net80211 would use it by itself when the signal is weak. So only for this call. */
static int scan_count, scan_background;
int tbw_scan(void)
{
	extern int qwx_bgscan(struct ieee80211com *);
	struct ieee80211com *ic = (struct ieee80211com *)card;
	if (!tbw_powered()) return ENXIO;
	scan_background = ic->ic_state == IEEE80211_S_RUN;
	scan_count = ic->ic_scan_count;
	if (!scan_background) return 0;
	ic->ic_bgscan_start = qwx_bgscan;
	ieee80211_begin_bgscan(card);
	ic->ic_bgscan_start = NULL;
	return ic->ic_flags & IEEE80211_F_BGSCAN ? 0 : EBUSY;
}

int tbw_scanning(void)
{
	struct ieee80211com *ic = (struct ieee80211com *)card;
	if (!tbw_powered()) return 0;
	return scan_background ? (ic->ic_flags & IEEE80211_F_BGSCAN) != 0
	                       : ic->ic_state == IEEE80211_S_SCAN && ic->ic_scan_count == scan_count;
}

int tbw_leave(void)
{
	struct ieee80211_nwid id = {0};
	struct ifreq request = {.ifr_data = (caddr_t)&id};
	if (!card) return ENXIO;
	const int error = card->if_ioctl(card, SIOCS80211NWID, (caddr_t)&request);
	return error || !tbw_powered() ? error : tbw_up(1);
}

size_t tbw_status(char *text, size_t size)
{
	struct ieee80211com *ic = (struct ieee80211com *)card;
	struct ieee80211_node *ni;
	size_t used;
	if (!card) return snprintf(text, size, "no card\n");
	used = snprintf(text, size, "%s, state %s, link %s, memory %zu of %zu KiB\n", card->if_flags & IFF_RUNNING ? "running" : "stopped",
		ieee80211_state_name[ic->ic_state], card->if_link_state == LINK_STATE_UP ? "up" : "down", arena_used * 4, arena_pages * 4);
	used += snprintf(text + used, size - used, "errors %llu, counts of struct ieee80211_stats", (unsigned long long)card->if_ierrors);
	for (size_t i = 0; i < sizeof(ic->ic_stats) / 4; i++) {
		const uint32_t count = ((const uint32_t *)&ic->ic_stats)[i];
		if (count) used += snprintf(text + used, size - used, " %zu:%u", i, count);
	}
	used += snprintf(text + used, size - used, "\n");
	RBT_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
		if (used + 80 > size) break;
		used += snprintf(text + used, size - used, "%-32.*s channel %3u  signal %3d  %s\n", ni->ni_esslen, ni->ni_essid,
			ieee80211_chan2ieee(ic, ni->ni_chan), ni->ni_rssi, ni->ni_capinfo & IEEE80211_CAPINFO_PRIVACY ? "encrypted" : "open");
	}
	return used;
}
