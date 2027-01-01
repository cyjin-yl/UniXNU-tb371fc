/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The QCA6390 Wi-Fi card of the tablet for macOS, boot-arg tb371fc-wifi=1. OpenBSD's driver and 802.11 stack do the work (Shim.c, README.md);
 * this file has the kernel's side of Host.h: PCIe root complex 0, memory, locks, threads, the interface and two sysctls:
 *   debug.tb371fc_wifi        the state and the networks in range
 *   debug.tb371fc_wifi_join   write "name" or "name<newline>password" (root only); reading gives nothing back */
#include <stdbool.h>
#include <string.h>
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/startup.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/crypto/rand.h>
#include <libkern/libkern.h>
#include <machine/machine_routines.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_ether.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <net/kpi_interface.h>
#include <pexpert/pexpert.h>
#include <sys/fcntl.h>
#include <sys/kauth.h>
#include <sys/kern_event.h>
#include <sys/kpi_mbuf.h>
#include <sys/param.h>
#include <sys/random.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/vnode.h>
#include <sys/vnode_internal.h>
#include <vm/vm_kern_xnu.h>
#include "Host.h"
#include "../QcomDsp/Rpmh.h"
#include "../RootFile/RootFile.h"
#include "../Tb371fcCpu/SharedInterrupts.h"
#include "tb371fc_pcie0_wifi.h"

/* boot_progress.c has the real one: a stream of the applications SMMU that is not translated. */
__attribute__((weak)) bool boot_progress_smmu_bypass(__unused uint32_t stream, __unused uint32_t attributes) {return false;}

#define STREAMS 0x1c00u                                 /* the root complex; the card on bus 1 has the next one */
/* What the card's accesses are, as nothing translates them: write-back, inner shareable, allocating. The device tree says dma-coherent. */
#define COHERENT (1u << 20 | 0xfu << 16 | 2u << 22 | 2u << 24 | 2u << 26)
#define BAR 0x60400000ull                               /* the same address on both sides, in the root complex's 0x60300000-0x63ffffff */
#define ARENA (48u << 20)
#define MSI_ADDRESS 0x820u                              /* of the DBI: Synopsys' own MSI receiver, one word of 32 vectors */
#define MSI_ENABLE 0x828u
#define MSI_MASK 0x82cu
#define MSI_STATUS 0x830u

extern vm_offset_t ml_io_map(vm_offset_t physical, vm_size_t size);
static LCK_GRP_DECLARE(group, "tb371fc-wifi");
static LCK_MTX_DECLARE(lock, &group);
static LCK_MTX_DECLARE(sending, &group);
static struct {
    uintptr_t gcc, tlmm, parf, phy, dbi, iatu, config, bar;
    vm_offset_t memory;                                 /* and its physical address, below 4 GiB for the card */
    uint64_t arena;
    uint32_t bar_size;
    bool started;
    ifnet_t interface;
    int error;
} card;
static tb371fc_pcie0_wifi_t root_complex;

/* ---- Host.h ---- */

void *tbw_alloc(size_t size) {return kalloc_data(size, Z_WAITOK | Z_ZERO);}
void tbw_free(void *memory, size_t size) {kfree_data(memory, size);}
void tbw_delay(uint32_t microseconds)
{
    if (microseconds < 200) {
        delay(microseconds);
    } else {                    /* OpenBSD spins here with its lock held; so does this, but other threads may run */
        delay_for_interval(microseconds, NSEC_PER_USEC);
    }
}
void tbw_random(void *buffer, size_t size) {read_random(buffer, (u_int)size);}
void tbw_log(const char *text) {printf("WiFi: %s", text);}
void tbw_panic(const char *text) {panic("%s", text);}
void tbw_lock(void) {lck_mtx_lock(&lock);}
void tbw_unlock(void) {lck_mtx_unlock(&lock);}
void tbw_wakeup(const volatile void *channel) {wakeup((void *)(uintptr_t)channel);}

uint64_t tbw_uptime(void)
{
    uint64_t nanoseconds;
    absolutetime_to_nanoseconds(mach_absolute_time(), &nanoseconds);
    return nanoseconds;
}

void tbw_time(uint64_t *seconds, uint32_t *microseconds)
{
    clock_sec_t s;
    clock_usec_t us;
    clock_get_calendar_microtime(&s, &us);
    *seconds = s;
    *microseconds = us;
}

int tbw_sleep(const volatile void *channel, uint64_t nanoseconds)
{
    uint64_t deadline;
    if (!nanoseconds) {
        lck_mtx_sleep(&lock, LCK_SLEEP_DEFAULT, (event_t)(uintptr_t)channel, THREAD_UNINT);
        return 0;
    }
    nanoseconds_to_absolutetime(nanoseconds, &deadline);
    clock_absolutetime_interval_to_deadline(deadline, &deadline);
    return lck_mtx_sleep_deadline(&lock, LCK_SLEEP_DEFAULT, (event_t)(uintptr_t)channel, THREAD_UNINT, deadline) == THREAD_TIMED_OUT;
}

struct start {void (*function)(void *); void *argument;};
static void thread_main(void *parameter, __unused wait_result_t result)
{
    const struct start start = *(struct start *)parameter;
    kfree_type(struct start, parameter);
    start.function(start.argument);
}

int tbw_thread(void (*function)(void *), void *argument)
{
    struct start *start = kalloc_type(struct start, Z_WAITOK);
    thread_t thread;
    *start = (struct start){.function = function, .argument = argument};
    if (kernel_thread_start(thread_main, start, &thread) != KERN_SUCCESS) {
        kfree_type(struct start, start);
        return ENOMEM;
    }
    thread_deallocate(thread);
    return 0;
}

void *tbw_dma_arena(size_t *size, uint64_t *physical)
{
    *size = ARENA;
    *physical = card.arena;
    return (void *)card.memory;
}

int tbw_firmware(const char *name, void **data, size_t *size)
{
    static const char *const files[][2] = {
        {"qwx-qca6390-hw2.0-amss", ROOT_FILE_FIRMWARE "ath11k/QCA6390/hw2.0/amss.bin"},
        {"qwx-qca6390-hw2.0-m3", ROOT_FILE_FIRMWARE "ath11k/QCA6390/hw2.0/m3.bin"},
        {"qwx-qca6390-hw2.0-board-2", ROOT_FILE_FIRMWARE "ath11k/QCA6390/hw2.0/board-2.bin"},
    };
    for (size_t at = 0; at < sizeof(files) / sizeof(files[0]); at++) {
        if (!strcmp(files[at][0], name)) {
            return root_file_read(files[at][1], 16 << 20, data, size);
        }
    }
    return ENOENT;
}

/* ---- PCIe ---- */

static uint32_t read32(void *base, uint32_t offset) {return ml_io_read32((uintptr_t)base + offset);}
static void write32(void *base, uint32_t offset, uint32_t value) {ml_io_write32((uintptr_t)base + offset, value);}
static void wait_us(__unused void *base, unsigned int microseconds) {tbw_delay(microseconds);}
#define OPS(window) ((tb371fc_pcie_mmio_ops_t){.ctx = (void *)(window), .read32 = read32, .write32 = write32, .delay_us = wait_us})

uint32_t tbw_pci_config_read(uint32_t offset) {return ml_io_read32(card.config + (offset & 0xffc));}
void tbw_pci_config_write(uint32_t offset, uint32_t value) {ml_io_write32(card.config + (offset & 0xffc), value);}
uint32_t tbw_pci_read(uint32_t offset) {return offset < card.bar_size ? ml_io_read32(card.bar + offset) : ~0u;}
void tbw_pci_write(uint32_t offset, uint32_t value)
{
    if (offset < card.bar_size) {
        ml_io_write32(card.bar + offset, value);
    }
}
uint64_t tbw_pci_bar(uint32_t *size)
{
    *size = card.bar_size;
    return BAR;
}
uint64_t tbw_msi_address(void) {return card.arena;}     /* never written: the root complex takes the writes to it */
uint32_t tbw_msi_pending(void)
{
    const uint32_t pending = ml_io_read32(card.dbi + MSI_STATUS);
    if (pending == ~0u) {                               /* the link or its clocks are gone */
        return 0;
    }
    if (pending) {
        ml_io_write32(card.dbi + MSI_STATUS, pending);
    }
    return pending;
}

/* The receiver's vectors 0 to 31 are one interrupt. Its handler masks them; tbw_wait() allows them again. */
#define MSI_SPI 141u                                    /* sm8250.dtsi pcie@1c00000 "msi0", level */
static volatile uint32_t rung;
static uint32_t seen;                                   /* by the driver's thread */
static bool rings;
static const volatile void *waiting;
static void ring(__unused void *context)
{
    ml_io_write32(card.dbi + MSI_MASK, ~0u);
    rung = rung + 1;
    thread_wakeup((event_t)(uintptr_t)waiting);
}
void tbw_wait(const volatile void *channel, uint64_t nanoseconds)
{
    uint64_t deadline;
    if (!rings) {
        rings = tb371fc_interrupt_attach(MSI_SPI, false, ring, NULL);
    }
    if (!rings || !rung) {                              /* until the first one came, it may be that none ever does */
        nanoseconds = MIN(nanoseconds, NSEC_PER_MSEC);
    }
    if (!rings) {
        (void)tbw_sleep(channel, nanoseconds);
        return;
    }
    waiting = channel;
    nanoseconds_to_absolutetime(nanoseconds, &deadline);
    clock_absolutetime_interval_to_deadline(deadline, &deadline);
    assert_wait_deadline((event_t)(uintptr_t)channel, THREAD_UNINT, deadline);
    ml_io_write32(card.dbi + MSI_MASK, 0);
    if (rung != seen) {
        clear_wait(current_thread(), THREAD_AWAKENED);
    }
    lck_mtx_unlock(&lock);
    thread_block(THREAD_CONTINUE_NULL);
    lck_mtx_lock(&lock);
    seen = rung;
}

static void window(unsigned number, uint32_t type, uint64_t from, uint64_t size, uint64_t to)
{
    const uintptr_t at = card.iatu + TB371FC_IATU_OUTBOUND_OFF(number);
    ml_io_write32(at + TB371FC_IATU_LWR_BASE_ADDR, (uint32_t)from);
    ml_io_write32(at + TB371FC_IATU_UPPER_BASE_ADDR, (uint32_t)(from >> 32));
    ml_io_write32(at + TB371FC_IATU_LIMIT_ADDR, (uint32_t)(from + size - 1));
    ml_io_write32(at + TB371FC_IATU_LWR_TARGET_ADDR, (uint32_t)to);
    ml_io_write32(at + TB371FC_IATU_UPPER_TARGET_ADDR, (uint32_t)(to >> 32));
    ml_io_write32(at + TB371FC_IATU_REGION_CTRL_1, type);
    ml_io_write32(at + TB371FC_IATU_REGION_CTRL_2, TB371FC_IATU_CTRL2_ENABLE);
    for (unsigned i = 0; i < 100 && !(ml_io_read32(at + TB371FC_IATU_REGION_CTRL_2) & TB371FC_IATU_CTRL2_ENABLE); i++) {
        delay(100);
    }
}

/* Which stream of the SMMU a bus number is (pcie-qcom.c, qcom_pcie_config_sid_1_9_0): the table's index is the CRC-8 of the number. */
static void streams(void)
{
    ml_io_write32(card.parf + 0x2c00, ml_io_read32(card.parf + 0x2c00) & ~1u);      /* use the table */
    for (unsigned i = 0; i < 256; i++) {
        ml_io_write32(card.parf + 0x2000 + 4 * i, 0);                               /* entry 0: the root complex is stream 0 */
    }
    ml_io_write32(card.parf + 0x2000 + 4 * 0x15, 0x100u << 16 | 1u << 8);           /* bus 1 is stream 1 */
}

/* One root clock of GCC (clk-rcg2.c): source in bits 10:8, twice the divider less one below. */
static bool root_clock(uint32_t command, uint32_t configuration)
{
    ml_io_write32(card.gcc + command + 4, configuration);
    ml_io_write32(card.gcc + command, ml_io_read32(card.gcc + command) | 1u);
    for (unsigned i = 0; i < 500; i++) {
        if (!(ml_io_read32(card.gcc + command) & 1u)) {
            return true;
        }
        delay(1);
    }
    return false;
}

static int power_up(void)
{
    card.gcc = ml_io_map(0x00100000, 0x1f0000);
    card.tlmm = ml_io_map(0x0f000000, 0xc00000);
    card.parf = ml_io_map(0x01c00000, 0x3000);
    card.phy = ml_io_map(0x01c06000, 0x2000);
    card.dbi = ml_io_map(0x60000000, 0x1000);
    card.iatu = ml_io_map(0x60001000, 0x1000);
    card.config = ml_io_map(0x60100000, 0x1000);
    /* The card's supplies (vreg_s4a, s5a, s6a and s8c of the board's device tree). The boot loader leaves them on for others; if one is
     * not there, the link says so. */
    (void)rpmh_regulator_on("smpa4", 1800);
    (void)rpmh_regulator_on("smpa5", 1900);
    (void)rpmh_regulator_on("smpa6", 950);
    (void)rpmh_regulator_on("smpc8", 1350);
    if (!root_clock(0x6b038, 1u) || !root_clock(0x6f014, 1u << 8 | 11u)) {          /* 19.2 MHz from the crystal; GPLL0 / 6 = 100 MHz */
        printf("WiFi: the PHY's reference clocks do not take their rates\n");
        return ENXIO;
    }
    const tb371fc_pcie0_config_t setup = {.gcc = OPS(card.gcc), .tlmm = OPS(card.tlmm), .parf = OPS(card.parf), .phy = OPS(card.phy),
        .dbi = OPS(card.dbi), .iatu = OPS(card.iatu), .cfg0 = OPS(card.config), .poll_budget = 20000, .allow_power_toggle = 1};
    const int status = tb371fc_pcie0_rc_train_link(&root_complex, &setup);
    if (status) {
        printf("WiFi: no PCIe link: %d, clocks %u, PHY %u, LTSSM %#x\n", status, root_complex.clocks_ready, root_complex.phy_ready,
            root_complex.ltssm_state);
        return ENXIO;
    }
    streams();
    window(0, TB371FC_IATU_TYPE_CFG0, 0x60100000, 0x1000, 1ull << 24);
    uint32_t id = ~0u;
    for (unsigned i = 0; i < 100 && (id == ~0u || (id & 0xffff) == 1); i++) {       /* the card may answer late */
        delay_for_interval(10, NSEC_PER_MSEC);
        id = tbw_pci_config_read(0);
    }
    if (id != 0x110117cb) {
        printf("WiFi: the card's ID is %#x\n", id);
        return ENODEV;
    }
    tbw_pci_config_write(4, tbw_pci_config_read(4) & ~7u);
    tbw_pci_config_write(0x10, ~0u);
    const uint32_t size = ~(tbw_pci_config_read(0x10) & ~0xfu) + 1;
    if (size < 0x100000 || size > 0x1000000 || (size & (size - 1))) {
        printf("WiFi: the card's window has %#x bytes\n", size);
        return ENXIO;
    }
    tbw_pci_config_write(0x10, (uint32_t)BAR);
    tbw_pci_config_write(0x14, 0);
    window(1, TB371FC_IATU_TYPE_MEM, BAR, size, BAR);
    ml_io_write32(card.dbi + 0x20, (uint32_t)((BAR + size - 1) & 0xfff00000u) | (uint32_t)(BAR >> 16));     /* the bridge's memory window */
    ml_io_write32(card.dbi + 4, ml_io_read32(card.dbi + 4) | 7u);
    card.bar = ml_io_map(BAR, size);
    card.bar_size = size;
    tbw_pci_config_write(4, tbw_pci_config_read(4) | 2u);
    printf("WiFi: card %#x on PCIe, speed %u, width %u, window %u KiB\n", id, root_complex.link_speed, root_complex.link_width, size >> 10);
    return 0;
}

static void receive_msi(void)
{
    ml_io_write32(card.dbi + MSI_ADDRESS, (uint32_t)card.arena);
    ml_io_write32(card.dbi + MSI_ADDRESS + 4, (uint32_t)(card.arena >> 32));
    ml_io_write32(card.dbi + MSI_STATUS, ~0u);
    ml_io_write32(card.dbi + MSI_MASK, ~0u);            /* until tbw_wait() */
    ml_io_write32(card.dbi + MSI_ENABLE, ~0u);
}

/* ---- the interface ---- */

static const uint8_t everyone[ETHER_ADDR_LEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

/* The last TCP packets, without addresses, ports or content: what was lost, what came twice, what waited. */
enum {TRACE = 128};
static struct {uint32_t ms, sequence, acknowledged, id; uint16_t size; uint8_t flags, sent;} trace[TRACE];
static uint32_t traced;
static void remember(const uint8_t *frame, uint32_t size, bool sent)
{
    const uint8_t *ip = frame + ETHER_HDR_LEN;
    if (size < ETHER_HDR_LEN + 40 || frame[12] != 8 || frame[13] || ip[0] != 0x45 || ip[9] != 6) {
        return;
    }
    const uint32_t at = __atomic_fetch_add(&traced, 1, __ATOMIC_RELAXED) % TRACE, total = ip[2] << 8 | ip[3], header = (ip[32] >> 4) * 4;
    uint64_t now;
    absolutetime_to_nanoseconds(mach_absolute_time(), &now);
    trace[at].ms = (uint32_t)(now / 1000000);
    trace[at].sequence = (uint32_t)ip[24] << 24 | ip[25] << 16 | ip[26] << 8 | ip[27];
    trace[at].acknowledged = (uint32_t)ip[28] << 24 | ip[29] << 16 | ip[30] << 8 | ip[31];
    trace[at].id = ip[4] << 8 | ip[5];
    trace[at].size = total >= 20 + header ? (uint16_t)(total - 20 - header) : 0;
    trace[at].flags = ip[33];
    trace[at].sent = sent;
}

static int packets SYSCTL_HANDLER_ARGS
{
#pragma unused(arg1, arg2, oidp)
    enum {SIZE = TRACE * 72};
    char *text = kalloc_data(SIZE, Z_WAITOK | Z_ZERO);
    size_t used = 0;
    const uint32_t end = traced;
    for (uint32_t i = end > TRACE ? end - TRACE : 0; i != end && used < SIZE; i++) {
        const typeof(trace[0]) *t = &trace[i % TRACE];
        used += scnprintf(text + used, SIZE - used, "%u %s %08x+%u ack %08x f%02x id %04x\n", t->ms, t->sent ? ">" : "<", t->sequence,
            t->size, t->acknowledged, t->flags, t->id);
    }
    const int error = SYSCTL_OUT(req, text, used + 1);
    kfree_data(text, SIZE);
    return error;
}
SYSCTL_PROC(_debug, OID_AUTO, tb371fc_wifi_packets, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, packets, "A", "the last TCP packets");

static errno_t output(ifnet_t interface, mbuf_t packet)
{
    static uint8_t frame[2048];
    const size_t size = mbuf_pkthdr_len(packet);
    errno_t error = EMSGSIZE;
    if (size >= ETHER_HDR_LEN && size <= sizeof(frame)) {
        lck_mtx_lock(&sending);
        error = mbuf_copydata(packet, 0, size, frame);
        if (!error) {
            remember(frame, (uint32_t)size, true);
            bpf_tap_out(interface, DLT_EN10MB, packet, NULL, 0);
            tbw_lock();
            error = tbw_send(frame, (uint32_t)size);
            tbw_unlock();
        }
        lck_mtx_unlock(&sending);
    }
    ifnet_stat_increment_out(interface, error ? 0 : 1, error ? 0 : (uint32_t)size, error ? 1 : 0);
    mbuf_freem(packet);
    return 0;
}

static volatile bool link_up;
static errno_t control(ifnet_t interface, unsigned long command, void *data)
{
    switch ((uint32_t)command) {
    case SIOCSIFFLAGS:
    case SIOCADDMULTI:
    case SIOCDELMULTI:
        return 0;
    case SIOCGIFMEDIA32:
    case SIOCGIFMEDIA64: {              /* the fields before the list of media are the same in both */
        struct ifmediareq *media = data;
        int word = IFM_IEEE80211 | IFM_AUTO;
        const user_addr_t list = (uint32_t)command == SIOCGIFMEDIA64 ? ((struct ifmediareq64 *)data)->ifmu_ulist :
            ((struct ifmediareq32 *)data)->ifmu_ulist;
        const errno_t error = list && media->ifm_count > 0 ? copyout(&word, list, sizeof(word)) : 0;
        media->ifm_current = media->ifm_active = word;
        media->ifm_mask = 0;
        media->ifm_status = IFM_AVALID | (link_up ? IFM_ACTIVE : 0);
        media->ifm_count = 1;           /* with none the state counts as unknown, and DHCP waits for a known one on Wi-Fi */
        return error;
    }
    default:
        return ether_ioctl(interface, (uint32_t)command, data);
    }
}

void tbw_link(int up)
{
    struct {
        struct kern_event_msg header;
        uint32_t unit;
        char name[IFNAMSIZ];
    } message = {.header = {.total_size = sizeof(message), .vendor_code = KEV_VENDOR_APPLE, .kev_class = KEV_NETWORK_CLASS,
                            .kev_subclass = KEV_DL_SUBCLASS, .event_code = up ? KEV_DL_LINK_ON : KEV_DL_LINK_OFF}};
    if (link_up == !!up) {
        return;
    }
    link_up = up;
    printf("WiFi: link %s\n", up ? "up" : "down");
    if (card.interface) {
        message.header.event_data[0] = ifnet_family(card.interface);
        message.unit = ifnet_unit(card.interface);
        strlcpy(message.name, ifnet_name(card.interface), sizeof(message.name));
        ifnet_event(card.interface, &message.header);
    }
}

void tbw_receive(const uint8_t *frame, uint32_t size)
{
    struct ifnet_stat_increment_param count = {.packets_in = 1, .bytes_in = size};
    mbuf_t packet = NULL;
    if (!card.interface) {
        return;
    }
    remember(frame, size, false);
    /* One piece: of two, mbuf_copyback would leave the first empty, and the IP header is looked for there. */
    unsigned int pieces = 1;
    if (mbuf_allocpacket(MBUF_DONTWAIT, size, &pieces, &packet) || mbuf_copyback(packet, 0, size, frame, MBUF_DONTWAIT)) {
        if (packet) {
            mbuf_freem(packet);
        }
        ifnet_stat_increment_in(card.interface, 0, 0, 1);
        return;
    }
    mbuf_pkthdr_setlen(packet, size);
    mbuf_pkthdr_setrcvif(packet, card.interface);
    mbuf_pkthdr_setheader(packet, mbuf_data(packet));
    bpf_tap_in(card.interface, DLT_EN10MB, packet, NULL, 0);
    mbuf_adj(packet, ETHER_HDR_LEN);
    ifnet_input(card.interface, packet, &count);
}

static int attach(const uint8_t *address)
{
    uint32_t usb = 0;
    PE_parse_boot_argn("usb-ethernet", &usb, sizeof(usb));          /* that one is en0 */
    struct ifnet_init_params setup = {
        .uniqueid = address, .uniqueid_len = ETHER_ADDR_LEN, .name = "en", .unit = usb ? 1 : 0, .family = IFNET_FAMILY_ETHERNET,
        .type = IFT_ETHER, .output = output, .demux = ether_demux, .add_proto = ether_add_proto, .del_proto = ether_del_proto,
        .check_multi = ether_check_multi, .framer = ether_frameout, .ioctl = control,
        .broadcast_addr = everyone, .broadcast_len = sizeof(everyone)};
    struct sockaddr_dl name = {.sdl_len = sizeof(name), .sdl_family = AF_LINK, .sdl_type = IFT_ETHER, .sdl_alen = ETHER_ADDR_LEN};
    ifnet_t interface;
    errno_t error = ifnet_allocate(&setup, &interface);
    if (!error) {
        memcpy(LLADDR(&name), address, ETHER_ADDR_LEN);
        ifnet_set_mtu(interface, ETHERMTU);
        ifnet_set_hdrlen(interface, ETHER_HDR_LEN);
        ifnet_set_addrlen(interface, ETHER_ADDR_LEN);
        ifnet_set_flags(interface, IFF_BROADCAST | IFF_MULTICAST | IFF_SIMPLEX | IFF_RUNNING, 0xffff);
        error = ifnet_attach(interface, &name);
    }
    if (!error) {
        bpfattach(interface, DLT_EN10MB, ETHER_HDR_LEN);        /* DHCP sends and receives through this */
    }
    if (error) {
        printf("WiFi: no interface, error %d\n", error);
        return error;
    }
    card.interface = interface;
    return 0;
}

static int status SYSCTL_HANDLER_ARGS
{
#pragma unused(arg1, arg2, oidp)
    enum {SIZE = 8192};
    char *text = kalloc_data(SIZE, Z_WAITOK | Z_ZERO);
    if (!card.started) {
        snprintf(text, SIZE, "not started, error %d\n", card.error);
    } else {
        tbw_lock();
        tbw_status(text, SIZE);
        tbw_unlock();
    }
    const int error = SYSCTL_OUT(req, text, strlen(text) + 1);
    kfree_data(text, SIZE);
    return error;
}

static int join SYSCTL_HANDLER_ARGS
{
#pragma unused(arg1, arg2, oidp)
    char text[128] = {0};
    if (!req->newptr) {
        return SYSCTL_OUT(req, text, 1);
    }
    if (!card.started || req->newlen >= sizeof(text)) {
        return card.started ? EINVAL : ENXIO;
    }
    int error = kauth_cred_issuser(kauth_cred_get()) ? SYSCTL_IN(req, text, req->newlen) : EPERM;
    if (!error) {
        char *password = strnstr(text, "\n", sizeof(text));
        if (password) {
            *password++ = 0;
            char *end = strnstr(password, "\n", sizeof(text) - (size_t)(password - text));
            if (end) {
                *end = 0;
            }
        }
        tbw_lock();
        error = tbw_join(text, password);
        tbw_unlock();
    }
    memset_s(text, sizeof(text), 0, sizeof(text));
    return error;
}
SYSCTL_PROC(_debug, OID_AUTO, tb371fc_wifi, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED, NULL, 0, status, "A", "Wi-Fi state");
/* The bits of tbw_debug(), also while it runs */
static int debug_bits SYSCTL_HANDLER_ARGS
{
#pragma unused(arg1, arg2, oidp)
    static uint32_t bits;
    int changed = 0;
    const int error = sysctl_io_number(req, bits, sizeof(bits), &bits, &changed);
    if (!error && changed) {
        tbw_lock();
        tbw_debug(bits);
        tbw_unlock();
    }
    return error;
}
SYSCTL_PROC(_debug, OID_AUTO, tb371fc_wifi_debug, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED, NULL, 0, debug_bits, "IU", "what the Wi-Fi driver tells");
SYSCTL_PROC(_debug, OID_AUTO, tb371fc_wifi_join, CTLTYPE_STRING | CTLFLAG_WR | CTLFLAG_LOCKED, NULL, 0, join, "A", "Wi-Fi network and password");

static void run(__unused void *unused)
{
    while (!rootvnode) {                /* the network stack starts before the root is mounted */
        delay_for_interval(200, NSEC_PER_MSEC);
    }
    if (!boot_progress_smmu_bypass(STREAMS, COHERENT) || !boot_progress_smmu_bypass(STREAMS + 1, COHERENT)) {
        printf("WiFi: no context bank of the SMMU for the card\n");
        card.error = ENXIO;
        return;
    }
    if ((card.error = power_up())) {
        return;
    }
    uint32_t debug = 0;
    (void)PE_parse_boot_argn("tb371fc-wifi-debug", &debug, sizeof(debug));
    tbw_debug(debug);
    receive_msi();
    if (!(card.error = tbw_start())) {
        tbw_lock();
        card.started = true;
        card.error = tbw_up(1);         /* reads the board data and the address; scans */
        uint8_t address[ETHER_ADDR_LEN];
        const uint8_t *found = tbw_address();
        if (found) {
            memcpy(address, found, sizeof(address));
        }
        tbw_unlock();
        if (found) {
            attach(address);
        }
    }
    printf("WiFi: start ends with %d\n", card.error);
}

static void wifi_start(void)
{
    uint32_t on = 0;
    if (!PE_parse_boot_argn("tb371fc-wifi", &on, sizeof(on)) || on != 1) {
        return;
    }
    /* Now, while so much memory is still in one piece. */
    if (kmem_alloc_contig(kernel_map, &card.memory, ARENA, PAGE_MASK, (ppnum_t)atop(0xffffffffull), 0, KMA_ZERO, VM_KERN_MEMORY_IOKIT)) {
        printf("WiFi: no %u MiB of contiguous memory\n", ARENA >> 20);
        card.error = ENOMEM;
        return;
    }
    card.arena = ml_vtophys(card.memory);
    tbw_thread(run, NULL);
}
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, wifi_start);
