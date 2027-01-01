/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* en0 over the USB cable, boot-arg usb-ethernet=1 (next to dwc3-console=1): the computer at the other end sees a CDC-ECM network card.
 * The frames go through two rings of dwc3_console.h; this file is the interface that macOS's network stack sees. */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <kern/clock.h>
#include <kern/startup.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_ether.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <net/kpi_interface.h>
#include <pexpert/pexpert.h>
#include <sys/kern_event.h>
#include <sys/kpi_mbuf.h>
#include <sys/param.h>
#include <sys/sockio.h>
#include <sys/systm.h>
#include <sys/vnode_internal.h>

/* boot_progress.c has the real ones. */
__attribute__((weak)) int boot_progress_net_state(void) {return -1;}
__attribute__((weak)) int boot_progress_net_send(__unused const void *frame, __unused uint32_t size) {return 0;}
__attribute__((weak)) uint32_t boot_progress_net_receive(__unused void *frame) {return 0;}
void boot_progress_poll(void);
__attribute__((weak)) void boot_progress_poll(void) {}

#define FRAME 1536u
static const uint8_t address[ETHER_ADDR_LEN] = {0x02, 0x54, 0x42, 0x37, 0x31, 0x02};    /* made up, locally administered */
static const uint8_t everyone[ETHER_ADDR_LEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static LCK_GRP_DECLARE(group, "tb371fc-net");
static LCK_MTX_DECLARE(sending, &group);
static ifnet_t card;
static volatile bool busy;

static errno_t output(ifnet_t interface, mbuf_t packet)
{
    static uint8_t frame[FRAME];
    const size_t size = mbuf_pkthdr_len(packet);
    errno_t error = EMSGSIZE;

    if (size >= ETHER_HDR_LEN && size < FRAME) {
        lck_mtx_lock(&sending);
        error = mbuf_copydata(packet, 0, size, frame);
        if (!error && !boot_progress_net_send(frame, (uint32_t)size)) {
            error = ENOBUFS;
        }
        lck_mtx_unlock(&sending);
        bpf_tap_out(interface, DLT_EN10MB, packet, NULL, 0);
        busy = true;
    }
    ifnet_stat_increment_out(interface, error ? 0 : 1, error ? 0 : (uint32_t)size, error ? 1 : 0);
    mbuf_freem(packet);
    return 0;
}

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
        media->ifm_current = media->ifm_active = IFM_ETHER | IFM_AUTO;
        media->ifm_mask = 0;
        media->ifm_status = IFM_AVALID | (boot_progress_net_state() == 1 ? IFM_ACTIVE : 0);
        media->ifm_count = 0;
        return 0;
    }
    default:
        return ether_ioctl(interface, (uint32_t)command, data);
    }
}

static void link(bool up)
{
    struct {
        struct kern_event_msg header;
        uint32_t unit;
        char name[IFNAMSIZ];
    } message = {.header = {.total_size = sizeof(message), .vendor_code = KEV_VENDOR_APPLE, .kev_class = KEV_NETWORK_CLASS,
                            .kev_subclass = KEV_DL_SUBCLASS, .event_code = up ? KEV_DL_LINK_ON : KEV_DL_LINK_OFF}};
    message.header.event_data[0] = ifnet_family(card);
    message.unit = ifnet_unit(card);
    strlcpy(message.name, ifnet_name(card), sizeof(message.name));
    ifnet_event(card, &message.header);
    printf("TB NET: en%u link %s\n", ifnet_unit(card), up ? "up" : "down");
}

static bool attach(void)
{
    struct ifnet_init_params card_init = {
        .uniqueid = address, .uniqueid_len = sizeof(address), .name = "en", .unit = 0, .family = IFNET_FAMILY_ETHERNET, .type = IFT_ETHER,
        .output = output, .demux = ether_demux, .add_proto = ether_add_proto, .del_proto = ether_del_proto,
        .check_multi = ether_check_multi, .framer = ether_frameout, .ioctl = control,
        .broadcast_addr = everyone, .broadcast_len = sizeof(everyone)};
    struct sockaddr_dl name = {.sdl_len = sizeof(name), .sdl_family = AF_LINK, .sdl_type = IFT_ETHER, .sdl_alen = ETHER_ADDR_LEN};
    errno_t error = ifnet_allocate(&card_init, &card);

    if (!error) {
        memcpy(LLADDR(&name), address, sizeof(address));
        ifnet_set_mtu(card, ETHERMTU);
        ifnet_set_hdrlen(card, ETHER_HDR_LEN);
        ifnet_set_addrlen(card, ETHER_ADDR_LEN);
        ifnet_set_baudrate(card, 480000000);
        ifnet_set_flags(card, IFF_BROADCAST | IFF_MULTICAST | IFF_SIMPLEX | IFF_RUNNING, 0xffff);
        error = ifnet_attach(card, &name);
    }
    if (error) {
        printf("TB NET: no interface, error %d\n", error);
    } else {
        bpfattach(card, DLT_EN10MB, ETHER_HDR_LEN);     /* the DHCP client sends through it */
    }
    return !error;
}

static void take(const uint8_t *frame, uint32_t size)
{
    struct ifnet_stat_increment_param count = {.packets_in = 1, .bytes_in = size};
    mbuf_t packet = NULL;
    unsigned int pieces = 1;        /* of two, mbuf_copyback would leave the first empty */

    if (mbuf_allocpacket(MBUF_WAITOK, size, &pieces, &packet) || mbuf_copyback(packet, 0, size, frame, MBUF_WAITOK)) {
        if (packet) {
            mbuf_freem(packet);
        }
        ifnet_stat_increment_in(card, 0, 0, 1);
        return;
    }
    bpf_tap_in(card, DLT_EN10MB, packet, NULL, 0);
    /* The stack wants the packet to start behind the Ethernet header. */
    mbuf_pkthdr_setlen(packet, size);
    mbuf_pkthdr_setrcvif(packet, card);
    mbuf_pkthdr_setheader(packet, mbuf_data(packet));
    mbuf_adj(packet, ETHER_HDR_LEN);
    ifnet_input(card, packet, &count);
}

static void run(__unused void *unused, __unused wait_result_t result)
{
    static uint8_t frame[FRAME];
    bool up = false;
    unsigned quiet = 0;

    while (!rootvnode) {                /* the network stack starts before the root is mounted */
        delay_for_interval(200, NSEC_PER_MSEC);
    }
    if (!attach()) {
        return;
    }
    for (;;) {
        const bool now = boot_progress_net_state() == 1;
        if (now != up) {
            link(up = now);
        }
        for (uint32_t size; (size = boot_progress_net_receive(frame));) {
            take(frame, size);
            busy = true;
        }
        quiet = busy ? 0 : quiet + 1;
        busy = false;
        if (up && quiet < 200) {        /* while something moves, do not wait for the timer's poll */
            boot_progress_poll();
            delay(20);
        } else {
            delay_for_interval(1, NSEC_PER_MSEC);
        }
    }
}

static void network_start(void)
{
    uint32_t on = 0;
    thread_t thread;
    if (PE_parse_boot_argn("usb-ethernet", &on, sizeof(on)) && on == 1 && kernel_thread_start(run, NULL, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}
STARTUP(EARLY_BOOT, STARTUP_RANK_LAST, network_start);
