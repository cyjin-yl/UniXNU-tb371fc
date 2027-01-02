/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* A network card over the USB cable, boot-arg usb-ethernet=1 (next to dwc3-console=1): the computer at the other end sees a CDC-ECM network card.
 * The frames go through two rings of dwc3_console.h; EthernetPort.cpp is the card that macOS sees. */
#include <stdbool.h>
#include <stdint.h>
#include <kern/clock.h>
#include <kern/startup.h>
#include <kern/thread.h>
#include <net/ethernet.h>
#include <net/if_media.h>
#include <pexpert/pexpert.h>
#include <sys/kpi_mbuf.h>
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/vnode_internal.h>
#include "EthernetPort.h"
#include "../QcaWifi/Airport.h"

/* boot_progress.c has the real ones. */
__attribute__((weak)) int boot_progress_net_state(void) {return -1;}
__attribute__((weak)) int boot_progress_net_send(__unused const void *frame, __unused uint32_t size) {return 0;}
__attribute__((weak)) uint32_t boot_progress_net_receive(__unused void *frame) {return 0;}
void boot_progress_poll(void);
__attribute__((weak)) void boot_progress_poll(void) {}

#define FRAME 1536u
static LCK_GRP_DECLARE(group, "tb371fc-net");
static LCK_MTX_DECLARE(sending, &group);
static volatile bool busy;

static errno_t output(mbuf_t packet)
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
        busy = true;
    }
    return error;
}
static struct tb371fc_ethernet card = {
    .model = "USB cable", .medium = IFM_ETHER | IFM_AUTO, .speed = 480000000, .send = output,
    .address = {0x02, 0x54, 0x42, 0x37, 0x31, 0x02}};    /* made up, locally administered */

static void announce(void *radio, __unused wait_result_t result)
{
    tbw_airport(&card, radio);
}

static void run(__unused void *unused, __unused wait_result_t result)
{
    static uint8_t frame[FRAME];
    bool up = false;
    unsigned quiet = 0;
    uint32_t wifi = 0;

    while (!rootvnode) {                /* the network stack starts before the root is mounted */
        delay_for_interval(200, NSEC_PER_MSEC);
    }
    PE_parse_boot_argn("tb371fc-wifi", &wifi, sizeof(wifi));
    card.builtin = !wifi;               /* the tablet's own card is en0, and this one next to it en1 */
    uint32_t as_wifi = 0;               /* for QEMU, which has no radio. 1: a Wi-Fi card that is off; 2: with invented networks */
    PE_parse_boot_argn("usb-ethernet-as-wifi", &as_wifi, sizeof(as_wifi));
    if (as_wifi) {
        card.medium = IFM_IEEE80211 | IFM_AUTO;
    }
    if (!tb371fc_ethernet_attach(&card)) {
        return;
    }
    thread_t thread;
    if (as_wifi && kernel_thread_start(announce, as_wifi == 2 ? (void *)(uintptr_t)&tbw_test_radio : NULL, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
    for (;;) {
        const bool now = boot_progress_net_state() == 1;
        if (now != up) {
            tb371fc_ethernet_link(&card, up = now);
        }
        for (uint32_t size; (size = boot_progress_net_receive(frame));) {
            tb371fc_ethernet_receive(&card, frame, size);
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
