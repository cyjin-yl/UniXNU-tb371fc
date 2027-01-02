/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* A network card of this project as macOS expects one: an IOEthernetController of the user's own IONetworkingFamily with its
 * IOEthernetInterface in the I/O registry. configd gives it the BSD name, the settings list it, and the clock services wait for one. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <sys/kernel_types.h>
#ifdef __cplusplus
extern "C" {
#endif
struct tb371fc_ethernet {
    const char *model;
    uint32_t medium;                                    /* of net/if_media.h */
    uint64_t speed;                                     /* bits per second, 0 if it changes */
    bool builtin;                                       /* the computer's own card: it becomes en0 */
    uint8_t address[6];
    errno_t (*send)(mbuf_t packet);                     /* does not keep the packet */
    void *port;                                         /* set by tb371fc_ethernet_attach() */
};
/* Waits for the network stack. The structure stays in use for ever. */
bool tb371fc_ethernet_attach(struct tb371fc_ethernet *card);
void tb371fc_ethernet_link(struct tb371fc_ethernet *card, bool up);
/* Waits for the name that configd gives the interface, tells it, and marks the interface as the Wi-Fi card of the computer. */
bool tb371fc_ethernet_infrastructure(struct tb371fc_ethernet *card, char name[16]);
/* One whole frame. It is dropped while the interface is not up. */
void tb371fc_ethernet_receive(struct tb371fc_ethernet *card, const void *frame, uint32_t size);
#ifdef __cplusplus
}
#endif
