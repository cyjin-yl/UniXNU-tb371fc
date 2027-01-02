/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#pragma once
#include "Host.h"

struct tb371fc_ethernet;
/* The functions of Host.h with these names. A table, because a kernel can be built without the Wi-Fi driver. */
struct tbw_radio {
    void (*lock)(void), (*unlock)(void);
    int (*network)(uint32_t index, struct tbw_network *network), (*current)(struct tbw_network *network);
    int (*state)(void), (*powered)(void), (*up)(int up), (*scan)(void), (*scanning)(void), (*leave)(void), (*joined)(void);
    int (*join)(const uint8_t *name, uint32_t length, const uint8_t key[32]);
    uint32_t (*channel)(uint32_t index, int *five_ghz, int *passive);
};
extern const struct tbw_radio tbw_test_radio;        /* AirportTest.c */
/* Makes an attached card one that macOS takes for its Wi-Fi card. Waits until configd has named the interface. Without a radio it says
 * that it is switched off. */
void tbw_airport(struct tb371fc_ethernet *card, const struct tbw_radio *radio);
/* The connection has come or gone. */
void tbw_airport_link(void);
