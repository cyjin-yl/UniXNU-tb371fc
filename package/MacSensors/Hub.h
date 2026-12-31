/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The tablet's sensors behind the sensor DSP: the messages of its channel IPCRTR. Three layers, each as the open drivers of Linux have them:
 * QRTR (net/qrtr), in it QMI (libqmi's service 400), in that the sensor core's protobuf (libssc). No input or output here. */
#ifndef TB371FC_HUB_H
#define TB371FC_HUB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {HUB_LARGEST = 4096};

struct hub {
    int (*send)(const void *message, size_t size);      /* one message to the DSP; 0 or an errno */
    void (*cover)(bool closed);                         /* told once at first, then after each change */
    uint32_t node, port;                                /* the sensor service, once the DSP has named it */
    uint64_t hall[2];
    uint16_t transaction;
    bool greeted, found, known, closed;
};

/* The first message: the DSP names its services only to one who has said hello. */
int hub_hello(struct hub *hub);
/* A message from the DSP. */
int hub_receive(struct hub *hub, const void *message, size_t size);
/* Asks again for the hall sensor, if the DSP has the service but not this sensor yet: it reads its settings after the start. */
int hub_ask(struct hub *hub);

#endif
