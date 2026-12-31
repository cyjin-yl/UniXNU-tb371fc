/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The sensor DSP for programs: /dev/fastrpc-sdsp (Fastrpc.h) and /dev/tb371fc-router. */
#ifndef TB371FC_SENSORS_HOST_H
#define TB371FC_SENSORS_HOST_H

#include "Dsp.h"

#ifdef __cplusplus
extern "C" {
#endif
dsp_receive_t sensors_offer(void *context, struct dsp_channel *channel, const char *name, void **receiver);
/* The DSP has stopped by itself: whoever waits for it gets EPIPE. */
void sensors_lost(void);
#ifdef __cplusplus
}
#endif

#endif
