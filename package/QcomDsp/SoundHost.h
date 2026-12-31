/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* /dev/tb371fc-sound, for the kernel and for programs. */
#ifndef TB371FC_SOUND_H
#define TB371FC_SOUND_H

#include <stdint.h>
#include <sys/ioccom.h>

struct tb371fc_sound_position {
    uint64_t frames;                    /* that have been played since the device was opened */
    uint64_t time;                      /* mach_absolute_time() at which that was seen; 0: nothing yet */
};
/* Silence that the device plays by itself before the first frame that is written; `frames` counts it. */
#define TB371FC_SOUND_LEAD 1024
#define TB371FC_SOUND_POSITION _IOR('S', 1, struct tb371fc_sound_position)

#ifdef KERNEL
#ifdef __cplusplus
extern "C" {
#endif
void sound_host_start(void);
void sound_host_watch(void);
void sound_host_start_nowhere(void);
/* The amplifiers: only while the port's bit clock runs. */
int amplifier_start(void);
void amplifier_stop(void);
#ifdef __cplusplus
}
#endif
#endif

#endif
