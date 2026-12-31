/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* /dev/tb371fc-sound and /dev/tb371fc-microphone, for the kernel and for programs. */
#ifndef TB371FC_SOUND_H
#define TB371FC_SOUND_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/ioccom.h>

struct tb371fc_sound_position {
    uint64_t frames;                    /* that have been played, or recorded, since the device was opened */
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
int sound_host_prepare(void);                                           /* the DSP's program is up and sees memory by this stream of the SMMU */
enum {kSoundStream = 0x1801};                                           /* sm8250.dtsi, q6asmdai; its last four bits go above a buffer's address (q6asm-dai.c) */
void microphone_host_start(bool nowhere);
void microphone_host_watch(void);
/* The amplifiers: only while the port's bit clock runs. */
int amplifier_start(void);
void amplifier_stop(void);
#ifdef __cplusplus
}
#endif
#endif

#endif
