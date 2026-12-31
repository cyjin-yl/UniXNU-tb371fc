/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Playback through the ADSP: one stream of 48 kHz, 16 bit, four channels to the primary TDM port, where the tablet's four amplifiers are. */
#ifndef QCOM_DSP_SOUND_H
#define QCOM_DSP_SOUND_H

#include "Dsp.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {SOUND_CHANNELS = 4, SOUND_RATE = 48000, SOUND_FRAMES = 512, SOUND_PERIODS = 8, SOUND_PERIOD_BYTES = SOUND_FRAMES * SOUND_CHANNELS * 2};
#define SOUND_CHANNEL "apr_audio_svc"

/* For dsp_config.offer, when the ADSP opens SOUND_CHANNEL. */
dsp_receive_t sound_offer(struct dsp_channel *channel, void **receiver);
bool sound_offered(void);
/* All of these from one thread, which is not the one that calls dsp_poll(). 0 or an errno. */
int sound_wait_ready(void);                             /* the sound program in the DSP answers */
int sound_open(uint64_t address);                       /* SOUND_PERIODS * SOUND_PERIOD_BYTES, contiguous, as the DSP sees them; bit clock runs after it */
int sound_write(uint32_t period);                       /* hands a filled period over */
int sound_run(void);
uint32_t sound_played(void);                            /* periods that came back, ever */
void sound_close(void);

#ifdef __cplusplus
}
#endif

#endif
