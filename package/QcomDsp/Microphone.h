/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The tablet's two microphones, up to the place where the DSP takes their samples: a WCD9380 codec on the SoundWire bus of the DSP's TX macro. */
#ifndef QCOM_DSP_MICROPHONE_H
#define QCOM_DSP_MICROPHONE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* sm8250.dtsi: vamacro, txmacro, swr2, and the two ranges of lpi_tlmm. */
enum microphone_block {MIC_VA, MIC_TX, MIC_BUS, MIC_PINS, MIC_SLEW, MIC_BLOCKS};
struct microphone_io {
    void *context;
    uint32_t (*read)(void *context, enum microphone_block block, uint32_t offset);
    void (*write)(void *context, enum microphone_block block, uint32_t offset, uint32_t value);
    void (*reset)(void *context, bool on);                      /* the codec's reset line */
    void (*sleep)(void *context, uint32_t microseconds);        /* at least */
};

/* Both need the LPASS clocks: record_clocks(true) in Sound.h. 0 or an errno. After an error, and before the clocks go, microphone_stop(). */
int microphone_start(const struct microphone_io *io);
void microphone_stop(const struct microphone_io *io);

#ifdef __cplusplus
}
#endif

#endif
