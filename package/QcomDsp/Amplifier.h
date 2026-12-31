/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* A TFA9894 speaker amplifier. Knows no operating system: the caller gives it a bus and the settings file. */
#ifndef TB371FC_AMPLIFIER_H
#define TB371FC_AMPLIFIER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct amplifier_bus {
    void *context;
    int (*write)(void *context, uint8_t device, const uint8_t *bytes, size_t length);   /* the first byte is the register */
    int (*read)(void *context, uint8_t device, uint8_t at, uint8_t *bytes, size_t length);
    void (*sleep)(void *context, unsigned milliseconds);
};
enum {
    AMPLIFIER_OK,
    AMPLIFIER_BUS = -1,                 /* no answer on the bus */
    AMPLIFIER_FILE = -2,                /* the settings are damaged, or not for this part */
    AMPLIFIER_CLOCK = -3,               /* the sound port does not run */
    AMPLIFIER_DSP = -4,                 /* the amplifier's DSP does not take a message */
    AMPLIFIER_CALIBRATION = -5,         /* the factory's measurement of the speaker is missing */
};
enum {AMPLIFIER_BURST = 254};           /* bytes in one transfer, with the register */

/* The file as a whole: name, length, checksum. */
int amplifier_file_check(const uint8_t *file, size_t size);
/* From nothing to running and silent. The port's bit clock has to run. */
int amplifier_up(const struct amplifier_bus *bus, uint8_t device, const uint8_t *file, size_t size, const char *profile);
int amplifier_silence(const struct amplifier_bus *bus, uint8_t device, int silent);
int amplifier_down(const struct amplifier_bus *bus, uint8_t device);

#ifdef __cplusplus
}
#endif
#endif
