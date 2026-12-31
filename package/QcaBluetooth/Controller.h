/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The QCA6390's Bluetooth half before a Bluetooth stack may use it: speed, patch, configuration, address. After Linux's hci_qca.c and
 * btqca.c. The wire is the caller's. */
#ifndef QCA_BLUETOOTH_CONTROLLER_H
#define QCA_BLUETOOTH_CONTROLLER_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define QCA_BLUETOOTH_FIRST_SPEED 115200u
#define QCA_BLUETOOTH_SPEED 3200000u

struct qca_bluetooth_wire {
    void *context;
    int (*send)(void *context, const uint8_t *bytes, size_t length);            /* returns when they are out: 0 or an errno */
    int (*receive)(void *context, uint8_t *byte, unsigned milliseconds);        /* waits at most that long */
    int (*speed)(void *context, uint32_t baud);                                 /* what was received before is forgotten */
    void (*sleep)(void *context, unsigned milliseconds);
};
struct qca_bluetooth_version {uint32_t product, soc; uint16_t patch, rom;};

/* `configuration` (htnv20.bin) is changed in place. `address` is as people write it, first byte first, or NULL: the chip then keeps the
 * one of the configuration file, which every such chip has. 0 or an errno; `step` then names what failed. */
int qca_bluetooth_setup(const struct qca_bluetooth_wire *wire, const uint8_t *patch, size_t patch_size, uint8_t *configuration,
                        size_t configuration_size, const uint8_t *address, struct qca_bluetooth_version *version, const char **step);
/* "12:34:56:78:9a:bc" and white space after it. 0, or EINVAL also for an address that no single device can have. */
int qca_bluetooth_address(const char *text, size_t length, uint8_t address[6]);
#ifdef __cplusplus
}
#endif
#endif
