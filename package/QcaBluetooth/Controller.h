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
struct qca_bluetooth_version {uint32_t product, soc; uint16_t patch, rom; uint8_t stray;};   /* stray: what came in place of an answer */

/* In-band sleep (hci_qca.c, "IBS"): single bytes between the packets. Who wants to talk to a side that may sleep says WAKE and waits for
 * AWAKE; who has nothing more to say says ASLEEP. */
enum {QCA_BLUETOOTH_AWAKE = 0xfc, QCA_BLUETOOTH_WAKE = 0xfd, QCA_BLUETOOTH_ASLEEP = 0xfe};
/* Where in the packets a stream of bytes is; all zero at its start. */
struct qca_bluetooth_stream {uint8_t kind, have, head[4]; uint32_t left;};
/* The next byte: 0 if it belongs to a packet, or one of the above, or -1 if it is neither. */
int qca_bluetooth_next(struct qca_bluetooth_stream *stream, uint8_t byte);

/* Observe the H4 stream in each direction independently. A record is ready only at a packet boundary.
 * Keep command metadata, scan parameters, event masks and public controller capabilities. */
enum {QCA_HCI_COMMAND = 1, QCA_HCI_EVENT = 4, QCA_HCI_HOST_COMPLETED_PACKETS = 0x0c35};
struct qca_bluetooth_record {
    uint16_t opcode;
    uint8_t event, length, credit, status;
    uint8_t count, data[64];
};
struct qca_bluetooth_monitor {
    struct qca_bluetooth_stream stream;
    struct qca_bluetooth_record record;
};
/* As for qca_bluetooth_next, with QCA_HCI_COMMAND or QCA_HCI_EVENT for a completed record. */
int qca_bluetooth_observe(struct qca_bluetooth_monitor *monitor, uint8_t byte);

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
