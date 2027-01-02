/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* What the Wi-Fi driver needs from the kernel it runs in. Shim.c turns OpenBSD's kernel interface into this one; Host.c has it for xnu.
 * The names and types here belong to neither kernel, so that both sides can include the file.
 *
 * One lock guards the whole driver, as OpenBSD's kernel lock and splnet() do together. Every call into the driver takes it; only
 * tbw_sleep() gives it up. The driver's timers, tasks and interrupts run on two threads. */
#pragma once
#ifndef __OpenBSD__      /* its <sys/types.h> has them */
#include <stddef.h>
#include <stdint.h>
#endif

/* the kernel's side, Host.c */
void *tbw_alloc(size_t size);                                       /* zeroed; NULL if there is no memory */
void tbw_free(void *memory, size_t size);
void *tbw_dma_arena(size_t *size, uint64_t *physical);              /* once: contiguous, coherent for the device */
uint64_t tbw_uptime(void);                                          /* nanoseconds */
void tbw_time(uint64_t *seconds, uint32_t *microseconds);           /* since 1970 */
void tbw_delay(uint32_t microseconds);
void tbw_random(void *buffer, size_t size);
void tbw_log(const char *text);
void tbw_panic(const char *text) __attribute__((noreturn));
void tbw_lock(void);
void tbw_unlock(void);
int tbw_sleep(const volatile void *channel, uint64_t nanoseconds);  /* 0 for ever; nonzero: nobody called tbw_wakeup() in time */
void tbw_wakeup(const volatile void *channel);
void tbw_wait(const volatile void *channel, uint64_t nanoseconds);  /* one thread: until tbw_wakeup(), a vector or that time; early at will */
int tbw_thread(void (*function)(void *), void *argument);
int tbw_firmware(const char *name, void **data, size_t *size);         /* free it with tbw_free() */

uint32_t tbw_pci_config_read(uint32_t offset);
void tbw_pci_config_write(uint32_t offset, uint32_t value);
uint32_t tbw_pci_read(uint32_t offset);                             /* the card's BAR 0 */
void tbw_pci_write(uint32_t offset, uint32_t value);
uint64_t tbw_pci_bar(uint32_t *size);
uint64_t tbw_msi_address(void);
uint32_t tbw_msi_pending(void);                                     /* the vectors that arrived since the last call */

void tbw_receive(const uint8_t *frame, uint32_t size);              /* an Ethernet frame for the network stack */
void tbw_link(int up);

/* the driver's side, Shim.c; all but tbw_start() need the lock */
void tbw_debug(uint32_t which);                                      /* QWX_D_... of qwxvar.h */
int tbw_start(void);                                                /* after the card answers on PCIe */
const uint8_t *tbw_address(void);                                   /* NULL until the firmware told it */
int tbw_send(const void *frame, uint32_t size);
int tbw_up(int up);
int tbw_join(const char *name, const char *password);               /* no or empty password: an open network */
size_t tbw_status(char *text, size_t size);

struct tbw_network {
    uint8_t address[6], name_length, name[32], rate_count, rates[15];   /* rates in 500 kbit/s, bit 7: basic */
    uint8_t channel, five_ghz, high_throughput, element_length, element[255];  /* the WPA or RSN element, as it came */
    int8_t signal;                                                      /* dBm */
    uint16_t beacon_interval, capabilities;
};
/* Cached results of those in range; ENXIO when unavailable, EBUSY while the requested scan is pending,
 * ENOENT only when the requested index is exhausted. Caller holds the driver lock. */
int tbw_network(uint32_t index, struct tbw_network *network);
int tbw_current(struct tbw_network *network);                          /* ENXIO without a network */
int tbw_state(void);                                                   /* 0 to 4: stopped, scan, authenticate, associate, run */
int tbw_powered(void);
uint32_t tbw_channel(uint32_t index, int *five_ghz, int *passive);     /* 0 after the last */
int tbw_scan(void);                                                    /* starts one; the connection stays */
int tbw_scanning(void);                                                /* whether that one still runs */
int tbw_leave(void);
int tbw_join_key(const uint8_t *name, uint32_t length, const uint8_t key[32]);    /* the key that WPA2 makes of the password; NULL: open */
int tbw_joined(void);                                                  /* frames may go */
