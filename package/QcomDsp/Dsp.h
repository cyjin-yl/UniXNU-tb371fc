/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The tablet's DSPs (ADSP: sound, SLPI: sensors), as the kernel talks to them: shared memory (SMEM), 32 signal bits each way (SMP2P) and
 * named channels (GLINK). Dsp.c knows no operating system: Host.cpp gives it memory and time, tests/qcom_dsp_test.c a made-up DSP. */
#ifndef QCOM_DSP_H
#define QCOM_DSP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Signals of the interrupt controller between the processors (IPCC). */
enum {DSP_SIGNAL_GLINK = 0, DSP_SIGNAL_SMP2P = 2};
/* Signals of a DSP over SMP2P, "slave-kernel". */
enum {DSP_FATAL = 1, DSP_READY = 2, DSP_HANDOVER = 4, DSP_STOP_ACK = 8};

/* Host.cpp */
void dsp_host_ring(void *host, uint32_t signal);        /* an interrupt for this DSP */
bool dsp_host_lock(void *host);                         /* the hardware lock of the shared memory; false: it stays taken */
void dsp_host_unlock(void *host);
void dsp_host_lock_sending(void *host);                 /* between the threads of this kernel */
void dsp_host_unlock_sending(void *host);
void dsp_host_sleep(uint32_t us);
void *dsp_host_alloc(size_t size);                      /* zeroed */
void dsp_host_free(void *memory, size_t size);
void dsp_host_log(const char *format, ...) __attribute__((format(printf, 1, 2)));

struct dsp_memory {
    uint8_t *base;
    size_t size;
    void *host;
    uint32_t items;
    uint32_t cacheline[16], part[16], bytes[16];        /* [0]: the partition of everyone; [n]: that of this kernel and processor n */
};

/* The shared memory as the boot loader left it. */
int dsp_memory_open(struct dsp_memory *memory, void *base, size_t size, void *host);
int dsp_memory_alloc(struct dsp_memory *memory, uint32_t processor, uint32_t item, uint32_t size);
void *dsp_memory_get(struct dsp_memory *memory, uint32_t processor, uint32_t item, uint32_t *size);

struct dsp;
struct dsp_channel;
/* A message, whole. The channel's thread is the one that calls dsp_poll(). */
typedef void (*dsp_receive_t)(void *context, struct dsp_channel *channel, const void *data, uint32_t size);
/* A channel that the DSP opened: a receiver, or NULL if nobody here wants it. */
typedef dsp_receive_t (*dsp_offer_t)(void *context, struct dsp_channel *channel, const char *name, void **receiver);

struct dsp_config {
    const char *name;
    uint32_t processor;                                 /* its number in the shared memory: ADSP 2, SLPI 3 */
    uint32_t smp2p_in, smp2p_out;                       /* items: 443 and 429, or 481 and 430 */
    dsp_offer_t offer;
    void *context;
};

/* What has to stand in the shared memory before the DSP starts. */
struct dsp *dsp_create(struct dsp_memory *memory, const struct dsp_config *config, void *host);
/* Looks at both directions; true if there was anything. One thread only. */
bool dsp_poll(struct dsp *dsp);
uint32_t dsp_signals(const struct dsp *dsp);
/* May wait for room, and for the DSP to offer a buffer: not from a receiver. 0 or an errno. */
int dsp_send(struct dsp_channel *channel, const void *data, uint32_t size);
bool dsp_channel_open(const struct dsp_channel *channel);

#ifdef __cplusplus
}
#endif

#endif
