/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Calls of functions on a DSP, FastRPC: how a call lies in memory and what goes over the channel, as Linux's drivers/misc/fastrpc.c lays it
 * out. The ioctls below have Linux's names, numbers and structures (its misc/fastrpc.h), so that hexagonrpcd builds unchanged. */
#ifndef QCOM_FASTRPC_H
#define QCOM_FASTRPC_H

#include <stdbool.h>
#include <stdint.h>
#ifdef __APPLE__
#include <sys/ioccom.h>
#else
#include <sys/ioctl.h>
#endif

#define FASTRPC_CHANNEL "fastrpcglink-apps-dsp"

struct fastrpc_invoke_args {uint64_t ptr, length; int32_t fd; uint32_t attr;};
struct fastrpc_invoke {uint32_t handle, sc; uint64_t args;};
struct fastrpc_req_mmap {int32_t fd; uint32_t flags; uint64_t vaddrin, size, vaddrout;};
struct fastrpc_req_munmap {uint64_t vaddrout, size;};
/* Structures of programs that hexagonrpcd can do without: they get ENOTTY. */
struct fastrpc_init_create {uint32_t filelen; int32_t filefd; uint32_t attrs, siglen; uint64_t file;};
struct fastrpc_alloc_dma_buf {int32_t fd; uint32_t flags; uint64_t size;};

#define FASTRPC_IOCTL_ALLOC_DMA_BUFF _IOWR('R', 1, struct fastrpc_alloc_dma_buf)
#define FASTRPC_IOCTL_INVOKE _IOWR('R', 3, struct fastrpc_invoke)
#define FASTRPC_IOCTL_INIT_ATTACH _IO('R', 4)
#define FASTRPC_IOCTL_INIT_CREATE _IOWR('R', 5, struct fastrpc_init_create)
#define FASTRPC_IOCTL_MMAP _IOWR('R', 6, struct fastrpc_req_mmap)
#define FASTRPC_IOCTL_MUNMAP _IOWR('R', 7, struct fastrpc_req_munmap)
#define FASTRPC_IOCTL_INIT_ATTACH_SNS _IO('R', 8)

/* `sc`: the method, how many buffers go in and how many come out. The last eight bits are handles, which nobody here has. */
#define FASTRPC_CALL(method, in, out) ((uint32_t)(method) << 24 | (uint32_t)(in) << 16 | (uint32_t)(out) << 8)
#define FASTRPC_IN(sc) ((sc) >> 16 & 0xff)
#define FASTRPC_OUT(sc) ((sc) >> 8 & 0xff)
enum {FASTRPC_BUFFERS = 16};                    /* the most of one call here */
enum {FASTRPC_KERNEL = 1};                      /* the handle of the calls below */
enum {FASTRPC_ATTACH = 0, FASTRPC_RELEASE = 1, FASTRPC_MMAP = 4};
enum {FASTRPC_ROOT = 0, FASTRPC_SENSORS = 2};   /* protection domains of the DSP */

struct fastrpc_message {                        /* over the channel, to the DSP */
    int32_t client, thread;
    uint64_t context;
    uint32_t handle, sc;
    uint64_t address, size;
};
struct fastrpc_answer {uint64_t context; int32_t result;};

#ifdef __cplusplus
extern "C" {
#endif
/* Where the buffers of a call lie in its memory; the size of that memory, whole pages, or 0 if the call is not one that works here. */
uint64_t fastrpc_layout(uint32_t sc, const uint64_t *lengths, uint64_t *offsets);
/* Everything of it but the buffers' contents. `memory` is zeroed and stands at `address` for the DSP. */
void fastrpc_describe(void *memory, uint64_t address, uint32_t sc, const uint64_t *lengths, const uint64_t *offsets);
#ifdef __cplusplus
}
#endif

#endif
