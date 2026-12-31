/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The memory of a FastRPC call: for each buffer its address and length, its number of pages and their address; room for the DSP's own lists;
 * then the buffers. See Fastrpc.h. */
#include "Fastrpc.h"

enum {ALIGN = 128, PAGE = 4096, LISTS = 16 * 8 + 64 * 4 + 4};
#define LARGEST (16u << 20)

struct buffer {uint64_t address, length;};
struct pages {uint32_t count, index;};
struct page {uint64_t address, size;};

uint64_t fastrpc_layout(uint32_t sc, const uint64_t *lengths, uint64_t *offsets)
{
    const uint32_t count = FASTRPC_IN(sc) + FASTRPC_OUT(sc);
    uint64_t at = count * (sizeof(struct buffer) + sizeof(struct pages) + sizeof(struct page)) + LISTS;
    if (count > FASTRPC_BUFFERS || sc & 0xff) {
        return 0;
    }
    for (uint32_t i = 0; i < count; ++i) {
        at = (at + ALIGN - 1) & ~(uint64_t)(ALIGN - 1);
        if (lengths[i] > LARGEST - at) {
            return 0;
        }
        offsets[i] = at;
        at += lengths[i];
    }
    at = (at + PAGE - 1) & ~(uint64_t)(PAGE - 1);
    return at > LARGEST ? 0 : at;
}

void fastrpc_describe(void *memory, uint64_t address, uint32_t sc, const uint64_t *lengths, const uint64_t *offsets)
{
    const uint32_t count = FASTRPC_IN(sc) + FASTRPC_OUT(sc);
    struct buffer *const buffers = memory;
    struct pages *const lists = (struct pages *)(void *)(buffers + count);
    struct page *const pages = (struct page *)(void *)(lists + count);
    for (uint32_t i = 0; i < count; ++i) {
        /* The DSP maps the pages itself and takes from `address` only the place in the first of them. */
        const uint64_t start = (uint32_t)address + offsets[i];
        buffers[i].length = lengths[i];
        lists[i].index = i;
        if (!lengths[i]) {
            continue;
        }
        buffers[i].address = start;
        lists[i].count = 1;
        pages[i].address = (address + offsets[i]) & ~(uint64_t)(PAGE - 1);
        pages[i].size = ((start + lengths[i] - 1) / PAGE - start / PAGE + 1) * PAGE;
    }
}
