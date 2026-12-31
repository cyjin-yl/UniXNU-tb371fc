/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The memory of a FastRPC call, read as the DSP reads it: Linux's drivers/misc/fastrpc.c, fastrpc_get_args(). */
#include "Fastrpc.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    const uint64_t lengths[] = {16, 300, 0, 8, 5000}, sid = 1ull << 32, physical = 0x9f40c000;
    const uint32_t sc = FASTRPC_CALL(4, 3, 2);
    uint64_t at[FASTRPC_BUFFERS];
    const uint64_t size = fastrpc_layout(sc, lengths, at);
    assert(sc == 0x04030200 && size && !(size & 4095));
    uint8_t *const memory = calloc(1, size);
    fastrpc_describe(memory, sid | physical, sc, lengths, at);
    uint64_t end = 5 * 16 + 5 * 8 + 5 * 16 + 16 * 8 + 64 * 4 + 4;
    for (unsigned i = 0; i < 5; ++i) {
        uint64_t address, length, page, bytes;
        uint32_t count, index;
        memcpy(&address, memory + i * 16, 8);
        memcpy(&length, memory + i * 16 + 8, 8);
        memcpy(&count, memory + 5 * 16 + i * 8, 4);
        memcpy(&index, memory + 5 * 16 + i * 8 + 4, 4);
        memcpy(&page, memory + 5 * 24 + i * 16, 8);
        memcpy(&bytes, memory + 5 * 24 + i * 16 + 8, 8);
        assert(length == lengths[i] && index == i && count == !!length);
        if (!length) {
            assert(!address && !page && !bytes);
            continue;
        }
        assert(at[i] >= end && at[i] % 128 == 0 && at[i] + length <= size);     /* no buffer over another one or the lists */
        end = at[i] + length;
        assert(page >> 32 == 1 && !(page & 4095) && !(bytes & 4095));
        assert((page & 0xffffffff) + (address & 4095) == physical + at[i]);     /* the page and the place in it lead to the bytes */
        assert((address & 4095) + length <= bytes && bytes <= size);
    }
    free(memory);
    assert(!fastrpc_layout(sc | 1, lengths, at));                               /* a handle */
    assert(!fastrpc_layout(FASTRPC_CALL(1, 9, 8), lengths, at));                /* too many */
    const uint64_t huge[] = {~0ull, 1};
    assert(!fastrpc_layout(FASTRPC_CALL(1, 1, 1), huge, at));
    const uint64_t large[] = {16 << 20};
    assert(!fastrpc_layout(FASTRPC_CALL(1, 1, 0), large, at));
    assert(sizeof(struct fastrpc_message) == 40);
    puts("OK");
    return 0;
}
