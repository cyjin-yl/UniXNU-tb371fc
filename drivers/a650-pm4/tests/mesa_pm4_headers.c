// SPDX-License-Identifier: MIT
// Prints tests/mesa_pm4_headers.txt with Mesa's own encoders. Mesa's pm4_pkt4_hdr takes a 16-bit
// register index, so the vectors stay within 16 bits. The output is
// the same for Mesa 26.3.1 and for the revision named in src/tables.rs:
//   cc -I$MESA/src/freedreno/common -I$BUILD/src/freedreno/registers/adreno -I$MESA/src \
//      -I$MESA/include -I$BUILD/src mesa_pm4_headers.c && ./a.out > mesa_pm4_headers.txt
#include <stdio.h>
#include <stdint.h>
#include <assert.h>
#include "freedreno_pm4.h"
int main(void) {
    unsigned regs[] = {0x0883, 0x0800, 0x8c00, 0xb600, 0xffff, 0x1};
    unsigned cnts[] = {1, 2, 7, 0x7e};
    for (unsigned i = 0; i < 6; i++) for (unsigned j = 0; j < 4; j++)
        printf("4 %#x %#x %#010x\n", regs[i], cnts[j], pm4_pkt4_hdr(regs[i], cnts[j]));
    unsigned ops[] = {0x10, 0x3d, 0x46, 0x3f, 0x26, 0x7f};
    unsigned c7[] = {0, 1, 2, 3, 4, 0x3fff};
    for (unsigned i = 0; i < 6; i++) for (unsigned j = 0; j < 6; j++)
        printf("7 %#x %#x %#010x\n", ops[i], c7[j], pm4_pkt7_hdr(ops[i], c7[j]));
}
