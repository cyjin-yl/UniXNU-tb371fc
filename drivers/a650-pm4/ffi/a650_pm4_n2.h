/* SPDX-License-Identifier: MIT */
#ifndef A650_PM4_N2_H
#define A650_PM4_N2_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* The N2 compute job, encoded by drivers/a650-pm4 (Rust): two groups of 64 threads store
 * a650_n2_expected(j) to word j, from byte A650_N2_OUTPUT_OFFSET of the output page. */
enum {A650_N2_OUTPUT_OFFSET = 0x120, A650_N2_OUTPUT_WORDS = 128};
struct a650_n2_job {
    uint32_t commands[64];
    uint32_t command_dwords;
    uint32_t descriptors[16];
    uint32_t shader[32];
};
int32_t a650_n2_encode(uint64_t output, uint64_t shader, uint64_t descriptors, struct a650_n2_job *job);
uint32_t a650_n2_expected(uint32_t word);
/* The user of the library provides this; the encoder calls it only on a bug of its own. */
__attribute__((noreturn)) void a650_pm4_panic(void);
#ifdef __cplusplus
}
#endif
#endif
