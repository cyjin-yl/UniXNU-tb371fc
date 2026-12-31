/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef QCOM_RPMH_H
#define QCOM_RPMH_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* The supplies that several processors share: this kernel's vote through its own mailbox (APPS RSC, DRV2). 0 or an errno. */
/* A rail by its level (rpmhpd.c: 128 is SVS, 256 nominal, 384 turbo): the lowest corner that has at least this level; 0 takes the vote back. */
int rpmh_level(const char *resource, uint32_t level);
/* A regulator (qcom-rpmh-regulator.c): its voltage and mode 7 (high power), then on. */
int rpmh_regulator_on(const char *resource, uint32_t millivolt);
#ifdef __cplusplus
}
#endif
#endif
