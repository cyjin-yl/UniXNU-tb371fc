// SPDX-License-Identifier: BSD-2-Clause-Patent
// Calls to the secure world as Linux's qcom_scm-smc.c makes them, and its loader of signed images (PIL, service 2). C++ only.
#pragma once
#include <stdint.h>
#include <machine/machine_routines.h>

extern "C" void IODelay(unsigned microseconds);

struct ScmRes {int64_t a0; uint64_t a1;};       // the call's own answer, then that of the service: both 0 when all is well
// x0 function, x1 arginfo, x2.. arguments; INTERRUPTED (1) resumes with x0 = 1 and the returned x6, V2_EBUSY (-12) tries again after
// 30 ms up to 20 times. This core's IRQs stay masked across the call and its resumes (tb128fu-022: an unmasked init_image was interrupted
// 10000 times in a row).
static inline ScmRes qcomScm(uint64_t fn, uint64_t arginfo, uint64_t p0, uint64_t p1 = 0, uint64_t p2 = 0, uint32_t *resumes = nullptr) {
    const boolean_t was = ml_set_interrupts_enabled(FALSE);
    ScmRes out{-1000, 0};
    uint64_t first = fn, a6 = 0;
    unsigned resume = 0;
    for (unsigned busy = 0; resume < 10000;) {
        register uint64_t x0 asm("x0") = first, x1 asm("x1") = arginfo, x2 asm("x2") = p0, x3 asm("x3") = p1;
        register uint64_t x4 asm("x4") = p2, x5 asm("x5") = 0, x6 asm("x6") = a6, x7 asm("x7") = 0;
        asm volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
                     :: "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
        if (x0 == 1) {first = 1; a6 = x6; ++resume; continue;}
        if (int64_t(x0) == -12 && busy++ < 20) {first = fn; a6 = 0; IODelay(30000); continue;}
        out = ScmRes{int64_t(x0), x1};
        break;
    }
    if (resumes) *resumes = resume;
    // init_image lets TrustZone hash and verify the image, well over the 500 us (iPhoneOS default) after which XNU panics.
    ml_irq_debug_abandon();
    ml_set_interrupts_enabled(was);
    return out;
}
// ARM_SMCCC_CALL_VAL(STD, SMC_64, OWNER_SIP, svc << 8 | cmd): PIL is service 2 (qcom_scm.h).
static inline ScmRes scmInitImage(uint32_t image, uint64_t metadata, uint32_t *resumes = nullptr) {
    return qcomScm(0x42000201, 2 | 2u << 6, image, metadata, 0, resumes);
}
static inline ScmRes scmMemory(uint32_t image, uint64_t address, uint64_t size) {return qcomScm(0x42000202, 3, image, address, size);}
static inline ScmRes scmStart(uint32_t image) {return qcomScm(0x42000205, 1, image);}
static inline ScmRes scmStop(uint32_t image) {return qcomScm(0x42000206, 1, image);}
