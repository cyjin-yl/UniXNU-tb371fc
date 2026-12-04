// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bare-metal AArch64 EL1h <-> EL0t exception entry/return saving directly into
// TPIDR_EL1 current_thread()->machine.contextData (XNU 12377 layout).

.arch armv8.2-a+fp

// Offsets inside struct thread / arm_context_t (verified by _Static_assert in C):
//   offsetof(struct thread, machine.contextData) == 248 + 16 == 264
//   offsetof(arm_context_t, ss.ss_64.x[0])       == 8
//   offsetof(arm_context_t, ss.ss_64.fp)         == 240
//   offsetof(arm_context_t, ss.ss_64.lr)         == 248
//   offsetof(arm_context_t, ss.ss_64.sp)         == 256
//   offsetof(arm_context_t, ss.ss_64.pc)         == 264
//   offsetof(arm_context_t, ss.ss_64.cpsr)       == 272
//   offsetof(arm_context_t, ss.ss_64.far)        == 280
//   offsetof(arm_context_t, ss.ss_64.esr)        == 288
//   offsetof(arm_context_t, ns.ns_64.v.q[0])     == 320 (NS64_D8 == 448)
//   offsetof(arm_context_t, ns.ns_64.fpsr)       == 832
//   offsetof(arm_context_t, ns.ns_64.fpcr)       == 836

.section .text.boot, "ax"
.global _start
_start:
    ldr x0, =__el1_stack_top
    mov sp, x0

    ldr x1, =__bss_start
    ldr x2, =__bss_end
1:
    cmp x1, x2
    b.hs 2f
    str xzr, [x1], #8
    b 1b
2:
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    // Match XNU CNTKCTL_EL1: EL0VCTEN=1, EL0PCTEN=0
    mov x0, #2
    msr cntkctl_el1, x0
    isb

    ldr x0, =_vectors
    msr vbar_el1, x0
    isb

    bl mthread_el1_main
    b mthread_psci_off

.global mthread_psci_off
mthread_psci_off:
    ldr x0, =0x84000008
    hvc #0
    wfi
    b mthread_psci_off

// mthread_enter_el0(entry: x0, sp_el0: x1, arg0_arena: x2) -> !
.global mthread_enter_el0
mthread_enter_el0:
    msr sp_el0, x1
    msr elr_el1, x0
    mov x0, x2
    msr spsr_el1, xzr
    isb
    eret

.balign 0x800
.global _vectors
_vectors:
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected

    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected

    // Lower EL using AArch64: Synchronous
    .balign 0x80
    b el0_sync_entry
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected

    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected
    .balign 0x80
    b el1_unexpected

el1_unexpected:
    mrs x0, esr_el1
    mrs x1, elr_el1
    mrs x2, far_el1
    bl mthread_el1_unexpected_sync
    b mthread_psci_off

el0_sync_entry:
    // Spill x18, x19 temporarily on EL1 stack to locate current_thread()->machine.contextData
    stp x18, x19, [sp, #-16]!
    mrs x18, tpidr_el1
    ldr x19, [x18, #264]

    stp x0,  x1,  [x19, #8]
    stp x2,  x3,  [x19, #24]
    stp x4,  x5,  [x19, #40]
    stp x6,  x7,  [x19, #56]
    stp x8,  x9,  [x19, #72]
    stp x10, x11, [x19, #88]
    stp x12, x13, [x19, #104]
    stp x14, x15, [x19, #120]
    stp x16, x17, [x19, #136]
    ldp x0,  x1,  [sp], #16
    stp x0,  x1,  [x19, #152]
    stp x20, x21, [x19, #168]
    stp x22, x23, [x19, #184]
    stp x24, x25, [x19, #200]
    stp x26, x27, [x19, #216]
    str x28,      [x19, #232]
    stp x29, x30, [x19, #240]

    mrs x9,  sp_el0
    mrs x10, elr_el1
    stp x9,  x10, [x19, #256]

    mrs x11, spsr_el1
    str w11, [x19, #272]
    str wzr, [x19, #276]
    mrs x12, far_el1
    mrs x13, esr_el1
    stp x12, x13, [x19, #280]

    add x9, x19, #320
    stp q0,  q1,  [x9, #0]
    stp q2,  q3,  [x9, #32]
    stp q4,  q5,  [x9, #64]
    stp q6,  q7,  [x9, #96]
    stp q8,  q9,  [x9, #128]
    stp q10, q11, [x9, #160]
    stp q12, q13, [x9, #192]
    stp q14, q15, [x9, #224]
    stp q16, q17, [x9, #256]
    stp q18, q19, [x9, #288]
    stp q20, q21, [x9, #320]
    stp q22, q23, [x9, #352]
    stp q24, q25, [x9, #384]
    stp q26, q27, [x9, #416]
    stp q28, q29, [x9, #448]
    stp q30, q31, [x9, #480]

    mrs x10, fpsr
    mrs x11, fpcr
    str w10, [x9, #512]
    str w11, [x9, #516]

    // Hardware-disable EL1 & EL0 FP/SIMD (CPACR_EL1.FPEN = 0b00) before calling
    // verbatim XNU sleh.c / status.c / Rust libsosetta_rt.a!
    msr cpacr_el1, xzr
    isb

    mov x0, x13
    mov x1, x12
    bl mthread_el1_sync_dispatch

    // Re-enable FP/SIMD solely to restore EL0t NEON context from (possibly switched) TPIDR_EL1
    mov x9, #(3 << 20)
    msr cpacr_el1, x9
    isb

    mrs x18, tpidr_el1
    ldr x19, [x18, #264]

    add x9, x19, #320
    ldr w10, [x9, #512]
    ldr w11, [x9, #516]
    msr fpsr, x10
    msr fpcr, x11

    ldp q0,  q1,  [x9, #0]
    ldp q2,  q3,  [x9, #32]
    ldp q4,  q5,  [x9, #64]
    ldp q6,  q7,  [x9, #96]
    ldp q8,  q9,  [x9, #128]
    ldp q10, q11, [x9, #160]
    ldp q12, q13, [x9, #192]
    ldp q14, q15, [x9, #224]
    ldp q16, q17, [x9, #256]
    ldp q18, q19, [x9, #288]
    ldp q20, q21, [x9, #320]
    ldp q22, q23, [x9, #352]
    ldp q24, q25, [x9, #384]
    ldp q26, q27, [x9, #416]
    ldp q28, q29, [x9, #448]
    ldp q30, q31, [x9, #480]

    ldr w11, [x19, #272]
    msr spsr_el1, x11
    ldp x9,  x10, [x19, #256]
    msr sp_el0,  x9
    msr elr_el1, x10

    ldp x0,  x1,  [x19, #8]
    ldp x2,  x3,  [x19, #24]
    ldp x4,  x5,  [x19, #40]
    ldp x6,  x7,  [x19, #56]
    ldp x8,  x9,  [x19, #72]
    ldp x10, x11, [x19, #88]
    ldp x12, x13, [x19, #104]
    ldp x14, x15, [x19, #120]
    ldp x16, x17, [x19, #136]
    ldp x20, x21, [x19, #168]
    ldp x22, x23, [x19, #184]
    ldp x24, x25, [x19, #200]
    ldp x26, x27, [x19, #216]
    ldr x28,      [x19, #232]
    ldp x29, x30, [x19, #240]
    ldp x18, x19, [x19, #152]
    eret
