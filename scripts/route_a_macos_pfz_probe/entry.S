/* SPDX-License-Identifier: BSD-2-Clause-Patent */
.section .text.boot,"ax"
.global _start
_start:
    msr daifset, #15
    ldr x0, =stack_top
    mov sp, x0
    ldr x0, =bss_start
    ldr x1, =bss_end
1:
    cmp x0, x1
    b.hs 2f
    str xzr, [x0], #8
    b 1b
2:
    bl main
    b .

/* Capture the private helper's result, NZCV, x15 and cleared reservation.
 * x0=helper, x1..x4=arguments, x5=observations, x6=lock address.
 */
.text
.global capture_trylock
capture_trylock:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    mov x19, x0
    mov x20, x5
    mov x21, x6
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    clrex
    mov x15, #0x1357
    mov x9, #0xa0000000
    msr nzcv, x9
    blr x19
    mrs x9, nzcv
    mov x10, x15
    stxr w12, wzr, [x21]
    stp x9, x10, [x20]
    str x12, [x20, #16]
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ldp x29, x30, [sp], #16
    ret
