/* Linux/AArch64 process entry and isolated x18 syscall control.
 * No Android shared library or shadow-call-stack code executes while x18
 * carries a test value. The caller's x18 is restored before returning. */
.text
.balign 16
.global _start
.type _start, %function
_start:
    mov x0, sp
    bl probe_main
    mov x8, #94
    svc #0
    brk #0
.size _start, .-_start

/* x0=sentinel, x1=syscall (getpid or sched_yield), x2=count,
 * x3=record {completed, mismatches, last_return, observed_x18}. */
.global probe_x18_syscalls
.type probe_x18_syscalls, %function
probe_x18_syscalls:
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x18, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, #0
    mov x18, x19
1:
    mov x8, x20
    svc #0
    str x0, [x22, #16]
    str x18, [x22, #24]
    cmp x18, x19
    cinc x23, x23, ne
    ldr x9, [x22]
    add x9, x9, #1
    str x9, [x22]
    subs x21, x21, #1
    b.ne 1b
    str x23, [x22, #8]
    ldp x23, x18, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ret
.size probe_x18_syscalls, .-probe_x18_syscalls
.section .note.GNU-stack,"",%progbits
