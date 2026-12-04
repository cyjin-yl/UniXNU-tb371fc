/* SPDX-License-Identifier: MIT
 * Self-owned static Darwin PID 1 input for the production Sosetta XNU path.
 * Adapted from ../route_a_userspace_init/route_a_init.S; the original stays intact.
 * No libc, dyld, shared cache, test SVC, exception handler, or kernel hook.
 * DIT/SSBS/CFINV may be native or require XNU emulation on the selected CPU.
 * Attribute a result to the handler only with matching feature/trap evidence.
 */
.section __TEXT,__text,regular,pure_instructions
.p2align 4
.globl _route_a_init_start
.globl _route_a_code_end
_route_a_init_start:
    mov x9, sp
    and x9, x9, #0xfffffffffffffff0
    mov sp, x9
    sub sp, sp, #0x100
    mov x29, #0
    mov x30, #0
    mov x25, #0                 /* passed checks; not a preset success mask */

    adr x0, Lconsole
    mov x1, #2                  /* O_RDWR */
    mov x2, #0
    mov x16, #5                 /* Darwin open */
    svc #0x80
    b.cs Lconsole_failed
    mov x20, x0
    mov x22, #0
    b Lgetpid
Lconsole_failed:
    mov x22, x0
    mov x20, #1                 /* inherited stdout may still be usable */
Lgetpid:
    mov x16, #20
    svc #0x80
    b.cs Lgetpid_failed
    mov x21, x0
    cmp x21, #1
    b.ne Lnot_pid1
    adr x1, Lstarted
    mov x2, #(Lstarted_end-Lstarted)
    bl Lwrite_all
    mov x0, x21
    bl Lhex_line
    bl Lwrite_all
    cbz x22, Lprobe_begin
    adr x1, Lopen_error
    mov x2, #(Lopen_error_end-Lopen_error)
    bl Lwrite_all
    mov x0, x22
    bl Lhex_line
    bl Lwrite_all

Lprobe_begin:
    adr x1, Lbegin
    mov x2, #(Lbegin_end-Lbegin)
    bl Lwrite_all

    /* Fresh machine_thread state, before writing either virtual bit. */
    mov x26, #1
    mrs x0, DIT
    mov x1, #0
    bl Lassert_equal
    mov x26, #2
    mrs x0, SSBS
    mov x1, #0
    bl Lassert_equal

    /* Immediate DIT and SSBS writes must not overwrite the other bit. */
    msr DIT, #1
    mov x26, #3
    mrs x0, DIT
    mov x1, #0x1000000
    bl Lassert_equal
    mov x26, #4
    mrs x0, SSBS
    mov x1, #0
    bl Lassert_equal
    msr SSBS, #1
    mov x26, #5
    mrs x0, SSBS
    mov x1, #0x1000
    bl Lassert_equal
    mov x26, #6
    mrs x0, DIT
    mov x1, #0x1000000
    bl Lassert_equal
    msr DIT, #0
    mov x26, #7
    mrs x0, DIT
    mov x1, #0
    bl Lassert_equal
    mov x26, #8
    mrs x0, SSBS
    mov x1, #0x1000
    bl Lassert_equal

    /* Register writes use only their architectural bit, not an immediate alias. */
    mov x0, #0x1000000
    msr DIT, x0
    mov x26, #9
    mrs x0, DIT
    mov x1, #0x1000000
    bl Lassert_equal
    mov x0, #0
    msr SSBS, x0
    mov x26, #10
    mrs x0, SSBS
    mov x1, #0
    bl Lassert_equal
    mov x26, #11
    mrs x0, DIT
    mov x1, #0x1000000
    bl Lassert_equal
    mov x0, #0x1000
    msr SSBS, x0
    mov x26, #12
    mrs x0, SSBS
    mov x1, #0x1000
    bl Lassert_equal

    adr x1, Lselect_begin
    mov x2, #(Lselect_begin_end-Lselect_begin)
    bl Lwrite_all
Lprobe_select_wait:
    /* Real Darwin select blocks this process; there is no probe context switch.
     * user64_timeval: int64 seconds, int32 usec, zero padding. */
    mov x9, #1
    stp x9, xzr, [sp]
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, sp
    mov x16, #93
    svc #0x80
    b.cs Lprobe_select_error
    mov x26, #13
    mov x1, #0                 /* no fds: normal timeout returns zero */
    bl Lassert_equal
    adr x1, Lselect_return
    mov x2, #(Lselect_return_end-Lselect_return)
    bl Lwrite_all
    mov x26, #14
    mrs x0, DIT
    mov x1, #0x1000000
    bl Lassert_equal
    mov x26, #15
    mrs x0, SSBS
    mov x1, #0x1000
    bl Lassert_equal

    /* FlagM CFINV changes C only; a CPU without FlagM needs the undef path. */
    mov x0, #0x40000000        /* Z=1, C=0 */
    msr NZCV, x0
    cfinv
    mrs x0, NZCV
    mov x26, #16
    mov x1, #0x60000000        /* Z=1, C=1 */
    bl Lassert_equal

    /* Return to neutral shadow state before the original heartbeat loop. */
    msr DIT, #0
    mov x26, #17
    mrs x0, DIT
    mov x1, #0
    bl Lassert_equal
    msr SSBS, #0
    mov x26, #18
    mrs x0, SSBS
    mov x1, #0
    bl Lassert_equal
    mov x26, #19               /* internal count guard, not a counted check */
    mov x0, x25
    mov x1, #18
    cmp x0, x1
    b.ne Lprobe_failed
    adr x1, Lcompleted
    mov x2, #(Lcompleted_end-Lcompleted)
    bl Lwrite_all
    mov x0, x25
    bl Lhex_line
    bl Lwrite_all
    b Lheartbeat_wait

Lassert_equal:
    cmp x0, x1
    b.ne Lprobe_failed
    add x25, x25, #1
    ret
Lprobe_select_error:
    cmp x0, #4                 /* EINTR: repeat the actual bounded wait */
    b.eq Lprobe_select_wait
    mov x26, #13
    mov x1, #0
    b Lprobe_failed
Lnot_pid1:
    mov x26, #0
    mov x0, x21
    mov x1, #1
Lprobe_failed:
    mov x27, x0                /* preserve observed and expected across writes */
    mov x28, x1
    adr x1, Lfailed
    mov x2, #(Lfailed_end-Lfailed)
    bl Lwrite_all
    mov x0, x26
    bl Lhex_line
    bl Lwrite_all
    adr x1, Lactual
    mov x2, #(Lactual_end-Lactual)
    bl Lwrite_all
    mov x0, x27
    bl Lhex_line
    bl Lwrite_all
    adr x1, Lexpected
    mov x2, #(Lexpected_end-Lexpected)
    bl Lwrite_all
    mov x0, x28
    bl Lhex_line
    bl Lwrite_all
    b Lpark                    /* never emit COMPLETED after a failed check */

Lheartbeat_wait:
    mov x9, #5
    stp x9, xzr, [sp]
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, sp
    mov x16, #93
    svc #0x80
    b.cs Lselect_error
    mov x16, #20
    svc #0x80
    b.cs Lgetpid_failed
    mov x21, x0
    adr x1, Lheartbeat
    mov x2, #(Lheartbeat_end-Lheartbeat)
    bl Lwrite_all
    mov x0, x21
    bl Lhex_line
    bl Lwrite_all
    b Lheartbeat_wait
Lselect_error:
    cmp x0, #4
    b.eq Lheartbeat_wait
    mov x21, x0
    adr x1, Lsleep_error
    mov x2, #(Lsleep_error_end-Lsleep_error)
    bl Lwrite_all
    mov x0, x21
    bl Lhex_line
    bl Lwrite_all
    b Lpark
Lgetpid_failed:
    mov x21, x0
    adr x1, Lpid_error
    mov x2, #(Lpid_error_end-Lpid_error)
    bl Lwrite_all
    mov x0, x21
    bl Lhex_line
    bl Lwrite_all
Lpark:
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x16, #93
    svc #0x80
    b Lpark

/* Preserve the write cursor across Darwin's x0/x1 syscall return convention. */
Lwrite_all:
    mov x23, x1
    mov x24, x2
Lwrite_more:
    cbz x24, Lwrite_done
    mov x0, x20
    mov x1, x23
    mov x2, x24
    mov x16, #4
    svc #0x80
    b.cs Lwrite_error
    cbz x0, Lwrite_zero
    add x23, x23, x0
    sub x24, x24, x0
    b Lwrite_more
Lwrite_error:
    cmp x0, #4
    b.eq Lwrite_more
    ret
Lwrite_zero:
    mov x0, #5
    ret
Lwrite_done:
    mov x0, #0
    ret
Lhex_line:
    add x10, sp, #0x20
    mov x11, #16
    mov x12, #60
Lhex_next:
    lsr x13, x0, x12
    and x13, x13, #15
    cmp x13, #10
    add x14, x13, #48
    add x15, x13, #87
    csel x14, x14, x15, lo
    strb w14, [x10], #1
    sub x12, x12, #4
    subs x11, x11, #1
    b.ne Lhex_next
    mov w14, #10
    strb w14, [x10]
    add x1, sp, #0x20
    mov x2, #17
    ret
_route_a_code_end:

Lconsole: .asciz "/dev/console"
Lstarted: .ascii "ROUTE_A_OWN_INIT_EL0 getpid=0x"
Lstarted_end:
Lbegin: .ascii "ROUTE_A_SOSETTA_EL0_BEGIN checks=18\n"
Lbegin_end:
Lselect_begin: .ascii "ROUTE_A_SOSETTA_SELECT_BEGIN\n"
Lselect_begin_end:
Lselect_return: .ascii "ROUTE_A_SOSETTA_SELECT_RETURN\n"
Lselect_return_end:
Lcompleted: .ascii "ROUTE_A_SOSETTA_EL0_COMPLETED checks=0x"
Lcompleted_end:
Lfailed: .ascii "ROUTE_A_SOSETTA_EL0_FAILED check=0x"
Lfailed_end:
Lactual: .ascii "ROUTE_A_SOSETTA_EL0_ACTUAL value=0x"
Lactual_end:
Lexpected: .ascii "ROUTE_A_SOSETTA_EL0_EXPECTED value=0x"
Lexpected_end:
Lheartbeat: .ascii "ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x"
Lheartbeat_end:
Lopen_error: .ascii "ROUTE_A_OWN_INIT console_open_errno=0x"
Lopen_error_end:
Lsleep_error: .ascii "ROUTE_A_OWN_INIT select_errno=0x"
Lsleep_error_end:
Lpid_error: .ascii "ROUTE_A_OWN_INIT getpid_errno=0x"
Lpid_error_end:
