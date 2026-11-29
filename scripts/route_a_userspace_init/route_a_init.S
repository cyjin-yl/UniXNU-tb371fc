/* SPDX-License-Identifier: MIT
 * Self-owned ordinary ARM64 PID 1 probe, not Apple launchd.
 * Darwin syscall numbers are pinned to the actual native syscalls.master.
 * No libc, dyld, shared cache, PAC, private entitlement, or kernel hook.
 */
.section __TEXT,__text,regular,pure_instructions
.p2align 4
.globl _route_a_init_start
.globl _route_a_code_end
_route_a_init_start:
    /* Static LC_UNIXTHREAD entry need not have a 16-byte-aligned argc stack. */
    mov x9, sp
    and x9, x9, #0xfffffffffffffff0
    mov sp, x9
    sub sp, sp, #0x100
    mov x29, #0
    mov x30, #0

    /* devfs is mounted by bsd_init; keep its actual open result. */
    adr x0, Lconsole
    mov x1, #2                  /* O_RDWR */
    mov x2, #0
    mov x16, #5                 /* open */
    svc #0x80
    b.cs Lconsole_failed
    mov x20, x0                /* write directly to the returned fd */
    mov x22, #0
    b Lgetpid
Lconsole_failed:
    mov x22, x0                /* errno, never relabel as successful open */
    mov x20, #1                /* inherited stdout may still be usable */
Lgetpid:
    mov x16, #20
    svc #0x80
    b.cs Lgetpid_failed
    mov x21, x0
    adr x1, Lstarted
    mov x2, #(Lstarted_end-Lstarted)
    bl Lwrite_all
    mov x0, x21
    bl Lhex_line
    bl Lwrite_all
    cbz x22, Lheartbeat_wait
    adr x1, Lopen_error
    mov x2, #(Lopen_error_end-Lopen_error)
    bl Lwrite_all
    mov x0, x22
    bl Lhex_line
    bl Lwrite_all

Lheartbeat_wait:
    /* user64_timeval: signed 64-bit seconds, 32-bit usec and zero padding. */
    mov x9, #5
    stp x9, xzr, [sp]
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, sp
    mov x16, #93                /* select(0, NULL, NULL, NULL, &timeout) */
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
    cmp x0, #4                 /* EINTR: restart a bounded wait */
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
    /* Never exit PID 1. A NULL timeout waits indefinitely through real select. */
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x16, #93
    svc #0x80
    b Lpark

/* Internal leaf helpers. XNU syscall return may overwrite x1, so preserve
 * the cursor and remaining count in x23/x24 across every write. */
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
    mov x0, #5                 /* local diagnostic EIO on no progress */
    ret
Lwrite_done:
    mov x0, #0
    ret

/* Convert an actual syscall value into 16 hex digits and newline in RW stack. */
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
Lheartbeat: .ascii "ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x"
Lheartbeat_end:
Lopen_error: .ascii "ROUTE_A_OWN_INIT console_open_errno=0x"
Lopen_error_end:
Lsleep_error: .ascii "ROUTE_A_OWN_INIT select_errno=0x"
Lsleep_error_end:
Lpid_error: .ascii "ROUTE_A_OWN_INIT getpid_errno=0x"
Lpid_error_end:
