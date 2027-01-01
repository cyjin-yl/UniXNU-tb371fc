// SPDX-License-Identifier: BSD-2-Clause-Patent
// QEMU only: what stands below the kernel on the tablet, as far as XNU can tell.
//
// The tb371fc board starts this at EL3 with secure-el3=on. It gives the GIC two
// Security states with every interrupt in Non-secure Group 1, takes Group 0
// (SCR_EL3.FIQ), and enters the image at EL1 the way the bootloader does:
// 0xa0080000, MMU off, SCTLR_EL1 0x30500800, interrupts masked. EL2 is a
// strict monitor. It traps the accesses a hypervisor may refuse: the EL1
// physical timer, ACTLR_EL1, set/way cache maintenance and implementation
// defined registers. Each trap is recorded and skipped, never hidden. SMC
// answers PSCI_VERSION and CPU_ON, and SYSTEM_RESET and SYSTEM_OFF with a
// bite of the watchdog; all calls are recorded. To the loader of
// signed images (PAS) it says yes for the two DSPs, without looking at the
// image and without a DSP: the kernel then writes the firmware to its place
// and waits for a DSP that never speaks.
//
// CPU_ON needs the board's secure-release-all=on, which starts every processor
// here: the other seven wait in EL3 for their mailbox. Without it CPU_ON
// answers NOT_PRESENT.
//
// This is a synthetic fixture. It contains nothing of the tablet's firmware,
// and what that firmware really traps is unknown.

// [0] magic [8] entries [0x10...] {esr, elr, far, x0} * 64 [0x810] second boot seen [0x818] its clock
.equ REPORT, 0x80001000
.equ KERNEL, 0xa0080000
.equ GICD, 0x17a00000
.equ GICR, 0x17a60000

.section .text, "ax"
.global _start
_start:
  mrs x0, mpidr_el1
  ubfx x19, x0, #8, #8          // Aff1 is the processor's number
  cbnz x19, secondary
  ldr x20, =REPORT
  ldr x0, =0x54524150
  ldr x1, [x20]
  cmp x1, x0                    // RAM is kept: this is the boot after the reset
  b.ne first_boot
  mrs x0, cntpct_el0            // QEMU's clock runs on through a reset
  str x0, [x20, #0x818]
  mov x0, #1
  str x0, [x20, #0x810]
0:  wfi
  b 0b
first_boot:
  str x0, [x20]
  str xzr, [x20, #8]
  ldr x0, =0x80002000           // EL2 may not run from secure memory
  adr x1, vectors2
  mov x2, #2048 / 8
3:  ldr x3, [x1], #8
  str x3, [x0], #8
  subs x2, x2, #1
  b.ne 3b
  dsb sy

  ldr x0, =GICD
  mov w1, #0x30                 // ARE_S | ARE_NS
  str w1, [x0]
  mov w1, #0x37                 // and the three group enables
  str w1, [x0]
  mov w1, #-1
  add x2, x0, #0x84             // GICD_IGROUPR1...
  mov w3, #30
1:  str w1, [x2], #4
  subs w3, w3, #1
  b.ne 1b
  ldr x21, =KERNEL
  mov x22, xzr
  b processor

secondary:                      // x19 number
  adr x0, mailbox
  add x0, x0, x19, lsl #4
  mov x1, #1
  str x1, [x0]                  // here and waiting
0:  wfe
  ldr x21, [x0]
  cmp x21, #1
  b.eq 0b
  ldr x22, [x0, #8]

processor:                      // x19 number, x21 entry, x22 its x0
  ldr x0, =GICR
  add x0, x0, x19, lsl #17
  str wzr, [x0, #0x14]          // GICR_WAKER
2:  ldr w1, [x0, #0x14]
  tbnz w1, #2, 2b
  add x0, x0, #0x10, lsl #12
  mov w1, #-1
  str w1, [x0, #0x80]           // GICR_IGROUPR0
  mov w1, #0xffff
  str w1, [x0, #0x100]          // the bootloader's leftovers: SGIs enabled
  dsb sy

  mov x0, #0xf
  msr S3_6_C12_C12_5, x0        // ICC_SRE_EL3
  isb
  msr S3_4_C12_C9_5, x0         // ICC_SRE_EL2
  isb
  mov x0, #0xff                 // Non-secure code cannot raise a mask below 0x80
  msr S3_0_C4_C6_0, x0          // ICC_PMR_EL1
  adr x0, vectors
  msr vbar_el3, x0
  ic iallu
  isb
  ldr x0, =0x80002000
  msr vbar_el2, x0
  ldr x0, =0x80700000           // HCR_EL2: RW, TACR | TSW | TIDCP
  msr hcr_el2, x0
  mov x0, #1
  msr cnthctl_el2, x0           // EL1PCTEN only
  msr cntvoff_el2, xzr
  mov x0, #0x33ff
  msr cptr_el2, x0
  msr hstr_el2, xzr
  msr mdcr_el2, xzr
  msr vttbr_el2, xzr
  msr mdcr_el3, xzr
  msr cptr_el3, xzr
  mrs x0, midr_el1
  msr vpidr_el2, x0
  mrs x0, mpidr_el1
  msr vmpidr_el2, x0
  ldr x0, =0x30c50830
  msr sctlr_el2, x0
  ldr x0, =0x30500800
  msr sctlr_el1, x0
  mov x0, #0x535                // NS | FIQ | RES1 | HCE | RW
  msr scr_el3, x0
  msr elr_el3, x21
  mov x0, #0x3c5
  msr spsr_el3, x0
  mov x0, x22
  isb
  eret

.macro record esr, elr, far
  stp x1, x2, [sp, #-16]!
  stp x3, x4, [sp, #-16]!
  movz x1, #(REPORT & 0xffff)
  movk x1, #(REPORT >> 16), lsl #16
  ldr x2, [x1, #8]
  and x3, x2, #63
  add x3, x1, x3, lsl #5
  mrs x4, \esr
  str x4, [x3, #16]
  mrs x4, \elr
  str x4, [x3, #24]
  mrs x4, \far
  str x4, [x3, #32]
  str x0, [x3, #40]
  add x2, x2, #1
  str x2, [x1, #8]
.endm

smc:
  msr tpidr_el3, x0
  adr x0, stack
  mov sp, x0
  mrs x0, mpidr_el1
  and x0, x0, #0x700
  lsr x0, x0, #1                // 128 bytes each
  sub sp, sp, x0
  mrs x0, tpidr_el3
  record esr_el3, elr_el3, far_el3
  mrs x1, esr_el3
  lsr x1, x1, #26
  cmp x1, #0x17
  b.ne 9f
  movz w2, #0xc400, lsl #16
  movk w2, #3
  cmp w0, w2
  b.eq cpu_on
  movz w2, #0x8400, lsl #16
  movk w2, #8
  sub w2, w0, w2
  cmp w2, #1                    // SYSTEM_OFF, SYSTEM_RESET
  b.ls reset
  movz w2, #0x4200, lsl #16
  movk w2, #0x200
  sub w2, w0, w2
  cmp w2, #6                    // PAS: image 1, memory 2, start 5, stop 6
  b.hi 1f
  mov w3, #0x66
  lsr w3, w3, w2
  tbz w3, #0, 1f
  ldr x2, [sp, #24]             // the saved x2: which processor
  cmp x2, #1                    // ADSP
  ccmp x2, #12, #4, ne          // SLPI
  b.ne 1f
  str xzr, [sp, #16]            // x1, the service's own answer
  mov x0, xzr
  b 8f
1: movz x2, #0x8400, lsl #16
  cmp w0, w2
  mov x0, #-1                   // NOT_SUPPORTED
  movz x3, #1
  movk x3, #1, lsl #16          // PSCI 1.1
  csel x0, x3, x0, eq
  b 8f
9:  mrs x1, elr_el3             // a trapped register access: skip it
  add x1, x1, #4
  msr elr_el3, x1
8:  ldp x3, x4, [sp], #16
  ldp x1, x2, [sp], #16
  eret
cpu_on:                         // saved x1 (target), x2 (entry), x3 (context)
  ldp x1, x2, [sp, #16]
  ldr x3, [sp]
  mov x0, #-2                   // INVALID_PARAMETERS
  tst x1, #0xff
  b.ne 8b
  ubfx x1, x1, #8, #3
  adr x4, mailbox
  add x4, x4, x1, lsl #4
  ldr x1, [x4]
  mov x0, #-7                   // NOT_PRESENT
  cbz x1, 8b
  mov x0, #-4                   // ALREADY_ON
  cmp x1, #1
  b.ne 8b
  str x3, [x4, #8]
  dmb sy
  str x2, [x4]
  dsb sy
  sev
  mov x0, xzr
  b 8b
reset:                          // the watchdog bites at once; the board has no other way down here
  movz x1, #0x17c1, lsl #16
  str wzr, [x1, #8]
  mov w2, #1
  str w2, [x1, #4]
  str w2, [x1, #0x10]
  str w2, [x1, #0x14]
  str w2, [x1, #8]
4:  wfi
  b 4b
unexpected:
  msr tpidr_el3, x0
  adr x0, stack
  mov sp, x0
  mrs x0, mpidr_el1
  and x0, x0, #0x700
  lsr x0, x0, #1                // 128 bytes each
  sub sp, sp, x0
  record esr_el3, elr_el3, far_el3
7:  wfi
  b 7b
.ltorg

.balign 2048
vectors:
.rept 8
  b unexpected
  .balign 128
.endr
  b smc
  .balign 128
.rept 7
  b unexpected
  .balign 128
.endr

.balign 2048
vectors2:                       // copied to 0x80002000; each fits its slot
.rept 8
6:  wfi
  b 6b
  .balign 128
.endr
  msr tpidr_el2, x0
  movz x0, #0x8000, lsl #16
  movk x0, #0x1000              // grows down from REPORT
  mov sp, x0
  mrs x0, mpidr_el1
  and x0, x0, #0x700
  lsr x0, x0, #1
  sub sp, sp, x0
  mrs x0, tpidr_el2
  b el2_sync
  .balign 128
.rept 3
5:  wfi
  b 5b
  .balign 128
.endr
el2_sync:                       // in the slots of the AArch32 vectors, never taken
  record esr_el2, elr_el2, far_el2
  mrs x1, elr_el2
  add x1, x1, #4
  msr elr_el2, x1
  ldp x3, x4, [sp], #16
  ldp x1, x2, [sp], #16
  eret
  .balign 2048

.bss
.balign 16
mailbox:                        // entry, context; entry 1: waiting
  .space 128
  .space 1024
stack:
