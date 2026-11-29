// SPDX-License-Identifier: BSD-2-Clause-Patent
// Adapted from UniXNU/UniXNU scripts/qemu-entry/entry.S at
// 8542980d02b4d2cc5c32ee3542de1760b2562aac. See LICENSE in this directory.
// This fixture uses the tb371fc board's primary A55, GENI debug UART and EL2
// reset contract. It is not physical firmware or an SMP startup implementation.

#ifndef BOOT_ARGS_PA
#error BOOT_ARGS_PA must name the prepared physical boot_args buffer
#endif
#ifndef KERNEL_ENTRY_PA
#error KERNEL_ENTRY_PA must name the actual loaded XNU entry
#endif

.section .text.boot, "ax"

// One-byte FIFO command, with bounded polling and 32-bit GENI accesses.
// Clobbers x6..x9 only; callers keep their text/number in x0..x5.
.macro geni_putc character
  ldr x6, =0x00a90000
  mov w7, #0x100000
.Lgeni_idle_\@:
  ldr w8, [x6, #0x040]
  tbz w8, #0, .Lgeni_start_\@
  subs w7, w7, #1
  b.ne .Lgeni_idle_\@
  b tb371fc_uart_stall
.Lgeni_start_\@:
  mov w8, #1
  str w8, [x6, #0x618]       // Clear prior M_CMD_DONE.
  str w8, [x6, #0x270]       // UART_TX_TRANS_LEN = one byte.
  mov w8, #0x08000000
  str w8, [x6, #0x600]       // UART_START_TX command.
  str \character, [x6, #0x700]
  dsb sy
  mov w7, #0x100000
  mov w9, #0x003e
  movk w9, #0x2000, lsl #16 // TX write error / command error status bits.
.Lgeni_done_\@:
  ldr w8, [x6, #0x610]
  tst w8, w9
  b.ne tb371fc_uart_stall
  tbnz w8, #0, .Lgeni_complete_\@
  subs w7, w7, #1
  b.ne .Lgeni_done_\@
  b tb371fc_uart_stall
.Lgeni_complete_\@:
.endm

.global _start
.type _start, %function
_start:
  msr daifset, #15
  mrs x20, CurrentEL
  cmp x20, #8
  b.eq tb371fc_el2_setup
  cmp x20, #4
  b.eq tb371fc_el1_entry
  b tb371fc_unexpected_el

.global tb371fc_el2_setup
tb371fc_el2_setup:
  adr x0, vectors_el2
  msr vbar_el2, x0
  isb

  // Bare non-VHE EL1: AArch64, no stage-2 translation or IRQ routing to EL2.
  mov x0, #0x80000000
  msr hcr_el2, x0
  isb
  msr vttbr_el2, xzr
  mov x0, #3
  msr cnthctl_el2, x0       // EL1 physical counter/timer access.
  msr cntvoff_el2, xzr     // Virtual and physical counters share the epoch.
  mov x0, #0x33ff          // ARMv8 non-VHE CPTR RES1, FP/SIMD trap disabled.
  msr cptr_el2, x0
  msr hstr_el2, xzr
  msr mdcr_el2, xzr
  mrs x0, midr_el1
  msr vpidr_el2, x0
  mrs x0, mpidr_el1
  msr vmpidr_el2, x0

  // The board has GICv3; permit the EL1 driver to use its system registers.
  mrs x0, icc_sre_el2
  orr x0, x0, #1
  orr x0, x0, #8
  msr icc_sre_el2, x0
  isb
  msr ich_hcr_el2, xzr

  // Preserve implementation-required SCTLR bits, enter with MMU/caches off
  // and little-endian data accesses. XNU installs its own translation tables.
  mrs x0, sctlr_el1
  bic x0, x0, #1
  bic x0, x0, #4
  bic x0, x0, #0x1000
  bic x0, x0, #0x01000000
  bic x0, x0, #0x02000000
  msr sctlr_el1, x0
  mov x0, #0x00300000
  msr cpacr_el1, x0
  adr x0, tb371fc_el1_entry
  msr elr_el2, x0
  mov x0, #0x3c5          // EL1h; D, A, I and F remain masked.
  msr spsr_el2, x0
  isb
  eret

.global tb371fc_el1_entry
tb371fc_el1_entry:
  msr daifset, #15
  adr x0, vectors_el1
  msr vbar_el1, x0
  isb
  adr x0, boot_el
  bl puts
  mov x0, x20
  bl hex
  adr x0, banner
  bl puts
  mrs x0, CurrentEL
  bl hex
  adr x0, granules
  bl puts
  mrs x0, id_aa64mmfr0_el1
  bl hex
  adr x0, frequency
  bl puts
  mrs x0, cntfrq_el0
  bl hex
  adr x0, entering
  bl puts
  ldr x0, =BOOT_ARGS_PA
  ldr x1, =KERNEL_ENTRY_PA
  br x1

exception_el1:
  adr x0, trapped
  bl puts
  mrs x0, esr_el1
  bl hex
  adr x0, faultpc
  bl puts
  mrs x0, elr_el1
  bl hex
  adr x0, faultaddress
  bl puts
  mrs x0, far_el1
  bl hex
  b exception_complete

exception_el2:
  adr x0, trapped_el2
  bl puts
  mrs x0, esr_el2
  bl hex
  adr x0, faultpc_el2
  bl puts
  mrs x0, elr_el2
  bl hex
  adr x0, faultaddress_el2
  bl puts
  mrs x0, far_el2
  bl hex
exception_complete:
  adr x0, complete
  bl puts
  b park

.global tb371fc_uart_stall
tb371fc_uart_stall:
  // No UART-recursive diagnostics: the host's bounded runner observes this PC.
  b park
.global tb371fc_unexpected_el
tb371fc_unexpected_el:
  b park
park:
  wfe
  b park

puts:
1:
  ldrb w2, [x0], #1
  cbz w2, 2f
  geni_putc w2
  b 1b
2:
  ret

hex:
  mov x2, #60
  adr x5, digits
1:
  lsr x3, x0, x2
  and x3, x3, #15
  ldrb w4, [x5, x3]
  geni_putc w4
  subs x2, x2, #4
  b.ge 1b
  mov w4, #13
  geni_putc w4
  mov w4, #10
  geni_putc w4
  ret
  .ltorg

.balign 2048
vectors_el1:
.rept 16
  b exception_el1
  .balign 128
.endr
.balign 2048
vectors_el2:
.rept 16
  b exception_el2
  .balign 128
.endr

boot_el: .asciz "ENTRY-PROBE: BootEL=0x"
banner: .asciz "ENTRY-PROBE: CurrentEL=0x"
granules: .asciz "ENTRY-PROBE: MMFR0=0x"
frequency: .asciz "ENTRY-PROBE: CNTFRQ=0x"
entering: .asciz "ENTRY-PROBE: entering unchanged kernel\r\n"
trapped: .asciz "ENTRY-PROBE: ESR_EL1=0x"
faultpc: .asciz "ENTRY-PROBE: ELR_EL1=0x"
faultaddress: .asciz "ENTRY-PROBE: FAR_EL1=0x"
trapped_el2: .asciz "ENTRY-PROBE: ESR_EL2=0x"
faultpc_el2: .asciz "ENTRY-PROBE: ELR_EL2=0x"
faultaddress_el2: .asciz "ENTRY-PROBE: FAR_EL2=0x"
complete: .asciz "ENTRY-PROBE: exception captured\r\n"
digits: .ascii "0123456789abcdef"
