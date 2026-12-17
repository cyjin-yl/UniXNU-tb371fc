// SPDX-License-Identifier: BSD-2-Clause-Patent
// Physical TB371FC entry-state probe. Loaded by Linux kexec as an arm64
// "Image": records the CPU state a non-Linux payload receives, writes it into
// a placeholder in the DTB bootargs, then chains to the Linux Image appended
// at +2 MiB so the result can be read back over that kernel's shell.
// It does not load or enter XNU.

#ifndef CHAIN_IMAGE_SIZE
#error CHAIN_IMAGE_SIZE must be the image_size field of the appended Linux Image
#endif

.section .text.head, "ax"
.global _start
_start:
  b probe_entry                 // code0
  .long 0                       // code1
  .quad 0                       // text_offset
  .quad 0x200000 + CHAIN_IMAGE_SIZE // image_size
  .quad 0xa                     // flags: LE, 4K pages, load anywhere
  .quad 0, 0, 0
  .ascii "ARM\x64"
  .long 0

probe_entry:
  mov x19, x0                   // DTB pointer from the previous stage
  mrs x20, daif
  msr daifset, #15
  mov x21, sp
  adr x22, _start
  add x1, x22, #0x100000        // 1 MiB of the 2 MiB slot is stack
  mov sp, x1
  adr x0, values
  mrs x1, CurrentEL
  str x1, [x0, #0]
  str x20, [x0, #8]
  mrs x1, sctlr_el1
  str x1, [x0, #16]
  mrs x1, midr_el1
  str x1, [x0, #24]
  mrs x1, id_aa64mmfr0_el1
  str x1, [x0, #32]
  mrs x1, id_aa64mmfr1_el1
  str x1, [x0, #40]
  mrs x1, id_aa64mmfr2_el1
  str x1, [x0, #48]
  mrs x1, id_aa64isar0_el1
  str x1, [x0, #56]
  mrs x1, id_aa64isar1_el1
  str x1, [x0, #64]
  mrs x1, id_aa64pfr0_el1
  str x1, [x0, #72]
  mrs x1, id_aa64pfr1_el1
  str x1, [x0, #80]
  mrs x1, cntfrq_el0
  str x1, [x0, #88]
  str x22, [x0, #96]            // physical load address
  str x19, [x0, #104]           // DTB pointer
  str x21, [x0, #112]           // stack pointer at entry
  mrs x1, mpidr_el1
  str x1, [x0, #120]
  mov x1, x19
  bl probe_main                 // probe_main(values, dtb)
  mov x0, x19
  mov x1, xzr
  mov x2, xzr
  mov x3, xzr
  add x4, x22, #0x200000
  br x4                         // chain to the appended Linux Image

.balign 8
values:
  .fill 16, 8, 0
