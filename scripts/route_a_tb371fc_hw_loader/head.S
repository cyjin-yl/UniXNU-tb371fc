// SPDX-License-Identifier: BSD-2-Clause-Patent
// Physical TB371FC first-light loader for the Route A XNU kernel.
//
// Linux kexec or the tablet's bootloader loads this file as an arm64 "Image"
// and enters _start at EL1 with the MMU and caches off, interrupts masked and
// x0 = FDT. kexec chooses a 2 MiB aligned address. The bootloader uses
// 0xa0080000, so nothing here may assume more than 4 KiB alignment.
//
// The stub occupies the first 2 MiB (code, then stack); pack.py appends a descriptor page and the payload: the flat
// XNU load image followed by boot_args with the Apple device tree inside.
// loader.c moves the payload to its fixed physical address and this file
// branches to the XNU entry with x0 = boot_args.
//
// The EL2 path exists only so the same file can be started by QEMU's
// tb371fc board, which enters at EL2. Its register settings are those of
// scripts/route_a_tb371fc_entry/entry.S. The tablet enters at EL1 and never
// executes it.

#define STUB_SLOT 0x200000
#define STACK_TOP 0x100000

.section .text.head, "ax"
.global _start
_start:
  b stub_entry                  // code0
  .long 0                       // code1
  .quad 0                       // text_offset
  .quad 0                       // image_size: written by pack.py
  .quad 0xa                     // flags: LE, 4K pages, load anywhere
  .quad 0, 0, 0
  .ascii "ARM\x64"
  .long 0

stub_entry:
  msr daifset, #15
  mrs x1, CurrentEL
  cmp x1, #8
  b.eq el2_to_el1
  cmp x1, #4
  b.ne park

el1_entry:
  msr daifset, #15
  msr spsel, #1
  adr x19, _start
  add x1, x19, #STACK_TOP
  mov sp, x1
  adr x1, vectors
  msr vbar_el1, x1
  mov x1, #0x00300000           // FP/SIMD not trapped: XNU uses them early
  msr cpacr_el1, x1
  msr tpidr_el1, xzr            // no fault so far; see fault below
  ic iallu
  dsb sy
  isb
  mrs x1, sctlr_el1
  orr x1, x1, #0x1000           // I: without it every loop instruction is a DRAM read
  msr sctlr_el1, x1
  isb
  mov x0, x19
  bl loader_main                // returns the descriptor, or does not return
  mov x20, x0
  mrs x1, sctlr_el1
  bic x1, x1, #0x1000           // XNU gets the state kexec and the bootloader give
  msr sctlr_el1, x1
  isb
  ic iallu                      // the kernel text was just written
  dsb sy
  isb
  ldr x1, [x20, #24]            // descriptor: XNU entry (physical)
  ldr x0, [x20, #32]            // descriptor: boot_args (physical)
  br x1

el2_to_el1:                     // QEMU only; see the header comment
  mov x1, #0x80000000           // HCR_EL2.RW: EL1 is AArch64, no stage 2
  msr hcr_el2, x1
  msr vttbr_el2, xzr
  mov x1, #3
  msr cnthctl_el2, x1           // EL1 may use the physical counter and timer
  msr cntvoff_el2, xzr
  mov x1, #0x33ff
  msr cptr_el2, x1
  msr hstr_el2, xzr
  msr mdcr_el2, xzr
  mrs x1, midr_el1
  msr vpidr_el2, x1
  mrs x1, mpidr_el1
  msr vmpidr_el2, x1
  mrs x1, S3_4_C12_C9_5         // ICC_SRE_EL2
  mov x2, #9                    // SRE | Enable: EL1 owns the GIC CPU interface
  orr x1, x1, x2
  msr S3_4_C12_C9_5, x1
  isb
  msr S3_4_C12_C11_0, xzr       // ICH_HCR_EL2
  mrs x1, sctlr_el1
  mov x2, #0x1005               // M, C, I off, as kexec leaves them
  bic x1, x1, x2
  msr sctlr_el1, x1
  adr x1, el1_entry
  msr elr_el2, x1
  mov x1, #0x3c5                // EL1h, D/A/I/F masked
  msr spsr_el2, x1
  isb
  eret

// Reached only if something faults before XNU installs its own vectors while
// the MMU is still off. loader_fault reports it and returns. If the report
// itself faults, stop without touching anything: a second report would fault
// again, and re-arming the watchdog each time would prevent the reset.
fault:
  mrs x1, tpidr_el1
  cbnz x1, park
  mov x1, #1
  msr tpidr_el1, x1
  isb
  adr x1, _start
  add x1, x1, #STACK_TOP
  mov sp, x1
  adr x0, _start
  bl loader_fault
park:
  wfi
  b park

.balign 2048
vectors:
.rept 16
  b fault
  .balign 128
.endr
