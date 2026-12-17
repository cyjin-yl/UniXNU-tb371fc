/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Position-independent: linked at 0, runs wherever Linux kexec places it. */
ENTRY(_start)
SECTIONS {
  . = 0;
  .text : { *(.text.head) *(.text*) *(.rodata*) }
  ASSERT(. <= 0x10000, "stub must leave the rest of its 2 MiB slot to the stack")
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.ARM.*) }
}
