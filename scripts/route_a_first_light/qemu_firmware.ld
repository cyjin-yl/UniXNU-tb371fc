/* SPDX-License-Identifier: BSD-2-Clause-Patent */
ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x14680000;
  .text : { *(.text*) } :code
  . = ALIGN(0x1000);
  .data : { *(.data*) } :data
  .bss (NOLOAD) : { *(.bss*) } :data
  /DISCARD/ : { *(.comment) *(.note*) }
}
