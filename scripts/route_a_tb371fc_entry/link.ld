/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* TB371FC 512 MiB fixture: raw AArch64 payload at RAM base + 512 KiB. */
ENTRY(_start)
SECTIONS {
  . = 0x80080000;
  .text : { *(.text.boot) *(.text*) *(.rodata*) }
  ASSERT(SIZEOF(.text) <= 0x10000, "TB371FC entry exceeds its 64 KiB reservation")
  /DISCARD/ : { *(.comment) *(.note*) }
}
