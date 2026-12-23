/* SPDX-License-Identifier: MIT */
/* One read-only image at the address where build_static_macho.py puts the text of a static Mach-O. */
ENTRY(_start)
SECTIONS
{
    . = 0x100004000;
    .text : { KEEP(*(.text.start)) *(.text .text.*) *(.rodata .rodata.*) . = ALIGN(4); }
    .data : { *(.data .data.* .got .got.* .bss .bss.*) }
    ASSERT(SIZEOF(.data) == 0, "the program has no writable segment")
    /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) *(.ARM*) }
}
