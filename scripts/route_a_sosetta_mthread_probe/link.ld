/* SPDX-License-Identifier: BSD-2-Clause-Patent */
ENTRY(_start)

SECTIONS
{
    . = 0x40080000;

    . = ALIGN(0x1000);
    __el1_text_start = .;
    .text : {
        *(.text.boot)
        *(.text .text.*)
    }
    . = ALIGN(0x1000);
    __el1_text_end = .;

    __rodata_start = .;
    .rodata : {
        *(.rodata .rodata.*)
    }
    . = ALIGN(0x1000);
    __rodata_end = .;

    __el0_text_start = .;
    .el0_text : {
        *(.el0_text .el0_text.*)
    }
    . = ALIGN(0x1000);
    __el0_text_end = .;

    __el1_rw_start = .;
    .data : {
        *(.data .data.*)
    }
    .bss (NOLOAD) : {
        . = ALIGN(16);
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }
    . = ALIGN(0x1000);
    __el1_secret_page = .;
    . += 0x1000;
    . = ALIGN(0x1000);
    __el1_stack_bottom = .;
    . += 0x10000;
    __el1_stack_top = .;
    . = ALIGN(0x1000);
    __el1_rw_end = .;

    __el0_guard_page = .;
    . += 0x1000;

    __el0_stack_bottom = .;
    . += 0x8000;
    __el0_stack_top = .;

    __el0_arena_start = .;
    . += 0x4000;
    __el0_arena_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
    }
}
