ENTRY(_start)

SECTIONS {
    . = 0x40080000;

    .text : {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }

    . = ALIGN(4096);
    .rodata : {
        *(.rodata .rodata.*)
    }

    . = ALIGN(4096);
    .data : {
        *(.data .data.*)
    }

    . = ALIGN(4096);
    __bss_start = .;
    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    }
    . = ALIGN(16);
    __bss_end = .;

    . = ALIGN(4096);
    __el1_stack_bottom = .;
    . += 0x10000;
    __el1_stack_top = .;

    . = ALIGN(4096);
    __el0_stack_bottom = .;
    . += 0x10000;
    __el0_stack_top = .;

    . = ALIGN(4096);
    __el0_arena_start = .;
    . += 0x4000;
    __el0_arena_end = .;
}
