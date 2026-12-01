OUTPUT_ARCH(aarch64)
ENTRY(_start)
/* Match BOOT_BASE after QEMU virt's first-MiB DTB reservation. */
SECTIONS { . = 0x40200000; .text : { *(.text) } /DISCARD/ : { *(.comment) *(.note*) } }
