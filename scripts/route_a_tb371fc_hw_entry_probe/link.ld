ENTRY(_start)
SECTIONS {
  . = 0;
  .text : { *(.text.head) *(.text*) *(.rodata*) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.ARM.*) }
}
