/* MuseOS userland layout. The kernel ELF loader maps PT_LOAD segments
 * into the user address space starting at 0x8000000000 (USER_BASE).
 * Each permission class gets its own page(s) so the loader can apply
 * exact W^X permissions: text R-X, rodata R--, data/bss RW- (NX).
 * Note the .l* patterns: rustc emits .ltext/.lrodata/.lbss sections. */
ENTRY(_start)

SECTIONS
{
    . = 0x8000000000;

    .text : ALIGN(0x1000)
    {
        *(.text._start)
        *(.text .text.* .ltext .ltext.*)
    }

    . = ALIGN(0x1000);
    .rodata : ALIGN(0x1000)
    {
        *(.rodata .rodata.* .lrodata .lrodata.*)
    }

    . = ALIGN(0x1000);
    .data : ALIGN(0x1000)
    {
        *(.data .data.* .ldata .ldata.*)
        *(.sdata .sdata.*)
        *(.got .got.*)
    }

    . = ALIGN(0x1000);
    .bss : ALIGN(0x1000)
    {
        __bss_start = .;
        *(.bss .bss.* .lbss .lbss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        __bss_end = .;
    }

    . = ALIGN(0x1000);
    __heap_start = .;   /* brk heap begins on the next page after bss */

    /DISCARD/ :
    {
        *(.eh_frame .eh_frame_hdr)
        *(.note .note.*)
        *(.comment)
    }
}
