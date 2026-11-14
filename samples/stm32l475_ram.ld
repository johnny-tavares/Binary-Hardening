ENTRY(_start)

MEMORY {
    RAM (rwx) : ORIGIN = 0x20001000, LENGTH = 92K
}

PHDRS {
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    .text : {
        KEEP(*(.text.start))
        *(.text .text.*)
    } > RAM :code

    .rodata : {
        *(.rodata .rodata.*)
    } > RAM :code

    .ARM.extab : {
        *(.ARM.extab*)
    } > RAM :code

    .ARM.exidx : {
        *(.ARM.exidx*)
    } > RAM :code

    .data : {
        *(.data .data.*)
    } > RAM :data

    .bss (NOLOAD) : {
        . = ALIGN(4);
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > RAM :data

    __stack_top = ORIGIN(RAM) + LENGTH(RAM);

    ASSERT(__bss_end + 4096 <= __stack_top,
           "Not enough stack space")
}
