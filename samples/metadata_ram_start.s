.syntax unified
.cpu cortex-m4
.thumb

.section .text.start, "ax", %progbits
.global _start
.type _start, %function
.thumb_func

_start:
    cpsid i
    ldr r0, =__stack_top
    mov sp, r0

    @ Test the direct call to second.
    bl second
    cmp r0, #1
    bne fail

    @ Verify the function pointer and call through it.
    ldr r1, =ptr
    ldr r3, [r1]
    ldr r2, =second
    cmp r3, r2
    bne fail
    blx r3
    cmp r0, #1
    bne fail

    @ .Ldone is the bx lr immediately before second.
    ldr r1, =ptr
    ldr r3, [r1, #4]
    ldr r2, =second
    bic r2, r2, #1
    subs r2, #2
    cmp r3, r2
    bne fail

    movs r0, #1
    b metadata_done

fail:
    movs r0, #0

.global metadata_done
metadata_done:
    bkpt #0
    b metadata_done

.size _start, . - _start
.ltorg
