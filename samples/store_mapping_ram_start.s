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
    ldr r0, =test_buffer
    bl store_test
    cmp r0, #1
    bne fail

    @ Check all non-overlapping stores in the buffer.
    ldr r1, =test_buffer
    ldr r2, [r1, #12]
    cmp r2, #0x5a
    bne fail
    ldrb r2, [r1, #3]
    cmp r2, #0x5a
    bne fail
    ldrh r2, [r1, #6]
    cmp r2, #0x5a
    bne fail
    ldr r2, [r1, #16]
    cmp r2, #0x5a
    bne fail
    ldrb r2, [r1, #20]
    cmp r2, #0x5a
    bne fail
    ldrh r2, [r1, #24]
    cmp r2, #0x5a
    bne fail
    ldr.w r2, [r1, #256]
    cmp r2, #0x5a
    bne fail

    @ Verify embedded bytes, a local-label relocation and a function pointer.
    ldr r1, =embedded_words
    ldr r2, [r1]
    ldr r3, =0x12345678
    cmp r2, r3
    bne fail
    ldr r2, [r1, #4]
    adds r3, r1, #16
    cmp r2, r3
    bne fail
    ldr r2, [r1, #8]
    ldr r3, =store_test
    cmp r2, r3
    bne fail
    ldr r2, [r1, #12]
    ldr r3, =0x44332211
    cmp r2, r3
    bne fail
    ldr r2, =data_ptr
    ldr r2, [r2]
    adds r1, #1
    cmp r2, r1
    bne fail
    movs r0, #1
    b store_mapping_done
fail:
    movs r0, #0
.global store_mapping_done
store_mapping_done:
    bkpt #0
    b store_mapping_done
.size _start, .-_start
.ltorg

.bss
.balign 4
test_buffer:
    .space 260
