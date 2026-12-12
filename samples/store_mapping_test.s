.syntax unified
.cpu cortex-m4
.thumb
.text
.balign 4
.global store_test
.type store_test, %function
.thumb_func
store_test:
    sub sp, #16
    movs r1, #0x5a

    @ All seven supported immediate-offset forms.
    str r1, [r0, #12]
    strb r1, [r0, #3]
    strh r1, [r0, #6]
    str r1, [sp, #8]
    str.w r1, [r0, #16]
    strb.w r1, [r0, #20]
    strh.w r1, [r0, #24]

    @ Leave these untouched: out-of-range and multi-register stores.
    str.w r1, [r0, #256]
    push {r1, lr}
    pop {r1, lr}
    b .Lafter

    @ Embedded data: the assembler emits $d here, then $t at .Lafter.
    .balign 4
.global embedded_words
.type embedded_words, %object
embedded_words:
    .word 0x12345678
    .word .Lafter
    .word store_test
    .byte 0x11, 0x22, 0x33, 0x44
.size embedded_words, .-embedded_words
.Lafter:
    ldr r2, [sp, #8]
    add sp, #16
    cmp r2, r1
    bne .Lfail
    movs r0, #1
    bx lr
.Lfail:
    movs r0, #0
    bx lr
.size store_test, .-store_test

.data
.balign 4
.global data_ptr
.type data_ptr, %object
data_ptr:
    .word embedded_words + 1
.size data_ptr, .-data_ptr
