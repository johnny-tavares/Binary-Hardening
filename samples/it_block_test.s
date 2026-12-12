.syntax unified
.cpu cortex-m4
.thumb
.text

.global initialise_benchmark
.type initialise_benchmark, %function
.thumb_func
initialise_benchmark:
    movw r1, #:lower16:it_result
    movt r1, #:upper16:it_result
    movs r0, #0
    str r0, [r1]
    bx lr
.size initialise_benchmark, . - initialise_benchmark

.global benchmark
.type benchmark, %function
.thumb_func
benchmark:
    push {r4, lr}
    movs r0, #0
    bl .Ltest
    cmp r0, #1
    bne .Lrecord
    movs r0, #1
    bl .Ltest
.Lrecord:
    movw r1, #:lower16:it_result
    movt r1, #:upper16:it_result
    str r0, [r1]
    pop {r4, pc}
.size benchmark, . - benchmark

// Run both sides of an ITTEE block. The following IT + branch checks
// that the conditional stores and moves did not modify the CMP flags.
.type .Ltest, %function
.thumb_func
.Ltest:
    sub sp, #8
    movs r1, #0
    str r1, [sp]
    str r1, [sp, #4]
    movs r1, #11
    movs r2, #22
    cmp r0, #0
    ittee eq
    streq r1, [sp]
    moveq r3, #33
    strne r2, [sp, #4]
    movne r3, #44
    it eq
    beq .Lzero

    // False condition: first store skipped, second store executed.
    cmp r3, #44
    bne .Lfail
    ldr r1, [sp]
    cmp r1, #0
    bne .Lfail
    ldr r1, [sp, #4]
    cmp r1, #22
    bne .Lfail
    b .Lpass

.Lzero:
    // True condition: first store executed, second store skipped.
    cmp r3, #33
    bne .Lfail
    ldr r1, [sp]
    cmp r1, #11
    bne .Lfail
    ldr r1, [sp, #4]
    cmp r1, #0
    bne .Lfail
.Lpass:
    movs r0, #1
    b .Ldone
.Lfail:
    movs r0, #0
.Ldone:
    add sp, #8
    bx lr
.size .Ltest, . - .Ltest

.global verify_benchmark
.type verify_benchmark, %function
.thumb_func
verify_benchmark:
    movw r1, #:lower16:it_result
    movt r1, #:upper16:it_result
    ldr r0, [r1]
    bx lr
.size verify_benchmark, . - verify_benchmark

.bss
.balign 4
.type it_result, %object
it_result:
    .space 4
.size it_result, . - it_result
