.syntax unified
.cpu cortex-m4
.thumb
.text
.global first
.type first,%function
.thumb_func
first:
.fnstart
    movs r0,#1
    b .Ldone
    nop
.Ldone:
    bx lr
.cantunwind
.fnend
.size first, .-first
.global second
.type second,%function
.thumb_func
second:
.fnstart
    push {lr}
    bl first
    pop {pc}
.cantunwind
.fnend
.size second, .-second
.data
.balign 8
.global ptr
ptr:
    .word second
    .word .Ldone
