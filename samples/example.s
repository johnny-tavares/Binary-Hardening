.syntax unified
.thumb
.global foo
.type foo,%function

foo:
    push {r4, lr}
    str r0, [r1, #4]
    pop {r4, pc}
