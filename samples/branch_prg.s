.syntax unified
.thumb
.global test
.type test, %function

test:
    movs r0, #3

loop:
    subs r0, #1
    beq done

    nop
    b loop

done:
    bx lr
