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

    ldr r0, =__bss_start
    ldr r1, =__bss_end
    movs r2, #0

1:
    cmp r0, r1
    bhs 2f
    str r2, [r0], #4
    b 1b

2:
    bl initialise_benchmark
    bl benchmark
    bl verify_benchmark

.global benchmark_done

benchmark_done:
    bkpt #0
    b benchmark_done

.size _start, . - _start
.ltorg

.section .text.memcpy, "ax", %progbits
.global memcpy
.global __aeabi_memcpy
.global __aeabi_memcpy4
.global __aeabi_memcpy8
.type memcpy, %function
.thumb_func

memcpy:
    mov r3, r0

3:
    cbz r2, 4f
    ldrb r12, [r1], #1
    strb r12, [r3], #1
    subs r2, #1
    b 3b

4:
    bx lr

.size memcpy, . - memcpy
.thumb_set __aeabi_memcpy, memcpy
.thumb_set __aeabi_memcpy4, memcpy
.thumb_set __aeabi_memcpy8, memcpy
