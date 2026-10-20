typedef unsigned int u32;

#define NOINLINE __attribute__((noinline))

/*
 * Easy case:
 * Hopefully becomes something like
 *
 *   str r1, [r0, #4]
 *
 * which may directly map to STRT.
 */
NOINLINE
void simple_store(volatile u32 *p, u32 value)
{
    p[1] = value;
}

/*
 * Register-offset case:
 *
 * Possibly something like
 *
 *   str r2, [r0, r1, lsl #2]
 *
 * This is interesting because STRT does not have the
 * same flexible register-offset addressing mode.
 */
NOINLINE
void indexed_store(volatile u32 *p, u32 index, u32 value)
{
    p[index] = value;
}

/*
 * Large immediate:
 *
 * 100 * sizeof(u32) = 400 bytes.
 *
 * Normal STR can encode cases that STRT's small immediate
 * form cannot directly represent.
 */
NOINLINE
void large_offset_store(volatile u32 *p, u32 value)
{
    p[100] = value;
}

/*
 * Force a non-leaf function to look at
 * LR saving / function prologue / function return.
 */
NOINLINE
u32 callee(u32 x)
{
    return x * 3 + 1;
}

NOINLINE
u32 call_and_store(volatile u32 *p, u32 x)
{
    u32 y = callee(x);
    p[0] = y;
    return y;
}

/*
 * Force some actual stack usage.
 *
 * volatile stops LLVM from optimizing the array away.
 */
NOINLINE
u32 stack_frame(u32 a, u32 b, u32 c, u32 d)
{
    volatile u32 tmp[8];

    tmp[0] = a;
    tmp[1] = b;
    tmp[2] = c;
    tmp[3] = d;

    return tmp[0] + tmp[1] + tmp[2] + tmp[3];
}
