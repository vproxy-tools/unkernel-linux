/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#include <asm/asm-offsets.h>

	.section .init.text,"ax"
	.globl _start
_start:
	/* Keep x0 (boot info) intact. The loader stack can be recycled. */
	adrp	x1, init_stack
	add	x1, x1, :lo12:init_stack
	adrp	x2, init_task
	add	x2, x2, :lo12:init_task
	str	x2, [x1, #8]
	str	wzr, [x1, #24]
	mov	x2, #THREAD_STACK_START
	add	x2, x1, x2
	mov	sp, x2
	add	x1, x1, #32
	mov	x3, #0xa5a5
	movk	x3, #0xa5a5, lsl #16
	orr	x3, x3, x3, lsl #32
1:	stp	x3, x3, [x1], #16
	cmp	x1, x2
	b.lo	1b
	bl	uk_start
	brk	#0

	.text
	.globl wasm_arch_switch
wasm_arch_switch:
	/* AAPCS64 non-volatile state. x0 = prev is also the return value. */
	stp	d8, d9, [sp, #-160]!
	stp	d10, d11, [sp, #16]
	stp	d12, d13, [sp, #32]
	stp	d14, d15, [sp, #48]
	stp	x19, x20, [sp, #64]
	stp	x21, x22, [sp, #80]
	stp	x23, x24, [sp, #96]
	stp	x25, x26, [sp, #112]
	stp	x27, x28, [sp, #128]
	stp	x29, x30, [sp, #144]
	mov	x2, sp
	str	x2, [x0, #TASK_SP]
	ldr	x3, [x1, #TASK_SP]
#ifdef CONFIG_SMP
	/* Tasks migrate. Carry this CPU's id to the incoming stack. */
	adrp	x5, uk_phys_base
	ldr	x5, [x5, :lo12:uk_phys_base]
	sub	x2, x2, x5
	and	x2, x2, #-_THREAD_SIZE
	add	x2, x2, x5
	ldr	w4, [x2, #24]
	sub	x2, x3, x5
	and	x2, x2, #-_THREAD_SIZE
	add	x2, x2, x5
	str	w4, [x2, #24]
#else
	adrp	x2, uk_boot_cpu
	str	x1, [x2, :lo12:uk_boot_cpu]
#endif
	mov	sp, x3
	ldp	x29, x30, [sp, #144]
	ldp	x27, x28, [sp, #128]
	ldp	x25, x26, [sp, #112]
	ldp	x23, x24, [sp, #96]
	ldp	x21, x22, [sp, #80]
	ldp	x19, x20, [sp, #64]
	ldp	d14, d15, [sp, #48]
	ldp	d12, d13, [sp, #32]
	ldp	d10, d11, [sp, #16]
	ldp	d8, d9, [sp], #160
	ret

	.globl ret_from_fork_asm
ret_from_fork_asm:
	bl	__ret_from_fork
	brk	#0

#ifdef CONFIG_SMP
	.globl kw_secondary_entry
kw_secondary_entry:
	b	kw_secondary_start
#endif
