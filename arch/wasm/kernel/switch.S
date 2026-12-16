/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#include <asm/asm-offsets.h>

	.section .init.text,"ax"
	.globl _start
_start:
	/* Leave the loader stack before memblock can recycle it. */
	leaq init_stack+THREAD_STACK_START(%rip), %rsp
	movq %rdi, %rdx
	leaq init_stack+32(%rip), %rdi
	movl $((THREAD_STACK_START - 32) / 8), %ecx
	movabsq $0xa5a5a5a5a5a5a5a5, %rax
	rep stosq
	movq %rdx, %rdi
	call uk_start
	ud2

	.text
	.globl wasm_arch_switch
wasm_arch_switch:
	pushq %rbp
	pushq %rbx
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	movq %rsp, TASK_SP(%rdi)
	movq %rsi, uk_boot_cpu(%rip)
	movq TASK_SP(%rsi), %rsp
	movq %rdi, %rax
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbx
	popq %rbp
	ret

	.globl ret_from_fork_asm
ret_from_fork_asm:
	/* %rdi still names prev. The new stack ends just below pt_regs. */
	call __ret_from_fork
	ud2
