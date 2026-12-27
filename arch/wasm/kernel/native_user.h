/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _WASM_KERNEL_NATIVE_USER_H
#define _WASM_KERNEL_NATIVE_USER_H

struct pt_regs;
void do_syscall(struct pt_regs *regs, void *const *table, unsigned int count);

#ifdef CONFIG_KW_NATIVE
/* Private arch flag following TIF_SINGLESTEP. Inherited by native threads. */
#define TIF_KW_NATIVE	19

void __init uk_native_reserve(void);
void __init uk_native_reserve_pool(unsigned int cpus);
s64 uk_native_host(u32 kind, u64 gpa, u64 len, u32 policy);
void uk_native_user_loop(struct pt_regs *regs);
#endif

#endif
