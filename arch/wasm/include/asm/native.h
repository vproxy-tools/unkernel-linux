/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _ASM_WASM_NATIVE_H
#define _ASM_WASM_NATIVE_H

#include <linux/bug.h>
#include <asm/page.h>

struct task_struct;
void uk_prepare_stack(struct task_struct *task);
void uk_check_stack(struct task_struct *task);

static inline void *uk_gpa_to_ptr(unsigned long gpa, unsigned long len)
{
	if (!gpa && !len)
		return NULL;
	BUG_ON(gpa < memory_start || gpa >= memory_end || len > memory_end - gpa);
	return __va(gpa);
}

static inline u32 uk_ptr_to_gpa(const void *p, unsigned long len)
{
	if (!p && !len)
		return 0;
	BUG_ON(!virt_addr_valid(p) || len > memory_end - __pa(p));
	return __pa(p);
}

#endif
