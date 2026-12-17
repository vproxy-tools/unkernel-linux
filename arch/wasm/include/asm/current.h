/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _ASM_WASM_CURRENT_H
#define _ASM_WASM_CURRENT_H

#ifndef __ASSEMBLER__

#include <linux/linkage.h>
#include <asm/asm.h>
#include <asm/thread_info.h>

struct task_struct;

#ifdef CONFIG_KW_NATIVE
#ifdef CONFIG_SMP
static __always_inline struct task_struct *get_current(void)
{
	extern unsigned long uk_phys_base;
	unsigned long sp;

#ifdef __aarch64__
	__asm__ volatile("mov %0, sp" : "=r"(sp));
#else
	__asm__ volatile("movq %%rsp, %0" : "=r"(sp));
#endif
	sp = uk_phys_base + ((sp - uk_phys_base) & ~(THREAD_SIZE - 1UL));
	return *(struct task_struct **)(sp + 8);
}
#else
extern struct task_struct *uk_boot_cpu;
#define get_current() (uk_boot_cpu)
#endif
#else
static __always_inline struct task_struct *get_current(void)
{
	struct task_struct *current_task;

	__asm__ ("global.get current					\n\t"
		 "local.set %0						\n\t"
		 : "=r"(current_task));

	return current_task;
}

#endif
#define current (get_current())

#endif /* !__ASSEMBLER__ */

#endif /* _ASM_WASM_CURRENT_H */
