/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _ASM_WASM_IRQFLAGS_H
#define _ASM_WASM_IRQFLAGS_H

/*
 * "Interrupts" (timer expiry, host events, IPIs) are only taken at
 * well-defined poll points, so the irq state is just a flag.
 */
#define ARCH_IRQ_DISABLED	0
#define ARCH_IRQ_ENABLED	1

#ifndef __ASSEMBLER__
#ifndef CONFIG_SMP
/* Uniprocessor: the flag is in memory, and nothing polls on enable. */
extern unsigned long wasm_irq_flags;

#define arch_local_save_flags arch_local_save_flags
static inline unsigned long arch_local_save_flags(void)
{
	return *(volatile unsigned long *)&wasm_irq_flags;
}

#define arch_local_irq_restore arch_local_irq_restore
static inline void arch_local_irq_restore(unsigned long flags)
{
	*(volatile unsigned long *)&wasm_irq_flags = flags;
}
#else
#ifdef CONFIG_KW_NATIVE
/*
 * Native SMP: per-CPU IRQ flag and pending-word pointer indexed by the
 * current CPU id stored at stack bottom + 24 (switch.S). Cache-line padded
 * to avoid false sharing across CPUs.
 */
struct uk_cpu_irq_state {
	unsigned long flags;
	unsigned int *word;
} __attribute__((aligned(128)));

extern struct uk_cpu_irq_state uk_cpu_irqs[];

static __always_inline unsigned int uk_raw_cpu(void)
{
	extern unsigned long uk_phys_base;
	unsigned long sp;

#ifdef __aarch64__
	__asm__ volatile("mov %0, sp" : "=r"(sp));
#else
	__asm__ volatile("movq %%rsp, %0" : "=r"(sp));
#endif
	sp = uk_phys_base + ((sp - uk_phys_base) & ~((1UL << 16) - 1UL));
	return *(unsigned int *)(sp + 24);
}

#define arch_local_save_flags arch_local_save_flags
static __always_inline unsigned long arch_local_save_flags(void)
{
	return *(const volatile unsigned long *)&uk_cpu_irqs[uk_raw_cpu()].flags;
}

static __always_inline void kw_irq_flags_set(unsigned long flags)
{
	*(volatile unsigned long *)&uk_cpu_irqs[uk_raw_cpu()].flags = flags;
	__asm__ volatile("" ::: "memory");
}

static __always_inline unsigned int *kw_this_irq_word_ptr(void)
{
	return uk_cpu_irqs[uk_raw_cpu()].word;
}

static __always_inline unsigned int kw_irq_pending(void)
{
	return *(const volatile unsigned int *)kw_this_irq_word_ptr();
}
#else
#include <asm/asm.h>

/*
 * SMP: the flag is a wasm global of the CPU's instance (entry.S), and so is
 * the address of the CPU's word of pending interrupts (asm/irq.h). Another
 * CPU waiting for an IPI to be handled (a TLB shootdown, a function call)
 * needs this CPU to poll, so enabling interrupts delivers what is pending,
 * as hardware would (kw_irq_enable_pending(), irq.c).
 */
__ASM_DECL(kw_irq_flags, "i32")
__ASM_DECL(kw_irq_word, iLONG)

#define arch_local_save_flags arch_local_save_flags
static __always_inline unsigned long arch_local_save_flags(void)
{
	unsigned int flags;

	__asm__ volatile("global.get kw_irq_flags\n\t"
			 "local.set %0" : "=r"(flags));
	return flags;
}

static __always_inline void kw_irq_flags_set(unsigned long flags)
{
	__asm__ volatile("local.get %0\n\t"
			 "global.set kw_irq_flags" : : "r"((unsigned int)flags) : "memory");
}

/* This CPU's word of pending interrupts and IPIs (non-zero: something to take). */
static __always_inline unsigned int kw_irq_pending(void)
{
	const volatile unsigned int *word;

	__asm__ volatile("global.get kw_irq_word\n\t"
			 "local.set %0" : "=r"(word));
	return *word;
}
#endif /* CONFIG_KW_NATIVE */

void kw_irq_enable_pending(void);

#define arch_local_irq_restore arch_local_irq_restore
static __always_inline void arch_local_irq_restore(unsigned long flags)
{
	if (flags == ARCH_IRQ_ENABLED && unlikely(kw_irq_pending()))
		kw_irq_enable_pending();
	else
		kw_irq_flags_set(flags);
}

#define arch_local_irq_save arch_local_irq_save
static __always_inline unsigned long arch_local_irq_save(void)
{
	unsigned long flags = arch_local_save_flags();

	kw_irq_flags_set(ARCH_IRQ_DISABLED);
	return flags;
}

#define arch_local_irq_disable arch_local_irq_disable
static __always_inline void arch_local_irq_disable(void)
{
	kw_irq_flags_set(ARCH_IRQ_DISABLED);
}
#endif /* CONFIG_SMP */
#endif /* !__ASSEMBLER__ */

#include <asm-generic/irqflags.h>

#endif /* _ASM_WASM_IRQFLAGS_H */
