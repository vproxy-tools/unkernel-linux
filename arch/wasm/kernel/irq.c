/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Interrupts. There is no asynchronous delivery: pending "interrupts" (the
 * clockevent expiring, host events such as console input) are polled when
 * user mode traps back into the kernel, in the idle loop and in
 * cond_resched(). On SMP each CPU has a word of pending bits (CPU 0's is
 * wasm_host_irqs, which also gets the host's device bits), IPIs among them,
 * and a CPU also polls it when interrupts are enabled and in cpu_relax()
 * (but not its timer: wait.c, kw_spin_timer()).
 */

#include <linux/irq.h>
#include <linux/irqchip.h>
#include <linux/irq-entry-common.h>
#include <linux/hardirq.h>
#include <linux/interrupt.h>
#include <linux/sched.h>
#include <linux/atomic.h>
#include <linux/export.h>
#ifdef CONFIG_KW_DPDK
#include <linux/moduleparam.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#endif
#include <asm/irq.h>
#include <asm/irq_regs.h>
#include <asm/kwprof.h>
#include <asm/park.h>
#include <asm/time.h>
#ifdef CONFIG_KW_NATIVE
#include <asm/native.h>
#endif
#include <asm/wasm.h>

/*
 * Written by the host (any time the kernel is suspended; on SMP with an
 * atomic OR, since other CPUs set IPI bits in it too).
 *
 * Each CPU's word has 128 bytes to itself (KW_IRQ_WORD_ALIGN): compiled
 * user code polls its word with an atomic load, which JavaScriptCore runs
 * as a read-modify-write, so CPUs whose words share a cache line (128
 * bytes on Apple's cores) would take it from each other at every block.
 */
#define KW_IRQ_WORD_ALIGN	128
u32 wasm_host_irqs __aligned(KW_IRQ_WORD_ALIGN) __section(".data..kw_irq0");
static u8 kw_irq0_pad[KW_IRQ_WORD_ALIGN - sizeof(u32)] __used __section(".data..kw_irq0");

#ifdef CONFIG_SMP
#ifdef CONFIG_KW_NATIVE
struct uk_cpu_irq_state uk_cpu_irqs[NR_CPUS] = {
	[0] = { .flags = ARCH_IRQ_DISABLED, .word = &wasm_host_irqs },
};
EXPORT_SYMBOL(uk_cpu_irqs);
#endif

/* The other CPUs' words (index 0 is unused: CPU 0's is wasm_host_irqs). */
static struct kw_irq_word {
	u32 pending;
#ifdef CONFIG_KW_DPDK
	bool polling;
	atomic64_t first_ipi;
	u64 max_ipi_ns;
#endif
} __aligned(KW_IRQ_WORD_ALIGN) kw_irq_words[NR_CPUS];

u32 *kw_irq_word_of(int cpu)
{
	return cpu ? &kw_irq_words[cpu].pending : &wasm_host_irqs;
}

#ifdef CONFIG_KW_DPDK
/* Only the target writes polling. The final check before every blocking
 * wait pairs with the sender's pending bit followed by a full barrier.
 * A sender that still sees polling set cannot pass an unseen event
 * between that check and FUTEX_WAIT's comparison of the same word.
 */
static bool kw_dpdk_suppress __read_mostly = true;
core_param(kw_dpdk_suppress, kw_dpdk_suppress, bool, 0444);

struct kw_ipi_counts {
	u64 sends, skipped, calls, resched, kicks, stops;
};

static struct kw_ipi_counts ipi_counts[NR_CPUS][NR_CPUS];

bool kw_irq_polling(void)
{
	return READ_ONCE(kw_irq_words[raw_smp_processor_id()].polling);
}

void kw_irq_poll_enter(void)
{
	struct kw_irq_word *w = &kw_irq_words[raw_smp_processor_id()];

	if (!READ_ONCE(w->polling))
		WRITE_ONCE(w->polling, true);
}

void kw_irq_poll_leave(void)
{
	struct kw_irq_word *w = &kw_irq_words[raw_smp_processor_id()];

	if (READ_ONCE(w->polling)) {
		WRITE_ONCE(w->polling, false);
		smp_mb();
	}
}

static int kw_ipi_show(struct seq_file *s, void *unused)
{
	unsigned int i, j;

	for_each_online_cpu(i) {
		struct kw_irq_word *w = &kw_irq_words[i];

		seq_printf(s, "cpu=%u polling=%u max_ipi_ns=%llu\n", i,
			   READ_ONCE(w->polling), READ_ONCE(w->max_ipi_ns));
		for_each_online_cpu(j) {
			struct kw_ipi_counts *c = &ipi_counts[i][j];

			seq_printf(s, "src=%u dst=%u sends=%llu skipped=%llu calls=%llu resched=%llu kicks=%llu stops=%llu\n",
				   i, j, READ_ONCE(c->sends), READ_ONCE(c->skipped),
				   READ_ONCE(c->calls), READ_ONCE(c->resched),
				   READ_ONCE(c->kicks), READ_ONCE(c->stops));
		}
	}
	return 0;
}

static int __init kw_ipi_init(void)
{
	if (uk_dpdk_workers())
		proc_create_single("uk_dpdk_ipi", 0444, NULL, kw_ipi_show);
	return 0;
}
late_initcall(kw_ipi_init);
#endif

void kw_irq_raise(int cpu, u32 bits)
{
	u32 *word = kw_irq_word_of(cpu);

#ifdef CONFIG_KW_DPDK
	if (uk_dpdk_workers()) {
		struct kw_ipi_counts *c = &ipi_counts[raw_smp_processor_id()][cpu];

		c->sends++;
		c->calls += !!(bits & BIT(KW_IPI_CALL_FUNC));
		c->resched += !!(bits & BIT(KW_IPI_RESCHEDULE));
		c->kicks += !!(bits & BIT(KW_IPI_KICK));
		c->stops += !!(bits & BIT(KW_IPI_STOP));
		atomic64_cmpxchg(&kw_irq_words[cpu].first_ipi, 0,
				 wasm_cpu_clock_get_monotonic());
		atomic_or(bits, (atomic_t *)word);
		smp_mb__after_atomic();
		if (kw_dpdk_suppress && !(bits & BIT(KW_IPI_STOP)) &&
		    READ_ONCE(kw_irq_words[cpu].polling)) {
			c->skipped++;
			return;
		}
		uk_futex_wake(word);
		return;
	}
#endif
	atomic_or(bits, (atomic_t *)word);
#ifdef CONFIG_KW_NATIVE
	uk_futex_wake(word);
#else
	/* Ends an idle wait: memory.atomic.wait32 there, Atomics.waitAsync on CPU 0. */
	__builtin_wasm_memory_atomic_notify((int *)word, ~0U);
#endif
}

/*
 * A restored snapshot, on CPU 0 before the others start again: what their
 * words held (a kick at most: a CPU held at the snapshot point takes no
 * other IPI) belonged to the old session. The host clears CPU 0's.
 */
void kw_irq_words_reset(void)
{
	int cpu;

	for (cpu = 1; cpu < NR_CPUS; cpu++)
		WRITE_ONCE(kw_irq_words[cpu].pending, 0);
}

static u32 *kw_this_irq_word(void)
{
#ifdef CONFIG_KW_NATIVE
	return kw_this_irq_word_ptr();
#else
	u32 *word;

	__asm__ volatile("global.get kw_irq_word\n\t"
			 "local.set %0" : "=r"(word));
	return word;
#endif
}
#endif

static void wasm_irq_noop(struct irq_data *data)
{
}

static struct irq_chip wasm_irq_chip = {
	.name		= "wasm",
	.irq_mask	= wasm_irq_noop,
	.irq_unmask	= wasm_irq_noop,
	.flags		= IRQCHIP_SKIP_SET_WAKE,
};

void __init init_IRQ(void)
{
	int irq;

	for (irq = 0; irq < NR_IRQS; ++irq)
		irq_set_chip_and_handler(irq, &wasm_irq_chip, handle_simple_irq);
#ifdef CONFIG_SMP
	/* Each CPU has its own clockevent (time.c). */
	irq_set_percpu_devid(WASM_IRQ_TIMER);
	irq_set_chip_and_handler(WASM_IRQ_TIMER, &wasm_irq_chip,
				 handle_percpu_devid_irq);
#endif
}

long long wasm_timer_timeout(void)
{
	long long expiry = READ_ONCE(wasm_timer_expiry);
	long long now;

	if (expiry < 0)
		return -1;
	now = wasm_cpu_clock_get_monotonic();
	return now >= expiry ? 0 : expiry - now;
}

static u32 wasm_pending_irqs(void)
{
#ifdef CONFIG_SMP
	u32 *word = kw_this_irq_word();
	u32 pending = READ_ONCE(*word);

	if (pending)
		pending = xchg(word, 0);
#ifdef CONFIG_KW_DPDK
	if (pending & KW_IPI_MASK && uk_dpdk_workers()) {
		struct kw_irq_word *w = &kw_irq_words[raw_smp_processor_id()];
		u64 then = atomic64_xchg(&w->first_ipi, 0);

		if (then) {
			u64 elapsed = wasm_cpu_clock_get_monotonic() - then;

			if (elapsed > w->max_ipi_ns)
				WRITE_ONCE(w->max_ipi_ns, elapsed);
		}
	}
#endif
#elif defined(CONFIG_KW_NATIVE)
	u32 pending = xchg(&wasm_host_irqs, 0);
#else
	u32 pending = READ_ONCE(wasm_host_irqs);

	if (pending)
		WRITE_ONCE(wasm_host_irqs, 0);
#endif
	if (wasm_timer_timeout() == 0) {
		WRITE_ONCE(wasm_timer_expiry, -1);
		pending |= 1U << WASM_IRQ_TIMER;
	}
	return pending;
}

/* Caller did irqentry_enter*(): we are "in the interrupt" with irqs off. */
void wasm_poll_irqs(struct pt_regs *regs)
{
	struct pt_regs *old_regs;
	u32 pending = wasm_pending_irqs();
	int irq;

	if (!pending)
		return;

	irq_enter_rcu();
	old_regs = set_irq_regs(regs);
#ifdef CONFIG_SMP
	if (pending & KW_IPI_MASK)
		kw_handle_ipis(pending & KW_IPI_MASK);
	pending &= ~KW_IPI_MASK;
#endif
	if (pending & BIT(WASM_IRQ_PROFILE)) {
		kw_prof_tick(regs);
		pending &= ~BIT(WASM_IRQ_PROFILE);
	}
	for (irq = 0; pending; irq++, pending >>= 1)
		if (pending & 1)
			generic_handle_irq(irq);
	set_irq_regs(old_regs);
	irq_exit_rcu();
}

/* Calls of cond_resched() per poll: reading the clock is a host call. */
#define KW_RESCHED_POLL		128

static DEFINE_PER_CPU(unsigned int, kw_resched_calls);

static bool kw_irq_due(void)
{
#ifdef CONFIG_SMP
	if (kw_irq_pending())
		return true;
#else
	if (READ_ONCE(wasm_host_irqs))
		return true;
#endif
	return wasm_timer_timeout() == 0;
}

/* Out of line, so that a call that does not poll does not clear a pt_regs. */
static noinline void kw_resched_take_irqs(void)
{
	struct pt_regs regs = { .kernel = 1, .irqflags = ARCH_IRQ_ENABLED,
				.cause = PT_CAUSE_NONE };
	irqentry_state_t state;

	/* The handlers expect interrupts off. */
	raw_local_irq_disable();
	state = irqentry_enter(&regs);
	wasm_poll_irqs(&regs);
	irqentry_exit(&regs, state);
	raw_local_irq_enable();
}

/*
 * __cond_resched(), before it looks at need_resched: take what is pending,
 * as an interrupt arriving here. A loop that stays in the kernel would
 * otherwise never see the tick that sets need_resched, so that its
 * cond_resched() never let another task run. Direct reclaim is such a loop:
 * once the OOM killer has a victim, the allocator retries until the victim
 * has exited, and the victim needs the CPU for that (on SMP too, if it must
 * run on this one; and the OOM reaper a timer).
 */
void kw_cond_resched_poll(void)
{
	if (likely(raw_cpu_inc_return(kw_resched_calls) % KW_RESCHED_POLL) ||
	    irqs_disabled() || in_interrupt())
		return;
	if (kw_irq_due())
		kw_resched_take_irqs();
}

/* Called with interrupts disabled; the generic idle loop re-enables them. */
void arch_cpu_idle(void)
{
	struct pt_regs regs = { .kernel = 1, .irqflags = ARCH_IRQ_ENABLED,
				.cause = PT_CAUSE_NONE };
	irqentry_state_t state;
	long long timeout = wasm_timer_timeout();

	/*
	 * Every other task is parked (park.c). Nothing is runnable, and with
	 * interrupts off nothing can become so: this is the consistent point.
	 * SMP: once CPU 0 holds every other CPU here (park.c, the rendezvous).
	 */
	if (unlikely(READ_ONCE(kw_park_final))) {
#ifdef CONFIG_SMP
		if (kw_park_rendezvous())
			return;
		/* Held for a while, perhaps: the timer may be due by now. */
		timeout = wasm_timer_timeout();
		if (timeout < 0 || timeout > KW_PARK_POLL_NS)
			timeout = KW_PARK_POLL_NS;
#else
		state = irqentry_enter(&regs);
		kw_park_idle();
		irqentry_exit(&regs, state);
		return;
#endif
	}

#ifdef CONFIG_SMP
#ifdef CONFIG_ARCH_TASKS_STAY_ON_CPU
	/* Stacks of tasks that moved away: dropped before this CPU sleeps. */
	kw_stack_drain();
#endif
	if (!kw_irq_pending() && timeout != 0) {
		if (smp_processor_id() == 0)
			wasm_idle(timeout);	/* the host's devices may wake it too */
		else
#ifdef CONFIG_KW_NATIVE
			uk_futex_wait(kw_this_irq_word(), 0, timeout);
#else
			/* Until an IPI (kw_irq_raise()) or the timer; no JSPI needed. */
			__builtin_wasm_memory_atomic_wait32((int *)kw_this_irq_word(),
							    0, timeout);
#endif
	}
#else
	if (!READ_ONCE(wasm_host_irqs) && timeout != 0)
		wasm_idle(timeout);
#endif

	state = irqentry_enter(&regs);
	wasm_poll_irqs(&regs);
	irqentry_exit(&regs, state);
}

#ifdef CONFIG_SMP
/*
 * arch_local_irq_restore() is enabling interrupts and something is pending:
 * take it first, as an interrupt arriving right after the enable, with
 * interrupts still off while the handlers run.
 */
void kw_irq_enable_pending(void)
{
	struct pt_regs regs = { .kernel = 1, .irqflags = ARCH_IRQ_ENABLED,
				.cause = PT_CAUSE_NONE };
	irqentry_state_t state;

	do {
		state = irqentry_enter(&regs);
		wasm_poll_irqs(&regs);
		irqentry_exit(&regs, state);
	} while (kw_irq_pending());
	kw_irq_flags_set(ARCH_IRQ_ENABLED);
}

void kw_cpu_relax(void)
{
	unsigned int pending = kw_irq_pending();

	if (likely(!pending)) {
#if defined(CONFIG_KW_NATIVE) && defined(__aarch64__)
		__asm__ volatile("yield" ::: "memory");
#elif defined(CONFIG_KW_NATIVE)
		__asm__ volatile("pause" ::: "memory");
#endif
		return;
	}
	if (arch_local_save_flags() == ARCH_IRQ_ENABLED) {
		kw_irq_flags_set(ARCH_IRQ_DISABLED);
		kw_irq_enable_pending();
	} else if (pending & BIT(KW_IPI_STOP)) {
		/*
		 * A panic elsewhere, or the session ended on another CPU (its
		 * host raises this on CPU 0): the CPU this one spins for may
		 * never answer. Stop, so that CPU 0's host can take the exit.
		 */
		kw_handle_ipis(BIT(KW_IPI_STOP));
	}
}
EXPORT_SYMBOL(kw_cpu_relax);
#endif
