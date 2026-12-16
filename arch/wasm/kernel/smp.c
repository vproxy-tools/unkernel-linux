// SPDX-License-Identifier: GPL-2.0-only
/*
 * SMP: one instance of the kernel module per CPU, each in its own host
 * thread, all on one shared memory. CPU 0 boots as on UP; __cpu_up() asks
 * the host for another instance (wasm_cpu_start()), which enters at
 * kw_secondary_entry (entry.S) with the CPU's idle task.
 *
 * IPIs are bits in the target's word of pending interrupts (irq.c,
 * kw_irq_raise()), taken at its next poll point: a user slice end (kwemu
 * polls the word every block), idle (where the sender's notify wakes it),
 * an interrupt enable, or cpu_relax().
 *
 * A task's wasm stack lives in the thread of the CPU that started it, so
 * the task is held there (migration-disabled from its first run,
 * ARCH_TASKS_STAY_ON_CPU) except where the stack can be dropped: a user
 * task at the reschedule on its way to user mode, a kthread at a restart
 * point. Moved, it starts on a fresh stack (process.c).
 */

#include <linux/cpu.h>
#include <linux/delay.h>
#include <linux/interrupt.h>
#include <linux/memblock.h>
#include <linux/sched/mm.h>
#include <linux/sched/task_stack.h>
#include <linux/smp.h>
#include <linux/workqueue.h>
#include <asm/irq.h>
#include <asm/kwcpu.h>
#include <asm/park.h>
#include <asm/time.h>
#ifdef CONFIG_KW_NATIVE
#include <asm/native.h>
#endif
#include <asm/wasm.h>

static DECLARE_COMPLETION(cpu_running);

void __init kw_smp_init_cpus(void)
{
	int n = min_t(int, wasm_cpu_count(), nr_cpu_ids), cpu;

	for (cpu = 1; cpu < n; cpu++) {
		/* kwemu's state (KW_CPU_SIZE, 9 MiB) for each further CPU. */
		kw_cpus[cpu] = memblock_alloc_raw(KW_CPU_SIZE, SMP_CACHE_BYTES);
		if (!kw_cpus[cpu]) {
			pr_warn("smp: no memory for CPU%d's kwemu state\n", cpu);
			break;
		}
		set_cpu_possible(cpu, true);
		set_cpu_present(cpu, true);
	}
}

void __init smp_prepare_cpus(unsigned int max_cpus)
{
}

void __init smp_cpus_done(unsigned int max_cpus)
{
}

int __cpu_up(unsigned int cpu, struct task_struct *tidle)
{
	int ret;

	tidle->thread_info.cpu = cpu;
	ret = wasm_cpu_start(cpu, tidle);
	if (ret) {
		pr_crit("CPU%u: the host cannot start it (%d)\n", cpu, ret);
		return ret;
	}
	/* The host starts a thread and instantiates the module: give it time. */
	wait_for_completion_timeout(&cpu_running, secs_to_jiffies(30));
	if (!cpu_online(cpu)) {
		pr_crit("CPU%u: failed to come online\n", cpu);
		return -EIO;
	}
	return 0;
}

#ifndef CONFIG_KW_NATIVE
static void kw_irq_word_set(u32 *word)
{
	__asm__ volatile("local.get %0\n\t"
			 "global.set kw_irq_word" : : "r"(word) : "memory");
}
#endif

asmlinkage void __noreturn kw_secondary_start(void)
{
	unsigned int cpu = smp_processor_id();
	struct mm_struct *mm = &init_mm;

#ifndef CONFIG_KW_NATIVE
	kw_irq_word_set(kw_irq_word_of(cpu));
#endif
	/* The idle task runs on this, the thread's first stack. */
	current_thread_info()->flags &= ~_TIF_NEVER_RUN;
	current->thread.stack_cpu = cpu;
	kw_cpu_start();

	mmgrab(mm);
	current->active_mm = mm;

	notify_cpu_starting(cpu);
	kw_timer_start_cpu();
	set_cpu_online(cpu, true);
	complete(&cpu_running);

	local_irq_enable();
	cpu_startup_entry(CPUHP_AP_ONLINE_IDLE);
}

#ifdef CONFIG_KW_PARK
/*
 * kw_secondary_resume (entry.S): this CPU of a restored snapshot, in a new
 * instance in a new thread. Everything the bring-up set up is in the saved
 * memory (online, its clockevent, its kwemu's ISA and page table, the idle
 * task's mm); only what lives in the instance is new: the kw_irq_word
 * global, and kwemu's compiled and decoded code (kw_host_reset()). Its
 * idle task was held in the park rendezvous; park.c restarts it.
 */
asmlinkage void __noreturn kw_secondary_restart(void)
{
	unsigned int cpu = smp_processor_id();

	kw_irq_word_set(kw_irq_word_of(cpu));
	kw_host_reset(wasm_kw_cpu);
	kw_park_cpu_resume(cpu);
}
#endif

void arch_smp_send_reschedule(int cpu)
{
	kw_irq_raise(cpu, BIT(KW_IPI_RESCHEDULE));
}

void arch_send_call_function_single_ipi(int cpu)
{
	kw_irq_raise(cpu, BIT(KW_IPI_CALL_FUNC));
}

void arch_send_call_function_ipi_mask(const struct cpumask *mask)
{
	int cpu;

	for_each_cpu(cpu, mask)
		kw_irq_raise(cpu, BIT(KW_IPI_CALL_FUNC));
}

static void __noreturn kw_ipi_stop(void)
{
	static u32 never;

	set_cpu_online(smp_processor_id(), false);
	local_irq_disable();
	for (;;) {
		/*
		 * CPU 0 suspends instead of blocking its thread: the host
		 * there still has to take the exit (a panic) from the CPU that
		 * stopped it. Its idle wait ends as soon as its word of pending
		 * interrupts is not 0, so clear the word first: a stop bit left
		 * there (taken in cpu_relax(), or raised again by a CPU whose
		 * session ended) would end every wait at once, and the host,
		 * resuming CPU 0 without end, would never get to that exit.
		 */
		if (smp_processor_id() == 0) {
			xchg(kw_irq_word_of(0), 0);
			wasm_idle(-1);
		} else
#ifdef CONFIG_KW_NATIVE
			uk_futex_wait(&never, 0, -1);
#else
			__builtin_wasm_memory_atomic_wait32((int *)&never, 0, -1);
#endif
	}
}

void kw_handle_ipis(u32 bits)
{
	if (bits & BIT(KW_IPI_RESCHEDULE))
		scheduler_ipi();
	if (bits & BIT(KW_IPI_CALL_FUNC))
		generic_smp_call_function_interrupt();
	if (bits & BIT(KW_IPI_STOP))
		kw_ipi_stop();
}

long kw_host_call(long (*fn)(void *), void *arg)
{
	might_sleep();
#ifdef CONFIG_ARCH_TASKS_STAY_ON_CPU
	/* A task in the kernel stays on its CPU (ARCH_TASKS_STAY_ON_CPU). */
	if (!raw_smp_processor_id())
		return fn(arg);
#else
	if (!raw_smp_processor_id()) {
		long ret;

		migrate_disable();
		if (!raw_smp_processor_id()) {
			ret = fn(arg);
			migrate_enable();
			return ret;
		}
		migrate_enable();
	}
#endif
	return work_on_cpu(0, fn, arg);
}

void smp_send_stop(void)
{
	unsigned long timeout = USEC_PER_SEC;
	int cpu;

	if (num_online_cpus() > 1) {
		for_each_online_cpu(cpu)
			if (cpu != smp_processor_id())
				kw_irq_raise(cpu, BIT(KW_IPI_STOP));
	}
	/* Up to one second for the others to take it. */
	while (num_online_cpus() > 1 && timeout--)
		udelay(1);
	if (num_online_cpus() > 1)
		pr_warn("smp: failed to stop secondary CPUs %*pbl\n",
			cpumask_pr_args(cpu_online_mask));
}
