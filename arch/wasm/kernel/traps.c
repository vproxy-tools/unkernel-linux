/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * User mode: the "return to user" path of every user task is a loop around
 * kw_run(), which executes arm64 user code until it traps back into the
 * kernel (syscall, page fault, illegal instruction, budget/interrupt).
 */

#include <linux/entry-common.h>
#include <linux/irq-entry-common.h>
#include <linux/nospec.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/debug.h>
#include <linux/signal.h>
#include <linux/syscalls.h>
#include <asm/entry.h>
#include <asm/irq.h>
#include <asm/kw_emu.h>
#include <asm/kwcpu.h>
#include <asm/kwprof.h>
#include <asm/park.h>
#include <asm/syscall.h>
#include <asm/tlbflush.h>
#include <asm/wasm.h>
#ifdef CONFIG_KW_NATIVE
#include <asm/native.h>
#endif
#include "native_user.h"

/*
 * Instructions per slice; timers, host IRQs and the host yield are checked
 * between slices. The slice belongs to the CPU, not to one kw_run() call:
 * it runs on across kernel entries and task switches, and each syscall or
 * page fault is charged KW_ENTRY_COST instructions. Otherwise a loop that
 * keeps entering the kernel never ends a slice, so the timer never fires,
 * nothing is preempted and the host never runs: apt polls dpkg's status
 * pipe with pselect() after EOF until dpkg exits, and dpkg never ran again.
 */
#define KW_SLICE	200000ULL
#define KW_ENTRY_COST	1000ULL
/* Let the host event loop breathe at least this often while user code runs. */
#define KW_YIELD_NS	(20 * NSEC_PER_MSEC)

#ifdef CONFIG_SMP
static DEFINE_PER_CPU(u64, last_yield_ns_pcpu);
#define last_yield_ns (*this_cpu_ptr(&last_yield_ns_pcpu))
#else
static u64 last_yield_ns;
#endif

int show_unhandled_signals = 1;

asmlinkage long sys_ni_syscall(void);

asmlinkage long __wasm_sys_ni_syscall(const struct pt_regs *__unused)
{
	return sys_ni_syscall();
}

void do_syscall(struct pt_regs *regs, void *const *table, unsigned int count)
{
	/* The low 32 bits, as arm64's el0_svc_common() takes an int. */
	long nr = (int)regs->user.x[8];

	regs->orig_x0 = regs->user.x[0];
	regs->syscallno = nr;
	regs->cause = PT_CAUSE_SYSCALL;

	/*
	 * As arm64's el0_svc_common(): x0 keeps the first argument for a
	 * tracer's entry stop, and only a user's syscall(-1) presets -ENOSYS,
	 * since a tracer skips a syscall by setting its number to -1 and x0
	 * to the result.
	 */
	if (nr == NO_SYSCALL)
		regs->user.x[0] = -ENOSYS;

	/* False: skip the call and keep x0 (a tracer or seccomp may have set it). */
	if (syscall_enter_from_user_mode_randomize_stack(regs, &nr) &&
	    nr != NO_SYSCALL) {
		if (nr >= 0 && nr < count) {
			nr = array_index_nospec(nr, count);
			regs->user.x[0] = table[nr] ? ((syscall_t)table[nr])(regs) : -ENOSYS;
		} else {
			regs->user.x[0] = -ENOSYS;
		}
	}

	syscall_exit_to_user_mode(regs);
}

static void do_user_trap(struct pt_regs *regs, int signo, int code,
			 unsigned long addr)
{
	irqentry_enter_from_user_mode(regs);
	local_irq_enable();
	if (show_unhandled_signals && unhandled_signal(current, signo))
		pr_info_ratelimited("%s[%d]: unhandled trap sig=%d pc=%llx addr=%lx insn=%llx\n",
				    current->comm, task_pid_nr(current), signo,
				    regs->user.pc, addr,
				    (unsigned long long)wasm_kw_cpu->ev.insn);
	force_sig_fault(signo, code, (void __user *)addr);
	local_irq_disable();
	irqentry_exit_to_user_mode(regs);
}

static void do_user_fault(struct pt_regs *regs, unsigned long addr,
			  unsigned int access)
{
	regs->badaddr = addr;
	irqentry_enter_from_user_mode(regs);
	local_irq_enable();
	do_user_page_fault(regs, addr, access);
	local_irq_disable();
	irqentry_exit_to_user_mode(regs);
}

static void do_user_interrupt(struct pt_regs *regs)
{
	u64 now = wasm_cpu_clock_get_monotonic();
	bool yield = now - last_yield_ns >= KW_YIELD_NS;

	/*
	 * SMP: every CPU yields to its own host. CPU 0's serves the devices;
	 * the others' event loops run the engine's housekeeping, without
	 * which modules the JIT freed are never collected (finalizers and
	 * the collector's last pass run as tasks there). That can take
	 * milliseconds, so on SMP it comes after the pending interrupts are
	 * taken (an IPI's sender may be waiting), and TLB flushes sent during
	 * it do not wait for it (tlb.c).
	 */
	if (yield && !IS_ENABLED(CONFIG_SMP)) {
		kw_yield_to_host();
		last_yield_ns = wasm_cpu_clock_get_monotonic();
	}

	irqentry_enter_from_user_mode(regs);
	wasm_poll_irqs(regs);
	/* A time sample of user code, which needs task context (prof.c). */
	kw_prof_user_tick();
	irqentry_exit_to_user_mode(regs);

	if (yield && IS_ENABLED(CONFIG_SMP)) {
		kw_yield_to_host();
		last_yield_ns = wasm_cpu_clock_get_monotonic();
	}
}

void __noreturn user_mode_loop(struct pt_regs *regs)
{
	unsigned int ev;

	for (;;) {
		struct kw_cpu *cpu = wasm_kw_cpu;
		u64 prof_rest, step_rest = 0;
		bool prof, step;

#ifdef CONFIG_KW_NATIVE
		if (unlikely(test_thread_flag(TIF_KW_NATIVE))) {
			uk_native_user_loop(regs);
			/* An exec can return on another CPU. Reload wasm_kw_cpu. */
			continue;
		}
		if (unlikely(uk_native_only_enabled())) {
			WARN_ON_ONCE(1);
			force_sig(SIGSYS);
			continue;
		}
#endif
		regs->cause = PT_CAUSE_NONE;

		/*
		 * The exit work is done: the task's whole state is in *regs, and
		 * it can park here (park.c) to resume on a fresh stack.
		 */
		if (unlikely(READ_ONCE(kw_park_users)))
			kw_park_user();

		/*
		 * Each entry to user mode is an exception return, and on arm64
		 * ERET clears the local exclusive monitor (qemu-user does the
		 * same): an STXR after a syscall, a fault, an interrupt or a
		 * task switch fails, whatever the kernel ran meanwhile. This is
		 * the only call of kw_run() and nothing runs in between, so a
		 * task switch, signal delivery or sigreturn need not clear it.
		 */
		kw_clear_reservation(cpu);

		/*
		 * ptrace single-step: one instruction of the slice per kw_run().
		 * With the slice used up nothing runs, and the tick comes first.
		 */
		step = unlikely(test_thread_flag(TIF_SINGLESTEP)) && cpu->budget;
		if (unlikely(step)) {
			step_rest = cpu->budget - 1;
			cpu->budget = 1;
		}

		/* Guest PC sampling (prof.c): may lower the budget to its period's end. */
resume:
		prof = !step && kw_prof_active();
		prof_rest = unlikely(prof) ? kw_prof_enter(cpu) : 0;

		/*
		 * As after ERET, user mode runs with interrupts enabled. On SMP
		 * without taking what is pending here: kw_run() sees it at once
		 * (KW_EV_INTERRUPT), and do_user_interrupt() then takes it on
		 * the way to user mode, where a reschedule is honoured.
		 */
#ifdef CONFIG_SMP
		trace_hardirqs_on();
		kw_irq_flags_set(ARCH_IRQ_ENABLED);
#else
		local_irq_enable();
#endif
		ev = kw_run(cpu, &regs->user);
		local_irq_disable();

		/*
		 * A stop only for an instruction sample: user code goes on, as if
		 * it had not stopped (the exclusive monitor stays).
		 */
		if (unlikely(prof) && kw_prof_leave(cpu, regs, ev, prof_rest))
			goto resume;

		/*
		 * A step that retired its instruction (the budget of 1 used)
		 * traps with pc at the next one, as arm64's software step:
		 * SIGTRAP, TRAP_TRACE. kwemu may also see an interrupt then; it
		 * stays pending for the next kw_run(). A stepped SVC stops at
		 * the syscall's exit instead (SYSCALL_EXIT_TRAP); a fault or a
		 * trap retired nothing.
		 */
		if (unlikely(step)) {
			bool retired = !cpu->budget;

			cpu->budget += step_rest;
			if (retired && (ev == KW_EV_BUDGET || ev == KW_EV_INTERRUPT)) {
				do_user_trap(regs, SIGTRAP, TRAP_TRACE, regs->user.pc);
				continue;
			}
		}

		/* A budget of 0 ends the next kw_run() at once (KW_EV_BUDGET). */
		if (ev == KW_EV_SYSCALL || ev == KW_EV_FAULT)
			cpu->budget -= min(cpu->budget, KW_ENTRY_COST);

		switch (ev) {
		case KW_EV_SYSCALL:
			do_syscall(regs, sys_call_table, NR_syscalls);
			break;
		case KW_EV_FAULT:
			do_user_fault(regs, cpu->ev.addr, cpu->ev.access);
			break;
		case KW_EV_ILLEGAL:
			do_user_trap(regs, SIGILL, ILL_ILLOPC, regs->user.pc);
			break;
		case KW_EV_BREAKPOINT:
			do_user_trap(regs, SIGTRAP, TRAP_BRKPT, regs->user.pc);
			break;
		case KW_EV_MISALIGNED:
			do_user_trap(regs, SIGBUS, BUS_ADRALN, cpu->ev.addr);
			break;
		case KW_EV_BUDGET:
		case KW_EV_INTERRUPT:
			do_user_interrupt(regs);
			wasm_kw_cpu->budget = KW_SLICE;
			break;
		default:
			do_user_trap(regs, SIGILL, ILL_ILLTRP, regs->user.pc);
			break;
		}
	}
}
