/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#include <linux/init.h>
#include <linux/types.h>
#include <linux/initrd.h>
#include <linux/memblock.h>
#include <linux/random.h>
#include <linux/sched/task_stack.h>
#include <linux/start_kernel.h>
#include <asm/kwprof.h>
#include <asm/native.h>
#include <asm/random.h>
#include <asm/wasm.h>
#include <uk_runtime_abi.h>

static const struct {
	u32 namesz, descsz, type;
	char name[12];
	struct uk_image_info info;
} image_note __used __aligned(4) __section(".note.unkernel") = {
	sizeof(UK_ELF_NOTE_NAME), sizeof(struct uk_image_info), UK_ELF_NOTE_TYPE_INFO,
	UK_ELF_NOTE_NAME,
	{ UK_RUNTIME_ABI_VERSION, UK_DEVICE_ABI_VERSION, UK_ARCH_X86_64, 0, THREAD_SIZE }
};

unsigned long uk_phys_base;
struct task_struct *uk_boot_cpu = &init_task;
static struct uk_boot_info boot;
static unsigned long peak;

#define UK_CANARY 0x6b77537461636b21UL
#define UK_PAINT  0xa5a5a5a5a5a5a5a5UL

static void stack_header(struct task_struct *p)
{
	unsigned long *base = task_stack_page(p);

	/* Word zero belongs to STACK_END_MAGIC. */
	base[1] = (unsigned long)p;
	base[2] = UK_CANARY;
}

extern void ret_from_fork_asm(void);

void uk_prepare_stack(struct task_struct *p)
{
	unsigned long *base = task_stack_page(p);
	unsigned long *sp = (unsigned long *)task_pt_regs(p);

	stack_header(p);
	memset(base + 4, 0xa5, (char *)sp - (char *)(base + 4));
	*--sp = (unsigned long)ret_from_fork_asm;
	sp -= 6;
	memset(sp, 0, 6 * sizeof(*sp));
	p->thread.sp = (unsigned long)sp;
}

static s64 host(u32 kind, u64 a0, u64 a1)
{
	struct uk_yield_req req = { .kind = kind, .basic = { a0, a1 } };

	return ((uk_yield_fn_t)boot.yield_entry)(boot.host_vcpu, &req);
}

s64 uk_host_device(struct uk_yield_req *req)
{
	return ((uk_yield_fn_t)boot.yield_entry)(boot.host_vcpu, req);
}

void uk_check_stack(struct task_struct *p)
{
	unsigned long *base = task_stack_page(p);
	unsigned long *top = (unsigned long *)task_pt_regs(p);
	unsigned long *q = base + 4;

	if (unlikely(base[1] != (unsigned long)p || base[2] != UK_CANARY)) {
		host(UK_YIELD_HALT, 253, 0);
		BUG();
	}
	/* At switch-out (including TASK_DEAD), count touched words below pt_regs. */
	while (q < top && *q == UK_PAINT)
		q++;
	peak = max(peak, (unsigned long)(top - q) * sizeof(*q));
}

void __init __noreturn uk_start(const struct uk_boot_info *info);
void __init __noreturn uk_start(const struct uk_boot_info *info)
{
	struct uk_kernel_reg reg;

	boot = *info;
	uk_phys_base = boot.arena_base;
	memory_start = CONFIG_KERNEL_START;
	memory_end = boot.ram_size;
	stack_header(current);
	if (boot.runtime_abi_version != UK_RUNTIME_ABI_VERSION ||
	    boot.struct_size != sizeof(boot) || boot.nr_cpus != 1 ||
	    memory_end > 1ULL << 32 || !IS_ALIGNED(uk_phys_base, THREAD_SIZE))
		wasm_halt(1);

	reg.host_irqs_gpa = uk_ptr_to_gpa(&wasm_host_irqs, sizeof(wasm_host_irqs));
	reg.linux_banner_gpa = uk_ptr_to_gpa(linux_banner, 1);
	reg.prof_gpa = uk_ptr_to_gpa(&kw_prof, sizeof(kw_prof));
	reg.secondary_entry_va = 0;
	if (host(UK_YIELD_REGISTER, uk_ptr_to_gpa(&reg, sizeof(reg)), 0))
		wasm_halt(1);
	start_kernel();
}

void __init wasm_setup_cmdline(void)
{
	const char *cmd;
	unsigned long len;

	if (!boot.cmdline_gpa)
		return;
	cmd = uk_gpa_to_ptr(boot.cmdline_gpa, 1);
	len = min_t(unsigned long, COMMAND_LINE_SIZE, memory_end - boot.cmdline_gpa);
	strscpy(boot_command_line, cmd, len);
}

void __init wasm_load_initrd(void)
{
	if (!boot.initrd_size)
		return;
	initrd_start = (unsigned long)uk_gpa_to_ptr(boot.initrd_gpa, boot.initrd_size);
	initrd_end = initrd_start + boot.initrd_size;
	if (memblock_reserve(boot.initrd_gpa, PAGE_ALIGN(boot.initrd_size)))
		panic("Cannot reserve native initrd");
}

void __init setup_boot_rng(void)
{
	u8 seed[32];
	u32 gpa = uk_ptr_to_gpa(seed, sizeof(seed));

	if (!WARN_ON(host(UK_YIELD_RANDOM, gpa, sizeof(seed))))
		add_bootloader_randomness(seed, sizeof(seed));
	memzero_explicit(seed, sizeof(seed));
}

u64 wasm_cpu_clock_get_monotonic(void)
{
	return host(UK_YIELD_CLOCK_MONO, 0, 0);
}

u64 wasm_clock_get_realtime(void)
{
	return host(UK_YIELD_CLOCK_REAL, 0, 0);
}

void wasm_idle(long long timeout_ns)
{
	host(UK_YIELD_IDLE, timeout_ns, 0);
}

void wasm_yield(void)
{
	host(UK_YIELD_SLICE, 0, 0);
}

ssize_t wasm_console_write(const u8 *buf, size_t count)
{
	return host(UK_YIELD_CON_WRITE, uk_ptr_to_gpa(buf, count), count);
}

ssize_t wasm_console_read(u8 *buf, size_t count)
{
	return host(UK_YIELD_CON_READ, uk_ptr_to_gpa(buf, count), count);
}

u32 wasm_driver_console_size(void)
{
	return host(UK_YIELD_CON_SIZE, 0, 0);
}

void wasm_dump_stacktrace(char *buffer, unsigned long max_size)
{
	if (max_size)
		buffer[0] = 0;
}

void __noreturn wasm_halt(int code)
{
	char buf[128];
	int n;

	uk_check_stack(current);
	n = scnprintf(buf, sizeof(buf),
		      "native stack peak %lu/%zu bytes below pt_regs, canary OK\n",
		      peak, THREAD_SIZE - sizeof(struct pt_regs) - 32);
	wasm_console_write(buf, n);
	host(UK_YIELD_HALT, code, 0);
	BUG();
}

void __noreturn wasm_panic(const char *msg)
{
	size_t len = strlen(msg);

	host(UK_YIELD_PANIC_MSG, uk_ptr_to_gpa(msg, len), len);
	wasm_halt(253);
}
