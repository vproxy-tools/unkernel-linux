/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#include <linux/init.h>
#include <linux/sched/isolation.h>
#include <linux/types.h>
#include <linux/initrd.h>
#include <linux/memblock.h>
#include <linux/random.h>
#include <linux/page_reporting.h>
#include <linux/sched/task_stack.h>
#include <linux/preempt.h>
#include <linux/syscalls.h>
#include <linux/smp.h>
#include <linux/start_kernel.h>
#if defined(CONFIG_KWVSOCK) && defined(CONFIG_SMP)
#include <linux/virtio_vsock.h>
#endif
#include <asm/bpf_code.h>
#include <asm/irq.h>
#include <asm/irqflags.h>
#include <asm/kwprof.h>
#include <asm/native.h>
#include <asm/random.h>
#include <asm/wasm.h>
#include <uk_runtime_abi.h>
#include "native_user.h"
#include "kwumem.h"

#ifdef __aarch64__
#define UK_BASE_ALIGN SZ_16K
#else
#define UK_BASE_ALIGN THREAD_SIZE
#endif

static const struct {
	u32 namesz, descsz, type;
	char name[12];
	struct uk_image_info info;
} image_note __used __aligned(4) __section(".note.unkernel") = {
	sizeof(UK_ELF_NOTE_NAME), sizeof(struct uk_image_info), UK_ELF_NOTE_TYPE_INFO,
	UK_ELF_NOTE_NAME,
	{
		UK_RUNTIME_ABI_VERSION,
		UK_DEVICE_ABI_VERSION,
#ifdef __aarch64__
		UK_ARCH_AARCH64,
#else
		UK_ARCH_X86_64,
#endif
#ifdef CONFIG_KW_X64_ABI
		UK_IMG_FLAG_USER_ABI_X64 |
#endif
#ifdef KW_NO_EMU
		UK_IMG_FLAG_NO_EMU |
#else
		UK_IMG_FLAG_KWBOX |
		UK_IMG_FLAG_NATIVE_LIB |
#endif
		UK_IMG_FLAG_NATIVE |
		UK_IMG_FLAG_HOST_FILE |
		(IS_ENABLED(CONFIG_INET) ? UK_IMG_FLAG_HOST_SOCKET : 0) |
		(IS_ENABLED(CONFIG_SMP) ? UK_IMG_FLAG_SMP : 0) |
		(IS_ENABLED(CONFIG_KW_DPDK) ? UK_IMG_FLAG_DPDK : 0) |
		(IS_ENABLED(CONFIG_PAGE_REPORTING) ? UK_IMG_FLAG_PAGE_REPORTING : 0) |
		(UK_BASE_ALIGN < THREAD_SIZE ? UK_IMG_FLAG_REL_STACK : 0),
		THREAD_SIZE,
	}
};

unsigned long uk_phys_base;
#ifndef CONFIG_SMP
struct task_struct *uk_boot_cpu = &init_task;
#else
static u64 uk_host_vcpus[NR_CPUS];
extern void kw_secondary_entry(struct task_struct *idle);
#endif
static struct uk_boot_info boot;

#ifdef CONFIG_KW_DPDK
static int __init uk_check_dpdk_cpus(void)
{
	unsigned int cpu;

	if (!boot.dpdk_workers)
		return 0;
	if ((boot.dpdk_workers & 1) || !boot.dpdk_ports ||
	    fls64(boot.dpdk_workers) > boot.nr_cpus)
		panic("invalid DPDK boot topology");
	for (cpu = 0; cpu < boot.nr_cpus; cpu++) {
		bool worker = boot.dpdk_workers & BIT_ULL(cpu);

		if (!cpu_online(cpu) ||
		    worker == housekeeping_test_cpu(cpu, HK_TYPE_DOMAIN))
			panic("DPDK CPU %u online/isolation mismatch", cpu);
	}
	pr_info("DPDK isolated workers=%#llx ports=%u\n",
		boot.dpdk_workers, boot.dpdk_ports);
	return 0;
}
late_initcall(uk_check_dpdk_cpus);
#endif
static unsigned long peak;
static u8 uk_host_stage[4096] __aligned(64);

#define UK_CANARY 0x6b77537461636b21UL
#define UK_PAINT  0xa5a5a5a5a5a5a5a5UL

static void stack_header(struct task_struct *p)
{
	unsigned long *base = task_stack_page(p);

	BUG_ON(!IS_ALIGNED((unsigned long)base - uk_phys_base, THREAD_SIZE));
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
#ifdef __aarch64__
	/* switch-arm64.S restores d8-d15 and x19-x30, with LR last. */
	sp -= 19;
	memset(sp, 0, 19 * sizeof(*sp));
#else
	sp -= 6;
	memset(sp, 0, 6 * sizeof(*sp));
#endif
	p->thread.sp = (unsigned long)sp;
}

static inline u64 current_host_vcpu(void)
{
#ifdef CONFIG_SMP
	return uk_host_vcpus[uk_raw_cpu()];
#else
	return boot.host_vcpu;
#endif
}

static s64 host3(u32 kind, u64 a0, u64 a1, u64 a2)
{
	struct uk_yield_req req = { .kind = kind, .basic = { a0, a1, a2 } };

	return ((uk_yield_fn_t)boot.yield_entry)(current_host_vcpu(), &req);
}

#ifdef CONFIG_KW_DPDK
u64 uk_dpdk_workers(void)
{
	return boot.dpdk_workers;
}

u64 __init uk_dpdk_rx_workers(unsigned int port)
{
	return boot.dpdk_rx_workers[port];
}

u64 __init uk_dpdk_tx_workers(unsigned int port)
{
	return boot.dpdk_tx_workers[port];
}

u32 uk_dpdk_ports(void)
{
	return boot.dpdk_ports;
}

s64 uk_dpdk_request(u32 op, u32 port, u32 generation, struct uk_dpdk_batch *batch)
{
	return host3(UK_YIELD_DPDK, op, port,
		     batch ? uk_ptr_to_gpa(batch, sizeof(*batch)) : generation);
}
#endif

s64 uk_native_host(u32 kind, u64 gpa, u64 len, u32 policy)
{
	return host3(kind, gpa, len, policy);
}

bool uk_bpf_code_enabled(void)
{
	return boot.flags & UK_BOOT_FLAG_BPF_JIT;
}

void *uk_bpf_code_alloc(size_t size)
{
	s64 va;

	if (!uk_bpf_code_enabled())
		return NULL;
	va = host3(UK_YIELD_BPF_CODE, UK_BPF_CODE_ALLOC, 0, size);
	return va > 0 ? (void *)(unsigned long)va : NULL;
}

int uk_bpf_code_publish(void *addr, size_t size)
{
	if (!uk_bpf_code_enabled())
		return -EPERM;
	return host3(UK_YIELD_BPF_CODE, UK_BPF_CODE_PUBLISH, (unsigned long)addr, size);
}

int uk_bpf_code_free(void *addr, size_t size)
{
	if (!uk_bpf_code_enabled())
		return -EPERM;
	return host3(UK_YIELD_BPF_CODE, UK_BPF_CODE_FREE, (unsigned long)addr, size);
}

bool uk_host_file_enabled(void)
{
	return boot.flags & UK_BOOT_FLAG_HOST_FILE;
}

bool uk_host_wide_ino(void)
{
	return boot.flags & UK_BOOT_FLAG_WIDE_INO;
}

bool uk_native_only_enabled(void)
{
	return boot.flags & UK_BOOT_FLAG_NATIVE_ONLY;
}

bool uk_native_has_rootfs(void)
{
	return boot.flags & UK_BOOT_FLAG_NATIVE_ROOTFS;
}

const void *uk_boot_spec_data(size_t *size)
{
	if (!boot.boot_spec_gpa || !boot.boot_spec_size) {
		if (size)
			*size = 0;
		return NULL;
	}
	if (size)
		*size = boot.boot_spec_size;
	return uk_gpa_to_ptr(boot.boot_spec_gpa, boot.boot_spec_size);
}

/* Only the immutable boot record supplied by the host is authoritative.
 * Neither the guest command line nor environment entries can grant access.
 */
const char *uk_boot_option(const char *key)
{
	size_t left, n = strlen(key);
	const char *p = uk_boot_spec_data(&left);

	while (p && left) {
		size_t len = strnlen(p, left);

		if (len == left)
			break;
		if (len > n && p[n] == '=' && !memcmp(p, key, n))
			return p + n + 1;
		p += len + 1;
		left -= len + 1;
	}
	return NULL;
}

bool uk_poweroff_on_init_exit(void)
{
	const char *action = uk_boot_option("init_exit");

	return action ? !strcmp(action, "poweroff") : uk_boot_kwbox();
}

s64 uk_host_file(struct uk_host_file_req *req)
{
	if (!uk_host_file_enabled())
		return -EOPNOTSUPP;
	req->size = sizeof(*req);
	return host3(UK_YIELD_HOST_FILE, uk_ptr_to_gpa(req, sizeof(*req)),
		     sizeof(*req), 0);
}

s64 uk_native_stage_mmap(struct uk_native_mmap_arg *arg)
{
	return host3(UK_YIELD_NATIVE_STAGE_MMAP, uk_ptr_to_gpa(arg, sizeof(*arg)),
		     0, 0);
}

bool uk_host_socket_enabled(void)
{
	return IS_ENABLED(CONFIG_INET) && (boot.flags & UK_BOOT_FLAG_HOST_SOCKET);
}

s64 uk_host_socket(struct uk_host_socket_req *req)
{
	if (!uk_host_socket_enabled())
		return -EOPNOTSUPP;
	req->size = sizeof(*req);
	return host3(UK_YIELD_HOST_SOCKET, uk_ptr_to_gpa(req, sizeof(*req)),
		     sizeof(*req), 0);
}

static inline s64 host(u32 kind, u64 a0, u64 a1)
{
	return host3(kind, a0, a1, 0);
}

#ifdef CONFIG_PAGE_REPORTING
/* The allocator keeps the blocks isolated only until this yield returns. */
static int uk_report_free(struct page_reporting_dev_info *dev,
			  struct scatterlist *sgl, unsigned int nents)
{
	struct uk_free_range vec[UK_REPORT_MAX];
	struct scatterlist *sg;
	unsigned int i;

	if (!nents || nents > ARRAY_SIZE(vec))
		return -EINVAL;
	for_each_sg(sgl, sg, nents, i) {
		vec[i].gpa = page_to_phys(sg_page(sg)) + sg->offset;
		vec[i].bytes = sg->length;
		if (!IS_ALIGNED(vec[i].gpa | vec[i].bytes, boot.host_page_size))
			return -EINVAL;
	}
	return host(UK_YIELD_REPORT_FREE,
		    uk_ptr_to_gpa(vec, nents * sizeof(*vec)), nents);
}

static struct page_reporting_dev_info uk_reporter = {
	.report = uk_report_free,
	.capacity = UK_REPORT_MAX,
};

static int __init uk_report_init(void)
{
	if (!(boot.flags & UK_BOOT_FLAG_PAGE_REPORTING))
		return 0;
	if (!is_power_of_2(boot.host_page_size) ||
	    boot.host_page_size < PAGE_SIZE || boot.host_page_size > THREAD_SIZE ||
	    !IS_ALIGNED(uk_phys_base, boot.host_page_size))
		return -EINVAL;
	uk_reporter.order = get_order(boot.host_page_size);
	return page_reporting_register(&uk_reporter);
}
late_initcall(uk_report_init);
#endif

#ifdef CONFIG_SMP
static long uk_host_device_cpu0(void *arg)
{
	struct uk_yield_req *req = arg;

	return ((uk_yield_fn_t)boot.yield_entry)(uk_host_vcpus[0], req);
}

static long uk_console_size_cpu0(void *arg)
{
	return (long)host(UK_YIELD_CON_SIZE, 0, 0);
}
#endif

s64 uk_host_device(struct uk_yield_req *req)
{
#ifdef CONFIG_SMP
	if (unlikely(uk_raw_cpu() != 0)) {
		if (!in_atomic() && !irqs_disabled())
			return kw_host_call(uk_host_device_cpu0, req);
		WARN_ON_ONCE(1);
	}
#endif
	return ((uk_yield_fn_t)boot.yield_entry)(current_host_vcpu(), req);
}

void uk_check_stack(struct task_struct *p)
{
	unsigned long *base = task_stack_page(p);
	unsigned long *top = (unsigned long *)task_pt_regs(p);
	unsigned long *q = base + 4;
	unsigned long used, cur;

	if (unlikely(base[1] != (unsigned long)p || base[2] != UK_CANARY)) {
		host(UK_YIELD_HALT, 253, 0);
		BUG();
	}
	/* At switch-out (including TASK_DEAD), count touched words below pt_regs. */
	while (q < top && *q == UK_PAINT)
		q++;
	used = (unsigned long)(top - q) * sizeof(*q);
	cur = READ_ONCE(peak);
	while (used > cur) {
		unsigned long prev = cmpxchg(&peak, cur, used);

		if (prev == cur)
			break;
		cur = prev;
	}
}

void __init __noreturn uk_start(const struct uk_boot_info *info);
void __init __noreturn uk_start(const struct uk_boot_info *info)
{
	struct uk_kernel_reg reg;

	boot = *info;
	uk_phys_base = boot.arena_base;
	memory_start = CONFIG_KERNEL_START;
	memory_end = boot.ram_size;
#ifdef CONFIG_SMP
	uk_host_vcpus[0] = boot.host_vcpu;
#endif
	stack_header(current);
	if (boot.runtime_abi_version != UK_RUNTIME_ABI_VERSION ||
	    boot.struct_size != sizeof(boot) ||
#ifdef CONFIG_SMP
	    boot.nr_cpus < 1 || boot.nr_cpus > NR_CPUS ||
#else
	    boot.nr_cpus != 1 ||
#endif
	    memory_end > (64ULL << 30) || !IS_ALIGNED(uk_phys_base, UK_BASE_ALIGN))
		wasm_halt(1);

	reg.host_irqs_gpa = uk_ptr_to_gpa(&wasm_host_irqs, sizeof(wasm_host_irqs));
	reg.linux_banner_gpa = uk_ptr_to_gpa(linux_banner, 1);
	reg.prof_gpa = uk_ptr_to_gpa(&kw_prof, sizeof(kw_prof));
#ifdef CONFIG_SMP
	reg.secondary_entry_va = (u64)(unsigned long)kw_secondary_entry;
#else
	reg.secondary_entry_va = 0;
#endif
	if (host3(UK_YIELD_REGISTER, uk_ptr_to_gpa(&reg, sizeof(reg)),
		  uk_ptr_to_gpa(uk_host_stage, sizeof(uk_host_stage)),
		  sizeof(uk_host_stage)))
		wasm_halt(1);
	start_kernel();
}

#ifdef CONFIG_SMP
void uk_futex_wait(u32 *word, u32 expected, s64 timeout_ns)
{
#ifdef CONFIG_KW_DPDK
	if (kw_irq_polling()) {
		kw_irq_poll_leave();
		if (READ_ONCE(*word) != expected)
			return;
	}
#endif
	host3(UK_YIELD_FUTEX_WAIT, uk_ptr_to_gpa(word, sizeof(*word)),
	      (u64)expected, (u64)timeout_ns);
}

void uk_futex_wake(u32 *word)
{
	host(UK_YIELD_FUTEX_WAKE, uk_ptr_to_gpa(word, sizeof(*word)), 0);
}

unsigned long wasm_init_flag(void)
{
	return 0;
}

int wasm_cpu_count(void)
{
	return (int)boot.nr_cpus;
}

int wasm_cpu_start(int cpu, struct task_struct *idle)
{
	unsigned long *base = task_stack_page(idle);
	unsigned long *top = (unsigned long *)task_pt_regs(idle);
	unsigned long stack_top = ALIGN_DOWN((unsigned long)base + THREAD_SIZE - sizeof(struct pt_regs), 16);
	struct uk_cpu_start_arg arg;

	if (cpu <= 0 || cpu >= NR_CPUS)
		return -EINVAL;
	stack_header(idle);
	((u32 *)base)[6] = (u32)cpu;
	memset(base + 4, 0xa5, (char *)top - (char *)(base + 4));
	uk_cpu_irqs[cpu].flags = ARCH_IRQ_DISABLED;
	uk_cpu_irqs[cpu].word = kw_irq_word_of(cpu);

	arg.cpu = (u32)cpu;
	arg._pad = 0;
	arg.idle_va = (u64)(unsigned long)idle;
	arg.stack_top_va = (u64)stack_top;
	arg.vcpu_slot_gpa = uk_ptr_to_gpa(&uk_host_vcpus[cpu], sizeof(uk_host_vcpus[cpu]));
	arg.irq_word_gpa = uk_ptr_to_gpa(kw_irq_word_of(cpu), sizeof(u32));
	return (int)host(UK_YIELD_CPU_START, uk_ptr_to_gpa(&arg, sizeof(arg)), 0);
}
#endif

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

bool uk_boot_kwbox(void)
{
	return uk_native_only_enabled() || (boot.flags & UK_BOOT_FLAG_KWBOX);
}

const void *uk_boot_kwbox_image(size_t *size)
{
	if (!(boot.flags & UK_BOOT_FLAG_KWBOX))
		return NULL;
	*size = boot.initrd_size;
	return uk_gpa_to_ptr(boot.initrd_gpa, *size);
}

#ifdef CONFIG_BLK_DEV_INITRD
void __init wasm_load_initrd(void)
{
	if (!boot.initrd_size || (boot.flags & UK_BOOT_FLAG_KWBOX))
		return;
	initrd_start = (unsigned long)uk_gpa_to_ptr(boot.initrd_gpa, boot.initrd_size);
	initrd_end = initrd_start + boot.initrd_size;
	if (memblock_reserve(boot.initrd_gpa, PAGE_ALIGN(boot.initrd_size)))
		panic("Cannot reserve native initrd");
}
#endif

void __init uk_native_reserve(void)
{
	/* An exported root can use the boot payload slot for a single ELF.
	 * Do not hand it to the initramfs unpacker.
	 */
	if ((boot.flags & UK_BOOT_FLAG_KWBOX) &&
	    (!boot.initrd_size || !boot.initrd_gpa ||
	     memblock_reserve(boot.initrd_gpa, PAGE_ALIGN(boot.initrd_size))))
		panic("Cannot reserve kwbox image");
	if (boot.boot_spec_gpa && boot.boot_spec_size) {
		if (memblock_reserve(boot.boot_spec_gpa, PAGE_ALIGN(boot.boot_spec_size)))
			panic("Cannot reserve native boot_spec");
	}
	if (boot.flags & UK_BOOT_FLAG_NATIVE)
		uk_native_reserve_pool(boot.nr_cpus);
	if (IS_ENABLED(CONFIG_XDP_SOCKETS))
		kwumem_reserve();
#ifdef CONFIG_KW_DPDK
	uk_dpdk_reserve();
#endif
}

void __init setup_boot_rng(void)
{
	u8 seed[32];
	u64 gpa = uk_ptr_to_gpa(seed, sizeof(seed));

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
#ifdef CONFIG_SMP
	if (unlikely(uk_raw_cpu() != 0) && !in_atomic() && !irqs_disabled())
		return (u32)kw_host_call(uk_console_size_cpu0, NULL);
#endif
	return host(UK_YIELD_CON_SIZE, 0, 0);
}

void wasm_dump_stacktrace(char *buffer, unsigned long max_size)
{
	if (max_size)
		buffer[0] = 0;
}

void __noreturn wasm_halt_status(int code, int status)
{
	uk_check_stack(current);
	host3(UK_YIELD_HALT, (u64)(u32)code, (u64)(u32)status, 1);
	BUG();
}

void __noreturn uk_native_init_exit(int status)
{
	ksys_sync();
#if defined(CONFIG_KWVSOCK) && defined(CONFIG_SMP)
	kwvsock_flush_tx();
#endif
	wasm_halt_status(0, status);
}

void __noreturn wasm_halt(int code)
{
	char buf[128];
	int n;

	uk_check_stack(current);
	n = scnprintf(buf, sizeof(buf),
		      "native stack peak %lu/%zu bytes below pt_regs, canary OK\n",
		      READ_ONCE(peak), THREAD_SIZE - sizeof(struct pt_regs) - 32);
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
