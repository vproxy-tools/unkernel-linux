// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/smp.h>
#include <linux/string.h>
#include <asm/bpf_code.h>

static bool run_test __initdata;

static int __init enable_test(char *s)
{
	return !kstrtobool(s, &run_test);
}
__setup("kw.bpf_pool_test=", enable_test);

struct code_test {
	int (*fn)(void);
	atomic_t passed;
	int expected;
};

static void __init run_code(void *arg)
{
	struct code_test *test = arg;

	if (test->fn() == test->expected)
		atomic_inc(&test->passed);
}

/* Republish different return values at the same VA, then execute on
 * every online CPU. This tests the code lifecycle independently of a JIT.
 */
static int __init test_bpf_code(void)
{
	struct code_test test;
	int i, err;

	if (!run_test)
		return 0;
	if (!uk_bpf_code_enabled()) {
		if (uk_bpf_code_alloc(16) || uk_bpf_code_publish(NULL, 16) != -EPERM ||
		    uk_bpf_code_free(NULL, 16) != -EPERM)
			return -EINVAL;
		pr_info("BPF code pool disabled OK\n");
		return 0;
	}

	for (i = 0; i < 32; i++) {
#ifdef __aarch64__
		/* BTI c; MOVZ W0, #i; RET */
		u32 code[] = { 0xd503245f, 0x52800000 | (i << 5), 0xd65f03c0 };
#else
		/* ENDBR64; MOV EAX, i; RET */
		u8 code[] = { 0xf3, 0x0f, 0x1e, 0xfa, 0xb8, i, 0, 0, 0, 0xc3 };
#endif
		void *p = uk_bpf_code_alloc(sizeof(code));

		if (!p)
			return -ENOMEM;
		memcpy(p, code, sizeof(code));
		err = uk_bpf_code_publish(p, sizeof(code));
		if (!err) {
			test.fn = p;
			test.expected = i;
			atomic_set(&test.passed, 0);
			on_each_cpu(run_code, &test, 1);
			if (atomic_read(&test.passed) != num_online_cpus())
				err = -EINVAL;
		}
		if (uk_bpf_code_free(p, sizeof(code)) || err)
			return -EINVAL;
	}
	pr_info("BPF code pool publish/execute/free OK cpus=%u\n", num_online_cpus());
	return 0;
}
late_initcall(test_bpf_code);
