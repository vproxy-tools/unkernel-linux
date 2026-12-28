// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */
/* Use the portable LL/SC and DSB+ISB sequences on all Native hosts. */
#define cpus_have_cap(cap) false
#define alternative_has_cap_likely(cap) false
#include "../../arm64/net/bpf_jit_comp.c"

#ifdef CONFIG_BPF_SYSCALL
#include <asm/bpf_code.h>

struct arm_test {
	struct bpf_prog *prog;
	atomic_t passed;
	u64 count;
};

static int test_mode __initdata;

static int __init enable_test(char *s)
{
	return !kstrtoint(s, 0, &test_mode);
}
__setup("kw.bpf_jit_test=", enable_test);

static noinline u64 __init test_callback(void)
{
	return 42;
}

static u64 __init test_helper(u64 addr)
{
	u64 (*fn)(void) = (void *)addr;

	if (fn != test_callback)
		return 0;
	OPTIMIZER_HIDE_VAR(fn);
	return fn();
}

static void __init check_cpu(void *data)
{
	struct arm_test *t = data;
	int i;

	for (i = 0; i < 256; i++)
		if (t->prog->bpf_func(&t->count, t->prog->insnsi) != 42)
			return;
	atomic_inc(&t->passed);
}

/* Inspect and execute the published code. The far VM has an extra
 * inaccessible gap between pool and RAM so BL cannot reach the helper.
 */
static int __init test_jit(void)
{
	struct bpf_insn insns[] = {
		BPF_MOV64_IMM(BPF_REG_2, 1),
		BPF_ATOMIC_OP(BPF_DW, BPF_ADD, BPF_REG_1, BPF_REG_2, 0),
		BPF_LD_IMM64_RAW(BPF_REG_1, BPF_PSEUDO_FUNC, (u64)test_callback),
		BPF_EMIT_CALL(test_helper),
		BPF_EXIT_INSN(),
	};
	struct arm_test t = {};
	int i, calls = 0, exclusive = 0, ret = -EINVAL;
	bool far = test_mode == 2;
	struct bpf_prog *p;
	__le32 *image;
	long delta;

	if (!test_mode || !uk_bpf_code_enabled())
		return 0;
	p = bpf_prog_alloc(bpf_prog_size(ARRAY_SIZE(insns)), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	p->len = ARRAY_SIZE(insns);
	p->type = BPF_PROG_TYPE_SOCKET_FILTER;
	p->jit_requested = 1;
	memcpy(p->insnsi, insns, sizeof(insns));
	t.prog = bpf_int_jit_compile(NULL, p);
	if (!p->jited || !p->jited_len)
		goto out;
	image = (void *)p->bpf_func;
	delta = (long)test_helper - (long)image;
	if (far != (delta < -SZ_128M || delta >= SZ_128M))
		goto out;
	for (i = 0; i < p->jited_len / sizeof(*image); i++) {
		u32 word = le32_to_cpu(image[i]);

		if (aarch64_insn_is_exclusive(word))
			exclusive++;
		if (far ? aarch64_insn_is_blr(word) : aarch64_insn_is_bl(word))
			calls++;
	}
	if (calls != 1 || exclusive != 2)
		goto out;
	on_each_cpu(check_cpu, &t, 1);
	if (atomic_read(&t.passed) != num_online_cpus() ||
	    t.count != 256 * num_online_cpus())
		goto out;
	pr_info("BPF arm64 JIT %s/pointer/LLSC OK cpus=%u delta=%ld count=%llu\n",
		far ? "BLR" : "BL", num_online_cpus(), delta, t.count);
	ret = 0;
out:
	bpf_jit_free(p);
	return ret;
}
late_initcall(test_jit);
#endif
