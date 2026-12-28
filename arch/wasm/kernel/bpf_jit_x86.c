// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */
#include <linux/filter.h>
#include <asm/extable.h>

/* Baseline x86-64 ELF, no kernel CPU alternatives, KCFI or GS base.
 * Use single-byte NOPs and ENDBR64 (also a NOP on pre-CET CPUs).
 */
#define ASM_NOP_MAX 1
static const u8 x86_nops[][1] = { { 0 }, { 0x90 } };
#define ENDBR_INSN_SIZE 4
#define cfi_get_offset() 0
#define boot_cpu_has(feature) false
#define x86_call_depth_emit_accounting(prog, func, ip) 0

static u32 native_stack_depth(u32 depth, bool *saved, u16 nargs)
{
	u32 extra = nargs > 1 ? (nargs - 1) * 8 : 0;
	int i;

	/* push rbp leaves RSP aligned. Tail-call accounting pushes two
	 * words. Pad below the BPF stack, above saved registers and args.
	 */
	for (i = 0; i < 4; i++)
		extra += saved[i] * 8;
	return round_up(depth + extra, 16) - extra;
}

#include "../../x86/net/bpf_jit_comp.c"

#ifdef CONFIG_BPF_SYSCALL
#include <asm/bpf_code.h>
#include <asm/wasm.h>

/* Exercise the actual entry stack before a C compiler can change RSP.
 * Return 8 for correct alignment, plus arguments 6 and 7 if requested.
 */
static __naked u64 check_call(void)
{
	asm volatile("mov %rsp, %rax\n"
		     "and $15, %rax\n"
		     "test %rdi, %rdi\n"
		     "jz 1f\n"
		     "add %r9, %rax\n"
		     "add 8(%rsp), %rax\n"
		     "1: ret");
}

struct jit_test {
	struct bpf_prog *prog;
	atomic_t passed;
	u32 expected;
};

static void __init check_cpu(void *data)
{
	struct jit_test *t = data;

	if (t->prog->bpf_func(NULL, t->prog->insnsi) == t->expected)
		atomic_inc(&t->passed);
}

static int __init test_call(int nregs, bool args, bool timed)
{
	struct bpf_insn insns[16];
	struct bpf_insn_aux_data aux[ARRAY_SIZE(insns)] = {};
	struct bpf_verifier_env *env;
	struct jit_test t = {};
	struct bpf_prog *p;
	int i, n = 0, ret = -EINVAL;

	for (i = 0; i < nregs; i++)
		insns[n++] = BPF_MOV64_IMM(BPF_REG_6 + i, i);
	if (timed) {
		insns[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_FP, -8, 0);
		insns[n++] = BPF_MOV64_IMM(BPF_REG_AX, -16);
		insns[n++] = BPF_EMIT_CALL(arch_bpf_timed_may_goto);
		insns[n++] = BPF_MOV64_REG(BPF_REG_0, BPF_REG_AX);
		t.expected = BPF_MAX_TIMED_LOOPS;
	} else {
		insns[n++] = BPF_MOV64_IMM(BPF_REG_1, args);
		if (args) {
			insns[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_PARAMS, -8, 11);
			insns[n++] = BPF_ST_MEM(BPF_DW, BPF_REG_PARAMS, -16, 23);
		}
		insns[n++] = BPF_EMIT_CALL(check_call);
		t.expected = args ? 42 : 8;
	}
	insns[n++] = BPF_EXIT_INSN();
	env = kvzalloc(sizeof(*env), GFP_KERNEL);
	if (!env)
		return -ENOMEM;
	env->insn_aux_data = aux;
	env->subprog_info[0].stack_arg_cnt = args ? 2 : 0;
	p = bpf_prog_alloc(bpf_prog_size(n), GFP_KERNEL);
	if (!p) {
		kvfree(env);
		return -ENOMEM;
	}
	p->len = n;
	p->type = BPF_PROG_TYPE_SOCKET_FILTER;
	p->jit_requested = 1;
	p->aux->stack_depth = timed ? 16 : 8;
	memcpy(p->insnsi, insns, n * sizeof(*insns));
	t.prog = bpf_int_jit_compile(env, p);
	if (p->jited && p->jited_len) {
		on_each_cpu(check_cpu, &t, 1);
		if (atomic_read(&t.passed) == num_online_cpus())
			ret = 0;
	}
	bpf_jit_free(p);
	kvfree(env);
	return ret;
}

static bool run_test __initdata;

static int __init enable_test(char *s)
{
	return !kstrtobool(s, &run_test);
}
__setup("kw.bpf_jit_test=", enable_test);

static int __init test_jit(void)
{
	int i;

	if (!run_test || !uk_bpf_code_enabled())
		return 0;
	if (!is_simm32(S32_MIN) || !is_simm32(S32_MAX) ||
	    is_simm32((s64)S32_MIN - 1) || is_simm32((s64)S32_MAX + 1))
		return -EINVAL;
	for (i = 0; i <= 4; i++)
		if (test_call(i, false, false) || test_call(i, true, false) ||
		    test_call(i, false, true))
			return -EINVAL;
	pr_info("BPF x86 JIT rel32/alignment/args/timed OK cpus=%u\n", num_online_cpus());
#ifdef CONFIG_KW_X64_ABI
	/* Native-only test boots do not need a userspace proxy. */
	wasm_halt(0);
#endif
	return 0;
}
late_initcall(test_jit);
#endif
