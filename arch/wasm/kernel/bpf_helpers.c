// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */
#include <linux/bpf.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>
#include <linux/ratelimit.h>

/*
 * The native kernel has no trace events. Use the same argument handling
 * as kernel/trace/bpf_trace.c, with a shared rate limit for both helpers.
 * Report the formatted length even when the log entry is suppressed.
 */
static int kw_bpf_print(const char *fmt, u32 len, const u64 *args, u32 count)
{
	static DEFINE_RATELIMIT_STATE(limit, 5 * HZ, 10);
	struct bpf_bprintf_data data = {
		.get_bin_args = true,
		.get_buf = true,
	};
	int ret;

	ret = bpf_bprintf_prepare(fmt, len, args, count, &data);
	if (ret < 0)
		return ret;

	ret = bstr_printf(data.buf, MAX_BPRINTF_BUF, fmt, data.bin_args);
	if (__ratelimit(&limit))
		pr_info("BPF: %s\n", data.buf);
	bpf_bprintf_cleanup(&data);
	return ret;
}

BPF_CALL_5(kw_bpf_printk, char *, fmt, u32, len, u64, a, u64, b, u64, c)
{
	u64 args[] = { a, b, c };

	return kw_bpf_print(fmt, len, args, ARRAY_SIZE(args));
}

const struct bpf_func_proto *bpf_get_trace_printk_proto(void)
{
	static const struct bpf_func_proto proto = {
		.func		= kw_bpf_printk,
		.gpl_only	= true,
		.ret_type	= RET_INTEGER,
		.arg1_type	= ARG_PTR_TO_MEM | MEM_RDONLY,
		.arg2_type	= ARG_MEM_SIZE,
	};

	return &proto;
}

BPF_CALL_4(kw_bpf_vprintk, char *, fmt, u32, len, const void *, args, u32, size)
{
	if (size & 7 || size > MAX_BPRINTF_VARARGS * 8 || (size && !args))
		return -EINVAL;
	return kw_bpf_print(fmt, len, args, size / 8);
}

const struct bpf_func_proto *bpf_get_trace_vprintk_proto(void)
{
	static const struct bpf_func_proto proto = {
		.func		= kw_bpf_vprintk,
		.gpl_only	= true,
		.ret_type	= RET_INTEGER,
		.arg1_type	= ARG_PTR_TO_MEM | MEM_RDONLY,
		.arg2_type	= ARG_MEM_SIZE,
		.arg3_type	= ARG_PTR_TO_MEM | PTR_MAYBE_NULL | MEM_RDONLY,
		.arg4_type	= ARG_MEM_SIZE_OR_ZERO,
	};

	return &proto;
}

BPF_CALL_0(kw_bpf_current_task)
{
	return (unsigned long)current;
}

const struct bpf_func_proto bpf_get_current_task_btf_proto = {
	.func		= kw_bpf_current_task,
	.gpl_only	= true,
	.ret_type	= RET_PTR_TO_BTF_ID_TRUSTED,
	.ret_btf_id	= &btf_tracing_ids[BTF_TRACING_TYPE_TASK],
};
