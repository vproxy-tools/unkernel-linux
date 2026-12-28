/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _ASM_WASM_NATIVE_BPF_H
#define _ASM_WASM_NATIVE_BPF_H

#include <linux/bpf.h>

int uk_native_bpf(int cmd, union bpf_attr __user *attr, unsigned int size);
struct file **uk_native_bpf_output(void);
u32 uk_native_bpf_value_size(struct bpf_map *map, u64 flags);

void *uk_native_ring_base(struct bpf_map *map);

#endif
