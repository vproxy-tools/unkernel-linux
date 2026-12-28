/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _ASM_WASM_BPF_CODE_H
#define _ASM_WASM_BPF_CODE_H

#include <linux/types.h>

bool uk_bpf_code_enabled(void);
void *uk_bpf_code_alloc(size_t size);
int uk_bpf_code_publish(void *addr, size_t size);
int uk_bpf_code_free(void *addr, size_t size);

#endif
