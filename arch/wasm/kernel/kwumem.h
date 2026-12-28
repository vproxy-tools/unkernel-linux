/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_KWUMEM_H
#define WASM_KWUMEM_H
extern const struct file_operations kwumem_fops;
void __init kwumem_reserve(void);
#endif
