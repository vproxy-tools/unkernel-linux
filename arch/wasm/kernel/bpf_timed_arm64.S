/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#include <asm/linkage.h>
#undef ASM_NL
#define ASM_NL ;
#define __ALIGN .p2align 4
#include "../../arm64/net/bpf_timed_may_goto.S"
