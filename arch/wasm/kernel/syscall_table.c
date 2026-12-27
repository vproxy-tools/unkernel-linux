// SPDX-License-Identifier: GPL-2.0-only
/* Select exactly one userspace syscall table per kernel. */

#include <linux/linkage.h>
#include <linux/syscalls.h>
#include <asm-generic/syscalls.h>
#include <asm/syscall.h>

#ifdef CONFIG_KW_X64_ABI
#include "native_scalars.h"

#define DECLARE_ENTRY(name) asmlinkage long __wasm_sys_##name(const struct pt_regs *);
NATIVE_SCALARS(DECLARE_ENTRY)
#undef DECLARE_ENTRY

#define SCALAR_ENTRY(name) [__NR_##name] = __wasm_sys_##name,
void *const sys_call_table[__NR_syscalls] = {
	NATIVE_SCALARS(SCALAR_ENTRY)
};
#undef SCALAR_ENTRY
#else
#define __SYSCALL_WITH_COMPAT(nr, native, compat) __SYSCALL(nr, native)

/* arm64 rejects PER_LINUX32 (no AArch32 at EL0): sys.c. */
#define __wasm_sys_personality __wasm_sys_arm64_personality

#undef __SYSCALL
#define __SYSCALL(nr, call)	asmlinkage long __wasm_##call(const struct pt_regs *);
#include <asm/syscall_table_64.h>

#undef __SYSCALL
#define __SYSCALL(nr, call)	[nr] = __wasm_##call,

void * const sys_call_table[__NR_syscalls] = {
	[0 ... __NR_syscalls - 1] = __wasm_sys_ni_syscall,
#include <asm/syscall_table_64.h>
};
#endif
