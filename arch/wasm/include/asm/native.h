/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _ASM_WASM_NATIVE_H
#define _ASM_WASM_NATIVE_H

#include <linux/bug.h>
#include <linux/pid_types.h>
#include <asm/page.h>

#define WASM_IRQ_SOCK	15	/* Native host socket completions */

#define WASM_IRQ_FILE	16	/* Native host file completions */

struct uk_host_file_req;
bool uk_host_file_enabled(void);
bool uk_host_wide_ino(void);
s64 uk_host_file(struct uk_host_file_req *req);

struct file;
void uk_native_install_fd(unsigned int fd, struct file *file);
struct file *uk_native_epoll_file(int flags);
struct file *uk_native_eventfd_file(unsigned int count, int flags);
struct linux_binprm;
struct open_how;
bool uk_native_proxy_enabled(void);
bool uk_native_exec_blocked(const struct linux_binprm *bprm);
int uk_native_exec(struct linux_binprm *bprm, u64 token);
int uk_native_prepare_emulation(struct linux_binprm *bprm);
void uk_native_wait_exit(void);
void uk_native_exit(void);
int uk_native_reserve_fd(unsigned int fd, unsigned int flags);
void uk_native_close_range(unsigned int first, unsigned int last, bool cloexec);
int uk_native_openat(unsigned int fd, int dfd, const char *path,
		     const struct open_how *args, bool strict);

struct task_struct;
struct pid;
struct kernel_siginfo;
int uk_native_kill_permission(struct task_struct *target, int sig, struct kernel_siginfo *info);
int uk_native_pidfd_send_signal(struct pid *pid, enum pid_type type, struct kernel_siginfo *info,
				bool supplied);
int uk_native_kill(pid_t pid, int sig);
void uk_native_reparent(struct task_struct *child);
struct uk_yield_req;
struct uk_host_socket_req;
bool uk_host_socket_enabled(void);
s64 uk_host_socket(struct uk_host_socket_req *req);
void uk_prepare_stack(struct task_struct *task);
void uk_check_stack(struct task_struct *task);
s64 uk_host_device(struct uk_yield_req *req);
#ifdef CONFIG_SMP
void uk_futex_wait(u32 *word, u32 expected, s64 timeout_ns);
void uk_futex_wake(u32 *word);
#endif

static inline void *uk_gpa_to_ptr(unsigned long gpa, unsigned long len)
{
	if (!gpa && !len)
		return NULL;
	BUG_ON(gpa < memory_start || gpa >= memory_end || len > memory_end - gpa);
	return __va(gpa);
}

static inline void *uk_gpa_to_ptr_opt(u64 gpa)
{
	if (!gpa)
		return NULL;
	return uk_gpa_to_ptr(gpa, 1);
}

static inline u64 uk_ptr_to_gpa(const void *p, unsigned long len)
{
	if (!p && !len)
		return 0;
	BUG_ON(!virt_addr_valid(p) || len > memory_end - __pa(p));
	return __pa(p);
}

static inline u64 uk_ptr_to_gpa_opt(const void *p)
{
	if (!p)
		return 0;
	return uk_ptr_to_gpa(p, 1);
}

#endif
