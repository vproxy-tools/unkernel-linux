/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _ASM_WASM_NATIVE_H
#define _ASM_WASM_NATIVE_H

#include <linux/bug.h>
#include <linux/pid_types.h>
#include <linux/uio.h>
#include <asm/page.h>

#define WASM_IRQ_SOCK	15	/* Native host socket completions */

#define WASM_IRQ_FILE	16	/* Native host file completions */

struct uk_dpdk_batch;
void uk_dpdk_reserve(void);
u64 uk_dpdk_workers(void);
u64 uk_dpdk_rx_workers(unsigned int port);
u64 uk_dpdk_tx_workers(unsigned int port);
u32 uk_dpdk_ports(void);
s64 uk_dpdk_request(u32 op, u32 port, u32 generation, struct uk_dpdk_batch *batch);

struct uk_host_file_req;
struct uk_native_mmap_arg;
bool uk_host_file_enabled(void);
bool uk_host_wide_ino(void);
bool uk_native_only_enabled(void);
bool uk_native_has_rootfs(void);
const void *uk_boot_spec_data(size_t *size);
const char *uk_boot_option(const char *key);
void uk_boot_exec_done(void);
void uk_boot_drain_stdio(void);
bool uk_poweroff_on_init_exit(void);
void __noreturn wasm_halt_status(int code, int status);
void __noreturn uk_native_init_exit(int status);
bool uk_boot_kwbox(void);
const void *uk_boot_kwbox_image(size_t *size);
int uk_native_kernel_exec_kwbox(void);
int uk_native_mount(const char *dev_name, const char *dir_name,
		    const char *type, unsigned long flags, const char *data);
int uk_native_umount(const char *name, int flags);
int uk_native_sethostname(const char *name, int len);
int uk_native_setgroups(int gidsetsize, const gid_t *grouplist);
int uk_native_getgroups(int gidsetsize, gid_t *grouplist);
struct __user_cap_data_struct;
int uk_native_caps(bool set, pid_t pid, struct __user_cap_data_struct *data);
struct net;
struct rtentry;
int uk_native_ip_rt_ioctl(struct net *net, unsigned int cmd,
			  struct rtentry *rt, const char *devname);
struct file;
int uk_native_vsock_ioctl(struct file *file, unsigned int cmd, void *arg);
int uk_native_ext4_resize(struct file *file, u64 n_blocks_count);
struct tty_struct;
int uk_native_tty_jobctrl_ioctl(struct tty_struct *tty,
				struct tty_struct *real_tty,
				struct file *file, unsigned int cmd, void *arg);
s64 uk_host_file(struct uk_host_file_req *req);
s64 uk_native_stage_mmap(struct uk_native_mmap_arg *arg);

struct file;
void uk_native_install_fd(unsigned int fd, struct file *file);
struct file *uk_native_epoll_file(int flags);
struct file *uk_native_eventfd_file(unsigned int count, int flags);
struct file *uk_native_pidfd_file(pid_t pid_nr, unsigned int flags);
struct file *uk_native_memfd_file(const char *kname_in, unsigned int flags);
struct linux_binprm;
struct open_how;
struct iov_iter;
struct pollfd;
bool uk_native_proxy_enabled(void);
bool uk_native_exec_blocked(const struct linux_binprm *bprm);
int uk_native_exec(struct linux_binprm *bprm, u64 token);
enum kw_exec_policy {
	KW_EXEC_DEFAULT,
	KW_EXEC_AUTO,
	KW_EXEC_NATIVE,
	KW_EXEC_EMU,
};
int uk_native_handle_elf(struct linux_binprm *bprm, enum kw_exec_policy policy);
int uk_native_prepare_emulation(struct linux_binprm *bprm);
void uk_native_wait_exit(void);
void uk_native_exit(void);
int uk_native_reserve_fd(unsigned int fd, unsigned int flags);
void uk_native_close_range(unsigned int first, unsigned int last, bool cloexec);
int uk_native_openat(unsigned int fd, int dfd, const char *path,
		     const struct open_how *args, bool strict);


long uk_native_getdents64(unsigned int fd, void *dirent, size_t count);
long uk_native_fault_getdents64(unsigned int fd, void *buffer, size_t count,
				size_t available, u32 *copied);
struct uk_native_user_io {
	void *allocation;
	struct iovec *vectors;
	unsigned long *areas;
	size_t *area_lens;
	u32 segments;
	struct iov_iter iter;
};
int uk_native_user_iter_init(struct uk_native_user_io *io, bool write,
			     const void *buffer, size_t len, size_t available,
			     const u32 *lengths, u32 segments);
int uk_native_user_iter_copyout(struct uk_native_user_io *io, void *buffer,
				size_t len);
void uk_native_user_iter_exit(struct uk_native_user_io *io);
ssize_t uk_native_fault_vfs_io(struct file *file, bool write, void *buffer,
			       size_t len, size_t available, const u32 *lengths,
			       u32 segments, loff_t *ppos, u32 flags, bool force);
int uk_native_splice_prepare(struct file *in, struct file *out, bool off_in, bool off_out);
ssize_t uk_native_sendfile(int out_fd, int in_fd, loff_t *ppos, size_t count);
ssize_t uk_native_vfs_iter_read(struct file *file, struct iov_iter *iter,
				loff_t *ppos, u32 flags, bool force);
ssize_t uk_native_vfs_iter_write(struct file *file, struct iov_iter *iter,
				 loff_t *ppos, u32 flags, bool force);
ssize_t uk_native_legacy_io(struct file *file, bool write, void *buffer,
			    size_t len, size_t available, const u32 *lengths,
			    u32 segments, loff_t *ppos, int flags);
int uk_native_execveat(int fd, const char *path, const char *const *argv,
		       const char *const *envp, int flags);
struct epoll_event;
struct timespec64;
int uk_native_poll(struct pollfd *fds, unsigned int count, struct timespec64 *end);
int uk_native_select(int n, unsigned long *sets, const bool *present,
		     struct timespec64 *end);
void *uk_native_epoll_put(void *dst, u32 events, u64 data);
int uk_native_epoll_wait(int fd, struct epoll_event *events, int count,
			 struct timespec64 *end);
struct filename;
struct kstat;
struct stat;
struct statfs;
struct statx;
int cp_new_stat_kernel(const struct kstat *stat, struct stat *out);
int uk_native_statat(int dfd, const char *path, int flags, struct kstat *stat);
int uk_native_statx(int dfd, const char *path, int flags, u32 mask, struct statx *out);
int uk_native_statfs(const char *path, struct statfs *out);
int uk_native_fstatfs(int fd, struct statfs *out);
long uk_native_getcwd(char *buf, unsigned long size);
int uk_native_readlink(int dfd, const char *path, char *buf, int size);
int uk_native_chdir(const char *path);
int uk_native_truncate(const char *path, loff_t length);
int uk_native_faccessat(int dfd, const char *path, int mode, int flags);
int uk_native_fchmodat(int dfd, const char *path, umode_t mode, unsigned int flags);
int uk_native_fchownat(int dfd, const char *path, uid_t user, gid_t group, int flags);
int uk_native_utimensat(int dfd, const char *path, struct timespec64 *times, int flags);
int filename_mkdirat(int dfd, struct filename *name, umode_t mode);
int filename_mknodat(int dfd, struct filename *name, umode_t mode, unsigned int dev);
int filename_rmdir(int dfd, struct filename *name);
int filename_unlinkat(int dfd, struct filename *name);
int filename_symlinkat(struct filename *from, int newdfd, struct filename *to);
int filename_linkat(int olddfd, struct filename *from, int newdfd,
		    struct filename *to, int flags);
int filename_renameat2(int olddfd, struct filename *from, int newdfd,
		       struct filename *to, unsigned int flags);

struct task_struct;
struct pid;
struct kernel_siginfo;
int uk_native_kill_permission(struct task_struct *target, int sig, struct kernel_siginfo *info);
int uk_native_pidfd_send_signal(struct pid *pid, enum pid_type type, struct kernel_siginfo *info,
				bool supplied);
int uk_native_kill(pid_t pid, int sig);
void uk_native_tty_signal(struct pid *pgrp, int sig);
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
