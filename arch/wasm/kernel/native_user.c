// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 unkernel contributors
/*
 * A native program keeps the guest task which called exec. Host addresses
 * are opaque. Only the host can dereference the original syscall arguments.
 */
#include <linux/anon_inodes.h>
#include <linux/binfmts.h>
#include <linux/close_range.h>
#include <linux/prctl.h>
#include <linux/elf.h>
#include <linux/eventfd.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/if.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/irq-entry-common.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/proc_fs.h>
#include <linux/ptrace.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/sockios.h>
#include <linux/stat.h>
#include <linux/task_work.h>
#include <linux/uio.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <asm/irq.h>
#include <asm/native.h>
#include <asm/termios.h>
#include <asm/unistd.h>
#include <uk_native.h>
#include <uk_native_kernel.h>
#include <uk_runtime_abi.h>
#include "native_user.h"

#ifdef __aarch64__
#define NATIVE_APP_ARCH UKN_AARCH64
#else
#define NATIVE_APP_ARCH UKN_X86_64
#endif

/* A private metadata page follows each thread's payload for its guest iovec. */
#define NATIVE_MAP_SIZE (UKN_DATA_SIZE + PAGE_SIZE)

/* Maps survive a fork even when the file tables diverge. */
struct native_family {
	refcount_t refs;
	u64 id;
	struct list_head maps;
};

/* Serializes FD publication and reservation changes with fork snapshots. */
struct native_runtime {
	refcount_t refs;
	struct mutex lock;
	struct native_family *family;
};

/* A host child waiting for a guest thread group has no syscall owner.
 * The pinned TGID, unlike a thread or an mm, survives subsequent execs.
 */
struct native_waiter {
	struct pid *tgid;
	u64 family, id;
};

struct native_reexec {
	struct ukn_request *request;
	struct mm_struct *old_mm;
	unsigned long map;
	size_t length;
	u64 blocked, ignored;
	bool committed, root_emu;
};

/*
 * One binding per native thread. The two sides can exit in
 * either order. RPC data belongs to the active call, never the binding.
 */
struct native_task {
	u32 slot, generation;
	struct ukn_slot *frame;
	struct task_struct *owner;
	struct native_runtime *runtime;
	struct native_reexec *exec;
	struct native_waiter waiter;
	u64 stage_id, call_id;
	struct native_task *creator;	/* until CREATE_TASK or failure */
	int created_tid;
	u64 task;
	int start_error, exit_status;
	wait_queue_head_t wait;
	struct ukn_request request;
	bool active, pending, in_call, group_exit, cancelled, fork_locked;
	void __user *buffer, *guard;
};

static DEFINE_XARRAY_FLAGS(native_tasks, XA_FLAGS_ALLOC);
static unsigned int task_limit __ro_after_init;
static unsigned int window_count __ro_after_init;
static unsigned int binding_count;
static DEFINE_SPINLOCK(native_lock);
static bool offline;

#include "native_transfer.h"

static void native_runtime_put(struct native_runtime *rt)
{
	if (rt && refcount_dec_and_test(&rt->refs)) {
		if (refcount_dec_and_test(&rt->family->refs)) {
			kfree(rt->family);
		}
		kfree(rt);
	}
}

void __init uk_native_reserve_pool(unsigned int cpus)
{
	long limit;

	BUILD_BUG_ON(PAGE_SIZE != UKN_PAGE_SIZE);
	BUILD_BUG_ON(sizeof(struct ukn_slot) != UKN_SLOT_SIZE);
	BUILD_BUG_ON(sizeof(struct ukn_transfer) != 56);
	BUILD_BUG_ON(offsetof(struct ukn_slot, data) != PAGE_SIZE);
	BUILD_BUG_ON(sizeof(struct ukn_request) != 56);
	BUILD_BUG_ON(sizeof(struct ukn_response) != 40);
	BUILD_BUG_ON(sizeof(struct ukn_exec) != 64);
	BUILD_BUG_ON(sizeof(struct ukn_exec_input) != 40);
	if (!cpus || cpus > UKN_MAX_CPUS)
		panic("Invalid native window count");
	limit = uk_native_host(UK_YIELD_NATIVE_CONFIG, UKN_VERSION, UKN_SLOT_SIZE, cpus);
	if (limit <= 0 || limit > UKN_MAX_TASKS)
		panic("Invalid native session configuration: %ld", limit);
	task_limit = limit;
	window_count = cpus;
}

bool uk_native_proxy_enabled(void)
{
	return task_limit != 0;
}

static void native_retire_locked(struct native_task *n)
{
	lockdep_assert_held(&native_lock);
	if (n->owner || n->task || n->waiter.tgid)
		return;
	xa_erase(&native_tasks, n->slot);
	WRITE_ONCE(binding_count, binding_count - 1);
	kfree(n);
}

static struct native_task *native_current(void)
{
	return current->thread.native;
}

static void native_signal_ready_locked(struct signal_struct *sig)
{
	lockdep_assert_held(&native_lock);
	WRITE_ONCE(sig->native_changing, false);
	/* A new owner may already be switching by the time a sender wakes. */
	WRITE_ONCE(sig->native_signal_epoch, sig->native_signal_epoch + 1);
	wake_up_all(&sig->native_signal_wait);
}

static void native_detach(struct native_task *n, struct ukn_response *final)
{
	struct native_runtime *rt = n->runtime;
	struct ukn_slot *frame = n->frame;
	struct task_struct *owner;
	unsigned long flags;
	u64 kill;

	spin_lock_irqsave(&native_lock, flags);
	owner = n->owner;
	if (owner) {
		struct signal_struct *sig = owner->signal;

		if (owner->thread.native == n)
			owner->thread.native = NULL;
		if (n->active) {
			n->active = false;
			if (sig->native_threads && !--sig->native_threads) {
				sig->native_process_id = 0;
				sig->native_host_killed = false;
			}
		}
		if (sig->native_changing && owner == current)
			native_signal_ready_locked(sig);
	}
	n->owner = NULL;
	n->runtime = NULL;
	n->frame = NULL;
	n->exec = NULL;
	n->stage_id = 0;
	n->creator = NULL;
	n->pending = false;
	n->in_call = false;
	n->buffer = NULL;
	/* A waiter receives its reply at group exit, not on image change. */
	kill = n->waiter.id ? 0 : n->task;
	native_retire_locked(n);
	spin_unlock_irqrestore(&native_lock, flags);
	native_free_frame(frame, sizeof(*frame));
	/* Keep the slot reserved until EXIT. The host can consume this
	 * last reply and exit immediately, without signaling a new image.
	 */
	if (kill && (!final || uk_native_host(UK_YIELD_NATIVE_SEND,
					      uk_ptr_to_gpa(final, sizeof(*final)), 0, 0)))
		uk_native_host(UK_YIELD_NATIVE_SIGNAL, kill, SIGKILL, UKN_SIGNAL_FORCE);
	native_runtime_put(rt);
}

static void native_release(struct native_task *n)
{
	native_detach(n, NULL);
}

static void native_buffer_unmap(unsigned long start, size_t length)
{
	mmap_write_lock(current->mm);
	do_munmap(current->mm, start, length, NULL);
	mmap_write_unlock(current->mm);
}

static void native_unmap(struct native_task *n)
{
	/* A fatal exec error can reach do_exit in the new address space. */
	if (n->exec && current->mm != n->exec->old_mm)
		return;
	if (n->exec && n->exec->map) {
		native_buffer_unmap(n->exec->map, n->exec->length);
		n->exec->map = 0;
	}
	native_buffer_unmap((unsigned long)n->guard, PAGE_SIZE);
	native_buffer_unmap((unsigned long)n->buffer, NATIVE_MAP_SIZE);
}

/* Also runs on a fatal guest signal during syscall entry/exit. */
void uk_native_exit(void)
{
	struct native_task *n;

	if (!test_thread_flag(TIF_KW_NATIVE))
		return;
	n = native_current();
	if (WARN_ON_ONCE(!n))
		return;
	/* A surviving sibling thread still owns this address space. */
	if (n->buffer && current->mm && atomic_read(&current->mm->mm_users) > 1)
		native_unmap(n);
	native_release(n);
}

static void native_finish(struct native_task *n, int status)
{
	n->task = 0;
	/* Publish group_exit with the status read by native_check_exit(). */
	smp_store_release(&n->exit_status, status);
	if (!n->owner)
		return;
	if (n->start_error > 0)
		WRITE_ONCE(n->start_error, -EIO);
	if (test_tsk_thread_flag(n->owner, TIF_KW_NATIVE))
		set_notify_signal(n->owner);
	wake_up_all(&n->wait);
}

enum native_cat {
	NATIVE_CAT_NONE = 0,
	NATIVE_CAT_CORE,
	NATIVE_CAT_PATH,
	NATIVE_CAT_WAIT,
	NATIVE_CAT_SOCK,
	NATIVE_CAT_MMAP,
};

struct native_decoded {
	int nr;
	enum native_cat cat;
};

/* Single ABI decoding table mapping Host raw syscall numbers to canonical
 * Guest asm-generic/arm64 syscall numbers and handler category (15.17).
 */
static struct native_decoded native_decode(u32 raw_nr)
{
#ifdef __aarch64__
	switch (raw_nr) {
	case __NR_mmap:
		return (struct native_decoded){ __NR_mmap, NATIVE_CAT_MMAP };
	case __NR_read:
	case __NR_write:
	case __NR_close:
	case __NR_readv:
	case __NR_writev:
	case __NR_preadv:
	case __NR_pwritev:
	case __NR_preadv2:
	case __NR_pwritev2:
	case __NR_openat:
	case __NR_openat2:
	case __NR_close_range:
	case __NR_copy_file_range:
	case __NR_sendfile:
	case __NR_splice:
	case __NR_dup:
	case __NR_dup3:
	case __NR_lseek:
	case __NR_pread64:
	case __NR_pwrite64:
	case __NR_getdents64:
	case __NR_fsync:
	case __NR_fdatasync:
	case __NR_ftruncate:
	case __NR_fstat:
	case __NR_ioctl:
	case __NR_fcntl:
	case __NR_execve:
	case __NR_execveat:
	case __NR_kill:
	case __NR_clone:
	case __NR_clone3:
	case __NR_uname:
	case __NR_prctl:
	case __NR_getuid:
	case __NR_geteuid:
	case __NR_getgid:
	case __NR_getegid:
	case __NR_setgroups:
	case __NR_setresuid:
	case __NR_setresgid:
		return (struct native_decoded){ raw_nr, NATIVE_CAT_CORE };
	case __NR_getcwd:
	case __NR_statfs:
	case __NR_fstatfs:
	case __NR_truncate:
	case __NR_chdir:
	case __NR_fchdir:
	case __NR_fchmod:
	case __NR_fchmodat:
	case __NR_fchmodat2:
	case __NR_fchownat:
	case __NR_fchown:
	case __NR_faccessat:
	case __NR_faccessat2:
	case __NR_mkdirat:
	case __NR_mknodat:
	case __NR_unlinkat:
	case __NR_symlinkat:
	case __NR_linkat:
	case __NR_renameat:
	case __NR_renameat2:
	case __NR_readlinkat:
	case __NR_newfstatat:
	case __NR_utimensat:
	case __NR_umask:
	case __NR_statx:
		return (struct native_decoded){ raw_nr, NATIVE_CAT_PATH };
	case __NR_pselect6:
	case __NR_ppoll:
	case __NR_eventfd2:
	case __NR_epoll_create1:
	case __NR_epoll_ctl:
	case __NR_epoll_pwait2:
		return (struct native_decoded){ raw_nr, NATIVE_CAT_WAIT };
	case __NR_epoll_pwait:
		return (struct native_decoded){ __NR_epoll_pwait2, NATIVE_CAT_WAIT };
#ifdef CONFIG_NET
	case __NR_pipe2:
	case __NR_accept4:
	case __NR_setns:
	case __NR_sendmmsg:
	case __NR_recvmmsg:
	case __NR_socket ... __NR_recvmsg:
		return (struct native_decoded){ raw_nr, NATIVE_CAT_SOCK };
#endif
	}
#else
	switch (raw_nr) {
	case 9:   return (struct native_decoded){ __NR_mmap, NATIVE_CAT_MMAP };
	/* Core syscalls */
	case 0:   return (struct native_decoded){ __NR_read, NATIVE_CAT_CORE };
	case 1:   return (struct native_decoded){ __NR_write, NATIVE_CAT_CORE };
	case 2:   return (struct native_decoded){ __NR_openat, NATIVE_CAT_CORE };
	case 3:   return (struct native_decoded){ __NR_close, NATIVE_CAT_CORE };
	case 5:   return (struct native_decoded){ __NR_fstat, NATIVE_CAT_CORE };
	case 8:   return (struct native_decoded){ __NR_lseek, NATIVE_CAT_CORE };
	case 16:  return (struct native_decoded){ __NR_ioctl, NATIVE_CAT_CORE };
	case 17:  return (struct native_decoded){ __NR_pread64, NATIVE_CAT_CORE };
	case 18:  return (struct native_decoded){ __NR_pwrite64, NATIVE_CAT_CORE };
	case 19:  return (struct native_decoded){ __NR_readv, NATIVE_CAT_CORE };
	case 20:  return (struct native_decoded){ __NR_writev, NATIVE_CAT_CORE };
	case 32:  return (struct native_decoded){ __NR_dup, NATIVE_CAT_CORE };
	case 33:  return (struct native_decoded){ __NR_dup3, NATIVE_CAT_CORE };
	case 40:  return (struct native_decoded){ __NR_sendfile, NATIVE_CAT_CORE };
	case 56:
	case 57:
	case 58:  return (struct native_decoded){ __NR_clone, NATIVE_CAT_CORE };
	case 59:  return (struct native_decoded){ __NR_execve, NATIVE_CAT_CORE };
	case 62:  return (struct native_decoded){ __NR_kill, NATIVE_CAT_CORE };
	case 63:  return (struct native_decoded){ __NR_uname, NATIVE_CAT_CORE };
	case 72:  return (struct native_decoded){ __NR_fcntl, NATIVE_CAT_CORE };
	case 74:  return (struct native_decoded){ __NR_fsync, NATIVE_CAT_CORE };
	case 75:  return (struct native_decoded){ __NR_fdatasync, NATIVE_CAT_CORE };
	case 77:  return (struct native_decoded){ __NR_ftruncate, NATIVE_CAT_CORE };
	case 85:
	case 257: return (struct native_decoded){ __NR_openat, NATIVE_CAT_CORE };
	case 217: return (struct native_decoded){ __NR_getdents64, NATIVE_CAT_CORE };
	case 275: return (struct native_decoded){ __NR_splice, NATIVE_CAT_CORE };
	case 292: return (struct native_decoded){ __NR_dup3, NATIVE_CAT_CORE };
	case 295: return (struct native_decoded){ __NR_preadv, NATIVE_CAT_CORE };
	case 296: return (struct native_decoded){ __NR_pwritev, NATIVE_CAT_CORE };
	case 322: return (struct native_decoded){ __NR_execveat, NATIVE_CAT_CORE };
	case 326: return (struct native_decoded){ __NR_copy_file_range, NATIVE_CAT_CORE };
	case 327: return (struct native_decoded){ __NR_preadv2, NATIVE_CAT_CORE };
	case 328: return (struct native_decoded){ __NR_pwritev2, NATIVE_CAT_CORE };
	case 435: return (struct native_decoded){ __NR_clone3, NATIVE_CAT_CORE };
	case 436: return (struct native_decoded){ __NR_close_range, NATIVE_CAT_CORE };
	case 102: return (struct native_decoded){ __NR_getuid, NATIVE_CAT_CORE };
	case 104: return (struct native_decoded){ __NR_getgid, NATIVE_CAT_CORE };
	case 107: return (struct native_decoded){ __NR_geteuid, NATIVE_CAT_CORE };
	case 108: return (struct native_decoded){ __NR_getegid, NATIVE_CAT_CORE };
	case 116: return (struct native_decoded){ __NR_setgroups, NATIVE_CAT_CORE };
	case 117: return (struct native_decoded){ __NR_setresuid, NATIVE_CAT_CORE };
	case 119: return (struct native_decoded){ __NR_setresgid, NATIVE_CAT_CORE };
	case 157: return (struct native_decoded){ __NR_prctl, NATIVE_CAT_CORE };
	case 437: return (struct native_decoded){ __NR_openat2, NATIVE_CAT_CORE };
	/* Path & stat syscalls */
	case 4:
	case 6:
	case 262: return (struct native_decoded){ __NR_newfstatat, NATIVE_CAT_PATH };
	case 21:
	case 269: return (struct native_decoded){ __NR_faccessat, NATIVE_CAT_PATH };
	case 76:  return (struct native_decoded){ __NR_truncate, NATIVE_CAT_PATH };
	case 79:  return (struct native_decoded){ __NR_getcwd, NATIVE_CAT_PATH };
	case 80:  return (struct native_decoded){ __NR_chdir, NATIVE_CAT_PATH };
	case 81:  return (struct native_decoded){ __NR_fchdir, NATIVE_CAT_PATH };
	case 82:
	case 264: return (struct native_decoded){ __NR_renameat, NATIVE_CAT_PATH };
	case 83:
	case 258: return (struct native_decoded){ __NR_mkdirat, NATIVE_CAT_PATH };
	case 84:
	case 87:
	case 263: return (struct native_decoded){ __NR_unlinkat, NATIVE_CAT_PATH };
	case 86:
	case 265: return (struct native_decoded){ __NR_linkat, NATIVE_CAT_PATH };
	case 88:
	case 266: return (struct native_decoded){ __NR_symlinkat, NATIVE_CAT_PATH };
	case 89:
	case 267: return (struct native_decoded){ __NR_readlinkat, NATIVE_CAT_PATH };
	case 90:
	case 268: return (struct native_decoded){ __NR_fchmodat, NATIVE_CAT_PATH };
	case 91:  return (struct native_decoded){ __NR_fchmod, NATIVE_CAT_PATH };
	case 92:
	case 94:
	case 260: return (struct native_decoded){ __NR_fchownat, NATIVE_CAT_PATH };
	case 93:  return (struct native_decoded){ __NR_fchown, NATIVE_CAT_PATH };
	case 95:  return (struct native_decoded){ __NR_umask, NATIVE_CAT_PATH };
	case 133:
	case 259: return (struct native_decoded){ __NR_mknodat, NATIVE_CAT_PATH };
	case 137: return (struct native_decoded){ __NR_statfs, NATIVE_CAT_PATH };
	case 138: return (struct native_decoded){ __NR_fstatfs, NATIVE_CAT_PATH };
	case 280: return (struct native_decoded){ __NR_utimensat, NATIVE_CAT_PATH };
	case 316: return (struct native_decoded){ __NR_renameat2, NATIVE_CAT_PATH };
	case 332: return (struct native_decoded){ __NR_statx, NATIVE_CAT_PATH };
	case 439: return (struct native_decoded){ __NR_faccessat2, NATIVE_CAT_PATH };
	case 452: return (struct native_decoded){ __NR_fchmodat2, NATIVE_CAT_PATH };
	/* Wait syscalls */
	case 7:
	case 271: return (struct native_decoded){ __NR_ppoll, NATIVE_CAT_WAIT };
	case 23:
	case 270: return (struct native_decoded){ __NR_pselect6, NATIVE_CAT_WAIT };
	case 213:
	case 291: return (struct native_decoded){ __NR_epoll_create1, NATIVE_CAT_WAIT };
	case 284:
	case 290: return (struct native_decoded){ __NR_eventfd2, NATIVE_CAT_WAIT };
	case 233: return (struct native_decoded){ __NR_epoll_ctl, NATIVE_CAT_WAIT };
	case 232:
	case 281:
	case 441: return (struct native_decoded){ __NR_epoll_pwait2, NATIVE_CAT_WAIT };
#ifdef CONFIG_NET
	/* Socket & pipe syscalls */
	case 22:
	case 293: return (struct native_decoded){ __NR_pipe2, NATIVE_CAT_SOCK };
	case 41:  return (struct native_decoded){ __NR_socket, NATIVE_CAT_SOCK };
	case 42:  return (struct native_decoded){ __NR_connect, NATIVE_CAT_SOCK };
	case 43:  return (struct native_decoded){ __NR_accept, NATIVE_CAT_SOCK };
	case 44:  return (struct native_decoded){ __NR_sendto, NATIVE_CAT_SOCK };
	case 45:  return (struct native_decoded){ __NR_recvfrom, NATIVE_CAT_SOCK };
	case 46:  return (struct native_decoded){ __NR_sendmsg, NATIVE_CAT_SOCK };
	case 47:  return (struct native_decoded){ __NR_recvmsg, NATIVE_CAT_SOCK };
	case 48:  return (struct native_decoded){ __NR_shutdown, NATIVE_CAT_SOCK };
	case 49:  return (struct native_decoded){ __NR_bind, NATIVE_CAT_SOCK };
	case 50:  return (struct native_decoded){ __NR_listen, NATIVE_CAT_SOCK };
	case 51:  return (struct native_decoded){ __NR_getsockname, NATIVE_CAT_SOCK };
	case 52:  return (struct native_decoded){ __NR_getpeername, NATIVE_CAT_SOCK };
	case 53:  return (struct native_decoded){ __NR_socketpair, NATIVE_CAT_SOCK };
	case 54:  return (struct native_decoded){ __NR_setsockopt, NATIVE_CAT_SOCK };
	case 55:  return (struct native_decoded){ __NR_getsockopt, NATIVE_CAT_SOCK };
	case 288: return (struct native_decoded){ __NR_accept4, NATIVE_CAT_SOCK };
	case 299: return (struct native_decoded){ __NR_recvmmsg, NATIVE_CAT_SOCK };
	case 307: return (struct native_decoded){ __NR_sendmmsg, NATIVE_CAT_SOCK };
	case 308: return (struct native_decoded){ __NR_setns, NATIVE_CAT_SOCK };
#endif
	}
#endif
	return (struct native_decoded){ -ENOSYS, NATIVE_CAT_NONE };
}

static bool native_cancellable(const struct ukn_request *req)
{
	struct native_decoded dec = native_decode(req->nr);

	if (dec.cat == NATIVE_CAT_SOCK) {
		if (dec.nr == __NR_accept || dec.nr == __NR_accept4)
			return req->type == UKN_HOST_RESULT;
		if (dec.nr == __NR_sendmsg || dec.nr == __NR_recvmsg ||
		    dec.nr == __NR_sendmmsg || dec.nr == __NR_recvmmsg)
			return req->type == UKN_SYSCALL || req->type == UKN_HOST_RESULT;
		if (req->type == UKN_SYSCALL)
			return req->prepared || dec.nr == __NR_connect;
		return req->type == UKN_COPIED;
	}
	if (req->type == UKN_SYSCALL) {
		if (req->prepared)
			return true;
		if (dec.cat == NATIVE_CAT_PATH)
			return dec.nr == __NR_getcwd;
		if (dec.cat == NATIVE_CAT_CORE)
			return dec.nr == __NR_sendfile || dec.nr == __NR_splice;
		if (dec.cat == NATIVE_CAT_WAIT)
			return dec.nr == __NR_ppoll || dec.nr == __NR_pselect6 ||
			       dec.nr == __NR_epoll_pwait2;
		return false;
	}
	return req->type == UKN_COPIED;
}

static int native_deliver_inner(const struct ukn_request *req, bool *delivered)
{
	struct native_task *n;

	if (req->slot >= task_limit)
		return -EIO;
	if (req->type != UKN_LAUNCH_FAILED && req->arch != NATIVE_APP_ARCH)
		return -EIO;
	if (req->type != UKN_FAULT && req->prepared) {
		struct native_decoded dec = native_decode(req->nr);

		if (req->type != UKN_SYSCALL || req->result || req->prepared > UKN_DATA_SIZE ||
		    !((dec.cat == NATIVE_CAT_CORE &&
		       (dec.nr == __NR_read || dec.nr == __NR_write ||
			dec.nr == __NR_pread64 || dec.nr == __NR_pwrite64)) ||
		      (dec.cat == NATIVE_CAT_SOCK &&
		       (dec.nr == __NR_sendto || dec.nr == __NR_recvfrom))))
			return -EPROTO;
	}
	guard(spinlock_irqsave)(&native_lock);
	n = xa_load(&native_tasks, req->slot);
	/* A late event can race both retirement and immediate index reuse. */
	if (!n || n->generation != req->generation)
		return 0;
	if (req->type == UKN_STAGED) {
		/* Session shutdown or EXIT may beat the staging worker. */
		if (!n->owner || !n->task || n->task != req->task ||
		    !n->stage_id || n->stage_id != req->id ||
		    n->request.id != req->id)
			return 0;
		n->stage_id = 0;
	}
	if (req->type == UKN_EXEC || req->type == UKN_LAUNCH_FAILED) {
		if (!n->owner || n->start_error <= 0)
			return 0;
		if (req->type == UKN_EXEC) {
			if (!req->task)
				return -EIO;
			n->task = req->task;
			n->runtime->family->id = req->task;
			n->owner->signal->native_process_id = req->task;
			n->owner->signal->native_threads = 1;
			n->owner->signal->native_host_killed = false;
			n->active = true;
			WRITE_ONCE(n->start_error, 0);
		} else {
			int err = req->result < 0 && req->result >= -MAX_ERRNO ?
				  req->result : -EIO;

			WRITE_ONCE(n->start_error, err);
		}
		wake_up_all(&n->wait);
		return 0;
	}
	if (!req->task || req->task != n->task)
		return 0;
	if (req->type == UKN_EXIT) {
		n->group_exit = req->nr & UKN_EXIT_GROUP;
		native_finish(n, req->result & 0xffff);
		native_retire_locked(n);
	} else if (req->type == UKN_CANCEL_SYSCALL) {
		/* Host guarantees causal delivery of request before cancel. */
		if (n->owner && req->result > 0 && req->call_id &&
		    (n->pending || n->in_call) && native_cancellable(&n->request) &&
		    n->request.id == req->result && n->request.call_id == req->call_id &&
		    n->request.nr == req->nr) {
			WRITE_ONCE(n->cancelled, true);
			if (!n->pending)
				set_notify_signal(n->owner);
		}
	} else if (n->owner) {
		switch (req->type) {
		case UKN_SYSCALL:
			if (!req->id || req->id != req->call_id || req->id <= n->request.id)
				return 0;
			n->call_id = req->call_id;
			break;
		case UKN_COPIED:
		case UKN_HOST_RESULT:
		case UKN_EMU_WAIT:
			if (!n->in_call || req->id <= n->request.id || req->call_id != n->call_id)
				return 0;
			break;
		case UKN_STAGED:
			break;
		default:
			return -EPROTO;
		}
		/* A host thread blocks until its one outstanding RPC completes. */
		if (n->pending)
			return -EIO;
		n->request = *req;
		WRITE_ONCE(n->pending, true);
		*delivered = true;
		wake_up_all(&n->wait);
	}
	return 0;
}

static int native_deliver(const struct ukn_request *req)
{
	bool delivered = false;
	int ret = native_deliver_inner(req, &delivered);

	if (!delivered && (req->flags & UKN_REQ_PULL))
		uk_native_host(UK_YIELD_NATIVE_TAKE_FRAME, req->id, 0, 0);
	return ret;
}

/* A lost host waiter can no longer carry the guest exit status. Stop
 * the corresponding guest group without holding the slot lock.
 */
static void native_waiter_lost(u32 slot, u32 generation)
{
	struct pid *pid;

	scoped_guard(spinlock_irqsave, &native_lock) {
		struct native_task *n = xa_load(&native_tasks, slot);

		if (!n || n->task || !n->waiter.tgid || (generation && n->generation != generation))
			return;
		pid = get_pid(n->waiter.tgid);
	}
	kill_pid(pid, SIGKILL, 1);
	put_pid(pid);
}

static DEFINE_SPINLOCK(recv_lock);
static bool recv_work_active;
static bool recv_irq_seen;
static bool recv_has_deferred;
static struct ukn_request recv_deferred_req;
static long recv_deferred_err;

/* Data-plane events only touch native_lock and wake_up_all() so they are
 * safe to deliver directly inside hardirq without hopping through kworker.
 * Control events (CREATE_TASK, DROP_MAP, EXIT, CANCEL_SYSCALL) defer to
 * receive_work while preserving strict FIFO causal ordering.
 */
static bool native_is_fast_event(const struct ukn_request *req)
{
	switch (req->type) {
	case UKN_SYSCALL:
	case UKN_COPIED:
	case UKN_HOST_RESULT:
	case UKN_EMU_WAIT:
	case UKN_STAGED:
	case UKN_EXEC:
	case UKN_LAUNCH_FAILED:
		return true;
	default:
		return false;
	}
}

static void native_go_offline(void)
{
	struct native_task *n;
	unsigned long index;

	scoped_guard(spinlock_irqsave, &native_lock) {
		offline = true;
		xa_for_each(&native_tasks, index, n) {
			if (n->task || (n->owner && n->start_error > 0))
				native_finish(n, 125 << 8);
			native_retire_locked(n);
		}
	}
	for (index = 0;;) {
		struct pid *pid = NULL;

		scoped_guard(spinlock_irqsave, &native_lock) {
			xa_for_each_start(&native_tasks, index, n, index) {
				if (!n->task && n->waiter.tgid) {
					pid = get_pid(n->waiter.tgid);
					index++;
					break;
				}
			}
		}
		if (!pid)
			break;
		kill_pid(pid, SIGKILL, 1);
		put_pid(pid);
	}
}

/* Drain deferred control events and any queued follow-ups in FIFO order. */
static void native_receive(struct work_struct *work)
{
	struct ukn_request req = { };
	u64 gpa = uk_ptr_to_gpa(&req, sizeof(req));
	unsigned long flags;
	bool have_first = false;
	long first_err = 0;

	spin_lock_irqsave(&recv_lock, flags);
	first_err = recv_deferred_err;
	recv_deferred_err = 0;
	if (recv_has_deferred) {
		req = recv_deferred_req;
		recv_has_deferred = false;
		have_first = true;
	}
	spin_unlock_irqrestore(&recv_lock, flags);

	if (first_err)
		goto offline_out;

	for (;;) {
		if (!have_first) {
			long ret = uk_native_host(UK_YIELD_NATIVE_RECV, gpa, 0, 0);

			if (ret == -EAGAIN) {
				spin_lock_irqsave(&recv_lock, flags);
				if (recv_irq_seen) {
					recv_irq_seen = false;
					spin_unlock_irqrestore(&recv_lock, flags);
					continue;
				}
				recv_work_active = false;
				spin_unlock_irqrestore(&recv_lock, flags);
				return;
			}
			if (ret)
				goto offline_out;
		}
		have_first = false;
		if (native_deliver(&req))
			goto offline_out;
		if (req.type == UKN_EXIT && req.generation)
			native_waiter_lost(req.slot, req.generation);
	}

offline_out:
	native_go_offline();
	spin_lock_irqsave(&recv_lock, flags);
	recv_work_active = false;
	recv_irq_seen = false;
	spin_unlock_irqrestore(&recv_lock, flags);
}

static DECLARE_WORK(receive_work, native_receive);

static irqreturn_t native_irq(int irq, void *dev_id)
{
	struct ukn_request req = { };
	u64 gpa = uk_ptr_to_gpa(&req, sizeof(req));
	unsigned long flags;

	spin_lock_irqsave(&recv_lock, flags);
	if (recv_work_active) {
		recv_irq_seen = true;
		spin_unlock_irqrestore(&recv_lock, flags);
		return IRQ_HANDLED;
	}
	spin_unlock_irqrestore(&recv_lock, flags);

	for (;;) {
		long ret = uk_native_host(UK_YIELD_NATIVE_RECV, gpa, 0, 0);

		if (ret == -EAGAIN)
			return IRQ_HANDLED;
		if (!ret && native_is_fast_event(&req)) {
			int err = native_deliver(&req);

			if (!err)
				continue;
			ret = err;
		}
		spin_lock_irqsave(&recv_lock, flags);
		if (ret) {
			recv_deferred_err = ret;
		} else {
			recv_deferred_req = req;
			recv_has_deferred = true;
		}
		recv_work_active = true;
		spin_unlock_irqrestore(&recv_lock, flags);
		queue_work(system_dfl_wq, &receive_work);
		return IRQ_HANDLED;
	}
}

/* A private mm must not accumulate the parent's scratch mappings on
 * every fork. Set DONTCOPY at creation, before another thread can fork.
 */
static unsigned long native_buffer_map(unsigned long size, unsigned long prot)
{
	unsigned long flags = MAP_PRIVATE | MAP_ANONYMOUS;
	unsigned long populate, addr;
	int ret;

	ret = security_mmap_file(NULL, prot, flags);
	if (ret)
		return ret;
	if (mmap_write_lock_killable(current->mm))
		return -EINTR;
	addr = do_mmap(NULL, 0, size, prot, flags, mk_vma_flags(VMA_DONTCOPY_BIT),
		       0, &populate, NULL);
	mmap_write_unlock(current->mm);
	return addr;
}

static int native_buffers(struct native_task *n)
{
	unsigned long addr, guard;

	addr = native_buffer_map(NATIVE_MAP_SIZE, PROT_READ | PROT_WRITE);
	if (IS_ERR_VALUE(addr))
		return addr;
	guard = native_buffer_map(PAGE_SIZE, PROT_NONE);
	if (IS_ERR_VALUE(guard)) {
		native_buffer_unmap(addr, NATIVE_MAP_SIZE);
		return guard;
	}
	WRITE_ONCE(n->buffer, (void __user *)addr);
	n->guard = (void __user *)guard;
	return 0;
}

struct native_proc_counts {
	unsigned int active, slots, buffers, pending;
	unsigned int queued, calls, sleeping, waiters;
};

static void native_collect_stats(struct native_proc_counts *out)
{
	struct native_task *n;
	unsigned long index;

	memset(out, 0, sizeof(*out));
	guard(spinlock_irqsave)(&native_lock);
	xa_for_each(&native_tasks, index, n) {
		out->active += n->owner && (!n->creator || n->owner != n->creator->owner);
		out->slots += n->owner || n->task || n->waiter.tgid;
		out->buffers += !!READ_ONCE(n->buffer);
		out->pending += n->pending || n->in_call || n->waiter.id;
		out->queued += n->pending;
		out->calls += n->in_call;
		out->waiters += !!n->waiter.id;
		if (n->in_call && n->owner && n->owner != current &&
		    !task_is_running(n->owner))
			out->sleeping++;
	}
}

static int native_stats_show(struct seq_file *seq, void *unused)
{
	struct native_proc_counts c;

	native_collect_stats(&c);
	seq_printf(seq, "tasks %u\nslots %u\nbuffers %u\npending %u\n",
		   c.active, c.slots, c.buffers, c.pending);
	return 0;
}

static int native_transport_show(struct seq_file *seq, void *unused)
{
	struct native_proc_counts c;
	unsigned int spares = 0;
	unsigned long index;

	native_collect_stats(&c);
	seq_printf(seq, "task_limit %u\nwindows %u\nactive_windows %d\n",
		   task_limit, window_count, atomic_read(&active_windows));
	seq_printf(seq, "tasks %u\nqueued %u\nin_call %u\nsleeping %u\nwaiters %u\n",
		   c.active, c.queued, c.calls, c.sleeping, c.waiters);
	seq_printf(seq, "buffer_bytes %lu\n", c.buffers * NATIVE_MAP_SIZE);
	seq_printf(seq, "private_bytes %lld\npeak_private_bytes %lld\n",
		   atomic64_read(&private_bytes), atomic64_read(&peak_private_bytes));
	seq_printf(seq, "transfers %lld\ntransfer_bytes %lld\nlongest_transfer_ns %lld\nfaults %lld\n",
		   atomic64_read(&transfers), atomic64_read(&transfer_bytes),
		   atomic64_read(&longest_transfer_ns), atomic64_read(&faults));
	for (index = 0; index < window_count; index++) {
		struct native_window_stats *stats = per_cpu_ptr(&native_windows, index);

		spares += !!READ_ONCE(stats->spare);
		seq_printf(seq, "cpu%lu_active %u\ncpu%lu_longest_ns %llu\n",
			   index, READ_ONCE(stats->active), index, READ_ONCE(stats->longest_ns));
	}
	seq_printf(seq, "cached_bytes %zu\n", spares * sizeof(struct ukn_slot));
	return 0;
}

static int __init native_user_init(void)
{
	int ret;

	if (!task_limit)
		return 0;
	ret = request_irq(UKN_IRQ, native_irq, 0, "kw_native", NULL);
	if (ret) {
		offline = true;
		return ret;
	}
	if (!proc_create_single("kw_native_stats", 0444, NULL, native_stats_show))
		goto fail;
	if (!proc_create_single("kw_native_transport", 0444, NULL, native_transport_show))
		goto remove_stats;
	return 0;
remove_stats:
	remove_proc_entry("kw_native_stats", NULL);
fail:
	offline = true;
	free_irq(UKN_IRQ, NULL);
	return -ENOMEM;
}
device_initcall(native_user_init);

static void native_check_exit(struct native_task *n)
{
	/* Pair with native_finish() before checking the exit scope. */
	int status = smp_load_acquire(&n->exit_status);

	if (status < 0)
		return;
	if (n->group_exit)
		do_group_exit(status);
	do_exit(status);
}

static bool native_request_ready(struct native_task *n)
{
	return READ_ONCE(n->exit_status) >= 0 || READ_ONCE(n->pending);
}

static int native_pull(struct native_task *n, const struct ukn_request *req)
{
	if (req->type == UKN_SYSCALL) {
		/* Prepared inputs replace their entire prefix. Reads and
		 * getcwd copy out only the bytes produced by this syscall.
		 */
		bool clear = !req->prepared &&
			     req->nr != (NATIVE_APP_ARCH == UKN_X86_64 ? 79 : __NR_getcwd);

		n->frame = native_alloc_frame(sizeof(*n->frame), clear);
		/* The caller can still return ENOMEM without pulling anything. */
		if (!n->frame) {
			if (req->flags & UKN_REQ_PULL)
				uk_native_host(UK_YIELD_NATIVE_TAKE_FRAME, req->id, 0, 0);
			return 0;
		}
	}
	if (!(req->flags & UKN_REQ_PULL))
		return 0;
	if (!n->frame) {
		uk_native_host(UK_YIELD_NATIVE_TAKE_FRAME, req->id, 0, 0);
		return -EPROTO;
	}
	{
		size_t meta = ukn_metadata_size(req);
		s64 got = uk_native_host(UK_YIELD_NATIVE_TAKE_FRAME, req->id,
					 uk_ptr_to_gpa(n->frame, sizeof(*n->frame)), meta);

		if (got >= 0) {
			u32 pull_off = (u32)((u64)got >> 32) & 0xffffU;
			u32 pull_len = (u32)got;

			atomic64_inc(&transfers);
			atomic64_add(pull_off == 0 && pull_len > UKN_PAGE_SIZE ?
				     meta + (pull_len - UKN_PAGE_SIZE) : pull_len,
				     &transfer_bytes);
			/* 60-64 KiB overflow: metadata pulled inline; fetch data slice. */
			if (pull_off == 0 && pull_len == meta && req->input_len)
				return native_transfer_parts(req, n->frame, NULL, UKN_PULL,
							     false, req->input_len);
			return 0;
		}
	}
	return native_transfer(req, n->frame, NULL, UKN_PULL, req->input_len);
}

/* Accessing a syscall argument on the host can fault during COPY_IN,
 * CHECK_OUT or even clone's TID stores. Reply before resuming the wait.
 * A continuation may hold a mutex or own an unborn child, so leave all
 * exit handling to its caller until the reservation has been resolved.
 */
static int native_wait_request(struct native_task *n, struct ukn_request *req, bool continuing)
{
	for (;;) {
		int ret = 0;

		if (continuing) {
			wait_event(n->wait, native_request_ready(n) ||
				   (n->fork_locked && READ_ONCE(n->created_tid)));
			/* A host vfork parent may still be waiting for the child
			 * long after the child inherited its descriptor table.
			 */
			if (n->fork_locked && READ_ONCE(n->created_tid)) {
				n->fork_locked = false;
				mutex_unlock(&n->runtime->lock);
				if (!native_request_ready(n))
					continue;
			}
		} else {
			ret = wait_event_interruptible(n->wait, native_request_ready(n));
		}
		scoped_guard(spinlock_irqsave, &native_lock) {
			if (ret || !n->pending)
				return ret ?: -EIO;
			*req = n->request;
			n->pending = false;
			n->in_call = true;
		}
		if (req->type != UKN_FAULT) {
			ret = native_pull(n, req);
			/* Fatal host exit may withdraw a delivered round before
			 * its first copy. Preserve the real Linux wait status.
			 */
			if (ret == -ENOENT)
				wait_event(n->wait, READ_ONCE(n->exit_status) >= 0);
			return ret;
		}
		return -EPROTO;
	}
}

static void native_recv(struct native_task *n, struct ukn_request *req)
{
	int ret = native_wait_request(n, req, false);

	native_check_exit(n);
	if (ret)
		do_exit(125 << 8);
}

static void native_send(struct native_task *n, const struct ukn_request *req,
			struct ukn_response *resp, bool push_meta)
{
	long ret;

	native_check_exit(n);
	ret = native_reply(n, req, resp, push_meta);
	if (ret == -ENOENT) {
		/* Host death can invalidate a response before EXIT arrives. */
		wait_event_interruptible(n->wait, READ_ONCE(n->exit_status) >= 0);
		native_check_exit(n);
	}
	if (ret)
		do_exit(125 << 8);
}

static long native_syscall6(struct native_task *n, int nr, unsigned long a0,
			    unsigned long a1, unsigned long a2, unsigned long a3,
			    unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = current_pt_regs();
	unsigned long pc = regs->user.pc;
	long ret;

	/* Enter as for SVC, with interrupts disabled and real guest pointers. */
	local_irq_disable();
	irqentry_exit_to_user_mode(regs);
	/* Exit work can consume the notify flag before do_syscall(). */
	if (unlikely(READ_ONCE(n->exit_status) >= 0 || READ_ONCE(n->cancelled))) {
		irqentry_enter_from_user_mode(regs);
		local_irq_enable();
		native_check_exit(n);
		return -EINTR;
	}
	regs->user.x[8] = nr;
	regs->user.x[0] = a0;
	regs->user.x[1] = a1;
	regs->user.x[2] = a2;
	regs->user.x[3] = a3;
	regs->user.x[4] = a4;
	regs->user.x[5] = a5;
	do_syscall(regs);
	regs->cause = PT_CAUSE_NONE;
	irqentry_enter_from_user_mode(regs);
	wasm_poll_irqs(regs);
	local_irq_enable();

	/* Only the host can restart after signal delivery. A canceled
	 * kwfile getcwd or pipe transfer may leave a raw restart code
	 * if the notify flag was already consumed by other exit work.
	 */
	ret = regs->user.x[0];
	if (regs->user.pc != pc || ret == -ERESTARTSYS || ret == -ERESTARTNOINTR ||
	    ret == -ERESTARTNOHAND || ret == -ERESTART_RESTARTBLOCK) {
		regs->user.pc = pc;
		return -EINTR;
	}
	return ret;
}

static long native_call(struct native_task *n, struct ukn_request *req,
			struct ukn_response *resp, bool *push_meta)
{
	struct native_decoded dec = native_decode(req->nr);
	struct ukn_slot *slot = n->frame;
	int nr = dec.nr;

	if (!slot)
		return -ENOMEM;
	switch (dec.cat) {
	case NATIVE_CAT_CORE:
		break;
	default:
		return -ENOSYS;
	}

	if (nr == __NR_prctl) {
		int opt = (int)READ_ONCE(slot->args[0]);

		if (opt != PR_SET_NO_NEW_PRIVS && opt != PR_GET_NO_NEW_PRIVS)
			return -EINVAL;
		return native_syscall6(n, __NR_prctl, opt, READ_ONCE(slot->args[1]),
				       READ_ONCE(slot->args[2]), READ_ONCE(slot->args[3]),
				       READ_ONCE(slot->args[4]), 0);
	}
	if (nr == __NR_getuid || nr == __NR_geteuid ||
	    nr == __NR_getgid || nr == __NR_getegid)
		return native_syscall6(n, nr, 0, 0, 0, 0, 0, 0);
	if (nr == __NR_setgroups) {
		if (READ_ONCE(slot->args[0]) != 0)
			return -EOPNOTSUPP;
		return native_syscall6(n, __NR_setgroups, 0, 0, 0, 0, 0, 0);
	}
	if (nr == __NR_setresuid || nr == __NR_setresgid)
		return native_syscall6(n, nr, (u32)READ_ONCE(slot->args[0]),
				       (u32)READ_ONCE(slot->args[1]),
				       (u32)READ_ONCE(slot->args[2]), 0, 0, 0);

	if (nr == __NR_uname) {
		long ret;

		BUILD_BUG_ON(sizeof(struct new_utsname) != 390);
		ret = native_syscall6(n, __NR_uname, (unsigned long)n->buffer, 0, 0, 0, 0, 0);
		if (ret)
			return ret;
		if (copy_from_user(slot->data, n->buffer, sizeof(struct new_utsname)))
			return -EFAULT;
		resp->arg = 0;
		resp->len = sizeof(struct new_utsname);
		return 0;
	}

	return -ENOSYS;
}

void uk_native_user_loop(struct pt_regs *regs)
{
	struct native_task *n;
	struct ukn_request req;

	regs->cause = PT_CAUSE_NONE;
	irqentry_enter_from_user_mode(regs);
	local_irq_enable();
	n = native_current();
	if (WARN_ON_ONCE(!n))
		do_exit(125 << 8);
	native_check_exit(n);
	if (!n->buffer && native_buffers(n))
		do_exit(125 << 8);

	for (;;) {
		struct ukn_response resp = { .action = UKN_RETURN };
		bool push_meta = false;

		native_recv(n, &req);
		if (req.type != UKN_SYSCALL)
			do_exit(125 << 8);
		resp.result = native_call(n, &req, &resp, &push_meta);
		/* Direct VFS calls can defer fput until the next user return. */
		if (task_work_pending(current))
			task_work_run();
		resp.id = req.id;
		/* Once the host reads this reply it can immediately submit and
		 * cancel a new connect. Retire only the completed request.
		 */
		scoped_guard(spinlock_irqsave, &native_lock) {
			n->in_call = false;
			if (n->cancelled) {
				WRITE_ONCE(n->cancelled, false);
				clear_notify_signal();
			}
		}
		native_send(n, &req, &resp, push_meta);
		native_free_frame(n->frame, sizeof(*n->frame));
		n->frame = NULL;
	}
}
