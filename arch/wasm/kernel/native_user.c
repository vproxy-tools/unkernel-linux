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
#include <linux/filelock.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/ethtool.h>
#include <linux/filter.h>
#include <linux/blkdev.h>
#include <linux/inetdevice.h>
#include <linux/route.h>
#include <uapi/linux/memfd.h>
#include <uapi/linux/vm_sockets.h>
#ifndef EXT4_IOC_RESIZE_FS
#define EXT4_IOC_RESIZE_FS _IOW('f', 16, __u64)
#endif
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/irq-entry-common.h>
#include <linux/magic.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/netdevice.h>
#include <linux/pipe_fs_i.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/ptrace.h>
#include <linux/refcount.h>
#include <linux/sched/xacct.h>
#include <linux/sched/signal.h>
#include <linux/pid_namespace.h>
#include <linux/sched/task.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/splice.h>
#include <linux/sockios.h>
#include <linux/stat.h>
#include <linux/task_work.h>
#include <linux/tty.h>
#include <linux/uio.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <asm/irq.h>
#include <asm/wasm.h>
#include <asm/native.h>
#include <asm/termios.h>
#include <asm/unistd.h>
#include <asm/syscall.h>
#include <linux/nospec.h>
#include "../../../fs/kwfile.h"
#include <uk_native.h>
#include <uk_native_kernel.h>
#include <uk_device_ids.h>
#include <uk_runtime_abi.h>
#include <net/sock.h>
#include "native_user.h"

#ifdef __aarch64__
#define NATIVE_APP_ARCH UKN_AARCH64
#define NATIVE_NR(name) __NR_##name
#define x86_call(nr, name) false
#else
#define NATIVE_APP_ARCH UKN_X86_64
#ifdef CONFIG_KW_X64_ABI
#define NATIVE_NR(name) __NR_##name
#else
#include "native_unistd.h"
#define NATIVE_NR(name) __NR_native_##name
#endif
#define x86_call(nr, name) ((nr) == NATIVE_NR(name))
#endif

/* A private metadata page follows each thread's payload for its guest iovec. */

/* Anonymous placeholder files for Host runtime libraries. Linux VFS handles
 * dup, close_range, fork inheritance, CLOEXEC on exec, poll readiness and
 * epoll EPERM natively without a parallel descriptor shadow table.
 */
static atomic_t runtime_objects = ATOMIC_INIT(0);

static int native_runtime_release(struct inode *inode, struct file *file)
{
	atomic_dec(&runtime_objects);
	return 0;
}

static const struct file_operations native_runtime_fops = {
	.release = native_runtime_release,
};

static bool is_native_runtime_file(const struct file *file)
{
	return file && file->f_op == &native_runtime_fops;
}

static struct file *native_runtime_file_alloc(void)
{
	struct file *file = anon_inode_getfile("[ukn-runtime]", &native_runtime_fops,
					       NULL, O_RDONLY);

	if (!IS_ERR(file))
		atomic_inc(&runtime_objects);
	return file;
}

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
	struct native_task *exec_owner; /* protected by native_lock */
};

static struct native_runtime *native_runtime_alloc(struct native_family *family)
{
	struct native_runtime *rt = kzalloc_obj(*rt);

	if (rt) {
		refcount_set(&rt->refs, 1);
		mutex_init(&rt->lock);
		if (family) {
			refcount_inc(&family->refs);
		} else {
			family = kzalloc_obj(*family);
			if (!family) {
				kfree(rt);
				return NULL;
			}
			refcount_set(&family->refs, 1);
			INIT_LIST_HEAD(&family->maps);
		}
		rt->family = family;
	}
	return rt;
}

/* A host child waiting for a guest thread group has no syscall owner.
 * The pinned TGID, unlike a thread or an mm, survives subsequent execs.
 */
struct native_waiter {
	struct pid *tgid;
	u64 family, id, call_id, pidns_inum;
	u32 nr;
};

struct native_reexec {
	struct ukn_request *request;
	struct mm_struct *old_mm;
	void *map;
	u64 blocked, ignored;
	bool committed, root_emu, checked_emu;
};

/*
 * One binding per native thread. The two sides can exit in
 * either order. RPC data belongs to the active call, never the binding.
 */
static int __init native_relay_init(void);

struct native_task {
	struct file **bpf_output;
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
	u8 self_signal;
	u8 frame_pool_id;
	u8 ring_slot_id;
	u8 pending_ring_id;
	u64 last_ring_reply_ns;
	u32 recycle_poll_ns;
};

#define UKN_ARENA_POOL_SLOTS 4U
static struct ukn_slot *native_pool[UKN_ARENA_POOL_SLOTS];
static unsigned int native_pool_count __ro_after_init;

/* Shared ring memory is accessed concurrently by the Host kernel on other
 * physical CPUs even when this Guest kernel is UP (!CONFIG_SMP), where Linux
 * smp_* barriers compile to compiler barriers only. Always emit real hardware
 * barriers for host-shared ring fields.
 */
#define ring_load_acq(p)     __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define ring_store_rel(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define ring_mb()            __atomic_thread_fence(__ATOMIC_SEQ_CST)

static struct ukn_ring_ctrl *native_ring_ctrl __ro_after_init;
static struct ukn_slot *native_ring_slots __ro_after_init;
static DEFINE_SPINLOCK(ring_sq_lock);

static DEFINE_XARRAY_FLAGS(native_tasks, XA_FLAGS_ALLOC);
static unsigned int task_limit __ro_after_init;
static unsigned int window_count __ro_after_init;
static unsigned int binding_count;
static u32 last_generation;
static DEFINE_SPINLOCK(native_lock);
static bool offline;

#include "native_transfer.h"
#include "native_maps.h"

static void native_runtime_put(struct native_runtime *rt)
{
	if (rt && refcount_dec_and_test(&rt->refs)) {
		if (refcount_dec_and_test(&rt->family->refs)) {
			native_maps_exit(rt->family);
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
	BUILD_BUG_ON(sizeof(struct ukn_exec) != 72);
	BUILD_BUG_ON(sizeof(struct ukn_exec_input) != 40);
	BUILD_BUG_ON(sizeof(struct ukn_signal) != 24);
	if (!cpus || cpus > UKN_MAX_CPUS)
		panic("Invalid native window count");
	limit = uk_native_host(UK_YIELD_NATIVE_CONFIG, UKN_VERSION, UKN_SLOT_SIZE, cpus);
	if (limit <= 0 || limit > UKN_MAX_TASKS)
		panic("Invalid native session configuration: %ld", limit);
	task_limit = limit;
	window_count = cpus;
	{
		long host_pid_max = uk_native_host(UK_YIELD_NATIVE_PID_MAX, 0, 0, 0);

		if (host_pid_max >= 32768 && host_pid_max < init_pid_ns.pid_max)
			init_pid_ns.pid_max = (int)host_pid_max;
	}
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

static struct native_task *native_claim(struct native_task *creator)
{
	struct native_task *n __free(kfree) = NULL;
	int ret;

	/* Exhaustion is EAGAIN even under memory pressure. Recheck under
	 * the index lock before publishing this reservation.
	 */
	if (READ_ONCE(binding_count) >= task_limit)
		return ERR_PTR(-EAGAIN);
	n = kzalloc_obj(*n);
	if (!n)
		return ERR_PTR(-ENOMEM);
	init_waitqueue_head(&n->wait);
	n->owner = current;
	n->creator = creator;
	n->exit_status = -1;
	n->start_error = creator ? 0 : 1; /* 1 = launch in progress */

	guard(spinlock_irqsave)(&native_lock);
	if (offline)
		return ERR_PTR(-EIO);
	if (binding_count >= task_limit || last_generation == U32_MAX)
		return ERR_PTR(-EAGAIN);
	/* No new child may appear after an image transition starts. */
	if (creator && (current->signal->native_changing || creator->runtime->exec_owner ||
			creator->exit_status >= 0))
		return ERR_PTR(-EAGAIN);
	ret = xa_alloc(&native_tasks, &n->slot, n, XA_LIMIT(0, task_limit - 1), GFP_ATOMIC);
	if (ret)
		return ERR_PTR(ret == -EBUSY ? -EAGAIN : ret);
	n->generation = ++last_generation;
	WRITE_ONCE(binding_count, binding_count + 1);
	return no_free_ptr(n);
}

static struct native_task *native_current(void)
{
	return current->thread.native;
}

void uk_native_self_signal(int sig)
{
	struct native_task *n = native_current();

	if (test_thread_flag(TIF_KW_NATIVE) && n)
		n->self_signal = sig;
	else
		send_sig(sig, current, 0);
}

static void native_signal_ready_locked(struct signal_struct *sig)
{
	lockdep_assert_held(&native_lock);
	WRITE_ONCE(sig->native_changing, false);
	/* A new owner may already be switching by the time a sender wakes. */
	WRITE_ONCE(sig->native_signal_epoch, sig->native_signal_epoch + 1);
	wake_up_all(&sig->native_signal_wait);
}

static void native_signal_ready(struct signal_struct *sig)
{
	guard(spinlock_irqsave)(&native_lock);
	native_signal_ready_locked(sig);
}

/* Signals must not follow a host task across an exec mode change. Drain
 * sends to the old image before requesting the switch, then let waiting
 * callers resolve the pinned guest PID again on commit or rollback.
 */
static bool native_signal_pause(struct signal_struct *sig, struct native_task *n)
{
	struct native_task *peer;
	unsigned long index;

	scoped_guard(spinlock_irqsave, &native_lock) {
		/* Pair with native_claim(). Reject if a child clone is in flight. */
		xa_for_each(&native_tasks, index, peer)
			if (peer->creator && peer->creator->owner &&
			    same_thread_group(peer->creator->owner, current))
				return false;
		WRITE_ONCE(sig->native_changing, true);
	}
	wait_event(sig->native_signal_wait, !READ_ONCE(sig->native_signallers));
	guard(spinlock_irqsave)(&native_lock);
	if (sig->native_host_killed || (n && n->exit_status >= 0)) {
		native_signal_ready_locked(sig);
		return false;
	}
	return true;
}

/* Keep the original delivery scope and siginfo if an exec has resumed
 * emulation while the caller held a reference to this PID.
 */
static int native_kill_pid(struct pid *pid, int sig, enum pid_type type,
			   struct kernel_siginfo *info, bool supplied)
{
	bool supported = !supplied && type != PIDTYPE_PID;
	struct task_struct *p;
	int ret;

	for (;;) {
		struct signal_struct *sig_st = NULL;
		u64 proc_id = 0, epoch = 0;

		rcu_read_lock();
		p = pid_task(pid, PIDTYPE_PID);
		if (!p) {
			ret = -ESRCH;
			break;
		}
		ret = uk_native_kill_permission(p, sig, info);
		if (ret)
			break;
		scoped_guard(spinlock_irqsave, &native_lock) {
			sig_st = p->signal;
			if (sig_st->native_changing) {
				epoch = sig_st->native_signal_epoch;
				get_task_struct(p);
			} else if (sig_st->native_process_id) {
				if (!supported) {
					ret = -EOPNOTSUPP;
					sig_st = NULL;
				} else {
					proc_id = sig_st->native_process_id;
					sig_st->native_signallers++;
					get_task_struct(p);
				}
			} else {
				sig_st = NULL;
			}
		}
		if (ret)
			break;
		if (!sig_st) {
			ret = sig ? do_send_sig_info(sig, info, p, type) : 0;
			/* A concurrent de_thread can replace a leader. */
			if (ret != -ESRCH || p == pid_task(pid, PIDTYPE_PID))
				break;
			rcu_read_unlock();
			continue;
		}
		rcu_read_unlock();
		if (!proc_id) {
			/* A group signal can already be pending on the sender
			 * itself. Finish the fan-out across an exec in that case.
			 */
			int state = TASK_INTERRUPTIBLE;

			if (type == PIDTYPE_PGID && sig && signal_pending(current))
				state = TASK_UNINTERRUPTIBLE;
			ret = wait_event_state(sig_st->native_signal_wait,
					       READ_ONCE(sig_st->native_signal_epoch) != epoch,
					       state);
			put_task_struct(p);
			if (ret)
				return -EINTR;
			continue;
		}

		{
			pid_t sender_pid = task_tgid_nr_ns(current, ns_of_pid(pid));

			ret = uk_native_host(UK_YIELD_NATIVE_SIGNAL, proc_id,
					     (u64)(u32)sig | ((u64)(u32)sender_pid << 32), 0);
		}
		scoped_guard(spinlock_irqsave, &native_lock) {
			if (!ret && sig == SIGKILL)
				sig_st->native_host_killed = true;
			if (!--sig_st->native_signallers)
				wake_up_all(&sig_st->native_signal_wait);
		}
		put_task_struct(p);
		return ret;
	}
	rcu_read_unlock();
	return ret;
}

/* A group can have arbitrarily many emulated recipients. Only native
 * bindings can require a sleeping handoff, so the deferred list is bounded
 * by the slot count. Record the original traversal order for errno selection.
 */
struct native_recipient {
	struct pid *tgid;
	unsigned int order;
};

struct native_group_signal {
	struct native_recipient *targets;
	struct kernel_siginfo *info;
	enum pid_type type;
	unsigned int slots, count, last;
	int result;
};

static void native_group_result(struct native_group_signal *group, unsigned int order, int err)
{
	/* kill(-1) keeps the last non-EPERM result. A process group
	 * succeeds if any recipient succeeded, else returns the last error.
	 */
	if (group->type == PIDTYPE_MAX) {
		if (err == -EPERM)
			return;
	} else if (!err) {
		group->result = 0;
		group->last = UINT_MAX;
		return;
	}
	if (order > group->last) {
		group->last = order;
		group->result = err;
	}
}

static void native_group_member(struct native_group_signal *group, struct task_struct *p,
				int sig)
{
	unsigned int i;
	int err;

	group->count++;
	for (i = 0; i < group->slots; i++) {
		if (group->targets[i].tgid != task_tgid(p))
			continue;
		/* One entry per process, even if several slots share this TGID. */
		get_pid(group->targets[i].tgid);
		group->targets[i].order = group->count;
		return;
	}
	/* Preserve Linux's ordering against concurrent fork for local tasks. */
	err = group_send_sig_info(sig, group->info, p, group->type);
	native_group_result(group, group->count, err);
}

static int native_kill_group(pid_t pid, struct pid *pgid, int sig,
			     struct kernel_siginfo *info, bool supplied)
{
	struct native_group_signal group = {
		.info = info,
		.type = pid == -1 ? PIDTYPE_MAX : PIDTYPE_PGID,
	};
	struct native_recipient *targets __free(kvfree) = NULL;
	struct task_struct *p;
	struct native_task *n;
	unsigned long index;
	unsigned int i, capacity;

	if (pid == INT_MIN)
		return -ESRCH;
	/* Grow outside both locks. Only bindings, not all guest processes,
	 * can need a deferred reference.
	 */
	unsigned long irq_flags;

	for (;;) {
		capacity = READ_ONCE(binding_count);
		targets = kvcalloc(capacity, sizeof(*targets), GFP_KERNEL);
		if (!targets)
			return -ENOMEM;
		read_lock(&tasklist_lock);
		spin_lock_irqsave(&native_lock, irq_flags);
		if (binding_count <= capacity)
			break;
		spin_unlock_irqrestore(&native_lock, irq_flags);
		read_unlock(&tasklist_lock);
		kvfree(no_free_ptr(targets));
	}
	group.targets = targets;
	xa_for_each(&native_tasks, index, n) {
		struct signal_struct *sig_st;

		if (!n->owner || n->creator)
			continue;
		sig_st = n->owner->signal;
		if (sig_st->native_changing || sig_st->native_process_id)
			group.targets[group.slots++].tgid = task_tgid(n->owner);
	}
	spin_unlock_irqrestore(&native_lock, irq_flags);
	if (pid == -1) {
		for_each_process(p)
			if (task_pid_vnr(p) > 1 && !same_thread_group(p, current))
				native_group_member(&group, p, sig);
	} else {
		if (!pgid)
			pgid = pid ? find_vpid(-pid) : task_pgrp(current);
		do_each_pid_task(pgid, PIDTYPE_PGID, p) {
			native_group_member(&group, p, sig);
		} while_each_pid_task(pgid, PIDTYPE_PGID, p);
	}
	read_unlock(&tasklist_lock);

	for (i = 0; i < group.slots; i++) {
		struct pid *target;
		int err;

		if (!group.targets[i].order)
			continue;
		target = group.targets[i].tgid;
		err = native_kill_pid(target, sig, group.type, info, supplied);
		put_pid(target);
		native_group_result(&group, group.targets[i].order, err);
	}
	return group.count ? group.result : -ESRCH;
}

int uk_native_pidfd_send_signal(struct pid *pid, enum pid_type type, struct kernel_siginfo *info,
				bool supplied)
{
	if (type == PIDTYPE_PGID)
		return native_kill_group(0, pid, info->si_signo, info, supplied);
	return native_kill_pid(pid, info->si_signo, type, info, supplied);
}

void uk_native_tty_signal(struct pid *pgrp, int sig)
{
	native_kill_group(0, pgrp, sig, SEND_SIG_PRIV, false);
}

int uk_native_kill(pid_t pid, int sig)
{
	struct pid *target;
	int ret;

	if (pid <= 0)
		return native_kill_group(pid, NULL, sig, SEND_SIG_NOINFO, false);
	target = find_get_pid(pid);
	ret = native_kill_pid(target, sig, PIDTYPE_TGID, SEND_SIG_NOINFO, false);
	put_pid(target);
	return ret;
}

static void native_abort_ring_slot(u8 ring_id, int err_code)
{
	struct ukn_ring_slot_meta *m;
	u32 k;

	if (!ring_id || !native_ring_ctrl)
		return;
	k = ring_id - 1;
	m = &native_ring_ctrl->slots[k];
	m->resp = (struct ukn_response) {
		.id = m->req_id,
		.slot = m->req.slot,
		.action = UKN_RETURN,
		.result = err_code,
	};
	m->push_off = 0;
	m->push_len = 0;
	ring_store_rel(&m->state, UKN_RSLOT_REPLY_READY);
	ring_mb();
	if (ring_load_acq(&m->app_sleeping))
		uk_native_host(UK_YIELD_NATIVE_RING_WAKE, k, 0, 0);
}

static void native_release_frame(struct ukn_slot *frame, u8 pool_id)
{
	if (!frame)
		return;
	if (pool_id) {
		atomic64_sub(sizeof(*frame), &private_bytes);
		uk_native_host(UK_YIELD_NATIVE_TAKE_FRAME, 0, pool_id - 1,
			       UKN_TAKE_RELEASE);
	} else {
		native_free_frame(frame, sizeof(*frame));
	}
}

static void native_release_task_frame(struct native_task *n)
{
	struct ukn_slot *frame = n->frame;
	u8 pool_id = n->frame_pool_id;
	u8 ring_id = n->ring_slot_id;

	n->frame = NULL;
	n->frame_pool_id = 0;
	n->ring_slot_id = 0;
	if (ring_id) {
		if (frame)
			atomic64_sub(sizeof(*frame), &private_bytes);
		native_abort_ring_slot(ring_id, -EINTR);
		return;
	}
	native_release_frame(frame, pool_id);
}

static void native_detach(struct native_task *n, struct ukn_response *final)
{
	struct native_runtime *rt = n->runtime;
	struct ukn_slot *frame = n->frame;
	u8 pool_id = n->frame_pool_id;
	u8 ring_id = n->ring_slot_id;
	u8 pending_ring = n->pending_ring_id;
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
		if (rt && rt->exec_owner == n)
			rt->exec_owner = NULL;
		if (sig->native_changing && owner == current)
			native_signal_ready_locked(sig);
	}
	n->owner = NULL;
	n->runtime = NULL;
	n->frame = NULL;
	n->frame_pool_id = 0;
	n->ring_slot_id = 0;
	n->pending_ring_id = 0;
	n->exec = NULL;
	n->stage_id = 0;
	n->creator = NULL;
	n->pending = false;
	n->in_call = false;
	/* A waiter receives its reply at group exit, not on image change. */
	kill = n->waiter.id ? 0 : n->task;
	native_retire_locked(n);
	spin_unlock_irqrestore(&native_lock, flags);
	if (pending_ring)
		native_abort_ring_slot(pending_ring, -EINTR);
	if (ring_id) {
		if (frame)
			atomic64_sub(sizeof(*frame), &private_bytes);
		native_abort_ring_slot(ring_id, -EINTR);
	} else {
		native_release_frame(frame, pool_id);
	}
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

static void native_free_exec(struct native_task *n)
{
	if (n->exec && n->exec->map) {
		kvfree(n->exec->map);
		n->exec->map = NULL;
	}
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
	native_free_exec(n);
	native_release(n);
}

static void native_finish(struct native_task *n, int status)
{
	n->task = 0;
	if (n->runtime && n->runtime->exec_owner)
		wake_up_all(&n->runtime->exec_owner->wait);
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

/*
 * A child may run, exit and even give up its slot before the creator
 * receives HOST_RESULT. Record the TID on the creator, then let the new
 * guest task run immediately on its own stack.
 */
static int native_created(const struct ukn_request *req)
{
	struct native_task *n, *creator;
	struct task_struct *child;
	unsigned long flags;

	spin_lock_irqsave(&native_lock, flags);
	n = xa_load(&native_tasks, req->slot);
	if (!n || n->generation != req->generation || !n->creator) {
		spin_unlock_irqrestore(&native_lock, flags);
		return 0;
	}
	creator = n->creator;
	child = n->owner;
	if (!child || creator == n || child == creator->owner ||
	    !req->task || req->arch != NATIVE_APP_ARCH ||
	    req->result <= 0 || req->result > INT_MAX) {
		spin_unlock_irqrestore(&native_lock, flags);
		return -EIO;
	}
	if (thread_group_leader(child)) {
		child->signal->native_child = true;
		child->signal->native_process_id = req->task;
		child->signal->native_threads = 1;
	} else {
		child->signal->native_threads++;
	}
	n->active = true;
	WRITE_ONCE(creator->created_tid, req->result);
	wake_up_all(&creator->wait);
	n->creator = NULL;
	n->task = req->task;
	spin_unlock_irqrestore(&native_lock, flags);
	wake_up_new_task(child);
	return 0;
}

enum native_cat {
	NATIVE_CAT_NONE = 0,
	NATIVE_CAT_CORE,
	NATIVE_CAT_PATH,
	NATIVE_CAT_WAIT,
	NATIVE_CAT_SOCK,
	NATIVE_CAT_MMAP,
};

/* Only forwarded calls are admitted. Never index the emulated table
 * with a native syscall number, even on a mixed-mode VM.
 */
static const u8 native_class[NATIVE_NR(syscalls)] = {
	[NATIVE_NR(mmap)] = NATIVE_CAT_MMAP,
	[NATIVE_NR(read)] = NATIVE_CAT_CORE,
	[NATIVE_NR(write)] = NATIVE_CAT_CORE,
	[NATIVE_NR(close)] = NATIVE_CAT_CORE,
	[NATIVE_NR(fstat)] = NATIVE_CAT_CORE,
	[NATIVE_NR(lseek)] = NATIVE_CAT_CORE,
	[NATIVE_NR(ioctl)] = NATIVE_CAT_CORE,
	[NATIVE_NR(pread64)] = NATIVE_CAT_CORE,
	[NATIVE_NR(pwrite64)] = NATIVE_CAT_CORE,
	[NATIVE_NR(readv)] = NATIVE_CAT_CORE,
	[NATIVE_NR(writev)] = NATIVE_CAT_CORE,
	[NATIVE_NR(dup)] = NATIVE_CAT_CORE,
	[NATIVE_NR(sendfile)] = NATIVE_CAT_CORE,
	[NATIVE_NR(clone)] = NATIVE_CAT_CORE,
	[NATIVE_NR(execve)] = NATIVE_CAT_CORE,
	[NATIVE_NR(kill)] = NATIVE_CAT_CORE,
	[NATIVE_NR(uname)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getrlimit)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setrlimit)] = NATIVE_CAT_CORE,
	[NATIVE_NR(prlimit64)] = NATIVE_CAT_CORE,
	[NATIVE_NR(fcntl)] = NATIVE_CAT_CORE,
	[NATIVE_NR(fsync)] = NATIVE_CAT_CORE,
	[NATIVE_NR(fdatasync)] = NATIVE_CAT_CORE,
	[NATIVE_NR(flock)] = NATIVE_CAT_CORE,
	[NATIVE_NR(ftruncate)] = NATIVE_CAT_CORE,
	[NATIVE_NR(fallocate)] = NATIVE_CAT_CORE,
	[NATIVE_NR(openat)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getdents64)] = NATIVE_CAT_CORE,
	[NATIVE_NR(splice)] = NATIVE_CAT_CORE,
	[NATIVE_NR(dup3)] = NATIVE_CAT_CORE,
	[NATIVE_NR(preadv)] = NATIVE_CAT_CORE,
	[NATIVE_NR(pwritev)] = NATIVE_CAT_CORE,
	[NATIVE_NR(memfd_create)] = NATIVE_CAT_CORE,
	[NATIVE_NR(bpf)] = NATIVE_CAT_CORE,
	[NATIVE_NR(execveat)] = NATIVE_CAT_CORE,
	[NATIVE_NR(copy_file_range)] = NATIVE_CAT_CORE,
	[NATIVE_NR(preadv2)] = NATIVE_CAT_CORE,
	[NATIVE_NR(pwritev2)] = NATIVE_CAT_CORE,
	[NATIVE_NR(pidfd_open)] = NATIVE_CAT_CORE,
	[NATIVE_NR(clone3)] = NATIVE_CAT_CORE,
	[NATIVE_NR(close_range)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getuid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getgid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(geteuid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getegid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getppid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getpgid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getsid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setuid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setgid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setpgid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setsid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setreuid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setregid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(capget)] = NATIVE_CAT_CORE,
	[NATIVE_NR(capset)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getresuid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getresgid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(getgroups)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setgroups)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setresuid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(setresgid)] = NATIVE_CAT_CORE,
	[NATIVE_NR(prctl)] = NATIVE_CAT_CORE,
	[NATIVE_NR(sync)] = NATIVE_CAT_CORE,
	[NATIVE_NR(mount)] = NATIVE_CAT_CORE,
	[NATIVE_NR(reboot)] = NATIVE_CAT_CORE,
	[NATIVE_NR(sethostname)] = NATIVE_CAT_CORE,
	[NATIVE_NR(unshare)] = NATIVE_CAT_CORE,
	[NATIVE_NR(openat2)] = NATIVE_CAT_CORE,
#ifdef __x86_64__
	[NATIVE_NR(open)] = NATIVE_CAT_CORE,
	[NATIVE_NR(dup2)] = NATIVE_CAT_CORE,
	[NATIVE_NR(fork)] = NATIVE_CAT_CORE,
	[NATIVE_NR(vfork)] = NATIVE_CAT_CORE,
	[NATIVE_NR(creat)] = NATIVE_CAT_CORE,
#endif
	[NATIVE_NR(umount2)] = NATIVE_CAT_PATH,
	[NATIVE_NR(newfstatat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(faccessat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(truncate)] = NATIVE_CAT_PATH,
	[NATIVE_NR(getcwd)] = NATIVE_CAT_PATH,
	[NATIVE_NR(chdir)] = NATIVE_CAT_PATH,
	[NATIVE_NR(fchdir)] = NATIVE_CAT_PATH,
	[NATIVE_NR(renameat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(mkdirat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(unlinkat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(linkat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(symlinkat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(readlinkat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(fchmodat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(fchmod)] = NATIVE_CAT_PATH,
	[NATIVE_NR(fchownat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(fchown)] = NATIVE_CAT_PATH,
	[NATIVE_NR(umask)] = NATIVE_CAT_PATH,
	[NATIVE_NR(mknodat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(statfs)] = NATIVE_CAT_PATH,
	[NATIVE_NR(fstatfs)] = NATIVE_CAT_PATH,
	[NATIVE_NR(utimensat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(renameat2)] = NATIVE_CAT_PATH,
	[NATIVE_NR(statx)] = NATIVE_CAT_PATH,
	[NATIVE_NR(faccessat2)] = NATIVE_CAT_PATH,
	[NATIVE_NR(fchmodat2)] = NATIVE_CAT_PATH,
#ifdef __x86_64__
	[NATIVE_NR(stat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(lstat)] = NATIVE_CAT_PATH,
	[NATIVE_NR(access)] = NATIVE_CAT_PATH,
	[NATIVE_NR(rename)] = NATIVE_CAT_PATH,
	[NATIVE_NR(mkdir)] = NATIVE_CAT_PATH,
	[NATIVE_NR(rmdir)] = NATIVE_CAT_PATH,
	[NATIVE_NR(unlink)] = NATIVE_CAT_PATH,
	[NATIVE_NR(link)] = NATIVE_CAT_PATH,
	[NATIVE_NR(symlink)] = NATIVE_CAT_PATH,
	[NATIVE_NR(readlink)] = NATIVE_CAT_PATH,
	[NATIVE_NR(chmod)] = NATIVE_CAT_PATH,
	[NATIVE_NR(chown)] = NATIVE_CAT_PATH,
	[NATIVE_NR(lchown)] = NATIVE_CAT_PATH,
	[NATIVE_NR(mknod)] = NATIVE_CAT_PATH,
#endif
	[NATIVE_NR(ppoll)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(pselect6)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(epoll_create1)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(eventfd2)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(epoll_ctl)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(epoll_pwait)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(epoll_pwait2)] = NATIVE_CAT_WAIT,
#ifdef __x86_64__
	[NATIVE_NR(poll)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(select)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(epoll_create)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(eventfd)] = NATIVE_CAT_WAIT,
	[NATIVE_NR(epoll_wait)] = NATIVE_CAT_WAIT,
#endif
#ifdef CONFIG_NET
	[NATIVE_NR(pipe2)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(socket)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(connect)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(accept)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(sendto)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(recvfrom)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(sendmsg)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(recvmsg)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(shutdown)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(bind)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(listen)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(getsockname)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(getpeername)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(socketpair)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(setsockopt)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(getsockopt)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(accept4)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(recvmmsg)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(sendmmsg)] = NATIVE_CAT_SOCK,
	[NATIVE_NR(setns)] = NATIVE_CAT_SOCK,
#ifdef __x86_64__
	[NATIVE_NR(pipe)] = NATIVE_CAT_SOCK,
#endif
#endif
};

static enum native_cat native_category(u32 nr)
{
	if (nr >= ARRAY_SIZE(native_class))
		return NATIVE_CAT_NONE;
	return native_class[array_index_nospec(nr, ARRAY_SIZE(native_class))];
}

static bool native_open_call(unsigned int nr)
{
	return nr == NATIVE_NR(openat) || nr == NATIVE_NR(openat2) ||
	       x86_call(nr, open) || x86_call(nr, creat);
}

static bool native_cancellable(const struct ukn_request *req)
{
	enum native_cat cat = native_category(req->nr);

	/* A FIFO open can wait after the host has reserved a descriptor. */
	if (native_open_call(req->nr))
		return req->type == UKN_HOST_RESULT;
	if (cat == NATIVE_CAT_SOCK) {
		if (req->nr == NATIVE_NR(accept) || req->nr == NATIVE_NR(accept4))
			return req->type == UKN_HOST_RESULT;
		if (req->nr == NATIVE_NR(sendmsg) || req->nr == NATIVE_NR(recvmsg) ||
		    req->nr == NATIVE_NR(sendmmsg) || req->nr == NATIVE_NR(recvmmsg))
			return req->type == UKN_SYSCALL || req->type == UKN_HOST_RESULT;
		if (req->type == UKN_SYSCALL)
			return req->prepared || req->nr == NATIVE_NR(connect);
		return req->type == UKN_COPIED;
	}
	if (req->type == UKN_SYSCALL) {
		if (req->prepared)
			return true;
		if (cat == NATIVE_CAT_PATH)
			return req->nr == NATIVE_NR(getcwd);
		if (cat == NATIVE_CAT_CORE)
			return req->nr == NATIVE_NR(sendfile) || req->nr == NATIVE_NR(splice);
		if (cat == NATIVE_CAT_WAIT)
			return req->nr == NATIVE_NR(ppoll) || req->nr == NATIVE_NR(pselect6) ||
			       req->nr == NATIVE_NR(epoll_pwait2) || req->nr == NATIVE_NR(epoll_pwait) ||
			       x86_call(req->nr, poll) || x86_call(req->nr, select) ||
			       x86_call(req->nr, epoll_wait);
		return false;
	}
	return req->type == UKN_COPIED;
}

static bool native_prepared_valid(const struct ukn_request *req)
{
	enum native_cat cat = native_category(req->nr);

	if (req->type != UKN_SYSCALL || req->result || req->prepared > UKN_DATA_SIZE)
		return false;
	return (cat == NATIVE_CAT_CORE &&
		(req->nr == NATIVE_NR(read) || req->nr == NATIVE_NR(write) ||
		 req->nr == NATIVE_NR(pread64) || req->nr == NATIVE_NR(pwrite64))) ||
	       (cat == NATIVE_CAT_SOCK &&
		(req->nr == NATIVE_NR(sendto) || req->nr == NATIVE_NR(recvfrom)));
}

static int native_deliver_inner(const struct ukn_request *req, u8 ring_id, bool *delivered)
{
	struct native_task *n;

	if (req->slot >= task_limit)
		return -EIO;
	if (req->type == UKN_DROP_MAP) {
		if (req->task || req->slot || req->generation || req->result <= 0)
			return -EIO;
		native_drop_map(req->result);
		return 0;
	}
	if (req->type != UKN_LAUNCH_FAILED && req->arch != NATIVE_APP_ARCH)
		return -EIO;
	if (req->type != UKN_FAULT && req->prepared && !native_prepared_valid(req))
		return -EPROTO;
	if (req->type == UKN_CREATE_TASK)
		return native_created(req);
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
		case UKN_RESOLVE_EXEC:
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
		case UKN_FAULT:
			if (req->id <= n->request.id || !req->call_id ||
			    (req->id != req->call_id && req->call_id != n->call_id))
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
		n->pending_ring_id = ring_id;
		WRITE_ONCE(n->pending, true);
		*delivered = true;
		wake_up_all(&n->wait);
	}
	return 0;
}

static int native_deliver(const struct ukn_request *req)
{
	bool delivered = false;
	int ret = native_deliver_inner(req, 0, &delivered);

	if (!delivered && (req->flags & UKN_REQ_PULL))
		uk_native_host(UK_YIELD_NATIVE_TAKE_FRAME, req->id, 0, 0);
	return ret;
}

static void native_deliver_ring(const struct ukn_request *req, u32 slot_idx)
{
	bool delivered = false;

	native_deliver_inner(req, (u8)(slot_idx + 1), &delivered);
	if (!delivered)
		native_abort_ring_slot((u8)(slot_idx + 1), -ESRCH);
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
	case UKN_FAULT:
	case UKN_EMU_WAIT:
	case UKN_STAGED:
	case UKN_RESOLVE_EXEC:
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
static void native_drain_ring_sq(void)
{
	unsigned long rflags;
	u32 head, tail;

	if (!native_ring_ctrl ||
	    READ_ONCE(native_ring_ctrl->sq_head) == ring_load_acq(&native_ring_ctrl->sq_tail))
		return;
	spin_lock_irqsave(&ring_sq_lock, rflags);
	head = READ_ONCE(native_ring_ctrl->sq_head);
	tail = ring_load_acq(&native_ring_ctrl->sq_tail);
	while (head != tail) {
		u32 k = native_ring_ctrl->sq_ring[head & UKN_RING_SQ_MASK];

		head++;
		ring_store_rel(&native_ring_ctrl->sq_head, head);
		if (k < UKN_RING_SLOTS) {
			struct ukn_ring_slot_meta *m = &native_ring_ctrl->slots[k];

			if (ring_load_acq(&m->state) == UKN_RSLOT_GUEST_READY) {
				WRITE_ONCE(m->state, UKN_RSLOT_GUEST_BUSY);
				native_deliver_ring(&m->req, k);
			}
		}
	}
	spin_unlock_irqrestore(&ring_sq_lock, rflags);
}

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
		native_drain_ring_sq();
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

	native_drain_ring_sq();
	if (native_ring_ctrl && !ring_load_acq(&native_ring_ctrl->legacy_pending))
		return IRQ_HANDLED;

	spin_lock_irqsave(&recv_lock, flags);
	if (recv_work_active) {
		recv_irq_seen = true;
		spin_unlock_irqrestore(&recv_lock, flags);
		return IRQ_HANDLED;
	}
	spin_unlock_irqrestore(&recv_lock, flags);

	for (;;) {
		long ret;

		native_drain_ring_sq();
		ret = uk_native_host(UK_YIELD_NATIVE_RECV, gpa, 0, 0);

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

/* Shared cross-mode FD admission check (15.5 & 15.6): reject any non-CLOEXEC
 * FD >= 3 or any non-CLOEXEC runtime placeholder on FDs 0..2.
 */
static int native_check_cross_fds(struct files_struct *files, u32 *streams_out)
{
	struct fdtable *fdt;
	unsigned int fd;
	u32 streams = 0;

	guard(spinlock)(&files->file_lock);
	fdt = files_fdtable(files);
	if (find_next_andnot_bit(fdt->open_fds, fdt->close_on_exec, fdt->max_fds, 3) < fdt->max_fds)
		return -EOPNOTSUPP;
	for (fd = 0; fd < 3; fd++) {
		struct file *file = files_lookup_fd_locked(files, fd);

		if (!file || close_on_exec(fd, files))
			continue;
		if (is_native_runtime_file(file))
			return -EOPNOTSUPP;
		streams |= UKN_STREAM(fd);
	}
	if (streams_out)
		*streams_out = streams;
	return 0;
}

/* Both native ABIs and the guest use one 64-bit kernel signal word.
 * Caught handlers reset on exec. Explicitly ignored signals survive.
 */
static void native_exec_signals(struct ukn_exec *exec)
{
	unsigned int sig;

	BUILD_BUG_ON(_NSIG != 64 || sizeof(sigset_t) != sizeof(exec->launch.blocked));
	guard(spinlock_irq)(&current->sighand->siglock);
	exec->launch.blocked = current->blocked.sig[0];
	for (sig = 1; sig <= _NSIG; sig++)
		if (current->sighand->action[sig - 1].sa.sa_handler == SIG_IGN)
			exec->launch.ignored |= sigmask(sig);
}

static void native_activate(struct native_task *n)
{
	sigset_t mask;

	/* No guest signal handlers run once the task leaves kwemu. */
	sigfillset(&mask);
	set_current_blocked(&mask);
	set_thread_flag(TIF_KW_NATIVE);
	native_signal_ready(current->signal);
}

static int native_validate(struct linux_binprm *bprm)
{
	struct elfhdr eh;

	memcpy(&eh, bprm->buf, sizeof(eh));
	return ukn_validate_elf_ex(bprm->file, &eh, NATIVE_APP_ARCH, true,
				   uk_native_has_rootfs());
}

static long native_stage_exec(struct native_task *n, struct ukn_exec *exec, size_t image_len);
static int native_wait_request(struct native_task *n, struct ukn_request *req, bool continuing);
static long native_continue(struct native_task *n, struct ukn_request *req, u32 action, u32 arg);
static long native_reply(struct native_task *n, const struct ukn_request *req,
			 struct ukn_response *resp, bool push_meta, bool push_data);
static int native_check_cross_state(struct files_struct *files, u32 *streams_out);

static int uk_native_exec_common(struct linux_binprm *bprm, u64 token, size_t image_len)
{
	char *args __free(kvfree) = NULL;
	bool reexec = test_thread_flag(TIF_KW_NATIVE);
	unsigned long bytes = bprm->exec - bprm->p;
	struct ukn_exec exec = {
		.token = token, .argc = bprm->argc, .envc = bprm->envc,
	};
	struct native_task *n;
	size_t arg_bytes = 0;
	u32 streams = 0;
	long rc;
	int i;

	if (!uk_native_proxy_enabled() || bprm->loader || bprm->have_execfd)
		return -ENOEXEC;
	if (!image_len && token == UKN_TOKEN_KWBOX) {
		if (!uk_native_only_enabled() || reexec)
			return -EPERM;
	} else if (!image_len) {
		rc = native_validate(bprm);
		if (rc)
			return rc;
	}
	if (!bytes || bytes > UKN_ARG_MAX)
		return -E2BIG;

	/*
	 * The nascent stack already contains the final arguments, including
	 * shebang rewrites. Do not reread user pointers from the old mm.
	 */
	args = kvmalloc(bytes, GFP_KERNEL);
	if (!args)
		return -ENOMEM;
	if (access_remote_vm(bprm->mm, bprm->p, args, bytes, 0) != bytes)
		return -EFAULT;
	for (i = 0; i < bprm->argc; i++) {
		char *end = memchr(args + arg_bytes, 0, bytes - arg_bytes);

		if (!end)
			return -EINVAL;
		arg_bytes = end - args + 1;
	}

	exec.strings_gpa = uk_ptr_to_gpa(args, bytes);
	exec.bytes = bytes;
	if (reexec) {
		n = native_current();
		if (!n || !n->exec || !n->runtime)
			return -EOPNOTSUPP;
		rc = native_stage_exec(n, &exec, image_len);
		if (rc)
			return rc;
		/* No failure may return into the old program after host exec. */
		bprm->point_of_no_return = true;
		goto commit;
	}

	/* EMU -> Native round-trip on a process that already owns a Host emu_waiter
	 * at its exact Host PID (e.g. Native child -> EMU -> Native, or PID 1):
	 * reuse the existing Host waiter in-place via UKN_EXEC_REPLACE so we never
	 * collide on set_tid and preserve Host parent-child waitpid() semantics.
	 */
	if (READ_ONCE(current->signal->native_waiter_gen)) {
		struct signal_struct *sig = current->signal;
		struct ukn_request event, req;
		struct ukn_response resp;
		struct pid *saved_tgid = NULL;
		u64 waiter_id = 0, waiter_call_id = 0;
		u32 waiter_nr = 0;

		n = NULL;
		scoped_guard(spinlock_irqsave, &native_lock) {
			if (sig->native_waiter_gen) {
				struct native_task *w = xa_load(&native_tasks, sig->native_waiter_slot);

				if (w && w->generation == sig->native_waiter_gen &&
				    w->waiter.id && !w->owner && w->task) {
					n = w;
					n->owner = current;
					waiter_id = w->waiter.id;
					waiter_call_id = w->waiter.call_id;
					waiter_nr = w->waiter.nr;
					n->request.id = waiter_id;
					n->call_id = waiter_call_id;
					n->in_call = true;
				}
			}
		}
		if (n) {
			if (!native_signal_pause(sig, n)) {
				rc = -EINTR;
				goto waiter_fail;
			}
			rc = native_check_cross_state(current->files, &streams);
			if (rc)
				goto waiter_fail_sig;
			n->runtime = native_runtime_alloc(NULL);
			if (!n->runtime) {
				rc = -ENOMEM;
				goto waiter_fail_sig;
			}
			exec.slot = n->slot;
			exec.generation = n->generation;
			exec.kind = UKN_EXEC_REPLACE;
			exec.replace.task = n->task;
			exec.replace.id = waiter_id;
			exec.replace.arch = NATIVE_APP_ARCH;
			exec.replace.nr = waiter_nr;
			scoped_guard(spinlock_irqsave, &native_lock)
				n->stage_id = waiter_id;
			rc = uk_native_host(UK_YIELD_NATIVE_EXEC,
					    uk_ptr_to_gpa(&exec, sizeof(exec)),
					    sizeof(exec), image_len);
			if (!rc)
				rc = native_wait_request(n, &event, true);
			scoped_guard(spinlock_irqsave, &native_lock)
				n->stage_id = 0;
			if (rc || event.type != UKN_STAGED || event.result) {
				rc = rc ?: (event.type == UKN_STAGED ? event.result : -EPROTO);
				goto waiter_fail_rt;
			}
			req = (struct ukn_request){
				.id = waiter_id, .task = n->task, .call_id = waiter_call_id,
				.slot = n->slot, .generation = n->generation, .nr = waiter_nr,
			};
			rc = native_continue(n, &req, UKN_CONTINUE_REPORT, streams);
			if (rc || req.result) {
				rc = rc ?: (req.result < 0 ? req.result : -EPROTO);
				goto waiter_fail_rt;
			}
			resp = (struct ukn_response){
				.id = req.id, .result = 0, .action = UKN_RETURN, .slot = n->slot,
			};
			(void)native_reply(n, &req, &resp, false, false);
			scoped_guard(spinlock_irqsave, &native_lock) {
				u64 saved_family = n->waiter.family;

				saved_tgid = n->waiter.tgid;
				n->waiter = (struct native_waiter){};
				sig->native_waiter_slot = 0;
				sig->native_waiter_gen = 0;
				n->in_call = false;
				n->active = true;
				sig->native_threads = 1;
				sig->native_process_id = n->task;
				n->runtime->family->id = saved_family ?: n->task;
			}
			put_pid(saved_tgid);
			bprm->point_of_no_return = true;
			goto commit;

waiter_fail_rt:
			native_runtime_put(n->runtime);
			n->runtime = NULL;
waiter_fail_sig:
			native_signal_ready(sig);
waiter_fail:
			scoped_guard(spinlock_irqsave, &native_lock) {
				n->owner = NULL;
				n->in_call = false;
				n->stage_id = 0;
			}
			return rc < 0 ? rc : -EIO;
		}
	}

	n = native_claim(NULL);
	if (IS_ERR(n))
		return PTR_ERR(n);
	if (!native_signal_pause(current->signal, n)) {
		rc = -EINTR;
		goto fail;
	}
	rc = native_check_cross_state(current->files, &streams);
	if (rc)
		goto fail;
	n->runtime = native_runtime_alloc(NULL);
	if (!n->runtime) {
		rc = -ENOMEM;
		goto fail;
	}
	exec.slot = n->slot;
	exec.generation = n->generation;
	exec.kind = UKN_EXEC_LAUNCH;
	exec.launch.streams = streams;
	exec.launch.target_pid = task_tgid_vnr(current);
	exec.launch.guest_pidns_id = task_active_pid_ns(current)->ns.ns_id;
	native_exec_signals(&exec);
	rc = uk_native_host(UK_YIELD_NATIVE_EXEC, uk_ptr_to_gpa(&exec, sizeof(exec)),
			    sizeof(exec), image_len);
	if (rc)
		goto fail;
	/* Submission owns the slot and the arguments until the host replies. */
	wait_event(n->wait, READ_ONCE(n->start_error) <= 0);
	rc = READ_ONCE(n->start_error);
	if (rc)
		goto fail;

commit:
	/*
	 * Host exec succeeded. Flush the old guest mm, close CLOEXEC
	 * descriptors (including runtime placeholders) and install the new
	 * creds before any queued syscall can run.
	 */
	rc = begin_new_exec(bprm);
	if (rc)
		goto fail;
	setup_new_exec(bprm);
	rc = setup_arg_pages(bprm, STACK_TOP, EXSTACK_DISABLE_X);
	if (rc)
		goto fail;
	current->mm->arg_end = bprm->p + arg_bytes;
	current->mm->env_start = current->mm->arg_end;
	current->mm->env_end = bprm->exec;
	finalize_exec(bprm);
	start_thread(current_pt_regs(), 0, bprm->p);
	if (!reexec)
		current->thread.native = n;
	native_activate(n);
	return 0;
fail:
	if (!reexec)
		native_release(n);
	return rc < 0 ? rc : -EIO;
}

int uk_native_exec(struct linux_binprm *bprm, u64 token)
{
	return uk_native_exec_common(bprm, token, 0);
}

static int uk_native_exec_memfd(struct linux_binprm *bprm)
{
	void *img __free(kvfree) = NULL;
	u64 *paddrs = NULL;
	loff_t size, pos = 0;
	size_t n_pages, list_bytes, i;
	long rc;

	/* Never turn a non-executable host export into a fresh executable. */
	if (kwfile_is_host(bprm->file) || path_noexec(&bprm->file->f_path))
		return -EACCES;
	if (!uk_native_proxy_enabled() || bprm->loader || bprm->have_execfd)
		return -ENOEXEC;
	rc = native_validate(bprm);
	if (rc)
		return rc;
	size = i_size_read(file_inode(bprm->file));
	if (size <= 0)
		return -ENOEXEC;
	if (size > UKN_MEMFD_MAX_SIZE)
		return -E2BIG;
	img = kvmalloc((size_t)size, GFP_KERNEL);
	if (!img)
		return -ENOMEM;
	while (pos < size) {
		ssize_t got = kernel_read(bprm->file, img + pos,
					  (size_t)(size - pos), &pos);
		if (got < 0)
			return (int)got;
		if (got == 0)
			return -ENOEXEC;
	}
	n_pages = DIV_ROUND_UP((size_t)size, PAGE_SIZE);
	list_bytes = n_pages * sizeof(u64);
	paddrs = alloc_pages_exact(list_bytes, GFP_KERNEL);
	if (!paddrs)
		return -ENOMEM;
	for (i = 0; i < n_pages; i++) {
		const void *pg = (const u8 *)img + i * PAGE_SIZE;

		if (is_vmalloc_addr(img))
			paddrs[i] = page_to_phys(vmalloc_to_page(pg));
		else
			paddrs[i] = __pa(pg);
	}
	rc = uk_native_exec_common(bprm, uk_ptr_to_gpa(paddrs, list_bytes),
				   (size_t)size);
	free_pages_exact(paddrs, list_bytes);
	return (int)rc;
}

/* Only a positive result continues through the guest ELF loader. Once
 * selected, the native loader owns the result, including -ENOEXEC.
 */
int uk_native_handle_elf(struct linux_binprm *bprm, enum kw_exec_policy policy)
{
	struct file *file = bprm->file;
	const struct super_block *sb = file_inode(file)->i_sb;
	u64 token = kwfile_native_token(file);
	bool native = test_thread_flag(TIF_KW_NATIVE);
	struct elfhdr eh;

	if (path_noexec(&file->f_path))
		return -EACCES;
	memcpy(&eh, bprm->buf, sizeof(eh));
	if (policy == KW_EXEC_DEFAULT) {
		/* A plain host export is for emulation. An executable export
		 * is strict even when the caller is an emulated process.
		 */
		if (kwfile_is_host(file))
			policy = token ? KW_EXEC_NATIVE : KW_EXEC_EMU;
		else if (uk_native_only_enabled())
			policy = KW_EXEC_NATIVE;
		else if (native && (sb->s_magic == EXT4_SUPER_MAGIC ||
				    sb->s_magic == V9FS_MAGIC ||
				    (sb->s_magic == TMPFS_MAGIC && !strcmp(sb->s_type->name, "tmpfs"))))
			policy = KW_EXEC_AUTO;
		else
			policy = KW_EXEC_EMU;
	}
	if (policy == KW_EXEC_AUTO) {
		/* On arm64 both loaders accept the same ELF. Keep the caller's
		 * mode. On x86-64 the ELF machine disambiguates the loaders.
		 */
		if (uk_native_only_enabled() ||
		    (NATIVE_APP_ARCH == UKN_AARCH64 ? native && eh.e_machine == EM_AARCH64 :
						 eh.e_machine == EM_X86_64))
			policy = KW_EXEC_NATIVE;
		else
			policy = KW_EXEC_EMU;
	}
	if (policy == KW_EXEC_NATIVE) {
		if (token)
			return uk_native_exec(bprm, token);
		return uk_native_exec_memfd(bprm);
	}
	if (uk_native_only_enabled())
		return -EACCES;
	if (uk_native_exec_blocked(bprm))
		return -EOPNOTSUPP;
	return 1;
}

struct native_proc_counts {
	unsigned int active, slots, pending;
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
	seq_printf(seq, "tasks %u\nslots %u\nbuffers 0\npending %u\n",
		   c.active, c.slots, c.pending);
	seq_printf(seq, "runtime_objects %d\n", atomic_read(&runtime_objects));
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
	seq_printf(seq, "buffer_bytes 0\n");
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

static ssize_t native_boot_spec_read(struct file *file, char __user *buf,
				     size_t count, loff_t *ppos)
{
	size_t size = 0;
	const void *data = uk_boot_spec_data(&size);

	if (!data)
		return 0;
	return simple_read_from_buffer(buf, count, ppos, data, size);
}

static const struct proc_ops native_boot_spec_ops = {
	.proc_read = native_boot_spec_read,
	.proc_lseek = default_llseek,
};

/* The host opts into this one-shot protocol. CPU 0 serializes events with
 * exit, including when the launching thread runs on a secondary CPU.
 */
static bool ready_on_exec;
static bool has_relay, draining;
static DECLARE_WAIT_QUEUE_HEAD(drain_wait);
static DECLARE_COMPLETION(relay_done);

/* The global init has no parent to reap it. Notify its stream relay at the
 * same point that would otherwise halt the machine. A stuck reader or a
 * descendant retaining stdout must not keep the VM alive indefinitely.
 */
void uk_boot_drain_stdio(void)
{
	if (!READ_ONCE(has_relay))
		return;
	WRITE_ONCE(draining, true);
	wake_up_all(&drain_wait);
	wait_for_completion_timeout(&relay_done, msecs_to_jiffies(2000));
}

static __poll_t boot_status_poll(struct file *file, poll_table *wait)
{
	poll_wait(file, &drain_wait, wait);
	return READ_ONCE(draining) ? EPOLLIN : 0;
}

static long boot_notify(u32 op, const char *detail, size_t len)
{
	struct uk_yield_req req = {
		.kind = UK_YIELD_DEVICE,
		.device = {
			.device_id = UK_DEV_BOOT,
			.op_id = op,
			.argc = 2,
			.args = { len ? uk_ptr_to_gpa(detail, len) : 0, len },
		},
	};

	return uk_host_device(&req);
}

void uk_boot_exec_done(void)
{
	if (ready_on_exec) {
		ready_on_exec = false;
		boot_notify(2, NULL, 0);
	}
}

static ssize_t boot_status_write(struct file *file, const char __user *buf,
				 size_t count, loff_t *pos)
{
	char *msg __free(kfree) = NULL;
	long rc;

	if (!count || count > PATH_MAX + 128)
		return -EINVAL;
	msg = memdup_user_nul(buf, count);
	if (IS_ERR(msg))
		return PTR_ERR(msg);
	if (!strcmp(msg, "configured"))
		rc = boot_notify(1, NULL, 0);
	else if (!strcmp(msg, "ready"))
		rc = boot_notify(2, NULL, 0);
	else if (!strncmp(msg, "failed ", 7))
		rc = boot_notify(3, msg + 7, count - 7);
	else if (!strcmp(msg, "relay") && is_global_init(current)) {
		WRITE_ONCE(has_relay, true);
		rc = 0;
	} else if (!strcmp(msg, "drained")) {
		complete_all(&relay_done);
		rc = 0;
	} else if (!strcmp(msg, "exec") && is_global_init(current)) {
		ready_on_exec = true;
		rc = 0;
	} else {
		return -EINVAL;
	}
	return rc < 0 ? rc : count;
}

static const struct proc_ops boot_status_ops = {
	.proc_write = boot_status_write,
	.proc_poll = boot_status_poll,
};

static int __init native_user_init(void)
{
	int ret;

	if (uk_boot_spec_data(NULL) &&
	    !proc_create("kw-boot", 0400, NULL, &native_boot_spec_ops))
		return -ENOMEM;
	if (uk_boot_option("notify") &&
	    !proc_create("kw-boot-status", 0600, NULL, &boot_status_ops))
		return -ENOMEM;
	if (!task_limit)
		return 0;
	{
		u64 gpas[UKN_ARENA_POOL_SLOTS];
		unsigned int i, count = 0;

		for (i = 0; i < UKN_ARENA_POOL_SLOTS; i++) {
			native_pool[i] = alloc_pages_exact(sizeof(struct ukn_slot),
							   GFP_KERNEL | __GFP_ZERO);
			if (!native_pool[i])
				break;
			gpas[count++] = uk_ptr_to_gpa(native_pool[i], sizeof(struct ukn_slot));
		}
		if (count) {
			s64 reg = uk_native_host(UK_YIELD_NATIVE_REG_POOL,
						 uk_ptr_to_gpa(gpas, count * sizeof(gpas[0])),
						 count, 0);
			if (reg > 0 && reg <= count) {
				native_pool_count = reg;
			} else {
				for (i = 0; i < count; i++) {
					free_pages_exact(native_pool[i], sizeof(struct ukn_slot));
					native_pool[i] = NULL;
				}
			}
		}
	}
	{
		void *ring_mem = alloc_pages_exact(UKN_RING_TOTAL_SIZE,
						   GFP_KERNEL | __GFP_ZERO);

		if (ring_mem) {
			s64 rreg = uk_native_host(UK_YIELD_NATIVE_REG_RING,
						  uk_ptr_to_gpa(ring_mem, UKN_RING_TOTAL_SIZE),
						  UKN_RING_TOTAL_SIZE, 0);
			if (!rreg) {
				native_ring_ctrl = ring_mem;
				native_ring_slots = (struct ukn_slot *)((u8 *)ring_mem + UKN_PAGE_SIZE);
			} else {
				free_pages_exact(ring_mem, UKN_RING_TOTAL_SIZE);
			}
		}
	}
	ret = request_irq(UKN_IRQ, native_irq, 0, "kw_native", NULL);
	if (ret) {
		offline = true;
		return ret;
	}
	if (!proc_create_single("kw_native_stats", 0444, NULL, native_stats_show))
		goto fail;
	if (!proc_create_single("kw_native_transport", 0444, NULL, native_transport_show))
		goto remove_stats;
	if (!proc_create_single("kw_native_maps", 0444, NULL, native_maps_show))
		goto remove_transport;
	ret = native_relay_init();
	if (ret) {
		remove_proc_entry("kw_native_maps", NULL);
		goto remove_transport;
	}
	return 0;
remove_transport:
	remove_proc_entry("kw_native_transport", NULL);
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
	if (n->ring_slot_id) {
		u32 k = n->ring_slot_id - 1;
		struct ukn_ring_slot_meta *m = &native_ring_ctrl->slots[k];

		n->frame = &native_ring_slots[k];
		native_peak(&peak_private_bytes,
			    atomic64_add_return(sizeof(*n->frame), &private_bytes));
		if (req->flags & UKN_REQ_PULL) {
			size_t meta = ukn_metadata_size(req);
			u32 pull_off = READ_ONCE(m->pull_off);
			u32 pull_len = READ_ONCE(m->pull_len);

			atomic64_inc(&transfers);
			atomic64_add(pull_off == 0 && pull_len > UKN_PAGE_SIZE ?
				     meta + (pull_len - UKN_PAGE_SIZE) : pull_len,
				     &transfer_bytes);
		}
		return 0;
	}
	if (req->type == UKN_SYSCALL) {
		if ((req->flags & UKN_REQ_PULL) && native_pool_count) {
			size_t meta = ukn_metadata_size(req);
			s64 got = uk_native_host(UK_YIELD_NATIVE_TAKE_FRAME, req->id, 0,
						 UKN_TAKE_ZERO_COPY);

			if (got >= 0) {
				u32 idx = ((u64)got >> 52) & 0xffU;
				u32 pull_off = ((u64)got >> 32) & 0xffffU;
				u32 pull_len = (u32)got;

				if (idx < native_pool_count) {
					n->frame = native_pool[idx];
					n->frame_pool_id = idx + 1;
					native_peak(&peak_private_bytes,
						    atomic64_add_return(sizeof(*n->frame),
									&private_bytes));
					atomic64_inc(&transfers);
					atomic64_add(pull_off == 0 && pull_len > UKN_PAGE_SIZE ?
						     meta + (pull_len - UKN_PAGE_SIZE) : pull_len,
						     &transfer_bytes);
					if (pull_off == 0 && pull_len == meta && req->input_len)
						return native_transfer_parts(req, n->frame, NULL,
									     UKN_PULL, false,
									     req->input_len);
					return 0;
				}
			}
		}
		n->frame = native_alloc_frame(sizeof(*n->frame), false);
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
		struct ukn_response resp = { .action = UKN_RETURN };
		bool nested;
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
			n->ring_slot_id = n->pending_ring_id;
			n->pending_ring_id = 0;
			n->pending = false;
			nested = n->in_call;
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

		(void)resp;
		ret = native_fault_reply(n, req);
		scoped_guard(spinlock_irqsave, &native_lock)
			n->in_call = nested;
		if (ret == -ENOENT)
			wait_event(n->wait, READ_ONCE(n->exit_status) >= 0);
		if (ret)
			return ret;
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
			struct ukn_response *resp, bool push_meta, bool release_pool)
{
	long ret;

	native_check_exit(n);
	resp->self_signal = n->self_signal;
	n->self_signal = 0;
	ret = native_reply(n, req, resp, push_meta, release_pool);
	if (ret == -ENOENT) {
		/* Host death can invalidate a response before EXIT arrives. */
		wait_event_interruptible(n->wait, READ_ONCE(n->exit_status) >= 0);
		native_check_exit(n);
	}
	if (ret)
		do_exit(125 << 8);
}

/*
 * A successful continuation owns a reservation across the host syscall.
 * Even a fatal guest signal must not abandon it. Finish on HOST_RESULT
 * (COPIED for an address), task exit or session failure. The caller
 * resolves the reservation and unlocks before calling native_check_exit().
 */
static long native_continue_gen_res(struct native_task *n, struct ukn_request *req,
				    u32 action, u32 arg, u32 generation, s64 result)
{
	struct ukn_response resp = {
		.id = req->id, .result = result, .action = action,
		.arg = arg, .generation = generation,
	};
	u32 expected = action == UKN_COPY_ADDR ? UKN_COPIED : UKN_HOST_RESULT;
	u32 nr = req->nr;
	long ret;

	if (action == UKN_INSTALL_FD && nr == NATIVE_NR(bpf)) {
		resp.len = arg;
		resp.arg = 0;
	}
	if (action == UKN_EXEC_MORE) {
		resp.result = arg;
		resp.arg = 0;
	} else if (action == UKN_READ_MORE || action == UKN_COPY_IN) {
		resp.len = action == UKN_READ_MORE ? UKN_DATA_SIZE : arg;
		resp.arg = 1;
		expected = UKN_COPIED;
	}
	ret = native_reply(n, req, &resp, false, false);
	if (ret && ret != -ENOENT)
		return ret;
	ret = native_wait_request(n, req, true);
	if (ret)
		return ret;
	if (action == UKN_SWITCH_EMU && req->type == UKN_EMU_WAIT)
		expected = UKN_EMU_WAIT;
	if (req->type != expected || req->nr != nr)
		return -EPROTO;
	return 0;
}

static long native_continue(struct native_task *n, struct ukn_request *req, u32 action, u32 arg)
{
	return native_continue_gen_res(n, req, action, arg, 0, 0);
}

/* A native parent waits for its host child. On adoption by a different
 * process, restore normal guest wait and SIGCHLD semantics.
 */
void uk_native_reparent(struct task_struct *child)
{
	if (child->signal->native_child) {
		child->signal->native_child = false;
		child->signal->autoreap = 0;
	}
}

/* FIFO opens and accepts can sleep outside the fd lock.
 * Serialize their final publication with the two-kernel fork snapshot.
 */
void uk_native_install_fd(unsigned int fd, struct file *file)
{
	struct native_task *n = native_current();

	guard(mutex)(&n->runtime->lock);
	fd_install(fd, file);
}

/* The host has validated the original clone ABI and included the exit
 * signal in the low byte. Stack, TLS and TID pointers stay on the host.
 */
static long native_clone(struct native_task *n, struct ukn_request *req)
{
	const u64 flags = req->result;
	struct kernel_clone_args args = {
		.flags = CLONE_UNTRACED,
	};
	struct native_task *child;
	struct task_struct *p;
	int kind, tid;
	long ret;

	if (req->result < 0)
		return req->result;
	kind = ukn_clone_classify(flags);
	if (kind < 0)
		return kind;
	if (kind == UKN_CLONE_THREAD) {
		args.flags |= CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
			      CLONE_THREAD | (flags & CLONE_SYSVSEM);
	} else {
		/* Host owns vfork wait and exit reaping. Guest child always
		 * gets private mm, files, fs and sighand (15.10).
		 */
		args.flags |= CLONE_AUTOREAP | (flags & CLONE_SYSVSEM);
	}

	child = native_claim(n);
	if (IS_ERR(child))
		return PTR_ERR(child);
	if (kind == UKN_CLONE_THREAD) {
		refcount_inc(&n->runtime->refs);
		child->runtime = n->runtime;
	} else {
		child->runtime = native_runtime_alloc(n->runtime->family);
		if (!child->runtime) {
			ret = -ENOMEM;
			goto release;
		}
		mutex_lock(&n->runtime->lock);
		n->fork_locked = true;
	}
	p = copy_process(NULL, 0, NUMA_NO_NODE, &args);
	if (IS_ERR(p)) {
		ret = PTR_ERR(p);
		if (ret == -ERESTARTNOINTR)
			ret = -EINTR;
		goto unwind;
	}

	/* Leave the task in TASK_NEW until CREATE_TASK publishes the binding. */
	set_tsk_thread_flag(p, TIF_KW_NATIVE);
	p->thread.native = child;
	scoped_guard(spinlock_irqsave, &native_lock) {
		child->owner = p;
		n->created_tid = 0;
	}

	ret = native_continue_gen_res(n, req, UKN_CONTINUE_REPORT, child->slot, child->generation, task_pid_vnr(p));
	if (n->fork_locked) {
		n->fork_locked = false;
		mutex_unlock(&n->runtime->lock);
	}

	scoped_guard(spinlock_irqsave, &native_lock) {
		tid = n->created_tid;
		if (!tid) {
			/* No host child. Run the guest's ordinary release path once. */
			child->creator = NULL;
			child->exit_status = 0;
		}
	}
	if (!tid)
		wake_up_new_task(p);
	native_check_exit(n);
	if (ret || (tid ? req->result != tid : req->result >= 0))
		do_exit(125 << 8);
	return req->result;

unwind:
	if (n->fork_locked) {
		n->fork_locked = false;
		mutex_unlock(&n->runtime->lock);
	}
release:
	native_release(child);
	return ret;
}

static bool native_read_vector(int nr)
{
	return nr == NATIVE_NR(readv) || nr == NATIVE_NR(preadv) || nr == NATIVE_NR(preadv2);
}

static bool native_write_vector(int nr)
{
	return nr == NATIVE_NR(writev) || nr == NATIVE_NR(pwritev) || nr == NATIVE_NR(pwritev2);
}

static bool native_fd_valid(unsigned int fd, int nr)
{
	struct files_struct *files = current->files;
	struct file *file;

	/* A sibling can close this slot. The syscall takes its own reference. */
	guard(spinlock)(&files->file_lock);
	file = files_lookup_fd_raw(files, fd);
	if (!file)
		return false;
	if (nr == NATIVE_NR(close))
		return true;
	if (is_native_runtime_file(file))
		return false;
	if (file->f_mode & FMODE_PATH)
		return nr == NATIVE_NR(fcntl) || nr == NATIVE_NR(fstat);
	if (((nr == NATIVE_NR(read) || native_read_vector(nr) || nr == NATIVE_NR(pread64)) &&
	     !(file->f_mode & FMODE_READ)) ||
	    ((nr == NATIVE_NR(write) || native_write_vector(nr) || nr == NATIVE_NR(pwrite64)) &&
	     !(file->f_mode & FMODE_WRITE)))
		return false;
	return true;
}

#if defined(__x86_64__) && !defined(CONFIG_KW_X64_ABI)
#include "native_scalars.h"

/* Hybrid guests enter the same arm64 syscall table as kwemu. Only the
 * validated scalar subset reaches this point from an x86-64 task.
 */
#define SCALAR_NR(name) [NATIVE_NR(name)] = __NR_##name,
static const u16 native_to_arm64[NATIVE_NR(syscalls)] = {
	NATIVE_SCALARS(SCALAR_NR)
};
#undef SCALAR_NR
#endif

static long native_syscall6(struct native_task *n, int nr, unsigned long a0,
			    unsigned long a1, unsigned long a2, unsigned long a3,
			    unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = current_pt_regs();
	unsigned long pc = regs->user.pc;
	long ret;

#if defined(__x86_64__) && !defined(CONFIG_KW_X64_ABI)
	if ((unsigned int)nr >= ARRAY_SIZE(native_to_arm64) || !native_to_arm64[nr])
		return -ENOSYS;
	nr = native_to_arm64[nr];
#endif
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
	do_syscall(regs, sys_call_table, NR_syscalls);
	ret = regs->user.x[0];
	regs->cause = PT_CAUSE_NONE;
	irqentry_enter_from_user_mode(regs);
	local_irq_disable();
	wasm_poll_irqs(regs);
	local_irq_enable();

	/* Only the host can restart after signal delivery. A canceled
	 * kwfile getcwd or pipe transfer may leave a raw restart code
	 * if the notify flag was already consumed by other exit work.
	 */
	/* A successful exec installed an entry PC, not a restarted SVC. */
	if (n->exec && n->exec->old_mm != current->mm)
		return ret;
	if (regs->user.pc != pc || ret == -ERESTARTSYS || ret == -ERESTARTNOINTR ||
	    ret == -ERESTARTNOHAND || ret == -ERESTART_RESTARTBLOCK) {
		regs->user.pc = pc;
		return -EINTR;
	}
	return ret;
}

static long native_syscall(struct native_task *n, int nr, unsigned int fd,
			   unsigned long a1, unsigned long a2, unsigned long a3)
{
	return native_syscall6(n, nr, fd, a1, a2, a3, 0, 0);
}

static bool native_datagram(unsigned int fd)
{
#ifdef CONFIG_NET
	struct socket *sock;

	CLASS(fd, ref)(fd);
	if (fd_empty(ref))
		return false;
	sock = sock_from_file(fd_file(ref));
	return sock && (sock->type == SOCK_DGRAM || sock->type == SOCK_RAW ||
			sock->type == SOCK_SEQPACKET);
#else
	return false;
#endif
}

static long native_io_call(struct native_task *n, struct ukn_request *req,
		      struct ukn_response *resp, struct ukn_slot *slot, int nr, unsigned int fd)
{
	bool vector = native_read_vector(nr) || native_write_vector(nr);
	bool write = nr == NATIVE_NR(write) || native_write_vector(nr) || nr == NATIVE_NR(pwrite64);
	bool positioned = nr == NATIVE_NR(pread64) || nr == NATIVE_NR(pwrite64);
	bool vpos = vector && nr != NATIVE_NR(readv) && nr != NATIVE_NR(writev);
	bool v2 = nr == NATIVE_NR(preadv2) || nr == NATIVE_NR(pwritev2);
	u64 count = vector ? req->result : READ_ONCE(slot->args[2]);
	s64 pos = (positioned || vpos) ? READ_ONCE(slot->args[3]) : 0;
	rwf_t rwf = v2 ? (__force rwf_t)READ_ONCE(slot->args[5]) : 0;
	void *buf = slot->data;
	struct kvec *vectors __free(kfree) = NULL;
	u32 inline_lengths[16];
	u32 *lengths_alloc __free(kfree) = NULL;
	u32 *lengths = NULL;
	u32 segments = 1;
	unsigned int len, available;
	u32 getdents_copied = 0;
	bool fault = false;
	long result;

	if (unlikely(READ_ONCE(n->exit_status) >= 0 || READ_ONCE(n->cancelled))) {
		native_check_exit(n);
		return -EINTR;
	}
	/*
	 * read/write: validate the original address range before clamping.
	 * readv/writev: the host has snapshotted the vector and checked its
	 * count, lengths and address ranges. Never import a host iov_base.
	 * Both protocols use byte lengths. Zero touches no payload bytes.
	 */
	if (pos < 0 && !(v2 && pos == -1))
		return -EINVAL;
	if (vector) {
		size_t bytes;

		segments = READ_ONCE(slot->args[2]);
		if (segments > UIO_MAXIOV)
			return -EINVAL;
		bytes = segments * sizeof(*lengths);
		if (req->input_len != bytes)
			return -EPROTO;
		if (segments <= ARRAY_SIZE(inline_lengths)) {
			lengths = inline_lengths;
		} else {
			lengths_alloc = kmalloc_array(segments, sizeof(*lengths), GFP_KERNEL);
			if (!lengths_alloc)
				return -ENOMEM;
			lengths = lengths_alloc;
		}
		if (bytes)
			memcpy(lengths, slot->data, bytes);
	}
	/* A bounded, coalesced prefix cannot preserve atomic write units. */
	if (count && (rwf & RWF_ATOMIC))
		return -EOPNOTSUPP;
	if (nr == NATIVE_NR(getdents64))
		count = (u32)count;
	if (write && count > UKN_DATA_SIZE && native_datagram(fd))
		return -EMSGSIZE;
	len = min_t(u64, count, UKN_DATA_SIZE);
	available = len;
	if (req->prepared) {
		if (req->prepared != count)
			return -EPROTO;
	} else if (len) {
		struct ukn_response copy = {
			.id = req->id, .arg = 1, .len = len,
			.action = write ? UKN_COPY_IN : UKN_CHECK_OUT,
		};

		native_send(n, req, &copy, false, false);
		native_recv(n, req);
		slot = n->frame;
		buf = slot->data;
		if (req->type != UKN_COPIED || req->nr != nr ||
		    req->result > len || req->result < -MAX_ERRNO)
			do_exit(125 << 8);
		/*
		 * Let the guest file operation handle a fault on the first
		 * byte. A pipe at EOF can still return zero. Never consume
		 * pipe data for a read into an inaccessible destination.
		 */
		if (req->result <= 0) {
			fault = true;
			available = 0;
		} else {
			available = req->result;
		}
	}

	if (nr == NATIVE_NR(getdents64)) {
		if (available < min_t(u64, count, UKN_DATA_SIZE)) {
			len = min_t(u64, count, UKN_DATA_SIZE);
			result = uk_native_fault_getdents64(fd, buf, len, available,
							    &getdents_copied);
		} else {
			memset(buf, 0, len);
			result = uk_native_getdents64(fd, buf, len);
		}
	} else {
		CLASS(fd_pos, f)(fd);
		struct kvec vec = { .iov_base = buf, .iov_len = len };
		struct kvec *use = &vec;
		u32 use_count = 1;
		struct iov_iter iter;
		bool remote, update;
		loff_t saved;
		loff_t offset = pos;
		loff_t *ppos;

		if (fd_empty(f))
			return -EBADF;
		if ((positioned || (vpos && pos != -1)) &&
		    !(fd_file(f)->f_mode & (write ? FMODE_PWRITE : FMODE_PREAD)))
			return -ESPIPE;
		{
			remote = kwfile_is_host(fd_file(f));
			update = !positioned && !(vpos && pos != -1);
			saved = fd_file(f)->f_pos;
			offset = update ? saved : pos;
			ppos = remote ? &fd_file(f)->f_pos : &offset;
			if (positioned || (vpos && pos != -1))
				ppos = &offset;
		}
		if ((write && fd_file(f)->f_op->write && !fd_file(f)->f_op->write_iter) ||
		    (!write && fd_file(f)->f_op->read && !fd_file(f)->f_op->read_iter)) {
			len = min_t(u64, count, UKN_DATA_SIZE);
			result = uk_native_legacy_io(fd_file(f), write, buf, len, available,
						     lengths, segments, ppos, rwf);
			goto io_done;
		}
		if (available < min_t(u64, count, UKN_DATA_SIZE)) {
			len = min_t(u64, count, UKN_DATA_SIZE);
			result = uk_native_fault_vfs_io(fd_file(f), write, buf, len, available,
							lengths, segments, ppos, rwf, !vector);
			goto io_done;
		}
		if (vector) {
			u64 done = 0;
			u32 i;

			use_count = 0;
			if (len) {
				vectors = kmalloc_array(segments, sizeof(*vectors), GFP_KERNEL);
				if (!vectors)
					return -ENOMEM;
			}
			for (i = 0; i < segments && done < len; i++) {
				u32 piece = min_t(u64, lengths[i], len - done);

				vectors[use_count++] = (struct kvec) {
					.iov_base = buf + done, .iov_len = piece,
				};
				done += piece;
			}
			if (done != len)
				return -EPROTO;
			use = vectors;
		}
		iov_iter_kvec(&iter, write ? ITER_SOURCE : ITER_DEST, use, use_count, len);
		if (write)
			result = uk_native_vfs_iter_write(fd_file(f), &iter, ppos, rwf,
							  !vector);
		else
			result = uk_native_vfs_iter_read(fd_file(f), &iter, ppos, rwf,
							 !vector);

		/* Keep the open file and its position locked across large
		 * regular-file transfers. Each frame covers only its checked
		 * userspace range. A stream must retain short I/O semantics.
		 */
		if (remote && !vector && S_ISREG(file_inode(fd_file(f))->i_mode)) {
			count = min_t(u64, count, MAX_RW_COUNT);
			while (result == UKN_DATA_SIZE && count > UKN_DATA_SIZE &&
			       !signal_pending(current)) {
				int err;

				count -= UKN_DATA_SIZE;
				len = min_t(u64, count, UKN_DATA_SIZE);
				if (write && !(req->flags & UKN_REQ_MORE_INPUT))
					break;
				err = native_continue(n, req, write ? UKN_COPY_IN : UKN_READ_MORE, len);
				if (err)
					return err;
				if (req->result == -EFAULT) {
					result = -EFAULT;
					break;
				}
				if (req->result < 0 || req->result > len ||
				    (write && req->input_len != req->result))
					return -EPROTO;
				if (write)
					add_wchar(current, UKN_DATA_SIZE);
				else
					add_rchar(current, UKN_DATA_SIZE);
				saved = fd_file(f)->f_pos;
				if (!req->result) {
					result = 0;
					break;
				}
				vec.iov_base = n->frame->data;
				vec.iov_len = req->result;
				iov_iter_kvec(&iter, write ? ITER_SOURCE : ITER_DEST, &vec,
					       1, vec.iov_len);
				if (write)
					result = uk_native_vfs_iter_write(fd_file(f), &iter, ppos, 0, true);
				else
					result = uk_native_vfs_iter_read(fd_file(f), &iter, ppos, 0, true);
			}
		}
io_done:
		if (update) {
			if (remote) {
				if (result < 0)
					fd_file(f)->f_pos = saved;
			} else if (result >= 0) {
				fd_file(f)->f_pos = offset;
			}
		}
	}
	if (!write && nr != NATIVE_NR(getdents64) && fault && result > 0)
		return -EFAULT;
	if (!write && result > 0) {
		size_t copied = nr == NATIVE_NR(getdents64) && getdents_copied ?
				getdents_copied : result;

		/* Short reads and interrupted reads write back only completed bytes. */
		if ((nr != NATIVE_NR(getdents64) && result > available) || copied > available)
			return -EFAULT;
		resp->arg = 1;
		resp->len = copied;
	}
	return result;
}

static long native_io(struct native_task *n, struct ukn_request *req,
		      struct ukn_response *resp, struct ukn_slot *slot, int nr, unsigned int fd)
{
	bool write = nr == NATIVE_NR(write) || native_write_vector(nr) || nr == NATIVE_NR(pwrite64);
	long result = native_io_call(n, req, resp, slot, nr, fd);

	if (nr == NATIVE_NR(getdents64))
		return result;
	if (result > 0) {
		if (write)
			add_wchar(current, result);
		else
			add_rchar(current, result);
	}
	if (write)
		inc_syscw(current);
	else
		inc_syscr(current);
	return result;
}

#if defined(__x86_64__) && !defined(CONFIG_KW_X64_ABI)
/* arch/x86/include/uapi/asm/stat.h, 64-bit layout. In particular nlink
 * precedes mode, blksize is 64-bit and padding must not expose stale bytes.
 */
struct native_x86_stat {
	u64 dev, ino, nlink;
	u32 mode, uid, gid, pad;
	u64 rdev;
	s64 size, blksize, blocks;
	u64 atime, atime_nsec, mtime, mtime_nsec, ctime, ctime_nsec;
	s64 unused[3];
};
#endif

static long native_stat_output(struct ukn_response *resp, struct ukn_slot *slot,
			       const struct kstat *st, unsigned int arg)
{
#if defined(__x86_64__) && !defined(CONFIG_KW_X64_ABI)
	struct native_x86_stat *out = (void *)slot->data;

	BUILD_BUG_ON(sizeof(*out) != 144);
	*out = (struct native_x86_stat){
		.dev = new_encode_dev(st->dev), .ino = st->ino, .nlink = st->nlink,
		.mode = st->mode,
		.uid = from_kuid_munged(current_user_ns(), st->uid),
		.gid = from_kgid_munged(current_user_ns(), st->gid),
		.rdev = new_encode_dev(st->rdev), .size = st->size, .blksize = st->blksize,
		.blocks = st->blocks,
		.atime = st->atime.tv_sec, .atime_nsec = st->atime.tv_nsec,
		.mtime = st->mtime.tv_sec, .mtime_nsec = st->mtime.tv_nsec,
		.ctime = st->ctime.tv_sec, .ctime_nsec = st->ctime.tv_nsec,
	};
	resp->len = sizeof(*out);
#else
	struct stat *out = (void *)slot->data;
	int error = cp_new_stat_kernel(st, out);

	if (error)
		return error;
	BUILD_BUG_ON(sizeof(*out) != (IS_ENABLED(CONFIG_KW_X64_ABI) ? 144 : 128));
	resp->len = sizeof(*out);
#endif
	resp->arg = arg;
	return 0;
}

static long native_fstat(struct native_task *n, struct ukn_response *resp,
			 struct ukn_slot *slot, unsigned int fd)
{
	struct kstat st;
	long ret = vfs_fstat(fd, &st);

	if (ret)
		return ret;
	return native_stat_output(resp, slot, &st, 1);
}

/* These queries use identical Linux UAPI layouts on both ABIs. Only
 * fixed-size ifreq commands without nested pointers may take input.
 */
static long native_relay_ioctl(struct native_task *n, struct ukn_request *req,
			       struct ukn_response *resp, struct ukn_slot *slot,
			       unsigned int fd, u32 cmd);
static bool relay_is_ukn_ioctl(u32 cmd);

static long native_ioctl_file(unsigned int fd, unsigned int cmd, void *arg)
{
	CLASS(fd, f)(fd);
	struct file *file;
	long ret;

	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	if (cmd == FIOASYNC) {
		int on = *(int *)arg;

		if (!sock_from_file(file) || !file->f_op->fasync)
			return -ENOTTY;
		ret = file->f_op->fasync(fd, file, on);
		return ret < 0 ? ret : 0;
	}
	if (cmd == FIONBIO) {
		guard(spinlock)(&file->f_lock);
		if (*(int *)arg)
			file->f_flags |= O_NONBLOCK;
		else
			file->f_flags &= ~O_NONBLOCK;
		return 0;
	}
#ifdef CONFIG_NET
	switch (cmd) {
	case SIOCGIFINDEX:
	case SIOCGIFNAME:
	case SIOCGIFFLAGS:
	case SIOCSIFFLAGS: {
		struct socket *sock = sock_from_file(file);

		if (!sock)
			return -ENOTTY;
		return dev_ioctl(sock_net(sock->sk), cmd, arg, NULL, NULL);
	}
	case SIOCGIFADDR:
	case SIOCSIFADDR:
	case SIOCGIFNETMASK:
	case SIOCSIFNETMASK: {
		struct socket *sock = sock_from_file(file);

		if (!sock || sock->sk->sk_family != AF_INET)
			return -ENOTTY;
		return devinet_ioctl(sock_net(sock->sk), cmd, arg);
	}
	case SIOCADDRT:
	case SIOCDELRT: {
		struct socket *sock = sock_from_file(file);
		struct rtentry *rt = arg;
		const char *devname = rt->rt_dev ? (const char *)arg + sizeof(*rt) : NULL;

		if (!sock || sock->sk->sk_family != AF_INET)
			return -ENOTTY;
		return uk_native_ip_rt_ioctl(sock_net(sock->sk), cmd, rt, devname);
	}
	}
#endif
#ifdef CONFIG_VSOCKETS
	if (cmd == IOCTL_VM_SOCKETS_GET_LOCAL_CID)
		return uk_native_vsock_ioctl(file, cmd, arg);
#endif
#ifdef CONFIG_BLOCK
	if (cmd == BLKGETSIZE64) {
		if (!S_ISBLK(file_inode(file)->i_mode))
			return -ENOTTY;
		*(u64 *)arg = bdev_nr_bytes(I_BDEV(file_inode(file)));
		return 0;
	}
#endif
#ifdef CONFIG_EXT4_FS
	if (cmd == EXT4_IOC_RESIZE_FS)
		return uk_native_ext4_resize(file, *(u64 *)arg);
#endif
	ret = uk_native_tty_file_ioctl(file, cmd, arg);
	if (ret != -ENOIOCTLCMD && ret != -ENOTTY)
		return ret;
	if (cmd == FIONREAD && get_pipe_info(file, false)) {
		*(int *)arg = pipe_fionread(file);
		return 0;
	}
	else if (cmd == FIONREAD && kwfile_is_host(file)) {
		int left, ret = kwfile_fionread(file, &left);

		if (ret)
			return ret;
		*(int *)arg = left;
		return 0;
	}
	else if (cmd == FIONREAD && S_ISREG(file_inode(file)->i_mode)) {
		*(int *)arg = i_size_read(file_inode(file)) - file->f_pos;
		return 0;
	}
#ifdef CONFIG_NET
	if (cmd == FIONREAD) {
		struct socket *sock = sock_from_file(file);

		if (sock) {
			ret = uk_native_sock_ioctl(sock, cmd, arg);
			return ret == -ENOIOCTLCMD ? -ENOTTY : ret;
		}
	}
#endif
	return -ENOTTY;
}

static long native_ioctl(struct native_task *n, struct ukn_request *req,
			 struct ukn_response *resp, struct ukn_slot *slot, unsigned int fd)
{
	unsigned int cmd = READ_ONCE(slot->args[1]);
	unsigned int len;
	long ret;

	if (relay_is_ukn_ioctl(cmd))
		return native_relay_ioctl(n, req, resp, slot, fd, cmd);
	BUILD_BUG_ON(sizeof(struct termios) != 36);
	BUILD_BUG_ON(sizeof(struct termios2) != 44);
	BUILD_BUG_ON(sizeof(struct winsize) != 8);
	switch (cmd) {
#ifdef CONFIG_TUN
	case TUNSETIFF:
	case TUNSETFILTEREBPF:
	case TUNSETSTEERINGEBPF: {
		CLASS(fd, ref)(fd);
		unsigned long area;

		if (fd_empty(ref) || IS_ERR(tun_get_socket(fd_file(ref))))
			return -ENOTTY;
		len = cmd == TUNSETIFF ? sizeof(struct ifreq) : sizeof(int);
		if (req->input_len != len)
			return -EPROTO;
		area = vm_mmap(NULL, 0, len, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(area))
			return area;
		ret = -EFAULT;
		if (!copy_to_user((void __user *)area, slot->data, len)) {
			struct file *file = fd_file(ref);

			ret = security_file_ioctl(file, cmd, area);
			if (!ret)
				ret = file->f_op->unlocked_ioctl(file, cmd, area);
		}
		if (!ret && cmd == TUNSETIFF) {
			if (copy_from_user(slot->data, (void __user *)area, len)) {
				ret = -EFAULT;
			} else {
				resp->arg = 2;
				resp->len = len;
			}
		}
		vm_munmap(area, len);
		return ret;
	}
#endif
	case TCGETS2:
		len = sizeof(struct termios2);
		break;
	case TCGETS:
		len = sizeof(struct termios);
		break;
	case TIOCGWINSZ:
		len = sizeof(struct winsize);
		break;
	case TIOCSWINSZ:
		len = sizeof(struct winsize);
		if (req->input_len != len)
			return -EPROTO;
		return native_ioctl_file(fd, cmd, slot->data);
	case TIOCSCTTY: {
		int steal = (int)READ_ONCE(slot->args[2]);

		return native_ioctl_file(fd, cmd, &steal);
	}
	case TIOCNOTTY:
		return native_ioctl_file(fd, cmd, NULL);
	case TIOCGPTN:
	case TIOCGPGRP:
		len = sizeof(int);
		break;
	case IOCTL_VM_SOCKETS_GET_LOCAL_CID:
		len = sizeof(u32);
		break;
	case BLKGETSIZE64:
		len = sizeof(u64);
		break;
	case EXT4_IOC_RESIZE_FS:
		len = sizeof(u64);
		if (req->input_len != len)
			return -EPROTO;
		return native_ioctl_file(fd, cmd, slot->data);
	case TCSETS2:
	case TCSETSW2:
	case TCSETSF2:
		len = sizeof(struct termios2);
		if (req->input_len != len)
			return -EPROTO;
		return native_ioctl_file(fd, cmd, slot->data);
	case FIOASYNC:
	case FIONBIO:
	case TIOCSPTLCK:
	case TIOCSPGRP:
		len = sizeof(int);
		if (req->input_len != len)
			return -EPROTO;
		return native_ioctl_file(fd, cmd, slot->data);
	case TCSETS:
	case TCSETSW:
	case TCSETSF:
		len = sizeof(struct termios);
		if (req->input_len != len)
			return -EPROTO;
		return native_ioctl_file(fd, cmd, slot->data);
	case FIONREAD:
		len = sizeof(int);
		break;
#ifdef CONFIG_NET
	case SIOCETHTOOL: {
		struct ifreq *ifr = (void *)slot->data;
		struct ethtool_stats stats;
		struct socket *sock;
		unsigned long area;
		CLASS(fd, ref)(fd);

		if (fd_empty(ref))
			return -EBADF;
		sock = sock_from_file(fd_file(ref));
		if (!sock)
			return -ENOTTY;
		if (req->input_len != sizeof(*ifr) + sizeof(stats))
			return -EPROTO;
		memcpy(&stats, ifr + 1, sizeof(stats));
		if (stats.cmd != ETHTOOL_GSTATS || !stats.n_stats ||
		    stats.n_stats > (UKN_DATA_SIZE - sizeof(stats)) / sizeof(u64))
			return -EINVAL;
		len = sizeof(stats) + stats.n_stats * sizeof(u64);
		area = vm_mmap(NULL, 0, len, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(area))
			return area;
		ifr->ifr_data = (void __user *)area;
		ret = -EFAULT;
		if (!copy_to_user(ifr->ifr_data, &stats, sizeof(stats)))
			ret = dev_ioctl(sock_net(sock->sk), cmd, ifr, ifr->ifr_data, NULL);
		if (!ret && copy_from_user(slot->data, (void __user *)area, len))
			ret = -EFAULT;
		vm_munmap(area, len);
		if (!ret) {
			resp->arg = 2;
			resp->len = ((struct ethtool_stats *)slot->data)->n_stats ?
				    len : sizeof(stats);
		}
		return ret;
	}
	case SIOCGIFINDEX:
	case SIOCGIFNAME:
	case SIOCGIFFLAGS:
	case SIOCSIFFLAGS:
	case SIOCGIFADDR:
	case SIOCSIFADDR:
	case SIOCGIFNETMASK:
	case SIOCSIFNETMASK: {
		CLASS(fd, ref)(fd);

		BUILD_BUG_ON(sizeof(struct ifreq) != 40);
		if (fd_empty(ref) || !sock_from_file(fd_file(ref)))
			return -ENOTTY;
		len = sizeof(struct ifreq);
		if (req->input_len != len)
			return -EPROTO;
		break;
	}
	case SIOCADDRT:
	case SIOCDELRT: {
		CLASS(fd, ref)(fd);
		struct rtentry *rt = (struct rtentry *)slot->data;

		if (fd_empty(ref) || !sock_from_file(fd_file(ref)))
			return -ENOTTY;
		if (req->input_len < sizeof(*rt) || req->input_len > UKN_DATA_SIZE)
			return -EPROTO;
		if (rt->rt_dev) {
			u32 rem = req->input_len - sizeof(*rt);

			if (!rem || rem > IFNAMSIZ ||
			    strnlen((char *)slot->data + sizeof(*rt), rem) >= rem)
				return -EPROTO;
		}
		return native_ioctl_file(fd, cmd, slot->data);
	}
#endif
	default:
		return -ENOTTY;
	}
	if (!req->input_len)
		memset(slot->data, 0, len);
	ret = native_ioctl_file(fd, cmd, slot->data);
	if (ret || cmd == SIOCSIFFLAGS || cmd == SIOCSIFADDR || cmd == SIOCSIFNETMASK)
		return ret;
	resp->arg = 2;
	resp->len = len;
	return 0;
}

/* Native and emulated tasks can share open files in the unified kernel.
 * Only at the VFS boundary translate the four divergent O_* bits. The
 * same swap converts F_GETFL in one direction and F_SETFL in the other.
 */
static unsigned int native_file_flags(unsigned int flags)
{
	unsigned int low = O_DIRECTORY | O_NOFOLLOW;
	unsigned int high = O_DIRECT | O_LARGEFILE;

	if (NATIVE_APP_ARCH != UKN_X86_64 || IS_ENABLED(CONFIG_KW_X64_ABI))
		return flags;
	return (flags & ~(low | high)) | ((flags & low) << 2) | ((flags & high) >> 2);
}

static long native_fcntl(struct native_task *n, struct ukn_request *req,
			 struct ukn_response *resp, struct ukn_slot *slot, unsigned int fd)
{
	unsigned int cmd = READ_ONCE(slot->args[1]);
	unsigned int arg = 0;
	long ret;

	switch (cmd) {
	case F_GETLK:
	case F_SETLK:
	case F_SETLKW: {
		struct flock lock;
		CLASS(fd, f)(fd);

		if (fd_empty(f))
			return -EBADF;
		BUILD_BUG_ON(sizeof(lock) != 32);
		if (req->input_len != sizeof(lock))
			return -EPROTO;
		memcpy(&lock, slot->data, sizeof(lock));
		if (cmd != F_GETLK)
			return fcntl_setlk(fd, fd_file(f), cmd, &lock);
		ret = fcntl_getlk(fd_file(f), cmd, &lock);
		if (!ret) {
			memcpy(slot->data, &lock, sizeof(lock));
			resp->arg = 2;
			resp->len = sizeof(lock);
		}
		return ret;
	}
	case F_GETFD:
	case F_GETFL:
		break;
	case F_SETOWN:
		arg = READ_ONCE(slot->args[2]);
		break;
	case F_SETFD:
		arg = READ_ONCE(slot->args[2]) & FD_CLOEXEC;
		break;
	case F_SETFL:
		arg = native_file_flags(READ_ONCE(slot->args[2]));
		if (arg & (FASYNC | O_DIRECT | O_NOATIME))
			return -EINVAL;
		break;
	default:
		return -EOPNOTSUPP;
	}
	ret = native_syscall(n, NATIVE_NR(fcntl), fd, cmd, arg, 0);
	if (ret >= 0 && cmd == F_GETFL)
		return native_file_flags(ret);
	return ret;
}

/*
 * The host reserves the application fd, then waits for RETURN before
 * publishing its placeholder. A negative reply discards the reservation.
 * Serialize handoffs with runtime file registration and ordinary closes.
 */
static long native_fd_report(struct native_task *n, struct ukn_request *req, u32 action)
{
	if (native_continue(n, req, action, 0)) {
		mutex_unlock(&n->runtime->lock);
		native_check_exit(n);
		do_exit(125 << 8);
	}
	return req->result;
}

/* Shared helper for open(runtime), socket, accept, epoll_create: obtain
 * the Host-chosen FD under runtime->lock and reserve that exact slot.
 */
static long native_reserve_reported_fd(struct native_task *n, struct ukn_request *req,
				       u32 action, int flags)
{
	long fd = native_fd_report(n, req, action);
	int ret;

	if (fd < 0)
		return fd;
	if (fd > INT_MAX)
		return -EOVERFLOW;
	ret = uk_native_reserve_fd(fd, flags);
	return ret < 0 ? ret : fd;
}

static long native_open(struct native_task *n, struct ukn_request *req, struct ukn_slot *slot)
{
	struct native_runtime *rt = n->runtime;
	const char *path = (const char *)slot->data;
	bool create = x86_call(req->nr, creat);
	bool at = !create && !x86_call(req->nr, open);
	int dfd = at ? (int)READ_ONCE(slot->args[0]) : AT_FDCWD;
	bool strict = req->nr == NATIVE_NR(openat2);
	struct open_how how = {};
	size_t prefix = strict ? sizeof(how) : 0;
	u32 path_len;
	long fd;

	if (req->result < 0)
		return req->result;
	if (req->result > UKN_OPEN_LIBRARY || req->input_len <= prefix ||
	    req->input_len > prefix + PATH_MAX)
		return -EINVAL;
	if (strict) {
		u64 size = READ_ONCE(slot->args[3]);

		/* The host checked any trailing bytes before saving the v0
		 * structure. Keep upper flag bits for build_open_flags().
		 */
		BUILD_BUG_ON(sizeof(how) != 24 || sizeof(how) + PATH_MAX > UKN_DATA_SIZE);
		if (size < sizeof(how))
			return -EINVAL;
		if (size > PAGE_SIZE)
			return -E2BIG;
		memcpy(&how, path, sizeof(how));
		path += sizeof(how);
		how.flags = (how.flags & ~(u64)U32_MAX) | native_file_flags(how.flags);
	} else if (create) {
		how.flags = O_WRONLY | O_CREAT | O_TRUNC;
		how.mode = READ_ONCE(slot->args[1]);
	} else {
		how.flags = native_file_flags(READ_ONCE(slot->args[at ? 2 : 1]));
		how.mode = READ_ONCE(slot->args[at ? 3 : 2]);
	}
	path_len = req->input_len - prefix;
	/* The immutable snapshot includes one NUL, never a host pointer. */
	if (strnlen(path, path_len) != path_len - 1)
		return -EINVAL;
	/* Anonymous VMAs and fork COW belong to the native process, not
	 * the guest proxy mm. Request only this process's memory accounting.
	 */
	if (!strcmp(path, "/proc/self/smaps") ||
	    (!uk_native_has_rootfs() && (req->result == UKN_OPEN_LIBRARY ||
					 ukn_runtime_path(NATIVE_APP_ARCH, path)))) {
		struct file *file;

		if (strict && how.mode)
			return -EINVAL;
		if (how.resolve)
			return -EOPNOTSUPP;
		if (how.flags & ~(u64)(O_CLOEXEC | O_LARGEFILE | O_NONBLOCK | O_NOFOLLOW))
			return -EACCES;
		file = native_runtime_file_alloc();
		if (IS_ERR(file))
			return PTR_ERR(file);
		guard(mutex)(&rt->lock);
		fd = native_reserve_reported_fd(n, req, UKN_CONTINUE_REPORT, how.flags);
		if (fd < 0) {
			fput(file);
			return fd;
		}
		fd_install(fd, file);
		return fd;
	}
	mutex_lock(&rt->lock);
	fd = native_fd_report(n, req, UKN_INSTALL_FD);
	mutex_unlock(&rt->lock);
	if (fd < 0)
		return fd;
	if (fd > INT_MAX)
		return -EOVERFLOW;
	/* Do not hold the table mutex while a FIFO waits for its other end. */
	return uk_native_openat(fd, dfd, path, &how, strict);
}

static long native_dup(struct native_task *n, struct ukn_request *req,
		       struct ukn_slot *slot, int nr, unsigned int oldfd)
{
	struct native_runtime *rt = n->runtime;
	bool dup2 = x86_call(req->nr, dup2);
	bool exact = dup2 || nr == NATIVE_NR(dup3);
	bool runtime = req->result == 1;
	unsigned int arg = READ_ONCE(slot->args[1]);
	unsigned int flags = 0, first = 0;
	struct file *file;
	long fd;
	int ret;

	if (req->result < 0)
		return req->result;
	if (req->result > 1)
		return -EPROTO;
	if (exact && !dup2) {
		flags = READ_ONCE(slot->args[2]);
		if (flags & ~O_CLOEXEC || arg == oldfd)
			return -EINVAL;
	}

	guard(mutex)(&rt->lock);
	file = fget_raw(oldfd);
	if (!file || is_native_runtime_file(file) != runtime) {
		if (file)
			fput(file);
		return -EBADF;
	}
	if (exact && arg != oldfd && arg >= rlimit(RLIMIT_NOFILE)) {
		fput(file);
		return -EBADF;
	}
	if (nr == NATIVE_NR(fcntl)) {
		first = READ_ONCE(slot->args[2]);
		if (first >= rlimit(RLIMIT_NOFILE)) {
			fput(file);
			return -EINVAL;
		}
		if (arg == F_DUPFD_CLOEXEC)
			flags = O_CLOEXEC;
	}

	fd = native_fd_report(n, req, UKN_INSTALL_FD);
	if (fd < 0) {
		fput(file);
		return fd;
	}
	if (fd > INT_MAX || (exact && fd != arg) || fd < first) {
		fput(file);
		return -EPROTO;
	}
	/* dup2(fd, fd) validates the descriptor and preserves CLOEXEC. */
	if (dup2 && fd == oldfd) {
		fput(file);
		return fd;
	}
	if (fd >= rlimit(RLIMIT_NOFILE)) {
		fput(file);
		return exact ? -EBADF : -EMFILE;
	}
	if (!exact && native_fd_valid(fd, NATIVE_NR(close))) {
		fput(file);
		return -EBUSY;
	}
	ret = replace_fd(fd, file, flags);
	fput(file);
	return ret ?: fd;
}

/* Unified close and F_SETFD for both Guest files and runtime placeholders. */
static long native_update_fd(struct native_task *n, struct ukn_request *req,
			     int nr, unsigned int fd, bool cloexec)
{
	struct native_runtime *rt = n->runtime;
	bool runtime = req->result == 1;
	long ret;

	if (req->result < 0)
		return req->result;
	if (req->result > 1)
		return -EPROTO;
	mutex_lock(&rt->lock);
	scoped_guard(spinlock, &current->files->file_lock) {
		struct file *file = files_lookup_fd_raw(current->files, fd);

		if (!file || is_native_runtime_file(file) != runtime) {
			mutex_unlock(&rt->lock);
			return -EBADF;
		}
	}
	/* Host rechecks the pinned object before detaching its placeholder.
	 * A stale close/F_SETFD must not touch a newly installed descriptor.
	 */
	ret = native_fd_report(n, req, UKN_CONTINUE_REPORT);
	if (nr == NATIVE_NR(close)) {
		if (!ret)
			ret = close_fd(fd);
		else if (runtime && ret != -EBADF)
			close_fd(fd);
	} else if (!ret) {
		set_close_on_exec(fd, cloexec);
	}
	mutex_unlock(&rt->lock);
	if (ret == -ERESTARTSYS || ret == -ERESTARTNOINTR ||
	    ret == -ERESTARTNOHAND || ret == -ERESTART_RESTARTBLOCK)
		return -EINTR;
	return ret;
}

static long native_close_range(struct native_task *n, struct ukn_request *req,
			       struct ukn_slot *slot)
{
	struct native_runtime *rt = n->runtime;
	unsigned int first = READ_ONCE(slot->args[0]);
	unsigned int last = READ_ONCE(slot->args[1]);
	unsigned int flags = READ_ONCE(slot->args[2]);
	int err = 0;
	long ret;

	if (first > last || flags & ~(CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE))
		return -EINVAL;
	if (req->result < 0)
		return req->result;

	mutex_lock(&rt->lock);
	if ((flags & CLOSE_RANGE_UNSHARE) &&
	    (refcount_read(&rt->refs) != 1 || atomic_read(&current->files->count) != 1)) {
		mutex_unlock(&rt->lock);
		return -EOPNOTSUPP;
	}
	err = native_continue(n, req, UKN_CONTINUE_REPORT, 0);
	ret = req->result;
	if (!err && !ret)
		uk_native_close_range(first, last, flags & CLOSE_RANGE_CLOEXEC);
	mutex_unlock(&rt->lock);
	if (err) {
		native_check_exit(n);
		do_exit(125 << 8);
	}
	return ret;
}

/* Both native ABIs map sendfile to the guest's sys_sendfile64. With
 * a supplied offset Linux updates it even on EOF and errors. Do not
 * prevalidate the guest fds ahead of this writeback.
 */
static long native_sendfile(struct native_task *n, const struct ukn_request *req,
			    struct ukn_slot *slot, struct ukn_response *resp, unsigned int out)
{
	bool positioned = READ_ONCE(slot->args[2]);
	loff_t pos = 0;
	unsigned int in = READ_ONCE(slot->args[1]);
	long ret;

	if (positioned) {
		if (req->input_len != sizeof(pos))
			return -EPROTO;
		memcpy(&pos, slot->data, sizeof(pos));
	}
	ret = uk_native_sendfile(out, in, positioned ? &pos : NULL,
				 READ_ONCE(slot->args[3]));
	if (positioned) {
		memcpy(slot->data, &pos, sizeof(pos));
		resp->arg = 2;
		resp->len = sizeof(pos);
	}
	return ret;
}

/* splice and copy_file_range share the same two-offset layout. Only
 * pointer presence crosses the ABI. The host copies back to the original
 * pointers in the order specified by the individual syscall.
 */
static long native_file_io(struct native_task *n, const struct ukn_request *req,
			   struct ukn_slot *slot, struct ukn_response *resp,
			   unsigned int in, int nr)
{
	unsigned int out = READ_ONCE(slot->args[2]);
	loff_t offsets[2] = {};
	bool src = READ_ONCE(slot->args[1]);
	bool dst = READ_ONCE(slot->args[3]);
	size_t bytes = sizeof(offsets);
	size_t count = READ_ONCE(slot->args[4]);
	long ret;

	if (nr == NATIVE_NR(splice) && !count)
		return 0;
	if (nr == NATIVE_NR(copy_file_range) && READ_ONCE(slot->args[5]))
		return -EINVAL;
	if (src || dst) {
		if (req->input_len != bytes)
			return -EPROTO;
		memcpy(offsets, slot->data, bytes);
	}
	{
		CLASS(fd, f_in)(in);
		CLASS(fd, f_out)(out);

		if (fd_empty(f_in) || fd_empty(f_out))
			return -EBADF;
		if (nr == NATIVE_NR(splice)) {
			ret = uk_native_splice_prepare(fd_file(f_in), fd_file(f_out), src, dst);
			if (ret)
				return ret;
		}
		if (req->result) {
			ret = -EFAULT;
		} else if (nr == NATIVE_NR(splice)) {
			ret = do_splice(fd_file(f_in), src ? &offsets[0] : NULL,
					fd_file(f_out), dst ? &offsets[1] : NULL, count,
					(u32)READ_ONCE(slot->args[5]));
		} else {
			loff_t pos_in = src ? offsets[0] : fd_file(f_in)->f_pos;
			loff_t pos_out = dst ? offsets[1] : fd_file(f_out)->f_pos;

			ret = vfs_copy_file_range(fd_file(f_in), pos_in, fd_file(f_out),
						  pos_out, count, (u32)READ_ONCE(slot->args[5]));
			if (ret > 0) {
				pos_in += ret;
				pos_out += ret;
				if (src)
					offsets[0] = pos_in;
				else
					fd_file(f_in)->f_pos = pos_in;
				if (dst)
					offsets[1] = pos_out;
				else
					fd_file(f_out)->f_pos = pos_out;
			}
		}
	}
	if ((ret > 0 || (!ret && nr == NATIVE_NR(splice))) && (src || dst)) {
		memcpy(slot->data, offsets, bytes);
		resp->arg = 1;
		resp->len = bytes;
	}
	return ret;
}

#include "native_reexec.h"
#include "native_paths.h"
#include "native_wait.h"
#ifdef CONFIG_NET
#include "native_socket.h"
#endif

#include "native_relay.h"
#ifdef CONFIG_BPF_SYSCALL
#include "native_bpf.h"
#endif

static long native_call(struct native_task *n, struct ukn_request *req,
			struct ukn_response *resp, bool *push_meta)
{
	enum native_cat cat = native_category(req->nr);
	struct ukn_slot *slot = n->frame;
	unsigned int fd;
	int nr = req->nr;

	/* Native PID 1 must drain before host exit kills the relay. EMU
	 * init can wait in do_exit() because the relay is still running.
	 */
	if (nr == NATIVE_NR(exit) || nr == NATIVE_NR(exit_group)) {
		if (is_global_init(current))
			uk_boot_drain_stdio();
		return 0;
	}
	if (!slot)
		return -ENOMEM;
	switch (cat) {
#ifdef CONFIG_NET
	case NATIVE_CAT_SOCK:
		return native_socket_call(n, req, slot, resp, nr, push_meta);
#endif
	case NATIVE_CAT_WAIT:
		return native_wait_call(n, req, slot, resp, nr, push_meta);
	case NATIVE_CAT_MMAP:
		return native_mmap(n, req, resp, slot);
	case NATIVE_CAT_PATH:
		return native_path_call(n, req, resp, slot, nr);
	case NATIVE_CAT_CORE:
		break;
	default:
		return -ENOSYS;
	}

	if (nr == NATIVE_NR(kill)) {
		if (req->result > 0)
			return native_waiter_kill(n, req, slot);
		return native_syscall6(n, NATIVE_NR(kill),
				       (pid_t)READ_ONCE(slot->args[0]),
				       (int)READ_ONCE(slot->args[1]), 0, 0, 0, 0);
	}
	if (nr == NATIVE_NR(getppid))
		return native_syscall6(n, NATIVE_NR(getppid), 0, 0, 0, 0, 0, 0);
	if (nr == NATIVE_NR(getpgid) || nr == NATIVE_NR(getsid))
		return native_syscall6(n, nr, (pid_t)READ_ONCE(slot->args[0]),
				       0, 0, 0, 0, 0);
	if (nr == NATIVE_NR(clone) || nr == NATIVE_NR(clone3) ||
	    x86_call(nr, fork) || x86_call(nr, vfork))
		return native_clone(n, req);
	if (nr == NATIVE_NR(execve) || nr == NATIVE_NR(execveat))
		return native_reexec_call(n, req, slot, nr);
	if (native_open_call(nr))
		return native_open(n, req, slot);
	if (nr == NATIVE_NR(close_range))
		return native_close_range(n, req, slot);
	if (nr == NATIVE_NR(prctl)) {
		int opt = (int)READ_ONCE(slot->args[0]);

		switch (opt) {
		case PR_SET_NO_NEW_PRIVS:
		case PR_GET_NO_NEW_PRIVS:
		case PR_SET_KEEPCAPS:
		case PR_GET_KEEPCAPS:
		case PR_CAPBSET_READ:
			break;
		case PR_CAP_AMBIENT:
			if (READ_ONCE(slot->args[1]) != PR_CAP_AMBIENT_IS_SET)
				return -EINVAL;
			break;
		default:
			return -EINVAL;
		}
		return native_syscall6(n, NATIVE_NR(prctl), opt, READ_ONCE(slot->args[1]),
				       READ_ONCE(slot->args[2]), READ_ONCE(slot->args[3]),
				       READ_ONCE(slot->args[4]), 0);
	}
	if (nr == NATIVE_NR(getuid) || nr == NATIVE_NR(geteuid) ||
	    nr == NATIVE_NR(getgid) || nr == NATIVE_NR(getegid))
		return native_syscall6(n, nr, 0, 0, 0, 0, 0, 0);
	if (nr == NATIVE_NR(capget) || nr == NATIVE_NR(capset)) {
		struct __user_cap_data_struct data[2];
		bool set = nr == NATIVE_NR(capset);
		pid_t pid;
		int ret;

		if (req->input_len != sizeof(pid) + (set ? sizeof(data) : 0))
			return -EPROTO;
		memcpy(&pid, slot->data, sizeof(pid));
		if (set)
			memcpy(data, slot->data + sizeof(pid), sizeof(data));
		ret = uk_native_caps(set, pid, data);
		if (!ret && !set) {
			memcpy(slot->data, data, sizeof(data));
			resp->arg = 1;
			resp->len = sizeof(data);
		}
		return ret;
	}
	if (nr == NATIVE_NR(getresuid) || nr == NATIVE_NR(getresgid)) {
		const struct cred *cred = current_cred();
		u32 ids[3];

		if (nr == NATIVE_NR(getresuid)) {
			ids[0] = from_kuid_munged(cred->user_ns, cred->uid);
			ids[1] = from_kuid_munged(cred->user_ns, cred->euid);
			ids[2] = from_kuid_munged(cred->user_ns, cred->suid);
		} else {
			ids[0] = from_kgid_munged(cred->user_ns, cred->gid);
			ids[1] = from_kgid_munged(cred->user_ns, cred->egid);
			ids[2] = from_kgid_munged(cred->user_ns, cred->sgid);
		}
		memcpy(slot->data, ids, sizeof(ids));
		resp->len = sizeof(ids);
		return 0;
	}
	if (nr == NATIVE_NR(setgroups)) {
		int size = (int)READ_ONCE(slot->args[0]);

		if (size < 0 || (u32)size > UKN_DATA_SIZE / sizeof(gid_t))
			return -EINVAL;
		if (req->input_len != (u32)size * sizeof(gid_t))
			return -EPROTO;
		return uk_native_setgroups(size, (const gid_t *)slot->data);
	}
	if (nr == NATIVE_NR(getgroups)) {
		int size = (int)READ_ONCE(slot->args[0]);
		int count;

		if (size < 0 || (u32)size > UKN_DATA_SIZE / sizeof(gid_t))
			return -EINVAL;
		count = uk_native_getgroups(size, size ? (gid_t *)slot->data : NULL);
		if (count > 0 && size > 0) {
			resp->arg = 1;
			resp->len = (u32)count * sizeof(gid_t);
		}
		return count;
	}
	if (nr == NATIVE_NR(setuid) || nr == NATIVE_NR(setgid))
		return native_syscall6(n, nr, (u32)READ_ONCE(slot->args[0]),
				       0, 0, 0, 0, 0);
	if (nr == NATIVE_NR(setreuid) || nr == NATIVE_NR(setregid))
		return native_syscall6(n, nr, (u32)READ_ONCE(slot->args[0]),
				       (u32)READ_ONCE(slot->args[1]), 0, 0, 0, 0);
	if (nr == NATIVE_NR(setresuid) || nr == NATIVE_NR(setresgid))
		return native_syscall6(n, nr, (u32)READ_ONCE(slot->args[0]),
				       (u32)READ_ONCE(slot->args[1]),
				       (u32)READ_ONCE(slot->args[2]), 0, 0, 0);
	if (nr == NATIVE_NR(setpgid))
		return native_syscall6(n, nr, (pid_t)READ_ONCE(slot->args[0]),
				       (pid_t)READ_ONCE(slot->args[1]), 0, 0, 0, 0);
	if (nr == NATIVE_NR(setsid))
		return native_syscall6(n, NATIVE_NR(setsid), 0, 0, 0, 0, 0, 0);
	if (nr == NATIVE_NR(pidfd_open)) {
		pid_t pid = (pid_t)READ_ONCE(slot->args[0]);
		unsigned int flags = (unsigned int)READ_ONCE(slot->args[1]);
		struct file *file;
		long pfd;

		file = uk_native_pidfd_file(pid, flags);
		if (IS_ERR(file))
			return PTR_ERR(file);
		guard(mutex)(&n->runtime->lock);
		pfd = native_reserve_reported_fd(n, req, UKN_INSTALL_FD, O_CLOEXEC);
		if (pfd < 0) {
			fput(file);
			return pfd;
		}
		fd_install(pfd, file);
		return pfd;
	}
#ifdef CONFIG_BPF_SYSCALL
	if (nr == NATIVE_NR(bpf))
		return native_bpf_call(n, req, resp, slot);
#endif
	if (nr == NATIVE_NR(memfd_create)) {
		unsigned int flags = (unsigned int)READ_ONCE(slot->args[1]);
		struct file *file;
		long mfd;

		if (!req->input_len || req->input_len > 256 ||
		    slot->data[req->input_len - 1])
			return -EPROTO;
		file = uk_native_memfd_file((const char *)slot->data, flags);
		if (IS_ERR(file))
			return PTR_ERR(file);
		guard(mutex)(&n->runtime->lock);
		mfd = native_reserve_reported_fd(n, req, UKN_INSTALL_FD,
						 (flags & MFD_CLOEXEC) ? O_CLOEXEC : 0);
		if (mfd < 0) {
			fput(file);
			return mfd;
		}
		fd_install(mfd, file);
		return mfd;
	}
	if (nr == NATIVE_NR(sync)) {
		ksys_sync();
		return 0;
	}
	if (nr == NATIVE_NR(sethostname)) {
		long len = (long)READ_ONCE(slot->args[1]);

		if (len < 0 || len > __NEW_UTS_LEN || req->input_len != (u32)len)
			return -EINVAL;
		return uk_native_sethostname((const char *)slot->data, (int)len);
	}
	if (nr == NATIVE_NR(reboot))
		return native_syscall6(n, NATIVE_NR(reboot), (u32)READ_ONCE(slot->args[0]),
				       (u32)READ_ONCE(slot->args[1]),
				       (u32)READ_ONCE(slot->args[2]), 0, 0, 0);
	if (nr == NATIVE_NR(unshare)) {
		unsigned long fl = READ_ONCE(slot->args[0]);

		if (fl & ~(CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWIPC |
			   CLONE_FS | CLONE_FILES))
			return -EOPNOTSUPP;
		return ksys_unshare(fl);
	}
	if (nr == NATIVE_NR(mount)) {
		struct ukn_mount_hdr hdr;
		const char *src = NULL, *tgt = NULL, *fstype = NULL, *data = NULL;
		u32 off = sizeof(hdr);

		if (req->input_len < sizeof(hdr))
			return -EPROTO;
		memcpy(&hdr, slot->data, sizeof(hdr));
		if (hdr.src_len) {
			if (hdr.src_len > req->input_len - off ||
			    slot->data[off + hdr.src_len - 1] != '\0')
				return -EPROTO;
			src = (const char *)slot->data + off;
			off += hdr.src_len;
		}
		if (hdr.tgt_len) {
			if (hdr.tgt_len > req->input_len - off ||
			    slot->data[off + hdr.tgt_len - 1] != '\0')
				return -EPROTO;
			tgt = (const char *)slot->data + off;
			off += hdr.tgt_len;
		}
		if (hdr.type_len) {
			if (hdr.type_len > req->input_len - off ||
			    slot->data[off + hdr.type_len - 1] != '\0')
				return -EPROTO;
			fstype = (const char *)slot->data + off;
			off += hdr.type_len;
		}
		if (hdr.data_len) {
			if (hdr.data_len > req->input_len - off ||
			    slot->data[off + hdr.data_len - 1] != '\0')
				return -EPROTO;
			data = (const char *)slot->data + off;
			off += hdr.data_len;
		}
		return uk_native_mount(src, tgt, fstype, (unsigned long)hdr.flags, data);
	}

	if (nr == NATIVE_NR(getrlimit) || nr == NATIVE_NR(setrlimit) || nr == NATIVE_NR(prlimit64)) {
		bool input = nr == NATIVE_NR(setrlimit) ||
			     (nr == NATIVE_NR(prlimit64) && READ_ONCE(slot->args[2]));
		bool output = nr == NATIVE_NR(getrlimit) ||
			      (nr == NATIVE_NR(prlimit64) && READ_ONCE(slot->args[3]));
		unsigned long resource = READ_ONCE(slot->args[nr == NATIVE_NR(prlimit64)]);
		struct rlimit new_rlim, old_rlim;
		int ret;

		if (nr == NATIVE_NR(prlimit64) && READ_ONCE(slot->args[0]))
			return -EOPNOTSUPP;
		if (req->input_len != (input ? sizeof(struct rlimit) : 0))
			return -EPROTO;
		if (input)
			memcpy(&new_rlim, slot->data, sizeof(new_rlim));
		ret = uk_native_prlimit(resource, input ? &new_rlim : NULL,
					output ? &old_rlim : NULL);
		if (!ret && output) {
			memcpy(slot->data, &old_rlim, sizeof(old_rlim));
			resp->arg = 0;
			resp->len = sizeof(old_rlim);
		}
		return ret;
	}
	if (nr == NATIVE_NR(uname)) {
		BUILD_BUG_ON(sizeof(struct new_utsname) != 390);
		uk_native_uname((struct new_utsname *)slot->data);
		resp->arg = 0;
		resp->len = sizeof(struct new_utsname);
		return 0;
	}

	fd = READ_ONCE(slot->args[0]);
	if (nr == NATIVE_NR(close))
		return native_update_fd(n, req, nr, fd, false);
	if (nr == NATIVE_NR(fcntl) && (u32)READ_ONCE(slot->args[1]) == F_SETFD)
		return native_update_fd(n, req, nr, fd, READ_ONCE(slot->args[2]) & FD_CLOEXEC);
	if (nr == NATIVE_NR(dup) || nr == NATIVE_NR(dup3) || x86_call(nr, dup2) ||
	    (nr == NATIVE_NR(fcntl) && ((u32)READ_ONCE(slot->args[1]) == F_DUPFD ||
				  (u32)READ_ONCE(slot->args[1]) == F_DUPFD_CLOEXEC)))
		return native_dup(n, req, slot, nr, fd);
	if (req->result < 0)
		return req->result;
	if (nr == NATIVE_NR(sendfile))
		return native_sendfile(n, req, slot, resp, fd);
	if (nr == NATIVE_NR(splice))
		return native_file_io(n, req, slot, resp, fd, nr);
	if (!native_fd_valid(fd, nr))
		return -EBADF;
	switch (nr) {
	case NATIVE_NR(copy_file_range):
		return native_file_io(n, req, slot, resp, fd, nr);
	case NATIVE_NR(lseek):
		return native_syscall(n, nr, fd, READ_ONCE(slot->args[1]),
				      (u32)READ_ONCE(slot->args[2]), 0);
	case NATIVE_NR(fsync):
	case NATIVE_NR(fdatasync):
		return native_syscall(n, nr, fd, 0, 0, 0);
	case NATIVE_NR(flock):
		return native_syscall(n, nr, fd, (u32)READ_ONCE(slot->args[1]), 0, 0);
	case NATIVE_NR(ftruncate):
		return native_syscall(n, nr, fd, READ_ONCE(slot->args[1]), 0, 0);
	case NATIVE_NR(fallocate):
		return native_syscall(n, nr, fd, (u32)READ_ONCE(slot->args[1]),
				      READ_ONCE(slot->args[2]), READ_ONCE(slot->args[3]));
	case NATIVE_NR(preadv):
	case NATIVE_NR(pwritev):
	case NATIVE_NR(preadv2):
	case NATIVE_NR(pwritev2):
	case NATIVE_NR(pread64):
	case NATIVE_NR(pwrite64):
	case NATIVE_NR(getdents64):
	case NATIVE_NR(read):
	case NATIVE_NR(write):
	case NATIVE_NR(readv):
	case NATIVE_NR(writev):
		return native_io(n, req, resp, slot, nr, fd);
	case NATIVE_NR(fstat):
		return native_fstat(n, resp, slot, fd);
	case NATIVE_NR(ioctl):
		return native_ioctl(n, req, resp, slot, fd);
	case NATIVE_NR(fcntl):
		return native_fcntl(n, req, resp, slot, fd);
	default:
		return -EOPNOTSUPP;
	}
}

static inline void native_spin_relax(void)
{
#if defined(__x86_64__)
	asm volatile("pause" ::: "memory");
#elif defined(__aarch64__)
	asm volatile("yield" ::: "memory");
#else
	barrier();
#endif
}

static bool native_try_ring_recycle(struct native_task *n, struct ukn_request *req)
{
	unsigned long rflags;
	u32 head, tail, k;
	struct ukn_ring_slot_meta *m;
	bool matched = false;

	if (!native_ring_ctrl || !n->recycle_poll_ns ||
	    ring_load_acq(&native_ring_ctrl->legacy_pending) ||
	    READ_ONCE(n->pending) || READ_ONCE(n->exit_status) >= 0 ||
	    need_resched() || signal_pending(current) ||
	    (READ_ONCE(wasm_host_irqs) & ~BIT(UKN_IRQ)))
		return false;

	if (READ_ONCE(native_ring_ctrl->sq_head) ==
	    ring_load_acq(&native_ring_ctrl->sq_tail)) {
		u64 deadline = ktime_get_ns() + n->recycle_poll_ns;
		unsigned int iter = 0;

		for (;;) {
			if (READ_ONCE(native_ring_ctrl->sq_head) !=
			    ring_load_acq(&native_ring_ctrl->sq_tail))
				break;
			if (ring_load_acq(&native_ring_ctrl->legacy_pending) ||
			    READ_ONCE(n->pending) || READ_ONCE(n->exit_status) >= 0 ||
			    need_resched() || signal_pending(current) ||
			    (READ_ONCE(wasm_host_irqs) & ~BIT(UKN_IRQ)))
				return false;
			if ((++iter & 63U) == 0 && ktime_get_ns() >= deadline) {
				n->recycle_poll_ns = 0;
				return false;
			}
			native_spin_relax();
		}
	}

	spin_lock_irqsave(&ring_sq_lock, rflags);
	head = READ_ONCE(native_ring_ctrl->sq_head);
	tail = ring_load_acq(&native_ring_ctrl->sq_tail);
	if (head != tail) {
		k = native_ring_ctrl->sq_ring[head & UKN_RING_SQ_MASK];
		if (k < UKN_RING_SLOTS) {
			m = &native_ring_ctrl->slots[k];
			if (ring_load_acq(&m->state) == UKN_RSLOT_GUEST_READY &&
			    m->req.type == UKN_SYSCALL &&
			    m->req.arch == NATIVE_APP_ARCH &&
			    m->req.slot == n->slot &&
			    m->req.generation == n->generation &&
			    m->req.task == n->task &&
			    m->req.id && m->req.id == m->req.call_id &&
			    (!m->req.prepared || native_prepared_valid(&m->req))) {
				spin_lock(&native_lock);
				if (n->owner == current && !n->pending &&
				    READ_ONCE(n->exit_status) < 0 &&
				    n->task == m->req.task &&
				    n->generation == m->req.generation &&
				    m->req.id > n->request.id) {
					ring_store_rel(&native_ring_ctrl->sq_head, head + 1);
					WRITE_ONCE(m->state, UKN_RSLOT_GUEST_BUSY);
					n->request = m->req;
					n->call_id = m->req.call_id;
					n->in_call = true;
					n->ring_slot_id = (u8)(k + 1);
					*req = m->req;
					matched = true;
				}
				spin_unlock(&native_lock);
			}
		}
	}
	spin_unlock_irqrestore(&ring_sq_lock, rflags);

	if (!matched) {
		native_drain_ring_sq();
		return false;
	}
	if (native_pull(n, req)) {
		native_release_task_frame(n);
		do_exit(125 << 8);
	}
	return true;
}

void uk_native_user_loop(struct pt_regs *regs)
{
	struct native_task *n;
	struct ukn_request req;
	bool recycled = false;
	unsigned int fast_batch = 0;

	regs->cause = PT_CAUSE_NONE;
	irqentry_enter_from_user_mode(regs);
	local_irq_enable();
	n = native_current();
	if (WARN_ON_ONCE(!n))
		do_exit(125 << 8);
	native_check_exit(n);

	for (;;) {
		struct ukn_response resp = { .action = UKN_RETURN };
		bool push_meta = false, was_ring;

		if (!recycled) {
			native_recv(n, &req);
			if (n->ring_slot_id && n->last_ring_reply_ns) {
				u64 gap = ktime_get_ns() - n->last_ring_reply_ns;

				n->recycle_poll_ns = (gap < 50000ULL) ? 16000U : 0;
			}
			fast_batch = 0;
		}
		recycled = false;
		if (req.type == UKN_RESOLVE_EXEC) {
			native_resolve_exec(n, &req);
			if (task_work_pending(current))
				task_work_run();
			scoped_guard(spinlock_irqsave, &native_lock) {
				n->in_call = false;
				if (n->cancelled) {
					WRITE_ONCE(n->cancelled, false);
					clear_notify_signal();
				}
			}
			continue;
		}
		if (req.type != UKN_SYSCALL)
			do_exit(125 << 8);
		resp.result = native_call(n, &req, &resp, &push_meta);
		if (resp.result == -ERESTARTSYS || resp.result == -ERESTARTNOINTR ||
		    resp.result == -ERESTARTNOHAND || resp.result == -ERESTART_RESTARTBLOCK)
			resp.result = -EINTR;
		if (!test_thread_flag(TIF_KW_NATIVE)) {
			/* The old binding is gone. Return to the existing emulation
			 * loop with the registers installed by the ELF loader.
			 */
			local_irq_disable();
			irqentry_exit_to_user_mode(regs);
			return;
		}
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
		was_ring = n->ring_slot_id != 0;
		native_send(n, &req, &resp, push_meta, true);
		native_release_task_frame(n);
		if (was_ring) {
			if (fast_batch < 64U && native_try_ring_recycle(n, &req)) {
				fast_batch++;
				recycled = true;
			} else {
				n->last_ring_reply_ns = ktime_get_ns();
			}
		}
	}
}
