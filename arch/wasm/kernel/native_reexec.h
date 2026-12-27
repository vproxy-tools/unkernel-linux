/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_REEXEC_H
#define WASM_NATIVE_REEXEC_H

#include <linux/delay.h>
#include <linux/seccomp.h>

/* Resolve scripts first. Only an EMU target needs both thread groups
 * to be private before begin_new_exec(). A joined Host thread may still
 * have a Guest proxy draining its EXIT event on another vCPU.
 */
static bool native_cross_exec_ready(struct native_task *n)
{
	struct ukn_request *req = n->exec->request;
	unsigned long deadline;

	if (!thread_group_leader(current))
		return false;
	if (!n->exec->checked_emu) {
		if (native_continue(n, req, UKN_CHECK_EMU, 0) || req->result)
			return false;
		n->exec->checked_emu = true;
	}
	deadline = jiffies + msecs_to_jiffies(200);
	while (!thread_group_empty(current) ||
	       refcount_read(&n->runtime->refs) != 1 ||
	       atomic_read(&current->files->count) != 1) {
		if (time_after(jiffies, deadline) || READ_ONCE(n->exit_status) >= 0)
			return false;
		usleep_range(50, 200);
	}
	return true;
}

/* Reject Native -> EMU transitions that would kill siblings in de_thread()
 * or unshare a shared FD table before uk_native_prepare_emulation() runs.
 */
bool uk_native_exec_blocked(const struct linux_binprm *bprm)
{
	struct native_task *n;

	if (!test_thread_flag(TIF_KW_NATIVE))
		return false;
	n = native_current();
	if (!n || !n->exec)
		return true;
	if (n->exec->committed)
		return false;
	if (memcmp(bprm->buf, ELFMAG, SELFMAG))
		return true;
	return !native_cross_exec_ready(n);
}

/* Host de_thread() completes before HOST_RESULT. Drain the corresponding
 * EXIT events before Guest de_thread() can detach a sibling and request a
 * forced kill of the surviving Host process. No FD mutex while draining.
 */
static bool native_exec_drained(struct native_task *n)
{
	struct native_task *peer;
	unsigned long index;

	guard(spinlock_irqsave)(&native_lock);
	if (n->exit_status >= 0)
		return true;
	xa_for_each(&native_tasks, index, peer)
		if (peer != n && peer->runtime == n->runtime && peer->task)
			return false;
	return true;
}

static int native_begin_reexec(struct native_task *n)
{
	struct native_task *peer;
	unsigned long index;

	/* Pair with native_claim(): no fork or thread may straddle exec. */
	guard(spinlock_irqsave)(&native_lock);
	if (n->runtime->exec_owner || n->exit_status >= 0)
		return -EAGAIN;
	if (!thread_group_empty(current))
		xa_for_each(&native_tasks, index, peer)
			if (peer->creator && peer->creator->runtime == n->runtime)
				return -EAGAIN;
	n->runtime->exec_owner = n;
	return 0;
}

/* The host still owns the old image while its launcher stages a pinned
 * executable and the final arguments selected by the guest binfmt chain.
 * The guest keeps the same binding and updates the outstanding request
 * after every continuation, including the final host exec result.
 */
static long native_stage_exec(struct native_task *n, struct ukn_exec *exec, size_t image_len)
{
	struct ukn_request *req = n->exec->request;
	struct ukn_request event;
	long ret;

	exec->slot = n->slot;
	exec->generation = n->generation;
	exec->kind = UKN_EXEC_REPLACE;
	exec->replace.task = req->task;
	exec->replace.id = req->id;
	exec->replace.arch = NATIVE_APP_ARCH;
	exec->replace.nr = req->nr;
	scoped_guard(spinlock_irqsave, &native_lock)
		n->stage_id = req->id;
	ret = uk_native_host(UK_YIELD_NATIVE_EXEC, uk_ptr_to_gpa(exec, sizeof(*exec)),
			     sizeof(*exec), image_len);
	if (!ret)
		ret = native_wait_request(n, &event, true);
	scoped_guard(spinlock_irqsave, &native_lock)
		n->stage_id = 0;
	if (ret)
		return ret;
	if (event.type != UKN_STAGED || event.nr != req->nr || event.result > 0)
		return -EPROTO;
	if (event.result)
		return event.result;

	ret = native_begin_reexec(n);
	if (ret)
		return ret;
	/* Serialize Host CLOEXEC with descriptor publication and replacement. */
	scoped_guard(mutex, &n->runtime->lock) {
		ret = native_continue(n, req, UKN_CONTINUE_REPORT, 0);
		if (!ret)
			ret = req->result > 0 ? -EPROTO : req->result;
	}
	if (!ret) {
		n->exec->committed = true;
		if (!thread_group_empty(current))
			wait_event(n->wait, native_exec_drained(n));
	}
	scoped_guard(spinlock_irqsave, &native_lock)
		n->runtime->exec_owner = NULL;
	return ret;
}

/* Copy the immutable snapshot before releasing the 68 KiB transport frame.
 * No original user address is interpreted as a guest pointer.
 */
static int native_exec_read(struct native_task *n, struct ukn_request *req,
			    struct ukn_slot *slot, void *input, size_t size)
{
	size_t have = min_t(size_t, size, UKN_DATA_SIZE);

	if (req->input_len != have)
		return -EPROTO;
	memcpy(input, slot->data, have);
	while (have < size) {
		size_t want = min_t(size_t, size - have, UKN_DATA_SIZE);
		long ret = native_continue(n, req, UKN_EXEC_MORE, have);

		if (ret)
			return ret;
		if (req->result < 0)
			return req->result;
		if (!req->result || req->result > want || req->input_len != req->result)
			return -EPROTO;
		memcpy(input + have, slot->data, req->result);
		have += req->result;
	}
	/* All input bytes are copied; release the transport frame before exec. */
	native_release_task_frame(n);
	return 0;
}

/* Build an ordinary LP64 argument block in task-private kernel memory. Linux
 * performs the actual exec limits, permission and interpreter checks.
 */
static int native_exec_vector(struct native_reexec *ctx, struct ukn_exec_input *input,
			      size_t size, int nr)
{
	const char *path = (const char *)(input + 1);
	unsigned long *vector;
	size_t bytes, off, strings, i;
	void *base;

	if (!input->path_bytes || input->path_bytes > PATH_MAX ||
	    input->bytes > UKN_ARG_MAX || input->argc > input->bytes ||
	    input->envc > input->bytes - input->argc)
		return -EINVAL;
	bytes = input->path_bytes + input->bytes;
	if (size != sizeof(*input) + bytes ||
	    strnlen(path, input->path_bytes) != input->path_bytes - 1)
		return -EINVAL;
	if (input->flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW))
		return -EINVAL;
	if (nr == NATIVE_NR(execve) && (input->dirfd != AT_FDCWD || input->flags))
		return -EINVAL;

	strings = input->argc + input->envc;
	base = kvzalloc(ALIGN(bytes, sizeof(*vector)) +
			(strings + 2) * sizeof(*vector), GFP_KERNEL);
	if (!base)
		return -ENOMEM;
	ctx->map = base;
	memcpy((void *)base, path, bytes);
	vector = (unsigned long *)(base + ALIGN(bytes, sizeof(*vector)));
	off = input->path_bytes;
	/* Anonymous zeroed memory provides both terminating NULL entries. */
	for (i = 0; i < strings; i++) {
		const char *end = memchr(path + off, 0, bytes - off);
		size_t index = i < input->argc ? i : i + 1;

		if (!end)
			return -EINVAL;
		vector[index] = (unsigned long)(base + off);
		off = end - path + 1;
		cond_resched();
	}
	return off == bytes ? 0 : -EINVAL;
}

/* Shared Guest-side cross-mode admission checks (15.5 & 15.6). */
static int native_check_cross_state(struct files_struct *files, u32 *streams_out)
{
	bool has_pending;
	int err;

	if (!thread_group_leader(current) || !thread_group_empty(current) ||
	    atomic_read(&files->count) != 1)
		return -EOPNOTSUPP;
	if (seccomp_mode(&current->seccomp) != SECCOMP_MODE_DISABLED ||
	    READ_ONCE(current->ptrace) || READ_ONCE(current_thread_info()->syscall_work))
		return -EOPNOTSUPP;
	/* Allow Guest PID 1 performing EMU -> Native takeover (Scenario C) even
	 * when descendant processes already exist in this PID namespace.
	 */
	if (!(streams_out && task_tgid_vnr(current) == 1)) {
		scoped_guard(read_lock, &tasklist_lock) {
			if (!list_empty(&current->children))
				return -EOPNOTSUPP;
		}
	}
	scoped_guard(spinlock_irq, &current->sighand->siglock) {
		has_pending = !sigisemptyset(&current->pending.signal) ||
			      !sigisemptyset(&current->signal->shared_pending.signal);
	}
	if (has_pending)
		return -EOPNOTSUPP;
	err = native_check_cross_fds(files, streams_out);
	return err;
}

/* Called with credentials checked and before begin_new_exec commits.
 * Unified Native -> EMU handoff via UKN_SWITCH_EMU (15.15).
 */
int uk_native_prepare_emulation(struct linux_binprm *bprm)
{
	struct signal_struct *sig = current->signal;
	struct native_task *n;
	struct ukn_request *req;
	struct pid *saved_tgid = NULL;
	bool root;
	long ret;

	if (!test_thread_flag(TIF_KW_NATIVE))
		return 0;
	n = native_current();
	if (!n || !n->exec)
		return -EOPNOTSUPP;
	if (n->exec->committed)
		return 0;
	if (!native_signal_pause(sig, n))
		return -EINTR;

	req = n->exec->request;
	root = (sig->native_process_id == n->runtime->family->id) &&
	       task_tgid_vnr(current) != 1;

	guard(mutex)(&n->runtime->lock);
	if (refcount_read(&n->runtime->refs) != 1) {
		ret = -EOPNOTSUPP;
		goto fail;
	}
	ret = native_check_cross_state(current->files, NULL);
	if (ret)
		goto fail;
	if (!root) {
		bool keep_pid1 = task_tgid_vnr(current) == 1;

		if ((!keep_pid1 && (!sig->native_child || !sig->autoreap)) ||
		    sig->native_waiter_gen) {
			ret = -EOPNOTSUPP;
			goto fail;
		}
		/* Pre-publish waiter TGID + pidns so a vfork parent or
		 * same-pidns sibling can immediately forward signals to Guest.
		 */
		scoped_guard(spinlock_irqsave, &native_lock) {
			if (!n->task || n->waiter.tgid) {
				ret = -EIO;
				goto fail;
			}
			n->waiter.tgid = get_pid(task_tgid(current));
			n->waiter.family = n->runtime->family->id;
			n->waiter.pidns_inum = task_active_pid_ns(current)->ns.ns_id;
		}
	}

	ret = native_continue(n, req, UKN_SWITCH_EMU, 0);
	if (!ret) {
		if (root) {
			if (req->type == UKN_HOST_RESULT && !req->result) {
				bprm->point_of_no_return = true;
				n->exec->root_emu = true;
				return 0;
			}
			ret = req->type == UKN_HOST_RESULT && req->result < 0 ?
			      req->result : -EPROTO;
		} else {
			if (req->type == UKN_EMU_WAIT && req->id && !req->result) {
				scoped_guard(spinlock_irqsave, &native_lock) {
					n->waiter.id = req->id;
					n->waiter.call_id = req->call_id;
					n->waiter.nr = req->nr;
					sig->native_waiter_slot = n->slot;
					sig->native_waiter_gen = n->generation;
				}
				bprm->point_of_no_return = true;
				return 0;
			}
			ret = req->type == UKN_HOST_RESULT && req->result < 0 ?
			      req->result : -EPROTO;
		}
	}
	if (!root) {
		scoped_guard(spinlock_irqsave, &native_lock) {
			saved_tgid = n->waiter.tgid;
			n->waiter = (struct native_waiter){};
		}
		put_pid(saved_tgid);
	}
fail:
	native_signal_ready(sig);
	return ret;
}

/* Complete the group's single registered Host waiter in O(1) on final exit. */
void uk_native_wait_exit(void)
{
	struct signal_struct *sig = current->signal;
	struct ukn_response resp = { .action = UKN_RETURN };
	struct pid *tgid = NULL;
	u64 task = 0, id = 0;
	u32 slot, gen;
	int status;

	if (!uk_native_proxy_enabled())
		return;
	scoped_guard(spinlock_irqsave, &native_lock) {
		struct native_task *n;

		gen = sig->native_waiter_gen;
		if (!gen)
			return;
		slot = sig->native_waiter_slot;
		sig->native_waiter_slot = 0;
		sig->native_waiter_gen = 0;
		n = xa_load(&native_tasks, slot);
		if (!n || n->generation != gen || !n->waiter.id ||
		    n->waiter.tgid != task_tgid(current))
			return;
		tgid = n->waiter.tgid;
		id = n->waiter.id;
		task = n->task;
		n->waiter = (struct native_waiter){};
		native_retire_locked(n);
	}
	status = sig->flags & SIGNAL_GROUP_EXIT ? sig->group_exit_code : current->exit_code;
	resp.id = id;
	resp.slot = slot;
	resp.result = status & 0xffff;
	if (task && uk_native_host(UK_YIELD_NATIVE_SEND,
				   uk_ptr_to_gpa(&resp, sizeof(resp)), 0, 0))
		uk_native_host(UK_YIELD_NATIVE_SIGNAL, task, SIGKILL, UKN_SIGNAL_FORCE);
	put_pid(tgid);
}

/* Resolve a Host waiter by O(1) slot/generation within this launch tree,
 * then apply Linux process-directed signal permission checks in the guest.
 */
static long native_waiter_kill(struct native_task *sender, struct ukn_request *req,
			       struct ukn_slot *slot)
{
	u64 target_slot = READ_ONCE(slot->args[0]);
	int sig = READ_ONCE(slot->args[1]);
	u64 target_gen = READ_ONCE(slot->args[2]);
	struct native_task *n;
	struct pid *pid = NULL;
	int ret;

	if (req->result < 0)
		return req->result;
	if (!req->result || target_slot >= task_limit || !target_gen || target_gen > U32_MAX)
		return -ESRCH;
	if (!valid_signal(sig))
		return -EINVAL;
	scoped_guard(spinlock_irqsave, &native_lock) {
		n = xa_load(&native_tasks, target_slot);
		if (n && n->generation == (u32)target_gen && n->task == (u64)req->result &&
		    n->waiter.tgid &&
		    n->waiter.pidns_inum == task_active_pid_ns(current)->ns.ns_id)
			pid = get_pid(n->waiter.tgid);
	}
	if (!pid)
		return -ESRCH;
	ret = native_kill_pid(pid, sig, PIDTYPE_TGID, SEND_SIG_NOINFO, false);
	put_pid(pid);
	return ret;
}

/* begin_new_exec has already reset caught handlers and made sighand
 * private. Apply the host's current ignore set before unblocking signals.
 */
static void native_resume_emulation(struct native_task *n, struct native_reexec *ctx)
{
	struct ukn_response final = {
		.action = UKN_RETURN,
		.id = ctx->request->id,
		.slot = n->slot,
		.result = 0,
	};
	sigset_t mask;
	unsigned int sig;

	for (sig = 1; sig <= _NSIG; sig++) {
		struct k_sigaction act = {};

		if (sig_kernel_only(sig))
			continue;
		act.sa.sa_handler = ctx->ignored & sigmask(sig) ? SIG_IGN : SIG_DFL;
		if (current->sighand->action[sig - 1].sa.sa_handler != act.sa.sa_handler)
			do_sigaction(sig, &act, NULL);
	}
	siginitset(&mask, ctx->blocked);
	set_current_blocked(&mask);
	clear_thread_flag(TIF_KW_NATIVE);
	native_detach(n, ctx->root_emu ? &final : NULL);
}

static long native_reexec_call(struct native_task *n, struct ukn_request *req,
			       struct ukn_slot *slot, int nr)
{
	struct native_reexec ctx = { .request = req, .old_mm = current->mm };
	struct ukn_exec_input *input __free(kvfree) = NULL;
	unsigned long *argv, *envp;
	int dirfd, flags;
	size_t size = req->result;
	long ret;

	if (req->result < 0)
		return req->result;
	if (size < sizeof(*input) || size > sizeof(*input) + PATH_MAX + UKN_ARG_MAX)
		return -E2BIG;
	input = kvmalloc(size, GFP_KERNEL);
	if (!input)
		return -ENOMEM;
	ret = native_exec_read(n, req, slot, input, size);
	if (ret)
		return ret;
	ret = native_exec_vector(&ctx, input, size, nr);
	if (ret)
		goto out;
	argv = ctx.map + ALIGN(size - sizeof(*input), sizeof(unsigned long));
	envp = argv + input->argc + 1;
	dirfd = input->dirfd;
	flags = input->flags;
	ctx.blocked = input->blocked;
	ctx.ignored = input->ignored;
	kvfree(no_free_ptr(input));
	n->exec = &ctx;
	ret = uk_native_execveat(dirfd, (const char *)ctx.map,
				 (const char *const *)argv,
				 (const char *const *)envp, flags);
	if (current->mm != ctx.old_mm) {
		/* The kernel argument block is independent of the exec mm. */
		if (!ctx.committed) {
			if (ctx.map) {
				kvfree(ctx.map);
				ctx.map = 0;
			}
			if (ret)
				do_exit(125 << 8);
			native_resume_emulation(n, &ctx);
			return 0;
		}
	}
	n->exec = NULL;
	if (READ_ONCE(current->signal->native_changing))
		native_signal_ready(current->signal);
out:
	if (ctx.map)
		kvfree(ctx.map);
	return ret;
}
#endif
