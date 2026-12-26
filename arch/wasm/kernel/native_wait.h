/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_WAIT_H
#define WASM_NATIVE_WAIT_H

#include <linux/eventpoll.h>
#include <linux/poll.h>

/*
 * Only the host sees the native signal mask. It translates signals to
 * CANCEL_SYSCALL and normalizes all timeout formats to a relative timespec.
 * Runtime library FDs are real Guest anonymous files with default poll
 * readiness (POLLIN | POLLOUT) and epoll EPERM, so no special cases remain.
 */
static long native_wait_run(struct native_task *n, struct ukn_slot *slot, int nr,
			    unsigned long a0, unsigned long a1, unsigned long a2,
			    unsigned long a3, bool *push_meta)
{
	struct __kernel_timespec __user *tsp = n->buffer + UKN_DATA_SIZE;
	unsigned int timed = READ_ONCE(slot->wait.timed);
	bool update = timed && nr != __NR_epoll_pwait2;
	struct timespec64 duration = {}, start;
	unsigned long timeout = 0;
	long ret;

	if (timed > 1)
		return -EINVAL;
	if (timed) {
		duration.tv_sec = READ_ONCE(slot->wait.sec);
		duration.tv_nsec = READ_ONCE(slot->wait.nsec);
		if (!timespec64_valid(&duration))
			return -EINVAL;
		if (put_timespec64(&duration, tsp))
			return -EFAULT;
		timeout = (unsigned long)tsp;
	}
	if (update)
		ktime_get_ts64(&start);
	if (nr == __NR_ppoll)
		a2 = timeout;
	else if (nr == __NR_epoll_pwait2)
		a3 = timeout;
	ret = native_syscall6(n, nr, a0, a1, a2, a3, nr == __NR_pselect6 ? timeout : 0, 0);
	if (update && (ret >= 0 || ret == -EINTR)) {
		struct timespec64 left;

		if (get_timespec64(&left, tsp))
			return -EFAULT;
		/* A cancellation before syscall entry bypasses the guest's
		 * ordinary remaining-time update.
		 */
		if (ret == -EINTR && timespec64_equal(&left, &duration)) {
			struct timespec64 now;

			ktime_get_ts64(&now);
			left = timespec64_sub(duration, timespec64_sub(now, start));
			if (left.tv_sec < 0)
				left = (struct timespec64){};
		}
		slot->wait.sec = left.tv_sec;
		slot->wait.nsec = left.tv_nsec;
		*push_meta = true;
	}
	return ret;
}

static long native_ppoll(struct native_task *n, const struct ukn_request *req,
			 struct ukn_slot *slot, struct ukn_response *resp, bool *push_meta)
{
	struct pollfd *fds = (void *)slot->data;
	struct pollfd __user *guest = n->buffer;
	unsigned int count = READ_ONCE(slot->args[1]);
	u32 bytes;
	long ret;

	BUILD_BUG_ON(sizeof(*fds) != 8);
	if (count > rlimit(RLIMIT_NOFILE) || !ukn_poll_bytes(count, &bytes))
		return -EINVAL;
	if (req->input_len != bytes)
		return -EPROTO;
	if (bytes && copy_to_user(guest, fds, bytes))
		return -EFAULT;
	ret = native_wait_run(n, slot, __NR_ppoll, (unsigned long)guest, count, 0, 0, push_meta);
	if (ret < 0)
		return ret;
	if (bytes && copy_from_user(fds, guest, bytes))
		return -EFAULT;
	resp->len = bytes;
	return ret;
}

static long native_pselect(struct native_task *n, const struct ukn_request *req,
			   struct ukn_slot *slot, struct ukn_response *resp, bool *push_meta)
{
	int count = READ_ONCE(slot->args[0]);
	unsigned long *sets = (void *)slot->data;
	unsigned long ptrs[3] = {};
	u32 bytes, total;
	unsigned int words, i, k;
	long ret;

	BUILD_BUG_ON(BITS_TO_LONGS(UKN_SELECT_MAX) * 3 * sizeof(long) > UKN_DATA_SIZE);
	if (!ukn_select_bytes(count, &bytes, &total))
		return -EINVAL;
	if (req->input_len != total)
		return -EPROTO;
	words = bytes / sizeof(unsigned long);
	for (k = 0; k < 3; k++) {
		if (READ_ONCE(slot->args[k + 1]))
			ptrs[k] = (unsigned long)n->buffer + k * bytes;
		else
			memset(sets + k * words, 0, bytes);
		if (words)
			sets[(k + 1) * words - 1] &= BITMAP_LAST_WORD_MASK(count);
	}

	/* core_sys_select clamps n to the current guest table size.
	 * Validate every selected FD (including high bits) once across all 3 sets.
	 */
	for (i = 0; i < words; i++) {
		unsigned long mask = sets[i] | sets[i + words] | sets[i + 2 * words];
		unsigned long bit;

		for_each_set_bit(bit, &mask, BITS_PER_LONG) {
			unsigned int fd = i * BITS_PER_LONG + bit;

			if (!native_fd_valid(fd, __NR_close))
				return -EBADF;
		}
	}
	if (total && copy_to_user(n->buffer, sets, total))
		return -EFAULT;
	ret = native_wait_run(n, slot, __NR_pselect6, count, ptrs[0], ptrs[1], ptrs[2], push_meta);
	if (ret < 0)
		return ret;
	if (ret > 0) {
		if (total && copy_from_user(sets, n->buffer, total))
			return -EFAULT;
	} else if (total) {
		memset(sets, 0, total);
	}
	resp->len = total;
	return ret;
}

#ifdef CONFIG_EPOLL
static long native_epoll_create(struct native_task *n, struct ukn_request *req,
				struct ukn_slot *slot)
{
	int flags = READ_ONCE(slot->args[0]);
	struct file *file;
	long fd;

	if (NATIVE_APP_ARCH == UKN_X86_64 && req->nr == 213) {
		if (flags <= 0)
			return -EINVAL;
		flags = 0;
	}
	if (flags & ~EPOLL_CLOEXEC)
		return -EINVAL;
	guard(mutex)(&n->runtime->lock);
	fd = native_reserve_reported_fd(n, req, UKN_INSTALL_FD, flags);
	if (fd < 0)
		return fd;
	file = uk_native_epoll_file(flags);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		return PTR_ERR(file);
	}
	fd_install(fd, file);
	return fd;
}

static long native_epoll_ctl(struct native_task *n, const struct ukn_request *req,
			     struct ukn_slot *slot)
{
	int epfd = READ_ONCE(slot->args[0]);
	int op = READ_ONCE(slot->args[1]);
	int fd = READ_ONCE(slot->args[2]);
	struct epoll_event event = {};

	if (ep_op_has_event(op)) {
		if (req->input_len != sizeof(struct ukn_epoll_event))
			return -EPROTO;
		memcpy(&event, slot->data, sizeof(event));
	}
	return do_epoll_ctl(epfd, op, fd, &event, false);
}

static long native_epoll_wait(struct native_task *n, struct ukn_slot *slot,
			      struct ukn_response *resp, bool *push_meta)
{
	unsigned int epfd = READ_ONCE(slot->args[0]);
	int raw_count = READ_ONCE(slot->args[2]);
	u32 stride = NATIVE_APP_ARCH == UKN_X86_64 ? 12 : 16;
	u32 count;
	long ret;

	BUILD_BUG_ON(sizeof(struct epoll_event) != sizeof(struct ukn_epoll_event));
	BUILD_BUG_ON(offsetof(struct epoll_event, data) != offsetof(struct ukn_epoll_event, data));
	if (!ukn_epoll_bytes(raw_count, stride, &count, NULL))
		return -EINVAL;
	/* epoll_put_uevent leaves the arm64 alignment gap untouched. */
	if (clear_user(n->buffer, count * sizeof(struct epoll_event)))
		return -EFAULT;
	ret = native_wait_run(n, slot, __NR_epoll_pwait2, epfd, (unsigned long)n->buffer,
			      count, 0, push_meta);
	if (ret > 0) {
		size_t bytes = ret * sizeof(struct epoll_event);

		if (ret > count || copy_from_user(slot->data, n->buffer, bytes))
			return -EFAULT;
		resp->len = bytes;
	}
	return ret;
}
#endif

#ifdef CONFIG_EVENTFD
static long native_eventfd(struct native_task *n, struct ukn_request *req,
			   struct ukn_slot *slot)
{
	unsigned int count = READ_ONCE(slot->args[0]);
	int flags = READ_ONCE(slot->args[1]);
	struct file *file;
	long fd;

	if (NATIVE_APP_ARCH == UKN_X86_64 && req->nr == 284)
		flags = 0;
	if (flags & ~EFD_FLAGS_SET)
		return -EINVAL;
	guard(mutex)(&n->runtime->lock);
	fd = native_reserve_reported_fd(n, req, UKN_INSTALL_FD,
					flags & EFD_CLOEXEC ? O_CLOEXEC : 0);
	if (fd < 0)
		return fd;
	file = uk_native_eventfd_file(count, flags);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		return PTR_ERR(file);
	}
	fd_install(fd, file);
	return fd;
}
#endif

static long native_wait_call(struct native_task *n, struct ukn_request *req,
			     struct ukn_slot *slot, struct ukn_response *resp,
			     int nr, bool *push_meta)
{
	if (req->result < 0)
		return req->result;
	switch (nr) {
	case __NR_ppoll:
		return native_ppoll(n, req, slot, resp, push_meta);
	case __NR_pselect6:
		return native_pselect(n, req, slot, resp, push_meta);
#ifdef CONFIG_EPOLL
	case __NR_epoll_create1:
		return native_epoll_create(n, req, slot);
	case __NR_epoll_ctl:
		return native_epoll_ctl(n, req, slot);
	case __NR_epoll_pwait2:
		return native_epoll_wait(n, slot, resp, push_meta);
#endif
#ifdef CONFIG_EVENTFD
	case __NR_eventfd2:
		return native_eventfd(n, req, slot);
#endif
	}
	return -EOPNOTSUPP;
}
#endif
