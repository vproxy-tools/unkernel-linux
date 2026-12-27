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
static int native_wait_deadline(struct ukn_slot *slot, int nr,
				struct timespec64 *end)
{
	struct timespec64 duration = {
		.tv_sec = READ_ONCE(slot->wait.sec),
		.tv_nsec = READ_ONCE(slot->wait.nsec),
	};
	unsigned int timed = READ_ONCE(slot->wait.timed);

	if (timed > 1)
		return -EINVAL;
	if (!timed)
		return 0;
	if (!timespec64_valid(&duration) ||
	    poll_select_set_timeout(end, duration.tv_sec, duration.tv_nsec))
		return -EINVAL;
	return 1;
}

static long native_wait_result(struct ukn_slot *slot, int nr, long ret,
			       const struct timespec64 *end,
			       bool *push_meta)
{
	if (ret == -ERESTARTSYS || ret == -ERESTARTNOINTR ||
	    ret == -ERESTARTNOHAND || ret == -ERESTART_RESTARTBLOCK)
		ret = -EINTR;
	if (end && nr != NATIVE_NR(epoll_pwait2) && (ret >= 0 || ret == -EINTR)) {
		struct timespec64 now, left;

		ktime_get_ts64(&now);
		left = timespec64_sub(*end, now);
		if (left.tv_sec < 0)
			left = (struct timespec64){};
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
	unsigned int count = READ_ONCE(slot->args[1]);
	struct timespec64 end;
	int timed;
	u32 bytes;
	long ret;

	BUILD_BUG_ON(sizeof(*fds) != 8);
	if (count > rlimit(RLIMIT_NOFILE) || !ukn_poll_bytes(count, &bytes))
		return -EINVAL;
	if (req->input_len != bytes)
		return -EPROTO;
	timed = native_wait_deadline(slot, NATIVE_NR(ppoll), &end);
	if (timed < 0)
		return timed;
	ret = uk_native_poll(fds, count, timed ? &end : NULL);
	ret = native_wait_result(slot, NATIVE_NR(ppoll), ret, timed ? &end : NULL, push_meta);
	if (ret < 0)
		return ret;
	resp->len = bytes;
	return ret;
}

static long native_pselect(struct native_task *n, const struct ukn_request *req,
			   struct ukn_slot *slot, struct ukn_response *resp, bool *push_meta)
{
	int count = READ_ONCE(slot->args[0]);
	unsigned long *sets = (void *)slot->data;
	bool present[3];
	struct timespec64 end;
	int timed;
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
		present[k] = READ_ONCE(slot->args[k + 1]);
		if (!present[k])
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

			if (!native_fd_valid(fd, NATIVE_NR(close)))
				return -EBADF;
		}
	}
	timed = native_wait_deadline(slot, NATIVE_NR(pselect6), &end);
	if (timed < 0)
		return timed;
	ret = uk_native_select(count, sets, present, timed ? &end : NULL);
	ret = native_wait_result(slot, NATIVE_NR(pselect6), ret, timed ? &end : NULL, push_meta);
	if (ret < 0)
		return ret;
	if (!ret && total)
		memset(sets, 0, total);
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

	if (x86_call(req->nr, epoll_create)) {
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
		const struct ukn_epoll_event *wire = (const void *)slot->data;

		if (req->input_len != sizeof(*wire))
			return -EPROTO;
		if (sizeof(event) == sizeof(*wire)) {
			memcpy(&event, wire, sizeof(event));
		} else {
			event.events = (__force __poll_t)wire->events;
			event.data = wire->data;
		}
	}
	return do_epoll_ctl(epfd, op, fd, &event, false);
}

/* eventpoll writes each event once at the calling application's stride.
 * Emulated arm64 callers retain the kernel's normal epoll_event layout.
 */
void *uk_native_epoll_put(void *dst, u32 events, u64 data)
{
	struct ukn_epoll_event *event = dst;

	event->events = events;
	event->data = data;
	return event + 1;
}

static long native_epoll_wait(struct native_task *n, struct ukn_slot *slot,
			      struct ukn_response *resp, bool *push_meta)
{
	unsigned int epfd = READ_ONCE(slot->args[0]);
	int raw_count = READ_ONCE(slot->args[2]);
	u32 stride = sizeof(struct ukn_epoll_event);
	struct timespec64 end;
	int timed;
	u32 count;
	long ret;

	BUILD_BUG_ON(sizeof(struct epoll_event) != (IS_ENABLED(CONFIG_KW_X64_ABI) ? 12 : 16));
	BUILD_BUG_ON(sizeof(struct ukn_epoll_event) != (NATIVE_APP_ARCH == UKN_X86_64 ? 12 : 16));
	if (!ukn_epoll_bytes(raw_count, stride, &count, NULL))
		return -EINVAL;
	/* Only arm64 carries padding. */
	if (stride == 16)
		memset(slot->data, 0, count * stride);
	timed = native_wait_deadline(slot, NATIVE_NR(epoll_pwait2), &end);
	if (timed < 0)
		return timed;
	ret = uk_native_epoll_wait(epfd, (struct epoll_event *)slot->data, count,
				   timed ? &end : NULL);
	ret = native_wait_result(slot, NATIVE_NR(epoll_pwait2), ret, timed ? &end : NULL, push_meta);
	if (ret > 0) {
		size_t bytes = ret * stride;

		if (ret > count)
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

	if (x86_call(req->nr, eventfd))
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
	if (READ_ONCE(n->cancelled))
		set_notify_signal(current);
	switch (nr) {
#ifdef __x86_64__
	case NATIVE_NR(poll):
#endif
	case NATIVE_NR(ppoll):
		return native_ppoll(n, req, slot, resp, push_meta);
#ifdef __x86_64__
	case NATIVE_NR(select):
#endif
	case NATIVE_NR(pselect6):
		return native_pselect(n, req, slot, resp, push_meta);
#ifdef CONFIG_EPOLL
#ifdef __x86_64__
	case NATIVE_NR(epoll_create):
#endif
	case NATIVE_NR(epoll_create1):
		return native_epoll_create(n, req, slot);
	case NATIVE_NR(epoll_ctl):
		return native_epoll_ctl(n, req, slot);
#ifdef __x86_64__
	case NATIVE_NR(epoll_wait):
#endif
	case NATIVE_NR(epoll_pwait):
	case NATIVE_NR(epoll_pwait2):
		return native_epoll_wait(n, slot, resp, push_meta);
#endif
#ifdef CONFIG_EVENTFD
#ifdef __x86_64__
	case NATIVE_NR(eventfd):
#endif
	case NATIVE_NR(eventfd2):
		return native_eventfd(n, req, slot);
#endif
	}
	return -EOPNOTSUPP;
}
#endif
