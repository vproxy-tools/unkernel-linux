/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_RIGHTS_H
#define WASM_NATIVE_RIGHTS_H

#include <linux/audit.h>
#include <linux/pipe_fs_i.h>

static int native_unix_pair(struct file **files, int type, int protocol)
{
	struct socket *a, *b;
	int ret;

	files[0] = __sys_socket_file(AF_UNIX, type, protocol);
	if (IS_ERR(files[0]))
		return PTR_ERR(files[0]);
	files[1] = __sys_socket_file(AF_UNIX, type, protocol);
	if (IS_ERR(files[1])) {
		fput(files[0]);
		return PTR_ERR(files[1]);
	}
	a = sock_from_file(files[0]);
	b = sock_from_file(files[1]);
	ret = security_socket_socketpair(a, b);
	if (!ret)
		ret = READ_ONCE(a->ops)->socketpair(a, b);
	if (ret) {
		fput(files[1]);
		fput(files[0]);
	}
	return ret;
}

static long native_pair(struct native_task *n, struct ukn_request *req,
			struct ukn_slot *slot, int nr)
{
	bool sockets = nr == __NR_socketpair;
	int type = READ_ONCE(slot->args[1]);
	int protocol = READ_ONCE(slot->args[2]);
	struct file *files[2];
	__u32 wire[2];
	int flags, fds[2], reserved = 0;
	long ret;

	if (sockets) {
		int kind = type & SOCK_TYPE_MASK;

		if ((int)READ_ONCE(slot->args[0]) != AF_UNIX)
			return -EAFNOSUPPORT;
		if (kind != SOCK_STREAM && kind != SOCK_DGRAM && kind != SOCK_SEQPACKET)
			return -ESOCKTNOSUPPORT;
		flags = type & ~SOCK_TYPE_MASK;
		if (flags & ~(SOCK_CLOEXEC | SOCK_NONBLOCK))
			return -EINVAL;
	} else {
		bool legacy = NATIVE_APP_ARCH == UKN_X86_64 && req->nr == 22;

		flags = legacy ? 0 : native_file_flags(type);
		if (flags & ~(O_CLOEXEC | O_NONBLOCK | O_DIRECT))
			return -EINVAL;
	}

	scoped_guard(mutex, &n->runtime->lock) {
		ret = native_continue(n, req, UKN_INSTALL_FD, 0);
		if (ret)
			return ret;
		if (req->result != 2)
			return req->result < 0 ? req->result : -EPROTO;
		if (req->input_len != sizeof(wire))
			return -EPROTO;
		memcpy(wire, slot->data, sizeof(wire));
		if (wire[0] == wire[1])
			return -EPROTO;
		while (reserved < 2) {
			if (wire[reserved] > INT_MAX) {
				ret = -EOVERFLOW;
				goto release;
			}
			ret = uk_native_reserve_fd(wire[reserved], flags);
			if (ret < 0)
				goto release;
			fds[reserved] = wire[reserved];
			reserved++;
		}
	}
	ret = sockets ? native_unix_pair(files, type, protocol) : create_pipe_files(files, flags);
	if (ret)
		goto release;
	ret = native_continue(n, req, UKN_PAIR_OUT, 0);
	if (!ret)
		ret = req->result > 0 ? -EPROTO : req->result;
	if (ret) {
		fput(files[1]);
		fput(files[0]);
		goto release;
	}
	audit_fd_pair(fds[0], fds[1]);
	scoped_guard(mutex, &n->runtime->lock) {
		fd_install(fds[0], files[0]);
		fd_install(fds[1], files[1]);
	}
	return 0;
release:
	while (reserved)
		put_unused_fd(fds[--reserved]);
	return ret;
}
#endif
