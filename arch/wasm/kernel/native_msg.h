/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_MSG_H
#define WASM_NATIVE_MSG_H

/* Apply the same family checks to sockets inherited across exec. */
static bool native_message_socket(struct socket *sock)
{
	struct sock *sk = sock->sk;

	if (!sk)
		return false;
	if (sk->sk_family == AF_UNIX)
		return sock->type == SOCK_STREAM || sock->type == SOCK_DGRAM ||
		       sock->type == SOCK_SEQPACKET;
	if (sk->sk_family == AF_NETLINK)
		return (sk->sk_protocol == NETLINK_ROUTE || sk->sk_protocol == NETLINK_GENERIC) &&
		       (sock->type == SOCK_RAW || sock->type == SOCK_DGRAM);
	if (sk->sk_family != AF_INET && sk->sk_family != AF_INET6)
		return false;
#ifdef CONFIG_INET
	if (kwsock_is_host(READ_ONCE(sock->ops)))
		return true;
#endif
	return (sock->type == SOCK_STREAM && sk->sk_protocol == IPPROTO_TCP) ||
	       (sock->type == SOCK_DGRAM &&
		(sk->sk_protocol == IPPROTO_UDP || sk->sk_protocol ==
		 (sk->sk_family == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6)));
}

/* Native proxy does not pass FDs or pidfds across AF_UNIX sockets. */
static int native_message_control(struct msghdr *msg)
{
	struct cmsghdr *cmsg;

	BUILD_BUG_ON(sizeof(*cmsg) != 16);
	BUILD_BUG_ON(offsetof(struct ukn_slot, msg.control) % __alignof__(*cmsg));
	for_each_cmsghdr(cmsg, msg) {
		if (!CMSG_OK(msg, cmsg))
			return -EINVAL;
		if (cmsg->cmsg_level != SOL_SOCKET)
			continue;
		switch (cmsg->cmsg_type) {
		case SCM_RIGHTS:
		case SCM_PIDFD:
		case SCM_DEVMEM_DMABUF:
		case SCM_DEVMEM_LINEAR:
			return -EOPNOTSUPP;
		}
	}
	return 0;
}

/* The slot remains private to this thread until MSG_OUT. A synchronous
 * kvec never contains a native process pointer. The protocol may neither
 * retain its pages nor use the internal sendpage flags.
 */
static long native_message_one(struct socket *sock, struct ukn_slot *slot, bool send,
			       unsigned int flags, size_t accessible)
{
	struct ukn_msg *wire = &slot->msg;
	struct sockaddr_storage address = {};
	struct msghdr msg = {};
	struct kvec vec = { .iov_base = slot->data };
	bool stream = sock->type == SOCK_STREAM;
	bool unix_sock = sock->sk->sk_family == AF_UNIX;
	bool discard = stream && !unix_sock && (flags & MSG_TRUNC);
	u64 size = READ_ONCE(wire->size);
	int addrlen = READ_ONCE(wire->addrlen);
	unsigned int control = READ_ONCE(wire->control_len);
	size_t len = min_t(u64, size, UKN_DATA_SIZE);
	size_t copied, used;
	long ret;

	if (accessible > len || addrlen < -1 || addrlen > (int)sizeof(address) ||
	    control > sizeof(wire->control))
		return -EINVAL;
	if (send && !stream) {
		if (size > UKN_DATA_SIZE)
			return -EMSGSIZE;
	}
	vec.iov_len = len;
	if (sock->file->f_flags & O_NONBLOCK)
		flags |= MSG_DONTWAIT;
	if (send) {
		msg.msg_control = wire->control;
		msg.msg_controllen = control;
		if (addrlen > 0) {
			memcpy(&address, wire->addr, addrlen);
			msg.msg_name = &address;
			msg.msg_namelen = addrlen;
		}
#ifdef CONFIG_INET
		/* kwsock rejects all send control data before inspecting it. */
		if (control && kwsock_is_host(READ_ONCE(sock->ops)))
			return -EOPNOTSUPP;
#endif
		ret = native_message_control(&msg);
		if (ret)
			return ret;
		msg.msg_flags = flags;
		wire->copied = 0;
		if (accessible != len) {
			struct uk_native_user_io user;

			ret = uk_native_user_iter_init(&user, true, slot->data, len,
						       accessible, NULL, 1);
			if (ret)
				return ret;
			msg.msg_iter = user.iter;
			msg.msg_control_is_user = false;
			ret = sock_sendmsg(sock, &msg);
			uk_native_user_iter_exit(&user);
			return ret;
		}
		return kernel_sendmsg(sock, &msg, &vec, 1, len);
	}

	/* Like ____sys_recvmsg, supply a full address buffer independent
	 * of the caller's capacity. For AF_UNIX pass no control buffer so
	 * SCM_RIGHTS/credentials set MSG_CTRUNC without installing files.
	 */
	msg.msg_name = &address;
	msg.msg_flags = flags & MSG_CMSG_CLOEXEC;
	if (!unix_sock) {
		memset(wire->control, 0, control);
		msg.msg_control = wire->control;
		msg.msg_controllen = control;
	}
	if (accessible != len) {
		struct uk_native_user_io user;

		ret = uk_native_user_iter_init(&user, false, slot->data, len,
					       accessible, NULL, 1);
		if (ret)
			return ret;
		msg.msg_iter = user.iter;
		msg.msg_control_is_user = false;
		ret = sock_recvmsg(sock, &msg, flags);
		if (ret > 0 && !discard &&
		    uk_native_user_iter_copyout(&user, slot->data,
					       min_t(size_t, len, ret)))
			ret = -EFAULT;
		uk_native_user_iter_exit(&user);
	} else {
		ret = kernel_recvmsg(sock, &msg, &vec, 1, len, flags);
	}
	if (ret < 0)
		return ret;
	copied = discard ? 0 : min_t(size_t, len, ret);
	if (copied > accessible)
		return -EFAULT;
	used = unix_sock ? 0 : (u8 *)msg.msg_control - wire->control;
	if (used > control || msg.msg_namelen < 0 || msg.msg_namelen > sizeof(address))
		return -EIO;
	if (addrlen >= 0) {
		memcpy(wire->addr, &address, msg.msg_namelen);
		wire->addrlen = msg.msg_namelen;
	}
	wire->copied = copied;
	wire->flags = msg.msg_flags;
	wire->control_len = used;
	return ret;
}

static noinline_for_stack long native_messages(struct native_task *n, struct ukn_request *req,
					       struct ukn_slot *slot, int nr, bool *push_meta)
{
	struct ukn_msg *wire = &slot->msg;
	bool send = nr == NATIVE_NR(sendmsg) || nr == NATIVE_NR(sendmmsg);
	bool batch = nr == NATIVE_NR(sendmmsg) || nr == NATIVE_NR(recvmmsg);
	bool timed = nr == NATIVE_NR(recvmmsg) && wire->timeout.timed;
	unsigned int count = batch ? (u32)READ_ONCE(slot->args[2]) : 1;
	unsigned int flags = READ_ONCE(slot->args[batch ? 3 : 2]);
	unsigned int done = 0;
	struct timespec64 end;
	struct socket *sock;
	long err = 0;

	/* Bit 31 requests the compat layout on kernels built with COMPAT.
	 * This interface always carries native LP64 control messages.
	 */
	if (flags & BIT(31))
		return -EINVAL;
	/* MSG_WAITFORONE shares the send-only MSG_SENDPAGE_NOPOLICY bit. */
	if (flags & (MSG_ZEROCOPY | MSG_SOCK_DEVMEM))
		return -EOPNOTSUPP;
	if ((send ? flags : flags & ~MSG_WAITFORONE) & MSG_INTERNAL_SENDMSG_FLAGS)
		return -EOPNOTSUPP;
	if (timed && poll_select_set_timeout(&end, wire->timeout.sec, wire->timeout.nsec))
		return -EINVAL;
	if (nr == NATIVE_NR(sendmmsg))
		count = min_t(unsigned int, count, UIO_MAXIOV);

	/* Keep the same socket across every user copy, even if a sibling
	 * closes or reuses the application fd while the batch sleeps.
	 */
	CLASS(fd, ref)((u32)READ_ONCE(slot->args[0]));
	if (fd_empty(ref))
		return -EBADF;
	sock = sock_from_file(fd_file(ref));
	if (!sock)
		return -ENOTSOCK;
	if (!native_message_socket(sock))
		return -EOPNOTSUPP;
	if (nr == NATIVE_NR(recvmmsg) && !(flags & MSG_ERRQUEUE)) {
		err = sock_error(sock->sk);
		if (err)
			return err;
	}

	while (done < count) {
		unsigned int call_flags = flags;
		bool stop;
		long bytes;

		if (READ_ONCE(n->cancelled) || READ_ONCE(n->exit_status) >= 0) {
			err = -EINTR;
			break;
		}
		err = native_continue(n, req, UKN_MSG_IN, done);
		if (err)
			break;
		if (req->result < 0) {
			err = req->result;
			break;
		}
		if (READ_ONCE(n->cancelled) || READ_ONCE(n->exit_status) >= 0) {
			err = -EINTR;
			break;
		}
		if (nr == NATIVE_NR(sendmmsg)) {
			if (done + 1 < count)
				call_flags |= MSG_BATCH;
			call_flags |= wire->flags & MSG_EOR;
		} else if (nr == NATIVE_NR(recvmmsg)) {
			call_flags &= ~MSG_WAITFORONE;
		}
		bytes = native_message_one(sock, slot, send, call_flags, req->result);
		wire->result = bytes;
		if (bytes < 0) {
			err = bytes;
			break;
		}
		stop = send ? bytes < wire->size : wire->flags & MSG_OOB;
		/* An accepted message needs its writeback even if a signal
		 * arrived after progress. Count only acknowledged entries.
		 */
		err = native_continue(n, req, UKN_MSG_OUT, done);
		if (err)
			break;
		if (req->result) {
			err = req->result < 0 ? req->result : -EPROTO;
			break;
		}
		if (!batch)
			return bytes;
		done++;
		if (timed) {
			struct timespec64 now;

			ktime_get_ts64(&now);
			if (timespec64_compare(&now, &end) >= 0)
				break;
		}
		if (stop || READ_ONCE(n->cancelled))
			break;
		if (!send && (flags & MSG_WAITFORONE))
			flags |= MSG_DONTWAIT;
		cond_resched();
	}

	/* Linux records a later receive error for the next recvmmsg or
	 * SO_ERROR. A nonblocking empty queue terminates the batch normally.
	 */
	if (done && !send && err < 0 && err != -EAGAIN)
		WRITE_ONCE(sock->sk->sk_err, -err);
	/* Compute remaining timeout after the loop so a later MSG_IN pull
	 * cannot overwrite it with the Host's initial timeout copy.
	 */
	if (done && timed) {
		struct timespec64 now, left;

		ktime_get_ts64(&now);
		left = timespec64_sub(end, now);
		if (left.tv_sec < 0)
			left = (struct timespec64){};
		wire->timeout.sec = left.tv_sec;
		wire->timeout.nsec = left.tv_nsec;
		*push_meta = true;
	}
	if (done && send && err == -EPIPE)
		*push_meta = true;
	return done ? done : err;
}
#endif
