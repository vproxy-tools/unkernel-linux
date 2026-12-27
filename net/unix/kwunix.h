/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
/*
 * The guest socket owns the file, wait queue and socket options for its
 * entire lifetime. A separate host endpoint is speculative until a local
 * or exported address succeeds. No fd-table entry is ever replaced.
 */
#include <linux/kwipc.h>

struct kwunix {
	struct kwipc ipc;
	struct mutex route;
	const struct proto_ops *local;
	bool host;
	struct uk_ipc_address bound, peer;
};

static struct proto_ops kwunix_ops[SOCK_MAX] __ro_after_init;

static struct kwunix *kwunix(struct socket *s)
{
	return unix_sk(s->sk)->kw;
}

static int kwunix_attach(struct socket *s, s64 token, const struct proto_ops *local)
{
	struct kwunix *k;

	if (token < 0)
		return token;
	k = kzalloc_obj(*k);
	if (!k) {
		kwipc_call(token, UK_IPC_CLOSE, 0, 0, NULL, 0);
		return -ENOMEM;
	}
	mutex_init(&k->route);
	k->local = local;
	kwipc_publish(&k->ipc, token, sk_sleep(s->sk));
	unix_sk(s->sk)->kw = k;
	s->ops = &kwunix_ops[s->type];
	return 0;
}

static void kwunix_select(struct socket *s, bool host)
{
	struct kwunix *k = kwunix(s);

	if (host) {
		smp_store_release(&k->host, true);
	} else {
		kwipc_close(&k->ipc);
		WRITE_ONCE(s->ops, k->local);
	}
	wake_up_interruptible_all(sk_sleep(s->sk));
}

static int kwunix_socketpair(struct socket *a, struct socket *b)
{
	int rc = unix_socketpair(a, b);

	if (!rc) {
		kwunix_select(a, false);
		kwunix_select(b, false);
	}
	return rc;
}

static int kwunix_call(struct kwunix *k, int op, int arg)
{
	return kwipc_call(k->ipc.token, op, arg, 0, NULL, 0);
}

static bool kwunix_host(struct socket *s)
{
	struct kwunix *k = kwunix(s);

	return k && smp_load_acquire(&k->host);
}

static int kwunix_option(struct socket *s, int level, int opt, sockptr_t val, unsigned int len)
{
	struct kwunix *k = kwunix(s);
	int rc, v;

	guard(mutex)(&k->route);
	if (level != SOL_SOCKET || !k->ipc.token)
		return unix_setsockopt(s, level, opt, val, len);
	switch (opt) {
	case SO_PASSCRED:
	case SO_PASSPIDFD:
	case SO_PASSSEC:
	case SO_PASSRIGHTS:
		if (k->host)
			return -EOPNOTSUPP;
		break;
	case SO_SNDBUF:
	case SO_RCVBUF:
	case SO_RCVLOWAT:
	case SO_KEEPALIVE:
	case SO_REUSEADDR:
	case SO_REUSEPORT:
	case SO_BROADCAST:
		if (len < sizeof(v))
			return -EINVAL;
		if (copy_from_sockptr(&v, val, sizeof(v)))
			return -EFAULT;
		rc = kwipc_call(k->ipc.token, UK_IPC_SETOPT, opt, v, NULL, 0);
		if (rc)
			return rc;
		return unix_setsockopt(s, level, opt, KERNEL_SOCKPTR(&v), sizeof(v));
	}
	/* Receive/send timeouts belong to the guest blocking loop. */
	return unix_setsockopt(s, level, opt, val, len);
}

static int kwunix_getopt(struct socket *s, int level, int opt, sockptr_t val, sockptr_t len)
{
	int n, v;

	if (level != SOL_SOCKET)
		return -EOPNOTSUPP;
	if (!kwunix_host(s))
		return sk_getsockopt(s->sk, level, opt, val, len);
	switch (opt) {
	case SO_PEERCRED:
	case SO_PEERPIDFD:
	case SO_PEERGROUPS:
	case SO_PEERSEC:
	case SO_PASSCRED:
	case SO_PASSPIDFD:
	case SO_PASSSEC:
	case SO_PASSRIGHTS:
		return -EOPNOTSUPP;
	case SO_ACCEPTCONN:
		v = READ_ONCE(s->sk->sk_state) == TCP_LISTEN;
		break;
	case SO_ERROR:
	case SO_SNDBUF:
	case SO_RCVBUF:
	case SO_RCVLOWAT:
		v = kwunix_call(kwunix(s), UK_IPC_GETOPT, opt);
		if (v < 0)
			return v;
		break;
	default:
		return sk_getsockopt(s->sk, level, opt, val, len);
	}
	if (copy_from_sockptr(&n, len, sizeof(n)))
		return -EFAULT;
	if (n < 0)
		return -EINVAL;
	n = min_t(int, n, sizeof(v));
	if (copy_to_sockptr(val, &v, n) || copy_to_sockptr(len, &n, sizeof(n)))
		return -EFAULT;
	return 0;
}

static __poll_t kwunix_poll(struct file *file, struct socket *s, poll_table *pt)
{
	struct kwunix *k = kwunix(s);

	if (!kwunix_host(s)) {
		__poll_t mask = k->local->poll(file, s, pt);

		if (!kwunix_host(s))
			return mask;
	} else {
		sock_poll_wait(file, s, pt);
	}
	return kwipc_poll(&k->ipc);
}

static int kwunix_listen(struct socket *s, int backlog)
{
	int rc;

	if (!kwunix_host(s))
		return unix_listen(s, backlog);
	rc = kwunix_call(kwunix(s), UK_IPC_LISTEN, backlog);
	if (!rc)
		WRITE_ONCE(s->sk->sk_state, TCP_LISTEN);
	return rc;
}

static int kwunix_shutdown(struct socket *s, int how)
{
	if (!kwunix_host(s))
		return unix_shutdown(s, how);
	return kwunix_call(kwunix(s), UK_IPC_SHUTDOWN, how);
}

static int kwunix_name(struct sockaddr *addr, const struct uk_ipc_address *name)
{
	struct sockaddr_un *un = (void *)addr;
	size_t n = strnlen(name->path, sizeof(name->path));

	un->sun_family = AF_UNIX;
	if (n < sizeof(name->path) && n)
		n++;
	memcpy(un->sun_path, name->path, n);
	return offsetof(struct sockaddr_un, sun_path) + n;
}

static int kwunix_getname(struct socket *s, struct sockaddr *addr, int peer)
{
	struct kwunix *k = kwunix(s);

	if (!kwunix_host(s))
		return unix_getname(s, addr, peer);
	guard(mutex)(&k->route);
	if (peer && s->state != SS_CONNECTED)
		return -ENOTCONN;
	return kwunix_name(addr, peer ? &k->peer : &k->bound);
}

static int kwunix_accept(struct socket *s, struct socket *child, struct proto_accept_arg *arg)
{
	struct kwunix *k = kwunix(s);
	long timeo = sock_rcvtimeo(s->sk, arg->flags & O_NONBLOCK);
	struct sock *sk;
	s64 token;
	int rc;

	if (!kwunix_host(s))
		return unix_accept(s, child, arg);
	for (;;) {
		token = kwipc_call(k->ipc.token, UK_IPC_ACCEPT, 0, 0, NULL, 0);
		if (token != -EAGAIN)
			break;
		rc = kwipc_wait(&k->ipc, EPOLLIN, &timeo);
		if (rc)
			return rc;
	}
	if (token < 0)
		return token;
	sk = unix_create1(sock_net(s->sk), child, arg->kern, s->type);
	if (IS_ERR(sk)) {
		kwipc_call(token, UK_IPC_CLOSE, 0, 0, NULL, 0);
		return PTR_ERR(sk);
	}
	child->type = s->type;
	set_bit(SOCK_CUSTOM_SOCKOPT, &child->flags);
	rc = kwunix_attach(child, token, k->local);
	if (rc)
		return rc;
	kwunix(child)->bound = k->bound;
	kwipc_call(token, UK_IPC_PEER, 0, 0, &kwunix(child)->peer, sizeof(k->peer));
	child->state = SS_CONNECTED;
	sk->sk_state = TCP_ESTABLISHED;
	kwunix_select(child, true);
	return 0;
}

static int kwunix_write(struct socket *s, struct msghdr *msg, size_t size,
			struct filename *dest)
{
	struct kwunix *k = kwunix(s);
	struct uk_host_file_req req = { .action = UK_FILE_IPC, .op = UK_IPC_SEND,
					.request_id = k->ipc.token };
	long timeo = sock_sndtimeo(s->sk, msg->msg_flags & MSG_DONTWAIT);
	char *buf __free(kfree) = NULL;
	bool stream = s->type == SOCK_STREAM;
	int rc;

	if (msg->msg_controllen || msg->msg_flags & (MSG_OOB | MSG_ZEROCOPY))
		return -EOPNOTSUPP;
	if (!stream && size > UK_IPC_MAX_IO)
		return -EMSGSIZE;
	size = min_t(size_t, size, stream ? 65536 : UK_IPC_MAX_IO);
	if (size) {
		buf = kmalloc(size, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		if (!copy_from_iter_full(buf, size, &msg->msg_iter))
			return -EFAULT;
		req.len = size;
		req.data_gpa = uk_ptr_to_gpa(buf, size);
	}
	for (;;) {
		rc = dest ? kwipc_path(dest, &req) : uk_host_file(&req);
		if (rc != -EAGAIN || !timeo)
			break;
		if (dest) {
			/* An unconnected sender cannot poll a full peer queue. */
			schedule_timeout_interruptible(1);
			if (signal_pending(current)) {
				rc = -ERESTARTSYS;
				break;
			}
			timeo--;
		} else {
			rc = kwipc_wait(&k->ipc, EPOLLOUT, &timeo);
			if (rc)
				break;
		}
	}
	iov_iter_revert(&msg->msg_iter, size - max(rc, 0));
	if (rc == -EPIPE && !(msg->msg_flags & MSG_NOSIGNAL))
		send_sig(SIGPIPE, current, 0);
	return rc;
}

/* Serialize the first address decision with options and other selectors.
 * An unsuccessful attempt leaves both endpoints available for retry. */
static int kwunix_route(struct socket *s, struct sockaddr_unsized *addr, int len,
			int op, int flags, struct msghdr *msg, size_t size)
{
	struct sockaddr_un *un = (void *)addr;
	struct filename *name __free(putname) = NULL;
	struct kwunix *k = kwunix(s);
	struct uk_host_file_req req = { .op = op };
	bool bind = op == UK_IPC_BIND;
	bool disconnect = !bind && !msg && len >= sizeof(sa_family_t) &&
			  un->sun_family == AF_UNSPEC && s->type == SOCK_DGRAM;
	long timeo = sock_sndtimeo(s->sk, flags & O_NONBLOCK);
	int rc = 0;

	guard(mutex)(&k->route);
	if (!disconnect && !(bind && len == sizeof(sa_family_t))) {
		rc = unix_validate_addr(un, len);
		if (rc)
			return rc;
		if (un->sun_path[0]) {
			unix_mkname_bsd(un, len);
			name = getname_kernel(un->sun_path);
			if (IS_ERR(name))
				return PTR_ERR(name);
			rc = kwipc_address(name, bind);
			if (rc < 0)
				return rc;
		}
	}
	if (!rc && !(disconnect && k->host)) {
		if (k->host)
			return -EXDEV;
		if (bind)
			rc = unix_bind(s, addr, len);
		else if (msg)
			rc = k->local->sendmsg(s, msg, size);
		else
			rc = k->local->connect(s, addr, len, flags);
		if (rc >= 0 && !disconnect && k->ipc.token)
			kwunix_select(s, false);
		return rc;
	}
	if (!k->ipc.token)
		return -EXDEV;
	if (unix_may_passcred(s->sk))
		return -EOPNOTSUPP;
	req.request_id = k->ipc.token;
	if (msg) {
		rc = kwunix_write(s, msg, size, name);
	} else if (disconnect) {
		rc = kwunix_call(k, UK_IPC_DISCONNECT, 0);
		if (!rc) {
			memset(&k->peer, 0, sizeof(k->peer));
			s->state = SS_UNCONNECTED;
			s->sk->sk_state = TCP_CLOSE;
		}
	} else if (bind) {
		struct uk_ipc_address local = {};

		memcpy(local.path, un->sun_path, len - sizeof(sa_family_t));
		req.mode = SOCK_INODE(s)->i_mode;
		req.len = sizeof(local.path);
		req.data_gpa = uk_ptr_to_gpa(local.path, req.len);
		rc = kwipc_path(name, &req);
		if (!rc)
			k->bound = local;
	} else {
		for (;;) {
			rc = kwipc_path(name, &req);
			if (rc != -EAGAIN || !timeo)
				break;
			schedule_timeout_interruptible(1);
			if (signal_pending(current))
				return -ERESTARTSYS;
			timeo--;
		}
		if (!rc) {
			memset(&k->peer, 0, sizeof(k->peer));
			memcpy(k->peer.path, un->sun_path, len - sizeof(sa_family_t));
			s->state = SS_CONNECTED;
			s->sk->sk_state = TCP_ESTABLISHED;
		}
	}
	if (rc >= 0 && !k->host)
		kwunix_select(s, true);
	return rc;
}

static int kwunix_bind(struct socket *s, struct sockaddr_unsized *addr, int len)
{
	return kwunix_route(s, addr, len, UK_IPC_BIND, 0, NULL, 0);
}

static int kwunix_connect(struct socket *s, struct sockaddr_unsized *addr, int len, int flags)
{
	return kwunix_route(s, addr, len, UK_IPC_CONNECT, flags, NULL, 0);
}

static int kwunix_send(struct socket *s, struct msghdr *msg, size_t size)
{
	if (s->type == SOCK_DGRAM && msg->msg_name)
		return kwunix_route(s, msg->msg_name, msg->msg_namelen,
				    UK_IPC_SEND, 0, msg, size);
	if (!kwunix_host(s))
		return kwunix(s)->local->sendmsg(s, msg, size);
	if (s->type == SOCK_STREAM && msg->msg_namelen)
		return -EISCONN;
	return kwunix_write(s, msg, size, NULL);
}

static int kwunix_recv(struct socket *s, struct msghdr *msg, size_t size, int flags)
{
	struct kwunix *k = kwunix(s);
	struct uk_ipc_address *buf __free(kfree) = NULL;
	long timeo = sock_rcvtimeo(s->sk, flags & MSG_DONTWAIT);
	bool stream = s->type == SOCK_STREAM;
	int rc, copied = 0;
	size_t cap;

	if (!kwunix_host(s))
		return k->local->recvmsg(s, msg, size, flags);
	if (flags & MSG_OOB)
		return -EOPNOTSUPP;
	cap = min_t(size_t, size, stream ? 65536 : UK_IPC_MAX_IO);
	buf = kmalloc(sizeof(*buf) + cap, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	do {
		size_t want = min_t(size_t, size - copied, cap);

		rc = kwipc_call(k->ipc.token, UK_IPC_RECV, 0, flags, buf, sizeof(*buf) + want);
		if (rc == -EAGAIN) {
			rc = kwipc_wait(&k->ipc, EPOLLIN, &timeo);
			if (rc)
				break;
			continue;
		}
		if (rc < 0)
			break;
		if (msg->msg_name)
			msg->msg_namelen = kwunix_name(msg->msg_name, &buf[0]);
		msg->msg_flags |= buf->flags;
		if (copy_to_iter(buf + 1, min_t(size_t, want, rc), &msg->msg_iter) !=
		    min_t(size_t, want, rc)) {
			rc = -EFAULT;
			break;
		}
		copied += rc;
		if (!rc || !stream || !(flags & MSG_WAITALL) || (flags & MSG_PEEK))
			break;
	} while (copied < size);
	return copied ?: rc;
}

static void __init kwunix_init(void)
{
	const struct proto_ops *local[] = {
		[SOCK_STREAM] = &unix_stream_ops,
		[SOCK_DGRAM] = &unix_dgram_ops,
		[SOCK_SEQPACKET] = &unix_seqpacket_ops,
	};

	for (int i = 0; i < ARRAY_SIZE(local); i++) {
		struct proto_ops *ops = &kwunix_ops[i];

		if (!local[i])
			continue;
		*ops = *local[i];
		ops->bind = kwunix_bind;
		ops->connect = kwunix_connect;
		ops->socketpair = kwunix_socketpair;
		ops->setsockopt = kwunix_option;
		ops->getsockopt_sockptr = kwunix_getopt;
		ops->poll = kwunix_poll;
		ops->shutdown = kwunix_shutdown;
		ops->sendmsg = kwunix_send;
		ops->recvmsg = kwunix_recv;
		ops->getname = kwunix_getname;
		ops->splice_read = NULL;
		if (i != SOCK_DGRAM) {
			ops->listen = kwunix_listen;
			ops->accept = kwunix_accept;
		}
	}
}
