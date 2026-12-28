/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_SOCKET_H
#define WASM_NATIVE_SOCKET_H

#include <linux/in.h>
#include <linux/in6.h>
#include <linux/netlink.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/socket.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/sock.h>
#include "../../../net/kwsock.h"
#include "native_rights.h"
#include "native_msg.h"

/* Copy a properly aligned kernel socket address into the wire slot.
 * The host applies the caller's capacity only after the operation succeeds.
 */
static int native_addr_out(struct ukn_sock *out,
			   const struct sockaddr_storage *addr, int len)
{
	if (len < 0 || len > sizeof(out->addr))
		return -EIO;
	memcpy(out->addr, addr, len);
	out->addrlen = len;
	return 0;
}

static long native_socket_name(struct native_task *n, struct ukn_slot *slot, int nr,
			       bool *push_meta)
{
	struct sockaddr_storage addr = {};
	unsigned int fd = READ_ONCE(slot->args[0]);
	struct socket *sock;
	long ret;

	BUILD_BUG_ON(sizeof(addr) != sizeof(slot->sock.addr));
	CLASS(fd, ref)(fd);
	if (fd_empty(ref))
		return -EBADF;
	sock = sock_from_file(fd_file(ref));
	if (!sock)
		return -ENOTSOCK;
	if (nr == NATIVE_NR(bind) || nr == NATIVE_NR(connect)) {
		int len = READ_ONCE(slot->sock.addrlen);

		if (len < 0 || len > sizeof(addr) || len != (int)READ_ONCE(slot->args[2]))
			return -EINVAL;
		memcpy(&addr, slot->sock.addr, len);
		if (nr == NATIVE_NR(bind))
			return __sys_bind_socket(sock, &addr, len);
		return connect_socket(sock, &addr, len, sock->file->f_flags);
	}

	if (nr == NATIVE_NR(getsockname))
		ret = kernel_getsockname(sock, (struct sockaddr *)&addr);
	else
		ret = kernel_getpeername(sock, (struct sockaddr *)&addr);
	if (ret < 0)
		return ret;
	ret = native_addr_out(&slot->sock, &addr, ret);
	if (!ret)
		*push_meta = true;
	return ret;
}

/* kwinit uses a pair of vsock streams on host port 1023 for stdio.
 * A log path can lead through /dev/stderr and /proc/self/fd/2. Allow
 * write-only opens of the caller's own output streams. Pin the original
 * description so dup2 over stderr cannot cause a chain of forwarders.
 */
#define KW_STDIO_VSOCK_PORT 1023U

static const struct file_operations native_stdio_fops;

static int native_stdio_open(struct inode *inode, struct file *file)
{
	if ((file->f_flags & O_ACCMODE) != O_WRONLY)
		return -ENXIO;
	for (int fd = 1; fd <= 2; fd++) {
		struct sockaddr_storage addr = {};
		struct sockaddr_vm *peer = (void *)&addr;
		struct socket *sock;
		struct file *src;

		CLASS(fd, ref)(fd);

		if (fd_empty(ref) || file_inode(fd_file(ref)) != inode)
			continue;
		src = fd_file(ref);
		if (src->f_op == &native_stdio_fops)
			src = src->private_data;
		sock = sock_from_file(src);
		if (!sock || kernel_getpeername(sock, (struct sockaddr *)&addr) != sizeof(*peer) ||
		    peer->svm_family != AF_VSOCK || peer->svm_cid != VMADDR_CID_HOST ||
		    peer->svm_port != KW_STDIO_VSOCK_PORT)
			continue;
		file->private_data = get_file(src);
		file->f_mode |= FMODE_NOWAIT;
		return stream_open(inode, file);
	}
	return -ENXIO;
}

static ssize_t native_stdio_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	rwf_t flags = 0;

	if (file->f_flags & O_NONBLOCK || iocb->ki_flags & IOCB_NOWAIT)
		flags |= RWF_NOWAIT;
	if (iocb->ki_flags & IOCB_NOSIGNAL)
		flags |= RWF_NOSIGNAL;
	return vfs_iter_write(file->private_data, from, NULL, flags);
}

static __poll_t native_stdio_poll(struct file *file, poll_table *wait)
{
	return vfs_poll(file->private_data, wait) &
	       (EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND | EPOLLERR | EPOLLHUP);
}

static int native_stdio_release(struct inode *inode, struct file *file)
{
	fput(file->private_data);
	return 0;
}

static const struct file_operations native_stdio_fops = {
	.open = native_stdio_open,
	.write_iter = native_stdio_write,
	.poll = native_stdio_poll,
	.release = native_stdio_release,
};

/* The accepted file and its reserved number must stay unpublished until
 * the peer address store succeeds. Do not exit with either still held.
 */
static int native_accept_copy(struct native_task *n, struct ukn_request *req)
{
	long ret = native_continue(n, req, UKN_COPY_ADDR, 1);

	if (ret)
		return ret;
	if (req->result > 0 || req->result < -MAX_ERRNO)
		return -EPROTO;
	return req->result;
}

static long native_socket_install(struct native_task *n, struct ukn_request *req,
				  struct ukn_slot *slot, int nr)
{
	struct sockaddr_storage addr = {};
	int addrlen = sizeof(addr);
	bool accept = nr != NATIVE_NR(socket);
	bool peer = accept && READ_ONCE(slot->args[1]);
	int first = READ_ONCE(slot->args[0]); /* socket family or listening fd */
	int type = READ_ONCE(slot->args[1]);
	int protocol = READ_ONCE(slot->args[2]);
	int flags = nr == NATIVE_NR(accept4) ? (int)READ_ONCE(slot->args[3]) : 0;
	struct file *listener = NULL, *file;
	long fd, ret;

	if (!accept) {
		int kind = type & SOCK_TYPE_MASK;

		if (first == AF_UNIX) {
			if (kind != SOCK_STREAM && kind != SOCK_DGRAM && kind != SOCK_SEQPACKET)
				return -ESOCKTNOSUPPORT;
		} else if (first == AF_NETLINK || first == AF_PACKET) {
			if (kind != SOCK_RAW && kind != SOCK_DGRAM)
				return -ESOCKTNOSUPPORT;
			if (first == AF_NETLINK && protocol != NETLINK_ROUTE &&
			    protocol != NETLINK_GENERIC)
				return -EPROTONOSUPPORT;
		} else if (IS_ENABLED(CONFIG_XDP_SOCKETS) && first == AF_XDP) {
			if (kind != SOCK_RAW)
				return -ESOCKTNOSUPPORT;
			if (protocol)
				return -EPROTONOSUPPORT;
		} else if (first == AF_VSOCK) {
			if (kind != SOCK_STREAM && kind != SOCK_DGRAM && kind != SOCK_SEQPACKET)
				return -ESOCKTNOSUPPORT;
			if (protocol)
				return -EPROTONOSUPPORT;
		} else {
			int expected = kind == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;

			if (first != AF_INET && first != AF_INET6)
				return -EAFNOSUPPORT;
			if (kind != SOCK_STREAM && kind != SOCK_DGRAM)
				return -ESOCKTNOSUPPORT;
			if (protocol && protocol != expected &&
			    !(kind == SOCK_DGRAM && protocol ==
			      (first == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6)))
				return -EPROTONOSUPPORT;
		}
		flags = type & ~SOCK_TYPE_MASK;
	}
	if (flags & ~(SOCK_CLOEXEC | SOCK_NONBLOCK))
		return -EINVAL;

	/* As for open, do not hold the fd mutex over blocking operations. */
	scoped_guard(mutex, &n->runtime->lock) {
		fd = native_reserve_reported_fd(n, req, UKN_INSTALL_FD, flags);
		if (fd < 0)
			return fd;
		if (accept)
			listener = fget(first);
	}
	slot = n->frame;
	if (accept) {
		struct proto_accept_arg arg = {};

		ret = -EBADF;
		if (!listener)
			goto release;
		if (READ_ONCE(n->cancelled) || READ_ONCE(n->exit_status) >= 0)
			file = ERR_PTR(-EINTR);
		else
			file = do_accept_kernel(listener, &arg, peer ? &addr : NULL,
					 &addrlen, flags);
		fput(listener);
	} else {
		file = __sys_socket_file(first, type, protocol);
	}
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto release;
	}
	/* Set only the inode's reopen operations, before publishing the fd.
	 * The original socket retains its normal operations throughout.
	 */
	if (!accept && first == AF_VSOCK && (type & SOCK_TYPE_MASK) == SOCK_STREAM)
		file_inode(file)->i_fop = &native_stdio_fops;
	if (peer) {
		ret = native_addr_out(&slot->sock, &addr, addrlen);
		if (!ret)
			ret = native_accept_copy(n, req);
		if (ret) {
			fput(file);
			goto release;
		}
	}
	uk_native_install_fd(fd, file);
	return fd;
release:
	put_unused_fd(fd);
	return ret;
}

/* kwsock delegates opaque option bytes to its provider. For local TCP
 * and UDP keep only ordinary value options: in particular do not import
 * embedded BPF pointers, namespace descriptors or zero-copy addresses.
 */
static bool native_socket_option_allowed(struct socket *sock, int level, int name)
{
#ifdef CONFIG_INET
	if (kwsock_is_host(READ_ONCE(sock->ops)))
		return true;
#endif
	if (name < 0)
		return false;
	switch (level) {
	case SOL_SOCKET:
		return name <= SO_RCVMARK && name != SO_ATTACH_FILTER &&
		       name != SO_ATTACH_REUSEPORT_CBPF &&
		       name != SO_ZEROCOPY;
#ifdef CONFIG_XDP_SOCKETS
	case SOL_XDP:
		return sock->sk->sk_family == AF_XDP;
#endif
	case SOL_TCP:
		return name <= TCP_TX_DELAY && name != TCP_ZEROCOPY_RECEIVE && name != TCP_ULP;
	case SOL_UDP:
		return name <= UDP_GRO;
	case SOL_NETLINK:
		return (name >= NETLINK_ADD_MEMBERSHIP && name <= NETLINK_NO_ENOBUFS) ||
		       (name >= NETLINK_LISTEN_ALL_NSID && name <= NETLINK_GET_STRICT_CHK);
	case SOL_IP:
		return name <= IP_UNICAST_IF;
	case SOL_IPV6:
		return name <= IPV6_DONTFRAG || name == IPV6_TCLASS || name == IPV6_RECVTCLASS;
	default:
		return false;
	}
}

static long native_socket_option(struct native_task *n, const struct ukn_request *req,
				 struct ukn_slot *slot, struct ukn_response *resp, int nr)
{
	struct ukn_sock *args = &slot->sock;
	int level = READ_ONCE(slot->args[1]);
	int name = READ_ONCE(slot->args[2]);
	int cap = READ_ONCE(args->addrlen);
	int size = cap;
	struct socket *sock;
	int ret;

	if (cap < 0 || cap > UKN_DATA_SIZE)
		return -EINVAL;
	CLASS(fd, ref)((u32)READ_ONCE(slot->args[0]));
	if (fd_empty(ref))
		return -EBADF;
	sock = sock_from_file(fd_file(ref));
	if (!sock)
		return -ENOTSOCK;
	if (nr == NATIVE_NR(setsockopt) && level == SOL_SOCKET &&
	    (name == SO_ATTACH_FILTER || name == SO_ATTACH_REUSEPORT_CBPF)) {
		struct sock_fprog prog;
		unsigned long area;
		size_t bytes;

#ifdef CONFIG_INET
		if (kwsock_is_host(READ_ONCE(sock->ops)))
			return -ENOPROTOOPT;
#endif
		if (cap != sizeof(prog) || (int)READ_ONCE(slot->args[4]) != cap ||
		    req->input_len < cap)
			return -EINVAL;
		memcpy(&prog, slot->data, cap);
		bytes = prog.len * sizeof(struct sock_filter);
		if (!prog.len || prog.len > BPF_MAXINSNS || req->input_len != cap + bytes)
			return -EINVAL;
		area = vm_mmap(NULL, 0, cap + bytes, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(area))
			return area;
		prog.filter = (void __user *)(area + cap);
		ret = -EFAULT;
		if (!copy_to_user((void __user *)area, &prog, cap) &&
		    !copy_to_user(prog.filter, slot->data + cap, bytes))
			ret = do_sock_setsockopt(sock, false, level, name,
						 USER_SOCKPTR((void __user *)area), cap);
		vm_munmap(area, cap + bytes);
		return ret;
	}
#ifdef CONFIG_IP_NF_IPTABLES_LEGACY
	/* ipt_replace has one nested output. Keep the caller's address on
	 * the host and collect the previous rules' counters in guest memory.
	 */
	if (nr == NATIVE_NR(setsockopt) && level == SOL_IP && name == IPT_SO_SET_REPLACE) {
		struct ipt_replace *r = (void *)slot->data;
		unsigned long area;
		u32 bytes;

		if (sock->sk->sk_family != AF_INET || kwsock_is_host(READ_ONCE(sock->ops)))
			return -ENOPROTOOPT;
		if (cap < sizeof(*r) || req->input_len != cap ||
		    (int)READ_ONCE(slot->args[4]) != cap || !r->num_counters ||
		    r->num_counters > UKN_DATA_SIZE / sizeof(struct xt_counters))
			return -EINVAL;
		bytes = r->num_counters * sizeof(struct xt_counters);
		area = vm_mmap(NULL, 0, bytes, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(area))
			return area;
		r->counters = (void __user *)area;
		ret = do_sock_setsockopt(sock, false, level, name,
					 KERNEL_SOCKPTR(r), cap);
		if (!ret) {
			if (copy_from_user(slot->data, (void __user *)area, bytes)) {
				ret = -EFAULT;
			} else {
				resp->arg = 3;
				resp->len = bytes;
			}
		}
		vm_munmap(area, bytes);
		return ret;
	}
#endif
	if (!native_socket_option_allowed(sock, level, name))
		return -ENOPROTOOPT;
	if (nr == NATIVE_NR(setsockopt)) {
		if ((int)READ_ONCE(slot->args[4]) != cap || req->input_len != cap)
			return -EINVAL;
#ifdef CONFIG_XDP_SOCKETS
		if (level == SOL_XDP && name == XDP_UMEM_REG)
			return native_umem_reg(n, sock, slot, cap);
#endif
		return do_sock_setsockopt(sock, false, level, name,
					  KERNEL_SOCKPTR(slot->data), cap);
	}
	memset(slot->data, 0, cap);
	ret = do_sock_getsockopt(sock, false, level, name,
				 KERNEL_SOCKPTR(slot->data), KERNEL_SOCKPTR(&size));
	if (ret)
		return ret;
	if (size < 0 || size > cap)
		return -EIO;
	resp->arg = size ? 3 : 0;
	resp->len = size;
	return 0;
}

/* Use the same socket operations as sendto and recvfrom on a pinned
 * description. A concurrent dup cannot change the stream/datagram rules
 * between checking the accessible prefix and submitting the packet.
 */
static long native_socket_io(struct native_task *n, struct ukn_request *req,
			     struct ukn_slot *slot, struct ukn_response *resp,
			     int nr, bool *push_meta)
{
	bool send = nr == NATIVE_NR(sendto);
	bool address = READ_ONCE(slot->args[4]);
	unsigned int flags = READ_ONCE(slot->args[3]);
	size_t orig_len = READ_ONCE(slot->args[2]);
	size_t len = min_t(u64, orig_len, UKN_DATA_SIZE);
	struct ukn_response copy = {
		.id = req->id, .arg = 1, .len = len,
		.action = send ? UKN_COPY_IN : UKN_CHECK_OUT,
	};
	struct sockaddr_storage addr = {};
	struct msghdr msg = {};
	struct kvec vec = { .iov_base = slot->data, .iov_len = len };
	struct socket *sock;
	u32 original = req->nr;
	bool stream, discard;
	size_t done, available;
	long ret;

	if (req->prepared) {
		if (req->prepared != orig_len)
			return -EPROTO;
		req->result = req->prepared;
	} else {
		/* Empty datagrams can still wait for data. */
		native_send(n, req, &copy, false, false);
		native_recv(n, req);
		slot = n->frame;
		vec.iov_base = slot->data;
		if (req->type != UKN_COPIED || req->nr != original ||
		    req->result < -MAX_ERRNO || req->result > (long)len)
			do_exit(125 << 8);
	}
	if (READ_ONCE(n->cancelled))
		return -EINTR;
	CLASS(fd, ref)((u32)READ_ONCE(slot->args[0]));
	if (fd_empty(ref))
		return -EBADF;
	sock = sock_from_file(fd_file(ref));
	if (!sock)
		return -ENOTSOCK;
	stream = sock->type == SOCK_STREAM;
	if (address)
		msg.msg_name = &addr;
	if (send && address) {
		int size = READ_ONCE(slot->sock.addrlen);

		if (size < 0 || size > sizeof(addr) || size != (int)READ_ONCE(slot->args[5]))
			return -EINVAL;
		memcpy(&addr, slot->sock.addr, size);
		msg.msg_namelen = size;
	}
	if (fd_file(ref)->f_flags & O_NONBLOCK)
		flags |= MSG_DONTWAIT;
	if (send) {
		/* Never queue a partial datagram or retain a reusable buffer. */
		if (flags & MSG_ZEROCOPY)
			return -EOPNOTSUPP;
		if (!stream && orig_len > UKN_DATA_SIZE)
			return -EMSGSIZE;
		available = (req->result < 0 || (len && !req->result)) ? 0 : req->result;
		msg.msg_flags = flags & ~MSG_INTERNAL_SENDMSG_FLAGS;
		if (available != len) {
			struct uk_native_user_io user;

			ret = uk_native_user_iter_init(&user, true, slot->data, len,
						       available, NULL, 1);
			if (ret)
				return ret;
			msg.msg_iter = user.iter;
			ret = sock_sendmsg(sock, &msg);
			uk_native_user_iter_exit(&user);
			return ret;
		}
		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &vec, 1, len);
		return sock_sendmsg(sock, &msg);
	}

	/* TCP MSG_TRUNC discards data. UDP returns the packet length even
	 * when the caller requested only a prefix.
	 */
	discard = stream && sock->sk->sk_family != AF_UNIX && (flags & MSG_TRUNC);
	available = req->result > 0 ? req->result : 0;
	if (available != len) {
		struct uk_native_user_io user;

		ret = uk_native_user_iter_init(&user, false, slot->data, len,
					       available, NULL, 1);
		if (ret)
			return ret;
		msg.msg_iter = user.iter;
		ret = sock_recvmsg(sock, &msg, flags);
		if (ret > 0 && !discard &&
		    uk_native_user_iter_copyout(&user, slot->data,
					       min_t(size_t, len, ret)))
			ret = -EFAULT;
		uk_native_user_iter_exit(&user);
	} else {
		iov_iter_kvec(&msg.msg_iter, ITER_DEST, &vec, 1, len);
		ret = sock_recvmsg(sock, &msg, flags);
	}
	if (ret < 0)
		return ret;
	done = discard ? 0 : min_t(size_t, len, ret);
	if (done > available)
		return -EFAULT;
	if (address) {
		if (msg.msg_namelen < 0 || msg.msg_namelen > sizeof(addr))
			return -EIO;
		memcpy(slot->sock.addr, &addr, msg.msg_namelen);
		slot->sock.addrlen = msg.msg_namelen;
		*push_meta = true;
	}
	resp->arg = done ? 1 : 0;
	resp->len = done;
	return ret;
}

static long native_socket_call(struct native_task *n, struct ukn_request *req,
			       struct ukn_slot *slot, struct ukn_response *resp,
			       int nr, bool *push_meta)
{
	long ret;

	if (req->result < 0)
		return req->result;
	switch (nr) {
#ifdef __x86_64__
	case NATIVE_NR(pipe):
#endif
	case NATIVE_NR(pipe2):
	case NATIVE_NR(socketpair):
		ret = native_pair(n, req, slot, nr);
		break;
	case NATIVE_NR(socket):
	case NATIVE_NR(accept):
	case NATIVE_NR(accept4):
		ret = native_socket_install(n, req, slot, nr);
		break;
	case NATIVE_NR(bind):
	case NATIVE_NR(connect):
	case NATIVE_NR(getsockname):
	case NATIVE_NR(getpeername):
		ret = native_socket_name(n, slot, nr, push_meta);
		break;
	case NATIVE_NR(listen):
	case NATIVE_NR(shutdown):
	case NATIVE_NR(setns):
		ret = native_syscall(n, nr, READ_ONCE(slot->args[0]),
				     (u32)READ_ONCE(slot->args[1]), 0, 0);
		break;
	case NATIVE_NR(getsockopt):
	case NATIVE_NR(setsockopt):
		ret = native_socket_option(n, req, slot, resp, nr);
		break;
	case NATIVE_NR(sendmsg):
	case NATIVE_NR(recvmsg):
	case NATIVE_NR(sendmmsg):
	case NATIVE_NR(recvmmsg):
		ret = native_messages(n, req, slot, nr, push_meta);
		break;
	case NATIVE_NR(sendto):
	case NATIVE_NR(recvfrom):
		ret = native_socket_io(n, req, slot, resp, nr, push_meta);
		break;
	default:
		return -EOPNOTSUPP;
	}
	/* Only the host can apply the native handler's SA_RESTART policy. */
	if (ret == -ERESTARTSYS || ret == -ERESTARTNOINTR ||
	    ret == -ERESTARTNOHAND || ret == -ERESTART_RESTARTBLOCK)
		return -EINTR;
	return ret;
}
#endif
