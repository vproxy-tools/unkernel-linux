/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _NET_KWSOCK_H
#define _NET_KWSOCK_H

#if defined(CONFIG_KW_NATIVE) && defined(CONFIG_INET)
#include <net/net_namespace.h>

int kwsock_available(void);

static inline bool kwsock_selected(struct net *net, int family, int type, int protocol)
{
	if (!READ_ONCE(net->kw_host_socket))
		return false;
	if (family != AF_INET && family != AF_INET6)
		return false;
	return (type == SOCK_STREAM && (!protocol || protocol == IPPROTO_TCP)) ||
	       (type == SOCK_DGRAM && (!protocol || protocol == IPPROTO_UDP));
}

bool kwsock_is_host(const struct proto_ops *ops);
int kwsock_create(struct net *net, struct socket *sock, int family, int protocol);
int kwsock_getsockopt(struct socket *sock, int level, int optname,
		      sockptr_t optval, sockptr_t optlen);
int kwsock_readable_bytes(struct socket *sock, int *value);
#else
static inline bool kwsock_selected(struct net *net, int family, int type, int protocol)
{
	return false;
}
#endif
#endif
