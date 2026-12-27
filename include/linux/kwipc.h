/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _LINUX_KWIPC_H
#define _LINUX_KWIPC_H

#include <linux/poll.h>
#include <asm/native.h>
#include <uk_runtime_abi.h>

struct kwipc {
	struct hlist_node link;
	wait_queue_head_t *wait;
	u64 token;
};

void kwipc_publish(struct kwipc *ipc, u64 token, wait_queue_head_t *wait);
void kwipc_close(struct kwipc *ipc);
int kwipc_wait(struct kwipc *ipc, __poll_t mask, long *timeout);
int kwipc_path(struct filename *name, struct uk_host_file_req *req);
int kwipc_address(struct filename *name, bool bind);

static inline s64 kwipc_call(u64 token, int op, int arg, int flags, void *data, size_t len)
{
	struct uk_host_file_req req = {
		.action = UK_FILE_IPC, .request_id = token, .op = op,
		.mode = arg, .flags = flags, .len = len,
	};

	if (len)
		req.data_gpa = uk_ptr_to_gpa(data, len);
	return uk_host_file(&req);
}

static inline __poll_t kwipc_poll(struct kwipc *ipc)
{
	int rc = kwipc_call(ipc->token, UK_IPC_POLL, 0, 0, NULL, 0);
	__poll_t mask = rc < 0 ? EPOLLERR : (__force __poll_t)rc;

	if (mask & EPOLLIN)
		mask |= EPOLLRDNORM;
	if (mask & EPOLLOUT)
		mask |= EPOLLWRNORM;
	return mask;
}
#endif
