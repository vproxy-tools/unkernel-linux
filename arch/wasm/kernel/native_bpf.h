/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_BPF_H
#define WASM_NATIVE_BPF_H
#include <asm/native_bpf.h>
#include <uk_native_bpf.h>

/* The host needs the exact copy lengths before accessing user memory.
 * Recheck them after the copy in case another thread replaced the FD.
 */
static int native_bpf_lengths(u32 cmd, union bpf_attr *attr, struct ukn_bpf *w)
{
	struct bpf_map *map = bpf_map_get(attr->map_fd);
	u32 key, value;

	if (IS_ERR(map))
		return PTR_ERR(map);
	key = map->key_size;
	value = uk_native_bpf_value_size(map, attr->flags);
	if (map->map_type == BPF_MAP_TYPE_BLOOM_FILTER && cmd == BPF_MAP_LOOKUP_ELEM) {
		bpf_map_put(map);
		return -EOPNOTSUPP;
	}
	bpf_map_put(map);
	w->first = key;
	w->second = cmd == BPF_MAP_UPDATE_ELEM ? value : 0;
	w->output = cmd == BPF_MAP_LOOKUP_ELEM ? value :
		    cmd == BPF_MAP_GET_NEXT_KEY ? key : 0;
	return 0;
}

static long native_bpf_install(struct native_task *n, struct ukn_request *req,
			       struct file *file, u32 output)
{
	long fd;

	/* No guest FD exists while the host copies a verifier log. */
	mutex_lock(&n->runtime->lock);
	if (native_continue(n, req, UKN_INSTALL_FD, output)) {
		mutex_unlock(&n->runtime->lock);
		fput(file);
		native_check_exit(n);
		do_exit(125 << 8);
	}
	fd = req->result;
	if (fd >= 0)
		fd = fd > INT_MAX ? -EOVERFLOW : uk_native_reserve_fd(fd, O_CLOEXEC);
	if (fd < 0)
		fput(file);
	else
		fd_install(fd, file);
	mutex_unlock(&n->runtime->lock);
	return fd;
}

static long native_bpf_execute(struct native_task *n, struct ukn_request *req,
			       struct ukn_response *resp, struct ukn_slot *slot, u32 cmd)
{
	struct ukn_bpf *w = (void *)slot->data;
	u32 first = w->first, second = w->second;
	u32 output = w->output, size = w->size;
	union bpf_attr attr = {};
	union bpf_attr __user *user;
	unsigned long area, data, out;
	struct file *file = NULL;
	size_t len;
	long ret;

	BUILD_BUG_ON(sizeof(attr) > sizeof(w->attr));
	if (size > sizeof(w->attr) ||
	    first > UKN_BPF_BYTES || second > UKN_BPF_BYTES - first ||
	    output > UKN_BPF_BYTES || req->input_len != sizeof(*w) + first + second)
		return -EINVAL;
	if (size > sizeof(attr) && memchr_inv((u8 *)w->attr + sizeof(attr), 0,
					     size - sizeof(attr)))
		return -E2BIG;
	memcpy(&attr, w->attr, min_t(u32, size, sizeof(attr)));
	switch (cmd) {
	case BPF_MAP_CREATE:
		if (attr.excl_prog_hash || attr.excl_prog_hash_size)
			return -EOPNOTSUPP;
		fallthrough;
	case BPF_MAP_GET_FD_BY_ID:
	case BPF_MAP_FREEZE:
	case BPF_PROG_ATTACH:
	case BPF_PROG_DETACH:
		if (first || second || output || w->layout)
			return -EINVAL;
		break;
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_GET_NEXT_KEY:
		ret = native_bpf_lengths(cmd, &attr, w);
		if (ret)
			return ret;
		if (w->layout) {
			resp->len = sizeof(*w);
			return 0;
		}
		if ((w->first != first && !(cmd == BPF_MAP_GET_NEXT_KEY && !first)) ||
		    w->second != second || w->output != output)
			return -EINVAL;
		break;
	case BPF_PROG_LOAD:
		if (attr.func_info || attr.line_info || attr.fd_array || attr.core_relos ||
		    attr.signature || attr.fd_array_cnt || attr.signature_size)
			return -EOPNOTSUPP;
		if (first != (u64)attr.insn_cnt * sizeof(struct bpf_insn) ||
		    !second || w->bytes[first + second - 1] || w->layout ||
		    output != attr.log_size)
			return -EINVAL;
		break;
	case BPF_OBJ_GET_INFO_BY_FD:
		if (first || second || output != attr.info.info_len || w->layout)
			return -EINVAL;
		break;
	default:
		return -EOPNOTSUPP;
	}

	/* Use guest user addresses even for nested pointers. Keep the
	 * upstream user-copy, verifier and security checks intact.
	 */
	len = sizeof(w->attr) + ALIGN(first + second, 8) + output;
	area = vm_mmap(NULL, 0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(area))
		return area;
	user = (void __user *)area;
	data = area + sizeof(w->attr);
	out = data + ALIGN(first + second, 8);
	switch (cmd) {
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_GET_NEXT_KEY:
		attr.key = first ? data : 0;
		if (cmd != BPF_MAP_DELETE_ELEM)
			attr.value = second ? data + first : output ? out : 0;
		break;
	case BPF_PROG_LOAD:
		attr.insns = data;
		attr.license = data + first;
		attr.log_buf = output ? out : 0;
		break;
	case BPF_OBJ_GET_INFO_BY_FD:
		attr.info.info = output ? out : 0;
		break;
	}
	ret = -EFAULT;
	if (copy_to_user(user, &attr, sizeof(attr)) ||
	    copy_to_user((void __user *)data, w->bytes, first + second))
		goto done;
	ret = uk_native_bpf(cmd, user, size, &file);
	if (cmd == BPF_PROG_LOAD) {
		if (get_user(w->log_true_size, &user->log_true_size)) {
			ret = -EFAULT;
			goto done;
		}
	} else if (ret < 0) {
		goto done;
	} else if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
		u32 actual;

		if (get_user(actual, &user->info.info_len) || actual > output) {
			ret = -EFAULT;
			goto done;
		}
		w->output = output = actual;
	}
	if (output && copy_from_user(w->bytes, (void __user *)out, output)) {
		ret = -EFAULT;
		goto done;
	}
	if (cmd == BPF_PROG_LOAD && output)
		w->output = output = min_t(u32, output, strnlen(w->bytes, output) + 1);
	if (output || cmd == BPF_OBJ_GET_INFO_BY_FD ||
	    (cmd == BPF_PROG_LOAD && w->log_true_size))
		resp->len = sizeof(*w) + output;
done:
	vm_munmap(area, len);
	if (file) {
		u32 pushed = resp->len;

		resp->len = 0;
		if (!ret)
			return native_bpf_install(n, req, file, pushed);
		fput(file);
	}
	return ret;
}

static long native_bpf_call(struct native_task *n, struct ukn_request *req,
			    struct ukn_response *resp, struct ukn_slot *slot)
{
	u32 cmd = READ_ONCE(slot->args[0]);

	if (req->input_len < sizeof(struct ukn_bpf))
		return -EINVAL;
	switch (cmd) {
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_GET_NEXT_KEY: {
		/* Keep the FD stable from the final length check through
		 * the actual map operation. Never wait for host input here.
		 */
		guard(mutex)(&n->runtime->lock);
		return native_bpf_execute(n, req, resp, slot, cmd);
	}
	default:
		return native_bpf_execute(n, req, resp, slot, cmd);
	}
}
#endif
