/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_BPF_H
#define WASM_NATIVE_BPF_H
#include <asm/native_bpf.h>
#include <linux/btf.h>
#include <uk_native_bpf.h>

struct file **uk_native_bpf_output(void)
{
	struct native_task *n = native_current();

	return n ? n->bpf_output : NULL;
}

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
		w->first = 0;
		w->second = value;
		w->output = 0;
		bpf_map_put(map);
		return 0;
	}
	bpf_map_put(map);
	w->first = key;
	w->second = cmd == BPF_MAP_UPDATE_ELEM ? value : 0;
	w->output = cmd == BPF_MAP_LOOKUP_ELEM || cmd == BPF_MAP_LOOKUP_AND_DELETE_ELEM ? value :
		    cmd == BPF_MAP_GET_NEXT_KEY ? key : 0;
	return 0;
}

/* Hash cursors are bucket indices. Array cursors are the last key.
 * Both are u32, independent of the size of a hash key.
 */
static int native_batch_lengths(u32 cmd, union bpf_attr *attr, struct ukn_bpf *w)
{
	struct bpf_map *map = bpf_map_get(attr->batch.map_fd);
	bool read = cmd == BPF_MAP_LOOKUP_BATCH || cmd == BPF_MAP_LOOKUP_AND_DELETE_BATCH;
	u64 keys, values;

	if (IS_ERR(map))
		return PTR_ERR(map);
	if (map->map_type != BPF_MAP_TYPE_HASH && map->map_type != BPF_MAP_TYPE_ARRAY) {
		bpf_map_put(map);
		return -EOPNOTSUPP;
	}
	keys = (u64)map->key_size * attr->batch.count;
	values = cmd == BPF_MAP_DELETE_BATCH ? 0 :
		 (u64)uk_native_bpf_value_size(map, attr->batch.elem_flags) * attr->batch.count;
	bpf_map_put(map);
	if (keys > UKN_BPF_BYTES - 4 || values > UKN_BPF_BYTES - 4 - keys)
		return -E2BIG;
	w->batch_keys = keys;
	w->first = read ? (attr->batch.in_batch ? 4 : 0) : keys;
	w->second = read ? 0 : values;
	w->output = read ? 4 + keys + values : 0;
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
	u32 keys = w->batch_keys;
	u64 funcs, lines;
	bool batch = false;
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
	case BPF_OBJ_PIN:
	case BPF_OBJ_GET:
		if (!first || first > PATH_MAX || w->bytes[first - 1] ||
		    second || output || w->layout)
			return -EINVAL;
		break;
	case BPF_PROG_QUERY:
		if (first || second || w->layout ||
		    output != (u64)attr.query.count * 4 * sizeof(u32))
			return -EINVAL;
		break;
	case BPF_LINK_CREATE:
		/* Only link types with inline arguments are supported. */
		switch (attr.link_create.attach_type) {
		case BPF_XDP:
		case BPF_TCX_INGRESS:
		case BPF_TCX_EGRESS:
		case BPF_SK_LOOKUP:
		case BPF_NETFILTER:
		case BPF_FLOW_DISSECTOR:
		case BPF_NETKIT_PRIMARY:
		case BPF_NETKIT_PEER:
		case BPF_CGROUP_UNIX_CONNECT:
		case BPF_CGROUP_UNIX_SENDMSG:
		case BPF_CGROUP_UNIX_RECVMSG:
		case BPF_CGROUP_UNIX_GETSOCKNAME:
		case BPF_CGROUP_UNIX_GETPEERNAME:
		case BPF_CGROUP_INET_INGRESS:
		case BPF_CGROUP_INET_EGRESS:
		case BPF_CGROUP_DEVICE:
		case BPF_CGROUP_SOCK_OPS:
		case BPF_CGROUP_INET4_BIND:
		case BPF_CGROUP_INET6_BIND:
		case BPF_CGROUP_INET4_POST_BIND:
		case BPF_CGROUP_INET6_POST_BIND:
		case BPF_CGROUP_INET4_CONNECT:
		case BPF_CGROUP_INET6_CONNECT:
		case BPF_CGROUP_INET4_GETPEERNAME:
		case BPF_CGROUP_INET6_GETPEERNAME:
		case BPF_CGROUP_INET4_GETSOCKNAME:
		case BPF_CGROUP_INET6_GETSOCKNAME:
		case BPF_CGROUP_UDP4_SENDMSG:
		case BPF_CGROUP_UDP6_SENDMSG:
		case BPF_CGROUP_UDP4_RECVMSG:
		case BPF_CGROUP_UDP6_RECVMSG:
		case BPF_CGROUP_INET_SOCK_CREATE:
		case BPF_CGROUP_INET_SOCK_RELEASE:
		case BPF_CGROUP_SYSCTL:
		case BPF_CGROUP_SETSOCKOPT:
		case BPF_CGROUP_GETSOCKOPT:
			break;
		default:
			return -EOPNOTSUPP;
		}
		if (first || second || output || w->layout)
			return -EINVAL;
		break;
	case BPF_BTF_LOAD:
		if (first != attr.btf_size || second || output != attr.btf_log_size || w->layout)
			return -EINVAL;
		break;
	case BPF_PROG_TEST_RUN:
		if (first != attr.test.data_size_in || second != attr.test.ctx_size_in ||
		    output != (u64)attr.test.data_size_out + attr.test.ctx_size_out + second ||
		    w->layout || attr.test.flags & BPF_F_TEST_XDP_LIVE_FRAMES)
			return -EINVAL;
		break;
	case BPF_MAP_LOOKUP_BATCH:
	case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
	case BPF_MAP_UPDATE_BATCH:
	case BPF_MAP_DELETE_BATCH:
		batch = true;
		ret = native_batch_lengths(cmd, &attr, w);
		if (ret)
			return ret;
		if (w->layout) {
			resp->len = sizeof(*w);
			return 0;
		}
		if (first != w->first || second != w->second || output != w->output ||
		    keys != w->batch_keys)
			return -EINVAL;
		break;
	case BPF_BTF_GET_FD_BY_ID:
	case BPF_ENABLE_STATS:
		if (first || second || output || w->layout)
			return -EINVAL;
		break;
	case BPF_MAP_CREATE:
		if (attr.excl_prog_hash || attr.excl_prog_hash_size)
			return -EOPNOTSUPP;
		fallthrough;
	case BPF_LINK_UPDATE:
	case BPF_LINK_DETACH:
	case BPF_LINK_GET_FD_BY_ID:
	case BPF_PROG_GET_FD_BY_ID:
	case BPF_MAP_GET_FD_BY_ID:
	case BPF_MAP_FREEZE:
	case BPF_PROG_ATTACH:
	case BPF_PROG_DETACH:
		if (first || second || output || w->layout)
			return -EINVAL;
		break;
	case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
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
		funcs = (u64)attr.func_info_cnt * attr.func_info_rec_size;
		lines = (u64)attr.line_info_cnt * attr.line_info_rec_size;
		if (first != (u64)attr.insn_cnt * sizeof(struct bpf_insn) ||
		    funcs >= second || lines >= second - funcs ||
		    w->bytes[first + second - funcs - lines - 1] || w->layout ||
		    output != attr.log_size)
			return -EINVAL;
		break;
	case BPF_OBJ_GET_INFO_BY_FD:
		if (w->layout == UKN_BPF_BTF_INFO) {
			CLASS(fd, ref)(attr.info.bpf_fd);

			if (fd_empty(ref))
				return -EBADF;
			if (fd_file(ref)->f_op != &btf_fops ||
			    attr.info.info_len != sizeof(struct bpf_btf_info) ||
			    first || second || output <= attr.info.info_len)
				return -EINVAL;
			break;
		}
		if (first || second || attr.info.info_len > output ||
		    w->layout > UKN_BPF_BYTES / sizeof(u32) ||
		    output - attr.info.info_len != w->layout * sizeof(u32))
			return -EINVAL;
		if (w->layout) {
			CLASS(fd, ref)(attr.info.bpf_fd);

			if (fd_empty(ref))
				return -EBADF;
			if (fd_file(ref)->f_op != &bpf_prog_fops ||
			    attr.info.info_len < offsetofend(struct bpf_prog_info, map_ids))
				return -EOPNOTSUPP;
		}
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
	case BPF_OBJ_PIN:
	case BPF_OBJ_GET:
		attr.pathname = data;
		break;
	case BPF_PROG_QUERY: {
		u32 stride = output / 4;

		attr.query.prog_ids = attr.query.prog_ids ? out : 0;
		attr.query.prog_attach_flags = attr.query.prog_attach_flags ? out + stride : 0;
		attr.query.link_ids = attr.query.link_ids ? out + 2 * stride : 0;
		attr.query.link_attach_flags = attr.query.link_attach_flags ? out + 3 * stride : 0;
		break;
	}
	case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_GET_NEXT_KEY:
		attr.key = first ? data : 0;
		if (cmd != BPF_MAP_DELETE_ELEM)
			attr.value = second ? data + first : output ? out : 0;
		break;
	case BPF_BTF_LOAD:
		attr.btf = first ? data : 0;
		attr.btf_log_buf = output ? out : 0;
		break;
	case BPF_PROG_TEST_RUN:
		attr.test.data_in = first ? data : 0;
		attr.test.ctx_in = second ? data + first : 0;
		attr.test.data_out = attr.test.data_size_out ? out : 0;
		attr.test.ctx_out = attr.test.ctx_size_out ? out + attr.test.data_size_out : 0;
		break;
	case BPF_MAP_LOOKUP_BATCH:
	case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
	case BPF_MAP_UPDATE_BATCH:
	case BPF_MAP_DELETE_BATCH:
		attr.batch.in_batch = output && first ? data : 0;
		attr.batch.out_batch = output ? out : 0;
		attr.batch.keys = output ? out + 4 : data;
		attr.batch.values = output ? out + 4 + keys : second ? data + first : 0;
		break;
	case BPF_PROG_LOAD:
		attr.insns = data;
		attr.license = data + first;
		attr.func_info = funcs ? data + first + second - funcs - lines : 0;
		attr.line_info = lines ? data + first + second - lines : 0;
		attr.log_buf = output ? out : 0;
		break;
	case BPF_OBJ_GET_INFO_BY_FD:
		if (w->layout == UKN_BPF_BTF_INFO) {
			struct bpf_btf_info __user *info = (void __user *)out;

			ret = -EFAULT;
			if (put_user(output - sizeof(*info), &info->btf_size) ||
			    put_user(out + sizeof(*info), &info->btf))
				goto done;
		} else if (w->layout) {
			struct bpf_prog_info __user *info = (void __user *)out;

			ret = -EFAULT;
			if (put_user(w->layout, &info->nr_map_ids) ||
			    put_user(out + attr.info.info_len, &info->map_ids))
				goto done;
		}
		attr.info.info = output ? out : 0;
		break;
	}
	ret = -EFAULT;
	if (copy_to_user(user, &attr, sizeof(attr)) ||
	    copy_to_user((void __user *)data, w->bytes, first + second))
		goto done;
	n->bpf_output = &file;
	ret = uk_native_bpf(cmd, user, size);
	n->bpf_output = NULL;
	if (cmd == BPF_PROG_QUERY && (!ret || ret == -ENOSPC)) {
		union bpf_attr *reply = (void *)w->attr;

		if (get_user(reply->query.count, &user->query.count) ||
		    get_user(reply->query.attach_flags, &user->query.attach_flags) ||
		    get_user(reply->query.revision, &user->query.revision)) {
			ret = -EFAULT;
			goto done;
		}
	} else if (batch) {
		union bpf_attr *reply = (void *)w->attr;
		u32 count;

		if (get_user(count, &user->batch.count) || count > attr.batch.count) {
			ret = -EFAULT;
			goto done;
		}
		reply->batch.count = count;
	} else if (cmd == BPF_PROG_TEST_RUN && (!ret || ret == -ENOSPC)) {
		union bpf_attr *reply = (void *)w->attr;

		if (get_user(reply->test.retval, &user->test.retval) ||
		    get_user(reply->test.duration, &user->test.duration) ||
		    get_user(reply->test.data_size_out, &user->test.data_size_out) ||
		    get_user(reply->test.ctx_size_out, &user->test.ctx_size_out) ||
		    (second && copy_from_user(w->bytes + output - second,
					     (void __user *)(data + first), second))) {
			ret = -EFAULT;
			goto done;
		}
		output -= second;
	} else if (cmd == BPF_BTF_LOAD) {
		if (get_user(w->log_true_size, &user->btf_log_true_size)) {
			ret = -EFAULT;
			goto done;
		}
	} else if (cmd == BPF_PROG_LOAD) {
		if (get_user(w->log_true_size, &user->log_true_size)) {
			ret = -EFAULT;
			goto done;
		}
	} else if (ret < 0) {
		goto done;
	} else if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
		u32 actual;

		if (get_user(actual, &user->info.info_len) || actual > attr.info.info_len) {
			ret = -EFAULT;
			goto done;
		}
		if (w->layout == UKN_BPF_BTF_INFO) {
			struct bpf_btf_info *info = (void *)w->bytes;

			if (actual != sizeof(*info) ||
			    copy_from_user(info, (void __user *)out, output)) {
				ret = -EFAULT;
				goto done;
			}
			info->btf = 0;
			resp->len = sizeof(*w) + output;
			goto done;
		}
		if (w->layout) {
			struct bpf_prog_info *info = (void *)w->bytes;
			u32 bytes = w->layout * sizeof(u32);

			ret = -EFAULT;
			if (actual < offsetofend(struct bpf_prog_info, map_ids) ||
			    copy_from_user(info, (void __user *)out, actual) ||
			    copy_from_user(w->bytes + actual,
					   (void __user *)(out + attr.info.info_len), bytes))
				goto done;
			info->map_ids = 0;
			w->output = actual + bytes;
			resp->len = sizeof(*w) + w->output;
			ret = 0;
			goto done;
		}
		w->output = output = actual;
	}
	if (output && copy_from_user(w->bytes, (void __user *)out, output)) {
		ret = -EFAULT;
		goto done;
	}
	if ((cmd == BPF_PROG_LOAD || cmd == BPF_BTF_LOAD) && output)
		w->output = output = min_t(u32, output, strnlen(w->bytes, output) + 1);
	if (output || batch || cmd == BPF_PROG_TEST_RUN ||
	    cmd == BPF_OBJ_GET_INFO_BY_FD || cmd == BPF_PROG_QUERY ||
	    ((cmd == BPF_PROG_LOAD || cmd == BPF_BTF_LOAD) && w->log_true_size))
		resp->len = sizeof(*w) + w->output;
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
	case BPF_MAP_LOOKUP_BATCH:
	case BPF_MAP_LOOKUP_AND_DELETE_BATCH:
	case BPF_MAP_UPDATE_BATCH:
	case BPF_MAP_DELETE_BATCH:
	case BPF_MAP_LOOKUP_AND_DELETE_ELEM:
	case BPF_MAP_LOOKUP_ELEM:
	case BPF_MAP_UPDATE_ELEM:
	case BPF_MAP_DELETE_ELEM:
	case BPF_MAP_GET_NEXT_KEY:
	case BPF_OBJ_GET_INFO_BY_FD: {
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
