/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_PATHS_H
#define WASM_NATIVE_PATHS_H

#include <linux/statfs.h>

/* Rearrange legacy x86-64 path arguments to match canonical arm64/asm-generic
 * syscall signatures. The caller already decoded raw_nr -> nr.
 */
static void native_x86_path_args(u32 raw_nr, unsigned long *a, unsigned int *out)
{
	if (NATIVE_APP_ARCH != UKN_X86_64)
		return;
	switch (raw_nr) {
	case 4:		/* stat */
	case 6:		/* lstat */
		*out = 1;
		a[3] = raw_nr == 6 ? AT_SYMLINK_NOFOLLOW : 0;
		a[2] = a[1];
		a[1] = a[0];
		a[0] = AT_FDCWD;
		break;
	case 21:	/* access */
	case 83:	/* mkdir */
	case 90:	/* chmod */
		a[2] = a[1];
		a[1] = a[0];
		a[0] = AT_FDCWD;
		break;
	case 82:	/* rename */
	case 86:	/* link */
		a[4] = 0;
		a[3] = a[1];
		a[1] = a[0];
		a[0] = a[2] = AT_FDCWD;
		break;
	case 84:	/* rmdir */
	case 87:	/* unlink */
		a[2] = raw_nr == 84 ? AT_REMOVEDIR : 0;
		a[1] = a[0];
		a[0] = AT_FDCWD;
		break;
	case 88:	/* symlink */
		a[2] = a[1];
		a[1] = AT_FDCWD;
		break;
	case 89:	/* readlink */
		*out = 1;
		a[3] = a[2];
		a[2] = a[1];
		a[1] = a[0];
		a[0] = AT_FDCWD;
		break;
	case 92:	/* chown */
	case 94:	/* lchown */
	case 133:	/* mknod */
		a[4] = raw_nr == 94 ? AT_SYMLINK_NOFOLLOW : 0;
		a[3] = a[2];
		a[2] = a[1];
		a[1] = a[0];
		a[0] = AT_FDCWD;
		break;
	}
}

/* Reserve the first PATH_MAX bytes for output, then the two name
 * buffers and the optional pair of timespecs. NULL stays NULL.
 */
static int native_name(struct native_task *n, const struct ukn_request *req,
		       struct ukn_slot *slot, unsigned long *arg, int index)
{
	u32 off = index * PATH_MAX;
	char *name = (char *)slot->data + off;
	void __user *dst = n->buffer + (index + 1) * PATH_MAX;
	u32 avail;
	size_t len;

	if (!*arg)
		return 0;
	if (off >= req->input_len)
		return -EPROTO;
	avail = min_t(u32, PATH_MAX, req->input_len - off);
	len = strnlen(name, avail);
	if (len == avail)
		return -ENAMETOOLONG;
	if (copy_to_user(dst, name, len + 1))
		return -EFAULT;
	*arg = (unsigned long)dst;
	return 0;
}

static long native_path_call(struct native_task *n, struct ukn_request *req,
			     struct ukn_response *resp, struct ukn_slot *slot, int nr)
{
	unsigned long a[6], buf = (unsigned long)n->buffer;
	int first = -1, second = -1;
	unsigned int out = 2, len = 0;
	long ret = 0;

	BUILD_BUG_ON(sizeof(struct statfs) != 120);
	BUILD_BUG_ON(sizeof(struct statx) != 256);
	BUILD_BUG_ON(4 * PATH_MAX > UKN_DATA_SIZE);
	if (req->result < 0)
		return req->result;
	memcpy(a, slot->args, sizeof(a));
	native_x86_path_args(req->nr, a, &out);
	switch (nr) {
	case __NR_newfstatat:
		first = 1;
		a[2] = buf;
		break;
	case __NR_statx:
		first = 1;
		a[4] = buf;
		out = 4;
		len = sizeof(struct statx);
		break;
	case __NR_statfs:
	case __NR_fstatfs:
		if (nr == __NR_statfs)
			first = 0;
		a[1] = buf;
		out = 1;
		len = sizeof(struct statfs);
		break;
	case __NR_getcwd:
		a[0] = buf;
		a[1] = min_t(u32, a[1], PATH_MAX);
		out = 0;
		break;
	case __NR_readlinkat:
		first = 1;
		a[2] = buf;
		if ((int)a[3] > PATH_MAX)
			a[3] = PATH_MAX;
		break;
	case __NR_chdir:
	case __NR_truncate:
		first = 0;
		break;
	case __NR_symlinkat:
		first = 0;
		second = 2;
		break;
	case __NR_linkat:
	case __NR_renameat:
	case __NR_renameat2:
		first = 1;
		second = 3;
		break;
	case __NR_faccessat:
	case __NR_faccessat2:
	case __NR_fchmodat:
	case __NR_fchmodat2:
	case __NR_fchownat:
	case __NR_mkdirat:
	case __NR_mknodat:
	case __NR_unlinkat:
	case __NR_utimensat:
		first = 1;
		break;
	case __NR_fchdir:
	case __NR_fchmod:
	case __NR_fchown:
	case __NR_umask:
		break;
	default:
		return -EOPNOTSUPP;
	}

	if (first >= 0)
		ret = native_name(n, req, slot, &a[first], 0);
	if (!ret && second >= 0)
		ret = native_name(n, req, slot, &a[second], 1);
	if (!ret && nr == __NR_utimensat && a[2]) {
		u32 ts_bytes = 2 * sizeof(struct __kernel_timespec);

		if (req->input_len < 2 * PATH_MAX + ts_bytes)
			ret = -EPROTO;
		else {
			a[2] = buf + 3 * PATH_MAX;
			if (copy_to_user((void __user *)a[2], slot->data + 2 * PATH_MAX, ts_bytes))
				ret = -EFAULT;
		}
	}
	if (!ret)
		ret = native_syscall6(n, nr, a[0], a[1], a[2], a[3], a[4], a[5]);
	if (ret < 0)
		return ret;
	if (nr == __NR_newfstatat)
		return native_stat_output(n, resp, slot, out);
	if (nr == __NR_getcwd || nr == __NR_readlinkat) {
		if (ret > PATH_MAX)
			return -EOVERFLOW;
		len = ret;
	}
	if (len) {
		if (copy_from_user(slot->data, n->buffer, len))
			return -EFAULT;
		resp->len = len;
		resp->arg = out;
	}
	return ret;
}

#endif
