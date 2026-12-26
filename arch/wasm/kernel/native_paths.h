/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_PATHS_H
#define WASM_NATIVE_PATHS_H

#include <linux/statfs.h>
#include "../../../fs/kwfile.h"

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
		a[3] = 0;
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

/* Validate NUL-terminated path strings directly inside slot->data.
 * Kernel path helpers copy names via getname_kernel() before writing any
 * output back into slot->data. NULL stays NULL.
 */
static int native_name(const struct ukn_request *req, struct ukn_slot *slot,
		       unsigned long *arg, int index)
{
	u32 off = index * PATH_MAX;
	char *name = (char *)slot->data + off;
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
	*arg = (unsigned long)name;
	return 0;
}

static long native_path_kernel(struct native_task *n, struct ukn_slot *slot,
			       int nr, unsigned long *a, struct kstat *st)
{
	switch (nr) {
	case __NR_mkdirat:
	case __NR_mknodat:
	case __NR_unlinkat:
		if (!a[1])
			return -EFAULT;
		if (!*(const char *)a[1])
			return -ENOENT;
		break;
	case __NR_renameat:
	case __NR_renameat2:
		if (!a[1] || !a[3])
			return -EFAULT;
		if (!*(const char *)a[1] || !*(const char *)a[3])
			return -ENOENT;
		break;
	case __NR_symlinkat:
		if (!a[0] || !a[2])
			return -EFAULT;
		if (!*(const char *)a[0] || !*(const char *)a[2])
			return -ENOENT;
		break;
	case __NR_linkat:
		if (!a[3] || (!a[1] && !(a[4] & AT_EMPTY_PATH)))
			return -EFAULT;
		if ((a[1] && !*(const char *)a[1] && !(a[4] & AT_EMPTY_PATH)) ||
		    !*(const char *)a[3])
			return -ENOENT;
		break;
	}
	switch (nr) {
	case __NR_newfstatat:
		return uk_native_statat(a[0], (const char *)a[1], a[3], st);
	case __NR_statx:
		return uk_native_statx(a[0], (const char *)a[1], a[2], a[3],
				       (struct statx *)slot->data);
	case __NR_statfs:
		return uk_native_statfs((const char *)a[0], (struct statfs *)slot->data);
	case __NR_fstatfs:
		return uk_native_fstatfs(a[0], (struct statfs *)slot->data);
	case __NR_getcwd:
		return uk_native_getcwd((char *)slot->data, a[1]);
	case __NR_readlinkat:
		return uk_native_readlink(a[0], (const char *)a[1],
					  (char *)slot->data, a[3]);
	case __NR_chdir:
		return uk_native_chdir((const char *)a[0]);
	case __NR_umount2:
		return uk_native_umount((const char *)a[0], (int)a[1]);
	case __NR_truncate:
		return uk_native_truncate((const char *)a[0], a[1]);
	case __NR_faccessat:
	case __NR_faccessat2:
		return uk_native_faccessat(a[0], (const char *)a[1], a[2], a[3]);
	case __NR_fchmodat:
	case __NR_fchmodat2:
		return uk_native_fchmodat(a[0], (const char *)a[1], a[2], a[3]);
	case __NR_fchownat:
		return uk_native_fchownat(a[0], (const char *)a[1], a[2], a[3], a[4]);
	case __NR_utimensat:
		return uk_native_utimensat(a[0], (const char *)a[1],
					   (struct timespec64 *)a[2], a[3]);
	case __NR_fchmod:
		return native_syscall(n, nr, a[0], a[1], 0, 0);
	case __NR_fchown:
		return native_syscall(n, nr, a[0], a[1], a[2], 0);
	case __NR_fchdir:
	case __NR_umask:
		return native_syscall(n, nr, a[0], 0, 0, 0);
	case __NR_mkdirat: {
		CLASS(filename_kernel, name)((const char *)a[1]);
		int rc = kwfile_route(a[0], name, false);
		if (rc)
			return rc;
		return filename_mkdirat(a[0], name, a[2]);
	}
	case __NR_mknodat: {
		CLASS(filename_kernel, name)((const char *)a[1]);
		int rc = kwfile_route(a[0], name, false);
		if (rc)
			return rc;
		return filename_mknodat(a[0], name, a[2], a[3]);
	}
	case __NR_unlinkat: {
		CLASS(filename_kernel, name)((const char *)a[1]);
		int rc = kwfile_route(a[0], name, false);
		if (rc)
			return rc;
		if (a[2] & ~AT_REMOVEDIR)
			return -EINVAL;
		if (a[2] & AT_REMOVEDIR)
			return filename_rmdir(a[0], name);
		return filename_unlinkat(a[0], name);
	}
	case __NR_symlinkat: {
		CLASS(filename_kernel, from)((const char *)a[0]);
		CLASS(filename_kernel, to)((const char *)a[2]);
		int rc = kwfile_route(a[1], to, false);
		if (rc)
			return rc;
		return filename_symlinkat(from, a[1], to);
	}
	case __NR_linkat: {
		CLASS(filename_kernel_uflags, from)((const char *)a[1], a[4]);
		CLASS(filename_kernel, to)((const char *)a[3]);
		if (IS_ERR(from))
			return PTR_ERR(from);
		int rc = kwfile_route(a[0], from, false);
		if (rc < 0)
			return rc;
		rc = kwfile_route(a[2], to, false);
		if (rc < 0)
			return rc;
		return filename_linkat(a[0], from, a[2], to, a[4]);
	}
	case __NR_renameat:
	case __NR_renameat2: {
		CLASS(filename_kernel, from)((const char *)a[1]);
		CLASS(filename_kernel, to)((const char *)a[3]);
		unsigned int flags = nr == __NR_renameat2 ? a[4] : 0;
		if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT))
			return -EINVAL;
		if ((flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)) &&
		    (flags & RENAME_EXCHANGE))
			return -EINVAL;
		int rc;
		rc = kwfile_route(a[0], from, false) ?: kwfile_route(a[2], to, false);
		if (rc)
			return rc;
		return filename_renameat2(a[0], from, a[2], to, flags);
	}
	default:
		return -EOPNOTSUPP;
	}
}

static long native_path_call(struct native_task *n, struct ukn_request *req,
			     struct ukn_response *resp, struct ukn_slot *slot, int nr)
{
	struct kstat st;
	unsigned long a[6];
	int first = -1, second = -1;
	unsigned int out = 2, len = 0;
	long ret = 0;

	BUILD_BUG_ON(sizeof(struct statfs) != 120);
	BUILD_BUG_ON(sizeof(struct statx) != 256);
	BUILD_BUG_ON(sizeof(struct __kernel_timespec) != sizeof(struct timespec64));
	BUILD_BUG_ON(4 * PATH_MAX > UKN_DATA_SIZE);
	if (req->result < 0)
		return req->result;
	memcpy(a, slot->args, sizeof(a));
	native_x86_path_args(req->nr, a, &out);
	switch (nr) {
	case __NR_newfstatat:
		first = 1;
		break;
	case __NR_statx:
		first = 1;
		out = 4;
		len = sizeof(struct statx);
		break;
	case __NR_statfs:
	case __NR_fstatfs:
		if (nr == __NR_statfs)
			first = 0;
		out = 1;
		len = sizeof(struct statfs);
		break;
	case __NR_getcwd:
		a[1] = min_t(u32, a[1], PATH_MAX);
		out = 0;
		break;
	case __NR_readlinkat:
		first = 1;
		if ((int)a[3] > PATH_MAX)
			a[3] = PATH_MAX;
		break;
	case __NR_chdir:
	case __NR_truncate:
	case __NR_umount2:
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
		a[3] = 0;
		first = 1;
		break;
	case __NR_fchmodat:
		a[3] = 0;
		first = 1;
		break;
	case __NR_faccessat2:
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
		ret = native_name(req, slot, &a[first], 0);
	if (!ret && second >= 0)
		ret = native_name(req, slot, &a[second], 1);
	if (!ret && nr == __NR_utimensat && a[2]) {
		u32 ts_bytes = 2 * sizeof(struct __kernel_timespec);

		if (req->input_len < 2 * PATH_MAX + ts_bytes)
			ret = -EPROTO;
		else
			a[2] = (unsigned long)(slot->data + 2 * PATH_MAX);
	}
	if (!ret)
		ret = native_path_kernel(n, slot, nr, a, &st);
	if (ret < 0)
		return ret;
	if (nr == __NR_newfstatat)
		return native_stat_output(resp, slot, &st, out);
	if (nr == __NR_getcwd || nr == __NR_readlinkat) {
		if (ret > PATH_MAX)
			return -EOVERFLOW;
		len = ret;
	}
	if (len) {
		resp->len = len;
		resp->arg = out;
	}
	return ret;
}

#endif
