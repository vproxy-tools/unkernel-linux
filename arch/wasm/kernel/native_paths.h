/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_PATHS_H
#define WASM_NATIVE_PATHS_H

#include <linux/statfs.h>
#include "../../../fs/kwfile.h"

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
#ifdef __x86_64__
	switch (nr) {
	case NATIVE_NR(stat):
	case NATIVE_NR(lstat):
		return uk_native_statat(AT_FDCWD, (const char *)a[0],
					nr == NATIVE_NR(lstat) ? AT_SYMLINK_NOFOLLOW : 0, st);
	case NATIVE_NR(access):
		return uk_native_faccessat(AT_FDCWD, (const char *)a[0], a[1], 0);
	case NATIVE_NR(chmod):
		return uk_native_fchmodat(AT_FDCWD, (const char *)a[0], a[1], 0);
	case NATIVE_NR(chown):
	case NATIVE_NR(lchown):
		return uk_native_fchownat(AT_FDCWD, (const char *)a[0], a[1], a[2],
					  nr == NATIVE_NR(lchown) ? AT_SYMLINK_NOFOLLOW : 0);
	case NATIVE_NR(readlink):
		return uk_native_readlink(AT_FDCWD, (const char *)a[0],
					  (char *)slot->data, a[2]);
	}
#endif
	switch (nr) {
	case NATIVE_NR(newfstatat):
		return uk_native_statat(a[0], (const char *)a[1], a[3], st);
	case NATIVE_NR(statx):
		return uk_native_statx(a[0], (const char *)a[1], a[2], a[3],
				       (struct statx *)slot->data);
	case NATIVE_NR(statfs):
		return uk_native_statfs((const char *)a[0], (struct statfs *)slot->data);
	case NATIVE_NR(fstatfs):
		return uk_native_fstatfs(a[0], (struct statfs *)slot->data);
	case NATIVE_NR(getcwd):
		return uk_native_getcwd((char *)slot->data, a[1]);
	case NATIVE_NR(readlinkat):
		return uk_native_readlink(a[0], (const char *)a[1],
					  (char *)slot->data, a[3]);
	case NATIVE_NR(chdir):
		return uk_native_chdir((const char *)a[0]);
	case NATIVE_NR(umount2):
		return uk_native_umount((const char *)a[0], (int)a[1]);
	case NATIVE_NR(truncate):
		return uk_native_truncate((const char *)a[0], a[1]);
	case NATIVE_NR(faccessat):
	case NATIVE_NR(faccessat2):
		return uk_native_faccessat(a[0], (const char *)a[1], a[2], a[3]);
	case NATIVE_NR(fchmodat):
	case NATIVE_NR(fchmodat2):
		return uk_native_fchmodat(a[0], (const char *)a[1], a[2], a[3]);
	case NATIVE_NR(fchownat):
		return uk_native_fchownat(a[0], (const char *)a[1], a[2], a[3], a[4]);
	case NATIVE_NR(utimensat):
		return uk_native_utimensat(a[0], (const char *)a[1],
					   (struct timespec64 *)a[2], a[3]);
	case NATIVE_NR(fchmod):
		return native_syscall(n, nr, a[0], a[1], 0, 0);
	case NATIVE_NR(fchown):
		return native_syscall(n, nr, a[0], a[1], a[2], 0);
	case NATIVE_NR(fchdir):
	case NATIVE_NR(umask):
		return native_syscall(n, nr, a[0], 0, 0, 0);
#ifdef __x86_64__
	case NATIVE_NR(mkdir):
	case NATIVE_NR(mknod):
	case NATIVE_NR(unlink):
	case NATIVE_NR(rmdir):
#endif
	case NATIVE_NR(mkdirat):
	case NATIVE_NR(mknodat):
	case NATIVE_NR(unlinkat): {
		bool at = nr == NATIVE_NR(mkdirat) || nr == NATIVE_NR(mknodat) || nr == NATIVE_NR(unlinkat);
		int dfd = at ? a[0] : AT_FDCWD;
		const char *path = (const char *)a[at];
		unsigned int mode = a[at + 1];
		int rc;

		if (!path || !*path)
			return path ? -ENOENT : -EFAULT;
		CLASS(filename_kernel, name)(path);
		rc = kwfile_route(dfd, name, false);
		if (rc)
			return rc;
		if (nr == NATIVE_NR(mkdirat) || x86_call(nr, mkdir))
			return filename_mkdirat(dfd, name, mode);
		if (nr == NATIVE_NR(mknodat) || x86_call(nr, mknod))
			return filename_mknodat(dfd, name, mode, a[at + 2]);
		if (at && (mode & ~AT_REMOVEDIR))
			return -EINVAL;
		if (at ? (mode & AT_REMOVEDIR) : x86_call(nr, rmdir))
			return filename_rmdir(dfd, name);
		return filename_unlinkat(dfd, name);
	}
#ifdef __x86_64__
	case NATIVE_NR(symlink):
#endif
	case NATIVE_NR(symlinkat): {
		bool at = nr == NATIVE_NR(symlinkat);
		int dfd = at ? a[1] : AT_FDCWD;
		const char *src = (const char *)a[0], *dst = (const char *)a[at + 1];
		int rc;

		if (!src || !dst)
			return -EFAULT;
		if (!*src || !*dst)
			return -ENOENT;
		CLASS(filename_kernel, from)(src);
		CLASS(filename_kernel, to)(dst);
		rc = kwfile_route(dfd, to, false);
		return rc ?: filename_symlinkat(from, dfd, to);
	}
#ifdef __x86_64__
	case NATIVE_NR(link):
	case NATIVE_NR(rename):
#endif
	case NATIVE_NR(linkat):
	case NATIVE_NR(renameat):
	case NATIVE_NR(renameat2): {
		bool at = !x86_call(nr, link) && !x86_call(nr, rename);
		bool link = nr == NATIVE_NR(linkat) || x86_call(nr, link);
		int oldfd = at ? a[0] : AT_FDCWD, newfd = at ? a[2] : AT_FDCWD;
		const char *src = (const char *)a[at], *dst = (const char *)a[at ? 3 : 1];
		unsigned int flags = nr == NATIVE_NR(linkat) || nr == NATIVE_NR(renameat2) ? a[4] : 0;
		bool empty = link && (flags & AT_EMPTY_PATH);
		int rc;

		if (!dst || (!src && !empty))
			return -EFAULT;
		if (!*dst || (!empty && !*src))
			return -ENOENT;
		if (!link && ((flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) ||
			      ((flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)) &&
			       (flags & RENAME_EXCHANGE))))
			return -EINVAL;
		CLASS(filename_kernel_uflags, from)(src, link ? flags : 0);
		CLASS(filename_kernel, to)(dst);
		if (IS_ERR(from))
			return PTR_ERR(from);
		rc = kwfile_route(oldfd, from, false) ?: kwfile_route(newfd, to, false);
		if (rc)
			return rc;
		if (link)
			return filename_linkat(oldfd, from, newfd, to, flags);
		return filename_renameat2(oldfd, from, newfd, to, flags);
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
	switch (nr) {
#ifdef __x86_64__
	case NATIVE_NR(readlink):
		if ((int)a[2] > PATH_MAX)
			a[2] = PATH_MAX;
		fallthrough;
	case NATIVE_NR(stat):
	case NATIVE_NR(lstat):
		out = 1;
		fallthrough;
	case NATIVE_NR(access):
	case NATIVE_NR(chmod):
	case NATIVE_NR(chown):
	case NATIVE_NR(lchown):
	case NATIVE_NR(mkdir):
	case NATIVE_NR(mknod):
	case NATIVE_NR(rmdir):
	case NATIVE_NR(unlink):
		first = 0;
		break;
	case NATIVE_NR(rename):
	case NATIVE_NR(link):
	case NATIVE_NR(symlink):
		first = 0;
		second = 1;
		break;
#endif
	case NATIVE_NR(newfstatat):
		first = 1;
		break;
	case NATIVE_NR(statx):
		first = 1;
		out = 4;
		len = sizeof(struct statx);
		break;
	case NATIVE_NR(statfs):
	case NATIVE_NR(fstatfs):
		if (nr == NATIVE_NR(statfs))
			first = 0;
		out = 1;
		len = sizeof(struct statfs);
		break;
	case NATIVE_NR(getcwd):
		a[1] = min_t(u32, a[1], PATH_MAX);
		out = 0;
		break;
	case NATIVE_NR(readlinkat):
		first = 1;
		if ((int)a[3] > PATH_MAX)
			a[3] = PATH_MAX;
		break;
	case NATIVE_NR(chdir):
	case NATIVE_NR(truncate):
	case NATIVE_NR(umount2):
		first = 0;
		break;
	case NATIVE_NR(symlinkat):
		first = 0;
		second = 2;
		break;
	case NATIVE_NR(linkat):
	case NATIVE_NR(renameat):
	case NATIVE_NR(renameat2):
		first = 1;
		second = 3;
		break;
	case NATIVE_NR(faccessat):
		a[3] = 0;
		first = 1;
		break;
	case NATIVE_NR(fchmodat):
		a[3] = 0;
		first = 1;
		break;
	case NATIVE_NR(faccessat2):
	case NATIVE_NR(fchmodat2):
	case NATIVE_NR(fchownat):
	case NATIVE_NR(mkdirat):
	case NATIVE_NR(mknodat):
	case NATIVE_NR(unlinkat):
	case NATIVE_NR(utimensat):
		first = 1;
		break;
	case NATIVE_NR(fchdir):
	case NATIVE_NR(fchmod):
	case NATIVE_NR(fchown):
	case NATIVE_NR(umask):
		break;
	default:
		return -EOPNOTSUPP;
	}

	if (first >= 0)
		ret = native_name(req, slot, &a[first], 0);
	if (!ret && second >= 0)
		ret = native_name(req, slot, &a[second], 1);
	if (!ret && nr == NATIVE_NR(utimensat) && a[2]) {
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
	if (nr == NATIVE_NR(newfstatat) || x86_call(nr, stat) || x86_call(nr, lstat))
		return native_stat_output(resp, slot, &st, out);
	if (nr == NATIVE_NR(getcwd) || nr == NATIVE_NR(readlinkat) || x86_call(nr, readlink)) {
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
