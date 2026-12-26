/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _FS_KWFILE_H
#define _FS_KWFILE_H

#include <linux/fs.h>

#ifdef CONFIG_KW_NATIVE
#include <linux/sched.h>

u64 kwfile_native_token(struct file *file);
int kwfile_resolve_exec(struct file *source, u64 *token);
bool kwfile_mount(const struct path *path);
const struct path *kwfile_root(struct file *file);
int kwfile_resolve(struct filename *name, const struct path *root, const char **path,
		   bool follow, char **expanded);
struct open_flags;
struct file *kwfile_openat(int dfd, struct filename *name, const struct open_flags *op,
			   const struct open_how *how, bool exec);

/* The host never follows a link. Only a walk which hit one needs to
 * examine components. A second ELOOP is final (cycle or replacement).
 */
static inline bool kwfile_retry(struct filename *name, long error)
{
	if (error != -ELOOP || name->kw_links)
		return false;
	name->kw_links = true;
	return true;
}
void kwfile_set_pwd(struct fs_struct *fs, const struct path *path, struct file *dir);
long kwfile_getcwd(char __user *buf, unsigned long size, struct file *dir,
		   const char *prefix);
int kwfile_route(int dfd, struct filename *name, bool in_root);
int kwfile_symlink(struct filename *name, const char *text);
int kwfile_mkdir(struct filename *name, umode_t mode);
int kwfile_unlink(struct filename *name, int flags);
int kwfile_rename(struct filename *old, struct filename *new, unsigned int flags);
bool kwfile_is_host(struct file *file);
int kwfile_chdir(struct filename *name, struct file *dir);
int kwfile_stat(struct filename *name, struct file *file, int flags, struct kstat *stat);
int kwfile_chmod(struct filename *name, struct file *file, umode_t mode, int flags);
int kwfile_chown(struct filename *name, struct file *file, uid_t user, gid_t group,
		 int flags);
int kwfile_readlink(struct filename *name, char __user *buf, int size);
int kwfile_truncate(struct filename *name, struct file *file, loff_t length);
int kwfile_access(struct filename *name, int mode, int flags);
#else
static inline int kwfile_route(int dfd, struct filename *name, bool in_root)
{
	return 0;
}

static inline bool kwfile_is_host(struct file *file)
{
	return false;
}
#endif

static inline int kwfile_reject(int dfd, struct filename *name)
{
	int rc = kwfile_route(dfd, name, false);

#ifdef CONFIG_KW_NATIVE
	if (rc >= 0 && name) {
		name->kw_active = false;
		if (name->kw_dir && kwfile_is_host(name->kw_dir))
			return -EOPNOTSUPP;
	}
#endif
	return rc > 0 ? -EOPNOTSUPP : rc;
}

#endif
