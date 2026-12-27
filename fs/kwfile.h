/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _FS_KWFILE_H
#define _FS_KWFILE_H

#include <linux/fs.h>

int kwfile_fionread(struct file *file, int *value);

#ifdef CONFIG_KW_NATIVE
#include <linux/sched.h>

u64 kwfile_native_token(struct file *file);
u64 kwfile_host_token(struct file *file);
int kwfile_resolve_exec(struct file *source, u64 *token);
bool kwfile_mount(const struct path *path);
const struct path *kwfile_root(struct file *file);
int kwfile_resolve(struct filename *name, const struct path *root, const char **path,
		   bool follow, char **expanded);
int kwfile_ensure_mountpoint(const char *path, const char *dev_name, unsigned long flags);
void kwfile_submount_add(struct dentry *dentry);
void kwfile_submount_del(struct dentry *dentry);
struct dentry *kwfile_submount_match(struct super_block *sb, struct file *base,
				     const char *path, const char **rest,
				     bool *had_slash, bool *is_dir);
int kwfile_stub_relpath(struct dentry *dentry, char *buf, size_t size);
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
long kwfile_getcwd_kernel(char *buf, unsigned long size, struct file *dir,
			  const char *prefix);
int kwfile_route(int dfd, struct filename *name, bool in_root);
int kwfile_symlink(struct filename *name, const char *text);
int kwfile_mkfifo(struct filename *name, umode_t mode);
int kwfile_mkdir(struct filename *name, umode_t mode);
int kwfile_unlink(struct filename *name, int flags);
int kwfile_rename(struct filename *old, struct filename *new, unsigned int flags);
int kwfile_link(struct filename *old, struct filename *new, int flags);
bool kwfile_is_host(struct file *file);
int kwfile_chdir(struct filename *name, struct file *dir);
int kwfile_stat(struct filename *name, struct file *file, int flags, struct kstat *stat);
struct kstatfs;
int kwfile_statfs(struct filename *name, struct file *file, struct kstatfs *st);
int kwfile_chmod(struct filename *name, struct file *file, umode_t mode, int flags);
int kwfile_chown(struct filename *name, struct file *file, uid_t user, gid_t group,
		 int flags);
int kwfile_utimens(struct filename *name, struct file *file,
		   const struct timespec64 *times, int flags);
int kwfile_readlink(struct filename *name, char __user *buf, int size);
int kwfile_readlink_kernel(struct filename *name, char *buf, int size);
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

#endif
