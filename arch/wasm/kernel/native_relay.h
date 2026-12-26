/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_RELAY_H
#define WASM_NATIVE_RELAY_H

#include <linux/file.h>
#include <linux/proc_fs.h>

extern int kwfile_resolve_exec(struct file *source, u64 *token);

static bool relay_is_ukn_ioctl(u32 cmd)
{
	return cmd == UKN_CREATE;
}

static bool relay_is_control_file(struct file *file)
{
	return file && file->f_inode && file->f_path.dentry &&
	       file->f_path.dentry->d_parent == file->f_path.mnt->mnt_root &&
	       !strcmp(file->f_path.dentry->d_name.name, "unkernel") &&
	       file->f_inode->i_sb->s_magic == PROC_SUPER_MAGIC;
}

static long relay_control_ioctl(struct file *file, unsigned int cmd,
				unsigned long arg)
{
	return -ENOTTY;
}

static const struct proc_ops relay_control_ops = {
	.proc_ioctl = relay_control_ioctl,
};

/* Validate Guest /proc/unkernel permissions and delegate a direct Host
 * session_fops FD via UKN_DELEGATE_SESSION.
 */
static long native_relay_ioctl(struct native_task *n, struct ukn_request *req,
			       struct ukn_response *resp, struct ukn_slot *slot,
			       unsigned int fd, u32 cmd)
{
	struct ukn_config cfg = slot->config;
	struct file *file;
	long new_fd;

	if (cmd != UKN_CREATE)
		return -ENOTTY;
	{
		CLASS(fd, ref)(fd);
		struct file *f;

		if (fd_empty(ref))
			return -EBADF;
		f = fd_file(ref);
		if (!relay_is_control_file(f))
			return -ENOTTY;
		if ((f->f_mode & (FMODE_READ | FMODE_WRITE)) !=
		    (FMODE_READ | FMODE_WRITE))
			return -EPERM;
		if (inode_permission(file_mnt_idmap(f), file_inode(f),
				     MAY_READ | MAY_WRITE))
			return -EPERM;
	}
	if (cfg.version != UKN_VERSION || cfg.reserved ||
	    !cfg.task_limit || cfg.task_limit > UKN_MAX_TASKS ||
	    !cfg.queue_limit || cfg.queue_limit > cfg.task_limit)
		return -EINVAL;

	file = native_runtime_file_alloc();
	if (IS_ERR(file))
		return PTR_ERR(file);
	guard(mutex)(&n->runtime->lock);
	new_fd = native_reserve_reported_fd(n, req, UKN_DELEGATE_SESSION, O_CLOEXEC);
	if (new_fd < 0) {
		fput(file);
		return new_fd;
	}
	fd_install(new_fd, file);
	return new_fd;
}

/* Validate a nested Unkernel's executable placeholder FD against this
 * Guest's :rx mount policy and submit UKN_EXEC_RESOLVE to our Runtime.
 */
static void native_resolve_exec(struct native_task *n,
				const struct ukn_request *req)
{
	struct ukn_exec exec = {
		.slot = n->slot,
		.generation = n->generation,
		.kind = UKN_EXEC_RESOLVE,
		.replace = {
			.task = req->task,
			.id = req->id,
			.arch = NATIVE_APP_ARCH,
		},
	};
	struct file *file;
	u64 token = 0;
	int err = 0;

	file = fget(req->nr);
	if (!file) {
		err = -EBADF;
	} else {
		err = kwfile_resolve_exec(file, &token);
		fput(file);
	}
	if (err)
		exec.replace.nr = (u32)(-err);
	else
		exec.token = token;
	if (uk_native_host(UK_YIELD_NATIVE_EXEC,
			   uk_ptr_to_gpa(&exec, sizeof(exec)),
			   sizeof(exec), 0))
		do_exit(125 << 8);
}

static unsigned int relay_uid;
static unsigned int relay_gid;
static unsigned int relay_mode = 0600;

static int __init relay_setup_uid(char *str)
{
	return kstrtouint(str, 0, &relay_uid) == 0;
}
__setup("unkernel.uid=", relay_setup_uid);

static int __init relay_setup_gid(char *str)
{
	return kstrtouint(str, 0, &relay_gid) == 0;
}
__setup("unkernel.gid=", relay_setup_gid);

static int __init relay_setup_mode(char *str)
{
	unsigned int val;

	if (kstrtouint(str, 0, &val) == 0 && (val & ~0666U) == 0 &&
	    (val & 0600U) == 0600U)
		relay_mode = val;
	return 1;
}
__setup("unkernel.mode=", relay_setup_mode);

static int __init native_relay_init(void)
{
	struct proc_dir_entry *entry;
	kuid_t kuid = make_kuid(&init_user_ns, relay_uid);
	kgid_t kgid = make_kgid(&init_user_ns, relay_gid);
	umode_t mode = 0600;

	if (!uid_valid(kuid))
		kuid = GLOBAL_ROOT_UID;
	if (!gid_valid(kgid))
		kgid = GLOBAL_ROOT_GID;
	if ((relay_mode & ~0666U) == 0 && (relay_mode & 0600U) == 0600U)
		mode = relay_mode;
	entry = proc_create("unkernel", mode, NULL, &relay_control_ops);
	if (!entry)
		return -ENOMEM;
	proc_set_user(entry, kuid, kgid);
	return 0;
}

#endif
