// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */

#include <linux/anon_inodes.h>
#include <linux/completion.h>
#include <linux/ctype.h>
#include <linux/falloc.h>
#include <linux/file.h>
#include <linux/fs_struct.h>
#include <linux/fs_context.h>
#include "mount.h"
#include <linux/hashtable.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/kwipc.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/binfmts.h>
#include <linux/reboot.h>
#include <linux/refcount.h>
#include <linux/rhashtable.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <uapi/linux/mount.h>
#include <linux/rculist.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/workqueue.h>
#include <linux/xxhash.h>
#include <asm/native.h>
#include <uk_runtime_abi.h>
#include "internal.h"
#include "kwfile.h"

/* Only the submitting task touches user memory. Delivery consumes the
 * table reference, even when it runs before SUBMIT returns on another CPU.
 */
struct kwfile_wait {
	struct hlist_node link;
	refcount_t refs;
	struct completion done;
	void *io;	/* READ/WRITE/READDIR payload owned by this waiter */
	struct uk_file_completion reply;
	u64 id;
	size_t capacity;
	bool async_close;
	u8 data[];
};

static DEFINE_SPINLOCK(kwfile_lock);
static DEFINE_HASHTABLE(kwfile_pending, 6);
static DECLARE_WAIT_QUEUE_HEAD(kwfile_space);
static atomic64_t kwfile_epoch = ATOMIC64_INIT(0);
static u64 kwfile_id;
static int kwfile_status __ro_after_init = -EOPNOTSUPP;
static bool kwfile_stopping;

static struct uk_file_ring kwfile_ring __aligned(64);

static void kwfile_put(struct kwfile_wait *w)
{
	if (refcount_dec_and_test(&w->refs)) {
		kfree(w->io);
		kfree(w);
	}
}

static struct kwfile_wait *kwfile_take(u64 id)
{
	struct kwfile_wait *w;

	spin_lock(&kwfile_lock);
	hash_for_each_possible(kwfile_pending, w, link, id) {
		if (w->id == id) {
			hash_del(&w->link);
			spin_unlock(&kwfile_lock);
			return w;
		}
	}
	spin_unlock(&kwfile_lock);
	return NULL;
}

static void kwfile_wake_submitters(void)
{
	atomic64_inc(&kwfile_epoch);
	wake_up_all(&kwfile_space);
}

static void kwfile_deliver(const struct uk_file_record *record)
{
	const struct uk_file_completion *r = &record->reply;
	struct kwfile_wait *w = kwfile_take(r->request_id);

	if (!w)
		return;
	if (r->data_len > sizeof(record->data) || r->data_len > w->capacity ||
	    (r->data_len && (w->io || r->result < 0))) {
		w->reply.result = -EIO;
	} else {
		w->reply = *r;
		memcpy(w->data, record->data, r->data_len);
	}
	complete(&w->done);
	kwfile_put(w);
}

/* Socket and FIFO events use the file IRQ. Only the guest owns wait
 * queues, signal delivery and timeouts. Never sleep in a host callback.
 */
static DEFINE_HASHTABLE(kwipc_active, 6);
static DEFINE_SPINLOCK(kwipc_lock);
static atomic_t kwipc_count = ATOMIC_INIT(0);

void kwipc_publish(struct kwipc *ipc, u64 token, wait_queue_head_t *wait)
{
	ipc->token = token;
	ipc->wait = wait;
	spin_lock(&kwipc_lock);
	hash_add(kwipc_active, &ipc->link, token);
	atomic_inc(&kwipc_count);
	spin_unlock(&kwipc_lock);
}

void kwipc_close(struct kwipc *ipc)
{
	if (!ipc->token)
		return;
	spin_lock(&kwipc_lock);
	hash_del(&ipc->link);
	atomic_dec(&kwipc_count);
	spin_unlock(&kwipc_lock);
	kwipc_call(ipc->token, UK_IPC_CLOSE, 0, 0, NULL, 0);
	ipc->token = 0;
}

static void kwipc_wake(void)
{
	u64 keys[32];
	struct kwipc *ipc;
	int n;

	if (!atomic_read(&kwipc_count))
		return;
	do {
		n = kwipc_call(0, UK_IPC_DRAIN, 0, 0, keys, sizeof(keys));
		if (n <= 0 || n > ARRAY_SIZE(keys))
			return;
		spin_lock(&kwipc_lock);
		for (int i = 0; i < n; i++) {
			hash_for_each_possible(kwipc_active, ipc, link, keys[i]) {
				if (ipc->token == keys[i]) {
					wake_up_interruptible_all(ipc->wait);
					break;
				}
			}
		}
		spin_unlock(&kwipc_lock);
		cond_resched();
	} while (n == ARRAY_SIZE(keys));
}

int kwipc_wait(struct kwipc *ipc, __poll_t mask, long *timeout)
{
	long left;

	if (!*timeout)
		return -EAGAIN;
	left = wait_event_interruptible_timeout(*ipc->wait,
		kwipc_poll(ipc) & (mask | EPOLLERR | EPOLLHUP), *timeout);
	if (left < 0)
		return left;
	*timeout = left;
	return left ? 0 : -EAGAIN;
}

/* One consumer, bounded batches. Never take an open file description's
 * offset or directory lock from this work item.
 */
static void kwfile_process(struct work_struct *work)
{
	struct uk_ring_state *state = &kwfile_ring.state;
	u32 head = READ_ONCE(state->head);
	u32 tail = uk_ring_tail(state);

	kwipc_wake();
	if (WARN_ON_ONCE(tail - head > UK_RING_CAPACITY))
		return;
	while (head != tail) {
		kwfile_deliver(&kwfile_ring.entries[head % UK_RING_CAPACITY]);
		head++;
	}
	if (uk_ring_release(state, head) && !READ_ONCE(kwfile_stopping)) {
		struct uk_host_file_req req = { .action = UK_FILE_RING };

		uk_host_file(&req);
	}
	kwfile_wake_submitters();
	if (uk_ring_tail(state) != head && !READ_ONCE(kwfile_stopping))
		schedule_work(work);
}

static DECLARE_WORK(kwfile_work, kwfile_process);

static irqreturn_t kwfile_irq(int irq, void *data)
{
	if (!READ_ONCE(kwfile_stopping))
		schedule_work(&kwfile_work);
	return IRQ_HANDLED;
}

static int kwfile_submit(struct uk_host_file_req *req, struct kwfile_wait *w)
{
	struct uk_host_file_req cancel = { .action = UK_FILE_CANCEL };
	s64 epoch;
	int rc;

	if (kwfile_status)
		return kwfile_status;
	init_completion(&w->done);
	spin_lock(&kwfile_lock);
	if (kwfile_stopping || kwfile_id == U64_MAX) {
		spin_unlock(&kwfile_lock);
		return -ESHUTDOWN;
	}
	w->id = ++kwfile_id;
	refcount_inc(&w->refs);
	hash_add(kwfile_pending, &w->link, w->id);
	spin_unlock(&kwfile_lock);

	if (w->io)
		req->data_gpa = uk_ptr_to_gpa(w->io, req->len);
	req->action = UK_FILE_SUBMIT;
	req->request_id = w->id;
	for (;;) {
		epoch = atomic64_read(&kwfile_epoch);
		if (READ_ONCE(kwfile_stopping)) {
			rc = -ESHUTDOWN;
			break;
		}
		rc = uk_host_file(req);
		if (rc != -EAGAIN)
			break;
		rc = wait_event_interruptible(kwfile_space,
				atomic64_read(&kwfile_epoch) != epoch);
		if (rc)
			break;
	}
	if (rc)
		goto unpublish;

	if (req->op == UK_HOST_FILE_OP_CLOSE) {
		/* A close has its own reserved queue slot and is never
		 * canceled. The table holds the remaining reference when
		 * task exit or cwd replacement cannot wait.
		 */
		if (!w->async_close)
			wait_for_completion_killable(&w->done);
		return 0;
	}
	if (wait_for_completion_interruptible(&w->done)) {
		cancel.request_id = w->id;
		if (!uk_host_file(&cancel)) {
			kwfile_wake_submitters();
			rc = -ERESTARTSYS;
			goto unpublish;
		}
		/* Already running or delivered: do not replay side effects. */
		wait_for_completion(&w->done);
	}
	return 0;

unpublish:
	if (kwfile_take(w->id))
		kwfile_put(w);
	return rc;
}

struct kwfile {
	struct kwipc fifo;
	wait_queue_head_t fifo_wait;
	struct path root;
	bool writer, at_root, read_only, typed_links, native_exec;
	struct file *source;	/* execveat(AT_EMPTY_PATH) borrows its token */
	u64 token;
	struct kwfile_wait *close;
	struct kwfile_wait *batch;
	size_t cursor;
	bool pos_unknown;
};

static const struct file_operations kwfifo_ops;
static const struct file_operations kwfile_ops;
static int kwfile_modify(struct uk_host_file_req *req, struct filename *name,
			 struct file *file);
static int kwfile_modify_reply(struct uk_host_file_req *req, struct filename *name,
			       struct file *file, struct uk_file_completion *reply);
static const struct file_operations kwfile_dir_ops;

bool kwfile_is_host(struct file *file)
{
	return file->f_op == &kwfile_ops || file->f_op == &kwfile_dir_ops ||
	       file->f_op == &kwfifo_ops;
}

static u64 kwfile_token(struct file *file)
{
	return ((struct kwfile *)file->private_data)->token;
}

u64 kwfile_native_token(struct file *file)
{
	struct kwfile *kf = file->private_data;

	return file->f_op == &kwfile_ops && kf->native_exec ? kf->token : 0;
}

u64 kwfile_host_token(struct file *file)
{
	struct kwfile *kf = file->private_data;

	return file->f_op == &kwfile_ops ? kf->token : 0;
}

struct kwfile_submount {
	struct list_head list;
	struct rcu_head rcu;
	struct dentry *dentry;
	size_t len;
	bool is_dir;
	bool virtual_only;
	char relpath[];
};

struct kwfile_stub_ref {
	struct list_head list;
	struct dentry *dentry;
};

struct kwfile_sb_info {
	struct file *root_file;
	spinlock_t lock;
	struct list_head submounts;
	struct list_head stubs;
	bool has_nested_submount;
};

static inline struct kwfile_sb_info *kwfile_sbi(struct super_block *sb)
{
	return sb->s_fs_info;
}

static struct file_system_type kwfilefs;

bool kwfile_mount(const struct path *path)
{
	return path->mnt->mnt_sb->s_type == &kwfilefs;
}

const struct path *kwfile_root(struct file *file)
{
	return &((struct kwfile *)file->private_data)->root;
}

/* Pin explicit dirfds once, including across RCU retries. The walk itself
 * selects a mount. Empty names operate directly on the original fd.
 */
int kwfile_route(int dfd, struct filename *name, bool in_root)
{
	if (!uk_host_file_enabled() || !name)
		return 0;
	if (IS_ERR(name))
		return PTR_ERR(name);
	name->kw_active = true;
	if (dfd == AT_FDCWD || (!in_root && name->name[0] == '/'))
		return 0;
	if (!name->kw_start)
		name->kw_start = fget_raw(dfd);
	if (name->kw_start && !name->kw_dir)
		name->kw_dir = get_file(name->kw_start);
	if (!name->kw_dir)
		return -EBADF;
	if (!kwfile_is_host(name->kw_dir))
		return 0;
	if (!*name->name)
		return 1;
	if (name->kw_dir->f_op != &kwfile_dir_ops)
		return -ENOTDIR;
	return in_root ? -EOPNOTSUPP : 0;
}

static void kwfile_target(struct uk_host_file_target *t,
			  struct filename *name, struct file *file)
{
	const char *path = name ? name->kw_path : NULL;

	if (name)
		file = name->kw_dir;
	if (!path) {
		t->target_kind = UK_HOST_FILE_TARGET_TOKEN;
		t->token = kwfile_token(file);
		return;
	}
	t->target_kind = UK_HOST_FILE_TARGET_PATH;
	t->dir_token = kwfile_token(file);
	t->path_len = strlen(path);
	t->path_gpa = uk_ptr_to_gpa(path, t->path_len);
}

static struct kwfile_wait *kwfile_alloc(size_t capacity)
{
	struct kwfile_wait *w = kzalloc(struct_size(w, data, capacity), GFP_KERNEL);

	if (w) {
		refcount_set(&w->refs, 1);
		w->capacity = capacity;
	}
	return w;
}

static long kwfile_call(struct uk_host_file_req *req, struct uk_file_completion *reply)
{
	struct kwfile_wait *w = kwfile_alloc(0);
	long rc;

	if (!w)
		return -ENOMEM;
	rc = kwfile_submit(req, w);
	if (!rc) {
		if (reply)
			*reply = w->reply;
		rc = w->reply.result;
	}
	kwfile_put(w);
	return rc;
}

/* The file's f_pos_lock serializes iteration and seeks, including dup
 * and fork. A short user buffer must leave the first unreported entry
 * in the open description even though the host has read past it.
 */
static void kwfile_discard_batch(struct kwfile *kf)
{
	if (kf->batch) {
		kwfile_put(kf->batch);
		kf->batch = NULL;
		kf->cursor = 0;
	}
}

static void kwfile_free(struct kwfile *kf)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_CLOSE,
		.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN,
		.target[0].token = kf->token,
	};

	kwipc_close(&kf->fifo);
	kwfile_discard_batch(kf);
	if (kf->source) {
		fput(kf->source);
	} else if (kf->token) {
		if ((current->flags & (PF_EXITING | PF_KTHREAD)) || fatal_signal_pending(current))
			kf->close->async_close = true;
		kwfile_submit(&req, kf->close);
	}
	if (kf->close)
		kwfile_put(kf->close);
	if (kf->writer)
		mnt_drop_write(kf->root.mnt);
	if (kf->root.mnt)
		path_put(&kf->root);
	kfree(kf);
}

static int kwfile_release(struct inode *inode, struct file *file)
{
	kwfile_free(file->private_data);
	return 0;
}

/* Anonymous device numbers belong to this kernel. Each volume has its
 * own inode namespace, shared by stat, fstat and directory enumeration.
 */
struct kwfile_volume {
	struct hlist_node node;
	u64 id;
	dev_t dev;
};

struct kwfile_key {
	u64 volume, ino;
};

struct kwfile_id {
	struct rhash_head node;
	struct kwfile_key key;
	u64 lo, hi;
};

static DEFINE_MUTEX(kwfile_id_lock);
static DEFINE_HASHTABLE(kwfile_volumes, 6);
static struct rhashtable kwfile_ids;
static const struct rhashtable_params kwfile_id_params = {
	.head_offset = offsetof(struct kwfile_id, node),
	.key_offset = offsetof(struct kwfile_id, key),
	.key_len = sizeof(struct kwfile_key),
};
static bool kwfile_ids_ready;

static int kwfile_device(u64 id, dev_t *dev)
{
	struct kwfile_volume *v;
	int rc;

	hash_for_each_possible(kwfile_volumes, v, node, id) {
		if (v->id == id) {
			*dev = v->dev;
			return 0;
		}
	}
	v = kmalloc_obj(*v);
	if (!v)
		return -ENOMEM;
	rc = get_anon_bdev(&v->dev);
	if (rc) {
		kfree(v);
		return rc;
	}
	v->id = id;
	hash_add(kwfile_volumes, &v->node, id);
	*dev = v->dev;
	return 0;
}

/* Reserve the upper half for Windows IDs that cannot pass through. Key
 * the table by the candidate inode so a single lookup can also detect a
 * collision. Entries live until shutdown, so a probe chain never has holes.
 */
static int kwfile_wide_ino(u64 volume, u64 lo, u64 hi, u64 *ino)
{
	const u64 first = xxh64(&lo, sizeof(lo), hi) | BIT_ULL(63);
	struct kwfile_key key = { volume, first };
	struct kwfile_id *id;
	int rc;

	if (!kwfile_ids_ready) {
		rc = rhashtable_init(&kwfile_ids, &kwfile_id_params);
		if (rc)
			return rc;
		kwfile_ids_ready = true;
	}
	for (;;) {
		id = rhashtable_lookup_fast(&kwfile_ids, &key, kwfile_id_params);
		if (!id)
			break;
		if (id->lo == lo && id->hi == hi) {
			*ino = key.ino;
			return 0;
		}
		key.ino = (key.ino + 1) | BIT_ULL(63);
		if (key.ino == first)
			return -EOVERFLOW;
	}

	id = kmalloc_obj(*id);
	if (!id)
		return -ENOMEM;
	id->key = key;
	id->lo = lo;
	id->hi = hi;
	rc = rhashtable_insert_fast(&kwfile_ids, &id->node, kwfile_id_params);
	if (rc) {
		kfree(id);
		return rc;
	}
	*ino = key.ino;
	return 0;
}

static int kwfile_identity(u64 volume, u64 lo, u64 hi, dev_t *dev, u64 *ino)
{
	int rc;

	guard(mutex)(&kwfile_id_lock);
	if (READ_ONCE(kwfile_stopping))
		return -ESHUTDOWN;
	rc = kwfile_device(volume, dev);
	if (rc)
		return rc;
	if (uk_host_wide_ino()) {
		if (hi || !lo || (lo & BIT_ULL(63)))
			return kwfile_wide_ino(volume, lo, hi, ino);
	} else if (hi) {
		return -EOVERFLOW;
	}
	*ino = lo;
	return 0;
}

static void kwfile_free_id(void *ptr, void *arg)
{
	kfree(ptr);
}

static void kwfile_free_ids(void)
{
	struct kwfile_volume *v;
	struct hlist_node *tmp;
	int bucket;

	guard(mutex)(&kwfile_id_lock);
	if (kwfile_ids_ready)
		rhashtable_free_and_destroy(&kwfile_ids, kwfile_free_id, NULL);
	hash_for_each_safe(kwfile_volumes, bucket, tmp, v, node) {
		hash_del(&v->node);
		free_anon_bdev(v->dev);
		kfree(v);
	}
}

static int kwfile_fill_stat(struct kstat *stat, const struct uk_file_stat *s)
{
	static_assert(UK_FILE_STAT_BASIC == STATX_BASIC_STATS);
	static_assert(UK_FILE_STAT_BTIME == STATX_BTIME);
	memset(stat, 0, sizeof(*stat));
	if ((s->mask & ~STATX_BTIME) != STATX_BASIC_STATS ||
	    (!S_ISREG(s->mode) && !S_ISDIR(s->mode) && !S_ISLNK(s->mode) &&
	     !S_ISSOCK(s->mode) && !S_ISFIFO(s->mode)))
		return -EIO;
	if (s->mode > U16_MAX || s->size > MAX_LFS_FILESIZE || s->blocks > S64_MAX ||
	    s->blksize > INT_MAX || s->atime_nsec >= NSEC_PER_SEC ||
	    s->mtime_nsec >= NSEC_PER_SEC || s->ctime_nsec >= NSEC_PER_SEC ||
	    s->btime_nsec >= NSEC_PER_SEC)
		return -EOVERFLOW;
	stat->uid = make_kuid(&init_user_ns, s->uid);
	stat->gid = make_kgid(&init_user_ns, s->gid);
	if (!uid_valid(stat->uid) || !gid_valid(stat->gid))
		return -EOVERFLOW;
	stat->result_mask = s->mask;
	stat->mode = s->mode;
	stat->nlink = s->nlink;
	stat->size = s->size;
	stat->blocks = s->blocks;
	stat->blksize = s->blksize;
	stat->atime = (struct timespec64){ s->atime, s->atime_nsec };
	stat->mtime = (struct timespec64){ s->mtime, s->mtime_nsec };
	stat->ctime = (struct timespec64){ s->ctime, s->ctime_nsec };
	if (s->mask & STATX_BTIME)
		stat->btime = (struct timespec64){ s->btime, s->btime_nsec };
	return kwfile_identity(s->dev, s->ino_lo, s->ino_hi, &stat->dev, &stat->ino);
}

static int kwfile_do_stat(struct filename *name, struct file *file, u64 token,
			  int flags, struct kstat *stat)
{
	struct uk_file_stat attrs;
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_STAT,
		.flags = (flags & AT_SYMLINK_NOFOLLOW) ? UK_FILE_NOFOLLOW : 0,
		.len = sizeof(attrs),
	};
	struct kwfile_wait *w = kwfile_alloc(req.len);
	long rc;

	if (token) {
		req.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN;
		req.target[0].token = token;
	} else {
		kwfile_target(req.target, name, file);
	}
	if (!w)
		return -ENOMEM;
	rc = kwfile_submit(&req, w);
	if (!rc) {
		rc = w->reply.result;
		if (rc >= 0) {
			if (rc || w->reply.data_len != sizeof(attrs)) {
				rc = -EIO;
			} else {
				memcpy(&attrs, w->data, sizeof(attrs));
				rc = kwfile_fill_stat(stat, &attrs);
			}
		}
	}
	kwfile_put(w);
	return rc;
}

int kwfile_stat(struct filename *name, struct file *file, int flags, struct kstat *stat)
{
	return kwfile_do_stat(name, file, 0, flags, stat);
}

int kwfile_fionread(struct file *file, int *value)
{
	struct kstat st;
	int rc;

	if (file->f_op == &kwfifo_ops) {
		struct kwfile *kf = file->private_data;

		rc = kwipc_call(kf->fifo.token, UK_IPC_INQ, 0, 0, NULL, 0);
		if (rc < 0)
			return rc;
		*value = rc;
		return 0;
	}
	if (file->f_op != &kwfile_ops)
		return -ENOTTY;
	rc = kwfile_stat(NULL, file, 0, &st);
	if (rc)
		return rc;
	*value = st.size - file->f_pos;
	return 0;
}

/* Native images may store every file under a single host uid. Use the
 * mapped guest attributes when checking a guest identity. The host still
 * enforces its own access rules and the export's read-only flag.
 */
static int kwfile_mode_access(const struct kstat *st, int mask)
{
	umode_t bits = st->mode;

	if (uid_eq(current_fsuid(), st->uid))
		bits >>= 6;
	else if (in_group_p(st->gid))
		bits >>= 3;
	return (bits & mask) == mask ? 0 : -EACCES;
}

static int kwfile_permission(struct filename *name, struct file *file, int flags,
			     int mask)
{
	struct kstat st;
	int rc;

	if (capable(CAP_DAC_OVERRIDE))
		return 0;
	rc = kwfile_stat(name, file, flags, &st);
	return rc ?: kwfile_mode_access(&st, mask);
}

static int kwfile_parent_write(struct filename *name, bool remove)
{
	const char *slash;
	struct filename parent = { .kw_dir = name->kw_dir };
	char *path __free(kfree) = NULL;
	bool override = capable(CAP_DAC_OVERRIDE);
	struct kstat st;
	int rc;

	if (override && (!remove || capable(CAP_FOWNER)))
		return 0;
	/* A trailing slash still names the leaf being created. */
	slash = name->kw_path + strlen(name->kw_path);
	while (slash > name->kw_path && slash[-1] == '/')
		slash--;
	while (slash > name->kw_path && slash[-1] != '/')
		slash--;
	if (slash > name->kw_path) {
		path = kstrndup(name->kw_path, slash - name->kw_path - 1, GFP_KERNEL);
		if (!path)
			return -ENOMEM;
		parent.kw_path = path;
	}
	rc = kwfile_stat(&parent, NULL, 0, &st);
	if (!rc && !override)
		rc = kwfile_mode_access(&st, MAY_WRITE | MAY_EXEC);
	if (rc || !remove || !(st.mode & S_ISVTX) ||
	    uid_eq(current_fsuid(), st.uid) || capable(CAP_FOWNER))
		return rc;

	/* The backing uid can be the same for every guest user. Test the
	 * mapped owner of the directory entry, including a rename victim.
	 */
	rc = kwfile_stat(name, NULL, AT_SYMLINK_NOFOLLOW, &st);
	if (rc)
		return rc == -ENOENT ? 0 : rc;
	return uid_eq(current_fsuid(), st.uid) ? 0 : -EPERM;
}

int kwfile_chmod(struct filename *name, struct file *file, umode_t mode, int flags)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_CHMOD,
		.flags = (flags & AT_SYMLINK_NOFOLLOW) ? UK_FILE_NOFOLLOW : 0,
		.mode = mode & S_IALLUGO,
	};
	if (!capable(CAP_FOWNER)) {
		struct kstat st;
		int rc = kwfile_stat(name, file, flags, &st);

		if (rc)
			return rc;
		if (!uid_eq(current_fsuid(), st.uid))
			return -EPERM;
	}

	kwfile_target(req.target, name, file);

	return kwfile_modify(&req, name, file);
}

int kwfile_chown(struct filename *name, struct file *file, uid_t user, gid_t group,
		 int flags)
{
	kuid_t uid = make_kuid(current_user_ns(), user);
	kgid_t gid = make_kgid(current_user_ns(), group);
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_CHOWN,
		.flags = (flags & AT_SYMLINK_NOFOLLOW) ? UK_FILE_NOFOLLOW : 0,
		.uid = from_kuid(&init_user_ns, uid),
		.gid = from_kgid(&init_user_ns, gid),
	};
	kwfile_target(req.target, name, file);

	/* Only an explicit -1 can leave the corresponding field unchanged. */
	if ((user != (uid_t)-1 && !uid_valid(uid)) ||
	    (group != (gid_t)-1 && !gid_valid(gid)))
		return -EINVAL;
	if (!capable(CAP_CHOWN)) {
		struct kstat st;
		int rc = kwfile_stat(name, file, flags, &st);

		if (rc)
			return rc;
		if (!uid_eq(current_fsuid(), st.uid) ||
		    (uid_valid(uid) && !uid_eq(uid, st.uid)) ||
		    (gid_valid(gid) && !in_group_p(gid)))
			return -EPERM;
	}
	return kwfile_modify(&req, name, file);
}

int kwfile_statfs(struct filename *name, struct file *file, struct kstatfs *st)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_STATFS,
		.len = sizeof(struct uk_file_statfs),
	};
	struct kwfile_wait *w;
	struct uk_file_statfs s;
	struct file *target_file = name ? name->kw_dir : file;
	long rc;

	if (name && name->kw_path) {
		struct kstat check;

		rc = kwfile_stat(name, NULL, 0, &check);
		if (rc)
			return rc;
	}
	if (!target_file || !kwfile_is_host(target_file))
		return -EINVAL;
	w = kwfile_alloc(sizeof(s));
	if (!w)
		return -ENOMEM;
	req.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN;
	req.target[0].token = kwfile_token(target_file);
	rc = kwfile_submit(&req, w);
	if (!rc) {
		rc = w->reply.result;
		if (rc >= 0) {
			if (rc || w->reply.data_len != sizeof(s)) {
				rc = -EIO;
			} else {
				memcpy(&s, w->data, sizeof(s));
				memset(st, 0, sizeof(*st));
				st->f_type = s.type ?: 0x4b574653;
				st->f_bsize = s.bsize ?: 4096;
				st->f_blocks = s.blocks;
				st->f_bfree = s.bfree;
				st->f_bavail = s.bavail;
				st->f_files = s.files;
				st->f_ffree = s.ffree;
				st->f_namelen = s.namelen ?: NAME_MAX;
				st->f_frsize = s.frsize ?: st->f_bsize;
				st->f_flags = s.flags;
				rc = 0;
			}
		}
	}
	kwfile_put(w);
	return rc;
}

int kwfile_utimens(struct filename *name, struct file *file,
		   const struct timespec64 *times, int flags)
{
	struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_UTIMENS };
	struct uk_file_utimens *ut;
	int rc;

	if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH))
		return -EINVAL;
	if (flags & AT_SYMLINK_NOFOLLOW)
		req.flags |= UK_FILE_NOFOLLOW;
	ut = kmalloc(sizeof(*ut), GFP_KERNEL);
	if (!ut)
		return -ENOMEM;
	if (!times) {
		ut->atime_sec = 0;
		ut->atime_nsec = UK_FILE_UTIME_NOW;
		ut->mtime_sec = 0;
		ut->mtime_nsec = UK_FILE_UTIME_NOW;
	} else {
		ut->atime_sec = times[0].tv_sec;
		ut->atime_nsec = times[0].tv_nsec == UTIME_NOW ? UK_FILE_UTIME_NOW :
				 times[0].tv_nsec == UTIME_OMIT ? UK_FILE_UTIME_OMIT :
				 (u64)times[0].tv_nsec;
		ut->mtime_sec = times[1].tv_sec;
		ut->mtime_nsec = times[1].tv_nsec == UTIME_NOW ? UK_FILE_UTIME_NOW :
				 times[1].tv_nsec == UTIME_OMIT ? UK_FILE_UTIME_OMIT :
				 (u64)times[1].tv_nsec;
	}
	req.len = sizeof(*ut);
	req.data_gpa = uk_ptr_to_gpa(ut, sizeof(*ut));
	kwfile_target(req.target, name, file);
	rc = kwfile_modify(&req, name, file);
	kfree(ut);
	return rc;
}

/*
 * A host view needs one contiguous allocation. Try the requested length
 * first, then drop one page order at a time without reclaim for large
 * buffers. An append must fit in a single host write.
 */
static struct kwfile_wait *kwfile_alloc_io(size_t *len, bool append)
{
	size_t size = min_t(size_t, *len, KMALLOC_MAX_SIZE);
	struct kwfile_wait *w;

	if (append && size != *len)
		return NULL;
	w = kwfile_alloc(0);
	if (!w)
		return NULL;
	for (;;) {
		gfp_t flags = size > PAGE_SIZE ? GFP_NOWAIT | __GFP_NOWARN : GFP_KERNEL;

		w->io = kmalloc(size, flags);
		if (w->io) {
			*len = size;
			return w;
		}
		if (append || size <= PAGE_SIZE)
			break;
		size = rounddown_pow_of_two(size - 1);
	}
	kwfile_put(w);
	return NULL;
}

static ssize_t kwfile_read_data(struct uk_host_file_req *req, struct kwfile_wait *w)
{
	long rc = kwfile_submit(req, w);

	if (rc)
		return rc;
	rc = w->reply.result;
	if (rc >= 0 && (rc > req->len || (!w->io && rc != w->reply.data_len)))
		return -EIO;
	return rc;
}

int kwfile_readlink_kernel(struct filename *name, char *buf, int size)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_READLINK,
		.len = min_t(int, size, UK_FILE_MAX_PATH),
	};
	ssize_t rc;

	/* We never open a symlink itself (O_PATH | O_NOFOLLOW is unsupported). */
	if (!name->name[0])
		return -ENOENT;
	kwfile_target(req.target, name, NULL);
	struct kwfile_wait *w = kwfile_alloc(req.len);

	if (!w)
		return -ENOMEM;
	rc = kwfile_read_data(&req, w);
	if (rc > 0)
		memcpy(buf, w->data, rc);
	kwfile_put(w);
	return rc;
}

int kwfile_readlink(struct filename *name, char __user *buf, int size)
{
	char *page = __getname();
	int rc;

	if (!page)
		return -ENOMEM;
	rc = kwfile_readlink_kernel(name, page, size);
	if (rc > 0 && copy_to_user(buf, page, rc))
		rc = -EFAULT;
	__putname(page);
	return rc;
}

static ssize_t kwfile_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_READ,
		.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN,
		.target[0].token = kwfile_token(iocb->ki_filp),
	};
	struct kwfile_wait *w;
	size_t len = iov_iter_count(to);
	ssize_t done = 0, rc = 0;

	if (!is_sync_kiocb(iocb) ||
	    (!user_backed_iter(to) && !iov_iter_is_kvec(to) && !iov_iter_is_bvec(to)) ||
	    (iocb->ki_flags & (IOCB_NOWAIT | IOCB_DIRECT)))
		return -EOPNOTSUPP;
	if (!len)
		return 0;
	if (iocb->private && ((struct kwfile *)iocb->ki_filp->private_data)->pos_unknown)
		return -EIO;
	w = kwfile_alloc_io(&len, false);
	if (!w)
		return -ENOMEM;
	while (iov_iter_count(to)) {
		size_t copied;

		req.offset = iocb->ki_pos;
		req.len = min(len, iov_iter_count(to));
		rc = kwfile_read_data(&req, w);
		copied = rc > 0 ? copy_to_iter(w->io, rc, to) : 0;
		iocb->ki_pos += copied;
		done += copied;
		if (rc <= 0)
			break;
		if (copied != rc) {
			rc = -EFAULT;
			break;
		}
		if (copied < req.len || signal_pending(current))
			break;
	}
	kwfile_put(w);
	return done ?: rc;
}

static void kwfile_sigxfsz(void)
{
#ifdef CONFIG_KW_NATIVE
	uk_native_self_signal(SIGXFSZ);
#else
	send_sig(SIGXFSZ, current, 0);
#endif
}

/* Each accepted submission owns its input until completion. An append
 * is always one host write, including the entire vector.
 */
static ssize_t kwfile_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct kwfile *kf = iocb->ki_filp->private_data;
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_WRITE,
		.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN,
		.target[0].token = kf->token,
	};
	bool append = iocb->ki_flags & IOCB_APPEND;
	size_t len = iov_iter_count(from);
	struct iov_iter original = *from;
	size_t original_len = len;
	loff_t allowed = len;
	ssize_t done = 0, rc = 0;
	struct kwfile_wait *w;

	if (!len)
		return 0;
	if (!is_sync_kiocb(iocb) ||
	    (!user_backed_iter(from) && !iov_iter_is_kvec(from) && !iov_iter_is_bvec(from)) ||
	    (iocb->ki_flags & (IOCB_NOWAIT | IOCB_DIRECT | IOCB_ATOMIC)))
		return -EOPNOTSUPP;
	if (append) {
		req.flags |= UK_FILE_APPEND;
		if (iocb->private)
			req.flags |= UK_FILE_UPDATE_POS;
	} else if (iocb->private && kf->pos_unknown) {
		return -EIO;
	}
	if (iocb->ki_flags & IOCB_SYNC)
		req.flags |= UK_FILE_SYNC;
	if (iocb->ki_flags & IOCB_DSYNC)
		req.flags |= UK_FILE_DSYNC;
	if (!append) {
		rc = generic_write_check_limits(iocb->ki_filp, iocb->ki_pos, &allowed);
		if (rc)
			return rc;
		iov_iter_truncate(from, allowed);
		len = allowed;
	}
	{
		loff_t limit = rlimit(RLIMIT_FSIZE);

		if (limit != RLIM_INFINITY) {
			req.limit = limit;
			req.flags |= UK_FILE_LIMIT;
		}
	}
	if (append && (req.flags & UK_FILE_LIMIT)) {
		struct kstat stat;

		/* Match the VFS error priority when EOF already reached the limit.
		 * The Host still repeats the check against the actual append. */
		rc = kwfile_stat(NULL, iocb->ki_filp, 0, &stat);
		if (rc)
			return rc;
		if ((u64)stat.size >= req.limit) {
			kwfile_sigxfsz();
			return -EFBIG;
		}
		len = min_t(u64, len, req.limit - (u64)stat.size);
		iov_iter_truncate(from, len);
	}
	w = kwfile_alloc_io(&len, append);
	if (!w)
		return -ENOMEM;
	while (iov_iter_count(from)) {
		size_t want = min(len, iov_iter_count(from));
		size_t copied = copy_from_iter(w->io, want, from);

		if (!copied) {
			rc = -EFAULT;
			break;
		}
		req.offset = iocb->ki_pos;
		req.len = copied;
		req.input_len = copied == want ? original_len : copied;
		rc = kwfile_submit(&req, w);
		if (!rc)
			rc = w->reply.result;
		if (append && (w->reply.flags & UK_FILE_RETRY_INPUT)) {
			size_t retry_len;

			if (rc != -EAGAIN || done || !(req.flags & UK_FILE_LIMIT) ||
			    w->reply.end_offset >= req.limit) {
				rc = -EIO;
			} else {
				retry_len = min_t(u64, original_len,
						  req.limit - w->reply.end_offset);
				if (retry_len <= len) {
					rc = -EIO;
				} else {
					kwfile_put(w);
					*from = original;
					len = retry_len;
					iov_iter_truncate(from, len);
					w = kwfile_alloc_io(&len, true);
					if (!w)
						return -ENOMEM;
					continue;
				}
			}
		}
		if (rc == -EFBIG && (w->reply.flags & UK_FILE_LIMIT_EXCEEDED))
			kwfile_sigxfsz();
		if (rc > (ssize_t)copied)
			rc = -EIO;
		if (rc <= 0) {
			iov_iter_revert(from, copied);
			break;
		}
		iov_iter_revert(from, copied - rc);
		done += rc;
		if (!append) {
			iocb->ki_pos += rc;
		} else if (iocb->private) {
			/* Never replay a successful append on a position error. */
			kf->pos_unknown = (w->reply.flags & UK_FILE_END_UNKNOWN) ||
				w->reply.end_offset > MAX_LFS_FILESIZE ||
				w->reply.end_offset < rc;
			iocb->ki_pos = kf->pos_unknown ? 0 : w->reply.end_offset;
		}
		if (append || rc < want || signal_pending(current))
			break;
	}
	kwfile_put(w);
	return done ?: rc;
}

static int kwfile_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_FSYNC,
		.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN,
		.target[0].token = kwfile_token(file),
		.flags = datasync ? UK_FILE_DSYNC : 0,
	};

	return kwfile_call(&req, NULL);
}

int kwfile_truncate(struct filename *name, struct file *file, loff_t length)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_TRUNCATE,
		.offset = length,
	};
	loff_t limit = rlimit(RLIMIT_FSIZE);
	struct uk_file_completion reply = {0};
	int rc;

	kwfile_target(req.target, name, file);
	if (length < 0 || (file && !(file->f_mode & FMODE_WRITE)))
		return -EINVAL;
	if (limit != RLIM_INFINITY) {
		req.limit = limit;
		req.flags |= UK_FILE_LIMIT;
	}
	rc = kwfile_modify_reply(&req, name, file, &reply);
	if (rc == -EFBIG && (reply.flags & UK_FILE_LIMIT_EXCEEDED))
		kwfile_sigxfsz();
	return rc;
}

/* vfs_fallocate has checked FMODE_WRITE, the range and its sum, and
 * already holds file_start_write(). Only submit a writable open token.
 */
static long kwfile_fallocate(struct file *file, int mode, loff_t offset, loff_t len)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_FALLOCATE,
		.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN,
		.target[0].token = kwfile_token(file),
		.offset = offset,
		.input_len = len,
	};
	struct uk_file_completion reply = {};
	unsigned long limit = rlimit(RLIMIT_FSIZE);
	long rc;

	if (__mnt_is_readonly(kwfile_root(file)->mnt))
		return -EROFS;
	if (mode == (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)) {
		req.flags = UK_FILE_PUNCH_HOLE;
	} else if (mode) {
		return -EOPNOTSUPP;
	} else if (limit != RLIM_INFINITY) {
		req.flags = UK_FILE_LIMIT;
		req.limit = limit;
	}
	rc = kwfile_call(&req, &reply);
	if (rc == -EFBIG && (reply.flags & UK_FILE_LIMIT_EXCEEDED))
		kwfile_sigxfsz();
	return rc;
}

static loff_t kwfile_seek(struct file *file, loff_t off, int whence)
{
	struct kwfile *kf = file->private_data;
	struct kstat stat;
	loff_t pos;
	int rc;

	if (whence == SEEK_CUR && kf->pos_unknown)
		return -EIO;
	if (whence == SEEK_END) {
		rc = kwfile_stat(NULL, file, 0, &stat);
		if (rc)
			return rc;
		if (check_add_overflow(off, stat.size, &off))
			return -EINVAL;
		whence = SEEK_SET;
	}
	if (whence != SEEK_SET && whence != SEEK_CUR)
		return -EOPNOTSUPP;
	pos = generic_file_llseek_size(file, off, whence, MAX_LFS_FILESIZE, 0);
	if (pos >= 0 && whence == SEEK_SET)
		kf->pos_unknown = false;
	return pos;
}

static ssize_t kwfile_dir_read(struct kiocb *iocb, struct iov_iter *to)
{
	return -EISDIR;
}

static loff_t kwfile_dir_seek(struct file *file, loff_t off, int whence)
{
	loff_t pos;

	if (whence != SEEK_SET && whence != SEEK_CUR)
		return -EINVAL;
	pos = generic_file_llseek_size(file, off, whence, MAX_LFS_FILESIZE, 0);
	if (pos >= 0 && (whence != SEEK_CUR || off))
		kwfile_discard_batch(file->private_data);
	return pos;
}

static int kwfile_fetch_dir(struct kwfile *kf, loff_t pos, int count)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_READDIR,
		.target[0].target_kind = UK_HOST_FILE_TARGET_TOKEN,
		.target[0].token = kf->token,
		.offset = pos,
	};
	/* count is a hint. Even a one-entry caller needs room for a
	 * complete host record. Keep leftovers until the next call.
	 */
	size_t len = max_t(int, count, UK_FILE_DIR_MIN);
	struct kwfile_wait *w = kwfile_alloc_io(&len, false);
	ssize_t rc;

	if (!w)
		return -ENOMEM;
	req.len = len;
	rc = kwfile_read_data(&req, w);
	if (rc > 0)
		kf->batch = w;
	else
		kwfile_put(w);
	return rc;
}

static int kwfile_iterate(struct file *file, struct dir_context *ctx)
{
	struct kwfile *kf = file->private_data;
	bool emitted = false;

	for (;;) {
		struct uk_file_dirent entry;
		const char *name;
		size_t left, size;
		dev_t dev;
		u64 ino;
		int rc;

		if (!kf->batch) {
			if (emitted && (!ctx->count || signal_pending(current)))
				return 0;
			if (ctx->pos < (1LL << 60)) {
				rc = kwfile_fetch_dir(kf, ctx->pos, ctx->count);
				if (rc < 0)
					return rc;
				if (rc == 0) {
					if (!kf->at_root || !kf->root.mnt)
						return 0;
					ctx->pos = (1LL << 60);
				}
			}
			if (ctx->pos >= (1LL << 60)) {
				struct kwfile_sb_info *sbi = kwfile_sbi(kf->root.mnt->mnt_sb);
				struct kwfile_submount *sm;
				s64 idx = ctx->pos - (1LL << 60), cur = 0;

				rcu_read_lock();
				list_for_each_entry_rcu(sm, &sbi->submounts, list) {
					char vname[NAME_MAX + 1];
					size_t vlen;
					unsigned char vtype;
					u64 vino;

					if (!sm->virtual_only || strchr(sm->relpath, '/'))
						continue;
					if (cur++ < idx)
						continue;
					vlen = min_t(size_t, sm->len, NAME_MAX);
					memcpy(vname, sm->relpath, vlen);
					vname[vlen] = '\0';
					vtype = sm->is_dir ? DT_DIR : DT_REG;
					vino = d_inode(sm->dentry)->i_ino;
					rcu_read_unlock();
					if (!dir_emit(ctx, vname, vlen, vino, vtype))
						return 0;
					ctx->pos = (1LL << 60) + cur;
					emitted = true;
					rcu_read_lock();
				}
				rcu_read_unlock();
				return 0;
			}
		}

		left = kf->batch->reply.result - kf->cursor;
		if (left < sizeof(entry))
			return -EIO;
		name = kf->batch->io + kf->cursor;
		memcpy(&entry, name, sizeof(entry));
		name += sizeof(entry);
		size = ALIGN(sizeof(entry) + entry.name_len, 8);
		if (!entry.name_len || size > left || entry.type > S_DT_MASK ||
		    entry.cookie > S64_MAX || entry.cookie != (u64)ctx->pos + 1 ||
		    memchr(name, '/', entry.name_len) || memchr(name, 0, entry.name_len))
			return -EIO;

		rc = kwfile_identity(entry.dev, entry.ino_lo, entry.ino_hi, &dev, &ino);
		if (rc)
			return rc;
		/* At the mount root ".." belongs to the guest parent. */
		if (kf->at_root && entry.name_len == 2 && !memcmp(name, "..", 2)) {
			struct path up = kf->root;

			path_get(&up);
			if (follow_up(&up)) {
				struct dentry *parent = dget_parent(up.dentry);

				ino = d_inode(parent)->i_ino;
				dput(parent);
			}
			path_put(&up);
		}
		if (!dir_emit(ctx, name, entry.name_len, ino, entry.type))
			return 0;
		emitted = true;
		ctx->pos = entry.cookie;
		kf->cursor += size;
		if (size == left)
			kwfile_discard_batch(kf);
	}
}

/* ELF PT_LOAD and dynamic loaders only need private mappings. Let the
 * normal file fault and COW paths do the work. The page cache is
 * read-only; writes always go to the host.
 */
static int kwfile_read_folio(struct file *file, struct folio *folio)
{
	loff_t pos = folio_pos(folio);
	loff_t size = i_size_read(folio->mapping->host);
	size_t len = folio_size(folio), done = 0;
	int error = 0;

	if (!file || pos >= size) {
		error = -EIO;
		goto out;
	}
	len = min_t(loff_t, len, size - pos);
	while (done < len) {
		ssize_t n = kernel_read(file, folio_address(folio) + done, len - done, &pos);

		if (n <= 0) {
			error = n ?: -EIO;
			goto out;
		}
		done += n;
	}
	if (done < folio_size(folio))
		folio_zero_segment(folio, done, folio_size(folio));
	flush_dcache_folio(folio);
	folio_mark_uptodate(folio);
out:
	folio_unlock(folio);
	return error;
}

static const struct address_space_operations kwfile_aops = {
	.read_folio = kwfile_read_folio,
};

static int kwfile_mmap_prepare(struct vm_area_desc *desc)
{
	struct kstat st;
	int rc;

	if (vma_flags_test(&desc->vma_flags, VMA_MAYSHARE_BIT))
		return -ENODEV;
	rc = kwfile_stat(NULL, desc->file, 0, &st);
	if (rc)
		return rc;
	if (!S_ISREG(st.mode))
		return -ENODEV;
	/* All opens (including hard links) share an inode for locking. A
	 * native MAP_SHARED store can bypass this cache entirely. Refault
	 * clean pages on a new private mapping, preserving private COW.
	 */
	if (READ_ONCE(desc->file->f_mapping->nrpages))
		truncate_inode_pages(desc->file->f_mapping, 0);
	i_size_write(file_inode(desc->file), st.size);
	return generic_file_mmap_prepare(desc);
}

/* Linux FIFO open handshakes must not occupy a file worker. The host
 * opens O_NONBLOCK and tee() probes a new reader without consuming data.
 */
static int kwfifo_attach(struct kwfile *kf, int flags)
{
	s64 token = kwipc_call(kf->token, UK_IPC_FIFO, 0, 0, NULL, 0);
	int rc;

	if (token < 0)
		return token;
	init_waitqueue_head(&kf->fifo_wait);
	kwipc_publish(&kf->fifo, token, &kf->fifo_wait);
	if ((flags & (O_ACCMODE | O_NONBLOCK | O_PATH)) != O_RDONLY)
		return 0;
	for (;;) {
		rc = kwipc_call(token, UK_IPC_WRITER, 0, 0, NULL, 0);
		if (rc)
			return rc < 0 ? rc : 0;
		schedule_timeout_interruptible(1);
		if (signal_pending(current))
			return -ERESTARTSYS;
	}
}

static __poll_t kwfifo_poll(struct file *file, poll_table *pt)
{
	struct kwfile *kf = file->private_data;

	poll_wait(file, &kf->fifo_wait, pt);
	return kwipc_poll(&kf->fifo);
}

static ssize_t kwfifo_io(struct kiocb *iocb, struct iov_iter *iter)
{
	struct file *file = iocb->ki_filp;
	struct kwfile *kf = file->private_data;
	bool write = iov_iter_rw(iter) == WRITE;
	size_t len = min_t(size_t, iov_iter_count(iter), 65536);
	long timeo = file->f_flags & O_NONBLOCK ? 0 : MAX_SCHEDULE_TIMEOUT;
	char *buf __free(kfree) = NULL;
	ssize_t rc;

	if (!len)
		return 0;
	buf = kmalloc(len, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	if (write && !copy_from_iter_full(buf, len, iter))
		return -EFAULT;
	for (;;) {
		rc = kwipc_call(kf->fifo.token, write ? UK_IPC_SEND : UK_IPC_RECV,
				 0, 0, buf, len);
		if (rc != -EAGAIN)
			break;
		rc = kwipc_wait(&kf->fifo, write ? EPOLLOUT : EPOLLIN, &timeo);
		if (rc)
			break;
	}
	if (rc == -EPIPE)
		send_sig(SIGPIPE, current, 0);
	if (write)
		iov_iter_revert(iter, len - max_t(ssize_t, rc, 0));
	else if (rc > 0)
		rc = copy_to_iter(buf, rc, iter) ?: -EFAULT;
	return rc;
}

static const struct file_operations kwfifo_ops = {
	.release = kwfile_release,
	.read_iter = kwfifo_io,
	.write_iter = kwfifo_io,
	.poll = kwfifo_poll,
	.splice_read = copy_splice_read,
	.splice_write = iter_file_splice_write,
};

static const struct file_operations kwfile_ops = {
	.mmap_prepare = kwfile_mmap_prepare,
	.release = kwfile_release,
	.fsync = kwfile_fsync,
	.read_iter = kwfile_read_iter,
	.splice_read = copy_splice_read,
	.splice_write = iter_file_splice_write,
	.write_iter = kwfile_write_iter,
	.fallocate = kwfile_fallocate,
	.llseek = kwfile_seek,
};

static const struct file_operations kwfile_dir_ops = {
	.release = kwfile_release,
	.fsync = kwfile_fsync,
	.read_iter = kwfile_dir_read,
	.llseek = kwfile_dir_seek,
	.iterate_shared = kwfile_iterate,
};

/* d_path() is used by /proc/self/exe and thus by $ORIGIN. The name
 * stored on the disconnected dentry is a guest path, never a host path.
 */
static char *kwfile_dname(struct dentry *dentry, char *buf, int size)
{
	int len = dentry->d_name.len + 1;

	if (len > size)
		return ERR_PTR(-ENAMETOOLONG);
	return memcpy(buf + size - len, dentry->d_name.name, len);
}

static const struct dentry_operations kwfile_dops = {
	.d_dname = kwfile_dname,
};

/* POSIX record locks are keyed by inode, including when a process
 * reopens the file through a hard link. Share that identity inside this
 * mount only. Keep the token and file position per open description.
 */
static int kwfile_test_inode(struct inode *inode, void *opaque)
{
	struct kstat *st = opaque;

	return inode->i_ino == st->ino && (unsigned long)inode->i_private == st->dev;
}

static int kwfile_set_inode(struct inode *inode, void *opaque)
{
	struct kstat *st = opaque;

	inode->i_ino = st->ino;
	inode->i_private = (void *)(unsigned long)st->dev;
	return 0;
}

static struct inode *kwfile_reg_inode(struct super_block *sb, u64 token)
{
	struct inode *inode;
	struct kstat st;
	int rc = kwfile_do_stat(NULL, NULL, token, 0, &st);

	if (rc)
		return ERR_PTR(rc);
	inode = iget5_locked(sb, st.ino, kwfile_test_inode, kwfile_set_inode, &st);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (inode_state_read_once(inode) & I_NEW) {
		inode->i_mode = st.mode;
		inode->i_uid = st.uid;
		inode->i_gid = st.gid;
		i_size_write(inode, st.size);
		inode->i_flags |= S_NOATIME | S_PRIVATE;
		inode->i_mapping->a_ops = &kwfile_aops;
		simple_inode_init_ts(inode);
		clear_nlink(inode);
		unlock_new_inode(inode);
	}
	return inode;
}

static struct file *kwfile_description(struct kwfile *kf, struct vfsmount *mnt,
				       int flags, const char *label, u64 reg_token)
{
	struct inode *inode;
	struct file *file;

	if (!mnt)
		return anon_inode_create_getfile("[kwfile]", &kwfile_ops, kf, flags, NULL);
	if (reg_token) {
		inode = kwfile_reg_inode(mnt->mnt_sb, reg_token);
		if (IS_ERR(inode) && PTR_ERR(inode) != -EOPNOTSUPP)
			return ERR_CAST(inode);
	} else {
		inode = NULL;
	}
	/* Providers without stat cannot supply a stable lock identity. */
	if (IS_ERR_OR_NULL(inode)) {
		inode = new_inode_pseudo(mnt->mnt_sb);
		if (!inode)
			return ERR_PTR(-ENOMEM);
		inode->i_ino = get_next_ino();
		inode->i_mode = S_IFREG | 0600;
		inode->i_flags |= S_NOATIME | S_PRIVATE;
		inode->i_mapping->a_ops = &kwfile_aops;
		simple_inode_init_ts(inode);
		clear_nlink(inode);
	}
	file = alloc_file_pseudo(inode, mnt, label ?: "[kwfile]", flags, &kwfile_ops);
	if (IS_ERR(file)) {
		iput(inode);
		return file;
	}
	file->f_path.dentry->d_op = &kwfile_dops;
	file->private_data = kf;
	return file;
}

/* Reserve the close request before acquiring a host token. */
static struct file *kwfile_acquire(struct uk_host_file_req *req, int flags,
				   struct vfsmount *mnt, const char *label)
{
	struct uk_file_completion reply;
	struct kwfile *kf;
	struct file *file;
	long rc;

	kf = kzalloc_obj(*kf);
	if (!kf)
		return ERR_PTR(-ENOMEM);
	kf->close = kwfile_alloc(0);
	if (!kf->close) {
		kfree(kf);
		return ERR_PTR(-ENOMEM);
	}
	kf->close->async_close = req->op == UK_HOST_FILE_OP_CHDIR ||
				 req->target[0].target_kind == UK_HOST_FILE_TARGET_EXPORT;
	rc = kwfile_call(req, &reply);
	if (rc < 0)
		goto fail;
	kf->token = reply.token;
	kf->at_root = reply.flags & UK_FILE_AT_ROOT;
	kf->read_only = reply.flags & UK_FILE_READ_ONLY;
	kf->typed_links = reply.flags & UK_FILE_TYPED_LINK;
	kf->native_exec = reply.flags & UK_FILE_NATIVE_EXEC;
	if (rc || !kf->token ||
	    ((flags & O_DIRECTORY) && !(reply.flags & UK_FILE_DIRECTORY))) {
		rc = -EIO;
		goto fail;
	}
	/* Only a normal open of a regular file has a lock identity.
	 * Exec descriptions remain private even when borrowing an fd.
	 */
	file = kwfile_description(kf, mnt, flags, label,
				  label || (reply.flags & UK_FILE_DIRECTORY) ? 0 : kf->token);
	if (IS_ERR(file)) {
		rc = PTR_ERR(file);
		goto fail;
	}
	if (S_ISFIFO(file_inode(file)->i_mode)) {
		rc = kwfifo_attach(kf, flags);
		if (rc) {
			fput(file);
			return ERR_PTR(rc);
		}
		replace_fops(file, &kwfifo_ops);
		stream_open(file_inode(file), file);
	} else if (reply.flags & UK_FILE_DIRECTORY)
		replace_fops(file, &kwfile_dir_ops);
	else
		file->f_mode |= FMODE_PREAD | FMODE_PWRITE;
	file->f_flags = flags & ~(O_CLOEXEC | O_CREAT | O_TRUNC | O_EXCL | O_NOCTTY);
	if (!(file->f_mode & FMODE_STREAM))
		file->f_mode |= FMODE_ATOMIC_POS;
	file->f_iocb_flags = iocb_flags(file);
	return file;
fail:
	kwfile_free(kf);
	return ERR_PTR(rc);
}

/* Read one candidate relative to the pinned directory. A missing
 * final name may be a create. Only the real operation decides that.
 */
static int kwfile_expand(struct file *base, const char *p, const char *end,
			 char **expanded)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_READLINK,
		.len = UK_FILE_MAX_PATH,
		.target[0].target_kind = UK_HOST_FILE_TARGET_PATH,
		.target[0].dir_token = kwfile_token(base),
		.target[0].path_len = end - p,
		.target[0].path_gpa = uk_ptr_to_gpa(p, end - p),
	};
	struct kwfile_wait *w = kwfile_alloc(req.len);
	const char *leaf = end;
	char *s;
	size_t prefix, tail;
	long n;
	int rc = 0;

	if (!w)
		return -ENOMEM;
	n = kwfile_read_data(&req, w);
	if (n == -EINVAL || n == -ENOENT)
		goto out;
	if (n <= 0 || memchr(w->data, 0, n)) {
		rc = n < 0 ? n : -EIO;
		goto out;
	}
	while (leaf > p && leaf[-1] != '/')
		leaf--;
	prefix = w->data[0] == '/' ? 0 : leaf - p;
	tail = strlen(end);
	if (prefix + n + tail >= PATH_MAX) {
		rc = -ENAMETOOLONG;
		goto out;
	}
	s = kmalloc(prefix + n + tail + 1, GFP_KERNEL);
	if (!s) {
		rc = -ENOMEM;
		goto out;
	}
	memcpy(s, p, prefix);
	memcpy(s + prefix, w->data, n);
	memcpy(s + prefix + n, end, tail + 1);
	*expanded = s;
out:
	kwfile_put(w);
	return rc;
}

/* A single host uid can traverse directories which are private in
 * the image. Check search permission on each guest directory before
 * looking up the next component. The host never follows symlinks.
 */
static int kwfile_search(struct file *base, const char *p, const char *q)
{
	char *path __free(kfree) = NULL;
	struct filename dir = { .kw_dir = base };

	if (capable(CAP_DAC_OVERRIDE))
		return 0;
	while (q > p && q[-1] == '/')
		q--;
	if (q > p) {
		path = kstrndup(p, q - p, GFP_KERNEL);
		if (!path)
			return -ENOMEM;
		dir.kw_path = path;
	}
	return kwfile_permission(&dir, NULL, 0, MAY_EXEC);
}

int kwfile_resolve(struct filename *name, const struct path *root, const char **path,
		   bool follow, char **expanded)
{
	struct kwfile_sb_info *sbi = kwfile_sbi(root->mnt->mnt_sb);
	struct file *base = name->kw_dir;
	const char *p = *path, *q;

	if (!base || !kwfile_is_host(base)) {
		if (base)
			fput(base);
		base = get_file(sbi->root_file);
		name->kw_dir = base;
	}
scan:
	for (q = p; *q;) {
		const char *end = strchrnul(q, '/');
		/* A mount root is addressed as "." even for a plain stat. */
		int rc = q == p && !strcmp(p, ".") ? 0 : kwfile_search(base, p, q);

		if (kwfile_retry(name, rc))
			goto scan;
		if (rc)
			return rc;
		if (end - q == 2 && q[0] == '.' && q[1] == '.') {
			struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_CHDIR };
			struct kwfile *kf = base->private_data;
			struct file *next;

			if (q == p && kf->at_root) {
				fput(base);
				name->kw_dir = NULL;
				*path = q;
				return 0;
			}
			if (q == p)
				q = end;
			req.target[0].target_kind = UK_HOST_FILE_TARGET_PATH;
			req.target[0].dir_token = kf->token;
			req.target[0].path_len = q - p;
			req.target[0].path_gpa = uk_ptr_to_gpa(p, q - p);
			next = kwfile_acquire(&req, O_RDONLY | O_DIRECTORY, NULL, NULL);
			if (IS_ERR(next)) {
				if (kwfile_retry(name, PTR_ERR(next)))
					goto scan;
				return PTR_ERR(next);
			}
			fput(base);
			name->kw_dir = base = next;
			while (*q == '/')
				q++;
			p = q;
			if (*p && (((struct kwfile *)base->private_data)->at_root ||
				   READ_ONCE(sbi->has_nested_submount))) {
				struct dentry *sub = kwfile_submount_match(root->mnt->mnt_sb, base, p,
									   NULL, NULL, NULL);
				if (sub) {
					dput(sub);
					*path = p;
					return 3;
				}
			}
		} else {
			if (name->kw_links && (*end || follow) &&
			    !(end - q == 1 && *q == '.')) {
				rc = kwfile_expand(base, p, end, expanded);

				if (rc || *expanded)
					return rc;
			}
			q = end;
			while (*q == '/')
				q++;
		}
	}
	name->kw_path = kstrdup(*p ? p : ".", GFP_KERNEL);
	if (!name->kw_path)
		return -ENOMEM;
	name->kw_root = *root;
	path_get(root);
	return 1;
}

static int kwfile_modify_reply(struct uk_host_file_req *req, struct filename *name,
			       struct file *file, struct uk_file_completion *reply)
{
	struct vfsmount *mnt = file ? kwfile_root(file)->mnt :
		(name->kw_root.mnt ?: kwfile_root(name->kw_dir)->mnt);
	int rc = mnt_want_write(mnt);

	if (rc)
		return rc;
	rc = kwfile_call(req, reply);
	mnt_drop_write(mnt);
	return rc;
}

static int kwfile_modify(struct uk_host_file_req *req, struct filename *name,
			 struct file *file)
{
	return kwfile_modify_reply(req, name, file, NULL);
}

static void kwfile_creation(struct uk_host_file_req *req, umode_t mode)
{
	req->mode = mode & S_IALLUGO & ~current_umask();
	req->uid = from_kuid(&init_user_ns, current_fsuid());
	req->gid = from_kgid(&init_user_ns, current_fsgid());
}

/* Route with the caller's cwd, symlinks, and nested guest mounts.
 * The original UNIX operations perform their own VFS lookup for local
 * addresses, including the missing final component of a bind.
 */
int kwipc_address(struct filename *name, bool bind)
{
	struct path path;
	int rc = kwfile_route(AT_FDCWD, name, false);

	if (rc)
		return rc;
	name->kw_links = true;
	rc = filename_lookup(AT_FDCWD, name, bind ? 0 : LOOKUP_FOLLOW, &path, NULL);
	if (!rc)
		path_put(&path);
	if (bind && rc == -ENOENT)
		return 0;
	return rc;
}

int kwipc_path(struct filename *name, struct uk_host_file_req *req)
{
	bool create = req->op == UK_IPC_BIND || req->op == UK_IPC_MKFIFO;
	int rc = create ? kwfile_parent_write(name, false) : kwfile_permission(name, NULL, 0, MAY_WRITE);

	if (rc)
		return rc;
	if (create) {
		rc = mnt_want_write(name->kw_root.mnt);
		if (rc)
			return rc;
		kwfile_creation(req, req->mode);
	}
	kwfile_target(req->target, name, NULL);
	req->action = UK_FILE_IPC;
	rc = uk_host_file(req);
	if (create)
		mnt_drop_write(name->kw_root.mnt);
	return rc;
}

int kwfile_mkfifo(struct filename *name, umode_t mode)
{
	struct uk_host_file_req req = { .op = UK_IPC_MKFIFO, .mode = mode };

	return kwipc_path(name, &req);
}

/* A typed link needs a guest lookup. Pin the actual link parent for both
 * the relative target walk and the final create. An absolute target still
 * starts at the guest root, even if it lives outside the export.
 */
static int kwfile_typed_link(struct filename *name, const char *text,
			     struct uk_host_file_req *req)
{
	CLASS(filename_kernel, target)(text);
	struct uk_host_file_req open = { .op = UK_HOST_FILE_OP_CHDIR };
	const char *slash = strrchr(name->kw_path, '/');
	const char *leaf = slash ? slash + 1 : name->kw_path;
	char dot[] = ".";
	const char *parent = slash ? name->kw_path : dot;
	struct kwfile *kf;
	struct file *dir;
	struct path path;
	struct kstat st;
	int rc;

	if (IS_ERR(target))
		return PTR_ERR(target);
	rc = kwfile_stat(name, NULL, AT_SYMLINK_NOFOLLOW, &st);
	if (rc != -ENOENT)
		return rc ?: -EEXIST;
	if (!*leaf)
		return -ENOENT;

	open.target[0].target_kind = UK_HOST_FILE_TARGET_PATH;
	open.target[0].dir_token = kwfile_token(name->kw_dir);
	open.target[0].path_len = slash ? slash - parent : 1;
	open.target[0].path_gpa = uk_ptr_to_gpa(parent, open.target[0].path_len);
	dir = kwfile_acquire(&open, O_RDONLY | O_DIRECTORY, NULL, NULL);
	if (IS_ERR(dir))
		return PTR_ERR(dir);
	kf = dir->private_data;
	kf->root = name->kw_root;
	path_get(&kf->root);

	/* path_init borrows kw_start instead of looking up a numeric fd. */
	target->kw_active = true;
	if (*text != '/')
		target->kw_start = get_file(dir);
retry:
	rc = filename_lookup(-1, target, LOOKUP_FOLLOW, &path, NULL);
	if (rc == 1) {
		rc = kwfile_stat(target, NULL, 0, &st);
		if (kwfile_retry(target, rc))
			goto retry;
		if (!rc && S_ISDIR(st.mode))
			req->flags |= UK_FILE_DIRECTORY;
	} else if (!rc) {
		if (d_is_dir(path.dentry))
			req->flags |= UK_FILE_DIRECTORY;
		path_put(&path);
	}
	if (!rc) {
		req->flags |= UK_FILE_TYPED_LINK;
		req->target[0].dir_token = kf->token;
		req->target[0].path_len = strlen(leaf);
		req->target[0].path_gpa = uk_ptr_to_gpa(leaf, strlen(leaf));
		rc = kwfile_modify(req, name, NULL);
	}
	fput(dir);
	return rc;
}

int kwfile_symlink(struct filename *name, const char *text)
{
	struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_SYMLINK };
	struct file *root = kwfile_sbi(name->kw_root.mnt->mnt_sb)->root_file;
	struct kwfile *kf = root->private_data;

	if (__mnt_is_readonly(name->kw_root.mnt))
		return -EROFS;
	int err = kwfile_parent_write(name, false);

	if (err)
		return err;
	kwfile_target(req.target, name, NULL);
	req.target[1].target_kind = UK_HOST_FILE_TARGET_LINK_TEXT;
	req.target[1].path_len = strlen(text);
	req.target[1].path_gpa = uk_ptr_to_gpa(text, strlen(text));
	if (kf->typed_links)
		return kwfile_typed_link(name, text, &req);
	return kwfile_modify(&req, name, NULL);
}

int kwfile_mkdir(struct filename *name, umode_t mode)
{
	struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_MKDIR };
	int err = kwfile_parent_write(name, false);

	if (err)
		return err;
	kwfile_target(req.target, name, NULL);

	kwfile_creation(&req, mode);
	return kwfile_modify(&req, name, NULL);
}

int kwfile_unlink(struct filename *name, int flags)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_UNLINK,
		.flags = (flags & AT_REMOVEDIR) ? UK_FILE_DIRECTORY : 0,
	};
	int err = kwfile_parent_write(name, true);

	if (err)
		return err;
	kwfile_target(req.target, name, NULL);

	return kwfile_modify(&req, name, NULL);
}

int kwfile_rename(struct filename *old, struct filename *new, unsigned int flags)
{
	struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_RENAME };

	if (flags & RENAME_WHITEOUT)
		return -EOPNOTSUPP;
	if (flags & RENAME_NOREPLACE)
		req.flags |= UK_FILE_NOREPLACE;
	if (flags & RENAME_EXCHANGE)
		req.flags |= UK_FILE_EXCHANGE;
	int err = kwfile_parent_write(old, true);

	if (!err)
		err = kwfile_parent_write(new, true);
	if (err)
		return err;
	kwfile_target(&req.target[0], old, NULL);
	kwfile_target(&req.target[1], new, NULL);
	return kwfile_modify(&req, old, NULL);
}

int kwfile_link(struct filename *old, struct filename *new, int flags)
{
	struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_LINK };

	if (flags & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH))
		return -EINVAL;
	if (!old->kw_path || !new->kw_path)
		return -EOPNOTSUPP;
	int err = kwfile_parent_write(new, false);

	if (err)
		return err;
	kwfile_target(&req.target[0], old, NULL);
	kwfile_target(&req.target[1], new, NULL);
	return kwfile_modify(&req, new, NULL);
}

static struct file *kwfile_open(struct filename *name, const struct open_how *how,
				const char *label)
{
	struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_OPEN };
	int flags = how->flags & ~O_NOATIME;

	/* O_PATH walks may leave O_DIRECTORY implicit. The host always
	 * rejects symlinks and special files before publishing a handle.
	 */
	if ((flags & O_PATH) && !uk_native_proxy_enabled())
		return ERR_PTR(-EOPNOTSUPP);
	if (how->resolve || (how->flags & ~O_NOATIME) & ~(u64)(O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW |
	    O_LARGEFILE | O_PATH | O_NOCTTY | O_NONBLOCK | O_APPEND | O_EXCL | O_SYNC |
	    O_ACCMODE | O_TRUNC | O_CREAT))
		return ERR_PTR(-EOPNOTSUPP);
	if ((flags & O_ACCMODE) == O_ACCMODE)
		return ERR_PTR(-EINVAL);
	if (flags & O_WRONLY)
		req.flags |= UK_FILE_WRITE;
	if (flags & O_RDWR)
		req.flags |= UK_FILE_RDWR;
	if (flags & O_TRUNC)
		req.flags |= UK_FILE_TRUNCATE;
	if (flags & O_CREAT) {
		req.op = UK_HOST_FILE_OP_CREATE;
		req.flags |= UK_FILE_CREATE;
		kwfile_creation(&req, how->mode);
	}
	if ((flags & O_SYNC) == __O_SYNC)
		flags |= O_DSYNC;
	if (flags & O_DIRECTORY)
		req.flags |= UK_FILE_DIRECTORY;
	if (flags & O_NOFOLLOW)
		req.flags |= UK_FILE_NOFOLLOW;
	if (flags & O_NONBLOCK)
		req.flags |= UK_FILE_NONBLOCK;
	if (flags & O_APPEND)
		req.flags |= UK_FILE_APPEND;
	if (flags & O_EXCL)
		req.flags |= UK_FILE_EXCL;
	if (flags & __O_SYNC)
		req.flags |= UK_FILE_SYNC;
	if (flags & O_DSYNC)
		req.flags |= UK_FILE_DSYNC;
	kwfile_target(req.target, name, NULL);

	bool writer = flags & (O_CREAT | O_TRUNC | O_WRONLY | O_RDWR);
	struct file *file;
	struct kwfile *kf;
	int rc;

	if (!(flags & O_PATH) && !label) {
		int mask = ACC_MODE(flags) | ((flags & O_TRUNC) ? MAY_WRITE : 0);

		rc = kwfile_permission(name, NULL, 0, mask);
		if (rc == -ENOENT && (flags & O_CREAT))
			rc = kwfile_parent_write(name, false);
		if (rc)
			return ERR_PTR(rc);
	}
	if (writer) {
		rc = mnt_want_write(name->kw_root.mnt);
		if (rc)
			return ERR_PTR(rc);
	}
	for (;;) {
		file = kwfile_acquire(&req, flags, name->kw_root.mnt, label);
		if (!IS_ERR(file) || PTR_ERR(file) != -ENXIO ||
		    (flags & (O_NONBLOCK | O_ACCMODE)) != O_WRONLY)
			break;
		schedule_timeout_interruptible(1);
		if (signal_pending(current)) {
			file = ERR_PTR(-ERESTARTSYS);
			break;
		}
	}
	if (IS_ERR(file)) {
		if (writer)
			mnt_drop_write(name->kw_root.mnt);
		return file;
	}
	kf = file->private_data;
	kf->root = name->kw_root;
	path_get(&kf->root);
	/*
	 * Keep a readable host handle for a later exec. fdget() excludes
	 * FMODE_PATH, but __fput() still calls the regular release method.
	 */
	if (flags & O_PATH)
		file->f_mode |= FMODE_PATH;
	kf->writer = flags & (O_WRONLY | O_RDWR);
	if (writer && !kf->writer)
		mnt_drop_write(kf->root.mnt);
	return file;
}

/* GETCWD is relative to the export. Its root is the empty string. */
static int kwfile_dirname(struct file *dir, struct kwfile_wait *w)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_GETCWD,
		.len = PATH_MAX,
	};
	int rc;

	kwfile_target(req.target, NULL, dir);
	rc = kwfile_read_data(&req, w);
	if (rc >= 0 && (!rc || w->data[0] == '/' || w->data[rc - 1] ||
			memchr(w->data, 0, rc - 1)))
		return -EIO;
	return rc;
}

static int kwfile_exec_path(struct filename *name, char *buf)
{
	struct kwfile *base = name->kw_dir->private_data;
	const char *p = name->kw_path;
	char *root = d_path(&name->kw_root, buf, PATH_MAX);
	size_t len;

	if (IS_ERR(root))
		return PTR_ERR(root);
	len = strlen(root);
	memmove(buf, root, len + 1);
	if (len && buf[len - 1] == '/')
		len--;
	if (!base->at_root) {
		struct kwfile_wait *w = kwfile_alloc(PATH_MAX);
		int rc;

		if (!w)
			return -ENOMEM;
		rc = kwfile_dirname(name->kw_dir, w);
		if (rc > 1 && len + rc < PATH_MAX) {
			buf[len++] = '/';
			memcpy(buf + len, w->data, rc - 1);
			len += rc - 1;
		} else if (rc > 1) {
			rc = -ENAMETOOLONG;
		}
		kwfile_put(w);
		if (rc < 0)
			return rc;
	}
	/* Parent steps were already resolved against pinned directories.
	 * Only redundant separators and "." remain in the suffix.
	 */
	while (*p) {
		size_t n = strcspn(p, "/");

		if (n && !(n == 1 && *p == '.')) {
			if (len + 1 + n >= PATH_MAX)
				return -ENAMETOOLONG;
			buf[len++] = '/';
			memcpy(buf + len, p, n);
			len += n;
		}
		p += n;
		if (*p)
			p++;
	}
	buf[len] = 0;
	return 0;
}

static int kwfile_exec_check(struct file *file)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_ACCESS,
		.mode = MAY_EXEC,
		.flags = UK_FILE_EACCESS,
	};
	struct kstat st;
	struct inode *inode = file_inode(file);
	int rc = kwfile_stat(NULL, file, 0, &st);

	if (rc)
		return rc;
	if (!S_ISREG(st.mode) || !(st.mode & 0111))
		return -EACCES;
	kwfile_target(req.target, NULL, file);
	rc = kwfile_call(&req, NULL);
	if (rc)
		return rc;
	/* Never import privilege transitions from host mode bits. */
	inode->i_mode = S_IFREG | (st.mode & 0777);
	inode->i_uid = st.uid;
	inode->i_gid = st.gid;
	i_size_write(inode, st.size);
	file->f_flags |= __FMODE_EXEC;
	return inode_permission(&nop_mnt_idmap, inode, MAY_EXEC);
}

/*
 * Run the permission checks and ELF reads on a new file description. Never
 * change the caller's flags, position or inode, or resolve the path again.
 */
static struct file *kwfile_exec_fd(struct file *source)
{
	struct kwfile *orig = source->private_data;
	struct kwfile *kf;
	struct file *file;

	if (source->f_op != &kwfile_ops || path_noexec(&source->f_path))
		return ERR_PTR(-EACCES);
	if (orig->writer)
		return ERR_PTR(-ETXTBSY);
	kf = kzalloc_obj(*kf);
	if (!kf)
		return ERR_PTR(-ENOMEM);
	file = kwfile_description(kf, source->f_path.mnt, O_RDONLY | O_LARGEFILE, NULL, 0);
	if (IS_ERR(file)) {
		kfree(kf);
		return file;
	}
	kf->source = get_file(source);
	kf->token = orig->token;
	kf->root = orig->root;
	path_get(&kf->root);
	kf->native_exec = orig->native_exec;
	return file;
}

int kwfile_resolve_exec(struct file *source, u64 *token)
{
	struct file *exec_file;
	int rc;

	if (!source)
		return -EOPNOTSUPP;
	if (source->f_op == &kwfile_dir_ops) {
		struct kwfile *kf = source->private_data;

		if (!kf->native_exec || path_noexec(&source->f_path))
			return -EACCES;
		*token = kf->token;
		return 0;
	}
	if (source->f_op != &kwfile_ops)
		return -EOPNOTSUPP;
	if (!((struct kwfile *)source->private_data)->native_exec)
		return -EOPNOTSUPP;
	exec_file = kwfile_exec_fd(source);
	if (IS_ERR(exec_file))
		return PTR_ERR(exec_file);
	rc = kwfile_exec_check(exec_file);
	if (!rc)
		*token = kwfile_native_token(exec_file);
	fput(exec_file);
	return rc;
}

struct file *kwfile_openat(int dfd, struct filename *name, const struct open_flags *op,
			   const struct open_how *how, bool exec)
{
	struct file *file;
	int rc = kwfile_route(dfd, name, how->resolve & RESOLVE_IN_ROOT);

	if (rc) {
		if (rc < 0 || !exec || !uk_native_proxy_enabled())
			return ERR_PTR(rc < 0 ? rc : -EOPNOTSUPP);
		file = kwfile_exec_fd(name->kw_dir);
		if (IS_ERR(file))
			return file;
		goto check_exec;
	}
	for (;;) {
		char *label __free(kfree) = NULL;

		file = do_file_open(dfd, name, op);
		if (file)
			return file;
		if (exec) {
			if (path_noexec(&name->kw_root))
				return ERR_PTR(-EACCES);
			label = kmalloc(PATH_MAX, GFP_KERNEL);
			if (!label)
				return ERR_PTR(-ENOMEM);
			rc = kwfile_exec_path(name, label);
			if (rc)
				return ERR_PTR(rc);
		}
		file = kwfile_open(name, how, label);
		if (!IS_ERR(file))
			break;
		if (!kwfile_retry(name, PTR_ERR(file)))
			return file;
	}
check_exec:
	if (exec) {
		rc = kwfile_exec_check(file);
		if (rc) {
			fput(file);
			return ERR_PTR(rc);
		}
	}
	return file;
}

int kwfile_chdir(struct filename *name, struct file *dir)
{
	struct uk_host_file_req req = { .op = UK_HOST_FILE_OP_CHDIR };
	struct file *file;

	int rc = kwfile_permission(name, dir, 0, MAY_EXEC);

	if (rc)
		return rc;
	kwfile_target(req.target, name, dir);
	file = kwfile_acquire(&req, O_RDONLY | O_DIRECTORY, NULL, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	kwfile_set_pwd(current->fs, dir ? kwfile_root(dir) : &name->kw_root, file);
	return 0;
}

int kwfile_access(struct filename *name, int mode, int flags)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_ACCESS,
		.mode = mode,
	};
	kwfile_target(req.target, name, NULL);

	if ((mode & MAY_WRITE) && __mnt_is_readonly(name->kw_root.mnt ?:
						    kwfile_root(name->kw_dir)->mnt))
		return -EROFS;
	if (!capable(CAP_DAC_OVERRIDE))
		return kwfile_permission(name, NULL, flags, mode);
	if (flags & AT_EACCESS)
		req.flags |= UK_FILE_EACCESS;
	if (flags & AT_SYMLINK_NOFOLLOW)
		req.flags |= UK_FILE_NOFOLLOW;
	return kwfile_call(&req, NULL);
}

long kwfile_getcwd_kernel(char *buf, unsigned long size, struct file *dir,
			  const char *prefix)
{
	struct kwfile_wait *w = kwfile_alloc(PATH_MAX);
	size_t len = strlen(prefix);
	long rc;

	if (!w)
		return -ENOMEM;
	rc = kwfile_dirname(dir, w);
	if (rc > 0) {
		bool slash = rc > 1 && len && prefix[len - 1] != '/';
		long total = rc + len + slash;

		if (total > PATH_MAX)
			rc = -ENAMETOOLONG;
		else if (total > size)
			rc = -ERANGE;
		else {
			memcpy(buf, prefix, len);
			if (slash)
				buf[len] = '/';
			memcpy(buf + len + slash, w->data, rc);
			rc = total;
		}
	}
	kwfile_put(w);
	return rc;
}

long kwfile_getcwd(char __user *buf, unsigned long size, struct file *dir,
		   const char *prefix)
{
	char *page = __getname();
	long rc;

	if (!page)
		return -ENOMEM;
	rc = kwfile_getcwd_kernel(page, PATH_MAX, dir, prefix);
	if (rc > 0 && (rc > size || copy_to_user(buf, page, rc)))
		rc = rc > size ? -ERANGE : -EFAULT;
	__putname(page);
	return rc;
}

static struct dentry *kwfile_stub_lookup(struct inode *dir, struct dentry *dentry,
					 unsigned int flags)
{
	return ERR_PTR(-ENOENT);
}

/* Unsupported metadata operations must not mutate the placeholder
 * inode when the path ends exactly at a mount root.
 */
static int kwfile_root_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
			       struct iattr *attr)
{
	return -EOPNOTSUPP;
}

static const struct inode_operations kwfile_root_ops = {
	.lookup = kwfile_stub_lookup,
	.setattr = kwfile_root_setattr,
};

static const struct inode_operations kwfile_stub_file_ops = {
	.setattr = kwfile_root_setattr,
};

static struct inode *kwfile_make_stub_inode(struct super_block *sb, bool is_file)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = get_next_ino();
	inode->i_mode = is_file ? (S_IFREG | 0644) : (S_IFDIR | 0755);
	inode->i_op = is_file ? &kwfile_stub_file_ops : &kwfile_root_ops;
	inode->i_flags |= S_NOATIME;
	simple_inode_init_ts(inode);
	set_nlink(inode, is_file ? 1 : 2);
	return inode;
}

int kwfile_stub_relpath(struct dentry *dentry, char *buf, size_t size)
{
	struct dentry *root = dentry->d_sb->s_root;
	struct dentry *d = dentry;
	size_t pos = size;

	if (!size)
		return -ENAMETOOLONG;
	buf[--pos] = '\0';
	if (d == root) {
		memmove(buf, buf + pos, 1);
		return 0;
	}
	while (d != root) {
		struct dentry *parent = d->d_parent;
		size_t nlen;

		if (parent == d)
			return -EINVAL;
		nlen = d->d_name.len;
		if (pos < nlen + (buf[pos] ? 1 : 0))
			return -ENAMETOOLONG;
		if (buf[pos])
			buf[--pos] = '/';
		pos -= nlen;
		memcpy(buf + pos, d->d_name.name, nlen);
		d = parent;
	}
	memmove(buf, buf + pos, size - pos);
	return (int)(size - pos - 1);
}

static bool kwfile_host_exists(struct file *root_file, const char *relpath, size_t len)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_STAT,
		.flags = UK_FILE_NOFOLLOW,
		.len = sizeof(struct uk_file_stat),
		.target[0].target_kind = UK_HOST_FILE_TARGET_PATH,
		.target[0].dir_token = kwfile_token(root_file),
		.target[0].path_len = len,
		.target[0].path_gpa = uk_ptr_to_gpa(relpath, len),
	};
	struct kwfile_wait *w = kwfile_alloc(sizeof(struct uk_file_stat));
	bool exists = false;
	long rc;

	if (!w)
		return true;
	rc = kwfile_submit(&req, w);
	if (!rc)
		exists = (w->reply.result == 0 &&
			  w->reply.data_len == sizeof(struct uk_file_stat));
	kwfile_put(w);
	return exists;
}

void kwfile_submount_add(struct dentry *dentry)
{
	struct super_block *sb = dentry->d_sb;
	struct kwfile_sb_info *sbi;
	struct kwfile_submount *sm, *pos;
	char *buf;
	int len;

	if (sb->s_type != &kwfilefs || dentry == sb->s_root)
		return;
	sbi = kwfile_sbi(sb);
	if (!sbi)
		return;
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return;
	len = kwfile_stub_relpath(dentry, buf, PATH_MAX);
	if (len <= 0) {
		kfree(buf);
		return;
	}
	sm = kmalloc(sizeof(*sm) + len + 1, GFP_KERNEL);
	if (!sm) {
		kfree(buf);
		return;
	}
	sm->dentry = dentry;
	sm->len = len;
	sm->is_dir = d_is_dir(dentry);
	sm->virtual_only = !memchr(buf, '/', len) &&
			   !kwfile_host_exists(sbi->root_file, buf, len);
	memcpy(sm->relpath, buf, len + 1);
	kfree(buf);

	spin_lock(&sbi->lock);
	list_for_each_entry(pos, &sbi->submounts, list) {
		if (pos->dentry == dentry) {
			spin_unlock(&sbi->lock);
			kfree(sm);
			return;
		}
	}
	/* Keep sorted by descending length so deepest prefix matches first. */
	list_for_each_entry(pos, &sbi->submounts, list) {
		if (sm->len >= pos->len) {
			list_add_tail_rcu(&sm->list, &pos->list);
			goto added;
		}
	}
	list_add_tail_rcu(&sm->list, &sbi->submounts);
added:
	if (memchr(sm->relpath, '/', sm->len))
		WRITE_ONCE(sbi->has_nested_submount, true);
	spin_unlock(&sbi->lock);
}

void kwfile_submount_del(struct dentry *dentry)
{
	struct super_block *sb = dentry->d_sb;
	struct kwfile_sb_info *sbi;
	struct kwfile_submount *sm;
	bool has_nested = false;

	if (sb->s_type != &kwfilefs || dentry == sb->s_root)
		return;
	sbi = kwfile_sbi(sb);
	if (!sbi)
		return;
	spin_lock(&sbi->lock);
	list_for_each_entry(sm, &sbi->submounts, list) {
		if (sm->dentry == dentry) {
			list_del_rcu(&sm->list);
			kfree_rcu(sm, rcu);
			break;
		}
	}
	list_for_each_entry(sm, &sbi->submounts, list) {
		if (memchr(sm->relpath, '/', sm->len)) {
			has_nested = true;
			break;
		}
	}
	WRITE_ONCE(sbi->has_nested_submount, has_nested);
	spin_unlock(&sbi->lock);
}

/* Match a path (possibly starting with redundant slashes or './') against a
 * registered submount relative path (no leading/trailing '/').
 * Returns true on match and sets *rest_out to the remainder after the match.
 */
static bool kwfile_prefix_match(const char *path, const char *rel, size_t rlen,
				const char **rest_out, bool *had_slash)
{
	const char *p = path;
	const char *r = rel;
	const char *rend = rel + rlen;

	while (*p == '/')
		p++;
	while (p[0] == '.' && (p[1] == '/' || p[1] == '\0')) {
		p++;
		while (*p == '/')
			p++;
	}
	while (r < rend) {
		const char *rnext = memchr(r, '/', rend - r);
		size_t clen = rnext ? (size_t)(rnext - r) : (size_t)(rend - r);

		if (strncmp(p, r, clen) != 0)
			return false;
		p += clen;
		if (*p != '\0' && *p != '/')
			return false;
		r += clen;
		if (r < rend) {
			/* More components in rel: path must have '/' here. */
			if (*p != '/')
				return false;
			while (*p == '/')
				p++;
			while (p[0] == '.' && (p[1] == '/' || p[1] == '\0')) {
				p++;
				while (*p == '/')
					p++;
			}
			r++; /* skip '/' in rel */
		}
	}
	if (had_slash)
		*had_slash = (*p == '/');
	while (*p == '/')
		p++;
	if (rest_out)
		*rest_out = p;
	return true;
}

struct dentry *kwfile_submount_match(struct super_block *sb, struct file *base,
				     const char *path, const char **rest,
				     bool *had_slash, bool *is_dir)
{
	struct kwfile_sb_info *sbi = kwfile_sbi(sb);
	struct kwfile_submount *sm;
	struct dentry *hit = NULL;
	bool at_root = !base || !kwfile_is_host(base) ||
		       ((struct kwfile *)base->private_data)->at_root;

	if (!sbi || list_empty(&sbi->submounts) || !path || !*path)
		return NULL;

	if (at_root) {
		rcu_read_lock();
		list_for_each_entry_rcu(sm, &sbi->submounts, list) {
			if (kwfile_prefix_match(path, sm->relpath, sm->len, rest, had_slash)) {
				hit = dget(sm->dentry);
				if (is_dir)
					*is_dir = sm->is_dir;
				break;
			}
		}
		rcu_read_unlock();
		return hit;
	}

	if (!READ_ONCE(sbi->has_nested_submount))
		return NULL;

	/* Relative lookup from a non-root dir when nested submounts (e.g.
	 * /etc/resolv.conf) exist: resolve base's relative dir prefix.
	 */
	{
		struct kwfile_wait *w = kwfile_alloc(UK_FILE_MAX_PATH);
		int dlen;

		if (!w)
			return NULL;
		dlen = kwfile_dirname(base, w);
		if (dlen > 0) {
			rcu_read_lock();
			list_for_each_entry_rcu(sm, &sbi->submounts, list) {
				if (sm->len > dlen && sm->relpath[dlen] == '/' &&
				    !memcmp(sm->relpath, w->data, dlen)) {
					if (kwfile_prefix_match(path, sm->relpath + dlen + 1,
								sm->len - dlen - 1, rest, had_slash)) {
						hit = dget(sm->dentry);
						if (is_dir)
							*is_dir = sm->is_dir;
						break;
					}
				}
			}
			rcu_read_unlock();
		}
		kwfile_put(w);
	}
	return hit;
}

int kwfile_ensure_mountpoint(const char *path, const char *dev_name, unsigned long flags)
{
	struct path cursor __free(path_put) = {};
	const char *p = path;
	bool is_file = false;
	int err = 0;

	if (!path || !*path)
		return -ENOENT;

	if (flags & MS_BIND) {
		struct path src;

		if (dev_name && *dev_name &&
		    kern_path(dev_name, LOOKUP_FOLLOW, &src) == 0) {
			is_file = !d_is_dir(src.dentry);
			path_put(&src);
		}
	}

	if (*p == '/') {
		get_fs_root(current->fs, &cursor);
		while (*p == '/')
			p++;
	} else {
		get_fs_pwd(current->fs, &cursor);
	}

	while (*p) {
		struct dentry *parent = cursor.dentry;
		struct super_block *sb = parent->d_sb;
		struct kwfile_sb_info *sbi;
		const char *end = strchrnul(p, '/');
		size_t clen = end - p;
		const char *next = end;
		struct qstr q;
		struct dentry *child;
		bool leaf;

		if (sb->s_type != &kwfilefs)
			return -ENOENT;
		if (!d_is_dir(parent))
			return -ENOTDIR;
		sbi = kwfile_sbi(sb);
		while (*next == '/')
			next++;
		leaf = (*next == '\0');

		if (clen == 1 && p[0] == '.') {
			p = next;
			continue;
		}
		if (clen == 2 && p[0] == '.' && p[1] == '.') {
			err = -EINVAL;
			break;
		}
		if (clen > NAME_MAX) {
			err = -ENAMETOOLONG;
			break;
		}
		q = (struct qstr)QSTR_INIT(p, clen);
		q.hash = full_name_hash(parent, q.name, q.len);

		inode_lock(d_inode(parent));
		child = d_lookup(parent, &q);
		if (!child) {
			struct inode *inode;
			struct kwfile_stub_ref *sref;

			child = d_alloc(parent, &q);
			if (!child) {
				inode_unlock(d_inode(parent));
				err = -ENOMEM;
				break;
			}
			inode = kwfile_make_stub_inode(sb, leaf && is_file);
			if (!inode) {
				dput(child);
				inode_unlock(d_inode(parent));
				err = -ENOMEM;
				break;
			}
			sref = kmalloc(sizeof(*sref), GFP_KERNEL);
			if (!sref) {
				iput(inode);
				dput(child);
				inode_unlock(d_inode(parent));
				err = -ENOMEM;
				break;
			}
			d_add(child, inode);
			sref->dentry = dget(child);
			spin_lock(&sbi->lock);
			list_add(&sref->list, &sbi->stubs);
			spin_unlock(&sbi->lock);
		}
		inode_unlock(d_inode(parent));
		dput(parent);
		cursor.dentry = child;
		p = next;
		/* Resolve intermediate mounts in the caller's namespace. A nested
		 * export owns its own stubs, including runtime 9p mountpoints.
		 */
		if (!leaf && d_mountpoint(child)) {
			err = follow_down(&cursor, 0);
			if (err)
				break;
		}
	}
	return err;
}

static int kwfile_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct uk_host_file_req req = {
		.op = UK_HOST_FILE_OP_OPEN,
		.flags = UK_FILE_DIRECTORY,
		.target[0].target_kind = UK_HOST_FILE_TARGET_EXPORT,
	};
	const char *id = fc->source;
	struct kwfile_sb_info *sbi;
	struct inode *inode;
	struct file *file;

	if (!id || strncmp(id, "kwfile:", 7) || !isdigit(id[7]) ||
	    kstrtou64(id + 7, 10, &req.target[0].token) || !req.target[0].token)
		return -EINVAL;
	file = kwfile_acquire(&req, O_RDONLY | O_DIRECTORY, NULL, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	sbi = kzalloc(sizeof(*sbi), GFP_KERNEL);
	if (!sbi) {
		fput(file);
		return -ENOMEM;
	}
	sbi->root_file = file;
	spin_lock_init(&sbi->lock);
	INIT_LIST_HEAD(&sbi->submounts);
	INIT_LIST_HEAD(&sbi->stubs);
	sb->s_fs_info = sbi;
	sb->s_magic = 0x4b574653;
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	if (((struct kwfile *)file->private_data)->read_only)
		sb->s_flags |= SB_RDONLY;
	inode = new_inode(sb);
	if (!inode)
		return -ENOMEM;
	inode->i_ino = 1;
	inode->i_mode = S_IFDIR | 0555;
	inode->i_op = &kwfile_root_ops;
	inode->i_flags |= S_NOATIME;
	simple_inode_init_ts(inode);
	set_nlink(inode, 2);
	sb->s_root = d_make_root(inode);
	return sb->s_root ? 0 : -ENOMEM;
}

static void kwfile_kill_sb(struct super_block *sb)
{
	struct kwfile_sb_info *sbi = sb->s_fs_info;

	if (sbi) {
		struct kwfile_stub_ref *sref, *stmp;
		struct kwfile_submount *sm, *mtmp;

		list_for_each_entry_safe(sref, stmp, &sbi->stubs, list) {
			list_del(&sref->list);
			dput(sref->dentry);
			kfree(sref);
		}
		list_for_each_entry_safe(sm, mtmp, &sbi->submounts, list) {
			list_del(&sm->list);
			kfree_rcu(sm, rcu);
		}
	}
	kill_anon_super(sb);
	if (sbi) {
		if (sbi->root_file)
			fput(sbi->root_file);
		kfree(sbi);
	}
}

static int kwfile_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, kwfile_fill_super);
}

static const struct fs_context_operations kwfile_context_ops = {
	.get_tree = kwfile_get_tree,
};

static int kwfile_context(struct fs_context *fc)
{
	fc->ops = &kwfile_context_ops;
	return 0;
}

static struct file_system_type kwfilefs = {
	.name = "kwfilefs",
	.init_fs_context = kwfile_context,
	.kill_sb = kwfile_kill_sb,
};

static int kwfile_reboot(struct notifier_block *nb, unsigned long code, void *data)
{
	struct kwfile_wait *w;
	struct hlist_node *tmp;
	int bucket;

	spin_lock(&kwfile_lock);
	WRITE_ONCE(kwfile_stopping, true);
	spin_unlock(&kwfile_lock);
	kwfile_wake_submitters();
	disable_irq(WASM_IRQ_FILE);
	cancel_work_sync(&kwfile_work);
	kwfile_free_ids();

	spin_lock(&kwfile_lock);
	hash_for_each_safe(kwfile_pending, bucket, tmp, w, link) {
		hash_del(&w->link);
		w->reply.result = -ESHUTDOWN;
		complete(&w->done);
		/*
		 * Shutdown is not an I/O completion. Keep the table ref
		 * for shared buffers until the arena itself goes away.
		 * A late worker may still be using these pages.
		 */
		if (!w->io)
			kwfile_put(w);
	}
	spin_unlock(&kwfile_lock);
	return NOTIFY_DONE;
}

static struct notifier_block kwfile_reboot_nb = {
	.notifier_call = kwfile_reboot,
};

static int __init kwfile_init(void)
{
	struct uk_host_file_req req = { .action = UK_FILE_RING };

	static_assert(WASM_IRQ_FILE == UK_IRQ_FILE);
	if (!uk_host_file_enabled())
		return 0;
	kwfile_status = request_irq(WASM_IRQ_FILE, kwfile_irq, 0, "kwfile", NULL);
	if (!kwfile_status) {
		kwfile_status = register_reboot_notifier(&kwfile_reboot_nb);
		if (!kwfile_status) {
			kwfile_ring.state.armed = 1;
			req.len = sizeof(kwfile_ring);
			req.data_gpa = uk_ptr_to_gpa(&kwfile_ring, req.len);
			kwfile_status = uk_host_file(&req);
			if (!kwfile_status)
				kwfile_status = register_filesystem(&kwfilefs);
			if (!kwfile_status)
				return 0;
			unregister_reboot_notifier(&kwfile_reboot_nb);
		}
		free_irq(WASM_IRQ_FILE, NULL);
	}
	return 0;
}
fs_initcall(kwfile_init);
