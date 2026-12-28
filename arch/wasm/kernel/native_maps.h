/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_MAPS_H
#define WASM_NATIVE_MAPS_H
#ifdef CONFIG_BPF_SYSCALL
#include <asm/native_bpf.h>
#endif
#ifdef CONFIG_XDP_SOCKETS
#include <linux/if_xdp.h>
#include "kwumem.h"
#endif

/*
 * The host VMA carries a VM-wide token, never a guest fd. Threads share
 * ownership with forked children. The last VMA can disappear after all
 * those threads have exited, so DROP_MAP must never find a reused token.
 */
struct native_mapping {
	struct native_family *owner;
	struct list_head link;
	struct file *file;
	unsigned long token;
	loff_t start;
	bool bpf_writer;
	struct page **pages;
	unsigned long nr_pages;
};

/* Separate from the fd mutex: an access during a host continuation can
 * fault while its guest thread is holding that mutex.
 */
static DEFINE_MUTEX(native_map_lock);
static DEFINE_XARRAY(native_maps);
static unsigned long last_map_token;
static unsigned long native_map_count;

static int native_maps_show(struct seq_file *seq, void *unused)
{
	guard(mutex)(&native_map_lock);
	seq_printf(seq, "%lu\n", native_map_count);
	return 0;
}

static void native_map_put_file(struct native_mapping *map)
{
#ifdef CONFIG_BPF_SYSCALL
	if (map->bpf_writer) {
		struct bpf_map *bpf = map->file->private_data;

		atomic64_dec(&bpf->writecnt);
	}
#endif
	while (map->nr_pages)
		put_page(map->pages[--map->nr_pages]);
	kvfree(map->pages);
	fput(map->file);
}

static void native_drop_map(unsigned long token)
{
	struct native_mapping *map;

	scoped_guard(mutex, &native_map_lock) {
		map = xa_erase(&native_maps, token);
		if (!map)
			return;
		list_del(&map->link);
		native_map_count--;
	}
	native_map_put_file(map);
	kfree(map);
}

/* Session loss, fatal signals and failed host installations may race
 * the final close notifications. Detach everything before releasing files.
 */
static void native_maps_exit(struct native_family *family)
{
	struct native_mapping *map, *next;
	LIST_HEAD(dead);

	scoped_guard(mutex, &native_map_lock) {
		list_splice_init(&family->maps, &dead);
		list_for_each_entry(map, &dead, link) {
			xa_erase(&native_maps, map->token);
			native_map_count--;
		}
	}
	list_for_each_entry_safe(map, next, &dead, link) {
		list_del(&map->link);
		native_map_put_file(map);
		kfree(map);
	}
}

static long native_register_map(struct native_family *family, struct file *file,
				loff_t start, bool bpf_writer,
				struct page **pages, unsigned long nr_pages)
{
	struct native_mapping *map;
	long ret;

	map = kmalloc_obj(*map);
	if (!map)
		return -ENOMEM;
	guard(mutex)(&native_map_lock);
	ret = -EOVERFLOW;
	if (last_map_token < LONG_MAX) {
		map->token = ++last_map_token;
		ret = xa_insert(&native_maps, map->token, map, GFP_KERNEL);
	}
	if (ret) {
		kfree(map);
		return ret;
	}
	map->owner = family;
	map->file = get_file(file);
	map->start = start;
	map->bpf_writer = bpf_writer;
	map->pages = pages;
	map->nr_pages = nr_pages;
	list_add(&map->link, &family->maps);
	native_map_count++;
	return map->token;
}

#ifdef CONFIG_BPF_SYSCALL
static long native_mmap_bpf(struct native_task *n, struct ukn_request *req,
			     struct ukn_response *resp, struct file *file,
			     unsigned long len, unsigned long prot, u64 offset)
{
	struct bpf_map *map = file->private_data;
	bool array = map->map_type == BPF_MAP_TYPE_ARRAY && (map->map_flags & BPF_F_MMAPABLE);
	void *base = uk_native_ring_base(map);
	bool writer = prot & PROT_WRITE;
	struct uk_native_mmap_arg arg = {
		.task = n->task, .id = req->id, .slot = n->slot, .generation = n->generation,
		.flags = UKN_MMAP_F_RING | UKN_MMAP_F_NOEXEC |
			 (writer ? UKN_MMAP_F_SHARED_WRITE : 0),
		.ring_size = map->max_entries,
	};
	unsigned long area;
	long token, err;

	if (!base && !array)
		return -ENODEV;
	/* Apply the same mmap permissions, freeze and offset checks as
	 * emulated tasks. Transfer the writer reference before unmapping.
	 */
	area = vm_mmap(file, 0, len, prot, MAP_SHARED, offset);
	if (IS_ERR_VALUE(area))
		return area;
	token = native_register_map(n->runtime->family, file, offset, writer, NULL, 0);
	if (token > 0 && writer)
		atomic64_inc(&map->writecnt);
	vm_munmap(area, len);
	if (token < 0)
		return token;
	if (array) {
		struct bpf_array *arr = container_of(map, struct bpf_array, map);

		arg.flags &= ~UKN_MMAP_F_RING;
		arg.flags |= UKN_MMAP_F_PAGES;
		arg.ring_size = len;
		arg.token = uk_ptr_to_gpa(arr->value + offset, len);
	} else {
		if (map->map_type == BPF_MAP_TYPE_USER_RINGBUF)
			arg.flags |= UKN_MMAP_F_USER_PRODUCER;
		arg.token = uk_ptr_to_gpa(base, 2 * PAGE_SIZE + map->max_entries);
	}
	err = uk_native_stage_mmap(&arg);
	if (err) {
		native_drop_map(token);
		return err;
	}
	resp->arg = UKN_MMAP_F_NOEXEC;
	return token;
}
#endif

#ifdef CONFIG_XDP_SOCKETS
/* Only the flat XSK queues and kwumem device may export a linear extent.
 * Run the file's mmap checks first, hold the exact pages across host VMA
 * splits, and keep the socket or allocation alive until DROP_MAP.
 */
static long native_mmap_linear(struct native_task *n, struct ukn_request *req,
			       struct ukn_response *resp, struct file *file,
			       unsigned long len, unsigned long prot, u64 offset)
{
	struct uk_native_mmap_arg arg = {
		.task = n->task, .id = req->id, .slot = n->slot, .generation = n->generation,
		.flags = UKN_MMAP_F_NOEXEC |
			 (file->f_op == &kwumem_fops ? UKN_MMAP_F_UMEM : UKN_MMAP_F_PAGES) |
			 (prot & PROT_WRITE ? UKN_MMAP_F_SHARED_WRITE : 0),
		.ring_size = len,
	};
	unsigned long area, nr = len >> PAGE_SHIFT;
	struct page **pages;
	long ret, got;
	int err;

	if (len > U32_MAX)
		return -EINVAL;
	area = vm_mmap(file, 0, len, prot, MAP_SHARED, offset);
	if (IS_ERR_VALUE(area))
		return area;
	pages = kvmalloc_array(nr, sizeof(*pages), GFP_KERNEL);
	if (!pages) {
		vm_munmap(area, len);
		return -ENOMEM;
	}
	got = get_user_pages_unlocked(area, nr, pages, 0);
	vm_munmap(area, len);
	ret = got < 0 ? got : -EFAULT;
	if (got != nr)
		goto out;
	for (unsigned long i = 1; i < nr; i++)
		if (page_to_pfn(pages[i]) != page_to_pfn(pages[0]) + i)
			goto out;

	arg.token = uk_ptr_to_gpa(page_address(pages[0]), len);
	ret = native_register_map(n->runtime->family, file, offset, false, pages, nr);
	if (ret < 0)
		goto out;
	err = uk_native_stage_mmap(&arg);
	if (err) {
		native_drop_map(ret);
		return err;
	}
	resp->arg = UKN_MMAP_F_NOEXEC;
	return ret;

out:
	while (got > 0)
		put_page(pages[--got]);
	kvfree(pages);
	return ret;
}

/* Host userspace passed a byte range in a live kwumem VMA. Map that
 * range temporarily into this guest task so ordinary XDP_UMEM_REG pins
 * its pages and charges RLIMIT_MEMLOCK. Never dereference a host pointer.
 */
static int native_umem_reg(struct native_task *n, struct socket *sock,
			   struct ukn_slot *slot, unsigned int len)
{
	struct ukn_umem_range range;
	struct native_mapping *map;
	struct xdp_umem_reg reg = {};
	struct file *file;
	unsigned long area;
	u64 offset, bytes;
	int ret;

	if (len < offsetofend(struct xdp_umem_reg, flags))
		return -EINVAL;
	len = min_t(size_t, len, sizeof(reg));
	memcpy(&reg, slot->data, len);
	memcpy(&range, slot->sock.addr, sizeof(range));
	scoped_guard(mutex, &native_map_lock) {
		map = xa_load(&native_maps, reg.addr);
		if (!map || map->owner != n->runtime->family ||
		    map->file->f_op != &kwumem_fops)
			return -EFAULT;
		bytes = (u64)map->nr_pages << PAGE_SHIFT;
		if (!PAGE_ALIGNED(range.offset) || range.offset >= bytes ||
		    !reg.len || reg.len > bytes - range.offset)
			return -EINVAL;
		offset = map->start + range.offset;
		file = get_file(map->file);
	}
	area = vm_mmap(file, 0, reg.len, PROT_READ | PROT_WRITE, MAP_SHARED, offset);
	fput(file);
	if (IS_ERR_VALUE(area))
		return area;
	reg.addr = area;
	ret = do_sock_setsockopt(sock, false, SOL_XDP, XDP_UMEM_REG,
				 KERNEL_SOCKPTR(&reg), len);
	vm_munmap(area, reg.len);
	return ret;
}
#endif

static long native_mmap(struct native_task *n, struct ukn_request *req,
			 struct ukn_response *resp, struct ukn_slot *slot)
{
	unsigned long len = READ_ONCE(slot->args[1]);
	unsigned long prot = READ_ONCE(slot->args[2]);
	unsigned long flags = READ_ONCE(slot->args[3]);
	unsigned int fd = READ_ONCE(slot->args[4]);
	u64 offset = READ_ONCE(slot->args[5]), host_token;
	struct file *file;
	bool noexec;
	long ret;

	if (req->result < 0)
		return req->result;
	if (!len || !PAGE_ALIGNED(offset) || (flags & MAP_ANONYMOUS))
		return -EINVAL;
	len = PAGE_ALIGN(len);
	if (!len)
		return -ENOMEM;
	if (offset > MAX_LFS_FILESIZE || len > MAX_LFS_FILESIZE - offset)
		return -EOVERFLOW;
	switch (flags & MAP_TYPE) {
	case MAP_PRIVATE:
		break;
	case MAP_SHARED:
		if (!(prot & ~(PROT_READ | PROT_WRITE)))
			break;
		fallthrough;
	case MAP_SHARED_VALIDATE:
		return -ENODEV;
	default:
		return -EINVAL;
	}
	if (flags & (MAP_GROWSDOWN | MAP_HUGETLB))
		return -EINVAL;

	CLASS(fd, ref)(fd);
	if (fd_empty(ref))
		return -EBADF;
	file = fd_file(ref);
	if (!(file->f_mode & FMODE_READ))
		return -EACCES;
#ifdef CONFIG_XDP_SOCKETS
	if (file->f_op == &kwumem_fops ||
	    (sock_from_file(file) && sock_from_file(file)->sk->sk_family == AF_XDP)) {
		if ((flags & MAP_TYPE) != MAP_SHARED)
			return -EINVAL;
		return native_mmap_linear(n, req, resp, file, len, prot, offset);
	}
#endif
#ifdef CONFIG_BPF_SYSCALL
	if (file->f_op == &bpf_map_fops) {
		if ((flags & MAP_TYPE) != MAP_SHARED)
			return -EINVAL;
		return native_mmap_bpf(n, req, resp, file, len, prot, offset);
	}
#endif
	if (!S_ISREG(file_inode(file)->i_mode) || !can_mmap_file(file) ||
	    !(file->f_mode & FMODE_CAN_READ) || !file->f_op->read_iter || file->f_op->read)
		return -ENODEV;
	noexec = path_noexec(&file->f_path);
	if (noexec && (prot & PROT_EXEC))
		return -EPERM;
	ret = security_mmap_file(file, prot, flags);
	if (ret)
		return ret;
	/* A direct host VMA inherits the host mount's execute policy.
	 * Keep guest noexec mounts on mapping_mmap(), which also clears
	 * VM_MAYEXEC to reject later mprotect(PROT_EXEC).
	 */
	host_token = noexec ? 0 : kwfile_host_token(file);
	if (host_token) {
		struct uk_native_mmap_arg marg = {
			.token = host_token,
			.task = n->task,
			.id = req->id,
			.slot = n->slot,
			.generation = n->generation,
			.flags = (prot & PROT_EXEC) ? 0 : UKN_MMAP_F_NOEXEC,
		};

		if ((flags & MAP_TYPE) == MAP_SHARED && (prot & PROT_WRITE)) {
			if (!(file->f_mode & FMODE_WRITE) || IS_APPEND(file_inode(file)))
				return -EACCES;
			marg.flags |= UKN_MMAP_F_SHARED_WRITE;
		}
		if (uk_native_stage_mmap(&marg) == 0) {
			resp->arg = UKN_MMAP_F_HOST_BACKED;
			return 1;
		}
	}
	/* Only a staged host file supplies a coherent shared mapping. */
	if ((flags & MAP_TYPE) == MAP_SHARED)
		return -ENODEV;
	ret = native_register_map(n->runtime->family, file, offset, false, NULL, 0);
	if (ret > 0)
		resp->arg = noexec ? UKN_MMAP_F_NOEXEC : 0;
	return ret;
}

static long native_read_fault(struct native_task *n, const struct ukn_request *req, void *page)
{
	struct native_mapping *map;
	struct file *file;
	loff_t pos = req->result;
	u64 token = req->map_id;
	size_t done = 0;
	ssize_t ret = 0;

	if (req->nr != NATIVE_NR(mmap) ||
	    pos < 0 || !PAGE_ALIGNED(pos) || pos > MAX_LFS_FILESIZE - PAGE_SIZE)
		return -EINVAL;
	scoped_guard(mutex, &native_map_lock) {
		/* The host VMA bounds the access, including after mremap. */
		map = xa_load(&native_maps, token);
		if (!map || map->owner != n->runtime->family || pos < map->start)
			return -EBADF;
		file = get_file(map->file);
	}

	/* kernel_read uses an independent position and works with kwfilefs.
	 * Leave the original syscall's vectors, arguments and payload intact.
	 */
	while (done < PAGE_SIZE) {
		ret = kernel_read(file, page + done, PAGE_SIZE - done, &pos);
		if (ret <= 0)
			break;
		done += ret;
	}
	fput(file);
	if (ret < 0)
		return ret;
	if (!done)
		return -EIO;
	if (done < PAGE_SIZE)
		memset(page + done, 0, PAGE_SIZE - done);
	return 0;
}

static long native_fault_reply(struct native_task *n, const struct ukn_request *req)
{
	void *page = native_alloc_frame(PAGE_SIZE, false);
	struct ukn_reply_arg rarg = {
		.resp = {
			.id = req->id,
			.slot = n->slot,
			.action = UKN_RETURN,
		},
		.task = req->task,
		.call_id = req->call_id,
		.generation = req->generation,
	};
	long ret;

	atomic64_inc(&faults);
	if (!page) {
		rarg.resp.result = -ENOMEM;
	} else {
		ret = native_read_fault(n, req, page);
		rarg.resp.result = ret;
		if (!ret) {
			rarg.push_gpa = uk_ptr_to_gpa(page, PAGE_SIZE);
			rarg.push_offset = UKN_PAGE_SIZE;
			rarg.push_len = PAGE_SIZE;
			atomic64_inc(&transfers);
			atomic64_add(PAGE_SIZE, &transfer_bytes);
		}
	}
	ret = uk_native_host(UK_YIELD_NATIVE_REPLY,
			     uk_ptr_to_gpa(&rarg, sizeof(rarg)), 0, 0);
	native_free_frame(page, PAGE_SIZE);
	return ret;
}
#endif
