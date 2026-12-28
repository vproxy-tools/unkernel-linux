// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/slab.h>
#include "kwumem.h"

/* One extent per open description. The file, the VMAs and long-term
 * pins have independent references to the individual pages.
 */
struct kwumem {
	struct mutex lock;
	void *base;
	size_t size;
};

static int kwumem_open(struct inode *inode, struct file *file)
{
	struct kwumem *mem = kzalloc_obj(*mem);

	if (!mem)
		return -ENOMEM;
	mutex_init(&mem->lock);
	file->private_data = mem;
	return 0;
}

static int kwumem_release(struct inode *inode, struct file *file)
{
	struct kwumem *mem = file->private_data;

	if (mem->base)
		free_pages_exact(mem->base, mem->size);
	kfree(mem);
	return 0;
}

static int kwumem_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct kwumem *mem = file->private_data;
	unsigned long len = vma->vm_end - vma->vm_start;
	unsigned long addr, off = vma->vm_pgoff;
	int err;

	if (!(vma->vm_flags & VM_SHARED) || (vma->vm_flags & VM_EXEC))
		return -EINVAL;
	if (get_order(len) > MAX_PAGE_ORDER)
		return -ENOMEM;
	guard(mutex)(&mem->lock);
	if (!mem->base) {
		if (off)
			return -EINVAL;
		mem->base = alloc_pages_exact(len, GFP_KERNEL_ACCOUNT | __GFP_ZERO |
					      __GFP_NOWARN);
		if (!mem->base)
			return -ENOMEM;
		mem->size = len;
	}
	if (len > mem->size || off > (mem->size - len) >> PAGE_SHIFT)
		return -EINVAL;
	vm_flags_clear(vma, VM_MAYEXEC);
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
	for (addr = vma->vm_start; addr < vma->vm_end; addr += PAGE_SIZE, off++) {
		struct page *page = virt_to_page(mem->base + (off << PAGE_SHIFT));

		err = vm_insert_page(vma, addr, page);
		if (err)
			return err;
	}
	return 0;
}

const struct file_operations kwumem_fops = {
	.owner = THIS_MODULE,
	.open = kwumem_open,
	.mmap = kwumem_mmap,
	.release = kwumem_release,
};

static struct miscdevice kwumem_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "kwumem",
	.fops = &kwumem_fops,
	.mode = 0600,
};
module_misc_device(kwumem_dev);
