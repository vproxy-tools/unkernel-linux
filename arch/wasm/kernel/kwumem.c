// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */
#include <linux/fs.h>
#include <linux/memblock.h>
#include <linux/miscdevice.h>
#include <linux/sizes.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/slab.h>
#include "kwumem.h"

/* One large extent per opted-in VM. Leave normal allocations and every
 * VM without kwumem=16M on the ordinary buddy allocator.
 */
#define KWUMEM_SIZE SZ_16M
static bool requested __initdata;
static void *pool __ro_after_init;
static DEFINE_MUTEX(pool_lock);
static bool leased;

static int __init kwumem_param(char *arg)
{
	if (!arg || strcmp(arg, "16M"))
		return -EINVAL;
	requested = true;
	return 0;
}
early_param("kwumem", kwumem_param);

void __init kwumem_reserve(void)
{
	if (!requested)
		return;
	if (memblock_phys_mem_size() >= 4 * KWUMEM_SIZE)
		pool = memblock_alloc(KWUMEM_SIZE, PAGE_SIZE);
	if (!pool)
		pr_info("kwumem: no space for 16 MiB pool\n");
}

/* Keep the original reference on every page for the lifetime of the VM.
 * After the last VMA and fd close, an XSK can still own long-term pins.
 */
static void *kwumem_acquire(size_t len)
{
	unsigned long off;

	if (!pool || len > KWUMEM_SIZE)
		return NULL;
	guard(mutex)(&pool_lock);
	if (leased)
		return NULL;
	for (off = 0; off < KWUMEM_SIZE; off += PAGE_SIZE)
		if (page_count(virt_to_page(pool + off)) != 1)
			return NULL;
	leased = true;
	return memset(pool, 0, len);
}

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

	if (mem->base && mem->base == pool) {
		guard(mutex)(&pool_lock);
		leased = false;
	} else if (mem->base) {
		free_pages_exact(mem->base, mem->size);
	}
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
	guard(mutex)(&mem->lock);
	if (!mem->base) {
		if (off)
			return -EINVAL;
		/* Large UMEM mappings require the explicit kwumem=16M pool. */
		if (len > SZ_4M)
			mem->base = kwumem_acquire(len);
		else
			mem->base = alloc_pages_exact(len, GFP_KERNEL_ACCOUNT |
						      __GFP_ZERO | __GFP_NOWARN);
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
static int __init kwumem_init(void)
{
	unsigned long off;

	if (pool) {
		/* Convert the boot reservation to managed, referenced base
		 * pages without putting them on a free list in between.
		 */
		for (off = 0; off < KWUMEM_SIZE; off += PAGE_SIZE) {
			struct page *page = virt_to_page(pool + off);

			ClearPageReserved(page);
			adjust_managed_page_count(page, 1);
		}
		pr_info("kwumem: 16 MiB pool ready\n");
	}
	return misc_register(&kwumem_dev);
}
device_initcall(kwumem_init);
