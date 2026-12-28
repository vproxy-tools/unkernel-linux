// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 unkernel contributors */
#include <linux/filter.h>
#include <asm/bpf_code.h>
#include <uk_runtime_abi.h>

/* Each published image occupies exclusive host pages. No writes to RX
 * images and no live dispatcher or trampoline patching on this port.
 */
u64 bpf_jit_alloc_exec_limit(void)
{
	return uk_bpf_code_enabled() ? UK_BPF_POOL_BYTES : 0;
}

void *bpf_jit_alloc_exec(unsigned long size)
{
	return NULL;
}

void bpf_jit_free_exec(void *addr)
{
	WARN_ON_ONCE(addr);
}

void *bpf_prog_pack_alloc(u32 size, bpf_jit_fill_hole_t fill, bool was_classic)
{
	if (fill == bpf_jit_fill_hole_with_zero)
		return NULL; /* dispatcher */
	return uk_bpf_code_alloc(size);
}

void bpf_prog_pack_free(void *addr, u32 size)
{
	WARN_ON_ONCE(uk_bpf_code_free(addr, size));
}

void *bpf_arch_text_copy(void *dst, void *src, size_t len)
{
	struct bpf_binary_header *hdr = dst;
	int err;

	/* An aborted compiler pass only copies the size for pack_free. */
	if (len == sizeof(hdr->size))
		return memcpy(dst, src, len);
	if (len < sizeof(*hdr) || len != ((struct bpf_binary_header *)src)->size)
		return ERR_PTR(-EINVAL);
	memcpy(dst, src, len);
	err = uk_bpf_code_publish(dst, len);
	return err ? ERR_PTR(err) : dst;
}
