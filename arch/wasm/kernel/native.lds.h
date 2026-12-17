/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#include <asm/thread_info.h>
#include <asm/cache.h>
#include <asm/page.h>
#include <asm/vmlinux.lds.h>

ENTRY(_start)
PHDRS
{
	text PT_LOAD FLAGS(5);
	ro PT_LOAD FLAGS(4);
	note PT_NOTE FLAGS(4);
	rw PT_LOAD FLAGS(6);
	dynamic PT_DYNAMIC FLAGS(6);
}

SECTIONS
{
	. = CONFIG_KERNEL_START;
	.text : {
		_text = .;
		_stext = .;
		TEXT_TEXT
		SCHED_TEXT
		LOCK_TEXT
		KPROBES_TEXT
		ENTRY_TEXT
		IRQENTRY_TEXT
		SOFTIRQENTRY_TEXT
		_etext = .;
	} :text
	__init_begin = .;
	INIT_TEXT_SECTION(PAGE_SIZE)

	. = ALIGN(CONSTANT(MAXPAGESIZE));
	.note.unkernel : { KEEP(*(.note.unkernel)) } :ro :note
	.rela.dyn : { *(.rela.dyn) } :ro
	.dynsym : { *(.dynsym) }
	.dynstr : { *(.dynstr) }
	.gnu.hash : { *(.gnu.hash) }
	.hash : { *(.hash) }
#undef RO_AFTER_INIT_DATA
#define RO_AFTER_INIT_DATA
	RO_DATA(PAGE_SIZE)
	/* ro_after_init stays writable during boot. */
	. = ALIGN(CONSTANT(MAXPAGESIZE));
	.dynamic : { *(.dynamic) } :rw :dynamic
	.got : { *(.got .got.*) } :rw
	.data..ro_after_init : {
		__start_ro_after_init = .;
		*(.data..ro_after_init)
		__end_ro_after_init = .;
	}
	INIT_DATA_SECTION(16)
	PERCPU_SECTION(L1_CACHE_BYTES)
	__init_end = .;
	_sdata = .;
	RW_DATA(L1_CACHE_BYTES, PAGE_SIZE, THREAD_SIZE)
	.data..kw_irq0 : { *(.data..kw_irq0) }
	_edata = .;
	EXCEPTION_TABLE(16)
	BSS_SECTION(8, 8, 8)
	_end = .;
	DISCARDS
}
jiffies = jiffies_64;
