/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef _IP_VS_POOL_H
#define _IP_VS_POOL_H

extern unsigned int ip_vs_conn_pool_size;

int ip_vs_pool_init(struct kmem_cache *cache);
void ip_vs_pool_destroy(struct kmem_cache *cache);
struct ip_vs_conn *ip_vs_pool_get(void);
void ip_vs_pool_put(struct ip_vs_conn *cp, bool deferred);
void ip_vs_pool_defer(void);
void ip_vs_pool_show(struct seq_file *seq);

#endif
