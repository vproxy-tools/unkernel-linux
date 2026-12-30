// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 unkernel contributors
/* Optional fixed reserve shared by all IPVS network namespaces. */
#define pr_fmt(fmt) "IPVS: " fmt

#include <linux/module.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <net/ip_vs.h>

#include "ip_vs_pool.h"

unsigned int ip_vs_conn_pool_size __ro_after_init;
module_param_named(conn_pool_size, ip_vs_conn_pool_size, uint, 0444);
MODULE_PARM_DESC(conn_pool_size,
		 "Preallocate this many connections (0: use SLUB on demand)");

/* Use one free object to carry the rest of the batch. No separate
 * allocation or large contiguous pointer array, even for millions of flows.
 */
#define POOL_BATCH 32

struct pool_batch {
	struct pool_batch *next;
	unsigned int nr;
	void *items[POOL_BATCH - 1];
};

struct pool_cpu {
	spinlock_t lock;	/* Protect the local batch from remote borrowers */
	struct pool_batch *batch;
	u64 gets;
	u64 puts;
	u64 refills;
	u64 steals;
	u64 misses;
};

static DEFINE_PER_CPU_ALIGNED(struct pool_cpu, pool_cpus);
static DEFINE_SPINLOCK(reserve_lock);
static struct pool_batch *reserve;
static atomic_t pending = ATOMIC_INIT(0);

static struct ip_vs_conn *pop(struct pool_batch **slot)
{
	struct pool_batch *b = *slot;

	if (b->nr)
		return b->items[--b->nr];
	*slot = NULL;
	/* Don't leave batch pointers in optional connection fields. */
	memset(b, 0, sizeof(*b));
	return (void *)b;
}

/* The only nesting is CPU lock -> reserve_lock. Transfer entire batches
 * so the common path never contends for the global lock.
 */
static bool refill(struct pool_cpu *pc)
{
	spin_lock(&reserve_lock);
	if (reserve) {
		pc->batch = reserve;
		reserve = reserve->next;
		pc->refills++;
	}
	spin_unlock(&reserve_lock);
	return pc->batch;
}

/* Under pressure even a single object stranded on an idle CPU matters.
 * Scan possible CPUs, including offline ones. Never hold two CPU locks.
 */
static struct ip_vs_conn *borrow(void)
{
	struct ip_vs_conn *cp = NULL;
	struct pool_cpu *other;
	int cpu;

	for_each_possible_cpu(cpu) {
		other = per_cpu_ptr(&pool_cpus, cpu);
		spin_lock(&other->lock);
		if (other->batch)
			cp = pop(&other->batch);
		spin_unlock(&other->lock);
		if (cp)
			break;
	}
	return cp;
}

struct ip_vs_conn *ip_vs_pool_get(void)
{
	struct ip_vs_conn *cp;
	struct pool_cpu *pc;

	local_bh_disable();
	pc = this_cpu_ptr(&pool_cpus);
	spin_lock(&pc->lock);
	if (likely(pc->batch) || refill(pc)) {
		cp = pop(&pc->batch);
	} else {
		spin_unlock(&pc->lock);
		cp = borrow();
		spin_lock(&pc->lock);
		if (cp)
			pc->steals++;
		else if (pc->batch || refill(pc))
			cp = pop(&pc->batch);
		else
			pc->misses++;
	}
	if (cp)
		pc->gets++;
	spin_unlock(&pc->lock);
	local_bh_enable();
	return cp;
}

void ip_vs_pool_defer(void)
{
	atomic_inc(&pending);
}

void ip_vs_pool_put(struct ip_vs_conn *cp, bool deferred)
{
	struct pool_batch *b;
	struct pool_cpu *pc;

	local_bh_disable();
	pc = this_cpu_ptr(&pool_cpus);
	spin_lock(&pc->lock);
	if (deferred)
		atomic_dec(&pending);
	pc->puts++;
	b = pc->batch;
	if (b && b->nr == ARRAY_SIZE(b->items)) {
		spin_lock(&reserve_lock);
		b->next = reserve;
		reserve = b;
		spin_unlock(&reserve_lock);
		b = NULL;
	}
	if (!b) {
		b = (void *)cp;
		b->nr = 0;
		pc->batch = b;
	} else {
		b->items[b->nr++] = cp;
	}
	spin_unlock(&pc->lock);
	local_bh_enable();
}

/* Only called before publication or after unregister and rcu_barrier(). */
static unsigned int drain(struct kmem_cache *cache)
{
	struct pool_batch *b;
	struct pool_cpu *pc;
	unsigned int freed = 0;
	int cpu;

	for_each_possible_cpu(cpu) {
		pc = per_cpu_ptr(&pool_cpus, cpu);
		if (pc->batch) {
			pc->batch->next = reserve;
			reserve = pc->batch;
			pc->batch = NULL;
		}
	}
	while (reserve) {
		b = reserve;
		reserve = b->next;
		freed += b->nr + 1;
		if (b->nr)
			kmem_cache_free_bulk(cache, b->nr, b->items);
		kmem_cache_free(cache, b);
		cond_resched();
	}
	return freed;
}

void ip_vs_pool_destroy(struct kmem_cache *cache)
{
	unsigned int freed = drain(cache);

	WARN_ON_ONCE(freed != ip_vs_conn_pool_size);
}

int __init ip_vs_pool_init(struct kmem_cache *cache)
{
	gfp_t flags = GFP_KERNEL | __GFP_NORETRY | __GFP_NOWARN;
	unsigned int left = ip_vs_conn_pool_size;
	void *items[POOL_BATCH];
	struct pool_batch *b;
	unsigned int n;
	int cpu;

	BUILD_BUG_ON(sizeof(*b) > sizeof(struct ip_vs_conn));
	for_each_possible_cpu(cpu)
		spin_lock_init(&per_cpu(pool_cpus, cpu).lock);

	if ((u64)left * sizeof(struct ip_vs_conn) > (u64)totalram_pages() * PAGE_SIZE)
		return -ENOMEM;
	while (left) {
		n = min_t(unsigned int, POOL_BATCH, left);
		if (!kmem_cache_alloc_bulk(cache, flags, n, items)) {
			drain(cache);
			return -ENOMEM;
		}
		b = items[0];
		b->nr = n - 1;
		memcpy(b->items, items + 1, b->nr * sizeof(void *));
		b->next = reserve;
		reserve = b;
		left -= n;
		cond_resched();
	}
	pr_info("Preallocated %u connection objects\n", ip_vs_conn_pool_size);
	return 0;
}

/* Counters are sampled per CPU. Exact once the workload is quiescent. */
void ip_vs_pool_show(struct seq_file *seq)
{
	u64 gets = 0, puts = 0, refills = 0, steals = 0, misses = 0;
	u64 used;
	struct pool_cpu *pc;
	int cpu;

	for_each_possible_cpu(cpu) {
		pc = per_cpu_ptr(&pool_cpus, cpu);
		spin_lock_bh(&pc->lock);
		gets += pc->gets;
		puts += pc->puts;
		refills += pc->refills;
		steals += pc->steals;
		misses += pc->misses;
		spin_unlock_bh(&pc->lock);
	}
	used = gets - min(gets, puts);
	seq_printf(seq, "Conn pool:\tsize=%u free=%llu pending=%d gets=%llu puts=%llu refills=%llu steals=%llu misses=%llu\n",
		   ip_vs_conn_pool_size,
		   ip_vs_conn_pool_size - min_t(u64, ip_vs_conn_pool_size, used),
		   atomic_read(&pending), gets, puts, refills, steals, misses);
}
