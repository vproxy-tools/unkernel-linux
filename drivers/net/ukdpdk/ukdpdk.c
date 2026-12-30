// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 unkernel contributors

#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/etherdevice.h>
#include <linux/filter.h>
#include <net/gro.h>
#include <net/xdp.h>
#include <trace/events/xdp.h>
#include <linux/ethtool.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/netdevice.h>
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <asm/irq.h>
#include <asm/native.h>
#include <uk_runtime_abi.h>

#define UK_PORTS 2
#define UK_TX_DEPTH 512
#define UK_RX_BYTES (UK_DPDK_PAGE * UK_DPDK_PAGES)

static_assert(PAGE_SIZE == UK_DPDK_PAGE);
static_assert(SKB_WITH_OVERHEAD(PAGE_SIZE) >= UK_DPDK_HEAD + UK_DPDK_FRAME);

static bool kw_dpdk_copy_rx __read_mostly;
static bool kw_dpdk_copy_tx __read_mostly;
core_param(kw_dpdk_copy_tx, kw_dpdk_copy_tx, bool, 0444);

static u8 *uk_pool_base __ro_after_init;
static size_t uk_pool_size __ro_after_init;

static int __init uk_copy_rx_param(char *s)
{
	return kstrtobool(s, &kw_dpdk_copy_rx);
}
early_param("kw_dpdk_copy_rx", uk_copy_rx_param);

/* RX pools are packed in port order, with one region per local queue. */
static unsigned int __init uk_queues_before(unsigned int port)
{
	unsigned int n = 0;

	while (port)
		n += hweight64(uk_dpdk_rx_workers(--port));
	return n;
}

/* Boot-defined ring devices own these pages until VM teardown. Keep
 * reserved pages out of the buddy allocator across link and netns changes.
 * A failed reservation leaves kwnet and the rest of the VM usable.
 */
void __init uk_dpdk_reserve(void)
{
	u32 ports = uk_dpdk_ports();
	phys_addr_t gpa, bytes;

	if (!ports || ports > UK_PORTS || kw_dpdk_copy_rx)
		return;
	bytes = (phys_addr_t)uk_queues_before(ports) * UK_RX_BYTES;
	if (!bytes)
		return;
	gpa = memblock_phys_alloc_range(bytes, PAGE_SIZE, 0, MEMBLOCK_ALLOC_ACCESSIBLE);
	if (gpa) {
		uk_pool_base = __va(gpa);
		uk_pool_size = bytes;
	}
}

struct uk_packet {
	union {
		struct sk_buff *skb;
		struct xdp_frame *frame;
	};
	bool xdp;
};

struct uk_pending {
	u64 token;
	struct uk_packet packet;
};

/* One producer per CPU, one consumer on the TX owner. The local IRQ
 * guard prevents nesting between process, softirq and NAPI producers.
 */
struct uk_ring {
	u32 head ____cacheline_aligned_in_smp;
	u32 tail ____cacheline_aligned_in_smp;
	struct uk_packet packets[UK_TX_DEPTH] ____cacheline_aligned_in_smp;
};

/* A port may go down or move to another netns independently of its
 * siblings. Keep the poller on a private, boot-lifetime NAPI device.
 * RTNL serializes slot changes. Only the pinned thread consumes them.
 */
struct uk_worker {
	struct napi_struct napi;
	struct uk_queue __rcu *rx[UK_PORTS];
	struct uk_queue __rcu *tx[UK_PORTS];
	unsigned int users;
	unsigned int first;
} ____cacheline_aligned_in_smp;

static struct uk_worker *workers[NR_CPUS] __initdata;

struct uk_queue {
	struct uk_pending *pending;
	struct uk_ring *rings;
	unsigned int cursor, inflight;
	u64 next;
	u32 lengths[UK_DPDK_BURST];
	bool pool_only;
	struct net_device *dev;
	struct uk_worker *worker;
	struct xdp_rxq_info rxq;
	u64 xdp_pass, xdp_drop, xdp_aborted, xdp_tx, xdp_redirect, xdp_err;
	atomic64_t xdp_xmit, xdp_xmit_err;
	u64 direct, dequeued, xdp_frames;
	atomic64_t ring_full;
	struct completion ready;
	struct uk_dpdk_batch batch;
	u8 *rx_data, *tx_data, *pool;
	u32 held[UK_DPDK_PAGES], head, tail;
	bool registered;
	unsigned int cpu;
	bool online;
	u64 polls, wrong_cpu, short_tx;
	u64 rx_pkts, rx_bytes, rx_drops;
	u64 tx_pkts, tx_bytes, tx_drops;
} ____cacheline_aligned_in_smp;

struct uk_port {
	struct bpf_prog __rcu *prog;
	u32 id, nrx, ntx, max_rx, max_tx, generation;
	bool split;
	struct uk_queue *tx;
	struct uk_queue rx[];
};

/* Each port has a fixed set of queue owners in ascending CPU order.
 * A channel change on either end can change which CPUs are shared.
 * Keep only masks and queue numbers, never a pointer to the peer device.
 */
static struct {
	u64 rx, tx;
	u8 txq[NR_CPUS], bounce[NR_CPUS];
} uk_xdp_routes[UK_PORTS];

static void uk_map_tx(u8 *table, u64 src, u64 dst)
{
	unsigned int cpu;
	u64 spare = dst & ~src;

	if (!dst)
		return;
	for_each_possible_cpu(cpu) {
		unsigned int q;

		if (dst & BIT_ULL(cpu)) {
			q = hweight64(dst & (BIT_ULL(cpu) - 1));
		} else if (src & BIT_ULL(cpu)) {
			/* Fill unshared queues first, then cycle over all. */
			if (!spare)
				spare = dst;
			q = hweight64(dst & (BIT_ULL(__ffs64(spare)) - 1));
			spare &= spare - 1;
		} else {
			/* Redirect from a non-DPDK CPU. */
			q = cpu % hweight64(dst);
		}
		WRITE_ONCE(table[cpu], q);
	}
}

static void uk_xdp_remap(struct uk_port *p)
{
	unsigned int i;
	u64 mask = 0;

	if (!IS_ENABLED(CONFIG_BPF_SYSCALL))
		return;
	for (i = 0; i < p->nrx; i++)
		mask |= BIT_ULL(p->rx[i].cpu);
	uk_xdp_routes[p->id].rx = mask;
	mask = 0;
	for (i = 0; i < p->ntx; i++)
		mask |= BIT_ULL(p->tx[i].cpu);
	uk_xdp_routes[p->id].tx = mask;

	/* XDP_TX depends only on this port. For redirects, refresh both
	 * directions under RTNL when either endpoint changes channels.
	 */
	uk_map_tx(uk_xdp_routes[p->id].bounce, uk_xdp_routes[p->id].rx, mask);
	for (i = 0; i < UK_PORTS; i++)
		uk_map_tx(uk_xdp_routes[i].txq, uk_xdp_routes[i ^ 1].rx,
			  uk_xdp_routes[i].tx);
}

/* Each page keeps one base reference throughout the port's lifetime.
 * The final skb data release (including clones and GRO frags) drops the
 * extra reference. Rotate a bounded number even if the oldest is busy.
 */
static void uk_recycle(struct uk_queue *q)
{
	struct uk_dpdk_batch *b = &q->batch;
	unsigned int count = min(q->tail - q->head, UK_DPDK_BURST);

	b->recycle_count = 0;
	while (count--) {
		u32 token = q->held[q->head++ % UK_DPDK_PAGES];
		u32 idx = token % UK_DPDK_PAGES;
		struct page *page = virt_to_page(q->pool + idx * PAGE_SIZE);

		if (page_count(page) != 1) {
			q->held[q->tail++ % UK_DPDK_PAGES] = token;
			continue;
		}
		smp_acquire__after_ctrl_dep();
		b->recycle[b->recycle_count++] = token;
	}
}

#ifdef CONFIG_BPF_SYSCALL
static int uk_bpf(struct net_device *dev, struct netdev_bpf *bpf)
{
	struct uk_port *p = netdev_priv(dev);
	struct bpf_prog *old;

	if (bpf->command != XDP_SETUP_PROG)
		return -EOPNOTSUPP;
	if (bpf->prog && kw_dpdk_copy_rx) {
		NL_SET_ERR_MSG_MOD(bpf->extack, "Native XDP requires shared RX pages");
		return -EOPNOTSUPP;
	}
	old = rcu_replace_pointer(p->prog, bpf->prog, 1);
	if (old)
		bpf_prog_put(old);
	return 0;
}

static bool uk_submit(struct uk_queue *q, struct uk_packet packet);

static int uk_send_frames(struct uk_queue *q, int n, struct xdp_frame **frames)
{
	struct net_device *dev = q->dev;
	int i;

	for (i = 0; i < n; i++) {
		struct xdp_frame *f = frames[i];
		struct uk_packet packet = { .frame = f, .xdp = true };

		if (xdp_frame_has_frags(f) || f->len < ETH_HLEN ||
		    f->len > READ_ONCE(dev->mtu) + ETH_HLEN || !uk_submit(q, packet))
			break;
	}
	atomic64_add(i, &q->xdp_xmit);
	if (i != n)
		atomic64_add(n - i, &q->xdp_xmit_err);
	return i;
}

/* Accept a prefix only. The caller still owns the remaining frames. */
static int uk_xdp_xmit(struct net_device *dev, int n, struct xdp_frame **frames,
		       u32 flags)
{
	struct uk_port *p = netdev_priv(dev);
	struct uk_queue *q;
	unsigned int cpu;
	int i;

	if (flags & ~XDP_XMIT_FLAGS_MASK || n < 0)
		return -EINVAL;
	rcu_read_lock();
	cpu = raw_smp_processor_id();
	q = &p->tx[READ_ONCE(uk_xdp_routes[p->id].txq[cpu])];
	i = uk_send_frames(q, n, frames);
	rcu_read_unlock();
	return i;
}

static void uk_run_xdp(struct uk_queue *q, u8 *base, u32 len,
		       struct bpf_prog *prog, bool *flush)
{
	struct net_device *dev = q->dev;
	struct xdp_buff xdp = {};
	struct xdp_frame *frame;
	struct sk_buff *skb;
	u32 act, bytes;

	get_page(virt_to_page(base));
	xdp_init_buff(&xdp, PAGE_SIZE, &q->rxq);
	xdp_prepare_buff(&xdp, base, UK_DPDK_HEAD, len, true);
	act = bpf_prog_run_xdp(prog, &xdp);
	bytes = xdp.data_end - xdp.data;
	switch (act) {
	case XDP_PASS:
		skb = bytes >= ETH_HLEN ? xdp_build_skb_from_buff(&xdp) : NULL;
		if (!skb)
			break;
		q->xdp_pass++;
		q->rx_pkts++;
		q->rx_bytes += bytes;
		skb->ip_summed = CHECKSUM_NONE;
		napi_gro_receive(&q->worker->napi, skb);
		return;
	case XDP_TX:
		frame = xdp_convert_buff_to_frame(&xdp);
		if (frame) {
			struct uk_port *p = netdev_priv(dev);
			u8 tx = uk_xdp_routes[p->id].bounce[q->cpu];

			if (uk_send_frames(&p->tx[tx], 1, &frame) == 1) {
				q->xdp_tx++;
				return;
			}
			xdp_return_frame(frame);
			q->rx_drops++;
			q->xdp_err++;
			return;
		}
		break;
	case XDP_REDIRECT:
		if (bytes >= ETH_HLEN && !xdp_do_redirect(dev, &xdp, prog)) {
			*flush = true;
			q->xdp_redirect++;
			return;
		}
		break;
	case XDP_DROP:
		q->xdp_drop++;
		goto discard;
	case XDP_ABORTED:
		q->xdp_aborted++;
		trace_xdp_exception(dev, prog, act);
		goto discard;
	default:
		bpf_warn_invalid_xdp_action(dev, prog, act);
		trace_xdp_exception(dev, prog, act);
	}
	q->xdp_err++;
discard:
	xdp_return_buff(&xdp);
	q->rx_drops++;
}
#endif

static void uk_rx(struct uk_queue *q, unsigned int i, struct bpf_prog *prog,
		  bool *flush)
{
	struct net_device *dev = q->dev;
	struct sk_buff *skb;
	u32 len = q->batch.rx[i].len;
	u32 token = q->batch.rx[i].flags;
	u32 idx = token % UK_DPDK_PAGES;

	if (q->pool) {
		if (unlikely(!token || q->tail - q->head == UK_DPDK_PAGES ||
			     q->batch.rx[i].gpa != q->batch.pool_gpa +
			     idx * PAGE_SIZE + UK_DPDK_HEAD))
			goto drop;
		q->held[q->tail++ % UK_DPDK_PAGES] = token;
	}
	if (unlikely(len < ETH_HLEN || len > READ_ONCE(dev->mtu) + ETH_HLEN))
		goto drop;
	if (q->pool) {
		u8 *base = q->pool + idx * PAGE_SIZE;

#ifdef CONFIG_BPF_SYSCALL
		if (prog) {
			uk_run_xdp(q, base, len, prog, flush);
			return;
		}
#endif
		skb = napi_build_skb(base, PAGE_SIZE);
		if (!skb)
			goto drop;
		get_page(virt_to_page(base));
		skb_reserve(skb, UK_DPDK_HEAD);
		skb_put(skb, len);
	} else {
		skb = napi_alloc_skb(&q->worker->napi, len);
		if (!skb)
			goto drop;
		skb_put_data(skb, q->rx_data + i * UK_DPDK_FRAME, len);
	}
	skb_record_rx_queue(skb, q->batch.queue);
	skb->protocol = eth_type_trans(skb, dev);
	napi_gro_receive(&q->worker->napi, skb);
	q->rx_pkts++;
	q->rx_bytes += len;
	return;
drop:
	q->rx_drops++;
}

static u32 uk_segment(struct uk_queue *q, struct uk_dpdk_tx *tx, void *data, u32 len)
{
	struct uk_dpdk_packet *s;

	if (!len)
		return 0;
	if (tx->count >= UK_DPDK_TX_SEGS)
		return UK_DPDK_TX_LIMIT;
	if (q->pool_only && (!uk_pool_base || (u8 *)data < uk_pool_base ||
			     (u8 *)data + len > uk_pool_base + uk_pool_size))
		return UK_DPDK_TX_UNMAPPED;
	s = &tx->seg[tx->count++];
	s->gpa = uk_ptr_to_gpa(data, len);
	s->len = len;
	return 0;
}

static u32 uk_describe(struct uk_queue *q, struct uk_dpdk_tx *tx,
		       struct sk_buff *skb)
{
	u32 reason;
	int j;

	tx->count = 0;
	if (kw_dpdk_copy_tx)
		return UK_DPDK_TX_BASELINE;
	if (skb_has_frag_list(skb))
		return UK_DPDK_TX_FRAG_LIST;
	reason = uk_segment(q, tx, skb->data, skb_headlen(skb));
	for (j = 0; !reason && j < skb_shinfo(skb)->nr_frags; ++j) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[j];

		reason = uk_segment(q, tx, skb_frag_address(frag), skb_frag_size(frag));
	}
	return reason;
}

static void uk_put_packet(struct uk_packet packet)
{
	if (packet.xdp)
		xdp_return_frame(packet.frame);
	else
		dev_consume_skb_any(packet.skb);
}

static void uk_tx_release(struct uk_queue *q, u64 token)
{
	struct uk_pending *slot = &q->pending[token % UK_DPDK_TX_DEPTH];

	if (WARN_ON_ONCE(!token || token != slot->token))
		return;
	uk_put_packet(slot->packet);
	slot->token = 0;
	q->inflight--;
}

/* Only the pinned poller accesses the burst and its completion slots.
 * Reap even with no new traffic so the last page can be recycled.
 */
static void uk_tx_flush(struct uk_queue *q)
{
	struct uk_dpdk_batch *b = &q->batch;
	struct uk_port *p = netdev_priv(q->dev);
	unsigned int i;

	if (!b->tx_count && !q->inflight)
		return;
	b->sent = 0;
	b->completion_count = 0;
	if (unlikely(uk_dpdk_request(UK_DPDK_TX, p->id, 0, b) ||
		     b->sent > b->tx_count || b->completion_count > UK_DPDK_BURST)) {
		/* Unknown ownership: retain all tokens until DOWN acknowledges. */
		q->tx_drops += b->tx_count;
		b->tx_count = 0;
		netif_carrier_off(q->dev);
		return;
	}
	q->tx_pkts += b->sent;
	for (i = 0; i < b->sent; i++)
		q->tx_bytes += q->lengths[i];
	if (unlikely(b->sent != b->tx_count)) {
		q->short_tx++;
		q->tx_drops += b->tx_count - b->sent;
		for (; i < b->tx_count; i++)
			if (b->tx[i].token)
				uk_tx_release(q, b->tx[i].token);
	}
	b->tx_count = 0;
	for (i = 0; i < b->completion_count; i++)
		uk_tx_release(q, b->completed[i]);
}

static bool uk_stage(struct uk_queue *q, struct uk_packet packet)
{
	struct uk_dpdk_batch *b = &q->batch;
	unsigned int n = b->tx_count;
	struct uk_dpdk_tx *tx = &b->tx[n];
	u64 token = q->next + 1;
	struct uk_pending *slot = &q->pending[token % UK_DPDK_TX_DEPTH];
	unsigned int len;

	if (slot->token)
		return false;
	if (packet.xdp) {
		struct xdp_frame *f = packet.frame;

		len = f->len;
		tx->count = 0;
		tx->reason = kw_dpdk_copy_tx ? UK_DPDK_TX_BASELINE :
			uk_segment(q, tx, f->data, len);
		q->xdp_frames++;
	} else {
		struct sk_buff *skb = packet.skb;

		len = skb->len;
		if (unlikely(len > UK_DPDK_FRAME || skb_is_gso(skb) ||
			     (skb->ip_summed == CHECKSUM_PARTIAL && skb_checksum_help(skb))))
			return false;
		tx->reason = uk_describe(q, tx, skb);
	}
	q->lengths[n] = len;
	if (!tx->reason) {
		tx->token = token;
		slot->token = token;
		q->next = token;
		slot->packet = packet;
		q->inflight++;
	} else {
		u8 *data = q->tx_data + n * UK_DPDK_FRAME;

		if (packet.xdp)
			memcpy(data, packet.frame->data, len);
		else if (skb_copy_bits(packet.skb, 0, data, len))
			return false;
		tx->count = 1;
		tx->token = 0;
		tx->seg[0].gpa = uk_ptr_to_gpa(data, len);
		tx->seg[0].len = len;
		uk_put_packet(packet);
	}
	if (++b->tx_count == UK_DPDK_BURST)
		uk_tx_flush(q);
	return true;
}

static bool uk_submit(struct uk_queue *q, struct uk_packet packet)
{
	unsigned long flags;
	struct uk_ring *ring;
	u32 head;

	if (!READ_ONCE(q->online) || !netif_carrier_ok(q->dev))
		return false;
	if (current == READ_ONCE(q->worker->napi.thread) &&
	    !in_hardirq() && !in_serving_softirq()) {
		if (!uk_stage(q, packet))
			return false;
		q->direct++;
		return true;
	}

	/* Also serialize non-poller producers on the owner CPU without
	 * letting them enter the PMD or reenter a partially built burst.
	 */
	local_irq_save(flags);
	ring = &q->rings[raw_smp_processor_id()];
	head = ring->head;
	/* Observe the consumer release before reusing a slot. */
	if (head - smp_load_acquire(&ring->tail) == UK_TX_DEPTH) {
		local_irq_restore(flags);
		atomic64_inc(&q->ring_full);
		return false;
	}
	ring->packets[head % UK_TX_DEPTH] = packet;
	/* Publish the complete packet to the TX owner. */
	smp_store_release(&ring->head, head + 1);
	local_irq_restore(flags);
	return true;
}

static void uk_poll_tx(struct uk_queue *q)
{
	unsigned int left = UK_DPDK_BURST, i;

	for (i = 0; i < nr_cpu_ids && left; i++) {
		struct uk_ring *ring = &q->rings[q->cursor];
		u32 tail = ring->tail;
		/* Match the producer release of the packet contents. */
		u32 head = smp_load_acquire(&ring->head);

		if (++q->cursor == nr_cpu_ids)
			q->cursor = 0;
		while (tail != head && left) {
			struct uk_packet packet = ring->packets[tail % UK_TX_DEPTH];

			if (q->pending[(q->next + 1) % UK_DPDK_TX_DEPTH].token)
				break;
			if (!uk_stage(q, packet)) {
				q->tx_drops++;
				uk_put_packet(packet);
			}
			q->dequeued++;
			tail++;
			left--;
		}
		if (tail != ring->tail) {
			/* Release consumed slots only after their last read. */
			smp_store_release(&ring->tail, tail);
		}
	}
	uk_tx_flush(q);
}

static int uk_poll_queue(struct uk_queue *q, int budget)
{
	struct uk_dpdk_batch *b = &q->batch;
	struct net_device *dev = q->dev;
	struct uk_port *p = netdev_priv(dev);
	unsigned int done = 0;
	struct bpf_prog *prog;
	bool flush = false;

	if (unlikely(!q->online)) {
		WRITE_ONCE(q->online, true);
		complete(&q->ready);
	}
	if (!netif_carrier_ok(dev))
		return 0;

	uk_recycle(q);
	b->rx_budget = min_t(unsigned int, budget, UK_DPDK_BURST);
	b->received = 0;
	q->polls++;
	if (unlikely(uk_dpdk_request(UK_DPDK_POLL, p->id, 0, b) ||
		     b->received > b->rx_budget)) {
		netif_carrier_off(dev);
		return 0;
	}
	if (b->received) {
		prog = rcu_dereference(p->prog);
		for (; done < b->received; done++)
			uk_rx(q, done, prog, &flush);
#ifdef CONFIG_BPF_SYSCALL
		if (flush)
			xdp_do_flush();
#endif
		/* Deliver before polling the next port. No GRO list may
		 * retain skbs from a detached port past the RCU read side.
		 */
		gro_flush_normal(&q->worker->napi.gro, false);
	}
	return done;
}

static int uk_poll(struct napi_struct *napi, int budget)
{
	struct uk_worker *w = container_of(napi, struct uk_worker, napi);
	unsigned int done = 0, i;
	bool polling = test_bit(NAPI_STATE_IN_BUSY_POLL, &napi->state);

	if (unlikely(!budget))
		return 0;

	/* Each port gets at most one burst. The normal weight covers both
	 * ports, but rotate the starting point even for a shorter budget.
	 */
	rcu_read_lock();
	for (i = 0; i < UK_PORTS && done < budget; i++) {
		unsigned int slot = (w->first + i) % UK_PORTS;
		struct uk_queue *q = rcu_dereference(w->rx[slot]);

		if (!q)
			continue;
		if (unlikely(raw_smp_processor_id() != q->cpu ||
			     current != napi->thread)) {
			q->wrong_cpu++;
			continue;
		}
		if (polling) {
			kw_irq_poll_enter();
			polling = false;
		}
		done += uk_poll_queue(q, budget - done);
	}
	/* Flush after RX and GRO on both ports. TX-only workers must also
	 * enter polling mode and signal readiness without any RX budget.
	 */
	for (i = 0; i < UK_PORTS; i++) {
		struct uk_queue *q = rcu_dereference(w->tx[i]);

		if (!q)
			continue;
		if (unlikely(raw_smp_processor_id() != q->cpu ||
			     current != napi->thread)) {
			q->wrong_cpu++;
			continue;
		}
		if (polling) {
			kw_irq_poll_enter();
			polling = false;
		}
		if (unlikely(!q->online)) {
			WRITE_ONCE(q->online, true);
			complete(&q->ready);
		}
		if (netif_carrier_ok(q->dev)) {
			q->polls++;
			uk_poll_tx(q);
		}
	}
	w->first = (w->first + 1) % UK_PORTS;
	rcu_read_unlock();
	if (done < budget)
		napi_complete_done(napi, done);
	return done;
}

static u16 uk_select_queue(struct net_device *dev, struct sk_buff *skb,
			   struct net_device *sb_dev)
{
	struct uk_port *p = netdev_priv(dev);
	unsigned int i, cpu = raw_smp_processor_id();

	for (i = 0; i < p->ntx; i++)
		if (p->tx[i].cpu == cpu)
			return i;
	if (skb->protocol != htons(ETH_P_IP) && skb->protocol != htons(ETH_P_IPV6))
		return skb->priority % p->ntx;
	return reciprocal_scale(skb_get_hash(skb), p->ntx);
}

static netdev_tx_t uk_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct uk_port *p = netdev_priv(dev);
	struct uk_queue *q = &p->tx[skb_get_queue_mapping(skb)];
	struct uk_packet packet = { .skb = skb };

	rcu_read_lock();
	if (skb->len > READ_ONCE(dev->mtu) + ETH_HLEN || !uk_submit(q, packet)) {
		dev_core_stats_tx_dropped_inc(dev);
		dev_kfree_skb_any(skb);
	}
	rcu_read_unlock();
	return NETDEV_TX_OK;
}

static void uk_poll_end(void *unused)
{
	kw_irq_poll_leave();
}

static struct uk_queue *uk_channel(struct uk_port *p, unsigned int i)
{
	return i < p->nrx ? &p->rx[i] : &p->tx[i - p->nrx];
}

static void uk_quiesce(struct net_device *dev, unsigned int enabled)
{
	struct uk_port *p = netdev_priv(dev);
	unsigned int i, j;

	ASSERT_RTNL();
	netif_carrier_off(dev);
	for (i = 0; i < enabled; i++) {
		struct uk_queue *q = uk_channel(p, i);
		struct uk_worker *w = q->worker;

		if (i < p->nrx)
			RCU_INIT_POINTER(w->rx[p->id], NULL);
		else
			RCU_INIT_POINTER(w->tx[p->id], NULL);
		if (!--w->users) {
			napi_disable(&w->napi);
			smp_call_function_single(q->cpu, uk_poll_end, NULL, 1);
		}
	}
	/* Drain every producer and poller before touching the private TX
	 * burst, the per-CPU rings or the RX page references.
	 */
	synchronize_net();
	for (i = 0; i < enabled; i++) {
		struct uk_queue *q = uk_channel(p, i);

		WRITE_ONCE(q->online, false);
#ifdef CONFIG_BPF_SYSCALL
		if (i < p->nrx && xdp_rxq_info_is_reg(&q->rxq))
			xdp_rxq_info_unreg(&q->rxq);
#endif
	}
	if (uk_dpdk_request(UK_DPDK_DOWN, p->id, p->generation, NULL)) {
		netdev_err(dev, "TX drain failed, retaining buffers\n");
		return;
	}
	for (i = 0; i < p->ntx; ++i) {
		struct uk_queue *q = &p->tx[i];

		for (j = 0; j < nr_cpu_ids; j++) {
			struct uk_ring *r = &q->rings[j];

			while (r->tail != r->head) {
				uk_put_packet(r->packets[r->tail++ % UK_TX_DEPTH]);
				q->tx_drops++;
			}
		}
		q->tx_drops += q->batch.tx_count;
		q->batch.tx_count = 0;
		for (j = 0; j < UK_DPDK_TX_DEPTH; ++j)
			if (q->pending[j].token)
				uk_tx_release(q, q->pending[j].token);
	}
}

static int uk_stop(struct net_device *dev)
{
	struct uk_port *p = netdev_priv(dev);

	netif_tx_disable(dev);
	uk_quiesce(dev, p->nrx + p->ntx);
	return 0;
}

static int uk_worker_enable(struct uk_queue *q)
{
	struct napi_struct *napi = &q->worker->napi;
	struct task_struct *thread;
	unsigned long until;
	int ret;

	ret = dev_set_threaded(napi->dev, NETDEV_NAPI_THREADED_BUSY_POLL);
	if (ret)
		return ret;
	thread = napi->thread;
	/* kthread_affine_node() runs before the first sleep. */
	until = jiffies + 2 * HZ;
	while (READ_ONCE(thread->__state) != TASK_INTERRUPTIBLE) {
		if (time_after(jiffies, until))
			return -ETIMEDOUT;
		usleep_range(100, 200);
	}
	ret = set_cpus_allowed_ptr(thread, cpumask_of(q->cpu));
	if (ret)
		return ret;
	if (!cpumask_equal(&thread->cpus_mask, cpumask_of(q->cpu)))
		return -EINVAL;
	napi_enable(napi);
	return 0;
}

static int uk_open(struct net_device *dev)
{
	struct uk_port *p = netdev_priv(dev);
	unsigned int i, enabled = 0;
	int ret;

	ASSERT_RTNL();
	for (i = 0; i < p->nrx; i++) {
		struct uk_queue *q = &p->rx[i];

		if (!q->pool || q->registered)
			continue;
		ret = uk_dpdk_request(UK_DPDK_POOL, p->id, 0, &q->batch);
		if (ret)
			return ret;
		q->registered = true;
	}
	if (!++p->generation)
		++p->generation;
	ret = uk_dpdk_request(UK_DPDK_UP, p->id, p->generation, NULL);
	if (ret < 0)
		return ret;
	for (i = 0; i < p->ntx; ++i)
		p->tx[i].pool_only = ret == UK_DPDK_POOL_ONLY;
	for (i = 0; i < p->nrx + p->ntx; i++) {
		struct uk_queue *q = uk_channel(p, i);
		struct uk_worker *w = q->worker;

		if (!w->users) {
			ret = uk_worker_enable(q);
			if (ret)
				goto failed;
		}
		q->batch.generation = p->generation;
		reinit_completion(&q->ready);
		w->users++;
		enabled++;
		if (i < p->nrx) {
#ifdef CONFIG_BPF_SYSCALL
			ret = xdp_rxq_info_reg(&q->rxq, dev, i, w->napi.napi_id);
			if (ret)
				goto failed;
			ret = xdp_rxq_info_reg_mem_model(&q->rxq, MEM_TYPE_PAGE_ORDER0, NULL);
			if (ret)
				goto failed;
#endif
			rcu_assign_pointer(w->rx[p->id], q);
		} else {
			rcu_assign_pointer(w->tx[p->id], q);
		}
		if (w->users == 1)
			napi_schedule(&w->napi);
		if (!wait_for_completion_timeout(&q->ready, 2 * HZ)) {
			ret = -ETIMEDOUT;
			goto failed;
		}
	}
	netif_carrier_on(dev);
	netif_tx_start_all_queues(dev);
	return 0;
failed:
	netdev_err(dev, "queue startup failed after %u queues: %d\n", enabled, ret);
	uk_quiesce(dev, enabled);
	return ret;
}

static int uk_carrier(struct net_device *dev, bool up)
{
	if (up)
		netif_carrier_on(dev);
	else
		netif_carrier_off(dev);
	return 0;
}

static void uk_stats(struct net_device *dev, struct rtnl_link_stats64 *s)
{
	struct uk_port *p = netdev_priv(dev);
	unsigned int i;

	/* A smaller active queue set must not roll back interface counters. */
	for (i = 0; i < p->max_rx + p->max_tx; i++) {
		struct uk_queue *q = &p->rx[i];

		s->rx_packets += READ_ONCE(q->rx_pkts);
		s->rx_bytes += READ_ONCE(q->rx_bytes);
		s->rx_dropped += READ_ONCE(q->rx_drops);
		s->tx_packets += READ_ONCE(q->tx_pkts);
		s->tx_bytes += READ_ONCE(q->tx_bytes);
		s->tx_dropped += READ_ONCE(q->tx_drops);
	}
}

static const struct net_device_ops uk_ops = {
#ifdef CONFIG_BPF_SYSCALL
	.ndo_bpf = uk_bpf,
	.ndo_xdp_xmit = uk_xdp_xmit,
#endif
	.ndo_open = uk_open,
	.ndo_stop = uk_stop,
	.ndo_start_xmit = uk_xmit,
	.ndo_select_queue = uk_select_queue,
	.ndo_get_stats64 = uk_stats,
	.ndo_change_carrier = uk_carrier,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};

static const char * const stat_names[] = {
	"polls", "wrong_cpu", "rx_pkts", "tx_pkts", "short_tx", "rx_drops", "tx_drops",
	"xdp_pass", "xdp_drop", "xdp_aborted", "xdp_tx", "xdp_redirect",
	"xdp_err", "xdp_xmit", "xdp_xmit_err",
	"direct", "ring", "xdp_frames", "ring_full",
};

static int uk_count(struct net_device *dev, int set)
{
	struct uk_port *p = netdev_priv(dev);

	if (set != ETH_SS_STATS)
		return -EOPNOTSUPP;
	return max(p->nrx, p->ntx) * ARRAY_SIZE(stat_names);
}

static void uk_strings(struct net_device *dev, u32 set, u8 *data)
{
	struct uk_port *p = netdev_priv(dev);
	unsigned int i, j;

	if (set != ETH_SS_STATS)
		return;
	for (i = 0; i < max(p->nrx, p->ntx); i++)
		for (j = 0; j < ARRAY_SIZE(stat_names); j++)
			ethtool_sprintf(&data, "q%u_%s", i, stat_names[j]);
}

static void uk_ethtool_stats(struct net_device *dev,
			     struct ethtool_stats *stats, u64 *data)
{
	struct uk_port *p = netdev_priv(dev);
	unsigned int i;

	for (i = 0; i < max(p->nrx, p->ntx); i++) {
		struct uk_queue *rx = i < p->nrx ? &p->rx[i] : NULL;
		struct uk_queue *tx = i < p->ntx ? &p->tx[i] : NULL;

		*data++ = rx ? READ_ONCE(rx->polls) : READ_ONCE(tx->polls);
		*data++ = (rx ? READ_ONCE(rx->wrong_cpu) : 0) +
			  (tx ? READ_ONCE(tx->wrong_cpu) : 0);
		*data++ = rx ? READ_ONCE(rx->rx_pkts) : 0;
		*data++ = tx ? READ_ONCE(tx->tx_pkts) : 0;
		*data++ = tx ? READ_ONCE(tx->short_tx) : 0;
		*data++ = rx ? READ_ONCE(rx->rx_drops) : 0;
		*data++ = tx ? READ_ONCE(tx->tx_drops) : 0;
		*data++ = rx ? READ_ONCE(rx->xdp_pass) : 0;
		*data++ = rx ? READ_ONCE(rx->xdp_drop) : 0;
		*data++ = rx ? READ_ONCE(rx->xdp_aborted) : 0;
		*data++ = rx ? READ_ONCE(rx->xdp_tx) : 0;
		*data++ = rx ? READ_ONCE(rx->xdp_redirect) : 0;
		*data++ = rx ? READ_ONCE(rx->xdp_err) : 0;
		*data++ = tx ? atomic64_read(&tx->xdp_xmit) : 0;
		*data++ = tx ? atomic64_read(&tx->xdp_xmit_err) : 0;
		*data++ = tx ? READ_ONCE(tx->direct) : 0;
		*data++ = tx ? READ_ONCE(tx->dequeued) : 0;
		*data++ = tx ? READ_ONCE(tx->xdp_frames) : 0;
		*data++ = tx ? atomic64_read(&tx->ring_full) : 0;
	}
}

static void uk_channels(struct net_device *dev, struct ethtool_channels *ch)
{
	struct uk_port *p = netdev_priv(dev);

	if (p->split) {
		ch->max_rx = p->max_rx;
		ch->max_tx = p->max_tx;
		ch->rx_count = p->nrx;
		ch->tx_count = p->ntx;
	} else {
		ch->max_combined = p->max_rx;
		ch->combined_count = p->nrx;
	}
}

static int uk_set_channels(struct net_device *dev, struct ethtool_channels *ch)
{
	struct uk_port *p = netdev_priv(dev);
	u32 rx = p->split ? ch->rx_count : ch->combined_count;
	u32 tx = p->split ? ch->tx_count : ch->combined_count;
	int ret;

	if (netif_running(dev))
		return -EBUSY;
	if (!rx || rx > p->max_rx || !tx || tx > p->max_tx || ch->other_count ||
	    (p->split ? ch->combined_count : (ch->rx_count || ch->tx_count)))
		return -EINVAL;
	ret = netif_set_real_num_tx_queues(dev, tx);
	if (ret)
		return ret;
	ret = netif_set_real_num_rx_queues(dev, rx);
	if (!ret)
		ret = uk_dpdk_request(UK_DPDK_CHANNELS, p->id, rx | (tx << 16), NULL);
	if (ret) {
		netif_set_real_num_rx_queues(dev, p->nrx);
		netif_set_real_num_tx_queues(dev, p->ntx);
		return ret;
	}
	p->nrx = rx;
	p->ntx = tx;
	uk_xdp_remap(p);
	return 0;
}

static int uk_reset(struct net_device *dev, u32 *flags)
{
	struct uk_port *p = netdev_priv(dev);
	int ret;

	if (netif_running(dev))
		return -EBUSY;
	if (!(*flags & ETH_RESET_DMA))
		return -EOPNOTSUPP;
	ret = uk_dpdk_request(UK_DPDK_RESET, p->id, 0, NULL);
	if (!ret)
		*flags &= ~ETH_RESET_DMA;
	return ret;
}

static const struct ethtool_ops uk_ethtool = {
	.set_channels = uk_set_channels,
	.reset = uk_reset,
	.get_link = ethtool_op_get_link,
	.get_channels = uk_channels,
	.get_sset_count = uk_count,
	.get_strings = uk_strings,
	.get_ethtool_stats = uk_ethtool_stats,
};

static void uk_free(struct net_device *dev)
{
	struct uk_port *p = netdev_priv(dev);
	unsigned int i;

	for (i = 0; i < p->max_rx; ++i)
		kfree(p->rx[i].rx_data);
	for (i = 0; i < p->max_tx; ++i) {
		kfree(p->tx[i].tx_data);
		kfree(p->tx[i].pending);
		kfree(p->tx[i].rings);
	}
}

static int __init uk_register(unsigned int port)
{
	u8 mac[ETH_ALEN] = { 0x02, 0x55, 0x4b, 0, 0, port + 1 };
	u64 rx = uk_dpdk_rx_workers(port), tx = uk_dpdk_tx_workers(port);
	unsigned int nrx = hweight64(rx), ntx = hweight64(tx);
	unsigned int first = uk_queues_before(port), i, j;
	struct net_device *dev;
	struct uk_port *p;
	int err;

	dev = alloc_etherdev_mqs(struct_size(p, rx, nrx + ntx), ntx, nrx);
	if (!dev)
		return -ENOMEM;
	p = netdev_priv(dev);
	p->id = port;
	p->nrx = nrx;
	p->max_rx = nrx;
	p->ntx = ntx;
	p->max_tx = ntx;
	p->tx = p->rx + nrx;
	p->split = rx != tx;
	snprintf(dev->name, IFNAMSIZ, "dpdk%u", port);
	dev->netdev_ops = &uk_ops;
	dev->ethtool_ops = &uk_ethtool;
	dev->min_mtu = ETH_MIN_MTU;
	dev->max_mtu = ETH_DATA_LEN;
	dev->hw_features = 0;
	dev->features = NETIF_F_SG;
	dev->lltx = true;
#ifdef CONFIG_BPF_SYSCALL
	if (!kw_dpdk_copy_rx)
		dev->xdp_features = NETDEV_XDP_ACT_BASIC |
			NETDEV_XDP_ACT_REDIRECT | NETDEV_XDP_ACT_NDO_XMIT;
#endif
	eth_hw_addr_set(dev, mac);
	netif_carrier_off(dev);
	for (i = 0; i < nrx + ntx; ++i) {
		bool is_rx = i < nrx;
		struct uk_queue *q = &p->rx[i];
		u64 *mask = is_rx ? &rx : &tx;

		q->cpu = __ffs64(*mask);
		*mask &= *mask - 1;
		q->dev = dev;
		q->worker = workers[q->cpu];
		q->batch.queue = is_rx ? i : i - nrx;
		init_completion(&q->ready);
		err = -ENOMEM;
		if (!is_rx) {
			q->pending = kcalloc(UK_DPDK_TX_DEPTH, sizeof(*q->pending), GFP_KERNEL);
			q->rings = kcalloc(nr_cpu_ids, sizeof(*q->rings), GFP_KERNEL);
			q->tx_data = kmalloc(UK_DPDK_FRAME * UK_DPDK_BURST, GFP_KERNEL);
			if (!q->rings || !q->pending || !q->tx_data)
				goto failed;
			netif_queue_set_napi(dev, i - nrx, NETDEV_QUEUE_TYPE_TX,
					     &q->worker->napi);
			continue;
		}
		if (kw_dpdk_copy_rx) {
			q->rx_data = kmalloc(UK_DPDK_FRAME * UK_DPDK_BURST, GFP_KERNEL);
			if (!q->rx_data)
				goto failed;
			for (j = 0; j < UK_DPDK_BURST; j++)
				q->batch.rx[j].gpa = uk_ptr_to_gpa(
					q->rx_data + j * UK_DPDK_FRAME, UK_DPDK_FRAME);
		} else {
			if (!uk_pool_base)
				goto failed;
			q->pool = uk_pool_base + (first + i) * UK_RX_BYTES;
			q->batch.pool_gpa = uk_ptr_to_gpa(q->pool, UK_RX_BYTES);
		}
		netif_queue_set_napi(dev, i, NETDEV_QUEUE_TYPE_RX, &q->worker->napi);
	}
	uk_xdp_remap(p);
	err = register_netdev(dev);
	if (err)
		goto failed;
	dev->priv_destructor = uk_free;
	netdev_info(dev, "ring PMD, %u RX, %u TX, MAC %pM\n", nrx, ntx, mac);
	return 0;
failed:
	uk_free(dev);
	free_netdev(dev);
	return err;
}

static int __init uk_dpdk_init(void)
{
	u64 mask = 0;
	unsigned int i, registered = 0;
	int err = -ENOMEM;

	if (!uk_dpdk_ports())
		return 0;
	if (uk_dpdk_ports() > UK_PORTS)
		return -EINVAL;
	for (i = 0; i < uk_dpdk_ports(); i++) {
		u64 rx = uk_dpdk_rx_workers(i);
		u64 tx = uk_dpdk_tx_workers(i);

		if (!rx || !tx)
			return -EINVAL;
		mask |= rx | tx;
	}
	if (mask != uk_dpdk_workers() || fls64(mask) > ARRAY_SIZE(workers))
		return -EINVAL;

	while (mask) {
		unsigned int cpu = __ffs64(mask);
		struct net_device *dev;

		dev = alloc_netdev_dummy(sizeof(struct uk_worker));
		if (!dev)
			goto failed;
		snprintf(dev->name, IFNAMSIZ, "dpdk-w%u", cpu);
		workers[cpu] = netdev_priv(dev);
		netif_napi_add_weight(dev, &workers[cpu]->napi, uk_poll,
				      UK_PORTS * UK_DPDK_BURST);
		mask &= mask - 1;
	}
	for (i = 0; i < uk_dpdk_ports(); i++) {
		err = uk_register(i);
		if (err)
			pr_err("ukdpdk: cannot register port %u: %d\n", i, err);
		else
			registered++;
	}
	if (registered)
		return 0;
failed:
	for (i = 0; i < ARRAY_SIZE(workers); ++i)
		if (workers[i])
			free_netdev(workers[i]->napi.dev);
	return err;
}
device_initcall(uk_dpdk_init);
