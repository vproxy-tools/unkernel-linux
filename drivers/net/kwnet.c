// SPDX-License-Identifier: GPL-2.0-only
/*
 * kwnet: Ethernet device backed by the JavaScript host (unkernel).
 *
 * Frames are copied to and from the host through imports. The host queues
 * received frames and raises WASM_IRQ_NET in wasm_host_irqs; the interrupt
 * is polled like the timer and console input (when user mode traps back into
 * the kernel, and in the idle loop), and schedules NAPI, which drains the
 * host queue.
 *
 * SMP: the host's imports answer on CPU 0 alone. The interrupt, and so
 * NAPI, runs there; another CPU's frames wait in a queue that a work item
 * on CPU 0 sends.
 *
 * By default (when wasm_driver_net_init() returns 0), the device claims
 * checksum offload, SG and TSO, marks received frames CHECKSUM_UNNECESSARY,
 * and uses an MTU of 1500. A host can instead pack an initial MTU and
 * offload capability bits into wasm_driver_net_init()'s return value.
 */

#include <linux/etherdevice.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/workqueue.h>
#include <asm/irq.h>
#include <asm/wasm.h>

/* Host imports, module "unkernel" (js/core/kernel.ts). */
/*
 * Returns < 0 when the host has no network; fills the MAC address.
 * 0 keeps legacy defaults (MTU 1500, SG | HW_CSUM | TSO | RXCSUM).
 * Otherwise: bits 0..15 = initial MTU (0 = 1500), bit 30 = KWNET_INIT_CAPS
 * (bits 16..29 give explicit offload features when set).
 */
long wasm_driver_net_init(u8 *mac)
	__unkernel_import(wasm_driver_net_init);
/* Hand one frame to the host (copied before returning). */
long wasm_driver_net_send(const void *buf, size_t len)
	__unkernel_import(wasm_driver_net_send);
/* Length of the next queued frame, 0 if none. */
long wasm_driver_net_rx_len(void)
	__unkernel_import(wasm_driver_net_rx_len);
/* Copy the next frame into @buf (at most @max bytes) and dequeue it. */
long wasm_driver_net_recv(void *buf, size_t max)
	__unkernel_import(wasm_driver_net_recv);

#define KWNET_MAX_FRAME		(ETH_HLEN + 65535)

#define KWNET_INIT_MTU_MASK	0xffffL
#define KWNET_INIT_F_SG		(1L << 16)
#define KWNET_INIT_F_HW_CSUM	(1L << 17)
#define KWNET_INIT_F_TSO	(1L << 18)
#define KWNET_INIT_F_RXCSUM	(1L << 19)
#define KWNET_INIT_CAPS		(1L << 30)

static unsigned int mtu;
module_param(mtu, uint, 0444);
MODULE_PARM_DESC(mtu, "initial MTU (0 = host default, else 1500)");

#if defined(CONFIG_KW_NATIVE) && defined(CONFIG_BPF_SYSCALL)
#define KWNET_XDP
#include <linux/ethtool.h>
#include <linux/filter.h>
#include <linux/if_vlan.h>
#include <net/xdp.h>
#include <trace/events/xdp.h>

#define KWNET_MAX_MTU (65535 - VLAN_ETH_HLEN)
#define KWNET_HEAD (XDP_PACKET_HEADROOM + NET_IP_ALIGN)
#define KWNET_CAP (SKB_WITH_OVERHEAD(PAGE_SIZE) - KWNET_HEAD)
#define KWNET_MTU (KWNET_CAP - ETH_HLEN - VLAN_HLEN)
#define KWNET_XMIT_DEPTH 64

enum kwnet_stat {
	KW_rx_dequeued,
	KW_rx_short,
	KW_rx_long,
	KW_rx_nomem,
	KW_rx_mismatch,
	KW_rx_error,
	KW_rx_skb,
	KW_xdp_run,
	KW_xdp_pass,
	KW_xdp_drop,
	KW_xdp_aborted,
	KW_xdp_invalid,
	KW_xdp_tx,
	KW_xdp_tx_error,
	KW_xdp_redirect,
	KW_xdp_redirect_error,
	KW_xdp_flush,
	KW_xdp_pass_error,
	KW_xmit_accepted,
	KW_xmit_sent,
	KW_xmit_error,
	KW_xmit_full,
	KW_xmit_remote,
	KW_xmit_cancelled,
	KW_rx_budget_full,
	KW_COUNT
};

static const char kwnet_names[KW_COUNT][ETH_GSTRING_LEN] = {
	[KW_rx_dequeued] = "rx_dequeued",
	[KW_rx_short] = "rx_short",
	[KW_rx_long] = "rx_long",
	[KW_rx_nomem] = "rx_nomem",
	[KW_rx_mismatch] = "rx_mismatch",
	[KW_rx_error] = "rx_error",
	[KW_rx_skb] = "rx_skb",
	[KW_xdp_run] = "xdp_run",
	[KW_xdp_pass] = "xdp_pass",
	[KW_xdp_drop] = "xdp_drop",
	[KW_xdp_aborted] = "xdp_aborted",
	[KW_xdp_invalid] = "xdp_invalid",
	[KW_xdp_tx] = "xdp_tx",
	[KW_xdp_tx_error] = "xdp_tx_error",
	[KW_xdp_redirect] = "xdp_redirect",
	[KW_xdp_redirect_error] = "xdp_redirect_error",
	[KW_xdp_flush] = "xdp_flush",
	[KW_xdp_pass_error] = "xdp_pass_error",
	[KW_xmit_accepted] = "xmit_accepted",
	[KW_xmit_sent] = "xmit_sent",
	[KW_xmit_error] = "xmit_error",
	[KW_xmit_full] = "xmit_full",
	[KW_xmit_remote] = "xmit_remote",
	[KW_xmit_cancelled] = "xmit_cancelled",
	[KW_rx_budget_full] = "rx_budget_full",
};

static bool xdp_test;
module_param(xdp_test, bool, 0);
MODULE_PARM_DESC(xdp_test, "exercise NAPI and frame ownership on an isolated test device");

struct kwnet_xdp {
	struct xdp_rxq_info rxq;
	struct bpf_prog __rcu *prog;
	atomic64_t stats[KW_COUNT];
	spinlock_t lock; /* active and the bounded TX queue */
	struct work_struct rx_work;
	bool fail_next;
	bool active;
	unsigned int head, tail;
	struct xdp_frame *frames[KWNET_XMIT_DEPTH];
	struct work_struct work;
};

#define KW_INC(p, name) atomic64_inc(&(p)->xdp.stats[KW_##name])

static int kwnet_count(struct net_device *dev, int set)
{
	return set == ETH_SS_STATS ? KW_COUNT : -EOPNOTSUPP;
}

static void kwnet_strings(struct net_device *dev, u32 set, u8 *data)
{
	if (set == ETH_SS_STATS)
		memcpy(data, kwnet_names, sizeof(kwnet_names));
}
#endif

struct kwnet {
#ifdef KWNET_XDP
	struct kwnet_xdp xdp;
#endif
	struct net_device *dev;
	struct napi_struct napi;
	u8 *bounce;			/* TX linearisation buffer (CPU 0) */
#ifdef CONFIG_SMP
	struct sk_buff_head txq;	/* frames sent from other CPUs */
	struct work_struct tx_work;	/* sends them, on CPU 0 */
#endif
};

#ifdef KWNET_XDP
#include "kwnet_xdp.h"

static int kwnet_poll(struct napi_struct *napi, int budget)
{
	struct kwnet *priv = container_of(napi, struct kwnet, napi);
	struct net_device *dev = priv->dev;
	int done = 0;
	bool flush = false;

	if (!budget)
		return 0;
#ifdef CONFIG_SMP
	if (unlikely(smp_processor_id())) {
		queue_work_on(0, system_highpri_wq, &priv->xdp.rx_work);
		return 0;
	}

#endif

	while (done < budget) {
		long len = wasm_driver_net_rx_len();
		struct sk_buff *skb;
		struct bpf_prog *prog;

		if (len <= 0) {
			if (len < 0)
				KW_INC(priv, rx_error);
			break;
		}
		done++;
		KW_INC(priv, rx_dequeued);
		if (len < ETH_HLEN || len > KWNET_MAX_FRAME) {
			if (len < ETH_HLEN)
				KW_INC(priv, rx_short);
			else
				KW_INC(priv, rx_long);
			goto discard;
		}
		prog = rcu_dereference_bh(priv->xdp.prog);
		if (prog) {
			kwnet_run_xdp(priv, prog, len, &flush);
			continue;
		}
		if (unlikely(priv->xdp.fail_next)) {
			priv->xdp.fail_next = false;
			skb = NULL;
		} else {
			skb = napi_alloc_skb(napi, len);
		}
		if (!skb) {
			KW_INC(priv, rx_nomem);
			goto discard;
		}
		KW_INC(priv, rx_skb);
		if (wasm_driver_net_recv(skb_put(skb, len), len) != len) {
			KW_INC(priv, rx_mismatch);
			kfree_skb(skb);
			dev->stats.rx_dropped++;
			continue;
		}
		skb->protocol = eth_type_trans(skb, dev);
		if (dev->features & NETIF_F_RXCSUM)
			skb->ip_summed = CHECKSUM_UNNECESSARY;
		dev->stats.rx_packets++;
		dev->stats.rx_bytes += len;
		napi_gro_receive(napi, skb);
		continue;
discard:
		wasm_driver_net_recv(NULL, 0);
		dev->stats.rx_dropped++;
	}
	if (flush) {
		xdp_do_flush();
		KW_INC(priv, xdp_flush);
	}
	if (done == budget)
		KW_INC(priv, rx_budget_full);
	if (done < budget && napi_complete_done(napi, done) &&
	    wasm_driver_net_rx_len() > 0)
		napi_schedule(napi);
	return done;
}

#ifdef CONFIG_SMP
/* Threaded NAPI may run on a different vCPU. Keep NAPI ownership until
 * CPU 0 drains the batch and completes it. Busy polling is disabled.
 */
static void kwnet_rx_work(struct work_struct *work)
{
	struct kwnet_xdp *x = container_of(work, struct kwnet_xdp, rx_work);
	struct kwnet *priv = container_of(x, struct kwnet, xdp);
	struct bpf_net_context ctx, *saved;
	int done;

	do {
		local_bh_disable();
		saved = bpf_net_ctx_set(&ctx);
		done = kwnet_poll(&priv->napi, NAPI_POLL_WEIGHT);
		bpf_net_ctx_clear(saved);
		local_bh_enable();
		cond_resched();
	} while (done == NAPI_POLL_WEIGHT);
}
#endif
#else
static int kwnet_poll(struct napi_struct *napi, int budget)
{
	struct kwnet *priv = container_of(napi, struct kwnet, napi);
	struct net_device *dev = priv->dev;
	int done = 0;

	while (done < budget) {
		long len = wasm_driver_net_rx_len();
		struct sk_buff *skb;

		if (len <= 0)
			break;
		skb = napi_alloc_skb(napi, len);
		if (!skb) {
			wasm_driver_net_recv(NULL, 0);	/* drop it */
			dev->stats.rx_dropped++;
			continue;
		}
		wasm_driver_net_recv(skb_put(skb, len), len);
		skb->protocol = eth_type_trans(skb, dev);
		if (dev->features & NETIF_F_RXCSUM)
			skb->ip_summed = CHECKSUM_UNNECESSARY;
		dev->stats.rx_packets++;
		dev->stats.rx_bytes += len;
		napi_gro_receive(napi, skb);
		done++;
	}

	if (done < budget && napi_complete_done(napi, done) &&
	    wasm_driver_net_rx_len() > 0)
		napi_schedule(napi);
	return done;
}
#endif

static irqreturn_t kwnet_irq(int irq, void *dev_id)
{
	struct kwnet *priv = netdev_priv(dev_id);

	napi_schedule(&priv->napi);
	return IRQ_HANDLED;
}

/* Hand @skb to the host and consume it (on CPU 0, bottom halves off). */
static void kwnet_send(struct kwnet *priv, struct sk_buff *skb)
{
	struct net_device *dev = priv->dev;
	const void *data = skb->data;

	if (skb->len > KWNET_MAX_FRAME) {
		dev->stats.tx_dropped++;
		goto out;
	}
	if (skb_is_nonlinear(skb)) {
		skb_copy_bits(skb, 0, priv->bounce, skb->len);
		data = priv->bounce;
	}
	wasm_driver_net_send(data, skb->len);
	dev->stats.tx_packets++;
	dev->stats.tx_bytes += skb->len;
out:
	dev_consume_skb_any(skb);
}

#ifdef CONFIG_SMP
static void kwnet_tx_work(struct work_struct *work)
{
	struct kwnet *priv = container_of(work, struct kwnet, tx_work);
	struct sk_buff *skb;

	local_bh_disable();	/* as in xmit: the bounce buffer is shared */
	while ((skb = skb_dequeue(&priv->txq)))
		kwnet_send(priv, skb);
	local_bh_enable();
}
#endif

static netdev_tx_t kwnet_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct kwnet *priv = netdev_priv(dev);

#ifdef CONFIG_SMP
	/* In order behind frames that wait for CPU 0. */
	if (smp_processor_id() || !skb_queue_empty_lockless(&priv->txq)) {
		skb_queue_tail(&priv->txq, skb);
		queue_work_on(0, system_highpri_wq, &priv->tx_work);
		return NETDEV_TX_OK;
	}
#endif
	kwnet_send(priv, skb);
	return NETDEV_TX_OK;
}

static int kwnet_open(struct net_device *dev)
{
	struct kwnet *priv = netdev_priv(dev);

#ifdef KWNET_XDP
	int err = kwnet_xdp_open(priv);

	if (err)
		return err;
	if (unlikely(xdp_test)) {
		xdp_test = false;
		err = kwnet_poll(&priv->napi, 0) ?: kwnet_test_batch(priv);
		if (err) {
			kwnet_xdp_stop(priv);
			return err;
		}
		priv->xdp.fail_next = true;
	}
#endif
	napi_enable(&priv->napi);
	netif_carrier_on(dev);
	netif_start_queue(dev);
	/* Frames may have been queued while the device was down. */
#ifdef CONFIG_SMP
	kw_irq_raise(0, BIT(WASM_IRQ_NET));	/* CPU 0 looks */
#else
	if (wasm_driver_net_rx_len() > 0)
		napi_schedule(&priv->napi);
#endif
	return 0;
}

static int kwnet_stop(struct net_device *dev)
{
	struct kwnet *priv = netdev_priv(dev);

#ifdef KWNET_XDP
	scoped_guard(spinlock_bh, &priv->xdp.lock)
		priv->xdp.active = false;
#endif
	netif_stop_queue(dev);
	netif_carrier_off(dev);
	napi_disable(&priv->napi);
#ifdef CONFIG_SMP
	cancel_work_sync(&priv->tx_work);
	skb_queue_purge(&priv->txq);
#endif
#ifdef KWNET_XDP
	kwnet_xdp_stop(priv);
#endif
	return 0;
}

static netdev_features_t kwnet_fix_features(struct net_device *dev,
					    netdev_features_t features)
{
	if (!(dev->hw_features & NETIF_F_TSO))
		features &= ~(NETIF_F_GSO | NETIF_F_GSO_SOFTWARE);
	return features;
}

static const struct net_device_ops kwnet_ops = {
#ifdef KWNET_XDP
	.ndo_bpf		= kwnet_bpf,
	.ndo_xdp_xmit		= kwnet_xdp_xmit,
#endif
	.ndo_open		= kwnet_open,
	.ndo_stop		= kwnet_stop,
	.ndo_start_xmit		= kwnet_xmit,
	.ndo_set_mac_address	= eth_mac_addr,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_fix_features	= kwnet_fix_features,
};

static int __init kwnet_init(void)
{
	struct net_device *dev;
	struct kwnet *priv;
	u8 mac[ETH_ALEN];
	long init;
	unsigned int init_mtu;
	netdev_features_t hw_features, features;
	int err;

	init = wasm_driver_net_init(mac);
	if (init < 0) {
		pr_info("kwnet: no host network\n");
		return 0;
	}

	dev = alloc_etherdev(sizeof(*priv));
	if (!dev)
		return -ENOMEM;
	priv = netdev_priv(dev);
	priv->dev = dev;
	priv->bounce = kvmalloc(KWNET_MAX_FRAME, GFP_KERNEL);
	if (!priv->bounce) {
		err = -ENOMEM;
		goto err_free;
	}

	if (init & KWNET_INIT_CAPS) {
		hw_features = 0;
		if (init & KWNET_INIT_F_SG)
			hw_features |= NETIF_F_SG;
		if (init & KWNET_INIT_F_HW_CSUM)
			hw_features |= NETIF_F_HW_CSUM;
		if (init & KWNET_INIT_F_TSO)
			hw_features |= NETIF_F_TSO;
		features = hw_features;
		if (init & KWNET_INIT_F_RXCSUM)
			features |= NETIF_F_RXCSUM;
	} else {
		hw_features = NETIF_F_SG | NETIF_F_HW_CSUM | NETIF_F_TSO;
		features = hw_features | NETIF_F_RXCSUM;
	}
	dev->netdev_ops = &kwnet_ops;
	dev->hw_features = hw_features;
	dev->features = features;
	dev->max_mtu = 65535 - ETH_HLEN - 4;
#ifdef KWNET_XDP
	spin_lock_init(&priv->xdp.lock);
	INIT_WORK(&priv->xdp.work, kwnet_xdp_work);
	dev->ethtool_ops = &kwnet_ethtool_ops;
	dev->xdp_features = NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_REDIRECT |
			    NETDEV_XDP_ACT_NDO_XMIT;
#endif
	init_mtu = mtu ? mtu : (unsigned int)(init & KWNET_INIT_MTU_MASK);
	if (!init_mtu)
		init_mtu = ETH_DATA_LEN;
	dev->mtu = clamp_t(unsigned int, init_mtu, ETH_MIN_MTU, dev->max_mtu);
	if (is_valid_ether_addr(mac))
		eth_hw_addr_set(dev, mac);
	else
		eth_hw_addr_random(dev);
#if defined(KWNET_XDP) && defined(CONFIG_SMP)
	INIT_WORK(&priv->xdp.rx_work, kwnet_rx_work);
	set_bit(NAPI_STATE_NO_BUSY_POLL, &priv->napi.state);
#endif
	netif_napi_add(dev, &priv->napi, kwnet_poll);
#ifdef CONFIG_SMP
	skb_queue_head_init(&priv->txq);
	INIT_WORK(&priv->tx_work, kwnet_tx_work);
#endif
	netif_carrier_off(dev);

	err = request_irq(WASM_IRQ_NET, kwnet_irq, 0, "kwnet", dev);
	if (err)
		goto err_napi;
	err = register_netdev(dev);
	if (err)
		goto err_irq;
	netdev_info(dev, "kwnet host network, MAC %pM, MTU %u\n",
		    dev->dev_addr, dev->mtu);
	return 0;

err_irq:
	free_irq(WASM_IRQ_NET, dev);
err_napi:
	netif_napi_del(&priv->napi);
	kvfree(priv->bounce);
err_free:
	free_netdev(dev);
	return err;
}
device_initcall(kwnet_init);
