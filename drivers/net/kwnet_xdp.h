/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
static void kwnet_stats(struct net_device *dev, struct ethtool_stats *stats, u64 *data)
{
	struct kwnet *priv = netdev_priv(dev);
	int i;

	for (i = 0; i < KW_COUNT; i++)
		data[i] = atomic64_read(&priv->xdp.stats[i]);
}

static const struct ethtool_ops kwnet_ethtool_ops = {
	.get_sset_count = kwnet_count,
	.get_strings = kwnet_strings,
	.get_ethtool_stats = kwnet_stats,
};

static int kwnet_bpf(struct net_device *dev, struct netdev_bpf *bpf)
{
	struct kwnet *priv = netdev_priv(dev);
	struct bpf_prog *old;

	if (bpf->command != XDP_SETUP_PROG) {
		if (bpf->command == XDP_SETUP_PROG_HW)
			NL_SET_ERR_MSG_MOD(bpf->extack, "XDP hardware offload unavailable");
		return -EOPNOTSUPP;
	}
	if (bpf->prog && dev->mtu > KWNET_MTU) {
		NL_SET_ERR_MSG_MOD(bpf->extack, "MTU exceeds the linear XDP buffer");
		return -EINVAL;
	}
	dev->max_mtu = bpf->prog ? KWNET_MTU : KWNET_MAX_MTU;
	old = rcu_replace_pointer(priv->xdp.prog, bpf->prog, 1);
	if (old)
		bpf_prog_put(old);
	return 0;
}

static bool kwnet_frame_ok(struct net_device *dev, unsigned int len)
{
	return len >= ETH_HLEN && len <= READ_ONCE(dev->mtu) + VLAN_ETH_HLEN;
}

/* Producers may run on other CPUs. Accept a prefix only. The work item
 * owns every accepted frame, even on a short host write or device stop.
 */
static int kwnet_xdp_xmit(struct net_device *dev, int n, struct xdp_frame **frames, u32 flags)
{
	struct kwnet *priv = netdev_priv(dev);
	struct kwnet_xdp *x = &priv->xdp;
	int i;

	if (flags & ~XDP_XMIT_FLAGS_MASK || n < 0)
		return -EINVAL;
	guard(spinlock_bh)(&x->lock);
	if (!x->active)
		return -ENETDOWN;
	for (i = 0; i < n; i++) {
		if (xdp_frame_has_frags(frames[i]) || !kwnet_frame_ok(dev, frames[i]->len))
			break;
		if (x->tail - x->head == KWNET_XMIT_DEPTH) {
			KW_INC(priv, xmit_full);
			break;
		}
		x->frames[x->tail++ % KWNET_XMIT_DEPTH] = frames[i];
	}
	if (i) {
		atomic64_add(i, &x->stats[KW_xmit_accepted]);
		if (smp_processor_id())
			atomic64_add(i, &x->stats[KW_xmit_remote]);
		queue_work_on(0, system_highpri_wq, &x->work);
	}
	return i;
}

static struct xdp_frame *kwnet_pop(struct kwnet_xdp *x)
{
	guard(spinlock_bh)(&x->lock);
	if (x->head == x->tail)
		return NULL;
	return x->frames[x->head++ % KWNET_XMIT_DEPTH];
}

static void kwnet_xdp_work(struct work_struct *work)
{
	struct kwnet_xdp *x = container_of(work, struct kwnet_xdp, work);
	struct kwnet *priv = container_of(x, struct kwnet, xdp);
	struct xdp_frame *f;
	int left = KWNET_XMIT_DEPTH;

	while (left-- && (f = kwnet_pop(x))) {
		if (wasm_driver_net_send(f->data, f->len) == f->len)
			KW_INC(priv, xmit_sent);
		else
			KW_INC(priv, xmit_error);
		xdp_return_frame(f);
	}
}

static int kwnet_xdp_open(struct kwnet *priv)
{
	struct kwnet_xdp *x = &priv->xdp;
	int err;

	err = xdp_rxq_info_reg(&x->rxq, priv->dev, 0, priv->napi.napi_id);
	if (err)
		return err;
	err = xdp_rxq_info_reg_mem_model(&x->rxq, MEM_TYPE_PAGE_ORDER0, NULL);
	if (err) {
		xdp_rxq_info_unreg(&x->rxq);
		return err;
	}
	guard(spinlock_bh)(&x->lock);
	x->active = true;
	return 0;
}

static void kwnet_xdp_stop(struct kwnet *priv)
{
	struct kwnet_xdp *x = &priv->xdp;
	struct xdp_frame *f;

#ifdef CONFIG_SMP
	cancel_work_sync(&x->rx_work);
#endif
	cancel_work_sync(&x->work);
	while ((f = kwnet_pop(x))) {
		KW_INC(priv, xmit_cancelled);
		xdp_return_frame(f);
	}
	xdp_rxq_info_unreg(&x->rxq);
}

/* Boot-only test. A single submission holds the lock for the whole
 * batch, so the overflow is deterministic even with a concurrent worker.
 */
static int kwnet_test_batch(struct kwnet *priv)
{
	struct xdp_frame *frames[KWNET_XMIT_DEPTH + 1];
	int i, accepted = 0, err = -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(frames); i++) {
		u8 *data = (u8 *)get_zeroed_page(GFP_KERNEL);
		struct xdp_buff xdp = {};

		if (!data)
			goto out;
		xdp_init_buff(&xdp, PAGE_SIZE, &priv->xdp.rxq);
		xdp_prepare_buff(&xdp, data, KWNET_HEAD, 64, true);
		((u8 *)xdp.data)[12] = 0x88;
		((u8 *)xdp.data)[13] = 0xb7;
		((u8 *)xdp.data)[14] = i;
		frames[i] = xdp_convert_buff_to_frame(&xdp);
		if (!frames[i]) {
			xdp_return_buff(&xdp);
			goto out;
		}
	}
	accepted = kwnet_xdp_xmit(priv->dev, i, frames, XDP_XMIT_FLUSH);
	flush_work(&priv->xdp.work);
	err = accepted == KWNET_XMIT_DEPTH ? 0 : -EIO;
out:
	while (i > max(accepted, 0))
		xdp_return_frame(frames[--i]);
	return err;
}

static void kwnet_run_xdp(struct kwnet *priv, struct bpf_prog *prog, long len, bool *flush)
{
	struct net_device *dev = priv->dev;
	struct xdp_buff xdp = {};
	struct sk_buff *skb;
	unsigned int bytes;
	u8 *page;
	u32 act;

	if (len > KWNET_CAP) {
		KW_INC(priv, rx_long);
		goto discard;
	}
	page = (u8 *)__get_free_page(GFP_ATOMIC);
	if (!page) {
		KW_INC(priv, rx_nomem);
		goto discard;
	}
	xdp_init_buff(&xdp, PAGE_SIZE, &priv->xdp.rxq);
	xdp_prepare_buff(&xdp, page, KWNET_HEAD, len, true);
	if (wasm_driver_net_recv(xdp.data, len) != len) {
		KW_INC(priv, rx_mismatch);
		goto drop;
	}
	KW_INC(priv, xdp_run);
	act = bpf_prog_run_xdp(prog, &xdp);
	bytes = xdp.data_end - xdp.data;
	switch (act) {
	case XDP_PASS:
		KW_INC(priv, xdp_pass);
		skb = bytes >= ETH_HLEN ? xdp_build_skb_from_buff(&xdp) : NULL;
		if (!skb) {
			KW_INC(priv, xdp_pass_error);
			goto drop;
		}
		KW_INC(priv, rx_skb);
		skb->ip_summed = CHECKSUM_NONE;
		dev->stats.rx_packets++;
		dev->stats.rx_bytes += bytes;
		napi_gro_receive(&priv->napi, skb);
		return;
	case XDP_TX:
		KW_INC(priv, xdp_tx);
		if (!kwnet_frame_ok(dev, bytes) || wasm_driver_net_send(xdp.data, bytes) != bytes) {
			KW_INC(priv, xdp_tx_error);
			goto drop;
		}
		xdp_return_buff(&xdp);
		return;
	case XDP_REDIRECT:
		KW_INC(priv, xdp_redirect);
		if (bytes >= ETH_HLEN && !xdp_do_redirect(dev, &xdp, prog)) {
			*flush = true;
			return;
		}
		KW_INC(priv, xdp_redirect_error);
		goto drop;
	case XDP_DROP:
		KW_INC(priv, xdp_drop);
		goto drop;
	case XDP_ABORTED:
		KW_INC(priv, xdp_aborted);
		break;
	default:
		KW_INC(priv, xdp_invalid);
		bpf_warn_invalid_xdp_action(dev, prog, act);
		break;
	}
	trace_xdp_exception(dev, prog, act);
drop:
	xdp_return_buff(&xdp);
	dev->stats.rx_dropped++;
	return;
discard:
	wasm_driver_net_recv(NULL, 0);
	dev->stats.rx_dropped++;
}
