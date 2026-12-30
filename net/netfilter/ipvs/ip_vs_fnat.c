// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 unkernel contributors
/* IPv4 IPVS full NAT. The IPVS connection owns the translated tuple. */
#include <linux/icmp.h>
#include <linux/inetdevice.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/checksum.h>
#include <net/ip.h>
#include <net/ip_vs.h>
#include <net/route.h>

/* Serialize concurrent first packets for one client tuple, including
 * during table migration. Normal hits never enter this path.
 */
static spinlock_t first_packet[256] = {
	[0 ... 255] = __SPIN_LOCK_UNLOCKED(first_packet)
};

struct ip_vs_conn *ip_vs_fnat_new(struct ip_vs_conn_param *p,
				  struct ip_vs_dest *dest, struct sk_buff *skb,
				  bool *existing)
{
	spinlock_t *lock;	/* client tuple stripe */
	struct ip_vs_conn *cp;

	if (!skb->dev || skb->dev->flags & IFF_LOOPBACK ||
	    !rt_is_input_route(skb_rtable(skb)) || !p->cport ||
	    ip_hdr(skb)->protocol != p->protocol)
		return NULL;
	lock = &first_packet[hash_32((__force u32)p->caddr->ip ^ ntohs(p->cport), 8)];
	spin_lock_bh(lock);
	cp = ip_vs_conn_in_get(p);
	if (cp) {
		*existing = true;
	} else {
		p->fnat_skb = skb;
		cp = ip_vs_conn_new(p, dest->af, &dest->addr,
				    dest->port ?: p->vport, 0, dest, skb->mark);
	}
	spin_unlock_bh(lock);
	return cp;
}

/* An RS route cached by destination alone cannot represent source policy
 * rules. On the first request retain the route proven for this source.
 */
static struct rtable *fnat_route(struct ip_vs_conn *cp, struct sk_buff *skb,
				 bool reply, struct flowi4 *fl)
{
	*fl = (struct flowi4) {
		.daddr = reply ? cp->caddr.ip : cp->daddr.ip,
		.saddr = reply ? cp->vaddr.ip : cp->laddr,
		.fl4_dport = reply ? cp->cport : cp->dport,
		.fl4_sport = reply ? cp->vport : cp->lport,
		.flowi4_proto = cp->protocol,
		.flowi4_mark = skb->mark,
	};
	return ip_route_output_key(cp->ipvs->net, fl);
}

static bool remote(struct rtable *rt)
{
	return !IS_ERR(rt) && rt->rt_type == RTN_UNICAST &&
	       !(rt->rt_flags & RTCF_LOCAL) && netif_running(rt->dst.dev);
}

bool ip_vs_fnat_bind(struct ip_vs_conn *cp, struct sk_buff *skb)
{
	struct netns_ipvs *ipvs = cp->ipvs;
	struct ip_vs_conn_param reverse;
	union nf_inet_addr local = {};
	struct ip_vs_conn *old;
	struct rtable *rt;
	struct flowi4 fl;
	int index;

	cp->laddr = 0;
	cp->lport = 0;
	rt = fnat_route(cp, skb, false, &fl);
	if (!remote(rt))
		goto error;
	index = rt->dst.dev->ifindex;
	ip_rt_put(rt);
	if (!ip_vs_fnat_reserve(cp, index, fl.saddr))
		return false;
	rt = fnat_route(cp, skb, false, &fl);
	if (!remote(rt) || rt->dst.dev->ifindex != index ||
	    __ip_dev_find(ipvs->net, cp->laddr, false) != rt->dst.dev)
		goto rollback;

	local.ip = cp->laddr;
	ip_vs_conn_fill_param(ipvs, AF_INET, cp->protocol, &cp->daddr, cp->dport,
			      &local, cp->lport, &reverse);
	old = ip_vs_conn_out_get(&reverse);
	if (old) {
		__ip_vs_conn_put(old);
		goto rollback;
	}
	skb_dst_drop(skb);
	skb_dst_set(skb, &rt->dst);
	return true;
rollback:
	ip_vs_fnat_release(cp, true);
error:
	if (!IS_ERR(rt))
		ip_rt_put(rt);
	ip_vs_fnat_route_error(ipvs);
	return false;
}

bool ip_vs_fnat_redirect(struct sk_buff *skb, struct ip_vs_conn *cp, bool reply)
{
	struct flowi4 fl;
	struct rtable *rt;

	if (!skb->dev || skb->dev->flags & IFF_LOOPBACK)
		return false;
	if (!reply && rt_is_output_route(skb_rtable(skb)))
		return true; /* Just resolved by ip_vs_fnat_bind(). */
	rt = fnat_route(cp, skb, reply, &fl);
	if (!remote(rt) ||
	    (!reply && __ip_dev_find(cp->ipvs->net, cp->laddr, false) != rt->dst.dev)) {
		if (!IS_ERR(rt))
			ip_rt_put(rt);
		ip_vs_fnat_route_error(cp->ipvs);
		return false;
	}
	skb_dst_drop(skb);
	skb_dst_set(skb, &rt->dst);
	return true;
}

/* Translate the quoted packet back to the tuple seen by the recipient.
 * A short TCP quote need not include the checksum field.
 */
static bool fnat_icmp(struct sk_buff *skb, struct ip_vs_conn *cp,
		      struct ip_vs_iphdr *ciph, bool reply)
{
	__be32 src = reply ? cp->caddr.ip : cp->daddr.ip;
	__be32 dst = reply ? cp->vaddr.ip : cp->laddr;
	__be16 sport = reply ? cp->cport : cp->dport;
	__be16 dport = reply ? cp->vport : cp->lport;
	bool tcp = cp->protocol == IPPROTO_TCP;
	unsigned int off = ip_hdrlen(skb);
	unsigned int len = ciph->len + (tcp ? offsetofend(struct tcphdr, check) :
					sizeof(struct udphdr));
	struct iphdr *outer, *inner;
	struct icmphdr *icmp;
	struct udphdr *ports;
	__sum16 *check;

	if (ciph->off != off + sizeof(*icmp) || skb->len < ciph->len + 8 ||
	    skb_ensure_writable(skb, min(len, skb->len)))
		return false;
	outer = ip_hdr(skb);
	icmp = (void *)outer + off;
	inner = (void *)(icmp + 1);
	if (inner->ihl * 4 != ciph->len - ciph->off ||
	    outer->daddr != inner->saddr || (inner->frag_off & htons(IP_OFFSET)))
		return false;
	ports = (void *)outer + ciph->len;
	if (skb->len >= len) {
		check = tcp ? &((struct tcphdr *)ports)->check : &ports->check;
		if (tcp || *check) {
			csum_replace4(check, inner->saddr, src);
			csum_replace4(check, inner->daddr, dst);
			csum_replace2(check, ports->source, sport);
			csum_replace2(check, ports->dest, dport);
			if (!tcp && !*check)
				*check = CSUM_MANGLED_0;
		}
	}
	if (outer->saddr == inner->daddr)
		outer->saddr = dst;
	outer->daddr = src;
	inner->saddr = src;
	inner->daddr = dst;
	ports->source = sport;
	ports->dest = dport;
	ip_send_check(inner);
	ip_send_check(outer);
	icmp->checksum = 0;
	icmp->checksum = csum_fold(skb_checksum(skb, off, skb->len - off, 0));
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	return true;
}

/* TCP and UDP share their first two fields. Offload engines checksum the
 * new ports themselves; only adjust the pseudo header for CHECKSUM_PARTIAL.
 */
bool ip_vs_fnat_rewrite(struct sk_buff *skb, struct ip_vs_conn *cp,
			struct ip_vs_iphdr *ciph, bool reply)
{
	__be32 src = reply ? cp->vaddr.ip : cp->laddr;
	__be32 dst = reply ? cp->caddr.ip : cp->daddr.ip;
	__be16 sport = reply ? cp->vport : cp->lport;
	__be16 dport = reply ? cp->cport : cp->dport;
	bool tcp = cp->protocol == IPPROTO_TCP;
	unsigned int off = ip_hdrlen(skb);
	struct iphdr *iph;
	struct udphdr *ports;
	__sum16 *check;

	if (ip_vs_iph_icmp(ciph))
		return fnat_icmp(skb, cp, ciph, reply);
	if (skb_ensure_writable(skb, off + (tcp ? sizeof(struct tcphdr) :
					    sizeof(struct udphdr))))
		return false;
	iph = ip_hdr(skb);
	ports = (void *)iph + off;
	check = tcp ? &((struct tcphdr *)ports)->check : &ports->check;
	if (tcp || *check || skb->ip_summed == CHECKSUM_PARTIAL) {
		inet_proto_csum_replace4(check, skb, iph->saddr, src, true);
		inet_proto_csum_replace4(check, skb, iph->daddr, dst, true);
		inet_proto_csum_replace2(check, skb, ports->source, sport, false);
		inet_proto_csum_replace2(check, skb, ports->dest, dport, false);
		if (!tcp && !*check)
			*check = CSUM_MANGLED_0;
	}
	ports->source = sport;
	ports->dest = dport;
	iph->saddr = src;
	iph->daddr = dst;
	ip_send_check(iph);
	return true;
}
