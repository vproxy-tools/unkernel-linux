// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 unkernel contributors
/* Local address selection and port ownership for IPv4 IPVS full NAT. */
#include <linux/hashtable.h>
#include <linux/inetdevice.h>
#include <linux/proc_fs.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <net/inet_hashtables.h>
#include <net/ip_vs.h>
#include <net/udp.h>
#include <net/net_namespace.h>

#define FNAT_BLOCKS 8
#define FNAT_PERIOD (5 * HZ)

/* The allocation domain is independent of the device, VIP and RS. Keep a
 * port reserved for at least one rotation after the IPVS timeout expires.
 */
struct fnat_ports {
	spinlock_t lock;	/* bitmap, quarantine and counters */
	u32 used;
	u32 pending;
	u32 next[FNAT_BLOCKS];
	u64 borrowed;
	u64 conflicts;
	u64 full;
	u32 phase;
	unsigned long *map;
	unsigned long *delay[2];
};

struct fnat_ip {
	struct hlist_node node;
	struct rcu_head rcu;
	__be32 addr;
	int last_pool;
	bool present;
	bool vip;
	bool next_vip;
	bool tagged;
	struct fnat_ports ports[2];
	unsigned long bits[];
};

struct fnat_device {
	struct list_head list;
	int index;
	bool drain;
	bool stale;
	u32 __percpu *cursor;
	unsigned int tagged;
	unsigned int count;
	struct fnat_ip *ips[];
};

struct fnat_set {
	struct list_head devices;
	u32 proto;
	u32 low;
	u32 high;
};

struct ip_vs_fnat_net {
	struct net *net;
	struct mutex update;	/* serializes snapshots and configuration */
	struct delayed_work work;
	DECLARE_HASHTABLE(addrs, 8);
	struct fnat_set __rcu *set;
	unsigned long rotate;
	unsigned long generation;
	bool enabled;
	bool stale;
	atomic64_t exhausted;
	atomic64_t unavailable;
	atomic64_t retried;
	atomic64_t refresh_failed;
	atomic64_t route_failed;
	atomic64_t rollbacks;
	atomic64_t sync_skipped;
};

static struct fnat_ip *find_ip(struct ip_vs_fnat_net *fn, __be32 addr)
{
	struct fnat_ip *ip;

	hash_for_each_possible_rcu(fn->addrs, ip, node, (__force u32)addr,
				   lockdep_is_held(&fn->update))
		if (ip->addr == addr)
			return ip;
	return NULL;
}

static bool busy(struct fnat_ip *ip)
{
	return READ_ONCE(ip->ports[0].used) || READ_ONCE(ip->ports[1].used);
}

static struct fnat_ip *new_ip(struct ip_vs_fnat_net *fn, __be32 addr,
			      unsigned int nbits)
{
	unsigned int words = BITS_TO_LONGS(nbits);
	struct fnat_ip *ip;
	int i;

	ip = kvzalloc(struct_size(ip, bits, words * 6), GFP_KERNEL);
	if (!ip)
		return NULL;
	ip->addr = addr;
	for (i = 0; i < 2; i++) {
		struct fnat_ports *p = &ip->ports[i];

		spin_lock_init(&p->lock);
		p->map = ip->bits + words * 3 * i;
		p->delay[0] = p->map + words;
		p->delay[1] = p->map + 2 * words;
	}
	hash_add_rcu(fn->addrs, &ip->node, (__force u32)addr);
	return ip;
}

static void rotate(struct ip_vs_fnat_net *fn, unsigned int nbits)
{
	struct fnat_ip *ip;
	int i, b;

	if (time_before(jiffies, fn->rotate))
		return;
	fn->rotate = jiffies + FNAT_PERIOD;
	hash_for_each(fn->addrs, b, ip, node) {
		for (i = 0; i < 2; i++) {
			struct fnat_ports *p = &ip->ports[i];
			unsigned long *ready;
			unsigned int n;

			spin_lock_bh(&p->lock);
			p->phase ^= 1;
			ready = p->delay[p->phase];
			n = bitmap_weight(ready, nbits);
			if (n) {
				bitmap_andnot(p->map, p->map, ready, nbits);
				bitmap_zero(ready, nbits);
				p->pending -= n;
				WRITE_ONCE(p->used, p->used - n);
			}
			spin_unlock_bh(&p->lock);
		}
	}
}

static void free_set(struct fnat_set *set)
{
	struct fnat_device *d, *tmp;

	if (!set)
		return;
	list_for_each_entry_safe(d, tmp, &set->devices, list) {
		list_del(&d->list);
		free_percpu(d->cursor);
		kvfree(d);
	}
	kfree(set);
}

static void prune(struct ip_vs_fnat_net *fn, bool all)
{
	struct hlist_node *tmp;
	struct fnat_ip *ip;
	int b;

	hash_for_each_safe(fn->addrs, b, tmp, ip, node) {
		/* Once all users of the previous snapshot have finished,
		 * an idle, untagged address no longer needs a drain marker.
		 */
		if (!ip->tagged && !busy(ip))
			WRITE_ONCE(ip->last_pool, 0);
		if (!all && (ip->present || busy(ip)))
			continue;
		hash_del_rcu(&ip->node);
		kvfree_rcu(ip, rcu);
	}
}

static int add_device(struct ip_vs_fnat_net *fn, struct fnat_set *set,
		      struct net_device *dev)
{
	struct in_device *in = __in_dev_get_rtnl(dev);
	struct fnat_device *d;
	struct in_ifaddr *ifa;
	struct fnat_ip *ip;
	unsigned int n = 0;
	int b;

	if (!in || !(dev->flags & IFF_UP) || dev->flags & IFF_LOOPBACK)
		return 0;
	in_dev_for_each_ifa_rtnl(ifa, in)
		n++;
	if (!n)
		return 0;
	d = kvzalloc(struct_size(d, ips, n), GFP_KERNEL);
	if (!d)
		return -ENOMEM;
	list_add_tail(&d->list, &set->devices);
	d->index = dev->ifindex;
	d->cursor = alloc_percpu(u32);
	if (!d->cursor)
		return -ENOMEM;
	in_dev_for_each_ifa_rtnl(ifa, in) {
		__be32 addr = ifa->ifa_local;
		bool tagged = ifa->ifa_proto == set->proto;

		if (tagged)
			d->drain = true;
		if (ifa->ifa_scope >= RT_SCOPE_HOST ||
		    ifa->ifa_flags & (IFA_F_TENTATIVE | IFA_F_DEPRECATED | IFA_F_DADFAILED) ||
		    ipv4_is_zeronet(addr) || ipv4_is_loopback(addr) ||
		    ipv4_is_multicast(addr) || ipv4_is_lbcast(addr))
			continue;
		ip = find_ip(fn, addr);
		if (!ip)
			ip = new_ip(fn, addr, set->high - set->low + 1);
		if (!ip)
			return -ENOMEM;
		ip->present = true;
		d->ips[d->count++] = ip;
		if (tagged) {
			ip->tagged = true;
			WRITE_ONCE(ip->last_pool, d->index);
			swap(d->ips[d->tagged], d->ips[d->count - 1]);
			d->tagged++;
		}
	}
	/* Keep auto from falling back to a primary address during drain. */
	hash_for_each(fn->addrs, b, ip, node)
		if (ip->last_pool == d->index)
			d->drain = true;
	return 0;
}

/* A VIP may have been configured before the first FNAT destination.
 * Visit both tables during a resize. Only the last completed scan is
 * visible to new connections.
 */
static void exclude_vips(struct ip_vs_fnat_net *fn)
{
	struct netns_ipvs *ipvs = net_ipvs(fn->net);
	DECLARE_IP_VS_RHT_WALK_BUCKETS_RCU();
	struct hlist_bl_head *head;
	struct ip_vs_service *svc;
	struct hlist_bl_node *e;
	struct fnat_ip *ip;
	int b;

	down_read(&ipvs->svc_replace_sem);
	rcu_read_lock();
	ip_vs_rht_walk_buckets_rcu(ipvs->svc_table, head) {
		hlist_bl_for_each_entry_rcu(svc, e, head, s_list) {
			if (svc->af != AF_INET || svc->fwmark)
				continue;
			ip = find_ip(fn, svc->addr.ip);
			if (ip)
				ip->next_vip = true;
		}
	}
	rcu_read_unlock();
	up_read(&ipvs->svc_replace_sem);
	hash_for_each(fn->addrs, b, ip, node) {
		WRITE_ONCE(ip->vip, ip->next_vip);
		ip->next_vip = false;
	}
}

void ip_vs_fnat_vip(struct netns_ipvs *ipvs, __be32 addr)
{
	struct ip_vs_fnat_net *fn = ipvs->fnat;
	struct fnat_ip *ip;

	if (!READ_ONCE(fn->enabled))
		return;
	mutex_lock(&fn->update);
	ip = find_ip(fn, addr);
	if (ip)
		WRITE_ONCE(ip->vip, true);
	mutex_unlock(&fn->update);
}

/* RTNL stabilizes the devices and their address lists. No allocation or
 * address enumeration on the packet path. A failed rebuild stays closed.
 */
static int refresh(struct ip_vs_fnat_net *fn, u32 proto, u32 low, u32 high)
{
	struct fnat_set *set, *old;
	struct net_device *dev;
	struct fnat_ip *ip;
	int b, err = 0;

	mutex_lock(&fn->update);
	rtnl_lock();
	old = rcu_dereference_protected(fn->set, 1);
	rotate(fn, old->high - old->low + 1);
	if (!proto) {
		proto = old->proto;
		low = old->low;
		high = old->high;
	}
	set = kzalloc_obj(*set);
	if (!set) {
		err = -ENOMEM;
		goto failed;
	}
	INIT_LIST_HEAD(&set->devices);
	set->low = low;
	set->high = high;
	set->proto = proto;
	if (old->low != low || old->high != high || old->proto != proto) {
		bool stale = READ_ONCE(fn->stale);

		WRITE_ONCE(fn->stale, true);
		synchronize_rcu();
		hash_for_each(fn->addrs, b, ip, node) {
			if (busy(ip)) {
				/* Restore allocation against the unchanged view. */
				smp_store_release(&fn->stale, stale);
				err = -EBUSY;
				goto out;
			}
		}
		/* No ports remain. Publish an empty view of the new geometry
		 * before invalidating the address objects in the old one.
		 */
		rcu_assign_pointer(fn->set, set);
		synchronize_rcu();
		free_set(old);
		prune(fn, true);
		old = set;
		set = kmemdup(old, sizeof(*old), GFP_KERNEL);
		if (!set) {
			err = -ENOMEM;
			goto failed;
		}
		INIT_LIST_HEAD(&set->devices);
	}
	hash_for_each(fn->addrs, b, ip, node) {
		ip->present = false;
		ip->tagged = false;
	}
	for_each_netdev(fn->net, dev) {
		err = add_device(fn, set, dev);
		if (err)
			goto failed;
	}
	exclude_vips(fn);
	rcu_assign_pointer(fn->set, set);
	set = old;
	fn->generation++;
	/* Publish geometry before allocation resumes in ip_vs_fnat_reserve(). */
	smp_store_release(&fn->stale, false);
	goto out;
failed:
	WRITE_ONCE(fn->stale, true);
	atomic64_inc(&fn->refresh_failed);
out:
	rtnl_unlock();
	if (!err) {
		synchronize_rcu();
		prune(fn, false);
	}
	free_set(set);
	mutex_unlock(&fn->update);
	return err;
}

static void fnat_work(struct work_struct *work)
{
	struct ip_vs_fnat_net *fn = container_of(to_delayed_work(work),
						struct ip_vs_fnat_net, work);

	refresh(fn, 0, 0, 0);
	queue_delayed_work(system_dfl_long_wq, &fn->work, FNAT_PERIOD);
}

static void notify_dev(struct net_device *dev)
{
	struct net *net = dev_net(dev);
	struct fnat_device *d;
	struct fnat_set *set;
	struct ip_vs_fnat_net *fn;
	struct netns_ipvs *ipvs;

	rcu_read_lock();
	ipvs = READ_ONCE(net->ipvs);
	fn = ipvs ? READ_ONCE(ipvs->fnat) : NULL;
	if (fn && READ_ONCE(fn->enabled)) {
		set = rcu_dereference(fn->set);
		list_for_each_entry(d, &set->devices, list)
			if (d->index == dev->ifindex)
				WRITE_ONCE(d->stale, true);
		mod_delayed_work(system_dfl_long_wq, &fn->work, 0);
	}
	rcu_read_unlock();
}

static int address_event(struct notifier_block *nb, unsigned long event, void *data)
{
	struct in_ifaddr *ifa = data;

	notify_dev(ifa->ifa_dev->dev);
	return NOTIFY_DONE;
}

static int device_event(struct notifier_block *nb, unsigned long event, void *data)
{
	if (event == NETDEV_DOWN || event == NETDEV_UP || event == NETDEV_UNREGISTER)
		notify_dev(netdev_notifier_info_to_dev(data));
	return NOTIFY_DONE;
}

static struct notifier_block addr_nb = { .notifier_call = address_event };
static struct notifier_block dev_nb = { .notifier_call = device_event };

int ip_vs_fnat_init(void)
{
	int err = register_inetaddr_notifier(&addr_nb);

	if (err)
		return err;
	err = register_netdevice_notifier(&dev_nb);
	if (err)
		unregister_inetaddr_notifier(&addr_nb);
	return err;
}

void ip_vs_fnat_exit(void)
{
	unregister_netdevice_notifier(&dev_nb);
	unregister_inetaddr_notifier(&addr_nb);
}

static int fnat_show(struct seq_file *seq, void *v)
{
	struct ip_vs_fnat_net *fn = pde_data(file_inode(seq->file));
	struct fnat_device *dev;
	struct fnat_set *set;
	struct fnat_ip *ip;
	int i, b;

	mutex_lock(&fn->update);
	set = rcu_dereference_protected(fn->set, 1);
	seq_printf(seq, "generation=%lu stale=%d proto=%u low=%u high=%u\n",
		   fn->generation, READ_ONCE(fn->stale), set->proto, set->low, set->high);
	seq_printf(seq, "exhausted=%lld unavailable=%lld retry=%lld refresh_failed=%lld route_failed=%lld rollbacks=%lld sync_skipped=%lld\n",
		   atomic64_read(&fn->exhausted), atomic64_read(&fn->unavailable),
		   atomic64_read(&fn->retried), atomic64_read(&fn->refresh_failed),
		   atomic64_read(&fn->route_failed), atomic64_read(&fn->rollbacks),
		   atomic64_read(&fn->sync_skipped));
	list_for_each_entry(dev, &set->devices, list) {
		seq_printf(seq, "ifindex=%d tagged=%u draining=%d invalid=%d\n", dev->index,
			   dev->tagged, !dev->tagged && dev->drain, READ_ONCE(dev->stale));
		for (i = 0; i < dev->count; i++)
			seq_printf(seq, "ifindex=%d lip=%pI4 tagged=%d\n", dev->index,
				   &dev->ips[i]->addr, i < dev->tagged);
	}
	hash_for_each(fn->addrs, b, ip, node) {
		for (i = 0; i < 2; i++) {
			struct fnat_ports *p = &ip->ports[i];
			u32 used, pending;
			u64 borrowed, conflicts, full;

			spin_lock_bh(&p->lock);
			used = p->used;
			pending = p->pending;
			borrowed = p->borrowed;
			conflicts = p->conflicts;
			full = p->full;
			spin_unlock_bh(&p->lock);
			seq_printf(seq, "lip=%pI4 %s capacity=%u active=%u pending=%u present=%d vip=%d borrowed=%llu conflicts=%llu full=%llu\n",
				   &ip->addr, i ? "udp" : "tcp", set->high - set->low + 1,
				   used - pending, pending, ip->present, ip->vip,
				   borrowed, conflicts, full);
		}
	}
	mutex_unlock(&fn->update);
	return 0;
}

static int fnat_write(struct file *file, char *buf, size_t size)
{
	struct ip_vs_fnat_net *fn = pde_data(file_inode(file));
	unsigned int proto = 0, low = 0, high = 0;
	char *arg;

	if (!ns_capable(fn->net->user_ns, CAP_NET_ADMIN))
		return -EPERM;
	if (!sysfs_streq(buf, "refresh")) {
		if (strncmp(buf, "config ", 7))
			return -EINVAL;
		buf += 7;
		arg = strsep(&buf, " ");
		if (kstrtouint(arg, 10, &proto) || proto < 4 || proto > U8_MAX || !buf)
			return -EINVAL;
		arg = strsep(&buf, " ");
		if (kstrtouint(arg, 10, &low) || low < 1024 || !buf ||
		    kstrtouint(buf, 10, &high) || low > high || high > U16_MAX)
			return -EINVAL;
	}
	return refresh(fn, proto, low, high);
}

int ip_vs_fnat_net_init(struct netns_ipvs *ipvs)
{
	struct ip_vs_fnat_net *fn = kzalloc_obj(*fn);
	struct fnat_set *set;

	if (!fn)
		return -ENOMEM;
	set = kzalloc_obj(*set);
	if (!set)
		goto err;
	INIT_LIST_HEAD(&set->devices);
	set->low = 16384;
	set->high = 32767;
	set->proto = 200;
	RCU_INIT_POINTER(fn->set, set);
	fn->net = ipvs->net;
	fn->rotate = jiffies;
	mutex_init(&fn->update);
	INIT_DELAYED_WORK(&fn->work, fnat_work);
	if (IS_ENABLED(CONFIG_PROC_FS) &&
	    !proc_create_net_single_write("ip_vs_fnat", 0600, fn->net->proc_net,
					  fnat_show, fnat_write, fn))
		goto err;
	WRITE_ONCE(ipvs->fnat, fn);
	return 0;
err:
	kfree(set);
	kfree(fn);
	return -ENOMEM;
}

void ip_vs_fnat_net_exit(struct netns_ipvs *ipvs)
{
	struct ip_vs_fnat_net *fn = xchg(&ipvs->fnat, NULL);

	if (IS_ENABLED(CONFIG_PROC_FS))
		remove_proc_entry("ip_vs_fnat", fn->net->proc_net);
	synchronize_rcu();
	cancel_delayed_work_sync(&fn->work);
	free_set(rcu_access_pointer(fn->set));
	prune(fn, true);
	kfree(fn);
}

int ip_vs_fnat_enable(struct netns_ipvs *ipvs)
{
	struct ip_vs_fnat_net *fn = ipvs->fnat;
	int err;

	if (READ_ONCE(fn->enabled))
		return 0;
	WRITE_ONCE(fn->enabled, true);
	err = refresh(fn, 0, 0, 0);
	queue_delayed_work(system_dfl_long_wq, &fn->work, FNAT_PERIOD);
	return err;
}

void ip_vs_fnat_sync_skip(struct netns_ipvs *ipvs)
{
	atomic64_inc(&ipvs->fnat->sync_skipped);
}

void ip_vs_fnat_route_error(struct netns_ipvs *ipvs)
{
	atomic64_inc(&ipvs->fnat->route_failed);
}

/* The range must be dedicated to FNAT. Also avoid stealing an existing
 * local socket's traffic when an administrator configured an overlap.
 */
static bool socket_in_use(struct ip_vs_conn *cp, int index, __be32 addr, __be16 port)
{
	struct net *net = cp->ipvs->net;
	struct sock *sk;

	if (cp->protocol == IPPROTO_UDP)
		return __udp4_lib_lookup(net, cp->daddr.ip, cp->dport, addr, port,
					 index, 0, NULL) != NULL;
	sk = inet_lookup(net, NULL, 0, cp->daddr.ip, cp->dport, addr, port, index);
	if (!sk)
		return false;
	sock_gen_put(sk);
	return true;
}

/* CPU-local preference, not ownership. A full block can borrow from any
 * other block and a timeout may run on any CPU. No idle reservation.
 */
static bool reserve(struct fnat_ip *ip, struct fnat_set *set,
		    struct ip_vs_conn *cp, int index)
{
	struct fnat_ports *p = &ip->ports[cp->protocol == IPPROTO_UDP];
	unsigned int nbits = set->high - set->low + 1;
	unsigned int blocks = min_t(u32, nbits, min_t(u32, nr_cpu_ids, FNAT_BLOCKS));
	unsigned int block = raw_smp_processor_id() % blocks;
	unsigned int start = nbits * block / blocks;
	unsigned int end = nbits * (block + 1) / blocks;
	unsigned int pos, attempts = 0;
	__be16 port;

	if (READ_ONCE(ip->vip) || ip->addr == cp->vaddr.ip || ip->addr == cp->caddr.ip)
		return false;
	spin_lock_bh(&p->lock);
	pos = p->next[block] ?: start;
	for (;;) {
		if (p->used == nbits || attempts >= min_t(u32, nbits, 64)) {
			p->full++;
			spin_unlock_bh(&p->lock);
			return false;
		}
		pos = find_next_zero_bit(p->map, nbits, pos);
		if (pos == nbits)
			pos = find_first_zero_bit(p->map, nbits);
		__set_bit(pos, p->map);
		p->next[block] = pos + 1 == nbits ? 0 : pos + 1;
		WRITE_ONCE(p->used, p->used + 1);
		if (pos < start || pos >= end)
			p->borrowed++;
		spin_unlock_bh(&p->lock);
		port = htons(set->low + pos);
		if (!socket_in_use(cp, index, ip->addr, port))
			break;
		spin_lock_bh(&p->lock);
		__clear_bit(pos, p->map);
		WRITE_ONCE(p->used, p->used - 1);
		p->conflicts++;
		attempts++;
		pos++;
	}
	cp->laddr = ip->addr;
	cp->lport = port;
	return true;
}

/* Called before either direction becomes visible, under RCU. */
bool ip_vs_fnat_reserve(struct ip_vs_conn *cp, int index, __be32 src)
{
	struct ip_vs_fnat_net *fn = cp->ipvs->fnat;
	u8 mode = READ_ONCE(cp->dest->fnat_mode);
	struct fnat_device *d;
	struct fnat_set *set;
	unsigned int i, pos;

	/* Pairs with the release after snapshot replacement in refresh(). */
	if (smp_load_acquire(&fn->stale))
		goto unavailable;
	set = rcu_dereference(fn->set);
	list_for_each_entry(d, &set->devices, list) {
		if (d->index != index)
			continue;
		if (READ_ONCE(d->stale))
			goto unavailable;
		if (mode == IPVS_FNAT_ROUTE_ONLY ||
		    (mode == IPVS_FNAT_AUTO && !d->tagged && !d->drain)) {
			for (i = 0; i < d->count; i++) {
				if (d->ips[i]->addr != src)
					continue;
				if (i >= d->tagged && READ_ONCE(d->ips[i]->last_pool) == index &&
				    busy(d->ips[i]))
					goto unavailable;
				if (reserve(d->ips[i], set, cp, index))
					return true;
				goto exhausted;
			}
			goto unavailable;
		}
		if (!d->tagged)
			goto unavailable;
		pos = this_cpu_inc_return(*d->cursor) % d->tagged;
		for (i = 0; i < d->tagged; i++) {
			if (reserve(d->ips[pos], set, cp, index))
				return true;
			atomic64_inc(&fn->retried);
			if (++pos == d->tagged)
				pos = 0;
		}
		goto exhausted;
	}
unavailable:
	atomic64_inc(&fn->unavailable);
	return false;
exhausted:
	atomic64_inc(&fn->exhausted);
	return false;
}

void ip_vs_fnat_release(struct ip_vs_conn *cp, bool rollback)
{
	struct ip_vs_fnat_net *fn = cp->ipvs->fnat;
	struct fnat_ports *p;
	struct fnat_ip *ip;
	unsigned int pos;

	rcu_read_lock();
	ip = find_ip(fn, cp->laddr);
	if (WARN_ON_ONCE(!ip))
		goto out;
	pos = ntohs(cp->lport) - rcu_dereference(fn->set)->low;
	p = &ip->ports[cp->protocol == IPPROTO_UDP];
	spin_lock_bh(&p->lock);
	if (rollback) {
		__clear_bit(pos, p->map);
		WRITE_ONCE(p->used, p->used - 1);
		atomic64_inc(&fn->rollbacks);
	} else {
		__set_bit(pos, p->delay[p->phase]);
		p->pending++;
	}
	spin_unlock_bh(&p->lock);
out:
	rcu_read_unlock();
}
