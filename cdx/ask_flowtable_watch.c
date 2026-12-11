// SPDX-License-Identifier: GPL-2.0-or-later
/* Dependency watches: the neighbour, route, FDB, netdev and switchdev
 * notifiers that invalidate offloaded directions, the invalidation and
 * retirement workers, and the egress hook.
 */
#include "ask_flowtable_internal.h"

/* Caller holds neigh->lock. STALE/DELAY/PROBE still have usable L2 addresses;
 * NOARP is outside this physical Ethernet/ARP contract. Do not keep using a
 * detached object even if its address and NUD state still look usable. */
static bool ft_neigh_matches(struct neighbour *neigh, const u8 *mac)
{
	if (neigh->dead || !ether_addr_equal(neigh->ha, mac))
		return false;
	switch (neigh->nud_state) {
	case NUD_PERMANENT:
	case NUD_REACHABLE:
	case NUD_STALE:
	case NUD_DELAY:
	case NUD_PROBE:
		return true;
	default:
		return false;
	}
}

/* Both tables key on the leading bytes of the address union, so the same
 * pointer resolves an ARP and a neighbour-discovery entry. */
static struct neigh_table *ft_neigh_table(u8 family)
{
	return family == AF_INET6 ? &nd_tbl : &arp_tbl;
}

bool ft_neigh_check(u8 family, struct net_device *dev,
		    const union nf_inet_addr *dst, const u8 *mac)
{
	struct neighbour *neigh = neigh_lookup(ft_neigh_table(family), dst, dev);
	bool valid;

	if (!neigh)
		return false;
	read_lock_bh(&neigh->lock);
	valid = ft_neigh_matches(neigh, mac);
	read_unlock_bh(&neigh->lock);
	neigh_release(neigh);
	return valid;
}

/* Whether the neighbour at @dst is usable and names an address other than
 * @mac: not a neighbour still resolving or gone, but one that has moved. */
bool ft_neigh_moved(u8 family, struct net_device *dev,
		    const union nf_inet_addr *dst, const u8 *mac)
{
	struct neighbour *neigh = neigh_lookup(ft_neigh_table(family), dst, dev);
	bool moved;

	if (!neigh)
		return false;
	read_lock_bh(&neigh->lock);
	moved = ft_neigh_matches(neigh, neigh->ha) && !ether_addr_equal(neigh->ha, mac);
	read_unlock_bh(&neigh->lock);
	neigh_release(neigh);
	return moved;
}

/* The address of the usable neighbour at @dst on @dev, for an admission with
 * no offer to read one from: a translated direction, whose translator resolved
 * the neighbour for its own packets (ask_flowtable_xlat.c). Usable is what
 * ft_neigh_attach() then requires of the same neighbour, so an answer here
 * that changes before the attach is refused there. */
bool ft_neigh_resolve(u8 family, struct net_device *dev,
		      const union nf_inet_addr *dst, u8 *mac)
{
	struct neighbour *neigh = neigh_lookup(ft_neigh_table(family), dst, dev);
	bool valid;

	if (!neigh)
		return false;
	read_lock_bh(&neigh->lock);
	valid = ft_neigh_matches(neigh, neigh->ha) && is_valid_ether_addr(neigh->ha);
	if (valid)
		ether_addr_copy(mac, neigh->ha);
	read_unlock_bh(&neigh->lock);
	neigh_release(neigh);
	return valid;
}

/* A gateway is normally link-local, which a flow endpoint may never be, so
 * this is deliberately weaker than the endpoint test. */
bool ft_nexthop_usable(u8 family, const union nf_inet_addr *next_hop)
{
	int type;

	if (family != AF_INET6)
		return !ipv4_is_multicast(next_hop->ip) && !ipv4_is_zeronet(next_hop->ip) &&
			!ipv4_is_loopback(next_hop->ip) && !ipv4_is_lbcast(next_hop->ip);
	type = ipv6_addr_type(&next_hop->in6);
	return (type & IPV6_ADDR_UNICAST) && !(type & IPV6_ADDR_LOOPBACK);
}

/* The ft_fdb_watch key of a bridged egress: the address the bridge looked its
 * port up under, and the VID, under the adapter's seed. */
static u32 ft_fdb_key(const u8 *mac, u16 vid)
{
	u32 key[2] = {};

	memcpy(key, mac, ETH_ALEN);
	key[1] ^= (u32)vid << 16;
	return jhash2(key, ARRAY_SIZE(key), ft_hash_seed);
}

/* Where a record sits in ft_deps: a device pointer and an SA handle never
 * share a key, the kind kept in the top bits. */
static unsigned long ft_dep_hash(enum ft_dep_kind kind, unsigned long key)
{
	return key ^ ((unsigned long)kind << (BITS_PER_LONG - 2));
}

/* The record of what @key names, or NULL while no published direction depends
 * on it. Under ft_watch_lock, or the transaction, which every change to the
 * records also takes. */
struct ft_dep *ft_dep_find(enum ft_dep_kind kind, unsigned long key)
{
	struct ft_dep *dep;

	hash_for_each_possible(ft_deps, dep, node, ft_dep_hash(kind, key))
		if (dep->kind == kind && dep->key == key)
			return dep;
	return NULL;
}

/* The part a device plays in a direction that depends on it: a port, a device
 * the rule names, or one its walk crossed. ft_crossed_hold() keeps every device
 * the rule names off the crossed list, so the three never overlap, and an
 * unpublish reads the same answer as the publish it undoes. */
static enum ft_device_role ft_dep_role(const struct cdx_ft_entry *entry,
				       const struct ft_dep *dep)
{
	const struct net_device *dev = (const struct net_device *)dep->key;

	if (entry->rule.in == dev || entry->rule.out == dev)
		return FT_DEV_PORT;
	return ft_rule_names(&entry->rule, dev) ? FT_DEV_NAMED : FT_DEV_CROSSED;
}

/* Link an entry to the record of @key, making the record if there is none.
 * In the admission's transaction, which every change to the records takes,
 * so what the lookup found stays until the link is published or given back;
 * the allocation may sleep, and its failure refuses the direction with
 * nothing published. */
static int ft_dep_add(struct cdx_ft_entry *entry, enum ft_dep_kind kind,
		      unsigned long key)
{
	struct ft_dep *dep = ft_dep_find(kind, key);
	struct ft_dep_link *link;
	unsigned int i;

	/* Two links to one record would free it under the second. */
	for (i = 0; dep && i < entry->ndeps; i++)
		if (WARN_ON_ONCE(entry->deps[i].dep == dep))
			return 0;
	if (!dep) {
		dep = kzalloc(sizeof(*dep), GFP_KERNEL);
		if (!dep)
			return -ENOMEM;
		dep->key = key;
		dep->kind = kind;
		INIT_LIST_HEAD(&dep->links);
		spin_lock_bh(&ft_watch_lock);
		hash_add(ft_deps, &dep->node, ft_dep_hash(kind, key));
		spin_unlock_bh(&ft_watch_lock);
	}
	link = &entry->deps[entry->ndeps++];
	INIT_LIST_HEAD(&link->node);
	link->dep = dep;
	link->entry = entry;
	return 0;
}

/* The records of everything an entry depends on that a device event or an
 * SA's deletion names: each device its rule names, each its walk crossed --
 * which ft_crossed_hold() keeps apart from those and from one another -- and
 * the SA at either end, the links sized to exactly those once the crossed
 * devices are known. Before the entry is published, which links it to them
 * (ft_watch_publish()); ft_neigh_detach() gives back whatever this got,
 * published or not. In the transaction, under the admission's RTNL. */
int ft_deps_resolve(struct cdx_ft_entry *entry)
{
	const struct net_device *devs[FT_RULE_DEVICES];
	unsigned int i, n = ft_rule_devices(&entry->rule, devs);
	int rc = 0;

	cdx_ft_assert_held();
	entry->deps = kcalloc(n + entry->ncrossed + !!entry->rule.sa_handle +
			      !!entry->rule.in_sa_handle, sizeof(*entry->deps), GFP_KERNEL);
	if (!entry->deps)
		return -ENOMEM;
	for (i = 0; !rc && i < n; i++)
		rc = ft_dep_add(entry, FT_DEP_DEV, (unsigned long)devs[i]);
	for (i = 0; !rc && i < entry->ncrossed; i++)
		rc = ft_dep_add(entry, FT_DEP_DEV, (unsigned long)entry->crossed[i]);
	if (!rc && entry->rule.sa_handle)
		rc = ft_dep_add(entry, FT_DEP_SA_OUT, entry->rule.sa_handle);
	if (!rc && entry->rule.in_sa_handle)
		rc = ft_dep_add(entry, FT_DEP_SA_IN, entry->rule.in_sa_handle);
	return rc;
}

/* Mark every direction that depends on what @key names, at the cost of those
 * directions alone. Caller holds ft_watch_lock. */
void ft_dep_invalidate(enum ft_dep_kind kind, unsigned long key, atomic64_t *counter)
{
	struct ft_dep *dep = ft_dep_find(kind, key);
	struct ft_dep_link *link;

	lockdep_assert_held(&ft_watch_lock);
	if (!dep)
		return;
	list_for_each_entry(link, &dep->links, node)
		ft_owner_invalidate(link->entry->owner, counter);
}

/* Put an entry on the watch list and into the indexes its dependencies name.
 * Called with ft_watch_lock held. */
static void ft_watch_publish(struct cdx_ft_entry *entry)
{
	unsigned int i;

	list_add_tail(&entry->neigh_list, &ft_neigh_entries);
	if (entry->rule.out_bridge)
		hash_add(ft_fdb_watch, &entry->fdb_node,
			 ft_fdb_key(entry->rule.dst_mac, entry->rule.out_bridge_vid));
	if (entry->neigh)
		hash_add(ft_neigh_watch, &entry->neigh_node, (unsigned long)entry->neigh);
	for (i = 0; i < entry->ndeps; i++) {
		struct ft_dep_link *link = &entry->deps[i];

		list_add_tail(&link->node, &link->dep->links);
		if (link->dep->kind == FT_DEP_DEV)
			link->dep->roles[ft_dep_role(entry, link->dep)]++;
	}
}

int ft_neigh_attach(struct cdx_ft_entry *entry)
{
	struct neighbour *neigh;
	bool valid;

	/* A PPPoE egress has no neighbour to attach. Its Ethernet destination
	 * is the session's concentrator, which no neighbour ever names: a ppp
	 * device is NOARP, arp_constructor() rewrites the key of every
	 * neighbour on it to INADDR_ANY and leaves the hardware address zero,
	 * so there is nothing to validate against and nothing to keep warm.
	 * Publish the entry on the watch list all the same -- that list, and
	 * the device and SA records publication links it to, are how every
	 * route, policy, device and SA change reaches it, and an entry missing
	 * from them is retired by nothing at all. */
	/* A WireGuard egress resolves no neighbour either: its address is made
	 * up (cdx_ft_wg_mac()) and the device itself is the dependency. */
	if (entry->rule.out_session.present || cdx_ft_wg_dev(entry->rule.out)) {
		spin_lock_bh(&ft_watch_lock);
		ft_watch_publish(entry);
		spin_unlock_bh(&ft_watch_lock);
		return 0;
	}
	if (entry->rule.out_tunnel.present) {
		const struct cdx_ft_tunnel *tunnel = &entry->rule.out_tunnel;
		struct net_device *lower;

		/* A tunnel device is NOARP too and resolves nothing; what this
		 * direction depends on is the outer next hop, which lives on
		 * the device below the tunnel in the outer header's family.
		 * That is the neighbour to hold and to watch, and a change to
		 * it is what retires the entry -- the inner next hop on the
		 * tunnel device is a fiction with a zero address. Admission
		 * holds RTNL, so the index still names the device the walk
		 * resolved. */
		lower = __dev_get_by_index(&init_net, tunnel->lower_ifindex);
		if (!lower)
			return -EOPNOTSUPP;
		neigh = neigh_lookup(ft_neigh_table(tunnel->family), &tunnel->nexthop,
				     lower);
	} else {
		/* Neighbours belong to the device the route names, which is
		 * the VLAN subinterface for a tagged flow; the physical port
		 * never sees them. In the next hop's family, which is the
		 * SA's for a flow encrypted by an SA of the other family. */
		neigh = neigh_lookup(ft_neigh_table(entry->rule.next_hop_family),
				     &entry->next_hop, entry->rule.out_logical);
	}
	if (!neigh)
		return -EOPNOTSUPP;
	/* Recheck at watch publication: the mapping may have changed after the
	 * decoder validated it. Publish before hardware insertion so a notifier
	 * during insertion latches invalidation and forces the normal rollback. */
	read_lock_bh(&neigh->lock);
	valid = ft_neigh_matches(neigh, entry->rule.dst_mac);
	if (valid) {
		spin_lock(&ft_watch_lock);
		entry->neigh = neigh;
		ft_watch_publish(entry);
		spin_unlock(&ft_watch_lock);
		ft_neighbour_refs++;
	}
	read_unlock_bh(&neigh->lock);
	if (!valid)
		neigh_release(neigh);
	return valid ? 0 : -EOPNOTSUPP;
}

/* Watch-list membership and neighbour ownership are no longer the same thing:
 * a PPPoE egress is published with no neighbour at all. Unlink by the list's
 * own emptiness, which admission initialises, so this stays correct both for
 * an entry that never reached the list and for one holding no neighbour. The
 * same for each record link, and a record left with no link goes: the one an
 * admission refused after making it as well as one whose last direction this
 * is. In the transaction, as every change to the records is. */
void ft_neigh_detach(struct cdx_ft_entry *entry)
{
	struct neighbour *neigh = entry->neigh;
	unsigned int i;

	spin_lock_bh(&ft_watch_lock);
	if (!list_empty(&entry->neigh_list))
		list_del_init(&entry->neigh_list);
	if (!hlist_unhashed(&entry->fdb_node))
		hash_del(&entry->fdb_node);
	if (!hlist_unhashed(&entry->neigh_node))
		hash_del(&entry->neigh_node);
	for (i = 0; i < entry->ndeps; i++) {
		struct ft_dep_link *link = &entry->deps[i];
		struct ft_dep *dep = link->dep;

		if (!list_empty(&link->node)) {
			list_del_init(&link->node);
			if (dep->kind == FT_DEP_DEV)
				dep->roles[ft_dep_role(entry, dep)]--;
		}
		if (list_empty(&dep->links)) {
			hash_del(&dep->node);
			kfree(dep);
		}
	}
	entry->ndeps = 0;
	spin_unlock_bh(&ft_watch_lock);
	kfree(entry->deps);
	entry->deps = NULL;
	if (!neigh)
		return;
	entry->neigh = NULL;
	ft_neighbour_refs--;
	neigh_release(neigh);
}

bool ft_neigh_used(struct cdx_ft_entry *entry, bool active)
{
	struct neighbour *neigh = entry->neigh;
	bool valid;

	/* Nothing to revalidate for a PPPoE egress, and nothing to solicit:
	 * the ppp device answers no ARP. What replaces the neighbour as this
	 * direction's dependency is the ppp device itself, which the netdev
	 * watch already covers through out_logical. */
	if (!neigh)
		return true;
	read_lock_bh(&neigh->lock);
	valid = ft_neigh_matches(neigh, entry->rule.dst_mac);
	read_unlock_bh(&neigh->lock);
	if (!valid) {
		ft_neigh_invalidate(entry);
		return false;
	}
	/* Classifier hits establish use, not reachability. Let Linux advance
	 * STALE -> DELAY -> PROBE and solicit ARP using its own timers. Never
	 * call neigh_confirm() based on hardware activity, including reverse
	 * traffic. No neighbour/watch lock may be held across the protocol call. */
	if (active && neigh_event_send(neigh, NULL)) {
		ft_neigh_invalidate(entry);
		return false;
	}
	return true;
}

static bool ft_any_entry(const struct cdx_ft_entry *entry, const void *arg)
{
	return true;
}

void ft_invalidate_work(struct work_struct *work)
{
	/* Every bound device has to be flushed, and the flush has to happen
	 * outside the transaction the binding list is walked under, so the walk
	 * copies the list out first. Sized by the bound admission enforces, which
	 * makes the guard below unreachable rather than a silently short flush. */
	struct net_device *devices[CDX_FT_MAX_BINDINGS];
	struct cdx_ft_binding *binding;
	unsigned int n = 0, i;
	int seq;

	cdx_ft_begin();
	/* A pass queued for an event a rearm has since covered finds the latch
	 * clear and has nothing to do. */
	if (!atomic_read(&ft_invalid)) {
		cdx_ft_end();
		return;
	}
	/* Sampled before anything is retired or snapshotted: an event counted
	 * after this has queued a pass of its own. A pass during a failure CDX is
	 * restarting after runs whole like any other: the parked tables' flows
	 * go live after the restart, and the pass has to have flushed them
	 * first. */
	seq = atomic_read(&ft_invalid_seq);
	/* A batch at a time, letting the transaction go between batches.
	 * Nothing is admitted meanwhile, the latch being held, and nothing
	 * rearms: this pass has not published completion. */
	while (ft_retire_batch(ft_any_entry, NULL)) {
		cdx_ft_end();
		cond_resched();
		cdx_ft_begin();
	}
	/* And every bridged pair, which no flow retirement reaches, the same
	 * way. */
	while (ft_l2_retire_batch()) {
		cdx_ft_end();
		cond_resched();
		cdx_ft_begin();
	}
	/* CDX retains failed deletions and owns the hardware latch. Retry until
	 * a barrier or the stopped datapath makes retirement safe. */
	if (cdx_ft_recover()) {
		cdx_ft_end();
		if (!READ_ONCE(ft_stopping))
			queue_delayed_work(cdx_ctl_wq, &ft_work, HZ);
		return;
	}
	list_for_each_entry(binding, &ft_bindings, list) {
		if (WARN_ON_ONCE(n == ARRAY_SIZE(devices)))
			break;
		devices[n++] = binding->dev;
		dev_hold(binding->dev);
	}
	cdx_ft_end();
	/* This flush waits for rule callbacks: end the backend transaction first. */
	for (i = 0; i < n; i++) {
		nf_flow_table_cleanup(devices[i]);
		dev_put(devices[i]);
	}
	cdx_ft_begin();
	if (!ft_invalid_done)
		pr_info("cdx flowtable: invalidated; hardware admission disabled\n");
	/* Publishing completion is this worker's last change of its own, so it
	 * cannot touch a table admitted after it. A later first bind may now
	 * recover if every old binding has gone; a binding parked while this
	 * ran recovers here instead, in the same transaction. */
	ft_invalid_done = true;
	ft_done_seq = seq;
	ft_rearm();
	cdx_ft_end();
}

static bool ft_entry_crosses(const struct cdx_ft_entry *entry, const struct net_device *dev)
{
	unsigned int i;

	for (i = 0; i < entry->ncrossed; i++)
		if (entry->crossed[i] == dev)
			return true;
	return false;
}

/* Every device a flow's forwarding depends on: both physical ports, both
 * logical devices, any bridge between them, and every device the walk crossed
 * on the way down -- a VLAN device under a session, a tunnel or another tag,
 * and the ppp device under a tunnel. A VLAN device carries its own MTU and
 * administrative state, a bridge carries both plus the FDB that chose the
 * egress port, and the device Linux sends from -- a bridge, a VLAN device,
 * the one under a session or a tunnel -- lends the entry its address as the
 * Ethernet source, so a flow depends on each exactly as it depends on the
 * physical port underneath. */
bool ft_entry_uses(const struct cdx_ft_entry *entry, const struct net_device *dev)
{
	return ft_rule_names(&entry->rule, dev) || ft_entry_crosses(entry, dev);
}

static bool ft_device_used(const struct net_device *dev)
{
	struct cdx_ft_binding *binding;
	struct ft_dep *dep;

	lockdep_assert_held(&ft_watch_lock);
	/* Bindings matter before the first flow arrives, and a directional
	 * flow's egress need not have an ingress binding of its own. Compare
	 * pinned device objects, never names or recyclable interface indices:
	 * a published direction that uses the device -- names it or crossed it
	 * (ft_entry_uses()) -- links the device's record. */
	list_for_each_entry(binding, &ft_bindings, list)
		if (binding->dev == dev)
			return true;
	dep = ft_dep_find(FT_DEP_DEV, (unsigned long)dev);
	return dep && !list_empty(&dep->links);
}

/* The strongest part @dev plays here, read off the bindings, which are
 * bounded, and the device's record. Pinned device objects are compared,
 * never names or recyclable interface indices. A physical port is never
 * crossed -- a path's walk ends on it -- so a crossed device is never a
 * port as well. */
static enum ft_device_role ft_device_role(const struct net_device *dev)
{
	enum ft_device_role role = FT_DEV_UNUSED;
	struct cdx_ft_binding *binding;
	struct ft_dep *dep;

	spin_lock_bh(&ft_watch_lock);
	list_for_each_entry(binding, &ft_bindings, list)
		if (binding->dev == dev)
			role = FT_DEV_PORT;
	dep = ft_dep_find(FT_DEP_DEV, (unsigned long)dev);
	if (dep && role != FT_DEV_PORT)
		role = dep->roles[FT_DEV_PORT] ? FT_DEV_PORT :
		       dep->roles[FT_DEV_NAMED] ? FT_DEV_NAMED :
		       dep->roles[FT_DEV_CROSSED] ? FT_DEV_CROSSED : FT_DEV_UNUSED;
	spin_unlock_bh(&ft_watch_lock);
	return role;
}

/* Every direction that uses @dev, through its record. */
static void ft_device_retire(const struct net_device *dev, atomic64_t *counter)
{
	spin_lock_bh(&ft_watch_lock);
	ft_dep_invalidate(FT_DEP_DEV, (unsigned long)dev, counter);
	spin_unlock_bh(&ft_watch_lock);
}

static bool ft_through(const struct cdx_ft_entry *entry, const void *dev)
{
	return ft_entry_uses(entry, dev);
}

/* A port about to stop leaves the classifier's reach before it does. The
 * stop's first act is to mark the port's transmit side down in the record the
 * microcode checks before it sends (dpa_stop(), dpa_update_eth_if()), some
 * 200 ms before the MAC stops. From then on an entry still linked that sends
 * to the port counts every frame it matches and hands the frame to Linux
 * instead, where conntrack counts it again on its way to the stopped port,
 * which drops it: one datagram counted twice and delivered nowhere. The worker
 * the invalidation queued races the stop and need not get there first. So
 * every direction and every bridged pair through the port goes here, before
 * the notifier returns: unlinked, each direction's last delta reported as any
 * unlink reports it, and the barrier that proves the firmware has left them
 * completed. A direction arriving by the port goes as well: it is one the
 * invalidation above has just retired anyway, and taking everything through
 * the port keeps each batch's walk from passing over the same entries again.
 *
 * Under the RTNL the notifier holds. Nothing that holds the transaction waits
 * for RTNL -- admission and the datapath's restart only try for it -- so a
 * holder of RTNL may wait for the transaction, as a binding's release at
 * unregistration, a tc change's egress drain and Netfilter's own NETDEV_DOWN
 * flush, whose callbacks take it, already do. A batch per hold of the
 * transaction, let go between batches as a binding's release lets it go. A
 * failure CDX is recovering from changes none of this: the ports walk the
 * tables until its restart sends them past the classifier, and that takes the
 * RTNL held here. An unload retires everything itself, and the notifier's
 * removal replays this event for every port that is up. */
static void ft_port_stopping(const struct net_device *dev)
{
	bool stopping;

	if (READ_ONCE(ft_stopping) || ft_device_role(dev) != FT_DEV_PORT)
		return;
	cdx_ft_begin();
	while (!ft_stopping && ft_retire_batch(ft_through, dev)) {
		cdx_ft_end();
		cond_resched();
		cdx_ft_begin();
	}
	/* An unload that began between two batches retires the rest; what
	 * the batches before it unlinked is proven here all the same. */
	ft_settle();
	stopping = ft_stopping;
	cdx_ft_end();
	if (!stopping)
		ft_l2_egress_drain(dev);
}

/* A port, or a VLAN of one, that stops forwarding has to stop carrying
 * software flows as well as hardware ones, and so does a device whose uppers
 * or bridge VLAN settings changed. ft_device_retire() reaches only entries
 * this adapter admitted. A flow it refused, never saw, or that another table
 * owns keeps a valid handle, and one naming the port as its ingress is
 * matched by the flowtable hook, which __netif_receive_skb_core() runs before
 * the bridge's rx_handler -- so br_handle_frame() never gets to drop the
 * frame. The forward-path walk refuses a stopped port from now on, and
 * describes a changed device as it now is; this takes away what it described
 * before.
 *
 * Native cleanup does the teardown, but it sleeps: it takes flowtable_lock
 * and flushes the offload work that runs this module's rule callbacks. An
 * MSTI's state arrives inside br_mst_set_state()'s RCU read-side section, so
 * the port is queued instead.
 */
struct ft_stopped {
	struct list_head list;
	struct net_device *dev;
	netdevice_tracker tracker;
};

static LIST_HEAD(ft_stopped_list);
static DEFINE_SPINLOCK(ft_stopped_lock);
/* An allocation failed and lost which port stopped: sweep every one. */
static bool ft_stopped_all;
static void ft_stopped_workfn(struct work_struct *work);
DECLARE_WORK(ft_stopped_work, ft_stopped_workfn);

static void ft_port_stopped(struct net_device *dev)
{
	struct ft_stopped *stopped;

	/* Unload unregisters the chain that calls this before it flushes the
	 * work, so queueing needs no lifetime test of its own. */
	spin_lock_bh(&ft_stopped_lock);
	list_for_each_entry(stopped, &ft_stopped_list, list)
		if (stopped->dev == dev)
			goto out;
	stopped = kzalloc(sizeof(*stopped), GFP_ATOMIC);
	if (stopped) {
		stopped->dev = dev;
		netdev_hold(dev, &stopped->tracker, GFP_ATOMIC);
		list_add_tail(&stopped->list, &ft_stopped_list);
	} else {
		ft_stopped_all = true;
	}
	queue_work(cdx_ctl_wq, &ft_stopped_work);
out:
	spin_unlock_bh(&ft_stopped_lock);
}

/* Every device a flow through dev names as its ingress: the port itself and,
 * for a port that is a VLAN device, the real device at the bottom of it,
 * where the forward-path walk ends. A bridge, whose own entry's VLAN
 * stopped, stands for all of its ports. */
static void ft_stopped_clean(struct net_device *dev)
{
	struct net_device *lower;
	struct list_head *iter;

	ASSERT_RTNL();
	if (netif_is_bridge_master(dev)) {
		netdev_for_each_lower_dev(dev, lower, iter)
			ft_stopped_clean(lower);
		return;
	}
	nf_flow_table_cleanup(dev);
	if (is_vlan_dev(dev))
		nf_flow_table_cleanup(vlan_dev_real_dev(dev));
}

static void ft_stopped_workfn(struct work_struct *work)
{
	struct ft_stopped *stopped, *next;
	struct net_device *dev;
	LIST_HEAD(todo);
	bool all;

	spin_lock_bh(&ft_stopped_lock);
	list_splice_init(&ft_stopped_list, &todo);
	all = ft_stopped_all;
	ft_stopped_all = false;
	spin_unlock_bh(&ft_stopped_lock);
	/* Under RTNL, as the native NETDEV_DOWN cleanup runs: rule callbacks
	 * only try for it, so the flush inside cannot wait on this. Never
	 * inside the backend transaction, which those callbacks take. */
	rtnl_lock();
	/* The forward hook walks the path and inserts the flow inside one RCU
	 * read-side section. After a grace period every flow a walk described
	 * before the state changed is in a table for the sweep to find, and
	 * every later walk sees the new state and refuses the path. The grace
	 * period starts only once RTNL is held: several events are raised
	 * before the change they report, inside the RTNL section that makes
	 * it, so only then is the change certain to be in place. */
	synchronize_net();
	if (all)
		for_each_netdev(&init_net, dev)
			if (netif_is_bridge_port(dev))
				ft_stopped_clean(dev);
	list_for_each_entry_safe(stopped, next, &todo, list) {
		ft_stopped_clean(stopped->dev);
		list_del(&stopped->list);
		netdev_put(stopped->dev, &stopped->tracker);
		kfree(stopped);
	}
	rtnl_unlock();
}

/* XFRM policy changes the routed learner re-derived every group for, counted
 * from the atomic netevent. */
atomic64_t ft_mr_xfrm_changes = ATOMIC64_INIT(0);

static void ft_retire_tunnels(void);

int ft_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (!net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_REGISTER:
		/* Also how every port that already exists is reached:
		 * register_netdevice_notifier() replays this event for each of
		 * them, under the RTNL the attachment needs, so there is no
		 * separate startup walk to keep in step with this one. */
		ft_ipsec_attach(dev);
		/* And the same replay is how an AP interface that already
		 * exists at load is found. */
		ft_wifi_reconsider(dev);
		/* And a WireGuard device that already exists. */
		ft_wg_reconsider(dev);
		/* And a VRF, which holds every tunnel from now on. */
		if (netif_is_l3_master(dev))
			ft_retire_tunnels();
		break;
	case NETDEV_UP:
	case NETDEV_DOWN:
		/* The pair that carries every VAP transition. An interface is
		 * registered by the driver long before hostapd configures it,
		 * so UP is where it becomes a VAP; and because changing an
		 * interface's type raises no event of its own, DOWN is the
		 * only thing that reliably precedes one -- so retiring here is
		 * what keeps a device that comes back as a station from
		 * keeping the VAP it held as an AP. */
		ft_wifi_reconsider(dev);
		/* A WireGuard device is an egress while it runs. */
		ft_wg_reconsider(dev);
		/* A routed group refused because one of its ports had no
		 * carrier has nothing else that would ever reconsider it: the
		 * MFC entry does not change when a link returns, and no frame
		 * re-offers a group the way a packet re-offers a flow. */
		ft_mr_kick();
		break;
	case NETDEV_CHANGE:
		/* Covers the reverse too: an interface leaving AP mode stops
		 * being a VAP, and the worker retires it. */
		ft_wifi_reconsider(dev);
		/* A tunnel device raises only this when `ip tunnel change`
		 * rewrites its endpoints, TTL or traffic class in place, and it
		 * is always running with carrier, so the check below would
		 * pass it. Every flow through it was admitted against the old
		 * parameters and would keep inserting the old header from
		 * hardware while software inserted the new one; retire them
		 * and let the next packet re-offer each against the tunnel as
		 * it now is. */
		if (ft_tunnel_dev(dev)) {
			ft_device_retire(dev, &ft_link_invalidations);
			break;
		}
		if (netif_running(dev) && netif_carrier_ok(dev))
			break;
		fallthrough;
	case NETDEV_GOING_DOWN:
		/* Native DOWN also flushes flowtable work. Admission rechecks
		 * both ports under RTNL; UP never clears failure state. */
		ft_device_retire(dev, &ft_link_invalidations);
		/* A port stopping, rather than one that lost its carrier, which
		 * marks nothing down in the hardware: out of it first. */
		if (event == NETDEV_GOING_DOWN)
			ft_port_stopping(dev);
		/* A multicast flow's ports are not flowtable entries and no
		 * admission recheck reaches them, so they need telling
		 * separately: every flow naming the device is asked of the
		 * bridge again, and its memberships stand. */
		ft_mc_device_gone(dev, false);
		/* And a routed group's, which ipmr reports only when the VIF
		 * itself is removed -- a link going down leaves the VIF in
		 * place and the entry keyed on a port carrying nothing. */
		ft_mr_device_gone(dev);
		/* And a bridged pair through it, which the bridge stops
		 * forwarding. */
		ft_l2_dev_changed(dev);
		break;
	case NETDEV_CHANGEMTU:
		/* IPv4 flushes route caches under this event's RTNL. Admission
		 * rechecks both destinations before publishing queued context. */
		ft_device_retire(dev, &ft_mtu_invalidations);
		/* And an SA riding the port fragments SEC's output to the old
		 * MTU; nothing re-offers an SA, so it is asked to follow its
		 * path, which is where the new MTU shows. */
		ft_ipsec_device_moved(dev);
		/* A multicast group is carried only while no packet its ingress
		 * can deliver is larger than a listener's MTU, and an installed
		 * group is no exception: both learners reconsider every group,
		 * installed ones included. */
		ft_mc_kick_all();
		ft_mr_kick();
		/* A bridged pair is admitted against both ports' MTU. */
		ft_l2_dev_changed(dev);
		break;
	case NETDEV_CHANGEADDR:
		/* NEIGH software output uses the current MAC. Reject a queued
		 * stale hardware source too, invalidating its entire generation. */
		ft_device_retire(dev, &ft_mac_invalidations);
		/* An SA on this port carries the same address in its own entry
		 * and is not re-offered the way a retired flow is, so it is
		 * corrected rather than retired. */
		ft_ipsec_device_moved(dev);
		/* A VAP carries it too, in the port and in the encoder's
		 * record, and neither can be rewritten in place -- so it is
		 * registered again instead. */
		ft_wifi_address_changed(dev);
		/* And every routed multicast copy sent through the device, in
		 * its own entry or riding a bridged group: each is written with
		 * its oif's address, which no MFC event follows. A VLAN device
		 * that took its address from the device below follows it and
		 * raises this again for itself. Asked of every group, because
		 * the device may be an oif of any; one whose address did not
		 * change derives the plan it already has, which costs the
		 * hardware nothing. A bridged copy keeps its sender's address
		 * and has nothing to follow. */
		ft_mr_kick();
		/* Nor has a bridged pair, but the bridge's address is what
		 * tells the router's frames from a pair's, so it is asked
		 * again. */
		ft_l2_dev_changed(dev);
		break;
	case NETDEV_CHANGENAME:
		/* Names carry no forwarding semantics; backend lookup uses the
		 * pinned physical device, including after table recreation. */
		break;
	case NETDEV_CHANGEINFODATA:
		/* A ppp unit raises this when it gains or loses its channel
		 * (patch 070), and nothing else when its session ends: the
		 * device stays up with its addresses and routes, as pppd
		 * dialling on demand keeps them across a redial, so the check
		 * under NETDEV_CHANGE passes it. Every flow through it would
		 * keep inserting a session the concentrator has ended, and
		 * since the hardware carries that traffic, none of it would
		 * reach the unit to have it dial again. Retire them: each is
		 * walked again and offered against the session the unit runs
		 * then, and an offer still carrying the old one when it comes
		 * to admission is retired there (ft_session_current()). A bond
		 * raises this when an option changes, which nothing here
		 * depends on. */
		if (dev->type == ARPHRD_PPP)
			ft_device_retire(dev, &ft_link_invalidations);
		break;
	case NETDEV_UNREGISTER:
		/* Drop the ops before the device goes, so nothing can reach
		 * this module through a device it no longer owns. Any SA still
		 * bound to it has already been deleted by the core, which
		 * unwinds offloaded states when their device unregisters. */
		ft_ipsec_detach(dev);
		/* And every multicast reference to it, which is what would
		 * otherwise hold the unregistration open forever. Both
		 * learners: a routed group pins its ingress port and every
		 * listener exactly as a bridged one does. */
		ft_mc_device_gone(dev, true);
		ft_mr_device_gone(dev);
		/* A bridged pair holds its devices until the worker lets it
		 * go, which this asks for. */
		ft_l2_dev_changed(dev);
		/* Same shape for a VAP: the watch stops naming the device here
		 * so nothing can follow the pointer, and the worker releases
		 * what is left using only what it copied. */
		ft_wifi_device_gone(dev);
		ft_wg_device_gone(dev);
		/* And a VLAN device's counter record, which outlives its flows
		 * and so has nothing but this event to end it. */
		ft_dev_stats_gone(dev);
		/* A device that is neither bound nor any direction's port --
		 * a VLAN device, a bridge, a ppp or tunnel device, named by a
		 * flow or only crossed by one -- is a dependency of the flows
		 * through it and nothing more, so its removal retires exactly
		 * those and leaves the bindings and admission up. That is also
		 * what its route going away does, but not reliably first: a
		 * session dropping or `ip link del` removes the route in the
		 * same RTNL transaction, and the retirement that causes runs
		 * asynchronously, so the watch list can still name the device
		 * when this arrives.
		 *
		 * By now a port -- bound, or a direction's ingress or egress,
		 * an open VAP or a WireGuard device among them -- is no longer
		 * either. The kernel closes a device before it unregisters it,
		 * in the same RTNL hold, and the close's GOING_DOWN took every
		 * direction through the port out of the hardware before it
		 * returned (ft_port_stopping()); none can have been admitted
		 * since, admission holding RTNL and refusing a port that is not
		 * running. A bound port's table nf_tables has unbound already,
		 * its notifier running ahead of this one since this module
		 * depends on it, and the binding's release retired its own. So
		 * a port takes the retirement here too, with nothing left for
		 * it. One still bound, or still a direction's port, would be an
		 * order the kernel does not deliver; it gets the global latch
		 * below rather than a guess, which retires every entry on
		 * ft_entries -- translated directions included, which no
		 * binding's release reaches -- and serves them with nothing
		 * bound (ft_invalidate()). */
		if (ft_device_role(dev) != FT_DEV_PORT) {
			ft_device_retire(dev, &ft_link_invalidations);
			break;
		}
		spin_lock_bh(&ft_watch_lock);
		/* Latch before releasing the watch lock: a concurrent last unbind
		 * and fresh bind must not redirect this event to a new table. */
		if (ft_device_used(dev))
			ft_invalidate();
		spin_unlock_bh(&ft_watch_lock);
		break;
	case NETDEV_CHANGEUPPER: {
		struct netdev_notifier_changeupper_info *upper = ptr;
		enum ft_device_role role;

		/* A port joining or leaving a bridge, which no switchdev event
		 * reports for a multicast flow's ingress; and when leaving, the
		 * bridge it left. */
		ft_mc_port_moved(dev, upper->linking ? NULL : upper->upper_dev);
		/* A port leaving its bridge takes its pairs along. */
		ft_l2_dev_changed(dev);
		/* A port or a flow's own device gaining or losing an upper --
		 * joining a bridge, a VLAN device made on it -- may change what it
		 * carries: every flow using it is retired, and readmitted against
		 * the new topology, which admission derives afresh under RTNL. Its
		 * software flows go as a stopped port's do, since the flowtable
		 * hook runs before the new upper's rx_handler. A device paths only
		 * cross changes only those paths, and retiring them is enough. */
		role = ft_device_role(dev);
		if (role != FT_DEV_UNUSED)
			ft_device_retire(dev, &ft_link_invalidations);
		if (role == FT_DEV_PORT || role == FT_DEV_NAMED)
			ft_port_stopped(dev);
		/* And a VIF device put in a VRF or taken out of one, which no MFC
		 * event reports: every routed group is asked again, one with
		 * such a device going to software (ft_mr_derive()). */
		ft_mr_kick();
		break;
	}
	}
	return NOTIFY_DONE;
}

/* ------------------------------------------------ route and policy changes
 *
 * A route or an XFRM policy can cover any direction -- a prefix covers
 * addresses, a selector tuples -- so no record names what one affects. Patch
 * 140 raises one route event per alias, so a table flush or a link going down
 * raises one per route, and matching each against every direction under
 * ft_watch_lock cost the routes times the table with bottom halves off, while
 * every neighbour and FDB notifier spun on the same lock (A469). A notifier
 * only notes the change, then, in a bounded set, and the retirement worker
 * matches all it noted since its last run against every direction in one walk
 * (ft_changes_apply()), in process context, right before its scan: what that
 * marks leaves the hardware with the scan that would have taken it out had the
 * notifier marked it, so no stale direction stays in hardware any longer than
 * before. Linux's own flow is declined from the same mark; until then the
 * hardware entry, which carries the flow, is as stale as it always was.
 *
 * The set coalesces: a prefix inside one already noted adds nothing, one
 * holding others replaces them, and a selector noted already is not noted
 * again. What does not fit degrades to what covers it: a prefix past the
 * family's room merges the two noted neighbours sharing the longest prefix
 * into that prefix, which holds both, so a partial table's flap still leaves
 * the flows of the rest alone; past FT_POLICY_CHANGES selectors, any policy,
 * which retires every direction. Either retires more than the changes did,
 * never less: Netfilter offers each again on its next packet, and admission
 * validates what it then borrows. Either way the worker walks the table once a
 * run, however many events arrived. */
#define FT_ROUTE_CHANGES 256
#define FT_POLICY_CHANGES 32

struct ft_route_change {
	union nf_inet_addr dst;
	u8 prefixlen;
};

struct ft_changes {
	/* Per family, IPv4 first, sorted by first address and disjoint, since
	 * none holds another; with room for the one a merge then makes room
	 * for. */
	struct ft_route_change route[2][FT_ROUTE_CHANGES + 1];
	unsigned int routes[2];
	struct ft_policy_change policy[FT_POLICY_CHANGES];
	unsigned int policies;
	/* A policy change no selector bounds, or more than fit. */
	bool any_policy;
	/* A routing change with no prefix to scope it, which retires every
	 * direction and follows every SA, and what it counts as. */
	atomic64_t *every;
	/* One that no prefix scopes but one family bounds, per family, IPv4
	 * first, and what it counts as: it retires every direction that looks
	 * a route up in the family and follows every SA whose peer is in it. */
	atomic64_t *family[2];
	/* A VRF registered, which retires every direction through a tunnel:
	 * admission holds those while one stands (ft_parse()). */
	bool vrf;
};

/* What the notifiers noted, under ft_watch_lock; and what the retirement
 * worker is matching, which only it touches. */
static struct ft_changes ft_changes;
static struct ft_changes ft_changes_matched;

/* Whether @addr is in the prefix @dst/@prefixlen, both of @family. */
static bool ft_prefix_holds(u8 family, const union nf_inet_addr *dst, u8 prefixlen,
			    const union nf_inet_addr *addr)
{
	if (family == AF_INET6)
		return ipv6_prefix_equal(&dst->in6, &addr->in6, prefixlen);
	return !((dst->ip ^ addr->ip) & inet_make_mask(prefixlen));
}

/* The first address of @addr/@prefixlen, which the set orders prefixes by. */
static void ft_prefix_start(u8 family, union nf_inet_addr *start,
			    const union nf_inet_addr *addr, u8 prefixlen)
{
	memset(start, 0, sizeof(*start));
	if (family == AF_INET6)
		ipv6_addr_prefix(&start->in6, &addr->in6, prefixlen);
	else
		start->ip = addr->ip & inet_make_mask(prefixlen);
}

/* The first of @n sorted prefixes that starts above @addr, or with @at at or
 * above it. */
static unsigned int ft_route_find(const struct ft_route_change *route, unsigned int n,
				  const union nf_inet_addr *addr, bool at)
{
	unsigned int lo = 0, hi = n;

	while (lo < hi) {
		unsigned int mid = lo + (hi - lo) / 2;
		int cmp = memcmp(&route[mid].dst, addr, sizeof(*addr));

		if (cmp < 0 || (cmp == 0 && !at))
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* How long a prefix holding both @a and @b can be: their common leading bits,
 * and no more than either's own length. */
static u8 ft_route_common(u8 family, const struct ft_route_change *a,
			  const struct ft_route_change *b)
{
	unsigned int bits = 0, i, words = family == AF_INET6 ? 4 : 1;

	for (i = 0; i < words; i++) {
		u32 diff = be32_to_cpu(a->dst.ip6[i] ^ b->dst.ip6[i]);

		if (diff) {
			bits += 32 - fls(diff);
			break;
		}
		bits += 32;
	}
	if (bits > a->prefixlen)
		bits = a->prefixlen;
	if (bits > b->prefixlen)
		bits = b->prefixlen;
	return bits;
}

/* One prefix too many: the two neighbours sharing the longest prefix become
 * that prefix, with whatever else of the set it holds -- the merge that
 * reaches least past what was noted, which it all still covers. */
static void ft_route_merge(u8 family, struct ft_route_change *route, unsigned int *n)
{
	unsigned int i, best = 0, first, last;
	struct ft_route_change merged;
	u8 len, longest = 0;

	for (i = 0; i + 1 < *n; i++) {
		len = ft_route_common(family, &route[i], &route[i + 1]);
		if (!i || len > longest) {
			best = i;
			longest = len;
		}
	}
	ft_prefix_start(family, &merged.dst, &route[best].dst, longest);
	merged.prefixlen = longest;
	/* Sorted and disjoint, so what it holds is together around the pair. */
	for (first = best;
	     first && ft_prefix_holds(family, &merged.dst, longest, &route[first - 1].dst); first--)
		;
	for (last = best + 1;
	     last + 1 < *n && ft_prefix_holds(family, &merged.dst, longest, &route[last + 1].dst); last++)
		;
	route[first] = merged;
	memmove(&route[first + 1], &route[last + 1], (*n - last - 1) * sizeof(*route));
	*n -= last - first;
}

/* Note a change to a route of @family at @dst/@prefixlen, and send the worker
 * after it. In whatever context the routing core reports it: under RTNL for
 * IPv4, in softirq under the FIB table lock for IPv6, so it only takes
 * ft_watch_lock, which never nests the other way round; at a cost of the set,
 * never of the table. */
static void ft_route_changed(u8 family, const union nf_inet_addr *dst, u8 prefixlen)
{
	unsigned int f = family == AF_INET6, n, i, j;
	struct ft_route_change *route = ft_changes.route[f];
	struct ft_route_change change = { .prefixlen = prefixlen };

	ft_prefix_start(family, &change.dst, dst, prefixlen);
	spin_lock_bh(&ft_watch_lock);
	n = ft_changes.routes[f];
	i = ft_route_find(route, n, &change.dst, true);
	/* Held by one starting where it does, no longer than it, or by the one
	 * before, which can only hold it by being shorter. */
	if ((i < n && !memcmp(&route[i].dst, &change.dst, sizeof(change.dst)) &&
	     route[i].prefixlen <= prefixlen) ||
	    (i && ft_prefix_holds(family, &route[i - 1].dst, route[i - 1].prefixlen, &change.dst)))
		goto noted;
	/* What it holds starts where it does or after, all together. */
	for (j = i; j < n && ft_prefix_holds(family, &change.dst, prefixlen, &route[j].dst); j++)
		;
	memmove(&route[i + 1], &route[j], (n - j) * sizeof(*route));
	route[i] = change;
	n = n + 1 - (j - i);
	if (n > FT_ROUTE_CHANGES)
		ft_route_merge(family, route, &n);
	ft_changes.routes[f] = n;
noted:
	spin_unlock_bh(&ft_watch_lock);
	ft_retire_kick();
}

/* Note a policy change, as a route's is noted. Under the XFRM policy lock,
 * possibly from a timer: borrowed for the call, so what the worker judges by
 * is copied out. */
static void ft_policy_changed(const struct xfrm_policy *pol)
{
	struct ft_policy_change change;
	unsigned int i;

	ft_policy_change_of(pol, &change);
	if (change.none)
		return;
	spin_lock_bh(&ft_watch_lock);
	if (ft_changes.any_policy)
		goto noted;
	if (change.unbounded) {
		ft_changes.any_policy = true;
		goto noted;
	}
	for (i = 0; i < ft_changes.policies; i++)
		if (ft_changes.policy[i].family == change.family &&
		    !memcmp(&ft_changes.policy[i].selector, &change.selector,
			    sizeof(change.selector)))
			goto noted;
	if (ft_changes.policies == FT_POLICY_CHANGES)
		ft_changes.any_policy = true;
	else
		ft_changes.policy[ft_changes.policies++] = change;
noted:
	spin_unlock_bh(&ft_watch_lock);
	ft_retire_kick();
}

/* Whether a noted change covers @addr, of @family. The noted prefixes are
 * disjoint and sorted by their first address, so the only one that can hold
 * @addr is the last that starts at or below it. */
static bool ft_route_covered(const struct ft_changes *c, u8 family,
			     const union nf_inet_addr *addr)
{
	const struct ft_route_change *route = c->route[family == AF_INET6];
	unsigned int i = ft_route_find(route, c->routes[family == AF_INET6], addr, false);

	return i && ft_prefix_holds(family, &route[i - 1].dst, route[i - 1].prefixlen, addr);
}

/* The same, as the SA watches are asked it (ft_ipsec_routes_moved()): a change
 * to the whole of @family covers every address in it. */
static bool ft_route_noted(const void *changes, u8 family, const union nf_inet_addr *addr)
{
	const struct ft_changes *c = changes;

	return c->family[family == AF_INET6] || ft_route_covered(c, family, addr);
}

/* The routes a direction depends on. The outer route of an egress tunnel is
 * one of its own, in the outer header's family rather than the flow's, and
 * nothing borrowed from the flow watches it: the inner destination is on the
 * tunnel device whatever the outer route does. After NAT, current egress uses
 * new_dst; reverse egress uses src -- both, even if only one direction is
 * installed. Every table's and DSCP alias is matched conservatively: a new
 * more-specific route can supersede one that never emitted a deletion event.
 * Each in its own family: a translated direction's new_dst is in the other
 * one, and so is the route its egress was found by. */
static bool ft_routes_cover(const struct ft_changes *c, const struct cdx_ft_rule *rule)
{
	return (rule->out_tunnel.present &&
		ft_route_covered(c, rule->out_tunnel.family, &rule->out_tunnel.remote)) ||
	       ft_route_covered(c, ft_new_family(rule), &rule->new_dst) ||
	       ft_route_covered(c, rule->family, &rule->src);
}

/* What a change to the whole of a family retires a direction as, or NULL: the
 * counter of the first family it looks a route up in that changed. That is
 * the family of its outer route if it leaves by a tunnel, the one its next
 * hop is resolved in, and its own, which its reverse is routed in. A 6o4
 * flow's outer route is IPv4's; so is the next hop of an IPv6 flow an IPv4 SA
 * encrypts, and of a direction translated into IPv4, whose next hop is
 * resolved in the family it leaves in. */
static atomic64_t *ft_family_cover(const struct ft_changes *c, const struct cdx_ft_rule *rule)
{
	atomic64_t *counter = NULL;

	if (rule->out_tunnel.present)
		counter = c->family[rule->out_tunnel.family == AF_INET6];
	if (!counter)
		counter = c->family[rule->next_hop_family == AF_INET6];
	if (!counter)
		counter = c->family[rule->family == AF_INET6];
	return counter;
}

/* What retires a direction the noted changes cover, by the counter it is
 * counted under, or NULL. One already retired is passed over. @fl is the
 * walk's, zeroed once (ft_policy_covers()). */
static atomic64_t *ft_changes_cover(const struct ft_changes *c,
				    const struct cdx_ft_entry *entry, struct flowi *fl)
{
	atomic64_t *counter;
	unsigned int i;

	if (!ft_owner_valid(entry->owner))
		return NULL;
	if (c->every)
		return c->every;
	counter = ft_family_cover(c, &entry->rule);
	if (counter)
		return counter;
	if (ft_routes_cover(c, &entry->rule))
		return &ft_route_invalidations;
	/* Whether or not the VRF still stands: readmission asks. */
	if (c->vrf && ft_rule_tunnel(&entry->rule))
		return &ft_link_invalidations;
	if (c->any_policy)
		return &ft_ipsec_policy_invalidations;
	for (i = 0; i < c->policies; i++)
		if (ft_policy_covers(&c->policy[i], &entry->rule, fl))
			return &ft_ipsec_policy_invalidations;
	return NULL;
}

/* Match what the notifiers noted since the last run against every direction
 * and every SA's peer, and mark what it covers. In the retirement worker,
 * right before its scan, under the transaction: every publication and removal
 * takes it, so the watch list holds still without ft_watch_lock, which is
 * held only to take the noted set over and to follow the SAs. One walk however
 * many changes were noted, each direction asked at a cost of the set's
 * logarithm for its routes and of FT_POLICY_CHANGES for policies, and each SA
 * watch of the logarithm. True when it marked a direction, which the scan then
 * takes out. */
bool ft_changes_apply(void)
{
	struct ft_changes *c = &ft_changes_matched;
	struct cdx_ft_entry *entry;
	bool marked = false;
	struct flowi fl;
	unsigned int f;

	cdx_ft_assert_held();
	spin_lock_bh(&ft_watch_lock);
	for (f = 0; f < 2; f++) {
		c->routes[f] = ft_changes.routes[f];
		memcpy(c->route[f], ft_changes.route[f], c->routes[f] * sizeof(c->route[f][0]));
		ft_changes.routes[f] = 0;
		c->family[f] = ft_changes.family[f];
		ft_changes.family[f] = NULL;
	}
	/* An SA whose peer is under a changed prefix, or in a family that
	 * changed whole, is resolved again; nothing re-offers an SA the way a
	 * packet re-offers a flow. */
	if (c->routes[0] || c->routes[1] || c->family[0] || c->family[1])
		ft_ipsec_routes_moved(ft_route_noted, c);
	c->policies = ft_changes.policies;
	memcpy(c->policy, ft_changes.policy, c->policies * sizeof(c->policy[0]));
	c->any_policy = ft_changes.any_policy;
	c->every = ft_changes.every;
	c->vrf = ft_changes.vrf;
	ft_changes.policies = 0;
	ft_changes.any_policy = false;
	ft_changes.every = NULL;
	ft_changes.vrf = false;
	spin_unlock_bh(&ft_watch_lock);
	if (c->every)
		ft_ipsec_all_moved();
	if (!c->routes[0] && !c->routes[1] && !c->family[0] && !c->family[1] &&
	    !c->policies && !c->any_policy && !c->every && !c->vrf)
		return false;
	memset(&fl, 0, sizeof(fl));
	list_for_each_entry(entry, &ft_neigh_entries, neigh_list) {
		atomic64_t *counter = ft_changes_cover(c, entry, &fl);

		if (counter && ft_owner_mark(entry->owner)) {
			atomic64_inc(counter);
			marked = true;
		}
	}
	return marked;
}

static int ft_route_event(const struct netevent_ipv4_route *event)
{
	union nf_inet_addr dst = {};

	if (!net_eq(event->net, &init_net))
		return NOTIFY_DONE;
	if (event->prefixlen > 32) {
		ft_invalidate();
		ft_ipsec_all_moved();
		return NOTIFY_DONE;
	}
	dst.ip = event->dst;
	ft_route_changed(AF_INET, &dst, event->prefixlen);
	return NOTIFY_DONE;
}

/* The same contract one family over. This one can arrive in softirq under the
 * FIB table lock, so it must stay non-blocking; ft_watch_lock never nests the
 * other way round. */
static int ft_route6_event(const struct netevent_ipv6_route *event)
{
	union nf_inet_addr dst = {};

	if (!net_eq(event->net, &init_net))
		return NOTIFY_DONE;
	if (event->prefixlen > 128) {
		ft_invalidate();
		ft_ipsec_all_moved();
		return NOTIFY_DONE;
	}
	dst.in6 = event->dst;
	ft_route_changed(AF_INET6, &dst, event->prefixlen);
	return NOTIFY_DONE;
}

int ft_neigh_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct neighbour *neigh = ptr;
	struct cdx_ft_entry *entry;

	if (event == NETEVENT_XFRM_POLICY_UPDATE) {
		const struct xfrm_flowtable_change *change = ptr;

		if (!net_eq(change->net, &init_net))
			return NOTIFY_DONE;
		/* Atomic notification, including policy expiry. Never enter the
		 * hardware backend while the XFRM policy lock is held. Only the
		 * directions the changed policy can select are retired: every
		 * published handle is watched, so Linux no longer retires the
		 * rest on the generation alone. Which those are the retirement
		 * worker works out, before its scan takes them out. */
		ft_policy_changed(change->pol);
		/* An output policy can govern a routed multicast copy, which
		 * nothing else about the group changes to report: every group
		 * is asked again. The kick only queues work. */
		atomic64_inc(&ft_mr_xfrm_changes);
		ft_mr_kick();
		return NOTIFY_DONE;
	}
	if (event == NETEVENT_IPV4_ROUTE_UPDATE)
		return ft_route_event(ptr);
	if (event == NETEVENT_IPV6_ROUTE_UPDATE)
		return ft_route6_event(ptr);
	if (event != NETEVENT_NEIGH_UPDATE ||
	    (neigh->tbl != &arp_tbl && neigh->tbl != &nd_tbl) ||
	    !net_eq(dev_net(neigh->dev), &init_net))
		return NOTIFY_DONE;
	read_lock_bh(&neigh->lock);
	spin_lock(&ft_watch_lock);
	hash_for_each_possible(ft_neigh_watch, entry, neigh_node, (unsigned long)neigh) {
		if (entry->neigh == neigh &&
		    !ft_neigh_matches(neigh, entry->rule.dst_mac)) {
			/* Ordinary NUD ageing with a usable MAC needs no retirement.
			 * Every connection sharing the bad neighbour is marked, and
			 * its other direction observes the same handle invalidation. */
			ft_neigh_invalidate(entry);
		}
	}
	/* An SA watching this peer is corrected rather than retired: nothing
	 * re-offers an SA the way a packet re-offers a flow. */
	ft_ipsec_neigh_moved(neigh);
	spin_unlock(&ft_watch_lock);
	read_unlock_bh(&neigh->lock);
	return NOTIFY_DONE;
}

/* Every flow retired and every SA asked to follow its path again, the bindings
 * and admission left up: for a routing change with no prefix to scope it.
 * Noted for the retirement worker like a prefix's change, so a burst of them
 * costs one walk. The caller's RTNL section also invalidates every cached
 * route, so an admission still queued revalidates against the new routing, as
 * after a prefix's change; one that revalidated in between (6.18 drops RTNL
 * before a rule's flush) is retired too if it is published before the worker's
 * walk, which a walk inside the notifier never reached. The first cause noted
 * is what the walk counts. */
static void ft_retire_all(atomic64_t *counter)
{
	spin_lock_bh(&ft_watch_lock);
	if (!ft_changes.every)
		ft_changes.every = counter;
	spin_unlock_bh(&ft_watch_lock);
	ft_retire_kick();
}

/* The same for a routing change that no prefix scopes but @family bounds:
 * every direction that looks a route up in the family retired and every SA
 * whose peer is in it asked to follow its path, and nothing of the other
 * family. The first cause noted for the family is what the walk counts. */
static void ft_retire_family(u8 family, atomic64_t *counter)
{
	unsigned int f = family == AF_INET6;

	spin_lock_bh(&ft_watch_lock);
	if (!ft_changes.family[f])
		ft_changes.family[f] = counter;
	spin_unlock_bh(&ft_watch_lock);
	ft_retire_kick();
}

/* A VRF registered: every direction through a tunnel retired, which
 * admission holds while one stands (ft_parse()), noted like a route's change
 * for the retirement worker's next walk. One published after that walk is
 * the recheck's (ft_entry_bounded()). */
static void ft_retire_tunnels(void)
{
	spin_lock_bh(&ft_watch_lock);
	ft_changes.vrf = true;
	spin_unlock_bh(&ft_watch_lock);
	ft_retire_kick();
}

/* IPv4 synchronizing the nexthops built into its routes with a device's or an
 * address's transition (fib_sync_down_dev(), fib_sync_up()), one event per
 * nexthop; not the nexthop-object API, which ft_nexthop_event() answers. Only
 * IPv4 lookups read these nexthops, so nothing that looks up IPv6 routes
 * alone is retired here: IPv6 reports its own routes' changes (patch 140).
 *
 * A route's only nexthop dead changes only what that route answered, all of
 * which left by the nexthop's device, and each transition that kills one has
 * retired that already. A device going down or away raises NETDEV_GOING_DOWN
 * first, or NETDEV_UNREGISTER, and either retires every direction through it
 * (ft_netdev_event()). Every route dead with it -- or with the device's last
 * address, or with its move under an L3 master -- is flushed in the same RTNL
 * hold (fib_disable_ip()), which notes the route's prefix: every direction
 * its lookups gave, and every SA whose peer they reached, is under it.
 *
 * A route gone link-down instead -- carrier lost with
 * ignore_routes_with_linkdown set, the one way a nexthop is reported here
 * without dying -- stays unflushed, passed over by lookups, and no prefix is
 * noted. Its device's NETDEV_CHANGE retires every direction that names the
 * device, but one that only looked the route up need not: an encrypted
 * flow's names the SA's device, not the one its inner route left by. One of
 * several nexthops dying rebalances the rest of its route, moving lookups
 * that never used its device; and one reviving -- a multipath member, or a
 * link-down route's carrier back -- can capture a lookup that now goes
 * another way. Nothing names what any of these moves: every direction that
 * looks an IPv4 route up is retired and every SA with an IPv4 peer asked
 * again.
 *
 * Only a revival lookups see moves one, though: a dead nexthop back, or a
 * link-down one back where its device ignores routes whose link is down. A
 * carrier back on a device that does not ignore them -- OpenWrt leaves
 * ignore_routes_with_linkdown off -- is reported for every nexthop through
 * the device too, after a carrier loss that no lookup saw either; it moves
 * nothing, and the device's own flows went at that loss (NETDEV_CHANGE). The
 * sync says which (patch 140): the flags it reports come after the clearing,
 * so they cannot. */
static void ft_nh_synced(unsigned long event, const struct fib_notifier_info *info)
{
	const struct fib_nh_notifier_info *nh_info;
	const struct fib_nh *nh;

	/* Only IPv4 raises these, with this info (call_fib_nh_notifiers()):
	 * one of another family is in a shape nothing here knows. */
	if (info->family != AF_INET) {
		ft_invalidate();
		return;
	}
	nh_info = container_of_const(info, struct fib_nh_notifier_info, info);
	nh = nh_info->fib_nh;
	if (event == FIB_EVENT_NH_DEL && nh->fib_nh_flags & RTNH_F_DEAD &&
	    nh->nh_parent->fib_nhs == 1)
		return;
	if (event == FIB_EVENT_NH_ADD && !nh_info->revived)
		return;
	ft_retire_family(AF_INET, &ft_link_invalidations);
}

int ft_fib_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct fib_notifier_info *info = ptr;

	/* ipmr and ip6mr announce their VIFs, their MFC entries and their
	 * policy rules on this same chain under two families of their own.
	 * They describe a replication list rather than a route, so they are
	 * answered by the routed multicast learner and never reach the unicast
	 * retirement below -- which would otherwise see an unknown event and
	 * retire the whole table on every MFC change. */
	if (info->family == RTNL_FAMILY_IPMR ||
	    info->family == RTNL_FAMILY_IP6MR)
		return ft_mr_fib_event(event, info);
	if (info->family != AF_INET && info->family != AF_INET6)
		return NOTIFY_DONE;
	switch (event) {
	case FIB_EVENT_ENTRY_REPLACE:
	case FIB_EVENT_ENTRY_APPEND:
	case FIB_EVENT_ENTRY_ADD:
	case FIB_EVENT_ENTRY_DEL:
		/* These selected-alias notifications can precede commit and omit
		 * other aliases. The routing core reports every committed prefix in both
		 * families through NETEVENT_IPV[46]_ROUTE_UPDATE, including table
		 * flushes. This also absorbs the registration dump. */
		break;
	case FIB_EVENT_NH_ADD:
	case FIB_EVENT_NH_DEL:
		ft_nh_synced(event, info);
		break;
	case FIB_EVENT_RULE_ADD:
	case FIB_EVENT_RULE_DEL:
		/* A rule decides which table a lookup reads, so any flow or SA may
		 * now leave another way. netifd adds one per delegated IPv6 prefix
		 * whenever the WAN comes up. fib_nl_newrule() and fib_nl_delrule()
		 * notify, change the rule list and flush the route cache under one
		 * RTNL hold. A kernel that drops RTNL before the flush (6.18 does)
		 * lets an admission revalidate a route from before the change. */
		ft_retire_all(&ft_route_invalidations);
		break;
	default:
		/* Unknown events require explicit recovery. */
		ft_invalidate();
	}
	return NOTIFY_DONE;
}

int ft_nexthop_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	/* The nexthop-object API is separate from FIB_EVENT_NH_*. Replacing
	 * a shared member or resilient bucket can redirect installed flows
	 * without changing a FIB alias. Until these dependencies are tracked,
	 * require full table recreation. Statistics queries change no route.
	 * Registration/unregistration dumps are harmless before first bind or
	 * after ft_stopping; ft_invalidate() enforces those lifetime guards. */
	if (event != NEXTHOP_EVENT_HW_STATS_REPORT_DELTA)
		ft_invalidate();
	return NOTIFY_DONE;
}

/* The bridge FDB is the fifth dependency class, and the only one Linux does
 * not already retire a software flow for. br_fill_forward_path() picked this
 * flow's egress port with br_fdb_find_rcu(bridge, destination MAC, VID), so
 * the hardware entry is pinned to whichever port that entry named at
 * admission; a station that roams, or an entry that ages out and is relearned
 * elsewhere, otherwise keeps forwarding to the old port until something
 * unrelated retires the flow. Nothing in net/bridge/ consults a flowtable, so
 * an upstream bridged flow caches the same port in its DIRECT tuple and is
 * stale for exactly as long in software.
 *
 * fdb_notify() reaches this chain for a plain, non-switchdev bridge too, and
 * covers every way the pinning can change: a roam emits a delete against the
 * old port and then an add against the new one, ageing and explicit deletion
 * emit a delete, and a port leaving the bridge deletes everything it learned.
 * The chain is atomic -- br_fdb_update() learns from softirq -- so this only
 * latches invalidation, like every other notifier here.
 *
 * Matching on the destination MAC and VID alone is deliberately broader than
 * the bridge membership this cannot check without RTNL: a same-address event
 * on an unrelated bridge costs one retirement and readmission, where missing
 * a real move costs silent misforwarding.
 */
/* Whether `port`, a bridge port, is the one a flow leaves its bridge by: the
 * physical port, or one of the VLAN devices over it the walk crossed. */
static bool ft_out_port(const struct cdx_ft_rule *rule, const struct net_device *port)
{
	unsigned int i;

	if (port == rule->out)
		return true;
	for (i = 0; i < rule->out_vlans; i++)
		if (rule->out_vlan[i].ifindex == port->ifindex)
			return true;
	return false;
}

int ft_fdb_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	const struct switchdev_notifier_fdb_info *info = ptr;
	struct net_device *port = switchdev_notifier_info_to_dev(ptr);
	struct cdx_ft_entry *entry;

	if ((event != SWITCHDEV_FDB_ADD_TO_DEVICE &&
	     event != SWITCHDEV_FDB_DEL_TO_DEVICE) ||
	    !port || !net_eq(dev_net(port), &init_net))
		return NOTIFY_DONE;
	spin_lock_bh(&ft_watch_lock);
	hash_for_each_possible(ft_fdb_watch, entry, fdb_node, ft_fdb_key(info->addr, info->vid)) {
		/* Only the egress direction is chosen by an FDB entry, and the
		 * address it was looked up under is this rule's destination
		 * MAC. An add naming the port the flow already leaves by
		 * re-states the pinning rather than changing it; that port is
		 * the physical one, or a VLAN device on it the walk crossed. */
		if (!entry->rule.out_bridge ||
		    entry->rule.out_bridge_vid != info->vid ||
		    !ether_addr_equal(entry->rule.dst_mac, info->addr) ||
		    (event == SWITCHDEV_FDB_ADD_TO_DEVICE && ft_out_port(&entry->rule, port)))
			continue;
		ft_owner_invalidate(entry->owner, &ft_fdb_invalidations);
	}
	spin_unlock_bh(&ft_watch_lock);
	/* A bridged pair is chosen by both its stations' entries. */
	ft_l2_fdb_event(event, info->addr, info->vid, port);
	return NOTIFY_DONE;
}

/* ft_bridge_vlan() reads three pieces of bridge configuration: whether the
 * bridge filters by VLAN at all, which protocol it filters in, and each
 * port's membership. A flow's tag stack depends on all three exactly as it
 * depends on a VLAN device, and none of them emits a netdev event: the ports
 * stay up across every one of these changes, so nothing else here would
 * notice. Each arrives on this chain instead -- memberships as PORT_VLAN
 * objects against the port, the two bridge-wide settings as attributes
 * against the bridge -- and each is administrative and rare, so a device this
 * adapter depends on takes the same coarse route as a nexthop-object change
 * rather than pricing a per-entry match into a blocking chain.
 *
 * The scope test is not optional. Every bridge installs its default PVID on a
 * port the moment that port is enslaved, whatever its VLAN filtering setting,
 * so without it enslaving any device anywhere would retire every flow on the
 * hardware.
 *
 * Never set handled: the bridge treats a handled object or attribute as
 * installed in hardware, and for a port VLAN it then skips vlan_vid_add(),
 * which would leave the port filtering that VLAN out. This is an observer,
 * and an observer must leave -EOPNOTSUPP to be the chain's answer.
 */

/* Whether a port attribute takes a bridge port, one MSTI of it, or one VLAN
 * of it or of the bridge's own entry, out of FORWARDING -- or may take any
 * port of a bridge out of it, for the two bridge-wide MST events. A VLAN
 * moved to another MSTI takes up, on every port, the state that MSTI has
 * there, or DISABLED if none, and has no event of its own for it; switching
 * MST off makes each port's own STP state, which MST ignored, apply again. */
static bool ft_stp_stopped(const struct switchdev_attr *attr)
{
	switch (attr->id) {
	case SWITCHDEV_ATTR_ID_PORT_STP_STATE:
		return attr->u.stp_state != BR_STATE_FORWARDING;
	case SWITCHDEV_ATTR_ID_PORT_MST_STATE:
		return attr->u.mst_state.state != BR_STATE_FORWARDING;
	case SWITCHDEV_ATTR_ID_PORT_VLAN_STATE:
		return attr->u.vlan_state.state != BR_STATE_FORWARDING;
	case SWITCHDEV_ATTR_ID_VLAN_MSTI:
		return true;
	case SWITCHDEV_ATTR_ID_BRIDGE_MST:
		return !attr->u.mst;
	default:
		return false;
	}
}

int ft_swdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	const struct switchdev_notifier_port_attr_info *attr;
	const struct switchdev_notifier_port_obj_info *obj;
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);

	if (!dev || !net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;

	switch (event) {
	case SWITCHDEV_PORT_OBJ_ADD:
	case SWITCHDEV_PORT_OBJ_DEL:
		obj = ptr;
		if (!obj->obj)
			return NOTIFY_DONE;
		/* An MDB object is a membership rather than a dependency: it
		 * describes something to install, not something to retire, and
		 * it is answered rather than merely observed. See the
		 * Multicast section. */
		if (obj->obj->id == SWITCHDEV_OBJ_ID_PORT_MDB ||
		    obj->obj->id == SWITCHDEV_OBJ_ID_HOST_MDB) {
			struct switchdev_notifier_port_obj_info *info = ptr;

			if (ft_mc_swdev_obj(event, info))
				info->handled = true;
			return NOTIFY_DONE;
		}
		if (obj->obj->id != SWITCHDEV_OBJ_ID_PORT_VLAN)
			return NOTIFY_DONE;
		break;
	case SWITCHDEV_PORT_ATTR_SET:
		attr = ptr;
		if (!attr->attr)
			return NOTIFY_DONE;
		switch (attr->attr->id) {
		case SWITCHDEV_ATTR_ID_BRIDGE_MROUTER:
		case SWITCHDEV_ATTR_ID_PORT_MROUTER:
		case SWITCHDEV_ATTR_ID_BRIDGE_MC_DISABLED:
		case SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS:
		case SWITCHDEV_ATTR_ID_PORT_STP_STATE:
		case SWITCHDEV_ATTR_ID_PORT_MST_STATE:
		case SWITCHDEV_ATTR_ID_PORT_VLAN_STATE:
		case SWITCHDEV_ATTR_ID_BRIDGE_MST:
		case SWITCHDEV_ATTR_ID_VLAN_MSTI:
			/* Observe only: each of these can change where the
			 * bridge forwards a stream, and whether it hands one to
			 * the host, without changing any MFC entry or MDB
			 * membership -- a bridge oif's copy set for the routed
			 * learner, a flow's ports and host delivery for the
			 * bridged one. The kernel snapshot, not the event's
			 * coarse boolean, is authority for both. */
			ft_mr_kick();
			ft_mc_bridge_changed(dev);
			/* A bridged pair's ports, the same way. */
			ft_l2_dev_changed(dev);
			/* A port STP takes out of FORWARDING carries nothing in
			 * the bridge from here on, while its hardware entries
			 * would forward on in both directions under the shared
			 * handle, and a software flow naming it as ingress would
			 * carry on past br_handle_frame(). Admission refuses such
			 * a port too; this retires what was admitted or cached
			 * before. An MSTI or a VLAN leaving FORWARDING retires
			 * the whole port, and the bridge's own entry every port:
			 * rules are not mapped onto VLANs here. The bridge-wide
			 * MST events, on the bridge itself, retire every port of
			 * it; admission keeps such a bridge out of hardware, so
			 * what they reach is software. */
			if (ft_stp_stopped(attr->attr)) {
				ft_device_retire(dev, &ft_stp_invalidations);
				ft_port_stopped(dev);
			}
			return NOTIFY_DONE;
		default:
			break;
		}
		if (attr->attr->id != SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING &&
		    attr->attr->id != SWITCHDEV_ATTR_ID_BRIDGE_VLAN_PROTOCOL)
			return NOTIFY_DONE;
		break;
	default:
		return NOTIFY_DONE;
	}
	/* A routed group that expands through a bridge derives every
	 * listener's tag from exactly the three settings this case carries, so
	 * a change to any of them makes its recorded set describe something
	 * the bridge no longer does. It is re-derived rather than retired; the
	 * worker decides whether the group survives the new configuration.
	 * A bridged flow holds the same three decisions for its copies and its
	 * ingress, and is asked of the bridge again the same way. */
	ft_mr_kick();
	ft_mc_bridge_changed(dev);
	ft_l2_dev_changed(dev);
	/* A unicast flow through the port, or through the bridge for the
	 * bridge's own settings, was admitted with the tag decision this
	 * changes: it is retired and readmitted against the new one, and the
	 * device's software flows are swept as an upper change sweeps them, a
	 * bridge's on every port of it. A device nothing here uses changes
	 * nothing: every bridge installs its default PVID on a port the moment
	 * it is enslaved, so anything wider would retire flows whenever any
	 * device was enslaved to anything. */
	if (ft_device_role(dev) != FT_DEV_UNUSED) {
		ft_device_retire(dev, &ft_link_invalidations);
		ft_port_stopped(dev);
	}
	return NOTIFY_DONE;
}

/* CDX changed a port's egress: an HTB tree switched it to or from CEETM, a
 * class moved or went away, or the DSCP map was turned on or off for it
 * (struct cdx_ft_egress_ops). Each hardware entry transmitting on the port
 * names a queue chosen when it was installed -- or the map, which reads one
 * per frame -- and nothing drains the queues of the mode the port left, so
 * everything on it is re-installed against what the port has now. Flows are
 * retired and readmitted on their next packet, which is the same treatment a
 * route or MTU change gets; SAs and multicast groups are rebuilt in place,
 * because nothing re-offers one -- a group's whole listener chain, since every
 * listener entry names its own queue.
 *
 * Relies on no lock of the caller's: both callers hold RTNL, but admission is
 * caught without it. It sleeps, on the learners' mutexes. The change is
 * counted first, fully ordered after whatever the caller changed and before
 * any walk: something being built meanwhile either reads the new state or sees
 * the count move when it records what it built (ft_ipsec_watch_add(), the
 * multicast workers), and marks itself. Admission publishes a flow on the
 * watch list before building its hardware entry and removes it if the handle
 * was invalidated meanwhile, to the same effect. */
static void ft_egress_changed(struct net_device *dev)
{
	atomic64_inc_return(&ft_egress_changes);
	ft_device_retire(dev, &ft_qos_invalidations);
	ft_ipsec_egress_changed(dev);
	ft_mc_egress_changed(dev);
	/* A bridged pair names its egress queue as a flow does. */
	ft_l2_dev_changed(dev);
}

/* Wait until everything ft_egress_changed(dev) started has finished: every
 * flow it retired is out of the hardware, every SA and multicast group on the
 * port it asked to rebuild has been rebuilt, every bridged pair through it is
 * out of the hardware, and a barrier has proven what
 * they left out of the hardware's reach (cdx_ft_proven()). CDX calls this
 * before handing the microcode's DSCP map to another port: the map is one
 * table with no port in it, so an entry still reading it after the hand-over
 * would transmit on the other port's queues.
 *
 * Retirement stands aside for a global invalidation, which removes every
 * entry itself, so that is waited for too -- and a recovery that cannot finish
 * yet, the hardware not proven stopped, is reported rather than waited out.
 * So is an unload in progress, which retires everything on its own schedule,
 * an SA whose rebuild failed and is waiting for its peer, an SA being deleted
 * whose entries are not out of the hardware yet, and a multicast group whose
 * recorded chain lost a device or whose rebuild failed, which its worker now
 * owns. -EAGAIN leaves nothing to undo; the caller asks again later.
 *
 * Sleeps. Safe under RTNL, which none of the work waited on takes except by
 * trying. Both multicast workers do take RTNL, to ask the bridge and ipmr, so
 * their groups are rebuilt here rather than waited for. Not under the control
 * mutex, which all of it takes. */
static int ft_egress_drain(struct net_device *dev)
{
	bool done, retiring;
	unsigned int i;
	int rc;

	might_sleep();
	/* Retirement requeues itself after each batch, behind whatever queued
	 * for the transaction meanwhile, so one flush can return with batches
	 * left: wait for as many as a full table takes, and no more, so that
	 * later retirements that keep it queued are not waited out with them.
	 * Linux's own deletions leave their barrier to ft_settle_work. */
	flush_work(&ft_retire_work);
	for (i = 0; i < CDX_FT_MAX_ENTRIES / FT_RETIRE_BATCH && work_pending(&ft_retire_work); i++)
		flush_work(&ft_retire_work);
	flush_work(&ft_settle_work);
	if (atomic_read(&ft_invalid)) {
		flush_delayed_work(&ft_work);
		/* A rearm since the read above cleared the latch and reset the
		 * done flag with it -- which it only does once the invalidation
		 * has finished, so that counts as done too. */
		cdx_ft_begin();
		done = ft_invalid_done || !atomic_read(&ft_invalid);
		cdx_ft_end();
		if (!done)
			return -EAGAIN;
	}
	if (READ_ONCE(ft_stopping))
		return -EAGAIN;
	/* An SA installing across the change publishes its watch, marked if
	 * the change reached it too late, inside its control transaction; one
	 * passed through here has finished doing so. */
	cdx_ft_begin();
	cdx_ft_end();
	/* The flag stays set until the rebuild has happened, through a pass
	 * running now and through a failure, which waits for the next event
	 * that would retry it; so ask for a pass and wait for it rather than
	 * for one that nothing may be running. */
	if (ft_ipsec_rebuild_pending(dev)) {
		queue_work(cdx_ctl_wq, &ft_ipsec_follow);
		flush_work(&ft_ipsec_follow);
		if (ft_ipsec_rebuild_pending(dev))
			return -EAGAIN;
	}
	/* An SA being deleted has left the watch list already, and its entries
	 * leave the hardware only when ft_ipsec_retire gets to it. Reported,
	 * not waited for: that work may be waiting on a recovery that needs
	 * RTNL, which the caller can hold. */
	cdx_ft_begin();
	retiring = ft_ipsec_retire_pending();
	cdx_ft_end();
	if (retiring)
		return -EAGAIN;
	/* And every multicast group with a copy on the port, both learners'
	 * whatever the first says: each rebuilds what it can. */
	rc = ft_mc_egress_drain(dev);
	rc = ft_mr_egress_drain(dev) ?: rc;
	if (rc)
		return rc;
	/* And every bridged pair through it, which no flow retirement and no
	 * multicast rebuild reaches. */
	rc = ft_l2_egress_drain(dev);
	if (rc)
		return rc;
	/* Rebuilt or retired is not yet out of the hardware's reach: a walk
	 * begun before an unlink -- a group's old chain, an SA's entry, a
	 * flow's key -- may still be inside it until a barrier completes, and
	 * one that failed left it parked. Those hold the drain until a barrier
	 * issued here proves them gone; a deletion latched for want of proof
	 * holds it until no port walks the tables and one has completed behind
	 * that. */
	cdx_ft_begin();
	rc = cdx_ft_proven();
	cdx_ft_end();
	return rc;
}

/* CDX restarted the datapath after a deletion it could not prove (struct
 * cdx_ft_egress_ops). While the classifier was out of it -- the ports
 * forwarding in software -- every flow was declined, every multicast group and
 * SA rebuild refused, and a binding parked behind an invalidation held back,
 * since none of that drains while the latch is held.
 * Flows come back on their next offer by themselves; the rest is asked for
 * here: both learners reconsider every group, every SA has its peer looked up
 * again -- which rebuilds only the ones that need it -- and a parked binding is
 * rearmed if its invalidation has drained. Each queues its own work and takes
 * no lock of CDX's here.
 *
 * Nothing offers a translated session again the way Netfilter re-offers a
 * flow, and through the restart its translator ran it in software with no
 * keepalive from the hardware. So every translated session is retired and
 * said expired, and the translator offers again what it still has. */
static void ft_egress_restarted(void)
{
	/* A bridged pair the latched backend refused is asked again. */
	ft_l2_refusals_reset();
	ft_xlat_restarted();
	ft_mc_kick_all();
	ft_mr_kick();
	ft_ipsec_all_moved();
	queue_work(cdx_ctl_wq, &ft_ipsec_follow);
	queue_delayed_work(cdx_ctl_wq, &ft_rearm_work, 0);
}

const struct cdx_ft_egress_ops ft_egress_ops = {
	.changed = ft_egress_changed,
	.drain = ft_egress_drain,
	.restarted = ft_egress_restarted,
};
