/* SPDX-License-Identifier: GPL-2.0-or-later */
/* State and helpers the ask_flowtable objects share. Private to the module. */
#ifndef ASK_FLOWTABLE_INTERNAL_H
#define ASK_FLOWTABLE_INTERNAL_H

#include <crypto/aead.h>
#include <linux/delay.h>
#include <linux/etherdevice.h>
#include <linux/hashtable.h>
#include <linux/if_arp.h>
#include <linux/if_bridge.h>
#include <linux/if_pppox.h>
#include <linux/if_vlan.h>
#include <linux/igmp.h>
#include <linux/inetdevice.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/module.h>
#include <linux/mroute.h>
#include <linux/mroute6.h>
#include <linux/netfilter_bridge.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/proc_fs.h>
#include <linux/once.h>
#include <linux/random.h>
#include <linux/seq_file.h>
#include <linux/siphash.h>
#include <linux/spinlock.h>
#include <linux/tc_act/tc_csum.h>
#include <linux/workqueue.h>
#include <net/addrconf.h>
#include <net/arp.h>
#include <net/fib_notifier.h>
#include <net/fib_rules.h>
#include <net/flow_offload.h>
#include <net/if_inet6.h>
#include <net/ip6_route.h>
#include <net/ip6_tunnel.h>
#include <net/ip_tunnels.h>
#include <net/ipv6.h>
#include <net/ndisc.h>
#include <net/netevent.h>
#include <net/nexthop.h>
#include <net/pkt_cls.h>
#include <net/route.h>
#include <net/sch_generic.h>
#include <net/tcp.h>
#include <net/tcx.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_l4proto.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/netfilter/nf_port_probe.h>
#include <net/netfilter/nf_tables.h>
#include <net/switchdev.h>
#include <net/l3mdev.h>
#include <net/xfrm.h>
#include <net/cfg80211.h>
#include <dpaa_eth_common.h>
#include "cdx_flowtable_backend.h"
#include "cdx_detour.h"
#include "cdx_mcast_backend.h"
#include "cdx_flowtable.h"
#include "cdx_ipsec_backend.h"
#include "cdx_wifi_backend.h"
#include "cdx_wg.h"
#include "cdx_police.h"

#if !defined(FLOW_CLS_HAS_NF_CONTEXT) || FLOW_CLS_HAS_NF_CONTEXT < 17
#error "CDX flowtable requires kernel flowtable context version 17 or later"
#endif

/* The bridge FDB pins a bridged flow's egress port, and this is the only
 * chain a plain bridge reports FDB and VLAN-membership changes on. Building
 * without it would offload bridged flows and never retire a stale one, which
 * is a silent misforward rather than a missing feature. */
#if !IS_ENABLED(CONFIG_NET_SWITCHDEV)
#error "CDX flowtable requires CONFIG_NET_SWITCHDEV for bridge FDB invalidation"
#endif

/* A rule must be able to describe every encapsulation a tuple can carry;
 * otherwise a stack Netfilter admits would be silently truncated here. */
static_assert(CDX_FT_VLAN_MAX == NF_FLOW_TABLE_ENCAP_MAX);

struct cdx_ft_binding {
	struct list_head list;
	struct net_device *dev;
	struct nf_flowtable *table; /* retained as identity; borrowed in bind only */
	/* The entries this binding admitted, each also on ft_entries, so that
	 * its release visits its own: walking every entry for each batch of a
	 * binding's, past those of the others still in place, made releasing a
	 * full binding cost the square of the table. Under the backend
	 * transaction, like ft_entries. */
	struct list_head entries;
	/* Bound while an invalidation was latched: counted and watched like any
	 * other binding, but every flow it is offered stays in software until
	 * ft_rearm() makes it live. Changed only under the backend transaction,
	 * which is also what its reader, the rule callback, holds. */
	bool parked;
	/* Bound with ft_passive_callback: never on ft_bindings, no device
	 * reference, no entries -- only what ft_release() and the unload drain
	 * need. It shares ft_release() with a real binding because Netfilter
	 * unwinds indirect callbacks by their release function alone
	 * (flow_indr_dev_unregister()); one with a release of its own stayed on
	 * the indirect list after the drain freed it. */
	bool passive;
};

/* One logical device's interface counters: the record its encapsulation counts
 * into, which dev_get_stats() folds into the device's own counters -- so
 * `ip -s link` and /proc/net/dev show traffic that never reached the CPU. A
 * VLAN device's record is a plain one that its tag's two opcodes name; a ppp
 * device's is a timestamped one that its session's two opcodes name. Both are
 * keyed on the device, because that is what the reader names: a ppp device
 * carries one session at a time, and a session renegotiated under a device
 * that stays is still that device's traffic. The identity the walk derived for
 * the session is kept alongside, for the /proc row to be joined with the flow
 * rows, and follows the last direction admitted.
 *
 * Held for the device's lifetime rather than its flows': a slot returned to
 * the pool is zeroed when handed out again, so a record that came and went
 * with the flows would drop the device's counters back to zero every time it
 * went idle. refs counts the hardware directions whose opcodes name the
 * record's indices: the device can unregister while an entry naming the record
 * is still being retired. gone marks the device as unregistered. The record is
 * freed by whichever comes last, the unregistration or the last release, and a
 * gone record is never found by index again, so a device that reuses the index
 * starts a record of its own. Freeing it releases only this module's hold on
 * the slot; an entry CDX retired without proof holds the slot itself.
 *
 * slot is NULL for a device admitted while its pool was empty: its flows
 * forward without counting, and the row in /proc/ask_flowtable/devices says so. The
 * answer a device got is the answer it keeps, so a live connection's counters
 * never begin halfway through its life.
 */
struct cdx_ft_dev_stats {
	struct list_head list;
	int ifindex;
	enum cdx_ft_stats_kind kind;
	unsigned int refs;
	bool gone;
	struct cdx_ft_stats_slot *slot;
	struct cdx_ft_session session;
	/* A tunnel device's record is a plain one, like a VLAN device's; this
	 * is what tells the two apart in the read-back and carries the
	 * identity the flow rows print, following the last direction admitted
	 * exactly as a session's does. */
	struct cdx_ft_tunnel tunnel;
};

/* Per side: a device under a tunnel and one under a session, and every tag's
 * device. Fewer are ever distinct, since most of these are the same device
 * seen from two hops or a device the rule already names. */
#define CDX_FT_CROSSED_MAX (2 * (CDX_FT_VLAN_MAX + 2))

/* What a device is to the installed flows, weakest first: nothing; a device
 * paths only cross on their way down to a port; some direction's own logical
 * device or bridge; a port -- bound, or some direction's physical ingress or
 * egress. How far a change to it reaches follows from which. */
enum ft_device_role { FT_DEV_UNUSED, FT_DEV_CROSSED, FT_DEV_NAMED, FT_DEV_PORT };

/* What a device event or an SA's deletion names that a direction depends on:
 * a device, or an SA by its handle at the sending or the receiving end. Each
 * has one record while any direction on the watch list depends on it, holding
 * a link from each, so the event reaches what it affects through the record
 * instead of walking every direction under ft_watch_lock, which a softirq
 * notifier may be spinning on (A469). An admission makes a record, in the
 * transaction that publishes the first direction depending on it, and the
 * unlink of the last one frees it under ft_watch_lock; notifiers read the
 * records under that lock. */
enum ft_dep_kind { FT_DEP_DEV, FT_DEP_SA_OUT, FT_DEP_SA_IN };

struct ft_dep {
	struct hlist_node node;
	/* The device, or the SA's handle. */
	unsigned long key;
	enum ft_dep_kind kind;
	struct list_head links;
	/* A device's links by the part it plays in each direction, so its
	 * strongest is read off the record. */
	unsigned int roles[FT_DEV_PORT + 1];
};

/* One direction's dependence on one record: on the record's links while the
 * direction is on the watch list. */
struct ft_dep_link {
	struct list_head node;
	struct ft_dep *dep;
	struct cdx_ft_entry *entry;
};

/* Records are as many as the devices and SAs flows run through, not flows. */
#define FT_DEP_HASH_BITS 8
/* The most devices a rule names, each in a field of its own. */
#define FT_RULE_DEVICES 6

/* What a direction has counted since it was last reported, in the units
 * Netfilter counts in -- the ingress framing ft_l2_overhead() names taken off
 * the hardware's bytes -- and when the hardware last saw a frame of it, in
 * kernel jiffies. */
struct ft_delta {
	u64 packets;
	u64 bytes;
	unsigned long lastused;
};

/* What a direction is in the hardware on behalf of: a Netfilter flow
 * generation, through the handle its offer carried (patch 140), or a session
 * a translator offered (ask_flowtable_xlat.c). The owner is what every
 * retirement marks -- and the direction's sibling goes with it, since both
 * directions of one flow answer to one owner's state -- where the direction's
 * counters go, its last delta included as it leaves the hardware, and what
 * the entry holds until it is unlinked.
 *
 * valid and invalidate are asked under ft_watch_lock, from softirq, as well
 * as in the backend transaction, so neither may sleep; account, used and
 * release run in the transaction only. An entry's owner is set before the
 * entry is published and stays until ft_unlink() releases it.
 */
struct ft_owner;

struct ft_owner_ops {
	/* Whether the owner still wants the direction in hardware. */
	bool (*valid)(const struct ft_owner *owner);
	/* Mark it retired, for good. True only for the call that marked it,
	 * which is the one a retirement counts. */
	bool (*invalidate)(struct ft_owner *owner);
	/* What direction dir has counted since it last reported, in the units
	 * Netfilter counts in, and when the hardware last carried it (struct
	 * ft_delta). */
	void (*account)(struct ft_owner *owner, u8 dir, u64 packets, u64 bytes,
			unsigned long lastused);
	/* When the flow was last used, said after a pass's deltas: what keeps
	 * Netfilter from asking for them (ft_stats_workfn()). */
	void (*used)(struct ft_owner *owner, unsigned long lastused);
	/* The entry's reference, given back once the entry is out of the
	 * adapter. */
	void (*release)(struct ft_owner *owner);
};

struct ft_owner {
	const struct ft_owner_ops *ops;
};

/* The owner of a direction Netfilter's flowtable offered. Each direction's
 * entry carries its own, holding its own reference on the one handle both
 * directions' offers share, and that handle is the owner's whole state: so a
 * mark through either entry's owner is seen through the other's, exactly as a
 * single shared owner would be. Kept in the entry, so admission allocates
 * nothing, and can fail on nothing, it did not before. */
struct ft_nf_owner {
	struct ft_owner owner;
	struct nf_flow_offload_handle *handle;
};

static inline bool ft_owner_valid(const struct ft_owner *owner)
{
	return owner->ops->valid(owner);
}

/* A mark with nothing else to it, for unload: ft_stopping, set in the same
 * transaction, keeps the retirement worker away, and each binding's release
 * takes its entries out after; and for the retirement worker's own match of
 * what the notifiers noted, whose scan follows (ft_changes_apply()). Everything
 * else marks an entry's owner with ft_owner_invalidate(), which counts the
 * mark and sends the retirement worker after it. */
static inline bool ft_owner_mark(struct ft_owner *owner)
{
	return owner->ops->invalidate(owner);
}

static inline void ft_owner_account(struct ft_owner *owner, u8 dir,
				    u64 packets, u64 bytes, unsigned long lastused)
{
	owner->ops->account(owner, dir, packets, bytes, lastused);
}

static inline void ft_owner_used(struct ft_owner *owner, unsigned long lastused)
{
	owner->ops->used(owner, lastused);
}

struct cdx_ft_entry {
	struct list_head list;
	/* On its binding's entries, or, for a direction admitted without a
	 * binding, on its source's own list (ft_xlat_list): every published
	 * entry is on one, which is what lets ft_unlink() take it off
	 * unconditionally, and what a source without a binding drains by. */
	struct list_head binding_node;
	struct hlist_node cookie_node;
	struct hlist_node key_node;
	struct list_head neigh_list;
	/* In ft_fdb_watch when it leaves by a bridge, and in ft_neigh_watch
	 * when it holds a neighbour; published and unpublished with neigh_list. */
	struct hlist_node fdb_node;
	struct hlist_node neigh_node;
	struct neighbour *neigh;
	/* What the direction is in the hardware on behalf of. Fixed from
	 * before the entry is published until it is unlinked, so the
	 * notifiers read it under ft_watch_lock as they read the rule. */
	struct ft_owner *owner;
	/* Where owner points for a direction Netfilter offered. */
	struct ft_nf_owner nf_owner;
	union nf_inet_addr next_hop;
	/* The binding whose offer admitted it, which pins its ingress port; NULL
	 * for a translated direction, which pins that port itself. */
	struct cdx_ft_binding *binding;
	/* The ppp device record each half of this direction's session counts
	 * into, or NULL. Held on the entry rather than in the rule: a rule is
	 * compared bytewise against a stored one to decide whether anything
	 * changed, and an attached resource is not part of that description. */
	struct cdx_ft_dev_stats *in_stats;
	struct cdx_ft_dev_stats *out_stats;
	/* And the VLAN device record each tag counts into, indexed like the
	 * rule's stacks; NULL for a tag with no device or no record. */
	struct cdx_ft_dev_stats *in_vlan_stats[CDX_FT_VLAN_MAX];
	struct cdx_ft_dev_stats *out_vlan_stats[CDX_FT_VLAN_MAX];
	/* And the tunnel device's, held the same way. */
	struct cdx_ft_dev_stats *in_tunnel_stats;
	struct cdx_ft_dev_stats *out_tunnel_stats;
	/* The devices each side's frames cross that the rule names only by
	 * index: a VLAN device between the logical device and the port, and
	 * the ppp device a tunnel runs over. The walk that admitted the
	 * direction required each of them -- up and stacked exactly so -- and
	 * the one Linux sends from lends the entry its address, so each is
	 * held and watched like the devices the rule does name. Kept on the
	 * entry for the reason the records above are. */
	struct net_device *crossed[CDX_FT_CROSSED_MAX];
	unsigned int ncrossed;
	/* Netfilter's cookie for the direction, or a translated session's own,
	 * which both of its directions carry. The two spaces never meet: a
	 * lookup by cookie compares the binding too (ft_find()), and a
	 * translated direction has none. */
	unsigned long cookie;
	/* Which of the flow's directions this is, as Netfilter names it -- or
	 * the index of a translated session's direction: where its deltas go
	 * through the owner. */
	u8 dir;
	struct cdx_ft_rule rule;
	struct cdx_ft_hw *hw;
	struct cdx_ft_counters reported;
	/* The counter pass that last reported it (ft_stats_workfn()). */
	u32 pass;
	/* The records it depends on, one link each, in an array sized to them
	 * exactly once the walk's crossed devices are known (ft_deps_resolve()). */
	struct ft_dep_link *deps;
	unsigned int ndeps;
};

/* How much an IPv6 header is longer than an IPv4 one, without options: what a
 * translated packet grows by into IPv6 and shrinks by into IPv4. The opcode
 * replaces the header whole (docs/flowtable/nat64.md). */
#define FT_XLAT_GROWTH	(sizeof(struct ipv6hdr) - sizeof(struct iphdr))

/* The family a direction's translated tuple (new_src, new_dst) is in: the
 * direction's own, or the other one for a direction translated between the
 * two -- which is also the family of the route its egress was found by. */
static inline u8 ft_new_family(const struct cdx_ft_rule *rule)
{
	return rule->xlat_family ?: rule->family;
}

/* Admission budget, not a firmware maximum. Directions consume slots
 * independently without eviction. The deployed TCP/UDP classifiers each have
 * 32768 buckets and dynamically allocated entries, one pair per family, so
 * this single budget is the more conservative bound once both are in use.
 * Keep software indexes at a maximum average load of two. A dependency event
 * reaches the flows it affects through an index -- the neighbour, FDB, device
 * and SA records -- or, for a route or policy, is noted for the retirement
 * worker, which matches what was noted against every flow in one walk per run
 * (ft_changes_apply()); no notifier walks the table.
 */
#define CDX_FT_MAX_ENTRIES 32768U
#define CDX_FT_HASH_BITS 14
/* The most entries one transaction retires: a full table goes in batches that
 * each hold the transaction for milliseconds, not one walk that held it for 13
 * seconds (A327). */
#define FT_RETIRE_BATCH 64U
/* The most deferred deletions one run of the retirement work looks at. A
 * record whose entry something else took out first -- the walk a route change
 * asks for, a binding's release -- unlinks nothing, so FT_RETIRE_BATCH alone
 * never ended a run over them: after a route change one run went through every
 * deletion Linux had made of the table, 1.3 s in one hold on the KASAN image
 * (A402). */
#define FT_RETIRE_VISIT_BATCH (4 * FT_RETIRE_BATCH)
/* The most unlinks a retirement leaves owed between its batches. A barrier is
 * a host-command round trip, two milliseconds on the KASAN image, and one
 * proves every unlink before it, so a retirement asks for one only every this
 * many and with its last batch, instead of with every batch: a table of ten
 * thousand flows is released behind twenty barriers, not three hundred. The
 * unlinked keys are out of the classifier's reach once the walks under way
 * finish; the barrier proves that, and until it does only their storage waits,
 * freed by the barrier that proves it -- the same work however the barriers
 * fall. */
#define FT_SETTLE_BOUND (16 * FT_RETIRE_BATCH)

/* What an MFC entry routed through a bridge contributes to the bridged group
 * carrying its stream.
 *
 * Owned by the routed group, which allocates it on first publication and frees
 * it after withdrawing it. The description is written under ft_mc_lock and
 * holds a reference on every device it names, so the bridged learner can build
 * a group from it and drop what a departing device takes with it. What the
 * bridged learner reports back is written under ft_mc_route_lock, a leaf, so
 * the routed learner can read it while holding its own lock. */
struct ft_mc_route {
	struct list_head list;
	bool linked;
	/* Where the parent VIF receives the stream: the bridge, and either the
	 * VLAN whose 802.1Q device the VIF is (`tagged`), or every VLAN the
	 * bridge's own membership leaves untagged, which surfaces on the bridge
	 * device itself. */
	struct net_device *bridge;
	u16 vid;
	bool tagged;
	u8 family;
	union nf_inet_addr src;
	union nf_inet_addr dst;
	/* The routed copies, and the smallest MTU any of them leaves by: the
	 * bound the bridged group holds against the port the stream actually
	 * arrives on, which only that group knows. */
	struct cdx_mc_listener listener[CDX_MC_MAX_LISTENERS];
	u8 listeners;
	u32 mtu;
	/* Whether the bridge handed its streams to the host at the last
	 * publication, which is when the route names its stream's flow into
	 * existence: see ft_mc_route_learns(). A bridge turning promiscuous
	 * raises no event at all, so each publication -- one per refresh of
	 * the routed learner -- compares. Under ft_mc_lock. */
	bool learns;
	/* Reported back. `in_tags` is the ingress framing the counters include,
	 * which the fold into the MFC's counters takes off again. */
	bool carried;
	u8 in_tags;
	struct cdx_ft_counters stats;
	/* Which run of `stats` this is: moved each time the count starts from
	 * zero again -- the route linked, or withdrawn -- and at no other time,
	 * so the owner folding it can tell a count that went back to zero from
	 * one it has already taken part of. */
	u32 series;
};

/* A VIF on a bridge, in an ft_mc_route's terms: the host receives that bridge
 * VLAN's frames there, and ipmr sees them whether or not it has a route. */
struct ft_mc_tap {
	struct net_device *bridge;
	u16 vid;
	bool tagged;
	u8 family;
};

/* A gateway has one or two. Past this the table stops naming them and every
 * bridge VLAN counts as one the host routes, which keeps groups in software
 * rather than starving a VIF nothing recorded. */
#define FT_MC_TAPS	8

/* How many ports one membership keeps a record of: more than a board has.
 *
 * A membership's ports say only that it stands -- which ports a flow's frames
 * go to is the bridge's answer, not this list -- so a join past the last slot
 * is simply not recorded. The cost is bounded and safe: the membership may
 * retire while that port still holds it, which takes its flows back to the
 * bridge in software rather than carrying them for a set missing somebody.
 */
#define FT_MC_MAX_MEMBERS	(CDX_MC_MAX_LISTENERS + 1)

/* The shape a flow's frames arrive in: their own Ethernet pair, and whether
 * they carry the group's VLAN as a tag. The rest of a bridged entry's key --
 * the port, the source and the group -- is the flow's identity; this is what
 * can change under it. */
struct ft_mc_stream {
	u8 dst_mac[ETH_ALEN];
	u8 src_mac[ETH_ALEN];
	bool tagged;
};

/* A membership the bridge has told us about.
 *
 * Keyed on (bridge, br_ip), which is what the MDB itself is keyed on: the
 * group address, the VLAN, the address family, and -- for a source-specific
 * membership -- the source. It installs nothing. It says which flows are
 * worth learning and keeping, and a change to it says which flows to ask the
 * bridge about again.
 */
struct ft_mc_group {
	struct list_head list;
	/* In ft_mc_group_index by (bridge, VLAN, group), whatever source. */
	struct hlist_node index;
	struct net_device *bridge;
	struct br_ip addr;
	/* The ports holding the membership, each pinned. */
	struct net_device *port[FT_MC_MAX_MEMBERS];
	u8 ports;
	/* The bridge itself has joined. The flows this membership names hear
	 * the same from the bridge's answer, and are refused rather than
	 * carried: a hardware entry replicates to ports and the frame never
	 * reaches the CPU, which would starve a local listener silently. Kept
	 * here because it keeps the membership: br_multicast_host_join() emits
	 * it before any port group. */
	bool host;
	/* A source it names arrived on a bridge port the hardware cannot key
	 * (ft_mc_in_port()), so no flow was learned: what its row says while
	 * none is, rather than that it waits for a frame. */
	bool in_refused;
};

/* Why a snooping bridge hands a group's frames to the host for a VIF or a
 * capture to see, besides a membership of the host's own: it is a multicast
 * router, or its device is promiscuous or, where the kernel hands up an
 * all-multicast bridge's snooped frames (6.18; the egress snapshot then says
 * so, BR_MCAST_TO_HOST_ALLMULTI), takes all multicast -- ipmr makes each VIF
 * device all-multicast (br_handle_frame_finish()). */
#ifdef BR_MCAST_TO_HOST_ALLMULTI
#define FT_MC_TO_HOST_UP (BR_MCAST_TO_HOST_ROUTER | BR_MCAST_TO_HOST_PROMISC | \
			  BR_MCAST_TO_HOST_ALLMULTI)
#define FT_MC_BRIDGE_UP_FLAGS (IFF_PROMISC | IFF_ALLMULTI)
#else
#define FT_MC_TO_HOST_UP (BR_MCAST_TO_HOST_ROUTER | BR_MCAST_TO_HOST_PROMISC)
#define FT_MC_BRIDGE_UP_FLAGS IFF_PROMISC
#endif

/* The same of a bridge device, as a route through it asks without a flow. */
static inline bool ft_mc_bridge_hands_up(const struct net_device *bridge)
{
	return br_multicast_router(bridge) ||
	       (READ_ONCE(bridge->flags) & FT_MC_BRIDGE_UP_FLAGS);
}

/* A flow: one source's frames of a group as they arrive on one bridge port,
 * which is exactly what one classifier entry matches, and so what the
 * hardware carries. Learned from traffic -- see the traffic half below -- and
 * kept while a membership or a route names it.
 *
 * `addr` is the group, its VLAN and family, and the source; `in` the port.
 * Two sources of a group are two flows, and so is one source arriving on two
 * ports: the bridge forwards each frame on its own, and so does each entry.
 */
struct ft_mc_flow {
	struct list_head list;
	struct net_device *bridge;
	struct br_ip addr;
	struct net_device *in;
	/* The physical port `in` receives through, which the entry is keyed
	 * on, and the tags the frames carry there that the bridge never sees:
	 * one per 802.1Q device `in` is stacked on, outermost first, which the
	 * receive path strips before the bridge's rx handler runs. `in` itself
	 * and none when it is the port; pinned apart from it when it is not.
	 * Fixed for the flow's life, as a VLAN device's lower device and tag
	 * are for the device's; see ft_mc_in_port(). */
	struct net_device *in_port;
	struct cdx_ft_vlan in_vlan[CDX_FT_VLAN_MAX];
	u8 in_vlans;
	/* The frames' own Ethernet pair, which a bridged entry is keyed on and
	 * every bridged copy is rebuilt with, and whether they carry the
	 * group's VLAN as a tag or arrive untagged on the port's PVID, which
	 * is the one shape the root accepts. */
	u8 dst_mac[ETH_ALEN];
	u8 src_mac[ETH_ALEN];
	bool in_tagged;
	struct cdx_mc_group *hw;
	/* `hw` drops what it matches rather than replicating it: the bridge
	 * forwards the flow nowhere; see ft_mc_discardable(). It names no port
	 * and so no port's queues, which is what keeps it out of an egress
	 * rebuild, and it ages at the first refresh that counts nothing. */
	bool hw_discard;
	/* A discard that gave its group id up to a stream somebody wants while
	 * a membership still names it (ft_mc_evict_discard()). While it waits
	 * as a discard for an entry it takes none of the caps' places, as it
	 * took none while it held the id; once wanted, it counts again. No more
	 * of a family's flows are parked than the family has ids
	 * (ft_mc_flow_capped()). */
	bool parked;
	/* The flow in another shape reached the CPU while an entry was
	 * installed -- the only way it can, because the entry's own frames
	 * never do: a sender whose MAC changed, a tag the port now carries. It
	 * takes over the key once the installed one has gone idle, and not
	 * while that one is still carrying traffic, so two live senders do not
	 * trade one entry back and forth. */
	struct ft_mc_stream next;
	bool has_next;
	/* What the classifier had counted at the last refresh, and whether it
	 * has counted nothing since. An idle entry is how `next` takes over.
	 * `count_suspect` is a sample below the baseline just seen; see
	 * ft_mc_count_delta(). */
	u64 hw_packets;
	u64 hw_bytes;
	bool count_suspect;
	bool idle;
	/* What the entry counted between the last two refreshes, or U64_MAX
	 * until two refreshes have counted it -- the first sample after an add
	 * covers only the part of an interval since the add: how much a discard
	 * saves, which is what it is ranked by when a stream somebody wants
	 * needs its group id. `interval_whole` is set by the first sample, from
	 * when the next covers a whole interval. See ft_mc_evict_discard(). */
	u64 interval_packets;
	bool interval_whole;
	/* When the entry last counted a frame, or was added, and how long it
	 * may then count nothing before the stream is taken to have stopped:
	 * the bridge's group membership interval for the flow's VLAN, read at
	 * each derivation, so the entry ages on the clock the bridge ages its
	 * memberships by. Zero never ages. */
	unsigned long active;
	unsigned long age;
	/* What the bridge would do with the flow's frames, asked under RTNL at
	 * the last derivation; see ft_mc_flow_derive(). `port` holds the
	 * bridged copies with the tags each leaves with, every device pinned;
	 * `local` the BR_MCAST_TO_HOST_* reasons the bridge also hands a frame
	 * up; `error` what the bridge said instead of a port set, or
	 * -EOPNOTSUPP for a port the hardware cannot carry, which refuses the
	 * whole flow: a matched frame never reaches the bridge, so a port left
	 * out of the hardware set would not fall back to software, it would
	 * stop receiving. */
	struct cdx_mc_listener port[CDX_MC_MAX_LISTENERS];
	u8 ports;
	unsigned int local;
	int error;
	bool derived;
	/* Where a copy is a stack's rather than its port's own: the smallest
	 * MTU of a bridge port the copies leave through that is not their
	 * physical port, which the bridge drops what does not fit, U32_MAX for
	 * none; and whether a copy is sent through a second bridge, whose
	 * changes are then this flow's too. See ft_mc_port_copies(). */
	u32 out_mtu;
	bool stacked;
	/* tc runs something in software where the flow's frames arrive, where a
	 * copy of them leaves, or where the bridge hands them up; and a netdev
	 * chain there could tell its streams apart, or any netfilter hook sees
	 * what the bridge hands up. Asked with the rest of the answer; see what
	 * runs in software on a bridged flow's ports. */
	bool tc_soft;
	bool nf_hooked;
	/* nf_hooked holds an answer about the IP hooks br_netfilter hands the
	 * frames to: a walk a commit interrupts keeps only an answer that
	 * asked them (ft_mc_brnf_dependent()). */
	bool brnf_walked;
	/* The routed half of the flow's stream; see the section on the
	 * learners' streams above. `route` is the published route whose
	 * source and bridge VLAN are this flow's, matched by the worker and
	 * never owned: the routed learner withdraws a route before freeing
	 * it, which clears every pointer to it here. `carried_route` is the
	 * one the installed entry was built with, which is what tells the
	 * routed learner its copies are in hardware. `routed_host` says the
	 * bridge hands the flow's frames to a VIF, so the host routes them and
	 * the flow is carried only together with its route. */
	struct ft_mc_route *route;
	struct ft_mc_route *carried_route;
	bool routed_host;
	/* Another flow has the same classifier key -- the same port, sender
	 * and source, on another VLAN of the bridge -- so neither may be
	 * installed: the key names no VLAN, and one root validates one tag. */
	bool contested;
	/* The derivation is due (`dirty`); an answer changed and the hardware
	 * has not caught up (`stale`); the flow cannot exist any more -- its
	 * ingress went, left the bridge, or no longer resolves to its VLAN --
	 * and the worker is to take it out (`gone`). */
	bool dirty;
	bool stale;
	bool gone;
	/* The worker has picked the flow and not yet recorded what it built.
	 * Until it has, the entry is the worker's alone -- after a swap it is
	 * already deleted -- and nothing else takes it away. Under
	 * ft_mc_lock. */
	bool busy;
	/* The chain `hw` was built from, whole -- the routed copies riding it
	 * included -- recorded with `hw` inside the transaction that built it,
	 * and what the egress drain replaces it with. It holds a reference on
	 * every device it names (ft_mc_chain_record()); a device going away
	 * empties it (ft_mc_device_gone()). No listeners means none is
	 * recorded, and nothing held. */
	struct cdx_mc_group_spec hw_spec;
	/* The installed chain may hold an entry built before an egress change
	 * on a port it copies out of -- an HTB tree, the DSCP map -- naming the
	 * queue, or reading the map, of the state before it. Unlike `stale`,
	 * which a pass consumes when it picks the flow, it is cleared only by a
	 * build that started after the last change (ft_egress_changes), since
	 * a caller waiting for the change to reach the hardware reads it. */
	bool egress_stale;
	/* A source of the group was turned away at FT_MC_MAX_FLOWS while this
	 * flow held its place, and counted in mcast_refused. The next one is
	 * not counted again until the group's flows change: a group every host
	 * sends to would otherwise count one on every frame the dedup slots
	 * could not hold. */
	bool turned;
	/* When a frame of it was last drained, or it last asked for one; and
	 * whether it is asking, which its next frame answers. Only a flow
	 * nothing carries is asked; see ft_mc_flow_probe(). */
	unsigned long seen_at;
	bool probing;
	/* Consecutive failed installs. A failure is not permanent -- a port
	 * that lost carrier gets it back -- but retrying on every frame of a
	 * live stream would spin the worker against a flow that cannot be
	 * carried, so it is bounded and then reported. */
	u8 retries;
};

/* Sources one group may have in hardware on one bridge. An IPTV channel has
 * one; a group every host on a LAN sends to -- SSDP's 239.255.255.250 is the
 * common one -- has as many as there are hosts, and each would take an entry
 * the table is short of. Past this a source is left to the bridge. */
#define FT_MC_MAX_FLOWS	8

/* Flows arriving on one port, and flows in all. Every source of every group a
 * membership names would otherwise be a flow, and memberships are as many as
 * the bridge keeps: a sender choosing both made thousands, each asked of the
 * bridge under RTNL at every refresh. The hardware holds 512 groups per family
 * between both learners; one port is held to half of the total, so its
 * senders cannot take every place. A source past either is turned away as one
 * past FT_MC_MAX_FLOWS is. Installed discards count toward neither: each holds
 * a group id, which bounds them, and gives it up to a wanted stream -- nor
 * does one parked after giving it up, bounded by the ids as well (A315). */
#define FT_MC_MAX_PORT_FLOWS	256
#define FT_MC_MAX_TOTAL_FLOWS	512

/* The most multicast groups either learner deletes in one hold of the
 * transaction. A group's delete is its root and its listener chain, about
 * 18 ms each on the KASAN image, so the 512 a family holds went in one hold of
 * 9.5 s, which /proc, every install and the health probe waited out (A312). */
#define FT_MC_RETIRE_BATCH	16U

/* How often an installed flow's entry is asked what it has counted, and every
 * flow's answer is asked of the bridge again. The routed learner's fold and
 * re-derivation run at the same pace, for the same reason: some of what the
 * bridge decides by -- a querier appearing or timing out -- changes with no
 * notification at all. */
#define FT_MC_REFRESH_INTERVAL	(5 * HZ)

struct ft_mc_seen {
	int bridge_ifindex;
	int in_ifindex;
	struct br_ip addr;
	union nf_inet_addr src;
	/* The frame's own Ethernet pair, which a bridged group is keyed on and
	 * which every copy is rebuilt with; see the bridged multicast tables in
	 * cdx_ioctl.h. */
	u8 dst_mac[ETH_ALEN];
	u8 src_mac[ETH_ALEN];
	/* The frame carried the group's VLAN as an 802.1Q tag, rather than
	 * arriving untagged and being given it by the port's PVID. The root
	 * accepts exactly one of the two shapes, and it has to be the one the
	 * stream has. */
	bool tagged;
};

/* Deep enough to absorb the few frames between an observation and the worker
 * installing its entry, and no deeper: past that the stream is either
 * offloaded or its flow was refused, and in both cases further observations
 * describe nothing new. Overflow drops the newest, which costs a retry on the
 * next frame rather than anything permanent. */
#define FT_MC_RING 16

/* One name per oif, and an oif produces at least one listener, so the listener
 * ceiling bounds the count. */
#define FT_MR_OIF_TEXT		(CDX_MC_MAX_LISTENERS * (IFNAMSIZ + 1))

enum ft_mr_state {
	/* Eligible, and the worker has not installed it yet. */
	FT_MR_PENDING,
	FT_MR_INSTALLED,
	/* Eligible and routed through a bridge, and the bridged group that
	 * would carry its copies is not in hardware: waiting for its stream,
	 * or refused for a reason its own /proc row names. */
	FT_MR_BRIDGED,
	/* Eligible, and Linux has not yet been seen forwarding it to every
	 * oif under the ruleset as it stands; see the section on what Linux
	 * itself forwarded. */
	FT_MR_UNCONFIRMED,
	/* Everything from here down is a refusal, in the order the contract
	 * tests them. ft_mr_refusal() depends on the four above staying below
	 * the first of them. An entry of a table other than the default one has
	 * no refusal of its own: it is never followed (ft_mr_apply()). */
	/* Multicast acceleration is switched off; see ft_mc_enabled. */
	FT_MR_REFUSED_PAUSED,
	FT_MR_REFUSED_POLICY,
	/* A VIF device of the group is in a VRF, or is one; see ft_mr_derive(). */
	FT_MR_REFUSED_VRF,
	FT_MR_REFUSED_WILDCARD,
	FT_MR_REFUSED_SCOPE,
	FT_MR_REFUSED_INGRESS,
	FT_MR_REFUSED_HOST,
	FT_MR_REFUSED_THRESHOLD,
	FT_MR_REFUSED_LISTENER,
	FT_MR_REFUSED_MTU,
	/* An XFRM output policy governs an IPv4 copy; see ft_mr_xfrm_plain(). */
	FT_MR_REFUSED_XFRM,
	/* A copy leaves through a bridge whose own output hooks would see it,
	 * or a hook nothing reads could judge it; see ft_mr_admit(). */
	FT_MR_REFUSED_FILTER,
	/* tc runs something in software on the stream's way in or a copy's way
	 * out; see what tc does to a group's packets. */
	FT_MR_REFUSED_TC,
	/* The ruleset may judge the group's packets apart from the copies that
	 * confirmed it -- by their ports, first of all; see ft_mr_ports_matter().
	 * The first for iptables-legacy's tables, which are asked first, the
	 * second for nftables'. */
	FT_MR_REFUSED_XTABLES,
	FT_MR_REFUSED_PORTS,
	FT_MR_REFUSED_CONTESTED,
	FT_MR_REFUSED_FAILED,
	FT_MR_REFUSED_RESYNC,
};

/* One routed group: an MFC entry this learner has an opinion about.
 *
 * Keyed on the mfc pointer, which is exact -- ipmr emits ENTRY_REPLACE against
 * the same pointer when thresholds or the parent change, ENTRY_ADD for a new
 * one, and ENTRY_DEL for that one -- and safe, because the reference taken
 * with mr_cache_hold() keeps the object from being freed and its address from
 * being reused underneath us.
 *
 * `in` and `listener[]` are what the last successful derivation installed,
 * each pinned for as long as the hardware entry names it. They are what /proc
 * reports, so they describe the hardware rather than the intent -- except for
 * a group routed through a bridge, whose set is what it published, and whose
 * state says whether the bridged group carries it.
 */
struct ft_mr_group {
	struct list_head list;
	/* In ft_mr_index by the MFC entry it follows. */
	struct hlist_node index;
	struct mr_mfc *mfc;
	u32 table;
	u8 family;
	union nf_inet_addr src;
	union nf_inet_addr dst;
	struct net_device *in;
	/* The tags the stream arrives with on `in`, outermost first: what the
	 * root validates, and what the counter fold takes off each frame. */
	struct cdx_ft_vlan in_vlan[CDX_FT_VLAN_MAX];
	u8 in_tags;
	/* For a parent VIF on a bridge, in place of `in`: the bridge, pinned,
	 * and where on it the VIF receives -- see struct ft_mc_route. `mtu` is
	 * the narrowest path a copy leaves by, which the bridged group bounds
	 * against the port the stream arrives on. */
	struct net_device *via;
	u16 via_vid;
	bool via_tagged;
	u32 mtu;
	struct cdx_mc_listener listener[CDX_MC_MAX_LISTENERS];
	u8 listeners;
	char oifs[FT_MR_OIF_TEXT];
	struct cdx_mc_group *hw;
	/* The ingress `hw` was added with, held from the add to the delete.
	 * The backend borrows it and unsubscribes the port's multicast address
	 * through it when the entry is deleted, so it has to outlive `in`,
	 * which a device going away releases at once. Only the worker and
	 * teardown add or delete an entry, and only they touch this. */
	struct net_device *hw_in;
	/* What a group routed through a bridge publishes; allocated at its
	 * first publication and freed with the group. */
	struct ft_mc_route *route;
	/* Which of its oifs Linux has been seen forwarding it to; see the
	 * section on what Linux itself forwarded. Replaced by the worker when
	 * the oifs change, under ft_mr_lock as well as the table's own lock,
	 * so /proc may read it under either. */
	struct ft_mr_watch *watch;
	/* How much of the hardware's count the MFC entry already holds, raw as
	 * it is reported: `hw`'s own, which a group the worker has just added
	 * counts from zero again, or for a group routed through a bridge the
	 * route's, which only ever grows. `fold_suspect` is a sample below it
	 * just seen; see ft_mc_count_delta(). `folded_series` is the run of the
	 * route's count the baseline was taken from, and 0 while it is `hw`'s.
	 */
	u64 folded_packets;
	u64 folded_bytes;
	u32 folded_series;
	bool fold_suspect;
	/* How many entries of its own the group has had added: its first
	 * install, and each time it left hardware and came back. A chain swap
	 * adds none. /proc reports it per group, which is what tells a swap
	 * from a withdrawal and re-add where the row otherwise ends the same:
	 * mroute_refused counts every group's refusals, related or not. A group
	 * routed through a bridge has no entry of its own and adds none. */
	u32 adds;
	enum ft_mr_state state;
	/* MFC_OFFLOAD is set on the kernel's entry. */
	bool offloaded;
	bool dirty;
	/* The worker has picked the group and not yet recorded the outcome.
	 * `hw` and the installed set stay the group's meanwhile: the worker
	 * builds and records inside one transaction (ft_mr_record()), so
	 * nothing else that takes the transaction sees them half-changed. */
	bool busy;
	/* The installed listener chain may hold an entry built before an
	 * egress change on a port it copies out of -- an HTB tree, the DSCP
	 * map -- naming the queue, or reading the map, of the state before it.
	 * The next pass replaces the chain even when the plan has not changed.
	 * Cleared only by a rebuild that started after the last change
	 * (ft_egress_changes), because a caller waiting for the change reads it
	 * (ft_mr_egress_drain()). */
	bool egress_stale;
	/* The spec `hw` was built from, whole -- ingress tags included -- and
	 * what the egress drain replaces it with. It borrows the installed
	 * set's pinned devices, and goes with that set (ft_mr_release_set()).
	 * No listeners means none is recorded. */
	struct cdx_mc_group_spec hw_spec;
	/* The kernel deleted the entry; retire and forget it. */
	bool gone;
	bool seen;
	u8 retries;
};

/* What one derivation produced, with a reference of its own on every device in
 * it. Either the group adopts the whole thing or ft_mr_plan_put() returns it;
 * there is no half-adopted state, because the backend borrows exactly these
 * pointers and a group that owned some of them would name one it did not. */
struct ft_mr_plan {
	struct cdx_mc_group_spec spec;
	char oifs[FT_MR_OIF_TEXT];
	u8 in_tags;
	/* A parent VIF on a bridge: `spec.in` is empty and these say where the
	 * stream is received instead; the copies are published, not installed. */
	struct net_device *via;
	u16 via_vid;
	bool via_tagged;
	u32 mtu;
	/* The MFC oifs by ifindex, which is what a copy is seen leaving by at
	 * POST_ROUTING, and the parent VIF's, which is what it arrived by:
	 * listed by every derivation past the table, whatever it then decides,
	 * so a refused group still gathers its confirmations. No references:
	 * an index names, it does not hold. `out_bridged` says a copy leaves
	 * through a bridge. */
	int oif[MAXVIFS];
	int parent;
	u8 oif_count;
	bool oifs_known;
	bool out_bridged;
	/* The XFRM policy generation the derivation judged the oifs under;
	 * rechecked in the transaction, as the switch is. */
	u64 xfrm_genid;
};

/* One group's confirmations, in a table the hook reads under RCU. */
struct ft_mr_watch {
	struct hlist_node node;
	struct rcu_head rcu;
	u8 family;
	union nf_inet_addr src;
	union nf_inet_addr dst;
	/* The MFC oifs by ifindex, and bit i of `seen` for oif[i] seen leaving
	 * under the ruleset the table is armed for, by a copy that arrived by
	 * the parent VIF `parent`. The lists are fixed once published -- a
	 * changed one is a new watch -- so a reader never sees half of one. */
	u8 oifs;
	int oif[MAXVIFS];
	int parent;
	unsigned long seen;
	/* Every oif seen, and the worker not told yet. */
	bool news;
};

/* How soon a rule added under a carried group takes effect: the ruleset is
 * looked at this often while any group exists. Two loads. */
#define FT_MR_RULESET_INTERVAL	HZ

/* How long a ruleset has to stand still before copies confirm under it: the
 * software episode every commit costs a carried group, less the first copy
 * of it after that. And how soon to look again at one whose commit is still
 * being applied after that. */
#define FT_MR_RULESET_SETTLE	HZ
#define FT_MR_RULESET_APPLYING	(HZ / 10)

/* ask_flowtable_core.c */
#ifdef CDX_DEBUG_FLOWTABLE
extern unsigned int ft_init_fail_stage;
#endif
extern struct list_head ft_bindings;
extern struct list_head ft_entries;
extern struct hlist_head ft_cookies[1 << (CDX_FT_HASH_BITS)];
extern u32 ft_hash_seed;
extern struct list_head ft_neigh_entries;
extern struct hlist_head ft_fdb_watch[1 << (CDX_FT_HASH_BITS)];
extern struct hlist_head ft_neigh_watch[1 << (CDX_FT_HASH_BITS)];
extern struct hlist_head ft_deps[1 << (FT_DEP_HASH_BITS)];
extern spinlock_t ft_watch_lock;
extern struct list_head ft_block_list;
extern struct list_head ft_dev_stats;
extern unsigned int ft_bound, ft_count;
extern unsigned int ft_parked;
extern unsigned int ft_passive;
extern unsigned int ft_neighbour_refs;
/* The owner references the entries hold, one each, whichever source admitted
 * them (ft_owner_attach()); /proc reports it as handle_refs, the name it had
 * while every owner was a Netfilter handle. */
extern unsigned int ft_handle_refs;
extern atomic64_t ft_neigh_invalidations;
extern atomic64_t ft_route_invalidations;
extern atomic64_t ft_mtu_invalidations;
extern atomic64_t ft_link_invalidations;
extern atomic64_t ft_mac_invalidations;
extern atomic64_t ft_fdb_invalidations;
extern atomic64_t ft_stp_invalidations;
extern atomic64_t ft_qos_invalidations;
extern atomic64_t ft_admission_invalidations;
extern atomic64_t ft_destroy_deferrals;
extern atomic64_t ft_ipsec_invalidations;
extern atomic64_t ft_ipsec_genid;
extern atomic64_t ft_ipsec_policy_invalidations;
extern u64 ft_installs, ft_deletes, ft_rejects, ft_errors, ft_validated, ft_busy;
extern u64 ft_rearms;
extern u64 ft_finals;
extern u64 ft_stats_passes, ft_stats_requests;
/* The counter pass under way, or the last one: what a translated owner says
 * its keepalive once a pass by (ask_flowtable_xlat.c). */
extern u32 ft_stats_pass;
extern struct delayed_work ft_stats_work;
void ft_stats_kick(void);
/* One line of /proc/ask_flowtable/status or stats, in /proc/meminfo's layout. */
void ft_kv(struct seq_file *seq, const char *key, u64 value);
extern bool ft_ready, ft_stopping;
extern atomic_t ft_invalid;
extern bool ft_invalid_done;
extern atomic_t ft_invalid_seq;
extern int ft_done_seq;
extern struct proc_dir_entry *ft_proc;
extern struct delayed_work ft_work;
extern struct work_struct ft_retire_work;
extern struct work_struct ft_settle_work;
extern struct delayed_work ft_rearm_work;
extern struct work_struct ft_dev_stats_work;
void ft_invalidate(void);
void ft_handle_invalidate(struct nf_flow_offload_handle *handle,
			  atomic64_t *counter);
void ft_owner_invalidate(struct ft_owner *owner, atomic64_t *counter);
void ft_owner_attach(struct cdx_ft_entry *entry, struct ft_owner *owner);
void ft_neigh_invalidate(struct cdx_ft_entry *entry);
bool ft_rule_names(const struct cdx_ft_rule *rule, const struct net_device *dev);
unsigned int ft_rule_devices(const struct cdx_ft_rule *rule,
			     const struct net_device *devs[FT_RULE_DEVICES]);
void ft_retire_kick(void);
void ft_dev_stats_gone(const struct net_device *dev);
void ft_dev_stats_drop_all(void);
void ft_deferred_destroys_drop(void);
int ft_unlink(struct cdx_ft_entry *entry);
int ft_settle(void);
int ft_remove(struct cdx_ft_entry *entry);
bool ft_retire_batch(bool (*match)(const struct cdx_ft_entry *entry, const void *arg),
		     const void *arg);
bool ft_retire_list(struct list_head *entries);
void ft_hw_settle(void);
/* The install every admission source shares (ft_install()), and what feeds
 * it: an entry allocated for a decoded rule, and the entry already holding
 * the rule's hardware key. */
struct cdx_ft_entry *ft_entry_alloc(const struct cdx_ft_rule *rule,
				    const union nf_inet_addr *next_hop,
				    unsigned long cookie, u8 dir);
int ft_install(struct cdx_ft_entry *entry, struct list_head *owned);
bool ft_install_current(const struct cdx_ft_entry *entry);
struct cdx_ft_entry *ft_key_holder(const struct cdx_ft_rule *rule);
/* What the decoder asks of a route and a path, for a source that resolves
 * its own (ask_flowtable_xlat.c). */
bool ft_route_next_hop(const struct dst_entry *dst, u8 family,
		       const union nf_inet_addr *daddr, union nf_inet_addr *next_hop);
bool ft_dst_current(struct dst_entry *dst, u32 cookie);
bool ft_endpoint(u8 family, const union nf_inet_addr *address);
int ft_path_stack(struct net_device *logical, struct net_device *physical,
		  const struct nf_flow_session *session,
		  const struct nf_flow_tunnel *tunnel,
		  struct cdx_ft_vlan *stack, struct net_device **bridge,
		  u16 *bridge_vid, struct cdx_ft_session *out_session,
		  struct cdx_ft_tunnel *out_tunnel, struct net_device **source);
bool ft_mtu_carried(const struct cdx_ft_rule *rule, u32 mtu);
bool ft_egress_mtu_current(const struct cdx_ft_rule *rule);
bool ft_bridge_egress_filtered(const struct cdx_ft_rule *rule);
struct net_device *ft_vlan_lower(struct net_device *dev);
int ft_bridge_vlan(struct net_device *bridge, struct net_device *port,
		   struct cdx_ft_vlan *stack, unsigned int *count);
bool ft_tunnel_dev(const struct net_device *dev);
u32 ft_port_arriving(const struct net_device *port);
u32 ft_port_mtu(const struct cdx_ft_rule *rule);
u32 ft_rule_handed_on(const struct cdx_ft_rule *rule);
bool ft_invalid_complete(void);
bool ft_can_rearm(void);
void ft_rearm(void);
void ft_release(void *priv);
int ft_bind(struct net_device *dev, struct Qdisc *sch, void *priv,
	    enum tc_setup_type type, void *data, void *table,
	    void (*cleanup)(struct flow_block_cb *));

/* ask_flowtable_watch.c */
extern struct work_struct ft_stopped_work;
extern atomic64_t ft_mr_xfrm_changes;
extern const struct cdx_ft_egress_ops ft_egress_ops;
bool ft_neigh_check(u8 family, struct net_device *dev,
		    const union nf_inet_addr *dst, const u8 *mac);
bool ft_neigh_moved(u8 family, struct net_device *dev,
		    const union nf_inet_addr *dst, const u8 *mac);
bool ft_neigh_resolve(u8 family, struct net_device *dev,
		      const union nf_inet_addr *dst, u8 *mac);
bool ft_nexthop_usable(u8 family, const union nf_inet_addr *next_hop);
struct ft_dep *ft_dep_find(enum ft_dep_kind kind, unsigned long key);
void ft_dep_invalidate(enum ft_dep_kind kind, unsigned long key, atomic64_t *counter);
int ft_deps_resolve(struct cdx_ft_entry *entry);
int ft_neigh_attach(struct cdx_ft_entry *entry);
void ft_neigh_detach(struct cdx_ft_entry *entry);
bool ft_neigh_used(struct cdx_ft_entry *entry, bool active);
bool ft_changes_apply(void);
void ft_invalidate_work(struct work_struct *work);
bool ft_entry_uses(const struct cdx_ft_entry *entry, const struct net_device *dev);
bool ft_rule_tunnel(const struct cdx_ft_rule *rule);
int ft_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr);
int ft_neigh_event(struct notifier_block *nb, unsigned long event, void *ptr);
int ft_fib_event(struct notifier_block *nb, unsigned long event, void *ptr);
int ft_nexthop_event(struct notifier_block *nb, unsigned long event, void *ptr);
int ft_fdb_event(struct notifier_block *nb, unsigned long event, void *ptr);
int ft_swdev_event(struct notifier_block *nb, unsigned long event, void *ptr);

/* ask_flowtable_ipsec.c */
extern atomic64_t ft_ipsec_next_hop_updates;
extern atomic64_t ft_egress_changes;
extern struct work_struct ft_ipsec_follow;
extern struct delayed_work ft_ipsec_stats;
extern struct work_struct ft_ipsec_retire;
/* What a policy change says about the directions it can select, kept for the
 * retirement worker to judge them by (ft_changes_apply()): the changed
 * policy's selector and family, or that nothing the walk reads bounds it -- no
 * one policy, or a mark or an interface in its key -- or, for an if_id, that
 * it selects none of them. */
struct ft_policy_change {
	struct xfrm_selector selector;
	u16 family;
	bool unbounded;
	bool none;
};
void ft_policy_change_of(const struct xfrm_policy *pol,
			 struct ft_policy_change *change);
bool ft_policy_covers(const struct ft_policy_change *change,
		      const struct cdx_ft_rule *rule, struct flowi *fl);
bool ft_ipsec_handle(const struct flow_cls_offload *cls,
		     struct cdx_ft_rule *rule, struct net_device *out,
		     struct net_device *in);
void ft_ipsec_neigh_moved(struct neighbour *neigh);
void ft_ipsec_routes_moved(bool (*covered)(const void *changes, u8 family,
					   const union nf_inet_addr *addr),
			   const void *changes);
void ft_ipsec_all_moved(void);
void ft_ipsec_device_moved(const struct net_device *dev);
void ft_ipsec_egress_changed(const struct net_device *dev);
bool ft_ipsec_rebuild_pending(const struct net_device *dev);
void ft_ipsec_watch_flush(void);
bool ft_ipsec_retire_pending(void);
void ft_sec_refusals_fold(void);
void ft_ipsec_forget_all(void);
void ft_ipsec_attach(struct net_device *dev);
void ft_ipsec_detach(struct net_device *dev);
void ft_ipsec_detach_all(void);
void ft_sec_refusal_stats(struct seq_file *seq);

/* ask_flowtable_mc.c */
extern struct list_head ft_mc_groups;
extern struct list_head ft_mc_flows;
extern struct mutex ft_mc_lock;
extern unsigned int ft_mc_count, ft_mc_flow_count, ft_mc_installed;
extern unsigned int ft_mc_discarding;
extern u64 ft_mc_discards_evicted;
extern u64 ft_mc_refused, ft_mc_install_errors;
extern u64 ft_mc_port_probe_errors;
extern atomic64_t ft_mc_egress_rebuilds;
extern struct work_struct ft_mc_work;
extern bool ft_mc_stopping;
extern bool ft_mc_enabled;
extern bool ft_mc_recheck;
extern bool ft_mc_filtered;
extern bool ft_mc_brnf;
extern struct list_head ft_mc_routes;
/* The memberships by (bridge, VLAN, group), whatever source: what a flow and
 * an observation find theirs by. Sized for a bridge's default MDB bound
 * (hash_max, 4096 entries) at a few to a bucket. */
#define FT_MC_GROUP_BITS	10
extern DECLARE_HASHTABLE(ft_mc_group_index, FT_MC_GROUP_BITS);
u32 ft_mc_group_key(const struct net_device *bridge, const struct br_ip *addr);
u32 ft_mc_link_mtu(const struct net_device *dev, u8 family);
void ft_mc_kick_all(void);
bool ft_mc_link_local(const struct br_ip *addr);
bool ft_mc_same_vlan_group(const struct br_ip *a, const struct br_ip *b);
void ft_mc_drop_next(struct ft_mc_flow *f);
bool ft_mc_route_publish(struct ft_mc_route *r,
			 const struct ft_mc_route *want);
bool ft_mc_route_withdraw(struct ft_mc_route *r,
			  struct cdx_ft_counters *last, u8 *in_tags,
			  u32 *series);
bool ft_mc_route_state(struct ft_mc_route *r,
		       struct cdx_ft_counters *stats, u8 *in_tags,
		       u32 *series);
void ft_mc_taps_publish(const struct ft_mc_tap *taps, unsigned int n,
			bool overflow);
bool ft_mc_route_reaches(const struct ft_mc_route *r,
			 const struct net_device *bridge,
			 const struct br_ip *addr);
bool ft_mc_host_wants(const struct ft_mc_flow *f);
bool ft_mc_evict_discard(u8 family);
bool ft_mc_count_delta(u64 *base_packets, u64 *base_bytes,
		       bool *suspect, const struct cdx_ft_counters *c,
		       u64 *packets, u64 *bytes);
bool ft_mc_swdev_obj(unsigned long event,
		     struct switchdev_notifier_port_obj_info *obj);
void ft_mc_replay(void);
void ft_mc_device_gone(struct net_device *dev, bool unregistering);
void ft_mc_bridge_changed(struct net_device *dev);
void ft_mc_port_moved(struct net_device *dev, struct net_device *left);
unsigned int ft_mc_egress_mark(const struct net_device *dev);
int ft_mc_egress_drain(const struct net_device *dev);
void ft_mc_exit(void);
void ft_mc_rows(struct seq_file *seq);

/* ask_flowtable_mc_hook.c */
extern struct ft_mc_seen ft_mc_ring[FT_MC_RING];
extern unsigned int ft_mc_ring_head, ft_mc_ring_tail;
extern spinlock_t ft_mc_ring_lock;
extern u64 ft_mc_observed, ft_mc_dropped, ft_mc_deferred, ft_mc_hook_errors;
extern u64 ft_mc_passes, ft_mc_forgets;
extern bool ft_mc_hooked;
void ft_mc_forget_seen(void);
void ft_mc_forget_group(const struct net_device *bridge, const struct br_ip *addr);
bool ft_mc_flow_capped(const struct ft_mc_flow *f);
unsigned int ft_mc_parked(void);
void ft_mc_supersede(const struct ft_mc_seen *seen);
void ft_mc_flow_seen(const struct ft_mc_flow *f,
		     const struct ft_mc_stream *shape,
		     struct ft_mc_seen *seen);
#define FT_BRIDGE_HOOK_NFT	BIT(0)
#define FT_BRIDGE_HOOK_BRNF	BIT(1)
#define FT_BRIDGE_HOOK_OTHER	BIT(2)
unsigned int ft_bridge_hook_kinds(unsigned int hooks);
bool ft_bridge_hooked(unsigned int hooks);
bool ft_bridge_hooked_routed(unsigned int hooks);
/* Whether a netfilter BPF program runs at the family's prerouting, forward or
 * postrouting hook (ask_flowtable_mr_probe.c). */
bool ft_mr_bpf_hooked(u8 family);
/* The VLAN a bridge forwards what is sent through it in, given the tags it
 * already carries (ask_flowtable_mr.c); the bridged learner asks it of a
 * bridge a copy is sent through on its way down a stack. */
int ft_mr_bridge_vid(struct net_device *bridge,
		     const struct cdx_ft_vlan *inner, unsigned int tags,
		     u16 *vid);

/* The bridged unicast learner (ask_flowtable_l2.c). */
int ft_l2_init(void);
void ft_l2_exit(void);
bool ft_l2_hook_is(const struct nf_hook_ops *ops);
void ft_l2_fdb_event(unsigned long event, const u8 *addr, u16 vid,
		     const struct net_device *port);
void ft_l2_dev_changed(const struct net_device *dev);
void ft_l2_refusals_reset(void);
bool ft_l2_retire_batch(void);
int ft_l2_egress_drain(const struct net_device *dev);
void ft_l2_status(struct seq_file *seq);
void ft_l2_stats(struct seq_file *seq);
unsigned int ft_l2_row_buckets(void);
struct list_head *ft_l2_row(unsigned int bucket, unsigned int *skip);
struct list_head *ft_l2_row_next(struct list_head *row);
void ft_l2_show_row(struct seq_file *seq, struct list_head *row);
bool ft_dev_nf_ingress_hooked(const struct net_device *dev);
bool ft_dev_nf_ingress_ahead(const struct net_device *dev);
bool ft_dev_nf_egress_hooked(const struct net_device *dev);
u8 ft_nf_hooks_live(u8 want);
bool ft_mc_bridge_filtered(void);
bool ft_mc_brnf_hooked(void);
void ft_mc_hook_sync(bool wanted);
bool ft_mc_same_key(const struct ft_mc_flow *a, const struct ft_mc_flow *b);
void ft_mc_observe(const struct ft_mc_seen *seen);
void ft_mc_adopt_next(struct ft_mc_flow *f);
bool ft_mc_shape_resolves(struct net_device *bridge,
			  struct net_device *in, bool tagged, u16 vid);
bool ft_mc_listeners_same(const struct cdx_mc_listener *a,
			  const struct cdx_mc_listener *b, u8 n);

/* ask_flowtable_mr.c */
extern struct mutex ft_mr_lock;
extern unsigned int ft_mr_count, ft_mr_installed;
extern u64 ft_mr_capped_entries;
extern unsigned int ft_mr_policy[2];
extern u64 ft_mr_refused, ft_mr_install_errors, ft_mr_lost;
extern bool ft_mr_stopping;
extern bool ft_mr_ready;
extern unsigned long ft_mr_resync_pending;
extern struct work_struct ft_mr_work;
unsigned int ft_mr_idx(u8 family);
void ft_mr_kick(void);
int ft_mr_fib_event(unsigned long event, struct fib_notifier_info *info);
void ft_mr_device_gone(struct net_device *dev);
int ft_mr_egress_drain(const struct net_device *dev);
void ft_mr_exit(void);
void ft_mc_switched(void);
void ft_mr_rows(struct seq_file *seq);
void ft_mc_egress_changed(const struct net_device *dev);

/* ask_flowtable_mr_probe.c */
extern bool ft_mr_gen_open;
extern u64 ft_mr_ruleset_changes, ft_mr_confirm_errors;
extern u64 ft_mr_port_probe_errors;
extern unsigned int ft_mr_xt_seen;
extern u64 ft_mr_xtables_changes;
extern bool ft_mr_probe_again;
extern struct delayed_work ft_mr_ruleset;
void ft_mr_confirm_sync(void);
bool ft_mr_ruleset_sync(void);
unsigned long ft_mr_ruleset_wait(void);
void ft_mr_watch_arm(struct ft_mr_group *g, const struct ft_mr_plan *plan);
void ft_mr_watch_drop(struct ft_mr_group *g);
bool ft_dev_tc_soft(struct net_device *dev, bool ingress);
bool ft_dev_stack_tc_soft(struct net_device *dev, bool ingress);
bool ft_dev_tc_soft_routed(struct net_device *dev, unsigned int reach);
enum ft_mr_state ft_mr_admit(struct ft_mr_group *g,
			     const struct ft_mr_plan *plan);

/* ask_flowtable_tc.c: what tc runs in software on each device, as the last
 * sample found it, for the decisions taken inside the backend transaction.
 * FT_TC_RX counts every filter on the way in, as a multicast stream or a
 * bridged pair meets them; the two after it count the same less the police
 * filters the hardware applies to a routed TCP or UDP direction, or an ESP
 * one (cdx_police_reaches()). Beside them, whether a netdev chain runs at the
 * device's ingress hook (ft_dev_nf_ingress_hooked()), whether one runs there
 * ahead of the last flowtable's hook -- all a direction the software fast
 * path carries meets (ft_dev_nf_ingress_ahead()) -- and whether one runs at
 * its egress hook (ft_dev_nf_egress_hooked()): every routed direction meets
 * one, whatever it is, as the bridged and multicast learners already ask of
 * their ports. */
#define FT_TC_TX	BIT(0)
#define FT_TC_RX	BIT(1)
#define FT_TC_RX_L4	BIT(2)
#define FT_TC_RX_ESP	BIT(3)
#define FT_TC_NF_RX	BIT(4)
#define FT_TC_NF_TX	BIT(5)
#define FT_TC_NF_RX_AHEAD	BIT(6)
struct ft_tc_sample;
bool ft_tc_known(void);
bool ft_tc_any(void);
u8 ft_tc_dev_bits(const struct net_device *dev);
u8 ft_tc_index_bits(int ifindex);
const struct ft_tc_sample *ft_tc_now(void);
u8 ft_tc_sample_bits(const struct ft_tc_sample *s, const struct net_device *dev, int ifindex);
const struct net_device *ft_tc_let_go(const struct ft_tc_sample *was,
				      const struct ft_tc_sample *now, unsigned int *i);
void ft_tc_kick(void);
void ft_tc_unseen(const struct net_device *dev, u8 soft);
void ft_tc_exit(void);
/* ask_flowtable_core.c, against that sample; and the sibling scan its worker
 * asks for after an answer let go of something. */
extern u64 ft_tc_refused;
extern atomic64_t ft_tc_invalidations;
extern u64 ft_rx_handler_refused;
bool ft_rule_tc_soft(const struct cdx_ft_rule *rule);
void ft_tc_loosened(const struct ft_tc_sample *was, const struct ft_tc_sample *now);
/* ask_flowtable_l2.c, for that sample's worker. */
bool ft_l2_paired(void);

/* ask_flowtable_wifi.c */
extern unsigned int ft_wifi_registered;
extern atomic64_t ft_wifi_refusals;
void ft_wifi_reconsider(struct net_device *dev);
void ft_wifi_address_changed(struct net_device *dev);
void ft_wifi_device_gone(struct net_device *dev);
void ft_wifi_exit(void);

/* ask_flowtable_wg.c */
extern unsigned int ft_wg_registered;
extern atomic64_t ft_wg_refusals;
void ft_wg_reconsider(struct net_device *dev);
void ft_wg_device_gone(struct net_device *dev);
void ft_wg_exit(void);

/* ask_flowtable_outer.c: what the router's own hooks make of the outer packets
 * the WireGuard seal and a tunnel's insert send, at output and postrouting,
 * and of those WireGuard's steers and a tunnel's strip take in, at prerouting
 * and input. */
extern atomic64_t ft_wg_outer_judged, ft_wg_outer_held;
extern u64 ft_wg_outer_freed;
extern u64 ft_outer_refused;
extern atomic64_t ft_outer_invalidations;
void ft_wg_outer_kick(void);
bool ft_tunnel_outer_clear(const struct cdx_ft_tunnel *tunnel, bool installed);
bool ft_tunnel_received_clear(const struct cdx_ft_tunnel *tunnel, bool installed);
void ft_tunnel_outer_used(const struct cdx_ft_tunnel *tunnel);
void ft_outer_init(void);
void ft_outer_exit(void);

/* ask_flowtable_xlat.c: the sessions a translator offers (ask_xlat.h).
 * ft_xlat_active says a client is registered, or its sessions are still
 * draining; it is what lets a global invalidation, the parked-binding rearm and
 * the tc sample serve translated directions with no flowtable bound. Written
 * under the backend transaction, read anywhere. ft_xlat_count counts the
 * translated directions holding an owner reference, and ft_xlat_list holds
 * the published ones by their binding_node, both under the transaction. */
extern bool ft_xlat_active;
extern unsigned int ft_xlat_count;
extern struct list_head ft_xlat_list;
void ft_xlat_restarted(void);
void ft_xlat_exit(void);
void ft_xlat_status(struct seq_file *seq);
void ft_xlat_stats(struct seq_file *seq);

/* ask_flowtable_main.c */
extern unsigned int ft_qos_mark_mask;
extern unsigned int ft_route_mark_mask;
bool ft_qos_class_valid(unsigned int class);
u32 ft_qos_class(u32 mark);

#endif
