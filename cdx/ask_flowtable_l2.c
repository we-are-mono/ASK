// SPDX-License-Identifier: GPL-2.0-or-later
/* The bridged unicast learner: LAN-to-LAN switching in hardware.
 *
 * A bridge over several DPAA ports forwards a station's frames to another
 * station in software, one frame at a time, unless something installs an
 * entry for them. Nothing in Linux does: a flowtable is routed, and a bridged
 * pair crosses no route. So this learner does, the way 1.0.7's auto_bridge
 * did with CMM behind it: it watches the frames the bridge forwards, and for a
 * unicast pair between two bound ports it installs an entry in the ingress
 * port's Ethernet table (insert_l2_entry_in_classif_table()) that forwards the
 * pair's frames to the port the FDB names, untouched but for the tags the two
 * ports' VLAN membership differs in. Every IP table's miss falls through to
 * that table, so the pair's frames meet the entry and never reach the CPU.
 *
 * Three halves, as the bridged multicast learner has (ask_flowtable_mc*.c):
 *
 * - the hook, at the bridge's PRE_ROUTING, before the bridge has given an
 *   untagged frame its port's PVID -- the only place the frame's wire form is
 *   still known, and the wire form is the hardware key. It records, it never
 *   diverts, and it records each pair at most once a second;
 * - the worker, which asks the bridge itself -- under RTNL, taken without
 *   waiting -- where the pair goes, whether both ports forward and how each
 *   tags, installs, and retires what idles or what something invalidated;
 * - the events, which mark pairs dead from wherever they arrive (a port's
 *   state, a device going away) and wake the worker to retire them. An FDB
 *   event, which the bridge raises from its receive path (a new learn with
 *   its hash lock held), marks only the station it names, at a cost no
 *   number of pairs naming the station changes, and the worker marks the
 *   pairs.
 *
 * A bridge-family netfilter hook can drop, mark or translate a forwarded
 * frame, and an installed entry forwards where none of them runs. The entry's
 * key stops at the stations and the EtherType, so it carries every frame
 * between the two -- any address, protocol, port or connection -- and a rule
 * that treats some of them apart from the rest would hold only for those that
 * still reach Linux. So bridge rules always apply: a pair is carried only
 * where no rule sees its frames at all. With no hook registered but the
 * learners' own, a pair is admitted on sight. An nftables bridge chain, an
 * ebtables table or a module of unknown purpose keeps every pair in software
 * while it is registered, as a bridge hook keeps bridged multicast
 * (ft_mc_bridge_filtered()). br_netfilter is registered wherever it is loaded
 * -- OpenWrt loads it wherever it is installed, with its bridge-nf-call-*
 * sysctls at 0 -- and hands a bridged frame to the IP hooks only as those
 * sysctls, the bridge's nf_call_* options and bridge-nf-filter-vlan-tagged
 * say, alike for every frame of a pair: its family and its tag on the wire
 * are the pair's own (br_nf_pre_routing()). The observation hook, which runs
 * after br_netfilter's and sees the pair in the very form the entry will
 * carry, records no frame br_netfilter took; a pair is admitted only once one
 * of its frames has also been seen leaving the bridge untouched by it (the
 * confirmation hook); and every change to those settings takes the pairs,
 * the confirmations and the observations not yet asked about back (patch
 * 172). A pair whose frames br_netfilter hands to the IP rules is never
 * carried, whatever another form of the pair's frames does.
 */
#include "ask_flowtable_internal.h"

static bool ft_l2_enabled = true;
module_param_named(l2_bridge, ft_l2_enabled, bool, 0444);
MODULE_PARM_DESC(l2_bridge, "Switch unicast traffic between two bound bridge ports in hardware");

/* How long a pair no frame has hit stays installed. Its FDB entries are kept
 * fresh meanwhile (ft_l2_refresh()), so this is what ages a pair out once its
 * stations stop talking. */
static unsigned int ft_l2_idle_ms = 30000;
module_param_named(l2_idle_ms, ft_l2_idle_ms, uint, 0644);
MODULE_PARM_DESC(l2_idle_ms, "Milliseconds a bridged pair no frame hits stays in hardware");
/* A pass while anything is installed or pending: idle ageing, FDB refresh and
 * the retries admission deferred for RTNL. */
#define FT_L2_PASS	HZ
/* A pass that could not have RTNL, or whose admission asked to be tried
 * again: soon, but not at once, which would spin while RTNL is held. */
#define FT_L2_RETRY	(HZ / 20)
/* How often every installed pair is asked of the bridge again: nothing
 * reports a netdev chain or a port flag changing under one. A change in what
 * tc runs is the tc sample's worker's to report (ask_flowtable_tc.c). */
#define FT_L2_RECHECK	(5 * HZ)
/* Pairs, bounded well below what the Ethernet tables of the ports hold. */
#define FT_L2_MAX	4096
/* The pairs arriving by one physical port, whose Ethernet table holds their
 * entries: half the table. Whoever sits behind a port chooses the source
 * addresses it sends from, so one host can offer a pair per address, and
 * without a share one port could take every slot and leave every other
 * port's stations to software. The share bounds one port's arrivals, not one
 * host: a host whose spoofed sources a station on another port answers fills
 * that port's half with the replies too. A port that really carries the most
 * -- a switch with a crowd behind it -- still holds as many pairs as two ports
 * splitting the table evenly would. */
#define FT_L2_PORT_MAX	(FT_L2_MAX / 2)
/* The most pairs one hold of the transaction visits. With FT_RETIRE_BATCH, the
 * most it unlinks before the barrier that settles them, a walk over thousands
 * of pairs goes in holds of milliseconds rather than one hold over all of
 * them, as routed retirement does (A327, A382). */
#define FT_L2_VISIT_BATCH	256U
#define FT_L2_RING	256
#define FT_L2_SEEN	256
/* How long a refused pair is left to software before it is asked again,
 * unless something it depends on changes first -- an FDB entry of either
 * station, a port, the bindings, the pair it collided with. auto_bridge
 * parked a pair CMM denied in its LINUX state until ten seconds without a
 * frame, or a change; this holds ten seconds at most (A383). */
#define FT_L2_REFUSE_HOLD	(10 * HZ)
#define FT_L2_REFUSALS	256
/* How recent a confirmation admits its pair, how many are kept, and how long
 * br_netfilter's settings and the bridge hooks stand still before frames
 * confirm under them. */
#define FT_L2_CONFIRM_FRESH	(2 * HZ)
#define FT_L2_CONFIRMS	1024
#define FT_L2_RULESET_SETTLE	(HZ / 2)

struct ft_l2_seen {
	int bridge_ifindex;
	int in_ifindex;
	u8 dst[ETH_ALEN];
	u8 src[ETH_ALEN];
	/* The frame's own EtherType inside any tag: ETH_P_IP or ETH_P_IPV6. */
	u16 ethertype;
	/* The VLAN the bridge resolves the frame to, 0 when it does not
	 * filter, and whether the frame arrived tagged with it. */
	u16 vid;
	bool tagged;
};

/* What a confirmation was made under: the count of changes to which bridged
 * frames br_netfilter hands to the IP hooks (patch 172), read on the packet
 * path, and the other bridge hooks there were (FT_BRIDGE_HOOK_*), which only
 * the worker reads. Nothing else decides whether a rule sees a pair's frames:
 * a rule anywhere else is one no frame br_netfilter leaves alone meets. */
struct ft_l2_ruleset {
	unsigned int brnf;
	unsigned int kinds;
};

/* The other bridge hooks under which no pair is carried: an nftables bridge
 * chain, whose rules can read anything a frame carries, and any hook whose
 * rules the learner cannot see. */
#define FT_L2_REFUSING	(FT_BRIDGE_HOOK_NFT | FT_BRIDGE_HOOK_OTHER)

/* A frame of a pair seen leaving the bridge after every bridge hook, with
 * br_netfilter's having left it alone: the bridge ports it came in and went
 * out by, the stations, the EtherType, the tag the bridge sends it with
 * (FT_L2_TAGGED and the VID, or none), and when. */
struct ft_l2_confirm {
	int in_ifindex;
	int out_ifindex;
	u8 dst[ETH_ALEN];
	u8 src[ETH_ALEN];
	u16 ethertype;
	u16 tag;
	unsigned long at;
};
#define FT_L2_TAGGED	BIT(15)

/* The two ways a pair names a station. */
enum ft_l2_role {
	FT_L2_DST,
	FT_L2_SRC,
	FT_L2_ROLES,
};

/* A station -- an address in a VLAN -- that installed pairs name: what an FDB
 * event is matched through. An event names one station and finds it in its
 * bucket of the station index, at a cost no number of pairs naming it changes;
 * it records itself here, and the worker applies it to the pairs
 * (ft_l2_fdb_apply()). The bridge raises the event from its receive path, a
 * new learn with its hash lock held, and a walk there of every pair toward
 * one destination -- the whole table, if one station's sources fill it --
 * would stall learning on every CPU. Matched by address and VLAN alone, as a routed
 * flow's FDB watch is (ft_fdb_event()): an event of another bridge's costs a
 * pair a retirement and a readmission at worst.
 *
 * What the pairs need of the events is how many there have been, and the
 * last run of them that were adds naming one port: the event that began it,
 * and the port -- NULL when the last event was anything else. No event older
 * than a pair's naming the station (ft_l2_use.born) is the pair's; of the
 * newer ones only an add naming the port the pair knows the station by spares
 * it -- the bridge restating an entry rather than moving it -- so the pair
 * stands while every newer event is in that run and the run names its port. */
struct ft_l2_station {
	struct hlist_node node;
	/* On ft_l2_moved while it has events the worker has not applied. */
	struct list_head moved;
	/* The pairs naming it, by role: the transaction's, which is what the
	 * worker walks them under. */
	struct list_head pairs[FT_L2_ROLES];
	u8 addr[ETH_ALEN];
	u16 vid;
	u64 events, run;
	const struct net_device *port;
};

/* A pair's place among one of its stations' pairs, and how many events the
 * station had had when the pair took it. */
struct ft_l2_use {
	struct list_head node;
	struct ft_l2_station *station;
	struct ft_l2_pair *pair;
	u64 born;
};

/* A physical port pairs arrive by, and how many: what its share of the table
 * (FT_L2_PORT_MAX) is counted against. Every pair counted holds the device,
 * so the count goes with the last of them, before the device can. Under the
 * transaction. */
struct ft_l2_ingress {
	struct list_head list;
	const struct net_device *dev;
	unsigned int pairs;
};

struct ft_l2_pair {
	struct hlist_node node;
	/* Its destination and source, as FDB events find them, and the count
	 * of its ingress port. */
	struct ft_l2_use use[FT_L2_ROLES];
	struct ft_l2_ingress *ingress;
	struct list_head list;
	struct ft_l2_seen key;
	/* The bridge, its two ports -- what the FDB and the bridge's own
	 * events name -- and, in the rule, the physical ports beneath them,
	 * which are the same devices unless a port is a VLAN device. */
	struct net_device *bridge, *in, *out;
	struct cdx_ft_l2_rule rule;
	/* The tag the bridge itself sends the pair's frames with, as a
	 * confirmation records it: inside any of the port's VLAN device. */
	u16 out_tag;
	struct cdx_ft_hw *hw;
	u64 packets, bytes;
	unsigned long hit;	/* jiffies the counters last moved */
	/* The generation of each walk that last visited the pair
	 * (ft_l2_walk_batch()). */
	unsigned int walked[2];
	/* Admitted on a confirmation, under the settings it was made under. */
	bool confirmed;
	struct ft_l2_ruleset ruleset;
	bool dead;
};

/* The walks over every pair that may let the transaction go between batches:
 * the sweep that reads counters and retires what is dead or idle, and the
 * recheck that asks the bridge again. */
enum ft_l2_walk {
	FT_L2_SWEEP,
	FT_L2_RECHECK_WALK,
};

static DEFINE_HASHTABLE(ft_l2_pairs, 10);
/* Two stations a pair at most: a bucket for every four of them. */
static DEFINE_HASHTABLE(ft_l2_stations, 11);
static LIST_HEAD(ft_l2_list);
/* The stations with events the worker has yet to apply. */
static LIST_HEAD(ft_l2_moved);
/* The ingress ports' counts, one per port pairs arrive by: under the
 * transaction. */
static LIST_HEAD(ft_l2_ingresses);
static unsigned int ft_l2_count;
/* The ring, each pair's dead mark, the membership of the pair list, the
 * station index and ft_l2_moved, and each station's events: FDB events find
 * and mark a station from atomic context, and device events walk the pair
 * list to mark pairs, neither under the backend transaction, so these are
 * changed under this lock as well as the transaction, which is what
 * everything else that walks them holds. */
static DEFINE_SPINLOCK(ft_l2_lock);
static struct ft_l2_seen ft_l2_ring[FT_L2_RING];
static unsigned int ft_l2_head, ft_l2_tail;
/* What each CPU recorded lately, so the hook takes the lock once a second per
 * pair rather than once a frame: the software path crosses it on every frame
 * a bridge forwards. Only a cache -- a slot overwritten mid-compare by a
 * softirq on the same CPU costs a repeat record or a second's delay.
 * FT_L2_SEEN slots per CPU, allocated at init: a module's static per-CPU data
 * comes from a reserve of a few kilobytes that this alone would exceed. */
struct ft_l2_recent {
	struct ft_l2_seen seen;
	unsigned long at;
};
static struct ft_l2_recent __percpu *ft_l2_recent;
/* The confirmation hook's own once-a-second-per-pair cache, per CPU. */
static struct ft_l2_confirm __percpu *ft_l2_confirm_recent;
/* Under ft_l2_lock. */
static struct ft_l2_confirm ft_l2_confirms[FT_L2_CONFIRMS];
/* The settings confirmations are made under, written by the worker while the
 * hook may not confirm; whether it may; and when the settings were first
 * seen. */
static struct ft_l2_ruleset ft_l2_ruleset;
static bool ft_l2_confirming, ft_l2_ruleset_armed;
static unsigned long ft_l2_ruleset_since;
/* Bit 0: the confirmation hook found the settings moved and asked the worker
 * to catch up, which it clears when it does: once, not once a frame. */
static unsigned long ft_l2_kicked;
static u64 ft_l2_unconfirmed, ft_l2_ruleset_changes;
static bool ft_l2_hooked, ft_l2_stopping;
static unsigned long ft_l2_checked;
static unsigned int ft_l2_walk_gen[2];
/* A recheck that RTNL cut short resumes where it stopped. */
static bool ft_l2_rechecking;
static void ft_l2_workfn(struct work_struct *work);
static DECLARE_DELAYED_WORK(ft_l2_work, ft_l2_workfn);
/* The learner and the confirmation hook. */
static struct nf_hook_ops ft_l2_hook_ops[2];

/* Counters for /proc. */
static u64 ft_l2_installs, ft_l2_refused, ft_l2_retired, ft_l2_dropped, ft_l2_deferred;
/* Observations the refusal cache kept from the worker. */
static u64 ft_l2_held;
/* Observations refused because their ingress port held its share. */
static u64 ft_l2_port_full;
/* Observations of frames br_netfilter handed to the IP hooks, never asked
 * about. */
static u64 ft_l2_handed;

/* The pairs refused lately, one slot per hash, a later refusal taking the
 * slot of an earlier one it collides with; and a count of the events that
 * clear them, which a refusal decided across one is not cached against.
 * Under ft_l2_lock. */
static struct {
	struct ft_l2_seen seen;
	unsigned long until;
} ft_l2_refusals[FT_L2_REFUSALS];
static unsigned int ft_l2_events;
/* Slots holding a refusal, expired or not: a clear with none to clear
 * skips the walk, which every FDB event pays for. */
static unsigned int ft_l2_refusals_used;

/* Every hash here is of addresses the stations choose, so each is keyed with
 * the adapter's per-boot seed, as its other tables are (ft_fdb_key()):
 * unkeyed, a station could compute offline which addresses share a bucket,
 * and make every lookup there a walk of them. */

/* By the stations and EtherType alone, so that one bucket holds the pair on
 * every port: two bridge ports that are VLAN devices of one physical port
 * share its hardware key. */
static u32 ft_l2_hash(const struct ft_l2_seen *s)
{
	return jhash(s->dst, 2 * ETH_ALEN, ft_hash_seed ^ s->ethertype);
}

static u32 ft_l2_station_hash(const u8 *addr, u16 vid)
{
	return jhash(addr, ETH_ALEN, ft_hash_seed ^ vid);
}

/* Two observations share one hardware key when they arrive on one bridge
 * port with one pair and one EtherType. Neither the VLAN nor the tag is in the
 * key -- its EtherType is the frame's own, inside any tag -- so a pair tagged
 * and untagged, or tagged in two VLANs, on one port is one key; and so is the
 * pair on two VLAN devices of one physical port, which admission compares by
 * the physical port it resolved. */
static bool ft_l2_same_key(const struct ft_l2_seen *a, const struct ft_l2_seen *b)
{
	return a->in_ifindex == b->in_ifindex && a->ethertype == b->ethertype &&
	       ether_addr_equal(a->dst, b->dst) && ether_addr_equal(a->src, b->src);
}

static bool ft_l2_same(const struct ft_l2_seen *a, const struct ft_l2_seen *b)
{
	return ft_l2_same_key(a, b) && a->vid == b->vid && a->tagged == b->tagged;
}

/* ------------------------------------------------------------ stations */

/* The station `addr` is in `vid`, if a pair names it. Under ft_l2_lock or
 * the transaction: the index changes under both. */
static struct ft_l2_station *ft_l2_station_find(const u8 *addr, u16 vid)
{
	struct ft_l2_station *station;

	hash_for_each_possible(ft_l2_stations, station, node, ft_l2_station_hash(addr, vid))
		if (station->vid == vid && ether_addr_equal(station->addr, addr))
			return station;
	return NULL;
}

/* The station a pair about to be published names, made when no pair names
 * it yet: from then on its events are counted, and a pair is no concern of
 * those before it takes the station. Under the transaction. */
static struct ft_l2_station *ft_l2_station_get(const u8 *addr, u16 vid)
{
	struct ft_l2_station *station = ft_l2_station_find(addr, vid);
	unsigned int role;

	if (station)
		return station;
	station = kzalloc(sizeof(*station), GFP_KERNEL);
	if (!station)
		return NULL;
	ether_addr_copy(station->addr, addr);
	station->vid = vid;
	INIT_LIST_HEAD(&station->moved);
	for (role = 0; role < FT_L2_ROLES; role++)
		INIT_LIST_HEAD(&station->pairs[role]);
	spin_lock_bh(&ft_l2_lock);
	hash_add(ft_l2_stations, &station->node, ft_l2_station_hash(addr, vid));
	spin_unlock_bh(&ft_l2_lock);
	return station;
}

/* A station no pair names any longer is freed: out of the index and off
 * ft_l2_moved first, where an FDB event could still find it. Under the
 * transaction. */
static void ft_l2_station_put(struct ft_l2_station *station)
{
	unsigned int role;

	if (!station)
		return;
	for (role = 0; role < FT_L2_ROLES; role++)
		if (!list_empty(&station->pairs[role]))
			return;
	spin_lock_bh(&ft_l2_lock);
	hash_del(&station->node);
	list_del(&station->moved);
	spin_unlock_bh(&ft_l2_lock);
	kfree(station);
}

/* Under the transaction. */
static struct ft_l2_ingress *ft_l2_ingress_find(const struct net_device *dev)
{
	struct ft_l2_ingress *ingress;

	list_for_each_entry(ingress, &ft_l2_ingresses, list)
		if (ingress->dev == dev)
			return ingress;
	return NULL;
}

static struct ft_l2_ingress *ft_l2_ingress_get(const struct net_device *dev)
{
	struct ft_l2_ingress *ingress = ft_l2_ingress_find(dev);

	if (ingress)
		return ingress;
	ingress = kzalloc(sizeof(*ingress), GFP_KERNEL);
	if (!ingress)
		return NULL;
	ingress->dev = dev;
	list_add_tail(&ingress->list, &ft_l2_ingresses);
	return ingress;
}

static void ft_l2_ingress_put(struct ft_l2_ingress *ingress)
{
	if (!ingress || ingress->pairs)
		return;
	list_del(&ingress->list);
	kfree(ingress);
}

/* The bridge port a pair knows a station of its by: the one it leaves by for
 * its destination, the one it arrives by for its source. */
static const struct net_device *ft_l2_station_port(const struct ft_l2_pair *p,
						   enum ft_l2_role role)
{
	return role == FT_L2_DST ? p->out : p->in;
}

/* Let go of what a pair was found and counted by, freeing what no pair uses
 * now. Under the transaction, the pair on none of their lists. */
static void ft_l2_unuse(struct ft_l2_pair *p)
{
	struct ft_l2_station *dst = p->use[FT_L2_DST].station;
	struct ft_l2_station *src = p->use[FT_L2_SRC].station;

	ft_l2_station_put(dst);
	/* One station in both roles is no pair the bridge forwards
	 * (ft_l2_resolve()), but it is freed once all the same. */
	if (src != dst)
		ft_l2_station_put(src);
	ft_l2_ingress_put(p->ingress);
}

/* Take what a pair about to be published is found and counted by -- its two
 * stations and its ingress port's count -- making those no pair has yet.
 * False, with nothing taken, when one cannot be had. Under the transaction. */
static bool ft_l2_take(struct ft_l2_pair *p, const struct ft_l2_seen *s)
{
	p->ingress = ft_l2_ingress_get(p->rule.in);
	if (p->ingress)
		p->use[FT_L2_DST].station = ft_l2_station_get(s->dst, s->vid);
	if (p->use[FT_L2_DST].station)
		p->use[FT_L2_SRC].station = ft_l2_station_get(s->src, s->vid);
	if (p->use[FT_L2_SRC].station)
		return true;
	ft_l2_unuse(p);
	return false;
}

/* ------------------------------------------------------------ refusals */

/* Empty a slot. Under ft_l2_lock. */
static void ft_l2_refusal_drop(unsigned int slot)
{
	if (!ft_l2_refusals[slot].until)
		return;
	ft_l2_refusals[slot].until = 0;
	ft_l2_refusals_used--;
}

/* Whether `s` was refused within FT_L2_REFUSE_HOLD and nothing it depends on
 * has changed since; a slot found expired is emptied. Under ft_l2_lock. */
static bool ft_l2_refused_lately(const struct ft_l2_seen *s)
{
	unsigned int slot = ft_l2_hash(s) % FT_L2_REFUSALS;

	if (!ft_l2_refusals[slot].until)
		return false;
	if (!time_before(jiffies, ft_l2_refusals[slot].until)) {
		ft_l2_refusal_drop(slot);
		return false;
	}
	return ft_l2_same(&ft_l2_refusals[slot].seen, s);
}

/* Remember a refusal the worker decided, unless an event that clears
 * refusals came in while it decided: the event cleared nothing yet, and the
 * refusal may rest on what it changed. `events` is ft_l2_events as the worker
 * read it before deciding. */
static void ft_l2_refusal(const struct ft_l2_seen *s, unsigned int events)
{
	unsigned int slot = ft_l2_hash(s) % FT_L2_REFUSALS;

	spin_lock_bh(&ft_l2_lock);
	if (events == ft_l2_events) {
		if (!ft_l2_refusals[slot].until)
			ft_l2_refusals_used++;
		ft_l2_refusals[slot].seen = *s;
		ft_l2_refusals[slot].until = jiffies + FT_L2_REFUSE_HOLD ?: 1;
	}
	spin_unlock_bh(&ft_l2_lock);
}

/* Forget the refusals `addr` in `vid` is a station of, or every one when
 * addr is NULL. Under ft_l2_lock. */
static void ft_l2_refusals_clear(const u8 *addr, u16 vid)
{
	unsigned int i;

	ft_l2_events++;
	for (i = 0; i < FT_L2_REFUSALS && ft_l2_refusals_used; i++) {
		if (!ft_l2_refusals[i].until)
			continue;
		/* Expired ones go whatever they name, so that a refusal no
		 * frame asks about again does not keep the walk going. */
		if (addr && time_before(jiffies, ft_l2_refusals[i].until) &&
		    (ft_l2_refusals[i].seen.vid != vid ||
		     (!ether_addr_equal(ft_l2_refusals[i].seen.dst, addr) &&
		      !ether_addr_equal(ft_l2_refusals[i].seen.src, addr))))
			continue;
		ft_l2_refusal_drop(i);
	}
}

/* Something every refusal may rest on changed: a binding came, went or was
 * rearmed, or the datapath restarted after a backend gate refused pairs. */
void ft_l2_refusals_reset(void)
{
	spin_lock_bh(&ft_l2_lock);
	ft_l2_refusals_clear(NULL, 0);
	spin_unlock_bh(&ft_l2_lock);
}

/* ------------------------------------------------------------------ hook */

/* Whether br_netfilter took a frame the bridge forwards to the IP hooks. It
 * gives every frame it takes its own state at PRE_ROUTING, before any IP hook
 * and before the bridge's later PRE_ROUTING hooks, which it resumes with the
 * state attached (br_nf_pre_routing(), br_nf_hook_thresh()), and passes every
 * other one untouched through FORWARD and POST_ROUTING. Which frames it
 * takes, its sysctls and the bridge's nf_call_* options decide by the frame's
 * family and whether it arrived tagged (bridge-nf-filter-vlan-tagged): alike
 * for every frame of one form of a pair, its EtherType and its tag on the
 * wire, but not for its tagged and untagged forms alike. A PPPoE session's
 * frames (bridge-nf-filter-pppoe-tagged) and ARP (bridge-nf-call-arptables)
 * have EtherTypes of their own, which no pair carries. */
static bool ft_l2_brnf_took(const struct sk_buff *skb)
{
#if IS_ENABLED(CONFIG_BRIDGE_NETFILTER)
	return nf_bridge_info_get(skb) != NULL;
#else
	return false;
#endif
}

static unsigned int ft_l2_hook(void *priv, struct sk_buff *skb,
			       const struct nf_hook_state *state)
{
	struct net_device *port = state->in, *bridge;
	struct ft_l2_recent *recent;
	struct ft_l2_seen seen = {};
	unsigned int l3_off = 0;
	__be16 proto = skb->protocol;

	if (!READ_ONCE(ft_l2_hooked) || !port || !netif_is_bridge_port(port))
		return NF_ACCEPT;
	/* Copied before anything below pulls: a pull may move the head. */
	ether_addr_copy(seen.dst, eth_hdr(skb)->h_dest);
	ether_addr_copy(seen.src, eth_hdr(skb)->h_source);
	if (!is_unicast_ether_addr(seen.dst) || !is_valid_ether_addr(seen.src))
		return NF_ACCEPT;
	bridge = netdev_master_upper_dev_get_rcu(port);
	/* The router's own traffic, routed rather than bridged: the bulk of
	 * what crosses a LAN bridge, and never a pair. A promiscuous bridge
	 * hands every frame it forwards up as well -- to a capture, or to an
	 * upper device with an address of its own -- and an entry would take
	 * that copy away. */
	if (!bridge || ether_addr_equal(seen.dst, bridge->dev_addr) ||
	    (READ_ONCE(bridge->flags) & IFF_PROMISC))
		return NF_ACCEPT;
	if (skb_vlan_tag_present(skb)) {
		/* An 802.1ad tag is no tag to an 802.1Q bridge, which is the
		 * only kind admission takes. */
		if (skb->vlan_proto != htons(ETH_P_8021Q))
			return NF_ACCEPT;
		seen.tagged = true;
		seen.vid = skb_vlan_tag_get_id(skb);
	} else if (proto == htons(ETH_P_8021Q)) {
		const struct vlan_hdr *vhdr;

		if (!pskb_may_pull(skb, VLAN_HLEN))
			return NF_ACCEPT;
		vhdr = (const struct vlan_hdr *)skb->data;
		seen.tagged = true;
		seen.vid = ntohs(vhdr->h_vlan_TCI) & VLAN_VID_MASK;
		proto = vhdr->h_vlan_encapsulated_proto;
		l3_off = VLAN_HLEN;
	}
	/* A tagged frame on a bridge that does not filter is forwarded with
	 * its tag as payload, and a priority tag (VID 0) is the port's PVID to
	 * one that does, with the tag's priority kept; the learner leaves both
	 * to software. */
	if (seen.tagged && (!br_vlan_enabled(bridge) || !seen.vid))
		return NF_ACCEPT;
	if (!seen.tagged && br_vlan_enabled(bridge) && br_vlan_get_pvid_rcu(port, &seen.vid))
		return NF_ACCEPT;
	/* The parser leaves the IP header of a frame whose TTL or hop limit is
	 * 0 or 1 unconfirmed, so it is classified by its Ethernet header alone
	 * and an installed pair carries it, as the bridge would (A370). The
	 * learner takes its pairs from other frames. */
	if (proto == htons(ETH_P_IP)) {
		const struct iphdr *iph;

		if (!pskb_may_pull(skb, l3_off + sizeof(*iph)))
			return NF_ACCEPT;
		iph = (const struct iphdr *)(skb->data + l3_off);
		if (iph->ttl <= 1)
			return NF_ACCEPT;
		seen.ethertype = ETH_P_IP;
	} else if (proto == htons(ETH_P_IPV6)) {
		const struct ipv6hdr *ip6h;

		if (!pskb_may_pull(skb, l3_off + sizeof(*ip6h)))
			return NF_ACCEPT;
		ip6h = (const struct ipv6hdr *)(skb->data + l3_off);
		if (ip6h->hop_limit <= 1)
			return NF_ACCEPT;
		seen.ethertype = ETH_P_IPV6;
	} else {
		return NF_ACCEPT;
	}
	seen.bridge_ifindex = bridge->ifindex;
	seen.in_ifindex = port->ifindex;

	/* At most once a second per pair and CPU: a stream at line rate
	 * would otherwise fill the ring with restatements of one fact. */
	recent = get_cpu_ptr(ft_l2_recent) + ft_l2_hash(&seen) % FT_L2_SEEN;
	if (ft_l2_same(&recent->seen, &seen) &&
	    time_before(jiffies, recent->at + FT_L2_PASS)) {
		put_cpu_ptr(ft_l2_recent);
		return NF_ACCEPT;
	}
	recent->seen = seen;
	recent->at = jiffies;
	put_cpu_ptr(ft_l2_recent);
	spin_lock_bh(&ft_l2_lock);
	/* A frame br_netfilter took: the IP rules judge every frame of this
	 * form of the pair, which an entry for it would carry past them. Not
	 * asked about at all, however another form of the pair's frames is
	 * confirmed -- with bridge-nf-filter-vlan-tagged off, a station's
	 * priority-tagged frames pass br_netfilter while its untagged ones are
	 * handed over, and both leave the bridge alike. */
	if (ft_l2_brnf_took(skb)) {
		ft_l2_handed++;
		spin_unlock_bh(&ft_l2_lock);
		return NF_ACCEPT;
	}
	if (ft_l2_refused_lately(&seen)) {
		ft_l2_held++;
		spin_unlock_bh(&ft_l2_lock);
		return NF_ACCEPT;
	}
	if (ft_l2_head - ft_l2_tail < FT_L2_RING) {
		ft_l2_ring[ft_l2_head++ % FT_L2_RING] = seen;
	} else {
		ft_l2_dropped++;
	}
	spin_unlock_bh(&ft_l2_lock);
	if (!READ_ONCE(ft_l2_stopping))
		mod_delayed_work(cdx_ctl_wq, &ft_l2_work, 0);
	return NF_ACCEPT;	/* always: this observes, it never diverts */
}

/* --------------------------------------------------------- confirmations */

static void ft_l2_ruleset_read(struct ft_l2_ruleset *r)
{
#if IS_ENABLED(CONFIG_BRIDGE_NETFILTER)
	/* Moved with a release once the new setting is in place. */
	r->brnf = br_nf_seq(&init_net);
#else
	r->brnf = 0;
#endif
}

/* Whether br_netfilter's settings the packet path reads are the same: the
 * hook kinds are the worker's to compare. */
static bool ft_l2_ruleset_same(const struct ft_l2_ruleset *a, const struct ft_l2_ruleset *b)
{
	return a->brnf == READ_ONCE(b->brnf);
}

static u32 ft_l2_confirm_hash(int in_ifindex, const u8 *dst, const u8 *src, u16 ethertype)
{
	u8 key[2 * ETH_ALEN];

	memcpy(key, dst, ETH_ALEN);
	memcpy(key + ETH_ALEN, src, ETH_ALEN);
	return jhash(key, sizeof(key), ft_hash_seed ^ (u32)in_ifindex ^ ((u32)ethertype << 16));
}

static bool ft_l2_confirm_same(const struct ft_l2_confirm *a, const struct ft_l2_confirm *b)
{
	return a->in_ifindex == b->in_ifindex && a->out_ifindex == b->out_ifindex &&
	       a->ethertype == b->ethertype && a->tag == b->tag &&
	       ether_addr_equal(a->dst, b->dst) && ether_addr_equal(a->src, b->src);
}

/* Whether a frame is a group's: a bridge sends a copy of a multicast frame
 * to a listener with its unicast address when multicast_to_unicast is on,
 * and what the rules accept of a group says nothing of the stations' own
 * traffic. */
static bool ft_l2_group_frame(const struct sk_buff *skb, u16 ethertype)
{
	if (skb->pkt_type == PACKET_MULTICAST || skb->pkt_type == PACKET_BROADCAST)
		return true;
	if (ethertype == ETH_P_IP) {
		const struct iphdr *iph;
		struct iphdr _iph;

		iph = skb_header_pointer(skb, skb_network_offset(skb), sizeof(_iph), &_iph);
		return !iph || ipv4_is_multicast(iph->daddr) || ipv4_is_lbcast(iph->daddr);
	}
	if (ethertype == ETH_P_IPV6) {
		const struct ipv6hdr *ip6h;
		struct ipv6hdr _ip6h;

		ip6h = skb_header_pointer(skb, skb_network_offset(skb), sizeof(_ip6h), &_ip6h);
		return !ip6h || ipv6_addr_is_multicast(&ip6h->daddr);
	}
	return true;
}

/* Records a frame of a pair as confirmed, at most once a second per pair
 * and CPU: `in` and `out` are the bridge ports it came in and leaves by,
 * `ethertype` its own inside any tag. The frame crossed no IP hook, so no
 * rule judged it and nothing translated or marked it: it belongs to no
 * connection. */
static void ft_l2_confirm_record(struct sk_buff *skb, int in_ifindex, int out_ifindex,
				 u16 ethertype)
{
	struct ft_l2_confirm c = {}, *recent;
	struct ft_l2_ruleset now;
	unsigned int slot;

	if (!skb_mac_header_was_set(skb) || ft_l2_group_frame(skb, ethertype))
		return;
	ether_addr_copy(c.dst, eth_hdr(skb)->h_dest);
	ether_addr_copy(c.src, eth_hdr(skb)->h_source);
	if (!is_unicast_ether_addr(c.dst) || !is_valid_ether_addr(c.src))
		return;
	/* The tag the bridge gave it: an entry pushes the one the bridge
	 * sends the pair with, so a confirmation in another VLAN, of the same
	 * stations, is not this pair's. 802.1ad is no pair of the learner's. */
	if (skb_vlan_tag_present(skb)) {
		if (skb->vlan_proto != htons(ETH_P_8021Q))
			return;
		c.tag = FT_L2_TAGGED | skb_vlan_tag_get_id(skb);
	}
	/* Left alone under settings the worker has not caught up with. */
	ft_l2_ruleset_read(&now);
	if (!ft_l2_ruleset_same(&now, &ft_l2_ruleset)) {
		if (!READ_ONCE(ft_l2_stopping) && !test_bit(0, &ft_l2_kicked) &&
		    !test_and_set_bit(0, &ft_l2_kicked))
			mod_delayed_work(cdx_ctl_wq, &ft_l2_work, 0);
		return;
	}
	c.in_ifindex = in_ifindex;
	c.out_ifindex = out_ifindex;
	c.ethertype = ethertype;
	slot = ft_l2_confirm_hash(c.in_ifindex, c.dst, c.src, c.ethertype);
	recent = get_cpu_ptr(ft_l2_confirm_recent) + slot % FT_L2_SEEN;
	if (ft_l2_confirm_same(recent, &c) && time_before(jiffies, recent->at + FT_L2_PASS)) {
		put_cpu_ptr(ft_l2_confirm_recent);
		return;
	}
	c.at = jiffies ?: 1;
	*recent = c;
	put_cpu_ptr(ft_l2_confirm_recent);
	spin_lock_bh(&ft_l2_lock);
	ft_l2_confirms[slot % FT_L2_CONFIRMS] = c;
	spin_unlock_bh(&ft_l2_lock);
}

/* The last word on a frame the bridge forwards before it is transmitted:
 * every bridge hook has had it. One br_netfilter took never confirms: either
 * its POST_ROUTING hook took it to the IP hooks first and it never comes
 * back, or it carries the state that says the IP rules have judged it, and
 * would judge every frame of its pair. Never diverts. */
static unsigned int ft_l2_confirm_hook(void *priv, struct sk_buff *skb,
				       const struct nf_hook_state *state)
{
	struct net_device *out = state->out;

	if (!smp_load_acquire(&ft_l2_confirming) || !out || !netif_is_bridge_port(out) ||
	    (skb->protocol != htons(ETH_P_IP) && skb->protocol != htons(ETH_P_IPV6)) ||
	    ft_l2_brnf_took(skb))
		return NF_ACCEPT;
	/* The bridge port the frame came in by: the receive path sets it on
	 * every round, a VLAN device's included. */
	ft_l2_confirm_record(skb, skb->skb_iif, out->ifindex, ntohs(skb->protocol));
	return NF_ACCEPT;	/* always: this observes, it never diverts */
}

/* The confirmation of an observation, if a fresh one was made. */
static bool ft_l2_confirmed(const struct ft_l2_seen *s, struct ft_l2_confirm *c)
{
	u32 slot = ft_l2_confirm_hash(s->in_ifindex, s->dst, s->src, s->ethertype) %
		   FT_L2_CONFIRMS;
	bool fresh;

	spin_lock_bh(&ft_l2_lock);
	*c = ft_l2_confirms[slot];
	spin_unlock_bh(&ft_l2_lock);
	fresh = c->at && time_before(jiffies, c->at + FT_L2_CONFIRM_FRESH);
	return fresh && c->in_ifindex == s->in_ifindex && c->ethertype == s->ethertype &&
	       ether_addr_equal(c->dst, s->dst) && ether_addr_equal(c->src, s->src);
}

/* The other bridge hooks a frame the learner would take from the bridge
 * crosses (FT_BRIDGE_HOOK_*). Where one runs beside the learner's own -- even
 * after the confirmation hook -- does not matter: every one but br_netfilter's
 * keeps every pair in software, and br_netfilter's pass untouched the frames
 * it did not take, the only ones observed or confirmed. */
static unsigned int ft_l2_hook_kinds_now(void)
{
	return ft_bridge_hook_kinds(BIT(NF_BR_PRE_ROUTING) | BIT(NF_BR_FORWARD) |
				    BIT(NF_BR_POST_ROUTING));
}

/* Follow br_netfilter's settings and the other bridge hooks, once a pass and
 * before the pass takes its observations, with no lock held: when either
 * changes, confirmations stop, every one -- and every observation not yet
 * asked about, some held over for RTNL -- is forgotten once no frame passed
 * under the old ones can still be recording one, and the pairs made under
 * them go at the sweep; they start again once the settings have stood still
 * for FT_L2_RULESET_SETTLE, and only under br_netfilter alone. */
static void ft_l2_ruleset_sync(void)
{
	struct ft_l2_ruleset now;
	unsigned int kinds;

	clear_bit(0, &ft_l2_kicked);
	kinds = ft_l2_hook_kinds_now();
	ft_l2_ruleset_read(&now);
	if (!ft_l2_ruleset_same(&now, &ft_l2_ruleset) || kinds != ft_l2_ruleset.kinds) {
		/* Said once per change, as the bridged multicast learner says
		 * it: a hook that is never unregistered -- an ebtables table
		 * once used -- keeps every pair in software for the boot, and
		 * without this only /proc would say why. */
		if (!(kinds & FT_L2_REFUSING) != !(ft_l2_ruleset.kinds & FT_L2_REFUSING)) {
			if (kinds & FT_L2_REFUSING)
				pr_info("cdx flowtable: a bridge netfilter hook is registered; bridged pairs stay in software while it is\n");
			else
				pr_info("cdx flowtable: no bridge netfilter hook keeps bridged pairs in software now; their offload resumes\n");
		}
		/* With no hook before or after, nothing confirmed under the old
		 * settings or will under these: no frame to wait out. */
		if (kinds || ft_l2_ruleset.kinds || READ_ONCE(ft_l2_confirming)) {
			smp_store_release(&ft_l2_confirming, false);
			synchronize_rcu();
			spin_lock_bh(&ft_l2_lock);
			memset(ft_l2_confirms, 0, sizeof(ft_l2_confirms));
			ft_l2_tail = ft_l2_head;
			spin_unlock_bh(&ft_l2_lock);
		}
		WRITE_ONCE(ft_l2_ruleset.brnf, now.brnf);
		WRITE_ONCE(ft_l2_ruleset.kinds, kinds);
		ft_l2_ruleset_since = jiffies;
		if (ft_l2_ruleset_armed && kinds)
			ft_l2_ruleset_changes++;
		ft_l2_ruleset_armed = true;
		return;
	}
	/* Only br_netfilter needs confirming at all, and only while nothing
	 * the learner cannot follow, and no nftables bridge chain, is there. */
	if (!kinds || (kinds & FT_L2_REFUSING)) {
		smp_store_release(&ft_l2_confirming, false);
		return;
	}
	if (READ_ONCE(ft_l2_confirming) ||
	    time_before(jiffies, ft_l2_ruleset_since + FT_L2_RULESET_SETTLE))
		return;
	/* A frame already past br_netfilter's PRE_ROUTING hook may have been
	 * passed under the old settings: every such one finishes first. */
	synchronize_rcu();
	ft_l2_ruleset_read(&now);
	if (ft_l2_ruleset_same(&now, &ft_l2_ruleset))
		smp_store_release(&ft_l2_confirming, true);
}

static struct nf_hook_ops ft_l2_hook_ops[2] = {
	{
		.hook = ft_l2_hook,
		.pf = NFPROTO_BRIDGE,
		.hooknum = NF_BR_PRE_ROUTING,
		/* Last, as the multicast learner's: what a later bridge rule
		 * would drop is never learned. */
		.priority = NF_BR_PRI_LAST,
	},
	{
		.hook = ft_l2_confirm_hook,
		.pf = NFPROTO_BRIDGE,
		.hooknum = NF_BR_POST_ROUTING,
		/* Last. At one priority netfilter runs a later registration
		 * first, so br_netfilter's own POST_ROUTING hook, loaded when
		 * Docker starts, may run on either side of this one. Either
		 * way a frame it took confirms nothing (ft_l2_brnf_took()),
		 * and the rest it passes untouched; any other hook keeps every
		 * pair in software wherever it runs (ft_l2_hook_kinds_now()). */
		.priority = NF_BR_PRI_LAST,
	},
};

bool ft_l2_hook_is(const struct nf_hook_ops *ops)
{
	return ops >= &ft_l2_hook_ops[0] && ops < &ft_l2_hook_ops[ARRAY_SIZE(ft_l2_hook_ops)];
}

/* --------------------------------------------------------------- admission */

static bool ft_l2_bound(const struct net_device *dev)
{
	struct cdx_ft_binding *binding;

	list_for_each_entry(binding, &ft_bindings, list)
		if (binding->dev == dev && !binding->parked)
			return true;
	return false;
}

/* Whether netfilter runs a chain on what `dev` sends, at its netdev egress
 * hook. The ingress question is ft_dev_nf_ingress_hooked()'s. */
static bool ft_l2_nf_egress_hooked(const struct net_device *dev)
{
#if IS_ENABLED(CONFIG_NETFILTER_EGRESS)
	const struct nf_hook_entries *e;
	bool hooked;

	rcu_read_lock();
	e = rcu_dereference(dev->nf_hooks_egress);
	hooked = e && e->num_hook_entries;
	rcu_read_unlock();
	return hooked;
#else
	return false;
#endif
}

/* Down from a bridge port to the physical port it rides on: the port itself,
 * or through 802.1Q VLAN devices only, whose tags are appended to `tags`
 * outermost first. NULL for any other device, or more tags than a direction
 * carries. Under RTNL. */
static struct net_device *ft_l2_lower(struct net_device *port, struct cdx_ft_vlan *tags,
				      u8 *count)
{
	struct cdx_ft_vlan found[CDX_FT_VLAN_MAX];
	unsigned int n = 0, i;

	while (is_vlan_dev(port)) {
		if (n == CDX_FT_VLAN_MAX || vlan_dev_vlan_proto(port) != htons(ETH_P_8021Q))
			return NULL;
		found[n].proto = htons(ETH_P_8021Q);
		found[n].id = vlan_dev_vlan_id(port);
		found[n].ifindex = port->ifindex;
		n++;
		port = vlan_dev_priv(port)->real_dev;
	}
	if (*count + n > CDX_FT_VLAN_MAX)
		return NULL;
	/* Found innermost first; the wire has the lowest device's outermost. */
	for (i = 0; i < n; i++)
		tags[(*count)++] = found[n - 1 - i];
	return port;
}

/* Whether a netdev chain runs on any VLAN device of a port's stack, on the
 * way in or out: every one of them sees the frame in software. */
static bool ft_l2_stack_hooked(const struct cdx_ft_vlan *tags, u8 count, bool ingress)
{
	struct net_device *dev;
	u8 i;

	for (i = 0; i < count; i++) {
		dev = tags[i].ifindex ? __dev_get_by_index(&init_net, tags[i].ifindex) : NULL;
		if (dev && (ingress ? ft_dev_nf_ingress_hooked(dev) : ft_l2_nf_egress_hooked(dev)))
			return true;
	}
	return false;
}

/* Whether the last tc sample (ask_flowtable_tc.c) has `bit' for a bridge port
 * or any device below it, down to its physical port: the VLAN devices
 * ft_l2_lower() recorded, each by index, and the port itself. tc is not asked
 * here: the learner decides inside the backend transaction, where walking a
 * filter block can deadlock (ft_dev_tc_soft_for()). */
static bool ft_l2_tc_soft(const struct net_device *port, const struct cdx_ft_vlan *tags,
			  u8 count, const struct net_device *physical, u8 bit)
{
	u8 soft = ft_tc_dev_bits(port) | ft_tc_dev_bits(physical);
	u8 i;

	for (i = 0; i < count; i++)
		soft |= ft_tc_index_bits(tags[i].ifindex);
	return soft & bit;
}

/* How the bridge carries `vid` through `port`: whether the port is a member
 * and whether it sends the VLAN untagged. A bridge that does not filter
 * carries everything untagged. Under RTNL. */
static bool ft_l2_member(struct net_device *bridge, struct net_device *port, u16 vid,
			 bool *untagged)
{
	struct bridge_vlan_info info;

	if (!br_vlan_enabled(bridge)) {
		*untagged = true;
		return true;
	}
	if (br_vlan_get_info(port, vid, &info))
		return false;
	*untagged = !!(info.flags & BRIDGE_VLAN_INFO_UNTAGGED);
	return true;
}

/* Everything the bridge would decide about one frame of the pair, asked of
 * the bridge, under RTNL: both ports this bridge's and bound, both
 * forwarding in the VLAN, the destination learned on another port and the
 * source on the ingress, how each port tags, and an egress that carries what
 * the ingress can deliver. Fills the rule; false leaves the pair to software. */
static bool ft_l2_resolve(const struct ft_l2_seen *s, struct ft_l2_pair *p)
{
	struct net_device *bridge, *in, *out, *lower_in, *lower_out;
	bool in_untagged, out_untagged;
	u16 proto, pvid;

	bridge = __dev_get_by_index(&init_net, s->bridge_ifindex);
	in = __dev_get_by_index(&init_net, s->in_ifindex);
	if (!bridge || !in || !netif_is_bridge_master(bridge) ||
	    netdev_master_upper_dev_get(in) != bridge || br_mst_enabled(bridge) ||
	    (bridge->flags & IFF_PROMISC))
		return false;
	/* The VLAN the observation names has to be the one the bridge puts the
	 * frame in now, not when the frame was seen: a PVID changed since, or
	 * filtering switched off or on, would otherwise install the pair in a
	 * VLAN the bridge no longer forwards it in -- and the FDB entries in
	 * the old one can outlive the change. */
	if (br_vlan_enabled(bridge)) {
		if (br_vlan_get_proto(bridge, &proto) || proto != ETH_P_8021Q || !s->vid)
			return false;
		if (!s->tagged && (br_vlan_get_pvid(in, &pvid) || pvid != s->vid))
			return false;
	} else if (s->tagged || s->vid) {
		return false;
	}
	/* Learned entries only: a frame for the bridge's or a port's own
	 * address is the router's, and is never bridged. */
	out = br_fdb_forward_port(bridge, s->dst, s->vid);
	if (!out || out == in || br_fdb_forward_port(bridge, s->src, s->vid) != in)
		return false;
	memset(&p->rule, 0, sizeof(p->rule));
	/* The tags of a port that is a VLAN device are outermost on the wire,
	 * outside any the bridge adds. */
	lower_in = ft_l2_lower(in, p->rule.in_vlan, &p->rule.in_vlans);
	lower_out = ft_l2_lower(out, p->rule.out_vlan, &p->rule.out_vlans);
	if (!lower_in || !lower_out || lower_in == lower_out ||
	    !ft_l2_bound(lower_in) || !ft_l2_bound(lower_out) ||
	    !cdx_ft_port_supported(lower_in) || !cdx_ft_port_supported(lower_out))
		return false;
	/* Port to port: the bridge's own VLAN entry plays no part. */
	if (!br_port_bridging(in, s->vid) || !br_port_bridging(out, s->vid))
		return false;
	/* Two isolated ports never forward to each other; a locked or MAB
	 * port admits a source only as 802.1X decides, frame by frame; a VLAN
	 * tunnel port hands tunnel metadata to the egress. */
	if ((br_port_flag_is_set(in, BR_ISOLATED) && br_port_flag_is_set(out, BR_ISOLATED)) ||
	    br_port_flag_is_set(in, BR_PORT_LOCKED) || br_port_flag_is_set(in, BR_PORT_MAB) ||
	    br_port_flag_is_set(in, BR_VLAN_TUNNEL) || br_port_flag_is_set(out, BR_VLAN_TUNNEL))
		return false;
	/* What tc or a netdev chain runs on either port runs on every frame the
	 * bridge forwards in software and on none an entry forwards. tc as the
	 * last sample found it, every filter counted on the way in: the
	 * hardware polices no pair -- no flower profile is bound to one, and the
	 * port's rate limiter meets only its TCP, UDP and ESP frames
	 * (cdx_police_reaches()). The tags recorded so far are the port's VLAN
	 * devices alone; the bridge's own goes on below. */
	if (ft_l2_tc_soft(in, p->rule.in_vlan, p->rule.in_vlans, lower_in, FT_TC_RX) ||
	    ft_l2_tc_soft(out, p->rule.out_vlan, p->rule.out_vlans, lower_out, FT_TC_TX) ||
	    ft_dev_nf_ingress_hooked(lower_in) || ft_l2_nf_egress_hooked(lower_out) ||
	    ft_l2_stack_hooked(p->rule.in_vlan, p->rule.in_vlans, true) ||
	    ft_l2_stack_hooked(p->rule.out_vlan, p->rule.out_vlans, false))
		return false;
	if (!ft_l2_member(bridge, in, s->vid, &in_untagged) ||
	    !ft_l2_member(bridge, out, s->vid, &out_untagged))
		return false;
	/* A frame the bridge would send bigger than the egress carries is one
	 * it drops; the hardware would fragment it instead. What can arrive is
	 * what the physical port's MAC accepts, whatever a VLAN device on it
	 * says; what leaves is bounded by the bridge's port, which a VLAN
	 * device on the physical one may set lower. */
	if (out->mtu < ft_port_arriving(lower_in))
		return false;
	p->rule.in = lower_in;
	p->rule.out = lower_out;
	ether_addr_copy(p->rule.dst_mac, s->dst);
	ether_addr_copy(p->rule.src_mac, s->src);
	p->rule.ethertype = s->ethertype;
	p->rule.mtu = out->mtu;
	/* No class: a bridged frame forwarded in software carries no
	 * connection, so cdx's transmit path names none for it and the DSCP map
	 * or the unclassified leaf chooses (cdx_htb_select_queue()), and the
	 * hardware resolves class 0 the same way. Not qos_default_class, which
	 * is for flows whose mark is zero. */
	p->rule.qos = 0;
	/* The bridge's own tag is innermost. A frame tagged on the wire and
	 * leaving tagged in the same VLAN is still stripped and tagged again:
	 * the strip is what checks the VID, which the key does not carry, and
	 * without it the pair's frames in any other VLAN of the port would
	 * leave in theirs. */
	if (s->tagged) {
		if (p->rule.in_vlans == CDX_FT_VLAN_MAX)
			return false;
		p->rule.in_vlan[p->rule.in_vlans].proto = htons(ETH_P_8021Q);
		p->rule.in_vlan[p->rule.in_vlans++].id = s->vid;
	}
	p->out_tag = 0;
	if (br_vlan_enabled(bridge) && !out_untagged) {
		if (p->rule.out_vlans == CDX_FT_VLAN_MAX)
			return false;
		p->rule.out_vlan[p->rule.out_vlans].proto = htons(ETH_P_8021Q);
		p->rule.out_vlan[p->rule.out_vlans++].id = s->vid;
		p->out_tag = FT_L2_TAGGED | s->vid;
	}
	p->bridge = bridge;
	p->in = in;
	p->out = out;
	return true;
}

/* Out of the hardware and every list, its devices let go. Under the
 * transaction. */
static void ft_l2_release(struct ft_l2_pair *p)
{
	unsigned int role;

	/* A bridged pair reports to no one: nothing reads it on the way out. */
	if (cdx_ft_unlink(&p->hw, NULL))
		ft_invalidate();
	spin_lock_bh(&ft_l2_lock);
	hash_del(&p->node);
	for (role = 0; role < FT_L2_ROLES; role++)
		list_del(&p->use[role].node);
	list_del(&p->list);
	spin_unlock_bh(&ft_l2_lock);
	p->ingress->pairs--;
	ft_l2_unuse(p);
	dev_put(p->bridge);
	dev_put(p->in);
	dev_put(p->out);
	dev_put(p->rule.in);
	dev_put(p->rule.out);
	kfree(p);
	ft_l2_count--;
}

static void ft_l2_unlink(struct ft_l2_pair *p)
{
	unsigned int slot = ft_l2_hash(&p->key) % FT_L2_REFUSALS;
	bool full = ft_l2_count == FT_L2_MAX || p->ingress->pairs == FT_L2_PORT_MAX;

	ft_l2_release(p);
	ft_l2_retired++;
	/* A pair refused for colliding with this one -- the same stations
	 * in another form, or through another VLAN device of the port --
	 * shares its slot; one refused for want of room, in the table or in
	 * the port's share, may go in now. No event count: admission, the
	 * only other writer of a refusal, runs under the same transaction. */
	spin_lock_bh(&ft_l2_lock);
	if (full) {
		for (slot = 0; slot < FT_L2_REFUSALS; slot++)
			ft_l2_refusal_drop(slot);
	} else {
		ft_l2_refusal_drop(slot);
	}
	spin_unlock_bh(&ft_l2_lock);
}

/* One observation, under the transaction and RTNL. -EAGAIN: try again later.
 *
 * The pair is published -- where an FDB event or a device's can mark it --
 * before the bridge is asked the last time and before anything is built, so
 * that nothing the bridge does between the answer and the entry goes unseen:
 * a change before publication shows in the second answer, one after it marks
 * the pair, which the next pass retires. An FDB event marks it through its
 * station, which counts the event as the pair's only once the pair is
 * published. */
static int ft_l2_admit(const struct ft_l2_seen *s, unsigned int kinds)
{
	struct ft_l2_pair *p, *other;
	struct ft_l2_ingress *ingress;
	struct ft_l2_confirm conf;
	unsigned int events, role;
	s64 changes;
	int rc;

	spin_lock_bh(&ft_l2_lock);
	/* Another CPU's observation of a pair this pass already refused. */
	if (ft_l2_refused_lately(s)) {
		ft_l2_held++;
		spin_unlock_bh(&ft_l2_lock);
		return 0;
	}
	events = ft_l2_events;
	spin_unlock_bh(&ft_l2_lock);
	/* Under br_netfilter, only a pair a frame of which was seen leaving
	 * the bridge untouched by it, under its settings in force: the next
	 * observation asks again, whatever this one lacked. */
	if (kinds && (kinds != READ_ONCE(ft_l2_ruleset.kinds) ||
		      !smp_load_acquire(&ft_l2_confirming) || !ft_l2_confirmed(s, &conf))) {
		ft_l2_unconfirmed++;
		return 0;
	}
	hash_for_each_possible(ft_l2_pairs, p, node, ft_l2_hash(s)) {
		if (!ft_l2_same_key(&p->key, s))
			continue;
		/* The pair itself, or the same pair in another wire form or
		 * VLAN of the port, which would need the one key twice:
		 * software. */
		if (!ft_l2_same(&p->key, s)) {
			ft_l2_refused++;
			ft_l2_refusal(s, events);
		}
		return 0;
	}
	if (ft_l2_count >= FT_L2_MAX) {
		ft_l2_refusal(s, events);
		return -ENOSPC;
	}
	/* No tc sample yet, the binding a moment old: soon, rather than a
	 * refusal held for FT_L2_REFUSE_HOLD. */
	if (!ft_tc_known())
		return -EAGAIN;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	p->key = *s;
	if (!ft_l2_resolve(s, p)) {
		kfree(p);
		ft_l2_refused++;
		ft_l2_refusal(s, events);
		return 0;
	}
	if (kinds) {
		/* Confirmed leaving by the port the bridge forwards the pair
		 * to now, tagged as the entry will tag it. */
		if (conf.out_ifindex != p->out->ifindex || conf.tag != p->out_tag) {
			kfree(p);
			ft_l2_unconfirmed++;
			return 0;
		}
		p->confirmed = true;
		/* The worker's own copy: only this pass writes it. */
		p->ruleset = ft_l2_ruleset;
	}
	/* The same stations from another VLAN device of the physical port
	 * would need its key twice. */
	hash_for_each_possible(ft_l2_pairs, other, node, ft_l2_hash(s)) {
		if (other->rule.in == p->rule.in && other->key.ethertype == s->ethertype &&
		    ether_addr_equal(other->key.dst, s->dst) &&
		    ether_addr_equal(other->key.src, s->src)) {
			kfree(p);
			ft_l2_refused++;
			ft_l2_refusal(s, events);
			return 0;
		}
	}
	/* The physical port's share taken: refused as a full table refuses,
	 * until one of the port's pairs retires (ft_l2_unlink()). */
	ingress = ft_l2_ingress_find(p->rule.in);
	if (ingress && ingress->pairs >= FT_L2_PORT_MAX) {
		kfree(p);
		ft_l2_port_full++;
		ft_l2_refusal(s, events);
		return -ENOSPC;
	}
	/* Refused for want of its stations or its port's count as for want of
	 * itself. */
	if (!ft_l2_take(p, s)) {
		kfree(p);
		return -ENOMEM;
	}
	dev_hold(p->bridge);
	dev_hold(p->in);
	dev_hold(p->out);
	dev_hold(p->rule.in);
	dev_hold(p->rule.out);
	p->hit = jiffies;
	/* Fresh: no walk in progress needs to visit it. */
	p->walked[FT_L2_SWEEP] = ft_l2_walk_gen[FT_L2_SWEEP];
	p->walked[FT_L2_RECHECK_WALK] = ft_l2_walk_gen[FT_L2_RECHECK_WALK];
	spin_lock_bh(&ft_l2_lock);
	hash_add(ft_l2_pairs, &p->node, ft_l2_hash(s));
	for (role = 0; role < FT_L2_ROLES; role++) {
		p->use[role].pair = p;
		/* The station's events from here on are the pair's. */
		p->use[role].born = p->use[role].station->events;
		list_add_tail(&p->use[role].node, &p->use[role].station->pairs[role]);
	}
	list_add_tail(&p->list, &ft_l2_list);
	spin_unlock_bh(&ft_l2_lock);
	p->ingress->pairs++;
	ft_l2_count++;
	if (br_fdb_forward_port(p->bridge, s->dst, s->vid) != p->out ||
	    br_fdb_forward_port(p->bridge, s->src, s->vid) != p->in) {
		ft_l2_release(p);
		ft_l2_refused++;
		return 0;
	}
	/* br_netfilter's settings changed during this pass: the next
	 * confirmation is made under them. */
	if (kinds) {
		struct ft_l2_ruleset now;

		ft_l2_ruleset_read(&now);
		if (!ft_l2_ruleset_same(&now, &ft_l2_ruleset)) {
			ft_l2_release(p);
			ft_l2_unconfirmed++;
			return 0;
		}
	}
	/* Before anything is built: an egress change counted after this is
	 * one the entry may predate (ft_egress_changes). */
	changes = atomic64_read_acquire(&ft_egress_changes);
	/* The backend admits nothing while a retirement is unproven, and one
	 * whose barrier a retirement in batches or a deletion left owed is that
	 * until it is asked for -- here, as a flow's admission asks
	 * (ft_replace()), rather than by the backend's retry, which is paced
	 * for a barrier that failed. */
	rc = ft_settle();
	if (!rc)
		rc = cdx_ft_l2_add(&p->rule, &p->hw);
	if (!rc && atomic64_read(&ft_egress_changes) != changes)
		rc = -EAGAIN;
	if (rc) {
		ft_l2_release(p);
		ft_l2_refused++;
		if (rc == -EAGAIN)
			return -EAGAIN;
		/* The backend's refusal holds as one of the bridge's does: a
		 * full table, a port it will not program, or a gate it shuts
		 * while the datapath restarts, whose end clears it
		 * (ft_egress_restarted()). */
		ft_l2_refusal(s, events);
		return 0;
	}
	ft_l2_installs++;
	return 0;
}

/* ---------------------------------------------------------------- worker */

/* Whether the bridge would still carry an installed pair as it is installed.
 * Under the transaction and RTNL. */
static bool ft_l2_current(const struct ft_l2_pair *p)
{
	struct ft_l2_pair now;

	if (!ft_l2_resolve(&p->key, &now))
		return false;
	return now.in == p->in && now.out == p->out &&
	       !memcmp(&now.rule, &p->rule, sizeof(now.rule));
}

/* Keep the source station's FDB entry from ageing out while the hardware
 * carries what it sends: those frames never reach the bridge to refresh it,
 * and an entry that ages out retires the pair (ft_l2_fdb_event()) only for the
 * next frame to learn it again. Only the source's, as the bridge itself
 * refreshes only from what a station sends: the destination's is the reverse
 * pair's to keep, and a station that went silent is the bridge's to age and
 * flood for. */
static void ft_l2_refresh(struct ft_l2_pair *p)
{
	br_fdb_refresh(p->bridge, p->key.src, p->key.vid, p->in);
}

/* One batch of a walk over every pair: the pairs this generation of the walk
 * has not visited, up to FT_L2_VISIT_BATCH of them or FT_RETIRE_BATCH unlinks,
 * each unlinked where `visit` says so, and what was unlinked settled. Each
 * visited pair is stamped with the generation, so the walk holds no pointer
 * across the transaction its caller lets go between batches, and a pair
 * admitted meanwhile, stamped as it is published, waits for the next walk.
 * True once every pair has been visited. Under the transaction. */
static bool ft_l2_walk_batch(enum ft_l2_walk walk,
			     bool (*visit)(struct ft_l2_pair *p, const void *arg), const void *arg)
{
	struct ft_l2_pair *p, *next;
	unsigned int visited = 0, unlinked = 0;
	bool done = true;

	cdx_ft_assert_held();
	list_for_each_entry_safe(p, next, &ft_l2_list, list) {
		if (p->walked[walk] == ft_l2_walk_gen[walk])
			continue;
		if (visited == FT_L2_VISIT_BATCH || unlinked == FT_RETIRE_BATCH) {
			done = false;
			break;
		}
		p->walked[walk] = ft_l2_walk_gen[walk];
		visited++;
		if (visit(p, arg)) {
			ft_l2_unlink(p);
			unlinked++;
		}
	}
	ft_settle();
	return done;
}

/* Up to FT_RETIRE_BATCH of the pairs `match` names out of the hardware and
 * settled. True when some remain: the caller lets the transaction go before
 * asking again, as for ft_retire_batch(). Under the transaction. */
static bool ft_l2_retire_batch_of(bool (*match)(const struct ft_l2_pair *p, const void *arg),
				  const void *arg, int *settled)
{
	struct ft_l2_pair *p, *next;
	unsigned int n = 0;
	bool more = false;
	int rc;

	cdx_ft_assert_held();
	list_for_each_entry_safe(p, next, &ft_l2_list, list) {
		if (!match(p, arg))
			continue;
		if (n == FT_RETIRE_BATCH) {
			more = true;
			break;
		}
		ft_l2_unlink(p);
		n++;
	}
	rc = ft_settle();
	if (settled && rc)
		*settled = rc;
	return more;
}

/* Let the transaction go between two batches of a walk, and take it back. */
static void ft_l2_yield(void)
{
	cdx_ft_end();
	cond_resched();
	cdx_ft_begin();
}

struct ft_l2_sweeping {
	unsigned int kinds;
};

/* Dead, idle, or under an nftables bridge chain or a hook this does not
 * follow: out of hardware; and under br_netfilter, a pair not confirmed under
 * its settings in force. Otherwise the pair's counters are read, and a pair
 * they moved for keeps its source station's FDB entry fresh. */
static bool ft_l2_sweep_one(struct ft_l2_pair *p, const void *arg)
{
	const struct ft_l2_sweeping *sweep = arg;
	struct cdx_ft_counters c = {};
	bool dead;

	spin_lock_bh(&ft_l2_lock);
	dead = p->dead;
	spin_unlock_bh(&ft_l2_lock);
	if (dead || (sweep->kinds & FT_L2_REFUSING) || READ_ONCE(ft_l2_stopping) ||
	    atomic_read(&ft_invalid))
		return true;
	/* A pair made before br_netfilter came, or under settings since
	 * changed: nothing showed that its frames meet no IP rule now. */
	if (sweep->kinds && (!p->confirmed || p->ruleset.kinds != sweep->kinds ||
			     !ft_l2_ruleset_same(&p->ruleset, &ft_l2_ruleset)))
		return true;
	cdx_ft_stats(p->hw, &c);
	if (c.packets != p->packets) {
		p->packets = c.packets;
		p->bytes = c.bytes;
		p->hit = jiffies;
		ft_l2_refresh(p);
	}
	return !time_before(jiffies, p->hit + msecs_to_jiffies(READ_ONCE(ft_l2_idle_ms)));
}

/* Whether a pair may be admitted now, with `kinds` the other bridge hooks
 * as they are now. Asked in the hold of the transaction the admission runs
 * in: a walk that let it go meanwhile may have seen it latched by an
 * invalidation, a hook appear, or unload begin. */
static bool ft_l2_live(unsigned int kinds)
{
	return !(kinds & FT_L2_REFUSING) && !READ_ONCE(ft_l2_stopping) &&
	       !atomic_read(&ft_invalid) && READ_ONCE(ft_l2_enabled);
}

/* Every pair visited once, a batch per hold of the transaction. Called and
 * returning with it held. */
static void ft_l2_sweep(void)
{
	struct ft_l2_sweeping sweep;

	ft_l2_walk_gen[FT_L2_SWEEP]++;
	for (;;) {
		sweep.kinds = ft_l2_hook_kinds_now();
		if (ft_l2_walk_batch(FT_L2_SWEEP, ft_l2_sweep_one, &sweep))
			return;
		ft_l2_yield();
	}
}

static bool ft_l2_recheck_one(struct ft_l2_pair *p, const void *arg)
{
	return !ft_l2_current(p);
}

/* Every installed pair asked of the bridge again, a batch per hold of the
 * transaction and of RTNL, which is taken without waiting: a batch that
 * cannot have it leaves the rest of the walk to the next pass, which
 * resumes it rather than starting over. Called and returning with the
 * transaction held and RTNL not. */
static void ft_l2_recheck(void)
{
	bool done;

	for (;;) {
		if (cdx_ft_admission_begin())
			return;
		/* A walk starts with the first batch that has RTNL: one that
		 * never could stays due at the ordinary pass, rather than
		 * retrying at FT_L2_RETRY with a sweep each time. */
		if (!ft_l2_rechecking) {
			ft_l2_walk_gen[FT_L2_RECHECK_WALK]++;
			ft_l2_rechecking = true;
		}
		done = ft_l2_walk_batch(FT_L2_RECHECK_WALK, ft_l2_recheck_one, NULL);
		cdx_ft_admission_end();
		if (done) {
			ft_l2_rechecking = false;
			ft_l2_checked = jiffies;
			return;
		}
		ft_l2_yield();
	}
}

/* What a station's events were when the worker took it off ft_l2_moved. */
struct ft_l2_moves {
	u64 events, run;
	const struct net_device *port;
};

/* Whether a pair stands by the events its station has had since it took the
 * station: none, or only adds of the station's last run, naming the port
 * the pair knows the station by. */
static bool ft_l2_spared(const struct ft_l2_use *use, const struct ft_l2_moves *m,
			 enum ft_l2_role role)
{
	return use->born >= m->events ||
	       (m->port == ft_l2_station_port(use->pair, role) && use->born + 1 >= m->run);
}

/* The FDB events stations have had, applied to the pairs naming them: a pair
 * the bridge now forwards elsewhere, or floods, is marked dead, as the event
 * itself once marked it by walking the pairs. Each station is taken off the
 * list with its events as they are then; one an event names again meanwhile
 * goes back on for the next pass, which the event wakes. Under the
 * transaction, which keeps every station's pairs as they are, and in one
 * hold of it: at most every pair twice, marking each under the lock alone. */
static void ft_l2_fdb_apply(void)
{
	struct ft_l2_station *station;
	struct ft_l2_moves m = {};
	struct ft_l2_use *use;
	unsigned int role;
	LIST_HEAD(todo);

	cdx_ft_assert_held();
	spin_lock_bh(&ft_l2_lock);
	list_splice_init(&ft_l2_moved, &todo);
	spin_unlock_bh(&ft_l2_lock);
	for (;;) {
		spin_lock_bh(&ft_l2_lock);
		station = list_first_entry_or_null(&todo, struct ft_l2_station, moved);
		if (station) {
			list_del_init(&station->moved);
			m.events = station->events;
			m.run = station->run;
			m.port = station->port;
		}
		spin_unlock_bh(&ft_l2_lock);
		if (!station)
			return;
		for (role = 0; role < FT_L2_ROLES; role++) {
			list_for_each_entry(use, &station->pairs[role], node) {
				if (ft_l2_spared(use, &m, role))
					continue;
				spin_lock_bh(&ft_l2_lock);
				use->pair->dead = true;
				spin_unlock_bh(&ft_l2_lock);
			}
		}
	}
}

static void ft_l2_workfn(struct work_struct *work)
{
	struct ft_l2_seen batch[32];
	unsigned int n = 0, i, retry = 0, kinds;
	bool rtnl = false, again, live;

	/* First: a change it finds forgets the observations made before it. */
	ft_l2_ruleset_sync();
	spin_lock_bh(&ft_l2_lock);
	while (ft_l2_tail != ft_l2_head && n < ARRAY_SIZE(batch))
		batch[n++] = ft_l2_ring[ft_l2_tail++ % FT_L2_RING];
	again = ft_l2_tail != ft_l2_head;
	spin_unlock_bh(&ft_l2_lock);

	cdx_ft_begin();
	/* Before the sweep, which retires what the events marked. */
	ft_l2_fdb_apply();
	ft_l2_sweep();
	live = ft_l2_live(ft_l2_hook_kinds_now());
	/* A recheck cut short with nothing left to check, or nothing it may
	 * keep, is abandoned: the next starts afresh when due. */
	if (!live || list_empty(&ft_l2_list))
		ft_l2_rechecking = false;
	if (live && !list_empty(&ft_l2_list) &&
	    (ft_l2_rechecking || time_after_eq(jiffies, ft_l2_checked + FT_L2_RECHECK)))
		ft_l2_recheck();
	/* Asked again: the recheck may have let the transaction go. */
	kinds = ft_l2_hook_kinds_now();
	if (n && ft_l2_live(kinds)) {
		rtnl = !cdx_ft_admission_begin();
		for (i = 0; i < n; i++) {
			if (rtnl && ft_l2_admit(&batch[i], kinds) != -EAGAIN)
				continue;
			/* Back in the ring for the next pass: admission takes
			 * RTNL without waiting, and nothing else re-offers a
			 * pair the way a packet re-offers a flow. */
			spin_lock_bh(&ft_l2_lock);
			if (ft_l2_head - ft_l2_tail < FT_L2_RING)
				ft_l2_ring[ft_l2_head++ % FT_L2_RING] = batch[i];
			spin_unlock_bh(&ft_l2_lock);
			ft_l2_deferred++;
			retry++;
		}
		if (rtnl)
			cdx_ft_admission_end();
	}
	ft_settle();
	cdx_ft_end();
	if (READ_ONCE(ft_l2_stopping))
		return;
	if (again || retry || ft_l2_rechecking)
		mod_delayed_work(cdx_ctl_wq, &ft_l2_work, rtnl && !retry ? 0 : FT_L2_RETRY);
	else if (!list_empty(&ft_l2_list))
		mod_delayed_work(cdx_ctl_wq, &ft_l2_work, FT_L2_PASS);
}

/* ---------------------------------------------------------------- events */

static void ft_l2_mark(bool (*match)(const struct ft_l2_pair *p, const void *arg),
		       const void *arg)
{
	struct ft_l2_pair *p;
	bool any = false;

	spin_lock_bh(&ft_l2_lock);
	/* Whatever changed a device may have been what a refusal rested on. */
	ft_l2_refusals_clear(NULL, 0);
	list_for_each_entry(p, &ft_l2_list, list) {
		if (!p->dead && match(p, arg)) {
			p->dead = true;
			any = true;
		}
	}
	spin_unlock_bh(&ft_l2_lock);
	if (any && !READ_ONCE(ft_l2_stopping))
		mod_delayed_work(cdx_ctl_wq, &ft_l2_work, 0);
}

/* An FDB entry for either station of a pair moved, aged out or was deleted:
 * the bridge would now forward the pair elsewhere, or flood it. A refresh
 * raises no event, so the learner's own keep-alive costs nothing here. From
 * the switchdev chain, atomic (a new learn's with the bridge's hash lock
 * held): the event is
 * recorded on its station alone, whatever number of pairs name it, and the
 * worker marks them (ft_l2_fdb_apply()). */
void ft_l2_fdb_event(unsigned long event, const u8 *addr, u16 vid,
		     const struct net_device *port)
{
	const struct net_device *named;
	struct ft_l2_station *station;
	bool moved = false;

	/* Nothing installed and nothing refused while the hook is off, but
	 * for an unload's last moments, which retire everything anyway. */
	if (!READ_ONCE(ft_l2_hooked))
		return;
	/* An add names the port the station is on; anything else, none. */
	named = event == SWITCHDEV_FDB_ADD_TO_DEVICE ? port : NULL;
	spin_lock_bh(&ft_l2_lock);
	/* A station learned, moved or gone may be what a refusal rested on:
	 * the destination not yet learned is the commonest. */
	ft_l2_refusals_clear(addr, vid);
	station = ft_l2_station_find(addr, vid);
	if (station) {
		/* An add naming the port the run before it named restates the
		 * entry, and the run goes on; anything else begins one. */
		station->events++;
		if (!named || named != station->port) {
			station->run = station->events;
			station->port = named;
		}
		if (list_empty(&station->moved))
			list_add_tail(&station->moved, &ft_l2_moved);
		moved = true;
	}
	spin_unlock_bh(&ft_l2_lock);
	if (moved && !READ_ONCE(ft_l2_stopping))
		mod_delayed_work(cdx_ctl_wq, &ft_l2_work, 0);
}

static bool ft_l2_names_dev(const struct ft_l2_pair *p, const void *arg)
{
	const struct net_device *dev = arg;
	u8 i;

	if (p->bridge == dev || p->in == dev || p->out == dev ||
	    p->rule.in == dev || p->rule.out == dev)
		return true;
	/* A VLAN device between a port and its physical port. */
	for (i = 0; i < p->rule.in_vlans; i++)
		if (p->rule.in_vlan[i].ifindex == dev->ifindex)
			return true;
	for (i = 0; i < p->rule.out_vlans; i++)
		if (p->rule.out_vlan[i].ifindex == dev->ifindex)
			return true;
	return false;
}

/* A port's or the bridge's state, VLAN membership, filtering, MTU, link or
 * membership changed: every pair crossing it is asked of the bridge again. */
void ft_l2_dev_changed(const struct net_device *dev)
{
	ft_l2_mark(ft_l2_names_dev, dev);
}

/* CDX is about to hand a port's queues, or the DSCP map, to something else
 * (ft_egress_drain()): every pair through the port goes now, rather than
 * when the worker gets to the mark ft_egress_changed() left -- an entry still
 * enqueuing by the old plan would transmit on the new owner's queues. A pair
 * admitted from here on reads the new plan; one built across the change
 * found ft_egress_changes moved and was taken out again. The same for a port
 * about to stop (ft_port_stopping()), whose stop marks it down for the
 * microcode, which then hands Linux what a pair sending to it matches.
 * Takes the transaction. */
static bool ft_l2_on_port(const struct ft_l2_pair *p, const void *dev)
{
	return p->rule.in == dev || p->rule.out == dev;
}

int ft_l2_egress_drain(const struct net_device *dev)
{
	int rc = 0;

	cdx_ft_begin();
	/* A barrier that failed in any batch fails the drain, as it would
	 * have failed the one walk this was. */
	while (ft_l2_retire_batch_of(ft_l2_on_port, dev, &rc))
		ft_l2_yield();
	cdx_ft_end();
	return rc;
}

static bool ft_l2_any(const struct ft_l2_pair *p, const void *arg)
{
	return true;
}

/* Whether any pair is installed: the tc sample is kept while one is, whose
 * recheck reads it. Any context. */
bool ft_l2_paired(void)
{
	return READ_ONCE(ft_l2_count) != 0;
}

/* Global invalidation, from its worker, and unload: everything goes, and the
 * next frames learn it again once admission is rearmed. One batch, under the
 * transaction; true while pairs remain, and the caller lets the transaction go
 * before asking again (A382). */
bool ft_l2_retire_batch(void)
{
	return ft_l2_retire_batch_of(ft_l2_any, NULL, NULL);
}

/* -------------------------------------------------------------------- proc */

/* A tag stack outermost first, dot separated, "-" for none. */
static void ft_l2_tags(const struct cdx_ft_vlan *tags, u8 count, char *text, size_t size)
{
	unsigned int at = 0;
	u8 i;

	if (!count) {
		strscpy(text, "-", size);
		return;
	}
	for (i = 0; i < count && at < size; i++)
		at += scnprintf(text + at, size - at, "%s%u", i ? "." : "", tags[i].id);
}

/* Whether pairs are switched at all, how many are in hardware, the other
 * bridge hooks the last pass found (FT_BRIDGE_HOOK_*), and whether frames
 * confirm pairs now: /proc/ask_flowtable/status, under the transaction. */
void ft_l2_status(struct seq_file *seq)
{
	ft_kv(seq, "l2_enabled", READ_ONCE(ft_l2_enabled) && READ_ONCE(ft_l2_hooked));
	ft_kv(seq, "l2_entries", ft_l2_count);
	ft_kv(seq, "l2_hook_kinds", READ_ONCE(ft_l2_ruleset.kinds));
	ft_kv(seq, "l2_confirming", READ_ONCE(ft_l2_confirming));
}

/* What the pairs have been through since load, among it how many
 * observations waited for a confirmation and how many changes to the bridge
 * hooks or br_netfilter's settings took pairs back: /proc/ask_flowtable/stats,
 * without the transaction. */
void ft_l2_stats(struct seq_file *seq)
{
	ft_kv(seq, "l2_installs", READ_ONCE(ft_l2_installs));
	ft_kv(seq, "l2_refused", READ_ONCE(ft_l2_refused));
	ft_kv(seq, "l2_port_full", READ_ONCE(ft_l2_port_full));
	ft_kv(seq, "l2_handed", READ_ONCE(ft_l2_handed));
	ft_kv(seq, "l2_held", READ_ONCE(ft_l2_held));
	ft_kv(seq, "l2_retired", READ_ONCE(ft_l2_retired));
	ft_kv(seq, "l2_dropped", READ_ONCE(ft_l2_dropped));
	ft_kv(seq, "l2_deferred", READ_ONCE(ft_l2_deferred));
	ft_kv(seq, "l2_unconfirmed", READ_ONCE(ft_l2_unconfirmed));
	ft_kv(seq, "l2_ruleset_changes", READ_ONCE(ft_l2_ruleset_changes));
}

/* The rows of /proc/ask_flowtable/l2, one seq_file record each: a read holds
 * the transaction for one buffer of them, never for all (A382). Addressed as
 * the flows are, by hash bucket and offset in it, so no pair pointer survives
 * the transaction between reads. */
unsigned int ft_l2_row_buckets(void)
{
	return HASH_SIZE(ft_l2_pairs);
}

struct list_head *ft_l2_row(unsigned int bucket, unsigned int *skip)
{
	struct ft_l2_pair *p;

	hlist_for_each_entry(p, &ft_l2_pairs[bucket], node) {
		if (*skip) {
			(*skip)--;
			continue;
		}
		return &p->list;
	}
	return NULL;
}

struct list_head *ft_l2_row_next(struct list_head *row)
{
	struct ft_l2_pair *p = list_entry(row, struct ft_l2_pair, list);

	if (!p->node.next)
		return NULL;
	return &hlist_entry(p->node.next, struct ft_l2_pair, node)->list;
}

/* in and out are the bridge's ports, port_in and port_out the physical ports
 * beneath them; in_vlan is the stack each frame arrives with and the entry
 * checks and strips, out_vlan the one it leaves with. */
void ft_l2_show_row(struct seq_file *seq, struct list_head *row)
{
	struct ft_l2_pair *p = list_entry(row, struct ft_l2_pair, list);
	char in_vlan[16], out_vlan[16];

	ft_l2_tags(p->rule.in_vlan, p->rule.in_vlans, in_vlan, sizeof(in_vlan));
	ft_l2_tags(p->rule.out_vlan, p->rule.out_vlans, out_vlan, sizeof(out_vlan));
	seq_printf(seq, "l2flow in=%s out=%s port_in=%s port_out=%s br=%s dst=%pM src=%pM type=%#06x vid=%u tagged=%u in_vlan=%s out_vlan=%s packets=%llu bytes=%llu\n",
		   netdev_name(p->in), netdev_name(p->out), netdev_name(p->rule.in),
		   netdev_name(p->rule.out), netdev_name(p->bridge),
		   p->key.dst, p->key.src, p->key.ethertype, p->key.vid, p->key.tagged,
		   in_vlan, out_vlan, p->packets, p->bytes);
}

/* --------------------------------------------------------- start and stop */

int ft_l2_init(void)
{
	int rc;

	if (!ft_l2_enabled)
		return 0;
	ft_l2_recent = __alloc_percpu(FT_L2_SEEN * sizeof(*ft_l2_recent),
				      __alignof__(*ft_l2_recent));
	ft_l2_confirm_recent = __alloc_percpu(FT_L2_SEEN * sizeof(*ft_l2_confirm_recent),
					      __alignof__(*ft_l2_confirm_recent));
	rc = ft_l2_recent && ft_l2_confirm_recent ?
	     nf_register_net_hooks(&init_net, ft_l2_hook_ops, ARRAY_SIZE(ft_l2_hook_ops)) :
	     -ENOMEM;
	if (rc) {
		pr_warn("cdx flowtable: bridged unicast learner could not register its hooks (%d); bridged pairs stay in software\n",
			rc);
		free_percpu(ft_l2_recent);
		free_percpu(ft_l2_confirm_recent);
		ft_l2_recent = NULL;
		ft_l2_confirm_recent = NULL;
		return 0;
	}
	WRITE_ONCE(ft_l2_hooked, true);
	return 0;
}

/* Called with no transaction held: unregisters the hooks, waits out the
 * frames inside them and the worker, then retires everything installed. */
void ft_l2_exit(void)
{
	WRITE_ONCE(ft_l2_stopping, true);
	if (READ_ONCE(ft_l2_hooked)) {
		WRITE_ONCE(ft_l2_hooked, false);
		nf_unregister_net_hooks(&init_net, ft_l2_hook_ops, ARRAY_SIZE(ft_l2_hook_ops));
	}
	/* Unregistering waits for no frame inside a hook: every one that read
	 * ft_l2_stopping clear, and so may queue the worker, is done after
	 * this, and the cancel below is the last word. */
	synchronize_net();
	cancel_delayed_work_sync(&ft_l2_work);
	free_percpu(ft_l2_recent);
	free_percpu(ft_l2_confirm_recent);
	ft_l2_recent = NULL;
	ft_l2_confirm_recent = NULL;
	cdx_ft_begin();
	while (ft_l2_retire_batch())
		ft_l2_yield();
	cdx_ft_end();
}
