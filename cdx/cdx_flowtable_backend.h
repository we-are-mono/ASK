/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CDX_FLOWTABLE_BACKEND_H
#define CDX_FLOWTABLE_BACKEND_H

#include <linux/bits.h>
#include <linux/types.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <net/rtnetlink.h>
#include <net/flow.h>
#include <net/l3mdev.h>
#include <net/ip6_route.h>

struct net_device;
struct cdx_ft_hw;

/* The device, by index, Linux's inbound xfrm check matches a policy's `dev`
 * selector against for a packet arriving on `dev` and delivered locally to
 * `daddr` of `family`: the device of the local route that delivers it, which
 * the check takes from the packet's route (__xfrm_decode_session()). Linux
 * makes that the l3mdev (VRF) master of the device holding the address -- for
 * IPv4 always (ip_rt_get_dev()), for IPv6 unless the address is link-local,
 * multicast or loopback (ip6_rt_get_dev_rcu()) -- and loopback otherwise.
 *
 * Taken as the arriving device's master, assuming the address sits in that
 * device's VRF. Both ways that can be wrong need routes leaked across VRFs:
 * an address held outside the arriving device's VRF is delivered on loopback,
 * so a `dev <vrf>` policy is matched here for nothing and holds -- the safe
 * way to err; and a port in no VRF delivering to an address held in one would
 * be delivered on that master, so a `dev <vrf>` policy is missed here. An
 * IPv6 link-local address held on the master itself is delivered on the
 * master, where this answers loopback.
 *
 * The WireGuard steers' and a tunnel strip's checks both ask it. Under RCU;
 * never sleeps. */
static inline int cdx_local_in_oif(const struct net_device *dev, int family,
				   const void *daddr)
{
	if (family == AF_INET6 && rt6_need_strict(daddr))
		return LOOPBACK_IFINDEX;
	return l3mdev_master_ifindex_rcu(dev) ?: LOOPBACK_IFINDEX;
}

/* Netfilter describes at most NF_FLOW_TABLE_ENCAP_MAX encapsulations per
 * direction. ask_flowtable_internal.h asserts that the two bounds agree. */
#define CDX_FT_VLAN_MAX 2

/* How many devices one flowtable may be bound to at once.
 *
 * A binding is a device reference and a rule callback; it reserves nothing in
 * hardware, and admission already refuses a second binding of one table for a
 * device it holds. So the ceiling is however many devices can pass
 * cdx_ft_port_supported(), which admits only a physical Ethernet onif --
 * cdx_add_eth_onif() is the sole creator of one and it takes a phy_port slot
 * first, of which there are MAX_PHY_PORTS. A bound flowtable can therefore
 * never reach this number. cdx_flowtable_backend.c asserts that the two
 * bounds agree.
 *
 * A gateway needs more than a pair: PPPoE on the WAN with br-lan, br-guest
 * and br-iot below it is four. The pair this replaced was the proof of
 * concept's own acceptance limit, carried along unexamined ever since.
 */
#define CDX_FT_MAX_TABLE_DEVICES 40

/* How many flowtables may be bound at once: the live one and the one about to
 * replace it. Netfilter binds a table while preparing the transaction that
 * adds it and unbinds the old one only at commit, and a consumer probing
 * offload binds a second table beside its own. */
#define CDX_FT_MAX_TABLES 2

/* Every binding at once, which the adapter sizes its drain snapshot by. */
#define CDX_FT_MAX_BINDINGS (CDX_FT_MAX_TABLE_DEVICES * CDX_FT_MAX_TABLES)

/* One 802.1Q tag. proto is the TPID in network byte order and id the 12-bit
 * VID. A flowtable rule describes neither priority nor DEI, so neither is
 * imposed and both are zero on the wire.
 *
 * ifindex names the VLAN device that adds or removes this tag, or is zero for
 * a tag that comes from a vlan-aware bridge's own filtering and has no device
 * behind it. Adapter state: the backend never reads it. It is what the
 * interface counters are kept against, because `ip -s link` reads them off a
 * device, and it is part of the rule so that a device recreated under the same
 * VID reinstalls rather than being taken for the old one. */
struct cdx_ft_vlan {
	__be16 proto;
	u16 id;
	int ifindex;
};

/* One PPPoE session on a direction's path. present says the direction carries
 * one; id and mac describe it, and are recorded for either direction because
 * both come from the same path walk. Only an egress session reaches the
 * hardware: the ingress side is a strip, and a strip validates nothing -- it
 * removes whatever session header the frame arrived with. A session occupies
 * one of the encapsulation slots a direction has, so it bounds the tag stack
 * that can accompany it. */
struct cdx_ft_session {
	u8 mac[ETH_ALEN];
	u16 id;
	/* The device the session runs over, as an index. Nothing in the
	 * backend uses it; it completes the identity for a caller that needs
	 * to tell two sessions apart, because an id is unique only per
	 * concentrator and per client. */
	int lower_ifindex;
	bool present;
};

/* The two IP-in-IP encapsulations the hardware can insert and strip. */
enum cdx_ft_tunnel_mode {
	CDX_FT_TUNNEL_NONE,
	CDX_FT_TUNNEL_6O4,	/* IPv6 inside an IPv4 header, protocol 41 */
	CDX_FT_TUNNEL_4O6,	/* IPv4 inside an IPv6 header, next header 4 */
};

/* Properties of a tunnel hop that hold per tunnel rather than per packet. */
#define CDX_FT_TUNNEL_INHERIT_TOS	BIT(0)	/* outer TOS copied from the inner packet */
#define CDX_FT_TUNNEL_DF		BIT(1)	/* the outer IPv4 header carries DF */
#define CDX_FT_TUNNEL_ENCAP_LIMIT	BIT(2)	/* software adds a TEL option; hardware does not */
#define CDX_FT_TUNNEL_DSCP_COPY		BIT(3)	/* on strip, the outer DSCP replaces the inner */

/* One IP-in-IP tunnel on a direction's path, above every tag and above a
 * session. present says the direction crosses one; the rest describes the
 * outer header the direction inserts -- endpoints local first, TTL, TOS or
 * traffic class, flow label -- or, for an ingress tunnel, the header it
 * strips. The hardware key validates its endpoints and protocol before
 * stripping it. mac is
 * the outer next hop's Ethernet address and nexthop its IP address on the
 * device below the tunnel, which is what an egress direction resolves its
 * destination through instead of a neighbour on the tunnel device, a tunnel
 * device having none. ifindex names the tunnel device, for the counters and
 * the /proc row; lower_ifindex the device the outer packet leaves by. A tunnel
 * is an L3 header and spends no L2 encapsulation slot. */
struct cdx_ft_tunnel {
	union nf_inet_addr local;
	union nf_inet_addr remote;
	union nf_inet_addr nexthop;
	__be32 flowlabel;
	int ifindex;
	int lower_ifindex;
	u8 mac[ETH_ALEN];
	u8 mode;
	u8 family;		/* of the outer header: AF_INET or AF_INET6 */
	u8 proto;		/* the outer header's protocol or next header */
	u8 ttl;
	u8 tos;
	u8 flags;
	u8 header_size;		/* 20 or 40: what the direction inserts or strips */
	bool present;
};

/* cdx_ft_rule.xlat_tos: carry each arriving packet's TOS or traffic class. */
#define CDX_FT_XLAT_TOS_COPY	0xff

/* Private in-repository interface. No CDX, firmware or borrowed Netfilter
 * objects cross it; the address union is a plain UAPI value type shared with
 * conntrack so no tuple has to be transcribed. Addresses and ports are in
 * network byte order. family selects the arm of every address, and the unused
 * bytes of each are always zero, so whole rules compare bytewise. The adapter
 * pins every device until the installed direction has been retired.
 */
struct cdx_ft_rule {
	/* in and out are always physical ports; in_logical and out_logical are
	 * the netdevs Linux actually routed through, and are the same objects
	 * when no tag is present. Neighbours, MTU and route validity belong to
	 * the logical device; hardware belongs to the physical one. */
	struct net_device *in;
	struct net_device *out;
	struct net_device *in_logical;
	struct net_device *out_logical;
	/* The bridge each logical device reaches its physical port through, or
	 * NULL when the path has none. Adapter state: the backend needs only
	 * the ports and the tag stacks, but the bridge is a dependency of its
	 * own, because the FDB entry (bridge, dst_mac, out_bridge_vid) is what
	 * chose out. A vid of zero means the bridge does not filter by VLAN,
	 * which is also the key its FDB lookup used. */
	struct net_device *in_bridge;
	struct net_device *out_bridge;
	u16 in_bridge_vid;
	u16 out_bridge_vid;
	union nf_inet_addr src, dst;
	__be16 sport, dport;
	/* Complete tuple after translation; identical to the match without NAT. */
	union nf_inet_addr new_src, new_dst;
	__be16 new_sport, new_dport;
	/* VLAN stacks between each logical device and its physical port,
	 * outermost first: the order the wire carries them and the order
	 * Netfilter emits VLAN_PUSH in. in_vlan is stripped on ingress and
	 * out_vlan pushed on egress. No tag reaches the classifier key, which
	 * is physical port plus 5-tuple, so the ingress stack is validated by
	 * the header manipulation rather than by the lookup. */
	struct cdx_ft_vlan in_vlan[CDX_FT_VLAN_MAX];
	struct cdx_ft_vlan out_vlan[CDX_FT_VLAN_MAX];
	/* The PPPoE session each direction crosses, inside every tag above it.
	 * in_session is stripped on ingress and out_session inserted on egress.
	 * An egress session also decides dst_mac: a ppp device has no Ethernet
	 * address and no neighbour, so the concentrator named here is the only
	 * destination such a direction has. */
	struct cdx_ft_session in_session;
	struct cdx_ft_session out_session;
	/* The tunnel each direction crosses, outside every tag and session:
	 * in_tunnel is the outer header stripped on ingress and out_tunnel the
	 * one inserted on egress. An egress tunnel also decides dst_mac, the
	 * way a session does, unless the tunnel itself runs over a session. */
	struct cdx_ft_tunnel in_tunnel;
	struct cdx_ft_tunnel out_tunnel;
	u8 in_vlans;
	u8 out_vlans;
	u8 family;
	u8 proto;
	/* Zero, or the family new_src and new_dst are in when it is not
	 * family's: a direction translated between IPv4 and IPv6 (NAT64,
	 * SIIT), whose L3 header the hardware replaces with one built from the
	 * new tuple, with xlat_tos as its TOS/traffic class:
	 * CDX_FT_XLAT_TOS_COPY (CDX_NATPT_TOS_COPY, 0xff) carries each arriving
	 * packet's over, ECN included, as RFC 7915 does; any other value is a
	 * fixed one, as Jool's reset-tos/new-tos or reset-traffic-class
	 * configure. */
	u8 xlat_family;
	u8 xlat_tos;
	/* Adapter state: the family of the next hop dst_mac was resolved for.
	 * The flow's own, except for a direction encrypted by an SA of the
	 * other family, whose frames are addressed to the SA's endpoint. */
	u8 next_hop_family;
	u8 src_mac[ETH_ALEN];
	u8 dst_mac[ETH_ALEN];
	u16 mtu;
	/* A385: carried through the offline-port detour (cdx_detour.c), its
	 * path being smaller than what its ingress delivers. */
	bool detour;
	/* Adapter state: an IPv6 direction whose path MTU is its egress
	 * device's IPv6 MTU, the route's own not being locked. */
	bool mtu_follows_dev;
	/* Class, already decoded from the conntrack mark (CDX_FT_QOS_* below):
	 * the CEETM class queue, the channel (zero means the port's own
	 * least-priority channel), the ingress policer profile, then a flag
	 * and six bits of DSCP to remark egress frames with. Deliberately
	 * absent from ft_same_key(), because two marks describe one flow
	 * rather than two; present in the whole-rule comparison, so a
	 * reclassified flow is reinstalled rather than left on its old queue.
	 *
	 * Twenty-three bits wide, so u32: a u16 would silently drop the remark.
	 */
	u32 qos;
	/* The offloaded SA this direction's frames are encrypted by, or zero.
	 *
	 * A handle rather than the opaque owner, because this is what the
	 * hardware works in: the classifier entry names the SA by handle and
	 * SEC stamps the same number into a decrypted frame. Zero means the
	 * direction carries no SA, which is every flow that is not tunnelled.
	 *
	 * Only an outbound SA appears here; the inbound one has a field of its
	 * own below, because the two act on opposite ends of the direction and
	 * a direction can hold both.
	 */
	u16 sa_handle;
	/* With sa_handle: the SA's inner MTU on the outer path its frames take,
	 * as that path stood when the direction was admitted, and what SEC adds
	 * to a packet of that size. The bundle Linux bounds the direction with
	 * is the smaller of this MTU and the flow's own, and the expansion is
	 * what the classifier adds to a packet before comparing it; both are
	 * the direction's rather than the SA's, because the SA's outer path
	 * can narrow -- a lower port MTU, a route or a learned PMTU to the
	 * peer -- after the SA was installed. Zero without sa_handle. */
	u16 sa_mtu;
	u8 sa_expansion;
	/* The offloaded SA this direction's frames arrive decrypted from, or
	 * zero.
	 *
	 * An inbound SA is not the mirror of an outbound one. Its frames reach
	 * the port as ESP and are classified on the SPI, by the SA's own
	 * classifier entry, so they never match this tuple on the way in. What
	 * they match is this entry *after* SEC has decrypted them -- and a
	 * decrypted frame re-enters classification on the offline port rather
	 * than on the physical port it arrived by. So naming the SA here is
	 * not decoration: it is what moves the entry into the offline port's
	 * table and puts that port's id in its key. Without it the entry is
	 * installed on the physical port, is counted, and never matches a
	 * single frame.
	 *
	 * Zero means the direction's frames arrive in the clear, which is
	 * every direction of every flow that is not the receiving half of a
	 * tunnel.
	 */
	u16 in_sa_handle;
};

/* Layout of cdx_ft_rule.qos. Stated here rather than in the adapter because
 * this header is where the rule's meaning is agreed, and the adapter must not
 * reach into CEETM headers to learn it.
 *
 * Five fields, from bit 0: four bits of class queue, six of channel, six of
 * ingress policer profile, then the remark's flag and six bits of DSCP. Each
 * is stated once, by its position and width, and its mask follows from them,
 * as does anything that reports the layout -- so a field that grows grows
 * everywhere at once. The first three are sixteen bits between them, which
 * is what lets a class that does not remark share a 32-bit conntrack mark
 * with mwan3's half of it, or pbr's.
 *
 * The channel field is valid over 0..CDX_FT_QOS_MAX_CHANNEL inclusive: zero
 * selects the egress port's least-priority channel rather than naming channel
 * zero, and 1..32 name a channel directly, which is the numbering
 * ceetm_get_egressfq() expects. CDX_FT_QOS_MAX_CHANNEL therefore equals
 * CDX_CEETM_MAX_CHANNELS -- one CEETM instance's thirty-two -- and a static
 * assertion in cdx_ceetm_app.c, where that count is owned, fails the build if
 * the two ever drift. Six bits hold more than that; a mark naming 33..63 is
 * refused, never truncated onto a channel nobody named. How many of the
 * thirty-two a board has is its device tree's (ceetm_channel_count()), and a
 * mark naming one past them resolves to no queue, as one naming a channel no
 * tree on its port holds always has.
 *
 * The policer field does NOT number that way, and the difference is worth
 * stating because the symmetry is tempting. It is the RFC-2698 profile number
 * directly, 0..CDX_FT_QOS_MAX_POLICER: profile 0 the default, 1..63 the pool
 * a tc flower filter on any port draws from. Six bits hold exactly that, so
 * every value the field can carry is a profile.
 *
 * There is no sentinel because there is no absence to express. The hardware
 * encoder starts from profile 0 and only an iqid-carrying mark moves it
 * (`quenum` in create_entry_in_classif_table_hm), so profile 0 is what every
 * flow that says nothing has always metered against — it is the default
 * profile. A value reserved to mean "no policer" would therefore select
 * profile 0 anyway, and collide with the value that names it.
 *
 * Naming a profile no control plane has configured is inert rather than a
 * silent drop: cdx_get_policer_profile_id() answers zero unless that profile
 * is enabled, and the encoder then leaves PREEMPT_POLICE_PKT clear.
 *
 * The remark is the one field with a flag of its own, and it needs one: every
 * other field has a value that means "say nothing" -- class queue zero is a
 * real default, channel zero means "this port's own", policer zero is the
 * default meter -- but DSCP zero is a real codepoint. CS0 is the one an
 * operator remarks *to* when they want best effort, so "remark to zero" and
 * "do not remark" cannot be the same bit pattern. The flag distinguishes them,
 * which is also exactly how the hardware carries it: dscp_mark_flag beside
 * dscp_mark_value in union ctentry_qosmark.
 */
#define CDX_FT_QOS_QUEUE_SHIFT	0
#define CDX_FT_QOS_QUEUE_BITS	4
#define CDX_FT_QOS_CHANNEL_SHIFT (CDX_FT_QOS_QUEUE_SHIFT + CDX_FT_QOS_QUEUE_BITS)
#define CDX_FT_QOS_CHANNEL_BITS	6
#define CDX_FT_QOS_POLICER_SHIFT (CDX_FT_QOS_CHANNEL_SHIFT + CDX_FT_QOS_CHANNEL_BITS)
#define CDX_FT_QOS_POLICER_BITS	6
#define CDX_FT_QOS_REMARK_SHIFT	(CDX_FT_QOS_POLICER_SHIFT + CDX_FT_QOS_POLICER_BITS)
#define CDX_FT_QOS_REMARK_BITS	1
#define CDX_FT_QOS_DSCP_SHIFT	(CDX_FT_QOS_REMARK_SHIFT + CDX_FT_QOS_REMARK_BITS)
#define CDX_FT_QOS_DSCP_BITS	6
/* A field's bits in place, from its width and position. */
#define CDX_FT_QOS_FIELD_MASK(bits, shift) (((1u << (bits)) - 1) << (shift))
#define CDX_FT_QOS_QUEUE_MASK	CDX_FT_QOS_FIELD_MASK(CDX_FT_QOS_QUEUE_BITS, \
						      CDX_FT_QOS_QUEUE_SHIFT)
#define CDX_FT_QOS_CHANNEL_MASK	CDX_FT_QOS_FIELD_MASK(CDX_FT_QOS_CHANNEL_BITS, \
						      CDX_FT_QOS_CHANNEL_SHIFT)
#define CDX_FT_QOS_POLICER_MASK	CDX_FT_QOS_FIELD_MASK(CDX_FT_QOS_POLICER_BITS, \
						      CDX_FT_QOS_POLICER_SHIFT)
#define CDX_FT_QOS_REMARK_MASK	CDX_FT_QOS_FIELD_MASK(CDX_FT_QOS_REMARK_BITS, \
						      CDX_FT_QOS_REMARK_SHIFT)
#define CDX_FT_QOS_DSCP_MASK	CDX_FT_QOS_FIELD_MASK(CDX_FT_QOS_DSCP_BITS, \
						      CDX_FT_QOS_DSCP_SHIFT)
#define CDX_FT_QOS_MAX_CHANNEL	32	/* highest channel number, inclusive */
#define CDX_FT_QOS_MAX_POLICER	63	/* highest profile number, inclusive */
#define CDX_FT_QOS_MAX_DSCP	63	/* six bits, every codepoint */
/* Every bit the encoding defines, so the adapter can reject a mark that names
 * anything outside it rather than truncating it into a different class. */
#define CDX_FT_QOS_MASK		(CDX_FT_QOS_QUEUE_MASK | \
				 CDX_FT_QOS_CHANNEL_MASK | \
				 CDX_FT_QOS_POLICER_MASK | \
				 CDX_FT_QOS_REMARK_MASK | \
				 CDX_FT_QOS_DSCP_MASK)
/* The part that names an egress destination, which is all the Tx path may use
 * to index its class table: (channel << CDX_FT_QOS_CHANNEL_SHIFT) | class
 * queue, ten bits. The policer field selects an ingress meter and the remark
 * changes a header rather than a queue; neither says anything about where a
 * frame leaves, so a flow that names one must not land on a different queue
 * for it -- and must not reach past a table sized for the egress class alone,
 * which every bit above the channel's would. */
#define CDX_FT_QOS_EGRESS_MASK	(CDX_FT_QOS_QUEUE_MASK | \
				 CDX_FT_QOS_CHANNEL_MASK)

struct cdx_ft_counters {
	u64 packets;
	u64 bytes;
	u32 lastused;
};

/* One direction of an interface-level counter pair, as the firmware keeps it.
 * Packets are 32 bits in the firmware record and wrap; the count here is the
 * total they have advanced by since the record was handed out, which does not. */
struct cdx_ft_stats {
	u64 bytes;
	u64 packets;
};

struct cdx_ft_stats_slot;

/* Which statistics pool a slot comes from. The firmware keeps two, differing
 * only in whether a record carries a timestamp, and the header manipulation
 * that reaches a record has to agree with the pool it came from. Naming the
 * record shape rather than the feature is what lets a VLAN ask for a slot with
 * the same call: interface statistics are one design, per item 9 of the
 * retirement roadmap, not one design per encapsulation. */
enum cdx_ft_stats_kind {
	CDX_FT_STATS_TIMESTAMPED,	/* what a PPPoE session's insert/strip read */
	CDX_FT_STATS_PLAIN,		/* what a VLAN's would */
};

/* The statistics slots a direction's encapsulation counts into. One session
 * has a single slot serving both of its directions: the direction that
 * inserts the header counts into that slot's transmit half and the direction
 * that strips one counts into its receive half, so the two halves describe
 * the session between them rather than either flow. NULL is a direction whose
 * session has no slot, and the encoder then emits no pointer at all -- which
 * is not the same as emitting zero by accident, because the unallocated index
 * zero belongs to another record. */
struct cdx_ft_stats_binding {
	struct cdx_ft_stats_slot *in_session;
	struct cdx_ft_stats_slot *out_session;
	/* One per tag, indexed like the rule's in_vlan and out_vlan -- outermost
	 * first. A VLAN device's slot is likewise one record for both directions:
	 * the strip counts into its receive half and the insert into its transmit
	 * half. NULL for a tag without a device or without a record; the encoder
	 * then emits no pointer for the whole stack, because the opcodes' list
	 * form cannot skip one tag. */
	struct cdx_ft_stats_slot *in_vlan[CDX_FT_VLAN_MAX];
	struct cdx_ft_stats_slot *out_vlan[CDX_FT_VLAN_MAX];
	/* And the tunnel device's, a plain record like a VLAN's: the strip
	 * counts into its receive half and the insert into its transmit half. */
	struct cdx_ft_stats_slot *in_tunnel;
	struct cdx_ft_stats_slot *out_tunnel;
};

/* A unicast pair a bridge forwards between two of its ports, offloaded as
 * the bridge forwards it: the frame is untouched but for the tags the two
 * ports' VLAN membership differs in. `in` and `out` are physical ports of
 * one bridge; the pair is the frame's own (destination, source), and the
 * EtherType host-order ETH_P_IP or ETH_P_IPV6 -- the classifier's key with
 * the ingress port. `in_vlan` is what the ingress strips and `out_vlan` what
 * the egress inserts, outermost first; `mtu` the largest frame payload the
 * egress port carries. */
struct cdx_ft_l2_rule {
	struct net_device *in;
	struct net_device *out;
	u8 dst_mac[ETH_ALEN];
	u8 src_mac[ETH_ALEN];
	u16 ethertype;
	u16 mtu;
	u8 in_vlans;
	u8 out_vlans;
	struct cdx_ft_vlan in_vlan[CDX_FT_VLAN_MAX];
	struct cdx_ft_vlan out_vlan[CDX_FT_VLAN_MAX];
	/* The class the pair's frames are queued in: none (0). A carried
	 * pair's frames meet no rule and belong to no connection, so in
	 * software cdx's transmit path names no class for them and the DSCP
	 * map or the unclassified leaf chooses (cdx_htb_select_queue()); an
	 * entry naming none is resolved the same way (cdx_htb_resolve_class(),
	 * cdx_get_tx_dscp_fq_map()). The entry queues by its channel and class
	 * queue alone: a bridged pair gets the default ingress profile, and
	 * nothing remarks it. */
	u32 qos;
};

/* The protocols with no ports a transit flow is carried for, keyed on its
 * address pair and protocol in the routed tables: ESP over either family,
 * and GRE, IPv4 in IPv4 and IPv6 in IPv4 over IPv4 alone. The classifier
 * parses a tunnel down to the stream it carries, misses it there, and keys
 * the routed lookup on the first IPv4 header (cdxdrv_set_miss_action()),
 * which is the tunnel's own only when its outer header is IPv4. The first
 * IPv4 header is not always the outermost: a frame of an IPv6 tunnel whose
 * inner IPv4 header has a transit flow's pair and protocol matches that
 * flow's entry too. It takes the same pair crossing the router both natively
 * and inside such a tunnel, and is left. None is carried with the module's
 * `transit` parameter off. */
extern bool cdx_ft_transit;
static inline bool cdx_ft_portless(u8 family, u8 proto)
{
	if (!cdx_ft_transit)
		return false;
	switch (proto) {
	case IPPROTO_ESP:
		return family == AF_INET || family == AF_INET6;
	case IPPROTO_GRE:
	case IPPROTO_IPIP:
	case IPPROTO_IPV6:
		return family == AF_INET;
	default:
		return false;
	}
}

/* A WireGuard device as an egress (cdx_wg.c). It has no link layer, so the
 * entry is given a made-up, locally administered address to write, which the
 * seal consumer seals over (or strips before handing the packet to the
 * device).
 * ponytail: matched by link kind; a cleaner contract is a netdev feature bit. */
static inline bool cdx_ft_wg_dev(const struct net_device *dev)
{
	return dev && dev->type == ARPHRD_NONE && dev->rtnl_link_ops &&
	       !strcmp(dev->rtnl_link_ops->kind, "wireguard");
}

static inline void cdx_ft_wg_mac(const struct net_device *dev, u8 *mac)
{
	mac[0] = 0x02;
	mac[1] = 'w';
	mac[2] = 'g';
	mac[3] = dev->ifindex >> 16;
	mac[4] = dev->ifindex >> 8;
	mac[5] = dev->ifindex;
}

/* The full bucket that refused an add with -ENOSPC: its table, its index and
 * its count of unlinked keys as read before the add
 * (ExternalHashTableKeyBucket(), fm_ehash.h). The count moving says a key has
 * left that bucket and it may have room again. The table is compared and read,
 * never owned: CDX deletes its tables only when it unloads, after this module. */
struct cdx_ft_full {
	void *table;
	u32 frees;
	u16 bucket;
};

/* Process-context transactions serialize adapter state with CDX hardware
 * operations. They intentionally retain the existing control-lock ordering.
 * No backend operation calls the adapter. Never flush Netfilter work inside a
 * transaction; release it first, since callbacks need their own transaction.
 * Atomic notifiers must use adapter-owned spinlocks and defer backend work.
 */
void cdx_ft_begin(void);
/* cdx_ft_begin() if the transaction is free now: true when it was taken. */
bool cdx_ft_trybegin(void);
void cdx_ft_end(void);
void cdx_ft_assert_held(void);
/* For a caller whose work can reach cdx_ft_begin() itself. */
void cdx_ft_assert_not_held(void);
/* Between two batches of a long job, with the transaction let go: until those
 * waiting for it have had it, up to a bound. Sleeps. */
void cdx_ft_let_waiters(void);

/* cdx's control queue, for every work item that puts the hardware in line
 * with what Linux decided: the adapter's, the WireGuard steers', the restart
 * after an unproven deletion, a policer rewrite (cdx_flowtable_backend.c says
 * why). Unbound and high priority, without a rescuer. An item on it that
 * cannot have RTNL or the transaction by trying comes back after a while,
 * never at once: at nice -20 it would spin on the CPU of the holder it waits
 * for. Allocated first at cdx's load, destroyed last at its unload; each owner
 * cancels its own items before. */
extern struct workqueue_struct *cdx_ctl_wq;
int cdx_ctl_init(void);
void cdx_ctl_exit(void);

/* All operations below require a transaction unless explicitly stated.
 * Claim is exclusive. Release requires zero live directions, but CDX keeps any retired hardware
 * storage and its failure latch, which only CDX's own datapath restart clears.
 * Neither operation resets hardware.
 */
int cdx_ft_claim(void);
int cdx_ft_release(void);
/* A deletion could not be proven, and the classifier is out of the datapath,
 * or about to be, until CDX has settled it and restarted. */
bool cdx_ft_failed(void);
/* The classifier ports run past the classifier meanwhile: the datapath
 * forwards in software, for however long the restart waits. */
bool cdx_ft_bypassed(void);
/* How many times the datapath has restarted after a failure since CDX loaded. */
unsigned int cdx_ft_restarts(void);
/* How many classifier ports those restarts could not start again. The latch
 * stays clear -- the tables are settled -- and each port is named in the log:
 * a receive port starts again with its netdev, an offline port only with
 * CDX's reload or a reboot. */
unsigned int cdx_ft_resume_failures(void);
/* While the restart budget is spent, the milliseconds left of the window that
 * spent it; 0 while it would allow a restart, and at a limit of zero. */
unsigned int cdx_ft_restart_budget_ms(void);
/* Latch the failure for a root outside the unicast delete path -- a multicast
 * group's or an IPsec SA's -- that could not be provably unlinked and may
 * still forward in hardware. Refuses new entries and groups; stops the ports
 * and sends them past the classifier, so the datapath forwards in software;
 * settles the root once none walks the tables; and gives the classifier back,
 * retrying whatever it waits for for as long as it takes. Also what a failed
 * unicast delete latches, through cdx_ft_del(). */
void cdx_ft_fatal(void);
unsigned int cdx_ft_pending(void);
/* Everything unlinked through this backend or owed a barrier by CDX -- a
 * flow's key, a multicast group's old listener chain, an SA's entry -- is
 * proven out of the hardware's reach: no failure latched while the ports
 * still run, and nothing pending once the one barrier this issues for it has
 * completed. What must hold before hardware a port let go of -- a CEETM
 * channel, the DSCP map -- may serve another port. 0, or -EAGAIN to ask again
 * later. */
int cdx_ft_proven(void);

/* Nothing the adapter installed through this backend -- a flow direction, an
 * SA or a multicast group -- is in the hardware, live or unlinked and not yet
 * proven gone (cdx_ft_proven()). Takes the transaction itself, so it is for
 * CDX's own callers -- one that has to know the classifier is not reading
 * something while no adapter is registered to ask. */
bool cdx_ft_idle(void);

/* Admission also excludes network configuration. Call outside RTNL; begin
 * only tries RTNL and leaves the transaction held on failure. Balance each
 * successful begin with end before ending the transaction. Add requires RTNL.
 * Port checks during bind are provisional; admission rechecks under RTNL.
 */
int cdx_ft_admission_begin(void);
void cdx_ft_admission_end(void);
bool cdx_ft_port_supported(struct net_device *dev);

/* What a finished frame may be handed to: every device the above admits, plus
 * an open Wi-Fi VAP. Wider than cdx_ft_port_supported() and deliberately not a
 * replacement for it -- a VAP may receive a frame and may not originate one:
 * its ingress is bound passively and every flow from it is declined into the
 * software fast path. */
bool cdx_ft_egress_supported(struct net_device *dev);

/* ASK-DEBUG: why a flow was accepted or refused.
 *
 * A refusal is otherwise a single counter standing for two dozen distinct
 * conditions, which is enough to know that offload is not happening and not
 * enough to know why. Finding out has meant adding temporary printks, building,
 * and rebooting the board -- once per question.
 *
 * Off by default, because this prints per flow and a busy gateway admits a lot
 * of them. Off costs one test of a variable that is almost always cold, which
 * is why the refusal sites can carry it unconditionally. Turn it on at runtime,
 * without rebuilding or rebooting:
 *
 *   echo 1 > /sys/module/cdx/parameters/ask_debug
 *
 * The mask is deliberately not a single bool: the accept trace is useful on a
 * quiet bench and ruinous under load, and the two are wanted separately.
 *
 * meta-ask turns refusal tracing on at boot. It is the development image, and
 * the question it exists to answer is exactly this one. Product images keep
 * the default.
 */
#define ASK_DBG_REFUSE	0x1	/* every refusal, with the site that made it */
#define ASK_DBG_ACCEPT	0x2	/* every accepted flow */
#define ASK_DBG_DEVICE	0x4	/* device eligibility, per decision */

extern unsigned int cdx_ft_debug_mask;

#define ask_dbg(bit, fmt, ...)						\
	do {								\
		if (unlikely(cdx_ft_debug_mask & (bit)))			\
			pr_info("ASK-DEBUG: " fmt, ##__VA_ARGS__);	\
	} while (0)

/* The same for a site a sender can reach once a packet -- an offer made from
 * softirq -- where a trace of every one would flood the log the moment the
 * knob is on, as meta-ask has it from boot. */
#define ask_dbg_ratelimited(bit, fmt, ...)				\
	do {								\
		if (unlikely(cdx_ft_debug_mask & (bit)))			\
			pr_info_ratelimited("ASK-DEBUG: " fmt, ##__VA_ARGS__); \
	} while (0)

/* Wraps a refusal so that it names itself. Function and line rather than a
 * hand-written reason per site: there are two dozen of them, a string at each
 * would be one more thing to keep true, and the line is what a reader needs to
 * find the condition anyway. Evaluates its argument once and yields it, so it
 * substitutes directly into `return ask_refuse(-EOPNOTSUPP);`. */
#define ask_refuse(err)							\
	({								\
		int __ask_err = (err);					\
		ask_dbg(ASK_DBG_REFUSE, "%s:%d refused (%d)\n",		\
			__func__, __LINE__, __ask_err);			\
		__ask_err;						\
	})

/* stats names the slots this direction counts into and is never NULL; a
 * direction with no session, or whose session has no slot, passes one holding
 * NULLs. It is separate from the rule because it is a resource the adapter
 * attached rather than a property of the flow, and the rule is compared
 * bytewise against a stored one to decide whether anything changed. */
int cdx_ft_add(const struct cdx_ft_rule *rule,
	       const struct cdx_ft_stats_binding *stats,
	       struct cdx_ft_hw **result);
/* After cdx_ft_add() returned -ENOSPC, in the same transaction:
 * cdx_ft_full_bucket() records the refusing bucket and its count;
 * cdx_ft_full_unchanged() is true while no key has been unlinked from that
 * bucket since. */
void cdx_ft_full_bucket(struct cdx_ft_full *full);
bool cdx_ft_full_unchanged(const struct cdx_ft_full *full);

/* Install a bridged pair. Deleted, read and retired with cdx_ft_del(),
 * cdx_ft_stats() and the rest exactly as a flow direction is: the result is
 * the same kind of owner. */
int cdx_ft_l2_add(const struct cdx_ft_l2_rule *rule, struct cdx_ft_hw **result);
/* Interface-level byte counters live in a small fixed firmware area, four
 * timestamped records and the rest plain, shared with the ports' own records.
 * Allocation is therefore expected to fail, and failing is not fatal:
 * counters are observability and forwarding is the product, so a caller that
 * cannot have a slot must still install its flow. -ENOSPC says exactly that.
 * A slot outlives no adapter: free every one before unload.
 *
 * Freeing is the caller's release, not the record's return. An entry that
 * named the record and whose delete failed still holds it until a barrier, or
 * a stopped datapath, proves nothing walks that entry; the record goes back to
 * the pool then, and until then no device can be handed it.
 */
int cdx_ft_stats_alloc(enum cdx_ft_stats_kind kind, struct cdx_ft_stats_slot **slot);
void cdx_ft_stats_free(struct cdx_ft_stats_slot **slot);
/* How many freed slots such an entry still holds, and how many frees have had
 * to wait on one since CDX loaded. */
void cdx_ft_stats_retention(unsigned int *retained, u64 *deferred);
/* Reads the firmware's own record. Either pointer may be NULL to skip it; a
 * NULL slot reports zeroes, which is what a caller without one should show. */
void cdx_ft_stats_read(const struct cdx_ft_stats_slot *slot,
		       struct cdx_ft_stats *rx, struct cdx_ft_stats *tx);
/* Have dev_get_stats() fold the slot's record into the counters of the
 * init_net device with this index, so `ip -s link`, /proc/net/dev and every
 * other reader of rtnl_link_stats64 see the traffic the hardware forwarded on
 * that device's behalf. The overheads are what the firmware's byte count
 * includes per packet and the device's own counters would not -- the firmware
 * counts frames as they are on the wire, without the FCS -- and are subtracted
 * so the two contributions to one counter agree on units. A slot is published
 * to at most one device, and freeing it withdraws the publication. Withdrawing
 * it earlier needs no transaction -- only the allocator's own spinlock -- so a
 * netdev notifier may do it the moment the device goes; a NULL slot is
 * tolerated by both. */
void cdx_ft_stats_publish(struct cdx_ft_stats_slot *slot, int ifindex,
			  unsigned int rx_overhead, unsigned int tx_overhead);
void cdx_ft_stats_unpublish(struct cdx_ft_stats_slot *slot);
void cdx_ft_stats(struct cdx_ft_hw *hw, struct cdx_ft_counters *stats);
/* Always consumes *hw. -EAGAIN: unlinked storage awaits a barrier. -EIO:
 * unlink is unproven; CDX latches the failure (cdx_ft_fatal()) and takes the
 * classifier out of the datapath, which forwards in software, until it has
 * settled the key and restarted. Both errors require the adapter to stop
 * admission and start global recovery.
 */
int cdx_ft_del(struct cdx_ft_hw **hw);
/* cdx_ft_del() with its barrier left to cdx_ft_settle(), so retiring many keys
 * costs one host-command round trip rather than one each. Always consumes
 * *hw. 0: unlinked, its storage retained until a barrier proves it unreachable
 * -- counted by cdx_ft_pending() and cdx_ft_owed() until then. -EIO as for
 * cdx_ft_del(). The adapter settles what it unlinked by the end of the
 * retirement, a bounded number of unlinks later at most; whatever needs them
 * proven before that settles first. A failed settle is escalated as a failed
 * delete would be.
 * final, if given, receives the direction's counters as cdx_ft_stats() reads
 * them, taken once its entries are unlinked and before their storage goes:
 * everything counted up to the unlink is in it, and only a frame whose
 * classifier walk began before the unlink can be counted after it, which no
 * read short of the barrier would see. Zero where there was nothing to unlink.
 */
int cdx_ft_unlink(struct cdx_ft_hw **hw, struct cdx_ft_counters *final);
/* Unlinks cdx_ft_unlink() has left owed and no settle has failed. */
unsigned int cdx_ft_owed(void);
/* One barrier for every owed unlink. 0: nothing owed any more. -EAGAIN: it
 * failed, and *unproven owed unlinks are unproven retirements now, exactly as
 * a delete returning -EAGAIN leaves one.
 */
int cdx_ft_settle(unsigned int *unproven);
/* Retry retired storage; after a failure, drive CDX's restart on and make
 * sure no port walks the tables before anything retired goes. -EAGAIN means
 * retry later. Success does not say the failure has cleared: the restart that
 * clears it may complete here or later, and is reported through the egress
 * ops' restarted() either way. Never report software fallback ready before
 * this operation succeeds.
 */
int cdx_ft_recover(void);

/* Immutable per-load options; no transaction required. */
bool cdx_ft_observing(void);

#endif
