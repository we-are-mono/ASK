/* The WireGuard raw forward's use of the next hop is production code:
 * nf_flow_offload_ip_raw(), with every helper of its file it calls, and the
 * neighbour layer's inline helpers as the tree defines them
 * (neigh_ha_snapshot(), neigh_event_send()). The tuple lookup, the route,
 * the device, conntrack and the neighbour table and its state machine under
 * them are the simulated boundary.
 *
 * WireGuard forwards a tunnel's packet where it decrypted it, and for a flow
 * this path takes, it is the only one the flow's packets take: the stack's
 * output, which would tell the neighbour layer the next hop's entry is in
 * use, never sees them. An entry with no valid address gives the packet back
 * to the stack, whose output resolves it. A valid one the neighbour layer has
 * not confirmed (stale, delay, probe) is still sent to at its address, as the
 * stack's own output does, but only with the layer told (neigh_event_send()):
 * that marks the entry used and moves a stale one on to DELAY and PROBE,
 * which confirms its address or learns the new one. Untold, the entry stays
 * stale, and a next hop that changed its address unannounced is sent to at
 * the old one for as long as the flow lives.
 *
 * The table the raw path forwards by is production code too:
 * nf_flow_table_ingress(), over the device's ingress hook list as the tree
 * defines it. The raw path stands in for everything a packet received on the
 * WireGuard device meets before the flowtable's hook takes it: a generic XDP
 * program and tc run ahead of every netdev ingress hook
 * (__netif_receive_skb_core()), and so does a netdev chain of a lower
 * priority. While any of them is there, the device has no table to forward
 * by, and the packet takes the receive path that runs them. And
 * nf_flow_table_ingress_chains(), which tells cdx whether a netdev chain
 * runs on what a port receives, beside the flowtable's own hook.
 *
 * Run with "neigh", or "ingress" for the half compiled with RAW_INGRESS. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __be16;
typedef uint32_t __be32;

#define __force
#define __rcu
#define rcu_dereference(p) (p)
#define rcu_access_pointer(p) (p)
/* As the image's kernels are configured. */
#define CONFIG_NETFILTER_INGRESS 1
#define CONFIG_NET_XGRESS 1
#ifndef __always_inline
#define __always_inline inline __attribute__((__always_inline__))
#endif
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, val) ((x) = (val))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

#define ETH_ALEN 6
#define MAX_ADDR_LEN 32
#define IP_OFFSET 0x1FFF
enum flow_offload_tuple_dir { FLOW_OFFLOAD_DIR_ORIGINAL, FLOW_OFFLOAD_DIR_REPLY };
enum flow_offload_xmit_type {
	FLOW_OFFLOAD_XMIT_UNSPEC, FLOW_OFFLOAD_XMIT_NEIGH, FLOW_OFFLOAD_XMIT_XFRM,
	FLOW_OFFLOAD_XMIT_DIRECT, FLOW_OFFLOAD_XMIT_TC,
};
enum nf_flow_flags { NF_FLOW_SNAT, NF_FLOW_DNAT, NF_FLOW_CLOSING = 3 };
enum nf_flowtable_flags { NF_FLOWTABLE_HW_OFFLOAD = 0x1, NF_FLOWTABLE_COUNTER = 0x2 };

struct net { int id; };
/* neigh_event_send()'s frame to queue: the raw path has none. */
struct sk_buff;
struct nf_hook_state;
/* A generic XDP program, and a device's tcx entry: one exists while a
 * clsact or ingress qdisc, or a tcx program, is attached. */
struct bpf_prog { int unused; };
struct bpf_mprog_entry { int unused; };
struct nf_hook_entries;
struct net_device {
	int ifindex;
	unsigned char addr_len;
	unsigned char dev_addr[MAX_ADDR_LEN];
	struct bpf_prog __rcu *xdp_prog;
	struct bpf_mprog_entry __rcu *tcx_ingress;
	struct nf_hook_entries __rcu *nf_hooks_ingress;
};
struct dst_entry { struct net_device *dev; u32 cookie; };
struct rtable { struct dst_entry dst; __be32 rt_gw4; };
typedef struct { unsigned int sequence; } seqlock_t;
struct neighbour {
	struct net_device *dev;
	__be32 key;
	u8 nud_state;
	unsigned long used;
	seqlock_t ha_lock;
	unsigned char ha[MAX_ADDR_LEN];
};
/* The conntrack's counters, how often a reply marked it replied, and how
 * often a carried packet was put to its tracker and when the last was. */
struct nf_conn {
	u64 packets[2], bytes[2];
	unsigned int seen_reply, used;
	unsigned long used_at;
};
struct nf_flowtable { bool use_hw_handles, use_neigh; unsigned int flags; };
struct flow_offload_tuple {
	struct in_addr src_v4, dst_v4;
	__be16 src_port, dst_port;
	int iifidx;
	u8 l3proto, l4proto;
	u8 dir, xmit_type, encap_num;
	u16 mtu;
	struct { int lower_ifindex; } session, tunnel;
	struct dst_entry *dst_cache;
	u32 dst_cookie;
};
struct flow_offload_tuple_rhash { struct flow_offload_tuple tuple; };
struct flow_offload {
	struct flow_offload_tuple_rhash tuplehash[2];
	unsigned long flags;
	struct nf_conn *ct;
	unsigned int torn_down;
};

/* NUD_* as the tree defines them, and the raw path's own description of the
 * transmit. */
#include "flowtable_raw_neigh_types.inc"

/* What the route, conntrack and neighbour layers were asked for. */
static struct {
	unsigned int lookups, event_sends, refreshes;
	const struct net_device *egress_dev;
	struct neighbour *event_neigh;
	struct sk_buff *event_skb;
	u8 event_state;
} seen;

/* Now, a minute (at HZ 1000) after the entry was last used. */
#define NOW 300000UL
#define LAST_USED (NOW - 60000)
static unsigned long jiffies = NOW;

static struct net net;
static struct net_device wg = { .ifindex = 5 };
static struct net_device wan = {
	.ifindex = 4, .addr_len = ETH_ALEN, .dev_addr = { 0x02, 0, 0, 0, 0x04, 0x01 },
};
static struct rtable rt4 = { { &wan, 0x5eed }, 0 };
static struct neighbour neigh;
static struct nf_conn conntrack;
static struct flow_offload flow;

static inline bool test_bit(long nr, const unsigned long *addr)
{
	return *addr >> nr & 1;
}

static inline struct net *dev_net(const struct net_device *dev)
{
	return &net;
}

static inline bool xfrm_flowtable_enabled(struct net *in)
{
	return true;
}

/* The flow's original direction, for its own tuple only. */
static inline struct flow_offload_tuple_rhash *flow_offload_lookup(struct nf_flowtable *flow_table,
								    struct flow_offload_tuple *tuple)
{
	const struct flow_offload_tuple *key = &flow.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple;

	if (tuple->src_v4.s_addr != key->src_v4.s_addr || tuple->dst_v4.s_addr != key->dst_v4.s_addr ||
	    tuple->src_port != key->src_port || tuple->dst_port != key->dst_port ||
	    tuple->l3proto != key->l3proto || tuple->l4proto != key->l4proto ||
	    tuple->iifidx != key->iifidx)
		return NULL;
	return &flow.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL];
}

static inline void flow_offload_teardown(struct flow_offload *teardown)
{
	teardown->torn_down++;
}

static inline void flow_offload_refresh(struct nf_flowtable *flow_table,
					struct flow_offload *refresh, bool force)
{
	seen.refreshes++;
}

static inline struct dst_entry *dst_check(struct dst_entry *dst, u32 cookie)
{
	return cookie == dst->cookie ? dst : NULL;
}

static inline struct rtable *dst_rtable(const struct dst_entry *dst)
{
	return container_of(dst, struct rtable, dst);
}

static inline __be32 rt_nexthop(const struct rtable *rt, __be32 daddr)
{
	return rt->rt_gw4 ? rt->rt_gw4 : daddr;
}

/* The next hop's entry on the device, whatever its state; none is created. */
static inline struct neighbour *__ipv4_neigh_lookup_noref(struct net_device *dev, u32 key)
{
	seen.lookups++;
	return dev == neigh.dev && key == neigh.key ? &neigh : NULL;
}

static inline unsigned int read_seqbegin(const seqlock_t *lock)
{
	return lock->sequence;
}

static inline int read_seqretry(const seqlock_t *lock, unsigned int start)
{
	return lock->sequence != start;
}

static inline void ether_addr_copy(u8 *dst, const u8 *src)
{
	memcpy(dst, src, ETH_ALEN);
}

static inline bool ip_is_fragment(const struct iphdr *iph)
{
	return (iph->frag_off & htons(IP_MF | IP_OFFSET)) != 0;
}

static inline int ip_decrease_ttl(struct iphdr *iph)
{
	return --iph->ttl;
}

static inline void nf_ct_acct_update(struct nf_conn *ct, u32 dir, unsigned int bytes)
{
	ct->packets[dir]++;
	ct->bytes[dir] += bytes;
}

static inline void nf_flow_ct_seen_reply(struct nf_conn *ct)
{
	ct->seen_reply++;
}

static inline void __attribute__((unused)) nf_flow_ct_used(struct nf_conn *ct,
							   unsigned long when)
{
	ct->used++;
	ct->used_at = when;
}

/* The neighbour layer's state machine behind neigh_event_send(): a stale
 * entry moves on to DELAY, whose timer probes it unless it is confirmed
 * meanwhile, and one not valid starts resolving. */
static inline int __neigh_event_send(struct neighbour *n, struct sk_buff *skb,
				     const bool immediate_ok)
{
	seen.event_sends++;
	seen.event_neigh = n;
	seen.event_skb = skb;
	seen.event_state = n->nud_state;
	if (n->nud_state & (NUD_CONNECTED | NUD_DELAY | NUD_PROBE))
		return 0;
	if (n->nud_state & NUD_STALE) {
		n->nud_state = NUD_DELAY;
		return 0;
	}
	n->nud_state = NUD_INCOMPLETE;
	return 1;
}

static bool egress_ok(const struct net_device *dev)
{
	seen.egress_dev = dev;
	return true;
}

#ifdef RAW_INGRESS
/* What can sit on a device's netdev ingress hook list: an inet or ip
 * flowtable's hook, whose priv is the table, and a netdev chain's. */
static unsigned int nf_flow_offload_inet_hook(void *priv, struct sk_buff *skb,
					      const struct nf_hook_state *state)
{
	return 1;
}

static unsigned int nf_flow_offload_ip_hook(void *priv, struct sk_buff *skb,
					    const struct nf_hook_state *state)
{
	return 1;
}

static unsigned int netdev_chain(void *priv, struct sk_buff *skb,
				 const struct nf_hook_state *state)
{
	return 1;
}
#endif

#include "flowtable_raw_neigh_production.inc"

static const u8 zero[ETH_ALEN];
/* The address the entry held before it went stale: the next hop since
 * replaced, or not answering. */
static const u8 old_mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0x0a, 0x01 };
static const u8 next_hop_mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0x0b, 0x02 };

static const struct {
	const char *name;
	u8 nud;
	const u8 *ha;
} states[] = {
	/* The entries with no address to send to... */
	{ "NUD_NONE", NUD_NONE, zero },
	{ "NUD_INCOMPLETE", NUD_INCOMPLETE, zero },
	{ "NUD_FAILED", NUD_FAILED, zero },
	/* ...those with one the neighbour layer has to confirm again... */
	{ "NUD_STALE", NUD_STALE, old_mac },
	{ "NUD_DELAY", NUD_DELAY, old_mac },
	{ "NUD_PROBE", NUD_PROBE, old_mac },
	/* ...and those it has confirmed, or needs not. */
	{ "NUD_REACHABLE", NUD_REACHABLE, next_hop_mac },
	{ "NUD_PERMANENT", NUD_PERMANENT, next_hop_mac },
	{ "NUD_NOARP", NUD_NOARP, next_hop_mac },
};

static unsigned int failures;
static char context[96];

#define expect(condition, ...) do {						\
	if (!(condition)) {							\
		fprintf(stderr, "%s: ", context);				\
		fprintf(stderr, __VA_ARGS__);					\
		fputc('\n', stderr);						\
		failures++;							\
		return;								\
	}									\
} while (0)

static inline const char *mac(const u8 *addr)
{
	static char text[18];

	snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x",
		 addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
	return text;
}

static void forward(unsigned int s)
{
	struct nf_flowtable table = { false, false, NF_FLOWTABLE_COUNTER };
	struct nf_flow_raw_xmit xmit;
	struct {
		struct iphdr ip;
		struct udphdr udp;
		u8 payload[100];
	} packet = { 0 };
	unsigned int len = sizeof(packet);
	u8 before;
	int ret;

	snprintf(context, sizeof(context), "next hop's entry %s", states[s].name);
	memset(&seen, 0, sizeof(seen));
	memset(&xmit, 0, sizeof(xmit));
	memset(&neigh, 0, sizeof(neigh));
	neigh.dev = &wan;
	neigh.key = rt4.rt_gw4;
	neigh.nud_state = states[s].nud;
	neigh.used = LAST_USED;
	memcpy(neigh.ha, states[s].ha, ETH_ALEN);
	memset(&conntrack, 0, sizeof(conntrack));

	/* A packet out of the tunnel, from a host behind the peer to one
	 * beyond the routed next hop. */
	packet.ip.version = 4;
	packet.ip.ihl = 5;
	packet.ip.ttl = 64;
	packet.ip.protocol = IPPROTO_UDP;
	packet.ip.tot_len = htons(len);
	inet_pton(AF_INET, "10.0.0.2", &packet.ip.saddr);
	inet_pton(AF_INET, "198.51.100.16", &packet.ip.daddr);
	packet.udp.source = htons(40000);
	packet.udp.dest = htons(5201);

	/* Routed, not translated, not encapsulated. */
	memset(&flow, 0, sizeof(flow));
	flow.ct = &conntrack;
	flow.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple = (struct flow_offload_tuple){
		.src_v4.s_addr = packet.ip.saddr,
		.dst_v4.s_addr = packet.ip.daddr,
		.src_port = packet.udp.source,
		.dst_port = packet.udp.dest,
		.iifidx = wg.ifindex,
		.l3proto = AF_INET,
		.l4proto = IPPROTO_UDP,
		.dir = FLOW_OFFLOAD_DIR_ORIGINAL,
		.xmit_type = FLOW_OFFLOAD_XMIT_NEIGH,
		.mtu = 1500,
		.dst_cache = &rt4.dst,
		.dst_cookie = rt4.dst.cookie,
	};
	flow.tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple = (struct flow_offload_tuple){
		.src_v4.s_addr = packet.ip.daddr,
		.dst_v4.s_addr = packet.ip.saddr,
		.src_port = packet.udp.dest,
		.dst_port = packet.udp.source,
		.iifidx = wan.ifindex,
		.l3proto = AF_INET,
		.l4proto = IPPROTO_UDP,
		.dir = FLOW_OFFLOAD_DIR_REPLY,
		.xmit_type = FLOW_OFFLOAD_XMIT_NEIGH,
		.mtu = 1500,
	};
	before = packet.ip.ttl;

	ret = nf_flow_offload_ip_raw(&table, &wg, &packet.ip, len, egress_ok, &xmit);

	expect(!flow.torn_down, "the flow was torn down (%d)", ret);
	expect(seen.egress_dev == &wan, "the route's device was not offered to can_xmit()");
	expect(seen.lookups == 1, "the next hop's entry was looked up %u times", seen.lookups);
	if (!(states[s].nud & NUD_VALID)) {
		/* The stack's output resolves it, with the packet queued. */
		expect(ret == -EHOSTUNREACH, "the raw path answered %d, not -EHOSTUNREACH", ret);
		expect(packet.ip.ttl == before && !seen.refreshes && !xmit.dev,
		       "the packet was refused, but not untouched");
		expect(!conntrack.used, "a packet given back to the stack was put to the "
		       "conntrack's tracker, which the stack puts it to itself");
		expect(!seen.event_sends,
		       "resolution was started here (__neigh_event_send()) for a packet given "
		       "back to the stack, whose output starts it with the packet queued");
		return;
	}
	expect(ret == 0, "the raw path answered %d, not 0: an entry with a valid address "
	       "carries the packet, as the stack's own output does", ret);
	expect(xmit.dev == &wan, "the packet goes out on ifindex %d, not the route's device",
	       xmit.dev ? xmit.dev->ifindex : 0);
	expect(!memcmp(xmit.h_source, wan.dev_addr, ETH_ALEN),
	       "the packet goes out from %s, not the device's address", mac(xmit.h_source));
	expect(!memcmp(xmit.h_dest, states[s].ha, ETH_ALEN),
	       "the packet goes out to %s, not the entry's address", mac(xmit.h_dest));
	expect(packet.ip.ttl == before - 1 && seen.refreshes == 1,
	       "the forwarded packet's TTL or the flow's refresh is wrong");
	/* The packet goes around conntrack, which would have put it to the
	 * connection's tracker -- what assures a UDP stream -- so it is put
	 * there here, as carried now (A409). */
	expect(conntrack.used == 1 && conntrack.used_at == jiffies,
	       "the carried packet was put to the conntrack's tracker %u times, the last at "
	       "%lu, not once at %lu (nf_flow_ct_used())", conntrack.used, conntrack.used_at,
	       jiffies);
	if (states[s].nud & NUD_CONNECTED) {
		expect(!seen.event_sends,
		       "a confirmed entry was handed to the neighbour layer's state machine "
		       "(__neigh_event_send())");
		return;
	}
	/* Not confirmed: the neighbour layer is told, as the stack's output
	 * (neigh_resolve_output()) tells it through neigh_event_send(). */
	if (states[s].nud & NUD_STALE) {
		expect(seen.event_sends == 1,
		       "the stale entry was handed to the neighbour layer's state machine "
		       "(__neigh_event_send()) %u times, not once: it never moves on to DELAY and "
		       "PROBE, so its address %s is never confirmed again", seen.event_sends,
		       mac(xmit.h_dest));
		expect(seen.event_neigh == &neigh && seen.event_state == NUD_STALE,
		       "the neighbour layer was told about another entry");
		expect(!seen.event_skb,
		       "the neighbour layer was given a frame to queue, which the raw path "
		       "forwards itself");
		expect(neigh.nud_state == NUD_DELAY, "the entry was left in state %#x, not NUD_DELAY",
		       neigh.nud_state);
	}
	expect(neigh.used == jiffies,
	       "the packet went to %s, an address not confirmed, without telling the neighbour "
	       "layer the entry is in use (neigh_event_send()): its last use stays %lu jiffies old",
	       mac(xmit.h_dest), jiffies - neigh.used);
}

/* A SYN on a closing flow reopens its tuple. Conntrack has to see it after the
 * flow's hand-back, so the raw path tears the flow down and gives the packet
 * back to the stack untouched, as the hook does; a SYN on a live flow is
 * forwarded like any other packet. */
static void syn(bool closing)
{
	struct nf_flowtable table = { false, false, NF_FLOWTABLE_COUNTER };
	struct nf_flow_raw_xmit xmit;
	struct {
		struct iphdr ip;
		struct tcphdr tcp;
		u8 payload[40];
	} packet = { 0 };
	unsigned int len = sizeof(packet);
	int ret;

	snprintf(context, sizeof(context), "SYN on a %s flow", closing ? "closing" : "live");
	memset(&seen, 0, sizeof(seen));
	memset(&xmit, 0, sizeof(xmit));
	memset(&neigh, 0, sizeof(neigh));
	neigh.dev = &wan;
	neigh.key = rt4.rt_gw4;
	neigh.nud_state = NUD_REACHABLE;
	neigh.used = LAST_USED;
	memcpy(neigh.ha, next_hop_mac, ETH_ALEN);
	memset(&conntrack, 0, sizeof(conntrack));

	packet.ip.version = 4;
	packet.ip.ihl = 5;
	packet.ip.ttl = 64;
	packet.ip.protocol = IPPROTO_TCP;
	packet.ip.tot_len = htons(len);
	inet_pton(AF_INET, "10.0.0.2", &packet.ip.saddr);
	inet_pton(AF_INET, "198.51.100.16", &packet.ip.daddr);
	packet.tcp.source = htons(40000);
	packet.tcp.dest = htons(5201);
	packet.tcp.doff = 5;
	packet.tcp.syn = 1;

	memset(&flow, 0, sizeof(flow));
	flow.ct = &conntrack;
	flow.flags = closing ? 1UL << NF_FLOW_CLOSING : 0;
	flow.tuplehash[FLOW_OFFLOAD_DIR_ORIGINAL].tuple = (struct flow_offload_tuple){
		.src_v4.s_addr = packet.ip.saddr,
		.dst_v4.s_addr = packet.ip.daddr,
		.src_port = packet.tcp.source,
		.dst_port = packet.tcp.dest,
		.iifidx = wg.ifindex,
		.l3proto = AF_INET,
		.l4proto = IPPROTO_TCP,
		.dir = FLOW_OFFLOAD_DIR_ORIGINAL,
		.xmit_type = FLOW_OFFLOAD_XMIT_NEIGH,
		.mtu = 1500,
		.dst_cache = &rt4.dst,
		.dst_cookie = rt4.dst.cookie,
	};
	flow.tuplehash[FLOW_OFFLOAD_DIR_REPLY].tuple = (struct flow_offload_tuple){
		.src_v4.s_addr = packet.ip.daddr,
		.dst_v4.s_addr = packet.ip.saddr,
		.src_port = packet.tcp.dest,
		.dst_port = packet.tcp.source,
		.iifidx = wan.ifindex,
		.l3proto = AF_INET,
		.l4proto = IPPROTO_TCP,
		.dir = FLOW_OFFLOAD_DIR_REPLY,
		.xmit_type = FLOW_OFFLOAD_XMIT_NEIGH,
		.mtu = 1500,
	};

	ret = nf_flow_offload_ip_raw(&table, &wg, &packet.ip, len, egress_ok, &xmit);
#ifdef HAVE_FLOW_CLOSING
	if (closing) {
		expect(ret == -ECONNRESET && flow.torn_down == 1,
		       "the raw path answered %d and tore the flow down %u times, not -ECONNRESET "
		       "once", ret, flow.torn_down);
		expect(!xmit.dev && packet.ip.ttl == 64 && !seen.refreshes,
		       "the SYN was refused, but not untouched");
		return;
	}
#endif
	expect(ret == 0 && !flow.torn_down, "the raw path answered %d, torn down %u times",
	       ret, flow.torn_down);
	expect(xmit.dev == &wan && packet.ip.ttl == 63, "the SYN was not forwarded");
}

#ifdef RAW_INGRESS
static struct nf_flowtable inet_table, ip_table, other_table;
static unsigned int lists;

/* `n` hooks on a device's ingress list, in priority order as the netfilter
 * core builds it, or none at all for a negative `n`: free it when done. */
static struct nf_hook_entries *hooks(int n, const struct nf_hook_entry *entry)
{
	struct nf_hook_entries *e;

	if (n < 0)
		return NULL;
	e = calloc(1, sizeof(*e) + n * sizeof(e->hooks[0]));
	if (!e)
		abort();
	e->num_hook_entries = n;
	if (n)
		memcpy(e->hooks, entry, n * sizeof(e->hooks[0]));
	return e;
}

/* nf_flow_table_ingress() of the WireGuard device with those hooks; `want`
 * is the table it should forward by. */
static void table(const char *what, int n, const struct nf_hook_entry *entry,
		  const struct nf_flowtable *want)
{
	const struct nf_flowtable *got;

	lists++;
	snprintf(context, sizeof(context), "%s", what);
	wg.nf_hooks_ingress = hooks(n, entry);
	got = nf_flow_table_ingress(&wg);
	free(wg.nf_hooks_ingress);
	wg.nf_hooks_ingress = NULL;
	if (want)
		expect(got == want, "no table, or another, to forward by: %p, not %p",
		       (const void *)got, (const void *)want);
	else
		expect(!got, "a table to forward by, past what runs ahead of its hook in "
		       "software, which the raw path skips");
}

/* nf_flow_table_ingress_chains() of a port with those hooks: whether a
 * netdev chain, anything but a flowtable's hook, runs on what it receives. */
static void chains(const char *what, int n, const struct nf_hook_entry *entry, bool want)
{
	bool got;

	lists++;
	snprintf(context, sizeof(context), "%s", what);
	wan.nf_hooks_ingress = hooks(n, entry);
	got = nf_flow_table_ingress_chains(&wan);
	free(wan.nf_hooks_ingress);
	wan.nf_hooks_ingress = NULL;
	expect(got == want, want ? "the chain was not seen, which a steered datagram "
	       "would then skip" : "a flowtable's own hook was taken for a chain");
}

static void ingress(void)
{
	const struct nf_hook_entry inet = { nf_flow_offload_inet_hook, &inet_table };
	const struct nf_hook_entry ip = { nf_flow_offload_ip_hook, &ip_table };
	const struct nf_hook_entry other = { nf_flow_offload_inet_hook, &other_table };
	const struct nf_hook_entry chain = { netdev_chain, NULL };
	struct bpf_mprog_entry tcx;
	struct bpf_prog xdp;

	/* The port the peer's datagrams arrive on: ASK's flowtable lists it,
	 * so its hook is always there, and only a chain beside it counts,
	 * wherever it sits. */
	chains("no ingress hook list on the port", -1, NULL, false);
	chains("an empty ingress hook list on the port", 0, NULL, false);
	chains("flowtables' hooks alone on the port", 3,
	       (const struct nf_hook_entry[]){ inet, ip, other }, false);
	chains("a netdev chain ahead of the port's flowtable", 2,
	       (const struct nf_hook_entry[]){ chain, inet }, true);
	chains("a netdev chain behind the port's flowtable", 2,
	       (const struct nf_hook_entry[]){ inet, chain }, true);
	chains("a netdev chain alone on the port", 1, &chain, true);

	table("no ingress hook list", -1, NULL, NULL);
	table("an empty ingress hook list", 0, NULL, NULL);

	/* The table whose hook comes first, of either flowtable family; what
	 * follows its hook meets only what the table gives back. */
	table("an inet flowtable's hook alone", 1, &inet, &inet_table);
	table("an ip flowtable's hook alone", 1, &ip, &ip_table);
	table("a flowtable's hook ahead of a netdev chain and another table", 3,
	      (const struct nf_hook_entry[]){ inet, chain, other }, &inet_table);

	/* A netdev chain of a lower priority runs first, on every packet. */
	table("a netdev chain ahead of the flowtable's hook", 2,
	      (const struct nf_hook_entry[]){ chain, inet }, NULL);

	/* What runs ahead of every netdev hook: a generic XDP program, and tc
	 * -- a tcx program, or a clsact or ingress qdisc and its filters. */
	wg.xdp_prog = &xdp;
	table("a generic XDP program on the device", 1, &inet, NULL);
	wg.xdp_prog = NULL;
	wg.tcx_ingress = &tcx;
	table("tc on the device's ingress", 1, &inet, NULL);
	wg.tcx_ingress = NULL;
	table("the XDP program and tc gone again", 1, &inet, &inet_table);
}
#endif

int main(int argc, char **argv)
{
	unsigned int cases = sizeof(states) / sizeof(states[0]);

#ifdef RAW_INGRESS
	if (argc == 2 && !strcmp(argv[1], "ingress")) {
		ingress();
		if (failures) {
			fprintf(stderr, "%u of %u ingress lists went wrong\n", failures, lists);
			return 1;
		}
		printf("%u ingress lists, a table only where nothing runs ahead of its hook, "
		       "each chain seen\n", lists);
		return 0;
	}
#endif
	if (argc != 2 || strcmp(argv[1], "neigh"))
		return 2;
	inet_pton(AF_INET, "203.0.113.1", &rt4.rt_gw4);
	for (unsigned int s = 0; s < cases; s++)
		forward(s);
	syn(false);
	syn(true);
	if (failures) {
		fprintf(stderr, "%u of %u raw forwards went wrong\n", failures, cases + 2);
		return 1;
	}
	printf("%u raw forwards, each unconfirmed next hop told to the neighbour layer\n", cases);
	return 0;
}
