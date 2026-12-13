// SPDX-License-Identifier: GPL-2.0-or-later
/* What the router's own hooks make of the outer packets an offload sends, and
 * takes in, in its place.
 */
#include "ask_flowtable_internal.h"
#include <net/netfilter/nf_conntrack_helper.h>
#include <net/netfilter/nf_conntrack_timeout.h>

/* ---- the outer packets an offload sends for the router ---------------------
 *
 * Two offloads build a packet the router itself would send: cdx seals a
 * WireGuard tunnel's upload where it lies and puts the outer IPv4/UDP packet
 * straight on a port (cdx_wg.c), and the classifier inserts a 6o4 or 4o6
 * tunnel's outer header and sends the result (cdx_flowtable_hw.c). In
 * software each of those packets is the router's own -- send4() and
 * iptunnel_xmit() hand it to ip_local_out() -- and crosses the output and
 * postrouting hooks, where a rule can drop, count, mark, translate or
 * reroute it. The offloads cross neither. So they are allowed only while
 * every rule there would let every such packet through untouched.
 *
 * That is judged from the rulesets, as routed multicast judges whether they
 * could tell its streams apart: nf_xt_port_dependent() and
 * nft_port_dependent() walk x_tables and nf_tables at output and postrouting
 * for a local stream -- addresses, protocol, ports, devices and mark known,
 * length, payload and ECN bits not -- and answer 0 only when every path
 * accepts with no effect at all. Each packet is a later one of the outer
 * connection: conntrack's entry for it is looked up, and its state, status
 * and mark are what the walk reads, while the NAT chains, which only a
 * connection's first packet meets, are not asked. An entry that translates
 * -- a masquerade or SNAT that chose another address or port when the first
 * packet met it -- or one with a helper keeps the offload off whatever the
 * rules say, and so does none at all: the packet that would create one is a
 * first packet, which the NAT chains would see. A netfilter BPF program at
 * either hook keeps it off as well, since nothing reads one.
 *
 * Counters are not effects here, as they are not for the multicast walk:
 * a counter that also sees the offloaded packets is not a condition of their
 * being sent, and the offloaded ones are simply not counted there. A rule
 * that reports them -- a log statement, nftrace, LOG, NFLOG, TRACE -- could
 * act, as the offloaded packets go unreported, here as for the multicast
 * walk's later copies. Netdev egress chains and tc on the port are
 * the offloads' own concern (cdx_wg_can_tx(), the tc sample), as are bridge
 * hooks on a tunnel's way out (ft_bridge_egress_filtered()). What else is
 * registered at either hook untyped -- conntrack's and defragmentation's,
 * which a later packet of an entry meets to no effect, but also IPVS's
 * (ip_vs_local_request4() and the like) and a security module's -- is
 * neither walked nor refused: the offload takes it that the router runs no
 * virtual server and no labelled networking.
 *
 * The same offloads take the other way's outer packets in the router's
 * place. A WireGuard peer's datagrams arrive on the port, and in software
 * cross prerouting and input on their way to WireGuard's socket; cdx steers
 * them from the port straight to WireGuard (cdx_wg.c). A 6o4 or 4o6 tunnel's
 * arrive on the device below it, and cross prerouting and input on their way
 * to the tunnel; the classifier strips their outer header and forwards what
 * they carry. A rule at either hook -- a firewall confining who may reach the
 * router, a policy blocking one peer, a limit -- applies to every one of them
 * in software, and none offloaded. So the same walks are asked of an input
 * stream: prerouting and input, on the device the packets arrive on, no
 * output, as later packets of the same outer conntrack entry, the other way
 * round when the router opened it -- `ct state established,related accept`
 * reads as it does for the packets themselves, so an ordinary firewall that
 * accepts what the router's own traffic opened lets the offload stand. The
 * conntrack entry, NAT chains and BPF programs are read as for the output
 * side, at prerouting and input. Netdev ingress chains and tc where the
 * packets arrive are the offloads' own concern, as on the way out
 * (cdx_wg_rx_tc(), the tc sample). What else is registered at prerouting or
 * input untyped -- IPVS's ip_vs_remote_request4(), a security module's -- is
 * neither walked nor refused, as at output.
 *
 * An answer holds for the ruleset it was judged under: nftables' commit
 * counter, x_tables' change count and the four hook lists (struct
 * cdx_wg_ruleset), all read before the walk and again after it, a change in
 * between being no answer at all, and so is one read while an x_tables table
 * is being replaced, its change count odd. Such a walk is tried again, up to
 * FT_OUTER_TRIES times, since a commit that lands in it -- an fw4 reload, a
 * set element a resolver adds -- need not touch the outer packets at all.
 * The conntrack entry and the devices are not in it, so an answer is also
 * given again once it is HZ old.
 */
#define FT_OUTER_REJUDGE	HZ
#define FT_OUTER_TRIES		4

/* An outer packet: the family and protocol of its header (IPPROTO_UDP for
 * WireGuard, IPPROTO_IPV6 or IPPROTO_IPIP for a tunnel), its addresses, a
 * UDP one's ports, the mark it carries, and its devices. One the router
 * sends is sent from `in` -- the tunnel's device, which postrouting sees as
 * the input -- and leaves by `out`; one it receives (`input`) arrives on
 * `in`, and has no `out`. */
struct ft_outer {
	u8 family;
	u8 proto;
	bool input;
	union nf_inet_addr saddr;
	union nf_inet_addr daddr;
	__be16 sport;
	__be16 dport;
	u32 mark;
	const struct net_device *in;
	const struct net_device *out;
};

/* The ruleset in force for the family, as cdx_wg_ruleset_read() reads the
 * IPv4 one. */
static void ft_outer_ruleset(u8 family, struct cdx_wg_ruleset *rs)
{
	struct nf_hook_entries __rcu *const *hooks =
		family == AF_INET6 ? init_net.nf.hooks_ipv6 : init_net.nf.hooks_ipv4;

#if IS_ENABLED(CONFIG_NF_TABLES)
	rs->nft_seq = smp_load_acquire(&init_net.nft.base_seq);
#else
	rs->nft_seq = 0;
#endif
	rs->xt_seq = nf_xt_seq(&init_net);
	rs->pre_hooks = rcu_access_pointer(hooks[NF_INET_PRE_ROUTING]);
	rs->in_hooks = rcu_access_pointer(hooks[NF_INET_LOCAL_IN]);
	rs->out_hooks = rcu_access_pointer(hooks[NF_INET_LOCAL_OUT]);
	rs->post_hooks = rcu_access_pointer(hooks[NF_INET_POST_ROUTING]);
}

/* Whether a netfilter BPF program runs at the family's output or postrouting
 * hook -- or, for an `input` packet, at its prerouting or input one -- as
 * ft_mr_bpf_hooked() asks of the forwarding ones: nothing reads one, and
 * nothing reports one attached. Under RCU. */
static bool ft_outer_bpf_hooked(u8 family, bool input)
{
	static const u8 ways[2][2] = {
		{ NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING },
		{ NF_INET_PRE_ROUTING, NF_INET_LOCAL_IN },
	};
	const u8 *hooks = ways[input];
	const struct nf_hook_entries *e;
	struct nf_hook_ops **ops;
	unsigned int i, j;

	for (i = 0; i < ARRAY_SIZE(ways[0]); i++) {
		if (family == AF_INET6)
			e = rcu_dereference(init_net.nf.hooks_ipv6[hooks[i]]);
		else
			e = rcu_dereference(init_net.nf.hooks_ipv4[hooks[i]]);
		if (!e)
			continue;
		ops = nf_hook_entries_get_hook_ops(e);
		for (j = 0; j < e->num_hook_entries; j++)
			if (ops[j]->hook_ops_type == NF_HOOK_OP_BPF)
				return true;
	}
	return false;
}

/* An entry's timeout as its next packet would set it: a UDP entry's by
 * whether it was answered (udp_packet()), and a 6o4 or 4o6 tunnel's -- IPv6
 * or IPv4 carried in IP, which conntrack has no protocol of its own for --
 * the generic one (generic_packet()), a timeout policy's first in its place. */
static void ft_outer_refresh(struct nf_conn *ct)
{
	unsigned int *timeouts = nf_ct_timeout_lookup(ct);
	struct net *net = nf_ct_net(ct);

	if (nf_ct_protonum(ct) != IPPROTO_UDP) {
		nf_ct_refresh(ct, timeouts ? timeouts[0] : nf_generic_pernet(net)->timeout);
		return;
	}
	if (!timeouts)
		timeouts = nf_udp_pernet(net)->timeouts;
	nf_ct_refresh(ct, timeouts[test_bit(IPS_SEEN_REPLY_BIT, &ct->status) ?
				   UDP_CT_REPLIED : UDP_CT_UNREPLIED]);
}

/* The entry the outer packets are later ones of, into *ct: 0, or -ENOENT when
 * there is none, or 1 for one that translates or has a helper, any of which
 * keeps the offload off -- none only until the router's next packet in
 * software makes one, which is why it is told apart. With `refresh`, the
 * entry's timeout is pushed out as the offloaded packets would have pushed
 * it: they never reach conntrack, and those that do -- WireGuard's own, a
 * tunnel's in software -- can be minutes apart, past a UDP entry's three
 * minutes or the generic ten. Under RCU. */
static int ft_outer_conntrack(const struct ft_outer *o, bool refresh,
			      struct nft_probe_conntrack *ct)
{
	struct nf_conntrack_tuple tuple = {};
	struct nf_conntrack_tuple_hash *h;
	struct nf_conn_help *help;
	enum ip_conntrack_info info;
	struct nf_conn *entry;
	int rc = 1;

	tuple.src.l3num = o->family;
	tuple.src.u3 = o->saddr;
	tuple.dst.u3 = o->daddr;
	tuple.dst.protonum = o->proto;
	tuple.dst.dir = IP_CT_DIR_ORIGINAL;
	if (o->proto == IPPROTO_UDP) {
		tuple.src.u.udp.port = o->sport;
		tuple.dst.u.udp.port = o->dport;
	}
	h = nf_conntrack_find_get(&init_net, &nf_ct_zone_dflt, &tuple);
	if (!h)
		return -ENOENT;
	entry = nf_ct_tuplehash_to_ctrack(h);
	help = nfct_help(entry);
	if ((READ_ONCE(entry->status) & IPS_NAT_MASK) ||
	    (help && rcu_dereference(help->helper)))
		goto out;
	/* What nf_conntrack_in() gives a later packet of the entry. */
	if (NF_CT_DIRECTION(h) == IP_CT_DIR_REPLY)
		info = IP_CT_ESTABLISHED_REPLY;
	else if (test_bit(IPS_SEEN_REPLY_BIT, &entry->status))
		info = IP_CT_ESTABLISHED;
	else if (test_bit(IPS_EXPECTED_BIT, &entry->status))
		info = IP_CT_RELATED;
	else
		info = IP_CT_NEW;
	*ct = (struct nft_probe_conntrack){
		.state = NF_CT_STATE_BIT(info),
		.status = READ_ONCE(entry->status),
		.mark = READ_ONCE(entry->mark),
		.dir = NF_CT_DIRECTION(h),
	};
	if (refresh)
		ft_outer_refresh(entry);
	rc = 0;
out:
	nf_ct_put(entry);
	return rc;
}

/* One try of ft_outer_judge()'s, -EAGAIN for a ruleset that moved under it. */
static int ft_outer_walk(const struct ft_outer *o, bool refresh,
			 struct cdx_wg_ruleset *rs)
{
	const struct net_device *out[] = { o->out };
	struct nft_probe_conntrack ct;
	struct nft_port_probe probe = {
		.family = o->family == AF_INET6 ? NFPROTO_IPV6 : NFPROTO_IPV4,
		.saddr = o->saddr,
		.daddr = o->daddr,
		.in = o->in,
		/* What it arrives on is all an input packet's walk reads. */
		.out = o->input ? NULL : out,
		.nout = o->input ? 0 : 1,
		.local = true,
		.input = o->input,
		.l4proto = o->proto,
		.sport = o->sport,
		.dport = o->dport,
		.mark = o->mark,
		.ct = &ct,
	};
	struct cdx_wg_ruleset after;
	int rc;

	RCU_LOCKDEP_WARN(!rcu_read_lock_held(), "outer packet judged outside RCU");
	ft_outer_ruleset(o->family, rs);
	if (ft_outer_bpf_hooked(o->family, o->input))
		return 1;
	rc = ft_outer_conntrack(o, refresh, &ct);
	if (rc)
		return rc;
	/* x_tables first, as the multicast walk asks: the cheaper walk. */
	rc = nf_xt_port_dependent(&init_net, &probe);
	if (!rc)
		rc = nft_port_dependent(&init_net, &probe);
	/* The walks' reads before the second, as read_seqcount_retry() orders
	 * them: an x_tables change begun under them moves its count. */
	smp_rmb();
	ft_outer_ruleset(o->family, &after);
	if (!cdx_wg_ruleset_eq(rs, &after))
		return -EAGAIN;
	return rc;
}

/* Whether the router's output and postrouting hooks -- for an input packet,
 * its prerouting and input ones -- let every packet of `o` through untouched:
 * 0 when they do, 1 when they may not, negative when it could not be told --
 * -ENOENT for no conntrack entry, -EAGAIN for a ruleset that moved during
 * every one of FT_OUTER_TRIES walks -- which callers take as 1. *rs is the
 * ruleset judged. Under RCU. */
static int ft_outer_judge(const struct ft_outer *o, bool refresh,
			  struct cdx_wg_ruleset *rs)
{
	unsigned int tries;
	int rc = -EAGAIN;

	for (tries = 0; tries < FT_OUTER_TRIES && rc == -EAGAIN; tries++)
		rc = ft_outer_walk(o, refresh && !tries, rs);
	return rc;
}

/* ---- WireGuard ---------------------------------------------------------------
 *
 * cdx notes each outer header its seal asks about (cdx_wg_may_send()), and
 * each peer's its steers and steer queues ask about (cdx_wg_may_receive()),
 * and seals, steers and takes a steered datagram past the port's own receive
 * only on an answer from here: a sent header judged at output and
 * postrouting, from the device out of the port, a received one at prerouting
 * and input, on the port. While a WireGuard device is registered, this worker
 * looks at every slot each FT_WG_OUTER_INTERVAL: a header noted since is
 * judged, one whose answer is HZ old or whose ruleset moved is judged again,
 * one no frame has asked about for FT_WG_OUTER_IDLE since it was noted is
 * freed, and so is one whose device is not registered any more. A frame
 * declined for want of an answer under the ruleset in force -- a header
 * noted, a commit -- has cdx call ft_wg_outer_kick() (cdx_wg_outer_judge_on()),
 * as does a steer that cannot have one, so the frames a commit declines are
 * those of a walk, not of an interval. A steer's worker that finds no answer
 * standing for its tuple -- every new tuple -- has it judged in its own pass
 * instead (ft_wg_outer_judge_now()), and installs on that answer; and a
 * frame, sealed or steered, whose answer stands no more, or is half its age,
 * has its header judged there and then, so that an answer in use never waits
 * on this worker, which a saturating download makes share its CPU with the
 * portal's poll, even on cdx's control queue (cdx_ctl_wq). cdx
 * keeps any judge's answer only while the ruleset it was judged under is in
 * force (cdx_wg_outer_store()). An answer for an outer pair with no conntrack
 * entry yet holds the header off but is not kept: the router's packets in
 * software make the entry, and the next pass judges it. Once no device is
 * registered, or at unload, cdx forgets every header, which keeps the seal
 * and the steers off all of them until a pass judges again.
 *
 * Each answer this worker gives again pushes the outer conntrack entry out if
 * a frame asked about the header since its answer before: frames that went
 * past the hooks under it, which the entry never saw; so does each a frame
 * has judged. The asks before a header's first answer were all declined, and
 * went through the hooks, and conntrack, in software; a steer's own asks
 * carry no packet at all, and the answers given to them push nothing.
 */
#define FT_WG_OUTER_INTERVAL	(HZ / 4)
#define FT_WG_OUTER_IDLE	(10 * HZ)

static void ft_wg_outer_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(ft_wg_outer_work, ft_wg_outer_fn);

/* What each slot was last judged as, by this worker alone. */
static struct ft_wg_outer_seen {
	struct cdx_wg_outer outer;
	struct cdx_wg_ruleset rs;
	unsigned long judged;
	bool valid;
} ft_wg_outer_seen[CDX_WG_OUTERS];

/* Answers given -- by this worker, to a steer's own question and to a frame's,
 * sealed or steered -- and of them those that kept a header's frames off the
 * seal or the steer; headers freed. For /proc. */
atomic64_t ft_wg_outer_judged = ATOMIC64_INIT(0), ft_wg_outer_held = ATOMIC64_INIT(0);
u64 ft_wg_outer_freed;

static bool ft_wg_outer_same(const struct cdx_wg_outer *a, const struct cdx_wg_outer *b)
{
	return a->wg == b->wg && a->port == b->port && a->saddr == b->saddr &&
	       a->daddr == b->daddr && a->sport == b->sport &&
	       a->dport == b->dport && a->mark == b->mark && a->rx == b->rx;
}

/* The outer packets header `o` stands for: a peer's arrive on the port for
 * the device; the router's own leave by it from the device. */
static void ft_wg_outer_of(const struct cdx_wg_outer *o, struct ft_outer *outer)
{
	*outer = (struct ft_outer){
		.family = AF_INET,
		.proto = IPPROTO_UDP,
		.input = o->rx,
		.saddr.ip = o->saddr,
		.daddr.ip = o->daddr,
		.sport = o->sport,
		.dport = o->dport,
		.mark = o->mark,
		.in = o->rx ? o->port : o->wg,
		.out = o->rx ? NULL : o->port,
	};
}

/* An answer given, one that keeps its header's frames off or not. */
static void ft_wg_outer_counted(int rc)
{
	atomic64_inc(&ft_wg_outer_judged);
	if (rc)
		atomic64_inc(&ft_wg_outer_held);
}

/* Header `o` judged here and now, as this worker would judge it, for cdx: a
 * steer whose worker found no answer standing -- every new tuple's case
 * (cdx_wg_steer_hooks()); waiting for this worker's pass and the steers' tick
 * that its answer kicks cost a tunnel's first steer some two seconds under a
 * saturating download. And a frame, sealed or steered, whose answer stands no
 * more or is half its age (cdx_wg_outer_rejudge()): under such a load this
 * worker's passes started up to 3.2 s late on the shared unbound queue and
 * 2.2 s late on cdx's control queue, while an answer lasts three. With
 * `refresh`, the outer conntrack entry is pushed out, as the frames that went
 * past the hooks would have pushed it; a steer's question carries no packet
 * and pushes nothing. Under RCU, from
 * process context with cdx's control mutex held or from softirq; the walks
 * are both made for either (nft_port_dependent(), nf_xt_port_dependent()),
 * and this does not sleep. */
static int ft_wg_outer_judge_now(const struct cdx_wg_outer *o, bool refresh,
				 struct cdx_wg_ruleset *rs)
{
	struct ft_outer outer;
	int rc;

	RCU_LOCKDEP_WARN(!rcu_read_lock_held(), "outer header judged outside RCU");
	ft_wg_outer_of(o, &outer);
	rc = ft_outer_judge(&outer, refresh, rs);
	if (rc != -EAGAIN)
		ft_wg_outer_counted(rc);
	return rc;
}

static void ft_wg_outer_fn(struct work_struct *work)
{
	unsigned int i;

	if (!READ_ONCE(ft_wg_registered)) {
		/* Kicked again when one is (ft_wg_outer_kick()). */
		cdx_wg_outer_forget();
		memset(ft_wg_outer_seen, 0, sizeof(ft_wg_outer_seen));
		return;
	}
	for (i = 0; i < CDX_WG_OUTERS; i++) {
		struct ft_wg_outer_seen *seen = &ft_wg_outer_seen[i];
		struct cdx_wg_ruleset now, rs;
		struct cdx_wg_outer o;
		unsigned long used = 0, walked = 0;
		bool judge = false, again = false;
		int live, rc = 0;

		rcu_read_lock();
		live = cdx_wg_outer_get(i, &o, &used);
		if (live > 0) {
			cdx_wg_ruleset_read(&now);
			again = seen->valid && ft_wg_outer_same(&seen->outer, &o);
			judge = !again || !cdx_wg_ruleset_eq(&seen->rs, &now) ||
				!time_before(jiffies, seen->judged + FT_OUTER_REJUDGE);
		}
		if (judge) {
			struct ft_outer outer;

			ft_wg_outer_of(&o, &outer);
			/* When the walk reads the facts: the answer's age runs
			 * from here, not from its store, which a starved worker
			 * can make seconds later (cdx_wg_outer_set()). */
			walked = jiffies;
			/* Frames asked since the answer before this one. */
			rc = ft_outer_judge(&outer, again && time_after(used, seen->judged),
					    &rs);
		}
		rcu_read_unlock();
		/* A walk can take a while: one slot's at a time. */
		cond_resched();

		if (live < 0 || (live > 0 && time_after(jiffies, used + FT_WG_OUTER_IDLE))) {
			cdx_wg_outer_free(i, &o);
			seen->valid = false;
			ft_wg_outer_freed++;
			continue;
		}
		if (!live) {
			seen->valid = false;
			continue;
		}
		if (!judge)
			continue;
		/* A ruleset that moved under every walk: the frames are declined
		 * by it already, and the next pass judges the new one. */
		if (rc == -EAGAIN) {
			seen->valid = false;
			continue;
		}
		cdx_wg_outer_set(i, &o, &rs, !rc, walked);
		*seen = (struct ft_wg_outer_seen){
			.outer = o, .rs = rs, .judged = walked, .valid = rc != -ENOENT,
		};
		ft_wg_outer_counted(rc);
	}
	queue_delayed_work(cdx_ctl_wq, &ft_wg_outer_work, FT_WG_OUTER_INTERVAL);
}

/* A WireGuard device was registered: a pass now, and from there on while one
 * is; or a seal declined a frame for want of an answer. Any context. */
void ft_wg_outer_kick(void)
{
	mod_delayed_work(cdx_ctl_wq, &ft_wg_outer_work, 0);
}

/* Load, once a WireGuard device can register: cdx asks for a pass from here
 * on (ft_wg_outer_kick()), and its steers for a header judged at once
 * (ft_wg_outer_judge_now()). Every failure past this point unwinds through
 * ft_outer_exit(). */
void ft_outer_init(void)
{
	cdx_wg_outer_judge_on(ft_wg_outer_kick, ft_wg_outer_judge_now);
}

/* ---- tunnels -----------------------------------------------------------------
 *
 * The outer header a 6o4 or 4o6 direction's insert writes is the tunnel
 * device's, the same for every flow through it, and the hardware sends the
 * result past output and postrouting for as long as the entry is installed.
 * The outer header a direction's strip removes is the remote's, the same for
 * every flow through the tunnel too, and the hardware takes the packets it
 * arrives on past prerouting and input. So admission asks of the tunnel
 * (ft_parse()), each way the direction carries it -- and of an insert, the
 * way its tunnel's strip carries it too, since nothing offers that strip again
 * while the insert stands -- and the recheck of an
 * installed direction asks again (ft_entry_bounded()), on every offer and
 * counter pass: a rule that comes to act on the outer packets retires the
 * direction within a pass, and until then the hardware sends, or takes in,
 * past it. The answer for a tunnel is kept, each way, for
 * FT_TUNNEL_OUTER_SLOTS of them at a time, while its ruleset stands and for
 * at most FT_OUTER_REJUDGE, so that a table of flows through one tunnel costs
 * one walk a second each way. An answer for no conntrack entry is not kept:
 * the router's next packet in software makes one, and the offer that follows
 * is judged afresh.
 *
 * The outer entry is generic to conntrack -- ten minutes, unless a policy
 * says otherwise -- and the hardware's packets never reach it: each counter
 * pass that finds a direction's packets, inserted or stripped, pushes it out,
 * as they would have (ft_tunnel_outer_used()), once a FT_OUTER_REJUDGE per
 * tunnel. Without that, ten minutes into a tunnel whose packets all go by
 * the hardware the entry would go, and the next pass retire every direction
 * through it -- a one-way download's too, by its idle insert's recheck.
 *
 * A commit under every one of FT_OUTER_TRIES walks leaves the question open:
 * admission refuses, and the recheck keeps an installed direction for that
 * pass if the tunnel's last answer cleared it within FT_TUNNEL_OUTER_KEEP, so
 * that a stream of unrelated commits retires nothing, but one that never
 * lets a walk finish does, in the end.
 */
#define FT_TUNNEL_OUTER_SLOTS	8
#define FT_TUNNEL_OUTER_KEEP	(5 * HZ)

static struct ft_tunnel_outer {
	u8 family;
	u8 proto;
	/* The packets the strip takes in, not those the insert sends. */
	bool input;
	union nf_inet_addr local;
	union nf_inet_addr remote;
	int ifindex;
	int lower_ifindex;
	struct cdx_wg_ruleset rs;
	unsigned long judged;
	unsigned long refreshed;
	bool clear;
	bool valid;
} ft_tunnel_outers[FT_TUNNEL_OUTER_SLOTS];
static unsigned int ft_tunnel_outer_next;
static DEFINE_MUTEX(ft_tunnel_outer_lock);

/* Directions refused, and installed ones retired, because the router's own
 * hooks could act on their tunnel's outer packets. */
u64 ft_outer_refused;
atomic64_t ft_outer_invalidations = ATOMIC64_INIT(0);

static bool ft_tunnel_outer_is(const struct ft_tunnel_outer *c,
			       const struct cdx_ft_tunnel *t, bool input)
{
	return c->valid && c->input == input &&
	       c->family == t->family && c->proto == t->proto &&
	       nf_inet_addr_cmp(&c->local, &t->local) &&
	       nf_inet_addr_cmp(&c->remote, &t->remote) &&
	       c->ifindex == t->ifindex && c->lower_ifindex == t->lower_ifindex;
}

/* The kept answer for `tunnel`'s packets one way, or NULL.
 * ft_tunnel_outer_lock held. */
static struct ft_tunnel_outer *ft_tunnel_outer_find(const struct cdx_ft_tunnel *tunnel,
						    bool input)
{
	unsigned int i;

	lockdep_assert_held(&ft_tunnel_outer_lock);
	for (i = 0; i < FT_TUNNEL_OUTER_SLOTS; i++)
		if (ft_tunnel_outer_is(&ft_tunnel_outers[i], tunnel, input))
			return &ft_tunnel_outers[i];
	return NULL;
}

/* The outer packets `tunnel` inserts, from the tunnel's local address to its
 * remote; or with `input`, those it strips, the other way. */
static void ft_tunnel_outer_of(const struct cdx_ft_tunnel *tunnel, bool input,
			       struct ft_outer *o)
{
	*o = (struct ft_outer){
		.family = tunnel->family,
		.proto = tunnel->proto,
		.input = input,
		.saddr = input ? tunnel->remote : tunnel->local,
		.daddr = input ? tunnel->local : tunnel->remote,
	};
}

/* ft_tunnel_outer_clear() and ft_tunnel_received_clear(): the outer packets
 * one way, with the devices they cross: sent from the tunnel device out of
 * the one below it, or arriving on the one below it. */
static bool ft_tunnel_outer_judged(const struct cdx_ft_tunnel *tunnel, bool input,
				   bool installed)
{
	struct ft_tunnel_outer *c;
	struct cdx_wg_ruleset now, rs;
	struct ft_outer o;
	bool clear;
	int rc;

	might_sleep();
	if (!tunnel->present)
		return true;
	ft_tunnel_outer_of(tunnel, input, &o);
	mutex_lock(&ft_tunnel_outer_lock);
	rcu_read_lock();
	ft_outer_ruleset(tunnel->family, &now);
	c = ft_tunnel_outer_find(tunnel, input);
	if (c && cdx_wg_ruleset_eq(&c->rs, &now) &&
	    time_before(jiffies, c->judged + FT_OUTER_REJUDGE)) {
		clear = c->clear;
		goto out;
	}
	/* Compared, never followed past this section: either may be on its way
	 * out, and an answer for a device that went is never asked for. */
	if (input) {
		o.in = dev_get_by_index_rcu(&init_net, tunnel->lower_ifindex);
		rc = o.in ? ft_outer_judge(&o, false, &rs) : 1;
	} else {
		o.in = dev_get_by_index_rcu(&init_net, tunnel->ifindex);
		o.out = dev_get_by_index_rcu(&init_net, tunnel->lower_ifindex);
		rc = o.in && o.out ? ft_outer_judge(&o, false, &rs) : 1;
	}
	clear = !rc;
	if (rc == -EAGAIN) {
		clear = installed && c && c->clear &&
			time_before(jiffies, c->judged + FT_TUNNEL_OUTER_KEEP);
		goto out;
	}
	/* Kept only for the ruleset it holds under, and never for an entry
	 * not there yet. */
	if (rc == -ENOENT)
		goto out;
	if (!c) {
		c = &ft_tunnel_outers[ft_tunnel_outer_next++ % FT_TUNNEL_OUTER_SLOTS];
		*c = (struct ft_tunnel_outer){
			.family = tunnel->family,
			.proto = tunnel->proto,
			.input = input,
			.local = tunnel->local,
			.remote = tunnel->remote,
			.ifindex = tunnel->ifindex,
			.lower_ifindex = tunnel->lower_ifindex,
			/* Due now: jiffies starts five minutes short of
			 * wrapping, so a zero would hold it off until then. */
			.refreshed = jiffies - FT_OUTER_REJUDGE,
			.valid = true,
		};
	}
	c->rs = rs;
	c->judged = jiffies;
	c->clear = clear;
out:
	rcu_read_unlock();
	mutex_unlock(&ft_tunnel_outer_lock);
	return clear;
}

/* Whether the outer packets `tunnel` inserts would pass the router's output
 * and postrouting hooks untouched, as a direction through it carries them in
 * hardware: asked by admission, and with `installed` by the recheck of a
 * direction the hardware carries, which a ruleset that moved under every walk
 * leaves installed while the tunnel's last answer cleared it within
 * FT_TUNNEL_OUTER_KEEP. Process context; sleeps. */
bool ft_tunnel_outer_clear(const struct cdx_ft_tunnel *tunnel, bool installed)
{
	return ft_tunnel_outer_judged(tunnel, false, installed);
}

/* Whether the outer packets `tunnel` strips would pass the router's
 * prerouting and input hooks untouched, as a direction through it takes them
 * in in hardware: asked as ft_tunnel_outer_clear() is. */
bool ft_tunnel_received_clear(const struct cdx_ft_tunnel *tunnel, bool installed)
{
	return ft_tunnel_outer_judged(tunnel, true, installed);
}

/* A counter pass found packets of a direction through `tunnel`: its outer
 * conntrack entry's timeout pushed out, as they would have pushed it in
 * software, at most once a FT_OUTER_REJUDGE while an answer for the tunnel
 * is kept, either way: inserted or stripped, they are the one entry's.
 * Process context; sleeps. */
void ft_tunnel_outer_used(const struct cdx_ft_tunnel *tunnel)
{
	struct nft_probe_conntrack ct;
	struct ft_tunnel_outer *c;
	struct ft_outer o;

	might_sleep();
	if (!tunnel->present)
		return;
	ft_tunnel_outer_of(tunnel, false, &o);
	mutex_lock(&ft_tunnel_outer_lock);
	c = ft_tunnel_outer_find(tunnel, false) ?: ft_tunnel_outer_find(tunnel, true);
	if (!c || !time_before(jiffies, c->refreshed + FT_OUTER_REJUDGE)) {
		rcu_read_lock();
		ft_outer_conntrack(&o, true, &ct);
		rcu_read_unlock();
		if (c)
			c->refreshed = jiffies;
	}
	mutex_unlock(&ft_tunnel_outer_lock);
}

/* Unload: no pass from here on, nothing kept, and cdx keeps the seal off every
 * header -- it outlives this module. Asking for a pass or a judgement stops
 * first: cdx's seal and steers would call into this text. */
void ft_outer_exit(void)
{
	cdx_wg_outer_judge_on(NULL, NULL);
	disable_delayed_work_sync(&ft_wg_outer_work);
	cdx_wg_outer_forget();
	mutex_lock(&ft_tunnel_outer_lock);
	memset(ft_tunnel_outers, 0, sizeof(ft_tunnel_outers));
	mutex_unlock(&ft_tunnel_outer_lock);
}
