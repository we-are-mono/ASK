/* Host harness for the flowtable adapter's judgement of the outer packets an
 * offload sends for the router (flowtable_outer_hooks.py): all of
 * ask_flowtable_outer.c, over stand-ins for the two rulesets' walks (patch
 * 148), conntrack's table, the IPv4 and IPv6 hook lists, cdx's outer header
 * slots and the work queue. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t __be32;
typedef uint16_t __be16;

#define HZ			100
#define IS_ENABLED(option)	(option)
#define CONFIG_NF_TABLES	1
#define BIT(n)			(1UL << (n))
#define ARRAY_SIZE(a)		(sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v)	(*(volatile __typeof__(x) *)&(x) = (v))
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_rmb()		__atomic_thread_fence(__ATOMIC_ACQUIRE)
#define rcu_access_pointer(p)	(p)
#define rcu_dereference(p)	(p)
#define __rcu
#define time_before(a, b)	((long)((a) - (b)) < 0)
#define time_after(a, b)	time_before(b, a)
#define test_bit(nr, addr)	(!!(*(addr) & (1UL << (nr))))

static unsigned long jiffies = 100000;

static int rcu_depth;
static bool rcu_read_lock_held(void) { return rcu_depth > 0; }
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }
#define RCU_LOCKDEP_WARN(c, s)	assert(!(c))
static void might_sleep(void) { assert(!rcu_depth); }
/* With `resched_wait`, the worker sits that long in the cond_resched() after
 * a walk, as an unbound worker a saturating download starves does. */
static unsigned long resched_wait;
static unsigned int xt_calls, nft_calls, resched_calls;
static void cond_resched(void)
{
	assert(!rcu_depth);
	if (nft_calls != resched_calls)
		jiffies += resched_wait;
	resched_calls = nft_calls;
}

struct mutex { bool held; };
#define DEFINE_MUTEX(name)	struct mutex name = { false }
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held = true; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held = false; }
#define lockdep_assert_held(m)	assert((m)->held)

typedef struct { long long counter; } atomic64_t;
#define ATOMIC64_INIT(v)	{ (v) }
static void atomic64_inc(atomic64_t *v) { v->counter++; }
static long long atomic64_read(const atomic64_t *v) { return v->counter; }

/* ---- the hooks and the rulesets' generations ------------------------------ */

enum { AF_INET = 2, AF_INET6 = 10 };
enum { NFPROTO_IPV4 = 2, NFPROTO_IPV6 = 10 };
enum { IPPROTO_IPIP = 4, IPPROTO_UDP = 17, IPPROTO_IPV6 = 41 };
enum { NF_INET_PRE_ROUTING, NF_INET_LOCAL_IN, NF_INET_FORWARD, NF_INET_LOCAL_OUT,
       NF_INET_POST_ROUTING, NF_INET_NUMHOOKS };
enum nf_hook_ops_type { NF_HOOK_OP_UNDEFINED, NF_HOOK_OP_NF_TABLES, NF_HOOK_OP_BPF,
			NF_HOOK_OP_XTABLES, NF_HOOK_OP_NAT };

struct nf_hook_ops { enum nf_hook_ops_type hook_ops_type; };
struct nf_hook_entries {
	u16 num_hook_entries;
	struct nf_hook_ops *ops[4];
};
static struct nf_hook_ops **nf_hook_entries_get_hook_ops(const struct nf_hook_entries *e)
{
	return (struct nf_hook_ops **)e->ops;
}

static struct net {
	struct { unsigned int base_seq; } nft;
	struct {
		struct nf_hook_entries *hooks_ipv4[NF_INET_NUMHOOKS];
		struct nf_hook_entries *hooks_ipv6[NF_INET_NUMHOOKS];
	} nf;
	unsigned int xt_seq;
	unsigned int udp_timeouts[2];
	unsigned int generic_timeout;
} init_net;
static unsigned int nf_xt_seq(const struct net *net) { return net->xt_seq; }

union nf_inet_addr {
	u32 all[4];
	__be32 ip;
	__be32 ip6[4];
};
static bool nf_inet_addr_cmp(const union nf_inet_addr *a, const union nf_inet_addr *b)
{
	return !memcmp(a, b, sizeof(*a));
}

struct net_device { int ifindex; char name[16]; };
static struct net_device *devices[8];
static struct net_device *dev_get_by_index_rcu(struct net *net, int ifindex)
{
	unsigned int i;

	assert(rcu_depth);
	for (i = 0; i < ARRAY_SIZE(devices); i++)
		if (devices[i] && devices[i]->ifindex == ifindex)
			return devices[i];
	return NULL;
}

/* struct nft_probe_conntrack and struct nft_port_probe from patch 148; the
 * outer header slots' declarations from cdx_wg.h. */
#include "flowtable_outer_hooks_types.inc"

/* ---- the walks ----------------------------------------------------------- */

static struct nft_port_probe last_probe;
static struct nft_probe_conntrack last_ct;
static const struct net_device *last_out;
/* nf_tables' answer for the router's own packets, and for those it receives. */
static int xt_answer, nft_answer, nft_answer_input;
/* What a commit under the walk moves: 1 the nftables counter, 2 x_tables',
 * 3 the postrouting hook list, 4 the input one; for the next moves_times
 * walks. */
static int moves_during;
static unsigned int moves_times;
#define MOVES_ALWAYS		1000000u
static struct nf_hook_entries moved_list;

static int nf_xt_port_dependent(struct net *net, const struct nft_port_probe *probe)
{
	assert(rcu_depth && net == &init_net);
	xt_calls++;
	last_probe = *probe;
	last_ct = *probe->ct;
	/* An input packet's walk reads no output. */
	assert(probe->input ? !probe->nout && !probe->out : probe->nout == 1);
	last_out = probe->nout ? probe->out[0] : NULL;
	return xt_answer;
}
static int nft_port_dependent(struct net *net, const struct nft_port_probe *probe)
{
	assert(rcu_depth && net == &init_net);
	nft_calls++;
	if (moves_times) {
		moves_times--;
		switch (moves_during) {
		case 1: init_net.nft.base_seq++; break;
		/* A table replaced: the count moved by two, odd while it was. */
		case 2: init_net.xt_seq += 2; break;
		case 3:
			init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] =
				init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] == &moved_list ?
				NULL : &moved_list;
			break;
		case 4:
			init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] =
				init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] == &moved_list ?
				NULL : &moved_list;
			break;
		}
	}
	return probe->input ? nft_answer_input : nft_answer;
}

/* ---- conntrack ----------------------------------------------------------- */

enum ip_conntrack_info { IP_CT_ESTABLISHED, IP_CT_RELATED, IP_CT_NEW,
			 IP_CT_IS_REPLY, IP_CT_ESTABLISHED_REPLY = IP_CT_ESTABLISHED + IP_CT_IS_REPLY };
#define NF_CT_STATE_BIT(ctinfo)	(1 << ((ctinfo) % IP_CT_IS_REPLY + 1))
enum { IP_CT_DIR_ORIGINAL, IP_CT_DIR_REPLY };
enum { IPS_EXPECTED_BIT, IPS_SEEN_REPLY_BIT, IPS_ASSURED_BIT, IPS_CONFIRMED_BIT,
       IPS_SRC_NAT_BIT, IPS_DST_NAT_BIT };
#define IPS_SEEN_REPLY		(1 << IPS_SEEN_REPLY_BIT)
#define IPS_EXPECTED		(1 << IPS_EXPECTED_BIT)
#define IPS_ASSURED		(1 << IPS_ASSURED_BIT)
#define IPS_CONFIRMED		(1 << IPS_CONFIRMED_BIT)
#define IPS_SRC_NAT		(1 << IPS_SRC_NAT_BIT)
#define IPS_DST_NAT		(1 << IPS_DST_NAT_BIT)
#define IPS_NAT_MASK		(IPS_DST_NAT | IPS_SRC_NAT)
enum { UDP_CT_UNREPLIED, UDP_CT_REPLIED };

struct nf_conntrack_tuple {
	struct {
		union nf_inet_addr u3;
		union { struct { __be16 port; } udp; } u;
		u16 l3num;
	} src;
	struct {
		union nf_inet_addr u3;
		union { struct { __be16 port; } udp; } u;
		u8 protonum;
		u8 dir;
	} dst;
};
struct nf_conntrack_tuple_hash { int dir; };
struct nf_conn_help { const void *helper; };
struct nf_conn {
	struct nf_conntrack_tuple_hash hash;
	unsigned long status;
	u32 mark;
	struct nf_conn_help help;
	bool has_help;
	unsigned int *timeout_policy;
	unsigned int refreshed;
	unsigned int refreshes;
	u8 protonum;
	int refs;
};
struct nf_conntrack_zone { int id; };
static const struct nf_conntrack_zone nf_ct_zone_dflt;

static struct nf_conn entry;
static bool entry_present;
static struct nf_conntrack_tuple last_tuple;
static unsigned int lookups;

static struct nf_conntrack_tuple_hash *nf_conntrack_find_get(struct net *net,
		const struct nf_conntrack_zone *zone, const struct nf_conntrack_tuple *tuple)
{
	assert(rcu_depth && zone == &nf_ct_zone_dflt);
	lookups++;
	last_tuple = *tuple;
	if (!entry_present)
		return NULL;
	entry.refs++;
	return &entry.hash;
}
static struct nf_conn *nf_ct_tuplehash_to_ctrack(const struct nf_conntrack_tuple_hash *h)
{
	return (struct nf_conn *)h;
}
#define NF_CT_DIRECTION(h)	((h)->dir)
static void nf_ct_put(struct nf_conn *ct) { assert(ct->refs > 0); ct->refs--; }
static struct nf_conn_help *nfct_help(const struct nf_conn *ct)
{
	return ct->has_help ? (struct nf_conn_help *)&ct->help : NULL;
}
static unsigned int *nf_ct_timeout_lookup(const struct nf_conn *ct) { return ct->timeout_policy; }
static struct net *nf_ct_net(const struct nf_conn *ct) { return &init_net; }
static struct { unsigned int *timeouts; } udp_pernet = { init_net.udp_timeouts };
static __typeof__(udp_pernet) *nf_udp_pernet(struct net *net) { return &udp_pernet; }
struct nf_generic_net { unsigned int timeout; };
static struct nf_generic_net *nf_generic_pernet(struct net *net)
{
	return (struct nf_generic_net *)&net->generic_timeout;
}
static u8 nf_ct_protonum(const struct nf_conn *ct) { return ct->protonum; }
static void nf_ct_refresh(struct nf_conn *ct, u32 extra)
{
	ct->refreshed = extra;
	ct->refreshes++;
}

/* ---- cdx's slots and the work queue --------------------------------------- */

struct delayed_work { int queued; unsigned long delay; bool disabled; };
struct work_struct { int unused; };
#define DECLARE_DELAYED_WORK(name, fn)	struct delayed_work name = { 0, 0, false }
/* cdx's control queue, the only one the worker may go on. */
static int cdx_ctl_wq_storage;
#define cdx_ctl_wq (&cdx_ctl_wq_storage)
static bool queue_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
	assert(wq == cdx_ctl_wq);
	if (w->disabled)
		return false;
	w->queued++;
	w->delay = delay;
	return true;
}
static bool mod_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
	return queue_delayed_work(wq, w, delay);
}
static bool disable_delayed_work_sync(struct delayed_work *w)
{
	w->disabled = true;
	return true;
}

unsigned int ft_wg_registered;

static struct {
	struct cdx_wg_outer outer;
	int live;
	unsigned long used;
	unsigned int sets;
	struct cdx_wg_ruleset rs;
	bool clear;
	bool freed;
	unsigned long walked;
} slot[CDX_WG_OUTERS];
static unsigned int forgets;

static int cdx_wg_outer_get(unsigned int i, struct cdx_wg_outer *outer, unsigned long *used)
{
	assert(rcu_depth);
	*outer = slot[i].outer;
	*used = slot[i].used;
	return slot[i].live;
}
static void cdx_wg_outer_set(unsigned int i, const struct cdx_wg_outer *outer,
			     const struct cdx_wg_ruleset *rs, bool clear,
			     unsigned long walked)
{
	assert(!rcu_depth && !memcmp(outer, &slot[i].outer, sizeof(*outer)));
	assert(!time_before(jiffies, walked));
	slot[i].sets++;
	slot[i].rs = *rs;
	slot[i].clear = clear;
	slot[i].walked = walked;
}
static void cdx_wg_outer_free(unsigned int i, const struct cdx_wg_outer *outer)
{
	assert(!rcu_depth && !memcmp(outer, &slot[i].outer, sizeof(*outer)));
	slot[i].freed = true;
	slot[i].live = 0;
}
static void cdx_wg_outer_forget(void) { forgets++; }
/* What cdx's seal calls when it declines for want of an answer, what its
 * steers call to have a header judged at once, and whether the work could
 * still be queued when they were taken away. */
static void (*judge_on)(void);
static int (*judge_now)(const struct cdx_wg_outer *o, bool refresh, struct cdx_wg_ruleset *rs);
static bool judge_off_before_disable;
static void cdx_wg_outer_judge_on(void (*pass)(void),
				  int (*judge)(const struct cdx_wg_outer *o, bool refresh,
					       struct cdx_wg_ruleset *rs));

/* struct cdx_ft_tunnel, as cdx_flowtable_backend.h has it, the fields read. */
struct cdx_ft_tunnel {
	union nf_inet_addr local;
	union nf_inet_addr remote;
	int ifindex;
	int lower_ifindex;
	u8 family;
	u8 proto;
	bool present;
};

/* ---- the file -------------------------------------------------------------- */

#include "flowtable_outer_hooks_production.inc"

static void cdx_wg_outer_judge_on(void (*pass)(void),
				  int (*judge)(const struct cdx_wg_outer *o, bool refresh,
					       struct cdx_wg_ruleset *rs))
{
	assert(!pass == !judge);
	if (!pass)
		judge_off_before_disable = !ft_wg_outer_work.disabled;
	judge_on = pass;
	judge_now = judge;
}

/* ---- cases ------------------------------------------------------------------- */

static struct net_device wg0 = { 7, "wg0" }, wan = { 2, "eth4" }, sit0 = { 9, "sit0" };

static void reset_walks(void)
{
	xt_calls = nft_calls = lookups = 0;
	xt_answer = nft_answer = nft_answer_input = 0;
	moves_during = 0;
	moves_times = 0;
	memset(&last_probe, 0, sizeof(last_probe));
}

static int judge_udp(bool refresh)
{
	const struct ft_outer o = {
		.family = AF_INET, .proto = IPPROTO_UDP,
		.saddr.ip = 0x0100a8c0, .daddr.ip = 0x09006433,
		.sport = 0x3fca, .dport = 0x40ca, .mark = 0x42,
		.in = &wg0, .out = &wan,
	};
	struct cdx_wg_ruleset rs;
	int rc;

	rcu_read_lock();
	rc = ft_outer_judge(&o, refresh, &rs);
	rcu_read_unlock();
	return rc;
}

/* The WireGuard peer's packets, as a steer takes them in: from its address
 * and port to the router's listen port, on the WAN port, unmarked. */
static int judge_peer(bool refresh)
{
	const struct ft_outer o = {
		.family = AF_INET, .proto = IPPROTO_UDP, .input = true,
		.saddr.ip = 0x09006433, .daddr.ip = 0x0100a8c0,
		.sport = 0x40ca, .dport = 0x3fca,
		.in = &wan,
	};
	struct cdx_wg_ruleset rs;
	int rc;

	rcu_read_lock();
	rc = ft_outer_judge(&o, refresh, &rs);
	rcu_read_unlock();
	return rc;
}

static struct nf_hook_ops bpf_ops = { NF_HOOK_OP_BPF }, nft_ops = { NF_HOOK_OP_NF_TABLES };
static struct nf_hook_entries bpf_list = { 1, { &bpf_ops } }, nft_list = { 1, { &nft_ops } };

static void judging(void)
{
	unsigned int policy[2] = { 11, 222 };

	init_net.udp_timeouts[UDP_CT_UNREPLIED] = 30 * HZ;
	init_net.udp_timeouts[UDP_CT_REPLIED] = 180 * HZ;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &nft_list;

	/* No conntrack entry for the outer pair: the packet that makes one is
	 * a first packet, which the NAT chains see. Kept off, unwalked, and
	 * told apart: the router's next packet in software makes the entry. */
	reset_walks();
	entry_present = false;
	assert(judge_udp(false) == -ENOENT && lookups == 1 && !xt_calls && !nft_calls);
	assert(last_tuple.src.l3num == AF_INET && last_tuple.dst.protonum == IPPROTO_UDP &&
	       last_tuple.src.u3.ip == 0x0100a8c0 && last_tuple.dst.u3.ip == 0x09006433 &&
	       last_tuple.src.u.udp.port == 0x3fca && last_tuple.dst.u.udp.port == 0x40ca &&
	       last_tuple.dst.dir == IP_CT_DIR_ORIGINAL);

	/* One the router opened and the peer answered: walked as a later packet
	 * of it, established, with its status and mark. */
	reset_walks();
	entry_present = true;
	entry = (struct nf_conn){ .hash = { IP_CT_DIR_ORIGINAL },
				  .status = IPS_SEEN_REPLY | IPS_ASSURED | IPS_CONFIRMED,
				  .mark = 0x77, .protonum = IPPROTO_UDP };
	assert(judge_udp(false) == 0 && xt_calls == 1 && nft_calls == 1 && !entry.refs);
	assert(last_probe.local && last_probe.family == NFPROTO_IPV4 &&
	       last_probe.l4proto == IPPROTO_UDP && last_probe.sport == 0x3fca &&
	       last_probe.dport == 0x40ca && last_probe.mark == 0x42 &&
	       last_probe.in == &wg0 && last_probe.nout == 1 && last_out == &wan &&
	       last_probe.saddr.ip == 0x0100a8c0 && last_probe.daddr.ip == 0x09006433 &&
	       !last_probe.bridged && !last_probe.pre_in);
	assert(last_ct.state == NF_CT_STATE_BIT(IP_CT_ESTABLISHED) &&
	       last_ct.dir == IP_CT_DIR_ORIGINAL && last_ct.mark == 0x77 &&
	       last_ct.status == (IPS_SEEN_REPLY | IPS_ASSURED | IPS_CONFIRMED));
	assert(!entry.refreshed);
	/* One the peer opened: the router's packets are its replies. */
	entry.hash.dir = IP_CT_DIR_REPLY;
	entry.status = IPS_CONFIRMED;
	assert(judge_udp(false) == 0 && last_ct.dir == IP_CT_DIR_REPLY &&
	       last_ct.state == NF_CT_STATE_BIT(IP_CT_ESTABLISHED_REPLY));
	/* Not answered yet: new; from an expectation: related. */
	entry.hash.dir = IP_CT_DIR_ORIGINAL;
	assert(judge_udp(false) == 0 && last_ct.state == NF_CT_STATE_BIT(IP_CT_NEW));
	entry.status |= IPS_EXPECTED;
	assert(judge_udp(false) == 0 && last_ct.state == NF_CT_STATE_BIT(IP_CT_RELATED));
	entry.status = IPS_SEEN_REPLY | IPS_CONFIRMED;

	/* An entry its first packet translated -- a masquerade that chose
	 * another address or port -- or one with a helper: kept off, whatever
	 * the rules say, and unwalked. */
	reset_walks();
	entry.status |= IPS_SRC_NAT;
	assert(judge_udp(false) == 1 && !xt_calls && !entry.refs);
	entry.status &= ~IPS_SRC_NAT;
	entry.status |= IPS_DST_NAT;
	assert(judge_udp(false) == 1 && !xt_calls);
	entry.status &= ~IPS_DST_NAT;
	entry.has_help = true;
	entry.help.helper = NULL;
	assert(judge_udp(false) == 0);
	entry.help.helper = &entry;
	assert(judge_udp(false) == 1);
	entry.has_help = false;

	/* Either walk finding a rule that could act on it keeps it off;
	 * x_tables is asked first. */
	reset_walks();
	xt_answer = 1;
	assert(judge_udp(false) == 1 && xt_calls == 1 && !nft_calls);
	xt_answer = -E2BIG;
	assert(judge_udp(false) == -E2BIG && !nft_calls);
	reset_walks();
	nft_answer = 1;
	assert(judge_udp(false) == 1 && nft_calls == 1);

	/* A netfilter BPF program at output or postrouting: nothing reads it. */
	reset_walks();
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &bpf_list;
	assert(judge_udp(false) == 1 && !lookups && !xt_calls);
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &bpf_list;
	assert(judge_udp(false) == 1);
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &nft_list;
	/* One at the forwarding hooks is not on this packet's way. */
	init_net.nf.hooks_ipv4[NF_INET_FORWARD] = &bpf_list;
	assert(judge_udp(false) == 0);
	/* Nor is one of the other family. */
	init_net.nf.hooks_ipv6[NF_INET_LOCAL_OUT] = &bpf_list;
	assert(judge_udp(false) == 0);
	init_net.nf.hooks_ipv6[NF_INET_LOCAL_OUT] = NULL;

	/* A ruleset that moves under a walk is no answer: the walk is tried
	 * again -- a commit that lands in it, an fw4 reload or a set element
	 * added, need not touch the outer packets -- and only one that moves
	 * under every one of FT_OUTER_TRIES walks leaves the question open. */
	for (moves_during = 1; moves_during <= 3; moves_during++) {
		xt_answer = nft_answer = 0;
		nft_calls = 0;
		moves_times = 1;
		assert(judge_udp(false) == 0 && nft_calls == 2);
		nft_calls = 0;
		moves_times = FT_OUTER_TRIES - 1;
		assert(judge_udp(false) == 0 && nft_calls == FT_OUTER_TRIES);
		nft_calls = 0;
		moves_times = MOVES_ALWAYS;
		assert(judge_udp(false) == -EAGAIN && nft_calls == FT_OUTER_TRIES);
		init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &nft_list;
	}
	/* So is every walk while an x_tables table is being replaced, its
	 * change count odd from the replacement's publication until the old
	 * table's readers are gone: the walk may read either (A552). Once the
	 * count is even again, the walk answers. */
	moves_during = 0;
	moves_times = 0;
	nft_calls = 0;
	init_net.xt_seq++;
	assert(judge_udp(false) == -EAGAIN && nft_calls == FT_OUTER_TRIES);
	init_net.xt_seq++;
	assert(judge_udp(false) == 0);
	/* A rule found on the walk that finishes is the answer. */
	moves_during = 1;
	moves_times = 2;
	nft_answer = 1;
	assert(judge_udp(false) == 1);
	reset_walks();
	/* The entry is pushed out once however many walks it takes. */
	entry.refreshes = 0;
	moves_during = 1;
	moves_times = 2;
	assert(judge_udp(true) == 0 && entry.refreshes == 1);
	reset_walks();

	/* Pushing a UDP entry's timeout out, as the packets it no longer sees
	 * would: the replied timeout, the unreplied one, a policy's own. */
	assert(judge_udp(true) == 0 && entry.refreshed == 180 * HZ);
	entry.status = IPS_CONFIRMED;
	assert(judge_udp(true) == 0 && entry.refreshed == 30 * HZ);
	entry.status = IPS_SEEN_REPLY | IPS_CONFIRMED;
	entry.timeout_policy = policy;
	assert(judge_udp(true) == 0 && entry.refreshed == 222);
	entry.timeout_policy = NULL;
	/* Not for an entry it keeps the offload off. */
	entry.refreshed = 0;
	entry.status |= IPS_SRC_NAT;
	assert(judge_udp(true) == 1 && !entry.refreshed);
	entry.status &= ~IPS_SRC_NAT;
	/* A 6o4 or 4o6 tunnel's entry, which conntrack keeps by the generic
	 * protocol: its timeout, or a policy's in its place. */
	init_net.generic_timeout = 600 * HZ;
	entry.protonum = IPPROTO_IPV6;
	assert(judge_udp(true) == 0 && entry.refreshed == 600 * HZ);
	entry.timeout_policy = policy;
	assert(judge_udp(true) == 0 && entry.refreshed == 11);
	entry.timeout_policy = NULL;
	entry.protonum = IPPROTO_UDP;
}

/* The other way (A498): what a steer and a strip take in past prerouting and
 * input, judged as an input stream. */
static void receiving(void)
{
	init_net.nf.hooks_ipv4[NF_INET_PRE_ROUTING] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &nft_list;

	/* The peer's packets, later ones of the entry the router opened: its
	 * tuple looked up as they carry it, found the reply way round, so
	 * established; walked arriving on the port, with no output. */
	reset_walks();
	entry_present = true;
	entry = (struct nf_conn){ .hash = { IP_CT_DIR_REPLY },
				  .status = IPS_SEEN_REPLY | IPS_ASSURED | IPS_CONFIRMED,
				  .mark = 0x77, .protonum = IPPROTO_UDP };
	assert(judge_peer(false) == 0 && xt_calls == 1 && nft_calls == 1 && !entry.refs);
	assert(last_tuple.src.u3.ip == 0x09006433 && last_tuple.dst.u3.ip == 0x0100a8c0 &&
	       last_tuple.src.u.udp.port == 0x40ca && last_tuple.dst.u.udp.port == 0x3fca &&
	       last_tuple.dst.protonum == IPPROTO_UDP && last_tuple.dst.dir == IP_CT_DIR_ORIGINAL);
	assert(last_probe.local && last_probe.input && last_probe.in == &wan &&
	       !last_probe.nout && !last_probe.out && !last_out &&
	       last_probe.saddr.ip == 0x09006433 && last_probe.daddr.ip == 0x0100a8c0 &&
	       last_probe.sport == 0x40ca && last_probe.dport == 0x3fca && !last_probe.mark &&
	       last_probe.l4proto == IPPROTO_UDP);
	assert(last_ct.dir == IP_CT_DIR_REPLY && last_ct.mark == 0x77 &&
	       last_ct.state == NF_CT_STATE_BIT(IP_CT_ESTABLISHED_REPLY));
	assert(!entry.refreshed);
	/* One the peer opened: established once the router answered, new
	 * before. */
	entry.hash.dir = IP_CT_DIR_ORIGINAL;
	assert(judge_peer(false) == 0 && last_ct.state == NF_CT_STATE_BIT(IP_CT_ESTABLISHED));
	entry.status = IPS_CONFIRMED;
	assert(judge_peer(false) == 0 && last_ct.state == NF_CT_STATE_BIT(IP_CT_NEW));
	entry.status = IPS_SEEN_REPLY | IPS_CONFIRMED;
	entry.hash.dir = IP_CT_DIR_REPLY;

	/* No entry, one that translates: kept off, unwalked, as at output. A
	 * rule either walk finds keeps it off too. */
	reset_walks();
	entry_present = false;
	assert(judge_peer(false) == -ENOENT && !xt_calls);
	entry_present = true;
	entry.status |= IPS_DST_NAT;
	assert(judge_peer(false) == 1 && !xt_calls);
	entry.status &= ~IPS_DST_NAT;
	nft_answer_input = 1;
	assert(judge_peer(false) == 1 && nft_calls == 1);
	xt_answer = 1;
	assert(judge_peer(false) == 1 && nft_calls == 1);
	reset_walks();

	/* A netfilter BPF program at prerouting or input keeps the received
	 * packets off, not the router's own; one at output the reverse. */
	init_net.nf.hooks_ipv4[NF_INET_PRE_ROUTING] = &bpf_list;
	assert(judge_peer(false) == 1 && !lookups);
	assert(judge_udp(false) == 0);
	init_net.nf.hooks_ipv4[NF_INET_PRE_ROUTING] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &bpf_list;
	assert(judge_peer(false) == 1 && judge_udp(false) == 0);
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &bpf_list;
	assert(judge_peer(false) == 0 && judge_udp(false) == 1);
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &nft_list;

	/* The prerouting and input hook lists are the ruleset too: one that
	 * moves under a walk has it walked again. */
	reset_walks();
	moves_during = 4;
	moves_times = 1;
	assert(judge_peer(false) == 0 && nft_calls == 2);
	nft_calls = 0;
	moves_times = MOVES_ALWAYS;
	assert(judge_peer(false) == -EAGAIN && nft_calls == FT_OUTER_TRIES);
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &nft_list;
	reset_walks();

	/* Its timeout pushed out as the datagrams a steer took past it would
	 * have pushed it. */
	assert(judge_peer(true) == 0 && entry.refreshed == 180 * HZ && entry.refreshes == 1);
}

static void tunnels(void)
{
	struct cdx_ft_tunnel t = {
		.local.ip = 0x0100a8c0, .remote.ip = 0x05006433,
		.ifindex = 9, .lower_ifindex = 2,
		.family = AF_INET, .proto = IPPROTO_IPV6, .present = true,
	};
	struct cdx_ft_tunnel none = { .present = false };

	devices[0] = &wan;
	devices[1] = &sit0;
	entry_present = true;
	entry = (struct nf_conn){ .hash = { IP_CT_DIR_ORIGINAL },
				  .status = IPS_SEEN_REPLY | IPS_CONFIRMED,
				  .protonum = IPPROTO_IPV6 };
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &nft_list;
	init_net.generic_timeout = 600 * HZ;

	/* A direction with no tunnel: nothing to ask, nothing to push out. */
	reset_walks();
	assert(ft_tunnel_outer_clear(&none, false) && ft_tunnel_outer_clear(&none, true) &&
	       !lookups);
	ft_tunnel_outer_used(&none);
	assert(!lookups);

	/* A 6o4 tunnel's outer packets: IPv4 carrying IPv6, from the sit
	 * device out of the port below, with no mark, no ports. */
	assert(ft_tunnel_outer_clear(&t, false) && nft_calls == 1);
	assert(last_probe.local && last_probe.family == NFPROTO_IPV4 &&
	       last_probe.l4proto == IPPROTO_IPV6 && !last_probe.sport &&
	       !last_probe.dport && !last_probe.mark && last_probe.in == &sit0 &&
	       last_out == &wan && last_probe.saddr.ip == t.local.ip &&
	       last_probe.daddr.ip == t.remote.ip);
	assert(last_tuple.dst.protonum == IPPROTO_IPV6 && !last_tuple.src.u.udp.port &&
	       !entry.refreshed);
	/* Kept for the ruleset, for a table of flows through it. */
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 1);
	init_net.nft.base_seq++;
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 2);
	/* And for HZ at most: the entry is not in the ruleset. */
	jiffies += HZ - 1;
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 2);
	jiffies += 1;
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 3);
	/* A rule that could act on them: refused, and so kept. */
	nft_answer = 1;
	init_net.nft.base_seq++;
	assert(!ft_tunnel_outer_clear(&t, true) && nft_calls == 4);
	nft_answer = 0;
	assert(!ft_tunnel_outer_clear(&t, false) && nft_calls == 4);
	init_net.nft.base_seq++;
	assert(ft_tunnel_outer_clear(&t, false) && nft_calls == 5);

	/* A commit under the walk -- an fw4 reload, a set element a resolver
	 * adds -- is walked again, and the answer kept for the ruleset the
	 * walk that finished saw: neither admission nor the installed
	 * direction loses to an unrelated commit. */
	moves_during = 1;
	moves_times = 1;
	init_net.nft.base_seq++;
	assert(ft_tunnel_outer_clear(&t, false) && nft_calls == 7);
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 7);
	moves_times = 1;
	init_net.nft.base_seq++;
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 9);
	/* Every walk raced: admission refuses, unkept, and the installed
	 * direction stays for the pass on the tunnel's last answer -- while it
	 * cleared them and is younger than FT_TUNNEL_OUTER_KEEP. */
	moves_times = MOVES_ALWAYS;
	init_net.nft.base_seq++;
	assert(!ft_tunnel_outer_clear(&t, false) && nft_calls == 9 + FT_OUTER_TRIES);
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 9 + 2 * FT_OUTER_TRIES);
	jiffies += FT_TUNNEL_OUTER_KEEP - 1;
	assert(ft_tunnel_outer_clear(&t, true));
	jiffies += 1;
	assert(!ft_tunnel_outer_clear(&t, true));
	moves_times = 0;
	init_net.nft.base_seq++;
	nft_answer = 1;
	assert(!ft_tunnel_outer_clear(&t, true));
	nft_answer = 0;
	moves_times = MOVES_ALWAYS;
	init_net.nft.base_seq++;
	assert(!ft_tunnel_outer_clear(&t, true));
	moves_times = 0;
	init_net.nft.base_seq++;
	assert(ft_tunnel_outer_clear(&t, false));
	moves_during = 0;

	/* No conntrack entry -- one that ran down while the tunnel was quiet:
	 * refused, but not kept, so the offer that follows the router's next
	 * packet in software, which makes one, is judged afresh. */
	init_net.nft.base_seq++;
	nft_calls = 0;
	entry_present = false;
	assert(!ft_tunnel_outer_clear(&t, false) && !nft_calls);
	entry_present = true;
	assert(ft_tunnel_outer_clear(&t, false) && nft_calls == 1);

	/* The hardware's packets never reach the entry, which conntrack keeps
	 * generic -- ten minutes: a counter pass that finds a direction's
	 * packets pushes it out, as they would have, once a FT_OUTER_REJUDGE
	 * for the tunnel. */
	entry.refreshes = 0;
	entry.refreshed = 0;
	lookups = 0;
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 1 && entry.refreshed == 600 * HZ && lookups == 1 &&
	       !entry.refs && last_tuple.dst.protonum == IPPROTO_IPV6 &&
	       last_tuple.src.u3.ip == t.local.ip && last_tuple.dst.u3.ip == t.remote.ip);
	ft_tunnel_outer_used(&t);
	jiffies += FT_OUTER_REJUDGE - 1;
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 1 && lookups == 1);
	jiffies += 1;
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 2);
	/* Not an entry that keeps the direction off anyway, nor one not there. */
	entry.status |= IPS_SRC_NAT;
	jiffies += FT_OUTER_REJUDGE;
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 2 && lookups == 3);
	entry.status &= ~IPS_SRC_NAT;
	entry_present = false;
	jiffies += FT_OUTER_REJUDGE;
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 2 && lookups == 4);
	entry_present = true;

	/* A device that went is nothing to say yes about. */
	devices[1] = NULL;
	init_net.nft.base_seq++;
	nft_calls = 0;
	assert(!ft_tunnel_outer_clear(&t, true) && !nft_calls);
	devices[1] = &sit0;
	/* A 4o6 tunnel: IPv6 carrying IPv4, its own answer, its family's
	 * hooks; a tunnel without a kept answer pushes its entry out each
	 * time it is asked to. */
	t.family = AF_INET6;
	t.proto = IPPROTO_IPIP;
	t.local.ip6[0] = 0x20010db8;
	t.remote.ip6[0] = 0x20010db9;
	entry.refreshes = 0;
	ft_tunnel_outer_used(&t);
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 2 && last_tuple.src.l3num == AF_INET6 &&
	       last_tuple.dst.protonum == IPPROTO_IPIP);
	assert(ft_tunnel_outer_clear(&t, false) && last_probe.family == NFPROTO_IPV6 &&
	       last_probe.l4proto == IPPROTO_IPIP && last_tuple.src.l3num == AF_INET6);
	ft_tunnel_outer_used(&t);
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 3);
	assert(!rcu_depth && !ft_tunnel_outer_lock.held);
}

/* A strip's outer packets (A498): the remote's, arriving on the device below
 * the tunnel, judged as an input stream, their answer kept apart from the
 * insert's. */
static void strips(void)
{
	struct cdx_ft_tunnel t = {
		.local.ip = 0x0100a8c0, .remote.ip = 0x07006433,
		.ifindex = 9, .lower_ifindex = 2,
		.family = AF_INET, .proto = IPPROTO_IPV6, .present = true,
	};
	struct cdx_ft_tunnel none = { .present = false };

	devices[0] = &wan;
	devices[1] = &sit0;
	entry_present = true;
	entry = (struct nf_conn){ .hash = { IP_CT_DIR_REPLY },
				  .status = IPS_SEEN_REPLY | IPS_CONFIRMED,
				  .protonum = IPPROTO_IPV6 };
	init_net.nf.hooks_ipv4[NF_INET_PRE_ROUTING] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &nft_list;
	init_net.nft.base_seq++;
	reset_walks();

	/* A direction that strips nothing: nothing to ask. */
	assert(ft_tunnel_received_clear(&none, false) && !lookups);

	/* The remote's packets to the router, protocol 41, arriving on the
	 * port below the sit device, with no output: later ones of the entry
	 * the router's own opened. */
	assert(ft_tunnel_received_clear(&t, false) && nft_calls == 1);
	assert(last_probe.local && last_probe.input && last_probe.in == &wan && !last_out &&
	       !last_probe.nout && last_probe.family == NFPROTO_IPV4 &&
	       last_probe.l4proto == IPPROTO_IPV6 && !last_probe.sport && !last_probe.dport &&
	       last_probe.saddr.ip == t.remote.ip && last_probe.daddr.ip == t.local.ip);
	assert(last_tuple.src.u3.ip == t.remote.ip && last_tuple.dst.u3.ip == t.local.ip &&
	       last_tuple.dst.protonum == IPPROTO_IPV6 &&
	       last_ct.state == NF_CT_STATE_BIT(IP_CT_ESTABLISHED_REPLY));
	/* Kept for its ruleset, and apart from the insert's: each way is
	 * asked once. */
	assert(ft_tunnel_received_clear(&t, true) && nft_calls == 1);
	assert(ft_tunnel_outer_clear(&t, true) && nft_calls == 2);
	assert(ft_tunnel_outer_clear(&t, false) && ft_tunnel_received_clear(&t, false) &&
	       nft_calls == 2);

	/* A rule at prerouting or input that could act on them: the strip is
	 * refused and retired, the insert is not; and back. */
	init_net.nft.base_seq++;
	nft_answer_input = 1;
	assert(!ft_tunnel_received_clear(&t, true) && ft_tunnel_outer_clear(&t, true));
	assert(!ft_tunnel_received_clear(&t, false));
	nft_answer_input = 0;
	init_net.nft.base_seq++;
	assert(ft_tunnel_received_clear(&t, false));
	/* A BPF program at input holds the strip, not the insert. */
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &bpf_list;
	assert(!ft_tunnel_received_clear(&t, false) && ft_tunnel_outer_clear(&t, false));
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &nft_list;
	/* A ruleset that moves under every walk: admission refuses, the
	 * installed strip keeps the last answer that cleared it for
	 * FT_TUNNEL_OUTER_KEEP, as the insert does. */
	assert(ft_tunnel_received_clear(&t, false));
	moves_during = 4;
	moves_times = MOVES_ALWAYS;
	init_net.nft.base_seq++;
	assert(!ft_tunnel_received_clear(&t, false));
	assert(ft_tunnel_received_clear(&t, true));
	jiffies += FT_TUNNEL_OUTER_KEEP;
	assert(!ft_tunnel_received_clear(&t, true));
	moves_times = 0;
	moves_during = 0;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &nft_list;
	/* The device below gone: nothing to say yes about. */
	devices[0] = NULL;
	init_net.nft.base_seq++;
	assert(!ft_tunnel_received_clear(&t, true));
	devices[0] = &wan;
	/* No entry: refused and not kept. */
	init_net.nft.base_seq++;
	entry_present = false;
	assert(!ft_tunnel_received_clear(&t, false));
	entry_present = true;

	/* A one-way download, its strip's answer the only one kept: a counter
	 * pass pushes the entry out once a FT_OUTER_REJUDGE on it. */
	t.remote.ip = 0x08006433;
	init_net.nft.base_seq++;
	assert(ft_tunnel_received_clear(&t, true));
	entry.refreshes = 0;
	ft_tunnel_outer_used(&t);
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 1 && last_tuple.src.u3.ip == t.local.ip &&
	       last_tuple.dst.u3.ip == t.remote.ip);
	jiffies += FT_OUTER_REJUDGE;
	ft_tunnel_outer_used(&t);
	assert(entry.refreshes == 2);
	reset_walks();
	assert(!rcu_depth && !ft_tunnel_outer_lock.held);
}

static void wireguard_passes(void)
{
	struct cdx_wg_ruleset now;
	unsigned long used;

	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &nft_list;
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &nft_list;
	entry_present = true;
	entry = (struct nf_conn){ .hash = { IP_CT_DIR_ORIGINAL },
				  .status = IPS_SEEN_REPLY | IPS_CONFIRMED,
				  .protonum = IPPROTO_UDP };
	reset_walks();

	/* Loaded: cdx's seal asks for a pass when it declines a frame for want
	 * of an answer -- a header noted, a commit -- rather than waiting out
	 * the interval; its steers have a header judged at once. */
	ft_outer_init();
	assert(judge_on == ft_wg_outer_kick && judge_now == ft_wg_outer_judge_now);

	/* No WireGuard device registered: cdx forgets every header, and the
	 * worker waits to be kicked. */
	ft_wg_registered = 0;
	ft_wg_outer_work.queued = 0;
	ft_wg_outer_fn(NULL);
	assert(forgets == 1 && !ft_wg_outer_work.queued && !nft_calls);

	/* One registered, one header noted: judged, the answer given with the
	 * ruleset in force, and the next pass due an interval on. The ask that
	 * noted it was declined, its frame sent through the hooks and
	 * conntrack in software: nothing to push the entry out for yet. */
	ft_wg_registered = 1;
	slot[3] = (typeof(slot[3])){ .outer = { .wg = &wg0, .port = &wan, .saddr = 1, .daddr = 2,
						.sport = 3, .dport = 4, .mark = 5 },
				     .live = 1, .used = jiffies };
	ft_wg_outer_fn(NULL);
	cdx_wg_ruleset_read(&now);
	assert(slot[3].sets == 1 && slot[3].clear && cdx_wg_ruleset_eq(&slot[3].rs, &now));
	assert(ft_wg_outer_work.queued == 1 && ft_wg_outer_work.delay == FT_WG_OUTER_INTERVAL);
	assert(last_probe.in == &wg0 && last_out == &wan && last_probe.mark == 5 &&
	       last_probe.l4proto == IPPROTO_UDP && !last_probe.input && !entry.refreshed);
	assert(atomic64_read(&ft_wg_outer_judged) == 1 && !atomic64_read(&ft_wg_outer_held));
	/* The next pass, the ruleset unchanged and the answer young: nothing
	 * to judge again. */
	jiffies += FT_WG_OUTER_INTERVAL;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 1);
	/* A commit: judged again under it -- a rule found this time. */
	init_net.nft.base_seq++;
	nft_answer = 1;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 2 && !slot[3].clear && atomic64_read(&ft_wg_outer_held) == 1);
	nft_answer = 0;
	/* An answer HZ old is given again, the entry pushed out if a seal
	 * asked since; not if none did. */
	jiffies += HZ;
	entry.refreshed = 0;
	slot[3].used = jiffies - 1;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 3 && slot[3].clear && entry.refreshed);
	jiffies += HZ;
	entry.refreshed = 0;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 4 && !entry.refreshed);
	/* A worker that sits in cond_resched() between its walk and its store
	 * -- seconds, starved -- gives the answer dated from the walk, when it
	 * read the facts, not from the store: cdx counts its age from there. */
	jiffies += HZ;
	used = jiffies;
	resched_wait = 2 * HZ;
	ft_wg_outer_fn(NULL);
	resched_wait = 0;
	assert(slot[3].sets == 5 && slot[3].walked == used && jiffies == used + 2 * HZ);
	slot[3].sets = 4;
	/* A commit under a walk: walked again, and answered. */
	moves_during = 1;
	moves_times = 1;
	init_net.nft.base_seq++;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 5 && slot[3].clear);
	cdx_wg_ruleset_read(&now);
	assert(cdx_wg_ruleset_eq(&slot[3].rs, &now));
	/* Under every walk: no answer given, and the next pass asks. */
	moves_times = MOVES_ALWAYS;
	init_net.nft.base_seq++;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 5);
	moves_times = 0;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 6 && slot[3].clear);
	/* No conntrack entry for the outer pair: held off, and judged again
	 * the next pass rather than a second on, once WireGuard's own packets
	 * in software have made one. */
	init_net.nft.base_seq++;
	entry_present = false;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 7 && !slot[3].clear);
	entry_present = true;
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 8 && slot[3].clear);
	ft_wg_outer_fn(NULL);
	assert(slot[3].sets == 8);
	moves_during = 0;
	/* A header no seal has asked about for FT_WG_OUTER_IDLE: freed. */
	jiffies = slot[3].used + FT_WG_OUTER_IDLE + 1;
	ft_wg_outer_fn(NULL);
	assert(slot[3].freed && ft_wg_outer_freed == 1);
	/* One whose device is not registered any more: freed. */
	slot[5] = (typeof(slot[5])){ .outer = { .wg = &wg0, .port = &wan, .saddr = 9 },
				     .live = -ENODEV, .used = jiffies };
	ft_wg_outer_fn(NULL);
	assert(slot[5].freed && !slot[5].sets && ft_wg_outer_freed == 2);

	/* A peer's header, a steer's and its queue's (A498): judged as its
	 * packets arrive -- on the port, at prerouting and input, with no
	 * output -- and held by a rule there that leaves the router's own
	 * alone. */
	reset_walks();
	entry = (struct nf_conn){ .hash = { IP_CT_DIR_REPLY },
				  .status = IPS_SEEN_REPLY | IPS_CONFIRMED,
				  .protonum = IPPROTO_UDP };
	slot[4] = (typeof(slot[4])){ .outer = { .wg = &wg0, .port = &wan, .saddr = 2, .daddr = 1,
						.sport = 4, .dport = 3, .rx = true },
				     .live = 1, .used = jiffies };
	ft_wg_outer_fn(NULL);
	assert(slot[4].sets == 1 && slot[4].clear && !entry.refreshed);
	assert(last_probe.input && last_probe.in == &wan && !last_out && !last_probe.nout &&
	       !last_probe.mark && last_probe.saddr.ip == 2 && last_probe.daddr.ip == 1 &&
	       last_probe.sport == 4 && last_probe.dport == 3);
	assert(last_ct.state == NF_CT_STATE_BIT(IP_CT_ESTABLISHED_REPLY));
	init_net.nft.base_seq++;
	nft_answer_input = 1;
	ft_wg_outer_fn(NULL);
	assert(slot[4].sets == 2 && !slot[4].clear);
	nft_answer_input = 0;
	/* Frames a steer queue took past the hooks under the answer before
	 * push the entry out when it is given again; a steer's own asks,
	 * which leave `used` alone, do not. */
	jiffies += HZ;
	ft_wg_outer_fn(NULL);
	assert(slot[4].sets == 3 && slot[4].clear && !entry.refreshed);
	jiffies += HZ;
	slot[4].used = jiffies - 1;
	ft_wg_outer_fn(NULL);
	assert(slot[4].sets == 4 && entry.refreshed);
	/* The same pair sent and received are two headers. */
	assert(!ft_wg_outer_same(&slot[4].outer, &(struct cdx_wg_outer){
		.wg = &wg0, .port = &wan, .saddr = 2, .daddr = 1, .sport = 4, .dport = 3 }));

	/* A steer's own question, asked in its worker when no answer stands
	 * for its tuple: the header judged there and then, as a pass would
	 * judge it -- arriving on the port, at prerouting and input -- with
	 * the ruleset judged, counted, and the outer entry left alone: no
	 * frame went past the hooks for it. A rule found holds it; a ruleset
	 * moving under every walk is no answer, and not counted. */
	{
		const struct cdx_wg_outer peer = {
			.wg = &wg0, .port = &wan, .saddr = 7, .daddr = 1, .sport = 8, .dport = 3,
			.rx = true,
		};
		long long judged = atomic64_read(&ft_wg_outer_judged);
		long long held = atomic64_read(&ft_wg_outer_held);
		struct cdx_wg_ruleset rs;

		reset_walks();
		entry.refreshed = 0;
		rcu_read_lock();
		assert(ft_wg_outer_judge_now(&peer, false, &rs) == 0);
		rcu_read_unlock();
		cdx_wg_ruleset_read(&now);
		assert(cdx_wg_ruleset_eq(&rs, &now) && nft_calls == 1 && !entry.refreshed);
		assert(last_probe.input && last_probe.in == &wan && !last_out &&
		       last_probe.saddr.ip == 7 && last_probe.sport == 8 && last_probe.dport == 3);
		assert(atomic64_read(&ft_wg_outer_judged) == judged + 1 &&
		       atomic64_read(&ft_wg_outer_held) == held);
		nft_answer_input = 1;
		rcu_read_lock();
		assert(ft_wg_outer_judge_now(&peer, false, &rs) == 1);
		rcu_read_unlock();
		assert(atomic64_read(&ft_wg_outer_judged) == judged + 2 &&
		       atomic64_read(&ft_wg_outer_held) == held + 1);
		nft_answer_input = 0;
		moves_during = 1;
		moves_times = MOVES_ALWAYS;
		rcu_read_lock();
		assert(ft_wg_outer_judge_now(&peer, false, &rs) == -EAGAIN);
		rcu_read_unlock();
		assert(atomic64_read(&ft_wg_outer_judged) == judged + 2);
		reset_walks();
		/* A frame's own question, from softirq, once the answer it goes
		 * by is half its age: judged the same way, and the outer entry
		 * pushed out as the frames that went past the hooks would have
		 * pushed it -- once, on the first walk. */
		entry.refreshed = 0;
		entry.refreshes = 0;
		rcu_read_lock();
		assert(ft_wg_outer_judge_now(&peer, true, &rs) == 0);
		rcu_read_unlock();
		assert(nft_calls == 1 && entry.refreshes == 1 && entry.refreshed == 180 * HZ);
		assert(atomic64_read(&ft_wg_outer_judged) == judged + 3);
		reset_walks();
	}

	/* Unload: cdx's seal stops asking first -- it would call into this
	 * text -- then no pass from here on, cdx forgets every header, and a
	 * kick queues nothing. */
	forgets = 0;
	ft_outer_exit();
	assert(!judge_on && !judge_now && judge_off_before_disable);
	assert(forgets == 1 && ft_wg_outer_work.disabled);
	ft_wg_outer_work.queued = 0;
	ft_wg_outer_kick();
	assert(!ft_wg_outer_work.queued);
	assert(!rcu_depth);
}

int main(void)
{
	judging();
	receiving();
	tunnels();
	strips();
	wireguard_passes();
	puts("outer packets judged: walks asked as a local stream, sent or received, conntrack's "
	     "entry read, answers kept for their ruleset");
	return 0;
}
