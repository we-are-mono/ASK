/* Host harness for what the router's own output and postrouting hooks make of
 * a sealed WireGuard frame (wireguard_outer_hooks.py): cdx's outer header
 * slots, as the seal asks them of every packet (cdx_wg_may_send()) and as the
 * flowtable adapter fills them (cdx_wg_outer_get(), cdx_wg_outer_set(),
 * cdx_wg_outer_free(), cdx_wg_outer_forget()), over a stub init_net carrying
 * the ruleset's commit counter, x_tables' change count and the IPv4 hook
 * lists, and the registrations' table. */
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
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v)	(*(volatile __typeof__(x) *)&(x) = (v))
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v)	__atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define cmpxchg(p, o, n)	__sync_val_compare_and_swap((p), (o), (n))
#define rcu_access_pointer(p)	(p)
#define __rcu
#define EXPORT_SYMBOL_NS_GPL(sym, ns)
#define time_before(a, b)	((long)((a) - (b)) < 0)
#define max(a, b)		((a) > (b) ? (a) : (b))

static unsigned long jiffies = 1000;

/* RCU: what the adapter's reads assert they hold, and the grace period the
 * adapter's unload waits for. */
static int rcu_depth;
static unsigned int grace_periods;
static bool rcu_read_lock_held(void) { return rcu_depth > 0; }
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }
#define rcu_dereference(p)	(assert(rcu_depth), (p))
#define rcu_assign_pointer(p, v)	((p) = (v))
static void synchronize_rcu(void) { assert(!rcu_depth); grace_periods++; }
#define RCU_LOCKDEP_WARN(c, s)	assert(!(c))

/* Bottom halves, which every write of a slot from process context holds off,
 * and softirq, which the seal's claim runs in. */
static int bh_depth;
static bool in_softirq_now;
static void local_bh_disable(void) { bh_depth++; }
static void local_bh_enable(void) { assert(bh_depth > 0); bh_depth--; }

/* A sequence count that catches a writer nobody excludes, and a reader that
 * finds a write half done. */
typedef struct {
	unsigned int sequence;
	bool writing;
} seqcount_t;
static unsigned int read_seqcount_begin(const seqcount_t *s)
{
	assert(!s->writing);
	return s->sequence;
}
static bool read_seqcount_retry(const seqcount_t *s, unsigned int start)
{
	return s->sequence != start;
}
static void write_seqcount_begin(seqcount_t *s)
{
	assert(!s->writing && (bh_depth || in_softirq_now));
	s->writing = true;
	s->sequence++;
}
static void write_seqcount_end(seqcount_t *s)
{
	assert(s->writing);
	s->sequence++;
	s->writing = false;
}

struct mutex {
	bool held;
};
#define DEFINE_MUTEX(name)	struct mutex name = { false }
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held = true; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held = false; }
#define lockdep_assert_held(m)	assert((m)->held)

enum { NF_INET_PRE_ROUTING, NF_INET_LOCAL_IN, NF_INET_FORWARD, NF_INET_LOCAL_OUT,
       NF_INET_POST_ROUTING, NF_INET_NUMHOOKS };

struct nf_hook_entries { int unused; };
static struct net {
	struct { unsigned int base_seq; } nft;
	struct { struct nf_hook_entries *hooks_ipv4[NF_INET_NUMHOOKS]; } nf;
	unsigned int xt_seq;
} init_net;
static unsigned int nf_xt_seq(const struct net *net)
{
	return net->xt_seq;
}

struct net_device { int ifindex; };

/* The registrations' table, as far as the slots read it. */
enum { CDX_WG_FREE, CDX_WG_OPEN, CDX_WG_GONE };
#define CDX_WG_DEVS 8
static struct cdx_wg_dev {
	struct net_device *dev;
	unsigned int state;
} cdx_wg_devs[CDX_WG_DEVS];
static bool cdx_wg_stopping;

/* struct wg_fastpath_outer from patch 180; CDX_WG_OUTERS, struct
 * cdx_wg_outer, struct cdx_wg_ruleset and its read and compare from
 * cdx_wg.h. */
#include "wireguard_outer_hooks_types.inc"
#include "wireguard_outer_hooks_production.inc"

static struct net_device wg0 = { 7 }, wg1 = { 8 }, wan = { 2 }, lan = { 3 };
static struct nf_hook_entries out_a, out_b, post_a, post_b;

/* The adapter's pass, as cdx's seal asks for it. */
static unsigned int asks;
static void ask_pass(void)
{
	assert(rcu_depth && in_softirq_now);
	asks++;
}

/* A packet the seal is about to seal, with the template's cookie. */
static bool seal(const struct wg_fastpath_outer *o, unsigned long *cookie)
{
	bool r;

	in_softirq_now = true;
	r = cdx_wg_may_send(o, cookie);
	in_softirq_now = false;
	assert(!bh_depth);
	return r;
}

/* One pass of the adapter for slot `i`: what it reads of it, and the answer
 * it gives for the ruleset in force. */
static int judge(unsigned int i, struct cdx_wg_outer *got, bool clear)
{
	struct cdx_wg_ruleset rs;
	unsigned long used = 0;
	int live;

	rcu_depth++;
	live = cdx_wg_outer_get(i, got, &used);
	rcu_depth--;
	if (live > 0) {
		cdx_wg_ruleset_read(&rs);
		cdx_wg_outer_set(i, got, &rs, clear);
	}
	assert(!bh_depth);
	return live;
}

/* The slot a header is in, -1 for none. */
static int slot_of(const struct wg_fastpath_outer *o)
{
	unsigned int i;

	for (i = 0; i < CDX_WG_OUTERS; i++)
		if (cdx_wg_outers[i].state == CDX_WG_OUTER_NOTED &&
		    cdx_wg_outer_same(&cdx_wg_outers[i].outer, o))
			return (int)i;
	return -1;
}

static unsigned int noted(void)
{
	unsigned int i, n = 0;

	for (i = 0; i < CDX_WG_OUTERS; i++)
		n += cdx_wg_outers[i].state == CDX_WG_OUTER_NOTED;
	return n;
}

int main(void)
{
	const struct wg_fastpath_outer peer = {
		.wg_dev = &wg0, .dev = &wan,
		.saddr = 0x0100a8c0, .daddr = 0x09006433, .sport = 0x3fca, .dport = 0x40ca,
		.mark = 0,
	};
	struct wg_fastpath_outer other = peer;
	struct cdx_wg_outer got;
	unsigned long cookie = 0, cookie2 = 0, used = 0;
	unsigned int i;
	int s;

	for (i = 0; i < CDX_WG_OUTERS; i++)
		cdx_wg_outers[i].seq = (seqcount_t){ 0 };
	/* As cdx_wg_init() starts it. */
	cdx_wg_outer_asked = jiffies - CDX_WG_OUTER_ASK_GAP;
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &out_a;
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &post_a;
	cdx_wg_devs[0] = (struct cdx_wg_dev){ &wg0, CDX_WG_OPEN };
	cdx_wg_devs[1] = (struct cdx_wg_dev){ &wg1, CDX_WG_OPEN };

	/* The first packet with a header: nothing has judged it, so it is not
	 * sealed, and the header is noted for the adapter, its slot kept in
	 * the template's cookie. */
	assert(!seal(&peer, &cookie));
	s = slot_of(&peer);
	assert(s >= 0 && cookie == (unsigned long)s + 1 && noted() == 1);
	/* Nor the next, still unjudged, and noted once. */
	assert(!seal(&peer, &cookie) && noted() == 1);

	/* The adapter finds it, with when a seal last asked, and says the hooks
	 * let it through: sealed from the next packet. */
	jiffies += 5;
	assert(!seal(&peer, &cookie));
	rcu_depth++;
	assert(cdx_wg_outer_get((unsigned int)s, &got, &used) == 1);
	rcu_depth--;
	assert(got.wg == &wg0 && got.port == &wan && got.saddr == peer.saddr &&
	       got.daddr == peer.daddr && got.sport == peer.sport &&
	       got.dport == peer.dport && got.mark == peer.mark && used == jiffies);
	assert(judge((unsigned int)s, &got, true) == 1);
	assert(seal(&peer, &cookie));
	/* A template rebuilt starts with no cookie: the header is found. */
	assert(seal(&peer, &cookie2) && cookie2 == cookie);

	/* An nftables commit -- a drop rule added at output, say -- declines
	 * the very next packet; the adapter judges again under the new ruleset.
	 * It found the rule: still declined. Then the rule goes. */
	init_net.nft.base_seq++;
	assert(!seal(&peer, &cookie));
	assert(judge((unsigned int)s, &got, false) == 1);
	assert(!seal(&peer, &cookie));
	init_net.nft.base_seq++;
	assert(!seal(&peer, &cookie));
	assert(judge((unsigned int)s, &got, true) == 1);
	assert(seal(&peer, &cookie));
	/* So does an x_tables table replaced, and a chain, table or program
	 * hooked or unhooked at either hook. */
	init_net.xt_seq++;
	assert(!seal(&peer, &cookie));
	judge((unsigned int)s, &got, true);
	assert(seal(&peer, &cookie));
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT] = &out_b;
	assert(!seal(&peer, &cookie));
	judge((unsigned int)s, &got, true);
	assert(seal(&peer, &cookie));
	init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING] = &post_b;
	assert(!seal(&peer, &cookie));
	judge((unsigned int)s, &got, true);
	assert(seal(&peer, &cookie));
	/* A hook list of the other hooks is none of its business. */
	init_net.nf.hooks_ipv4[NF_INET_FORWARD] = &out_a;
	assert(seal(&peer, &cookie));

	/* An answer is good for CDX_WG_OUTER_TTL: what the ruleset does not say
	 * -- the outer conntrack entry -- has to be judged afresh. */
	jiffies += CDX_WG_OUTER_TTL - 1;
	assert(seal(&peer, &cookie));
	jiffies += 1;
	assert(!seal(&peer, &cookie));
	judge((unsigned int)s, &got, true);
	assert(seal(&peer, &cookie));

	/* Another header -- the peer roamed, another mark, another device --
	 * is another slot, not judged yet; the cookie a template kept for the
	 * first is no answer for it. */
	other.daddr = 0x0a006433;
	assert(!seal(&other, &cookie));
	assert(cookie != (unsigned long)s + 1 && noted() == 2);
	cookie = (unsigned long)s + 1;
	other = peer;
	other.mark = 0x10;
	assert(!seal(&other, &cookie) && noted() == 3);
	other = peer;
	other.wg_dev = &wg1;
	assert(!seal(&other, &cookie) && noted() == 4);
	other = peer;
	other.dev = &lan;
	assert(!seal(&other, &cookie) && noted() == 5);
	/* An answer for one is none for another. */
	cookie = (unsigned long)s + 1;
	assert(seal(&peer, &cookie));

	/* A header no seal asks about any more is freed; a template still
	 * holding its slot finds it gone, and notes the header again. */
	assert(judge((unsigned int)s, &got, true) == 1);
	cdx_wg_outer_free((unsigned int)s, &got);
	assert(slot_of(&peer) < 0 && noted() == 4);
	assert(!seal(&peer, &cookie) && slot_of(&peer) >= 0);
	s = slot_of(&peer);
	/* A free that comes too late, the slot taken by another header since,
	 * leaves it be; so does a late answer. */
	got.daddr ^= 1;
	cdx_wg_outer_free((unsigned int)s, &got);
	cdx_wg_outer_set((unsigned int)s, &got, &(struct cdx_wg_ruleset){ 0 }, true);
	assert(slot_of(&peer) == s && !seal(&peer, &cookie));

	/* A header of a device whose registration went is no answer the
	 * adapter can give: it frees it. The release itself frees every one of
	 * the device's. */
	other = peer;
	other.wg_dev = &wg1;
	i = (unsigned int)slot_of(&other);
	cdx_wg_devs[1].state = CDX_WG_GONE;
	assert(judge(i, &got, true) == -ENODEV);
	assert(!seal(&other, &cookie));
	cdx_wg_devs[1].state = CDX_WG_OPEN;
	assert(slot_of(&other) >= 0);
	cdx_wg_outers_drop(&wg1);
	assert(slot_of(&other) < 0 && slot_of(&peer) >= 0);
	/* A free slot reads as none. */
	rcu_depth++;
	assert(cdx_wg_outer_get(i, &got, &used) == 0);
	assert(cdx_wg_outer_get(CDX_WG_OUTERS, &got, &used) == 0);
	rcu_depth--;

	/* Every slot taken: a header past them is declined, never sealed. */
	for (i = 0; noted() < CDX_WG_OUTERS; i++) {
		other = peer;
		other.sport = (__be16)(0x1000 + i);
		assert(!seal(&other, &cookie2));
	}
	other.sport = 0x0fff;
	cookie2 = 0;
	assert(!seal(&other, &cookie2) && !cookie2 && slot_of(&other) < 0);

	/* The adapter forgets every header -- no WireGuard device left, or it
	 * unloads: nothing is sealed until it judges again. */
	s = slot_of(&peer);
	judge((unsigned int)s, &got, true);
	cookie = 0;
	assert(seal(&peer, &cookie));
	cdx_wg_outer_forget();
	assert(!noted() && !seal(&peer, &cookie) && noted() == 1);
	cdx_wg_outer_forget();

	/* A frame declined for want of an answer under the ruleset in force --
	 * a header just noted, a commit, an answer past its age -- asks the
	 * adapter for a pass now, rather than at its next interval: at most
	 * once a CDX_WG_OUTER_ASK_GAP, however many frames it declines. */
	cdx_wg_outer_judge_on(ask_pass);
	jiffies += CDX_WG_OUTER_ASK_GAP;
	cookie = 0;
	assert(!seal(&peer, &cookie) && asks == 1);
	assert(!seal(&peer, &cookie) && asks == 1);
	jiffies += CDX_WG_OUTER_ASK_GAP - 1;
	assert(!seal(&peer, &cookie) && asks == 1);
	jiffies += 1;
	assert(!seal(&peer, &cookie) && asks == 2);
	s = slot_of(&peer);
	judge((unsigned int)s, &got, true);
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(seal(&peer, &cookie) && asks == 2);
	init_net.nft.base_seq++;
	assert(!seal(&peer, &cookie) && asks == 3);
	/* An answer under the ruleset in force that keeps it off is the
	 * answer: nothing to ask for. */
	judge((unsigned int)s, &got, false);
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(!seal(&peer, &cookie) && asks == 3);
	jiffies += CDX_WG_OUTER_TTL;
	assert(!seal(&peer, &cookie) && asks == 4);
	/* Every slot taken: a pass frees only idle ones, on its own time. */
	judge((unsigned int)s, &got, true);
	for (i = 0; noted() < CDX_WG_OUTERS; i++) {
		other = peer;
		other.sport = (__be16)(0x2000 + i);
		jiffies += CDX_WG_OUTER_ASK_GAP;
		assert(!seal(&other, &cookie2));
	}
	asks = 0;
	other.sport = 0x1fff;
	cookie2 = 0;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(!seal(&other, &cookie2) && !asks);
	/* The adapter unloading: no seal can still be asking once it returns,
	 * and none asks after. */
	cdx_wg_outer_judge_on(NULL);
	assert(grace_periods == 1);
	cookie = 0;
	init_net.nft.base_seq++;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(seal(&peer, &cookie) == false && !asks);
	cdx_wg_outer_forget();

	/* Past cdx's exit nothing is noted. */
	cdx_wg_stopping = true;
	assert(!seal(&peer, &cookie) && !noted());

	assert(!rcu_depth && !bh_depth);
	puts("WireGuard fast path: seals only what the router's hooks let through, "
	     "under the ruleset judged");
	return 0;
}
