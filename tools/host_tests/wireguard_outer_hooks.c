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
#include <stddef.h>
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
/* A store with release is where another CPU may first see what it publishes,
 * a slot's state above all: what that CPU may then do runs there and then
 * (published()). */
static void published(const void *p);
#define smp_store_release(p, v)	(__atomic_store_n((p), (v), __ATOMIC_RELEASE), published(p))
#define cmpxchg(p, o, n)	__sync_val_compare_and_swap((p), (o), (n))
#define xchg(p, v)		__atomic_exchange_n((p), (v), __ATOMIC_SEQ_CST)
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
/* Another CPU's read the moment a write closes, run once a case arms it. */
static void (*on_write_end)(const seqcount_t *s);
static void write_seqcount_end(seqcount_t *s)
{
	void (*fn)(const seqcount_t *) = on_write_end;

	assert(s->writing);
	s->sequence++;
	s->writing = false;
	on_write_end = NULL;
	if (fn)
		fn(s);
}

/* The slots' lock, taken with bottom halves off. */
typedef struct {
	bool held;
} spinlock_t;
#define DEFINE_SPINLOCK(name)	spinlock_t name = { false }
static void spin_lock_bh(spinlock_t *l) { assert(!l->held); bh_depth++; l->held = true; }
static void spin_unlock_bh(spinlock_t *l) { assert(l->held); l->held = false; bh_depth--; }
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

/* A device, the namespace it is in -- init_net while none is named -- and the
 * receive handler an upper device registers on it
 * (netdev_rx_handler_register()). */
struct net_device { int ifindex; void *rx_handler; struct net *net; };
static struct net other_net;
static inline struct net *dev_net(const struct net_device *dev)
{
	return dev->net ? dev->net : &init_net;
}
static bool net_eq(const struct net *a, const struct net *b) { return a == b; }
static const char *netdev_name(const struct net_device *dev) { return "dev"; }

/* The log: how often a frame said its port has left init_net. */
static unsigned int foreign_said;
static void pr_info(const char *fmt, ...)
{
	if (strstr(fmt, "not in init_net"))
		foreign_said++;
}

#include "wireguard_xfrm_policy.h"

/* The registrations' table, as far as the slots read it. */
enum { CDX_WG_FREE, CDX_WG_OPEN, CDX_WG_GONE };
#define CDX_WG_DEVS 8
static struct cdx_wg_dev {
	struct net_device *dev;
	unsigned int state;
} cdx_wg_devs[CDX_WG_DEVS];
static bool cdx_wg_stopping;
/* Whether a frame said its port has left init_net, until a table port
 * registers again (cdx_wg_netdev_event(), proven by its source). */
static bool cdx_wg_foreign_said;

/* struct wg_fastpath_outer from patch 180; CDX_WG_OUTERS, struct
 * cdx_wg_outer, struct cdx_wg_ruleset and its read and compare from
 * cdx_wg.h. */
#include "wireguard_outer_hooks_types.inc"

/* The steers' tick, which an answer for a peer's header kicks (judged in
 * wireguard_rx_hooks.py); never from softirq. */
static unsigned int steer_kicks;
static void cdx_wg_steer_kick(void)
{
	assert(!in_softirq_now && !bh_depth);
	steer_kicks++;
}

#include "wireguard_outer_hooks_production.inc"

/* Another CPU, run once a case arms it, the moment a slot's state is
 * published: given the slot, it does what the state it finds there lets it
 * do. */
static void (*on_publish)(unsigned int slot);
static void published(const void *p)
{
	void (*fn)(unsigned int) = on_publish;
	unsigned int i;

	for (i = 0; fn && i < CDX_WG_OUTERS; i++)
		if (p == &cdx_wg_outers[i].state) {
			on_publish = NULL;
			fn(i);
			return;
		}
}

/* The header a seal's outer one is noted as: the router's own, sent. */
static struct cdx_wg_outer sent_as(const struct wg_fastpath_outer *o)
{
	return (struct cdx_wg_outer){
		.wg = o->wg_dev, .port = o->dev, .saddr = o->saddr, .daddr = o->daddr,
		.sport = o->sport, .dport = o->dport, .mark = o->mark,
	};
}

static struct net_device wg0 = { .ifindex = 7 }, wg1 = { .ifindex = 8 },
			 wan = { .ifindex = 2 }, lan = { .ifindex = 3 };
static struct nf_hook_entries out_a, out_b, post_a, post_b;

/* The adapter's answer for slot `i`, given on another CPU the moment the slot
 * reads NOTED: what it finds there, clear, under the ruleset in force. Its
 * lock is all that orders it against other writers of the slot. */
static void answer_at_once(unsigned int i)
{
	const struct cdx_wg_outer o = cdx_wg_outers[i].outer;
	struct cdx_wg_ruleset now;

	assert(smp_load_acquire(&cdx_wg_outers[i].state) == CDX_WG_OUTER_NOTED);
	cdx_wg_ruleset_read(&now);
	assert(cdx_wg_outer_store(i, &o, &now, true, jiffies) >= 0);
}

/* The adapter's pass reading a slot the moment its release's write closes,
 * before it reads EMPTY: a header cleared is no header, neither live nor a
 * dead one to free. */
static void read_mid_release(const seqcount_t *seq)
{
	unsigned int i = (unsigned int)((const struct cdx_wg_outer_slot *)
		((const char *)seq - offsetof(struct cdx_wg_outer_slot, seq)) - cdx_wg_outers);
	struct cdx_wg_outer got;
	unsigned long used = 0;

	assert(i < CDX_WG_OUTERS && cdx_wg_outers[i].state == CDX_WG_OUTER_NOTED);
	rcu_depth++;
	assert(cdx_wg_outer_get(i, &got, &used) == 0);
	rcu_depth--;
}

/* The header a frame on another CPU claims back, the moment its idle slot is
 * freed: in that frame's softirq, as the seal claims one. */
static struct cdx_wg_outer claimed_back;
static int claimed_back_at = -1;
static void claim_at_once(unsigned int i)
{
	const bool softirq = in_softirq_now;
	struct cdx_wg_ruleset now;
	unsigned long judged;
	int r;

	assert(smp_load_acquire(&cdx_wg_outers[i].state) == CDX_WG_OUTER_EMPTY);
	in_softirq_now = true;
	cdx_wg_ruleset_read(&now);
	claimed_back_at = cdx_wg_outer_find(&claimed_back, &now, &r, &judged,
					    xfrm_flowtable_genid(&init_net) + 1, wan.ifindex);
	assert(r == CDX_WG_OUTER_UNJUDGED);
	in_softirq_now = softirq;
}

/* The adapter's pass, as cdx's seal asks for it. */
static unsigned int asks;
static void ask_pass(void)
{
	assert(rcu_depth && in_softirq_now);
	asks++;
}

/* The adapter's judgement of one header at once, as a seal's frame asks it in
 * softirq, under RCU, of the header it would write (a steer's and a steer
 * queue frame's are wireguard_rx_hooks.py's): `seal_rc`, by default none to
 * be had -- a ruleset moving under every walk -- so that what the adapter's
 * worker does is what decides, until a case says otherwise. */
static int seal_rc = -EAGAIN;
static unsigned int seal_judged;
static bool seal_refresh;
static int judge_now(const struct cdx_wg_outer *o, bool refresh, struct cdx_wg_ruleset *rs)
{
	assert(in_softirq_now && rcu_depth && !bh_depth && !o->rx);
	seal_judged++;
	seal_refresh = refresh;
	cdx_wg_ruleset_read(rs);
	return seal_rc;
}

/* A packet the seal is about to seal, with the template's cookie: in the seal
 * queue's dequeue, softirq under RCU. */
static bool seal(const struct wg_fastpath_outer *o, unsigned long *cookie)
{
	bool r;

	in_softirq_now = true;
	rcu_depth++;
	r = cdx_wg_may_send(o, cookie);
	rcu_depth--;
	in_softirq_now = false;
	assert(!bh_depth);
	return r;
}

/* A frame a steer queue is about to take past the port's own receive, with
 * the queue's cookie: in the queue's dequeue, softirq under RCU. */
static bool receive(const struct cdx_wg_outer *o, unsigned long *cookie)
{
	bool r;

	in_softirq_now = true;
	rcu_depth++;
	r = cdx_wg_outer_may(o, cookie);
	rcu_depth--;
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
		cdx_wg_outer_set(i, got, &rs, clear, jiffies);
	}
	assert(!bh_depth);
	return live;
}

/* An answer for header `o` in slot `i`, `clear`, under ruleset `rs` -- the
 * one in force when NULL -- as a judge that read `o` before gives it. */
static void answer_for(unsigned int i, const struct cdx_wg_outer *o,
		       const struct cdx_wg_ruleset *rs, bool clear)
{
	struct cdx_wg_ruleset now;

	cdx_wg_ruleset_read(&now);
	cdx_wg_outer_set(i, o, rs ? rs : &now, clear, jiffies);
	assert(!bh_depth);
}

/* The slot a header is in, -1 for none. */
static int slot_of(const struct wg_fastpath_outer *o)
{
	const struct cdx_wg_outer h = sent_as(o);
	unsigned int i;

	for (i = 0; i < CDX_WG_OUTERS; i++)
		if (cdx_wg_outers[i].state == CDX_WG_OUTER_NOTED &&
		    cdx_wg_outer_same(&cdx_wg_outers[i].outer, &h))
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
	       got.dport == peer.dport && got.mark == peer.mark && !got.rx &&
	       used == jiffies);
	assert(judge((unsigned int)s, &got, true) == 1);
	assert(seal(&peer, &cookie));
	/* A template rebuilt starts with no cookie: the header is found. */
	assert(seal(&peer, &cookie2) && cookie2 == cookie);

	/* xfrm policy, as WireGuard's send meets it in its route lookup: asked
	 * of the header's own outer flow -- the pair, UDP, the mark, leaving by
	 * the port -- once a policy generation, the slot keeping the answer. */
	{
		const unsigned int was_asks = asks, was_judged = seal_judged,
				   was_kicks = steer_kicks;
		const struct flowi4 *f = &xfrm_model.last[XFRM_POLICY_OUT];
		unsigned int looked = xfrm_model.lookups[XFRM_POLICY_OUT];
		int other_site, covering;

		assert(looked && f->saddr == peer.saddr && f->daddr == peer.daddr &&
		       f->fl4_sport == peer.sport && f->fl4_dport == peer.dport &&
		       f->flowi4_proto == IPPROTO_UDP && f->flowi4_mark == peer.mark &&
		       f->flowi4_oif == wan.ifindex);
		assert(seal(&peer, &cookie) && seal(&peer, &cookie2));
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked);

		/* An unrelated policy -- another site's IPsec tunnel: still
		 * sealed, the change looked up once by the next packet. */
		other_site = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_OUT, .daddr = 0x0a0a0a0a, .transform = true });
		assert(seal(&peer, &cookie) && seal(&peer, &cookie2));
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked + 1);
		/* So is one covering the peer's packets on the way in only. */
		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_IN, .saddr = peer.daddr, .transform = true });
		assert(seal(&peer, &cookie));
		xfrm_model_del(covering);

		/* One covering the tunnel's outer addresses, added under the
		 * template: the next packet goes to the device's transmit, whose
		 * route lookup applies it, the answer standing as it was; once
		 * it goes, sealed again. Nothing asks the adapter for these. */
		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_OUT, .daddr = peer.daddr, .transform = true });
		assert(!seal(&peer, &cookie));
		assert(!seal(&peer, &cookie2));
		assert(asks == was_asks && seal_judged == was_judged &&
		       steer_kicks == was_kicks);
		xfrm_model_del(covering);
		assert(seal(&peer, &cookie));
		/* A packet such a policy holds off goes nowhere past the hooks, so
		 * it is no use of its header: the slot keeps the last sealed
		 * packet's time, and the adapter frees it once idle. A header first
		 * met under the policy takes no slot at all, nothing for the
		 * adapter to judge. */
		{
			struct wg_fastpath_outer fresh = peer;
			unsigned long fresh_cookie = 0, before;
			const unsigned int was_noted = noted();

			s = slot_of(&peer);
			before = cdx_wg_outers[s].used;
			covering = xfrm_model_add((struct xfrm_model_policy){
				.dir = XFRM_POLICY_OUT, .daddr = peer.daddr, .transform = true });
			jiffies += 5;
			assert(!seal(&peer, &cookie) && cdx_wg_outers[s].used == before);
			fresh.sport = 0x0123;
			assert(!seal(&fresh, &fresh_cookie) && !seal(&fresh, &fresh_cookie));
			assert(!fresh_cookie && slot_of(&fresh) < 0 && noted() == was_noted);
			xfrm_model_del(covering);
			assert(seal(&peer, &cookie) && cdx_wg_outers[s].used == jiffies);
		}
		/* One that selects them and lets them by untransformed is no
		 * reason to decline; one for another port is none either. */
		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_OUT, .daddr = peer.daddr });
		assert(seal(&peer, &cookie));
		xfrm_model_del(covering);
		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_OUT, .daddr = peer.daddr, .ifindex = lan.ifindex,
			.transform = true });
		assert(seal(&peer, &cookie));
		xfrm_model_del(covering);
		/* A blocking output default, with no policy selecting them. */
		xfrm_model_block(XFRM_POLICY_OUT, true);
		assert(!seal(&peer, &cookie));
		xfrm_model_block(XFRM_POLICY_OUT, false);
		assert(seal(&peer, &cookie));
		xfrm_model_del(other_site);
		assert(seal(&peer, &cookie));
		assert(asks == was_asks && seal_judged == was_judged &&
		       steer_kicks == was_kicks);
	}

	/* A header with no slot is looked up once by the packet that claims
	 * one: the slot takes the answer the claim was let by on, under the
	 * generation read before it, and its next packet looks nothing up. */
	{
		struct wg_fastpath_outer fresh = peer;
		unsigned long fresh_cookie = 0;
		const unsigned int looked = xfrm_model.lookups[XFRM_POLICY_OUT];

		fresh.sport = 0x0456;
		seal(&fresh, &fresh_cookie);
		assert(fresh_cookie && slot_of(&fresh) >= 0);
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked + 1);
		seal(&fresh, &fresh_cookie);
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked + 1);
		got = cdx_wg_outers[fresh_cookie - 1].outer;
		cdx_wg_outer_free((unsigned int)(fresh_cookie - 1), &got);
		assert(slot_of(&fresh) < 0);
	}

	/* A claimed slot is published NOTED only once the claim's write is
	 * done. The adapter's answer, given on another CPU the moment the slot
	 * reads NOTED, opens a write of its own under its lock alone, which
	 * the claimer does not take: with the claim's write still open there,
	 * the sequence count would read even mid-write, and a reader could
	 * take half of one write and half of the other. The answer stands,
	 * beside the claim's fields. */
	{
		struct wg_fastpath_outer fresh = peer;
		unsigned long fresh_cookie = 0;
		struct cdx_wg_outer_slot *claimed;

		fresh.sport = 0x0789;
		on_publish = answer_at_once;
		assert(!seal(&fresh, &fresh_cookie) && fresh_cookie && !on_publish);
		claimed = &cdx_wg_outers[fresh_cookie - 1];
		assert(!claimed->seq.writing && !(claimed->seq.sequence & 1));
		assert(claimed->answered && claimed->clear && claimed->xfrm_plain &&
		       claimed->xfrm_gen == xfrm_model.genid + 1 &&
		       claimed->xfrm_oif == wan.ifindex);
		assert(seal(&fresh, &fresh_cookie));
		got = claimed->outer;
		cdx_wg_outer_free((unsigned int)(fresh_cookie - 1), &got);
		assert(slot_of(&fresh) < 0);
	}

	/* A packet with no cookie for a header that has a slot -- a template
	 * rebuilt -- looks policy up before it finds the slot. The slot's
	 * answer was looked up under a generation a change has moved past
	 * since, so the slot takes the one just looked up, as a claimed slot
	 * does: one lookup, and none for the packets after it. */
	{
		unsigned long fresh_cookie = 0;
		unsigned int looked;
		int other_site;

		s = slot_of(&peer);
		other_site = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_OUT, .daddr = 0x0a0a0a0a, .transform = true });
		looked = xfrm_model.lookups[XFRM_POLICY_OUT];
		assert(seal(&peer, &fresh_cookie) && fresh_cookie == (unsigned long)s + 1);
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked + 1);
		assert(cdx_wg_outers[s].xfrm_gen == xfrm_model.genid + 1 &&
		       cdx_wg_outers[s].xfrm_plain);
		assert(seal(&peer, &cookie) && seal(&peer, &fresh_cookie));
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked + 1);
		/* Found under the generation it keeps: nothing is written. */
		{
			const unsigned int sequence = cdx_wg_outers[s].seq.sequence;

			fresh_cookie = 0;
			assert(seal(&peer, &fresh_cookie) &&
			       xfrm_model.lookups[XFRM_POLICY_OUT] == looked + 2);
			assert(cdx_wg_outers[s].seq.sequence == sequence);
		}
		xfrm_model_del(other_site);
		assert(seal(&peer, &cookie));
	}

	/* A store from a lookup under an older generation than the slot keeps
	 * -- a frame that read the generation, then finished its lookup after
	 * another frame had looked up under a policy change since -- leaves
	 * the fresher answer, which the next packet goes by with no lookup. */
	{
		struct cdx_wg_outer_slot *kept;
		struct cdx_wg_outer h;
		unsigned int looked;
		u64 fresh;

		s = slot_of(&peer);
		kept = &cdx_wg_outers[s];
		h = kept->outer;
		fresh = kept->xfrm_gen;
		assert(fresh == xfrm_model.genid + 1 && fresh > 1 && kept->xfrm_plain);
		cdx_wg_outer_keep(kept, &h, fresh - 1, kept->xfrm_oif, false);
		assert(kept->xfrm_gen == fresh && kept->xfrm_plain);
		looked = xfrm_model.lookups[XFRM_POLICY_OUT];
		assert(seal(&peer, &cookie) && xfrm_model.lookups[XFRM_POLICY_OUT] == looked);
	}

	/* A VRF in the port's namespace, the port enslaved to none or to one:
	 * an enslaved port's packets leave output with the master as their
	 * device, which the adapter's judge does not probe, and a route leaked
	 * across VRFs can move any port's onto one. So the seal declines them,
	 * looking nothing up and asking nothing, whichever VRFs there are; once
	 * the last is gone, it seals again. */
	{
		const unsigned int was_asks = asks, was_judged = seal_judged,
				   looked = xfrm_model.lookups[XFRM_POLICY_OUT];

		l3mdev_masters = 1;
		assert(!seal(&peer, &cookie) && !seal(&peer, &cookie2));
		l3mdev_masters = 2;
		assert(!seal(&peer, &cookie));
		l3mdev_masters = 1;
		assert(!seal(&peer, &cookie));
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked &&
		       asks == was_asks && seal_judged == was_judged);
		l3mdev_masters = 0;
		assert(seal(&peer, &cookie));
	}
	/* The port moved out of init_net, the one namespace whose devices,
	 * routes and VRFs cdx follows: the seal declines, looking nothing up
	 * and asking nothing, and says so once -- a held frame leaves no other
	 * trace -- until a table port registers again, as moving does; moved
	 * back, it seals again. */
	{
		const unsigned int was_asks = asks, was_judged = seal_judged,
				   looked = xfrm_model.lookups[XFRM_POLICY_OUT];

		foreign_said = 0;
		wan.net = &other_net;
		assert(!seal(&peer, &cookie) && !seal(&peer, &cookie2) && foreign_said == 1);
		cdx_wg_foreign_said = false;
		assert(!seal(&peer, &cookie) && foreign_said == 2);
		assert(xfrm_model.lookups[XFRM_POLICY_OUT] == looked &&
		       asks == was_asks && seal_judged == was_judged);
		wan.net = NULL;
		assert(seal(&peer, &cookie) && foreign_said == 2);
	}
	/* An upper device's receive handler on the port -- an ipvlan's, a
	 * macvlan's -- changes only what the port receives: the seal sends as
	 * before. */
	{
		static int handler;

		wan.rx_handler = &handler;
		assert(seal(&peer, &cookie));
		wan.rx_handler = NULL;
	}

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
	 * hooked or unhooked at either hook. While the replacement is being
	 * made, its change count odd, every frame is declined and no answer
	 * stands, the new table live before the count is even again (A552). */
	init_net.xt_seq++;
	assert(!seal(&peer, &cookie));
	judge((unsigned int)s, &got, true);
	assert(!seal(&peer, &cookie));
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
	/* Prerouting's and input's lists are the same ruleset, the steers'
	 * half of it (A498): a change there asks again too, a walk's worth. */
	init_net.nf.hooks_ipv4[NF_INET_PRE_ROUTING] = &out_b;
	assert(!seal(&peer, &cookie));
	judge((unsigned int)s, &got, true);
	assert(seal(&peer, &cookie));
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &post_a;
	assert(!seal(&peer, &cookie));
	judge((unsigned int)s, &got, true);
	assert(seal(&peer, &cookie));
	/* Forward's is none of its business. */
	init_net.nf.hooks_ipv4[NF_INET_FORWARD] = &out_a;
	assert(seal(&peer, &cookie));
	/* An answer judged under a ruleset a commit has replaced since -- a
	 * walk overtaken, or one of two judges' that comes last -- is dropped,
	 * not kept over the one judged under the ruleset in force: whatever
	 * it says. */
	{
		struct cdx_wg_ruleset before;

		cdx_wg_ruleset_read(&before);
		init_net.nft.base_seq++;
		judge((unsigned int)s, &got, true);
		answer_for((unsigned int)s, &got, &before, false);
		assert(seal(&peer, &cookie));
		judge((unsigned int)s, &got, false);
		cdx_wg_ruleset_read(&before);
		init_net.nft.base_seq++;
		judge((unsigned int)s, &got, true);
		answer_for((unsigned int)s, &got, &before, false);
		assert(seal(&peer, &cookie));
	}
	/* A sent header's answers are nothing to the steers. */
	assert(!steer_kicks);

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
	answer_for((unsigned int)s, &got, NULL, true);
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
	/* A freed slot is published EMPTY only once the release's write is
	 * done. A frame on another CPU claims it back the moment it reads
	 * EMPTY -- the adapter freeing a header as idle just as a packet of it
	 * comes -- and opens its write with no lock at all, which the release
	 * holds: with the release's write still open there, the sequence count
	 * would read even mid-write. The slot is the frame's, whole, its
	 * answer to come. */
	/* Read between the two -- the write closed, EMPTY not yet published --
	 * the slot is no header at all. */
	s = slot_of(&peer);
	got = cdx_wg_outers[s].outer;
	claimed_back = got;
	on_write_end = read_mid_release;
	on_publish = claim_at_once;
	cdx_wg_outer_free((unsigned int)s, &got);
	assert(!on_write_end && !on_publish && claimed_back_at == s && slot_of(&peer) == s);
	assert(!cdx_wg_outers[s].seq.writing && !(cdx_wg_outers[s].seq.sequence & 1));
	assert(!cdx_wg_outers[s].answered && noted() == CDX_WG_OUTERS);

	/* The adapter forgets every header -- no WireGuard device left, or it
	 * unloads: nothing is sealed until it judges again. */
	s = slot_of(&peer);
	judge((unsigned int)s, &got, true);
	cookie = 0;
	assert(seal(&peer, &cookie));
	cdx_wg_outer_forget();
	assert(!noted() && !seal(&peer, &cookie) && noted() == 1);
	cdx_wg_outer_forget();

	/* A peer's header -- what a steer queue asks of every frame, the
	 * seal's turned round (A498) -- takes a slot of its own, even beside
	 * a sent header of the same fields, and is answered the same way. Its
	 * answers kick the steers' tick, which installs or holds on them: the
	 * first, one that differs, one given again after the last stopped
	 * standing -- another ruleset, past its age -- and no other. */
	{
		const struct cdx_wg_outer rx = {
			.wg = &wg0, .port = &wan, .saddr = peer.daddr, .daddr = peer.saddr,
			.sport = peer.dport, .dport = peer.sport, .rx = true,
		};
		struct cdx_wg_outer tx = rx;
		struct cdx_wg_ruleset now;
		unsigned long rx_cookie = 0, tx_cookie = 0, before;
		int r, answer;

		tx.rx = false;
		steer_kicks = 0;
		assert(!receive(&rx, &rx_cookie) && noted() == 1);
		r = (int)rx_cookie - 1;
		assert(r >= 0 && cdx_wg_outers[r].outer.rx);
		assert(!receive(&tx, &tx_cookie) && noted() == 2 && tx_cookie != rx_cookie);
		assert(judge((unsigned int)r, &got, true) == 1 && got.rx && steer_kicks == 1);
		assert(receive(&rx, &rx_cookie) && !receive(&tx, &tx_cookie));
		judge((unsigned int)r, &got, true);
		assert(steer_kicks == 1);
		judge((unsigned int)r, &got, false);
		assert(steer_kicks == 2 && !receive(&rx, &rx_cookie));
		init_net.nft.base_seq++;
		judge((unsigned int)r, &got, false);
		assert(steer_kicks == 3);
		jiffies += CDX_WG_OUTER_TTL;
		judge((unsigned int)r, &got, false);
		assert(steer_kicks == 4);
		/* An answer for the sent header of the same fields is not the
		 * received one's. */
		answer_for((unsigned int)r, &tx, NULL, true);
		assert(steer_kicks == 4 && !receive(&rx, &rx_cookie));
		/* A steer's own ask -- from its worker, bottom halves off -- is no
		 * use of the header; a frame's is. */
		before = cdx_wg_outers[r].used;
		jiffies += 5;
		cdx_wg_ruleset_read(&now);
		local_bh_disable();
		assert(cdx_wg_outer_find(&rx, &now, &answer, &used,
					 xfrm_flowtable_genid(&init_net) + 1,
					 LOOPBACK_IFINDEX) == r &&
		       answer == CDX_WG_OUTER_HELD && used == cdx_wg_outers[r].judged);
		local_bh_enable();
		assert(cdx_wg_outers[r].used == before);
		assert(!receive(&rx, &rx_cookie) && cdx_wg_outers[r].used == jiffies);
		cdx_wg_outer_forget();
	}

	/* A frame declined for want of an answer under the ruleset in force --
	 * a header just noted, a commit, an answer past its age -- asks the
	 * adapter for a pass now, rather than at its next interval: at most
	 * once a CDX_WG_OUTER_ASK_GAP, however many frames it declines. */
	cdx_wg_outer_judge_on(ask_pass, judge_now);
	assert(!grace_periods);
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
	cdx_wg_outer_judge_on(NULL, NULL);
	assert(grace_periods == 1);
	cookie = 0;
	init_net.nft.base_seq++;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(seal(&peer, &cookie) == false && !asks);
	cdx_wg_outer_forget();

	/* A saturating download starves the adapter's worker for seconds at a
	 * time (up to thirty measured): the seal's frames judge their own
	 * header then. An answer in use is judged again by a packet once it is
	 * CDX_WG_OUTER_REFRESH old, before it runs out, the outer conntrack
	 * entry pushed out as the packets would have: after the worker's
	 * answer, ten seconds of packets and no pass of the worker, none sent
	 * the slow way. */
	cdx_wg_outer_judge_on(ask_pass, judge_now);
	cookie = 0;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(!seal(&peer, &cookie));
	s = slot_of(&peer);
	judge((unsigned int)s, &got, true);
	seal_rc = 0;
	seal_judged = 0;
	seal_refresh = false;
	asks = 0;
	for (i = 0; i < 100; i++) {
		jiffies += HZ / 10;
		assert(seal(&peer, &cookie));
	}
	assert(seal_judged == 6 && seal_refresh && !asks);
	assert(time_before(jiffies, cdx_wg_outers[s].judged + CDX_WG_OUTER_REFRESH));
	/* The first packet of a header just noted judges it at once, and is
	 * sealed on what it found. */
	other = peer;
	other.sport = 0x3001;
	cookie2 = 0;
	assert(seal(&other, &cookie2) && seal_judged == 7 && !asks);
	/* A commit: the next packet judges under what replaced it and is sealed
	 * on what it found; a drop rule found holds it there and then, and the
	 * packets after it, judging nothing more until it is half its age. */
	jiffies += CDX_WG_OUTER_ASK_GAP;
	init_net.nft.base_seq++;
	assert(seal(&peer, &cookie) && seal_judged == 8);
	jiffies += CDX_WG_OUTER_ASK_GAP;
	init_net.nft.base_seq++;
	seal_rc = 1;
	assert(!seal(&peer, &cookie) && seal_judged == 9 && !asks);
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(!seal(&peer, &cookie) && seal_judged == 9 && !asks);
	/* Unloading, the adapter takes its judge away: no frame judges after. */
	cdx_wg_outer_judge_on(NULL, NULL);
	init_net.nft.base_seq++;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(!seal(&peer, &cookie) && seal_judged == 9);
	cdx_wg_outer_forget();

	/* Past cdx's exit nothing is noted. */
	cdx_wg_stopping = true;
	assert(!seal(&peer, &cookie) && !noted());

	assert(!rcu_depth && !bh_depth);
	puts("WireGuard fast path: seals only what the router's hooks let through, "
	     "under the ruleset judged");
	return 0;
}
