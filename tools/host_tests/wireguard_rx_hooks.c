/* Host harness for what the router's prerouting and input hooks make of a
 * steered WireGuard download (wireguard_rx_hooks.py): cdx's outer header
 * slots and its receive steers together, compiled from cdx_wg.c -- the worker
 * that installs a noted tuple, the tick, the question a steer asks of the
 * slots (cdx_wg_steer_hooks()) and the one its queue asks of every frame
 * (cdx_wg_may_receive()) -- over stand-ins for the flowtable adapter's
 * answers, WireGuard's (wg_fastpath_owns()), the classifier's steer entries,
 * the steer queues, the registrations and the work queues. */
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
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
typedef uint32_t __be32;
typedef uint16_t __be16;

/* 100 unless the build says otherwise: the test also runs at 1000, the
 * image's, and 250 (wireguard_rx_hooks.py). */
#ifndef HZ
#define HZ			100
#endif
#define IS_ENABLED(option)	(option)
#define CONFIG_NF_TABLES	1
#define __percpu
#define __rcu
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v)	(*(volatile __typeof__(x) *)&(x) = (v))
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v)	__atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define smp_wmb()		__atomic_thread_fence(__ATOMIC_RELEASE)
#define cmpxchg(p, o, n)	__sync_val_compare_and_swap((p), (o), (n))
#define xchg(p, v)		__atomic_exchange_n((p), (v), __ATOMIC_SEQ_CST)
typedef struct { int counter; } atomic_t;
#define atomic_set(v, i)	__atomic_store_n(&(v)->counter, (i), __ATOMIC_RELAXED)
#define atomic_read(v)		__atomic_load_n(&(v)->counter, __ATOMIC_RELAXED)
#define rcu_access_pointer(p)	(p)
#define EXPORT_SYMBOL_NS_GPL(sym, ns)
#define time_before(a, b)	((long)((a) - (b)) < 0)
#define max(a, b)		((a) > (b) ? (a) : (b))
#define min(a, b)		((a) < (b) ? (a) : (b))
#define min_t(t, a, b)		((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define IS_ERR(p)		((unsigned long)(p) >= (unsigned long)-4095)
#define PTR_ERR(p)		((long)(p))
#define fallthrough		__attribute__((__fallthrough__))

static unsigned long jiffies = 100000;
/* The monotonic clock a tripped queue's meter refills by, in nanoseconds, and
 * how a case lets time pass on it and on jiffies together. */
#define NSEC_PER_SEC		1000000000ULL
#define DIV_ROUND_UP(n, d)	(((n) + (d) - 1) / (d))
#define DIV_ROUND_UP_ULL(n, d)	DIV_ROUND_UP((unsigned long long)(n), (unsigned long long)(d))
#define max_t(t, a, b)		((t)(a) > (t)(b) ? (t)(a) : (t)(b))
static uint64_t mono_ns = 1000 * NSEC_PER_SEC;
static uint64_t ktime_get_mono_fast_ns(void) { return mono_ns; }
static void elapse(uint64_t ns)
{
	uint64_t ticks_before = mono_ns / (NSEC_PER_SEC / HZ);

	mono_ns += ns;
	jiffies += mono_ns / (NSEC_PER_SEC / HZ) - ticks_before;
}
static unsigned int jiffies_to_msecs(unsigned long j) { return (unsigned int)(j * 1000 / HZ); }

/* RCU, and the grace period the adapter's unload waits for. */
static int rcu_depth;
static bool rcu_read_lock_held(void) { return rcu_depth > 0; }
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }
#define rcu_dereference(p)	(p)
#define rcu_assign_pointer(p, v)	((p) = (v))
static void synchronize_rcu(void) { assert(!rcu_depth); }
#define RCU_LOCKDEP_WARN(c, s)	assert(!(c))

/* Bottom halves, which a slot's writer in process context holds off, and
 * softirq, which a steer queue's dequeue runs in. */
static int bh_depth;
static bool in_softirq_now;
static void local_bh_disable(void) { bh_depth++; }
static void local_bh_enable(void) { assert(bh_depth > 0); bh_depth--; }

/* A sequence count that catches a writer nobody excludes. */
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

/* The slots' lock, taken with bottom halves off, from process context and
 * from a frame's store in softirq. */
typedef struct { bool held; } spinlock_t;
#define DEFINE_SPINLOCK(name)	spinlock_t name = { false }
static void spin_lock_bh(spinlock_t *l) { assert(!l->held); bh_depth++; l->held = true; }
static void spin_unlock_bh(spinlock_t *l) { assert(l->held); l->held = false; bh_depth--; }
#define lockdep_assert_held(m)	assert((m)->held)

/* Logs: what the steers say, and how often a frame said its port has left
 * init_net. */
static unsigned int warned, held_said, foreign_said;
static const char *held_why = "";
static void pr_info(const char *fmt, ...)
{
	va_list ap;

	if (strstr(fmt, "not in init_net"))
		foreign_said++;
	if (!strstr(fmt, " held: "))
		return;
	held_said++;
	/* The pair, then the reason. */
	va_start(ap, fmt);
	(void)va_arg(ap, const void *);
	(void)va_arg(ap, unsigned int);
	(void)va_arg(ap, const void *);
	(void)va_arg(ap, unsigned int);
	held_why = va_arg(ap, const char *);
	va_end(ap);
}
/* And the lines saying a steer was quarantined (A535). */
static unsigned int quarantines_said;
static void pr_warn(const char *fmt, ...)
{
	if (strstr(fmt, " quarantined: "))
		quarantines_said++;
}
static void pr_warn_ratelimited(const char *fmt, ...) { warned++; }

/* The control mutex: the transaction. */
static bool transaction;
static void cdx_ft_begin(void) { assert(!transaction); transaction = true; }
static void cdx_ft_end(void) { assert(transaction); transaction = false; }
static void cdx_ft_assert_held(void) { assert(transaction); }
static bool cdx_ft_failed(void) { return false; }

/* The hooks and the rulesets' generations. */
enum { NF_INET_PRE_ROUTING, NF_INET_LOCAL_IN, NF_INET_FORWARD, NF_INET_LOCAL_OUT,
       NF_INET_POST_ROUTING, NF_INET_NUMHOOKS };
struct nf_hook_entries { int unused; };
static struct net {
	struct { unsigned int base_seq; } nft;
	struct { struct nf_hook_entries *hooks_ipv4[NF_INET_NUMHOOKS]; } nf;
	unsigned int xt_seq;
} init_net;
static unsigned int nf_xt_seq(const struct net *net) { return net->xt_seq; }
/* A device, the namespace it is in -- init_net while none is named -- and
 * the receive handler an upper device registers on it
 * (netdev_rx_handler_register()): an ipvlan's or a macvlan's, a bridge's. */
struct net_device { int ifindex; bool running; void *rx_handler; struct net *net; };
static struct net other_net;
#include "wireguard_xfrm_policy.h"

/* Work: the steers' worker, their tick -- armed a second on, or kicked at
 * once -- and the inline tick. */
struct work_struct { int unused; };
struct delayed_work { int unused; };
/* All of them on cdx's control queue: the steers' install and tick at nice 0
 * on the shared queues went seconds late under a saturating download (A456). */
static int cdx_ctl_wq_storage;
#define cdx_ctl_wq (&cdx_ctl_wq_storage)
static unsigned int queued, ticks_armed, kicks;
static struct work_struct cdx_wg_steer_work;
static struct delayed_work cdx_wg_steer_tick, cdx_wg_inline_work;
static bool queue_work(int *wq, struct work_struct *w)
{
	assert(wq == cdx_ctl_wq && w == &cdx_wg_steer_work);
	queued++;
	return true;
}
static bool queue_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
	assert(wq == cdx_ctl_wq);
	if (w == &cdx_wg_inline_work)
		return true;
	assert(w == &cdx_wg_steer_tick && delay == HZ);
	ticks_armed++;
	return true;
}
/* Kicked from process context, or from a frame's store in softirq: any
 * context may. */
static bool mod_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
	assert(wq == cdx_ctl_wq && w == &cdx_wg_steer_tick && !delay);
	kicks++;
	return true;
}

/* Devices and registrations. */
static bool netif_running(const struct net_device *dev) { return dev->running; }
static const char *netdev_name(const struct net_device *dev) { return "dev"; }
static inline struct net *dev_net(const struct net_device *dev)
{
	return dev->net ? dev->net : &init_net;
}
static bool net_eq(const struct net *a, const struct net *b) { return a == b; }

enum { CDX_WG_FREE, CDX_WG_OPEN, CDX_WG_GONE };
#define CDX_WG_DEVS 8
static struct cdx_wg_dev {
	struct net_device *dev;
	unsigned int state;
	u32 gen;
	int rx_cpu;
	unsigned long steers_reclaimed;
	unsigned long steers_quarantined;
} cdx_wg_devs[CDX_WG_DEVS];
static bool cdx_wg_stopping;
/* Whether a frame said its port has left init_net, until a table port
 * registers again. */
static bool cdx_wg_foreign_said;
static unsigned int wg_rx_spread = 1;

/* QMan and the classifier, as far as a steer uses them. */
struct qman_fq { u32 fqid; };
/* What a device's release puts the steers' queues in (portdefs.h). */
struct cdx_fq_drain { struct qman_fq *fq; int rc; u8 state; bool vdq; };
struct cpumask { int unused; };
static const struct cpumask affine;
static const struct cpumask *qman_affine_cpus(void) { return &affine; }
static unsigned int cpumask_weight(const struct cpumask *m) { return 4; }
static unsigned int cpumask_nth(unsigned int n, const struct cpumask *m) { return n; }

/* struct wg_fastpath_tx from patch 180; CDX_WG_OUTERS, struct cdx_wg_outer,
 * struct cdx_wg_ruleset and its read and compare from cdx_wg.h. */
#include "wireguard_rx_hooks_types.inc"

struct hw_ct { u32 fqid; bool linked; };
#define HW_ENTRIES		16
#define EN_EHASH_DELETE_UNSYNCED 7
static int install_rc;
static unsigned int entries_live, queues_live, queues_made, installs, deletes;
static struct hw_ct hw_entries[HW_ENTRIES];
static unsigned int cdx_wg_steer_cpu;

static void cdx_wg_steer_work_fn(struct work_struct *work);
static void cdx_wg_steer_kick(void);
struct cdx_wg_rxq;
static struct cdx_wg_rxq *cdx_wg_rxq_create(const struct cdx_wg_outer *rx,
					    struct cdx_wg_dev *w, u32 gen, unsigned int cpu,
					    bool ordered, struct qman_fq *hole);
static void cdx_wg_rxq_destroy(struct cdx_wg_rxq *q);
static void cdx_wg_rxq_abandon(struct cdx_wg_rxq *q);
static int cdx_ehash_steer4_add(struct net_device *in, __be32 saddr, __be32 daddr, __be16 sport,
				__be16 dport, u32 fqid, struct hw_ct **out);
static int cdx_ehash_steer_del(struct hw_ct *ct);
static bool cdx_destroy_fqs(struct cdx_fq_drain *d, unsigned int n);
static void cdx_wg_rxqs_release(const struct cdx_fq_drain *d, unsigned int n);

/* WireGuard's answer: whether a current peer sends from a tuple to the
 * listen port. */
static __be16 listen_port;
static __be32 peer_addr;
static __be16 peer_port;
static bool owns(struct net_device *wg, __be32 local, __be16 lport, __be32 remote, __be16 rport)
{
	assert(rcu_depth);
	return lport == listen_port && remote == peer_addr && rport == peer_port;
}
struct cdx_wg_ops { bool (*owns)(struct net_device *, __be32, __be16, __be32, __be16); };
static const struct cdx_wg_ops bound = { .owns = owns };
static const struct cdx_wg_ops __rcu *cdx_wg_ops = &bound;

/* A steer queue's per-CPU counters, which /proc/cdx_wireguard sums: none
 * here, where no frame is counted; the slots' states are what it shows. */
#define cdx_wg_total(q, f)	((void)(q), 0UL)

/* A tripped queue's lock, taken in softirq, never twice. */
static void spin_lock(spinlock_t *l) { assert(!l->held); l->held = true; }
static void spin_unlock(spinlock_t *l) { assert(l->held); l->held = false; }
#include "wireguard_punt_meter.h"
#include "wireguard_rx_hooks_production.inc"

static struct cdx_wg_rxq *cdx_wg_rxq_create(const struct cdx_wg_outer *rx,
					    struct cdx_wg_dev *w, u32 gen, unsigned int cpu,
					    bool ordered, struct qman_fq *hole)
{
	struct cdx_wg_rxq *q = calloc(1, sizeof(*q));

	assert(q && transaction && hole);
	q->rx = *rx;
	q->port = rx->port;
	q->wg = rx->wg;
	q->w = w;
	q->gen = gen;
	q->cpu = cpu;
	q->ordered = ordered;
	q->hole = hole;
	q->fq.fqid = 0x100 + queues_made++;
	queues_live++;
	return q;
}
static void cdx_wg_rxq_destroy(struct cdx_wg_rxq *q)
{
	unsigned int i;

	assert(transaction && queues_live);
	for (i = 0; i < HW_ENTRIES; i++)
		assert(!(hw_entries[i].linked && hw_entries[i].fqid == q->fq.fqid));
	queues_live--;
	free(q);
}
static void cdx_wg_rxq_abandon(struct cdx_wg_rxq *q)
{
	abort();
}
/* A device's release or exit: its steers out, their queues then torn down
 * together (cdx_wg_queues_destroy()), here one by one. */
static void cdx_wg_steers_drop(const struct net_device *wg)
{
	struct cdx_fq_drain d[CDX_WG_STEERS];
	unsigned int n = cdx_wg_steers_take(wg, d);

	cdx_destroy_fqs(d, n);
	cdx_wg_rxqs_release(d, n);
	cdx_wg_steer_unlinked();
}
/* The drain the steers' queues go out in together (devman.c): here each
 * queue's model teardown. */
static bool cdx_destroy_fqs(struct cdx_fq_drain *d, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		d[i].rc = 0;
	return true;
}
static void cdx_wg_rxqs_release(const struct cdx_fq_drain *d, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		cdx_wg_rxq_destroy((struct cdx_wg_rxq *)((char *)d[i].fq -
							 offsetof(struct cdx_wg_rxq, fq)));
}
static int cdx_ehash_steer4_add(struct net_device *in, __be32 saddr, __be32 daddr, __be16 sport,
				__be16 dport, u32 fqid, struct hw_ct **out)
{
	unsigned int i;

	assert(transaction);
	installs++;
	*out = NULL;
	if (install_rc)
		return install_rc;
	for (i = 0; hw_entries[i].linked; i++)
		assert(i + 1 < HW_ENTRIES);
	hw_entries[i] = (struct hw_ct){ .fqid = fqid, .linked = true };
	entries_live++;
	*out = &hw_entries[i];
	return 0;
}
static int cdx_ehash_steer_del(struct hw_ct *ct)
{
	assert(transaction && ct && ct->linked && entries_live);
	deletes++;
	entries_live--;
	ct->linked = false;
	return 0;
}

/* ---- the adapter, the seal, the steer queue ------------------------------- */

static struct net_device wg0 = { .ifindex = 7, .running = true },
			 wan = { .ifindex = 2, .running = true };
/* A VRF the port may be enslaved to. */
#define VRF_WAN	9
static struct nf_hook_entries list_a, list_b;
#define ROUTER	0x0100a8c0

/* The adapter's pass, as cdx asks for one. */
static unsigned int asks;
static void ask_pass(void)
{
	assert(rcu_depth);
	asks++;
}

static void answer(int i, bool clear);
static int rx_slot(void);

/* The adapter's judgement of one header at once (ft_wg_outer_judge_now()).
 *
 * A steer queue's frame asks it in softirq, under RCU, of the header it
 * carries, with `refresh`: `frame_rc` is its answer, by default none to be
 * had -- a ruleset moving under every walk -- so that what the adapter's
 * worker and the tick do is what decides, until a case says otherwise.
 *
 * A steer's worker asks it in process context, under RCU and the control
 * mutex, with bottom halves on, and pushes nothing out: `judge_rc` is its
 * answer; with `judge_moves` a commit lands just after its walk, and with
 * `judge_races` the adapter's worker then answers the header under what
 * replaced it, `race_clear`, before this judgement is kept. */
static int judge_rc, frame_rc = -EAGAIN;
static bool judge_moves, judge_races, race_clear, frame_refresh;
static unsigned int judged, frame_judged;
static struct cdx_wg_outer judged_header;
static int judge_now(const struct cdx_wg_outer *o, bool refresh, struct cdx_wg_ruleset *rs)
{
	if (in_softirq_now) {
		assert(rcu_depth && !transaction && !bh_depth && o->rx);
		frame_judged++;
		frame_refresh = refresh;
		cdx_wg_ruleset_read(rs);
		return frame_rc;
	}
	assert(rcu_depth && transaction && !bh_depth && !refresh);
	judged++;
	judged_header = *o;
	cdx_wg_ruleset_read(rs);
	if (judge_moves || judge_races)
		init_net.nft.base_seq++;
	if (judge_races)
		answer(rx_slot(), race_clear);
	return judge_rc;
}

/* Whether slot `i` holds an answer, `clear`, under the ruleset in force. */
static bool answered_now(int i, bool clear)
{
	struct cdx_wg_ruleset now;

	cdx_wg_ruleset_read(&now);
	return cdx_wg_outers[i].answered && cdx_wg_outers[i].clear == clear &&
	       cdx_wg_ruleset_eq(&cdx_wg_outers[i].rs, &now);
}

/* The adapter's worker's answer for slot `i` under the ruleset in force,
 * `clear`, from a walk that read the facts at `walked`. */
static void answer_walked(int i, bool clear, unsigned long walked)
{
	struct cdx_wg_ruleset rs;
	struct cdx_wg_outer got;
	unsigned long used;

	assert(i >= 0);
	rcu_depth++;
	assert(cdx_wg_outer_get((unsigned int)i, &got, &used) == 1);
	rcu_depth--;
	cdx_wg_ruleset_read(&rs);
	cdx_wg_outer_set((unsigned int)i, &got, &rs, clear, walked);
	assert(!bh_depth);
}

/* The same, from a walk just now. */
static void answer(int i, bool clear)
{
	answer_walked(i, clear, jiffies);
}

/* A frame sealed for the peer: the outer pair it was sealed with. */
static void sealed(void)
{
	const struct wg_fastpath_tx tx = {
		.dev = &wan, .saddr = ROUTER, .daddr = peer_addr,
		.sport = listen_port, .dport = peer_port,
	};

	in_softirq_now = true;
	cdx_wg_steer_note(&wg0, &tx);
	in_softirq_now = false;
}

/* A frame on a steer queue: whether it may go past the port's own receive. */
static bool frame(struct cdx_wg_rxq *q)
{
	bool r;

	in_softirq_now = true;
	rcu_depth++;
	r = cdx_wg_may_receive(q);
	rcu_depth--;
	in_softirq_now = false;
	assert(!bh_depth);
	return r;
}

static void work(void)
{
	cdx_wg_steer_work_fn(NULL);
	assert(!transaction && !rcu_depth && !bh_depth);
}

static void tick(void)
{
	cdx_wg_steer_tick_fn(NULL);
	assert(!transaction && !rcu_depth && !bh_depth);
}

/* The slot noting the peer's header, -1 for none. */
static int rx_slot(void)
{
	const struct cdx_wg_outer rx = {
		.wg = &wg0, .port = &wan, .saddr = peer_addr, .daddr = ROUTER,
		.sport = peer_port, .dport = listen_port, .rx = true,
	};
	unsigned int i;

	for (i = 0; i < CDX_WG_OUTERS; i++)
		if (cdx_wg_outers[i].state == CDX_WG_OUTER_NOTED &&
		    cdx_wg_outer_same(&cdx_wg_outers[i].outer, &rx))
			return (int)i;
	return -1;
}

/* Whether a frame sealed for the peer may go past the router's hooks, as the
 * seal asks before it notes the tuple (cdx_wg_may_send()): what a steer let
 * go by a quarantine needs to come back. Asked only where a VRF or a port
 * outside init_net answers it first: an answer for the header would be judged
 * and kept. */
static bool sendable(void)
{
	const struct cdx_wg_outer tx = {
		.wg = &wg0, .port = &wan, .saddr = ROUTER, .daddr = peer_addr,
		.sport = listen_port, .dport = peer_port,
	};
	unsigned long cookie = 0;
	bool r;

	in_softirq_now = true;
	rcu_depth++;
	r = cdx_wg_outer_may(&tx, &cookie);
	rcu_depth--;
	in_softirq_now = false;
	return r;
}

/* What /proc/cdx_wireguard shows of wg0's steers: installed, held,
 * quarantined now, each slot in one of them at most. */
static bool shown(unsigned int steers, unsigned int held, unsigned int quarantined)
{
	struct cdx_wg_rx_stats st;

	cdx_wg_steers_stats(&wg0, &st);
	return st.steers == steers && st.held == held && st.quarantined == quarantined &&
	       !st.failed;
}

int main(void)
{
	struct cdx_wg_steer *s = &cdx_wg_steers[0];
	struct cdx_wg_rxq *q;
	unsigned long used;
	unsigned int i;
	int slot, policy;

	for (i = 0; i < CDX_WG_OUTERS; i++)
		cdx_wg_outers[i].seq = (seqcount_t){ 0 };
	cdx_wg_outer_asked = jiffies - CDX_WG_OUTER_ASK_GAP;
	cdx_wg_outer_judge_on(ask_pass, judge_now);
	for (i = 0; i < NF_INET_NUMHOOKS; i++)
		init_net.nf.hooks_ipv4[i] = &list_a;
	cdx_wg_devs[0] = (struct cdx_wg_dev){ .dev = &wg0, .state = CDX_WG_OPEN, .gen = 1,
					      .rx_cpu = -1 };
	listen_port = htons(51840);
	peer_addr = 0x09006433;
	peer_port = htons(51840);

	/* A sealed frame notes the tuple; the worker finds a peer sending from
	 * it and no answer yet for what the router's prerouting and input hooks
	 * make of its packets, so it has the adapter judge them there and then
	 * -- the peer's header, on the port, for the device, unmarked -- and
	 * installs on that answer in the same pass: no pass of the adapter's
	 * worker, no tick, no late install, the queue carrying the header. */
	sealed();
	assert(s->state == CDX_WG_STEER_PENDING && queued == 1);
	work();
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && queues_live == 1);
	assert(judged == 1 && judged_header.rx && judged_header.saddr == peer_addr &&
	       judged_header.daddr == ROUTER && judged_header.sport == peer_port &&
	       judged_header.dport == listen_port && judged_header.port == &wan &&
	       judged_header.wg == &wg0 && !judged_header.mark);
	assert(ticks_armed == 1 && !asks && !kicks && !warned && !s->kept);
	slot = rx_slot();
	assert(slot >= 0 && cdx_wg_outers[slot].answered && cdx_wg_outers[slot].clear &&
	       cdx_wg_outers[slot].used == jiffies);
	q = s->rxq;
	assert(q && q->rx.rx && q->rx.saddr == peer_addr && q->rx.daddr == ROUTER &&
	       q->rx.sport == peer_port && q->rx.dport == listen_port && q->rx.port == &wan &&
	       q->rx.wg == &wg0);
	/* Installed, the seal notes nothing more; the tick finds the answer
	 * standing and judges nothing. */
	queued = 0;
	sealed();
	assert(!queued);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && judged == 1 && installs == 1);

	/* Each frame asks: through, under the answer kept and the ruleset
	 * judged, from the first, a use of the header. */
	jiffies += 1;
	assert(frame(q) && q->cookie == (unsigned long)slot + 1 && !asks);
	assert(cdx_wg_outers[slot].used == jiffies);
	/* A commit, a table replaced, a chain hooked at prerouting or input:
	 * the next frame takes the port's own receive, which crosses them,
	 * and asks the adapter; its answer under the new ruleset lets the
	 * frames past again. Forward's list is none of theirs. */
	asks = 0;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	init_net.nft.base_seq++;
	assert(!frame(q) && asks == 1);
	answer(slot, true);
	assert(frame(q));
	init_net.xt_seq++;
	assert(!frame(q));
	answer(slot, true);
	assert(frame(q));
	init_net.nf.hooks_ipv4[NF_INET_PRE_ROUTING] = &list_b;
	assert(!frame(q));
	answer(slot, true);
	assert(frame(q));
	init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN] = &list_b;
	assert(!frame(q));
	answer(slot, true);
	assert(frame(q));
	init_net.nf.hooks_ipv4[NF_INET_FORWARD] = &list_b;
	assert(frame(q));
	/* Only a ruleset that moved, or an answer that changed, kicks the
	 * tick: none of those answers did. */
	kicks = 0;
	answer(slot, true);
	assert(!kicks);

	/* A drop rule at input for the peer: the commit declines the next frame
	 * at once; the answer that holds it kicks the tick, which takes the
	 * entry out and keeps the tuple, and the queue, which delivers to the
	 * stack meanwhile: the hooks coming and going tear no queue down under
	 * the frames the portals hold of it (A442). */
	init_net.nft.base_seq++;
	assert(!frame(q));
	answer(slot, false);
	assert(kicks == 1 && !frame(q));
	tick();
	assert(s->state == CDX_WG_STEER_HELD && !entries_live && queues_live == 1 && deletes == 1);
	assert(held_said == 1 && s->rxq == q && !q->wg);
	/* It goes again: installed again, on the same queue, published to the
	 * device again. */
	init_net.nft.base_seq++;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && queues_made == 1);
	assert(s->rxq == q && q->wg == &wg0);
	assert(frame(q));

	/* An answer past its age, no frame asking: the tick has the tuple
	 * judged afresh -- a steer's own ask, no use of the header -- and keeps
	 * the answer, so the next frame goes past at once. One that holds it
	 * takes the steer out there and then. */
	used = cdx_wg_outers[slot].used;
	asks = 0;
	jiffies += CDX_WG_OUTER_TTL;
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && judged == 2 && !asks && entries_live == 1);
	assert(cdx_wg_outers[slot].used == used);
	jiffies += 1;
	assert(frame(q) && !asks && cdx_wg_outers[slot].used == jiffies);
	jiffies += CDX_WG_OUTER_TTL;
	judge_rc = 1;
	tick();
	assert(s->state == CDX_WG_STEER_HELD && judged == 3 && s->kept && !entries_live);
	assert(held_said == 2);
	judge_rc = 0;
	init_net.nft.base_seq++;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && judged == 3);
	q = s->rxq;
	assert(frame(q));

	/* A commit, and the tick judges the stale answer; another commit lands
	 * during its walk, and the adapter's worker answers under what
	 * replaced it first. The tick's answer, judged under a ruleset no
	 * longer in force, is dropped, not kept over the worker's: the frames
	 * go past on the worker's answer at once -- kept over it, they would
	 * decline until the worker, which judged under what is in force,
	 * judged again a second on. */
	init_net.nft.base_seq++;
	assert(!frame(q));
	judge_races = true;
	race_clear = true;
	used = judged;
	tick();
	judge_races = false;
	assert(judged == used + 1 && s->state == CDX_WG_STEER_INSTALLED && answered_now(slot, true));
	asks = 0;
	assert(frame(q) && !asks);
	/* Likewise when the worker's answer holds the peer: it stands, the
	 * frames are declined by it, and the tick it kicked takes the steer
	 * out. */
	init_net.nft.base_seq++;
	assert(!frame(q));
	judge_races = true;
	race_clear = false;
	kicks = 0;
	tick();
	judge_races = false;
	assert(kicks == 1 && answered_now(slot, false) && !frame(q));
	tick();
	assert(s->state == CDX_WG_STEER_HELD && !entries_live && s->kept && held_said == 3);
	init_net.nft.base_seq++;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1);
	q = s->rxq;
	assert(frame(q));

	/* The adapter forgets every header -- it unloads, or no device is left:
	 * the next frame notes the header again and takes the port's own
	 * receive; the tick judges it at once and keeps the steer. */
	cdx_wg_outer_forget();
	assert(!frame(q));
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && rx_slot() >= 0 && judged == 6);
	slot = rx_slot();
	assert(frame(q));

	/* A saturating download keeps the adapter's worker and the tick from
	 * running for seconds at a time (up to thirty measured): nothing but
	 * the frames renews an answer then. Each answer in use is judged again
	 * by a frame once it is CDX_WG_OUTER_REFRESH old, before it runs out:
	 * one frame walks, from softirq, pushing the outer conntrack entry out
	 * as the packets would have; the rest pass on the answer standing. Ten
	 * seconds of frames, no worker and no tick: none declined, none asks,
	 * one walk every CDX_WG_OUTER_REFRESH. */
	frame_rc = 0;
	frame_judged = 0;
	frame_refresh = false;
	asks = 0;
	assert(cdx_wg_outers[slot].judged == jiffies);
	for (i = 0; i < 100; i++) {
		jiffies += HZ / 10;
		assert(frame(q));
	}
	assert(!asks && frame_judged == 6 && frame_refresh && judged == 6);
	assert(time_before(jiffies, cdx_wg_outers[slot].judged + CDX_WG_OUTER_REFRESH));
	/* Two frames at once past that point -- a queue every CPU dequeues:
	 * the first walks, the second goes by the answer standing. A walk that
	 * gives no answer leaves the answer standing too, and is tried again
	 * once a CDX_WG_OUTER_ASK_GAP on, not by every frame. */
	jiffies = cdx_wg_outers[slot].judged + CDX_WG_OUTER_REFRESH;
	frame_rc = -EAGAIN;
	assert(frame(q) && frame_judged == 7);
	assert(frame(q) && frame_judged == 7);
	jiffies += CDX_WG_OUTER_ASK_GAP - 1;
	assert(frame(q) && frame_judged == 7);
	jiffies += 1;
	assert(frame(q) && frame_judged == 8);
	frame_rc = 0;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	assert(frame(q) && frame_judged == 9 && cdx_wg_outers[slot].judged == jiffies);
	/* A tunnel quiet past CDX_WG_OUTER_TTL: its next frame judges the
	 * answer afresh and goes past on it. */
	jiffies += CDX_WG_OUTER_TTL;
	assert(frame(q) && frame_judged == 10 && !asks);
	/* A commit: the next frame judges under what replaced it, there and
	 * then, and goes past on what it finds -- no pass of the worker's
	 * waited for. One that comes to hold the peer holds that frame, and
	 * the tick its answer kicks takes the steer out. */
	jiffies += CDX_WG_OUTER_ASK_GAP;
	init_net.nft.base_seq++;
	assert(frame(q) && frame_judged == 11 && !asks);
	jiffies += CDX_WG_OUTER_ASK_GAP;
	init_net.nft.base_seq++;
	frame_rc = 1;
	kicks = 0;
	assert(!frame(q) && frame_judged == 12 && kicks == 1 && !asks);
	assert(answered_now(slot, false));
	tick();
	assert(s->state == CDX_WG_STEER_HELD && !entries_live && s->kept && judged == 6);
	frame_rc = -EAGAIN;
	init_net.nft.base_seq++;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED);
	q = s->rxq;
	assert(frame(q));

	/* An answer's age runs from its walk, when it read the facts, not from
	 * its store, which the adapter's worker can make seconds later, starved
	 * in cond_resched(): one walked CDX_WG_OUTER_TTL - 2 ago stands two
	 * ticks more, and one walked CDX_WG_OUTER_TTL ago is refused. */
	jiffies += 2 * CDX_WG_OUTER_TTL;
	used = jiffies - (CDX_WG_OUTER_TTL - 2);
	answer_walked(slot, true, used);
	assert(cdx_wg_outers[slot].judged == used && frame(q));
	jiffies += 2;
	assert(!frame(q));
	answer_walked(slot, true, jiffies - CDX_WG_OUTER_TTL);
	assert(cdx_wg_outers[slot].judged == used && !frame(q));
	/* The worker walks the header, then sits starved while a frame judges
	 * it again and finds the peer held; the worker's store comes last.
	 * Walked before the frame's, it is refused: the frames stay held, and
	 * the tick the frame's answer kicked takes the steer out. */
	used = jiffies;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	frame_rc = 1;
	kicks = 0;
	assert(!frame(q) && answered_now(slot, false) && kicks == 1);
	frame_rc = -EAGAIN;
	answer_walked(slot, true, used);
	assert(answered_now(slot, false) && !frame(q));
	tick();
	assert(s->state == CDX_WG_STEER_HELD && !entries_live);
	init_net.nft.base_seq++;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED);
	q = s->rxq;
	assert(frame(q));
	/* A frame's walk that found no outer conntrack entry, or no memory in
	 * softirq, is no answer: the one standing stays, and no steer comes
	 * out for it. */
	jiffies += CDX_WG_OUTER_REFRESH;
	used = cdx_wg_outers[slot].judged;
	i = frame_judged;
	kicks = 0;
	frame_rc = -ENOMEM;
	assert(frame(q) && frame_judged == i + 1 && cdx_wg_outers[slot].judged == used && !kicks);
	jiffies += CDX_WG_OUTER_ASK_GAP;
	frame_rc = -ENOENT;
	assert(frame(q) && frame_judged == i + 2 && cdx_wg_outers[slot].judged == used && !kicks);
	frame_rc = -EAGAIN;

	/* A peer no longer sending from the tuple: out, whatever the hooks
	 * say, held or not. */
	listen_port = htons(51999);
	tick();
	assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live);
	listen_port = htons(51840);
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_INSTALLED);
	init_net.nft.base_seq++;
	answer(slot, false);
	tick();
	assert(s->state == CDX_WG_STEER_HELD);
	peer_port = htons(40000);
	tick();
	assert(s->state == CDX_WG_STEER_EMPTY && !s->kept);
	peer_port = htons(51840);
	/* Noted again while the peer's header still holds the answer that
	 * keeps it off: the worker holds the tuple, as that answer says, judges
	 * nothing afresh and installs nothing. */
	i = installs;
	used = judged;
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_HELD && installs == i && s->kept && !entries_live);
	assert(judged == used);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* An install that fails backs off; an answer that holds the tuple
	 * meanwhile holds it, its failures forgotten, and one that clears it
	 * installs at once. */
	init_net.nft.base_seq++;
	answer(slot, true);
	install_rc = -ENOSPC;
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_FAILED && s->fails == 1);
	init_net.nft.base_seq++;
	answer(slot, false);
	tick();
	assert(s->state == CDX_WG_STEER_HELD && !s->fails);
	install_rc = 0;
	init_net.nft.base_seq++;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* The adapter judges the new tuple's peer held: the worker holds it,
	 * kept, its answer stored, so the tick judges nothing until it goes
	 * stale; the adapter's answer that clears it kicks the tick, which
	 * installs. */
	cdx_wg_outer_forget();
	judge_rc = 1;
	used = judged;
	asks = 0;
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_HELD && s->kept && judged == used + 1 && !asks);
	slot = rx_slot();
	assert(slot >= 0 && cdx_wg_outers[slot].answered && !cdx_wg_outers[slot].clear);
	judge_rc = 0;
	tick();
	assert(s->state == CDX_WG_STEER_HELD && judged == used + 1);
	init_net.nft.base_seq++;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* No answer to be had now -- a ruleset that moved under every walk, or
	 * one that moved after the walk that judged it: the tuple waits held,
	 * not kept, the adapter's worker asked; and a tuple first noted long
	 * before its answer, for want of an answer alone, says so when it goes
	 * in (A456). */
	warned = 0;
	cdx_wg_outer_forget();
	judge_rc = -EAGAIN;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	asks = 0;
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_HELD && !s->kept && asks == 1 && !entries_live);
	slot = rx_slot();
	assert(slot >= 0 && !cdx_wg_outers[slot].answered);
	judge_rc = 0;
	judge_moves = true;
	jiffies += CDX_WG_OUTER_ASK_GAP;
	tick();
	assert(s->state == CDX_WG_STEER_HELD && !s->kept && asks == 2 && !entries_live);
	assert(!cdx_wg_outers[slot].answered);
	judge_moves = false;
	jiffies += 2 * HZ;
	answer(slot, true);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && warned == 1);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* A new tuple's walk overtaken by a commit, and the adapter's worker
	 * answering under what replaced it that the peer is held: the walk's
	 * answer is dropped and installs nothing; the worker's stands, and
	 * the tick keeps the tuple held by it. */
	cdx_wg_outer_forget();
	judge_races = true;
	race_clear = false;
	i = installs;
	sealed();
	work();
	judge_races = false;
	slot = rx_slot();
	assert(s->state == CDX_WG_STEER_HELD && installs == i && !entries_live);
	assert(slot >= 0 && answered_now(slot, false));
	tick();
	assert(s->state == CDX_WG_STEER_HELD && s->kept && installs == i);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* No adapter to judge it: held, not kept; installed by the first tick
	 * once one is there again. */
	cdx_wg_outer_forget();
	cdx_wg_outer_judge_on(NULL, NULL);
	used = judged;
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_HELD && !s->kept && judged == used);
	cdx_wg_outer_judge_on(ask_pass, judge_now);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && judged == used + 1);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* xfrm policy, as the socket's receive checks each datagram against
	 * it: asked of the peer's own outer flow -- the pair, UDP, delivered
	 * locally -- once a policy generation, the slot keeping the answer, by
	 * the steer queue's frames and the tick alike. An unrelated policy --
	 * another site's IPsec tunnel -- or one for the router's own sending
	 * leaves the steer up and its frames going past. */
	cdx_wg_outer_forget();
	judge_rc = 0;
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1);
	q = s->rxq;
	assert(frame(q));
	{
		const struct flowi4 *f = &xfrm_model.last[XFRM_POLICY_IN];
		unsigned int looked = xfrm_model.lookups[XFRM_POLICY_IN];
		int other_site, sending;

		assert(looked && f->saddr == peer_addr && f->daddr == ROUTER &&
		       f->fl4_sport == peer_port && f->fl4_dport == listen_port &&
		       f->flowi4_proto == IPPROTO_UDP && !f->flowi4_mark &&
		       f->flowi4_oif == LOOPBACK_IFINDEX && f->flowi4_iif == wan.ifindex);
		assert(frame(q) && xfrm_model.lookups[XFRM_POLICY_IN] == looked);
		other_site = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_IN, .saddr = 0x0a0a0a0a, .transform = true });
		sending = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_OUT, .daddr = peer_addr, .transform = true });
		assert(frame(q) && frame(q));
		assert(xfrm_model.lookups[XFRM_POLICY_IN] == looked + 1);
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1);
		xfrm_model_del(sending);
		xfrm_model_del(other_site);
	}

	/* A policy covering the tunnel's outer addresses, or a blocking
	 * default, added while a steer is up: the next frame takes the port's
	 * own receive, whose socket checks it against the inbound policy, and
	 * the tick holds the steer, saying why once, its entry out so frames
	 * stop going by its queue; nothing asks the adapter meanwhile. Once it
	 * goes, the next tick installs it again on the answer standing, and the
	 * frames go past. */
	{
		const unsigned int said = held_said, was_asks = asks, was_judged = judged,
				   was_frame_judged = frame_judged, was_kicks = kicks;
		int covering;

		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_IN, .saddr = peer_addr, .transform = true });
		assert(!frame(q));
		assert(!frame(q));
		tick();
		assert(s->state == CDX_WG_STEER_HELD && !entries_live && s->kept);
		assert(held_said == said + 1 && strstr(held_why, "xfrm"));
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 1);
		assert(!frame(q));
		assert(asks == was_asks && judged == was_judged &&
		       frame_judged == was_frame_judged && kicks == was_kicks);
		xfrm_model_del(covering);
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && s->rxq == q);
		assert(frame(q));
		xfrm_model_block(XFRM_POLICY_IN, true);
		assert(!frame(q));
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 2);
		xfrm_model_block(XFRM_POLICY_IN, false);
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && frame(q));
	}

	/* A held steer whose reason changes -- the hooks, then a covering
	 * policy as well, then the hooks alone again -- says so each time,
	 * and not again while it stays. */
	{
		const unsigned int said = held_said;
		int covering;

		slot = rx_slot();
		answer(slot, false);
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 1);
		assert(strstr(held_why, "hooks"));
		tick();
		assert(held_said == said + 1);
		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_IN, .saddr = peer_addr, .transform = true });
		tick();
		assert(held_said == said + 2 && strstr(held_why, "xfrm"));
		tick();
		assert(held_said == said + 2);
		xfrm_model_del(covering);
		tick();
		assert(held_said == said + 3 && strstr(held_why, "hooks"));
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 3);
		answer(slot, true);
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && held_said == said + 3);
	}

	/* A VRF in the port's namespace. Linux runs an enslaved port's packets
	 * past hooks with the master as their device and delivers them to a
	 * socket only as the VRF allows, none of which the fast path follows;
	 * and with the router's address in a VRF -- a route leaked into it --
	 * a port in none has its peer's packets delivered on that master,
	 * which inbound policy is then matched against. With no VRF, a policy
	 * for a VRF's device is no policy for the peer's packets; once one is
	 * made, the port enslaved to nothing and nothing else changed, the
	 * next frame takes the port's own receive and the tick holds the
	 * steer, saying why once -- a second VRF, or one of two gone, says
	 * nothing more -- neither asking the adapter nor looking policy up;
	 * with the last gone, the steer goes in again and the frames go past. */
	{
		const unsigned int said = held_said, was_asks = asks, was_judged = judged,
				   was_frame_judged = frame_judged;
		const struct flowi4 *f = &xfrm_model.last[XFRM_POLICY_IN];
		unsigned int looked;
		int vrf_block;

		vrf_block = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_IN, .ifindex = VRF_WAN, .transform = true });
		assert(frame(q) && f->flowi4_oif == LOOPBACK_IFINDEX);
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1);
		looked = xfrm_model.lookups[XFRM_POLICY_IN];
		l3mdev_masters = 1;
		assert(!frame(q) && !frame(q));
		tick();
		assert(s->state == CDX_WG_STEER_HELD && !entries_live);
		assert(held_said == said + 1 && strstr(held_why, "VRF"));
		l3mdev_masters = 2;
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 1 && !frame(q));
		l3mdev_masters = 1;
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 1 && !frame(q));
		assert(xfrm_model.lookups[XFRM_POLICY_IN] == looked && asks == was_asks &&
		       judged == was_judged && frame_judged == was_frame_judged);
		xfrm_model_del(vrf_block);
		l3mdev_masters = 0;
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && s->rxq == q);
		assert(frame(q));
	}

	/* An upper device riding the port with a receive handler, no VRF
	 * anywhere: an ipvlan in any mode, a macvlan, a bridge the port is a
	 * port of. Linux offers every frame the port receives to the handler
	 * before IP sees it, and the handler may hand it on as another
	 * device's -- an ipvlan what is addressed to a slave's address, routed
	 * as the slave in l3s mode; a macvlan what is addressed to its MAC,
	 * which ARP may have given out for the router's own address -- whose
	 * socket, policy and rules then take it. The next frame takes the
	 * port's own receive and the tick holds the steer, saying why once,
	 * asking nothing; with the upper gone the steer goes in again. One
	 * kind after another, a handler of each. */
	{
		static int ipvlan, macvlan, bridge;
		void *const handlers[] = { &ipvlan, &macvlan, &bridge };

		for (i = 0; i < 3; i++) {
			const unsigned int said = held_said, was_asks = asks, was_judged = judged;
			const unsigned int looked = xfrm_model.lookups[XFRM_POLICY_IN];

			wan.rx_handler = handlers[i];
			assert(!frame(q) && !frame(q));
			tick();
			assert(s->state == CDX_WG_STEER_HELD && !entries_live);
			assert(held_said == said + 1 && strstr(held_why, "receive handler"));
			tick();
			assert(s->state == CDX_WG_STEER_HELD && held_said == said + 1 && !frame(q));
			assert(xfrm_model.lookups[XFRM_POLICY_IN] == looked && asks == was_asks &&
			       judged == was_judged);
			wan.rx_handler = NULL;
			tick();
			assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && s->rxq == q);
			assert(frame(q));
		}
	}

	/* The port moved out of init_net, the one namespace whose devices,
	 * routes and policy the fast path follows, and whose VRFs alone cdx
	 * counts. The next frame takes the port's own receive, and the log
	 * says once that the port is not in init_net -- a held frame leaves no
	 * other trace -- and the tick holds the steer, saying why: the port's
	 * namespace, not a VRF, none having been made. Nothing is asked or
	 * looked up; moved back, the steer goes in again. */
	{
		const unsigned int said = held_said, was_asks = asks, was_judged = judged,
				   was_foreign = foreign_said;
		const unsigned int looked = xfrm_model.lookups[XFRM_POLICY_IN];

		wan.net = &other_net;
		assert(!frame(q) && !frame(q));
		assert(foreign_said == was_foreign + 1);
		tick();
		assert(s->state == CDX_WG_STEER_HELD && !entries_live);
		assert(held_said == said + 1 && strstr(held_why, "not in init_net") &&
		       !strstr(held_why, "VRF"));
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 1 && !frame(q));
		assert(foreign_said == was_foreign + 1);
		assert(xfrm_model.lookups[XFRM_POLICY_IN] == looked && asks == was_asks &&
		       judged == was_judged);
		wan.net = NULL;
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && s->rxq == q);
		assert(frame(q));
	}

	/* A tripped queue (A535) whose tick waits for the transaction: what it
	 * still holds goes to the port's own receive, past the exception
	 * policer, so the queue meters it at that policer's rate -- read off the
	 * punt profile at the install, a change to it at the next one -- and
	 * drops the rest. Ten times what the meter allows in a second, offered
	 * over that second, lets through no more than its burst and a second's
	 * rate, and nearly all of that rate -- at the default profile's 195312
	 * a second with a burst of 64, offered in a batch a millisecond, as
	 * NAPI hands frames over, the burst alone would let through 64 a batch;
	 * a profile in byte mode meters bytes, its kbit/s as bytes; with no
	 * profile, nothing goes through. */
	{
		unsigned int sent, passed, i, t;

		assert(q->meter.rate == punt_rate && q->meter.burst == punt_burst && !q->meter.bytes);
		q->quarantined = true;
		cdx_ft_begin();
		sent = passed = 0;
		for (t = 0; t < 1000; t++, elapse(NSEC_PER_SEC / 1000))
			for (i = 0; i < 10 * punt_rate / 1000; i++, sent++)
				passed += cdx_wg_rx_tripped(q, 64);
		cdx_ft_end();
		assert(sent >= 10 * (punt_rate - 1000));
		assert(passed >= punt_rate * 95 / 100 && passed <= punt_rate + punt_burst);
		/* A slow profile, its first second offered in one batch a tick. */
		punt_rate = 1000;
		punt_burst = 64;
		cdx_wg_rxq_meter(q, cdx_wg_punt_meter());
		assert(q->meter.rate == 1000 && !punt_locked);
		q->trip_started = false;
		sent = passed = 0;
		for (t = 0; t < HZ; t++, elapse(NSEC_PER_SEC / HZ))
			for (i = 0; i < 10 * 1000 / HZ + (t ? 0 : 10 * punt_burst); i++, sent++)
				passed += cdx_wg_rx_tripped(q, 1514);
		assert(sent == 10 * (punt_burst + 1000));
		assert(passed <= punt_burst + 1000 && passed >= 1000 * 95 / 100);
		/* An idle spell fills the bucket to its burst, no further. */
		elapse(5 * NSEC_PER_SEC);
		for (passed = i = 0; i < 1000; i++)
			passed += cdx_wg_rx_tripped(q, 1514);
		assert(passed == punt_burst);
		/* The bucket drained, a frame whose clock reads earlier than the
		 * last one's -- another CPU of an ordered queue that read it first
		 * and took the lock after, or the fast clock stepping back at a
		 * timekeeper update -- is credited nothing, however often, and
		 * moves the bucket's time back for none after it. */
		mono_ns -= 1;
		for (passed = i = 0; i < 1000; i++)
			passed += cdx_wg_rx_tripped(q, 1514);
		assert(!passed);
		mono_ns += 1;
		for (passed = i = 0; i < 1000; i++)
			passed += cdx_wg_rx_tripped(q, 1514);
		assert(!passed);
		/* In byte mode: 80 kbit/s is 10000 bytes a second, a burst of
		 * 3000 bytes two full frames. */
		punt_bytes = true;
		punt_rate = 80;
		punt_burst = 3000;
		cdx_wg_rxq_meter(q, cdx_wg_punt_meter());
		assert(q->meter.bytes && q->meter.rate == 10000);
		elapse(5 * NSEC_PER_SEC);
		for (passed = i = 0; i < 100; i++)
			passed += cdx_wg_rx_tripped(q, 1500);
		assert(passed == 2);
		elapse(NSEC_PER_SEC);
		for (passed = i = 0; i < 100; i++)
			passed += cdx_wg_rx_tripped(q, 1500);
		assert(passed == 2);
		/* No profile: nothing. */
		punt_none = true;
		cdx_wg_rxq_meter(q, cdx_wg_punt_meter());
		elapse(5 * NSEC_PER_SEC);
		for (passed = i = 0; i < 100; i++)
			passed += cdx_wg_rx_tripped(q, 64);
		assert(!passed);
		punt_none = punt_bytes = false;
		punt_rate = 195312;
		punt_burst = 64;
		cdx_wg_rxq_meter(q, cdx_wg_punt_meter());
		q->quarantined = false;
		q->trip_started = false;
	}

	/* A steer quarantined for a burst of refused datagrams (A535) under
	 * a hold, or held while quarantined: nothing goes back in while either
	 * stands, the quarantine's end included; each is said once as it comes,
	 * and again only when what holds the tuple changes; and the device's
	 * line counts the slot as one thing at a time. */
	{
		const unsigned int said = held_said, was_said = quarantines_said;
		const unsigned long was_quarantined = cdx_wg_devs[0].steers_quarantined;
		static int ipvlan_handler;
		unsigned int was_installs, looked, foreign;
		int covering;

		/* A VRF made with the steer up: held, said once, the queue kept.
		 * Its frames had tripped it as the hold landed: the next tick
		 * quarantines it, the queue torn down, said once, and nothing
		 * is said held over it. */
		l3mdev_masters = 1;
		tick();
		assert(s->state == CDX_WG_STEER_HELD && s->rxq == q && held_said == said + 1);
		assert(shown(0, 1, 0));
		q->quarantined = true;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && !s->rxq && !queues_live &&
		       !entries_live);
		assert(quarantines_said == was_said + 1 && held_said == said + 1);
		assert(cdx_wg_devs[0].steers_quarantined == was_quarantined + 1 && shown(0, 0, 1));
		/* Its time over with the VRF still there: the tick notes the
		 * tuple again, nothing installed or said, though the seal, held
		 * off too, would note nothing; the worker judges it as a new one
		 * and holds it, said once for the VRF; the ticks say nothing more
		 * and install nothing while it stands. */
		was_installs = installs;
		jiffies = s->retry;
		tick();
		assert(s->state == CDX_WG_STEER_PENDING && installs == was_installs);
		assert(held_said == said + 1 && quarantines_said == was_said + 1 && shown(0, 0, 0));
		assert(!sendable());
		work();
		assert(s->state == CDX_WG_STEER_HELD && !s->rxq && installs == was_installs);
		assert(held_said == said + 2 && strstr(held_why, "VRF") && shown(0, 1, 0));
		tick();
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 2 &&
		       installs == was_installs);
		/* The VRF gone: installed on a fresh queue, nothing counted on
		 * it. */
		l3mdev_masters = 0;
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && s->rxq && !s->rxq->quarantined);
		assert(entries_live == 1 && queues_live == 1 && shown(1, 0, 0));
		q = s->rxq;
		assert(frame(q));

		/* The same under a covering policy, which holds the peer's
		 * packets but not the router's own sending: noted again at the
		 * quarantine's end, the worker holds it once more, said once, and
		 * nothing goes in until the policy goes. While quarantined,
		 * nothing is judged or looked up. */
		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_IN, .saddr = peer_addr, .transform = true });
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 3 &&
		       strstr(held_why, "xfrm"));
		q->quarantined = true;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && !queues_live && shown(0, 0, 1));
		assert(quarantines_said == was_said + 2 && held_said == said + 3);
		looked = xfrm_model.lookups[XFRM_POLICY_IN];
		was_installs = installs;
		jiffies = s->retry - 1;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED &&
		       xfrm_model.lookups[XFRM_POLICY_IN] == looked);
		jiffies = s->retry;
		tick();
		assert(s->state == CDX_WG_STEER_PENDING && shown(0, 0, 0));
		work();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 4 &&
		       strstr(held_why, "xfrm") && installs == was_installs && shown(0, 1, 0));
		tick();
		assert(held_said == said + 4 && installs == was_installs);
		xfrm_model_del(covering);
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && !s->rxq->quarantined && shown(1, 0, 0));
		q = s->rxq;

		/* A VRF made while quarantined: the quarantine runs its time,
		 * nothing said held and nothing looked up meanwhile; noted again
		 * at its end, the tuple is held for the VRF. A covering policy
		 * added under the VRF says nothing new, the VRF holding it first;
		 * the VRF gone under the policy says so once, and once the
		 * policy goes too the steer is back. */
		was_installs = installs;
		q->quarantined = true;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && quarantines_said == was_said + 3);
		l3mdev_masters = 1;
		looked = xfrm_model.lookups[XFRM_POLICY_IN];
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && held_said == said + 4 &&
		       xfrm_model.lookups[XFRM_POLICY_IN] == looked && shown(0, 0, 1));
		jiffies = s->retry;
		tick();
		assert(s->state == CDX_WG_STEER_PENDING && held_said == said + 4 && !sendable());
		work();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 5 &&
		       strstr(held_why, "VRF"));
		covering = xfrm_model_add((struct xfrm_model_policy){
			.dir = XFRM_POLICY_IN, .saddr = peer_addr, .transform = true });
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 5);
		l3mdev_masters = 0;
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 6 &&
		       strstr(held_why, "xfrm"));
		tick();
		assert(held_said == said + 6 && installs == was_installs);
		xfrm_model_del(covering);
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && shown(1, 0, 0));
		assert(quarantines_said == was_said + 3 &&
		       cdx_wg_devs[0].steers_quarantined == was_quarantined + 3);
		q = s->rxq;
		assert(frame(q));

		/* A receive handler on the port -- an ipvlan's, in any mode --
		 * which holds the steers but not the seal. Come while
		 * quarantined: the quarantine runs its time, nothing said held;
		 * noted again at its end, the worker holds it for the handler,
		 * said once, and the ticks install nothing while it stands. */
		was_installs = installs;
		q->quarantined = true;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && quarantines_said == was_said + 4);
		wan.rx_handler = &ipvlan_handler;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && held_said == said + 6 &&
		       shown(0, 0, 1));
		jiffies = s->retry;
		tick();
		assert(s->state == CDX_WG_STEER_PENDING && held_said == said + 6 && shown(0, 0, 0));
		work();
		assert(s->state == CDX_WG_STEER_HELD && !s->rxq && held_said == said + 7 &&
		       strstr(held_why, "receive handler") && shown(0, 1, 0));
		tick();
		tick();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 7 &&
		       installs == was_installs);
		wan.rx_handler = NULL;
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && !s->rxq->quarantined && shown(1, 0, 0));
		q = s->rxq;

		/* Come with the steer up: held, said once, the queue kept; its
		 * frames had tripped it as the hold landed, so the next tick
		 * quarantines it, said once and nothing said held over it; noted
		 * again at its end, the tuple is held for the handler again, said
		 * once, until it goes. */
		was_installs = installs;
		wan.rx_handler = &ipvlan_handler;
		tick();
		assert(s->state == CDX_WG_STEER_HELD && s->rxq == q && held_said == said + 8 &&
		       strstr(held_why, "receive handler") && shown(0, 1, 0));
		q->quarantined = true;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && !queues_live && !entries_live);
		assert(quarantines_said == was_said + 5 && held_said == said + 8 && shown(0, 0, 1));
		jiffies = s->retry;
		tick();
		assert(s->state == CDX_WG_STEER_PENDING && installs == was_installs);
		work();
		assert(s->state == CDX_WG_STEER_HELD && held_said == said + 9 &&
		       strstr(held_why, "receive handler") && installs == was_installs);
		tick();
		assert(held_said == said + 9 && installs == was_installs);
		wan.rx_handler = NULL;
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && !s->rxq->quarantined && shown(1, 0, 0));
		q = s->rxq;

		/* The port moved out of init_net while quarantined, which holds
		 * the seal as a VRF does: the quarantine runs its time, nothing
		 * said held or looked up; the seal notes nothing while the port is
		 * away, and the port's line is said at most once. Noted again at
		 * the quarantine's end, the tuple is held for the namespace, said
		 * once; moved back, the steer goes in on a fresh queue. */
		was_installs = installs;
		q->quarantined = true;
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && quarantines_said == was_said + 6);
		foreign = foreign_said;
		wan.net = &other_net;
		looked = xfrm_model.lookups[XFRM_POLICY_IN];
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && held_said == said + 9 &&
		       xfrm_model.lookups[XFRM_POLICY_IN] == looked && shown(0, 0, 1));
		jiffies = s->retry;
		tick();
		assert(s->state == CDX_WG_STEER_PENDING && held_said == said + 9 && shown(0, 0, 0));
		assert(!sendable() && !sendable() && foreign_said - foreign <= 1);
		work();
		assert(s->state == CDX_WG_STEER_HELD && !s->rxq && held_said == said + 10 &&
		       strstr(held_why, "not in init_net") && installs == was_installs);
		tick();
		assert(held_said == said + 10 && installs == was_installs && shown(0, 1, 0));
		wan.net = NULL;
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && !s->rxq->quarantined && shown(1, 0, 0));
		assert(quarantines_said == was_said + 6 &&
		       cdx_wg_devs[0].steers_quarantined == was_quarantined + 6);
		q = s->rxq;
		assert(frame(q));
	}
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* A tuple first noted while a covering policy stands -- an IPsec
	 * policy for the peer set at boot -- is held without being judged, the
	 * worker saying why once and the tick no more, and installed by the
	 * first tick once it goes. */
	cdx_wg_outer_forget();
	policy = xfrm_model_add((struct xfrm_model_policy){
		.dir = XFRM_POLICY_IN, .saddr = peer_addr, .transform = true });
	used = judged;
	i = asks;
	held_said = 0;
	held_why = "";
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_HELD && s->kept && !entries_live);
	assert(held_said == 1 && strstr(held_why, "xfrm"));
	tick();
	assert(s->state == CDX_WG_STEER_HELD && judged == used && asks == i);
	assert(held_said == 1);
	xfrm_model_del(policy);
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && judged == used + 1 && entries_live == 1);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();

	/* Every outer slot taken: the peer's header has nowhere to be noted,
	 * so no answer can come, and the tuple waits held. */
	cdx_wg_outer_forget();
	for (i = 0; i < CDX_WG_OUTERS; i++) {
		struct cdx_wg_outer other = { .wg = &wg0, .port = &wan, .saddr = i + 1, .rx = true };
		unsigned long cookie = 0;

		in_softirq_now = true;
		rcu_depth++;
		assert(!cdx_wg_outer_may(&other, &cookie) && cookie);
		rcu_depth--;
		in_softirq_now = false;
	}
	sealed();
	work();
	assert(s->state == CDX_WG_STEER_HELD && rx_slot() < 0 && !entries_live);
	tick();
	assert(s->state == CDX_WG_STEER_HELD);

	/* A registration's release drops its tuples, held ones included. */
	cdx_ft_begin();
	cdx_wg_steers_drop(&wg0);
	cdx_ft_end();
	assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live);
	cdx_wg_outer_forget();

	assert(!rcu_depth && !bh_depth && !transaction);
	puts("WireGuard steers: steers stand only past hooks that let the peer through, "
	     "and every frame asks again");
	return 0;
}
