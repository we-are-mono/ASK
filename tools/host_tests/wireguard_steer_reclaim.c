/* Host harness for WireGuard's receive steers (wireguard_steer_reclaim.py):
 * the steer slots, their note from the seal, their install and delete, the
 * worker that installs what was noted and the tick that takes out what no
 * peer sends on any more and tries a failed install again, compiled from
 * cdx_wg.c, over stand-ins for WireGuard's answer (wg_fastpath_owns()), the
 * classifier's steer entries, the steer queues and the registrations. */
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

#define HZ			100
#define __percpu
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v)	(*(volatile __typeof__(x) *)&(x) = (v))
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v)	__atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define smp_wmb()		__atomic_thread_fence(__ATOMIC_RELEASE)
#define cmpxchg(p, o, n)	__sync_val_compare_and_swap((p), (o), (n))
typedef struct { int counter; } atomic_t;
#define atomic_set(v, i)	__atomic_store_n(&(v)->counter, (i), __ATOMIC_RELAXED)
#define atomic_read(v)		__atomic_load_n(&(v)->counter, __ATOMIC_RELAXED)
#define atomic_inc_return(v)	__atomic_add_fetch(&(v)->counter, 1, __ATOMIC_RELAXED)
/* One CPU: a steer queue's per-CPU counters are one set. */
#define this_cpu_inc(x)		((x)++)
#define cdx_wg_count(q, f)	this_cpu_inc((q)->pc->f)
#define cdx_wg_total(q, f)	((q)->pc->f)
#define max(a, b)		((a) > (b) ? (a) : (b))
#define rcu_dereference(p)	(p)
#define __rcu
#define time_before(a, b)	((long)((a) - (b)) < 0)
#define time_after(a, b)	time_before(b, a)
#define time_after_eq(a, b)	((long)((a) - (b)) >= 0)
#define min(a, b)		((a) < (b) ? (a) : (b))
#define min_t(t, a, b)		((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define IS_ERR(p)		((unsigned long)(p) >= (unsigned long)-4095)
#define PTR_ERR(p)		((long)(p))
#define ERR_PTR(e)		((void *)(long)(e))
#define fallthrough		__attribute__((__fallthrough__))

static unsigned long jiffies = 100000;
static unsigned int jiffies_to_msecs(unsigned long j) { return (unsigned int)(j * 1000 / HZ); }

static int rcu_depth;
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }

static void pr_info(const char *fmt, ...) { (void)fmt; }
/* The lines that warn, the last one kept: a quarantine says so once. */
static unsigned int warnings;
static char warned[256];
static void pr_warn(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(warned, sizeof(warned), fmt, ap);
    va_end(ap);
    warnings++;
}
static void pr_warn_ratelimited(const char *fmt, ...) { (void)fmt; }
/* The line once a boot saying a queue tripped with nothing to meter by. */
static unsigned int warned_once;
static void pr_warn_once(const char *fmt, ...)
{
    assert(strstr(fmt, "no exception policer profile"));
    warned_once++;
}

/* The control mutex: the transaction. */
static bool transaction;
static void cdx_ft_begin(void) { assert(!transaction); transaction = true; }
static void cdx_ft_end(void) { assert(transaction); transaction = false; }
static void cdx_ft_assert_held(void) { assert(transaction); }
/* A delete the datapath could not prove latched: inserts refused until the
 * restart that settles it. */
static bool latched;
static bool cdx_ft_failed(void) { return latched; }

/* Work. */
struct work_struct { int unused; };
struct delayed_work { int unused; };
/* All of them on cdx's control queue: the steers' install and tick at nice 0
 * on the shared queues went seconds late under a saturating download (A456). */
static int cdx_ctl_wq_storage;
#define cdx_ctl_wq (&cdx_ctl_wq_storage)
static unsigned int queued, ticks_armed, inlines_armed;
static struct work_struct cdx_wg_steer_work;
static struct delayed_work cdx_wg_steer_tick, cdx_wg_inline_work;
static bool queue_work(int *wq, struct work_struct *w)
{
	assert(wq == cdx_ctl_wq && w == &cdx_wg_steer_work);
	queued++;
	return true;
}
/* The tick, kicked to run now: by a steer queue past its burst of refusals,
 * from softirq. */
static unsigned int kicks;
static void cdx_wg_steer_kick(void) { kicks++; }
static bool queue_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
	assert(wq == cdx_ctl_wq && delay == HZ);
	if (w == &cdx_wg_inline_work) {
		inlines_armed++;
		return true;
	}
	assert(w == &cdx_wg_steer_tick);
	ticks_armed++;
	return true;
}

/* Devices and registrations. */
struct net_device { int ifindex; bool running; };
static bool netif_running(const struct net_device *dev) { return dev->running; }
static const char *netdev_name(const struct net_device *dev) { return "dev"; }

enum { CDX_WG_FREE, CDX_WG_OPEN, CDX_WG_GONE };
#define CDX_WG_DEVS 8
struct cdx_wg_dev {
	struct net_device *dev;
	unsigned int state;
	u32 gen;
	int rx_cpu;
	unsigned long steers_reclaimed;
	unsigned long steers_quarantined;
};
static struct cdx_wg_dev cdx_wg_devs[CDX_WG_DEVS];
static bool cdx_wg_stopping;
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

/* WireGuard's fast path, as far as the steers read it. */
#include "wireguard_steer_reclaim_types.inc"

/* The slots, their queues and the rest from cdx_wg.c. An entry names the
 * queue it enqueues to, and stays linked until a delete proves it out of
 * every chain -- a queue destroyed while one still names it would take the
 * classifier's next enqueue. */
struct hw_ct { u32 fqid; bool linked; };
#define HW_ENTRIES		64
#define EN_EHASH_DELETE_UNSYNCED 7
static int install_rc, delete_rc;
static unsigned int entries_live, queues_live, queues_made, queues_abandoned, installs, deletes;
static struct hw_ct hw_entries[HW_ENTRIES];
static unsigned int cdx_wg_steer_cpu;

static void cdx_wg_steer_work_fn(struct work_struct *work);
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

/* What the router's prerouting and input hooks make of a peer's packets:
 * nothing, here, unless a case holds them; wireguard_rx_hooks.py judges the
 * steers by them. */
struct cdx_wg_steer;
static bool hooks_hold;
static int cdx_wg_steer_hooks(const struct cdx_wg_steer *s, const char **why)
{
	assert(transaction);
	*why = "held";
	return hooks_hold ? CDX_WG_OUTER_HELD : CDX_WG_OUTER_CLEAR;
}

/* What the production abandon pins: the module, here a count. */
struct module { int unused; };
static struct module this_module;
#define THIS_MODULE (&this_module)
static unsigned int module_pins;
static void __module_get(struct module *m) { assert(m == THIS_MODULE); module_pins++; }

/* A tripped queue's lock: one CPU here. */
typedef struct { int unused; } spinlock_t;
#include "wireguard_punt_meter.h"
#include "wireguard_steer_reclaim_production.inc"

static struct cdx_wg_rxq *cdx_wg_rxq_create(const struct cdx_wg_outer *rx,
					    struct cdx_wg_dev *w, u32 gen, unsigned int cpu,
					    bool ordered, struct qman_fq *hole)
{
	struct cdx_wg_rxq *q = calloc(1, sizeof(*q));

	assert(q && transaction && rx->rx && hole);
	q->rx = *rx;
	q->port = rx->port;
	q->wg = rx->wg;
	q->w = w;
	q->gen = gen;
	q->cpu = cpu;
	q->ordered = ordered;
	q->hole = hole;
	q->fq.fqid = 0x100 + queues_made++;
	q->pc = calloc(1, sizeof(*q->pc));
	assert(q->pc);
	/* As cdx_wg_rxq_create() starts its window of refusals. */
	q->refused_since = jiffies;
	queues_live++;
	return q;
}
static void cdx_wg_rxq_destroy(struct cdx_wg_rxq *q)
{
	unsigned int i;

	assert(transaction && queues_live);
	/* The entry first: nothing linked may still enqueue to it. */
	for (i = 0; i < HW_ENTRIES; i++)
		assert(!(hw_entries[i].linked && hw_entries[i].fqid == q->fq.fqid));
	queues_live--;
	free(q->pc);
	free(q);
}
/* cdx's abandonment, and what it left the queue as: one still in service,
 * handing what arrives to the stack. Then freed, as nothing here arrives. */
static void cdx_wg_rxq_abandon(struct cdx_wg_rxq *q)
{
	assert(transaction);
	cdx_wg_rxq_abandon_production(q);
	assert(!q->wg);
	queues_abandoned++;
	queues_live--;
	free(q->pc);
	free(q);
}
/* The drain a tick pass, a device's release or exit takes the steers'
 * queues out in, once for all of them (devman.c): here each queue's model
 * teardown, the drains counted. */
static unsigned int drains;
static bool cdx_destroy_fqs(struct cdx_fq_drain *d, unsigned int n)
{
	unsigned int i;

	drains += n > 0;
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
/* A device's release or exit: its steers out, their queues then torn down
 * together (cdx_wg_queues_destroy()). */
static void cdx_wg_steers_drop(const struct net_device *wg)
{
	struct cdx_fq_drain d[CDX_WG_STEERS];
	unsigned int n = cdx_wg_steers_take(wg, d);

	cdx_destroy_fqs(d, n);
	cdx_wg_rxqs_release(d, n);
	cdx_wg_steer_unlinked();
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
	/* Unsynced is out of every chain; anything else may still be linked,
	 * and the queue it names is abandoned to the restart. */
	if (!delete_rc || delete_rc == EN_EHASH_DELETE_UNSYNCED)
		ct->linked = false;
	return delete_rc;
}

static struct net_device wg0 = { 7, true }, wg1 = { 8, true }, wan = { 2, true };

/* A frame sealed for the peer: the outer pair it was sealed with. */
static void sealed(struct net_device *wg, __be16 sport)
{
	const struct wg_fastpath_tx tx = {
		.dev = &wan, .saddr = 0x0100a8c0, .daddr = peer_addr,
		.sport = sport, .dport = peer_port,
	};

	cdx_wg_steer_note(wg, &tx);
}

static unsigned int in_state(unsigned int state)
{
	unsigned int i, n = 0;

	for (i = 0; i < CDX_WG_STEERS; i++)
		n += cdx_wg_steers[i].state == state;
	return n;
}

static void tick(void)
{
	ticks_armed = 0;
	cdx_wg_steer_tick_fn(NULL);
	assert(!transaction && !rcu_depth);
}

/* Quarantined slot `s`'s time over: noted again, the worker asked; then let
 * go, its peer gone, for the next case to start from no slot in use. */
static void over(struct cdx_wg_steer *s)
{
	jiffies = s->retry;
	queued = 0;
	tick();
	assert(s->state == CDX_WG_STEER_PENDING && queued == 1);
	listen_port = htons(3);
	cdx_wg_steer_work_fn(NULL);
	listen_port = htons(51999);
	assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live);
}

int main(void)
{
	struct cdx_wg_steer *s;
	unsigned long wait;
	unsigned int i, made;

	cdx_wg_devs[0] = (struct cdx_wg_dev){ .dev = &wg0, .state = CDX_WG_OPEN, .gen = 1, .rx_cpu = -1 };
	cdx_wg_devs[1] = (struct cdx_wg_dev){ .dev = &wg1, .state = CDX_WG_OPEN, .gen = 1, .rx_cpu = -1 };
	listen_port = htons(51840);
	peer_addr = 0x09006433;
	peer_port = htons(51840);

	/* A sealed frame notes its tuple; the worker installs the steer for
	 * the peer's reverse of it, and arms the tick. */
	sealed(&wg0, listen_port);
	assert(in_state(CDX_WG_STEER_PENDING) == 1 && queued == 1);
	ticks_armed = 0;
	cdx_wg_steer_work_fn(NULL);
	s = &cdx_wg_steers[0];
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && queues_live == 1);
	assert(s->saddr == peer_addr && s->sport == peer_port && s->dport == listen_port);
	assert(ticks_armed == 1);
	/* While the peer still sends from there to the listen port, the tick
	 * leaves it, and comes again. */
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && ticks_armed == 1);

	/* The listen port changes (`wg set wg0 listen-port 51999`): no peer
	 * can send to the old one, and the next tick takes the steer out --
	 * its entry first, then its queue -- counted against the device, and
	 * stops ticking with nothing left. */
	listen_port = htons(51999);
	tick();
	assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live && deletes == 1);
	assert(cdx_wg_devs[0].steers_reclaimed == 1 && !ticks_armed);
	/* A frame sealed with a header built before the change notes the old
	 * tuple again: nothing a current peer sends, so nothing is installed. */
	sealed(&wg0, htons(51840));
	cdx_wg_steer_work_fn(NULL);
	assert(in_state(CDX_WG_STEER_EMPTY) == CDX_WG_STEERS && installs == 1);
	/* The new port's tuple is. */
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && installs == 2);
	/* The peer roams, or is removed: its endpoint is another tuple, or
	 * none, and the steer goes at the next tick. */
	peer_port = htons(40000);
	tick();
	assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live);
	peer_port = htons(51840);

	/* An install that fails -- the key's bucket full -- is tried again
	 * after a second, then two, four, ... a minute at most; the tick only
	 * tries one whose time has come, and the slot keeps the tuple, so the
	 * seal does not note it again meanwhile -- and the queue it made, idle,
	 * which every try after takes up again. */
	install_rc = -ENOSPC;
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(s->state == CDX_WG_STEER_FAILED && s->fails == 1 && s->retry == jiffies + HZ);
	assert(queues_live == 1 && !entries_live && s->rxq && !s->rxq->wg);
	made = queues_made;
	queued = 0;
	sealed(&wg0, listen_port);
	assert(!queued && in_state(CDX_WG_STEER_FAILED) == 1);
	tick();
	assert(installs == 3 && ticks_armed == 1);
	for (i = 1, wait = HZ; i < 9; i++) {
		jiffies = s->retry - 1;
		tick();
		assert(s->fails == i && s->state == CDX_WG_STEER_FAILED);
		jiffies = s->retry;
		tick();
		wait = min(wait * 2, (unsigned long)CDX_WG_STEER_RETRY_MAX);
		assert(s->fails == i + 1 && s->retry == jiffies + wait);
	}
	assert(wait == 64 * HZ);
	/* It succeeds: installed, its count of failures gone, on the queue
	 * the first try made, published to the device again. */
	install_rc = 0;
	jiffies = s->retry;
	inlines_armed = 0;
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && !s->fails && entries_live == 1 && inlines_armed);
	assert(queues_made == made && queues_live == 1 && s->rxq->wg == &wg0);
	listen_port = htons(1);
	tick();
	listen_port = htons(51999);

	/* A failed one no peer sends on any more is not tried again but
	 * dropped. */
	install_rc = -ENOMEM;
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(s->state == CDX_WG_STEER_FAILED);
	install_rc = 0;
	listen_port = htons(51840);
	jiffies = s->retry;
	i = installs;
	tick();
	assert(s->state == CDX_WG_STEER_EMPTY && installs == i);
	listen_port = htons(51999);

	/* An unproven delete latched the datapath restart: inserts are refused
	 * until it settles, and the slot's retries carry it through. */
	latched = true;
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(s->state == CDX_WG_STEER_FAILED && installs == i);
	latched = false;
	jiffies = s->retry;
	tick();
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1);
	/* A delete that cannot prove the entry unlinked leaves its queue in
	 * service, abandoned, never freed under arriving frames. */
	delete_rc = -EIO;
	listen_port = htons(2);
	tick();
	assert(s->state == CDX_WG_STEER_EMPTY && queues_abandoned == 1 && !queues_live);
	delete_rc = 0;
	listen_port = htons(51999);

	/* A registration that went, its device closed or not registered any
	 * more: the tick drops its steers too. */
	sealed(&wg1, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(in_state(CDX_WG_STEER_INSTALLED) == 1 && entries_live == 1);
	wg1.running = false;
	tick();
	assert(in_state(CDX_WG_STEER_INSTALLED) == 0 && !entries_live && !queues_live);
	wg1.running = true;
	/* Two steers one tick takes out go in one drain: a portal QMan stopped
	 * costs the pass one bound, not one per steer. */
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	sealed(&wg1, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(in_state(CDX_WG_STEER_INSTALLED) == 2 && queues_live == 2);
	drains = 0;
	wg0.running = wg1.running = false;
	tick();
	assert(!in_state(CDX_WG_STEER_INSTALLED) && !entries_live && !queues_live && drains == 1);
	wg0.running = wg1.running = true;
	/* A registration unregistering keeps its steer from the tick: its
	 * release takes it, with its seal queues, in one drain. */
	sealed(&wg1, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(in_state(CDX_WG_STEER_INSTALLED) == 1 && entries_live == 1);
	cdx_wg_devs[1].state = CDX_WG_GONE;
	tick();
	assert(in_state(CDX_WG_STEER_INSTALLED) == 1 && entries_live == 1 && queues_live == 1);
	cdx_ft_begin();
	cdx_wg_steers_drop(&wg1);
	cdx_ft_end();
	assert(!in_state(CDX_WG_STEER_INSTALLED) && !entries_live && !queues_live);
	install_rc = -ENOSPC;
	sealed(&wg1, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(!in_state(CDX_WG_STEER_FAILED));
	install_rc = 0;
	cdx_wg_devs[1].state = CDX_WG_OPEN;

	/* The release of a registration drops its steers, installed or failed,
	 * and only its own. */
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	install_rc = -ENOSPC;
	sealed(&wg1, listen_port);
	cdx_wg_steer_work_fn(NULL);
	install_rc = 0;
	assert(in_state(CDX_WG_STEER_INSTALLED) == 1 && in_state(CDX_WG_STEER_FAILED) == 1);
	cdx_ft_begin();
	cdx_wg_steers_drop(&wg1);
	cdx_ft_end();
	assert(in_state(CDX_WG_STEER_INSTALLED) == 1 && !in_state(CDX_WG_STEER_FAILED));
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();
	assert(in_state(CDX_WG_STEER_EMPTY) == CDX_WG_STEERS && !entries_live && !queues_live);

	/* A forger on the peer's tuple, its receiver index seen, sends at port
	 * rate past the exception policer: each datagram WireGuard refuses once
	 * it found the keypair (WG_FP_CONSUMED) counts against the steer's
	 * queue (A535). */
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	assert(in_state(CDX_WG_STEER_INSTALLED) == 1);
	for (s = &cdx_wg_steers[0]; s->state != CDX_WG_STEER_INSTALLED; s++)
		;
	{
		struct cdx_wg_rxq *q = s->rxq;
		unsigned long refused;

		/* What a real tunnel is refused -- a window's worth of frames
		 * a network duplicated at once, a rekey's stragglers -- stays
		 * under the burst in any one window, however often it comes,
		 * and so does a slow trickle for an hour: the steer stays. */
		kicks = 0;
		for (i = 0; i < CDX_WG_STEER_REFUSED_BURST - 1; i++)
			cdx_wg_rx_refused(q);
		assert(!q->quarantined && !kicks);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < CDX_WG_STEER_REFUSED_BURST - 1; i++)
			cdx_wg_rx_refused(q);
		for (i = 0; i < 3600; i++) {
			jiffies += HZ;
			cdx_wg_rx_refused(q);
		}
		assert(!q->quarantined && !kicks);
		warnings = 0;
		tick();
		assert(s->state == CDX_WG_STEER_INSTALLED && s->rxq == q && entries_live == 1);
		refused = 2 * (CDX_WG_STEER_REFUSED_BURST - 1) + 3600;
		assert(q->pc->refused == refused && !warnings && !cdx_wg_devs[0].steers_quarantined);

		/* A tunnel at a steady rate R, which the inline tick records
		 * each second (cdx_wg_rx_rate()). A burst refused all at once at
		 * a window's start, before the window has authenticated anything,
		 * is weighed against the second before: a burst under four times
		 * R does not take the fast path from it. */
		{
			const unsigned long rate = CDX_WG_STEER_REFUSED_BURST / 4 + 1;

			for (i = 0; i < 3; i++) {
				jiffies += HZ;
				q->pc->authenticated += rate;
				cdx_wg_rx_rate(q);
			}
			assert(q->auth_last == rate);
			jiffies += CDX_WG_STEER_REFUSED_WINDOW;
			for (i = 0; i < CDX_WG_STEER_REFUSED_BURST; i++)
				cdx_wg_rx_refused(q);
			assert(CDX_WG_STEER_REFUSED_BURST < CDX_WG_STEER_REFUSED_RATIO * rate);
			assert(!q->quarantined && !kicks);
		}

		/* A busy tunnel, which the queue authenticated a burst's worth
		 * of in the window: twice the burst refused is under four times
		 * its own rate, and does not take the fast path from it. What
		 * it authenticated counts whether or not it was then sent on. */
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		cdx_wg_rx_refused(q);
		q->pc->authenticated += CDX_WG_STEER_REFUSED_BURST;
		for (i = 1; i < 2 * CDX_WG_STEER_REFUSED_BURST; i++)
			cdx_wg_rx_refused(q);
		assert(!q->quarantined && !kicks);

		/* The same burst against the tunnel gone idle -- a second with
		 * nothing authenticated, as the inline tick records it, and what
		 * it authenticated before the window does not count: the queue
		 * is quarantined at once, which hands what it still holds to the
		 * port's own receive unasked, and kicks the tick, once however
		 * many follow. */
		cdx_wg_rx_rate(q);
		jiffies += HZ;
		cdx_wg_rx_rate(q);
		assert(!q->auth_last);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < CDX_WG_STEER_REFUSED_BURST; i++)
			cdx_wg_rx_refused(q);
		assert(q->quarantined && kicks == 1);
		for (i = 0; i < 1000; i++)
			cdx_wg_rx_refused(q);
		assert(kicks == 1);
	}
	/* The tick takes the entry out, so the peer's tuple takes the policed
	 * miss path again, and the queue with it; the tuple stays the slot's,
	 * so the seal notes nothing meanwhile. One line says so, counted
	 * against the device, and the tick keeps coming. */
	i = deletes;
	tick();
	assert(s->state == CDX_WG_STEER_QUARANTINED && !s->rxq && !s->ct);
	assert(!entries_live && !queues_live && deletes == i + 1);
	assert(warnings == 1 && strstr(warned, "quarantined") && cdx_wg_devs[0].steers_quarantined == 1);
	assert(s->retry == jiffies + CDX_WG_STEER_QUARANTINE && ticks_armed == 1);
	queued = 0;
	sealed(&wg0, listen_port);
	assert(!queued && in_state(CDX_WG_STEER_QUARANTINED) == 1);
	/* Until the cooldown is over, it stays out, said once. */
	jiffies = s->retry - 1;
	tick();
	assert(s->state == CDX_WG_STEER_QUARANTINED && !entries_live && warnings == 1 && ticks_armed);
	/* Once it is, the tick notes the tuple again, its tuple and the
	 * tunnel's rate kept -- none, the tunnel idle when it tripped: the
	 * worker judges it as any noted tuple, a current peer's, and installs
	 * it on a queue with nothing counted against it, nothing said late. */
	jiffies = s->retry;
	queued = 0;
	tick();
	assert(s->state == CDX_WG_STEER_PENDING && queued == 1 && !entries_live && !queues_live);
	assert(!s->auth_rate);
	cdx_wg_steer_work_fn(NULL);
	assert(s->state == CDX_WG_STEER_INSTALLED && entries_live == 1 && queues_live == 1);
	assert(!s->rxq->quarantined && !s->rxq->pc->refused && !s->rxq->auth_last && warnings == 1);
	/* A quarantined tuple no peer sends on any more is let go at once, as
	 * any other. */
	for (i = 0; i < CDX_WG_STEER_REFUSED_BURST; i++)
		cdx_wg_rx_refused(s->rxq);
	tick();
	assert(s->state == CDX_WG_STEER_QUARANTINED && cdx_wg_devs[0].steers_quarantined == 2);
	listen_port = htons(3);
	tick();
	assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live);
	listen_port = htons(51999);

	/* A busy tunnel, a download authenticating `rate` datagrams a second,
	 * that a flood of four times that tripped: the slot keeps the rate
	 * through the quarantine, and the queue its end installs starts from
	 * it. A sustained flood of half that does not trip the new queue -- on
	 * its first window, nor after its first inline tick, a part of a second
	 * after the install, which measures less of the tunnel than a second's
	 * worth, nor after a full second at the rate; once the tunnel goes
	 * idle, it does. */
	{
		const unsigned long rate = 4 * CDX_WG_STEER_REFUSED_BURST;
		struct cdx_wg_rxq *q;

		sealed(&wg0, listen_port);
		cdx_wg_steer_work_fn(NULL);
		for (s = &cdx_wg_steers[0]; s->state != CDX_WG_STEER_INSTALLED; s++)
			;
		q = s->rxq;
		jiffies += HZ;
		q->pc->authenticated += rate;
		cdx_wg_rx_rate(q);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < 2 * rate; i++)
			cdx_wg_rx_refused(q);
		assert(!q->quarantined);
		for (; i < CDX_WG_STEER_REFUSED_RATIO * rate; i++)
			cdx_wg_rx_refused(q);
		assert(q->quarantined);
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && s->auth_rate == rate);
		jiffies = s->retry;
		tick();
		cdx_wg_steer_work_fn(NULL);
		assert(s->state == CDX_WG_STEER_INSTALLED && s->rxq != q && !s->auth_rate);
		q = s->rxq;
		assert(q->auth_last == rate && !q->pc->authenticated);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < 2 * rate; i++)
			cdx_wg_rx_refused(q);
		assert(!q->quarantined);
		q->pc->authenticated += rate / 4;
		cdx_wg_rx_rate(q);
		assert(q->auth_last == rate);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < 2 * rate; i++)
			cdx_wg_rx_refused(q);
		assert(!q->quarantined);
		jiffies += HZ;
		q->pc->authenticated += rate;
		cdx_wg_rx_rate(q);
		assert(q->auth_last == rate);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < 2 * rate; i++)
			cdx_wg_rx_refused(q);
		assert(!q->quarantined && in_state(CDX_WG_STEER_INSTALLED) == 1);
		jiffies += HZ;
		cdx_wg_rx_rate(q);
		assert(!q->auth_last);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < CDX_WG_STEER_REFUSED_BURST; i++)
			cdx_wg_rx_refused(q);
		assert(q->quarantined);
		tick();
		assert(s->state == CDX_WG_STEER_QUARANTINED && !s->auth_rate);
		listen_port = htons(3);
		tick();
		assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live);
		listen_port = htons(51999);

		/* The same flood, burst at a window's start, on the tunnel's
		 * queue installed afresh, with no rate kept to start from: it
		 * trips in that first window. The kept rate is what spares the
		 * busy tunnel above in the first second after its re-install.
		 * Installed with no punt profile to meter by, the trip says once
		 * that the queue drops what it holds; it says nothing where there
		 * is one (above). */
		punt_none = true;
		sealed(&wg0, listen_port);
		cdx_wg_steer_work_fn(NULL);
		punt_none = false;
		for (s = &cdx_wg_steers[0]; s->state != CDX_WG_STEER_INSTALLED; s++)
			;
		q = s->rxq;
		assert(!q->auth_last && !q->auth_seed && !q->meter.rate && !warned_once);
		jiffies += CDX_WG_STEER_REFUSED_WINDOW;
		for (i = 0; i < 2 * rate && !q->quarantined; i++)
			cdx_wg_rx_refused(q);
		assert(q->quarantined && i == CDX_WG_STEER_REFUSED_BURST && warned_once == 1);
		tick();
		listen_port = htons(3);
		tick();
		assert(s->state == CDX_WG_STEER_EMPTY && !entries_live && !queues_live);
		listen_port = htons(51999);
	}

	/* A HELD slot keeps its queue for the install that feeds it again; one
	 * whose queue tripped as the hold landed is quarantined instead, the
	 * queue torn down, and nothing installed when the hooks let go. */
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	for (s = &cdx_wg_steers[0]; s->state != CDX_WG_STEER_INSTALLED; s++)
		;
	hooks_hold = true;
	tick();
	assert(s->state == CDX_WG_STEER_HELD && s->rxq && queues_live == 1 && !entries_live);
	jiffies += CDX_WG_STEER_REFUSED_WINDOW;
	for (i = 0; i < CDX_WG_STEER_REFUSED_BURST; i++)
		cdx_wg_rx_refused(s->rxq);
	hooks_hold = false;
	i = installs;
	tick();
	assert(s->state == CDX_WG_STEER_QUARANTINED && !s->rxq && !queues_live && !entries_live);
	assert(installs == i && cdx_wg_devs[0].steers_quarantined == 6);
	over(s);

	/* A FAILED slot keeps its queue for its next try; one whose queue
	 * tripped is quarantined, not tried again, its wait over or not. */
	install_rc = -ENOSPC;
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	install_rc = 0;
	for (s = &cdx_wg_steers[0]; s->state != CDX_WG_STEER_FAILED; s++)
		;
	assert(s->rxq && queues_live == 1);
	jiffies += CDX_WG_STEER_REFUSED_WINDOW;
	for (i = 0; i < CDX_WG_STEER_REFUSED_BURST; i++)
		cdx_wg_rx_refused(s->rxq);
	jiffies = s->retry;
	i = installs;
	tick();
	assert(s->state == CDX_WG_STEER_QUARANTINED && !s->rxq && !queues_live && installs == i);
	over(s);

	/* A quarantine whose delete cannot prove the entry unlinked leaves the
	 * queue in service, abandoned to the restart, handing what still
	 * arrives to the stack as a tripped queue does (dpaa_rx_truesize.c), so
	 * the peer is not cut off until the restart. */
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	for (s = &cdx_wg_steers[0]; s->state != CDX_WG_STEER_INSTALLED; s++)
		;
	jiffies += CDX_WG_STEER_REFUSED_WINDOW;
	for (i = 0; i < CDX_WG_STEER_REFUSED_BURST; i++)
		cdx_wg_rx_refused(s->rxq);
	assert(s->rxq->quarantined);
	delete_rc = -EIO;
	i = queues_abandoned;
	tick();
	delete_rc = 0;
	assert(s->state == CDX_WG_STEER_QUARANTINED && queues_abandoned == i + 1 && !queues_live);
	assert(module_pins);
	over(s);

	/* Past exit nothing is noted, and the tick does not come again. */
	sealed(&wg0, listen_port);
	cdx_wg_steer_work_fn(NULL);
	cdx_wg_stopping = true;
	tick();
	assert(!ticks_armed);
	cdx_ft_begin();
	cdx_wg_steers_drop(NULL);
	cdx_ft_end();
	sealed(&wg0, listen_port);
	assert(in_state(CDX_WG_STEER_EMPTY) == CDX_WG_STEERS);

	assert(!rcu_depth && !transaction && !entries_live && !queues_live);
	puts("WireGuard steers: a steer goes once no peer sends on it, and a failed install is "
	     "tried again, backing off to a minute");
	return 0;
}
