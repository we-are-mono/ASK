/* The tc sample's worker (cdx/ask_flowtable_tc.c), compiled whole from the
 * production source over stub devices: what it publishes, which installed
 * directions it retires, when it asks for the sibling scan, what it tells the
 * bridged learner as a device's answer tightens or loosens, and what it tells
 * cdx's WireGuard fast path. tc itself is a per-device answer a case sets;
 * mroute_tc.c tests the walk that gives it. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef long long atomic64_t;
#define BIT(n) (1U << (n))
/* FT_TC_*, CDX_POLICE_* and CDX_WG_TC_*, as the adapter's headers define
 * them. */
#include "tc_sample_bits.inc"
#define HZ 100
#define GFP_KERNEL 0
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define struct_size(p, member, n) (sizeof(*(p)) + (n) * sizeof((p)->member[0]))

/* ---- RCU and RTNL --------------------------------------------------------
 *
 * Readers here run on the one thread, so a published pointer is freed at
 * once; ASan catches a reader that kept one. */
#define __rcu
struct rcu_head { int unused; };
static int rcu_depth;
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }
#define rcu_dereference(p) ({ assert(rcu_depth > 0); (p); })
#define rcu_dereference_protected(p, c) (p)
#define rcu_access_pointer(p) (p)
#define RCU_INIT_POINTER(p, v) ((p) = (v))
#define rcu_assign_pointer(p, v) ({ assert(rtnl); (p) = (v); })
#define kfree_rcu(p, f) free(p)
static bool rtnl;
static void rtnl_lock(void) { assert(!rtnl); rtnl = true; }
static void rtnl_unlock(void) { assert(rtnl); rtnl = false; }

static bool alloc_fails;
/* Fail every allocation after the next this many, once. */
static int alloc_fails_after = -1;
static void *kzalloc(size_t size, int gfp)
{
    (void)gfp;
    if (alloc_fails_after == 0) {
        alloc_fails_after = -1;
        return NULL;
    }
    if (alloc_fails_after > 0)
        alloc_fails_after--;
    return alloc_fails ? NULL : calloc(1, size);
}

/* ---- devices --------------------------------------------------------------
 *
 * What tc runs on each, as FT_TC_* bits a case sets: the plain answer each
 * way, and the routed ones on the way in, each narrower than the plain one. */
struct net_device { char name[16]; int ifindex; unsigned answer; };
struct net { int unused; };
static struct net init_net;
static struct net_device wan = { .name = "eth4", .ifindex = 4 },
                         lan = { .name = "eth3", .ifindex = 3 },
                         ppp = { .name = "pppoe-wan", .ifindex = 9 };
static struct net_device *devices[] = { &wan, &lan, &ppp };
#define for_each_netdev(net, d) \
    for (unsigned _n = 0; (void)(net), _n < sizeof(devices) / sizeof(devices[0]) && \
         ((d) = devices[_n]); _n++)
static const char *netdev_name(const struct net_device *dev) { return dev->name; }

static unsigned reports;
static char report[256];
#define pr_info(...) (snprintf(report, sizeof(report), __VA_ARGS__), reports++)

/* ---- locks ----------------------------------------------------------------
 *
 * The ones a tc walk must never run under: the watch lock the retire scan
 * takes, and the learner's, which the stubs below take as the real ones do. */
static int ft_watch_lock, ft_l2_lock;
static void spin_lock_bh(int *lock) { assert(!*lock); *lock = 1; }
static void spin_unlock_bh(int *lock) { assert(*lock); *lock = 0; }
/* The record of chains a direct read saw, taken from any context. */
#define DEFINE_SPINLOCK(n) int n
static void spin_lock_irq(int *lock) { assert(!*lock); *lock = 1; }
static void spin_unlock_irq(int *lock) { assert(*lock); *lock = 0; }
#define spin_lock_irqsave(l, f) ((void)(f), spin_lock_irq(l))
#define spin_unlock_irqrestore(l, f) ((void)(f), spin_unlock_irq(l))
#define kfree(p) free(p)

static unsigned walks;
static void walked(void)
{
    assert(rtnl && !ft_watch_lock && !ft_l2_lock && !rcu_depth);
    walks++;
}

/* ---- what the worker calls ----------------------------------------------- */

struct work_struct { int unused; };
struct delayed_work {
    struct work_struct work;
    void (*fn)(struct work_struct *);
    bool queued, disabled;
    unsigned long delay;
};
#define DECLARE_DELAYED_WORK(n, f) struct delayed_work n = { .fn = f }
/* cdx's control queue, the only one the sampler may go on. */
static int control;
static int *const cdx_ctl_wq = &control;
static bool queue_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
    assert(wq == cdx_ctl_wq);
    if (w->disabled || w->queued)
        return false;
    w->queued = true;
    w->delay = delay;
    return true;
}
static bool mod_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
    assert(wq == cdx_ctl_wq);
    if (w->disabled)
        return false;
    w->queued = true;
    w->delay = delay;
    return true;
}
static bool disable_delayed_work_sync(struct delayed_work *w)
{
    bool was = w->queued;

    w->disabled = true;
    w->queued = false;
    return was;
}

bool ft_dev_tc_soft(struct net_device *dev, bool ingress);
bool ft_dev_tc_soft_routed(struct net_device *dev, unsigned int reach);
bool ft_dev_tc_soft(struct net_device *dev, bool ingress)
{
    walked();
    return dev->answer & (ingress ? FT_TC_RX : FT_TC_TX);
}
bool ft_dev_tc_soft_routed(struct net_device *dev, unsigned int reach)
{
    walked();
    assert(reach == CDX_POLICE_L4 || reach == CDX_POLICE_ESP);
    return dev->answer & (reach == CDX_POLICE_L4 ? FT_TC_RX_L4 : FT_TC_RX_ESP);
}
/* A netdev chain at the device's own ingress or egress hook, by the type test
 * ask_flowtable_mc_hook.c makes (mcast_bridge_filter.c runs it): asked under
 * RTNL like the rest. */
bool ft_dev_nf_ingress_hooked(const struct net_device *dev);
bool ft_dev_nf_ingress_ahead(const struct net_device *dev);
bool ft_dev_nf_egress_hooked(const struct net_device *dev);
bool ft_dev_nf_ingress_hooked(const struct net_device *dev)
{
    walked();
    return dev->answer & FT_TC_NF_RX;
}
bool ft_dev_nf_ingress_ahead(const struct net_device *dev)
{
    walked();
    return dev->answer & FT_TC_NF_RX_AHEAD;
}
bool ft_dev_nf_egress_hooked(const struct net_device *dev)
{
    walked();
    return dev->answer & FT_TC_NF_TX;
}

/* Installed directions, each arriving by one device and leaving by another,
 * which the sample keeps out while the one they leave by runs tc or a netdev
 * chain on what it sends, or a chain runs ahead of the flowtable on what the
 * one they arrive by receives -- routed directions the fast path carries, as
 * far as the sample's retire scan needs a recheck: the real one, and every
 * tc answer it weighs, is flowtable.c's to prove. */
struct list_head { struct list_head *next, *prev; };
#define list_for_each_entry(pos, head, member) \
    for (pos = container_of((head)->next, __typeof__(*pos), member); \
         &pos->member != (head); \
         pos = container_of(pos->member.next, __typeof__(*pos), member))
struct cdx_ft_rule { const struct net_device *out, *in; };
/* What a direction is in the hardware on behalf of, as far as the sample sees
 * one: something a retirement marks. The flowtable's own, over the flow's
 * handle, is flowtable.c's to prove. */
struct ft_owner { bool invalid; };
struct cdx_ft_entry {
    struct cdx_ft_rule rule;
    struct ft_owner *owner;
    struct list_head neigh_list;
};
static struct list_head ft_neigh_entries = { &ft_neigh_entries, &ft_neigh_entries };
static atomic64_t ft_tc_invalidations;
u8 ft_tc_dev_bits(const struct net_device *dev);
bool ft_rule_tc_soft(const struct cdx_ft_rule *rule);
bool ft_rule_tc_soft(const struct cdx_ft_rule *rule)
{
    return (ft_tc_dev_bits(rule->out) & (FT_TC_TX | FT_TC_NF_TX)) ||
           (ft_tc_dev_bits(rule->in) & FT_TC_NF_RX_AHEAD);
}
static void ft_owner_invalidate(struct ft_owner *owner, atomic64_t *counter)
{
    assert(ft_watch_lock);
    owner->invalid = true;
    (*counter)++;
}

/* The bridged learner, as the worker reaches it: both take its lock and let
 * it go, and walk no tc. And whether a translation client is registered,
 * whose sessions are admitted against the sample with nothing bound. */
static bool ft_bound, paired, ft_xlat_active;
static const struct net_device *changed_dev[4];
static unsigned devs_changed, refusal_resets, mc_kicks, mr_kicks;
bool ft_l2_paired(void);
void ft_l2_dev_changed(const struct net_device *dev);
void ft_l2_refusals_reset(void);
void ft_mc_kick_all(void);
void ft_mr_kick(void);
bool ft_l2_paired(void) { return paired; }
void ft_l2_dev_changed(const struct net_device *dev)
{
    spin_lock_bh(&ft_l2_lock);
    assert(devs_changed < 4);
    changed_dev[devs_changed++] = dev;
    spin_unlock_bh(&ft_l2_lock);
}
void ft_l2_refusals_reset(void)
{
    spin_lock_bh(&ft_l2_lock);
    refusal_resets++;
    spin_unlock_bh(&ft_l2_lock);
}
void ft_mc_kick_all(void) { mc_kicks++; }
void ft_mr_kick(void) { mr_kicks++; }

/* cdx's WireGuard fast path, which sends from a port's queues and receives
 * from the port past every qdisc and tc filter: the worker tells it each
 * device's answer, under RTNL and no lock of the adapter's, publishes the
 * pass, and forgets it when the sample goes. And whether a WireGuard device
 * is registered, whose fast path reads that answer with nothing bound. */
unsigned int ft_wg_registered;
#define NDEV (sizeof(devices) / sizeof(devices[0]))
static unsigned wg_noted[NDEV];
static bool wg_noted_now[NDEV], wg_standing;
static unsigned wg_notes, wg_publishes, wg_forgets;
void cdx_wg_tc_note(const struct net_device *dev, unsigned int tc);
void cdx_wg_tc_publish(void);
void cdx_wg_tc_forget(void);
void cdx_wg_tc_note(const struct net_device *dev, unsigned int tc)
{
    assert(rtnl && !ft_watch_lock && !ft_l2_lock && !rcu_depth);
    for (unsigned i = 0; i < NDEV; i++)
        if (devices[i] == dev) {
            assert(!wg_noted_now[i]);
            wg_noted_now[i] = true;
            wg_noted[i] = tc;
            wg_notes++;
            return;
        }
    assert(!"a device the pass did not walk");
}
void cdx_wg_tc_publish(void)
{
    assert(rtnl && !ft_watch_lock && !ft_l2_lock && !rcu_depth);
    /* Every device of the pass noted, the ones tc runs nothing on too: a
     * port no pass noted is one cdx knows nothing of. */
    for (unsigned i = 0; i < NDEV; i++)
        assert(wg_noted_now[i]);
    wg_publishes++;
    wg_standing = true;
}
void cdx_wg_tc_forget(void)
{
    assert(!rtnl);
    wg_forgets++;
    wg_standing = false;
}

static unsigned noted(const struct net_device *dev)
{
    for (unsigned i = 0; i < NDEV; i++)
        if (devices[i] == dev)
            return wg_noted[i];
    abort();
}

/* The sibling scan of the installed directions an answer that let go of
 * something asks for (ask_flowtable_core.c, which flowtable.c proves): here it
 * only notes what each device's answer was and is, judged by the two samples
 * it is handed, which the worker frees after the call. */
struct ft_tc_sample;
void ft_tc_loosened(const struct ft_tc_sample *was, const struct ft_tc_sample *now);
/* As ask_flowtable_internal.h declares them. */
void ft_tc_kick(void);
void ft_tc_unseen(const struct net_device *dev, u8 soft);
static unsigned loosened;
static unsigned loose_was[NDEV], loose_now[NDEV];
/* The devices the worker's own iterator names as having let go of something,
 * and what the learners had been told by the time of the scan. */
static const struct net_device *let_go[NDEV];
static unsigned lets_go, resets_at_scan, mc_kicks_at_scan, mr_kicks_at_scan;

#include "tc_sample.inc"

static unsigned sample_says(const struct ft_tc_sample *s, const struct net_device *dev)
{
    for (unsigned i = 0; s && i < s->n; i++)
        if (s->dev[i].dev == dev)
            return s->dev[i].soft;
    return 0;
}

void ft_tc_loosened(const struct ft_tc_sample *was, const struct ft_tc_sample *now)
{
    /* With RTNL let go and no lock of the adapter's held: it takes the
     * transaction. The new sample is the one published, the old one the
     * pass compared it with, still there. */
    assert(!rtnl && !ft_watch_lock && !ft_l2_lock && !rcu_depth);
    assert(now && now == ft_tc_sample && was != now);
    for (unsigned i = 0; i < NDEV; i++) {
        loose_was[i] = sample_says(was, devices[i]);
        loose_now[i] = sample_says(now, devices[i]);
    }
    lets_go = 0;
    for (unsigned i = 0; ; ) {
        const struct net_device *dev = ft_tc_let_go(was, now, &i);

        if (!dev)
            break;
        assert(lets_go < NDEV);
        let_go[lets_go++] = dev;
    }
    /* The learners were told first: the scan waits for the transaction. */
    resets_at_scan = refusal_resets;
    mc_kicks_at_scan = mc_kicks;
    mr_kicks_at_scan = mr_kicks;
    loosened++;
}

/* Whether the iterator named exactly @dev as having let go of something. */
static bool only_let_go(const struct net_device *dev)
{
    return lets_go == 1 && let_go[0] == dev;
}

static unsigned was_of(const struct net_device *dev)
{
    for (unsigned i = 0; i < NDEV; i++)
        if (devices[i] == dev)
            return loose_was[i];
    abort();
}

static unsigned now_of(const struct net_device *dev)
{
    for (unsigned i = 0; i < NDEV; i++)
        if (devices[i] == dev)
            return loose_now[i];
    abort();
}

/* ---- cases ---------------------------------------------------------------- */

static struct ft_owner up_owner, down_owner;
static struct cdx_ft_entry upload = { .rule = { &wan, &lan }, .owner = &up_owner },
                           download = { .rule = { &lan, &wan }, .owner = &down_owner };

static void install(struct cdx_ft_entry *e)
{
    e->owner->invalid = false;
    e->neigh_list.next = &ft_neigh_entries;
    e->neigh_list.prev = ft_neigh_entries.prev;
    ft_neigh_entries.prev->next = &e->neigh_list;
    ft_neigh_entries.prev = &e->neigh_list;
}

/* One pass of the worker, as the workqueue runs it once queued, with the
 * counters a case reads cleared first. */
static void pass(void)
{
    assert(ft_tc_work.queued);
    ft_tc_work.queued = false;
    devs_changed = refusal_resets = mc_kicks = mr_kicks = reports = walks = loosened = 0;
    wg_notes = wg_publishes = wg_forgets = 0;
    memset(wg_noted_now, 0, sizeof(wg_noted_now));
    ft_tc_work.fn(&ft_tc_work.work);
    assert(!rtnl && !rcu_depth && !ft_watch_lock && !ft_l2_lock);
}

static bool changed(const struct net_device *dev)
{
    for (unsigned i = 0; i < devs_changed; i++)
        if (changed_dev[i] == dev)
            return true;
    return false;
}

int main(void)
{
    const unsigned tx = FT_TC_TX, rx = FT_TC_RX, l4 = FT_TC_RX_L4, esp = FT_TC_RX_ESP;
    atomic64_t retired;

    /* Nothing could use an answer: none is taken, nothing is known, and
     * nothing asks again until a binding does. */
    ft_tc_kick();
    pass();
    assert(!walks && !ft_tc_known() && !ft_tc_any() && !ft_tc_work.queued);
    assert(!wg_notes && !wg_publishes && !wg_standing && !loosened);

    /* A binding: every device asked under RTNL alone, the ones with
     * something to say published, by pointer and by index, and the next
     * pass queued a second on. */
    ft_bound = true;
    wan.answer = rx | esp;
    ft_tc_kick();
    pass();
    assert(walks && ft_tc_known() && ft_tc_any());
    assert(ft_tc_dev_bits(&wan) == (rx | esp) && ft_tc_index_bits(wan.ifindex) == (rx | esp));
    assert(!ft_tc_dev_bits(&lan) && !ft_tc_index_bits(lan.ifindex) && !ft_tc_dev_bits(NULL));
    assert(ft_tc_work.queued && ft_tc_work.delay == FT_TC_INTERVAL);
    /* Against no sample at all, any answer is a tighter one. */
    assert(changed(&wan) && devs_changed == 1 && !refusal_resets && reports && !loosened);
    /* cdx's WireGuard fast path is told every device's answer, the ones tc
     * runs nothing on too, and the pass published: tc on what the WAN
     * receives keeps a steered datagram on the port's own receive. */
    assert(wg_notes == NDEV && wg_publishes == 1 && wg_standing);
    assert(noted(&wan) == CDX_WG_TC_RX && !noted(&lan) && !noted(&ppp));

    /* Unchanged: nothing said, nothing retired, nobody woken. */
    install(&upload);
    install(&download);
    pass();
    assert(!reports && !devs_changed && !refusal_resets && !mc_kicks && !mr_kicks);
    assert(!up_owner.invalid && !down_owner.invalid && !loosened);

    /* cake at the WAN root: the answer tightens. The upload, which leaves
     * by the WAN port, is retired and counted; the download is not. Every
     * bridged pair through the port is retired and asked again, and both
     * multicast learners woken. Nothing was let go of, so no installed
     * direction is asked for a sibling the answer used to keep out. */
    wan.answer = tx | rx | esp;
    retired = ft_tc_invalidations;
    pass();
    assert(up_owner.invalid && !down_owner.invalid && ft_tc_invalidations == retired + 1);
    assert(changed(&wan) && devs_changed == 1 && mc_kicks == 1 && mr_kicks == 1);
    assert(!loosened);
    /* And the seal is kept off the port from this pass on. */
    assert(noted(&wan) == (CDX_WG_TC_TX | CDX_WG_TC_RX) && wg_publishes == 1);

    /* cake goes: the answer only loosens. Nothing it now keeps out is
     * retired, and no bridged pair through the port either -- each was
     * admitted by an answer at least as tight, and keeping it is still
     * right. A pair refused lately, perhaps for what went, is asked again.
     * And the sibling scan is asked for once, after the publication, to find
     * an installed direction whose sibling nothing but a retirement offers
     * again and the old answer kept out (A501): handed the answer the pass
     * replaced and the one it published. */
    up_owner.invalid = false;
    wan.answer = rx | esp;
    retired = ft_tc_invalidations;
    pass();
    assert(!up_owner.invalid && ft_tc_invalidations == retired);
    assert(!devs_changed && refusal_resets == 1 && mc_kicks == 1 && mr_kicks == 1);
    assert(loosened == 1 && was_of(&wan) == (tx | rx | esp) && now_of(&wan) == (rx | esp));
    assert(!was_of(&lan) && !now_of(&lan) && only_let_go(&wan));
    /* After the bridged learner and both multicast learners were told: the
     * scan waits for the transaction, and holds it. */
    assert(resets_at_scan == 1 && mc_kicks_at_scan == 1 && mr_kicks_at_scan == 1);

    /* A change only a routed direction meets -- the flower police filter
     * swapped for the matchall -- is no change to a bridged pair either way:
     * a pair meets every filter. Loosening it asks no refusal again. A
     * routed direction meets it, though: an ESP or decrypted sibling the
     * police kept out may now come in, so the sibling scan is asked for all
     * the same. */
    wan.answer = rx;
    pass();
    assert(!devs_changed && !refusal_resets && mc_kicks == 1);
    assert(loosened == 1 && was_of(&wan) == (rx | esp) && now_of(&wan) == rx && only_let_go(&wan));
    /* Nor does tightening it retire one, or ask for the scan. */
    wan.answer = rx | l4 | esp;
    pass();
    assert(!devs_changed && !refusal_resets && mc_kicks == 1 && !loosened);
    /* A steered datagram is no routed direction, to which alone a flower
     * police profile is bound: to the fast path's receive every filter
     * counts, those police too. */
    assert(noted(&wan) == CDX_WG_TC_RX);

    /* One device tightening while another loosens: the pairs through the
     * one are retired, none through the other, and the refusals are asked
     * again. */
    wan.answer = tx | rx | l4 | esp;
    pass();
    assert(!loosened);
    wan.answer = rx | l4 | esp;
    lan.answer = tx;
    pass();
    assert(changed(&lan) && devs_changed == 1 && refusal_resets == 1);
    assert(noted(&lan) == CDX_WG_TC_TX && noted(&wan) == CDX_WG_TC_RX);
    /* The sibling scan too, for what the one let go of, judged by both
     * answers whole: the other's tightening is in the new one. */
    assert(loosened == 1 && was_of(&wan) == (tx | rx | l4 | esp) && now_of(&wan) == (rx | l4 | esp));
    assert(!was_of(&lan) && now_of(&lan) == tx);
    /* The device that tightened let go of nothing. */
    assert(only_let_go(&wan));
    /* One device doing both at once: a tighter answer, whatever it also
     * lets go of. Retiring its pairs asks every refusal again with it. What
     * it let go of -- what the LAN port sends -- may have kept a sibling
     * out, and the sibling scan is asked for that. */
    lan.answer = rx;
    pass();
    assert(changed(&lan) && devs_changed == 1 && !refusal_resets);
    assert(noted(&lan) == CDX_WG_TC_RX);
    assert(loosened == 1 && was_of(&lan) == tx && now_of(&lan) == rx && only_let_go(&lan));

    /* A netdev chain on the WAN port's ingress -- a rate limit dropping at
     * priority -10, ahead of the flowtable's hook -- with no tc anywhere:
     * published beside tc's answer, by pointer and by index, said in the
     * log, and a tighter answer. The download, which arrives by the port, is
     * retired by the same pass and counted; the upload is not. cdx's
     * WireGuard fast path, which asks the port's chains itself, is told
     * nothing new. Every bridged pair through the port is retired within
     * the same pass, as for tc: a pair meets the chain too. */
    const unsigned ahead = FT_TC_NF_RX | FT_TC_NF_RX_AHEAD;

    wan.answer = lan.answer = 0;
    pass();
    up_owner.invalid = down_owner.invalid = false;
    wan.answer = ahead;
    retired = ft_tc_invalidations;
    pass();
    assert(ft_tc_any() && ft_tc_dev_bits(&wan) == ahead && ft_tc_index_bits(wan.ifindex) == ahead);
    assert(down_owner.invalid && !up_owner.invalid && ft_tc_invalidations == retired + 1);
    assert(reports && strstr(report, "eth4") && strstr(report, "netdev chain ahead"));
    assert(!loosened && changed(&wan) && devs_changed == 1 && !noted(&wan));
    /* The chain goes: nothing is retired, the sibling scan is asked for
     * what it let go of, and the pairs refused lately are asked again; the
     * next offer of the download comes in. */
    down_owner.invalid = false;
    wan.answer = 0;
    pass();
    assert(!up_owner.invalid && !down_owner.invalid && ft_tc_invalidations == retired + 1);
    assert(!ft_tc_dev_bits(&wan) && reports && strstr(report, "no longer"));
    assert(loosened == 1 && was_of(&wan) == ahead && !now_of(&wan) && only_let_go(&wan));
    assert(!devs_changed && refusal_resets == 1);
    /* One after the flowtable's hook: published, said in the log as one only
     * what the fast path does not carry meets, a tighter answer for what
     * does meet it -- every bridged pair through the port -- and none for the
     * routed download. Moved ahead, it retires that too; moved back, the
     * sibling scan is asked for what went. */
    wan.answer = FT_TC_NF_RX;
    pass();
    assert(ft_tc_dev_bits(&wan) == FT_TC_NF_RX && strstr(report, "after the flowtable"));
    assert(!down_owner.invalid && ft_tc_invalidations == retired + 1);
    assert(!loosened && changed(&wan) && devs_changed == 1);
    wan.answer = ahead;
    pass();
    assert(down_owner.invalid && ft_tc_invalidations == retired + 2);
    assert(strstr(report, "netdev chain ahead") && !loosened);
    down_owner.invalid = false;
    wan.answer = FT_TC_NF_RX;
    pass();
    assert(loosened == 1 && was_of(&wan) == ahead && now_of(&wan) == FT_TC_NF_RX &&
           only_let_go(&wan) && strstr(report, "after the flowtable"));
    wan.answer = 0;
    pass();
    assert(loosened == 1 && only_let_go(&wan));

    /* A chain a direct read refused for and no pass saw: noted, a pass asked
     * for at once. Gone by that pass, it lets go of something all the same --
     * the scan is handed it as the answer before -- and the note is spent.
     * Still there, it is a tighter answer like any, and its removal a later
     * pass's let-go. */
    ft_tc_work.queued = false;
    ft_tc_unseen(&wan, ahead);
    ft_tc_unseen(&wan, FT_TC_NF_TX);
    assert(ft_tc_work.queued && !ft_tc_work.delay);
    pass();
    assert(loosened == 1 && only_let_go(&wan) && was_of(&wan) == (ahead | FT_TC_NF_TX) &&
           !now_of(&wan) && !ft_tc_dev_bits(&wan));
    assert(!reports && !devs_changed && refusal_resets == 1);
    pass();
    assert(!loosened);
    ft_tc_unseen(&wan, ahead);
    wan.answer = ahead;
    retired = ft_tc_invalidations;
    pass();
    assert(!loosened && down_owner.invalid && ft_tc_invalidations == retired + 1);
    down_owner.invalid = false;
    wan.answer = 0;
    pass();
    assert(loosened == 1 && was_of(&wan) == ahead && only_let_go(&wan));
    /* With no memory for the scan's copy, the note waits for the next pass. */
    ft_tc_unseen(&lan, ahead);
    alloc_fails_after = 1;
    pass();
    assert(!loosened);
    pass();
    assert(loosened == 1 && only_let_go(&lan) && was_of(&lan) == ahead);
    /* Past what the record holds, every device counts as having had one. */
    for (unsigned i = 0; i <= 8; i++) {
        struct net_device gone = { .ifindex = 100 + i };

        ft_tc_unseen(&gone, ahead);
    }
    pass();
    assert(loosened == 1 && lets_go == NDEV);
    pass();
    assert(!loosened);
    /* One at the port's egress: the upload, which leaves by it. */
    wan.answer = FT_TC_NF_TX;
    retired = ft_tc_invalidations;
    pass();
    assert(up_owner.invalid && !down_owner.invalid && ft_tc_invalidations == retired + 1);
    assert(ft_tc_dev_bits(&wan) == FT_TC_NF_TX && reports && strstr(report, "netdev chain"));
    assert(!loosened && changed(&wan) && devs_changed == 1 && !noted(&wan));
    up_owner.invalid = false;
    wan.answer = 0;
    pass();
    assert(loosened == 1 && was_of(&wan) == FT_TC_NF_TX && only_let_go(&wan));
    /* Back to where the cases below start. */
    wan.answer = rx | l4 | esp;
    lan.answer = rx;
    pass();

    /* No memory for a new sample: the last answer stands for admission, and
     * the next pass asks again. cdx, which decides every frame by it and is
     * told nothing new while memory is short, is told to forget it instead:
     * the WireGuard fast path keeps off every port until a pass is
     * published again. */
    lan.answer = 0;
    alloc_fails = true;
    pass();
    assert(ft_tc_dev_bits(&lan) == rx && ft_tc_work.queued);
    assert(!wg_notes && !wg_publishes && wg_forgets == 1 && !wg_standing);
    /* Nothing published, nothing walked: what was let go of is still the
     * difference from the answer standing, which the next pass finds. */
    assert(!loosened);
    /* A refusal for a chain the sample lacks, meanwhile, as one comes once a
     * second per flow: recorded, but no pass asked for now, which would
     * retake RTNL at the refusals' rate for passes that fail alike; the pass
     * already due a second on reads the record. */
    assert(ft_tc_work.delay == FT_TC_INTERVAL);
    ft_tc_unseen(&ppp, FT_TC_NF_TX);
    ft_tc_unseen(&ppp, FT_TC_NF_TX);
    assert(ft_tc_work.queued && ft_tc_work.delay == FT_TC_INTERVAL);
    alloc_fails = false;
    pass();
    assert(!ft_tc_dev_bits(&lan));
    assert(!noted(&lan) && wg_publishes == 1 && wg_standing);
    assert(loosened == 1 && was_of(&lan) == rx && !now_of(&lan) && lets_go == 2);
    assert(was_of(&ppp) == FT_TC_NF_TX && !now_of(&ppp));
    /* Fed again, a refusal asks for a pass at once. */
    ft_tc_unseen(&ppp, FT_TC_NF_TX);
    assert(ft_tc_work.queued && !ft_tc_work.delay);
    pass();
    assert(loosened == 1 && only_let_go(&ppp));

    /* The binding goes and no pair is left: the sample is forgotten rather
     * than left to go stale, and the worker stops. A pair alone keeps it. */
    ft_bound = false;
    paired = true;
    pass();
    assert(ft_tc_known() && ft_tc_work.queued);
    /* A translation client alone keeps it too: its sessions are judged by
     * the sample with no flowtable bound. */
    paired = false;
    ft_xlat_active = true;
    pass();
    assert(ft_tc_known() && ft_tc_work.queued);
    /* A registered WireGuard device alone keeps it too: its fast path asks
     * cdx's copy of the answer of every frame, bound or not. */
    ft_xlat_active = false;
    ft_wg_registered = 1;
    pass();
    assert(ft_tc_known() && ft_tc_work.queued);
    assert(wg_publishes == 1 && !wg_forgets && wg_standing);
    /* Nothing left that could use it: forgotten, by cdx too, which keeps
     * the fast path off every port until a pass is published again. */
    ft_wg_registered = 0;
    pass();
    assert(!ft_tc_known() && !ft_tc_work.queued);
    assert(!wg_publishes && wg_forgets == 1 && !wg_standing);
    /* Forgetting the answer lets go of nothing: no direction can be in the
     * hardware with nothing bound, and the next binding is admitted against
     * a fresh one. */
    assert(!loosened);

    /* Unload: disabled, so a binding made after queues nothing, and cdx
     * forgets the answer however recent it was. */
    ft_bound = true;
    ft_tc_kick();
    pass();
    assert(ft_tc_known() && wg_standing);
    ft_tc_exit();
    assert(!ft_tc_known() && !ft_tc_work.queued && !wg_standing);
    ft_tc_kick();
    assert(!ft_tc_work.queued);
    puts("tc sample: ok");
    return 0;
}
