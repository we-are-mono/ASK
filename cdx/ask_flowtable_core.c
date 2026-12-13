// SPDX-License-Identifier: GPL-2.0-or-later
/* Linux flowtable adapter for bounded IPv4 and IPv6 TCP and UDP offload.
 *
 * Backend transactions serialize hardware operations and adapter lists. Rule callbacks are
 * process-context NF workqueue callbacks. Binding release runs after the
 * flow-block core excludes callbacks. Notifiers only latch invalidation and
 * queue work; they never start a backend transaction, except for a port about
 * to stop, which leaves the hardware under the RTNL its NETDEV_GOING_DOWN
 * arrives with (ft_port_stopping()). Dependency notifications inspect
 * bound devices and immutable flow dependencies under ft_watch_lock. Neighbour
 * notifications nest this lock inside neigh->lock, and bridge FDB
 * notifications nest it inside the bridge's own hash lock, from softirq.
 * Nothing takes a neighbour or bridge lock while holding ft_watch_lock, so
 * neither nesting has an opposite order.
 * Invalidation ends its transaction before flushing Netfilter work. The backend
 * uses RTNL trylock for admission and fatal recovery, never a blocking acquire.
 * Each binding pins its ingress device; each installed direction pins egress.
 */
#include "ask_flowtable_internal.h"

#ifdef CDX_DEBUG_FLOWTABLE
static unsigned int ft_fail_stage;
unsigned int ft_init_fail_stage;
module_param_named(init_fail_stage, ft_init_fail_stage, uint, 0444);
MODULE_PARM_DESC(init_fail_stage, "Fail adapter load: 1 proc, 2 netdev, 3 neighbour, 4 FIB, 5 indirect registration, 6 nexthop objects, 7 bridge FDB, 8 bridge VLAN configuration, 9 direct registration");
module_param_named(flowtable_fail_stage, ft_fail_stage, uint, 0600);
MODULE_PARM_DESC(flowtable_fail_stage, "One-shot add failure: 1 before allocation, 2 before hardware, 3 after hardware, 4 busy after peer direction");
#endif

/* Binding mutations hold both the backend transaction and ft_watch_lock.
 * Transaction readers and device notifiers can therefore use their own lock.
 * The binding's existing device reference covers its entire watch lifetime. */
LIST_HEAD(ft_bindings);
LIST_HEAD(ft_entries);
/* Both indexes share the backend transaction and the entry's list lifetime. */
DEFINE_HASHTABLE(ft_cookies, CDX_FT_HASH_BITS);
static DEFINE_HASHTABLE(ft_keys, CDX_FT_HASH_BITS);
u32 ft_hash_seed;
/* Flow watch publication/removal is serialized by the backend transaction.
 * Neighbour, route and device notifiers share the immutable rule, neigh and
 * owner, protected against entry removal here. Never take a neighbour lock
 * or start a backend transaction while holding this lock. */
LIST_HEAD(ft_neigh_entries);
/* The same entries by what the FDB and neighbour notifiers carry: the
 * destination MAC and VID a bridged egress was pinned under, and the
 * neighbour an entry holds. Both events come at the rate stations learn and
 * resolve -- a new source MAC is one -- under the bridge's or the neighbour's
 * own lock, so each costs a bucket rather than a walk of every flow. Same lock
 * and lifetime as ft_neigh_entries. */
DEFINE_HASHTABLE(ft_fdb_watch, CDX_FT_HASH_BITS);
DEFINE_HASHTABLE(ft_neigh_watch, CDX_FT_HASH_BITS);
/* The device and SA records (struct ft_dep), by what each names: device
 * events and an SA's deletion reach their flows through them. Changed only
 * in the transaction and under ft_watch_lock both. */
DEFINE_HASHTABLE(ft_deps, FT_DEP_HASH_BITS);
DEFINE_SPINLOCK(ft_watch_lock);
LIST_HEAD(ft_block_list);
/* Device counter records, VLAN and ppp alike. Mutated under the backend
 * transaction like the entries that reference them, and additionally under
 * ft_dev_stats_lock, because the netdev notifier marks a record's device gone
 * without a transaction: the reaper then frees what nothing references. */
LIST_HEAD(ft_dev_stats);
static DEFINE_SPINLOCK(ft_dev_stats_lock);
unsigned int ft_bound, ft_count;
/* How many of ft_bound are parked. Written only in the transaction, like
 * the flag, but ft_invalidate() reads it without one: every write is
 * WRITE_ONCE, so that read sees either value, never a torn one. */
unsigned int ft_parked;
/* Passive bindings, which ft_bound does not count. Transaction-only. */
unsigned int ft_passive;
unsigned int ft_neighbour_refs;
unsigned int ft_handle_refs;
atomic64_t ft_neigh_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_route_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_mtu_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_link_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_mac_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_fdb_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_stp_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_qos_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_admission_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_destroy_deferrals = ATOMIC64_INIT(0);
atomic64_t ft_ipsec_invalidations = ATOMIC64_INIT(0);
atomic64_t ft_ipsec_genid = ATOMIC64_INIT(0);
atomic64_t ft_ipsec_policy_invalidations = ATOMIC64_INIT(0);
/* Installed directions retired because tc came to run in software on their
 * path (ask_flowtable_tc.c), and offers refused for it; the second under the
 * backend transaction, which every offer is answered in. */
atomic64_t ft_tc_invalidations = ATOMIC64_INIT(0);
u64 ft_tc_refused;
/* Tunnel directions refused because a device their outer packets cross hands
 * what it receives to a receive handler (ft_tunnel_rx_handled()), which says
 * nothing else of it: answered under the backend transaction, as every offer
 * is. Installed ones it retires count as link invalidations. */
u64 ft_rx_handler_refused;
u64 ft_installs, ft_deletes, ft_rejects, ft_errors, ft_validated, ft_busy;
u64 ft_rearms;
/* The non-empty last deltas reported as directions left the hardware.
 * Written under the backend transaction. */
u64 ft_finals;
bool ft_ready, ft_stopping;
atomic_t ft_invalid = ATOMIC_INIT(0);
bool ft_invalid_done;
/* A parked table keeps collecting software flows while the latch is held, so
 * an event raised then must be covered by a worker pass that flushes them
 * before the table can go live -- folding it into the latch, as an event
 * with nothing parked safely is, would let those flows into hardware later.
 * ft_invalid_seq counts such events (notifier context, no transaction); the
 * worker samples it before a pass and publishes what that pass covered in
 * ft_done_seq (under the transaction). */
atomic_t ft_invalid_seq = ATOMIC_INIT(0);
int ft_done_seq;
struct proc_dir_entry *ft_proc;
static void ft_retire_workfn(struct work_struct *work);
static void ft_settle_workfn(struct work_struct *work);
static void ft_rearm_workfn(struct work_struct *work);
static void ft_dev_stats_reap(struct work_struct *work);
static int ft_delta_read(const struct cdx_ft_entry *entry,
			 const struct cdx_ft_counters *now, struct ft_delta *delta);
DECLARE_DELAYED_WORK(ft_work, ft_invalidate_work);
DECLARE_WORK(ft_retire_work, ft_retire_workfn);
DECLARE_WORK(ft_settle_work, ft_settle_workfn);
DECLARE_DELAYED_WORK(ft_rearm_work, ft_rearm_workfn);
DECLARE_WORK(ft_dev_stats_work, ft_dev_stats_reap);

static bool ft_fault(unsigned int stage)
{
#ifdef CDX_DEBUG_FLOWTABLE
	return cmpxchg(&ft_fail_stage, stage, 0) == stage;
#else
	return false;
#endif
}

/* With nothing bound and no translation client, nothing can be in the
 * hardware or about to be, and there is nothing to invalidate; translated
 * directions have no binding, so a client registered stands for them
 * (ft_xlat_active). */
void ft_invalidate(void)
{
	bool parked;

	if ((!READ_ONCE(ft_bound) && !READ_ONCE(ft_xlat_active)) || READ_ONCE(ft_stopping))
		return;
	/* Counted before the latch is read, with a full barrier between, so
	 * that ft_rearm(), which clears the latch before reading the count,
	 * either sees the count move and keeps the latch, or this finds the
	 * latch clear and takes it -- an ordinary invalidation of bindings
	 * that are live by then. With nothing parked there is nothing to
	 * count: a table parked later holds only flows made after its bind. */
	parked = READ_ONCE(ft_parked);
	if (parked) {
		atomic_inc(&ft_invalid_seq);
		smp_mb__after_atomic();
	}
	if (atomic_cmpxchg(&ft_invalid, 0, 1) == 0 || parked)
		queue_delayed_work(cdx_ctl_wq, &ft_work, 0);
}

static struct cdx_ft_entry *ft_find(const struct cdx_ft_binding *binding,
				  unsigned long cookie)
{
	struct cdx_ft_entry *entry;

	hash_for_each_possible(ft_cookies, entry, cookie_node,
			       cookie ^ (unsigned long)binding)
		if (entry->binding == binding && entry->cookie == cookie)
			return entry;
	return NULL;
}

/* Handles have been marked that the retirement worker can find only by walking
 * the table. */
static atomic_t ft_retire_scan = ATOMIC_INIT(0);

/* The retirement work runs wherever the scheduler finds room, not on the CPU
 * that queued it. Queued per CPU, it went on queueing itself on that CPU, and
 * on one the softirq of traffic sent back to software took up, a batch that
 * ran for 15 ms held the transaction for up to 950 ms (A402). The route and
 * policy notifiers queue it too, for what they note (ft_changes_apply()), and
 * so does every recheck that retires a direction: on cdx's control queue, as
 * all of this adapter's work is (cdx_ctl_wq). */
void ft_retire_kick(void)
{
	if (!READ_ONCE(ft_stopping))
		queue_work(cdx_ctl_wq, &ft_retire_work);
}

/* After a mark, by whichever call made it: counted once, by the call that
 * marked, however many entries or callers ask. */
static void ft_retire_marked(bool marked, atomic64_t *counter)
{
	if (marked)
		atomic64_inc(counter);
	/* The worker has to walk the table for this one: nothing says which
	 * entries the mark retires. */
	atomic_set(&ft_retire_scan, 1);
	ft_retire_kick();
}

/* An offer's generation, before or as it is admitted: the handle it carries
 * is the one its entry's owner will wrap. Called with either the backend
 * transaction or a notifier's ft_watch_lock held. Marking it also excludes
 * Linux's cached flow immediately; native GC later retires that generation
 * without flushing unrelated flows. */
void ft_handle_invalidate(struct nf_flow_offload_handle *handle,
			  atomic64_t *counter)
{
	ft_retire_marked(nf_flow_offload_handle_invalidate(handle), counter);
}

/* An installed direction's owner, with either the backend transaction or a
 * notifier's ft_watch_lock held. The owner is fixed before watch publication,
 * and both directions of a flow answer to its state, so the sibling goes too.
 * For a Netfilter flow this marks its handle, exactly as above. */
void ft_owner_invalidate(struct ft_owner *owner, atomic64_t *counter)
{
	ft_retire_marked(ft_owner_mark(owner), counter);
}

/* The Netfilter owner's ops are patch 140's handle calls, one for one, so a
 * direction Netfilter offered is marked, counted, kept alive and let go of
 * exactly as it was while the entry named the handle itself. */
static struct nf_flow_offload_handle *ft_nf_handle(const struct ft_owner *owner)
{
	return container_of_const(owner, struct ft_nf_owner, owner)->handle;
}

static bool ft_nf_owner_valid(const struct ft_owner *owner)
{
	return nf_flow_offload_handle_valid(ft_nf_handle(owner));
}

static bool ft_nf_owner_invalidate(struct ft_owner *owner)
{
	return nf_flow_offload_handle_invalidate(ft_nf_handle(owner));
}

/* Into the flow's conntrack, which the handle holds: so a delta reaches it
 * whenever the direction leaves, after the flow, its table and the binding
 * are gone. With when the hardware last carried the direction, which its
 * packets reach the connection's tracker as. */
static void ft_nf_owner_account(struct ft_owner *owner, u8 dir, u64 packets,
				u64 bytes, unsigned long lastused)
{
	nf_flow_offload_handle_account(ft_nf_handle(owner), dir, packets, bytes,
				       lastused);
}

static void ft_nf_owner_used(struct ft_owner *owner, unsigned long lastused)
{
	nf_flow_offload_handle_used(ft_nf_handle(owner), lastused);
}

static void ft_nf_owner_release(struct ft_owner *owner)
{
	nf_flow_offload_handle_put(ft_nf_handle(owner));
}

static const struct ft_owner_ops ft_nf_owner_ops = {
	.valid = ft_nf_owner_valid,
	.invalidate = ft_nf_owner_invalidate,
	.account = ft_nf_owner_account,
	.used = ft_nf_owner_used,
	.release = ft_nf_owner_release,
};

/* An entry takes its owner before it is published, so no notifier finds it
 * without one, with a reference the source has already taken on the owner's
 * behalf and the owner's release gives back (ft_owner_release()). Every
 * source attaches through here, so ft_handle_refs -- which the drain before a
 * rearm waits on (ft_drained()) -- counts every such reference, whoever took
 * it. */
void ft_owner_attach(struct cdx_ft_entry *entry, struct ft_owner *owner)
{
	entry->owner = owner;
	ft_handle_refs++;
}

/* The entry admitted for an offer is owned by the generation the offer's
 * handle names, and holds a reference on the handle for as long as it is. */
static void ft_nf_owner_hold(struct cdx_ft_entry *entry,
			     struct nf_flow_offload_handle *handle)
{
	entry->nf_owner.owner.ops = &ft_nf_owner_ops;
	entry->nf_owner.handle = handle;
	nf_flow_offload_handle_get(handle);
	ft_owner_attach(entry, &entry->nf_owner.owner);
}

/* The entry's reference, whatever owns it, once nothing can find the entry
 * any more: after it is off every list and watch, before it is freed. */
static void ft_owner_release(struct cdx_ft_entry *entry)
{
	entry->owner->ops->release(entry->owner);
	ft_handle_refs--;
}

/* Whether an entry was admitted for this Netfilter generation. A request
 * names its direction by a cookie a later generation can reuse, and only the
 * handle tells the two apart; an entry another source owns is no Netfilter
 * generation's at all. */
static bool ft_owner_is_handle(const struct ft_owner *owner,
			       const struct nf_flow_offload_handle *handle)
{
	return owner->ops == &ft_nf_owner_ops && ft_nf_handle(owner) == handle;
}

/* Directions refused for tc that software never offers again
 * (ft_software_reoffers()): a tunnel's strip, which only its insert's software
 * traffic offers, and every direction while an xfrm policy or a blocking
 * default is configured. Linux offers a flow's original direction and then its
 * reply in one work item, each its own callback under the transaction, so an
 * answer letting such a direction in can be published, and scanned for
 * (ft_tc_loosened()), between a refusal of it and its sibling's admission:
 * the scan finds no sibling to retire, the sibling is admitted under the new
 * answer, and its hardware counters then keep the generation alive with the
 * refused direction in software until the connection ends. So each refusal
 * is recorded here, by the generation's handle -- compared, never followed,
 * and holding no reference -- with the direction refused and how many scans
 * had run, and the sibling's admission asks (ft_tc_held_admitted()): a scan
 * since the refusal, the refused direction still not installed and let in
 * now, and the generation is retired after all.
 *
 * A record is spent at the first admission of either of its generation's
 * directions, and goes when a scan retires the generation or Linux tears it
 * down. Past those, at most FT_TC_HELD are kept, the oldest going first: a
 * record survives the next FT_TC_HELD - 1 refusals of other generations,
 * where the window it closes is the gap between two callbacks of one work
 * item. A stale one -- its generation gone without a deletion reaching here,
 * its handle's memory since another's -- costs at most that generation one
 * readmission. In the transaction, as every admission and deletion is. */
#define FT_TC_HELD 256U
struct ft_tc_held {
	const struct nf_flow_offload_handle *handle;
	u32 scans;
	u8 dir;
};
static struct ft_tc_held ft_tc_held[FT_TC_HELD];
static unsigned int ft_tc_held_next;
/* The records live in it: while none is, which is always where no such
 * refusal is ever made, nothing searches it. */
static unsigned int ft_tc_helds;
/* Sibling scans run, each taking a number of its own. */
static u32 ft_tc_scans;

static struct ft_tc_held *ft_tc_held_find(const struct nf_flow_offload_handle *handle)
{
	unsigned int i;

	for (i = 0; handle && ft_tc_helds && i < FT_TC_HELD; i++)
		if (ft_tc_held[i].handle == handle)
			return &ft_tc_held[i];
	return NULL;
}

/* Direction @dir of @handle's generation refused for tc, nothing offering it
 * again: recorded as of the scans run so far, in place of an earlier record
 * of the generation, or else of the oldest. */
static void ft_tc_held_note(const struct nf_flow_offload_handle *handle, u8 dir)
{
	struct ft_tc_held *held = ft_tc_held_find(handle);

	if (!handle)
		return;
	if (!held) {
		held = &ft_tc_held[ft_tc_held_next];
		ft_tc_held_next = (ft_tc_held_next + 1) % FT_TC_HELD;
		if (!held->handle)
			ft_tc_helds++;
	}
	*held = (struct ft_tc_held){ .handle = handle, .scans = ft_tc_scans, .dir = dir };
}

/* A record done with: spent by an admission, or dropped. */
static void ft_tc_held_spend(struct ft_tc_held *held)
{
	held->handle = NULL;
	ft_tc_helds--;
}

static void ft_tc_held_forget(const struct nf_flow_offload_handle *handle)
{
	struct ft_tc_held *held = ft_tc_held_find(handle);

	if (held)
		ft_tc_held_spend(held);
}

/* Directions a full hardware bucket refused (cdx_ft_add() -ENOSPC). A
 * direction software forwards is offered again about once a second, and each
 * offer took RTNL and built the encoder's key again for the same refusal. So
 * each is recorded here, by the generation's handle -- compared, never
 * followed, and holding no reference -- and its direction, with the bucket
 * that refused it and that bucket's count of unlinked keys then
 * (cdx_ft_full_bucket()). An offer of it that software makes again is
 * refused as the bucket refused it, before RTNL, while no key has left the
 * bucket since and FT_FULL_HOLD has not run out, as the bridged side holds
 * its refusals (FT_L2_REFUSE_HOLD); the next offer after a key leaves is
 * asked of the hardware again. One nothing offers again goes on to
 * admission, as it does past a full table: a refusal there is never retried.
 *
 * Keyed before the parse, on the handle and direction alone, because the key
 * the bucket refused cannot move under them: an offer's ingress port
 * (nf_ingress_ifindex, the rule's meta key) and the rest of its key come from
 * the flow's tuple, written once when the flow is made (ft_offer_installed()
 * relies on the same). A station moving to another port of a bridge VLAN, or
 * a tunnel's underlay hop changing, is a new key only in a new generation:
 * until something retires this one (the dependency watch on a direction it
 * has installed, or the flow ending), what it offers is still the key the
 * bucket refused, so recording the ingress port here would only compare it
 * with itself.
 *
 * A record goes when it is found released, when Linux tears the generation
 * down, or after FT_FULL_HELD further refusals, oldest first. A stale record
 * -- its generation gone without a deletion reaching here, its handle's
 * memory since another's -- can hold back the generation that reuses its
 * handle for at most FT_FULL_HOLD. In the transaction. */
#define FT_FULL_HOLD	(10 * HZ)
#define FT_FULL_HELD	256U
struct ft_full {
	const struct nf_flow_offload_handle *handle;
	unsigned long until;
	struct cdx_ft_full bucket;
	u8 dir;
};
static struct ft_full ft_full[FT_FULL_HELD];
static unsigned int ft_full_next;
/* Records in use; while none is, nothing searches the table. */
static unsigned int ft_fulls;

static struct ft_full *ft_full_find(const struct nf_flow_offload_handle *handle, u8 dir)
{
	unsigned int i;

	for (i = 0; handle && ft_fulls && i < FT_FULL_HELD; i++)
		if (ft_full[i].handle == handle && ft_full[i].dir == dir)
			return &ft_full[i];
	return NULL;
}

static void ft_full_drop(struct ft_full *full)
{
	full->handle = NULL;
	ft_fulls--;
}

/* Direction @dir of @handle's generation just refused for a full bucket, in
 * the transaction cdx_ft_add() refused it in: held from now, in place of an
 * earlier record of it, or else of the oldest. */
static void ft_full_note(const struct nf_flow_offload_handle *handle, u8 dir)
{
	struct ft_full *full = ft_full_find(handle, dir);

	if (!handle)
		return;
	if (!full) {
		full = &ft_full[ft_full_next];
		ft_full_next = (ft_full_next + 1) % FT_FULL_HELD;
		if (!full->handle)
			ft_fulls++;
	}
	*full = (struct ft_full){ .handle = handle, .until = jiffies + FT_FULL_HOLD, .dir = dir };
	cdx_ft_full_bucket(&full->bucket);
}

/* Whether the direction offered was refused for a full bucket that has lost
 * no key since, within the hold; a record found released goes. */
static bool ft_full_held(const struct flow_cls_offload *cls)
{
	struct ft_full *full = ft_full_find(cls->nf_handle, cls->nf_dir);

	if (!full)
		return false;
	if (time_before(jiffies, full->until) && cdx_ft_full_unchanged(&full->bucket))
		return true;
	ft_full_drop(full);
	return false;
}

/* Linux tore the generation down: the records of both its directions go. */
static void ft_full_forget(const struct nf_flow_offload_handle *handle)
{
	unsigned int i;

	for (i = 0; handle && ft_fulls && i < FT_FULL_HELD; i++)
		if (ft_full[i].handle == handle)
			ft_full_drop(&ft_full[i]);
}

/* A Linux deletion that found the transaction held (ft_rule_callback()):
 * what the retirement worker needs to find its entry without walking the
 * table. The binding is only compared, never dereferenced -- it may be
 * released first -- and the handle is held, so no later generation can be
 * mistaken for this one. */
struct ft_deferred_destroy {
	struct llist_node node;
	const struct cdx_ft_binding *binding;
	unsigned long cookie;
	struct nf_flow_offload_handle *handle;
};

/* The records the retirement work has taken off the list and not yet looked
 * at, oldest first, for its next run to go on with: nothing it takes off is
 * ever put back. The work's alone, under the transaction; unload's once the
 * work is cancelled. */
static struct llist_node *ft_deferred_backlog;
static LLIST_HEAD(ft_deferred_destroys);

/* Counted once for each deletion deferred, not by the mark: Linux's teardown
 * marks the handle before it sends a deletion (patch 142), so the mark here is
 * only ever a closing flow's -- a deletion 6.14 and later send while the flow
 * is not yet torn down -- and counting it would count almost nothing. */
static void ft_destroy_defer(const struct cdx_ft_binding *binding,
			     const struct flow_cls_offload *cls)
{
	struct ft_deferred_destroy *deferred;

	atomic64_inc(&ft_destroy_deferrals);
	nf_flow_offload_handle_invalidate(cls->nf_handle);
	deferred = kmalloc(sizeof(*deferred), GFP_NOWAIT | __GFP_NOWARN);
	if (deferred) {
		deferred->binding = binding;
		deferred->cookie = cls->cookie;
		deferred->handle = cls->nf_handle;
		nf_flow_offload_handle_get(deferred->handle);
		llist_add(&deferred->node, &ft_deferred_destroys);
	} else {
		/* The handle is marked all the same; the walk finds it. */
		atomic_set(&ft_retire_scan, 1);
	}
	ft_retire_kick();
}

/* Unlink the entries deferred deletions name, at most FT_RETIRE_BATCH of them
 * and looking at no more than FT_RETIRE_VISIT_BATCH records, oldest first;
 * true when records are left for the next run. Each reports what it counted
 * as it goes, as any unlink does. A record whose entry is gone -- released
 * with its binding, retired by a walk, or never in hardware -- is simply
 * dropped: whatever took the entry out reported for it. */
static bool ft_retire_deferred(void)
{
	struct ft_deferred_destroy *deferred;
	struct cdx_ft_entry *entry;
	unsigned int n = 0, seen = 0;

	if (!ft_deferred_backlog)
		ft_deferred_backlog = llist_reverse_order(llist_del_all(&ft_deferred_destroys));
	while (ft_deferred_backlog && n < FT_RETIRE_BATCH && seen++ < FT_RETIRE_VISIT_BATCH) {
		deferred = llist_entry(ft_deferred_backlog, struct ft_deferred_destroy, node);
		ft_deferred_backlog = ft_deferred_backlog->next;
		entry = ft_find(deferred->binding, deferred->cookie);
		if (entry && ft_owner_is_handle(entry->owner, deferred->handle)) {
			ft_unlink(entry);
			n++;
		}
		/* Torn down: nothing is admitted for it again. */
		ft_tc_held_forget(deferred->handle);
		ft_full_forget(deferred->handle);
		nf_flow_offload_handle_put(deferred->handle);
		kfree(deferred);
	}
	return ft_deferred_backlog || !llist_empty(&ft_deferred_destroys);
}

/* Every record left once nothing can add one: unload, after the bindings'
 * release. Their entries went with the bindings. */
void ft_deferred_destroys_drop(void)
{
	struct ft_deferred_destroy *deferred, *next;
	struct llist_node *lists[] = { ft_deferred_backlog, llist_del_all(&ft_deferred_destroys) };
	unsigned int i;

	ft_deferred_backlog = NULL;
	for (i = 0; i < ARRAY_SIZE(lists); i++)
		llist_for_each_entry_safe(deferred, next, lists[i], node) {
			nf_flow_offload_handle_put(deferred->handle);
			kfree(deferred);
		}
}

void ft_neigh_invalidate(struct cdx_ft_entry *entry)
{
	ft_owner_invalidate(entry->owner, &ft_neigh_invalidations);
}

/* A binding pins its ingress port for its whole lifetime, so for a direction
 * one admitted only the egress port and any VLAN device the rule names still
 * need a reference; a direction admitted without a binding -- a translated
 * one -- pins its ingress port itself. A logical device equal to its physical
 * port must not be counted twice. */
static void ft_devices_hold(const struct cdx_ft_entry *entry)
{
	const struct cdx_ft_rule *rule = &entry->rule;

	if (!entry->binding)
		dev_hold(rule->in);
	dev_hold(rule->out);
	if (rule->out_logical != rule->out)
		dev_hold(rule->out_logical);
	if (rule->in_logical != rule->in)
		dev_hold(rule->in_logical);
	/* A bridge is a device of its own, and is the logical device itself
	 * when the route is through the bridge rather than a VLAN on it. One
	 * bridge can also carry both directions, when a flow is routed between
	 * two VLANs of the same bridge. Count each object once. */
	if (rule->out_bridge && rule->out_bridge != rule->out_logical)
		dev_hold(rule->out_bridge);
	if (rule->in_bridge && rule->in_bridge != rule->in_logical &&
	    rule->in_bridge != rule->out_bridge)
		dev_hold(rule->in_bridge);
}

static void ft_devices_put(const struct cdx_ft_entry *entry)
{
	const struct cdx_ft_rule *rule = &entry->rule;

	if (rule->in_bridge && rule->in_bridge != rule->in_logical &&
	    rule->in_bridge != rule->out_bridge)
		dev_put(rule->in_bridge);
	if (rule->out_bridge && rule->out_bridge != rule->out_logical)
		dev_put(rule->out_bridge);
	if (rule->in_logical != rule->in)
		dev_put(rule->in_logical);
	if (rule->out_logical != rule->out)
		dev_put(rule->out_logical);
	dev_put(rule->out);
	if (!entry->binding)
		dev_put(rule->in);
}

bool ft_rule_names(const struct cdx_ft_rule *rule, const struct net_device *dev)
{
	return rule->in == dev || rule->out == dev ||
		rule->in_logical == dev || rule->out_logical == dev ||
		rule->in_bridge == dev || rule->out_bridge == dev;
}

/* Each device the rule names, once, into @devs; how many. */
unsigned int ft_rule_devices(const struct cdx_ft_rule *rule,
			     const struct net_device *devs[FT_RULE_DEVICES])
{
	const struct net_device *named[FT_RULE_DEVICES] = {
		rule->in, rule->out, rule->in_logical, rule->out_logical,
		rule->in_bridge, rule->out_bridge,
	};
	unsigned int i, j, n = 0;

	for (i = 0; i < ARRAY_SIZE(named); i++) {
		if (!named[i])
			continue;
		for (j = 0; j < n && devs[j] != named[i]; j++)
			;
		if (j == n)
			devs[n++] = named[i];
	}
	return n;
}

/* Hold one device the walk crossed, by the index the rule recorded it under,
 * unless the rule names it already or it is held for this entry once. Under
 * the admission's RTNL, the same hold the walk resolved the index under, so it
 * still names that device. */
static void ft_crossed_hold(struct cdx_ft_entry *entry, int ifindex)
{
	struct net_device *dev;
	unsigned int i;

	if (!ifindex)
		return;
	dev = __dev_get_by_index(&init_net, ifindex);
	if (!dev || ft_rule_names(&entry->rule, dev))
		return;
	for (i = 0; i < entry->ncrossed; i++)
		if (entry->crossed[i] == dev)
			return;
	if (WARN_ON_ONCE(entry->ncrossed == ARRAY_SIZE(entry->crossed)))
		return;
	dev_hold(dev);
	entry->crossed[entry->ncrossed++] = dev;
}

/* A tag the bridge adds has no device and records index zero. A tunnel's own
 * device is the logical one, and so is the top of the tag stack whenever
 * nothing sits above it. */
static void ft_crossed_hold_all(struct cdx_ft_entry *entry)
{
	const struct cdx_ft_rule *rule = &entry->rule;
	unsigned int i;

	if (rule->out_tunnel.present)
		ft_crossed_hold(entry, rule->out_tunnel.lower_ifindex);
	if (rule->out_session.present)
		ft_crossed_hold(entry, rule->out_session.lower_ifindex);
	for (i = 0; i < rule->out_vlans; i++)
		ft_crossed_hold(entry, rule->out_vlan[i].ifindex);
	if (rule->in_tunnel.present)
		ft_crossed_hold(entry, rule->in_tunnel.lower_ifindex);
	if (rule->in_session.present)
		ft_crossed_hold(entry, rule->in_session.lower_ifindex);
	for (i = 0; i < rule->in_vlans; i++)
		ft_crossed_hold(entry, rule->in_vlan[i].ifindex);
}

static void ft_crossed_put_all(struct cdx_ft_entry *entry)
{
	while (entry->ncrossed)
		dev_put(entry->crossed[--entry->ncrossed]);
}

/* What the firmware's VLAN opcodes count into a device's record and the
 * device's own counters would not, per packet.
 *
 * Measured on hardware rather than inferred (docs/flowtable/statistics.md has
 * the frames): the firmware counts a tag's record with the frame as it stands
 * once that tag has been handled, so the strip counts the frame with the tag
 * already gone and the insert counts it with the tag already on -- for a
 * double-tagged 306-byte frame the two records read 302 and 298 on the way in
 * and 302 and 306 on the way out. An 802.1Q device counts a received frame after
 * the port pulled the Ethernet header and its own tag came off, and a
 * transmitted one after vlan_dev_hard_start_xmit() moved its own tag into the
 * skb's metadata (reorder_hdr, the default) -- so on both sides the device's
 * number is the frame without the device's tag, and the framing to take off is
 * the Ethernet header on receive and the tag itself on transmit, at every depth
 * of the stack. The software fast path confirms the transmit side: the same
 * burst forwarded by the CPU leaves 298 per frame on eth3.271 for 302 on the
 * wire.
 */
#define FT_VLAN_RX_OVERHEAD ETH_HLEN
#define FT_VLAN_TX_OVERHEAD VLAN_HLEN

/* The same for a ppp device and the two PPPoE opcodes, measured on the DK with
 * a session over one tag (docs/flowtable/statistics.md has the frames). The
 * strip counts the frame as it arrived less the session header alone: for a
 * 310-byte frame its record reads 302, so the tags under the session are still
 * in the count even though the tag strip ran first. The insert runs before any
 * tag goes on and counts the frame with the session header already on, 306 for
 * the same payload. A ppp device counts the payload alone on both sides --
 * ppp_generic.c takes the PPP protocol word off before it adds skb->len -- so
 * the framing to take off is the Ethernet header plus one tag per VLAN device
 * the session runs over on receive, and the Ethernet and PPPoE headers on
 * transmit. The tag count is taken from the first direction admitted and
 * published once: a session's lower device is fixed for the session's life,
 * and a device that outlives its session (pppd's persist) and redials over a
 * differently tagged path would read four bytes per frame off on receive
 * until it is recreated, which is preferred to restating totals already
 * accumulated. */
static unsigned int ft_ppp_rx_overhead(unsigned int lower_tags)
{
	return ETH_HLEN + lower_tags * VLAN_HLEN;
}

#define FT_PPP_TX_OVERHEAD (ETH_HLEN + PPPOE_SES_HLEN)

/* What the firmware counts into a tunnel device's record and the device's own
 * counters do not, per packet, measured on the DK (docs/flowtable/tunnels.md
 * has the frames). A tunnel device counts the inner packet alone on both
 * sides: sit and ip6_tnl add skb->len after the outer header has been pulled
 * on receive, and the inner length on transmit. Measured with a 104-byte
 * inner packet on an untagged path: the strip's record read 118, so it counts
 * the Ethernet header and the inner packet but not the outer header it has
 * removed -- receive overhead ETH_HLEN; the insert's read 138, the whole frame
 * with the outer header on -- transmit overhead ETH_HLEN + the outer header.
 * A tag or a session under the tunnel adds its own bytes to both, by the same
 * reasoning the VLAN and session records follow.
 *
 * The record is one per device and serves both directions, so the framing is
 * named per side rather than per rule: the direction that strips over the
 * device supplies the receive framing from its own ingress stack, the one that
 * inserts supplies the transmit framing from its egress stack. The two are the
 * same physical stack for one connection; where they differ, the first
 * direction admitted publishes, as a session's record does. */
static unsigned int ft_tunnel_under(unsigned int vlans, bool session)
{
	return vlans * VLAN_HLEN + (session ? PPPOE_SES_HLEN : 0);
}

static void ft_dev_stats_release(struct cdx_ft_dev_stats *record)
{
	cdx_ft_stats_free(&record->slot);
	kfree(record);
}

/* The record for one device, created on first reference and published to the
 * device at once. Exhaustion of the firmware pool is deliberately not a
 * failure: counters are observability and forwarding is the product, so the
 * record is created regardless and simply carries no slot. That also keeps
 * the reference counting uniform -- every direction holds a reference whether
 * or not a slot exists -- and the device shows up in the read-back either way,
 * so the degradation is visible rather than silent. A tag with no device -- a
 * vlan-aware bridge's own -- has no record, because there is no interface
 * whose counters it could be folded into. */
static struct cdx_ft_dev_stats *ft_dev_stats_get(int ifindex, enum cdx_ft_stats_kind kind,
						 const struct cdx_ft_session *session,
						 const struct cdx_ft_tunnel *tunnel,
						 unsigned int rx_overhead,
						 unsigned int tx_overhead)
{
	struct cdx_ft_dev_stats *record;

	if (!ifindex)
		return NULL;
	cdx_ft_assert_held();
	/* Under RTNL as well, which the caller holds for the device walk the
	 * rule came from: the device cannot unregister between the search and
	 * the insertion, so a record is never added for a device already gone. */
	ASSERT_RTNL();
	spin_lock_bh(&ft_dev_stats_lock);
	list_for_each_entry(record, &ft_dev_stats, list)
		if (record->ifindex == ifindex && !record->gone) {
			/* A device's kind is fixed by what it is; a record of
			 * the other kind under a live index would mean the
			 * unregistration that marks a record gone was missed.
			 * Counting nowhere is the safe answer then: the other
			 * pool's index would aim an opcode at a record of the
			 * wrong shape. A tunnel device and a VLAN device share
			 * a pool but not a shape either. */
			if (WARN_ON_ONCE(record->kind != kind ||
					 record->tunnel.present != !!tunnel)) {
				spin_unlock_bh(&ft_dev_stats_lock);
				return NULL;
			}
			record->refs++;
			if (session)
				record->session = *session;
			if (tunnel)
				record->tunnel = *tunnel;
			spin_unlock_bh(&ft_dev_stats_lock);
			return record;
		}
	spin_unlock_bh(&ft_dev_stats_lock);
	record = kzalloc(sizeof(*record), GFP_KERNEL);
	if (!record)
		return NULL;
	record->ifindex = ifindex;
	record->kind = kind;
	record->refs = 1;
	if (session)
		record->session = *session;
	if (tunnel)
		record->tunnel = *tunnel;
	if (cdx_ft_stats_alloc(kind, &record->slot))
		record->slot = NULL;
	else
		cdx_ft_stats_publish(record->slot, ifindex, rx_overhead, tx_overhead);
	spin_lock_bh(&ft_dev_stats_lock);
	list_add_tail(&record->list, &ft_dev_stats);
	spin_unlock_bh(&ft_dev_stats_lock);
	return record;
}

static void ft_dev_stats_put(struct cdx_ft_dev_stats **held)
{
	struct cdx_ft_dev_stats *record = *held;
	bool last;

	if (!record)
		return;
	cdx_ft_assert_held();
	*held = NULL;
	spin_lock_bh(&ft_dev_stats_lock);
	/* The last direction naming a record whose device has already gone:
	 * nothing will find it again, so it goes with the direction. A device
	 * that is still here keeps its record and its totals. */
	last = !--record->refs && record->gone;
	if (last)
		list_del(&record->list);
	spin_unlock_bh(&ft_dev_stats_lock);
	if (last)
		ft_dev_stats_release(record);
}

/* From the netdev notifier, under RTNL and without a transaction, so only the
 * mark is made here; a record nothing references is freed by the reaper, which
 * takes the transaction the backend requires. One still referenced is freed by
 * the last release instead.
 *
 * The publication is withdrawn now rather than with the slot. A device that
 * has left init_net for another namespace keeps its index there, and this
 * namespace can hand the same index to a new device while the old record waits
 * on its last direction; the fold keys on the index alone, so a record left
 * published would be counted into that new device. Withdrawing needs only the
 * allocator's spinlock, which is why it can be done from here. */
void ft_dev_stats_gone(const struct net_device *dev)
{
	struct cdx_ft_dev_stats *record;
	bool reap = false;

	spin_lock_bh(&ft_dev_stats_lock);
	list_for_each_entry(record, &ft_dev_stats, list)
		if (record->ifindex == dev->ifindex && !READ_ONCE(record->gone)) {
			WRITE_ONCE(record->gone, true);
			cdx_ft_stats_unpublish(record->slot);
			reap |= !record->refs;
		}
	spin_unlock_bh(&ft_dev_stats_lock);
	if (reap)
		queue_work(cdx_ctl_wq, &ft_dev_stats_work);
}

static void ft_dev_stats_reap(struct work_struct *work)
{
	struct cdx_ft_dev_stats *record, *next;
	LIST_HEAD(free);

	cdx_ft_begin();
	spin_lock_bh(&ft_dev_stats_lock);
	list_for_each_entry_safe(record, next, &ft_dev_stats, list)
		if (record->gone && !record->refs)
			list_move(&record->list, &free);
	spin_unlock_bh(&ft_dev_stats_lock);
	list_for_each_entry_safe(record, next, &free, list) {
		list_del(&record->list);
		ft_dev_stats_release(record);
	}
	cdx_ft_end();
}

/* At unload, once no hardware direction is left and every retirement has been
 * proven (ft_hw_settle()): the devices are still registered, so the list does
 * not drain by construction, and every record is freed here. */
void ft_dev_stats_drop_all(void)
{
	struct cdx_ft_dev_stats *record, *next;
	LIST_HEAD(free);

	cdx_ft_begin();
	spin_lock_bh(&ft_dev_stats_lock);
	list_splice_init(&ft_dev_stats, &free);
	spin_unlock_bh(&ft_dev_stats_lock);
	list_for_each_entry_safe(record, next, &free, list) {
		WARN_ON_ONCE(record->refs);
		list_del(&record->list);
		ft_dev_stats_release(record);
	}
	cdx_ft_end();
}

/* Both halves of one connection cross the same ppp device and therefore share
 * one record, so a connection holds two references to it; likewise each tag's
 * VLAN device, where one half strips and the other inserts. The ppp device is
 * the direction's logical device whenever it carries a session: the path walk
 * takes the session hop only from a device of that type. Nothing here can
 * fail: a direction whose record could not be created counts nowhere and
 * forwards regardless. */
static void ft_stats_attach(struct cdx_ft_entry *entry)
{
	const struct cdx_ft_rule *rule = &entry->rule;
	unsigned int i;

	/* A session is outermost on its L2 path, so the direction's whole tag
	 * stack is what sits under it. The ppp device is the direction's
	 * logical device unless a tunnel runs over the session, in which case
	 * it is the device the tunnel hop named. */
	entry->in_stats = rule->in_session.present ?
		ft_dev_stats_get(rule->in_session.lower_ifindex ?
				 (rule->in_tunnel.present ? rule->in_tunnel.lower_ifindex :
				  rule->in_logical->ifindex) : 0,
				 CDX_FT_STATS_TIMESTAMPED, &rule->in_session, NULL,
				 ft_ppp_rx_overhead(rule->in_vlans), FT_PPP_TX_OVERHEAD) : NULL;
	entry->out_stats = rule->out_session.present ?
		ft_dev_stats_get(rule->out_tunnel.present ? rule->out_tunnel.lower_ifindex :
				 rule->out_logical->ifindex,
				 CDX_FT_STATS_TIMESTAMPED, &rule->out_session, NULL,
				 ft_ppp_rx_overhead(rule->out_vlans), FT_PPP_TX_OVERHEAD) : NULL;
	for (i = 0; i < rule->in_vlans; i++)
		entry->in_vlan_stats[i] = ft_dev_stats_get(rule->in_vlan[i].ifindex,
							   CDX_FT_STATS_PLAIN, NULL, NULL,
							   FT_VLAN_RX_OVERHEAD, FT_VLAN_TX_OVERHEAD);
	for (i = 0; i < rule->out_vlans; i++)
		entry->out_vlan_stats[i] = ft_dev_stats_get(rule->out_vlan[i].ifindex,
							    CDX_FT_STATS_PLAIN, NULL, NULL,
							    FT_VLAN_RX_OVERHEAD, FT_VLAN_TX_OVERHEAD);
	/* A tunnel is outermost of all, so the tunnel device is always the
	 * direction's logical device when it carries one. The receive framing
	 * is this direction's ingress stack under the tunnel and the transmit
	 * framing its egress stack plus the outer header, each named from the
	 * side that feeds that half of the shared record. */
	entry->in_tunnel_stats = rule->in_tunnel.present ?
		ft_dev_stats_get(rule->in_tunnel.ifindex, CDX_FT_STATS_PLAIN, NULL,
				 &rule->in_tunnel,
				 ETH_HLEN + ft_tunnel_under(rule->in_vlans,
							    rule->in_session.present),
				 ETH_HLEN + rule->in_tunnel.header_size +
				 ft_tunnel_under(rule->in_vlans,
						 rule->in_session.present)) : NULL;
	entry->out_tunnel_stats = rule->out_tunnel.present ?
		ft_dev_stats_get(rule->out_tunnel.ifindex, CDX_FT_STATS_PLAIN, NULL,
				 &rule->out_tunnel,
				 ETH_HLEN + ft_tunnel_under(rule->out_vlans,
							    rule->out_session.present),
				 ETH_HLEN + rule->out_tunnel.header_size +
				 ft_tunnel_under(rule->out_vlans,
						 rule->out_session.present)) : NULL;
}

static void ft_stats_detach(struct cdx_ft_entry *entry)
{
	unsigned int i;

	ft_dev_stats_put(&entry->in_stats);
	ft_dev_stats_put(&entry->out_stats);
	for (i = 0; i < CDX_FT_VLAN_MAX; i++) {
		ft_dev_stats_put(&entry->in_vlan_stats[i]);
		ft_dev_stats_put(&entry->out_vlan_stats[i]);
	}
	ft_dev_stats_put(&entry->in_tunnel_stats);
	ft_dev_stats_put(&entry->out_tunnel_stats);
}

static void ft_stats_binding(const struct cdx_ft_entry *entry,
			     struct cdx_ft_stats_binding *binding)
{
	unsigned int i;

	binding->in_session = entry->in_stats ? entry->in_stats->slot : NULL;
	binding->out_session = entry->out_stats ? entry->out_stats->slot : NULL;
	binding->in_tunnel = entry->in_tunnel_stats ? entry->in_tunnel_stats->slot : NULL;
	binding->out_tunnel = entry->out_tunnel_stats ? entry->out_tunnel_stats->slot : NULL;
	for (i = 0; i < CDX_FT_VLAN_MAX; i++) {
		binding->in_vlan[i] = entry->in_vlan_stats[i] ?
			entry->in_vlan_stats[i]->slot : NULL;
		binding->out_vlan[i] = entry->out_vlan_stats[i] ?
			entry->out_vlan_stats[i]->slot : NULL;
	}
}

/* Out of the adapter, and out of the classifier with the barrier that proves
 * the firmware has left it still owed: ft_settle() asks for that, once for
 * every entry unlinked since. A barrier is a host-command round trip, two
 * thirds of what a delete costs, so a walk that retires many entries settles
 * them behind one. Whatever owes a barrier settles it before it is done --
 * before the transaction ends, or, for a retirement in batches, by its last
 * batch -- or queues ft_settle_work to, so nothing finds an unlink unproven
 * for long unless its barrier failed, and anything that needs the proof
 * sooner asks for it.
 *
 * What the entry has counted since its last report is read as it goes and
 * reported through its owner -- for a Netfilter flow the handle, which holds
 * the conntrack: so it gets there whatever takes the entry out and whenever --
 * Linux's deletion, one deferred for the transaction, a retirement of this
 * adapter's, the binding's release, unload -- even when no deletion will ever
 * reach this binding. A sample that went backwards delivers nothing, as a
 * read of it would have, and is escalated the same way. */
int ft_unlink(struct cdx_ft_entry *entry)
{
	struct cdx_ft_counters now;
	struct ft_delta delta;
	int rc = cdx_ft_unlink(&entry->hw, &now);

	if (rc) {
		ft_errors++;
		ft_invalidate();
	}
	if (!ft_delta_read(entry, &now, &delta) && delta.packets) {
		ft_owner_account(entry->owner, entry->dir, delta.packets, delta.bytes,
				 delta.lastused);
		ft_finals++;
	}
	list_del(&entry->list);
	list_del(&entry->binding_node);
	hash_del(&entry->cookie_node);
	hash_del(&entry->key_node);
	ft_neigh_detach(entry);
	/* After the delete, whatever it returned. This only drops the
	 * adapter's references: a delete that could not prove the firmware
	 * has stopped walking the entry leaves CDX's retained owner holding
	 * every record the entry names, so a record freed here stays out of
	 * the pool until that proof arrives. */
	ft_stats_detach(entry);
	ft_owner_release(entry);
	ft_devices_put(entry);
	ft_crossed_put_all(entry);
	kfree(entry);
	ft_count--;
	ft_deletes++;
	return rc;
}

/* The barrier every unlink since the last one is owed. A failed one is a
 * failed deletion, counted once and escalated to global recovery as a delete
 * whose own barrier failed always was: that recovery retries the barrier
 * until it completes, or stops the datapath. */
int ft_settle(void)
{
	unsigned int unproven;

	cdx_ft_assert_held();
	if (!cdx_ft_owed() || !cdx_ft_settle(&unproven))
		return 0;
	ft_errors++;
	ft_invalidate();
	return -EAGAIN;
}

int ft_remove(struct cdx_ft_entry *entry)
{
	int rc = ft_unlink(entry);
	int settled = ft_settle();

	return rc ?: settled;
}

/* Unlink at most FT_RETIRE_BATCH of the entries @match selects. True when it
 * stopped at that bound with more selected: the caller lets the transaction go
 * before asking again, so retiring a full table never holds it for more than
 * one batch, and readers, admission and Linux's own callbacks interleave with
 * the retirement instead of queueing behind all of it (A327). The batch that
 * finds nothing more to retire settles what is owed, and so does one that
 * leaves FT_SETTLE_BOUND unlinks owed; in between, the next holder that needs
 * the proof -- an admission, a recovery -- asks for it itself. */
bool ft_retire_batch(bool (*match)(const struct cdx_ft_entry *entry, const void *arg),
		     const void *arg)
{
	struct cdx_ft_entry *entry, *next;
	unsigned int n = 0;
	bool more = false;

	cdx_ft_assert_held();
	list_for_each_entry_safe(entry, next, &ft_entries, list) {
		if (!match(entry, arg))
			continue;
		if (n == FT_RETIRE_BATCH) {
			more = true;
			break;
		}
		ft_unlink(entry);
		n++;
	}
	if (!more || cdx_ft_owed() >= FT_SETTLE_BOUND)
		ft_settle();
	return more;
}

static bool ft_owner_retired(const struct cdx_ft_entry *entry, const void *arg)
{
	return !ft_owner_valid(entry->owner);
}

static void ft_retire_workfn(struct work_struct *work)
{
	bool more;

	cdx_ft_begin();
	/* Deferred deletions first: each names its entry, so retiring them
	 * costs nothing like a walk of the table, which only marked owners
	 * nothing names need. */
	more = ft_retire_deferred();
	/* Then what the route and policy notifiers noted since the last run,
	 * matched against every direction now, right before the scan: what it
	 * marks leaves with the scan that would have taken it out had its
	 * notifier marked it itself, so the hardware keeps it no longer. An
	 * unload retires everything on its own. */
	if (!ft_stopping && ft_changes_apply())
		atomic_set(&ft_retire_scan, 1);
	/* A failed retirement escalates to the existing global recovery.
	 * That worker proves a barrier or stops the datapath before
	 * reporting completion. Nothing rearms while CDX's latch holds:
	 * it clears only once CDX has restarted the datapath. */
	if (!ft_stopping && !atomic_read(&ft_invalid) && atomic_xchg(&ft_retire_scan, 0) &&
	    ft_retire_batch(ft_owner_retired, NULL)) {
		atomic_set(&ft_retire_scan, 1);
		more = true;
	}
	/* The run that leaves nothing for the next settles; the others leave
	 * at most FT_SETTLE_BOUND owed to it. */
	if (!more || cdx_ft_owed() >= FT_SETTLE_BOUND || READ_ONCE(ft_stopping))
		ft_settle();
	cdx_ft_end();
	/* Behind whatever queued for the transaction meanwhile. */
	if (more)
		ft_retire_kick();
}

/* For unlinks whose callers could not settle them in the same transaction:
 * Linux's own deletions, one flow at a time. A burst of them shares the one
 * barrier this asks for. */
static void ft_settle_workfn(struct work_struct *work)
{
	cdx_ft_begin();
	ft_settle();
	cdx_ft_end();
}

/* The next hop a unicast route of @family sends @daddr to, and whether it is
 * one the hardware can send to: the route's own answer, read as forwarding
 * reads it, for a route that forwards at all. RTF_CACHE routes name their own
 * destination as the next hop, which is correct, but a local or anycast route
 * is not forwarding; and an IPv4 route through an IPv6 gateway resolves its
 * neighbour in the other family, which nothing here follows. */
bool ft_route_next_hop(const struct dst_entry *dst, u8 family,
		       const union nf_inet_addr *daddr, union nf_inet_addr *next_hop)
{
	memset(next_hop, 0, sizeof(*next_hop));
	if (family == AF_INET6) {
		const struct rt6_info *rt = dst_rt6_info(dst);

		if (rt->rt6i_flags & (RTF_REJECT | RTF_LOCAL | RTF_ANYCAST))
			return false;
		next_hop->in6 = *rt6_nexthop(rt, &daddr->in6);
	} else {
		const struct rtable *rt = dst_rtable(dst);

		if (rt->rt_type != RTN_UNICAST ||
		    (rt->rt_gw_family && rt->rt_gw_family != AF_INET))
			return false;
		next_hop->ip = rt_nexthop(rt, daddr->ip);
	}
	return ft_nexthop_usable(family, next_hop);
}

static bool ft_next_hop(const struct flow_cls_offload *cls,
			struct net_device *dev, u8 family,
			const union nf_inet_addr *daddr,
			union nf_inet_addr *next_hop, u8 *next_hop_family)
{
	struct dst_entry *dst = cls->nf_dst;
	struct xfrm_state *x = NULL;
	union nf_inet_addr peer;

	*next_hop_family = family;
	if (!dst || dst->ops->family != family || dst->error ||
	    !dst_check(dst, cls->nf_dst_cookie))
		return false;
	/* An encrypted flow's destination is the transform, and the route to
	 * the peer is underneath it. The next hop belongs to that route: what
	 * leaves this port is the outer packet, addressed to the tunnel's far
	 * end rather than to the inner destination the tuple names. Walk down
	 * to it and judge that route by the same rules as any other.
	 *
	 * The SA itself is checked separately, by ft_ipsec_handle(); this is
	 * only about where the finished frame goes. */
	while (dst_xfrm(dst)) {
		x = dst_xfrm(dst);
		dst = xfrm_dst_child(dst);
		if (!dst || dst->ops->family != family || dst->error)
			return false;
	}
	/* Asked of the route that transmits, which is the one under any
	 * transform. The bundle above it carries the encapsulating device and
	 * whatever tunnel encapsulation the transform brings, neither of which
	 * describes the frame this port puts on the wire. */
	if (dst->dev != dev || dst->lwtstate)
		return false;
	/* An SA of the other family: the route under its bundle is the flow's
	 * own, which has no neighbour for an endpoint of the SA's family, so
	 * the kernel routes the endpoint in that family. The next hop and its
	 * neighbour are then that family's, and so is everything that checks
	 * or watches them. */
	if (x && x->props.family != family) {
		struct neighbour *neigh = xfrm_dev_peer_neigh(x);

		if (!neigh)
			return false;
		memset(next_hop, 0, sizeof(*next_hop));
		memcpy(next_hop, &neigh->primary_key, neigh->tbl->key_len);
		*next_hop_family = neigh->tbl->family;
		neigh_release(neigh);
		return ft_nexthop_usable(*next_hop_family, next_hop);
	}
	/* Past a transform the address to resolve is the tunnel's far end, not
	 * the flow's own destination. Both reach the same answer through a
	 * gateway route, which is why this went unnoticed: rt_nexthop() returns
	 * the gateway whatever it is handed. On an on-link route it returns
	 * what it was given, so asking with the inner destination named a next
	 * hop that is not on this segment and has no neighbour -- and the
	 * direction was refused rather than encrypted. */
	if (x) {
		memset(&peer, 0, sizeof(peer));
		if (family == AF_INET6)
			memcpy(&peer.in6, x->id.daddr.a6, sizeof(peer.in6));
		else
			peer.ip = x->id.daddr.a4;
		daddr = &peer;
	}
	return ft_route_next_hop(dst, family, daddr, next_hop);
}

/* Whether a destination is still the one its route lookup returned, under the
 * cookie it was selected with. */
bool ft_dst_current(struct dst_entry *dst, u32 cookie)
{
	return dst && dst_check(dst, cookie);
}

/* Admission holds RTNL. Check both borrowed destinations after taking it:
 * a callback queued before a route change must not install even its otherwise
 * valid direction. The invalid handle makes Linux retire that generation.
 * RTNL does not exclude an IPv6 route change, which router advertisements
 * commit from softirq, so this is also repeated once the entry is published.
 * Never re-resolve a route here with an incomplete policy/ingress context.
 */
static bool ft_routes_valid(const struct flow_cls_offload *cls)
{
	return ft_dst_current(cls->nf_dst, cls->nf_dst_cookie) &&
		ft_dst_current(cls->nf_dst_reverse, cls->nf_dst_reverse_cookie);
}

/* The two routes an offer borrows, which no lock orders against it: either
 * one having moved on retires the offer's whole generation. Needs no RTNL, so
 * an offer answered without admission is held to it as well. Returns whether
 * the generation is still valid. */
static bool ft_offer_routes_current(const struct flow_cls_offload *cls)
{
	if (nf_flow_offload_handle_valid(cls->nf_handle) && !ft_routes_valid(cls))
		ft_handle_invalidate(cls->nf_handle, &ft_route_invalidations);
	return nf_flow_offload_handle_valid(cls->nf_handle);
}

/* The routes, and the policy generation the offer was queued under. That is
 * the flow's creation generation on every offer, so it is asked only of an
 * offer not yet published: once published the handle is watched, and a policy
 * change retires the entry only if it can select it (ft_policy_covers()). An
 * installed direction's offer is held to its routes alone. */
static bool ft_offer_current(const struct flow_cls_offload *cls)
{
	if (cls->nf_xfrm_genid != xfrm_flowtable_genid(&init_net))
		ft_handle_invalidate(cls->nf_handle, &ft_ipsec_policy_invalidations);
	return ft_offer_routes_current(cls);
}

/* A flow endpoint must be globally routable between the two ports: an IPv6
 * link-local address is scoped to one link and cannot be forwarded off it. */
bool ft_endpoint(u8 family, const union nf_inet_addr *address)
{
	int type;

	if (family != AF_INET6)
		return !ipv4_is_multicast(address->ip) && !ipv4_is_zeronet(address->ip) &&
			!ipv4_is_loopback(address->ip) && !ipv4_is_lbcast(address->ip);
	type = ipv6_addr_type(&address->in6);
	return (type & IPV6_ADDR_UNICAST) &&
		!(type & (IPV6_ADDR_LOOPBACK | IPV6_ADDR_LINKLOCAL |
			  IPV6_ADDR_MAPPED | IPV6_ADDR_COMPATv4));
}

static bool ft_exact6(const struct in6_addr *mask)
{
	int i;

	for (i = 0; i < 4; i++)
		if (mask->s6_addr32[i] != htonl(0xffffffff))
			return false;
	return true;
}

/* Conntrack zeroes the whole address union, so does ft_parse: the unused arm
 * never carries stale bytes and both families compare with one helper. */
static bool ft_tuple_matches(const struct cdx_ft_rule *rule,
			     const struct nf_conntrack_tuple *tuple)
{
	return nf_inet_addr_cmp(&rule->src, &tuple->src.u3) &&
		nf_inet_addr_cmp(&rule->dst, &tuple->dst.u3) &&
		rule->sport == tuple->src.u.all && rule->dport == tuple->dst.u.all;
}

/* Validate one native address/port edit group against the resolved conntrack
 * mapping. Netfilter orders SNAT before DNAT, including inverse reply edits.
 * IPv4 rewrites its address in a single mangle word; IPv6 emits one word per
 * quarter, in address order, and the port edit follows the last of them. */
static bool ft_nat_edit(const struct flow_action_entry *ip,
			const struct cdx_ft_rule *out, bool source)
{
	bool v6 = out->family == AF_INET6;
	const union nf_inet_addr *addr = source ? &out->new_src : &out->new_dst;
	unsigned int words = v6 ? 4 : 1;
	unsigned int offset = v6 ?
		(source ? offsetof(struct ipv6hdr, saddr) : offsetof(struct ipv6hdr, daddr)) :
		(source ? offsetof(struct iphdr, saddr) : offsetof(struct iphdr, daddr));
	enum flow_action_mangle_base htype = v6 ? FLOW_ACT_MANGLE_HDR_TYPE_IP6 :
						  FLOW_ACT_MANGLE_HDR_TYPE_IP4;
	const struct flow_action_entry *port = ip + words;
	u32 value = source ? htonl((u32)ntohs(out->new_sport) << 16) :
			     htonl(ntohs(out->new_dport));
	u32 mask = source ? ~htonl(0xffff0000) : ~htonl(0x0000ffff);
	unsigned int i;

	for (i = 0; i < words; i++) {
		const struct flow_action_entry *word = ip + i;

		if (word->id != FLOW_ACTION_MANGLE || word->mangle.htype != htype ||
		    word->mangle.offset != offset + i * sizeof(u32) ||
		    word->mangle.mask || word->mangle.val != addr->all[i])
			return false;
	}
	return port->id == FLOW_ACTION_MANGLE && port->mangle.htype == (out->proto == IPPROTO_TCP ?
			FLOW_ACT_MANGLE_HDR_TYPE_TCP : FLOW_ACT_MANGLE_HDR_TYPE_UDP) &&
		!port->mangle.offset && port->mangle.mask == mask && port->mangle.val == value;
}

/* Linux owns allocation and lifetime of every resolved NAT mapping. No
 * arbitrary flower edit or partly resolved translation is admissible. */
static bool ft_translation(const struct flow_cls_offload *cls, struct cdx_ft_rule *out)
{
	const struct nf_conn *ct = cls->nf_ct;
	const struct nf_conntrack_tuple *orig = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	const struct nf_conntrack_tuple *reply = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	const struct nf_conntrack_tuple *opposite;
	const struct flow_action *actions = &cls->rule->action;
	const struct flow_action_entry *csum;
	unsigned long status = READ_ONCE(ct->status), nat = status & IPS_NAT_MASK;
	unsigned int edits;
	/* Four Ethernet mangles, then one action per ingress tag popped and
	 * per egress tag pushed, then the translation, then the redirect. IPv4
	 * spends two actions per edit and appends one checksum action; IPv6
	 * spends five and has no header checksum to recompute. An egress
	 * session adds one push; an ingress session adds nothing, because
	 * Linux emits no pop for one. */
	unsigned int encaps = out->in_vlans + out->out_vlans +
			      out->out_session.present, offset = 4 + encaps;
	unsigned int per_edit = out->family == AF_INET6 ? 5 : 2;
	unsigned int fixed = out->family == AF_INET6 ? 5 : 6;
	bool forward;

	out->new_src = out->src;
	out->new_dst = out->dst;
	out->new_sport = out->sport;
	out->new_dport = out->dport;
	if (((nat & IPS_SRC_NAT) && !(status & IPS_SRC_NAT_DONE)) ||
	    ((nat & IPS_DST_NAT) && !(status & IPS_DST_NAT_DONE)))
		return false;
	/* ip6t_NPT records the translated addresses in the reply tuple without
	 * setting IPS_NAT. Match the flowtable's tuple-derived address rewrites;
	 * Linux's NAT status must stay untouched for normal NPT forwarding. */
	if (out->family == AF_INET6) {
		if (!nf_inet_addr_cmp(&orig->src.u3, &reply->dst.u3))
			nat |= IPS_SRC_NAT;
		if (!nf_inet_addr_cmp(&orig->dst.u3, &reply->src.u3))
			nat |= IPS_DST_NAT;
	}
	edits = !!(nat & IPS_SRC_NAT) + !!(nat & IPS_DST_NAT);
	if (!nat)
		return actions->num_entries == 5 + encaps;
	if ((out->proto != IPPROTO_UDP && out->proto != IPPROTO_TCP) ||
	    actions->num_entries != fixed + encaps + per_edit * edits)
		return false;
	forward = ft_tuple_matches(out, orig);
	if (forward == ft_tuple_matches(out, reply))
		return false;
	/* Every endpoint without translation must agree in both tuples. */
	if (!(nat & IPS_DST_NAT) &&
	    (!nf_inet_addr_cmp(&orig->dst.u3, &reply->src.u3) ||
	     orig->dst.u.all != reply->src.u.all))
		return false;
	if (!(nat & IPS_SRC_NAT) &&
	    (!nf_inet_addr_cmp(&orig->src.u3, &reply->dst.u3) ||
	     orig->src.u.all != reply->dst.u.all))
		return false;
	opposite = forward ? reply : orig;
	out->new_src = opposite->dst.u3;
	out->new_dst = opposite->src.u3;
	out->new_sport = opposite->dst.u.all;
	out->new_dport = opposite->src.u.all;
	if (!ft_endpoint(out->family, &out->new_src) ||
	    !ft_endpoint(out->family, &out->new_dst) ||
	    !out->new_sport || !out->new_dport)
		return false;
	if (nat & IPS_SRC_NAT) {
		if (!ft_nat_edit(&actions->entries[offset], out, forward))
			return false;
		offset += per_edit;
	}
	if (nat & IPS_DST_NAT) {
		if (!ft_nat_edit(&actions->entries[offset], out, !forward))
			return false;
		offset += per_edit;
	}
	if (out->family == AF_INET6)
		return true;
	csum = &actions->entries[offset];
	return csum->id == FLOW_ACTION_CSUM &&
		csum->csum_flags == (TCA_CSUM_UPDATE_FLAG_IPV4HDR | (out->proto == IPPROTO_TCP ?
			TCA_CSUM_UPDATE_FLAG_TCP : TCA_CSUM_UPDATE_FLAG_UDP));
}

/* The immediate lower device. vlan_dev_real_dev() is emphatically not it: it
 * descends through every stacked VLAN in one call and returns the bottom
 * device, which would collapse a QinQ pair into its inner tag alone. A VLAN
 * device has exactly one lower neighbour, and admission holds RTNL, which is
 * what walking that list requires.
 */
struct net_device *ft_vlan_lower(struct net_device *dev)
{
	struct net_device *lower;
	struct list_head *iter;

	netdev_for_each_lower_dev(dev, lower, iter)
		return lower;
	return NULL;
}

/* A vlan-aware bridge transforms the tag stack itself, through its own VLAN
 * groups rather than through any netdev, so the devices above it do not
 * describe what the wire carries. Mirror the two functions that made that
 * decision -- br_vlan_fill_forward_path_pvid() and its _mode() companion --
 * through the same bridge state they read, so the devices and the bridge
 * configuration together remain the authority and the rule's POP/PUSH actions
 * are still checked against the result rather than read as truth.
 *
 * stack holds the tags found above the bridge, innermost first, and count is
 * updated in place: the bridge acts on the outermost tag, which is the last
 * element, exactly as br_fill_forward_path() acts on ctx->vlan[num_vlans - 1].
 * Returns the VID its FDB lookup was keyed on, or -EOPNOTSUPP.
 *
 * DEV_PATH_BR_VLAN_UNTAG_HW has no counterpart here and needs none: the
 * bridge chooses it only for a VLAN a switchdev driver accepted, and
 * cdx_ft_port_supported() admits no port belonging to a switch ASIC. It is
 * the one shape whose tag is on the wire while the rule describes neither a
 * selector nor a POP for it, so it must not be derivable as an ordinary
 * untagged port.
 */
int ft_bridge_vlan(struct net_device *bridge, struct net_device *port,
		   struct cdx_ft_vlan *stack, unsigned int *count)
{
	struct bridge_vlan_info vinfo;
	bool push = false;
	u16 proto, vid;

	if (!br_vlan_enabled(bridge))
		return 0;
	/* Only 802.1Q, for the reason the VLAN-device arm gives: the kernel
	 * describes no selector for an 802.1ad tag and emits no push action for
	 * one, so it is a tag the hardware would be asked to reproduce blind. A
	 * bridge filtering in 802.1ad currently fails further down for want of
	 * those, which is the right answer arrived at by accident; say it here
	 * instead. */
	if (br_vlan_get_proto(bridge, &proto) || proto != ETH_P_8021Q)
		return -EOPNOTSUPP;
	if (*count && stack[*count - 1].proto == htons(proto)) {
		/* The frame already carries a tag in the bridge's protocol, so
		 * the bridge forwards within that VLAN and adds nothing. */
		vid = stack[*count - 1].id;
	} else {
		/* Otherwise it enters on the bridge's PVID, and leaves tagged
		 * with it unless the egress port is untagged for it. */
		if (*count == CDX_FT_VLAN_MAX || br_vlan_get_pvid(bridge, &vid))
			return -EOPNOTSUPP;
		push = true;
	}
	/* A port that is not a member of the resolved VLAN would have made the
	 * path walk fail outright, so Netfilter would never have described this
	 * flow; decline it for the same reason. */
	if (br_vlan_get_info(port, vid, &vinfo))
		return -EOPNOTSUPP;
	if (vinfo.flags & BRIDGE_VLAN_INFO_UNTAGGED) {
		/* push is false only where the frame already carried a tag in
		 * this bridge's protocol, so there is always one to remove. */
		if (push)
			push = false;
		else
			(*count)--;
	}
	if (push) {
		stack[*count].proto = htons(proto);
		stack[*count].id = vid;
		(*count)++;
	}
	return vid;
}

/* Derive the encapsulation Linux would add between a logical device and its
 * physical port, outermost first, and name the bridge and the PPPoE session
 * the path crosses, if any. Netfilter also describes this stack in its
 * POP/PUSH actions, but the devices are the authority and the actions are
 * checked against them, exactly as a NAT mangle is checked against its
 * conntrack. Stopping on anything that is neither an 802.1Q VLAN device, a
 * bridge master nor a ppp device is what declines a bond or a MACVLAN here,
 * rather than admitting a flow whose encapsulation the hardware would not
 * reproduce.
 *
 * The PPPoE hop is the one part not derived here, because it cannot be: a ppp
 * device registers no lower neighbour, so there is nothing to descend to, and
 * the session id and the concentrator's address live in a pppox socket this
 * module has no view of. session carries what the kernel's own forwarding-path
 * walk resolved, and that walk is the single authority for the hop -- a second
 * walk could disagree with the one the rule was built from and then describe
 * something Netfilter never did. Everything below the hop is walked here as
 * usual, so a session over a VLAN device or a bridge is still derived.
 * Returns the tag count, or -EOPNOTSUPP for a path this contract excludes.
 */
bool ft_tunnel_dev(const struct net_device *dev)
{
	return dev->type == ARPHRD_SIT || dev->type == ARPHRD_TUNNEL6;
}

/* The tunnel hop, taken from the kernel's own forwarding-path walk and checked
 * against the tunnel device it names.
 *
 * The hop is handed over rather than derived, for the same reason a session
 * is: the outer route is looked up by the tunnel's transmit path rather than
 * by the flow's, a tunnel device registers no lower neighbour to descend to,
 * and a second walk could disagree with the one the rule was built from. What
 * the device itself says is used as the cross-check -- the endpoints, the TTL
 * and the traffic class are its configuration, and a record that no longer
 * matches it describes a tunnel that has since been changed underneath the
 * flow. The mode follows from the device: a sit device inserts an IPv4 header
 * around an IPv6 packet, an ip6tnl device in ipip6 mode an IPv6 header around
 * an IPv4 one. Those two are what the hardware builds; every other shape --
 * 6rd and ISATAP, which pick the outer destination per packet, IPv6 in IPv6,
 * IPv4 in IPv4, GRE -- is refused here or was already refused by the walk.
 *
 * Two things the hardware cannot do are refused rather than approximated. A
 * TTL of zero means the inner packet's, and the insert writes the header it
 * is given; a TOS of "inherit" on a sit tunnel likewise, where the ip6tnl
 * insert has a flag for it and the sit one does not. Returns the device the
 * outer packet leaves by, which is where the walk continues.
 */
static struct net_device *ft_tunnel_hop(struct net_device *logical,
					const struct nf_flow_tunnel *hop,
					struct cdx_ft_tunnel *out)
{
	struct net_device *lower;

	if (!hop->lower_ifindex)
		return NULL;
	lower = __dev_get_by_index(&init_net, hop->lower_ifindex);
	if (!lower || lower == logical || !hop->ttl ||
	    (hop->flags & CDX_FT_TUNNEL_DSCP_COPY && logical->type != ARPHRD_TUNNEL6))
		return NULL;
	memset(out, 0, sizeof(*out));
	if (logical->type == ARPHRD_SIT) {
		const struct ip_tunnel *tunnel = netdev_priv(logical);
		const struct iphdr *tiph = &tunnel->parms.iph;

		if (hop->family != AF_INET || hop->proto != IPPROTO_IPV6 ||
		    (hop->flags & CDX_FT_TUNNEL_INHERIT_TOS) ||
		    !tiph->daddr || tiph->daddr != hop->daddr.ip ||
		    (tiph->saddr && tiph->saddr != hop->saddr.ip) ||
		    !hop->saddr.ip || tiph->ttl != hop->ttl ||
		    tiph->tos != hop->tos ||
		    ipv4_is_multicast(hop->daddr.ip) || ipv4_is_lbcast(hop->daddr.ip))
			return NULL;
		out->mode = CDX_FT_TUNNEL_6O4;
		out->header_size = sizeof(struct iphdr);
	} else if (logical->type == ARPHRD_TUNNEL6) {
		const struct ip6_tnl *tunnel = netdev_priv(logical);
		const struct __ip6_tnl_parm *parms = &tunnel->parms;

		if (hop->family != AF_INET6 || hop->proto != IPPROTO_IPIP ||
		    (parms->proto != IPPROTO_IPIP && parms->proto) ||
		    !ipv6_addr_equal(&parms->laddr, &hop->saddr.in6) ||
		    !ipv6_addr_equal(&parms->raddr, &hop->daddr.in6) ||
		    parms->hop_limit != hop->ttl ||
		    ipv6_addr_is_multicast(&hop->daddr.in6) ||
		    !!(parms->flags & IP6_TNL_F_USE_ORIG_TCLASS) !=
		    !!(hop->flags & CDX_FT_TUNNEL_INHERIT_TOS))
			return NULL;
		out->mode = CDX_FT_TUNNEL_4O6;
		out->header_size = sizeof(struct ipv6hdr);
	} else {
		return NULL;
	}
	/* The outer next hop has to be somewhere the hardware can send to. A
	 * ppp device below the tunnel resolves no address at all -- its
	 * neighbours carry the zero one -- and the session hop then names the
	 * concentrator instead, so only a lower device that does resolve
	 * neighbours is held to this. */
	if (lower->type != ARPHRD_PPP && !is_valid_ether_addr(hop->h_dest))
		return NULL;
	out->present = true;
	out->family = hop->family;
	out->proto = hop->proto;
	out->ttl = hop->ttl;
	out->tos = hop->tos;
	out->flags = hop->flags;
	out->flowlabel = hop->flowlabel;
	out->local = hop->saddr;
	out->remote = hop->daddr;
	out->nexthop = hop->nexthop;
	ether_addr_copy(out->mac, hop->h_dest);
	out->ifindex = logical->ifindex;
	out->lower_ifindex = hop->lower_ifindex;
	return lower;
}

struct ft_bridge_port_walk {
	struct net_device *bridge;
	struct net_device *port;
	unsigned int found;
};

/* The walk calls back on a device again each time it backtracks through it,
 * so only a device other than the last one found counts: one port found
 * however often stays one, and a second ends the walk. */
static int ft_bridge_port_one(struct net_device *upper, struct netdev_nested_priv *priv)
{
	struct ft_bridge_port_walk *walk = priv->data;

	if (upper != walk->port && is_vlan_dev(upper) &&
	    netdev_master_upper_dev_get_rcu(upper) == walk->bridge) {
		walk->port = upper;
		walk->found++;
	}
	return walk->found > 1;
}

/* The port of `bridge` a path down to `physical` crosses: the physical port
 * itself, or an 802.1Q VLAN device stacked on it -- OpenWrt's br-lan over
 * eth0.10 rather than over eth0 with a bridge VLAN. Netfilter resolved the
 * FDB's port into the device below it, so the port is found from there; only
 * a bridge enslaving two VLAN devices of one port is ambiguous, and declined.
 * The caller descends from the port to `physical` and requires every step to
 * be a VLAN device, as anywhere else on the path. Under RTNL. */
static struct net_device *ft_bridge_port(struct net_device *bridge,
					 struct net_device *physical)
{
	struct ft_bridge_port_walk walk = { .bridge = bridge };
	struct netdev_nested_priv priv = { .data = &walk };

	ASSERT_RTNL();
	if (netdev_master_upper_dev_get(physical) == bridge)
		return physical;
	rcu_read_lock();
	netdev_walk_all_upper_dev_rcu(physical, ft_bridge_port_one, &priv);
	rcu_read_unlock();
	if (walk.found != 1)
		ask_dbg(ASK_DBG_DEVICE, "bridge %s has %u ports above %s\n",
			netdev_name(bridge), walk.found, netdev_name(physical));
	return walk.found == 1 ? walk.port : NULL;
}

/* Whether a ppp unit still runs the session a walk recorded through it.
 * Linux walked the path when it made the flow, and the offer can come much
 * later: queued behind others, or declined while RTNL was taken and made
 * again. A unit that gained or lost its channel since -- pppd dialling on
 * demand keeps the unit, its addresses and routes across a redial -- raises
 * NETDEV_CHANGEINFODATA, which retires every entry through it, but only the
 * entries published by then. So the unit is asked, through the hook the walk
 * asked, under the RTNL admission holds: the event is raised under it too and
 * only after the channel has gone, so an offer is either published before the
 * event, which retires it, or sees what the event reports. Only this hop: what
 * the session runs over is checked against the devices below, as on any path,
 * and a bridge there would need its FDB asked as well. Under RTNL. */
static bool ft_session_current(const struct net_device *ppp,
			       const struct nf_flow_session *session)
{
	struct net_device_path_ctx ctx = { .dev = ppp };
	struct net_device_path path = {};
	bool runs = false;

	ASSERT_RTNL();
	if (!ppp->netdev_ops->ndo_fill_forward_path)
		return false;
	rcu_read_lock();
	if (!ppp->netdev_ops->ndo_fill_forward_path(&ctx, &path))
		runs = path.type == DEV_PATH_PPPOE && path.encap.id == session->id &&
		       ether_addr_equal(path.encap.h_dest, session->h_dest) &&
		       ctx.dev && ctx.dev->ifindex == session->lower_ifindex;
	rcu_read_unlock();
	return runs;
}

int ft_path_stack(struct net_device *logical, struct net_device *physical,
		  const struct nf_flow_session *session,
		  const struct nf_flow_tunnel *tunnel,
		  struct cdx_ft_vlan *stack, struct net_device **bridge,
		  u16 *bridge_vid, struct cdx_ft_session *out_session,
		  struct cdx_ft_tunnel *out_tunnel, struct net_device **source)
{
	/* Zeroed so a tag the bridge adds carries no device: ft_bridge_vlan()
	 * writes the tag and leaves ifindex alone. */
	struct cdx_ft_vlan inner[CDX_FT_VLAN_MAX] = {};
	unsigned int count = 0, i;
	struct net_device *port;
	int vid;

	if (source)
		*source = NULL;
	*bridge = NULL;
	*bridge_vid = 0;
	memset(out_session, 0, sizeof(*out_session));
	memset(out_tunnel, 0, sizeof(*out_tunnel));
	if (!logical || !physical || !session || !tunnel)
		return -EOPNOTSUPP;
	/* The tunnel hop comes first of all, for the same structural reason
	 * the session hop comes before the loop: a tunnel is the outermost
	 * header a direction inserts, so the device it leaves by may be a ppp
	 * device, a VLAN device, a bridge or the port itself, and each of those
	 * is then walked as usual. The loop never returns here, so a tunnel
	 * anywhere else on the path is declined as any other unsupported upper
	 * device is. */
	if (ft_tunnel_dev(logical)) {
		logical = ft_tunnel_hop(logical, tunnel, out_tunnel);
		if (!logical)
			return -EOPNOTSUPP;
	}
	/* The session hop is taken before the walk rather than inside it, which
	 * is what makes "at most one, and outermost" structural instead of
	 * guarded: the loop never comes back here, so a second ppp device, or
	 * one beneath a tag, is declined by the loop exactly as any other
	 * unsupported upper device is. That is also what the wire says, since a
	 * session sits inside every tag. */
	if (logical->type == ARPHRD_PPP) {
		struct net_device *lower;

		/* A session that has not completed discovery names no
		 * concentrator and no usable id; the hardware would insert a
		 * header nothing answers. Session id 0 is reserved for
		 * discovery itself. */
		if (!session->id || !is_valid_ether_addr(session->h_dest))
			return -EOPNOTSUPP;
		lower = __dev_get_by_index(&init_net, session->lower_ifindex);
		if (!lower)
			return -EOPNOTSUPP;
		/* A session the unit no longer runs has its own answer: the
		 * flow is retired, not only refused, so that its next packet
		 * walks the session that is up, or caches nothing while none
		 * is (ft_replace()). */
		if (!ft_session_current(logical, session))
			return -ENOTCONN;
		out_session->present = true;
		out_session->id = session->id;
		out_session->lower_ifindex = session->lower_ifindex;
		ether_addr_copy(out_session->mac, session->h_dest);
		logical = lower;
	}
	/* The device Linux hands the outermost Ethernet frame to: below any
	 * tunnel and session, above every tag and bridge. Its address is the
	 * frame's source -- a bridge's own rather than its egress port's, a
	 * VLAN device's even where it overrides its parent's, the one under a
	 * session that pppoe_xmit() builds the header against -- so it is what
	 * the hardware has to write too. Only an egress asks. */
	if (source)
		*source = logical;
	/* Each step strictly descends and the tag count is bounded, so a path
	 * that never reaches the port terminates at the bound. There is one
	 * bridge hop at most, which is what bounds it there. */
	while (logical != physical) {
		if (netif_is_bridge_master(logical)) {
			/* Which port a bridged flow leaves by was decided by
			 * the FDB, and Netfilter already resolved that into the
			 * redirect and the binding; a bridge has many lower
			 * devices and descending by adjacency would pick an
			 * arbitrary one. So find the port from below
			 * (ft_bridge_port()): the physical port, or a VLAN
			 * device on it, whose tags the walk then adds on the way
			 * down as it does above the bridge. */
			if (*bridge)
				return -EOPNOTSUPP;
			port = ft_bridge_port(logical, physical);
			if (!port)
				return -EOPNOTSUPP;
			vid = ft_bridge_vlan(logical, port, inner, &count);
			if (vid < 0)
				return vid;
			/* The bridge carries nothing through a port, or a VLAN
			 * of one, that is not FORWARDING. Admission runs
			 * asynchronously to the event that retires such a
			 * port's flows, and a refresh re-offers a flow the walk
			 * described while the port still forwarded, so ask the
			 * bridge, per VLAN, with the predicate its own walk
			 * applies. MST stays software-only: a VID-to-MSTI remap
			 * moves per-VLAN states under one bridge-wide event
			 * that this adapter does not map onto flows. */
			if (br_mst_enabled(logical) || !br_port_forwarding(port, vid))
				return -EOPNOTSUPP;
			*bridge = logical;
			*bridge_vid = vid;
			logical = port;
			continue;
		}
		if (!is_vlan_dev(logical) || count == CDX_FT_VLAN_MAX ||
		    vlan_dev_vlan_proto(logical) != htons(ETH_P_8021Q))
			return -EOPNOTSUPP;
		inner[count].proto = vlan_dev_vlan_proto(logical);
		inner[count].id = vlan_dev_vlan_id(logical);
		/* The device whose counters this tag's traffic belongs to. */
		inner[count].ifindex = logical->ifindex;
		count++;
		logical = ft_vlan_lower(logical);
		if (!logical)
			return -EOPNOTSUPP;
	}
	/* A session the kernel's walk crossed but this one did not reach is a
	 * path shape this contract does not describe, and the hardware would be
	 * asked to forward it with no session header at all. Refuse rather than
	 * silently drop the hop. The same for a tunnel. */
	if ((session->lower_ifindex && !out_session->present) ||
	    (tunnel->lower_ifindex && !out_tunnel->present))
		return -EOPNOTSUPP;
	/* A session spends one of the encapsulation slots a direction has, so a
	 * session and a full tag stack together exceed what a tuple can
	 * describe. Netfilter refuses such a path first, leaving this
	 * unreachable through it; state the budget anyway rather than let the
	 * bound be an accident of somebody else's loop. */
	if (count + out_session->present > CDX_FT_VLAN_MAX)
		return -EOPNOTSUPP;
	for (i = 0; i < count; i++)
		stack[i] = inner[count - 1 - i];
	return count;
}

/* Netfilter records the ingress tags in the VLAN and CVLAN dissector values,
 * outermost first, without ever advertising either key in used_keys -- only
 * their offsets are registered. They are therefore readable but not
 * selectable, and only meaningful for as many tags as the device walk found,
 * which is what bounds this loop. Each must name the tag that walk derived,
 * under Netfilter's own exact masks, and must impose neither priority nor
 * DEI, which the hardware does not reproduce. */
/* Whether two stacks put the same tags on the wire. The device behind a tag is
 * not part of that: a tag a vlan-aware bridge adds and the same tag from an
 * 802.1Q device look identical to the hardware, and the hairpin question is
 * about what the hardware sees. */
static bool ft_same_tags(const struct cdx_ft_vlan *a, const struct cdx_ft_vlan *b,
			 unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++)
		if (a[i].proto != b[i].proto || a[i].id != b[i].id)
			return false;
	return true;
}

static bool ft_vlan_match(struct flow_rule *rule, const struct cdx_ft_rule *out)
{
	struct flow_match_vlan vlan;
	unsigned int i;

	for (i = 0; i < out->in_vlans; i++) {
		if (i)
			flow_rule_match_cvlan(rule, &vlan);
		else
			flow_rule_match_vlan(rule, &vlan);
		if (vlan.mask->vlan_id != VLAN_VID_MASK ||
		    vlan.mask->vlan_tpid != htons(0xffff) ||
		    vlan.mask->vlan_priority || vlan.mask->vlan_dei ||
		    vlan.mask->vlan_eth_type ||
		    vlan.key->vlan_id != out->in_vlan[i].id ||
		    vlan.key->vlan_tpid != out->in_vlan[i].proto ||
		    vlan.key->vlan_priority || vlan.key->vlan_dei)
			return false;
	}
	return true;
}

/* The encapsulation block sits between the Ethernet rewrites and the
 * translation: one POP per ingress tag, then one PUSH per egress tag and one
 * more for an egress session, each outermost first. A POP carries no identity,
 * so the ingress stack is proven by the devices and the selectors above; a
 * PUSH carries its own and must agree with the stack. An action of any other
 * kind here is a capability this contract does not describe -- a tunnel -- and
 * is declined rather than dropped on the floor.
 *
 * An ingress session contributes nothing to this block, which is the one place
 * the two sides are not mirror images: nf_flow_rule_route_common() emits a POP
 * for an 802.1Q tag only, and Linux has no PPPoE pop action to emit. So an
 * ingress session is proven by the devices alone, and this arithmetic counts
 * the egress one only. The session push comes last because the session is the
 * innermost header and the pushes are emitted outermost first.
 */
static bool ft_vlan_actions(const struct flow_action *actions,
			    const struct cdx_ft_rule *out)
{
	unsigned int i, at = 4;

	for (i = 0; i < out->in_vlans; i++, at++)
		if (actions->entries[at].id != FLOW_ACTION_VLAN_POP)
			return false;
	for (i = 0; i < out->out_vlans; i++, at++) {
		const struct flow_action_entry *push = &actions->entries[at];

		if (push->id != FLOW_ACTION_VLAN_PUSH ||
		    push->vlan.vid != out->out_vlan[i].id ||
		    push->vlan.proto != out->out_vlan[i].proto ||
		    push->vlan.prio)
			return false;
	}
	if (out->out_session.present) {
		const struct flow_action_entry *push = &actions->entries[at];

		/* The one thing about the hop the rule does describe, so it is
		 * the one thing that can be cross-checked against the walk the
		 * session came from. */
		if (push->id != FLOW_ACTION_PPPOE_PUSH ||
		    push->pppoe.sid != out->out_session.id)
			return false;
	}
	return true;
}

/* The largest untagged payload @port's MAC accepts: its MTU, but never less
 * than a standard Ethernet frame. sdk_dpaa programs each DPAA port's MAXFRM
 * from its MTU as max(mtu, 1500) plus the Ethernet header and FCS, and a tag
 * more while the port has any upper device -- a VLAN, a bridge, a bond, a
 * macvlan -- or two once a VLAN on it is 802.1ad, carries a VLAN, or is a
 * bridge port (dpa_set_mac_max_frame() and dpa_upper_tags() in the SDK
 * copy's dpaa_eth.c), so that a tagged frame still carries a full
 * payload. A port lowered below 1500 thus keeps receiving full frames, and a
 * port raised above it receives what its MTU allows whatever the devices above
 * it say.
 *
 * Those tag bytes also let an untagged frame of a port with uppers exceed this
 * by four, or eight -- and a frame with one tag by four where the port allows
 * two. That window is not counted: counting it would refuse
 * every 1500-byte UDP direction between two bridged 1500-byte ports, and only
 * a host sending more than the link's own MTU reaches it. */
u32 ft_port_arriving(const struct net_device *port)
{
	return max_t(u32, READ_ONCE(port->mtu), ETH_DATA_LEN);
}

/* An MTU less the header inserted below it, never wrapping. */
static u32 ft_mtu_less(u32 mtu, u32 header)
{
	return mtu > header ? mtu - header : 0;
}

/* The largest packet the devices below a direction's route carry for it: the
 * physical port's MTU, the session's and the tunnel's lower device's, each
 * less the session and tunnel headers inserted beneath it. A route's MTU is
 * its logical device's, and a bridge's MTU may be set above its ports' --
 * br_change_mtu() bounds it by nothing, and OpenWrt gives a bridge a jumbo MTU
 * a member may not follow -- where Linux then drops at the port whatever the
 * port's own MTU forbids (is_skb_forwardable()). A tunnel's MTU may be set
 * above its lower device's less the outer header, which Linux then enforces
 * on the outer packet. A VLAN device is bounded by its lower one, and a
 * frame bridged out through a VLAN-device port by that device. So a
 * direction is bounded by this as well as by its route, and hardware never
 * sends what Linux would not (A340). Under RTNL, which the lower devices are
 * found under; a change of any of their MTUs retires the direction
 * (ft_rule_names(), and the devices the walk crossed). */
u32 ft_port_mtu(const struct cdx_ft_rule *rule)
{
	u32 session = rule->out_session.present ? PPPOE_SES_HLEN : 0;
	/* The largest outer packet: what carries it, less the session. */
	u32 outer = ft_mtu_less(READ_ONCE(rule->out->mtu), session);
	struct net_device *lower;
	unsigned int i;

	/* And every VLAN device the path crosses, a bridge's port among them --
	 * br-lan over eth0.10 checks the frame against eth0.10, not the
	 * physical port beneath it. A VLAN device's MTU never exceeds its
	 * lower's, so this binds only where one was set lower. */
	for (i = 0; i < rule->out_vlans; i++) {
		if (!rule->out_vlan[i].ifindex)
			continue;
		lower = __dev_get_by_index(&init_net, rule->out_vlan[i].ifindex);
		if (lower)
			outer = min_t(u32, outer, ft_mtu_less(READ_ONCE(lower->mtu), session));
	}
	if (rule->out_session.present) {
		lower = __dev_get_by_index(&init_net, rule->out_session.lower_ifindex);
		if (lower)
			outer = min_t(u32, outer, ft_mtu_less(READ_ONCE(lower->mtu), session));
	}
	if (!rule->out_tunnel.present)
		return outer;
	/* The device the outer packet leaves by: a ppp device's MTU is already
	 * net of the session, any other device's is the packet's own. */
	lower = __dev_get_by_index(&init_net, rule->out_tunnel.lower_ifindex);
	if (lower)
		outer = min_t(u32, outer, READ_ONCE(lower->mtu));
	return ft_mtu_less(outer, rule->out_tunnel.header_size);
}

/* The session and tunnel header a direction's ingress takes off before the
 * packet reaches the bound its path is measured against. */
static unsigned int ft_rule_stripped(const struct cdx_ft_rule *rule)
{
	return (rule->in_session.present ? PPPOE_SES_HLEN : 0) +
	       (rule->in_tunnel.present ? rule->in_tunnel.header_size : 0);
}

/* The largest packet a direction arriving through physical port @port may be
 * handed once its ingress has taken @stripped bytes of session and tunnel
 * header off: what the port's MAC accepts (ft_port_arriving()) less that
 * stripping, whatever the logical device it arrives on says. That device can
 * be the smaller -- a 1500-byte bridge or VLAN over a 9000-byte port still
 * receives 9000-byte frames -- and it can be the larger, a bridge whose MTU
 * was set above its port's or a tunnel's set by hand above what its port
 * carries, which receives no more than the port does for it (A346). Only a
 * DPAA port is ever an ingress (cdx_ft_port_supported()). The MTU bound and
 * its refusal ahead of admission both measure a path against this, so the two
 * cannot disagree about what arrives. */
static u32 ft_arriving(const struct net_device *port, unsigned int stripped)
{
	return ft_port_arriving(port) - stripped;
}

/* What a packet of @len bytes arriving on a direction is once the direction
 * has handed it on: itself, or for a translated direction the same packet
 * under the other family's header. The two bytes the opcode leaves past every
 * translated frame are the backend's to account for (CDX_NATPT_SLACK), on top
 * of the MTU this is measured against. */
static u32 ft_handed_on(const struct cdx_ft_rule *rule, u32 len)
{
	if (!rule->xlat_family)
		return len;
	return rule->xlat_family == AF_INET6 ? len + FT_XLAT_GROWTH :
	       ft_mtu_less(len, FT_XLAT_GROWTH);
}

/* The largest packet a direction hands on: the most its ingress port delivers
 * whole, less what the ingress strips, as the direction hands it on. What the
 * MTU bound measures a path against, and what a refusal of it names. */
u32 ft_rule_handed_on(const struct cdx_ft_rule *rule)
{
	return ft_handed_on(rule, ft_arriving(rule->in, ft_rule_stripped(rule)));
}

/* Whether a direction leaving by a path of @mtu can be carried although a
 * packet arriving on @in could be larger. The microcode fragments an oversized
 * packet itself, and for a frame an Ethernet port received, the fragments it
 * builds carry the headers but not the payload: measured on the DK, every
 * payload byte of every fragment is zero, whatever the memory the buffers sit
 * in and with no VSP on the port. Into a 6in4 tunnel it is the outer IPv4
 * packet it fragments, the IPv6 one inside lost with it. The one packet it
 * hands to Linux instead is IPv4 with DF set, for the ICMP; nothing makes it
 * hand over IPv6 -- PREEMPT_DFBIT_HONOR and the fragmenter's DF action were
 * both tried on the board -- so an oversized IPv6 packet would never get the
 * Packet Too Big Linux sends. Any direction into a smaller path therefore
 * stays in software, where Linux fragments IPv4 and answers IPv6 with Packet
 * Too Big, with three exceptions. A TCP direction stays in hardware: a PPPoE or
 * tunnel uplink clamps its MSS, and IPv4 TCP sets DF besides; an IPv6 segment
 * over the clamp from a host that ignores it would be lost. Into a CPU egress,
 * a WireGuard device or a Wi-Fi VAP, the entry fragments nothing
 * (create_enque_hm(), A455), so the exemption is narrower there. An IPv4
 * segment with DF the entry's DF check hands to Linux; one without reaches the
 * CPU whole, which fragments it as Linux forwards one, but at the device's MTU
 * (cdx_cpu_egress_xmit()), knowing nothing of the route's, so the exemption
 * holds only while the path's MTU is the device's own. An IPv6 segment would
 * reach the CPU whole too, nothing handing it to Linux on its size, and only
 * Linux answers it as a router must, with the Packet Too Big its sender's
 * path MTU discovery needs -- from the packet as it arrived, before the
 * entry's translation and hop count: an IPv6 direction into a CPU egress is
 * held to the bound. It costs WireGuard little, whose seal takes IPv4 alone
 * and hands every IPv6 frame to the device's own transmit. An IPv4 direction
 * to or from SEC: its enqueue to SEC fragments nothing, and what SEC returns is
 * fragmented on the offline port, where the microcode's fragments are whole and
 * an IPv4 router may make them. An IPv6 one is not exempt: out of SEC the
 * offline port would fragment the decrypted IPv6 packet itself, which no
 * router may do. And an IPv4 UDP direction that takes the detour through an
 * offline port, for the same reason (ft_detours()).
 *
 * What may arrive is bounded by the ingress port's MAC rather than by what
 * the link tells its hosts (ft_arriving()): the port takes whatever its own
 * MTU allows, never less than a full Ethernet frame, and a host that ignores
 * a smaller advertised MTU -- DHCP's option for it widely is, and a router
 * advertisement's can be -- or that sits on the port's wider segment keeps
 * sending such frames. The physical ingress and the path are device and route
 * MTUs, whose changes retire the flow through their own events, so admission
 * alone decides.
 *
 * A translated direction is measured by what it hands on (ft_handed_on()): an
 * IPv4 packet the port accepts whole is twenty bytes longer as IPv6, an IPv6
 * one twenty shorter as IPv4. It carries no SA and takes no detour. Its TCP
 * into IPv6 keeps the exemption on other grounds than the clamp: the entry's
 * DF check sends an IPv4 segment with DF its translation would not fit to the
 * translator untranslated, for its Fragmentation Needed, and one without DF
 * leaves as IPv6 fragments, which RFC 7915 asks for. Whether those carry
 * their payload is A452's question, open: the zero payload above did not
 * reproduce in any shape measured, and as for any TCP direction here, a
 * corrupt fragment fails the receiver's checksum rather than being delivered.
 * Its TCP into IPv4 is held to the bound like UDP: a translator takes its
 * packets at PREROUTING, before any FORWARD rule that clamps an MSS sees a
 * SYN, so nothing keeps the IPv6 host's segments to the IPv4 path; and the
 * entry has no DF check to hand an oversized one over (IPv6 carries no DF),
 * while the header it builds sets DF. */
bool ft_mtu_carried(const struct cdx_ft_rule *rule, u32 mtu)
{
	return (rule->proto == IPPROTO_TCP && rule->xlat_family != AF_INET &&
		(cdx_ft_port_supported(rule->out) ||
		 (rule->family == AF_INET && !rule->xlat_family &&
		  mtu == READ_ONCE(rule->out->mtu)))) ||
	       rule->detour ||
	       (rule->family == AF_INET && (rule->sa_handle || rule->in_sa_handle)) ||
	       ft_rule_handed_on(rule) <= mtu;
}

/* Whether a direction into a smaller path is carried through the offline-port
 * detour (cdx_detour.c), whose port fragments it whole and whose receive entry
 * sends a packet with DF to Linux for the ICMP: an IPv4 UDP one, received
 * outside any session and through no tunnel and no SA. A tunnel is left out
 * because the packet the fragmenter would cut is the outer one, a transform
 * because it is exempt already, and TCP because it needs no fragmenting. A
 * session frame is not one the offline port classifies to its entry: every
 * frame of such a direction came back from the port, measured (A393). Nor is
 * a port that delivers more than a standard frame: a jumbo one arrives in
 * several buffers, and a flood of them through the offline port timed out the
 * FMan's host-command channel, measured (A394). And the egress is a DPAA
 * port, never a CPU egress -- a WireGuard device or a Wi-Fi VAP -- which the
 * offline port's entry cannot hand its frame safely and the backend refuses
 * (create_enque_hm(), A453). The port's
 * readiness is fixed for CDX's life, and cdx's `detour` parameter is read
 * here, at admission. */
static bool ft_detours(const struct cdx_ft_rule *rule)
{
	return rule->family == AF_INET && rule->proto == IPPROTO_UDP &&
	       !rule->sa_handle && !rule->in_sa_handle && !rule->in_session.present &&
	       !rule->in_tunnel.present && !rule->out_tunnel.present &&
	       cdx_ft_port_supported(rule->out) &&
	       ft_port_arriving(rule->in) <= ETH_DATA_LEN && cdx_ft_detour_ready();
}

static u32 ft_ipv6_dev_mtu(const struct net_device *dev)
{
	struct inet6_dev *idev;
	u32 mtu = 0;

	rcu_read_lock();
	idev = __in6_dev_get(dev);
	if (idev)
		mtu = READ_ONCE(idev->cnf.mtu6);
	rcu_read_unlock();
	return mtu;
}

/* Whether an IPv6 direction's egress still carries the MTU it describes. IPv6
 * forwarding reads an unlocked route's MTU from its device's IPv6 MTU
 * (ip6_dst_mtu_maybe_forward()), a sysctl whose writes no notifier reports,
 * so lowering it leaves an entry forwarding what Linux would answer with
 * Packet Too Big. Raising it needs nothing: the entry stays bounded by what it
 * was admitted with. A locked route MTU ignores the sysctl and changes through
 * a route event, and IPv4 has no such sysctl, so only an unlocked IPv6 route
 * follows its device. Its MTU is never above the device's when Linux creates
 * the flow, so a retired flow comes back carried and nothing loops. Checked at
 * admission, since Linux's flow keeps the MTU it was created with and the
 * sysctl may have dropped since, and on every stats pass and re-offer. A
 * translated direction follows its egress family's rules: one into IPv6 asks
 * this of its egress device, one into IPv4 never does. */
bool ft_egress_mtu_current(const struct cdx_ft_rule *rule)
{
	return !rule->mtu_follows_dev || ft_ipv6_dev_mtu(rule->out_logical) >= rule->mtu;
}

/* Whether the decoder is certain to refuse this offer on its MTU bound, decided
 * from the request alone and before RTNL. Linux offers a flow again about once
 * a second for as long as software forwards any of it, so a direction the bound
 * keeps out keeps coming back while it carries traffic -- on a PPPoE uplink
 * that is every IPv6 UDP upload, and every IPv4 one on a board without the
 * detour -- and each offer would otherwise take RTNL and walk the whole path
 * only to be refused again.
 *
 * Only a refusal that holds whatever the walk would find is made here. The
 * physical port @port is the one the offer is bound to, exactly as the decoder
 * takes it, and what arrives is the port's to say (ft_arriving()). The bound
 * is taken with the most the ingress device's kind can strip, which is where
 * it is lowest: nothing through an Ethernet device, a session through a ppp
 * one, a session and an outer header through a tunnel. And
 * no transform may be in reach: neither destination carries one and no
 * policy or blocking default is configured, so every lookup
 * ft_ipsec_handle() makes returns the plain route. No SA can then exempt the
 * direction, and no policy can deny it -- a denial retires the whole
 * generation, which a refusal here would otherwise skip. A socket's own
 * policy is not one of those: it never governs a forwarded packet, and
 * neither the lookups nor xfrm_flowtable_policy_check() consult it. Everything
 * that passes still meets the exact bound in the decoder. */
static bool ft_mtu_refused(const struct flow_cls_offload *cls, const struct net_device *port)
{
	struct flow_rule *rule = cls->rule;
	struct flow_match_basic basic;
	unsigned int stripped;
	struct net_device *in, *out;
	bool refused, detours;

	if (!rule || !cls->nf_dst || !cls->nf_dst_reverse ||
	    !(rule->match.dissector->used_keys & BIT_ULL(FLOW_DISSECTOR_KEY_BASIC)) ||
	    dst_xfrm(cls->nf_dst) || dst_xfrm(cls->nf_dst_reverse) ||
	    !xfrm_flowtable_enabled(&init_net))
		return false;
	flow_rule_match_basic(rule, &basic);
	if (basic.mask->n_proto != htons(0xffff) || basic.mask->ip_proto != 0xff)
		return false;
	/* Without RTNL the destination's device can be swapped for the
	 * blackhole one while its own unregisters; the device read here stays
	 * valid until the grace period unregistration waits for. What its
	 * ingress can strip follows from what it is (ft_path_stack()): an
	 * Ethernet device -- the port, a VLAN or a bridge on it -- nothing; a
	 * ppp device its session; a tunnel device its outer header and a
	 * session beneath; anything else, at most a session and an IPv6 outer
	 * header. */
	rcu_read_lock();
	in = READ_ONCE(cls->nf_dst_reverse->dev);
	switch (in->type) {
	case ARPHRD_ETHER:
		stripped = 0;
		break;
	case ARPHRD_PPP:
		stripped = PPPOE_SES_HLEN;
		break;
	case ARPHRD_SIT:
		stripped = PPPOE_SES_HLEN + sizeof(struct iphdr);
		break;
	default:
		stripped = PPPOE_SES_HLEN + sizeof(struct ipv6hdr);
		break;
	}
	/* An IPv4 UDP direction may take the detour unless it arrives by a
	 * session, a tunnel or a jumbo port or leaves by a tunnel
	 * (ft_detours()); what else would refuse it, the walk finds. Its
	 * egress is a DPAA port, which only an Ethernet or ppp device can have
	 * beneath it: a WireGuard device, which is its own egress, never
	 * detours and is refused here as by the walk, and a Wi-Fi VAP, an
	 * Ethernet device the request does not tell from a port, is left to the
	 * walk. */
	out = READ_ONCE(cls->nf_dst->dev);
	detours = cdx_ft_detour_ready() &&
		  basic.key->n_proto == htons(ETH_P_IP) && basic.key->ip_proto == IPPROTO_UDP &&
		  in->type == ARPHRD_ETHER && ft_port_arriving(port) <= ETH_DATA_LEN &&
		  (out->type == ARPHRD_ETHER || out->type == ARPHRD_PPP);
	/* TCP is exempt but for IPv6 into a CPU egress (ft_mtu_carried()), of
	 * which a WireGuard device, its route's own device, can be told here; a
	 * VAP is left to the walk. */
	refused = (basic.key->n_proto == htons(ETH_P_IP) ||
		   basic.key->n_proto == htons(ETH_P_IPV6)) &&
		  (basic.key->ip_proto != IPPROTO_TCP ||
		   (basic.key->n_proto == htons(ETH_P_IPV6) && cdx_ft_wg_dev(out))) &&
		  !detours && ft_arriving(port, stripped) > cls->nf_mtu;
	if (refused)
		ask_dbg(ASK_DBG_DEVICE, "proto %u mtu %u below ingress %s before RTNL\n",
			basic.key->ip_proto, cls->nf_mtu, netdev_name(in));
	rcu_read_unlock();
	return refused;
}

/* Software traffic control on a direction's path.
 *
 * An offloaded direction's frames go from the port they arrive on straight to
 * the queues of the port they leave by: no qdisc and no tc filter on the way
 * sees them. So the hardware carries a direction only where it does what
 * Linux's own path would, no more and no less: where that path runs tc in
 * software -- on the way out a filter, a tcx program or a qdisc that shapes or
 * schedules, which is where SQM's cake sits; on the way in a filter, tcx or
 * XDP -- the direction stays in software, and only what the hardware does
 * itself lets one through: an `htb offload` tree, the DSCP map's filters, and
 * the police filters it applies to the direction (ft_dev_tc_soft(),
 * cdx_police_reaches()).
 *
 * The way out is every device the walk took, top to bottom: software sends
 * on the logical device Linux routed through and down through every qdisc
 * below it -- a tag's device, the one under a session, a bridge, the tunnel's
 * own and the one under it, the port -- every device the walk crossed
 * (ft_crossed_hold_all()) and every one the rule names. So cake on the WAN port
 * keeps the upload in software and leaves the download, which leaves by the
 * LAN port, in hardware.
 *
 * The way in is what Linux's path would cross, which depends on which path
 * that is (ft_fast_path()). The software fast path takes a frame at the
 * flowtable hook on the bound port, nf_ingress in __netif_receive_skb_core():
 * after the port's generic XDP, tcx and tc ingress, and before the frame
 * reaches any device above the port. A tag is out of the frame by then --
 * skb_vlan_untag() runs first, the DPAA driver stripping none in hardware --
 * and nf_flow_skb_encap_protocol() reads a second tag or a PPPoE session from
 * the frame itself, so a tagged port, QinQ, a session over a tag and a bridge
 * port that is a VLAN device are all taken there, and the bridge's rx_handler
 * runs after the hook too. So where the fast path carries a direction only the
 * port's ingress counts: SQM's ifb on a ppp device shapes no download Linux
 * forwards there either, and refusing it would cost the hardware and shape
 * nothing. Where the fast path does not, the slow path crosses every device
 * of the receive stack, as the walk took it.
 *
 * tc is not asked here: admission decides inside the backend transaction,
 * where walking a filter block can deadlock (ft_dev_tc_soft_for()). It reads
 * the sample ask_flowtable_tc.c takes of every device under RTNL instead,
 * about once a second, and that worker retires what a change keeps out.
 *
 * What a direction arrives through is met with every filter but the police
 * the hardware applies to the packet that crosses the port's ingress, which
 * is not always the direction's own (ft_tc_rx_bit()). */

/* Whether Linux's software fast path carries a direction now: nothing else
 * offers it again (ft_software_reoffers()), and nothing else takes its frames
 * at the bound port (above). nf_flow_offload_ip_hook() and its IPv6 twin hand
 * a table with hardware handles' every packet to the normal stack while any
 * xfrm policy or a default other than accept is configured, and any packet
 * with a secpath -- what a direction an SA decrypts arrives as. And a
 * direction that arrives through a tunnel never meets the fast path at all:
 * its tuple names the port below the tunnel, where the fast path sees only
 * the outer packet and cannot parse it, and the inner packet the tunnel device
 * delivers arrives on a device the tuple does not name. Read as things stand
 * now, every time it is asked. */
static bool ft_fast_path(bool tunnel_in, bool decrypted)
{
	return xfrm_flowtable_enabled(&init_net) && !tunnel_in && !decrypted;
}

/* Whether Linux will offer this direction again on its own. flow_offload_refresh()
 * does, at most about once a second, for as long as the software fast path
 * forwards the direction's packets: it queues the whole flow, and
 * flow_offload_work_add() offers both directions. The normal stack never offers
 * a flow that already exists, so a direction whose packets never reach the
 * fast path is never offered again by its own traffic: whatever
 * ft_fast_path() says no to. The offer cannot say whether an SA will decrypt
 * the direction, which only the walk finds -- through a policy
 * (ft_ipsec_handle()), and a configured policy already says no.
 *
 * A direction through a tunnel is offered again only by its sibling's
 * software traffic, which stops the moment the sibling is in hardware; and in
 * either case it is then the sibling's hardware counters that keep the
 * generation alive. Where tc kept such a direction out, the sibling is
 * retired once it goes, so the flow is offered again (ft_tc_loosened()). */
static bool ft_software_reoffers(const struct flow_cls_offload *cls)
{
	return cls->nf_tunnel_reverse &&
	       ft_fast_path(cls->nf_tunnel_reverse->lower_ifindex, false);
}

/* Which FT_TC_RX* answer counts against a direction on the way in: the one
 * for the packet that crosses the bound port's ingress, which tc meters in
 * software and the hardware's police meet or do not (cdx_police_reaches()).
 * A direction that arrives through a tunnel crosses it as the outer packet,
 * IPv6 in IPv4 or IPv4 in IPv6, which neither a flower profile, bound to the
 * inner tuple, nor the port's rate limiter, which meets TCP, UDP and ESP
 * frames alone, meters in hardware: every filter counts. One an SA decrypts
 * crosses it as ESP, which the rate limiter meters in hardware and a flower
 * profile does not; tc meters the inner packet once more, when decapsulation
 * hands it back to the port, which the hardware does not repeat
 * (docs/flowtable/architecture.md, "What remains"). Any other crosses it as itself: both apply to TCP and
 * UDP, the rate limiter to ESP, neither to anything else. A netdev chain at
 * the ingress hook counts against every direction, as no police stands in for
 * it: where the software fast path carries the direction (@fast), a chain
 * ahead of the flowtable's hook alone, as one after it never sees a packet the
 * fast path takes; otherwise one anywhere. Admission, its pre-RTNL refusal and
 * the recheck all ask this. */
static u8 ft_tc_rx_bit(bool tunnel_in, bool decrypted, u8 proto, bool fast)
{
	u8 tc;

	if (tunnel_in)
		tc = FT_TC_RX;
	else if (decrypted)
		tc = FT_TC_RX_ESP;
	else if (proto == IPPROTO_TCP || proto == IPPROTO_UDP)
		tc = FT_TC_RX_L4;
	else if (proto == IPPROTO_ESP)
		tc = FT_TC_RX_ESP;
	else
		tc = FT_TC_RX;
	return tc | (fast ? FT_TC_NF_RX_AHEAD : FT_TC_NF_RX);
}

/* What sample @s says of one side's devices, together. */
static u8 ft_tc_side(const struct ft_tc_sample *s, const struct net_device *port,
		     const struct net_device *logical, const struct net_device *bridge,
		     const struct cdx_ft_vlan *vlan, u8 vlans,
		     const struct cdx_ft_session *session, const struct cdx_ft_tunnel *tunnel)
{
	u8 soft = ft_tc_sample_bits(s, port, 0) | ft_tc_sample_bits(s, logical, 0) |
		  ft_tc_sample_bits(s, bridge, 0);
	u8 i;

	for (i = 0; i < vlans; i++)
		soft |= ft_tc_sample_bits(s, NULL, vlan[i].ifindex);
	if (session->present)
		soft |= ft_tc_sample_bits(s, NULL, session->lower_ifindex);
	if (tunnel->present)
		soft |= ft_tc_sample_bits(s, NULL, tunnel->ifindex) |
			ft_tc_sample_bits(s, NULL, tunnel->lower_ifindex);
	return soft;
}

/* Which netdev chains in @want (FT_TC_NF_*) run at `dev`'s hooks now, read
 * off the device rather than the sample @s: the sample is retaken about once a
 * second, and not at all while its allocation fails, so a chain registered
 * since would go unseen meanwhile. Any bit found refuses; one the sample @s
 * lacks is recorded for the worker (ft_tc_unseen()), as the chain may go
 * before any pass sees it, and only a pass that sees it go retires the
 * sibling of a direction nothing else offers again.
 *
 * A hook whose netfilter static key is off is not read (ft_nf_hooks_live()).
 * The core publishes a new hook's entries before it turns the key on, so a
 * chain at a hook nothing else uses -- in practice the egress hook, as the
 * flowtable's own keeps the ingress key on -- is missed by this read while
 * it registers, and found by the worker's next pass, which reads every
 * device's hooks whatever the keys say, about a second on. Under RCU. */
static u8 ft_nf_dev_bits(const struct ft_tc_sample *s, const struct net_device *dev, u8 want)
{
	u8 soft = 0;

	want = ft_nf_hooks_live(want);
	if (!dev || !want)
		return 0;
	if ((want & FT_TC_NF_RX_AHEAD) && ft_dev_nf_ingress_ahead(dev))
		soft |= FT_TC_NF_RX_AHEAD | FT_TC_NF_RX;
	else if ((want & FT_TC_NF_RX) && ft_dev_nf_ingress_hooked(dev))
		soft |= FT_TC_NF_RX;
	if ((want & FT_TC_NF_TX) && ft_dev_nf_egress_hooked(dev))
		soft |= FT_TC_NF_TX;
	if (soft & ~ft_tc_sample_bits(s, dev, 0))
		ft_tc_unseen(dev, soft);
	return soft;
}

/* The same by index, for a device a rule names only that way. Under RCU. */
static u8 ft_nf_index_bits(const struct ft_tc_sample *s, int ifindex, u8 want)
{
	return ifindex ? ft_nf_dev_bits(s, dev_get_by_index_rcu(&init_net, ifindex), want) : 0;
}

/* What the netdev hooks of ft_tc_side()'s devices hold now, together, of
 * @want; no device is looked up for a hook none has. */
static u8 ft_nf_side(const struct ft_tc_sample *s, u8 want,
		     const struct net_device *port, const struct net_device *logical,
		     const struct net_device *bridge, const struct cdx_ft_vlan *vlan, u8 vlans,
		     const struct cdx_ft_session *session, const struct cdx_ft_tunnel *tunnel)
{
	u8 soft, i;

	want = ft_nf_hooks_live(want);
	if (!want)
		return 0;
	soft = ft_nf_dev_bits(s, port, want) | ft_nf_dev_bits(s, logical, want) |
	       ft_nf_dev_bits(s, bridge, want);
	for (i = 0; i < vlans; i++)
		soft |= ft_nf_index_bits(s, vlan[i].ifindex, want);
	if (session->present)
		soft |= ft_nf_index_bits(s, session->lower_ifindex, want);
	if (tunnel->present)
		soft |= ft_nf_index_bits(s, tunnel->ifindex, want) |
			ft_nf_index_bits(s, tunnel->lower_ifindex, want);
	return soft;
}

/* Whether tc runs something in software on what Linux's own path for this
 * direction would cross, as the last sample found it and as that path is now:
 * the port alone on the way in while the fast path carries the direction,
 * every device the walk took otherwise, and every one on the way out; on the
 * way in by what crosses the port (ft_tc_rx_bit()). Any context. Nothing is
 * read while no device has a tc answer and no netdev hook is in use, which a
 * bound port never is: there the flowtable's own hook keeps the ingress key
 * on, so a direction the fast path carries costs one read of the port's
 * ingress hook list, and the way out costs nothing while no egress key is
 * on. Read afresh at each recheck, so a policy configured since admission
 * widens the way in, and the readmission that follows a retirement decides
 * again. Admission asks it of the rule as the recheck will find it, the SA
 * that decrypts the direction included. A translated direction never meets
 * the fast path: the translator takes its packets at a hook of its own,
 * behind every device of the receive stack, so the whole stack counts on the
 * way in. A netdev chain is read off the same devices as well
 * (ft_nf_side()), so one registered since the sample counts at once. The
 * devices a rule names by pointer are the entry's, or held under RTNL at
 * admission. */
bool ft_rule_tc_soft(const struct cdx_ft_rule *rule)
{
	const struct ft_tc_sample *s;
	bool soft, fast;
	u8 in, out, rx;

	if (!ft_tc_any() && !ft_nf_hooks_live(FT_TC_NF_RX | FT_TC_NF_TX))
		return false;
	fast = !rule->xlat_family && ft_fast_path(rule->in_tunnel.present, rule->in_sa_handle);
	rx = ft_tc_rx_bit(rule->in_tunnel.present, rule->in_sa_handle, rule->proto, fast);
	/* One sample for the whole question. */
	rcu_read_lock();
	s = ft_tc_now();
	if (fast)
		in = ft_tc_sample_bits(s, rule->in, 0) | ft_nf_dev_bits(s, rule->in, rx);
	else
		in = ft_tc_side(s, rule->in, rule->in_logical, rule->in_bridge, rule->in_vlan,
				rule->in_vlans, &rule->in_session, &rule->in_tunnel) |
		     ft_nf_side(s, rx, rule->in, rule->in_logical, rule->in_bridge, rule->in_vlan,
				rule->in_vlans, &rule->in_session, &rule->in_tunnel);
	out = ft_tc_side(s, rule->out, rule->out_logical, rule->out_bridge, rule->out_vlan,
			 rule->out_vlans, &rule->out_session, &rule->out_tunnel) |
	      ft_nf_side(s, FT_TC_NF_TX, rule->out, rule->out_logical, rule->out_bridge,
			 rule->out_vlan, rule->out_vlans, &rule->out_session, &rule->out_tunnel);
	soft = (in & rx) || (out & (FT_TC_TX | FT_TC_NF_TX));
	rcu_read_unlock();
	return soft;
}

/* The same decided from the offer alone, before RTNL and the walk, for the
 * devices it names: the port it arrives on and the one the redirect sends it
 * to, the two logical devices its destinations name, and the devices under a
 * session or a tunnel either side records -- on the way in only where the fast
 * path does not carry the direction, by the same ft_fast_path(). Each is one
 * the walk takes, on that side, and what counts there is asked by the same
 * ft_tc_rx_bit(): a tunnel the offer records arrives as the walk will find it.
 * An SA that decrypts the direction only the walk finds, and judging it here
 * as the plain direction is the narrower question -- a filter that counts
 * against a TCP or UDP direction counts against ESP too -- so the way in can
 * only be wider after the walk, a refusal here is one the walk would make too,
 * and software offering the direction again every second while it carries
 * traffic does not take RTNL each time to hear it. A protocol the offer does
 * not name exactly is judged with every filter counted, which only the walk
 * could narrow -- and the decoder refuses such an offer anyway. A netdev
 * chain at the port's ingress hook is read off the port itself, as it is now
 * (ft_nf_dev_bits()): it counts against every direction arriving there --
 * where the fast path carries the direction, one ahead of the flowtable's
 * hook alone -- and the sample may not have seen it yet. */
static bool ft_tc_offer_refused(const struct flow_cls_offload *cls, const struct net_device *port)
{
	struct flow_rule *rule = cls->rule;
	const struct flow_action_entry *action;
	struct flow_match_basic basic;
	bool fast = ft_software_reoffers(cls);
	bool tunnel_in = cls->nf_tunnel_reverse && cls->nf_tunnel_reverse->lower_ifindex;
	u8 nf_rx = fast ? FT_TC_NF_RX_AHEAD : FT_TC_NF_RX;
	u8 rx = FT_TC_RX | nf_rx, in, out = 0;
	bool chain;

	if (!rule || !cls->nf_dst || !cls->nf_dst_reverse)
		return false;
	rcu_read_lock();
	chain = ft_nf_dev_bits(ft_tc_now(), port, nf_rx);
	rcu_read_unlock();
	if (chain) {
		ask_dbg(ASK_DBG_DEVICE, "netdev chain at %s's ingress before RTNL\n",
			netdev_name(port));
		return true;
	}
	if (!ft_tc_any())
		return false;
	if (rule->match.dissector->used_keys & BIT_ULL(FLOW_DISSECTOR_KEY_BASIC)) {
		flow_rule_match_basic(rule, &basic);
		if (basic.mask->ip_proto == 0xff)
			rx = ft_tc_rx_bit(tunnel_in, false, basic.key->ip_proto, fast);
	}
	if (rule->action.num_entries) {
		action = &rule->action.entries[rule->action.num_entries - 1];
		if (action->id == FLOW_ACTION_REDIRECT)
			out = ft_tc_dev_bits(action->dev);
	}
	/* Compared, never followed: a destination's device can be swapped for
	 * the blackhole one while its own unregisters (ft_mtu_refused()). */
	rcu_read_lock();
	in = ft_tc_dev_bits(port);
	if (!fast)
		in |= ft_tc_dev_bits(READ_ONCE(cls->nf_dst_reverse->dev));
	out |= ft_tc_dev_bits(READ_ONCE(cls->nf_dst->dev));
	rcu_read_unlock();
	if (!fast && cls->nf_session_reverse)
		in |= ft_tc_index_bits(cls->nf_session_reverse->lower_ifindex);
	if (!fast && cls->nf_tunnel_reverse)
		in |= ft_tc_index_bits(cls->nf_tunnel_reverse->lower_ifindex);
	if (cls->nf_session)
		out |= ft_tc_index_bits(cls->nf_session->lower_ifindex);
	if (cls->nf_tunnel)
		out |= ft_tc_index_bits(cls->nf_tunnel->lower_ifindex);
	if (!(in & rx) && !(out & (FT_TC_TX | FT_TC_NF_TX)))
		return false;
	ask_dbg(ASK_DBG_DEVICE, "tc in software on the path (in %#x out %#x) before RTNL\n",
		in, out);
	return true;
}

/* Whether the direction inserts or strips a tunnel, 6o4 or 4o6. */
bool ft_rule_tunnel(const struct cdx_ft_rule *rule)
{
	return rule->in_tunnel.present || rule->out_tunnel.present;
}

/* Whether a VRF holds the direction's tunnel in software: while init_net has
 * an l3mdev master (cdx_net_l3mdev()), Linux may take the outer packets
 * through paths the hardware's insert and strip skip, and the outer hooks'
 * judge does not probe. A lower device enslaved to a VRF has them cross the
 * master's prerouting and input, or output and postrouting
 * (drivers/net/vrf.c); and with the tunnel's local address in a VRF a route
 * leaked into, a strip's outer packet is forwarded to it -- the forward
 * chain and the forward policy check (ip_forward(), xfrm4_policy_check()),
 * postrouting out of the master, vrf_local_xmit(), then prerouting and input
 * with the master -- before the tunnel takes it, and a 4o6 one's inbound
 * policy is matched against the master, not loopback. Both
 * directions are held, as for the strip's hooks (ft_parse()): nothing offers
 * a strip again but its insert's software traffic. Asked at admission and by
 * the recheck (ft_entry_bounded()); a VRF registering retires the rest
 * (ft_changes_cover()). */
static bool ft_tunnel_vrf_held(const struct cdx_ft_rule *rule)
{
	return ft_rule_tunnel(rule) && cdx_net_l3mdev(&init_net);
}

/* Whether `dev`, a device a tunnel's outer packets cross on their way in,
 * hands what it receives to a receive handler (ft_tunnel_rx_handled()), other
 * than a port's of `bridge`, the bridge the path crosses: that one is the
 * bridge's own, which the walk followed (ft_path_stack()). A device gone
 * holds too. Under RCU: the handler is only tested. */
static bool ft_rx_handled(struct net_device *dev, const struct net_device *bridge)
{
	if (!dev)
		return true;
	if (!rcu_access_pointer(dev->rx_handler))
		return false;
	return !bridge || !netif_is_bridge_port(dev) ||
	       netdev_master_upper_dev_get_rcu(dev) != bridge;
}

/* ft_tunnel_rx_handled() for one side of a direction: the tunnel it strips or
 * inserts there, and every device its outer packets cross between the tunnel
 * and `port` -- the device below the tunnel, the one below a session, the
 * bridge and its tag devices. The port itself only while they arrive on it
 * untagged or tagged by a bridge: an 802.1Q device on it, the outermost of the
 * stack (`vlan[0]`), takes its tagged frames (vlan_do_receive()) before the
 * port's handler is asked. */
static bool ft_tunnel_side_rx_handled(const struct cdx_ft_tunnel *tunnel,
				      const struct cdx_ft_session *session,
				      const struct cdx_ft_vlan *vlan, unsigned int vlans,
				      struct net_device *port, struct net_device *bridge)
{
	unsigned int i;
	bool held;

	if (!tunnel->present)
		return false;
	rcu_read_lock();
	held = (!(vlans && vlan[0].ifindex) && ft_rx_handled(port, bridge)) ||
	       (bridge && ft_rx_handled(bridge, NULL)) ||
	       ft_rx_handled(dev_get_by_index_rcu(&init_net, tunnel->lower_ifindex), bridge) ||
	       (session->present &&
		ft_rx_handled(dev_get_by_index_rcu(&init_net, session->lower_ifindex), bridge));
	for (i = 0; !held && i < vlans; i++)
		held = vlan[i].ifindex &&
		       ft_rx_handled(dev_get_by_index_rcu(&init_net, vlan[i].ifindex), bridge);
	rcu_read_unlock();
	return held;
}

/* Whether a receive handler on a tunnel's outer path holds the direction in
 * software. Linux offers every frame a device receives to the handler an
 * upper device registered on it before IP sees the frame
 * (__netif_receive_skb_core()), and the handler may keep it, hand it on as
 * another device's, or pass it with copies made: an ipvlan in l2 or l3 mode
 * takes what is addressed to a slave's address (ipvlan_handle_mode_l3()), one
 * in l3s mode routes it as that slave and has input see it there
 * (ipvlan_l3_rcv(), ipvlan_nf_input()), a macvlan takes what is addressed to
 * its MAC, all of it in passthru mode (macvlan_handle_frame()) -- and ARP,
 * answering for every local address by default, may have given out a
 * macvlan's MAC for the tunnel's local address. The outer packet then reaches
 * another device, another namespace's stack or no tunnel at all, while the
 * strip forwards what it carries; nothing short of the handler tells which
 * packets it keeps. A bridge port's handler is the bridge's, which the walk
 * crossed. Both directions are held, as for a VRF (ft_tunnel_vrf_held()):
 * nothing offers a strip again but its insert's software traffic. Asked at
 * admission and by the recheck (ft_entry_bounded()); the upper's linking
 * retires an installed direction (NETDEV_CHANGEUPPER, ft_netdev_event()). */
static bool ft_tunnel_rx_handled(const struct cdx_ft_rule *rule)
{
	return ft_tunnel_side_rx_handled(&rule->in_tunnel, &rule->in_session, rule->in_vlan,
					 rule->in_vlans, rule->in, rule->in_bridge) ||
	       ft_tunnel_side_rx_handled(&rule->out_tunnel, &rule->out_session, rule->out_vlan,
					 rule->out_vlans, rule->out, rule->out_bridge);
}

static bool ft_tunnel_inbound_allowed(const struct cdx_ft_tunnel *tunnel)
{
	struct flowi flow = {};

	if (!tunnel->present)
		return true;
	/* An ip6_tnl tunnel set to `dscp inherit' copies the outer codepoint
	 * over the carried one on receive, keeping the carried ECN field. The
	 * strip's copy does not do that: measured on the DK, the microcode adds
	 * the whole outer traffic class to the carried TOS byte, so the outer
	 * ECN bits carry into the codepoint -- AF21 over ECT(0) arrives as
	 * DSCP 19 and Not-ECT, a CE mark as ECT(1). Linux strips such a tunnel
	 * instead; its insert, which the setting does not touch, stays offered. */
	if (tunnel->flags & CDX_FT_TUNNEL_DSCP_COPY)
		return false;
	/* Linux takes a 6o4 outer packet in with no inbound policy check:
	 * tunnel4 registers the handler for protocol 41 with no_policy
	 * (tunnel64_protocol), so ip_protocol_deliver_rcu() skips
	 * xfrm4_policy_check(), and sit's ipip6_rcv() makes none of its own --
	 * only its IPIP and MPLS receive does (sit_tunnel_rcv()). The strip
	 * skips nothing Linux would apply, so no policy refuses it. */
	if (tunnel->mode == CDX_FT_TUNNEL_6O4)
		return true;
	/* A 4o6 outer packet is checked (ipxip6_rcv(), xfrm6_policy_check()),
	 * and the strip receives it in plaintext: a policy requiring transport
	 * ESP, a block or a blocking default cannot be bypassed by a hardware
	 * inner-tuple hit. The normal policy generation check also retires this
	 * direction when that answer changes. The outer packet is delivered
	 * locally, so Linux checks it with the local route's device as the
	 * flow's: loopback, as a VRF holds the direction before this is asked
	 * (ft_tunnel_vrf_held()). */
	flow.u.ip6.saddr = tunnel->remote.in6;
	flow.u.ip6.daddr = tunnel->local.in6;
	flow.u.ip6.flowi6_proto = tunnel->proto;
	flow.u.ip6.flowi6_iif = tunnel->lower_ifindex;
	flow.u.ip6.flowi6_oif = LOOPBACK_IFINDEX;
	return xfrm_flowtable_in_plain(&init_net, &flow, AF_INET6);
}

bool ft_bridge_egress_filtered(const struct cdx_ft_rule *rule)
{
	return rule->out_bridge &&
	       ft_bridge_hooked_routed(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING));
}

/* Exact masks preserve every selector. Native flowtables supply routing
 * semantics (including TTL decrement), four Ethernet mangle words, an
 * encapsulation block, optional translation/checksum actions and a final
 * redirect. */
static int ft_parse(struct cdx_ft_binding *binding,
		    const struct flow_cls_offload *cls, struct cdx_ft_rule *out,
		    union nf_inet_addr *next_hop)
{
	const unsigned long long common = BIT_ULL(FLOW_DISSECTOR_KEY_META) |
		BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) | BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
		BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
	const unsigned long long keys4 = common | BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS);
	const unsigned long long keys6 = common | BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS);
	/* A protocol with no ports is described without the key
	 * (nf_flow_rule_match()): ESP, GRE, IPv4 and IPv6 in IP. */
	const unsigned long long portless4 = keys4 & ~BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
	const unsigned long long portless6 = keys6 & ~BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
	unsigned long long used, keys;
	bool portless = false;
	struct flow_rule *rule = cls->rule;
	struct flow_match_meta meta;
	struct flow_match_control control;
	struct flow_match_basic basic;
	struct flow_match_ipv4_addrs ipv4;
	struct flow_match_ipv6_addrs ipv6;
	struct flow_match_ports ports = {};
	struct flow_match_tcp tcp;
	const struct flow_action_entry *action;
	struct net_device *source;
	u8 l3_mac[ETH_ALEN];
	const u8 *src_mac;
	bool l3;
	u32 mark, mtu;
	u8 policer;
	static const u32 offsets[4] = { 4, 8, 0, 4 };
	static const u32 masks[4] = { 0x0000ffff, 0, 0, 0xffff0000 };
	u8 ethernet[12] = {};
	u8 family;
	u32 word;
	int i, vlans;

	if (!rule)
		return ask_refuse(-EOPNOTSUPP);
	used = rule->match.dissector->used_keys;
	/* An ingress tag adds no selector here. nf_flow_rule_match() registers
	 * the VLAN and CVLAN dissector offsets and fills their values, but
	 * never advertises either key, so the described set is the same with a
	 * tag as without one and this comparison stays exact. The tags are
	 * still read back through those offsets, and cross-checked against the
	 * devices, in ft_vlan_match(). */
	if (used == keys4 || used == (keys4 | BIT_ULL(FLOW_DISSECTOR_KEY_TCP)))
		family = AF_INET;
	else if (used == keys6 || used == (keys6 | BIT_ULL(FLOW_DISSECTOR_KEY_TCP)))
		family = AF_INET6;
	else if (used == portless4 || used == portless6)
		family = used == portless6 ? AF_INET6 : AF_INET;
	else
		return ask_refuse(-EOPNOTSUPP);
	portless = used == portless4 || used == portless6;
	keys = portless ? used : family == AF_INET6 ? keys6 : keys4;
	if (!cls->nf_ct)
		return ask_refuse(-EOPNOTSUPP);
	/* Sampled once: the admission test below and the class derived further
	 * down have to describe the same mark, or a concurrent change could
	 * install a class taken from a value that would not have been admitted. */
	mark = READ_ONCE(cls->nf_ct->mark);
	/* A counter-enabled table is admitted: the consumer's firewall declares
	 * one unconditionally, and ft_stats() restates the hardware delta in
	 * Netfilter's own units rather than refusing every flow over framing. */
	if (!cls->nf_mtu ||
	    !nf_flow_offload_handle_valid(cls->nf_handle) ||
	    !net_eq(nf_ct_net(cls->nf_ct), &init_net) ||
	    nf_ct_zone_id(nf_ct_zone(cls->nf_ct), IP_CT_DIR_ORIGINAL) ||
	    nf_ct_zone_id(nf_ct_zone(cls->nf_ct), IP_CT_DIR_REPLY) ||
	    /* Outside the classification mask and the bits that only select a
	     * route, the mark still means something this adapter cannot
	     * honour, so it still refuses. With neither configured that is
	     * every mark, exactly as before. */
	    (mark & ~(ft_qos_mark_mask | ft_route_mark_mask)) ||
	    cls->common.chain_index || cls->common.protocol != ETH_P_ALL)
		return ask_refuse(-EOPNOTSUPP);
	flow_rule_match_meta(rule, &meta);
	flow_rule_match_control(rule, &control);
	flow_rule_match_basic(rule, &basic);
	if (!portless)
		flow_rule_match_ports(rule, &ports);
	if (meta.mask->ingress_ifindex != -1 || meta.mask->ingress_iftype ||
	    meta.mask->l2_miss || meta.key->ingress_ifindex != binding->dev->ifindex ||
	    control.mask->addr_type != 0xffff || control.mask->flags ||
	    control.mask->thoff ||
	    control.key->addr_type != (family == AF_INET6 ? FLOW_DISSECTOR_KEY_IPV6_ADDRS :
						           FLOW_DISSECTOR_KEY_IPV4_ADDRS) ||
	    basic.mask->n_proto != htons(0xffff) || basic.mask->ip_proto != 0xff ||
	    basic.key->n_proto != htons(family == AF_INET6 ? ETH_P_IPV6 : ETH_P_IP) ||
	    basic.key->ip_proto != nf_ct_protonum(cls->nf_ct) ||
	    nf_ct_l3num(cls->nf_ct) != family ||
	    (portless ? !cdx_ft_portless(family, basic.key->ip_proto) :
	     ports.mask->src != htons(0xffff) || ports.mask->dst != htons(0xffff) ||
	     !ports.key->src || !ports.key->dst))
		return ask_refuse(-EOPNOTSUPP);
	memset(out, 0, sizeof(*out));
	out->family = family;
	if (family == AF_INET6) {
		flow_rule_match_ipv6_addrs(rule, &ipv6);
		if (!ft_exact6(&ipv6.mask->src) || !ft_exact6(&ipv6.mask->dst))
			return ask_refuse(-EOPNOTSUPP);
		out->src.in6 = ipv6.key->src;
		out->dst.in6 = ipv6.key->dst;
	} else {
		flow_rule_match_ipv4_addrs(rule, &ipv4);
		if (ipv4.mask->src != htonl(0xffffffff) || ipv4.mask->dst != htonl(0xffffffff))
			return ask_refuse(-EOPNOTSUPP);
		out->src.ip = ipv4.key->src;
		out->dst.ip = ipv4.key->dst;
	}
	if (!ft_endpoint(family, &out->src) || !ft_endpoint(family, &out->dst))
		return ask_refuse(-EOPNOTSUPP);
	out->sport = portless ? 0 : ports.key->src;
	out->dport = portless ? 0 : ports.key->dst;
	out->proto = basic.key->ip_proto;
	/* Four Ethernet mangles and a redirect are the shortest admissible
	 * action list. Resolve the devices before the translation, because the
	 * encapsulation they imply decides where every later action sits; from
	 * there the exact count ft_translation requires bounds each index. */
	if (rule->action.num_entries < 5)
		return ask_refuse(-EOPNOTSUPP);
	action = &rule->action.entries[rule->action.num_entries - 1];
	if (action->id != FLOW_ACTION_REDIRECT || !cdx_ft_egress_supported(action->dev) ||
	    !cdx_ft_port_supported(binding->dev) || !cls->nf_dst || !cls->nf_dst_reverse) {
		/* The one gate worth naming its operands rather than just its
		 * line: six conditions, and which failed is the whole
		 * question. */
		ask_dbg(ASK_DBG_DEVICE,
			"gate redirect=%d out=%s egress_ok=%d in=%s in_ok=%d dst=%d rdst=%d\n",
			action->id == FLOW_ACTION_REDIRECT,
			action->dev ? netdev_name(action->dev) : "(null)",
			action->dev ? cdx_ft_egress_supported(action->dev) : -1,
			binding->dev ? netdev_name(binding->dev) : "(null)",
			binding->dev ? cdx_ft_port_supported(binding->dev) : -1,
			!!cls->nf_dst, !!cls->nf_dst_reverse);
		return ask_refuse(-EOPNOTSUPP);
	}
	out->in = binding->dev;
	out->out = action->dev;
	/* This direction's destination names the device it leaves by; the
	 * reverse direction's names the device it arrives on. Requiring each
	 * to reach its physical port through VLAN devices alone is what ties
	 * the borrowed destinations to the redirect and the binding. Both
	 * destinations must be present so each logical path can be validated. */
	out->out_logical = cls->nf_dst->dev;
	out->in_logical = cls->nf_dst_reverse->dev;
	/* The two sessions are named the way the two destinations are: the one
	 * paired with this direction's destination is what it inserts, and the
	 * one paired with the reverse destination is what it strips. */
	vlans = ft_path_stack(out->out_logical, out->out, cls->nf_session,
			      cls->nf_tunnel, out->out_vlan, &out->out_bridge,
			      &out->out_bridge_vid, &out->out_session,
			      &out->out_tunnel, &source);
	if (vlans < 0) {
		ask_dbg(ASK_DBG_DEVICE, "egress path %s to %s: %d\n",
			netdev_name(out->out_logical), netdev_name(out->out), vlans);
		return vlans;
	}
	out->out_vlans = vlans;
	vlans = ft_path_stack(out->in_logical, out->in, cls->nf_session_reverse,
			      cls->nf_tunnel_reverse, out->in_vlan, &out->in_bridge,
			      &out->in_bridge_vid, &out->in_session, &out->in_tunnel,
			      NULL);
	if (vlans < 0) {
		ask_dbg(ASK_DBG_DEVICE, "ingress path %s to %s: %d\n",
			netdev_name(out->in_logical), netdev_name(out->in), vlans);
		return vlans;
	}
	out->in_vlans = vlans;
	if (ft_bridge_egress_filtered(out) || ft_tunnel_vrf_held(out) ||
	    !ft_tunnel_inbound_allowed(&out->in_tunnel))
		return ask_refuse(-EOPNOTSUPP);
	if (ft_tunnel_rx_handled(out)) {
		ft_rx_handler_refused++;
		return ask_refuse(-EOPNOTSUPP);
	}
	/* A tunnel carries one family inside the other, and the mode the device
	 * decided has to be the one the flow's family asks for: a sit device
	 * with an IPv4 flow through it is IPv4 in IPv4, which the hardware does
	 * not build, and an ip6tnl device in "any" mode carrying IPv6 is IPv6
	 * in IPv6, which it does not build either. */
	if ((out->out_tunnel.present &&
	     out->out_tunnel.mode != (family == AF_INET6 ? CDX_FT_TUNNEL_6O4 :
				      CDX_FT_TUNNEL_4O6)) ||
	    (out->in_tunnel.present &&
	     out->in_tunnel.mode != (family == AF_INET6 ? CDX_FT_TUNNEL_6O4 :
				     CDX_FT_TUNNEL_4O6)))
		return ask_refuse(-EOPNOTSUPP);
	/* The Ethernet source is the address of the device the walk found Linux
	 * transmitting from (ft_path_stack()), which on an OpenWrt LAN is the
	 * bridge: every port but the one whose address the bridge took differs
	 * from it, and software sends with the bridge's. The encoder writes the
	 * entry's own source, so nothing about the port has to agree; only an
	 * address no frame may carry is declined. */
	/* A WireGuard egress has no link layer: it writes its own made-up
	 * address (cdx_ft_wg_mac()), which the seal overwrites. */
	l3 = cdx_ft_wg_dev(out->out);
	if (l3)
		cdx_ft_wg_mac(out->out, l3_mac);
	src_mac = l3 ? l3_mac : source ? source->dev_addr : NULL;
	if (!src_mac || !is_valid_ether_addr(src_mac))
		return ask_refuse(-EOPNOTSUPP);
	/* A VAP is the exception for now: its frames leave through the Wi-Fi
	 * driver, and a source other than its own has not been proved there on
	 * the wire, so it keeps the rule it had -- the VAP's own address or
	 * software. */
	if (!cdx_ft_port_supported(out->out) && !l3 &&
	    !ether_addr_equal(source->dev_addr, out->out->dev_addr))
		return ask_refuse(-EOPNOTSUPP);
	/* Re-entering the port a frame arrived on is a hairpin, and needs full
	 * NAT to be a distinct path -- unless the two stacks differ, which is
	 * ordinary routing between VLANs carried on one trunk, or the two
	 * sessions do, which is the same thing one layer down, or the two
	 * tunnels do, one layer up. */
	if (out->out == out->in && out->out_vlans == out->in_vlans &&
	    ft_same_tags(out->out_vlan, out->in_vlan, out->in_vlans) &&
	    out->out_session.present == out->in_session.present &&
	    out->out_tunnel.present == out->in_tunnel.present &&
	    (READ_ONCE(cls->nf_ct->status) & IPS_NAT_MASK) != IPS_NAT_MASK)
		return ask_refuse(-EOPNOTSUPP);
	if (!ft_translation(cls, out))
		return ask_refuse(-EOPNOTSUPP);
	/* Each direction is admitted as its own rule, so this is already a
	 * per-direction class even though both directions read one mark. The
	 * channel field is normally zero, which resolves to whichever channel
	 * the egress port owns, so one class index means "this priority, on
	 * whatever port this direction leaves by". A class the hardware cannot
	 * express declines the flow to software rather than guessing a queue. */
	out->qos = ft_qos_class(mark);
	if (!ft_qos_class_valid(out->qos))
		return ask_refuse(-EOPNOTSUPP);
	switch (basic.key->ip_proto) {
	case IPPROTO_TCP:
		if (used != (keys | BIT_ULL(FLOW_DISSECTOR_KEY_TCP)) ||
		    !nf_conntrack_tcp_established(cls->nf_ct))
			return ask_refuse(-EOPNOTSUPP);
		flow_rule_match_tcp(rule, &tcp);
		/* cdx_sp.xml punts SYN/FIN/RST before TCP hash lookup. Accept
		 * precisely Netfilter's FIN/RST exclusion; never discard an
		 * additional selector which that parser cannot enforce. */
		if (tcp.key->flags || tcp.mask->flags != htons(TCPHDR_FIN | TCPHDR_RST))
			return ask_refuse(-EOPNOTSUPP);
		break;
	case IPPROTO_UDP:
		if (portless || used != keys)
			return ask_refuse(-EOPNOTSUPP);
		break;
	default:
		/* A transit flow of a protocol with no ports, which Netfilter
		 * offers untranslated (patch 174), and no local tunnel either
		 * side: the hardware builds none around such a stream. */
		if (!portless || (READ_ONCE(cls->nf_ct->status) & IPS_NAT_MASK) ||
		    out->out_tunnel.present || out->in_tunnel.present)
			return ask_refuse(-EOPNOTSUPP);
		break;
	}
	/* Bounded by the tag count the devices produced, which is the only
	 * thing that makes these reads meaningful: the keys are never in
	 * used_keys, so nothing about them can be established from the set
	 * compared above. A tag the devices found but Netfilter did not
	 * describe leaves the dissector offset at zero, and the meta key
	 * living there carries an all-ones ingress mask, which fails the
	 * priority and DEI test below rather than being read as a tag. */
	if (!ft_vlan_match(rule, out))
		return ask_refuse(-EOPNOTSUPP);
	for (i = 0; i < 4; i++) {
		action = &rule->action.entries[i];
		if (action->id != FLOW_ACTION_MANGLE ||
		    action->mangle.htype != FLOW_ACT_MANGLE_HDR_TYPE_ETH ||
		    action->mangle.offset != offsets[i] || action->mangle.mask != masks[i] ||
		    (action->mangle.val & masks[i]))
			return ask_refuse(-EOPNOTSUPP);
		memcpy(&word, ethernet + offsets[i], sizeof(word));
		word = (word & masks[i]) | action->mangle.val;
		memcpy(ethernet + offsets[i], &word, sizeof(word));
	}
	/* Neighbours, the borrowed destination and the payload bound all belong
	 * to the logical egress device, and so does the Ethernet source (the
	 * walk's source device, checked above). */
	if (!ft_vlan_actions(&rule->action, out) ||
	    !ft_next_hop(cls, out->out_logical, family, &out->new_dst, next_hop,
			 &out->next_hop_family) ||
	    !ft_ipsec_handle(cls, out, out->out_logical, out->in_logical) ||
	    cls->nf_mtu > out->out_logical->mtu)
		return ask_refuse(-EOPNOTSUPP);
	/* tc on any device Linux's path for the direction crosses, now that the
	 * walk has named them all and found the SA that decrypts the direction,
	 * if one does: what crosses the port then is ESP (ft_tc_rx_bit()). So
	 * this is the rule the recheck of the installed direction asks of
	 * (ft_entry_bounded()), and the two cannot trade it back and forth. A
	 * sample there is: an offer made before the first one was taken is
	 * answered busy (ft_rule_callback()). */
	if (ft_rule_tc_soft(out)) {
		ft_tc_refused++;
		/* Nothing offers it again: its sibling's admission asks after it
		 * (ft_tc_held_admitted()). */
		if (!ft_software_reoffers(cls))
			ft_tc_held_note(cls->nf_handle, cls->nf_dir);
		ask_dbg(ASK_DBG_DEVICE, "tc in software on %s or %s, or a device between\n",
			netdev_name(out->in_logical), netdev_name(out->out_logical));
		return ask_refuse(-EOPNOTSUPP);
	}
	/* A tunnel's outer packets are the router's own in software, and cross
	 * its output and postrouting hooks, which the hardware's insert sends
	 * them past (ask_flowtable_outer.c). The recheck of the installed
	 * direction asks again (ft_entry_bounded()). */
	if (!ft_tunnel_outer_clear(&out->out_tunnel, false)) {
		ft_outer_refused++;
		ask_dbg(ASK_DBG_DEVICE, "output or postrouting could act on %s's outer packets\n",
			netdev_name(out->out_logical));
		return ask_refuse(-EOPNOTSUPP);
	}
	/* And those a strip takes in are the remote's to the router, which in
	 * software cross its prerouting and input hooks on their way to the
	 * tunnel, past which the hardware forwards what they carry. While they
	 * may not be taken in past them, the tunnel's insert is refused too --
	 * the strip of this direction's sibling is that tunnel's, built from the
	 * same hop. Nothing offers a strip again but its insert's software
	 * traffic (ft_software_reoffers()), so an insert admitted alone would
	 * keep the download in software for the connection's life, the rule long
	 * gone; refused, the upload stays on the software fast path, whose
	 * refresh offers both again about once a second, and both come in on the
	 * first offer after the rule goes. */
	if (!ft_tunnel_received_clear(&out->in_tunnel, false) ||
	    !ft_tunnel_received_clear(&out->out_tunnel, false)) {
		ft_outer_refused++;
		ask_dbg(ASK_DBG_DEVICE, "prerouting or input could act on the outer packets %s strips\n",
			netdev_name(out->in_tunnel.present ? out->in_logical : out->out_logical));
		return ask_refuse(-EOPNOTSUPP);
	}
	/* The route's MTU, and no more than the port carries (ft_port_mtu()):
	 * what the bridge would drop above it, the hardware punts or is never
	 * given, as for any path smaller than what may arrive. */
	mtu = min_t(u32, cls->nf_mtu, ft_port_mtu(out));
	if (mtu < (family == AF_INET6 ? IPV6_MIN_MTU : 68))
		return ask_refuse(-EOPNOTSUPP);
	out->detour = ft_arriving(out->in, ft_rule_stripped(out)) > mtu && ft_detours(out);
	if (!ft_mtu_carried(out, mtu)) {
		ask_dbg(ASK_DBG_DEVICE, "family %u proto %u mtu %u below ingress %s\n",
			family, out->proto, mtu, netdev_name(out->in_logical));
		return ask_refuse(-EOPNOTSUPP);
	}
	/* A tunnel inside a transform, or a transform inside a tunnel, is a
	 * header order nothing here proves. The walk already refuses an outer
	 * packet a policy would transform; this refuses an inner one. */
	if ((out->out_tunnel.present || out->in_tunnel.present) &&
	    (out->sa_handle || out->in_sa_handle))
		return ask_refuse(-EOPNOTSUPP);
	/* A decrypted direction's entry is on the IPsec offline port, which
	 * cannot hand a CPU egress -- a WireGuard device or a Wi-Fi VAP -- a
	 * frame of SEC's pool safely, and the backend refuses one
	 * (create_enque_hm(), A453). So it leaves only by a DPAA port; refused
	 * here, the backend is not asked at every offer only to refuse. */
	if (out->in_sa_handle && !cdx_ft_port_supported(out->out)) {
		ask_dbg(ASK_DBG_DEVICE, "decrypted direction out by %s, not a DPAA port\n",
			netdev_name(out->out));
		return ask_refuse(-EOPNOTSUPP);
	}
	/* A port-less flow is keyed in the three-tuple tables, whose key binds
	 * a session frame to its session ID but not to its concentrator
	 * (cdx_pcd_session_key()): one received in a session is carried. One
	 * into a session, whose MTU keeps it in software unless the session
	 * runs at the port's full size, is not proven through the push; nor
	 * is one into or out of one of the router's own SAs, whose descriptors
	 * are filled for the TCP and UDP tables alone. */
	if (portless && (out->out_session.present || out->sa_handle || out->in_sa_handle))
		return ask_refuse(-EOPNOTSUPP);
	/* What Netfilter writes into the four mangle words is the neighbour of
	 * the device the route leaves by, and that is the outermost one the
	 * walk took: the tunnel where there is one, else the ppp device. Each
	 * is required exactly, rather than ignored, so a kernel that started
	 * resolving something else there is not silently overridden.
	 *
	 * A tunnel device is NOARP, but unlike a ppp device it has header ops
	 * and an address -- its local IP address, four or sixteen bytes -- and
	 * for such a device ndisc_constructor() and arp_constructor() both copy
	 * that address into the neighbour's hardware address. So the words are
	 * the tunnel's own local address, zero-padded to six bytes. */
	if (out->out_tunnel.present) {
		u8 own[ETH_ALEN] = {};

		memcpy(own, out->out_logical->dev_addr,
		       min_t(unsigned int, out->out_logical->addr_len, ETH_ALEN));
		if (memcmp(ethernet, own, ETH_ALEN))
			return ask_refuse(-EOPNOTSUPP);
	}
	if (out->out_session.present) {
		/* A ppp device resolves no Ethernet destination: its NOARP
		 * neighbour, the one arp_constructor() builds, carries the zero
		 * address a device with no address length leaves behind. So
		 * with no tunnel above it the words must be that zero, and
		 * either way the real destination is the concentrator the
		 * session names: a tunnel's outer packet over the session is
		 * addressed to it as well. */
		if (!out->out_tunnel.present && !is_zero_ether_addr(ethernet))
			return ask_refuse(-EOPNOTSUPP);
		ether_addr_copy(out->dst_mac, out->out_session.mac);
	} else if (out->out_tunnel.present) {
		struct net_device *lower = __dev_get_by_index(
			&init_net, out->out_tunnel.lower_ifindex);

		/* The destination is the outer next hop the walk resolved on
		 * the device below, checked against that device's neighbour as
		 * a routed flow's is checked against its own.
		 *
		 * Unlike a routed flow's, that address is recorded once, when
		 * Linux creates the flow, and no later offer of the same
		 * generation carries a newer one. A neighbour that is usable
		 * but has moved to another address therefore never matches
		 * again for this generation: it is stale the way a changed
		 * source address is, and retires the generation so that the
		 * next one walks the path afresh. */
		if (!lower)
			return ask_refuse(-EOPNOTSUPP);
		if (!ft_neigh_check(out->out_tunnel.family, lower,
				    &out->out_tunnel.nexthop, out->out_tunnel.mac))
			return ask_refuse(ft_neigh_moved(out->out_tunnel.family, lower,
							 &out->out_tunnel.nexthop,
							 out->out_tunnel.mac) ?
					  -ESTALE : -EOPNOTSUPP);
		ether_addr_copy(out->dst_mac, out->out_tunnel.mac);
	} else if (l3) {
		/* No neighbour: the seal overwrites what the entry writes. The
		 * device is NOARP with an address of no length, so its
		 * neighbour's address -- copied from the device's own -- is
		 * zero, as a ppp device's is. */
		if (!is_zero_ether_addr(ethernet))
			return ask_refuse(-EOPNOTSUPP);
		ether_addr_copy(out->dst_mac, l3_mac);
	} else {
		if (!is_valid_ether_addr(ethernet) ||
		    !ft_neigh_check(out->next_hop_family, out->out_logical, next_hop,
				    ethernet))
			return ask_refuse(-EOPNOTSUPP);
		ether_addr_copy(out->dst_mac, ethernet);
	}
	/* Netfilter's own source words name the egress port's address as it
	 * was when the rule was built (the reverse tuple's ingress port). They
	 * are not what the hardware writes, but one that no longer matches the
	 * port says the offer predates an address change, so it is retired as
	 * stale and the next offer is built against the port as it is now. */
	if (!ether_addr_equal(ethernet + ETH_ALEN, out->out->dev_addr))
		return ask_refuse(-ESTALE);
	out->mtu = mtu;
	out->mtu_follows_dev = family == AF_INET6 && !dst_metric_locked(cls->nf_dst, RTAX_MTU);
	if (!ft_egress_mtu_current(out)) {
		/* Retired rather than only refused, so Linux makes the flow again
		 * with the MTU its egress carries now. */
		ft_handle_invalidate(cls->nf_handle, &ft_mtu_invalidations);
		return ask_refuse(-EOPNOTSUPP);
	}
	ether_addr_copy(out->src_mac, src_mac);
	/* Last, because a tc police filter is matched against the finished
	 * tuple. A filter is the more specific statement of the same intent as
	 * the mark, so where one claims this flow its profile replaces the
	 * mark's policer field; with none, the mark's stands.
	 *
	 * Resolved into the rule rather than further down, so that the rule is
	 * what the hardware is given *and* what /proc reports. Doing it below
	 * left the two disagreeing: a policed flow metered against the filter's
	 * profile while the row said qos=000. */
	policer = cdx_police_lookup(out);
	if (policer)
		out->qos = (out->qos & ~CDX_FT_QOS_POLICER_MASK) |
			   (policer << CDX_FT_QOS_POLICER_SHIFT);
	return 0;
}

static bool ft_same_key(const struct cdx_ft_rule *a, const struct cdx_ft_rule *b)
{
	return a->in == b->in && a->family == b->family &&
		nf_inet_addr_cmp(&a->src, &b->src) && nf_inet_addr_cmp(&a->dst, &b->dst) &&
		a->sport == b->sport && a->dport == b->dport && a->proto == b->proto;
}

/* The unused arm of each address is zero, so hashing all four words keeps one
 * expression for both families without collapsing distinct IPv6 keys. */
static u32 ft_key_hash(const struct cdx_ft_rule *rule)
{
	u32 addresses = jhash2(rule->src.all, ARRAY_SIZE(rule->src.all),
			       jhash2(rule->dst.all, ARRAY_SIZE(rule->dst.all),
				      ft_hash_seed));

	return jhash_3words(addresses,
			   (u32)(__force u16)rule->sport << 16 |
			   (__force u16)rule->dport, rule->family,
			   ft_hash_seed ^ hash_ptr(rule->in, 32) ^ rule->proto);
}

/* The entry, of whichever source, holding the hardware key @rule would take:
 * the classifier keys on the physical ingress port and the tuple alone, so a
 * second entry with the same key would shadow the first, never sit beside it.
 * Every source refuses on one whose owner is live, which is what refuses a
 * collision between a Netfilter flow and a translated direction in either
 * order, and takes out one whose owner is retired before it admits. */
struct cdx_ft_entry *ft_key_holder(const struct cdx_ft_rule *rule)
{
	struct cdx_ft_entry *other;

	hash_for_each_possible(ft_keys, other, key_node, ft_key_hash(rule))
		if (ft_same_key(&other->rule, rule))
			return other;
	return NULL;
}

/* An entry for a rule a source has decoded, to be handed to ft_install() once
 * the source has attached its owner and said whose binding it is, if anyone's.
 * ft_neigh_detach() unlinks by emptiness, because an entry can reach the watch
 * list holding no neighbour, and a kzalloc'd list head is not an empty one. */
struct cdx_ft_entry *ft_entry_alloc(const struct cdx_ft_rule *rule,
				    const union nf_inet_addr *next_hop,
				    unsigned long cookie, u8 dir)
{
	struct cdx_ft_entry *entry = kzalloc(sizeof(*entry), GFP_KERNEL);

	if (!entry)
		return NULL;
	INIT_LIST_HEAD(&entry->neigh_list);
	entry->rule = *rule;
	entry->next_hop = *next_hop;
	entry->cookie = cookie;
	entry->dir = dir;
	return entry;
}

/* The install every admission source shares, under the transaction and the
 * admission's RTNL: the devices the rule names and the ones its walk crossed
 * held, the records of those and of its SAs found or made, the neighbour
 * attached and the entry published on the watch list and those records --
 * before the hardware entry exists, so a notifier during the insertion
 * latches what the source's recheck then finds -- the device records claimed,
 * the hardware entry added through the backend, and the entry published on
 * ft_entries, on @owned (its binding's entries, or the source's own list when
 * it has no binding), and in the cookie and key indexes.
 *
 * The entry comes from ft_entry_alloc() with its owner attached. On failure
 * everything is given back, the owner's reference included, and the entry is
 * freed. What has to be rechecked once the entry is watched -- whatever no
 * lock ordered against the decode -- the source rechecks itself. */
int ft_install(struct cdx_ft_entry *entry, struct list_head *owned)
{
	struct cdx_ft_stats_binding stats;
	int rc;

	ft_devices_hold(entry);
	/* Before the watch list can see the entry, so an event on any of them
	 * finds it from the moment it is published -- through the records of
	 * every device and SA it depends on, made here if need be. */
	ft_crossed_hold_all(entry);
	rc = ft_deps_resolve(entry);
	if (!rc)
		rc = ft_neigh_attach(entry);
	if (!rc) {
		/* Claimed before the hardware entry exists, so the indices the
		 * encoder writes name a record this entry already holds a
		 * reference to; a record acquired afterwards could be the one
		 * a concurrent retirement had just returned. */
		ft_stats_attach(entry);
		ft_stats_binding(entry, &stats);
		rc = ft_fault(2) ? -EIO : cdx_ft_add(&entry->rule, &stats, &entry->hw);
	}
	if (rc) {
		ft_stats_detach(entry);
		ft_neigh_detach(entry);
		ft_owner_release(entry);
		ft_devices_put(entry);
		ft_crossed_put_all(entry);
		kfree(entry);
		return rc;
	}
	list_add_tail(&entry->list, &ft_entries);
	list_add_tail(&entry->binding_node, owned);
	hash_add(ft_cookies, &entry->cookie_node,
		 entry->cookie ^ (unsigned long)entry->binding);
	hash_add(ft_keys, &entry->key_node, ft_key_hash(&entry->rule));
	ft_stats_kick();
	ft_count++;
	ft_installs++;
	return 0;
}

/* The recheck every source makes once its entry is published and watched, on
 * top of whatever of its own no lock ordered against the decode: no global
 * invalidation latched, and the owner still wanting the direction. A
 * neighbour, FDB, device or SA notifier that fired during the insertion
 * marked one or the other; a route or policy notifier marks nothing, only
 * notes the change -- the source's own recheck of its routes and policy
 * generation catches one that raced the insertion, and the retirement
 * worker's match of the noted change retires the entry after it if not.
 * False means the source takes the entry out again. */
bool ft_install_current(const struct cdx_ft_entry *entry)
{
	return !atomic_read(&ft_invalid) && ft_owner_valid(entry->owner);
}

/* ---- a direction tc kept out that nothing offers again ----
 *
 * One arriving through a tunnel is offered again only by its sibling's
 * software traffic, and none is while an xfrm policy or a blocking default is
 * configured (ft_software_reoffers()). Once such a direction's sibling is in
 * hardware, whose counters keep the generation alive, nothing offers it again
 * until the connection ends, and refusing the sibling with it would keep the
 * whole flow in software for as long as the tc stands -- every tunnel upload
 * for as long as ingress-only shaping does (A501). So when an answer of the tc
 * sample lets go of something, the sibling scan (ft_tc_loosened()) retires
 * each installed direction whose sibling it let in, and a refusal it could
 * not have seen the sibling of is answered at that sibling's admission
 * (ft_tc_held_admitted()). Either way the flow is offered again whole. */

/* What sample @s says of the devices of the sibling of the direction @rule
 * describes -- the other direction of its flow -- on its way in, @in, and out,
 * @out. The sibling arrives the way this direction leaves and leaves the way
 * this one arrives, by the same devices, the tunnel's included: each
 * direction's destination is the other's reverse one, and the walk of the one
 * route names both sides (ft_parse()). Its way in is every device, as for a
 * direction the software fast path does not carry, the only kind this is
 * asked of. */
static void ft_tc_sibling_sides(const struct ft_tc_sample *s, const struct cdx_ft_rule *rule,
				u8 *in, u8 *out)
{
	*in = ft_tc_side(s, rule->out, rule->out_logical, rule->out_bridge, rule->out_vlan,
			 rule->out_vlans, &rule->out_session, &rule->out_tunnel);
	*out = ft_tc_side(s, rule->in, rule->in_logical, rule->in_bridge, rule->in_vlan,
			  rule->in_vlans, &rule->in_session, &rule->in_tunnel);
}

/* The answers on its way in that can keep the sibling out (ft_tc_rx_bit()):
 * the one for its protocol arriving plain, the narrowest, and where an SA
 * could decrypt it -- no tunnel, TCP or UDP -- the ESP one, which only the
 * walk of its own offer would tell. The fast path does not carry the
 * sibling, so a netdev chain anywhere at an ingress hook counts. */
static u8 ft_tc_sibling_rx(const struct cdx_ft_rule *rule)
{
	u8 rx = ft_tc_rx_bit(rule->out_tunnel.present, false, rule->proto, false);

	if (!rule->out_tunnel.present &&
	    (rule->proto == IPPROTO_TCP || rule->proto == IPPROTO_UDP))
		rx |= ft_tc_rx_bit(false, true, rule->proto, false);
	return rx;
}

/* Whether what a sample says of the sibling's devices, @in and @out, keeps it
 * out for certain: the narrowest answer it can meet on the way in, or what a
 * device sends on the way out. */
static bool ft_tc_sibling_kept(const struct cdx_ft_rule *rule, u8 in, u8 out)
{
	return (in & ft_tc_rx_bit(rule->out_tunnel.present, false, rule->proto, false)) ||
	       (out & (FT_TC_TX | FT_TC_NF_TX));
}

/* Whether the entry's sibling is in the hardware for the same generation: the
 * entry holding the key it would take -- its tuple the reverse of this one's
 * translated one, arriving on the port this one leaves by -- is the
 * generation's own. In the transaction, which the key index is under. */
static bool ft_sibling_installed(const struct cdx_ft_entry *entry)
{
	const struct cdx_ft_rule *rule = &entry->rule;
	const struct cdx_ft_rule key = {
		.in = rule->out, .family = rule->family, .proto = rule->proto,
		.src = rule->new_dst, .dst = rule->new_src,
		.sport = rule->new_dport, .dport = rule->new_sport,
	};
	const struct cdx_ft_entry *holder = ft_key_holder(&key);

	return holder && ft_owner_is_handle(holder->owner, ft_nf_handle(entry->owner));
}

/* A direction of @handle's generation just installed as @entry (ft_replace()):
 * the generation's record of a refusal for tc is spent (ft_tc_held) -- by the
 * refused direction's own admission, which needs nothing more, or by its
 * sibling's, after which any later scan finds that sibling installed. A scan
 * run since the refusal, though, could not have found the sibling to retire;
 * so where the refused direction is still not installed and the answer
 * standing lets it in, the generation is retired now, counted as the scan
 * would have, and Linux offers the flow again whole. A refusal after the last
 * scan was judged by the answer standing, which nothing has let go of since. */
static void ft_tc_held_admitted(const struct cdx_ft_entry *entry,
				struct nf_flow_offload_handle *handle)
{
	struct ft_tc_held *held = ft_tc_held_find(handle);
	bool missed;
	u8 in, out;

	if (!held)
		return;
	missed = held->dir != entry->dir && held->scans != ft_tc_scans;
	ft_tc_held_spend(held);
	if (!missed || ft_sibling_installed(entry))
		return;
	rcu_read_lock();
	ft_tc_sibling_sides(ft_tc_now(), &entry->rule, &in, &out);
	rcu_read_unlock();
	if (!ft_tc_sibling_kept(&entry->rule, in, out))
		ft_handle_invalidate(handle, &ft_tc_invalidations);
}

/* Whether an installed direction has to be retired for its sibling to come in
 * once an answer let go of something: a Netfilter generation's, whose sibling
 * nothing but a retirement offers again, is not installed, and saw something
 * that could keep it out go from every device of its path -- an answer it can
 * meet on the way in, what a device sends on the way out -- with nothing there
 * that keeps it out for certain now. The two samples are asked the same
 * questions, so a filter both show is no change, however often answers
 * elsewhere come and go: a police the hardware applies, say, which keeps out
 * only a sibling an SA decrypts, unknown here. A sibling it lets in for all
 * that can be told, but which is in fact refused for something else, or
 * decrypted and kept out still, is offered once more and refused again. */
static bool ft_tc_sibling_let_in(const struct cdx_ft_entry *entry,
				 const struct ft_tc_sample *was, const struct ft_tc_sample *now)
{
	const struct cdx_ft_rule *rule = &entry->rule;
	u8 in_was, out_was, in_now, out_now;

	if (entry->owner->ops != &ft_nf_owner_ops || !ft_owner_valid(entry->owner) ||
	    ft_fast_path(rule->out_tunnel.present, false))
		return false;
	ft_tc_sibling_sides(was, rule, &in_was, &out_was);
	ft_tc_sibling_sides(now, rule, &in_now, &out_now);
	if (!(in_was & ~in_now & ft_tc_sibling_rx(rule)) &&
	    !(out_was & ~out_now & (FT_TC_TX | FT_TC_NF_TX)))
		return false;
	return !ft_tc_sibling_kept(rule, in_now, out_now) && !ft_sibling_installed(entry);
}

/* The sibling scan, after an answer of the tc sample let go of something
 * (ask_flowtable_tc.c): @was is the answer it replaced, @now the one it
 * published. Only the directions through a device whose answer let go of
 * something are asked, found through the device's record (struct ft_dep) --
 * the sibling crosses the very devices its direction does -- and each one
 * whose sibling that let in is retired as a tightened answer's are: the handle
 * marked, so Linux's own flow stops using it, and the retirement worker takes
 * the entry out. Netfilter offers the flow again on its next packet, and both
 * directions are admitted against the new answer. Under the transaction, which
 * holds the records and the key index still; once per answer that let go of
 * something, an operator's tc change. */
void ft_tc_loosened(const struct ft_tc_sample *was, const struct ft_tc_sample *now)
{
	const struct net_device *dev;
	struct ft_dep_link *link;
	struct ft_dep *dep;
	unsigned int i = 0;

	cdx_ft_begin();
	/* A refusal recorded before this is one whose sibling this scan may
	 * not find installed yet (ft_tc_held_admitted()). */
	ft_tc_scans++;
	if (READ_ONCE(ft_stopping))
		goto out;
	while ((dev = ft_tc_let_go(was, now, &i))) {
		dep = ft_dep_find(FT_DEP_DEV, (unsigned long)dev);
		if (!dep)
			continue;
		list_for_each_entry(link, &dep->links, node) {
			if (!ft_tc_sibling_let_in(link->entry, was, now))
				continue;
			ft_tc_held_forget(ft_nf_handle(link->entry->owner));
			ft_owner_invalidate(link->entry->owner, &ft_tc_invalidations);
		}
	}
out:
	cdx_ft_end();
}

static int ft_replace(struct cdx_ft_binding *binding, struct flow_cls_offload *cls)
{
	struct cdx_ft_entry *entry = ft_find(binding, cls->cookie), *holder;
	struct cdx_ft_rule rule;
	u64 ipsec_genid = atomic64_read_acquire(&ft_ipsec_genid);
	union nf_inet_addr next_hop;
	int rc;

	/* A delayed request must never replace a different flow generation
	 * merely because its opaque directional cookie has the same value: an
	 * entry under the cookie whose owner is still valid keeps it. A cookie
	 * is reused only once its flow is freed, though, and a flow is freed
	 * only torn down, which invalidated its handle (patch 142): an entry
	 * of another generation whose owner is retired is dead, its retirement
	 * merely not yet run -- a deletion Linux was told is done, deferred --
	 * and goes now, proven out, rather than refuse the generation that
	 * reused its cookie, which nothing may offer again. A deferred record
	 * naming it holds its handle, so it cannot mistake the new entry for
	 * it. */
	if (entry && !ft_owner_is_handle(entry->owner, cls->nf_handle)) {
		if (ft_owner_valid(entry->owner))
			return ask_refuse(-ESTALE);
		rc = ft_remove(entry);
		if (rc)
			return ask_refuse(rc);
		entry = NULL;
	}
	/* An invalid generation is refused by the parse below. */
	ft_offer_current(cls);
	rc = ft_parse(binding, cls, &rule, &next_hop);
	if (rc == -ESTALE)
		ft_handle_invalidate(cls->nf_handle, &ft_mac_invalidations);
	/* A session its unit no longer runs (ft_session_current()). */
	if (rc == -ENOTCONN)
		ft_handle_invalidate(cls->nf_handle, &ft_link_invalidations);
	if (!rc)
		ft_validated++;
	if (rc || cdx_ft_observing() || atomic_read(&ft_invalid) || ft_stopping || cdx_ft_failed()) {
		/* Four latches and a parse result behind one return. A flow
		 * that parsed cleanly and dies here died for a reason that has
		 * nothing to do with the flow, which is worth distinguishing
		 * from one the decoder refused. */
		ask_dbg(ASK_DBG_DEVICE,
			"replace parse=%d observe=%d invalid=%d stopping=%d failed=%d\n",
			rc, cdx_ft_observing(), atomic_read(&ft_invalid),
			ft_stopping, cdx_ft_failed());
		if (entry)
			ft_remove(entry);
		return ask_refuse(rc ? rc : -EOPNOTSUPP);
	}
	if (entry) {
		if (nf_inet_addr_cmp(&entry->next_hop, &next_hop) &&
		    !memcmp(&entry->rule, &rule, sizeof(rule)))
			return 0;
		rc = ft_remove(entry);
		if (rc)
			return ask_refuse(rc);
	}
	/* One key, one entry. A holder whose owner is retired is on its way
	 * out, its retirement merely not yet run, and goes now, proven out of
	 * the classifier before this one goes in: above all the previous
	 * generation of this connection, which Linux's teardown invalidated
	 * before the conntrack could pass to this one (patch 142), and whose
	 * deletion -- the next GC pass, the delete workqueue, a deferred
	 * deletion's retirement run -- would otherwise keep this direction in
	 * software until it landed. A holder whose owner still wants the key
	 * keeps it: a translated session, another connection on the tuple
	 * Linux has not torn down yet, or this generation under another
	 * cookie. That is also what keeps a late offer of a generation from
	 * taking its successor's key -- the late one is invalid, and the parse
	 * above has refused it. A Netfilter offer and a translated one meet a
	 * holder the same way (ft_xlat_keys_free()). */
	holder = ft_key_holder(&rule);
	if (holder) {
		if (ft_owner_valid(holder->owner))
			return ask_refuse(-EEXIST);
		rc = ft_remove(holder);
		if (rc)
			return ask_refuse(rc);
	}
	if (ft_count >= CDX_FT_MAX_ENTRIES)
		return ask_refuse(-ENOSPC);
	if (ft_fault(1))
		return ask_refuse(-ENOMEM);
	/* The backend admits nothing while a retirement is unproven, and one
	 * whose barrier is merely owed is that until it is asked for. */
	if (ft_settle())
		return ask_refuse(-EAGAIN);
	entry = ft_entry_alloc(&rule, &next_hop, cls->cookie, cls->nf_dir);
	if (!entry)
		return ask_refuse(-ENOMEM);
	entry->binding = binding;
	ft_nf_owner_hold(entry, cls->nf_handle);
	rc = ft_install(entry, &binding->entries);
	if (rc) {
		/* Only the key's bucket refuses this way; the table's capacity
		 * refused above. */
		if (rc == -ENOSPC)
			ft_full_note(cls->nf_handle, cls->nf_dir);
		return ask_refuse(rc);
	}
	/* An SA may expire before this entry joins the dependency watch. */
	if (ipsec_genid != atomic64_read_acquire(&ft_ipsec_genid))
		ft_handle_invalidate(cls->nf_handle, &ft_ipsec_invalidations);
	/* IPv6 commits routes from softirq without RTNL, so a change between
	 * the validation above and publication here reaches neither: the entry
	 * was not yet watched, and RTNL did not exclude it. Recheck once the
	 * notifier can see this entry; an invalid handle -- the one its owner
	 * wraps -- then retires it below through the same path as a change
	 * observed during insertion. */
	ft_offer_current(cls);
	if (ft_fault(3) || !ft_install_current(entry)) {
		ft_remove(entry);
		return -EIO;
	}
	/* Watched, and current after it: from here a policy change retires
	 * this generation only if it can select one of its directions, and
	 * Linux leaves the rest to the walk rather than retiring the flow on a
	 * generation that any policy anywhere moves on. */
	nf_flow_offload_handle_watch(cls->nf_handle);
	/* A sibling refused for tc before a scan that could not find this
	 * direction yet. */
	ft_tc_held_admitted(entry, cls->nf_handle);
	return 0;
}

/* What the hardware's byte counter includes and Netfilter's does not.
 *
 * A classifier hit counts the frame as it arrived: Ethernet header, every tag
 * above it, and a PPPoE session header, padded to the medium's minimum and
 * without the FCS. Netfilter counts skb->len where it forwards, which is after
 * nf_flow_encap_pop() has removed exactly that stack. Reporting a hardware
 * delta into conntrack accounting without this subtraction adds a constant to
 * every frame of every flow.
 *
 * Ingress framing only: an egress tag or session is pushed after the hit was
 * counted, and the reverse direction is a hardware entry of its own.
 *
 * Padding is not recoverable and is not corrected for. It is invisible in a
 * total, so a flow whose frames fall below the sixty-byte minimum still reads
 * high by what was padded -- at most ten bytes on the frames that carry the
 * least. Frames punted to Linux have also been counted here and counted again
 * by the slow path that handled them; that is bounded by exception traffic,
 * which is zero on a healthy flow. Both residuals are documented in
 * docs/flowtable/architecture.md rather than silently absorbed.
 */
static unsigned int ft_l2_overhead(const struct cdx_ft_rule *rule)
{
	/* The post-SEC hit sees the decrypted packet with only Ethernet and
	 * the internal identity VLAN. Ingress encapsulation was removed on
	 * the way to SEC; do not charge it or the shim to conntrack. */
	if (rule->in_sa_handle)
		return ETH_HLEN + VLAN_HLEN;
	/* An ingress tunnel's outer header is stripped before the inner packet
	 * is what Netfilter would count, so it is framing here too, one layer
	 * up. A peer that adds an encapsulation-limit option to its IPv6 outer
	 * header sends eight bytes more than this, which is not recoverable
	 * per frame and is documented rather than guessed at. */
	return ETH_HLEN + rule->in_vlans * VLAN_HLEN +
	       (rule->in_session.present ? PPPOE_SES_HLEN : 0) +
	       (rule->in_tunnel.present ? rule->in_tunnel.header_size : 0);
}

/* Recheck admission conditions with no device notification on every offer
 * and stats pass. Needs no RTNL: the entry holds its devices and hook lookup
 * uses RCU. Retiring the generation also prevents its sibling keeping it alive. */
static bool ft_entry_bounded(struct cdx_ft_entry *entry)
{
	if (ft_bridge_egress_filtered(&entry->rule)) {
		ft_owner_invalidate(entry->owner, &ft_admission_invalidations);
		return false;
	}
	/* A VRF that came to be after its admission -- one registered while
	 * the direction was on its way to the table, past the walk the
	 * registration asked for (ft_changes_cover()) -- or a receive handler
	 * on its tunnel's outer path, linked after the walk its upper's link
	 * asked for (ft_netdev_event()), or registered with no upper linked. */
	if (ft_tunnel_vrf_held(&entry->rule) || ft_tunnel_rx_handled(&entry->rule)) {
		ft_owner_invalidate(entry->owner, &ft_link_invalidations);
		return false;
	}
	if (!ft_egress_mtu_current(&entry->rule)) {
		ft_owner_invalidate(entry->owner, &ft_mtu_invalidations);
		return false;
	}
	/* tc that came to run in software on its path after the sample it was
	 * admitted by, which the sample's worker retires too, unless the entry
	 * was published after the worker looked (ask_flowtable_tc.c). */
	if (ft_rule_tc_soft(&entry->rule)) {
		ft_owner_invalidate(entry->owner, &ft_tc_invalidations);
		return false;
	}
	/* A rule at output or postrouting that came to act on the outer
	 * packets its tunnel inserts, which the hardware sends past both, or
	 * at prerouting or input on those it strips, which the hardware takes
	 * in past both -- or, for an insert, on those its tunnel's strip takes
	 * in, which nothing would offer again while the insert stands
	 * (ft_parse()); a commit under every walk of the question keeps it for
	 * this pass. */
	if (!ft_tunnel_outer_clear(&entry->rule.out_tunnel, true) ||
	    !ft_tunnel_received_clear(&entry->rule.in_tunnel, true) ||
	    !ft_tunnel_received_clear(&entry->rule.out_tunnel, true)) {
		ft_owner_invalidate(entry->owner, &ft_outer_invalidations);
		return false;
	}
	return true;
}

/* What the direction has counted since it was last reported, from a sample of
 * its counters, restated in the units Netfilter counts in. A read delivers it
 * and then commits the sample with ft_reported(); a delivery that fails
 * leaves it all to the next. 64-bit counters cannot wrap during this PoC's
 * lifetime. A backwards sample means hardware state was reset or could not be
 * read reliably; never turn it into an enormous unsigned delta or activity
 * refresh. */
static int ft_delta_read(const struct cdx_ft_entry *entry,
			 const struct cdx_ft_counters *now, struct ft_delta *delta)
{
	u64 packets, bytes;

	if (now->packets < entry->reported.packets || now->bytes < entry->reported.bytes) {
		ft_errors++;
		ft_invalidate();
		return -EIO;
	}
	packets = now->packets - entry->reported.packets;
	bytes = now->bytes - entry->reported.bytes;
	/* Restate the delta in the units Netfilter counts in. Saturate rather
	 * than wrap: a delta that cannot carry its own framing describes frames
	 * this adapter cannot account for, and zero is the honest answer. */
	bytes -= min_t(u64, bytes, packets * ft_l2_overhead(&entry->rule));
	delta->packets = packets;
	delta->bytes = bytes;
	/* Firmware uses the same 32-bit jiffies counter as CDX. Expand relative
	 * to the current kernel clock; admitted idle durations are below 2^31. */
	delta->lastused = jiffies - (u32)((u32)jiffies - now->lastused);
	return 0;
}

/* The sample a delivered delta was read from is what the next is read against. */
static void ft_reported(struct cdx_ft_entry *entry, const struct cdx_ft_counters *now)
{
	entry->reported = *now;
}

/* Into the reply to a counter read. These are classifier hits,
 * so a frame punted after its hit has been counted here and counted again by
 * the path that handled it. Linux uses lastused for ageing; proc exposes the
 * raw hardware counters for diagnostics, separately from what is reported
 * into accounting. */
static void ft_delta_report(struct flow_cls_offload *cls, const struct ft_delta *delta)
{
	flow_stats_update(&cls->stats, delta->bytes, delta->packets, 0, delta->lastused,
			  FLOW_ACTION_HW_STATS_DELAYED);
}

static int ft_stats(struct cdx_ft_entry *entry, struct flow_cls_offload *cls)
{
	struct cdx_ft_counters now;
	struct ft_delta delta;
	int rc;

	if (!ft_owner_valid(entry->owner)) {
		ft_neigh_invalidate(entry);
		return -EOPNOTSUPP;
	}
	if (!ft_entry_bounded(entry))
		return -EOPNOTSUPP;
	cdx_ft_stats(entry->hw, &now);
	rc = ft_delta_read(entry, &now, &delta);
	if (rc)
		return rc;
	if (!ft_neigh_used(entry, delta.packets != 0))
		return -EOPNOTSUPP;
	if (delta.packets) {
		ft_tunnel_outer_used(&entry->rule.out_tunnel);
		ft_tunnel_outer_used(&entry->rule.in_tunnel);
	}
	ft_delta_report(cls, &delta);
	ft_reported(entry, &now);
	return 0;
}

/* Every entry's counters go to Linux once a pass, and a pass runs every
 * stats_ms while any entry exists. Netfilter otherwise asks for each flow's on
 * its own, once a tenth of the flow's timeout has run down -- every three or
 * four seconds at the default thirty, so conntrack, and whatever reads it, sees
 * a flow's traffic in bursts -- and each of those requests is a work item that
 * takes this transaction: 14,500 a second for a full table, which kept 47% of
 * the four CPUs busy on the KASAN image. A pass reads the same counters under
 * one hold per FT_STATS_BATCH entries and says when each flow was last used,
 * which keeps Netfilter from asking at all (nf_flow_offload_handle_used()):
 * every flow each second, for 23%, and new flows admitted as fast. Netfilter trusts a report for half the
 * flow's timeout, so a longer stats_ms, up to that, spends less for coarser
 * counts; zero leaves it to Netfilter's requests, which costs more. A flow
 * whose passes stop is asked again with half its timeout left. */
#define FT_STATS_BATCH 256U
static unsigned int ft_stats_ms = 1000;
u64 ft_stats_passes, ft_stats_requests;
u32 ft_stats_pass;
static void ft_stats_workfn(struct work_struct *work);
DECLARE_DELAYED_WORK(ft_stats_work, ft_stats_workfn);

/* How often a pass runs while translated directions are installed and stats_ms
 * is zero: Netfilter asks for none of their counters, so a pass is the only
 * thing that tells their translator they are in use (ask_xlat.h, `used'). */
#define FT_STATS_XLAT_MS 1000U

/* The period passes run at: stats_ms, or, with that zero, the translated
 * directions' own while any is installed. */
static unsigned int ft_stats_period_ms(void)
{
	unsigned int ms = READ_ONCE(ft_stats_ms);

	return ms ?: (READ_ONCE(ft_xlat_count) ? FT_STATS_XLAT_MS : 0);
}

/* A pass, a period from now, unless one is already queued: from each install,
 * and from a change of stats_ms. Unload disables the work, so nothing queued
 * from here outlives the module. On cdx's control queue: the pass is what
 * retires a direction a new rule or a moved MTU no longer admits, within
 * stats_ms only while it keeps its pace, which on the shared queues a
 * saturating download did not let it (A504; cdx_ctl_wq). */
void ft_stats_kick(void)
{
	unsigned int ms = ft_stats_period_ms();

	if (ms && !READ_ONCE(ft_stopping))
		queue_delayed_work(cdx_ctl_wq, &ft_stats_work, msecs_to_jiffies(ms));
}

/* The shortest period a pass may be asked for: a full table's pass takes a
 * large part of a second on the KASAN image, and passes back to back would
 * keep the transaction to themselves. */
#define FT_STATS_MS_MIN 100U

/* A value given at load is read before initialization, which the first
 * install then starts the passes after. A new period applies from now, a
 * pass already queued for the old one included; zero stops that pass. */
static int ft_stats_ms_set(const char *val, const struct kernel_param *kp)
{
	unsigned int ms;
	int rc = kstrtouint(val, 0, &ms);

	if (rc)
		return rc;
	if (ms && ms < FT_STATS_MS_MIN)
		return -EINVAL;
	WRITE_ONCE(*(unsigned int *)kp->arg, ms);
	/* Zero still leaves the translated directions' own period, while any is
	 * installed. */
	ms = ft_stats_period_ms();
	if (!ms)
		cancel_delayed_work(&ft_stats_work);
	else if (READ_ONCE(ft_ready) && !READ_ONCE(ft_stopping))
		mod_delayed_work(cdx_ctl_wq, &ft_stats_work, msecs_to_jiffies(ms));
	return 0;
}

static const struct kernel_param_ops ft_stats_ms_ops = {
	.set = ft_stats_ms_set,
	.get = param_get_uint,
};
module_param_cb(stats_ms, &ft_stats_ms_ops, &ft_stats_ms, 0644);
MODULE_PARM_DESC(stats_ms, "How often every offloaded flow's counters reach conntrack (ms, 100 or more, up to half the flowtable timeout); 0 leaves it to Netfilter's per-flow requests, which cost more, except while translated sessions are installed, which a pass every second keeps alive");

/* One entry's part of a pass: what it counted since its last report and when
 * it was last used, through its owner, as a counter read's reply carries
 * them (ft_stats()). A direction ft_stats() would refuse to answer for is
 * left to Netfilter: its collector retires a flow whose handle is invalid
 * within a second, and one that goes unreported is asked for again. A
 * translated direction's owner takes the same pair in place of Netfilter's,
 * and tells its translator the session is in use (ask_flowtable_xlat.c); what
 * the pass refuses for one, its owner's invalidation retires. */
static void ft_stats_report(struct cdx_ft_entry *entry)
{
	struct cdx_ft_counters now;
	struct ft_delta delta;

	if (!ft_owner_valid(entry->owner) || !ft_entry_bounded(entry))
		return;
	cdx_ft_stats(entry->hw, &now);
	if (ft_delta_read(entry, &now, &delta) || !ft_neigh_used(entry, delta.packets != 0))
		return;
	/* The tunnel's outer conntrack entry sees none of these packets, the
	 * strip's or the insert's: a one-way download, its insert idle, has
	 * to keep it as well, or the idle insert's recheck finds it gone. */
	if (delta.packets) {
		ft_tunnel_outer_used(&entry->rule.out_tunnel);
		ft_tunnel_outer_used(&entry->rule.in_tunnel);
	}
	ft_owner_account(entry->owner, entry->dir, delta.packets, delta.bytes,
			 delta.lastused);
	ft_owner_used(entry->owner, delta.lastused);
	ft_reported(entry, &now);
}

/* A pass, in batches under the transaction with others let in between. Each
 * entry reported is stamped and moved to the tail, so a batch starts where
 * the last one stopped, whatever came and went meanwhile, and the pass ends
 * at the first entry it has stamped; one installed during it waits for the
 * next. The next pass is due stats_ms after this one began, not after it
 * ended: a pass over a full table takes a large part of a second on the KASAN
 * image, and counted from its end the passes would come every two. One that
 * overran is followed at once, its batches still letting others in. */
static void ft_stats_workfn(struct work_struct *work)
{
	unsigned long began = jiffies, period;
	struct cdx_ft_entry *entry;
	unsigned int done;
	bool more, left;

	ft_stats_pass++;
	do {
		done = 0;
		more = false;
		cdx_ft_begin();
		if (READ_ONCE(ft_stopping)) {
			cdx_ft_end();
			return;
		}
		while (!list_empty(&ft_entries)) {
			entry = list_first_entry(&ft_entries, struct cdx_ft_entry, list);
			if (entry->pass == ft_stats_pass)
				break;
			entry->pass = ft_stats_pass;
			list_move_tail(&entry->list, &ft_entries);
			ft_stats_report(entry);
			if (++done == FT_STATS_BATCH) {
				more = true;
				break;
			}
		}
		left = !list_empty(&ft_entries);
		if (!more)
			ft_stats_passes++;
		cdx_ft_end();
		if (more)
			cdx_ft_let_waiters();
	} while (more);
	period = msecs_to_jiffies(ft_stats_period_ms());
	if (left && period && !READ_ONCE(ft_stopping))
		queue_delayed_work(cdx_ctl_wq, &ft_stats_work,
				   time_after(began + period, jiffies) ? began + period - jiffies : 0);
}

/* Native flowtable work visits all bound devices for each direction, and only
 * the direction's ingress can own anything of it. Netfilter names that ingress
 * for every command -- the device a REPLACE rule's meta key matches, which
 * ft_parse() still checks -- so the others are told apart without a lookup:
 * before RTNL, before the transaction, and before a transient failure could be
 * attributed to the shared generation. The binding's device and its ifindex
 * are fixed while it is bound: a namespace move unbinds the device first. */
static bool ft_request_owned(const struct cdx_ft_binding *binding,
			     const struct flow_cls_offload *cls)
{
	return cls->nf_ingress_ifindex == binding->dev->ifindex;
}


/* Whether an offer names a direction this generation already has in hardware,
 * with no global latch pending. Such an offer is answered without RTNL and
 * without a new walk, because nothing it describes can have changed without
 * something else retiring the entry first. Its rule comes from the flow's tuple,
 * destinations, session and tunnel records and MTU, all fixed for the
 * generation; what those resolve through -- routes, neighbours, a device's MTU,
 * address, link and uppers, bridge forwarding state, tunnel parameters, egress
 * queues, SAs -- retires the generation through its own event, as it has to for
 * a fully offloaded flow, which is never offered again at all. The conntrack
 * mark and a police filter are sampled once, at admission, which is all a fully
 * offloaded flow ever gets of them either. The routes ft_replace() checks
 * ahead of any parse still apply, through ft_offer_routes_current(), as do the
 * admission conditions no event reports, through ft_entry_bounded(). The
 * policy generation does not: the offer carries the flow's creation one, and
 * the watch the entry joined at publication answers for policy instead. */
static bool ft_offer_installed(const struct cdx_ft_entry *entry,
			       const struct flow_cls_offload *cls)
{
	return entry && ft_owner_is_handle(entry->owner, cls->nf_handle) &&
	       nf_flow_offload_handle_valid(cls->nf_handle) && !cdx_ft_observing() &&
	       !atomic_read(&ft_invalid) && !ft_stopping && !cdx_ft_failed();
}

static bool ft_admission_fault(const struct flow_cls_offload *cls)
{
#ifdef CDX_DEBUG_FLOWTABLE
	struct cdx_ft_entry *entry;

	if (READ_ONCE(ft_fail_stage) != 4)
		return false;
	list_for_each_entry(entry, &ft_entries, list)
		if (ft_owner_is_handle(entry->owner, cls->nf_handle) &&
		    entry->cookie != cls->cookie)
			return ft_fault(4);
#endif
	return false;
}

static int ft_rule_callback(enum tc_setup_type type, void *data, void *priv)
{
	struct cdx_ft_binding *binding = priv;
	struct flow_cls_offload *cls = data;
	struct cdx_ft_entry *entry;
	int rc;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;
	/* Offers, counter reads and deletions each visit every bound port. The
	 * other ports' visits are not refusals, so they are neither counted nor
	 * allowed near RTNL -- nor near the transaction: they are at least half
	 * of a mass readmission's offers (A139) and of the counter reads Linux
	 * makes of every offloaded flow, and each would otherwise wait its turn
	 * only to find nothing (A351). A deletion of nothing marks and records
	 * nothing. Each is answered as finding nothing always was.
	 *
	 * So is every command about a flow with no handle. A table caches
	 * such flows before its first live binding -- one made while another
	 * table's binding exists may find it populated -- and nothing names
	 * them: admission refuses an offer without a valid handle
	 * (ft_parse()), so no entry holds a missing one. A deletion that
	 * found the transaction held would otherwise record the handle it
	 * does not have. Netfilter retires these flows itself once the table
	 * has a live binding, and their next packets come back with one. */
	if (!ft_request_owned(binding, cls) || !cls->nf_handle)
		return cls->command == FLOW_CLS_DESTROY ? 0 :
		       cls->command == FLOW_CLS_STATS ? -ENOENT : -EOPNOTSUPP;
	/* Linux deletes one flow per work item, from an unbound workqueue
	 * that runs up to 256 of them at once, and a route change or a
	 * conntrack flush queues one for every flow. Each waiting for the
	 * transaction put hundreds of workers to sleep behind whatever held
	 * it (A327). A deletion that finds it held retires the generation
	 * instead, as a dependency change does: the handle is marked -- by
	 * Linux's teardown already, unless the flow is only closing -- and the
	 * retirement worker takes the entry out in its next batch. A new
	 * generation offered meanwhile under its cookie or for its key is
	 * never taken for it, and takes it out first (ft_replace()). The entry
	 * forwards until either, as it did while a deletion waited here for
	 * the transaction; what changes is only that Linux, told the deletion
	 * is done, may release its flow first -- the entry's handle keeps the
	 * conntrack, so the batch still reports what the entry counted -- and a
	 * new connection on the same tuple meets the old entry until then, for
	 * no longer than the wait was, its packets counted to the old conntrack
	 * meanwhile. */
	if (cls->command == FLOW_CLS_DESTROY && !cdx_ft_trybegin()) {
		ft_destroy_defer(binding, cls);
		return 0;
	}
	if (cls->command != FLOW_CLS_DESTROY)
		cdx_ft_begin();
	entry = ft_find(binding, cls->cookie);
	if (entry && !ft_owner_is_handle(entry->owner, cls->nf_handle))
		entry = NULL;
	switch (cls->command) {
	case FLOW_CLS_REPLACE:
		/* Linux re-offers a flow while software forwards any part of
		 * it, installed half included, so the offers that cannot change
		 * anything are answered first, without RTNL: a direction already
		 * installed, one whose MTU bound is certain to refuse it, one tc
		 * running in software on a device it names keeps out, one a
		 * full table would refuse, and one its key's full bucket refused
		 * that has had no key leave it since.
		 *
		 * Never wait for RTNL here: device teardown under RTNL may be
		 * flushing this workqueue. An offer that cannot take it retires
		 * nothing while software will offer the direction again -- it
		 * stays on the software path until the next offer, and whatever
		 * is already installed stays installed. Where nothing will (see
		 * ft_software_reoffers()) an installed direction would keep the
		 * generation alive from hardware alone; retire it, so that
		 * fresh traffic retries both directions after native GC. */
		if (ft_offer_installed(entry, cls)) {
			rc = ft_offer_routes_current(cls) && ft_entry_bounded(entry) ?
			     0 : ask_refuse(-EOPNOTSUPP);
		} else if (!entry && ft_mtu_refused(cls, binding->dev)) {
			rc = ask_refuse(-EOPNOTSUPP);
		} else if (!entry && ft_tc_offer_refused(cls, binding->dev)) {
			/* tc runs in software on a device the offer names: a
			 * refusal, as one on the MTU bound is, never busy, and
			 * retiring nothing. Where nothing but a retirement
			 * offers the direction again, its sibling is retired
			 * once the tc goes (ft_tc_loosened()), or at its own
			 * admission if that comes after the scan
			 * (ft_tc_held_admitted()). */
			ft_tc_refused++;
			if (!ft_software_reoffers(cls))
				ft_tc_held_note(cls->nf_handle, cls->nf_dir);
			rc = ask_refuse(-EOPNOTSUPP);
		} else if (!entry && ft_count >= CDX_FT_MAX_ENTRIES &&
			   ft_software_reoffers(cls)) {
			/* A full table refuses whatever the walk finds, and a
			 * direction software keeps offering would otherwise take
			 * RTNL and walk its path every second until a slot frees.
			 * One nothing offers again goes on to admission, where a
			 * key its torn-down previous generation still holds is
			 * taken back first, freeing the slot it takes, and one a
			 * live generation holds retires it before capacity
			 * refuses it. */
			rc = ask_refuse(-ENOSPC);
		} else if (!entry && ft_software_reoffers(cls) && ft_full_held(cls)) {
			/* Its key's bucket was full and has lost no key since:
			 * refused again as it was then, without RTNL or the
			 * walk (ft_full_note()) -- while its borrowed routes are
			 * current, as an installed direction is held to them.
			 * Once they are not, the generation is retired, and the
			 * offer refused here as an installed direction's is:
			 * admission would only take RTNL for ft_parse() to
			 * refuse the retired handle. What only the walk finds,
			 * such as a PPPoE redial that keeps the unit's routes
			 * (ft_session_current()), waits for the hold to run
			 * out, FT_FULL_HOLD at most. */
			rc = ft_offer_routes_current(cls) ? ask_refuse(-ENOSPC) :
			     ask_refuse(-EOPNOTSUPP);
		} else if (binding->parked) {
			/* Declined without touching the flow: its handle stays
			 * valid, so Netfilter offers it again -- on its next
			 * refresh, or, while an XFRM policy keeps the software fast
			 * path out of use, once it expires and is added afresh --
			 * and once ft_rearm() has made this binding live that offer
			 * is admitted with no reload. */
			rc = -EOPNOTSUPP;
		} else if (ft_admission_fault(cls) || !ft_tc_known() ||
			   cdx_ft_admission_begin()) {
			/* No tc sample yet, the first binding a moment old, is
			 * as busy as a lost RTNL trylock: nothing is known that
			 * could admit the direction or refuse it, and a few
			 * milliseconds will tell (ask_flowtable_tc.c). */
			ft_busy++;
			if (!ft_software_reoffers(cls) && !cdx_ft_observing() && !ft_stopping &&
			    !atomic_read(&ft_invalid) && !cdx_ft_failed())
				ft_handle_invalidate(cls->nf_handle, &ft_admission_invalidations);
			rc = -EAGAIN;
		} else {
			rc = ft_replace(binding, cls);
			/* Two more refusals can clear by themselves, and each is
			 * retried by retiring only this generation, so native GC
			 * permits a fresh admission.
			 *
			 * An allocation failure always: memory pressure is when
			 * a retry is least likely to succeed a second later, and
			 * where nothing offers the direction again its installed
			 * sibling would otherwise hold the generation from
			 * hardware alone.
			 *
			 * A hardware key a live generation still holds, where
			 * nothing offers the direction again: one Linux has not
			 * torn down yet -- another connection on the tuple whose
			 * conntrack is dying, say -- which the GC tears down, and
			 * queues its removal, within a pass. One Linux tore down
			 * never refuses: its key goes to this offer
			 * (ft_replace()). Where software re-offers the direction,
			 * its next offer suffices.
			 *
			 * Capacity is not retried this way: the readmission would
			 * compete for the same full table, and the direction that
			 * holds a slot is worth more than a flow churning in and
			 * out of it. Nor is a neighbour this adapter cannot use.
			 * For a routed direction Linux builds neither direction's
			 * rule unless that neighbour is valid, so what reaches
			 * here is a change racing the offer or a state this
			 * adapter never accepts, and retiring on the latter would
			 * readmit forever. A tunnel's egress is the exception:
			 * Linux resolves only the tunnel device's own NOARP
			 * neighbour, and the outer next hop this adapter checks
			 * may still be resolving. That refusal waits for the next
			 * offer, which software makes unless a policy is
			 * configured; an outer neighbour that resolved to another
			 * address than the walk recorded has already retired the
			 * generation in the parse. */
			if (rc == -ENOMEM || (rc == -EEXIST && !ft_software_reoffers(cls)))
				ft_handle_invalidate(cls->nf_handle, &ft_admission_invalidations);
			cdx_ft_admission_end();
		}
		if (rc)
			ft_rejects++;
		break;
	case FLOW_CLS_DESTROY:
		/* Linux deletes one flow per callback, and one route change can
		 * delete the whole table: the deletions queued behind each other
		 * share a barrier, at most FT_SETTLE_BOUND unlinks to one, and
		 * the last of a burst leaves it to ft_settle_work -- unless an
		 * unload, which set ft_stopping under this transaction, may
		 * already have cancelled that work for good. A deletion that
		 * settles holds the transaction for the round trip, and the
		 * others of the burst find it held. The unlink reports what the
		 * direction counted since its last report; a generation this
		 * adapter retired first reported its own as it went. */
		rc = entry ? ft_unlink(entry) : 0;
		/* Torn down: nothing is admitted for it again. */
		ft_tc_held_forget(cls->nf_handle);
		ft_full_forget(cls->nf_handle);
		if (cdx_ft_owed() >= FT_SETTLE_BOUND || ft_stopping)
			ft_settle();
		else if (cdx_ft_owed())
			queue_work(cdx_ctl_wq, &ft_settle_work);
		break;
	case FLOW_CLS_STATS:
		ft_stats_requests++;
		rc = entry ? ft_stats(entry, cls) : -ENOENT;
		break;
	default:
		rc = -EOPNOTSUPP;
	}
	cdx_ft_end();
	return rc;
}

/* Whether the worker has finished a pass covering every event counted so
 * far, not merely the one that took the latch. */
bool ft_invalid_complete(void)
{
	return ft_invalid_done && ft_done_seq == atomic_read(&ft_invalid_seq);
}

/* Everything an invalidation leaves behind is gone, except perhaps a deletion
 * the hardware has not proven yet: every binding that was live when it was
 * raised has lost its callback, and the worker has finished both hardware
 * retirement and Linux flow cleanup, for every event raised since as well. A
 * parked binding is not one of those -- it was made after the latch and owns
 * no entries. Completion is published as the worker's last action under the
 * backend transaction, so an old worker cannot change a newly admitted table.
 * Never reset the fatal latch or error history.
 */
static bool ft_drained(void)
{
	cdx_ft_assert_held();
	return ft_ready && !ft_stopping && !cdx_ft_failed() &&
		atomic_read(&ft_invalid) && ft_invalid_complete() &&
		ft_bound == ft_parked && !ft_count && !ft_neighbour_refs && !ft_handle_refs;
}

bool ft_can_rearm(void)
{
	return ft_drained() && !cdx_ft_pending();
}

/* Make every parked binding live again, once the invalidation they were parked
 * behind has drained.
 *
 * A consumer that reloads atomically binds its new table while the old one is
 * still bound, so the bind that would once have rearmed admission always finds
 * a live binding in the way. The bind path parks it instead, and this is
 * where it comes back. Each event that can complete the drain calls this under
 * the backend transaction -- the release of the last live binding, the worker
 * publishing completion, and a parking bind itself, which is how the first
 * bind after a full detach still rearms at once -- so admission reopens in the
 * same transaction as the event that allowed it. The parked tables' flows are
 * offered again by their next refresh and enter hardware with no reload.
 *
 * The one condition no adapter event completes is a deletion the hardware has
 * not proven, including one CDX parked for a path of its own. While every
 * binding is parked nothing else retries that barrier, so this does, and comes
 * back every second until it succeeds.
 *
 * A translation client with no flowtable bound at all waits on the latch with
 * no binding to park: its sessions are admitted under the latch's rules, and
 * the worker's pass retires them like any other entry. So the same drain
 * rearms it, and the client's own registration asks too. Without a client the
 * latch stays as it always has, until the next bind (the lazy latch
 * docs/flowtable/procfs.md describes).
 */
void ft_rearm(void)
{
	struct cdx_ft_binding *binding;
	bool unbound;

	cdx_ft_assert_held();
	unbound = !ft_bound && READ_ONCE(ft_xlat_active);
	if ((!ft_parked && !unbound) || !ft_drained())
		return;
	if (cdx_ft_pending()) {
		cdx_ft_recover();
		if (cdx_ft_pending()) {
			queue_delayed_work(cdx_ctl_wq, &ft_rearm_work, HZ);
			return;
		}
	}
	/* Notifiers count events without the transaction. Clear the latch
	 * first and look at the count after: an event counted in between keeps
	 * the latch and the bindings parked for the pass it has queued. */
	atomic_set(&ft_invalid, 0);
	smp_mb();
	if (ft_done_seq != atomic_read(&ft_invalid_seq)) {
		atomic_set(&ft_invalid, 1);
		return;
	}
	list_for_each_entry(binding, &ft_bindings, list)
		binding->parked = false;
	/* And one refused while they were parked. */
	ft_l2_refusals_reset();
	if (ft_parked)
		pr_info("cdx flowtable: admission rearmed for %u parked binding%s\n",
			ft_parked, ft_parked == 1 ? "" : "s");
	else
		pr_info("cdx flowtable: admission rearmed for translated sessions\n");
	WRITE_ONCE(ft_parked, 0);
	ft_invalid_done = false;
	ft_rearms++;
}

static void ft_rearm_workfn(struct work_struct *work)
{
	cdx_ft_begin();
	ft_rearm();
	cdx_ft_end();
}

/* At most FT_RETIRE_BATCH of the entries on one owner's list -- a binding's
 * own, or the translated directions' -- taken from that list rather than
 * found by walking everyone's, and settled as ft_retire_batch() settles. True
 * while it has more. */
bool ft_retire_list(struct list_head *entries)
{
	unsigned int n;

	cdx_ft_assert_held();
	for (n = 0; n < FT_RETIRE_BATCH && !list_empty(entries); n++)
		ft_unlink(list_first_entry(entries, struct cdx_ft_entry, binding_node));
	if (list_empty(entries) || cdx_ft_owed() >= FT_SETTLE_BOUND)
		ft_settle();
	return !list_empty(entries);
}

static bool ft_retire_bound(struct cdx_ft_binding *binding)
{
	return ft_retire_list(&binding->entries);
}

/* Every deletion left unproven, proven: a barrier completes, or -- after one
 * that may have left its key linked -- no port walks the tables any more, as
 * the backend requires of an -EIO. Unload, a load unwinding its own failure,
 * and a translation client unregistering owe this before what the entries
 * named is let go, and none can count on the invalidation worker for it:
 * ft_invalidate() does nothing once ft_stopping is set, nor without a binding
 * or a client. It cannot fail, so it waits, releasing the transaction between
 * attempts so configuration and other kernel work can progress. A latch stays
 * in CDX: a later load is refused until CDX has restarted the datapath. Called
 * without the transaction. */
void ft_hw_settle(void)
{
	int rc;

	for (;;) {
		cdx_ft_begin();
		rc = cdx_ft_recover();
		cdx_ft_end();
		if (!rc)
			return;
		pr_warn_ratelimited("ask_flowtable: waiting for safe hardware retirement before releasing CDX\n");
		msleep(1000);
	}
}

void ft_release(void *priv)
{
	struct cdx_ft_binding *binding = priv;

	cdx_ft_begin();
	/* Counted here rather than at unbind, because this is the one place
	 * every route away from a binding passes: unbind, a device's indirect
	 * cleanup, and the unload drain. */
	if (binding->passive) {
		ft_passive--;
		cdx_ft_end();
		kfree(binding);
		return;
	}
	/* A batch at a time, letting the transaction go between batches. No
	 * callback reaches this binding any more -- Netfilter has taken it off
	 * the block -- so the entries left are only fewer when it comes back;
	 * anything else retiring some of them meanwhile is no matter. Each
	 * reports what it counted as it goes: for a deleted table that is
	 * every direction still in the hardware, as nothing deleted them first. */
	while (ft_retire_bound(binding)) {
		cdx_ft_end();
		cond_resched();
		cdx_ft_begin();
	}
	spin_lock_bh(&ft_watch_lock);
	list_del(&binding->list);
	ft_bound--;
	spin_unlock_bh(&ft_watch_lock);
	/* A bridged pair needs both its ports bound. */
	ft_l2_dev_changed(binding->dev);
	/* A live binding going may be the last one a parked binding waits
	 * for: this is the commit of an atomic reload, releasing the table it
	 * replaced. */
	if (binding->parked)
		WRITE_ONCE(ft_parked, ft_parked - 1);
	else
		ft_rearm();
	cdx_ft_end();
	dev_put(binding->dev);
	kfree(binding);
}

/* A device the classifier cannot program, bound anyway.
 *
 * Netfilter registers an offload flowtable only if every listed device accepts
 * its block: one refusal fails the whole table, and fw4 then falls back to
 * software offload for every port. The list it hands over is the physical
 * lowers of the zone devices, so on a gateway with Wi-Fi in the LAN bridge a
 * VAP is always on it. Refusing the VAP therefore cost the wired ports their
 * hardware path -- the opposite of what the refusal was written to protect.
 *
 * So a device that is not a DPAA port is bound with this callback instead,
 * which declines every request. Netfilter counts a declined direction as "not
 * offloaded" and leaves it on the software fast path, which is exactly where a
 * Wi-Fi ingress belongs; the DPAA ports in the same table keep their hardware
 * path. Nothing is allocated for the device beyond a binding marked passive,
 * which is what ft_release() and the unload drain need to find its table.
 * The bind path binds a DPAA port the same way when the hardware cannot take
 * it for the rest of the boot, and says why there.
 */
static int ft_passive_callback(enum tc_setup_type type, void *data, void *priv)
{
	return -EOPNOTSUPP;
}

/* Bind dev with ft_passive_callback. why names the reason in the log, which is
 * the only place a consumer whose table committed can learn that one of its
 * ports stays in software. */
static int ft_bind_passive(struct net_device *dev, struct flow_block_offload *bo,
			   struct nf_flowtable *flowtable, bool indirect, struct Qdisc *sch,
			   void (*cleanup)(struct flow_block_cb *), const char *why)
{
	struct cdx_ft_binding *passive;
	struct flow_block_cb *cb;

	cdx_ft_assert_held();
	passive = kzalloc(sizeof(*passive), GFP_KERNEL);
	if (!passive)
		return -ENOMEM;
	passive->dev = dev;
	passive->table = flowtable;
	passive->passive = true;
	cb = indirect ?
		flow_indr_block_cb_alloc(ft_passive_callback, dev, passive,
			ft_release, bo, dev, sch, flowtable, NULL, cleanup) :
		flow_block_cb_alloc(ft_passive_callback, dev, passive, ft_release);
	if (IS_ERR(cb)) {
		kfree(passive);
		return PTR_ERR(cb);
	}
	flow_block_cb_add(cb, bo);
	list_add_tail(&cb->driver_list, &ft_block_list);
	ft_passive++;
	pr_info("cdx flowtable: %s bound passively (%s), its flows stay in software\n",
		netdev_name(dev), why);
	return 0;
}

/* Whether flowtable may bind dev beside the tables already bound.
 *
 * Several tables can be bound at once, for a moment: Netfilter binds a table
 * while preparing the transaction that adds it and unbinds the one it replaces
 * only at commit, and a consumer probing offload binds a second table beside
 * its own. Refusing either aborts the consumer's firewall transaction, or turns
 * its probe into a silent fallback to software. Each binding owns only its own
 * entries, and a conntrack belongs to one flowtable at a time, so two tables
 * never describe the same flow to the hardware.
 *
 * Still refused: a table past its device bound, the same table twice on one
 * device, and a third table at once.
 */
static int ft_bind_admissible(const struct nf_flowtable *flowtable,
			      const struct net_device *dev)
{
	const struct nf_flowtable *others[CDX_FT_MAX_TABLES - 1];
	struct cdx_ft_binding *other;
	unsigned int devices = 0, nothers = 0, i;
	bool duplicate = false, crowded = false;

	cdx_ft_assert_held();
	list_for_each_entry(other, &ft_bindings, list) {
		if (other->table == flowtable) {
			devices++;
			duplicate |= other->dev == dev;
			continue;
		}
		for (i = 0; i < nothers && others[i] != other->table; i++)
			;
		if (i < nothers)
			continue;
		if (nothers == ARRAY_SIZE(others))
			crowded = true;
		else
			others[nothers++] = other->table;
	}
	if (devices >= CDX_FT_MAX_TABLE_DEVICES)
		return -EOPNOTSUPP;
	return duplicate || crowded ? -EBUSY : 0;
}

/* Netfilter reaches a driver by one of two routes, and they disagree about two
 * things that no build can check.
 *
 * nf_flow_table_offload_setup() picks between them purely on whether the netdev
 * has an ndo_setup_tc, so which route runs is a property of the driver rather
 * than of this adapter, and it can change underneath it.
 *
 * The indirect route calls us before block_setup takes flow_block_lock, so
 * UNBIND has to take it here. The direct route already holds it across
 * ndo_setup_tc, for both commands, so taking it there would deadlock on a
 * non-recursive rwsem at the first unbind. The callback also has to be
 * allocated and removed with the matching pair of helpers.
 *
 * Everything else is identical, so both routes share this body and differ only
 * in the two places named above.
 */
static int ft_block_setup(struct net_device *dev, struct flow_block_offload *bo,
			  struct nf_flowtable *flowtable, bool indirect,
			  struct Qdisc *sch, void (*cleanup)(struct flow_block_cb *))
{
	struct cdx_ft_binding *binding;
	struct flow_block_cb *cb;
	const char *passive;
	int rc = 0;

	if (!bo || !bo->block || !bo->net || !dev || !flowtable ||
	    !net_eq(bo->net, &init_net) ||
	    bo->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;
	bo->driver_block_list = &ft_block_list;
	/* UNBIND moves a live callback onto bo's temporary list: exclude
	 * statistics/replace/delete walkers for that move as well as for the
	 * later free. Otherwise a walker can follow the temporary list head as
	 * if it were a callback. Take this before the CDX transaction, matching
	 * the order used by rule callbacks under the read lock. On the direct
	 * route the caller has already taken it. */
	if (indirect && bo->command == FLOW_BLOCK_UNBIND)
		down_write(&flowtable->flow_block_lock);
	cdx_ft_begin();
	if (bo->command == FLOW_BLOCK_BIND) {
		if (!ft_ready || ft_stopping) {
			rc = -EOPNOTSUPP;
			goto out;
		}
		/* A bind the hardware cannot take must not fail the consumer's
		 * transaction: that would fail its whole firewall reload, which is
		 * far worse than a port forwarding in software. A port the
		 * classifier cannot program is bound passively, and so is a
		 * binding past the bound, which ft_invalidate_work()'s device
		 * snapshot, sized by that bound, could not flush; passive bindings
		 * are not counted in it. A failed deletion CDX is restarting the
		 * datapath after -- however long that takes, the ports forwarding
		 * in software meanwhile -- refuses nothing here: its bindings are
		 * made as any other's, every flow declined until the restart and
		 * the rearm it asks for. An invalidation recovers in this boot once
		 * the bindings it caught are gone: a binding made under one is
		 * parked below and takes over by itself. */
		passive = !cdx_ft_port_supported(dev) ? "not a classifier port" : NULL;
		if (passive) {
			rc = ft_bind_passive(dev, bo, flowtable, indirect, sch, cleanup,
					     passive);
			goto out;
		}
		/* TC_SETUP_FT borrows this live table from Netfilter. A table
		 * whose hooks were detached can still contain cached flows and
		 * queued callbacks. Only an empty table may start recovery; its
		 * pointer value alone cannot distinguish reuse from recreation. */
		if (!ft_bound && atomic_read(&flowtable->rhashtable.nelems)) {
			rc = -EOPNOTSUPP;
			goto out;
		}
		rc = ft_bind_admissible(flowtable, dev);
		if (rc)
			goto out;
		/* After the table and device checks, so a bind they refuse is
		 * refused here too rather than accepted passively. */
		if (ft_bound >= CDX_FT_MAX_BINDINGS) {
			rc = ft_bind_passive(dev, bo, flowtable, indirect, sch, cleanup,
					     "no binding left");
			goto out;
		}
		binding = kzalloc(sizeof(*binding), GFP_KERNEL);
		if (!binding) {
			rc = -ENOMEM;
			goto out;
		}
		binding->dev = dev;
		binding->table = flowtable;
		INIT_LIST_HEAD(&binding->entries);
		cb = indirect ?
			flow_indr_block_cb_alloc(ft_rule_callback, dev, binding,
				ft_release, bo, dev, sch, flowtable, NULL, cleanup) :
			flow_block_cb_alloc(ft_rule_callback, dev, binding, ft_release);
		if (IS_ERR(cb)) {
			kfree(binding);
			rc = PTR_ERR(cb);
			goto out;
		}
		/* Hardware rejection must leave neighbour-aware software routing,
		 * not a DIRECT tuple with a stale Ethernet rewrite. This request
		 * is monotonic for the table, including after unbind. The core
		 * also retires DIRECT flows constructed concurrently with bind. */
		WRITE_ONCE(flowtable->use_neigh, true);
		WRITE_ONCE(flowtable->use_hw_handles, true);
		/* A binding made while an invalidation is latched is parked:
		 * the transaction commits, and the table's flows forward in
		 * software until ft_rearm() makes the binding live. Read only
		 * after the allocations, so an invalidation raised during them
		 * parks this binding too; nothing here clears one. ft_rearm()
		 * does, and only once it has drained -- which it already has
		 * when every old binding is gone, so the first bind after a full
		 * detach still rearms at once. That is committed only after the
		 * binding was allocated successfully, and while no live binding
		 * exists a notifier cannot invalidate new entries: none exist yet.
		 * Rules validate fresh Linux context. */
		binding->parked = atomic_read(&ft_invalid);
		dev_hold(dev);
		spin_lock_bh(&ft_watch_lock);
		list_add_tail(&binding->list, &ft_bindings);
		ft_bound++;
		spin_unlock_bh(&ft_watch_lock);
		/* A bridged pair refused for want of this binding. */
		ft_l2_refusals_reset();
		/* What tc runs on each device, sampled now rather than at the
		 * next interval: admission waits for it. */
		ft_tc_kick();
		if (binding->parked) {
			WRITE_ONCE(ft_parked, ft_parked + 1);
			/* A table that already holds flows -- one gaining a
			 * device -- may hold some made before the latch, through
			 * a device no pass flushed. Count that like an event, so
			 * a pass flushes this device's flows before it can go
			 * live. A table created by this transaction is empty. */
			if (atomic_read(&flowtable->rhashtable.nelems)) {
				atomic_inc(&ft_invalid_seq);
				queue_delayed_work(cdx_ctl_wq, &ft_work, 0);
			}
			ft_rearm();
			if (binding->parked)
				pr_info("cdx flowtable: %s bound parked, its flows stay in software until the invalidated bindings drain\n",
					netdev_name(dev));
		}
		flow_block_cb_add(cb, bo);
		list_add_tail(&cb->driver_list, &ft_block_list);
	} else if (bo->command == FLOW_BLOCK_UNBIND) {
		cb = flow_block_cb_lookup(bo->block, ft_rule_callback, dev);
		if (!cb)
			cb = flow_block_cb_lookup(bo->block, ft_passive_callback, dev);
		if (!cb) {
			rc = -ENOENT;
			goto out;
		}
		if (indirect)
			flow_indr_block_cb_remove(cb, bo);
		else
			flow_block_cb_remove(cb, bo);
		list_del(&cb->driver_list);
	} else {
		rc = -EOPNOTSUPP;
	}
out:
	cdx_ft_end();
	if (indirect && bo->command == FLOW_BLOCK_UNBIND)
		up_write(&flowtable->flow_block_lock);
	return rc;
}

/* The indirect route. Netfilter hands the flowtable across as its own argument
 * here, and a Qdisc is never expected on a TC_SETUP_FT bind. */
int ft_bind(struct net_device *dev, struct Qdisc *sch, void *priv,
	    enum tc_setup_type type, void *data, void *table,
	    void (*cleanup)(struct flow_block_cb *))
{
	if (type != TC_SETUP_FT || sch)
		return -EOPNOTSUPP;
	return ft_block_setup(dev, data, table, true, sch, cleanup);
}

/* The direct route, for a netdev that has grown an ndo_setup_tc. Netfilter
 * passes no flowtable here, but it set bo->block to that flowtable's own
 * embedded block, so the owner is recoverable rather than absent. Nothing
 * calls this until a driver registers it, and that registration is what moves
 * every bind on the device from the indirect route to this one. */
int cdx_ft_setup_tc(struct net_device *dev, enum tc_setup_type type, void *type_data)
{
	struct flow_block_offload *bo = type_data;

	if (type != TC_SETUP_FT || !bo || !bo->block)
		return -EOPNOTSUPP;
	return ft_block_setup(dev, bo,
			      container_of(bo->block, struct nf_flowtable, flow_block),
			      false, NULL, NULL);
}
EXPORT_SYMBOL(cdx_ft_setup_tc);
