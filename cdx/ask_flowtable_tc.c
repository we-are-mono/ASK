// SPDX-License-Identifier: GPL-2.0-or-later
/* What tc runs in software on each device, for the decisions that cannot ask.
 *
 * A direction the classifier forwards meets no qdisc and no tc filter: its
 * frames go from the port they arrive on straight to the queues of the port
 * they leave by. So a direction whose path runs tc in software stays in
 * software -- a shaper such as SQM's cake, a filter, a tcx or XDP program --
 * and only the hardware's own scheduler (`htb offload`) and the filters it
 * applies itself let one through (ft_dev_tc_soft()). The bridged unicast
 * learner asks the same of a pair's ports. A netdev chain is no different:
 * nftables at a device's ingress hook ahead of the flowtable's -- a rate limit
 * at priority -10, say -- or at its egress hook, or a netfilter BPF program
 * there, runs on every frame of the direction in software and on none the
 * classifier forwards. So each pass notes those too, beside tc's answer
 * (FT_TC_NF_RX, FT_TC_NF_TX), and they keep out, retire and let in as tc does.
 *
 * Both decide inside the backend transaction, and tc cannot be asked there:
 * walking a filter block can run a classifier's destroy, which can drain a
 * port's egress and take the transaction (ft_dev_tc_soft_for()). Nor can a
 * routed offer afford RTNL to ask: a direction kept out is offered again about
 * once a second for as long as it carries traffic, which under SQM is every
 * upload, for its whole life.
 *
 * So this worker asks for them, about once a second while a binding, a
 * bridged pair, a translation client or a WireGuard device could use the
 * answer, under RTNL taken as the multicast workers take it -- waiting for
 * it, and holding nothing of this module's while it walks -- and publishes
 * the devices with something to say through RCU.
 * Admission reads it before RTNL for the devices an offer names, and after the
 * path walk for every device the walk crossed; the counter pass and an
 * installed direction's offers read it again for those. A device whose answer
 * changed is said so in the log. Where the answer tightened, a direction
 * installed through the device that it now keeps out is retired within the
 * second, and so is every bridged pair through the device. Where it let go of
 * something, nothing it admitted is retired: a direction it now lets through
 * is offered again by its own software traffic (ft_software_reoffers()), and
 * a bridged pair refused lately is asked again by its next frame. Not every
 * direction is, though: one arriving through a tunnel is offered again only
 * by its sibling's software traffic, and none is while an xfrm policy is
 * configured, so once the sibling is in hardware, whose counters keep the
 * generation alive, nothing would offer the direction again for the flow's
 * life. The installed sibling of such a direction the old answer kept out and
 * the new one lets in is retired instead, within the second, and the flow is
 * offered again whole (ft_tc_loosened()); one admitted only after that scan
 * is retired at its admission (ft_tc_held_admitted()). The multicast learners
 * ask tc for themselves, outside the transaction, and are woken to, before
 * that scan, which waits for the transaction.
 *
 * cdx's WireGuard fast path reads it too. It sends sealed frames and decrypted
 * packets straight onto a DPAA port's forwarding queues, and takes a peer's
 * datagrams off the port's receive queue, past every qdisc and tc filter on
 * the port, deciding each frame in softirq. So each pass hands cdx every
 * device's answer (cdx_wg_tc_note(), cdx_wg_tc_publish()), and cdx keeps the
 * fast path off a port tc runs on in software, and off every port once the
 * sample is forgotten (cdx_wg_tc_forget()) -- nothing left to use it, no
 * memory for a pass, unload: it never goes on by a "no tc" nothing is asking
 * any more. The netdev chains on a port it asks of the port itself.
 *
 * Three costs are accepted. The retire scan walks every installed direction
 * with bottom halves off, under ft_watch_lock, but only after an answer
 * tightened, which takes an operator's tc change. The sibling scan holds the
 * backend transaction across the installed directions through a device whose
 * answer let go of something, but only then, which takes one too. And RTNL
 * held for the walk, about once a second, is RTNL an admission's trylock can
 * lose meanwhile (cdx_ft_admission_begin()): slightly more offers answered
 * busy, as any other RTNL holder makes them.
 */
#include "ask_flowtable_internal.h"

/* How often every device is asked again while anything could use it. */
#define FT_TC_INTERVAL	HZ

/* What a bridged pair meets: every filter tc runs each way, and a netdev
 * chain at either hook. */
#define FT_TC_PAIR	(FT_TC_TX | FT_TC_RX | FT_TC_NF_RX | FT_TC_NF_TX)

/* One device with something to say. Named by its pointer, which a lookup
 * compares and never follows, and by its index, which a rule keeps for a
 * device it names only that way. A device that went and one that took its
 * place meanwhile are told apart within the interval. */
struct ft_tc_dev {
	const struct net_device *dev;
	int ifindex;
	u8 soft;
};

struct ft_tc_sample {
	struct rcu_head rcu;
	unsigned int n;
	struct ft_tc_dev dev[];
};

/* Written by the worker alone, and by unload once the worker is disabled;
 * read under RCU from anywhere. NULL until the first sample after a binding
 * appears, and again once nothing could use one: nothing is known then. */
static struct ft_tc_sample __rcu *ft_tc_sample;
static void ft_tc_workfn(struct work_struct *work);
static DECLARE_DELAYED_WORK(ft_tc_work, ft_tc_workfn);

/* Netdev chains a direct read refused for that the published sample did not
 * show (ft_tc_unseen()), by device, for the next pass to judge what it lets go
 * of against: a chain gone before any pass saw it lets go of something all the
 * same, and the sibling scan runs for it. Past FT_TC_UNSEEN devices, that pass
 * takes every device to have had a chain at each hook. */
#define FT_TC_UNSEEN	8
static struct ft_tc_dev ft_tc_unseen_dev[FT_TC_UNSEEN];
static unsigned int ft_tc_unseen_n;
static bool ft_tc_unseen_all;
static DEFINE_SPINLOCK(ft_tc_unseen_lock);
/* The last pass could not allocate its sample (ft_tc_unseen()). Written by
 * the worker alone. */
static bool ft_tc_starved;

bool ft_tc_known(void)
{
	return rcu_access_pointer(ft_tc_sample) != NULL;
}

/* Whether any device has anything to say: the common case is none, and then
 * a direction's every device need not be looked up. */
bool ft_tc_any(void)
{
	const struct ft_tc_sample *s;
	bool any;

	rcu_read_lock();
	s = rcu_dereference(ft_tc_sample);
	any = s && s->n;
	rcu_read_unlock();
	return any;
}

/* What @s says of a device: by pointer, or by index for one a rule names only
 * that way; nothing for neither. The published sample under RCU (ft_tc_now()),
 * or one the worker holds, which only it frees. */
u8 ft_tc_sample_bits(const struct ft_tc_sample *s, const struct net_device *dev, int ifindex)
{
	unsigned int i;

	for (i = 0; s && (dev || ifindex) && i < s->n; i++)
		if (dev ? s->dev[i].dev == dev : s->dev[i].ifindex == ifindex)
			return s->dev[i].soft;
	return 0;
}

/* The sample published last, or NULL while nothing is known. Under
 * rcu_read_lock(), for as long as what it says is read. */
const struct ft_tc_sample *ft_tc_now(void)
{
	return rcu_dereference(ft_tc_sample);
}

/* The next device, from *@i on, whose answer in @was the one in @now let go of
 * something of, or NULL past the last: every such device had something to
 * say before, so it is in @was. By pointer, which is only compared: a device
 * since gone, its pointer another's, at worst names one more device to ask
 * about. The worker's own samples (ft_tc_loosened()). */
const struct net_device *ft_tc_let_go(const struct ft_tc_sample *was,
				      const struct ft_tc_sample *now, unsigned int *i)
{
	const struct ft_tc_dev *d;

	while (was && *i < was->n) {
		d = &was->dev[(*i)++];
		if (d->soft & ~ft_tc_sample_bits(now, d->dev, 0))
			return d->dev;
	}
	return NULL;
}

static u8 ft_tc_find(const struct net_device *dev, int ifindex)
{
	u8 soft;

	rcu_read_lock();
	soft = ft_tc_sample_bits(ft_tc_now(), dev, ifindex);
	rcu_read_unlock();
	return soft;
}

/* FT_TC_* for a device, by pointer: one an offer names before RTNL is never
 * followed. Any context. */
u8 ft_tc_dev_bits(const struct net_device *dev)
{
	return dev ? ft_tc_find(dev, 0) : 0;
}

/* The same by index, for a device a rule names only that way: a tag's, the
 * one under a session or a tunnel. Zero names none. Any context. */
u8 ft_tc_index_bits(int ifindex)
{
	return ifindex ? ft_tc_find(NULL, ifindex) : 0;
}

/* The answer `old' had for a device, which the worker alone reads, holding
 * RTNL: the device it names is registered. */
static u8 ft_tc_was(const struct ft_tc_sample *old, const struct net_device *dev)
{
	unsigned int i;

	for (i = 0; old && i < old->n; i++)
		if (old->dev[i].dev == dev && old->dev[i].ifindex == dev->ifindex)
			return old->dev[i].soft;
	return 0;
}

/* What tc runs in software on one device, and whether a netdev chain runs at
 * either of its hooks. The routed answers on the way in can only be narrower
 * than the plain one, so they are asked only when it is yes. Under RTNL,
 * outside the transaction. */
static u8 ft_tc_ask(struct net_device *dev)
{
	u8 soft = 0;

	if (ft_dev_tc_soft(dev, false))
		soft |= FT_TC_TX;
	if (ft_dev_tc_soft(dev, true)) {
		soft |= FT_TC_RX;
		if (ft_dev_tc_soft_routed(dev, CDX_POLICE_L4))
			soft |= FT_TC_RX_L4;
		if (ft_dev_tc_soft_routed(dev, CDX_POLICE_ESP))
			soft |= FT_TC_RX_ESP;
		/* The ESP answer excepts less than the TCP and UDP one, so it is
		 * yes wherever that one is -- unless a filter changed, with no
		 * RTNL to stop it, between the two walks above. */
		if (soft & FT_TC_RX_L4)
			soft |= FT_TC_RX_ESP;
	}
	if (ft_dev_nf_ingress_hooked(dev)) {
		soft |= FT_TC_NF_RX;
		if (ft_dev_nf_ingress_ahead(dev))
			soft |= FT_TC_NF_RX_AHEAD;
	}
	if (ft_dev_nf_egress_hooked(dev))
		soft |= FT_TC_NF_TX;
	return soft;
}

/* One line per side whose answer changed, for the operator who changed it:
 * what it means for the flows through the device. Under RTNL. */
static void ft_tc_report(const struct net_device *dev, u8 was, u8 soft)
{
	const u8 rx = FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP;
	const u8 nf_rx = FT_TC_NF_RX | FT_TC_NF_RX_AHEAD;

	if ((was ^ soft) & nf_rx) {
		if (soft & FT_TC_NF_RX_AHEAD)
			pr_info("cdx flowtable: %s runs a netdev chain ahead of the flowtable on what it receives; flows Linux receives through it stay in software\n",
				netdev_name(dev));
		else if (soft & FT_TC_NF_RX)
			pr_info("cdx flowtable: %s runs a netdev chain after the flowtable on what it receives; flows the software fast path carries may be offloaded, other flows Linux receives through it stay in software\n",
				netdev_name(dev));
		else
			pr_info("cdx flowtable: %s no longer runs a netdev chain on what it receives; flows Linux receives through it may be offloaded again\n",
				netdev_name(dev));
	}
	if ((was ^ soft) & FT_TC_NF_TX)
		pr_info("cdx flowtable: %s %s a netdev chain on what it sends; flows leaving through it %s\n",
			netdev_name(dev), soft & FT_TC_NF_TX ? "runs" : "no longer runs",
			soft & FT_TC_NF_TX ? "stay in software" : "may be offloaded again");
	if ((was ^ soft) & FT_TC_TX)
		pr_info("cdx flowtable: %s %s tc in software on what it sends; flows leaving through it %s\n",
			netdev_name(dev), soft & FT_TC_TX ? "runs" : "no longer runs",
			soft & FT_TC_TX ? "stay in software" : "may be offloaded again");
	if (!((was ^ soft) & rx))
		return;
	if (soft & FT_TC_RX_L4)
		pr_info("cdx flowtable: %s runs tc in software on what it receives; flows Linux receives through it stay in software\n",
			netdev_name(dev));
	else if (soft & FT_TC_RX_ESP)
		pr_info("cdx flowtable: %s runs tc in software on what it receives, police the hardware applies to routed TCP and UDP flows aside; those may be offloaded, other flows Linux receives through it stay in software, a decrypted or tunnelled one among them\n",
			netdev_name(dev));
	else if (soft & FT_TC_RX)
		pr_info("cdx flowtable: %s runs tc in software on what it receives, the rate limiter the hardware applies to routed TCP, UDP and ESP flows aside; those may be offloaded, flows arriving through a tunnel or of another protocol stay in software\n",
			netdev_name(dev));
	else
		pr_info("cdx flowtable: %s no longer runs tc in software on what it receives; flows Linux receives through it may be offloaded again\n",
			netdev_name(dev));
}

/* Every installed direction the sample just published keeps out, retired as
 * a device change retires what crosses the device: the handle is marked, so
 * Linux's own flow stops using it at once, and the retirement worker takes
 * the entry out. Software offers the direction again, and admission refuses
 * it for as long as the sample says so. */
static void ft_tc_retire(void)
{
	struct cdx_ft_entry *entry;

	spin_lock_bh(&ft_watch_lock);
	list_for_each_entry(entry, &ft_neigh_entries, neigh_list)
		if (ft_rule_tc_soft(&entry->rule))
			ft_owner_invalidate(entry->owner, &ft_tc_invalidations);
	spin_unlock_bh(&ft_watch_lock);
}

/* The answer as cdx's WireGuard fast path reads it of a port. A steered
 * datagram is no routed direction, to which alone a flower police profile is
 * bound (cdx_police_reaches()), so every filter on the way in counts. */
static unsigned int ft_tc_wg(u8 soft)
{
	return (soft & FT_TC_TX ? CDX_WG_TC_TX : 0) |
	       (soft & (FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP) ? CDX_WG_TC_RX : 0);
}

/* A binding, a bridged pair, a translation client, whose sessions are
 * admitted against the sample with no binding at all, or a WireGuard device
 * registered with cdx, whose fast path asks cdx's copy of it of every frame. */
static bool ft_tc_wanted(void)
{
	return READ_ONCE(ft_bound) || ft_l2_paired() || READ_ONCE(ft_xlat_active) ||
	       READ_ONCE(ft_wg_registered);
}

/* Record that a direct read refused for netdev chains @soft on @dev that the
 * published sample does not show yet (ft_nf_dev_bits()), and ask for a pass
 * now -- unless the last pass could not allocate its sample: a refusal comes
 * once a second per flow for as long as a chain stands, and asking each time
 * would take RTNL at that rate for passes that fail alike. The next pass due
 * reads the record then. Any context. */
void ft_tc_unseen(const struct net_device *dev, u8 soft)
{
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&ft_tc_unseen_lock, flags);
	for (i = 0; i < ft_tc_unseen_n; i++)
		if (ft_tc_unseen_dev[i].dev == dev && ft_tc_unseen_dev[i].ifindex == dev->ifindex)
			break;
	if (i < ft_tc_unseen_n)
		ft_tc_unseen_dev[i].soft |= soft;
	else if (i < FT_TC_UNSEEN)
		ft_tc_unseen_dev[ft_tc_unseen_n++] = (struct ft_tc_dev){
			.dev = dev, .ifindex = dev->ifindex, .soft = soft,
		};
	else
		ft_tc_unseen_all = true;
	spin_unlock_irqrestore(&ft_tc_unseen_lock, flags);
	if (!READ_ONCE(ft_tc_starved))
		ft_tc_kick();
}

/* The pass's own copy of the notes, taken off the record, or forgotten. */
struct ft_tc_unseen_notes {
	struct ft_tc_dev dev[FT_TC_UNSEEN];
	unsigned int n;
	bool all;
};

static void ft_tc_unseen_take(struct ft_tc_unseen_notes *notes)
{
	spin_lock_irq(&ft_tc_unseen_lock);
	if (notes) {
		memcpy(notes->dev, ft_tc_unseen_dev, sizeof(notes->dev));
		notes->n = ft_tc_unseen_n;
		notes->all = ft_tc_unseen_all;
	}
	ft_tc_unseen_n = 0;
	ft_tc_unseen_all = false;
	spin_unlock_irq(&ft_tc_unseen_lock);
}

static bool ft_tc_unseen_pending(void)
{
	return READ_ONCE(ft_tc_unseen_n) || READ_ONCE(ft_tc_unseen_all);
}

/* What the notes say a direct read saw on a registered device. */
static u8 ft_tc_unseen_bits(const struct ft_tc_unseen_notes *notes, const struct net_device *dev)
{
	unsigned int i;

	if (notes->all)
		return FT_TC_NF_RX | FT_TC_NF_RX_AHEAD | FT_TC_NF_TX;
	for (i = 0; i < notes->n; i++)
		if (notes->dev[i].dev == dev && notes->dev[i].ifindex == dev->ifindex)
			return notes->dev[i].soft;
	return 0;
}

static void ft_tc_workfn(struct work_struct *work)
{
	struct ft_tc_sample *old, *new, *gone_from = NULL;
	struct ft_tc_unseen_notes notes = {};
	struct net_device *dev;
	unsigned int n = 0;
	bool tighter = false, looser = false, let_go = false, changed = false;
	u8 soft, was, gone;

	old = rcu_dereference_protected(ft_tc_sample, true);
	if (!ft_tc_wanted()) {
		/* Nothing could use an answer, and nothing asks again until
		 * something could: forget this one rather than let it go stale
		 * under the next binding. Admission waits for a fresh one, and
		 * so does the WireGuard fast path. */
		RCU_INIT_POINTER(ft_tc_sample, NULL);
		cdx_wg_tc_forget();
		ft_tc_unseen_take(NULL);
		if (old)
			kfree_rcu(old, rcu);
		return;
	}
	rtnl_lock();
	for_each_netdev(&init_net, dev)
		n++;
	new = kzalloc(struct_size(new, dev, n), GFP_KERNEL);
	if (!new) {
		/* The last answer stands for admission, and the next pass asks
		 * again. Not for the WireGuard fast path, which decides every
		 * frame by it and would go on by it for as long as memory stays
		 * short: it keeps off every port until a pass is published. A
		 * refusal for a chain this pass would have seen waits for the
		 * next pass due rather than ask for one now. */
		WRITE_ONCE(ft_tc_starved, true);
		rtnl_unlock();
		cdx_wg_tc_forget();
		goto again;
	}
	WRITE_ONCE(ft_tc_starved, false);
	/* The answer before, with what a direct read saw since added, is what
	 * this pass's let-go is judged against. Kept for the next pass if there
	 * is no memory for it. It names only the devices registered now: one in
	 * the answer before, or noted, that has unregistered since lets nothing
	 * go here, the directions through it having gone with it. */
	if (ft_tc_unseen_pending()) {
		gone_from = kzalloc(struct_size(gone_from, dev, n), GFP_KERNEL);
		if (gone_from)
			ft_tc_unseen_take(&notes);
	}
	for_each_netdev(&init_net, dev) {
		soft = ft_tc_ask(dev);
		was = ft_tc_was(old, dev);
		gone = was | ft_tc_unseen_bits(&notes, dev);
		if (gone_from && gone)
			gone_from->dev[gone_from->n++] = (struct ft_tc_dev){
				.dev = dev, .ifindex = dev->ifindex, .soft = gone,
			};
		if (soft != was) {
			ft_tc_report(dev, was, soft);
			changed = true;
			tighter |= !!(soft & ~was);
		}
		/* Any answer that went, the routed ones included: a police the
		 * hardware applies going can let in a direction only the plain
		 * answer kept out, a tunnel's strip among them. */
		let_go |= !!(gone & ~soft);
		/* A bridged pair meets the plain answers and the netdev chains
		 * alone. Every pair through a device whose answer tightened is
		 * retired and asked again, which asks every refusal again too.
		 * One that only loosened keeps out nothing a pair was admitted
		 * by, so none is retired -- each would leave the hardware for
		 * nothing -- and only the pairs refused lately, perhaps for what
		 * went, are asked again (below). */
		if (soft & ~was & FT_TC_PAIR)
			ft_l2_dev_changed(dev);
		else if (gone & ~soft & FT_TC_PAIR)
			looser = true;
		/* RTNL held since the count: the same devices, no more. */
		if (soft)
			new->dev[new->n++] = (struct ft_tc_dev){
				.dev = dev, .ifindex = dev->ifindex, .soft = soft,
			};
		/* Every device, the ones with nothing to say too: a port no
		 * pass noted is one cdx keeps the fast path off. */
		cdx_wg_tc_note(dev, ft_tc_wg(soft));
	}
	rcu_assign_pointer(ft_tc_sample, new);
	cdx_wg_tc_publish();
	rtnl_unlock();
	/* Published first, so an offer made meanwhile is judged by it, and so is
	 * a pair asked again. */
	if (tighter)
		ft_tc_retire();
	if (looser)
		ft_l2_refusals_reset();
	if (changed) {
		ft_mc_kick_all();
		ft_mr_kick();
	}
	/* And so is an offer the sibling scan's retirements bring. Last, the
	 * learners woken first: the scan waits for the transaction and holds
	 * it. The old answer goes after the scan, which judges by it what was
	 * let go of -- by it and what a direct read saw since, where that adds
	 * something. */
	if (let_go)
		ft_tc_loosened(gone_from ?: old, new);
	kfree(gone_from);
	if (old)
		kfree_rcu(old, rcu);
again:
	if (ft_tc_wanted())
		queue_delayed_work(cdx_ctl_wq, &ft_tc_work, FT_TC_INTERVAL);
}

/* A binding, or a WireGuard registration, appeared: a sample now, rather than
 * at the next interval, and the passes from there on. Any context. */
void ft_tc_kick(void)
{
	mod_delayed_work(cdx_ctl_wq, &ft_tc_work, 0);
}

/* Unload, before the learners' own exits: the worker kicks them. Disabled, so
 * a binding or a WireGuard registration made from here on queues nothing.
 * Readers after this find nothing known, and refuse, the WireGuard fast path
 * in cdx, which outlives this module, among them. */
void ft_tc_exit(void)
{
	struct ft_tc_sample *old;

	disable_delayed_work_sync(&ft_tc_work);
	old = rcu_dereference_protected(ft_tc_sample, true);
	RCU_INIT_POINTER(ft_tc_sample, NULL);
	cdx_wg_tc_forget();
	if (old)
		kfree_rcu(old, rcu);
}
