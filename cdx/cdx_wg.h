/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CDX_WG_H
#define CDX_WG_H

#include <linux/bits.h>
#include <linux/jiffies.h>
#include <linux/types.h>
#include <linux/netfilter.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_port_probe.h>

struct net_device;
struct cdx_wg_dev;

/* WireGuard offload (cdx_wg.c): a WireGuard device registered as an egress
 * the classifier may finish frames for, and the receive path for its tunnels.
 *
 * Registration is three coupled things, as a Wi-Fi VAP's is, and shares none
 * of them with it:
 *
 *   - the logical interface (IF_TYPE_WG), so the encoder resolves the egress;
 *   - the devman record carrying the device's id, so the encoder's WireGuard
 *     arm turns the id into one of the device's seal queues;
 *   - the seal queues themselves, one per CPU.
 */

int cdx_wg_init(void);

/* Whether `dev` can be registered: a WireGuard device in init_net, with the
 * WireGuard offload up. Needs neither the transaction nor RTNL. */
bool cdx_wg_dev_supported(struct net_device *dev);

/* Register `dev` and return its opaque owner. Requires the flowtable
 * transaction and RTNL, in that order, and sleeps; a netdev notifier records
 * the intent and lets a worker call this (ask_flowtable_wg.c). The device is
 * borrowed, never referenced: the datapath lets go of it inside its
 * unregistration, and cdx_wg_dev_del() reads only what was copied.
 *
 * -EOPNOTSUPP: not cdx_wg_dev_supported(). -EEXIST: already registered.
 * -ENOSPC: no free slot or logical interface. -ENOMEM, -EIO: the queues or the
 * record could not be built. Nothing is left registered on any error, and
 * *result is NULL. */
int cdx_wg_dev_add(struct net_device *dev, struct cdx_wg_dev **result);

/* Always consumes *wdev: its receive steers, devman record, logical interface
 * and seal queues. Transaction and RTNL held; every flow egressing through the
 * device retired first. Well defined after the device unregistered. */
void cdx_wg_dev_del(struct cdx_wg_dev **wdev);

/* What tc runs in software on each DPAA port, for the fast path, which meets
 * no qdisc and no tc filter on a port: the flowtable adapter samples every
 * device about once a second while a WireGuard device is registered
 * (ask_flowtable_tc.c). CDX_WG_TC_TX: tc on what the port sends, which keeps
 * the seal and the decrypted-inner forward off it. CDX_WG_TC_RX: tc on what
 * it receives, which hands a steered datagram to the port's own receive.
 *
 * A pass notes each device's answer, then publishes them, both under RTNL. A
 * port is judged by the answer of the last pass published or of the one in
 * progress; before the first pass, after forget, and for a port the last pass
 * did not note, no answer stands and the fast path keeps off the port both
 * ways. Forget runs without RTNL, never during a pass: the sampling stopped,
 * or a pass could not be made. */
#define CDX_WG_TC_TX	BIT(0)
#define CDX_WG_TC_RX	BIT(1)
void cdx_wg_tc_note(const struct net_device *dev, unsigned int tc);
void cdx_wg_tc_publish(void);
void cdx_wg_tc_forget(void);

/* What the router's own hooks would make of the outer packets the fast path
 * sends and takes in past them (cdx_wg.c, "Outer hooks"): a sealed frame,
 * which goes from the seal queue straight onto a port and crosses neither
 * output nor postrouting, and a steered peer datagram, which goes from its
 * steer queue to WireGuard and crosses neither prerouting nor input. Each
 * outer header either asks about is noted in one of CDX_WG_OUTERS slots; the
 * flowtable adapter judges every noted one under the ruleset in force
 * (ask_flowtable_outer.c) and says so here, with that ruleset. A frame is
 * sealed, and a datagram taken past the port's own receive, only while the
 * answer for its header clears it, the ruleset is still the one judged, and
 * the answer is younger than CDX_WG_OUTER_TTL; and a steer goes in only on an
 * answer that clears its tuple.
 *
 * The age bounds what an answer read beside the ruleset, which no commit
 * moves: the outer conntrack entry -- whether there is one, which way it was
 * opened, whether it saw a reply, its mark, a translation or a helper -- that
 * `ct state` and `ct mark` rules read, and the device names (iifname/oifname)
 * rules match -- the port's, and on the way out the WireGuard device's --
 * which a rename changes. (A set the packet path fills or lets expire,
 * the walks take as able to go either way, never by what it holds.) It runs
 * from when the walk read them, and no frame goes by an answer older than
 * that, whoever gave it.
 *
 * An outer header: the WireGuard device, the port, the IPv4/UDP pair and the
 * mark. One the router sends leaves by the port from the device, with the
 * mark WireGuard gives it; one it receives (`rx`) is a peer's, arriving on
 * the port for the device, the peer's address and port first, with no mark.
 */
#define CDX_WG_OUTERS		64
#define CDX_WG_OUTER_TTL	(3 * HZ)

struct cdx_wg_outer {
	struct net_device *wg;
	struct net_device *port;
	__be32 saddr, daddr;
	__be16 sport, dport;
	u32 mark;
	bool rx;
};

/* A ruleset, as far as telling it changed: nftables' commit counter,
 * x_tables' change count and init_net's prerouting, input, output and
 * postrouting hook lists of a family, every one of which a change to the
 * rules there moves -- a commit, a table replaced, a chain, table or program
 * registered or removed. One ruleset for both ways: a change on either side
 * asks both again. */
struct cdx_wg_ruleset {
	unsigned int nft_seq;
	unsigned int xt_seq;
	const void *pre_hooks;
	const void *in_hooks;
	const void *out_hooks;
	const void *post_hooks;
};

/* The IPv4 one in force, as the seal and the steer queue read it of every
 * frame. A commit stores its counter before the packet path sees its rules,
 * and pairs that store with this acquire. */
static inline void cdx_wg_ruleset_read(struct cdx_wg_ruleset *rs)
{
#if IS_ENABLED(CONFIG_NF_TABLES)
	rs->nft_seq = smp_load_acquire(&init_net.nft.base_seq);
#else
	rs->nft_seq = 0;
#endif
	rs->xt_seq = nf_xt_seq(&init_net);
	rs->pre_hooks = rcu_access_pointer(init_net.nf.hooks_ipv4[NF_INET_PRE_ROUTING]);
	rs->in_hooks = rcu_access_pointer(init_net.nf.hooks_ipv4[NF_INET_LOCAL_IN]);
	rs->out_hooks = rcu_access_pointer(init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT]);
	rs->post_hooks = rcu_access_pointer(init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING]);
}

/* Whether two rulesets are one, and one that can be judged: x_tables' change
 * count is odd from before a table's replacement is published until no packet
 * reads the table it replaced (nf_xt_seq()), and a ruleset read then matches
 * nothing: no answer is judged or kept under it. */
static inline bool cdx_wg_ruleset_eq(const struct cdx_wg_ruleset *a,
				     const struct cdx_wg_ruleset *b)
{
	return !(a->xt_seq & 1) &&
	       a->nft_seq == b->nft_seq && a->xt_seq == b->xt_seq &&
	       a->pre_hooks == b->pre_hooks && a->in_hooks == b->in_hooks &&
	       a->out_hooks == b->out_hooks && a->post_hooks == b->post_hooks;
}

/* The adapter's side, from its worker:
 *
 * cdx_wg_outer_get(): slot `i`'s header into *outer and when a frame last
 * asked about it, or it was noted, into *used (jiffies): 1 while its
 * WireGuard device is registered, which keeps the device until
 * rcu_read_unlock(); 0 for a free slot; -ENODEV for one whose device is not
 * registered any more. Under rcu_read_lock().
 *
 * cdx_wg_outer_set(): slot `i`'s answer, if it still holds `outer` and `rs`
 * is still the ruleset in force: `clear`, judged under `rs` by a walk begun at
 * `walked` (jiffies, read before the walk), from which its age is counted.
 * One judged under a ruleset replaced since is dropped, the next pass judging
 * what replaced it; so is one walked before the answer the slot holds, or
 * CDX_WG_OUTER_TTL ago already. A received header's first answer, or one that
 * differs from its last, has the steers' tick look at their tuples now.
 *
 * cdx_wg_outer_free(): slot `i` free again, if it still holds `outer`.
 *
 * cdx_wg_outer_forget(): every slot free, every answer gone: the adapter
 * stopped judging. Every header is declined until it judges again.
 *
 * The last three run in process context.
 *
 * And from its load and unload, cdx_wg_outer_judge_on(): `pass` is called
 * when a frame is declined for want of an answer under the ruleset in force,
 * from a seal or a steer queue in softirq, or a steer finds none to be had,
 * from the steers' workers, at most fifty times a second; `judge` judges one
 * header there and then, under rcu_read_lock(): from a steers' worker that
 * finds no answer standing for its tuple, with the control mutex held, and
 * from a seal's or a steer queue's frame in softirq whose answer stands no
 * more or is half its age, with `refresh`: frames went past the hooks under
 * the answer before, so the outer conntrack entry is pushed out as they
 * would have pushed it. 0 when the hooks let its packets through untouched,
 * else not, -EAGAIN for a ruleset that moved under every walk, which is no
 * answer; *rs is the ruleset judged. It must not sleep. NULL for either stops
 * that, and returns once nothing can still be calling the ones before. */
int cdx_wg_outer_get(unsigned int i, struct cdx_wg_outer *outer,
		     unsigned long *used);
void cdx_wg_outer_set(unsigned int i, const struct cdx_wg_outer *outer,
		      const struct cdx_wg_ruleset *rs, bool clear,
		      unsigned long walked);
void cdx_wg_outer_free(unsigned int i, const struct cdx_wg_outer *outer);
void cdx_wg_outer_forget(void);
void cdx_wg_outer_judge_on(void (*pass)(void),
			   int (*judge)(const struct cdx_wg_outer *o, bool refresh,
					struct cdx_wg_ruleset *rs));

/* For cdx itself: the egress predicate and the encoder's WireGuard arm. */
bool cdx_wg_dev_is_open(const struct net_device *dev);
bool cdx_wg_owns(u16 id, const struct net_device *dev);
int cdx_wg_get_seal_fq(u16 id, u32 *fqid);

#endif
