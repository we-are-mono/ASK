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

/* What the router's own output and postrouting hooks would make of a sealed
 * frame, which goes from the seal queue straight onto a port and crosses
 * neither (cdx_wg.c, "Outer hooks"). Each outer header the seal asks about is
 * noted in one of CDX_WG_OUTERS slots; the flowtable adapter judges every
 * noted one under the ruleset in force (ask_flowtable_outer.c) and says so
 * here, with that ruleset. A frame is sealed only while the answer for its
 * header clears it, the ruleset is still the one judged, and the answer is
 * younger than CDX_WG_OUTER_TTL.
 *
 * An outer header: the WireGuard device it is sent from, the port it leaves
 * by, its IPv4/UDP pair and the mark WireGuard gives it.
 */
#define CDX_WG_OUTERS		64
#define CDX_WG_OUTER_TTL	(3 * HZ)

struct cdx_wg_outer {
	struct net_device *wg;
	struct net_device *port;
	__be32 saddr, daddr;
	__be16 sport, dport;
	u32 mark;
};

/* A ruleset, as far as telling it changed: nftables' commit counter,
 * x_tables' change count and init_net's output and postrouting hook lists of
 * a family, every one of which a change to the rules there moves -- a commit,
 * a table replaced, a chain, table or program registered or removed. */
struct cdx_wg_ruleset {
	unsigned int nft_seq;
	unsigned int xt_seq;
	const void *out_hooks;
	const void *post_hooks;
};

/* The IPv4 one in force, as the seal reads it of every frame. A commit stores
 * its counter before the packet path sees its rules, and pairs that store with
 * this acquire. */
static inline void cdx_wg_ruleset_read(struct cdx_wg_ruleset *rs)
{
#if IS_ENABLED(CONFIG_NF_TABLES)
	rs->nft_seq = smp_load_acquire(&init_net.nft.base_seq);
#else
	rs->nft_seq = 0;
#endif
	rs->xt_seq = nf_xt_seq(&init_net);
	rs->out_hooks = rcu_access_pointer(init_net.nf.hooks_ipv4[NF_INET_LOCAL_OUT]);
	rs->post_hooks = rcu_access_pointer(init_net.nf.hooks_ipv4[NF_INET_POST_ROUTING]);
}

static inline bool cdx_wg_ruleset_eq(const struct cdx_wg_ruleset *a,
				     const struct cdx_wg_ruleset *b)
{
	return a->nft_seq == b->nft_seq && a->xt_seq == b->xt_seq &&
	       a->out_hooks == b->out_hooks && a->post_hooks == b->post_hooks;
}

/* The adapter's side, from its worker:
 *
 * cdx_wg_outer_get(): slot `i`'s header into *outer and when a seal last
 * asked about it into *used (jiffies): 1 while its WireGuard device is
 * registered, which keeps the device until rcu_read_unlock(); 0 for a free
 * slot; -ENODEV for one whose device is not registered any more. Under
 * rcu_read_lock().
 *
 * cdx_wg_outer_set(): slot `i`'s answer, if it still holds `outer`: `clear`,
 * judged under `rs` just now.
 *
 * cdx_wg_outer_free(): slot `i` free again, if it still holds `outer`.
 *
 * cdx_wg_outer_forget(): every slot free, every answer gone: the adapter
 * stopped judging. Every header is declined until it judges again.
 *
 * The last three sleep.
 *
 * And from its load and unload, cdx_wg_outer_judge_on(): `judge` is called,
 * from a seal in softirq, when a frame is declined for want of an answer
 * under the ruleset in force, at most fifty times a second; NULL stops that,
 * and returns once no seal can still be calling the one before. */
int cdx_wg_outer_get(unsigned int i, struct cdx_wg_outer *outer,
		     unsigned long *used);
void cdx_wg_outer_set(unsigned int i, const struct cdx_wg_outer *outer,
		      const struct cdx_wg_ruleset *rs, bool clear);
void cdx_wg_outer_free(unsigned int i, const struct cdx_wg_outer *outer);
void cdx_wg_outer_forget(void);
void cdx_wg_outer_judge_on(void (*judge)(void));

/* For cdx itself: the egress predicate and the encoder's WireGuard arm. */
bool cdx_wg_dev_is_open(const struct net_device *dev);
bool cdx_wg_owns(u16 id, const struct net_device *dev);
int cdx_wg_get_seal_fq(u16 id, u32 *fqid);

#endif
