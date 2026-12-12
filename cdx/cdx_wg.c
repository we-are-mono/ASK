// SPDX-License-Identifier: GPL-2.0-or-later
/* WireGuard offload.
 *
 * A WireGuard device as an egress the classifier may finish frames for, and
 * the receive path for its tunnels. It owns everything it uses -- its devices'
 * slots and logical interfaces, the queues it seals on and the steer queues it
 * receives on, a congestion group for each kind -- and shares nothing with
 * VWD, whose Wi-Fi VAPs reach the CPU the same way.
 *
 * Upload: a flow the flowtable sends into a registered WireGuard device is
 * installed with that device's logical interface as its egress
 * (IF_TYPE_WG). The encoder writes a made-up Ethernet header
 * (cdx_ft_wg_mac()) and enqueues the frame to one of the device's seal queues,
 * one per CPU (cdx_wg_get_seal_fq()). Its dequeue seals the packet where it
 * lies (wg_fastpath_seal()) and sends it out of the DPAA port the outer route
 * names, from the same buffer, while the router's own output and postrouting
 * hooks would let the outer packet through untouched (the outer hooks
 * section); anything the seal declines is handed to the device as an skb.
 *
 * Download: the outer tuple a seal wrote is steered back, exactly, to a queue
 * of this file's (the steer section below), and each datagram is opened where
 * it lies (wg_fastpath_open()) and forwarded out of a DPAA port when the
 * flowtable holds its flow.
 *
 * Every dequeue callback runs with bottom halves off, on the portal's CPU: the
 * portal's own NAPI thread drains it (CONFIG_FSL_ASK_QMAN_PORTAL_NAPI, which
 * registration requires), a volatile dequeue included. What this file calls
 * softirq context is that: no softirq interrupts it, and it is an RCU
 * read-side section, as softirq is.
 *
 * WireGuard is optional. Its fast path and the flowtable's raw forward are
 * bound by name when the first device registers (cdx_wg_bind()), never
 * linked, so cdx loads without either module, and without WireGuard no device
 * ever registers: the offload simply is not there.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/rcupdate.h>
#include <linux/seqlock.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/if_ether.h>
#include <linux/if_arp.h>
#include <linux/udp.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/fsl_bman.h>
#include <net/ip.h>
#include <net/wg_fastpath.h>
#include <net/xfrm.h>
#include <net/netfilter/nf_flow_table.h>

#include "portdefs.h"
#include "misc.h"
#include "dpaa_eth.h"
#include "dpaa_eth_common.h"
#include "layer2.h"
#include "cdx.h"
#include "cdx_common.h"
#include "devman.h"
#include "cdx_flowtable_backend.h"
#include "cdx_wg.h"
#include "procfs.h"

/* Work queue of every queue here, as VWD's and the classifier's PCD queues
 * use: below the transmit confirmations and the host command's answers. */
#define CDX_WG_WQ		5

/* Frames each kind of WireGuard queue may hold together before QMan refuses
 * the classifier's enqueue and FMan drops the frame: every device's seal
 * queues in one congestion group, every peer's steer queues in another. A
 * steered tuple takes whatever is sent from the peer's address and port, so
 * a flood of it -- anyone who can send from there -- fills the steer queues'
 * group and tail-drops steered frames alone, never a seal. They are
 * Ethernet-pool frames, held beyond the ports' own shares of that pool, so
 * its budget counts them (fwd_pool_frames()): the two groups split the 2,048
 * one group held for both before, which leaves the pool's over-commit where
 * it was. Each is as deep as the ring WireGuard keeps for that direction in
 * software (MAX_QUEUED_PACKETS, 1,024): at the seal's own rate several
 * milliseconds of frames, and at 10 Gbit/s of arrivals 1.2 ms of full-size
 * ones before the CPU takes them.
 * ponytail: one group per kind for every WireGuard device; a device per group
 * if one tunnel's backlog should not hold another's. */
#define CDX_WG_QUEUE_FRAMES	1024
#define CDX_WG_RX_QUEUE_FRAMES	1024

/* A registered device's seal queue: on one CPU's portal channel. `gen` is the
 * registration it was made for and `pc` that registration's counters: a queue
 * QMan would not let go outlives its registration (cdx_wg_queues_destroy()),
 * and must then neither pass for the slot's next one nor count into freed
 * counters. */
struct cdx_wg_sealq {
	struct qman_fq fq;
	struct cdx_wg_dev *w;
	u32 gen;
	struct cdx_wg_dev_pc __percpu *pc;
	unsigned int cpu;
};

struct cdx_wg_dev_pc {
	/* Sealed and sent from the buffer; handed to the device as an skb;
	 * not sent (no room, no port, above the MTU and not to be fragmented);
	 * released as the device went. */
	unsigned long sealed, slow, tx_fail, down;
};

enum {
	CDX_WG_FREE,
	CDX_WG_OPEN,
	/* Unregistering: the datapath lets go (cdx_wg_netdev_event()); the
	 * flowtable's worker releases the rest (cdx_wg_dev_del()). */
	CDX_WG_GONE,
};

/* A registered WireGuard device.
 *
 * The slots are static, so a pointer to one is always valid; what it names is
 * `state` and `gen`. Every transition happens under RTNL (registration and
 * release under the flowtable transaction as well), and the datapath reads
 * them under RCU: `dev` is followed only while the slot is OPEN, which it
 * stops being inside the device's NETDEV_UNREGISTER notifier -- before the
 * core's synchronize_net() and so before the device can be freed. `gen` moves
 * with every registration, so a queue of an earlier one does not pass for the
 * current (cdx_wg_live()).
 *
 * The device is borrowed, never referenced: a reference would be one
 * unregister_netdevice() waits for, and the worker that would drop it runs
 * after unregistration.
 */
struct cdx_wg_dev {
	struct net_device *dev;
	unsigned int state;
	u32 gen;
	u16 id;
	/* The CPU its tunnel is received on (steer queue), which its flows are
	 * sealed away from; -1 when every CPU receives it (wg_rx_spread). */
	int rx_cpu;
	/* The logical interface the classifier names as the egress. */
	struct _itf itf;
	u8 mac[ETH_ALEN];
	char ifname[IFNAMSIZ];
	unsigned int nq;
	struct cdx_wg_sealq *sq;
	struct cdx_wg_dev_pc __percpu *pc;
	/* Room for every queue of the device, its steers' and its seal
	 * queues', to go in one drain (cdx_wg_queues_destroy()): made with it,
	 * so that its release under RTNL allocates nothing. */
	struct cdx_fq_drain *drain;
	/* Its receive steers taken out since it registered, no peer sending on
	 * them any more (cdx_wg_steer_tick_fn()), and those quarantined for a
	 * burst of refused datagrams (cdx_wg_steer_quarantine()); under the
	 * control mutex. */
	unsigned long steers_reclaimed;
	unsigned long steers_quarantined;
};

#define CDX_WG_DEVS	8
static struct cdx_wg_dev cdx_wg_devs[CDX_WG_DEVS];
/* The seal queues' congestion group and the steer queues'. */
static struct qman_cgr cdx_wg_cgr, cdx_wg_rx_cgr;
static bool cdx_wg_ready;
/* Set first at exit: no frame notes a steer after it (every note is made in a
 * dequeue's RCU read section), and no work re-arms. */
static bool cdx_wg_stopping;

/* WireGuard's fast path and the flowtable's raw forward, bound by name while
 * any device is registered (cdx_wg_bind()) instead of linked: neither
 * wireguard nor nf_flow_table is a dependency of cdx, so a kernel or an image
 * without them loads cdx as before and simply never registers a WireGuard
 * device, and either module can be unloaded once no device is registered.
 * Read under RCU. The datapath runs only while a device is registered, so it
 * always finds them; the inline tick may outlive the last one, and is why
 * the release waits out a grace period. */
struct cdx_wg_ops {
	typeof(wg_fastpath_seal) *seal;
	typeof(wg_fastpath_open) *open;
	typeof(wg_fastpath_receive) *receive;
	typeof(wg_fastpath_rx_inline) *rx_inline;
	typeof(wg_fastpath_owns) *owns;
	typeof(nf_flow_offload_ip_raw) *ft_raw;
	typeof(nf_flow_table_ingress) *ft_ingress;
	typeof(nf_flow_table_ingress_chains) *ft_ingress_chains;
};
static struct cdx_wg_ops cdx_wg_ops_store;
static const struct cdx_wg_ops __rcu *cdx_wg_ops;
/* Registered devices, each holding the binding; under the transaction. */
static unsigned int cdx_wg_users;

static void cdx_wg_put_syms(struct cdx_wg_ops *o)
{
	if (o->seal)
		symbol_put(wg_fastpath_seal);
	if (o->open)
		symbol_put(wg_fastpath_open);
	if (o->receive)
		symbol_put(wg_fastpath_receive);
	if (o->rx_inline)
		symbol_put(wg_fastpath_rx_inline);
	if (o->owns)
		symbol_put(wg_fastpath_owns);
	if (o->ft_raw)
		symbol_put(nf_flow_offload_ip_raw);
	if (o->ft_ingress)
		symbol_put(nf_flow_table_ingress);
	if (o->ft_ingress_chains)
		symbol_put(nf_flow_table_ingress_chains);
	memset(o, 0, sizeof(*o));
}

/* Take the binding for one more device. -ENOENT: WireGuard (with its fast
 * path) or the flowtable is not in this kernel or not loaded; nothing is
 * held. Transaction held. */
static int cdx_wg_bind(void)
{
	struct cdx_wg_ops *o = &cdx_wg_ops_store;

	if (cdx_wg_users) {
		cdx_wg_users++;
		return 0;
	}
	o->seal = symbol_get(wg_fastpath_seal);
	o->open = symbol_get(wg_fastpath_open);
	o->receive = symbol_get(wg_fastpath_receive);
	o->rx_inline = symbol_get(wg_fastpath_rx_inline);
	o->owns = symbol_get(wg_fastpath_owns);
	o->ft_raw = symbol_get(nf_flow_offload_ip_raw);
	o->ft_ingress = symbol_get(nf_flow_table_ingress);
	o->ft_ingress_chains = symbol_get(nf_flow_table_ingress_chains);
	if (!o->seal || !o->open || !o->receive || !o->rx_inline || !o->owns ||
	    !o->ft_raw || !o->ft_ingress || !o->ft_ingress_chains) {
		cdx_wg_put_syms(o);
		return -ENOENT;
	}
	cdx_wg_users = 1;
	rcu_assign_pointer(cdx_wg_ops, o);
	return 0;
}

/* Give one device's hold back; the last releases the modules, WireGuard
 * decrypting as it did before (wg_fastpath_rx_inline()). Transaction held,
 * and that device's queues gone, so only the inline tick can still be using
 * a function. */
static void cdx_wg_unbind(void)
{
	if (WARN_ON_ONCE(!cdx_wg_users) || --cdx_wg_users)
		return;
	RCU_INIT_POINTER(cdx_wg_ops, NULL);
	synchronize_rcu();
	cdx_wg_ops_store.rx_inline(false);
	cdx_wg_put_syms(&cdx_wg_ops_store);
}

static void cdx_wg_rx_inline(bool all)
{
	const struct cdx_wg_ops *o;

	rcu_read_lock();
	o = rcu_dereference(cdx_wg_ops);
	if (o)
		o->rx_inline(all);
	rcu_read_unlock();
}

/* The device a queue of registration `gen` may use, or NULL. Under RCU. */
static struct net_device *cdx_wg_live(const struct cdx_wg_dev *w, u32 gen)
{
	struct net_device *dev;

	if (smp_load_acquire(&w->state) != CDX_WG_OPEN || READ_ONCE(w->gen) != gen)
		return NULL;
	dev = READ_ONCE(w->dev);
	return dev && netif_running(dev) ? dev : NULL;
}

/* The open registration of `dev` and its generation; RTNL or the flowtable
 * transaction held. */
static struct cdx_wg_dev *cdx_wg_find_open(const struct net_device *dev, u32 *gen)
{
	unsigned int i;

	for (i = 0; i < CDX_WG_DEVS; i++) {
		struct cdx_wg_dev *w = &cdx_wg_devs[i];

		if (READ_ONCE(w->state) == CDX_WG_OPEN && w->dev == dev) {
			*gen = w->gen;
			return w;
		}
	}
	return NULL;
}

/* Whether `dev`'s registration is unregistering: what is left of it, its
 * steers among it, the flowtable's worker releases (cdx_wg_dev_del()). */
static bool cdx_wg_find_gone(const struct net_device *dev)
{
	unsigned int i;

	for (i = 0; i < CDX_WG_DEVS; i++)
		if (READ_ONCE(cdx_wg_devs[i].state) == CDX_WG_GONE &&
		    READ_ONCE(cdx_wg_devs[i].dev) == dev)
			return true;
	return false;
}

/* What every queue here shares, on `channel`: WireGuard's work queue, the
 * stashing the classifier's own CPU queues use, and congestion group `cgr`:
 * the seal queues' or the steer queues'.
 *
 * Not held active. A held queue is in no work queue while its portal holds
 * an entry of it, and the portals' prioritized dequeue never picks it there:
 * it gets up to three of the ring's fifteen entries a turn while every queue
 * not held fills the rest, so a seal queue held lost its CPU to the steer
 * queues, whose frames every portal takes, and a tunnel's uploads starved
 * while it downloaded (A508, docs/flowtable/architecture.md). A teardown
 * does not need the hold: it waits out every portal, after the queue retired
 * and before it goes out of service, for what each holds of it
 * (qman_portals_quiesce(), cdx_drain_fqs()), as for an ordered queue, whose
 * spread over every portal a hold would undo (A442). */
static void cdx_wg_fq_opts(struct qm_mcc_initfq *opts, u32 fqid, u16 channel,
			   const struct qman_cgr *cgr)
{
	memset(opts, 0, sizeof(*opts));
	opts->fqid = fqid;
	opts->count = 1;
	opts->we_mask = QM_INITFQ_WE_DESTWQ | QM_INITFQ_WE_FQCTRL |
			QM_INITFQ_WE_CONTEXTB | QM_INITFQ_WE_CONTEXTA |
			QM_INITFQ_WE_CGID;
	opts->fqd.dest.channel = channel;
	opts->fqd.dest.wq = CDX_WG_WQ;
	opts->fqd.fq_ctrl = QM_FQCTRL_CGE;
	opts->fqd.cgid = (u8)cgr->cgrid;
	opts->fqd.context_a.stashing.exclusive =
		QM_STASHING_EXCL_DATA | QM_STASHING_EXCL_ANNOTATION;
	opts->fqd.context_a.stashing.data_cl = NUM_PKT_DATA_LINES_IN_CACHE;
	opts->fqd.context_a.stashing.annotation_cl = NUM_ANN_LINES_IN_CACHE;
}

/* The DPAA ports a WireGuard device's sealed frames may leave by, with cdx's
 * forwarding queues to each: the queues the classifier itself sends on, which
 * return a buffer to its pool instead of confirming it to the driver (the
 * driver's own egress queues confirm every frame, and its confirmation path
 * would look for an skb). Ports are load-once, so the table is filled under
 * the control mutex and RTNL and read without a lock.
 *
 * Each slot also holds what tc runs in software on its port, as the flowtable
 * adapter last noted it (cdx_wg_tc_note()): the CDX_WG_TC_* bits, with the
 * number of the pass that noted them above, in one word read together with
 * the slot's device (cdx_wg_port()). */
#define CDX_WG_PORTS 16
static struct {
	struct net_device *dev;
	struct eth_iface_info *eth;
	unsigned long tc;
} cdx_wg_ports[CDX_WG_PORTS];
static unsigned int cdx_wg_nports;

#define CDX_WG_TC_ALL		(CDX_WG_TC_TX | CDX_WG_TC_RX)
#define CDX_WG_TC_PASS_SHIFT	8
/* The last pass of the tc sample published, 0 while no answer stands: before
 * the first, and from cdx_wg_tc_forget() to the next. Read per frame. */
static unsigned long cdx_wg_tc_now;
/* The pass being noted: numbered from 1, and never reused, so a word a pass
 * noted is never taken for a later one's. RTNL. The word is one machine word,
 * read and written whole, and the count above its eight bits of answer must
 * not wrap: 64 bits, as every kernel cdx builds for has. */
static unsigned long cdx_wg_tc_next = 1;
static_assert(sizeof(unsigned long) == sizeof(u64),
	      "the tc pass count shares a word with the answer and must not wrap");

/* Slot `i` names `dev` from now on. A slot that named another device -- one
 * before it left the table, as a port that left init_net does -- is cleared
 * first and named last, so a reader sees either device with its own fields
 * (cdx_wg_port()); the new one's tc answer starts unknown. RTNL held. */
static void cdx_wg_port_set(unsigned int i, struct net_device *dev,
			    struct eth_iface_info *eth)
{
	ASSERT_RTNL();
	if (cdx_wg_ports[i].dev == dev && cdx_wg_ports[i].eth == eth)
		return;
	WRITE_ONCE(cdx_wg_ports[i].dev, NULL);
	smp_wmb();
	WRITE_ONCE(cdx_wg_ports[i].eth, eth);
	WRITE_ONCE(cdx_wg_ports[i].tc, 0);
	smp_wmb();
	WRITE_ONCE(cdx_wg_ports[i].dev, dev);
}

static void cdx_wg_ports_update(void)
{
	struct dpa_iface_info *iface;
	struct net_device *dev;
	unsigned int n = 0;

	ASSERT_RTNL();
	for_each_netdev(&init_net, dev) {
		if (n == CDX_WG_PORTS)
			break;
		if (!dpa_netdev_is_dpaa(dev))
			continue;
		iface = dpa_get_ifinfo_by_netdev(dev);
		if (!iface || !(iface->if_flags & IF_TYPE_ETHERNET))
			continue;
		cdx_wg_port_set(n, dev, &iface->eth_info);
		n++;
	}
	smp_store_release(&cdx_wg_nports, n);
}

/* `dev`'s forwarding queues if it is a table port, else NULL; and with `tc`,
 * what tc runs on it in software as the answer standing now has it: the last
 * pass published, or the one in progress, which is fresher. Every bit while
 * none stands for the port -- no pass yet, the sample forgotten, a port the
 * last pass did not note -- so that every use of it is refused. The device is
 * read again after the fields: a slot rewritten meanwhile (cdx_wg_port_set())
 * no longer names it, and is no answer. */
static struct eth_iface_info *cdx_wg_port(const struct net_device *dev,
					  unsigned int *tc)
{
	unsigned long now = smp_load_acquire(&cdx_wg_tc_now);
	unsigned int i, n = smp_load_acquire(&cdx_wg_nports);

	for (i = 0; i < n; i++) {
		struct eth_iface_info *eth;
		unsigned long word, pass;

		if (READ_ONCE(cdx_wg_ports[i].dev) != dev)
			continue;
		smp_rmb();
		eth = READ_ONCE(cdx_wg_ports[i].eth);
		word = READ_ONCE(cdx_wg_ports[i].tc);
		smp_rmb();
		if (READ_ONCE(cdx_wg_ports[i].dev) != dev)
			return NULL;
		if (tc) {
			pass = word >> CDX_WG_TC_PASS_SHIFT;
			*tc = now && (pass == now || pass == now + 1) ?
			      (unsigned int)(word & CDX_WG_TC_ALL) : CDX_WG_TC_ALL;
		}
		return eth;
	}
	return NULL;
}

/* Whether a sealed frame or a decrypted packet may go from here straight onto
 * `dev`'s forwarding queues; asked of every frame, under RCU. Only a table
 * port, a DPAA port, which is load-once: the seal's header template holds the
 * device with a reference nothing drops when a device unregisters
 * (wg_fp_build()). */
static bool cdx_wg_can_tx(const struct net_device *dev)
{
	unsigned int tc;

	if (!cdx_wg_port(dev, &tc))
		return false;
	/* A port a hardware qdisc owns (dpa_enable_ceetm()) sends from its
	 * tree's class queues: QMan stops serving the channel the forwarding
	 * queues are on, so a frame put there would wait for the tree to go.
	 * Such a port keeps the slow path, which goes through the tree. Asked
	 * of every frame, so a tree takes effect from the next one. */
	if (READ_ONCE(((struct dpa_priv_s *)netdev_priv(dev))->ceetm_en))
		return false;
	/* Nor do the forwarding queues meet a software qdisc or tc filter: a
	 * port tc runs something on as it sends -- SQM's cake, a police, a
	 * drop filter -- keeps the slow path, which goes through it, and so
	 * does one no answer stands for. Taken from the next pass on. */
	if (tc & CDX_WG_TC_TX)
		return false;
#ifdef CONFIG_NETFILTER_EGRESS
	/* Or a netdev chain on its egress, which __dev_queue_xmit() runs on
	 * all Linux sends there (nf_hook_egress()): asked as the core asks,
	 * of the hook list, from this frame on. */
	if (rcu_access_pointer(dev->nf_hooks_egress))
		return false;
#endif
	return true;
}

/* Whether a steered datagram received on `port` has to take the port's own
 * receive, which runs what the raw forward and WireGuard's receive would
 * skip: tc in software on what the port receives -- SQM's ifb, a police, a
 * filter -- or a netdev chain on its ingress beside the flowtable's own hook
 * (nf_flow_table_ingress_chains()); or nothing to say there is none. Under
 * RCU. */
static bool cdx_wg_rx_tc(const struct net_device *port)
{
	const struct cdx_wg_ops *o = rcu_dereference(cdx_wg_ops);
	unsigned int tc;

	return !cdx_wg_port(port, &tc) || (tc & CDX_WG_TC_RX) || !o ||
	       o->ft_ingress_chains(port);
}

/* The flowtable adapter's tc sample (cdx_wg.h): `dev`'s answer for the pass
 * in progress; a device not in the table is nothing to the fast path. */
void cdx_wg_tc_note(const struct net_device *dev, unsigned int tc)
{
	unsigned int i;

	ASSERT_RTNL();
	for (i = 0; i < cdx_wg_nports; i++)
		if (cdx_wg_ports[i].dev == dev) {
			WRITE_ONCE(cdx_wg_ports[i].tc,
				   cdx_wg_tc_next << CDX_WG_TC_PASS_SHIFT |
				   (tc & CDX_WG_TC_ALL));
			return;
		}
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_tc_note, "ASK_CDX_FLOWTABLE");

/* The pass noted becomes the answer, after every note it made. */
void cdx_wg_tc_publish(void)
{
	ASSERT_RTNL();
	smp_store_release(&cdx_wg_tc_now, cdx_wg_tc_next);
	cdx_wg_tc_next++;
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_tc_publish, "ASK_CDX_FLOWTABLE");

/* No answer stands until a pass is published again: the sampling stopped,
 * and a "no tc" it last said must not outlive it. */
void cdx_wg_tc_forget(void)
{
	WRITE_ONCE(cdx_wg_tc_now, 0);
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_tc_forget, "ASK_CDX_FLOWTABLE");

/* Outer hooks.
 *
 * WireGuard sends its outer packets itself: send4() hands each to
 * ip_local_out(), so the router's output and postrouting hooks see it, and a
 * rule there can drop it, count it, mark it, translate it or reroute it -- a
 * firewall confining where the router may send, a policy blocking a peer. A
 * sealed frame goes from its seal queue straight onto the port and crosses
 * neither. So the seal asks of every packet, with the outer header it would
 * write (cdx_wg_may_send()), whether those hooks let such a packet through
 * untouched, and a frame nothing says that of goes to the device's own
 * transmit, which crosses them (cdx_wg_seal_slow()).
 *
 * The peer's packets are the mirror: in software each arrives on the port and
 * crosses prerouting and input on its way to WireGuard's socket, where a rule
 * can drop, count, limit or mark it -- a firewall confining who may reach the
 * router, a policy blocking one peer. A steered datagram goes from its steer
 * queue to WireGuard and crosses neither. So the steer queue asks the same of
 * every frame, with the peer's outer header (cdx_wg_may_receive()), and one
 * nothing says that of goes to the port's own receive, which crosses them;
 * and a steer goes in, and stays in, only on an answer that clears its tuple
 * (the steer section below).
 *
 * The rules are nf_tables' and x_tables', which only the flowtable adapter
 * walks (ask_flowtable_outer.c), and cdx may not call it. So each header the
 * seal, a steer queue or a steer asks about takes a slot here, claimed without
 * a lock, as a steer is: EMPTY -> CLAIMING by cmpxchg, then the fields and
 * NOTED inside the slot's sequence count. The adapter's worker judges every
 * noted header about once a second and gives its answer with the ruleset it
 * judged it under (cdx_wg_outer_set()); a steer with no answer standing for
 * its tuple has the adapter judge it at once, and keeps that answer the same
 * way (cdx_wg_steer_hooks()); and a frame, sealed or steered, judges its own
 * header, there and then, when the answer it goes by stands no more or is
 * past CDX_WG_OUTER_REFRESH (cdx_wg_outer_rejudge()). Any of them is kept only
 * while its ruleset is still in force (cdx_wg_outer_store()). The seal and
 * the steer queue compare that ruleset with the one in force on every frame
 * (cdx_wg_ruleset_read()): a commit, a table replaced, a chain or program
 * hooked or unhooked makes the next frame's answer stand no more. So does a
 * header not judged yet, one past the last slot, an answer older than
 * CDX_WG_OUTER_TTL -- what is not in the ruleset, the outer conntrack entry
 * above all, is judged afresh each time -- and every header once the adapter
 * forgets them (cdx_wg_outer_forget()): no WireGuard device left, or unload.
 * A frame with no answer standing that does not get one itself is declined,
 * and asks the adapter's worker to judge now (cdx_wg_outer_ask()), so that a
 * commit that leaves the outer packets alone -- an fw4 reload, a set element
 * added -- costs a walk's worth of frames rather than the adapter's next pass.
 *
 * Writers of a slot never meet: the claimer owns a CLAIMING slot, and the
 * answers' stores -- the adapter's worker's, a steer's and a frame's -- write
 * only NOTED ones, under cdx_wg_outer_lock with bottom halves off, as the
 * registration's release does. Readers take a consistent copy through the
 * sequence count; the seal's template and the steer queue hand each its slot
 * back (the cookie, slot + 1), checked against the header every time. `used`
 * is the last ask of a frame xfrm policy let by, or the claim, in jiffies,
 * written at most once a tick: the steers' own asks, and a frame's that
 * policy holds off, are no use of the header -- nothing went past the hooks
 * for them -- and leave it be, so the outer conntrack entry is pushed out for
 * frames that could have gone past alone. */
enum {
	CDX_WG_OUTER_EMPTY,
	CDX_WG_OUTER_CLAIMING,
	CDX_WG_OUTER_NOTED,
};

static struct cdx_wg_outer_slot {
	unsigned int state;
	seqcount_t seq;
	struct cdx_wg_outer outer;
	struct cdx_wg_ruleset rs;
	unsigned long judged;
	bool answered;
	bool clear;
	unsigned long used;
	/* When a frame last set out to judge the header itself, in jiffies
	 * (cdx_wg_outer_rejudge()): claimed by cmpxchg, so one frame walks. */
	unsigned long tried;
	/* Whether xfrm policy lets the header's packets by untransformed
	 * (cdx_wg_outer_plain()), and the namespace's policy generation that
	 * answer was looked up under, plus one: 0 for none yet; and the device
	 * it was looked up for (cdx_wg_outer_xfrm_oif()), so that an answer
	 * for one device is never taken for another's. */
	u64 xfrm_gen;
	int xfrm_oif;
	bool xfrm_plain;
} cdx_wg_outers[CDX_WG_OUTERS];
/* Taken with bottom halves off, from process context and from a frame's
 * store in softirq alike. */
static DEFINE_SPINLOCK(cdx_wg_outer_lock);

static bool cdx_wg_outer_same(const struct cdx_wg_outer *a,
			      const struct cdx_wg_outer *b)
{
	return a->wg == b->wg && a->port == b->port &&
	       a->saddr == b->saddr && a->daddr == b->daddr &&
	       a->sport == b->sport && a->dport == b->dport &&
	       a->mark == b->mark && a->rx == b->rx;
}

/* A slot's answer for a header (cdx_wg_outer_answer()): it holds another
 * header or none; it keeps the header's frames off the seal, under the
 * ruleset in force; it clears them; or it holds no answer under the ruleset
 * in force -- none yet, one judged under another, one older than
 * CDX_WG_OUTER_TTL -- which keeps them off too, until one is judged. */
enum {
	CDX_WG_OUTER_OTHER = -1,
	CDX_WG_OUTER_HELD,
	CDX_WG_OUTER_CLEAR,
	CDX_WG_OUTER_UNJUDGED,
};

/* The adapter's, while it is loaded (cdx_wg_outer_judge_on()): a pass of its
 * worker, now (ft_wg_outer_kick()), asked at most once a
 * CDX_WG_OUTER_ASK_GAP -- frames declined by a commit wait one walk, and a
 * stream of commits costs at most fifty passes a second; and its judgement
 * of one header, here and now (ft_wg_outer_judge_now()), which a steer's
 * worker asks under RCU when no answer stands for its tuple, so that the
 * steer goes in in that pass (cdx_wg_steer_hooks()), and a frame, sealed or
 * steered, asks in softirq of the header it carries
 * (cdx_wg_outer_rejudge()). */
static void (__rcu *cdx_wg_outer_judge)(void);
static int (__rcu *cdx_wg_outer_judge_now)(const struct cdx_wg_outer *o, bool refresh,
					   struct cdx_wg_ruleset *rs);
/* The age past which a frame judges the answer it goes by again itself
 * (cdx_wg_outer_rejudge()): half of CDX_WG_OUTER_TTL. The adapter's worker
 * gives an answer again once it is a second old, so while the worker keeps
 * its pace no frame walks. It does not keep it under every load: under a
 * saturating download its passes started up to 3.2 s late at nice 0 on the
 * shared unbound queue and 2.2 s late at nice -20 on cdx's control queue
 * (cdx_ctl_wq), while an answer rejudged at a second lasts three. The
 * frames that go by an answer renew it instead, well before it runs out --
 * one walk a header every CDX_WG_OUTER_REFRESH at most. */
#define CDX_WG_OUTER_REFRESH	(CDX_WG_OUTER_TTL / 2)
static unsigned long cdx_wg_outer_asked;
#define CDX_WG_OUTER_ASK_GAP	max(HZ / 50, 1)

/* The steers' tick, now: an answer for a peer's packets came or changed. */
static void cdx_wg_steer_kick(void);

/* What slot `s` says of header `o` under ruleset `now`, as above, and when
 * that answer was judged into *judged. Under RCU in softirq, or with bottom
 * halves off in process context. */
static int cdx_wg_outer_answer(struct cdx_wg_outer_slot *s,
			       const struct cdx_wg_outer *o,
			       const struct cdx_wg_ruleset *now,
			       unsigned long *judged_at)
{
	struct cdx_wg_ruleset rs;
	unsigned long judged;
	unsigned int seq;
	bool same, answered, clear;

	do {
		seq = read_seqcount_begin(&s->seq);
		same = READ_ONCE(s->state) == CDX_WG_OUTER_NOTED &&
		       cdx_wg_outer_same(&s->outer, o);
		rs = s->rs;
		judged = s->judged;
		answered = s->answered;
		clear = s->clear;
	} while (read_seqcount_retry(&s->seq, seq));
	if (!same)
		return CDX_WG_OUTER_OTHER;
	*judged_at = judged;
	if (!answered || !cdx_wg_ruleset_eq(&rs, now) ||
	    !time_before(jiffies, judged + CDX_WG_OUTER_TTL))
		return CDX_WG_OUTER_UNJUDGED;
	return clear ? CDX_WG_OUTER_CLEAR : CDX_WG_OUTER_HELD;
}

/* Whether slot `s` still holds header `o`. cdx_wg_outer_lock held, which
 * keeps a noted slot's fields still: only a claimer writes any other. */
static bool cdx_wg_outer_holds(struct cdx_wg_outer_slot *s,
			       const struct cdx_wg_outer *o)
{
	lockdep_assert_held(&cdx_wg_outer_lock);
	return smp_load_acquire(&s->state) == CDX_WG_OUTER_NOTED &&
	       cdx_wg_outer_same(&s->outer, o);
}

/* Slot `s` keeps `plain`, whether xfrm policy lets header `o` by, as looked up
 * for device `oif` under the namespace's policy generation `gen` (plus one,
 * read before the lookup), if it still holds `o` (cdx_wg_outer_plain()) and
 * keeps no answer from a later generation: the generation only grows, so a
 * lookup that finished after another frame's, made since a policy change,
 * is the staler of the two. A frame, sealed or steered, in softirq; or a
 * steer's worker with bottom halves off. */
static void cdx_wg_outer_keep(struct cdx_wg_outer_slot *s,
			      const struct cdx_wg_outer *o, u64 gen, int oif,
			      bool plain)
{
	spin_lock_bh(&cdx_wg_outer_lock);
	if (cdx_wg_outer_holds(s, o) && s->xfrm_gen <= gen) {
		write_seqcount_begin(&s->seq);
		s->xfrm_gen = gen;
		s->xfrm_oif = oif;
		s->xfrm_plain = plain;
		write_seqcount_end(&s->seq);
	}
	spin_unlock_bh(&cdx_wg_outer_lock);
}

/* The slot holding `o`, or one claimed for it, with its answer in *answer and
 * when that was judged in *judged: a claimed one has none yet. -1 with every
 * slot taken, or past exit. As cdx_wg_outer_answer() is called. Asked only
 * once xfrm policy let the header by, looked up for device `xfrm_oif` under
 * the namespace's policy generation `xfrm_gen` (plus one, read before the
 * lookup): a claimed slot keeps that answer (cdx_wg_outer_plain()), and so
 * does a found one keeping another generation's, so that the asking frame
 * does not look it up again. */
static int cdx_wg_outer_find(const struct cdx_wg_outer *o,
			     const struct cdx_wg_ruleset *now, int *answer,
			     unsigned long *judged, u64 xfrm_gen, int xfrm_oif)
{
	struct cdx_wg_outer_slot *s;
	unsigned int seq;
	int i, slot = -1, r;
	bool kept;

	*answer = CDX_WG_OUTER_UNJUDGED;
	*judged = 0;
	for (i = 0; i < CDX_WG_OUTERS; i++) {
		s = &cdx_wg_outers[i];
		switch (smp_load_acquire(&s->state)) {
		case CDX_WG_OUTER_EMPTY:
			if (slot < 0)
				slot = i;
			break;
		case CDX_WG_OUTER_NOTED:
			r = cdx_wg_outer_answer(s, o, now, judged);
			if (r == CDX_WG_OUTER_OTHER)
				break;
			*answer = r;
			do {
				seq = read_seqcount_begin(&s->seq);
				kept = s->xfrm_gen == xfrm_gen &&
				       s->xfrm_oif == xfrm_oif && s->xfrm_plain;
			} while (read_seqcount_retry(&s->seq, seq));
			if (!kept)
				cdx_wg_outer_keep(s, o, xfrm_gen, xfrm_oif, true);
			return i;
		}
	}
	if (slot < 0 || READ_ONCE(cdx_wg_stopping))
		return -1;
	s = &cdx_wg_outers[slot];
	/* Lost to another CPU: the next frame looks again. */
	if (cmpxchg(&s->state, CDX_WG_OUTER_EMPTY, CDX_WG_OUTER_CLAIMING) !=
	    CDX_WG_OUTER_EMPTY)
		return -1;
	write_seqcount_begin(&s->seq);
	s->outer = *o;
	memset(&s->rs, 0, sizeof(s->rs));
	s->judged = 0;
	s->answered = false;
	s->clear = false;
	s->xfrm_gen = xfrm_gen;
	s->xfrm_oif = xfrm_oif;
	s->xfrm_plain = true;
	WRITE_ONCE(s->used, jiffies);
	/* The claiming frame may judge the header at once. */
	WRITE_ONCE(s->tried, jiffies - CDX_WG_OUTER_ASK_GAP);
	/* NOTED lets the answers' stores in, which take the lock and not the
	 * claim: published after the write is closed, so that none opens its
	 * own on the count while this one is open. */
	write_seqcount_end(&s->seq);
	smp_store_release(&s->state, CDX_WG_OUTER_NOTED);
	return slot;
}

/* A frame was declined for want of an answer: the adapter's worker now, unless
 * it was asked within CDX_WG_OUTER_ASK_GAP. Softirq. */
static void cdx_wg_outer_ask(void)
{
	unsigned long last = READ_ONCE(cdx_wg_outer_asked);
	void (*judge)(void);

	if (time_before(jiffies, last + CDX_WG_OUTER_ASK_GAP) ||
	    cmpxchg(&cdx_wg_outer_asked, last, jiffies) != last)
		return;
	rcu_read_lock();
	judge = rcu_dereference(cdx_wg_outer_judge);
	if (judge)
		judge();
	rcu_read_unlock();
}

void cdx_wg_outer_judge_on(void (*pass)(void),
			   int (*judge)(const struct cdx_wg_outer *o, bool refresh,
					struct cdx_wg_ruleset *rs))
{
	rcu_assign_pointer(cdx_wg_outer_judge, pass);
	rcu_assign_pointer(cdx_wg_outer_judge_now, judge);
	if (!pass || !judge)
		synchronize_rcu();
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_outer_judge_on, "ASK_CDX_FLOWTABLE");

static int cdx_wg_outer_store(unsigned int i, const struct cdx_wg_outer *outer,
			      const struct cdx_wg_ruleset *rs, bool clear,
			      unsigned long walked);

/* Slot `i`'s answer for header `o`, judged by a frame that goes by it: one
 * that stands no more -- a header just noted, a commit, its age -- or one
 * past CDX_WG_OUTER_REFRESH. The adapter's worker cannot be relied on to give
 * it in time, nor the steers' tick, both process context (cdx_ctl_wq), which a
 * saturating download makes share every CPU with its portal's poll; the
 * frames that need the answer can. One frame a slot judges, at
 * most once a CDX_WG_OUTER_ASK_GAP, whichever claims it, and decides itself
 * by what it judged; the frames meanwhile, and every frame while no adapter
 * is loaded or the walk gives no answer, go by `r`, the answer they found:
 * the safety bound is still the age the answer is judged at. A walk that
 * found no conntrack entry, or no memory, in softirq is no answer either: the
 * worker's is kept for the one, and the other says nothing of the hooks. The
 * frame went past the hooks, or is about to, as the frames before it did, so
 * the walk pushes the outer conntrack entry out as those packets would have.
 * A peer's answer that changed kicks the steers' tick, as the worker's does
 * (cdx_wg_outer_set()). Softirq, under RCU. */
static int cdx_wg_outer_rejudge(unsigned int i, const struct cdx_wg_outer *o,
				int r)
{
	int (*judge)(const struct cdx_wg_outer *o, bool refresh,
		     struct cdx_wg_ruleset *rs);
	struct cdx_wg_outer_slot *s = &cdx_wg_outers[i];
	unsigned long tried = READ_ONCE(s->tried), walked;
	struct cdx_wg_ruleset rs;
	int rc, changed;

	if (time_before(jiffies, tried + CDX_WG_OUTER_ASK_GAP) ||
	    cmpxchg(&s->tried, tried, jiffies) != tried)
		return r;
	judge = rcu_dereference(cdx_wg_outer_judge_now);
	if (!judge)
		return r;
	walked = jiffies;
	rc = judge(o, true, &rs);
	/* A ruleset moving under every walk, or one that moved since, which
	 * the next frame finds; no outer entry; an allocation that could not
	 * wait. */
	if (rc == -EAGAIN || rc == -ENOENT || rc == -ENOMEM)
		return r;
	changed = cdx_wg_outer_store(i, o, &rs, !rc, walked);
	if (changed < 0)
		return r;
	if (changed && o->rx)
		cdx_wg_steer_kick();
	return rc ? CDX_WG_OUTER_HELD : CDX_WG_OUTER_CLEAR;
}

static bool cdx_wg_outer_xfrm_plain(const struct cdx_wg_outer *o, int oif);
static int cdx_wg_outer_xfrm_oif(const struct cdx_wg_outer *o);
static bool cdx_wg_outer_plain(unsigned int i, const struct cdx_wg_outer *o);

/* Whether `port`'s namespace has an l3mdev (VRF) master device
 * (cdx_net_l3mdev()), which keeps every frame of its tunnels off the seal and
 * the steers. Linux runs an enslaved port's packets past hooks the adapter's
 * judge does not probe -- a received one crosses prerouting a second time,
 * and input, with the master as its device, and a sent one crosses output and
 * postrouting with the master (drivers/net/vrf.c), so a rule on
 * `iifname <vrf>` would be missed -- and a WireGuard socket bound to no
 * device takes a VRF's packets only with udp_l3mdev_accept set, which the
 * steer's owner check (wg_fastpath_owns()) does not read. A port in no VRF is
 * no safer: a route leaked across VRFs can deliver its packets to an address
 * held in one, whose master is then the device inbound policy is matched
 * against rather than loopback. Read on every frame and at the steers' tick,
 * so a VRF made or removed, or the port enslaved or released, takes effect on
 * the next frame. */
static bool cdx_wg_vrf(const struct net_device *port)
{
	return cdx_net_l3mdev(dev_net(port));
}

/* Whether a frame was held for a port outside init_net since a table port
 * last registered (cdx_wg_foreign()). */
static bool cdx_wg_foreign_said;

/* Whether `port` is outside init_net, the one namespace whose devices, routes
 * and VRFs cdx follows (cdx_net_l3mdev() says any other has a VRF), which
 * keeps every frame of its tunnels off the seal and the steers: a WireGuard
 * device moved into init_net keeps its socket, and so its outer packets, in
 * the namespace it was made in. A held frame leaves no trace of its own, so
 * the first one held says so, naming the port, and the next only after a
 * table port has registered again, as moving between namespaces does
 * (cdx_wg_netdev_event()). A steer held for it says why as it is held
 * (cdx_wg_steer_hooks()). Asked of every frame, before cdx_wg_vrf(). */
static bool cdx_wg_foreign(const struct net_device *port)
{
	if (net_eq(dev_net(port), &init_net))
		return false;
	if (!READ_ONCE(cdx_wg_foreign_said) && !xchg(&cdx_wg_foreign_said, true))
		pr_info("cdx: WireGuard port %s is not in init_net: its seal and steers stay in software\n",
			netdev_name(port));
	return true;
}

/* Whether `port` hands what it receives to a receive handler an upper device
 * registered on it: an ipvlan's or a macvlan's riding it, a bridge's or a
 * bond's it is a port of, a macsec device's. Linux offers every frame the port
 * receives to that handler before IP sees it (__netif_receive_skb_core()), and
 * the handler may keep it, hand it on as another device's or pass it with
 * copies made: an ipvlan in l2 or l3 mode takes what is addressed to a slave's
 * address (ipvlan_handle_mode_l3()), one in l3s mode routes it as that slave,
 * in the slave's namespace, and has input see it there (ipvlan_l3_rcv(),
 * ipvlan_nf_input()); a macvlan takes what is addressed to its MAC, all of it
 * in passthru mode (macvlan_handle_frame()) -- and ARP, answering for every
 * local address by default, may have given out a macvlan's MAC for the
 * router's own. The socket that takes the peer's packets, its inbound policy
 * check and the rules that see them are then another device's, which neither
 * steer admission nor the owner check (wg_fastpath_owns()) follows, and
 * nothing short of the handler tells which frames it keeps. Only what the
 * port receives: sent packets meet no receive handler. Registered with no
 * event the steers hear, and an ipvlan's mode changed with none at all, so
 * read off the port on every steered frame and at the steers' tick; the
 * pointer is only tested. */
static bool cdx_wg_rx_handled(const struct net_device *port)
{
	return rcu_access_pointer(port->rx_handler) != NULL;
}

/* Whether a frame with outer header `o` may go past the router's hooks now:
 * only while its port is in init_net (cdx_wg_foreign()) and that namespace has
 * no VRF (cdx_wg_vrf()), a peer's arrives on a port with no receive handler
 * (cdx_wg_rx_handled()), xfrm policy lets
 * its packets by untransformed (cdx_wg_outer_plain()), and an answer for it
 * clears it under the ruleset in force. A frame any of those holds
 * off goes the slow way whatever the hooks say, so it asks the adapter
 * nothing, claims no slot for a header that has none, and does not count as
 * use of a slot that has one: an idle slot is freed, and no pass judges a
 * header only such frames carry. Asked of every frame, in softirq under RCU;
 * *cookie keeps the slot found for the header. A frame, sealed or steered,
 * judges its header itself when the answer it found stands no more or is
 * past CDX_WG_OUTER_REFRESH, so that an answer in use never runs out while
 * frames go by it. */
static bool cdx_wg_outer_may(const struct cdx_wg_outer *o, unsigned long *cookie)
{
	unsigned long c = READ_ONCE(*cookie), judged = 0;
	struct cdx_wg_outer_slot *s;
	struct cdx_wg_ruleset now;
	int i = -1, r = CDX_WG_OUTER_OTHER;

	if (cdx_wg_foreign(o->port) || cdx_wg_vrf(o->port) ||
	    (o->rx && cdx_wg_rx_handled(o->port)))
		return false;
	cdx_wg_ruleset_read(&now);
	if (c && c <= CDX_WG_OUTERS) {
		i = (int)c - 1;
		r = cdx_wg_outer_answer(&cdx_wg_outers[i], o, &now, &judged);
	}
	if (r == CDX_WG_OUTER_OTHER) {
		u64 gen = xfrm_flowtable_genid(dev_net(o->port)) + 1;
		int oif = cdx_wg_outer_xfrm_oif(o);

		/* Looked up on each such frame until one is let by: the slow
		 * way it takes makes the same lookup. A slot claimed now keeps
		 * the answer. */
		if (!cdx_wg_outer_xfrm_plain(o, oif))
			return false;
		/* Every slot taken waits for the adapter to free one: an idle
		 * header, FT_WG_OUTER_IDLE on. */
		i = cdx_wg_outer_find(o, &now, &r, &judged, gen, oif);
		if (i < 0)
			return false;
		WRITE_ONCE(*cookie, i + 1);
	}
	if (!cdx_wg_outer_plain(i, o))
		return false;
	s = &cdx_wg_outers[i];
	if (READ_ONCE(s->used) != jiffies)
		WRITE_ONCE(s->used, jiffies);
	if (r == CDX_WG_OUTER_UNJUDGED ||
	    !time_before(jiffies, judged + CDX_WG_OUTER_REFRESH))
		r = cdx_wg_outer_rejudge(i, o, r);
	if (r == CDX_WG_OUTER_UNJUDGED)
		cdx_wg_outer_ask();
	return r == CDX_WG_OUTER_CLEAR;
}

/* Whether the seal may send a frame with outer header `o` now (struct
 * wg_fastpath_outer), past output and postrouting. Asked of every packet; the
 * template's cookie keeps the slot found for its header. Never while a policy
 * covering the tunnel's outer addresses, or a blocking default, would act on
 * the packet in WireGuard's own send (cdx_wg_outer_xfrm_plain()), which
 * routes each outer packet through the output policy lookup, and a sealed
 * frame would skip it. A policy change is seen by the next packet, so one
 * added under a standing template turns it to the device's transmit. */
static bool cdx_wg_may_send(const struct wg_fastpath_outer *o,
			    unsigned long *cookie)
{
	const struct cdx_wg_outer outer = {
		.wg = o->wg_dev, .port = o->dev,
		.saddr = o->saddr, .daddr = o->daddr,
		.sport = o->sport, .dport = o->dport, .mark = o->mark,
	};

	return cdx_wg_outer_may(&outer, cookie);
}

/* Whether registration `dev` is open, which under RCU keeps the device until
 * the read section ends (cdx_wg_netdev_event()). */
static bool cdx_wg_dev_open_rcu(const struct net_device *dev)
{
	unsigned int i;

	for (i = 0; i < CDX_WG_DEVS; i++)
		if (smp_load_acquire(&cdx_wg_devs[i].state) == CDX_WG_OPEN &&
		    READ_ONCE(cdx_wg_devs[i].dev) == dev)
			return true;
	return false;
}

int cdx_wg_outer_get(unsigned int i, struct cdx_wg_outer *outer,
		     unsigned long *used)
{
	struct cdx_wg_outer_slot *s;
	unsigned int seq;
	bool noted;

	RCU_LOCKDEP_WARN(!rcu_read_lock_held(), "WireGuard outer slot read outside RCU");
	if (i >= CDX_WG_OUTERS)
		return 0;
	s = &cdx_wg_outers[i];
	do {
		seq = read_seqcount_begin(&s->seq);
		noted = READ_ONCE(s->state) == CDX_WG_OUTER_NOTED;
		*outer = s->outer;
	} while (read_seqcount_retry(&s->seq, seq));
	/* A slot being released has its header cleared before it reads EMPTY
	 * (cdx_wg_outer_release()): none. */
	if (!noted || !outer->wg)
		return 0;
	*used = READ_ONCE(s->used);
	return cdx_wg_dev_open_rcu(outer->wg) ? 1 : -ENODEV;
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_outer_get, "ASK_CDX_FLOWTABLE");

/* Slot `s` free: its header, ruleset and answer cleared, and xfrm_gen, which
 * gates xfrm_oif and xfrm_plain, so those two are left as they are; `used`
 * and `tried` are set again by the next claim. EMPTY lets a claimer in, which
 * takes no lock: published after the write is closed, so that no claim opens
 * its own on the count while this one is open. A reader between the two finds
 * the slot NOTED with no header, which matches none and reads as none
 * (cdx_wg_outer_get()). cdx_wg_outer_lock held, which holds bottom halves
 * off. */
static void cdx_wg_outer_release(struct cdx_wg_outer_slot *s)
{
	lockdep_assert_held(&cdx_wg_outer_lock);
	write_seqcount_begin(&s->seq);
	memset(&s->outer, 0, sizeof(s->outer));
	memset(&s->rs, 0, sizeof(s->rs));
	s->judged = 0;
	s->answered = false;
	s->clear = false;
	s->xfrm_gen = 0;
	write_seqcount_end(&s->seq);
	smp_store_release(&s->state, CDX_WG_OUTER_EMPTY);
}

/* Whether xfrm policy lets the packets of header `o` by with no transform,
 * looked up on their own outer flow as Linux would look them up: a sent one
 * as WireGuard's send routes it (ip_route_output_flow() with its socket: the
 * pair, UDP, its mark, leaving by the port), a peer's as the socket's receive
 * checks it (xfrm4_policy_check() in udp_queue_rcv_one_skb(), ahead of
 * WireGuard's encap_rcv: the pair, UDP, delivered locally). A policy that
 * selects some other flow -- another site's IPsec tunnel -- has no say; one
 * that covers the tunnel's outer addresses with a transform or a block, or a
 * blocking default with none covering them, keeps the frames off the fast
 * path, which would skip that check (xfrm_flowtable_out_plain(),
 * xfrm_flowtable_in_plain(), as the flowtable's own admission asks). A port
 * set to disable_xfrm or disable_policy, which Linux exempts, is asked all
 * the same: held off, never let through. `oif` is the flow's device,
 * cdx_wg_outer_xfrm_oif(). Never sleeps. */
static bool cdx_wg_outer_xfrm_plain(const struct cdx_wg_outer *o, int oif)
{
	struct flowi fl = {};

	fl.u.ip4.saddr = o->saddr;
	fl.u.ip4.daddr = o->daddr;
	fl.u.ip4.fl4_sport = o->sport;
	fl.u.ip4.fl4_dport = o->dport;
	fl.u.ip4.flowi4_proto = IPPROTO_UDP;
	fl.u.ip4.flowi4_mark = o->mark;
	fl.u.ip4.flowi4_oif = oif;
	if (o->rx) {
		fl.u.ip4.flowi4_iif = o->port->ifindex;
		return xfrm_flowtable_in_plain(dev_net(o->port), &fl, AF_INET);
	}
	return xfrm_flowtable_out_plain(dev_net(o->port), &fl, AF_INET);
}

/* The device, by index, a policy's `dev` selector is matched against for the
 * packets of header `o`: for a sent packet the port it leaves by; for a
 * peer's, the device of the local route that delivers it: loopback, as a
 * namespace with a VRF is held off the fast path before this is asked
 * (cdx_wg_vrf()); a VRF made between that check and this lookup is seen by
 * the next frame, which is held. Never sleeps. */
static int cdx_wg_outer_xfrm_oif(const struct cdx_wg_outer *o)
{
	if (!o->rx)
		return o->port->ifindex;
	return LOOPBACK_IFINDEX;
}

/* cdx_wg_outer_xfrm_plain() for header `o` in slot `i`: what the slot keeps,
 * while the namespace's policy generation it was looked up under stands
 * (xfrm_flowtable_genid(), which every policy linked or unlinked and every
 * default set moves) and the flow's device is the one it was looked up for;
 * else looked up now and kept. The generation is read before the lookup, so
 * an answer kept under one a change has moved past since is looked up again
 * by the next frame. A frame, sealed or steered, in softirq under RCU. */
static bool cdx_wg_outer_plain(unsigned int i, const struct cdx_wg_outer *o)
{
	struct cdx_wg_outer_slot *s = &cdx_wg_outers[i];
	u64 gen = xfrm_flowtable_genid(dev_net(o->port)) + 1, kept;
	int oif = cdx_wg_outer_xfrm_oif(o), kept_oif;
	unsigned int seq;
	bool same, plain;

	do {
		seq = read_seqcount_begin(&s->seq);
		same = READ_ONCE(s->state) == CDX_WG_OUTER_NOTED &&
		       cdx_wg_outer_same(&s->outer, o);
		kept = s->xfrm_gen;
		kept_oif = s->xfrm_oif;
		plain = s->xfrm_plain;
	} while (read_seqcount_retry(&s->seq, seq));
	if (same && kept == gen && kept_oif == oif)
		return plain;
	plain = cdx_wg_outer_xfrm_plain(o, oif);
	cdx_wg_outer_keep(s, o, gen, oif, plain);
	return plain;
}

/* Slot `i`'s answer, if it still holds `outer` and `rs` is still the ruleset
 * in force: `clear`, from a walk that read the facts at `walked`, in jiffies,
 * taken before it began. Three judges answer, the adapter's worker, a steer's
 * (cdx_wg_steer_hooks()) and a frame (cdx_wg_outer_rejudge()), and an answer
 * must not displace one another gave on later facts, nor stand longer than
 * the facts it read allow:
 * - a walk under a ruleset a commit has since replaced is dropped: frames
 *   would decline it, and the worker, which judged this header under what is
 *   in force, would see no reason to judge it again before FT_OUTER_REJUDGE;
 * - so is a walk older than the slot's answer -- a worker's that sat in
 *   cond_resched() while a frame judged the header -- and one whose facts
 *   are CDX_WG_OUTER_TTL old already;
 * - and the answer's age is counted from `walked`, so what it read of the
 *   outer conntrack entry is never older than CDX_WG_OUTER_TTL while a frame
 *   goes by it.
 * Read under the lock every store takes, so a stale answer is only ever
 * dropped. Negative when nothing was stored, else whether the answer is other
 * than what a steer last found there. Process context or softirq. */
static int cdx_wg_outer_store(unsigned int i, const struct cdx_wg_outer *outer,
			      const struct cdx_wg_ruleset *rs, bool clear,
			      unsigned long walked)
{
	struct cdx_wg_outer_slot *s;
	struct cdx_wg_ruleset now;
	int changed = -1;

	if (i >= CDX_WG_OUTERS)
		return -1;
	s = &cdx_wg_outers[i];
	spin_lock_bh(&cdx_wg_outer_lock);
	cdx_wg_ruleset_read(&now);
	if (cdx_wg_outer_holds(s, outer) && cdx_wg_ruleset_eq(rs, &now) &&
	    !(s->answered && time_before(walked, s->judged)) &&
	    time_before(jiffies, walked + CDX_WG_OUTER_TTL)) {
		/* Other than what a steer last found here: none, another
		 * verdict, or one no longer standing -- under another ruleset,
		 * or past its age. */
		changed = !s->answered || s->clear != clear ||
			  !cdx_wg_ruleset_eq(&s->rs, rs) ||
			  !time_before(jiffies, s->judged + CDX_WG_OUTER_TTL);
		write_seqcount_begin(&s->seq);
		s->rs = *rs;
		s->judged = walked;
		s->answered = true;
		s->clear = clear;
		write_seqcount_end(&s->seq);
	}
	spin_unlock_bh(&cdx_wg_outer_lock);
	return changed;
}

void cdx_wg_outer_set(unsigned int i, const struct cdx_wg_outer *outer,
		      const struct cdx_wg_ruleset *rs, bool clear,
		      unsigned long walked)
{
	/* A steer an answer holds comes out, and one that waits on an answer
	 * the worker could not give goes in (the steer section): the tick
	 * looks now, not at its next second. */
	if (cdx_wg_outer_store(i, outer, rs, clear, walked) > 0 && outer->rx)
		cdx_wg_steer_kick();
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_outer_set, "ASK_CDX_FLOWTABLE");

void cdx_wg_outer_free(unsigned int i, const struct cdx_wg_outer *outer)
{
	if (i >= CDX_WG_OUTERS)
		return;
	spin_lock_bh(&cdx_wg_outer_lock);
	if (cdx_wg_outer_holds(&cdx_wg_outers[i], outer))
		cdx_wg_outer_release(&cdx_wg_outers[i]);
	spin_unlock_bh(&cdx_wg_outer_lock);
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_outer_free, "ASK_CDX_FLOWTABLE");

/* Every noted slot of WireGuard device `wg`, or every one when NULL. */
static void cdx_wg_outers_drop(const struct net_device *wg)
{
	unsigned int i;

	spin_lock_bh(&cdx_wg_outer_lock);
	for (i = 0; i < CDX_WG_OUTERS; i++) {
		struct cdx_wg_outer_slot *s = &cdx_wg_outers[i];

		if (smp_load_acquire(&s->state) == CDX_WG_OUTER_NOTED &&
		    (!wg || s->outer.wg == wg))
			cdx_wg_outer_release(s);
	}
	spin_unlock_bh(&cdx_wg_outer_lock);
}

void cdx_wg_outer_forget(void)
{
	cdx_wg_outers_drop(NULL);
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_outer_forget, "ASK_CDX_FLOWTABLE");

/* Receive steers for WireGuard peers.
 *
 * A peer's packets arrive on the port its sealed frames leave by, addressed to
 * the router, so they miss every classifier table and end in the port's
 * Ethernet distribution -- which hashes only the L2 pair, the same for every
 * tunnel behind one upstream gateway, so every tunnel lands on one queue and
 * one CPU, through the exception policer. The seal reports the outer tuple it
 * wrote; its reverse is the peer's, and a classifier entry for that exact
 * tuple (cdx_ehash_steer4_add()) enqueues it, unmodified, to a frame queue of
 * the slot's own on a CPU picked round robin (struct cdx_wg_rxq below), whose
 * dequeue hands the datagram straight to WireGuard, as its socket would --
 * without the IP input, routing, netfilter and socket lookup the stack spends
 * on every packet.
 *
 * Security: a steered tuple skips the exception policer
 * CDX_EXPT_ETH_RATELIMIT, and its datagrams skip the IP stack: routing,
 * whose reverse-path filter the tuple passes by construction -- the port is
 * the one the router routes the peer's address out of -- conntrack, and the
 * netfilter PREROUTING and INPUT hooks. Only an established peer's exact
 * five-tuple is ever steered, the one the router itself just sealed for, and
 * WireGuard authenticates every datagram it takes. The hooks are not skipped
 * where they could act: a steer goes in, and stays in, only on the adapter's
 * answer that every rule at prerouting and input lets the peer's packets on
 * that tuple through untouched -- as later packets of their outer conntrack
 * entry, so `ct state established` reads as it would (the outer hooks section
 * above) -- and every frame of it asks that answer again, under the ruleset in
 * force (cdx_wg_may_receive()), judging it afresh itself once it stands no
 * more or is half its age (cdx_wg_outer_rejudge()). A frame nothing clears
 * goes to the port's own receive, which crosses them; a steer an answer holds
 * comes out, its tuple kept HELD until one clears it. The frames that did go
 * past are what the outer conntrack entry is pushed out for, as they would
 * have pushed it. Nor
 * are tc and the netdev family skipped: while tc runs anything in software on
 * what the port receives, or a netdev chain hooks its ingress beside the
 * flowtable's own hook, or nothing says neither does, every steered datagram
 * goes to the port's own receive, which runs them (cdx_wg_rx_tc()) -- SQM's
 * ifb shaping the download, a police, a drop filter or rule.
 *
 * The fast path only notes a tuple: it claims an empty slot without a lock
 * (EMPTY -> CLAIMING by cmpxchg, the fields written, then PENDING with
 * release) and schedules the worker. Everything after that -- the install,
 * the delete, every transition out of PENDING, INSTALLED, FAILED or HELD, and
 * the slot's `ct` and `rxq` -- happens under the control mutex. The fast path reads the
 * fields of a slot it does not own racily: a torn read can only make it skip
 * one claim, which the next frame makes again.
 *
 * Neither netdev is referenced. `wg` is compared by the slot: the worker
 * installs only for a device registered here and open, and cdx_wg_dev_del()
 * drops every slot of the device before its registration goes. The queue's
 * dequeue does follow its device, and so may not rely on that drop -- which
 * can come after the device has unregistered -- but only on this file's own
 * unregister notifier: see cdx_wg_rxq_dev(). `port` is a DPAA port, which is
 * load-once (cdx_wg_ports above).
 *
 * A steer stands only while a current peer sends from its tuple to the
 * device's listen port (wg_fastpath_owns()): nothing reports a changed listen
 * port, a removed peer or a roamed endpoint, and a stale steer would keep its
 * path past the policer and the hooks to WireGuard. So the worker installs
 * nothing WireGuard does not own -- a frame sealed with a header built before
 * the change notes the old tuple again -- and a tick every second while a
 * slot holds a tuple takes out every steer it no longer owns
 * (cdx_wg_steer_tick_fn()): within about a second, the tick's period, of the
 * change. The same tick installs a FAILED slot again once its backoff is
 * over, a second doubling with every failure to a minute: a full bucket, no
 * memory or the restart latch, which a later try outlasts.
 *
 * Nor does a steer stand where the router's prerouting or input hooks could
 * act on its peer's packets (cdx_wg_steer_hooks()). The worker installs a
 * noted tuple only on the adapter's answer that clears it -- every new tuple
 * having none, the adapter judges it there and then, so the steer goes in in
 * that pass. With an answer that holds it, or none to be had -- no adapter, a
 * ruleset moving under every walk -- the slot keeps the tuple HELD, so the
 * seal does not note it again, and the tick installs it once an answer
 * clears it: its own judgement each second, or at once on the worker's,
 * which kicks the tick (cdx_wg_outer_set()). An installed steer an answer
 * comes to hold has its entry taken out by the tick, its frames meanwhile sent
 * to the port's own receive one by one; its queue stays the slot's, what it
 * still holds going to the stack, for the install that feeds it again: the
 * hooks coming and going tear no queue down under traffic (A442). One whose
 * answer is only stale -- a commit, its age -- stays, its next frame judging it
 * afresh. A slot's entry
 * and queue go with the slot, every way it goes, and the slot with its
 * registration -- unregistration, the adapter's unload, exit -- so none
 * outlives the device; an entry the delete could not prove unlinked keeps its
 * queue for the restart that settles it (cdx_wg_rxq_abandon()), and an
 * installed one stays valid across a restart, which does not empty the
 * tables.
 *
 * A steered tuple has no rate budget of its own. Its queues have their own
 * congestion group, so a flood of it costs steered frames alone; but the only
 * policers an entry can name are the 63 per-flow profiles tc's flower police
 * filters and the conntrack mark's policer field share (cdx_police.c), and a
 * rate that leaves a tunnel's download alone -- the port's line rate -- leaves
 * a flood the CPU that download would take. WireGuard authenticates each
 * datagram before it decrypts it, but that check is the cost: a forger who
 * sends from the peer's tuple, on the port, with a receiver index it saw,
 * has a full ChaCha20-Poly1305 tag checked per frame at port rate. So what
 * WireGuard refuses once it found the keypair (WG_FP_CONSUMED) counts against
 * the steer's queue. At CDX_WG_STEER_REFUSED_BURST refusals in one window,
 * and at least four times what the queue authenticated in it or in the
 * second before, the tick removes the entry and the queue; the tuple goes
 * back to the policed miss path for CDX_WG_STEER_QUARANTINE, QUARANTINED
 * (cdx_wg_rx_refused(), cdx_wg_steer_quarantine()). Until the tick gets the
 * transaction, however long that takes, the tripped queue hands what it
 * holds to the port's own receive at the exception policer's rate and drops
 * the rest (cdx_wg_rx_tripped()): the real peer keeps its share of the
 * policer's rate, and the wait costs about another policer's worth of CPU.
 * When the quarantine ends the tuple goes through the normal install checks
 * again (a hold still in place keeps it out) and gets a new queue seeded with
 * the kept rate. Against a light tunnel a forger can keep it on the policed
 * path for as long as the flood goes on: the trade for bounding the CPU it
 * can take. With the default knobs what is counted is a contiguous,
 * option-free, unfragmented, non-CE data message of 52 bytes or more on the
 * current keypair; a forged frame with a CE mark, IP options, a fragment, a
 * shorter payload, scatter/gather, or a non-current keypair's index reaches
 * WireGuard's own receive, which tells cdx nothing of it, and is not counted
 * (A535).
 *
 * ponytail: 16 slots, first come; a peer past them stays on the miss path. */
enum {
	CDX_WG_STEER_EMPTY,
	CDX_WG_STEER_CLAIMING,
	CDX_WG_STEER_PENDING,
	CDX_WG_STEER_INSTALLED,
	CDX_WG_STEER_FAILED,
	/* A tuple kept, with no entry or queue, until the router's prerouting
	 * and input hooks are said to let its peer's packets through. */
	CDX_WG_STEER_HELD,
	/* A tuple kept, with no entry or queue, until `retry`: its queue was
	 * refused a burst of datagrams (cdx_wg_steer_quarantine()). */
	CDX_WG_STEER_QUARANTINED,
};

/* The exception policer's rate (CDX_EXPT_ETH_RATELIMIT), as a tripped queue
 * meters with it: `rate` a second and a burst of `burst`, in packets, or,
 * with the profile in byte mode, in bytes. A rate of 0 -- no profile -- lets
 * nothing through. */
struct cdx_wg_meter {
	u32 rate, burst;
	bool bytes;
};

/* A steer queue's counters, per CPU, as an ordered queue is dequeued on every
 * CPU at once; read racily for statistics. */
struct cdx_wg_rxq_pc {
	unsigned long delivered, to_stack, dropped;
	/* Of dropped: refused by WireGuard once it found the keypair
	 * (cdx_wg_rx_refused()). */
	unsigned long refused;
	/* Of delivered: opened where they lay and sent out of a port from the
	 * same buffer, or opened and handed to the device as an skb. */
	unsigned long forwarded, opened;
	/* Of delivered: authenticated as they were opened here, counted before
	 * any send can fail, as the refusals are weighed against them
	 * (cdx_wg_rx_refused()). */
	unsigned long authenticated;
	/* Ordered queues: sequence numbers given up for a frame not sent on in
	 * order (cdx_wg_skip()), and those QMan never took. */
	unsigned long skipped, skip_fail;
};

/* An installed steer's frame queue, in the steer queues' congestion group.
 * Allocated per install rather than embedded in the slot, because a delete
 * that cannot prove the entry unlinked must leave the queue standing after the
 * slot is reused (cdx_wg_rxq_abandon()).
 *
 * Either on one CPU's portal channel, or `ordered`: on the port's pool
 * channel, which every CPU's portal dequeues, avoiding blocking, so one
 * tunnel's frames are opened on every CPU at once, and with an order
 * restoration point, so QMan puts the frames sent on back in the order they
 * arrived (cdx_wg_rxq_create()). An ordered queue's forwarded frames all
 * leave by egress queue `txq`: restored order across two queues would be lost
 * again at the port.
 *
 * `wg`, `w` and `gen` name the device the dequeue delivers to and the
 * registration it must still be in (cdx_wg_rxq_dev()); `wg` is cleared while
 * the slot is held and before the queue is drained or abandoned, every frame
 * going to the stack meanwhile, and published last when the slot installs the
 * queue again. `rx` is the outer header its frames carry, as the router's
 * hooks would see it, and `cookie` the slot each frame finds the adapter's
 * answer for it in (cdx_wg_may_receive()).
 *
 * An ordered queue's holes go in under its slot's `hole`, not under the queue
 * itself: what QMan rejects comes back naming the object the command named,
 * which then outlives the queue. */
struct cdx_wg_rxq {
	struct qman_fq fq;
	struct qman_fq *hole;
	struct net_device *port;
	struct net_device *wg;
	struct cdx_wg_dev *w;
	u32 gen;
	unsigned int cpu;
	bool ordered;
	unsigned int txq;
	struct cdx_wg_outer rx;
	unsigned long cookie;
	struct cdx_wg_rxq_pc __percpu *pc;
	/* delivered at the last cdx_wg_inline_update() tick. */
	unsigned long seen;
	/* The refusals of the window that began at `refused_since`, what the
	 * queue had authenticated by then, and whether the refusals tripped the
	 * quarantine (cdx_wg_rx_refused()): from then on what the queue holds
	 * takes the port's own receive, and the tick quarantines its steer. */
	atomic_t refused;
	unsigned long refused_since;
	unsigned long authenticated_since;
	bool quarantined;
	/* What it had authenticated at the last inline tick, and how many more
	 * than at the tick before: the tunnel's rate over the last second
	 * (cdx_wg_rx_rate()); and the rate it starts from, its slot's, until
	 * its first tick. */
	unsigned long auth_seen, auth_last, auth_seed;
	/* The exception policer's rate, as its install and the inline tick last
	 * read it (cdx_wg_punt_meter()), and the bucket a tripped queue meters
	 * what it hands to the port's own receive with (cdx_wg_rx_tripped()):
	 * tokens in billionths, as of `trip_last` on the monotonic clock in
	 * nanoseconds, started at the trip. */
	struct cdx_wg_meter meter;
	spinlock_t trip_lock;
	bool trip_started;
	u64 trip_tokens;
	u64 trip_last;
};

#define CDX_WG_STEERS 16
static struct cdx_wg_steer {
	unsigned int state;
	struct net_device *wg;
	struct net_device *port;
	/* As the peer sends them: peer -> router, network order. */
	__be32 saddr, daddr;
	__be16 sport, dport;
	struct hw_ct *ct;
	/* The slot's queue, from its first install for as long as the slot
	 * keeps its tuple -- held and installed again too, so that a queue is
	 * torn down only when the steer goes (cdx_wg_steer_unlink()) -- and
	 * cleared before the queue is freed; statistics read it under RCU,
	 * which the free waits out (cdx_destroy_fq()). */
	struct cdx_wg_rxq *rxq;
	/* What its queues' holes are enqueued under (struct cdx_wg_rxq): FQID
	 * 0, QM_EQCR_FQID_NULL, NXP's for a hole; made with the slots, for
	 * good. */
	struct qman_fq hole;
	/* Its queue being torn down, from its unlink to its release
	 * (cdx_wg_rxq_release()); and the holes that queue's restoration point
	 * rejected meanwhile, retired as it is -- expected, counted for one
	 * line at the release, not one each. */
	bool tearing;
	atomic_t torn_holes;
	/* When the tunnel's first sealed frame noted it, in jiffies: until its
	 * entry is in, the peer's packets take the miss path. */
	unsigned long noted;
	/* A FAILED slot's installs that failed, and when it is tried again --
	 * a QUARANTINED one's, when it is over; under the control mutex. */
	unsigned int fails;
	unsigned long retry;
	/* The tunnel's rate as its quarantined queue last saw it
	 * (cdx_wg_rx_rate_now()), for the queue the quarantine's end installs
	 * (cdx_wg_steer_install()); under the control mutex. */
	unsigned long auth_rate;
	/* An answer, not the want of one, has held the tuple since it was
	 * noted: the router's own hooks kept its packets off the steer, so its
	 * late install is nothing to warn of. Under the control mutex. */
	bool kept;
	/* What a HELD slot was last said to be held for (cdx_wg_steer_hooks()),
	 * NULL when held for want of an answer, which is not logged. Under the
	 * control mutex. */
	const char *held_why;
} cdx_wg_steers[CDX_WG_STEERS];
/* The next CPU, round robin over the affine ones; under the control mutex. */
static unsigned int cdx_wg_steer_cpu;

static void cdx_wg_steer_work_fn(struct work_struct *work);
static DECLARE_WORK(cdx_wg_steer_work, cdx_wg_steer_work_fn);

static bool cdx_wg_steer_same(const struct cdx_wg_steer *a, const struct cdx_wg_steer *b)
{
	return a->wg == b->wg && a->port == b->port &&
	       a->saddr == b->saddr && a->daddr == b->daddr &&
	       a->sport == b->sport && a->dport == b->dport;
}

/* The outer header the peer's packets on slot `s`'s tuple carry, as the
 * router's prerouting and input hooks would see them: from the peer, on the
 * port, for the device, unmarked. */
static struct cdx_wg_outer cdx_wg_steer_outer(const struct cdx_wg_steer *s)
{
	return (struct cdx_wg_outer){
		.wg = s->wg, .port = s->port,
		.saddr = s->saddr, .daddr = s->daddr,
		.sport = s->sport, .dport = s->dport, .rx = true,
	};
}

/* The fast path's half: lock-free, never sleeps. */
static void cdx_wg_steer_note(struct net_device *wg, const struct wg_fastpath_tx *tx)
{
	struct cdx_wg_steer *s;
	int i, slot = -1;

	if (READ_ONCE(cdx_wg_stopping))
		return;
	for (i = 0; i < CDX_WG_STEERS; i++) {
		s = &cdx_wg_steers[i];
		switch (smp_load_acquire(&s->state)) {
		case CDX_WG_STEER_EMPTY:
			if (slot < 0)
				slot = i;
			break;
		case CDX_WG_STEER_CLAIMING:
			break;
		default:
			if (READ_ONCE(s->wg) == wg && READ_ONCE(s->port) == tx->dev &&
			    READ_ONCE(s->saddr) == tx->daddr &&
			    READ_ONCE(s->daddr) == tx->saddr &&
			    READ_ONCE(s->sport) == tx->dport &&
			    READ_ONCE(s->dport) == tx->sport)
				return;
		}
	}
	if (slot < 0)
		return;
	s = &cdx_wg_steers[slot];
	/* Lost to another CPU: the next frame looks again. */
	if (cmpxchg(&s->state, CDX_WG_STEER_EMPTY, CDX_WG_STEER_CLAIMING) !=
	    CDX_WG_STEER_EMPTY)
		return;
	WRITE_ONCE(s->wg, wg);
	WRITE_ONCE(s->port, tx->dev);
	WRITE_ONCE(s->saddr, tx->daddr);
	WRITE_ONCE(s->daddr, tx->saddr);
	WRITE_ONCE(s->sport, tx->dport);
	WRITE_ONCE(s->dport, tx->sport);
	WRITE_ONCE(s->noted, jiffies);
	smp_store_release(&s->state, CDX_WG_STEER_PENDING);
	/* On cdx's control queue, at high priority and on whichever CPU has
	 * room: every packet of the peer's takes the miss path until the
	 * worker runs, which under a saturating download started up to 428 ms
	 * late at nice 0 on the shared unbound queue, 3 ms on this one (A456;
	 * cdx_ctl_wq). */
	queue_work(cdx_ctl_wq, &cdx_wg_steer_work);
}

#define cdx_wg_count(q, f)	this_cpu_inc((q)->pc->f)

static unsigned long cdx_wg_sum(const struct cdx_wg_rxq *q, size_t off)
{
	unsigned long sum = 0;
	int cpu;

	for_each_possible_cpu(cpu)
		sum += READ_ONCE(*(unsigned long *)((u8 *)per_cpu_ptr(q->pc, cpu) + off));
	return sum;
}
#define cdx_wg_total(q, f)	cdx_wg_sum(q, offsetof(struct cdx_wg_rxq_pc, f))

/* An ordered queue's frame owes the queue's order restoration point exactly
 * one enqueue under its sequence number: the frame itself, sent on in order,
 * or a hole, which lets the frames behind it go. */
struct cdx_wg_seq {
	u16 seq;
	bool owed;
};

/* How long an enqueue under an order restoration point waits for room in the
 * portal's ring. It must not be given up lightly: a sequence number never
 * enqueued holds every later frame until the window overflows, and at idle
 * for good. QMan leaves every portal's ring full at once for up to ~200 us
 * under load (measured), past a fixed retry count's reach.
 * ponytail: a ring full past this is not recovered; the queue's next open
 * (wg down/up) gives it a fresh restoration point. */
#define CDX_WG_ORP_WAIT_NS	(5 * NSEC_PER_MSEC)

static int cdx_wg_orp_enqueue(struct cdx_wg_rxq *q, struct qman_fq *fq,
			      const struct qm_fd *fd, u32 flags, u16 seq)
{
	u64 start = 0, now;
	int err;

	while ((err = qman_enqueue_orp(fq, fd, flags, &q->fq, seq)) == -EBUSY) {
		now = ktime_get_ns();
		if (!start)
			start = now;
		else if (now - start > CDX_WG_ORP_WAIT_NS)
			break;
		cpu_relax();
	}
	if (unlikely(err))
		pr_warn_ratelimited("cdx: WireGuard rx order: portal ring full for 5 ms, sequence %u of fqid 0x%x lost\n",
				    seq, q->fq.fqid);
	return err;
}

/* How long an enqueue outside an order restoration point waits for room in
 * the portal's ring: past the ~200 us QMan leaves every ring full for under
 * ORP load, which a fixed count of tries did not outlast, and short of holding
 * the softirq for long. The frame is dropped after it. */
#define CDX_WG_ENQ_WAIT_NS	(1 * NSEC_PER_MSEC)

static int cdx_wg_enqueue(struct qman_fq *fq, const struct qm_fd *fd)
{
	u64 start = 0, now;
	int err;

	while ((err = qman_enqueue(fq, fd, 0)) == -EBUSY) {
		now = ktime_get_ns();
		if (!start)
			start = now;
		else if (now - start > CDX_WG_ENQ_WAIT_NS)
			break;
		cpu_relax();
	}
	return err;
}

/* Give up the frame's place in the order, before anything slow is done with
 * it. A hole goes in under the slot's hole object, FQID 0, with an empty
 * descriptor: a rejection names that object, which outlives the queue, and has
 * nothing to free (cdx_wg_hole_ern()). */
static void cdx_wg_skip(struct cdx_wg_rxq *q, struct cdx_wg_seq *s)
{
	static const struct qm_fd none;

	if (!s->owed)
		return;
	s->owed = false;
	if (unlikely(cdx_wg_orp_enqueue(q, q->hole, &none, QMAN_ENQUEUE_FLAG_HOLE, s->seq)))
		cdx_wg_count(q, skip_fail);
	else
		cdx_wg_count(q, skipped);
}

/* The device a steered datagram may be handed to, or NULL for the stack.
 *
 * Under rcu_read_lock(). The device is not referenced, and the slot's delete
 * (cdx_wg_dev_del()) may come after the device has unregistered, so what
 * keeps it alive here is the registration's own state: cdx_wg_netdev_event()
 * takes it out of OPEN inside the device's NETDEV_UNREGISTER notifier, and the
 * core runs synchronize_net() after its notifiers and before the device can be
 * freed or WireGuard's destructor run (unregister_netdevice_many_notify(), then
 * netdev_run_todo()). A read section that saw the open therefore began before
 * that grace period and ends before either. The generation, bumped by every
 * registration before the state is published, keeps a later one of the slot
 * -- by another device at a reused address, say -- from passing for the one the
 * steer was installed under. netif_running() keeps a device being closed,
 * whose socket WireGuard has already let go of, on the stack's path. */
static struct net_device *cdx_wg_rxq_dev(const struct cdx_wg_rxq *q)
{
	/* Published last (cdx_wg_steer_install()): `w` and `gen` are the
	 * registration it was published for. */
	struct net_device *wg = smp_load_acquire(&q->wg);

	return wg && cdx_wg_live(READ_ONCE(q->w), READ_ONCE(q->gen)) == wg ? wg : NULL;
}

/* Whether a steered frame may go past the port's own receive -- to the raw
 * forward or to WireGuard -- and so past prerouting and input: only while the
 * adapter's answer for the peer's packets clears them under the ruleset in
 * force, as the seal asks of its own (the outer hooks section). Every frame,
 * in softirq under RCU; a frame declined for want of an answer asks the
 * adapter for one. Never while a policy covering the tunnel's outer
 * addresses, or a blocking default, would act on the datagram in the
 * socket's receive (cdx_wg_outer_xfrm_plain()), which checks each one against
 * the inbound policy, and a steered frame would skip it. A policy change is
 * seen by the next frame, so one added while a steer is up turns it back. */
static bool cdx_wg_may_receive(struct cdx_wg_rxq *q)
{
	return cdx_wg_outer_may(&q->rx, &q->cookie);
}

enum {
	CDX_WG_RX_DELIVER,
	CDX_WG_RX_STACK,
	CDX_WG_RX_DROP,
};

/* What becomes of a steered frame, the skb at its IPv4 header: delivered as
 * WireGuard's socket would take it, handed to the stack for anything that is
 * well formed but not a plain datagram, or dropped as malformed. On delivery
 * the transport header is set and the UDP checksum is validated --
 * CHECKSUM_UNNECESSARY when the parser vouched for it (contig_fd_to_skb() and
 * sg_fd_to_skb() trust FM_FD_STAT_L4CV only with the parse result's checksum
 * at its valid value, and only on a port with NETIF_F_RXCSUM), otherwise
 * checked here over the UDP length. WireGuard checks the UDP length framing
 * again itself (prepare_skb_header()). */
static int cdx_wg_rx_check(struct sk_buff *skb)
{
	const struct iphdr *iph;
	const struct udphdr *uh;
	unsigned int ihl, len, ulen;

	if (skb->protocol != htons(ETH_P_IP) || skb->pkt_type != PACKET_HOST)
		return CDX_WG_RX_STACK;
	if (!pskb_may_pull(skb, sizeof(*iph)))
		return CDX_WG_RX_DROP;
	iph = ip_hdr(skb);
	if (iph->version != 4 || iph->ihl < 5)
		return CDX_WG_RX_DROP;
	ihl = iph->ihl * 4;
	if (!pskb_may_pull(skb, ihl))
		return CDX_WG_RX_DROP;
	iph = ip_hdr(skb);
	if (ip_fast_csum((const u8 *)iph, iph->ihl))
		return CDX_WG_RX_DROP;
	len = ntohs(iph->tot_len);
	if (len < ihl || skb->len < len)
		return CDX_WG_RX_DROP;
	if (pskb_trim_rcsum(skb, len))
		return CDX_WG_RX_DROP;
	iph = ip_hdr(skb);
	/* Options are the stack's to act on and a fragment its to reassemble;
	 * neither is how a WireGuard peer sends. */
	if (ihl != sizeof(*iph) || ip_is_fragment(iph) ||
	    iph->protocol != IPPROTO_UDP)
		return CDX_WG_RX_STACK;
	skb_set_transport_header(skb, ihl);
	if (!pskb_may_pull(skb, ihl + sizeof(*uh)))
		return CDX_WG_RX_DROP;
	iph = ip_hdr(skb);
	uh = udp_hdr(skb);
	ulen = ntohs(uh->len);
	if (ulen < sizeof(*uh) || ulen > len - ihl)
		return CDX_WG_RX_DROP;
	/* A zero checksum is IPv4 UDP's "none", which the socket takes too. */
	if (uh->check && skb->ip_summed != CHECKSUM_UNNECESSARY &&
	    csum_tcpudp_magic(iph->saddr, iph->daddr, ulen, IPPROTO_UDP,
			      skb_checksum(skb, ihl, ulen, 0)))
		return CDX_WG_RX_DROP;
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	return CDX_WG_RX_DELIVER;
}


/* The download fast path (cdx_wg_rx_raw()): 0 off, 1 on, 2 while the steered
 * tunnels that delivered in the last second sit on two CPUs or more, or for
 * an ordered queue (wg_rx_spread) always. A tunnel on one receive CPU is
 * opened there in arrival order, which its decryption workers outrun; two or
 * more such tunnels, or one opened on every CPU, do not.
 * ponytail: a knob while the trade-off is measured. */
static unsigned int wg_rx_raw = 2;
module_param(wg_rx_raw, uint, 0644);
MODULE_PARM_DESC(wg_rx_raw, "WireGuard download fast path: 0 off, 1 on, 2 with two or more active tunnels");
static bool cdx_wg_raw_auto;

/* Steer queues ordered (struct cdx_wg_rxq): a tunnel opened on every CPU
 * rather than on one receive CPU of its own. Read as a steer is installed and
 * as a tunnel opens, so a change takes effect on the tunnel's next open.
 * ponytail: a knob while the trade-off is measured. */
static unsigned int wg_rx_spread = 1;
module_param(wg_rx_spread, uint, 0644);
MODULE_PARM_DESC(wg_rx_spread, "WireGuard receive: 1 opens each tunnel on every CPU, order restored by QMan; 0 on one CPU per tunnel");

/* The restoration window, as QMan encodes it (0: 32 frames, doubling, 7: 4096):
 * how far ahead of the oldest frame still owed a frame may be sent on before
 * QMan moves on without it -- which it then takes late, out of order (OA and
 * OLWS, cdx_wg_rxq_create()), rather than rejecting either. */
#define CDX_WG_ORP_WINDOW	5

/* The parser's checksum verdict, as _dpa_process_parse_results() reads it. */
#define CDX_WG_CSUM_VALID	0xFFFF

/* A packet the open path decrypted but cannot send out of a port itself,
 * handed to the WireGuard device as an skb, as its own receive path hands one
 * on (wg_packet_consume_data_done()). Built from the frame as received, as
 * the port's receive builds it (over the same buffer, or a copy of a small
 * frame, its buffer back in the pool), then cut to the plaintext. `data` and
 * `inner` only give offsets once it is built: a copied frame's buffer may
 * hold the next frame by then, so everything else is read from the skb. */
static void cdx_wg_rx_open_stack(struct cdx_wg_rxq *q, struct net_device *wg,
				 const struct qm_fd *fd, u8 *data, u8 *inner,
				 unsigned int ilen)
{
	struct dpa_priv_s *priv = netdev_priv(q->port);
	/* The frame's own pool, one of the port's (cdx_wg_rxq_rx()). */
	struct dpa_bp *dpa_bp = dpa_priv_bp(priv, fd->bpid);
	bool use_gro = false;
	struct sk_buff *skb;
	int *count_ptr;

	if (unlikely(!dpa_bp)) {
		dpa_fd_release(q->port, fd);
		cdx_wg_count(q, dropped);
		return;
	}
	count_ptr = raw_cpu_ptr(dpa_bp->percpu_count);
	if (unlikely(dpaa_eth_refill_bpools(dpa_bp, count_ptr,
					    CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD))) {
		dpa_fd_release(q->port, fd);
		cdx_wg_count(q, dropped);
		return;
	}
	dma_unmap_single(dpa_bp->dev, qm_fd_addr(fd), dpa_bp->size,
			 DMA_BIDIRECTIONAL);
	skb = contig_fd_to_skb(priv, fd, &use_gro, count_ptr, false);
	(*count_ptr)--;
	__skb_pull(skb, inner - data);
	__skb_trim(skb, ilen);
	skb->dev = wg;
	skb->protocol = (skb->data[0] >> 4) == 4 ? htons(ETH_P_IP) :
						    htons(ETH_P_IPV6);
	skb_reset_mac_header(skb);
	skb_reset_network_header(skb);
	skb->pkt_type = PACKET_HOST;
	/* Authenticated by its tag, so every checksum inside is as received. */
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	skb->csum_level = ~0;
	netif_receive_skb(skb);
	cdx_wg_count(q, opened);
}

/* How many datagrams a steer's queue may have refused in one window before
 * its steer is quarantined, how many times the authenticated ones the queue
 * opened in that window they must also come to, how often past the burst that
 * is asked again, the window, and how long the quarantine lasts.
 *
 * A real tunnel almost never trips this. wg_fastpath_open() opens with the
 * current keypair alone: frames on a rekey's next or previous keypair are not
 * opened here, so they are never counted. What it refuses of a real peer once
 * it found the keypair is a frame the replay window turns away -- one the
 * network duplicated, or one older than the window's 8128 frames -- an
 * authenticated packet with a bad inner version or size, or one whose inner
 * source AllowedIPs refuses, which a misconfigured peer sends in every frame,
 * as the miss path would refuse it too. A network that duplicated a whole
 * window's worth at once stays under the burst.
 *
 * To trip it, a forger has to send four times what the tunnel authenticated in
 * the last second: the larger of what the window authenticated so far and the
 * second before it, as the inline tick records it (cdx_wg_rx_rate()), so a
 * short burst at a window's start is no cheaper. The steer slot keeps that
 * rate across a quarantine, for the queue its end installs, so a busy tunnel
 * is not weighed against nothing once it is back (cdx_wg_steer_quarantine()).
 * Against an idle or light tunnel, a forger at port rate trips it at once.
 * Keeping it tripped costs one burst of tag checks per quarantine, and the
 * wait for the tick no more than the exception policer lets through for that
 * long (cdx_wg_rx_tripped()); against a light tunnel it keeps the peer's
 * traffic on the policed path while it goes on: the trade for bounding the
 * CPU a forger can take. One who stays under the burst costs at most a burst
 * of tag checks a window, about what the exception policer lets reach the CPU
 * (docs/flowtable/architecture.md says how much each costs). */
#define CDX_WG_STEER_REFUSED_BURST	8192
#define CDX_WG_STEER_REFUSED_RATIO	4
#define CDX_WG_STEER_REFUSED_STEP	1024
#define CDX_WG_STEER_REFUSED_WINDOW	HZ
#define CDX_WG_STEER_QUARANTINE		(10 * HZ)

/* The datagrams `q` opened and WireGuard authenticated, whether or not they
 * were then sent on. Summed over the CPUs: only at a window's start, at a
 * trip's checks and at the inline tick. */
static unsigned long cdx_wg_rx_authenticated(const struct cdx_wg_rxq *q)
{
	return cdx_wg_total(q, authenticated);
}

/* Once a second, from the inline tick, for an installed steer's queue: what
 * it authenticated in the second just past, so that a burst of refusals at a
 * window's start is weighed against the tunnel's recent rate too, not only
 * what it authenticated since the window began. A queue a quarantine's end
 * installed starts from the rate its slot kept (`auth_seed`), which its first
 * tick, a part of a second after it was made, measures less of. The inline
 * tick is the only writer. */
static void cdx_wg_rx_rate(struct cdx_wg_rxq *q)
{
	unsigned long now = cdx_wg_rx_authenticated(q);

	WRITE_ONCE(q->auth_last, max(now - q->auth_seen, q->auth_seed));
	q->auth_seed = 0;
	q->auth_seen = now;
}

/* The tunnel's own rate as `q` sees it now: what the window authenticated so
 * far, or, if more, the second before it, so a burst at a window's start is
 * not weighed against nothing (cdx_wg_rx_rate()). The window's start is read
 * first: another CPU starting a window meanwhile moves it past the total read
 * after it at most, which counts as nothing authenticated, not as a wrap. */
static unsigned long cdx_wg_rx_rate_now(const struct cdx_wg_rxq *q)
{
	unsigned long since = READ_ONCE(q->authenticated_since);
	unsigned long total = cdx_wg_rx_authenticated(q);

	return max(total > since ? total - since : 0, READ_ONCE(q->auth_last));
}

/* The exception policer's rate as the punt profile is configured, for a
 * tripped queue to meter with (struct cdx_wg_meter): packets a second, or,
 * in byte mode, its kbit/s as bytes a second. Process context: it takes the
 * policer lock, inside the control mutex where the caller holds it, as the
 * devlink policers' build does. */
static struct cdx_wg_meter cdx_wg_punt_meter(void)
{
	struct cdx_wg_meter m = { 0 };
	u32 rate, burst;

	cdx_plcr_lock();
	if (cdx_expt_rate_config(FMAN_INDEX, CDX_EXPT_ETH_RATELIMIT, &rate, &burst) == SUCCESS) {
		m.bytes = !cdx_expt_rate_is_packet_mode(FMAN_INDEX);
		m.rate = m.bytes ? (u32)min_t(u64, (u64)rate * 1000 / 8, U32_MAX) : rate;
		m.burst = burst;
	}
	cdx_plcr_unlock();
	return m;
}

/* `q` meters with `m` from here on, read racily by its receive. */
static void cdx_wg_rxq_meter(struct cdx_wg_rxq *q, struct cdx_wg_meter m)
{
	WRITE_ONCE(q->meter.rate, m.rate);
	WRITE_ONCE(q->meter.burst, m.burst);
	WRITE_ONCE(q->meter.bytes, m.bytes);
}

/* Whether tripped queue `q` may hand a frame of `len` bytes to the port's own
 * receive while the tick waits for the transaction to take its entry out:
 * the steer's frames skip the exception policer, so the queue meters them at
 * its rate itself, and drops the excess, as the policer will once the entry
 * is out. The real peer keeps its share of the policer's rate, and the wait
 * costs about another policer's worth of CPU: a second passes at most the
 * rate and max(burst, rate / HZ) more (below).
 *
 * Tokens are kept in billionths, refilled by the monotonic clock's
 * nanoseconds, so the rate holds whatever HZ is. The bucket holds the burst,
 * or a tick's worth of the rate where that is more: frames arrive in NAPI
 * batches, and a bucket smaller than a batch would pass the burst a batch,
 * not the rate. It starts at the burst at the queue's first frame after the
 * trip, so a second passes at most the rate and max(burst, rate / HZ) more.
 * An idle spell refills at most a second's worth, which keeps the sums
 * inside 64 bits: a rate and a burst are 32-bit, so neither a token count
 * nor a second's refill passes 2^63.
 *
 * The clock is read under the lock, and only time after the last frame's is
 * credited: an ordered queue's CPUs can take the lock in another order than
 * they would read the clock outside it, and the fast clock can step back
 * across CPUs at a timekeeper update. A frame reading an earlier time gets
 * no refill and leaves the bucket's time where it was, so no later frame is
 * credited the same span again.
 *
 * With no punt profile there is no rate to meter by, and the queue drops
 * every frame: failing closed, as passing them all would bring back the
 * unbounded wait the meter is there to end (cdx_wg_rx_refused() says so in
 * the log). Softirq, on every CPU an ordered queue spans, so under the
 * queue's lock -- taken only once the queue tripped. */
static bool cdx_wg_rx_tripped(struct cdx_wg_rxq *q, unsigned int len)
{
	const struct cdx_wg_meter m = {
		.rate = READ_ONCE(q->meter.rate), .burst = READ_ONCE(q->meter.burst),
		.bytes = READ_ONCE(q->meter.bytes),
	};
	u64 cap = max_t(u64, m.burst, DIV_ROUND_UP_ULL((u64)m.rate, HZ)) * NSEC_PER_SEC;
	u64 cost = (u64)(m.bytes ? len : 1) * NSEC_PER_SEC;
	u64 now;
	bool pass;

	spin_lock(&q->trip_lock);
	now = ktime_get_mono_fast_ns();
	if (!q->trip_started) {
		q->trip_started = true;
		q->trip_tokens = (u64)m.burst * NSEC_PER_SEC;
		q->trip_last = now;
	} else if (now > q->trip_last) {
		q->trip_tokens = min(cap, q->trip_tokens +
				     (u64)m.rate * min_t(u64, now - q->trip_last, NSEC_PER_SEC));
		q->trip_last = now;
	}
	pass = m.rate && q->trip_tokens >= cost;
	if (pass)
		q->trip_tokens -= cost;
	spin_unlock(&q->trip_lock);
	return pass;
}

/* A datagram on `q` that WireGuard refused once it found the keypair its
 * receiver index names: a forged tag, a replay, an inner packet it cannot
 * take or whose source the peer may not send from (WG_FP_CONSUMED). Counted;
 * past the burst in the window, and at CDX_WG_STEER_REFUSED_RATIO times what
 * the queue authenticated in the same window or in the second before it,
 * whichever is more, the queue is quarantined, once: what it holds from here
 * on takes the port's own receive at the exception policer's rate
 * (cdx_wg_rx_tripped()), the real peer's frames among them, and the tick is
 * kicked to take its steer out (cdx_wg_steer_quarantine()). Two CPUs
 * starting a new window at once may drop a few counts. Softirq; an accepted
 * datagram costs one extra flag read (cdx_wg_rxq_rx()). */
static void cdx_wg_rx_refused(struct cdx_wg_rxq *q)
{
	unsigned long now = jiffies, since = READ_ONCE(q->refused_since);
	unsigned int n;

	cdx_wg_count(q, refused);
	if (!time_before(now, since + CDX_WG_STEER_REFUSED_WINDOW) &&
	    cmpxchg(&q->refused_since, since, now) == since) {
		WRITE_ONCE(q->authenticated_since, cdx_wg_rx_authenticated(q));
		atomic_set(&q->refused, 0);
	}
	n = atomic_inc_return(&q->refused);
	if (n < CDX_WG_STEER_REFUSED_BURST ||
	    (n - CDX_WG_STEER_REFUSED_BURST) % CDX_WG_STEER_REFUSED_STEP ||
	    READ_ONCE(q->quarantined))
		return;
	if (n < CDX_WG_STEER_REFUSED_RATIO * cdx_wg_rx_rate_now(q))
		return;
	WRITE_ONCE(q->quarantined, true);
	/* No punt profile to meter by: the queue drops all it holds until
	 * the tick takes it out (cdx_wg_rx_tripped()). */
	if (!READ_ONCE(q->meter.rate))
		pr_warn_once("cdx: WireGuard rx steer queue 0x%x tripped with no exception policer profile: its frames are dropped until its entry is out\n",
			     q->fq.fqid);
	cdx_wg_steer_kick();
}

/* A steered frame opened where it lies (wg_fastpath_open()) and, when the
 * flowtable already holds its flow -- one the forward chain admitted -- sent
 * out of a DPAA port from the same buffer: the buffer keeps its pool, so the
 * port returns it on transmission and the pool's count is left alone, as for
 * a frame the classifier forwards. Returns false, with the frame untouched,
 * for the skb path; true once the frame is forwarded, delivered or dropped.
 * An ordered queue's frame is sent on in order under `s`, or gives its place
 * up before the slow path. */
static bool cdx_wg_rx_raw(struct cdx_wg_rxq *q, const struct qm_fd *fd,
			  struct cdx_wg_seq *s)
{
	struct net_device *port = q->port, *wg;
	struct dpa_priv_s *priv = netdev_priv(port);
	struct dpa_percpu_priv_s *percpu_priv = raw_cpu_ptr(priv->percpu_priv);
	const struct cdx_wg_ops *o = rcu_dereference(cdx_wg_ops);
	unsigned int len, tot, ulen, ilen;
	struct nf_flow_raw_xmit x;
	struct eth_iface_info *eth;
	struct nf_flowtable *ft;
	u8 *vaddr, *data, *inner;
	struct udphdr *uh;
	struct iphdr *iph;
	struct qm_fd tfd;
	int err;

	/* An ordered queue is opened on every CPU already, so auto is on. */
	if (fd->format != qm_fd_contig || !READ_ONCE(wg_rx_raw) ||
	    (READ_ONCE(wg_rx_raw) == 2 && !READ_ONCE(cdx_wg_raw_auto) && !q->ordered))
		return false;
	wg = cdx_wg_rxq_dev(q);
	if (!wg || unlikely(!o))
		return false;
	/* The buffer is still mapped for the device: it is read and decrypted
	 * in place, and sent on from there, without a sync either way. That is
	 * sound only because the device tree marks the DPAA Ethernet devices
	 * the pool is mapped for, FMan and the SoC bus dma-coherent
	 * (qoriq-dpaa-eth.dtsi, qoriq-fman3-0.dtsi, fsl-ls1046a.dtsi); a
	 * non-coherent integration would need dma_sync_single_for_cpu() before
	 * and dma_sync_single_for_device() after. */
	vaddr = phys_to_virt(qm_fd_addr(fd));
	data = vaddr + dpa_fd_offset(fd);
	len = dpa_fd_length(fd);
	if (len < ETH_HLEN + sizeof(*iph) + sizeof(*uh) ||
	    ((struct ethhdr *)data)->h_proto != htons(ETH_P_IP))
		return false;
	iph = (struct iphdr *)(data + ETH_HLEN);
	if (iph->version != 4 || iph->ihl != 5 || ip_fast_csum((u8 *)iph, 5) ||
	    ip_is_fragment(iph) || iph->protocol != IPPROTO_UDP)
		return false;
	tot = ntohs(iph->tot_len);
	if (tot < sizeof(*iph) + sizeof(*uh) || tot > len - ETH_HLEN)
		return false;
	uh = (struct udphdr *)(iph + 1);
	ulen = ntohs(uh->len);
	if (ulen < sizeof(*uh) || ulen > tot - sizeof(*iph))
		return false;
	/* The parser's verdict when the port asked for it, else checked here;
	 * a bad one is the skb path's to drop and count. */
	if (uh->check) {
		const fm_prs_result_t *pr =
			(const fm_prs_result_t *)(vaddr + DPA_RX_PRIV_DATA_SIZE);

		if (!((READ_ONCE(port->features) & NETIF_F_RXCSUM) &&
		      (fd->status & FM_FD_STAT_L4CV) && pr->cksum == CDX_WG_CSUM_VALID) &&
		    csum_tcpudp_magic(iph->saddr, iph->daddr, ulen, IPPROTO_UDP,
				      csum_partial(uh, ulen, 0)))
			return false;
	}

	switch (o->open(wg, iph, uh, port->ifindex, (u8 *)(uh + 1),
			ulen - sizeof(*uh), &inner, &ilen)) {
	case WG_FP_PASS:
		return false;
	case WG_FP_CONSUMED:
		percpu_priv->stats.rx_packets++;
		percpu_priv->stats.rx_bytes += len;
		dpa_fd_release(port, fd);
		cdx_wg_count(q, dropped);
		cdx_wg_rx_refused(q);
		return true;
	}
	percpu_priv->stats.rx_packets++;
	percpu_priv->stats.rx_bytes += len;
	cdx_wg_count(q, delivered);
	cdx_wg_count(q, authenticated);

	/* The forward stands in for the device's whole receive path, so the
	 * device has a table only while nothing runs ahead of its hook there --
	 * no generic XDP program, no tc, no earlier netdev chain -- and the
	 * port the flow leaves by is one cdx_wg_can_tx() lets it send on. */
	if ((inner[0] >> 4) != 4 || !(ft = o->ft_ingress(wg)) ||
	    o->ft_raw(ft, wg, (struct iphdr *)inner, ilen, cdx_wg_can_tx, &x)) {
		cdx_wg_skip(q, s);
		cdx_wg_rx_open_stack(q, wg, fd, data, inner, ilen);
		return true;
	}
	/* cdx_wg_can_tx() passed it, so the port is in the table -- unless its
	 * slot was rewritten since, when the packet, already counted to its
	 * flow, is dropped. */
	eth = cdx_wg_port(x.dev, NULL);
	data = inner - ETH_HLEN;
	ether_addr_copy(data, x.h_dest);
	ether_addr_copy(data + ETH_ALEN, x.h_source);
	((struct ethhdr *)data)->h_proto = htons(ETH_P_IP);
	tfd = *fd;
	/* The 9-bit field holds it: the new Ethernet header starts 44 bytes past
	 * the received frame's (its outer IPv4 header, options refused above,
	 * UDP and the message header, less the 14 bytes written over them), so
	 * any receive headroom up to 467 bytes fits. The board's is 256: the
	 * private area with fsl_fm_rx_extra_headroom's default 64, the parse,
	 * time stamp and hash results, and the 96 bytes of manip space its
	 * device tree's buffer-layout asks for, at its 64-byte alignment; so
	 * 300. At that alignment no layout above 448 works: the port's buffer
	 * start margin and the FD's offset are 9-bit fields too, and past them
	 * the port's own receive breaks first. A layout landing between 468 and
	 * 511, at a finer alignment, has to send these frames up the stack
	 * instead. */
	tfd.offset = data - vaddr;
	tfd.length20 = ilen + ETH_HLEN;
	tfd.cmd = 0;
	/* Without a port, still owed: the caller gives the place up. */
	err = -ENODEV;
	if (likely(eth) && s->owed) {
		err = cdx_wg_orp_enqueue(q, &eth->fwd_tx_fqinfo[q->txq], &tfd, 0, s->seq);
		/* Still owed on failure: the caller gives the place up. */
		s->owed = !!err;
	} else if (likely(eth)) {
		/* One CPU's queue: the frames are in order already. */
		err = cdx_wg_enqueue(&eth->fwd_tx_fqinfo[smp_processor_id() &
							 (DPAA_FWD_TX_QUEUES - 1)], &tfd);
	}
	if (unlikely(err)) {
		dpa_fd_release(port, &tfd);
		cdx_wg_count(q, dropped);
	} else {
		cdx_wg_count(q, forwarded);
	}
	return true;
}

/* One steered frame, under rcu_read_lock(). It was received by `port` and
 * enqueued as it arrived, so it is taken exactly as the port's own receive
 * would take it (priv_rx_default_dqrr(), _dpa_rx()): the frame's own pool,
 * one of the port's, refilled against its per-CPU count, the skb built over
 * the buffer (scatter/gather too) or, for a small frame, copied with
 * the buffer back in the pool, the parse results read for the L4 checksum,
 * and the port's receive counters advanced. While tc or a netdev chain runs
 * on what the port receives (cdx_wg_rx_tc()), or nothing says the router's
 * prerouting and input hooks let the peer's packets through untouched
 * (cdx_wg_may_receive()), the skb goes to the port's receive as it is, which
 * runs them: not to the raw forward or WireGuard. */
static void cdx_wg_rxq_rx(struct cdx_wg_rxq *q, const struct qm_fd *fd,
			  struct cdx_wg_seq *s)
{
	struct net_device *port = q->port, *wg;
	struct dpa_priv_s *priv = netdev_priv(port);
	struct dpa_percpu_priv_s *percpu_priv = raw_cpu_ptr(priv->percpu_priv);
	struct dpa_bp *dpa_bp;
	bool use_gro = false, l4c, port_rx;
	struct sk_buff *skb;
	int *count_ptr;

	if (unlikely(fd->status & FM_FD_STAT_RX_ERRORS)) {
		percpu_priv->stats.rx_errors++;
		goto release;
	}
	/* Only the port's own pools: anything else -- SEC's output pool or
	 * the fragment pool -- was not received by the port, and no steer
	 * enqueues it. */
	dpa_bp = dpa_priv_bp(priv, fd->bpid);
	if (unlikely(!dpa_bp ||
		     (fd->format != qm_fd_contig && fd->format != qm_fd_sg)))
		goto release;
	/* A frame FMan took into a larger pool for want of a buffer of the
	 * one it fits: that pool's dry signal, whichever path takes it. */
	dpa_rx_spill(priv, dpa_bp, fd);
	/* Refused a burst: until the tick takes its entry out, however long
	 * the transaction keeps it waiting, what it holds goes the port's own
	 * way, as the peer's packets will once the entry is out -- the real
	 * peer's with the rest, no tag checked here (cdx_wg_rx_refused()) --
	 * and at the exception policer's rate, the excess dropped. */
	if (unlikely(READ_ONCE(q->quarantined)) && !cdx_wg_rx_tripped(q, dpa_fd_length(fd)))
		goto release;
	port_rx = READ_ONCE(q->quarantined) || cdx_wg_rx_tc(port) || !cdx_wg_may_receive(q);
	if (!port_rx && cdx_wg_rx_raw(q, fd, s))
		return;
	cdx_wg_skip(q, s);
	count_ptr = raw_cpu_ptr(dpa_bp->percpu_count);
	if (unlikely(dpaa_eth_refill_bpools(dpa_bp, count_ptr,
					    CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD)))
		goto release;
	dma_unmap_single(dpa_bp->dev, qm_fd_addr(fd), dpa_bp->size,
			 DMA_BIDIRECTIONAL);
	l4c = !!(READ_ONCE(port->features) & NETIF_F_RXCSUM);
	if (likely(fd->format == qm_fd_contig)) {
		skb = contig_fd_to_skb(priv, fd, &use_gro, count_ptr, l4c);
	} else {
		skb = sg_fd_to_skb(priv, fd, &use_gro, count_ptr, l4c);
		percpu_priv->rx_sg++;
	}
	/* The contig buffer or the table, as _dpa_rx() accounts it. */
	(*count_ptr)--;
	if (unlikely(skb->len < ETH_HLEN)) {
		dev_core_stats_rx_dropped_inc(port);
		kfree_skb(skb);
		cdx_wg_count(q, dropped);
		return;
	}
	skb->protocol = eth_type_trans(skb, port);
	percpu_priv->stats.rx_packets++;
	percpu_priv->stats.rx_bytes += skb->len;
	skb_record_rx_queue(skb, raw_smp_processor_id());
	skb_reset_network_header(skb);
	skb->skb_iif = port->ifindex;
	if (port_rx) {
		netif_receive_skb(skb);
		cdx_wg_count(q, to_stack);
		return;
	}

	switch (cdx_wg_rx_check(skb)) {
	case CDX_WG_RX_DROP:
		dev_core_stats_rx_dropped_inc(port);
		kfree_skb(skb);
		cdx_wg_count(q, dropped);
		return;
	case CDX_WG_RX_DELIVER: {
		const struct cdx_wg_ops *o = rcu_dereference(cdx_wg_ops);

		wg = cdx_wg_rxq_dev(q);
		if (likely(wg && o)) {
			o->receive(wg, skb);
			cdx_wg_count(q, delivered);
			return;
		}
		fallthrough;
	}
	default:
		/* A well-formed frame with its network header set: the stack
		 * receives it as the port would have. */
		netif_receive_skb(skb);
		cdx_wg_count(q, to_stack);
		return;
	}

release:
	/* Every buffer of the frame, a scatter/gather frame's too. */
	dpa_fd_release(port, fd);
	cdx_wg_count(q, dropped);
}

static enum qman_cb_dqrr_result cdx_wg_rxq_dqrr(struct qman_portal *portal,
						struct qman_fq *fq,
						const struct qm_dqrr_entry *dq,
						bool sched_napi,
						struct qman_poll_ctx *ctx)
{
	struct cdx_wg_rxq *q = container_of(fq, struct cdx_wg_rxq, fq);
	struct cdx_wg_seq s;

	if (!(dq->stat & QM_DQRR_STAT_FD_VALID))
		return qman_cb_dqrr_consume;
	s.seq = dq->seqnum & QM_EQCR_SEQNUM_SEQMASK;
	s.owed = q->ordered;
	rcu_read_lock();
	cdx_wg_rxq_rx(q, &dq->fd, &s);
	/* Whatever path the frame took, its place is settled. */
	cdx_wg_skip(q, &s);
	rcu_read_unlock();
	return qman_cb_dqrr_consume;
}

/* The restoration point a rejected command named: the FQID of the queue whose
 * place it gave up. As QMan writes it, three bytes, most significant first,
 * after the rejection code -- read so, not through the SDK's bit-field, whose
 * layout follows the CPU's byte order. */
static u32 cdx_wg_ern_orp(const struct qm_mr_entry *msg)
{
	const u8 *b = (const u8 *)msg + offsetof(struct qm_mr_entry, ern.rc) + 1;

	return b[0] << 16 | b[1] << 8 | b[2];
}

/* A hole a slot's queue gave up, rejected: enqueued under the slot's hole
 * object (cdx_wg_skip()), with an empty descriptor, so nothing to free, and
 * the place it gave up is QMan's to skip on its own (CDX_WG_ORP_WINDOW).
 * While the slot's queue is torn down, its retired restoration point rejects
 * the holes its last frames give up, as it must: counted for the release's
 * one line (cdx_wg_rxq_release()). Any other is said, with the queue it was
 * for, which the rejection names, and counted to it while it is still the
 * slot's. In the portal's interrupt handler, an RCU reader as the statistics
 * are. */
static void cdx_wg_hole_ern(struct qman_portal *portal, struct qman_fq *fq,
			    const struct qm_mr_entry *msg)
{
	struct cdx_wg_steer *s = container_of(fq, struct cdx_wg_steer, hole);
	u32 orp = cdx_wg_ern_orp(msg);
	struct cdx_wg_rxq *q;

	rcu_read_lock();
	q = READ_ONCE(s->rxq);
	if (q && q->fq.fqid == orp) {
		cdx_wg_count(q, skip_fail);
	} else {
		/* Pairs with cdx_wg_rxq_tear(). */
		smp_rmb();
		if (READ_ONCE(s->tearing)) {
			atomic_inc(&s->torn_holes);
			rcu_read_unlock();
			return;
		}
	}
	rcu_read_unlock();
	pr_warn_ratelimited("cdx: WireGuard rx order: hole %u of fqid 0x%x rejected (rc 0x%02x)\n",
			    be16_to_cpu(msg->ern.seqnum) & QM_EQCR_SEQNUM_SEQMASK, orp,
			    msg->ern.rc);
}

/* A steer's queue: WireGuard's work queue and stashing, and the steer queues'
 * congestion group. On `cpu`'s portal channel, or `ordered` (struct
 * cdx_wg_rxq): on the port's pool
 * channel with an order restoration point that, past its window, moves on
 * without a frame still owed (OA) and takes that frame late rather than
 * rejecting it (OLWS 3), so a CPU held up costs order, never a frame. Its
 * holes go in under `hole`, its slot's. Control mutex held. */
static struct cdx_wg_rxq *cdx_wg_rxq_create(const struct cdx_wg_outer *rx,
					    struct cdx_wg_dev *w, u32 gen,
					    unsigned int cpu, bool ordered,
					    struct qman_fq *hole)
{
	struct net_device *port = rx->port;
	struct qm_mcc_initfq opts;
	struct cdx_wg_rxq *q;

	q = kzalloc(sizeof(*q), GFP_KERNEL);
	if (!q)
		return ERR_PTR(-ENOMEM);
	q->pc = alloc_percpu(struct cdx_wg_rxq_pc);
	if (!q->pc) {
		kfree(q);
		return ERR_PTR(-ENOMEM);
	}
	q->rx = *rx;
	q->hole = hole;
	q->port = port;
	q->wg = rx->wg;
	q->w = w;
	q->gen = gen;
	q->cpu = cpu;
	q->ordered = ordered;
	q->refused_since = jiffies;
	spin_lock_init(&q->trip_lock);
	q->txq = cpu & (DPAA_FWD_TX_QUEUES - 1);
	/* No rejection names the queue: the classifier enqueues its frames,
	 * and its holes go under the slot's object. The SDK says one that did. */
	q->fq.cb.dqrr = cdx_wg_rxq_dqrr;
	if (qman_create_fq(0, QMAN_FQ_FLAG_DYNAMIC_FQID, &q->fq)) {
		free_percpu(q->pc);
		kfree(q);
		return ERR_PTR(-ENOMEM);
	}
	cdx_wg_fq_opts(&opts, q->fq.fqid, qman_affine_channel(cpu), &cdx_wg_rx_cgr);
	if (ordered) {
		opts.fqd.dest.channel = ((struct dpa_priv_s *)netdev_priv(port))->channel;
		/* Default scheduling keeps an active queue on the one portal it
		 * was given, waiting on that portal's ring while the others idle;
		 * avoid-blocking hands each frame to any portal with room. */
		opts.fqd.fq_ctrl |= QM_FQCTRL_ORP | QM_FQCTRL_AVOIDBLOCK;
		opts.we_mask |= QM_INITFQ_WE_ORPC;
		opts.fqd.orprws = CDX_WG_ORP_WINDOW;
		opts.fqd.oa = 1;
		opts.fqd.olws = 3;
	}
	if (qman_init_fq(&q->fq, QMAN_INITFQ_FLAG_SCHED, &opts)) {
		/* Never initialised, so out of service already. */
		qman_destroy_fq(&q->fq, 0);
		free_percpu(q->pc);
		kfree(q);
		return ERR_PTR(-EIO);
	}
	cdx_create_type_fqid_info_in_procfs(&q->fq, UNSPECIFIED, NULL, NULL);
#ifdef CDX_DEBUG_FLOWTABLE
	cdx_portal_faults_steer_queue(q->fq.fqid, true);
#endif
	return q;
}

/* Slot `s`'s queue on its way to a teardown: the slot no longer names it, and
 * the holes it rejects meanwhile are the teardown's (cdx_wg_hole_ern()).
 * Control mutex held. */
static void cdx_wg_rxq_tear(struct cdx_wg_steer *s)
{
	atomic_set(&s->torn_holes, 0);
	WRITE_ONCE(s->tearing, true);
	/* A rejection that finds the slot without its queue finds it so. */
	smp_wmb();
	WRITE_ONCE(s->rxq, NULL);
}

/* `q` once its queue's teardown returned `rc`: freed when the queue was
 * released; kept, with the queue left in service, when not. */
static void cdx_wg_rxq_release(struct cdx_wg_rxq *q, int rc)
{
	struct cdx_wg_steer *s = container_of(q->hole, struct cdx_wg_steer, hole);
	int holes;

	/* What its restoration point rejected as it went, in one line; and
	 * from here on, as any other rejection, one by one. */
	holes = atomic_xchg(&s->torn_holes, 0);
	WRITE_ONCE(s->tearing, false);
	if (holes)
		pr_info("cdx: WireGuard rx order: %d holes of fqid 0x%x rejected as it was %s\n",
			holes, q->fq.fqid,
			rc ? "taken down, and left in service" : "torn down");
	if (rc)
		return;
#ifdef CDX_DEBUG_FLOWTABLE
	cdx_portal_faults_steer_queue(q->fq.fqid, false);
#endif
	free_percpu(q->pc);
	kfree(q);
}

/* Control mutex held, and nothing left to enqueue to the queue: its entry was
 * never linked, or is out of the table. Frames still queued go to the stack
 * (`wg` cleared first); cdx_destroy_fq() retires the queue, waits out its
 * asynchronous retirement, drains it through the callback, waits until no
 * portal holds anything of it -- an ordered queue's frames in every CPU's
 * dequeue ring, the holes and frames their callbacks sent naming its
 * restoration point, the rejections of those -- takes it out of service, then
 * runs synchronize_net() before destroying it: after which no ring, callback
 * or statistics reader still holds `q` (the slot's pointer was cleared before
 * this). A queue QMan would not let go is left in service, `q` with it
 * (cdx_destroy_fq() said so, and pinned cdx). */
static void cdx_wg_rxq_destroy(struct cdx_wg_rxq *q)
{
	WRITE_ONCE(q->wg, NULL);
	cdx_wg_rxq_release(q, cdx_destroy_fq(&q->fq));
}

/* The steer queues of `d`, `n` of them, out of service in one drain with
 * cdx_destroy_fqs() (cdx_wg_steers_take()): each freed once released. */
static void cdx_wg_rxqs_release(const struct cdx_fq_drain *d, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		cdx_wg_rxq_release(container_of(d[i].fq, struct cdx_wg_rxq, fq), d[i].rc);
}

/* A steer's unlink is over, its queue's teardown included (the debug knob,
 * which times its mute against it). */
static void cdx_wg_steer_unlinked(void)
{
#ifdef CDX_DEBUG_FLOWTABLE
	cdx_portal_faults_steer_unlinked();
#endif
}

/* The entry may still be linked (cdx_ehash_steer_del() could not prove the
 * unlink), so frames may still arrive: a queue destroyed under them would
 * raise enqueue errors, and once its FQID went back to the allocator they
 * would land in whatever queue took it next. So the queue is left in service,
 * delivering to the stack from now on, and deliberately leaked -- one per
 * failed delete, which has latched the datapath restart that settles the key.
 * The module is pinned with it: the callback must not be unloaded from under a
 * queue still in service. */
static void cdx_wg_rxq_abandon(struct cdx_wg_rxq *q)
{
	WRITE_ONCE(q->wg, NULL);
	__module_get(THIS_MODULE);
	pr_warn("cdx: WireGuard rx steer queue 0x%x left in service: its entry may still be linked\n",
		q->fq.fqid);
}

/* An installed slot's entry taken out, its tuple kept; and with `keep` its
 * queue kept too, the slot's for its next install, what reaches the queue
 * meanwhile going to the stack (cdx_wg_steer_hold()). Without, the slot's
 * queue, one a hold kept included, is the caller's to tear down, returned with
 * `wg` cleared and the slot no longer naming it: only a steer's end tears a
 * queue down under traffic, not the router's hooks coming and going. Control
 * mutex held. */
static struct cdx_wg_rxq *cdx_wg_steer_unlink(struct cdx_wg_steer *s, bool keep)
{
	bool installed = READ_ONCE(s->state) == CDX_WG_STEER_INSTALLED;
	struct cdx_wg_rxq *q = s->rxq;
	int rc;

	if (installed) {
#ifdef CDX_DEBUG_FLOWTABLE
		cdx_portal_faults_steer_unlink();
#endif
		/* The entry first, as it is what enqueues to the queue. Owns
		 * the entry from here on, whichever way it goes. Unsynced is
		 * out of every chain, parked until the next sync proves the
		 * microcode has left it, which a teardown outlasts; anything
		 * else may still be linked. */
		rc = cdx_ehash_steer_del(s->ct);
		if (rc && rc != EN_EHASH_DELETE_UNSYNCED) {
			WRITE_ONCE(s->rxq, NULL);
			cdx_wg_rxq_abandon(q);
			q = NULL;
		}
	}
	if (q) {
		WRITE_ONCE(q->wg, NULL);
		if (keep)
			q = NULL;
		else
			cdx_wg_rxq_tear(s);
	}
	s->ct = NULL;
	s->fails = 0;
	return q;
}

/* Slot `s` emptied, its queue, if any, returned for the caller to tear down
 * (cdx_wg_steer_unlink()). Control mutex held, and the slot not CLAIMING. */
static struct cdx_wg_rxq *cdx_wg_steer_take(struct cdx_wg_steer *s)
{
	struct cdx_wg_rxq *q = cdx_wg_steer_unlink(s, false);

	s->kept = false;
	s->auth_rate = 0;
	WRITE_ONCE(s->wg, NULL);
	WRITE_ONCE(s->port, NULL);
	smp_store_release(&s->state, CDX_WG_STEER_EMPTY);
	return q;
}

/* Control mutex held, and the slot not CLAIMING. */
static void cdx_wg_steer_clear(struct cdx_wg_steer *s)
{
	struct cdx_wg_rxq *q = cdx_wg_steer_take(s);

	if (q)
		cdx_wg_rxq_destroy(q);
	cdx_wg_steer_unlinked();
}

/* Slot `s` HELD: its entry out, if it had one, its queue and its tuple kept
 * for the tick to install again once the router's prerouting and input hooks
 * are said to let the peer's packets through (the steer section above).
 * Control mutex held, and the slot not CLAIMING. */
static void cdx_wg_steer_hold(struct cdx_wg_steer *s)
{
	cdx_wg_steer_unlink(s, true);
	cdx_wg_steer_unlinked();
	smp_store_release(&s->state, CDX_WG_STEER_HELD);
}

/* Control mutex held. The queue first -- the slot's own from an install before,
 * while it is still the kind wanted, else a new one -- then the entry that
 * feeds it; the slot's queue is published for statistics before the caller
 * publishes INSTALLED. */
static int cdx_wg_steer_install(struct cdx_wg_steer *s, struct cdx_wg_dev *w,
				u32 gen)
{
	const struct cdx_wg_outer rx = cdx_wg_steer_outer(s);
	const struct cpumask *cpus = qman_affine_cpus();
	bool ordered = READ_ONCE(wg_rx_spread);
	struct cdx_wg_rxq *q = s->rxq;
	unsigned int cpu, n;
	int rc;

	/* An unproven delete is latched and not yet settled: the key may be
	 * one still linked. */
	if (cdx_ft_failed())
		return -EIO;
	n = cpumask_weight(cpus);
	if (!n)
		return -ENODEV;
	/* Kept by a hold or a failed try, and the knob or the device's
	 * receive CPU moved since: that one goes. */
	if (q && (q->ordered != ordered ||
		  (!ordered && w->rx_cpu >= 0 && (int)q->cpu != w->rx_cpu))) {
		cdx_wg_rxq_tear(s);
		cdx_wg_rxq_destroy(q);
		q = NULL;
	}
	if (q) {
		/* For this registration, the device last: a frame that sees
		 * it sees the registration it belongs to (cdx_wg_rxq_dev()). */
		WRITE_ONCE(q->w, w);
		WRITE_ONCE(q->gen, gen);
		smp_store_release(&q->wg, rx.wg);
		cpu = q->cpu;
	} else {
		/* An ordered queue's turn only picks its egress queue. */
		cpu = !ordered && w->rx_cpu >= 0 ? w->rx_cpu :
		      cpumask_nth(cdx_wg_steer_cpu++ % n, cpus);
		q = cdx_wg_rxq_create(&rx, w, gen, cpu, ordered, &s->hole);
		if (IS_ERR(q))
			return PTR_ERR(q);
		/* After a quarantine, from the tunnel's rate the slot kept. */
		q->auth_last = q->auth_seed = s->auth_rate;
		s->auth_rate = 0;
		WRITE_ONCE(s->rxq, q);
	}
	cdx_wg_rxq_meter(q, cdx_wg_punt_meter());
	rc = cdx_ehash_steer4_add(s->port, s->saddr, s->daddr, s->sport,
				  s->dport, q->fq.fqid, &s->ct);
	if (rc) {
		/* Nothing was linked (cdx_ehash_steer4_add()), so nothing
		 * enqueues to the queue, which stays the slot's for its next
		 * try. */
		WRITE_ONCE(q->wg, NULL);
		return rc;
	}
	pr_info("cdx: WireGuard rx steer %pI4:%u -> %pI4:%u on %s to fqid 0x%x (%s %u)\n",
		&s->saddr, ntohs(s->sport), &s->daddr, ntohs(s->dport),
		netdev_name(s->port), q->fq.fqid,
		ordered ? "every cpu, ordered, txq" : "cpu", ordered ? q->txq : cpu);
	return 0;
}

/* Once every CPU is receiving a steered tunnel of its own, WireGuard decrypts
 * where packets arrive instead of handing them to a worker on another, equally
 * busy CPU (wg_fastpath_rx_inline()). Only a tunnel that delivered since the
 * last tick counts, so an idle one leaves its CPU to the workers. Runs every
 * second while a steer is installed, on cdx's control queue: the CPUs it
 * looks for are those a saturating download keeps busy receiving, where the
 * shared queues' nice-0 work waits longest; reads the queues under RCU, as
 * the statistics do. ponytail: one-second hysteresis, no traffic weighting. */
static void cdx_wg_inline_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(cdx_wg_inline_work, cdx_wg_inline_fn);

static void cdx_wg_inline_fn(struct work_struct *work)
{
	/* The exception policer's rate now, a change to it since the queues'
	 * installs included: read before the read section, which the policer
	 * lock may not be taken in. */
	const struct cdx_wg_meter meter = cdx_wg_punt_meter();
	struct cpumask cpus;
	unsigned int i, installed = 0;

	cpumask_clear(&cpus);
	rcu_read_lock();
	for (i = 0; i < CDX_WG_STEERS; i++) {
		struct cdx_wg_steer *s = &cdx_wg_steers[i];
		struct cdx_wg_rxq *q;
		unsigned long d;

		if (smp_load_acquire(&s->state) != CDX_WG_STEER_INSTALLED)
			continue;
		installed++;
		q = READ_ONCE(s->rxq);
		if (!q)
			continue;
		d = cdx_wg_total(q, delivered);
		if (d != q->seen) {
			if (q->ordered)
				cpumask_or(&cpus, &cpus, qman_affine_cpus());
			else
				cpumask_set_cpu(q->cpu, &cpus);
		}
		q->seen = d;
		cdx_wg_rx_rate(q);
		cdx_wg_rxq_meter(q, meter);
	}
	rcu_read_unlock();
	cdx_wg_rx_inline(cpumask_weight(&cpus) >= num_online_cpus());
	WRITE_ONCE(cdx_wg_raw_auto, cpumask_weight(&cpus) >= 2);
	if (installed && !READ_ONCE(cdx_wg_stopping))
		queue_delayed_work(cdx_ctl_wq, &cdx_wg_inline_work, HZ);
}

/* How long a FAILED slot waits for its next install: a second after its
 * first failure, doubling with every one after, to a minute at most. */
#define CDX_WG_STEER_RETRY_MAX	(64 * HZ)

static unsigned long cdx_wg_steer_backoff(unsigned int fails)
{
	return min_t(unsigned long, (unsigned long)HZ << min(fails - 1, 6U),
		     CDX_WG_STEER_RETRY_MAX);
}

/* Whether a current peer of registration `w`'s device still sends from slot
 * `s`'s tuple to the device's listen port. Control mutex held. */
static bool cdx_wg_steer_owned(const struct cdx_wg_steer *s, struct cdx_wg_dev *w,
			       u32 gen)
{
	const struct cdx_wg_ops *o;
	struct net_device *dev;
	bool owned;

	/* The open registration keeps the device until the read section
	 * ends (cdx_wg_live()). */
	rcu_read_lock();
	o = rcu_dereference(cdx_wg_ops);
	dev = cdx_wg_live(w, gen);
	owned = dev && o && o->owns(dev, s->daddr, s->dport, s->saddr, s->sport);
	rcu_read_unlock();
	return owned;
}

/* What the router's prerouting and input hooks make of the peer's packets on
 * slot `s`'s tuple under the ruleset in force: CDX_WG_OUTER_CLEAR,
 * CDX_WG_OUTER_HELD, or CDX_WG_OUTER_UNJUDGED -- no adapter to judge it, a
 * ruleset that moved under every walk or since, no slot to note the tuple in,
 * past exit -- which asks the adapter's worker for an answer.
 *
 * The answer the adapter last gave, while it stands; else the adapter's
 * judgement now, which its slot keeps as the worker's would be kept. Every
 * new tuple has none standing, and waiting for the worker's pass and then the
 * tick that answer kicks put three work items and a second take of this
 * transaction between a tunnel's first sealed frame and its steer: some two
 * seconds under a saturating download, every frame of the peer's on the miss
 * path meanwhile -- at line rate, some 20,000 a tenth of a second. Judged here,
 * the steer goes in in the worker's pass, as it did before the hooks were
 * asked. A steer's own ask is no use of the header (the outer hooks section).
 *
 * While a policy covering the tunnel's outer addresses, or a blocking default,
 * would act on the peer's packets, every steered frame would go to the port's
 * own receive (cdx_wg_may_receive()): the steer is held as for a hook that
 * could act, without asking the adapter, and *why says which held it. Looked
 * up afresh on every call, so a policy change is seen by the next pass. So is
 * a port outside init_net, a VRF in init_net (cdx_wg_vrf()) and a receive
 * handler on the port (cdx_wg_rx_handled()), whose frames go there too.
 *
 * Control mutex held, as for the slot's tuple; the judgement walks the
 * rulesets under RCU and does not sleep. */
static int cdx_wg_steer_hooks(const struct cdx_wg_steer *s, const char **why)
{
	int (*judge)(const struct cdx_wg_outer *o, bool refresh,
		     struct cdx_wg_ruleset *rs);
	const struct cdx_wg_outer o = cdx_wg_steer_outer(s);
	struct cdx_wg_ruleset now, rs;
	unsigned long judged, walked;
	int i, r, oif, rc = 0;
	bool plain;
	u64 gen;

	if (!net_eq(dev_net(o.port), &init_net)) {
		*why = "the port is not in init_net, the one namespace whose devices and routes the fast path follows";
		return CDX_WG_OUTER_HELD;
	}
	if (cdx_wg_vrf(o.port)) {
		*why = "a VRF exists in init_net; the fast path does not follow VRF hooks, socket lookup or local routes";
		return CDX_WG_OUTER_HELD;
	}
	if (cdx_wg_rx_handled(o.port)) {
		*why = "the port hands what it receives to a receive handler (an ipvlan, macvlan, bridge or other upper device), whose device the fast path does not follow";
		return CDX_WG_OUTER_HELD;
	}
	rcu_read_lock();
	gen = xfrm_flowtable_genid(dev_net(o.port)) + 1;
	oif = cdx_wg_outer_xfrm_oif(&o);
	plain = cdx_wg_outer_xfrm_plain(&o, oif);
	rcu_read_unlock();
	if (!plain) {
		*why = "an xfrm policy covering the tunnel's outer addresses, or a blocking default, is set";
		return CDX_WG_OUTER_HELD;
	}
	*why = "the router's prerouting or input hooks could act on the peer's packets";
	cdx_wg_ruleset_read(&now);
	/* A claim writes the slot, as a frame's does in softirq. */
	local_bh_disable();
	i = cdx_wg_outer_find(&o, &now, &r, &judged, gen, oif);
	local_bh_enable();
	if (i < 0)
		r = CDX_WG_OUTER_UNJUDGED;
	if (r != CDX_WG_OUTER_UNJUDGED || i < 0)
		goto out;
	/* No frame went past the hooks for this: the outer conntrack entry is
	 * left as it is. */
	walked = jiffies;
	rcu_read_lock();
	judge = rcu_dereference(cdx_wg_outer_judge_now);
	if (judge)
		rc = judge(&o, false, &rs);
	rcu_read_unlock();
	/* No adapter, or a ruleset that moved under every walk: the worker's
	 * next pass, which the ask below brings forward. */
	if (!judge || rc == -EAGAIN)
		goto out;
	/* Kept as the worker's answer is -- one for no conntrack entry yet
	 * among them, which holds the tuple off -- and only while the ruleset
	 * it was judged under is in force: after a commit, the slot keeps what
	 * the worker judges of what replaced it, and the tuple asks. */
	if (cdx_wg_outer_store(i, &o, &rs, !rc, walked) >= 0)
		r = rc ? CDX_WG_OUTER_HELD : CDX_WG_OUTER_CLEAR;
out:
	if (r == CDX_WG_OUTER_UNJUDGED)
		cdx_wg_outer_ask();
	return r;
}

/* An install that failed, `rc`: the slot keeps its tuple, so the seal does
 * not note it again, and is tried again after cdx_wg_steer_backoff(). Control
 * mutex held. */
static void cdx_wg_steer_failed(struct cdx_wg_steer *s, int rc)
{
	unsigned long wait;

	s->fails++;
	wait = cdx_wg_steer_backoff(s->fails);
	s->retry = jiffies + wait;
	pr_warn_ratelimited("cdx: WireGuard rx steer %pI4:%u -> %pI4:%u not installed (%d), tried again in %u ms\n",
			    &s->saddr, ntohs(s->sport), &s->daddr, ntohs(s->dport), rc,
			    jiffies_to_msecs(wait));
	smp_store_release(&s->state, CDX_WG_STEER_FAILED);
}

/* Slot `s` held for `why` (cdx_wg_steer_hooks()): said as it enters
 * CDX_WG_STEER_HELD, by the worker or the tick, whichever holds it, and again
 * only when the tick finds it held for another reason -- the hooks, an xfrm
 * policy -- never once a tick for the same one. Control mutex held. */
static void cdx_wg_steer_say_held(struct cdx_wg_steer *s, const char *why)
{
	s->held_why = why;
	pr_info("cdx: WireGuard rx steer %pI4:%u -> %pI4:%u held: %s\n",
		&s->saddr, ntohs(s->sport), &s->daddr, ntohs(s->dport), why);
}

/* Slot `s`, whose queue was refused a burst (cdx_wg_rx_refused()),
 * QUARANTINED: its entry out, so the peer's tuple takes the policed miss path
 * again, its queue returned for the caller to tear down with the pass's
 * others, and its tuple kept until CDX_WG_STEER_QUARANTINE is over, so the
 * seal does not note it again meanwhile. It also keeps the tunnel's
 * authenticated rate to seed the queue installed when the quarantine ends; a
 * queue starting at zero would trip again in the first second of a flood the
 * tunnel's own traffic outweighed. One line says so, and the device counts
 * it. Control mutex held, the slot holding a queue. */
static struct cdx_wg_rxq *cdx_wg_steer_quarantine(struct cdx_wg_steer *s,
						  struct cdx_wg_dev *w)
{
	unsigned int refused = atomic_read(&s->rxq->refused);
	struct cdx_wg_rxq *q;

	s->auth_rate = cdx_wg_rx_rate_now(s->rxq);
	/* What keeps it out from here on is an answer, not the want of one:
	 * its install after the quarantine is nothing to warn of. */
	s->kept = true;
	w->steers_quarantined++;
	pr_warn("cdx: WireGuard rx steer %pI4:%u -> %pI4:%u quarantined: %u datagrams refused within %u ms; its peer's packets take the policed miss path for %u s\n",
		&s->saddr, ntohs(s->sport), &s->daddr, ntohs(s->dport), refused,
		jiffies_to_msecs(CDX_WG_STEER_REFUSED_WINDOW),
		jiffies_to_msecs(CDX_WG_STEER_QUARANTINE) / 1000);
	q = cdx_wg_steer_unlink(s, false);
	s->retry = jiffies + CDX_WG_STEER_QUARANTINE;
	smp_store_release(&s->state, CDX_WG_STEER_QUARANTINED);
	return q;
}

/* Slot `s` just installed: say when its peer's packets took the miss path long
 * enough to matter for want of the steer -- not because the router's own
 * hooks held it (A456). Control mutex held. */
static void cdx_wg_steer_late(const struct cdx_wg_steer *s)
{
	unsigned long late = jiffies - s->noted;

	if (late > HZ && !s->kept)
		pr_warn_ratelimited("cdx: WireGuard rx steer %pI4:%u -> %pI4:%u went in %u ms after its tunnel's first sealed frame\n",
				    &s->saddr, ntohs(s->sport), &s->daddr,
				    ntohs(s->dport), jiffies_to_msecs(late));
}

/* Every CDX_WG_STEER_TICK while a slot holds a tuple: a steer no current peer
 * sends on any more is taken out; one the router's prerouting or input hooks
 * could act on is held, and a HELD one installed once they are said not to; a
 * FAILED slot whose wait is over is installed again (the steer section above);
 * one whose queue was refused a burst is quarantined, and a quarantined one
 * let go once its time is over. On cdx's control queue for the install
 * worker's reason (A456); and at once on an answer for a peer's packets, or a
 * queue past its burst (cdx_wg_steer_kick()). */
#define CDX_WG_STEER_TICK	HZ
static void cdx_wg_steer_tick_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(cdx_wg_steer_tick, cdx_wg_steer_tick_fn);

static void cdx_wg_steer_kick(void)
{
	if (!READ_ONCE(cdx_wg_stopping))
		mod_delayed_work(cdx_ctl_wq, &cdx_wg_steer_tick, 0);
}

static void cdx_wg_steer_tick_fn(struct work_struct *work)
{
	struct cdx_fq_drain d[CDX_WG_STEERS];
	bool held = false, installed = false;
	unsigned int i, n = 0;

	cdx_ft_begin();
	for (i = 0; i < CDX_WG_STEERS; i++) {
		struct cdx_wg_steer *s = &cdx_wg_steers[i];
		unsigned int st = smp_load_acquire(&s->state);
		struct cdx_wg_dev *w;
		struct cdx_wg_rxq *q;
		const char *why;
		u32 gen = 0;
		int rc, hooks;

		/* The install worker's: it is queued for each. */
		if (st != CDX_WG_STEER_INSTALLED && st != CDX_WG_STEER_FAILED &&
		    st != CDX_WG_STEER_HELD && st != CDX_WG_STEER_QUARANTINED) {
			held |= st != CDX_WG_STEER_EMPTY;
			continue;
		}
		w = cdx_wg_find_open(s->wg, &gen);
		/* Its device unregistering: the release takes the steer, its
		 * frames meanwhile to the stack, with the device's seal queues
		 * in one drain (cdx_wg_dev_del()). */
		if (!w && cdx_wg_find_gone(s->wg))
			continue;
		if (!w || !cdx_wg_steer_owned(s, w, gen)) {
			if (w)
				w->steers_reclaimed++;
			pr_info("cdx: WireGuard rx steer %pI4:%u -> %pI4:%u taken out: no peer sends from there to the listen port any more\n",
				&s->saddr, ntohs(s->sport), &s->daddr, ntohs(s->dport));
			/* Its queue goes below, with any other this pass takes
			 * out: one drain and one bound for them all. */
			q = cdx_wg_steer_take(s);
			if (q)
				d[n++].fq = &q->fq;
			continue;
		}
		held = true;
		/* Quarantined: out until its time is over, and then noted again,
		 * its tuple and rate kept, for the worker to judge as any noted
		 * tuple -- a hold standing then keeps it out -- and install on a
		 * fresh queue. */
		if (st == CDX_WG_STEER_QUARANTINED) {
			if (!time_before(jiffies, s->retry) && !READ_ONCE(cdx_wg_stopping)) {
				s->noted = jiffies;
				smp_store_release(&s->state, CDX_WG_STEER_PENDING);
				queue_work(cdx_ctl_wq, &cdx_wg_steer_work);
			}
			continue;
		}
		/* Its queue refused a burst: installed, or kept by a hold or a
		 * failed install, which would take it up again. */
		if (s->rxq && READ_ONCE(s->rxq->quarantined)) {
			q = cdx_wg_steer_quarantine(s, w);
			if (q)
				d[n++].fq = &q->fq;
			continue;
		}
		hooks = cdx_wg_steer_hooks(s, &why);
		if (hooks == CDX_WG_OUTER_HELD) {
			/* A rule that could act on the peer's packets, or an
			 * xfrm policy: no steer while it stands. An installed
			 * one's frames have gone to the port's own receive
			 * since it appeared. */
			s->kept = true;
			if (st != CDX_WG_STEER_HELD || s->held_why != why)
				cdx_wg_steer_say_held(s, why);
			if (st != CDX_WG_STEER_HELD)
				cdx_wg_steer_hold(s);
			continue;
		}
		/* Installed, on an answer that clears it, or none to be had
		 * now -- its frames judge it afresh; held or failed,
		 * until an answer clears it, and a failed one's wait is over. */
		if (st == CDX_WG_STEER_INSTALLED || hooks != CDX_WG_OUTER_CLEAR ||
		    (st == CDX_WG_STEER_FAILED && time_before(jiffies, s->retry)))
			continue;
		rc = cdx_wg_steer_install(s, w, gen);
		if (rc) {
			cdx_wg_steer_failed(s, rc);
			continue;
		}
		if (st == CDX_WG_STEER_FAILED)
			pr_info("cdx: WireGuard rx steer %pI4:%u -> %pI4:%u installed after %u failed tries\n",
				&s->saddr, ntohs(s->sport), &s->daddr, ntohs(s->dport), s->fails);
		else
			cdx_wg_steer_late(s);
		s->fails = 0;
		smp_store_release(&s->state, CDX_WG_STEER_INSTALLED);
		installed = true;
	}
	/* The queues of the steers taken out, together: a portal QMan stopped
	 * holds the control mutex one bound per pass, not one per steer. */
	cdx_destroy_fqs(d, n);
	cdx_wg_rxqs_release(d, n);
	/* Whatever was taken, a queue with it or none (an entry not proven
	 * unlinked left its queue): the debug knob sees the unlink over. */
	cdx_wg_steer_unlinked();
	if (held && !READ_ONCE(cdx_wg_stopping)) {
		queue_delayed_work(cdx_ctl_wq, &cdx_wg_steer_tick, CDX_WG_STEER_TICK);
		/* The inline tick runs while a steer is installed. */
		if (installed)
			queue_delayed_work(cdx_ctl_wq, &cdx_wg_inline_work, HZ);
	}
	cdx_ft_end();
}

static void cdx_wg_steer_work_fn(struct work_struct *work)
{
	unsigned int i, j;

	cdx_ft_begin();
	for (i = 0; i < CDX_WG_STEERS; i++) {
		struct cdx_wg_steer *s = &cdx_wg_steers[i];
		struct cdx_wg_dev *w;
		const char *why;
		u32 gen;
		int rc;

		if (smp_load_acquire(&s->state) != CDX_WG_STEER_PENDING)
			continue;
		/* Noted by a frame in flight as the registration went: nothing
		 * to do. */
		w = cdx_wg_find_open(s->wg, &gen);
		if (READ_ONCE(cdx_wg_stopping) || !w) {
			cdx_wg_steer_clear(s);
			continue;
		}
		/* Two CPUs noted the same tuple at once. */
		for (j = 0; j < CDX_WG_STEERS; j++) {
			unsigned int st = smp_load_acquire(&cdx_wg_steers[j].state);

			if (j != i && st >= CDX_WG_STEER_PENDING &&
			    cdx_wg_steer_same(s, &cdx_wg_steers[j]))
				break;
		}
		if (j < CDX_WG_STEERS) {
			cdx_wg_steer_clear(s);
			continue;
		}
		/* Noted from a header built before the listen port, the peer or
		 * its endpoint moved: nothing a current peer sends. */
		if (!cdx_wg_steer_owned(s, w, gen)) {
			cdx_wg_steer_clear(s);
			continue;
		}
		/* Only past hooks said to let the peer's packets through, the
		 * question judging a tuple just noted here and now. With an
		 * answer that holds it, or none to be had, the tuple waits,
		 * HELD, for the tick. */
		switch (cdx_wg_steer_hooks(s, &why)) {
		case CDX_WG_OUTER_CLEAR:
			break;
		case CDX_WG_OUTER_HELD:
			s->kept = true;
			cdx_wg_steer_say_held(s, why);
			cdx_wg_steer_hold(s);
			continue;
		default:
			s->held_why = NULL;
			cdx_wg_steer_hold(s);
			continue;
		}
		rc = cdx_wg_steer_install(s, w, gen);
		if (rc) {
			cdx_wg_steer_failed(s, rc);
			continue;
		}
		smp_store_release(&s->state, CDX_WG_STEER_INSTALLED);
		/* Every packet of the peer's took the miss path meanwhile. */
		cdx_wg_steer_late(s);
	}
	if (!READ_ONCE(cdx_wg_stopping)) {
		queue_delayed_work(cdx_ctl_wq, &cdx_wg_inline_work, HZ);
		queue_delayed_work(cdx_ctl_wq, &cdx_wg_steer_tick, CDX_WG_STEER_TICK);
	}
	cdx_ft_end();
}

/* Delete the steers of WireGuard device `wg`, or every one when NULL, their
 * queues put in `d` (room for CDX_WG_STEERS) for the caller to tear down
 * together, cdx_destroy_fqs() then cdx_wg_rxqs_release(): how many. Control
 * mutex held: so the worker, which takes it, is not waited for here -- a slot
 * it has yet to look at is either dropped here or dropped by it, since it
 * installs only for a device still registered and open. A slot still CLAIMING
 * becomes PENDING and goes the same way. */
static unsigned int cdx_wg_steers_take(const struct net_device *wg,
				       struct cdx_fq_drain *d)
{
	unsigned int i, n = 0;

	cdx_ft_assert_held();
	for (i = 0; i < CDX_WG_STEERS; i++) {
		struct cdx_wg_steer *s = &cdx_wg_steers[i];
		unsigned int st = smp_load_acquire(&s->state);
		struct cdx_wg_rxq *q;

		if (st == CDX_WG_STEER_EMPTY || st == CDX_WG_STEER_CLAIMING)
			continue;
		if (wg && s->wg != wg)
			continue;
		q = cdx_wg_steer_take(s);
		if (q)
			d[n++].fq = &q->fq;
	}
	return n;
}

/* Module exit: no frame notes a tuple once cdx_wg_stopping is seen (every note is
 * made inside the dequeue path's RCU read section), and then no work is left
 * to run, so every slot is either EMPTY or the control mutex's. */
static void cdx_wg_steers_exit(void)
{
	struct cdx_fq_drain d[CDX_WG_STEERS];
	unsigned int n;

	synchronize_net();
	cancel_work_sync(&cdx_wg_steer_work);
	/* After the steer worker, which arms them; each re-arms only while not
	 * stopping, the tick arming the inline one too. */
	cancel_delayed_work_sync(&cdx_wg_steer_tick);
	cancel_delayed_work_sync(&cdx_wg_inline_work);
	cdx_wg_rx_inline(false);
	cdx_ft_begin();
	n = cdx_wg_steers_take(NULL, d);
	cdx_destroy_fqs(d, n);
	cdx_wg_rxqs_release(d, n);
	cdx_wg_steer_unlinked();
	cdx_ft_end();
}

/* A WireGuard device's receive steers, summed over its installed slots, its
 * slots waiting to install again, those the router's prerouting and input
 * hooks hold, or no answer has cleared yet, and those quarantined. */
struct cdx_wg_rx_stats {
	unsigned int steers, failed, held, quarantined;
	unsigned long delivered, to_stack, dropped, refused, forwarded, opened;
	unsigned long skipped, skip_fail;
};

/* Racy reads for statistics. A slot's queue is freed only after its pointer is
 * cleared and a grace period has passed (cdx_wg_rxq_destroy()), so the RCU
 * read section keeps every queue it finds. */
static void cdx_wg_steers_stats(const struct net_device *wg,
				struct cdx_wg_rx_stats *st)
{
	unsigned int i;

	memset(st, 0, sizeof(*st));
	if (!wg)
		return;
	rcu_read_lock();
	for (i = 0; i < CDX_WG_STEERS; i++) {
		struct cdx_wg_steer *s = &cdx_wg_steers[i];
		unsigned int state = smp_load_acquire(&s->state);
		const struct cdx_wg_rxq *q;

		if (READ_ONCE(s->wg) != wg)
			continue;
		if (state == CDX_WG_STEER_FAILED)
			st->failed++;
		if (state == CDX_WG_STEER_HELD)
			st->held++;
		if (state == CDX_WG_STEER_QUARANTINED)
			st->quarantined++;
		if (state != CDX_WG_STEER_INSTALLED)
			continue;
		st->steers++;
		q = READ_ONCE(s->rxq);
		if (!q)
			continue;
		st->delivered += cdx_wg_total(q, delivered);
		st->to_stack += cdx_wg_total(q, to_stack);
		st->dropped += cdx_wg_total(q, dropped);
		st->refused += cdx_wg_total(q, refused);
		st->forwarded += cdx_wg_total(q, forwarded);
		st->opened += cdx_wg_total(q, opened);
		st->skipped += cdx_wg_total(q, skipped);
		st->skip_fail += cdx_wg_total(q, skip_fail);
	}
	rcu_read_unlock();
}

/* Upload. */

/* A frame the classifier finished for one of `sq`'s device's flows, sealed
 * where it lies and sent from the same buffer. The FD keeps its pool, so the
 * egress port returns the buffer to it after transmission, as it does for a
 * frame the classifier forwards; the pool's per-CPU count is therefore left
 * alone. Returns false, with the frame untouched, for anything the seal
 * declines.
 *
 * A contiguous frame only: the seal reads and rewrites the frame as one
 * buffer and the FD goes on with its format, so a scatter/gather frame's
 * table would be sealed as if it were the frame and the port would then
 * read its rewritten entries as buffers. None is expected -- only Ethernet
 * ports' entries enqueue to a seal queue (no offline port's,
 * create_enque_hm()), unfragmented (FRAG_DISABLE, there), and a port's
 * receive buffer holds the largest frame it accepts
 * (FSL_DPAA_ETH_JUMBO_FRAME, on a part without erratum A050385) -- but one
 * is declined, as the receive side declines one before its raw forward, and
 * cdx_wg_seal_slow() drops it, counted. So is a packet above the device's
 * MTU (-EMSGSIZE), which the slow path fragments. */
static bool cdx_wg_seal(struct cdx_wg_sealq *sq, struct net_device *dev,
			struct dpa_bp *dpa_bp, const struct qm_fd *in)
{
	const struct cdx_wg_ops *o = rcu_dereference(cdx_wg_ops);
	struct cdx_wg_dev *w = sq->w;
	struct eth_iface_info *eth;
	struct wg_fastpath_tx tx;
	struct qm_fd fd = *in;
	struct qman_fq *fq;
	int err;

	if (unlikely(!o || in->format != qm_fd_contig))
		return false;
	err = o->seal(dev, cdx_wg_can_tx, cdx_wg_may_send, phys_to_virt(qm_fd_addr(in)),
		      dpa_fd_offset(in), dpa_fd_length(in), dpa_bp->size, &tx);
	if (err == -EXDEV && w->nq > 1) {
		/* This CPU receives the tunnel: hand the frame, untouched, to
		 * the device's seal queue on the next CPU. A flow's frames all
		 * take the same turn, so they stay in order. The registration
		 * is this queue's own (cdx_wg_seal_dqrr()), so are its queues;
		 * the teardown waits for this enqueue (cdx_wg_dev_del()). */
		fq = &w->sq[(sq - w->sq + 1) % w->nq].fq;
		err = cdx_wg_enqueue(fq, &fd);
		if (unlikely(err)) {
			this_cpu_inc(sq->pc->tx_fail);
			dpa_fd_release(NULL, &fd);
		}
		return true;
	}
	if (err)
		return false;
	cdx_wg_steer_note(dev, &tx);
	/* Below the frame's own offset (the outer header goes in front of the
	 * Ethernet header it replaces), so the 9-bit field holds it. */
	fd.offset = tx.off;
	fd.length20 = tx.len;
	fd.cmd = 0;
	/* cdx_wg_can_tx() passed the port, so it is in the table, unless its
	 * slot was rewritten since. */
	eth = cdx_wg_port(tx.dev, NULL);
	err = -ENODEV;
	if (likely(eth)) {
		/* One flow's frames arrive on one seal queue, so on one CPU: a
		 * queue per CPU keeps them in order. */
		fq = &eth->fwd_tx_fqinfo[smp_processor_id() & (DPAA_FWD_TX_QUEUES - 1)];
		err = cdx_wg_enqueue(fq, &fd);
	}
	if (unlikely(err)) {
		this_cpu_inc(sq->pc->tx_fail);
		dpa_fd_release(NULL, &fd);
	} else {
		this_cpu_inc(sq->pc->sealed);
	}
	return true;
}

/* A frame the seal declined -- no current keypair yet, a handshake to make, a
 * port it may not send on, an outer packet the router's output or postrouting
 * hooks may not let through untouched (cdx_wg_may_send()), a packet above the
 * device's MTU -- handed to the device's own transmit, which crosses them, the
 * Ethernet header the classifier wrote dropped. Copied out: a copy leaves the
 * buffer's pool accounting alone, an Ethernet port's. No offline port's entry,
 * so no frame of SEC's, reaches a seal queue (create_enque_hm(), A453), and
 * no fragment of the fragmenter's: the receive entry fragments nothing, and a
 * TCP segment above the MTU without DF arrives whole, to be fragmented as
 * Linux forwards one (cdx_cpu_egress_xmit(), A455). What Linux would answer
 * instead -- DF, IPv6 -- is kept for Linux before it gets here; one that
 * slips past an MTU change is dropped, counted.
 *
 * Not always the rare case. A port stays one the seal may not send on for as
 * long as tc or a netdev chain runs on it (cdx_wg_can_tx()): with SQM on the
 * WAN, every frame of every flow installed into the device comes here, one
 * copy and one skb each, before the encryption WireGuard then does in
 * software, as it would for a frame Linux forwarded itself. So does every
 * frame of a peer whose outer packets a rule at output or postrouting could
 * act on, for as long as it stands. Admission cannot keep those flows in
 * software instead: it judges the direction's own devices, up to the
 * WireGuard device, and the port a frame is sealed out of, and its outer
 * header, are its peer's, which WireGuard picks per packet from the inner
 * destination's AllowedIPs and the peer's endpoint route. cdx learns them only
 * from the seal, packet by packet. */
static void cdx_wg_seal_slow(struct cdx_wg_sealq *sq, struct net_device *dev,
			     const struct qm_fd *fd)
{
	const u8 *data = (const u8 *)phys_to_virt(qm_fd_addr(fd)) + dpa_fd_offset(fd);
	unsigned int len = dpa_fd_length(fd);
	struct sk_buff *skb = NULL;

	if (fd->format == qm_fd_contig && len > ETH_HLEN)
		skb = netdev_alloc_skb(dev, len - ETH_HLEN);
	if (unlikely(!skb)) {
		this_cpu_inc(sq->pc->tx_fail);
		dpa_fd_release(NULL, fd);
		return;
	}
	skb->protocol = ((const struct ethhdr *)data)->h_proto;
	skb_put_data(skb, data + ETH_HLEN, len - ETH_HLEN);
	dpa_fd_release(NULL, fd);
	skb_reset_mac_header(skb);
	skb_reset_network_header(skb);
	this_cpu_inc(sq->pc->slow);
	if (!cdx_cpu_egress_xmit(skb, 0))
		this_cpu_inc(sq->pc->tx_fail);
}

static enum qman_cb_dqrr_result cdx_wg_seal_dqrr(struct qman_portal *portal,
						 struct qman_fq *fq,
						 const struct qm_dqrr_entry *dq,
						 bool sched_napi,
						 struct qman_poll_ctx *ctx)
{
	struct cdx_wg_sealq *sq = container_of(fq, struct cdx_wg_sealq, fq);
	struct net_device *dev;
	struct dpa_bp *dpa_bp;

	if (!(dq->stat & QM_DQRR_STAT_FD_VALID))
		return qman_cb_dqrr_consume;
	dpa_bp = dpa_bpid2pool(dq->fd.bpid);
	if (unlikely(!dpa_bp)) {
		/* No pool to give it back to. */
		this_cpu_inc(sq->pc->tx_fail);
		return qman_cb_dqrr_consume;
	}
	rcu_read_lock();
	/* The registration the queue was made for: one left in service past
	 * it never passes for the slot's next. */
	dev = cdx_wg_live(sq->w, sq->gen);
	if (unlikely(!dev)) {
		this_cpu_inc(sq->pc->down);
		dpa_fd_release(NULL, &dq->fd);
	} else if (!cdx_wg_seal(sq, dev, dpa_bp, &dq->fd)) {
		cdx_wg_seal_slow(sq, dev, &dq->fd);
	}
	rcu_read_unlock();
	return qman_cb_dqrr_consume;
}

/* Software enqueues to a seal queue only in cdx_wg_seal()'s turn to the next
 * CPU; a frame QMan refuses there goes back to its pool. The classifier takes
 * its own rejections back. */
static void cdx_wg_seal_ern(struct qman_portal *portal, struct qman_fq *fq,
			    const struct qm_mr_entry *msg)
{
	dpa_fd_release(NULL, &msg->ern.fd);
}

/* The registration's `nsteer` steer queues already in its drain
 * (cdx_wg_steers_take()) and its first `nseal` seal queues, nothing
 * enqueueing to them any more, out of service and released in one drain: one
 * wait for the portals and one bound for them all, however many steers --
 * the release holds RTNL. Each steer queue is freed once released. False when
 * a seal queue was left in service (cdx_destroy_fq()): the array it lives in
 * and the counters it counts into then stay, the registration's no more, for
 * the slot's next registration to make its own. */
static bool cdx_wg_queues_destroy(struct cdx_wg_dev *w, unsigned int nsteer,
				  unsigned int nseal)
{
	struct cdx_fq_drain *d = w->drain;
	bool sealed = true;
	unsigned int i;

	for (i = 0; i < nseal; i++)
		d[nsteer + i].fq = &w->sq[i].fq;
	cdx_destroy_fqs(d, nsteer + nseal);
	cdx_wg_rxqs_release(d, nsteer);
	for (i = 0; i < nseal; i++)
		sealed &= !d[nsteer + i].rc;
	if (sealed)
		kfree(w->sq);
	w->sq = NULL;
	w->nq = 0;
	return sealed;
}

/* One seal queue per affine CPU, queue i on the i-th one's portal channel:
 * a flow's sealing is a CPU's worth of work, and its queue is where it is
 * done. For registration `gen`. */
static int cdx_wg_sealqs_create(struct cdx_wg_dev *w, u32 gen)
{
	const struct cpumask *cpus = qman_affine_cpus();
	struct qm_mcc_initfq opts;
	unsigned int n = 0, cpu;

	w->sq = kcalloc(cpumask_weight(cpus), sizeof(*w->sq), GFP_KERNEL);
	if (!w->sq)
		return -ENOMEM;
	for_each_cpu(cpu, cpus) {
		struct cdx_wg_sealq *sq = &w->sq[n];

		sq->w = w;
		sq->gen = gen;
		sq->pc = w->pc;
		sq->cpu = cpu;
		sq->fq.cb.dqrr = cdx_wg_seal_dqrr;
		sq->fq.cb.ern = cdx_wg_seal_ern;
		if (qman_create_fq(0, QMAN_FQ_FLAG_DYNAMIC_FQID, &sq->fq))
			goto err;
		cdx_wg_fq_opts(&opts, sq->fq.fqid, qman_affine_channel(cpu), &cdx_wg_cgr);
		if (qman_init_fq(&sq->fq, QMAN_INITFQ_FLAG_SCHED, &opts)) {
			/* Never initialised, so out of service already. */
			qman_destroy_fq(&sq->fq, 0);
			goto err;
		}
		/* /proc/fqid_stats, as every cdx queue has; cdx_destroy_fq()
		 * removes it. */
		cdx_create_type_fqid_info_in_procfs(&sq->fq, UNSPECIFIED, NULL, NULL);
		n++;
	}
	w->nq = n;
	return 0;
err:
	/* Never had traffic; one left anyway keeps the counters too. */
	if (!cdx_wg_queues_destroy(w, 0, n))
		return -EBUSY;
	return -EIO;
}

/* Registration, for the flowtable adapter (ask_flowtable_wg.c). */

bool cdx_wg_dev_supported(struct net_device *dev)
{
	/* The datapath runs every dequeue inline, which only portal NAPI
	 * makes bottom-half context (see the top of this file). */
	return IS_ENABLED(CONFIG_FSL_ASK_QMAN_PORTAL_NAPI) &&
	       READ_ONCE(cdx_wg_ready) && dev &&
	       net_eq(dev_net(dev), &init_net) && cdx_ft_wg_dev(dev);
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_dev_supported, "ASK_CDX_FLOWTABLE");

/* The order is the one the failure handling unwinds: the queues the encoder
 * will name, the logical interface and the devman record that name them, and
 * last the state, which is what the datapath and the encoder read first. */
int cdx_wg_dev_add(struct net_device *dev, struct cdx_wg_dev **result)
{
	static unsigned int rx_turn;
	const struct cpumask *cpus = qman_affine_cpus();
	struct cdx_wg_dev *w = NULL;
	unsigned int i;
	int rc;

	cdx_ft_assert_held();
	ASSERT_RTNL();
	*result = NULL;
	if (!cdx_wg_dev_supported(dev))
		return -EOPNOTSUPP;
	for (i = 0; i < CDX_WG_DEVS; i++) {
		if (cdx_wg_devs[i].state != CDX_WG_FREE && cdx_wg_devs[i].dev == dev)
			return -EEXIST;
		if (!w && cdx_wg_devs[i].state == CDX_WG_FREE)
			w = &cdx_wg_devs[i];
	}
	if (!w)
		return -ENOSPC;
	/* WireGuard's fast path first: without it there is nothing to build. */
	rc = cdx_wg_bind();
	if (rc)
		return rc;
	w->id = w - cdx_wg_devs;
	w->steers_reclaimed = 0;
	w->steers_quarantined = 0;
	/* Moved with every registration before anything is made for it, so a
	 * queue of an earlier one -- left in service, or a frame in flight --
	 * does not pass for this one (cdx_wg_live()); the slot is not open
	 * yet, and nothing reads it. */
	WRITE_ONCE(w->gen, w->gen + 1);
	rc = -ENOMEM;
	w->pc = alloc_percpu(struct cdx_wg_dev_pc);
	if (!w->pc)
		goto err_bind;
	w->drain = kcalloc(CDX_WG_STEERS + cpumask_weight(cpus), sizeof(*w->drain),
			   GFP_KERNEL);
	if (!w->drain)
		goto err_pc;
	rc = cdx_wg_sealqs_create(w, w->gen);
	if (rc == -EBUSY) {
		rc = -EIO;
		goto err_kept;
	}
	if (rc)
		goto err_pc;
	cdx_ft_wg_mac(dev, w->mac);
	strscpy(w->ifname, dev->name, sizeof(w->ifname));
	memset(&w->itf, 0, sizeof(w->itf));
	rc = -ENOSPC;
	if (!add_onif(dev->name, &w->itf, NULL, IF_TYPE_WG | IF_TYPE_PHYSICAL))
		goto err_q;
	rc = -EIO;
	if (dpa_add_wg_if(dev->name, &w->itf, w->id, w->mac, dev))
		goto err_onif;
	cdx_wg_ports_update();
	/* Its receive CPU, dealt in turn as it registers, so its steer and its
	 * flows' seal queues agree before the first entry exists. None when
	 * its steer is ordered: every CPU receives it. */
	w->rx_cpu = -1;
	if (!READ_ONCE(wg_rx_spread) && cpumask_weight(cpus))
		w->rx_cpu = cpumask_nth(rx_turn++ % cpumask_weight(cpus), cpus);
	WRITE_ONCE(w->dev, dev);
	smp_store_release(&w->state, CDX_WG_OPEN);
	*result = w;
	return 0;

err_onif:
	/* Releases a devman record with it, had there been one. */
	remove_onif_by_index(w->itf.index);
err_q:
	if (!cdx_wg_queues_destroy(w, 0, w->nq))
		goto err_kept;
err_pc:
	free_percpu(w->pc);
err_kept:
	/* A seal queue left in service counts into them: they stay. */
	w->pc = NULL;
	kfree(w->drain);
	w->drain = NULL;
err_bind:
	cdx_wg_unbind();
	return rc;
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_dev_add, "ASK_CDX_FLOWTABLE");

/* Always consumes *wdev. The caller has retired every flow egressing through
 * the device, so nothing in the classifier enqueues to its seal queues; valid
 * after the device unregistered, reading only the slot. */
void cdx_wg_dev_del(struct cdx_wg_dev **wdev)
{
	struct cdx_wg_dev *w = *wdev;
	unsigned int nsteer;

	cdx_ft_assert_held();
	ASSERT_RTNL();
	if (!w)
		return;
	*wdev = NULL;
	/* Its receive steers and outer headers first: they name the device,
	 * compared only. A header a frame in flight notes after this the
	 * adapter frees: its device is not registered (cdx_wg_outer_get()).
	 * The steers' queues go below, with the seal queues. */
	nsteer = cdx_wg_steers_take(w->dev, w->drain);
	cdx_wg_outers_drop(w->dev);
	/* Then nothing resolves to it any more and nothing dequeued uses it;
	 * its queues drain to their pools before the slot can be taken again
	 * (cdx_destroy_fqs() waits out the callbacks). */
	smp_store_release(&w->state, CDX_WG_FREE);
	remove_onif_by_index(w->itf.index);
	/* A seal hands a frame on to the next CPU's seal queue (cdx_wg_seal())
	 * only while its callback sees the device open: such callbacks have all
	 * returned once a grace period has passed, their enqueues committed.
	 * The one drain of every queue of the device then retires them all and,
	 * before it takes any out of service, waits until every portal is past
	 * what it holds -- those enqueues and their rejections among it --
	 * dequeuing again a seal queue one of them reached after its drain:
	 * no seal queue goes with a frame on its way to it. One bound for the
	 * lot, under RTNL. */
	synchronize_net();
	if (cdx_wg_queues_destroy(w, nsteer, w->nq))
		free_percpu(w->pc);
	cdx_wg_steer_unlinked();
	kfree(w->drain);
	w->drain = NULL;
	w->pc = NULL;
	WRITE_ONCE(w->dev, NULL);
	/* Last: nothing of this device's calls into WireGuard any more. */
	cdx_wg_unbind();
}
EXPORT_SYMBOL_NS_GPL(cdx_wg_dev_del, "ASK_CDX_FLOWTABLE");

/* For cdx_ft_egress_supported(): the frame queues an entry would name exist.
 * Flowtable transaction held. */
bool cdx_wg_dev_is_open(const struct net_device *dev)
{
	u32 gen;

	return cdx_wg_find_open(dev, &gen);
}

/* For devman's netdev lookup: record `id` is `dev`'s current registration. */
bool cdx_wg_owns(u16 id, const struct net_device *dev)
{
	return id < CDX_WG_DEVS &&
	       smp_load_acquire(&cdx_wg_devs[id].state) == CDX_WG_OPEN &&
	       READ_ONCE(cdx_wg_devs[id].dev) == dev;
}

/* The seal queue a new flow through device `id` is installed with. Flows are
 * dealt in turn over every CPU but the one receiving the tunnel, which carries
 * all its ACKs and would only bounce them (cdx_wg_seal()). Called by the
 * encoder under the device list's spinlock: no sleeping. */
int cdx_wg_get_seal_fq(u16 id, u32 *fqid)
{
	static atomic_t turn;
	struct cdx_wg_dev *w;
	unsigned int i, n;

	if (id >= CDX_WG_DEVS)
		return -1;
	w = &cdx_wg_devs[id];
	if (smp_load_acquire(&w->state) != CDX_WG_OPEN || !w->nq)
		return -1;
	n = w->nq;
	do
		i = (unsigned int)atomic_inc_return(&turn) % n;
	while (n > 1 && (int)w->sq[i].cpu == w->rx_cpu);
	*fqid = w->sq[i].fq.fqid;
	return 0;
}

/* The datapath's hold on a device ends here, inside its unregistration and so
 * before the core's synchronize_net() lets it be freed (cdx_wg_live()); what is
 * left of the registration the flowtable's worker releases later. */
static int cdx_wg_netdev_event(struct notifier_block *nb, unsigned long event,
			       void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	unsigned int i;

	/* A table port registered in a namespace, as moving it out of init_net
	 * or back does: the next frame held for a port outside init_net says
	 * so again (cdx_wg_foreign()). */
	if (event == NETDEV_REGISTER && cdx_wg_port(dev, NULL))
		WRITE_ONCE(cdx_wg_foreign_said, false);
	if (event != NETDEV_UNREGISTER)
		return NOTIFY_DONE;
	for (i = 0; i < CDX_WG_DEVS; i++) {
		struct cdx_wg_dev *w = &cdx_wg_devs[i];

		if (READ_ONCE(w->state) == CDX_WG_OPEN && READ_ONCE(w->dev) == dev)
			smp_store_release(&w->state, CDX_WG_GONE);
	}
	return NOTIFY_DONE;
}

static struct notifier_block cdx_wg_netdev_nb = {
	.notifier_call = cdx_wg_netdev_event,
};

/* /proc/cdx_wireguard: one line per registered device. Takes the flowtable
 * transaction, which keeps the slots' counters from being freed under it. */
static int cdx_wg_show(struct seq_file *m, void *v)
{
	unsigned int i;

	cdx_ft_begin();
	for (i = 0; i < CDX_WG_DEVS; i++) {
		struct cdx_wg_dev *w = &cdx_wg_devs[i];
		struct cdx_wg_dev_pc t = {};
		struct cdx_wg_rx_stats st;
		int cpu;

		if (w->state == CDX_WG_FREE)
			continue;
		for_each_possible_cpu(cpu) {
			const struct cdx_wg_dev_pc *p = per_cpu_ptr(w->pc, cpu);

			t.sealed += READ_ONCE(p->sealed);
			t.slow += READ_ONCE(p->slow);
			t.tx_fail += READ_ONCE(p->tx_fail);
			t.down += READ_ONCE(p->down);
		}
		cdx_wg_steers_stats(w->dev, &st);
		seq_printf(m, "%s id %u%s rx_cpu %d sealed %lu slow %lu tx_fail %lu down %lu steers %u delivered %lu to_stack %lu dropped %lu refused %lu forwarded %lu opened %lu order_skipped %lu order_skip_fail %lu steers_failed %u steers_reclaimed %lu steers_held %u steers_quarantined %lu steers_quarantined_now %u\n",
			   w->ifname, w->id, w->state == CDX_WG_GONE ? " gone" : "",
			   w->rx_cpu, t.sealed, t.slow, t.tx_fail, t.down,
			   st.steers, st.delivered, st.to_stack, st.dropped, st.refused,
			   st.forwarded, st.opened, st.skipped, st.skip_fail,
			   st.failed, w->steers_reclaimed, st.held,
			   w->steers_quarantined, st.quarantined);
	}
	cdx_ft_end();
	return 0;
}

/* A congestion group of `frames`, which no portal is told about. */
static int cdx_wg_cgr_init(struct qman_cgr *cgr, u64 frames)
{
	struct qm_mcc_initcgr opts;

	if (qman_alloc_cgrid(&cgr->cgrid) < 0)
		return -ENOSPC;
	memset(&opts, 0, sizeof(opts));
	/* No state-change notifications, so no portal owns the group; the
	 * egress groups set theirs up the same way (devman.c). */
	opts.we_mask = QM_CGR_WE_MODE | QM_CGR_WE_CS_THRES | QM_CGR_WE_CSTD_EN |
		       QM_CGR_WE_CSCN_EN;
	opts.cgr.mode = QMAN_CGR_MODE_FRAME;
	opts.cgr.cstd_en = QM_CGR_EN;
	qm_cgr_cs_thres_set64(&opts.cgr.cs_thres, frames, 1);
	if (qman_modify_cgr(cgr, QMAN_CGR_FLAG_USE_INIT, &opts)) {
		qman_release_cgrid(cgr->cgrid);
		return -EIO;
	}
	return 0;
}

static void cdx_wg_cgr_exit(struct qman_cgr *cgr)
{
	struct qm_mcc_initcgr opts;

	memset(&opts, 0, sizeof(opts));
	qman_modify_cgr(cgr, QMAN_CGR_FLAG_USE_INIT, &opts);
	qman_release_cgrid(cgr->cgrid);
}

/* The first `n` slots' hole objects (struct cdx_wg_steer). */
static void cdx_wg_holes_destroy(unsigned int n)
{
	while (n--)
		qman_destroy_fq(&cdx_wg_steers[n].hole, 0);
}

/* Each slot's hole object: FQID 0, which no enqueue reaches, never
 * initialised; only its lookup key, which a rejection's tag names. */
static int cdx_wg_holes_create(void)
{
	unsigned int i;

	for (i = 0; i < CDX_WG_STEERS; i++) {
		struct qman_fq *hole = &cdx_wg_steers[i].hole;

		hole->cb.ern = cdx_wg_hole_ern;
		if (qman_create_fq(QM_EQCR_FQID_NULL, QMAN_FQ_FLAG_NO_MODIFY, hole)) {
			cdx_wg_holes_destroy(i);
			return -ENOMEM;
		}
	}
	return 0;
}

static void cdx_wg_exit(void)
{
	unsigned int i;

	WRITE_ONCE(cdx_wg_ready, false);
	WRITE_ONCE(cdx_wg_stopping, true);
	cdx_wg_steers_exit();
	/* The flowtable adapter, which registers devices, unloads first and
	 * releases every one (ft_wg_exit()); one left over would leave queues
	 * and a logical interface behind the module. RTNL before the
	 * transaction, the order every other path takes them in. */
	rtnl_lock();
	cdx_ft_begin();
	for (i = 0; i < CDX_WG_DEVS; i++) {
		struct cdx_wg_dev *w = &cdx_wg_devs[i];

		if (WARN_ON(w->state != CDX_WG_FREE))
			cdx_wg_dev_del(&w);
	}
	cdx_ft_end();
	rtnl_unlock();
	/* Nothing seals any more: every seal queue went with its device. */
	cdx_wg_outers_drop(NULL);
	remove_proc_entry("cdx_wireguard", NULL);
	unregister_netdevice_notifier(&cdx_wg_netdev_nb);
	/* Every steer queue gone, and every portal past its holes'
	 * rejections with it (cdx_destroy_fq()). */
	cdx_wg_holes_destroy(CDX_WG_STEERS);
	cdx_wg_cgr_exit(&cdx_wg_rx_cgr);
	cdx_wg_cgr_exit(&cdx_wg_cgr);
}

/* After the classifier is built (the ports' records exist). Not fatal to cdx:
 * without it no WireGuard device registers, and nothing else depends on it. */
int cdx_wg_init(void)
{
	unsigned int i;
	int rc;

	/* The first decline may ask at once: jiffies starts five minutes short
	 * of wrapping, so a zero would hold every ask off until it does. */
	cdx_wg_outer_asked = jiffies - CDX_WG_OUTER_ASK_GAP;
	for (i = 0; i < CDX_WG_OUTERS; i++)
		seqcount_init(&cdx_wg_outers[i].seq);
	rc = cdx_wg_cgr_init(&cdx_wg_cgr, CDX_WG_QUEUE_FRAMES);
	if (rc)
		return rc;
	rc = cdx_wg_cgr_init(&cdx_wg_rx_cgr, CDX_WG_RX_QUEUE_FRAMES);
	if (rc)
		goto err_cgr;
	rc = cdx_wg_holes_create();
	if (rc)
		goto err_rx_cgr;
	rc = register_netdevice_notifier(&cdx_wg_netdev_nb);
	if (rc)
		goto err_holes;
	/* Root's only, as /proc/ask_flowtable/ is: a reader on a loop keeps a
	 * waiter on the transaction, and every batched job then waits out
	 * cdx_ft_let_waiters()' bound between all its batches. */
	if (!proc_create_single("cdx_wireguard", 0400, NULL, cdx_wg_show))
		pr_warn("cdx: /proc/cdx_wireguard not created\n");
	WRITE_ONCE(cdx_wg_ready, true);
	register_cdx_deinit_func(cdx_wg_exit);
	return 0;

err_holes:
	cdx_wg_holes_destroy(CDX_WG_STEERS);
err_rx_cgr:
	cdx_wg_cgr_exit(&cdx_wg_rx_cgr);
err_cgr:
	cdx_wg_cgr_exit(&cdx_wg_cgr);
	return rc;
}
