/*
 *  Copyright 2014-2016 Freescale Semiconductor, Inc.
 *  Copyright 2017-2018,2021 NXP
 *
 * SPDX-License-Identifier:    GPL-2.0+
 * The GPL-2.0+ license for this file can be found in the COPYING.GPL file
 * included with this distribution or at http://www.gnu.org/licenses/gpl-2.0.html
 *
 */
 
/**     
 * @file                devman.c     
 * @description         device management routines.
 */

#include <linux/module.h>
#include <linux/delay.h>
#include <linux/kernel.h>
#include <linux/gfp.h>
#include <linux/slab.h>
#include <linux/fsl_qman.h>
#include <linux/fsl_bman.h>
#include <linux/netdevice.h>
#include <linux/inetdevice.h>
#include <net/addrconf.h>
#include <net/if_inet6.h>
#include <uapi/linux/in6.h> 
#include <linux/spinlock.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/ethtool.h>
#include "fm_vsp_ext.h"
#include "fm_port_ext.h"
#include "fsl_fman_memac.h"
#include "lnxwrp_fm.h"
#include <linux/fsl_oh_port.h>
#include "dpaa_eth.h"
#include "dpaa_eth_common.h"
#include "fm_ehash.h"
#include "portdefs.h"
#include "layer2.h"
#include "cdx_ioctl.h"
#include "misc.h"
#include "mac.h"
#include "cdx.h"
#include "cdx_common.h"
#include "cdx_wg.h"
#include "module_qm.h"
#include "fe.h"
#include "control_tunnel.h"
#include "control_ipv6.h"
#include "endian_ext.h" 
#include "dpa_control_mc.h"
#include "dpa_wifi.h"
#include "dpa_ipsec.h"
#include "cdx_ceetm_gdef.h"
#include "cdx_defs.h"
#include "devman.h"
#include "control_tx.h"
#include "procfs.h"
#include "cdx_flowtable_hw.h"
#include "cdx_flowtable_backend.h"

//#define DEVMAN_DEBUG	1

#define NULL_MAC_ADDR(mac) (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5] )


/*
 * Concurrency:
 *   dpa_devlist_lock (spinlock, exported)
 *      - Guards the dpa_interface_info singly-linked list of
 *        registered interfaces, plus their eth/wlan/oh
 *        sub-structures in place. Taken by readers (e.g.
 *        dpa_get_ifinfo_by_itfid callers, virt_iface_stats_callback)
 *        and writers (interface add/remove) alike. All takers run
 *        in process context (the flowtable transaction /
 *        dev_get_stats), which is why plain spin_lock() is
 *        sufficient — there are no softirq takers; do not add one
 *        without switching the discipline to _bh.
 *        Serialization invariant (remove-side): every UNLINK/FREE
 *        of a live node holds the ctrl mutex
 *        (dpa_release_interface runs from remove_onif_by_index,
 *        whose callers are the Wi-Fi VAP backend, inside the
 *        flowtable transaction, and the deinit-path tx_exit, under
 *        the same mutex via cdx_ctrl_deinit). ADDS are not all
 *        mutex-covered — the boot-time set_dpa_params injection
 *        ioctl publishes fresh nodes under dpa_cfg_lock only — but
 *        fresh-node publication can't invalidate a reader. The
 *        spinlock covers readers outside the mutex
 *        (virt_iface_stats_callback via dev_get_stats, which reads a
 *        port's tx_wire and its BMI and MAC drop counts, and
 *        dpa_port_counters_sample from the statistics sampler, which
 *        carries the BMI counts past their wrap) and any
 *        reader that wants local invariants. Lock-free lookups
 *        under the mutex lean on the remove-side invariant; see
 *        dpa_get_iface_stats_entries. The lock-free walkers that
 *        run outside it (dpa_get_ohifinfo_by_portid,
 *        cdx_copy_eth_rx_channel_info) take the spinlock.
 *        Classifier startup runs under the control mutex and RTNL before
 *        the flowtable adapter loads.
 *   dpa_interface_info (file-scope head pointer)
 *      - Protected by dpa_devlist_lock.
 *
 * Cross-file users:
 *   dpa_devlist_lock is the innermost lock its takers hold. The locks
 *   taken inside it are cdx_ifstats.c's dpa_statslist_lock, by
 *   virt_iface_stats_callback reading a record, and the affine QMan
 *   portal's, by fwd_cgr_set() resizing a port's egress bound and by
 *   port_tx_prime_late() reading a port's queues; nothing holding either
 *   takes this one. port_tx_prime_late() also waits under it, for
 *   MEMAC_TX_LATE_GAP_MAX_US at most.
 *
 * Contexts:
 *   dpa_add_*, dpa_remove_*    - process, ioctl configuration.
 *   dpa_get_ifinfo_by_itfid    - any context (stats callbacks).
 *   get_eth_iface_info         - process, ioctl.
 *   fwd_queue_us_set           - process, the module parameter's sysfs write.
 *   dpa_fwd_cgr_follow_link    - process, netdev notifier under RTNL.
 *   dpa_port_counters_sample   - process, the statistics sampler's work item.
 */
DEFINE_SPINLOCK(dpa_devlist_lock);
struct dpa_iface_info *dpa_interface_info;

static int dpa_get_tx_fqid_devinfo_by_iface(struct dpa_iface_info *iface_info,
		uint32_t *fqid, uint8_t *is_dscp_fq_map, uint32_t *portid, uint32_t hash);
static void port_counters_prime(struct eth_iface_info *eth);

extern struct net init_net;
extern int fm_port_get_hwid(const struct fm_port *port);


struct dpa_iface_info *dpa_get_phys_iface(struct dpa_iface_info *iface_info);

/*count for registered interfaces.*/
uint8_t iface_count;
#define PORTID_SHIFT_VAL	8


static enum qman_cb_dqrr_result fwd_tx_drain_dqrr(struct qman_portal *portal,
		struct qman_fq *fq, const struct qm_dqrr_entry *dq, bool sched_napi,
		struct qman_poll_ctx *ctx)
{
	/* These FQs carry pool-backed forwarding frames normally freed by
	 * FMan (EBD). Retirement returns any unsent frames to software.
	 * No interface or NAPI state is needed to return them to BMan.
	 */
	if (dq->stat & QM_DQRR_STAT_FD_VALID)
		dpa_fd_release(NULL, &dq->fd);
	return qman_cb_dqrr_consume;
}

static void fwd_tx_ern(struct qman_portal *portal, struct qman_fq *fq,
		       const struct qm_mr_entry *msg)
{
	/* Only FMan enqueues here, and its portals take their own rejections
	 * back (enqueue discard). A frame a software producer had rejected
	 * would arrive here, and goes back to its pool. */
	dpa_fd_release(NULL, &msg->ern.fd);
}

/* How long, at its link's speed, a port's offloaded egress may queue before
 * QMan drops at the tail. These frames never meet a qdisc, so this is the only
 * bound on their latency: unbounded, a saturated port held whatever its
 * senders' windows allowed -- 11.5 MB, 9 ms at 10 Gbit/s -- and the ACKs of
 * the other direction waited behind it (A313). */
static unsigned int fwd_queue_us = 2000;

/* Whatever the link reports, never less than six frames of 9600 bytes, the
 * largest fsl_fm_max_frm accepts (sdk_fman refuses more, from Kconfig or the
 * command line), so even a slow port's bound holds several jumbo frames. */
#define FWD_CGR_MIN_BYTES	(64 * 1024)
/* Preamble, inter-frame gap and FCS, which a frame descriptor's length leaves
 * out: a frame's time on the wire counts them too. */
#define FWD_CGR_WIRE_OVERHEAD	24
/* On a port whose MTU admits jumbo frames, fwd_queue_us of the largest is few
 * frames on a slow link -- 27 at a gigabit -- and standard ones arrive in
 * bursts that would overflow it: a TCP sender's segmentation offload sends
 * 64 KiB, 45 of them, at once. So never fewer frames than two such bursts
 * with room to spare, or than fwd_queue_us of standard frames where those are
 * fewer; jumbo frames then wait longer on a slow port, 9 ms at a gigabit, still
 * within the pool's share. */
#define FWD_CGR_BURST_FRAMES	128

static u64 fwd_cgr_bytes(uint32_t speed)
{
	/* Mbit/s times microseconds is bits. */
	return max_t(u64, (u64)speed * READ_ONCE(fwd_queue_us) / 8,
		     FWD_CGR_MIN_BYTES);
}

/* A port's egress groups count frames, because what a queued frame holds is a
 * buffer, however short the frame: a bound in bytes held some 30,000
 * minimum-size frames at 10 Gbit/s, more than twice a pool every DPAA port
 * receives into, and a port its link partner paused then starved every port's
 * receive, the kernel's own frames included (A341). The bound at speed Mbit/s
 * through a port of this MTU is as many of the largest frames the MTU admits
 * -- with a tagged Ethernet header, on the wire -- as fit in fwd_cgr_bytes(),
 * so no frame waits longer than fwd_queue_us, but no fewer than a burst of
 * standard ones needs (FWD_CGR_BURST_FRAMES), and never more than cap, the
 * pool share the group may hold. FWD_CGR_MIN_BYTES holds several of the
 * largest frame there is, so never none. */
static u64 fwd_cgr_frames(uint32_t speed, unsigned int mtu, u64 cap)
{
	u64 bytes = fwd_cgr_bytes(speed);
	u64 largest = bytes / (mtu + VLAN_ETH_HLEN + FWD_CGR_WIRE_OVERHEAD);
	u64 burst = min_t(u64, bytes / (ETH_DATA_LEN + VLAN_ETH_HLEN +
					FWD_CGR_WIRE_OVERHEAD),
			  FWD_CGR_BURST_FRAMES);

	return clamp_t(u64, max_t(u64, largest, burst), 1, cap);
}

/* What a port's forwarding queues may hold of the pools every DPAA port
 * receives into, a standard and a jumbo one, each frame in the smallest whose
 * buffers hold it: half of what the port itself seeds each with, its count
 * for each CPU (dpa_priv_bp_seed()), so that however many ports stall, their
 * forwarding queues leave half of either pool to receive into, whatever size
 * their frames are; and each port's queues to the CPU half its seed too (the
 * driver's ingress group). A port's two halves are its own share, so one port
 * stalled and flooded at once still leaves the others theirs. Beyond those
 * shares, all of them together, SEC's input queues take 512 frames
 * (IPSEC_TO_SEC_FRAMES) and WireGuard's 2,048, 1,024 in its seal queues and
 * 1,024 in its steer queues (cdx_wg.c): every port both at once, with those
 * full as well and every frame one size, would ask 20% more than that pool
 * has -- 12,800 buffers with five ports and four CPUs. A frame takes one
 * buffer. With four CPUs that is 1,280 frames: at 10 Gbit/s and a standard
 * MTU, 1.6 ms of the largest frames rather than fwd_queue_us's 2. */
static u64 fwd_pool_frames(const struct eth_iface_info *eth_info)
{
	return max_t(u64, ETH_PORT_HALF_FRAMES, 1);
}

/* Size the port's groups for speed Mbit/s and the port's MTU as it is now;
 * init sets the forwarding group up from scratch, after sec_cgr_init() has
 * the other. The management command spins briefly and never sleeps, so
 * callers may hold dpa_devlist_lock. */
static int fwd_cgr_set(struct eth_iface_info *eth_info, uint32_t speed,
		       bool init)
{
	unsigned int mtu = READ_ONCE(eth_info->net_dev->mtu);
	struct qm_mcc_initcgr opts;

	if (!init) {
		memset(&opts, 0, sizeof(opts));
		opts.we_mask = QM_CGR_WE_CS_THRES;
		qm_cgr_cs_thres_set64(&opts.cgr.cs_thres,
				      fwd_cgr_frames(speed, mtu, IPSEC_EGRESS_FRAMES), 1);
		if (qman_modify_cgr(&eth_info->sec_cgr, 0, &opts))
			return -EIO;
	}
	memset(&opts, 0, sizeof(opts));
	opts.we_mask = QM_CGR_WE_CS_THRES;
	if (init) {
		/* Frames, tail drop, and no state-change notifications: the
		 * drop needs none, and a threshold this short would raise
		 * one at every TCP sawtooth. */
		opts.we_mask |= QM_CGR_WE_MODE | QM_CGR_WE_CSTD_EN |
				QM_CGR_WE_CSCN_EN;
		opts.cgr.mode = QMAN_CGR_MODE_FRAME;
		opts.cgr.cstd_en = QM_CGR_EN;
	}
	qm_cgr_cs_thres_set64(&opts.cgr.cs_thres,
			      fwd_cgr_frames(speed, mtu, fwd_pool_frames(eth_info)), 1);
	if (qman_modify_cgr(&eth_info->fwd_cgr,
			    init ? QMAN_CGR_FLAG_USE_INIT : 0, &opts))
		return -EIO;
	eth_info->fwd_cgr_speed = speed;
	eth_info->fwd_cgr_mtu = mtu;
	return 0;
}

/* A physical DPAA port: the only kind dpa_add_eth_if() gives forwarding FQs,
 * and so a group. */
static bool fwd_cgr_owner(const struct dpa_iface_info *info)
{
	return (info->if_flags & (IF_TYPE_ETHERNET | IF_TYPE_PHYSICAL)) ==
	       (IF_TYPE_ETHERNET | IF_TYPE_PHYSICAL);
}

static int fwd_queue_us_set(const char *val, const struct kernel_param *kp)
{
	struct dpa_iface_info *info;
	unsigned int us;
	int rc;

	rc = kstrtouint(val, 0, &us);
	if (rc)
		return rc;
	if (!us || us > 100 * USEC_PER_MSEC)
		return -EINVAL;
	WRITE_ONCE(fwd_queue_us, us);
	spin_lock(&dpa_devlist_lock);
	for (info = dpa_interface_info; info; info = info->next)
		if (fwd_cgr_owner(info) && info->eth_info.fwd_cgr_speed &&
		    fwd_cgr_set(&info->eth_info, info->eth_info.fwd_cgr_speed,
				false))
			pr_warn("cdx: %s: could not resize the egress queue bound\n",
				info->name);
	spin_unlock(&dpa_devlist_lock);
	return 0;
}

static const struct kernel_param_ops fwd_queue_us_ops = {
	.set = fwd_queue_us_set,
	.get = param_get_uint,
};
module_param_cb(fwd_queue_us, &fwd_queue_us_ops, &fwd_queue_us, 0644);
MODULE_PARM_DESC(fwd_queue_us,
		 "Offloaded egress queued per port before tail drop, in microseconds of the largest frames at link speed");

/* The speed the link runs at, or fallback while it has none or reports none.
 * A port without a PHY reports none (dpa_get_ksettings()), so its bound is
 * sized for the MAC's fastest even with a slower module fitted. RTNL held:
 * reading a PHY may sleep, so never under dpa_devlist_lock. */
static uint32_t fwd_cgr_link_speed(struct net_device *dev, uint32_t fallback)
{
	struct ethtool_link_ksettings ks;

	if (netif_carrier_ok(dev) && !__ethtool_get_link_ksettings(dev, &ks) &&
	    ks.base.speed && ks.base.speed != SPEED_UNKNOWN)
		return ks.base.speed;
	return fallback;
}

/* The link came up or changed speed, or the port's MTU changed: size the
 * port's bounds for what it now is, and time the transmit counters' readings
 * by its speed (port_tx_prime_late()) whether or not the bounds can follow. A
 * link that reports no speed keeps the one the bounds were sized for, and the
 * readings the one they were timed by. RTNL held. */
void dpa_fwd_cgr_follow_link(struct net_device *dev)
{
	struct dpa_iface_info *info;
	uint32_t speed = fwd_cgr_link_speed(dev, 0);

	spin_lock(&dpa_devlist_lock);
	for (info = dpa_interface_info; info; info = info->next) {
		if (!fwd_cgr_owner(info) || info->eth_info.net_dev != dev)
			continue;
		if (speed && info->eth_info.tx_wire.link_speed)
			info->eth_info.tx_wire.link_speed = speed;
		if (!speed)
			speed = info->eth_info.fwd_cgr_speed ?: info->eth_info.speed;
		if (info->eth_info.fwd_cgr_speed &&
		    (info->eth_info.fwd_cgr_speed != speed ||
		     info->eth_info.fwd_cgr_mtu != READ_ONCE(dev->mtu)) &&
		    fwd_cgr_set(&info->eth_info, speed, false))
			netdev_warn(dev, "could not resize the offloaded egress queue bound\n");
		break;
	}
	spin_unlock(&dpa_devlist_lock);
}

static void fwd_cgr_release(struct eth_iface_info *eth_info)
{
	struct qm_mcc_initcgr opts;

	/* Its FQs are out of service by now, which the release requires. */
	spin_lock(&dpa_devlist_lock);
	eth_info->fwd_cgr_speed = 0;
	spin_unlock(&dpa_devlist_lock);
	memset(&opts, 0, sizeof(opts));
	qman_modify_cgr(&eth_info->fwd_cgr, QMAN_CGR_FLAG_USE_INIT, &opts);
	qman_release_cgrid(eth_info->fwd_cgr.cgrid);
}

/* What the IPsec offline port sends out of a port waits there in buffers of
 * SEC's output pool, a pool of its own and far smaller than the Ethernet one:
 * the forwarding group's share of that holds more than SEC's pool has, so a
 * port its link partner pauses, or one slower than the tunnel, would hold
 * every buffer, and SEC would refuse every SA's jobs until it sent again. So
 * those frames take queues of their own, whose group is bounded by the port's
 * share of SEC's pool and follows the link with the forwarding group. Like
 * that group it asks for no notifications, so no portal owns it. Set up
 * before the forwarding group, whose speed, once published, lets the resizers
 * at both; RTNL held, so the MTU it is sized for stays the one that group
 * records. */
static int sec_cgr_init(struct eth_iface_info *eth_info, uint32_t speed)
{
	struct qm_mcc_initcgr opts;
	unsigned int mtu = READ_ONCE(eth_info->net_dev->mtu);

	if (qman_alloc_cgrid(&eth_info->sec_cgr.cgrid) < 0)
		return -ENOSPC;
	memset(&opts, 0, sizeof(opts));
	opts.we_mask = QM_CGR_WE_MODE | QM_CGR_WE_CS_THRES | QM_CGR_WE_CSTD_EN |
		       QM_CGR_WE_CSCN_EN;
	opts.cgr.mode = QMAN_CGR_MODE_FRAME;
	opts.cgr.cstd_en = QM_CGR_EN;
	qm_cgr_cs_thres_set64(&opts.cgr.cs_thres,
			      fwd_cgr_frames(speed, mtu, IPSEC_EGRESS_FRAMES), 1);
	if (qman_modify_cgr(&eth_info->sec_cgr, QMAN_CGR_FLAG_USE_INIT, &opts)) {
		qman_release_cgrid(eth_info->sec_cgr.cgrid);
		return -EIO;
	}
	return 0;
}

/* As fwd_cgr_release(), and after it: its FQs are out of service by now, and
 * nothing resizes it. */
static void sec_cgr_release(struct eth_iface_info *eth_info)
{
	struct qm_mcc_initcgr opts;

	memset(&opts, 0, sizeof(opts));
	qman_modify_cgr(&eth_info->sec_cgr, QMAN_CGR_FLAG_USE_INIT, &opts);
	qman_release_cgrid(eth_info->sec_cgr.cgrid);
}

/* How long a teardown may wait on QMan and on the portals, in all, before its
 * queues are left as they are; and one management command's answer. */
#define CDX_FQ_TEARDOWN_NS	(3 * NSEC_PER_SEC)
#define CDX_FQ_MC_US		10000
/* How long the queues still settling may make no progress before those that
 * have settled go on without them; and how near the bound they go on
 * whatever. */
#define CDX_FQ_STALL_NS		(100 * NSEC_PER_MSEC)
#define CDX_FQ_LATE_NS		(500 * NSEC_PER_MSEC)
/* Queues drained at a time when a list's drain cannot be allocated. */
#define CDX_FQ_CHUNK		16

/* Where a queue of a drain is (struct cdx_fq_drain), in this order. */
enum {
	/* Retiring, emptying, its ORL going. */
	CDX_FQ_SETTLING,
	/* All three done: the portals still to get past it. */
	CDX_FQ_SETTLED,
	/* No portal names it: out of service next. */
	CDX_FQ_QUIESCED,
	CDX_FQ_OOS,
	CDX_FQ_LEFT,
};

/* Whether a queue QMan does not let go in time may be left as it is: only
 * while cdx is live, when the pin cdx_fq_abandon() takes keeps the code and
 * data its callbacks reach. Through cdx's init and its exit the module is
 * freed whatever its count, and QMan would then call into freed text for a
 * queue left: the drain waits on instead, each attempt bounded, and says so
 * each time -- a hang at a failed load or an unload, never a use after free.
 * Until reboot if QMan never lets the queue go, which some states it can be
 * left in never do: an out of service carried out after its answer was
 * abandoned, which every later one is refused for; an ORL behind a sequence
 * number no command will settle. (A retirement carried out after its answer
 * was abandoned is said by its FQRNI, which the SDK takes.) */
static bool cdx_fq_may_leave(void)
{
#ifdef MODULE
	return READ_ONCE(THIS_MODULE->state) == MODULE_STATE_LIVE;
#else
	return true;
#endif
}

/* A management command for @d's queue that QMan did not answer in time: the
 * queue is left, or, cdx not live, tried on. */
static void cdx_fq_unanswered(struct cdx_fq_drain *d, const char *what, bool may_leave)
{
	if (may_leave) {
		d->state = CDX_FQ_LEFT;
		d->rc = -ETIMEDOUT;
		return;
	}
	pr_err_ratelimited("cdx: QMan did not answer the %s of FQ 0x%x within %u us; cdx is not live, so it cannot be left: waiting on, until reboot if QMan never lets it go\n",
			   what, d->fq->fqid, CDX_FQ_MC_US);
}

/* One step of @d's queue towards what out of service needs: retired, its
 * asynchronous retirement waited for, emptied by volatile dequeues on this
 * CPU's portal, its ORL gone (FQRL). The loop waits for each, bounded; the SDK
 * is never asked to wait. A command the portal could not take yet, owing an
 * earlier one's answer, is asked again on the next pass (-EAGAIN). Whether the
 * queue got anywhere since the last look: its state or flags moved, or a
 * command went in. */
static bool cdx_fq_step(struct cdx_fq_drain *d, bool may_leave)
{
	struct qman_fq *fq = d->fq;
	enum qman_fq_state state;
	bool moved;
	u32 flags;
	int ret;

	qman_fq_state(fq, &state, &flags);
	moved = d->seen_flags != flags || d->seen_state != state;
	d->seen_flags = flags;
	d->seen_state = state;
	if (state == qman_fq_state_oos) {
		d->state = CDX_FQ_OOS;
		return true;
	}
	if (flags & (QMAN_FQ_STATE_CHANGING | QMAN_FQ_STATE_ORL | QMAN_FQ_STATE_VDQCR))
		return moved;
	if (state != qman_fq_state_retired) {
		ret = qman_retire_fq_timeout(fq, NULL, CDX_FQ_MC_US);
		/* Written and not answered: QMan may still retire it, and
		 * nothing says when; the queue stays changing meanwhile. */
		if (ret == -ETIMEDOUT)
			cdx_fq_unanswered(d, "retirement", may_leave);
		else if (ret < 0 && ret != -EAGAIN)
			pr_warn_ratelimited("cdx: cannot retire FQ %u: %d\n", fq->fqid, ret);
		return ret >= 0 || moved;
	}
	/* Dequeued only while QMan says it holds frames: a volatile dequeue of
	 * an empty queue delivers an entry without one, which the receive
	 * callbacks of the classifier's queues (dpaa_eth's) do not check. */
	if ((flags & QMAN_FQ_STATE_NE) || d->vdq) {
		if (!qman_volatile_dequeue(fq, 0, QM_VDQCR_NUMFRAMES_TILLEMPTY)) {
			d->vdq = false;
			return true;
		}
		return moved;
	}
	d->state = CDX_FQ_SETTLED;
	return true;
}

/* Out of service, @d's queue settled and named nowhere in a portal any more.
 * One QMan refuses -- a frame having come after its drain, as a seal's
 * hand-off to the next CPU's queue may -- settles and is quiesced again,
 * dequeued first if a bounded query finds frames in it. */
static void cdx_fq_oos(struct cdx_fq_drain *d, bool may_leave)
{
	struct qm_mcr_queryfq_np np;
	int ret;

	ret = qman_oos_fq_timeout(d->fq, CDX_FQ_MC_US);
	if (!ret) {
		d->state = CDX_FQ_OOS;
		return;
	}
	if (ret == -EAGAIN)
		return;
	if (ret == -ETIMEDOUT) {
		/* Out of service or not, as QMan gets to it. */
		cdx_fq_unanswered(d, "out of service", may_leave);
		return;
	}
	if (!qman_query_fq_np_timeout(d->fq, &np, CDX_FQ_MC_US) && np.frm_cnt)
		d->vdq = true;
	pr_warn_ratelimited("cdx: FQ %u refused out of service (%d)%s; settled again\n",
			    d->fq->fqid, ret, d->vdq ? ", frames in it" : "");
	d->state = CDX_FQ_SETTLING;
}

/* Left as it is: QMan did not let it go within the bound -- a retirement,
 * an ORL or a volatile dequeue that never finished, a portal that never got
 * past what it held of it, a command never answered. Its object, FQID and
 * lookup key all stay, so that whatever still names it finds it, and so does
 * the module whose callback it calls: one queue per such event, said here, no
 * latch and no reboot (cdx is load-once). Only while cdx is live
 * (cdx_fq_may_leave()). */
static void cdx_fq_abandon(struct qman_fq *fq, int rc)
{
	__module_get(THIS_MODULE);
	pr_warn("cdx: FQ 0x%x left as it is (%d): QMan did not let it go in time; it, its FQID and its lookup key are kept\n",
		fq->fqid, rc);
}

/* Take @n queues out of service together, their producers stopped: each
 * retired, emptied and its ORL gone; then every portal past what it held,
 * once for them all (qman_portals_quiesce()) -- what another CPU has yet to
 * poll of a queue, the commands its callbacks wrote, and their rejections --
 * which retirement alone does not wait for unless the queue is held active in
 * a single portal; then each out of service. Those settled go on without the
 * rest once the rest make no progress for CDX_FQ_STALL_NS, or the bound is
 * near: a queue that cannot settle -- an ORL that never empties -- holds no
 * other back, and is all that is left. Every wait bounded, together, by
 * @deadline (ktime_get_ns()); a queue not out of service by then is left
 * (cdx_fq_abandon()), CDX_FQ_LEFT -- or, cdx not live (cdx_fq_may_leave()),
 * waited for on, another CDX_FQ_TEARDOWN_NS at a time, said each time. */
static void cdx_drain_fqs(struct cdx_fq_drain *d, unsigned int n, u64 deadline)
{
	bool may_leave = cdx_fq_may_leave();
	unsigned int i, settling, settled, pending;
	u64 now, progress = ktime_get_ns();
	bool moved;
	int ret;

	for (i = 0; i < n; i++) {
		d[i].state = CDX_FQ_SETTLING;
		d[i].vdq = false;
		d[i].rc = 0;
		/* No state a queue is in: the first look always moves. */
		d[i].seen_flags = 0;
		d[i].seen_state = U8_MAX;
	}
	for (;;) {
		settling = settled = 0;
		moved = false;
		for (i = 0; i < n; i++) {
			if (d[i].state == CDX_FQ_SETTLING)
				moved |= cdx_fq_step(&d[i], may_leave);
			settling += d[i].state == CDX_FQ_SETTLING;
			settled += d[i].state == CDX_FQ_SETTLED;
		}
		now = ktime_get_ns();
		if (moved)
			progress = now;
		/* Every one settled, or the rest stalled, or the bound near: the
		 * portals once, for those settled. */
		if (settled && (!settling || now - progress >= CDX_FQ_STALL_NS ||
				now + CDX_FQ_LATE_NS >= deadline)) {
			ret = now < deadline ?
			      qman_portals_quiesce(div_u64(deadline - now, NSEC_PER_USEC) + 1) :
			      -ETIMEDOUT;
			for (i = 0; i < n; i++) {
				if (d[i].state != CDX_FQ_SETTLED)
					continue;
				if (!ret) {
					d[i].state = CDX_FQ_QUIESCED;
				} else if (may_leave) {
					d[i].state = CDX_FQ_LEFT;
					d[i].rc = ret;
				}
			}
		}
		pending = 0;
		for (i = 0; i < n; i++) {
			if (d[i].state == CDX_FQ_QUIESCED)
				cdx_fq_oos(&d[i], may_leave);
			pending += d[i].state < CDX_FQ_OOS;
		}
		if (!pending)
			break;
		now = ktime_get_ns();
		if (now > deadline) {
			if (may_leave) {
				for (i = 0; i < n; i++)
					if (d[i].state < CDX_FQ_OOS) {
						d[i].state = CDX_FQ_LEFT;
						d[i].rc = -ETIMEDOUT;
					}
				break;
			}
			pr_err("cdx: %u of %u FQs not out of service within %llu ms; cdx is not live, so they cannot be left: waiting on, until reboot if QMan never lets them go\n",
			       pending, n, div_u64(CDX_FQ_TEARDOWN_NS, NSEC_PER_MSEC));
			deadline = now + CDX_FQ_TEARDOWN_NS;
		}
		usleep_range(1000, 2000);
	}
	for (i = 0; i < n; i++)
		if (d[i].state == CDX_FQ_LEFT)
			cdx_fq_abandon(d[i].fq, d[i].rc);
}

bool cdx_destroy_fqs(struct cdx_fq_drain *d, unsigned int n)
{
	bool all = true;
	unsigned int i;

	if (!n)
		return true;
	cdx_drain_fqs(d, n, ktime_get_ns() + CDX_FQ_TEARDOWN_NS);
	/* Callbacks that began before the queues went out of service, and
	 * readers of what they reach under RCU, have finished. */
	synchronize_net();
	for (i = 0; i < n; i++) {
		if (d[i].rc) {
			all = false;
			continue;
		}
		cdx_remove_fqid_info_in_procfs(d[i].fq->fqid);
		qman_destroy_fq(d[i].fq, 0);
	}
	return all;
}

int cdx_destroy_fq(struct qman_fq *fq)
{
	struct cdx_fq_drain d = { .fq = fq };

	cdx_destroy_fqs(&d, 1);
	return d.rc;
}

static bool cdx_fq_is_oos(struct qman_fq *fq)
{
	enum qman_fq_state state;

	qman_fq_state(fq, &state, NULL);
	return state == qman_fq_state_oos;
}

/* One set of a port's transmit queues, in the group cgr. *created counts the
 * queues made, for the caller to destroy if the set is incomplete. */
static int create_tx_fq_set(struct dpa_iface_info *iface_info,
			    struct qman_fq *fq, const struct qman_cgr *cgr,
			    uint32_t *created)
{
	struct eth_iface_info *eth_info = &(iface_info->eth_info);
	struct qm_mcc_initfq opts;
	uint32_t ii;

	*created = 0;
	for (ii = 0; ii < DPAA_FWD_TX_QUEUES; ii++) {
		memset(fq, 0, sizeof(struct qman_fq));
		fq->cb.dqrr = fwd_tx_drain_dqrr;
		fq->cb.ern = fwd_tx_ern;
		//FQ for egress
		if (qman_create_fq(0,
					(QMAN_FQ_FLAG_DYNAMIC_FQID | QMAN_FQ_FLAG_TO_DCPORTAL),
					fq)) {
			DPA_ERROR("%s::unable to create fq at index %d\n",
					__func__, ii);
			return FAILURE;
		}
		memset(&opts, 0, sizeof(struct qm_mcc_initfq));
		opts.fqid = fq->fqid;
		opts.count = 1;
		opts.we_mask = (QM_INITFQ_WE_FQCTRL | QM_INITFQ_WE_DESTWQ |
				QM_INITFQ_WE_CONTEXTB | QM_INITFQ_WE_CONTEXTA |
				QM_INITFQ_WE_CGID);
		opts.fqd.fq_ctrl = QM_FQCTRL_PREFERINCACHE | QM_FQCTRL_CGE;
		opts.fqd.cgid = (u8)cgr->cgrid;
		opts.fqd.dest.channel = eth_info->tx_channel_id;
		opts.fqd.dest.wq = eth_info->tx_wq;
		//OVFQ=1 - override FQ in tree
		//A2V=1 - contextA A2 field is valid
		//A0V=1 - contextA A0 field is valid
		//B0V=0 - contextB field is not valid
		//OVOM=1 - use contextA2 bits instead of ICAD
		//EBD=1 - deallocate buffers inside FMan

		opts.fqd.context_a.hi = 0x9a000000; 
		opts.fqd.context_a.lo = 0xC0000000;
		if (qman_init_fq(fq, QMAN_INITFQ_FLAG_SCHED, &opts)) {
			DPA_ERROR("%s::qman_init_fq failed for fqid %d\n",
					__func__, fq->fqid);
			qman_destroy_fq(fq, 0);
			return FAILURE;
		}
		/* creating /proc/fqid_stats dir for listing fqids */
		cdx_create_type_fqid_info_in_procfs(fq, TX_DIR, iface_info->tx_proc_entry, NULL);
		(*created)++;
		if (cdx_dpa_init_fault())
			return FAILURE;
#ifdef DEVMAN_DEBUG
		DPA_INFO("%s::created fq 0x%x chnl id 0x%x\n",
				__func__, fq->fqid, eth_info->tx_channel_id);
#endif
		fq++;
	}
	return 0;
}

//create frame queues for the port used to transmit packets from ENQ action
static int create_fwd_tx_fqs(struct dpa_iface_info *iface_info)
{
	struct eth_iface_info *eth_info = &(iface_info->eth_info);
	struct cdx_fq_drain d[2 * DPAA_FWD_TX_QUEUES];
	uint32_t created = 0, sec_created = 0, speed;
	unsigned int n = 0;
	int rc;

	/* Sized for the link as it is now: a port already up below its
	 * fastest raises no event to correct it later. RTNL held. */
	speed = fwd_cgr_link_speed(eth_info->net_dev, eth_info->speed);
	if (sec_cgr_init(eth_info, speed)) {
		DPA_ERROR("%s::could not set up the IPsec egress group for %s\n",
			  __func__, iface_info->name);
		return FAILURE;
	}
	if (qman_alloc_cgrid(&eth_info->fwd_cgr.cgrid) < 0) {
		DPA_ERROR("%s::no congestion group for %s\n", __func__,
			  iface_info->name);
		goto err_sec_cgr;
	}
	/* The port is already published, so set up under the lock the
	 * resizers take. */
	spin_lock(&dpa_devlist_lock);
	rc = fwd_cgr_set(eth_info, speed, true);
	spin_unlock(&dpa_devlist_lock);
	if (rc) {
		DPA_ERROR("%s::could not set up the congestion group for %s\n",
			  __func__, iface_info->name);
		qman_release_cgrid(eth_info->fwd_cgr.cgrid);
		goto err_sec_cgr;
	}
	if (create_tx_fq_set(iface_info, eth_info->fwd_tx_fqinfo,
			     &eth_info->fwd_cgr, &created) ||
	    create_tx_fq_set(iface_info, eth_info->sec_tx_fqinfo,
			     &eth_info->sec_cgr, &sec_created))
		goto err_ret;
	/* Its queues all made, the statistics hook may read them, timed by
	 * the link's speed (port_tx_prime_late()). */
	spin_lock(&dpa_devlist_lock);
	eth_info->tx_wire.link_speed = speed;
	spin_unlock(&dpa_devlist_lock);
	return 0;

err_ret:
	while (sec_created)
		d[n++].fq = &eth_info->sec_tx_fqinfo[--sec_created];
	while (created)
		d[n++].fq = &eth_info->fwd_tx_fqinfo[--created];
	/* A queue left in service lives in the record and names its group:
	 * the caller keeps the record, and the groups stay. */
	if (!cdx_destroy_fqs(d, n))
		return -EBUSY;
	fwd_cgr_release(eth_info);
err_sec_cgr:
	sec_cgr_release(eth_info);
	return FAILURE;
}

/* True when every queue went; false when one was left as it is, which lives in
 * the record: the caller then keeps the record, and the groups stay. */
static bool destroy_fwd_tx_fqs(struct dpa_iface_info *iface_info)
{
	struct eth_iface_info *eth_info = &(iface_info->eth_info);
	struct cdx_fq_drain d[2 * DPAA_FWD_TX_QUEUES];
	uint32_t ii;

	/* Both sets together, the embedded FQs kept alive through
	 * asynchronous retirement and the final callbacks before the caller
	 * frees the interface. */
	for (ii = 0; ii < DPAA_FWD_TX_QUEUES; ii++) {
		d[2 * ii].fq = &eth_info->fwd_tx_fqinfo[ii];
		d[2 * ii + 1].fq = &eth_info->sec_tx_fqinfo[ii];
	}
	if (!cdx_destroy_fqs(d, ARRAY_SIZE(d)))
		return false;
	fwd_cgr_release(eth_info);
	sec_cgr_release(eth_info);
	return true;
}



/* The receive pools of a port, as the port has them: in ascending order of
 * buffer size from the base of its array, so the first pool at least a size
 * (get_phys_port_poolinfo_bysize()) is the smallest that holds it. */
static int get_eth_pool_info(struct eth_iface_info *eth_info,
		const struct dpa_priv_s *priv)
{
	const struct dpa_bp *bp;
	int ii;

	//number of buffer pools in use by this port
	eth_info->num_pools = (int)priv->bp_count;
	if (eth_info->num_pools > MAX_PORT_BMAN_POOLS) {
		DPA_ERROR("%s::invalid num pools value\n", __func__);
		return FAILURE;
	}
	bp = priv->dpa_bp;
	for (ii = 0; ii < eth_info->num_pools; ii++) {
		eth_info->pool_info[ii].pool_id = bp->bpid ;
		eth_info->pool_info[ii].buf_size = bp->size;
		eth_info->pool_info[ii].count = bp->config_count;
		eth_info->pool_info[ii].base_addr = bp->paddr;
		bp++;
	}
	return SUCCESS;
}

//get interface information from OS device priv structure
static int get_eth_iface_info(struct dpa_iface_info *iface_info,
		char *name)
{
	struct net_device *device;
	struct eth_iface_info *eth_info;
	struct dpa_priv_s *priv;
	struct dpa_fq *dpa_fq;
	struct dpa_fq *tmp;
	int ii;

	device = dev_get_by_name(&init_net, name);	
	if (!device) {
		DPA_ERROR("%s::could not find device %s\n", __func__, name);
		return FAILURE;
	}
	/* Every later reading of this port's netdev_priv() -- queue
	 * resolution, statistics, teardown -- relies on this record naming a
	 * DPAA port, so a device of another driver by that name is refused
	 * here, once. */
	if (!dpa_netdev_is_dpaa(device)) {
		DPA_ERROR("%s::%s is not a DPAA Ethernet port\n", __func__, name);
		dev_put(device);
		return FAILURE;
	}
	priv = netdev_priv(device);
	//set as ethernet interface
	iface_info->if_flags = (IF_TYPE_ETHERNET | IF_TYPE_PHYSICAL);
	//copy name
	strncpy(iface_info->name, name, IF_NAME_SIZE);
	iface_info->name[IF_NAME_SIZE - 1] = '\0';
	//os interface id
	iface_info->osid = device->ifindex;
	eth_info = &iface_info->eth_info;
	/* Save the netdev. It is the source of this port's hardware address
	 * too, read where the header is encoded rather than copied here: the
	 * only value that was ever available to copy is perm_addr, which by
	 * definition does not follow `ip link set ... address`, and nothing
	 * else ever refreshed it. The reference taken above is held for the
	 * life of this record, so the read is always safe. */
	eth_info->net_dev = device;
	//copy speed, mtu and others
	eth_info->speed = priv->mac_dev->max_speed;
	eth_info->rx_channel_id = priv->channel;
	//get fq info
	list_for_each_entry_safe(dpa_fq, tmp, &priv->dpa_fq_list, list) {
		{
#ifdef DEVMAN_DEBUG
			DPA_INFO("%s::iface %s, fqid %d, channel %d, wq %d, type %d\n",
					__func__, iface_info->name, 
					dpa_fq->fqid, dpa_fq->channel, dpa_fq->wq,
					dpa_fq->fq_type);
#endif
			switch(dpa_fq->fq_type) {
				case FQ_TYPE_RX_DEFAULT:
					eth_info->fqinfo[RX_DEFA_FQ].fq_base
						= dpa_fq->fqid;
					eth_info->fqinfo[RX_DEFA_FQ].num_fqs 
						= 1;
					eth_info->defa_rx_dpa_fq = dpa_fq;
					break;
				case FQ_TYPE_RX_ERROR:
					eth_info->fqinfo[RX_ERR_FQ].fq_base
						= dpa_fq->fqid;
					eth_info->fqinfo[RX_ERR_FQ].num_fqs 
						= 1;
					eth_info->err_rx_dpa_fq = dpa_fq;
					break;
				case FQ_TYPE_TX_CONFIRM:
					eth_info->fqinfo[TX_CFM_FQ].fq_base
						= dpa_fq->fqid;
					eth_info->fqinfo[TX_CFM_FQ].num_fqs 
						= 1;
					break;
				case FQ_TYPE_TX_ERROR:
					eth_info->fqinfo[TX_ERR_FQ].fq_base
						= dpa_fq->fqid;
					eth_info->fqinfo[TX_ERR_FQ].num_fqs 
						= 1;
					break;
				case FQ_TYPE_RX_PCD:
					if (!eth_info->rx_pcd_wq) {
						eth_info->rx_pcd_wq = dpa_fq->wq;
						eth_info->dqrr = dpa_fq->fq_base.cb.dqrr;
						eth_info->rx_cgr = priv->use_ingress_cgr ?
							&priv->ingress_cgr : NULL;
					}
					break;
				default:
					break;
			}
		}
	}
	if (get_eth_pool_info(eth_info, priv))
		return FAILURE;
	//get egress FQ info
	for (ii = 0; ii < DPAA_ETH_TX_QUEUES; ii++) {
		eth_info->eth_tx_fqinfo[ii].fq_base = priv->egress_fqs[ii]->fqid;
		eth_info->eth_tx_fqinfo[ii].num_fqs = 1;
	}
	//get channel and workqueue to be use for transmit
	if (dpa_get_tx_chnl_info(eth_info->eth_tx_fqinfo[0].fq_base, 
				&eth_info->tx_channel_id, 
				&eth_info->tx_wq)) {
		DPA_ERROR("%s::dpa_get_tx_chnl_info failed\n", 
				__func__);
		return FAILURE;
	}
	return SUCCESS;
}


//add port info to linked list
int dpa_add_port_to_list(struct dpa_iface_info *iface_info)
{
	spin_lock(&dpa_devlist_lock);
	if (dpa_interface_info)
		iface_info->next = dpa_interface_info;
	dpa_interface_info = iface_info;
	spin_unlock(&dpa_devlist_lock);
	return SUCCESS;
}

/* Undo dpa_add_port_to_list(): unlink iface_info from the global
 * list. Safe to call if the entry isn't linked. */
static void dpa_remove_port_from_list(struct dpa_iface_info *iface_info)
{
	struct dpa_iface_info **slot;

	spin_lock(&dpa_devlist_lock);
	slot = &dpa_interface_info;
	while (*slot) {
		if (*slot == iface_info) {
			*slot = iface_info->next;
			iface_info->next = NULL;
			break;
		}
		slot = &(*slot)->next;
	}
	spin_unlock(&dpa_devlist_lock);
}


//get dpa_info by itf id
struct dpa_iface_info *dpa_get_ifinfo_by_itfid(uint32_t itf_id)
{
	struct dpa_iface_info *iface_info;

	iface_info = dpa_interface_info;
	while (iface_info) {
		//search list for matching id
		if (iface_info->itf_id == itf_id) 
			break;
		iface_info = iface_info->next;
	}
	return iface_info;
}

/* Whether `dev' is a port of the DPAA Ethernet driver, and so has a struct
 * dpa_priv_s as its private area. netdev_priv() of anything else is some other
 * driver's state -- a bridge's, a VLAN device's -- and reading it as a DPAA
 * port's follows garbage. The driver's ops are its own static table; the one
 * member of it the driver exports is dpa_ndo_init, and no other driver's ops
 * carry it. */
bool dpa_netdev_is_dpaa(const struct net_device *dev)
{
	return dev && dev->netdev_ops && dev->netdev_ops->ndo_init == dpa_ndo_init;
}

/* Physical identity survives an OS rename. The control transaction prevents
 * interface removal; all physical records exist before adapter claim. */
struct dpa_iface_info *dpa_get_ifinfo_by_netdev(const struct net_device *dev)
{
	struct dpa_iface_info *iface;

	lockdep_assert_held(&cdx_info->ctrl.mutex);
	/* Every arm that carries a device, because each can be named as a
	 * flow's egress. The union means the field has to be chosen by
	 * if_flags rather than read blindly. */
	for (iface = dpa_interface_info; iface; iface = iface->next) {
		if ((iface->if_flags & IF_TYPE_ETHERNET) &&
		    iface->eth_info.net_dev == dev)
			return iface;
		/* The WLAN record outlives its device by one workqueue hop
		 * (the retire path frees it from ft_wifi_work_fn), so a match
		 * by address alone could name a netdev that was freed and
		 * reallocated inside that hop. VWD clears its own binding
		 * synchronously, so ask it as well. */
		if ((iface->if_flags & IF_TYPE_WLAN) &&
		    iface->wlan_info.net_dev == dev &&
		    dpaa_vwd_vap_owns(iface->wlan_info.vap_id, dev))
			return iface;
		/* The same hop for a WireGuard egress, whose registration is
		 * let go of inside the device's unregistration. */
		if ((iface->if_flags & IF_TYPE_WG) &&
		    iface->wg_info.net_dev == dev &&
		    cdx_wg_owns(iface->wg_info.wg_id, dev))
			return iface;
	}
	return NULL;
}

/* The Ethernet port record `dev' is, found by identity rather than by the
 * name the record was made with: a device can be renamed while it is up, so a
 * name can come to mean another port, or a device that is none. Under the
 * device-list lock rather than the control mutex, for the tc filter verbs,
 * which hold the policer lock, taken inside the control mutex at startup. An
 * Ethernet record is unlinked only when the configuration is torn down
 * (dpa_rollback_resources()), by a failed startup or the module's unload,
 * which those verbs never overlap: tc reaches the module only once startup
 * can no longer fail (cdx_htb_start()), and each bound filter callback pins
 * the module against unload (cdx_tc_block_setup()) -- the ndo's unregister
 * does not stop a callback already bound. So the record outlives the lock. */
struct dpa_iface_info *dpa_get_eth_iface_by_netdev(const struct net_device *dev)
{
	struct dpa_iface_info *iface;

	spin_lock(&dpa_devlist_lock);
	for (iface = dpa_interface_info; iface; iface = iface->next)
		if ((iface->if_flags & IF_TYPE_ETHERNET) &&
		    iface->eth_info.net_dev == dev)
			break;
	spin_unlock(&dpa_devlist_lock);
	return iface;
}

/* Notifier-safe identity check: never retain storage after dropping the lock
 * or take the control mutex while the caller owns RTNL. */
bool dpa_netdev_is_physical(const struct net_device *dev)
{
	struct dpa_iface_info *iface;
	bool found = false;

	spin_lock(&dpa_devlist_lock);
	for (iface = dpa_interface_info; iface; iface = iface->next) {
		if ((iface->if_flags & (IF_TYPE_ETHERNET | IF_TYPE_PHYSICAL)) ==
		    (IF_TYPE_ETHERNET | IF_TYPE_PHYSICAL) &&
		    iface->eth_info.net_dev == dev) {
			found = true;
			break;
		}
	}
	spin_unlock(&dpa_devlist_lock);
	return found;
}

/* get dpa_info by portid */
struct dpa_iface_info *dpa_get_ohifinfo_by_portid(uint32_t portid)
{
	struct dpa_iface_info *iface_info;

	/* Called from vwd init, outside the ctrl mutex, as well as from
	 * the VAP command path, so walk under the list lock. The
	 * returned pointer stays valid without it: OFPORT entries are
	 * never released (dpa_release_interface skips them), so their
	 * lifetime is the module's. The type check matters — oh_info
	 * lives in the per-type union, so a non-OFPORT entry's bytes at
	 * that offset could false-match the portid. */
	spin_lock(&dpa_devlist_lock);
	iface_info = dpa_interface_info;
	while (iface_info) {
		if ((iface_info->if_flags & IF_TYPE_OFPORT) &&
				(iface_info->oh_info.portid == portid))
			break;
		iface_info = iface_info->next;
	}
	spin_unlock(&dpa_devlist_lock);
	return iface_info;
}

/*
 * Get the fqid from ethernet interface.
 */
static inline int dpa_get_fqid_from_eth(struct eth_iface_info *eth_info,
		uint32_t *tx_fqid,
		void  *info, uint32_t hash, bool from_sec)
{
	uint32_t fqid;
	U32 mark = 0; /* Default queue */
	union ctentry_qosmark *qosmark = (union ctentry_qosmark *)&mark;
	if(info)
		qosmark = info;
	fqid = from_sec ? cdx_get_sec_txfqid(eth_info, qosmark, hash) :
			  cdx_get_txfqid(eth_info, qosmark, hash);

	if (!fqid) {
		DPA_ERROR("%s::unable to get ceetm fqid for chnl %d queue %d\n",
				__func__, qosmark->chnl_id, qosmark->queue);
		return FAILURE;
	}
	*tx_fqid = fqid;
	return SUCCESS;
}

/*
 * This function gets the tx fqid and portid of the interface.
 * Return value: In success case return SUCCESS and parameters gets updated.
 *               In failure case it returns FAILURE.
 *
 * It names no device. A WLAN interface's would be a Wi-Fi VAP, which has no
 * struct dpa_priv_s behind it, so a caller that needs a port to borrow one
 * from names that port itself, as an IPsec SA names the one it is bound to.
 */
static int dpa_get_tx_fqid_devinfo_by_iface(struct dpa_iface_info *iface_info,
		uint32_t *fqid, uint8_t *is_dscp_fq_map, uint32_t *portid, uint32_t hash)
{
	uint32_t ohport_handle;

	iface_info =  dpa_get_phys_iface(iface_info);
	if (!iface_info) {
		DPA_INFO("%s:: iface info null\n", __func__);
		return FAILURE;
	}

	if (!(iface_info->if_flags & IF_TYPE_ETHERNET) && !(iface_info->if_flags & IF_TYPE_WLAN))
		return FAILURE;

	if (iface_info->if_flags & IF_TYPE_WLAN)
	{
		if (portid)
		{
			dpaa_get_wifi_ohport_handle(&ohport_handle);
			get_ofport_portid(FMAN_IDX, ohport_handle, portid);
#ifdef DEVMAN_DEBUG
			DPA_INFO("%s:: wlan portid :%d: %x\n", __func__, *portid, *portid);
#endif
		}

		if(fqid)
		{
			if (dpaa_get_vap_fwd_fq(iface_info->wlan_info.vap_id, fqid, hash))
				return FAILURE;
#ifdef DEVMAN_DEBUG
			DPA_INFO("%s:: wlan tx fqid :%d: %x\n", __func__, *fqid, *fqid);
#endif
		}
	}
	else
	{
		struct eth_iface_info *eth_info;


		eth_info = &iface_info->eth_info;
		if( portid )
			*portid = eth_info->portid;

		if(fqid)
			if(dpa_get_fqid_from_eth(eth_info, fqid, NULL, hash, false))
				return FAILURE;

		if (is_dscp_fq_map)
		{
			if (cdx_get_tx_dscp_fq_map(eth_info, is_dscp_fq_map, NULL) != 0)
			{
				DPA_ERROR("%s::unable to get ceetm dscp fq map\n", __func__);
				return FAILURE;
			}
		}
	}

	return SUCCESS;
}

int dpa_check_for_logical_iface_types(struct _itf *input_itf,
		struct dpa_l2hdr_info *l2_info)
{
	struct dpa_iface_info *iface_info;

	/* Only physical ports register: Ethernet ports and Wi-Fi VAPs. A VLAN,
	 * PPPoE or tunnel in front of one is described by the flow instead
	 * (apply_l2_encap()), so the interface itself is all there is to
	 * check. */
	iface_info = dpa_interface_info;
	while(iface_info) {
		if (iface_info->itf_id  == input_itf->index){
			if (iface_info->if_flags & IF_TYPE_ETHERNET)
			{
				if(iface_info->eth_info.vsp_h)
					l2_info->rspid = FM_VSP_GetRelativeProfileId(iface_info->eth_info.vsp_h);
				return SUCCESS;
			}
			if (iface_info->if_flags & IF_TYPE_WLAN)
				return SUCCESS;
			DPA_ERROR("%s::unsupported type 0x%x\n",
					__func__, iface_info->if_flags);
			break;
		}
		iface_info = iface_info->next;
	}
	return FAILURE;
}

/* The device a port record stands for, while it is in init_net. Found by what
 * the record holds of it rather than by the name the record was made with,
 * which a rename of the device while it is up leaves naming another device or
 * none. An Ethernet record holds its device for the record's life. A VAP's
 * borrows it and is never to dereference it, so it is taken only as the
 * device init_net still lists under the index it had when the VAP was bound,
 * which the caller's RCU section keeps alive. Caller holds dpa_devlist_lock
 * and rcu_read_lock(). */
static struct net_device *dpa_iface_dev_rcu(struct dpa_iface_info *iface_info)
{
	struct net_device *dev = NULL;

	if (iface_info->if_flags & IF_TYPE_ETHERNET) {
		dev = iface_info->eth_info.net_dev;
	} else if (iface_info->if_flags & IF_TYPE_WLAN) {
		dev = dev_get_by_index_rcu(&init_net, iface_info->osid);
		if (dev != iface_info->wlan_info.net_dev)
			dev = NULL;
	}
	/* A port moved into another namespace took its addresses with it. */
	return dev && net_eq(dev_net(dev), &init_net) ? dev : NULL;
}

/* Whether `dev' holds the local address `addr', of PROTO_IPV4 or PROTO_IPV6.
 * Both address lists are RCU lists, so the walk takes neither family's lock,
 * which a softirq takes too and so has no place inside the device-list lock.
 * Caller holds rcu_read_lock(). */
static bool dpa_netdev_has_address(struct net_device *dev, int family,
				   const uint32_t *addr)
{
	if (family == PROTO_IPV4) {
		struct in_device *in_dev = __in_dev_get_rcu(dev);
		const struct in_ifaddr *ifa;

		if (!in_dev)
			return false;
		in_dev_for_each_ifa_rcu(ifa, in_dev)
			if (ifa->ifa_local == *addr)
				return true;
	} else {
		struct inet6_dev *idev = __in6_dev_get(dev);
		const struct inet6_ifaddr *ifp;

		if (!idev)
			return false;
		list_for_each_entry_rcu(ifp, &idev->addr_list, if_list)
			if (!memcmp(&ifp->addr, addr, sizeof(ifp->addr)))
				return true;
	}
	return false;
}

int dpa_get_iface_info_by_ipaddress(int sa_family, uint32_t  *daddr, uint32_t * tx_fqid,
		uint32_t * itf_id, uint32_t * portid, uint32_t hash)
{
	struct dpa_iface_info *iface_info;
	struct net_device *device;
	int ret = FAILURE;

	spin_lock(&dpa_devlist_lock);
	rcu_read_lock();
	for (iface_info = dpa_interface_info; iface_info; iface_info = iface_info->next) {
		device = dpa_iface_dev_rcu(iface_info);
		if (!device || !dpa_netdev_has_address(device, sa_family, daddr))
			continue;
		ret = dpa_get_tx_fqid_devinfo_by_iface(iface_info, tx_fqid, NULL, portid, hash);
		if (ret < 0) {
			printk("%s:: Could not get portid and tx_fqid for : %s \n",
			       __func__, iface_info->name);
			break;
		}
		if (itf_id)
			*itf_id = iface_info->itf_id;
		ret = SUCCESS;
		break;
	}
	rcu_read_unlock();
	spin_unlock(&dpa_devlist_lock);
	return ret;
}
int dpa_get_l2l3_info_by_itf_id(uint32_t itf_id, struct dpa_l2hdr_info *l2_info,
		struct dpa_l3hdr_info *l3_info)
{

	struct dpa_iface_info *iface_info;
	int retval = FAILURE;
	memset(l2_info, 0, sizeof(struct dpa_l2hdr_info));
	memset(l3_info, 0, sizeof(struct dpa_l3hdr_info));

	spin_lock(&dpa_devlist_lock);
	iface_info = dpa_get_ifinfo_by_itfid(itf_id);
	if (!iface_info)
		goto out;

	/* No MTU: a record keeps none, since a copy taken at registration
	 * would not follow the port's, and the inbound SA path this serves
	 * enqueues to SEC with an MTU of its own. */
	if (iface_info->if_flags & IF_TYPE_ETHERNET ) {
#ifdef INCLUDE_ETHER_IFSTATS
		l2_info->ether_stats_offset = iface_info->txstats_index;
#endif
		retval = SUCCESS;
	} else if (iface_info->if_flags &  IF_TYPE_WLAN) {
		l2_info->is_wlan_iface = 1;
		retval = SUCCESS;
	} else {
		DPA_INFO("%s::iface type %x not "
				"supported \n",
				__func__, iface_info->if_flags);
	}
out:
	spin_unlock(&dpa_devlist_lock);
	return retval;
}

/* The WireGuard arm of the two egress lookups: what the WLAN arm does for a
 * VAP, against WireGuard's own record -- the device's made-up source address
 * and one of its seal queues, as a CPU egress (is_wlan_iface: the frame is
 * enqueued to the queue named, with no transmit validation and no port
 * counters). Device list spinlock held. */
static int dpa_l2_wg_egress(struct dpa_iface_info *iface_info,
			    PRouteEntry rt_entry, struct dpa_l2hdr_info *l2_info,
			    unsigned char **src_mac)
{
	if (!(NULL_MAC_ADDR(l2_info->l2hdr)))
		memcpy(&l2_info->l2hdr[0], rt_entry->dstmac, ETHER_ADDR_LEN);
	if (!*src_mac)
		*src_mac = iface_info->wg_info.mac_addr;
	if (cdx_wg_get_seal_fq(iface_info->wg_info.wg_id, &l2_info->fqid))
		return -1;
	l2_info->is_wlan_iface = 1;
	return 0;
}

int dpa_get_out_tx_info_by_itf_id(PRouteEntry rt_entry ,
		struct dpa_l2hdr_info *l2_info,
		struct dpa_l3hdr_info *l3_info, uint32_t hash)
{

	struct dpa_iface_info *iface_info;
	int retval = FAILURE;
	uint32_t itf_id;
	unsigned char* src_mac = NULL;

	memset(l2_info, 0, sizeof(struct dpa_l2hdr_info));
	memset(l3_info, 0, sizeof(struct dpa_l3hdr_info));

	if(!rt_entry)
	{
		DPA_ERROR("%s::NULL Route \n",
				__func__);
		return retval;
	}
	/* An SA holds its tunnel route across interface removal, which
	 * quarantines the route (itf cleared); refuse instead of following
	 * a cleared pointer. */
	if (!rt_entry->itf)
	{
		DPA_ERROR("%s::route has no egress interface\n",
				__func__);
		return retval;
	}
	itf_id = rt_entry->itf->index;
	l2_info->mtu = rt_entry->mtu;
	spin_lock(&dpa_devlist_lock);
	iface_info = dpa_get_ifinfo_by_itfid(itf_id);
	while (1) {
		if (!iface_info)
			break;

		if (iface_info->if_flags & IF_TYPE_WLAN) {

			struct wlan_iface_info* wlan_info = &iface_info->wlan_info;

			if(!(NULL_MAC_ADDR(l2_info->l2hdr)))
				memcpy(&l2_info->l2hdr[0], rt_entry->dstmac,
						ETHER_ADDR_LEN);
			if (!src_mac)
			{
				src_mac = wlan_info->mac_addr;
			}

			/* A VAP's forwarding queues are spread over the CPU
			 * portals, and the dequeue callback runs on the CPU
			 * whose portal the queue lands on. Spread by the
			 * caller's hash rather than pinning every SA to
			 * queue 0, which put all encrypted Wi-Fi egress on
			 * one core. */
			if (dpaa_get_vap_fwd_fq(iface_info->wlan_info.vap_id, &l2_info->fqid, hash))
				break;

			l2_info->is_wlan_iface = 1;
			retval = SUCCESS;
			break;
		}

		if (iface_info->if_flags & IF_TYPE_WG) {
			if (dpa_l2_wg_egress(iface_info, rt_entry, l2_info, &src_mac))
				break;
			retval = SUCCESS;
			break;
		}

		/* search list for matching id */
		if (iface_info->if_flags & IF_TYPE_ETHERNET) {
			struct eth_iface_info *eth_info;

			eth_info = &iface_info->eth_info;

			if(!(NULL_MAC_ADDR(l2_info->l2hdr)))
				memcpy(&l2_info->l2hdr[0], rt_entry->dstmac,
						ETHER_ADDR_LEN);
			if (!src_mac)
			{
				/* The port's own address is the netdev's,
				 * read now rather than from a copy taken at
				 * registration that never followed a
				 * change. */
				src_mac = (unsigned char *)eth_info->net_dev->dev_addr;
			}
			/* Only the offline port enqueues what an SA's
			 * output matches: frames in SEC's buffers. */
			if(dpa_get_fqid_from_eth(eth_info, &l2_info->fqid, NULL, hash, true))
				break;
			if (cdx_get_tx_dscp_fq_map(eth_info, &l2_info->is_dscp_fq_map, NULL) != 0)
			{
				DPA_ERROR("%s::unable to get ceetm dscp fq map\n", __func__);
				break;
			}
#ifdef INCLUDE_ETHER_IFSTATS
			l2_info->ether_stats_offset = iface_info->txstats_index;
#endif
			retval = SUCCESS;
			break;
		}
		DPA_INFO("%s::iface type %x not "
				"supported \n",
				__func__, iface_info->if_flags);
		break;
	}
	if (src_mac)
		memcpy(&l2_info->l2hdr[ETHER_ADDR_LEN], src_mac, ETHER_ADDR_LEN);

	spin_unlock(&dpa_devlist_lock);
	return retval;
}

int dpa_get_num_vlan_iface_stats_entries(uint32_t iif, uint32_t underlying_iif,
		uint32_t *num_entries)
{
	struct dpa_iface_info *iface_info;

	/* No VLAN interface registers -- a flow names its own tags -- so a
	 * registered port has none to count, and anything else is refused. */
	iface_info = dpa_interface_info;
	*num_entries = 0;
	while(iface_info) {
		if (iface_info->itf_id  == iif) {
			if (iface_info->if_flags & (IF_TYPE_ETHERNET | IF_TYPE_WLAN))
				return SUCCESS;
			DPA_ERROR("%s::unsupported type 0x%x\n",
					__func__, iface_info->if_flags);
			break;
		} 
		iface_info = iface_info->next;
	}
	return FAILURE;
}


int dpa_get_tx_info_by_itf(PRouteEntry rt_entry, struct dpa_l2hdr_info *l2_info,
		struct dpa_l3hdr_info *l3_info, void *qosinfo, uint32_t hash)
{

	uint32_t itf_id;
	struct dpa_iface_info *iface_info;
	int retval = FAILURE;
	unsigned char* src_mac = NULL;

	memset(l2_info, 0, sizeof(struct dpa_l2hdr_info));
	memset(l3_info, 0, sizeof(struct dpa_l3hdr_info));
	spin_lock(&dpa_devlist_lock);
	if(!rt_entry->underlying_input_itf)
	{
		DPA_ERROR("%s::NULL underlying input interface\n",
				__func__);
		goto err_ret;
	}

	/* An interface removal clears the itf of a route that is still
	 * referenced; such a route can no longer describe an egress path. */
	if (!rt_entry->itf)
	{
		DPA_ERROR("%s::route has no egress interface\n",
				__func__);
		goto err_ret;
	}

	/* input_itf may be NULL for a VLAN-on-bridge ingress that never
	 * registered as an onif; the physical port (underlying_input_itf) is
	 * the real classification key, so fall back to it. */
	if (dpa_check_for_logical_iface_types(
				rt_entry->input_itf ? rt_entry->input_itf : rt_entry->underlying_input_itf,
				l2_info)) {
		DPA_ERROR("%s::get_iface_type failed iface %d\n",
				__func__,
				rt_entry->input_itf ? rt_entry->input_itf->index :
						rt_entry->underlying_input_itf->index);
		goto err_ret;
	}

	itf_id = rt_entry->itf->index;
	iface_info = dpa_get_ifinfo_by_itfid(itf_id);
	l2_info->mtu = rt_entry->mtu;
	while (1) {
		if (!iface_info)
			break;

		if (iface_info->if_flags & IF_TYPE_WLAN) {

			struct wlan_iface_info* wlan_info = &iface_info->wlan_info;

			if(!(NULL_MAC_ADDR(l2_info->l2hdr)))
				memcpy(&l2_info->l2hdr[0], rt_entry->dstmac,
						ETHER_ADDR_LEN);
			if (!src_mac)
			{
				src_mac = wlan_info->mac_addr;
			}

			if (dpaa_get_vap_fwd_fq(iface_info->wlan_info.vap_id, &l2_info->fqid, hash))
				break;

			l2_info->is_wlan_iface = 1;
			retval = SUCCESS;
			break;
		}

		if (iface_info->if_flags & IF_TYPE_WG) {
			if (dpa_l2_wg_egress(iface_info, rt_entry, l2_info, &src_mac))
				break;
			retval = SUCCESS;
			break;
		}

		//search list for matching id
		if (iface_info->if_flags & IF_TYPE_ETHERNET) {
			struct eth_iface_info *eth_info;

			eth_info = &iface_info->eth_info;
#ifdef INCLUDE_ETHER_IFSTATS
			l2_info->ether_stats_offset = iface_info->txstats_index;
#endif


			if(!(NULL_MAC_ADDR(l2_info->l2hdr)))
				memcpy(&l2_info->l2hdr[0], rt_entry->dstmac,
						ETHER_ADDR_LEN);

			if (!src_mac)
			{
				/* As above: the netdev's current address, not
				 * a registration-time copy of perm_addr. */
				src_mac = (unsigned char *)eth_info->net_dev->dev_addr;
			}

			if(dpa_get_fqid_from_eth(eth_info, &l2_info->fqid, qosinfo, hash, false))
				goto err_ret;
			if (cdx_get_tx_dscp_fq_map(eth_info, &l2_info->is_dscp_fq_map, qosinfo) != 0)
			{
				DPA_ERROR("%s::unable to get ceetm dscp fq map\n", __func__);
				goto err_ret;
			}
			retval = SUCCESS;
			break;
		}
		DPA_INFO("%s::iface type %x not "
				"supported \n",
				__func__, iface_info->if_flags);
		break;
	}
	/* An egress that names its own source writes it in place of the
	 * interface's: a routed frame leaving a bridge carries the bridge's
	 * address on every port, not the port's. */
	if (src_mac && !is_zero_ether_addr(rt_entry->srcmac))
		src_mac = rt_entry->srcmac;
	if (src_mac)
		memcpy(&l2_info->l2hdr[ETHER_ADDR_LEN], src_mac, ETHER_ADDR_LEN);
err_ret:
	spin_unlock(&dpa_devlist_lock);
	return retval;
}

/* The queue dpa_get_tx_info_by_itf() names for a flow, for an entry the IPsec
 * offline port executes instead: on an Ethernet port, one of its queues for
 * SEC's buffers. */
int dpa_get_sec_tx_fqid(PRouteEntry rt_entry, void *qosinfo, uint32_t hash,
			uint32_t *fqid)
{
	struct dpa_iface_info *iface_info;
	int retval = FAILURE;

	spin_lock(&dpa_devlist_lock);
	iface_info = rt_entry->itf ?
		dpa_get_ifinfo_by_itfid(rt_entry->itf->index) : NULL;
	if (iface_info && (iface_info->if_flags & IF_TYPE_ETHERNET))
		retval = dpa_get_fqid_from_eth(&iface_info->eth_info, fqid,
					       qosinfo, hash, true);
	spin_unlock(&dpa_devlist_lock);
	return retval;
}


struct dpa_iface_info *dpa_get_phys_iface(struct dpa_iface_info *iface_info)
{
	if (iface_info &&
	    (iface_info->if_flags & (IF_TYPE_ETHERNET | IF_TYPE_WLAN)))
		return iface_info;
	return NULL;
}

static void dpa_get_iface_stats(struct dpa_iface_info *iface_info,
		uint8_t *offset, uint32_t stats_type)
{
	if (stats_type == TX_IFSTATS)
		*offset = iface_info->txstats_index;
	else
		*offset = iface_info->rxstats_index;
}

/* The record a registered port counts in. Only Ethernet ports and Wi-Fi VAPs
 * register; a VLAN device, PPPoE session or tunnel has its record named by
 * the flow that crosses it, never looked up here. */
int dpa_get_iface_stats_entries(uint32_t iif_index,
		uint32_t underlying_iif_index, uint8_t *offset,
		uint32_t stats_type, uint32_t iface_type)
{
	struct dpa_iface_info *iface_info;

	/* lock-free lookups are safe here: this runs only from hw-entry
	 * creation under the ctrl mutex, and every unlink/free of a live
	 * node holds it too, so it serializes us against the frees
	 * (non-mutex adds only publish fresh nodes). */
	iface_info = dpa_get_ifinfo_by_itfid(iif_index);
	if (!iface_info) {
		DPA_ERROR("%s::iface is NULL\n", __func__);
		return FAILURE;
	}

	switch(iface_type)
	{
		case IF_TYPE_ETHERNET:
		case IF_TYPE_WLAN:
			if (!(iface_info->if_flags & (IF_TYPE_ETHERNET | IF_TYPE_WLAN)))
				return FAILURE;
			dpa_get_iface_stats(iface_info, offset, stats_type);
			return SUCCESS;
	}
	return FAILURE;
}

static void free_stats(struct dpa_iface_info *info);

/* Free the remaining interface records and their statistics pool after
 * onif teardown. Startup rollback also uses this sweep, after stopping
 * ports and draining queues. FMAN metadata must remain available until
 * the MURAM allocation has been returned. */
void dpa_release_iflist(void)
{
	struct dpa_iface_info *iface_info;

	spin_lock(&dpa_devlist_lock);
	while (dpa_interface_info) {
		iface_info = dpa_interface_info;
		dpa_interface_info = iface_info->next;
		spin_unlock(&dpa_devlist_lock);

		if ((iface_info->if_flags & IF_TYPE_ETHERNET) &&
				iface_info->eth_info.net_dev) {
			dpa_reset_eth_ifinfo(
				netdev_priv(iface_info->eth_info.net_dev));
			dev_put(iface_info->eth_info.net_dev);
		}
		free_stats(iface_info);
		/* the fqid proc tree is already gone at this point in the
		 * LIFO chain; these reclaim only the wrapper structs */
		cdx_remove_dir_in_procfs(&iface_info->tx_proc_entry);
		cdx_remove_dir_in_procfs(&iface_info->pcd_proc_entry);
		cdx_remove_dir_in_procfs(&iface_info->rx_proc_entry);
		kfree(iface_info);

		spin_lock(&dpa_devlist_lock);
	}
	iface_count = 0;
	spin_unlock(&dpa_devlist_lock);

	/* every stats slot is back on the freelist now; release the MURAM
	 * carve behind them */
	{
		uint64_t muram_base;
		uint32_t muram_size;

		cdx_deinit_iface_stats(dpa_get_fm_MURAM_handle(0, &muram_base,
				&muram_size));
	}
}


static void free_stats(struct dpa_iface_info *info)
{

	if(info->if_flags & IF_TYPE_ETHERNET) {
		free_iface_stats(IF_TYPE_ETHERNET, info);
		return;
	}
	return;
}

#ifdef DPA_IPSEC_OFFLOAD
static void dpa_bman_restore_discard_mask(struct dpa_iface_info *iface_info);
#endif

/* remove dpa interface */
void dpa_release_interface(uint32_t itf_id)
{
	struct dpa_iface_info *prev_info;
	struct dpa_iface_info *curr_info;
	bool keep = false;

	prev_info = NULL;
	spin_lock(&dpa_devlist_lock);
	curr_info = dpa_interface_info;
	while (curr_info) {
		/* OFPORT fixtures are injection-created, carry no onif id
		 * (historically 0 from kzalloc, now the ~0U sentinel) and
		 * are never released; skip them so a legitimate itf_id
		 * can't alias one */
		if (!(curr_info->if_flags & IF_TYPE_OFPORT) &&
				(curr_info->itf_id == itf_id))
			break;
		prev_info = curr_info;
		curr_info = curr_info->next;
	}
	if (!curr_info) {
		spin_unlock(&dpa_devlist_lock);
		return;
	}

	if (prev_info)
		prev_info->next = curr_info->next;
	else
		dpa_interface_info = curr_info->next;

	iface_count--;
	spin_unlock(&dpa_devlist_lock);

	/* Unlinked: the dev_get_stats reader can no longer reach the
	 * node, and every other unlink/free holds the ctrl mutex we
	 * are called under — so the slow HW teardown (the
	 * FM_PCD HC path sleeps until each command is answered) and the
	 * frees run
	 * without holding the spinlock. */
#ifdef DEVMAN_DEBUG
	printk("%s::removed iface %s, type %d\n",
			__func__, curr_info->name,
			curr_info->if_flags);
#endif
	if((curr_info->if_flags	& IF_TYPE_ETHERNET) && (curr_info->eth_info.net_dev))
	{
		/* Reverse of dpa_add_eth_if() acquisition order:
		 * CEETM → discard mask → FF policer → virt storage profile → netdev ref. */
#ifdef ENABLE_EGRESS_QOS
		cdx_disable_ceetm_on_iface(curr_info);
#endif
#ifdef DPA_IPSEC_OFFLOAD
		dpa_bman_restore_discard_mask(curr_info);
#endif
		dpa_remove_ethport_ff_policier_profile(curr_info);
		dpa_remove_virt_storage_profile(&curr_info->eth_info);
		/* fwd tx FQs were created unconditionally in dpa_add_eth_if;
		 * retire/oos/destroy them (removes their fqid proc nodes
		 * first, while the per-iface tx dir still exists). One left
		 * in service lives in the record, which then stays. */
		keep = !destroy_fwd_tx_fqs(curr_info);
		/* unpublish the stats slot from the driver before
		 * free_stats below returns it to the freelist */
		dpa_reset_eth_ifinfo(netdev_priv(curr_info->eth_info.net_dev));
		dev_put(curr_info->eth_info.net_dev);
	}
	/* free stats */
	free_stats(curr_info);
	/* per-iface proc dirs + their wrappers. The pcd dir may still hold
	 * nodes for dist FQs that outlive the iface registration; those
	 * pdes die with the dir here and their tracking nodes are
	 * reclaimed by cdx_deinit_fqid_procfs (which skips the stale
	 * proc_remove) */
	cdx_remove_dir_in_procfs(&curr_info->tx_proc_entry);
	cdx_remove_dir_in_procfs(&curr_info->pcd_proc_entry);
	cdx_remove_dir_in_procfs(&curr_info->rx_proc_entry);
	/* free iface structure */
	if (!keep)
		kfree(curr_info);
}


/* Get a port's hardware address by interface name.
 *
 * Reads the netdev rather than any stored copy, for the reason
 * get_eth_iface_info() gives: the only value ever stored was perm_addr, and
 * nothing refreshed it. The record holds a reference to the device for its
 * whole life, so the dereference is safe under the list lock.
 */
int dpa_get_mac_addr(char *name, char *mac_addr)
{
	struct dpa_iface_info *iface_info;
	int retval;

	retval = -1;
	spin_lock(&dpa_devlist_lock);
	iface_info = dpa_interface_info;
	while (iface_info) {
		//look for ethernet device
		if (iface_info->if_flags & IF_TYPE_ETHERNET) {
			//match name
			if (strcmp (name, iface_info->name) == 0) {
				memcpy(mac_addr,
				       iface_info->eth_info.net_dev->dev_addr,
				       ETH_ALEN);
				retval = 0;
				break;
			}
		}
		iface_info = iface_info->next;
	}
	spin_unlock(&dpa_devlist_lock);
	return retval;
}

#ifdef DPA_IPSEC_OFFLOAD
/*
* This function reconfiguring the discard mask by clearing the FM_FD_ERR_PRS_HDR_ERR
* and FM_FD_ERR_BLOCK_LIMIT_EXCEEDED error bit flags from FM_RFSDM_DEFAULT macro.
*/
static int dpa_bman_reconfigure_discard_mask(struct dpa_iface_info *iface_info)
{
	struct eth_iface_info *eth_info;
	struct dpa_priv_s *priv;
	struct mac_device *mac_dev;
	t_LnxWrpFmPortDev *port = NULL;
	fmPortFrameErrSelect_t ErrDiscard;

	eth_info = &iface_info->eth_info;
	priv = netdev_priv(eth_info->net_dev);
	mac_dev = priv->mac_dev;
	port = (t_LnxWrpFmPortDev *)mac_dev->port_dev[RX];

	if (!port->h_Dev)
	{
		DPA_ERROR("%s::no handle for eth dev %s\n",
				__func__, iface_info->name);
		return FAILURE;
	}

	/* Clearing FM_FD_ERR_PRS_HDR_ERR and FM_FD_ERR_BLOCK_LIMIT_EXCEEDED error bit flags from
	* FM_RFSDM_DEFAULT macro.
	*/
	ErrDiscard = FM_RFSDM_DEFAULT & (~(FM_FD_ERR_PRS_HDR_ERR | FM_FD_ERR_BLOCK_LIMIT_EXCEEDED));
	if (FM_PORT_SetDiscardMask(port->h_Dev, ErrDiscard) != 0)
	{
		DPA_ERROR("%s:: failed to set eth dev %s port ErrorsToDiscard configuration.\n",
				__func__, iface_info->name);
		return FAILURE;
	}
	return SUCCESS;
}

/*
 * Undo dpa_bman_reconfigure_discard_mask() — restore the port's
 * discard mask to FM_RFSDM_DEFAULT.
 *
 * There is no FM_PORT_GetDiscardMask in the FMan SDK, so we can't
 * capture and restore the exact prior value. Instead we write
 * back the architectural default, which is what the port held
 * before dpa_bman_reconfigure_discard_mask ran. Correct only as
 * long as dpa_bman_reconfigure_discard_mask remains the sole
 * writer of this port's discard mask from ASK; flag for SME
 * review if that assumption ever breaks.
 *
 * Used on the dpa_add_eth_if err-path unwind (err_ret6). Best-
 * effort: logs but ignores failure, because we're already in an
 * error-handling cascade.
 */
static void dpa_bman_restore_discard_mask(struct dpa_iface_info *iface_info)
{
	struct eth_iface_info *eth_info;
	struct dpa_priv_s *priv;
	struct mac_device *mac_dev;
	t_LnxWrpFmPortDev *port = NULL;

	eth_info = &iface_info->eth_info;
	priv = netdev_priv(eth_info->net_dev);
	mac_dev = priv->mac_dev;
	port = (t_LnxWrpFmPortDev *)mac_dev->port_dev[RX];

	if (!port || !port->h_Dev)
		return;

	if (FM_PORT_SetDiscardMask(port->h_Dev, FM_RFSDM_DEFAULT) != 0)
		DPA_ERROR("%s:: failed to restore discard mask on %s\n",
				__func__, iface_info->name);
}
#endif

int dpa_add_eth_if(char *name, struct _itf *itf, struct _itf *phys_itf) 
{
	struct dpa_iface_info *iface_info;
	struct dpa_priv_s *priv;
	struct mac_device *mac_dev;
	bool keep = false;
	int rc;

	if(iface_count >= (MAX_LOGICAL_INTERFACES - MAX_PPPoE_INTERFACES))
	{
		DPA_ERROR("%s::Number of interfaces support in fast path is only %d\n",
				__func__,
				(MAX_LOGICAL_INTERFACES - MAX_PPPoE_INTERFACES));
		return FAILURE;
	}
	//ethernet/physical iface type
	iface_info = (struct dpa_iface_info *)
		kzalloc(sizeof(struct dpa_iface_info), GFP_KERNEL);  
	if (!iface_info) {
		DPA_ERROR("%s::no mem for eth dev info size %d\n", 
				__func__, 
				(uint32_t)sizeof(struct dpa_iface_info));
		return FAILURE;
	}
	iface_info->itf_id = itf->index;
	iface_info->if_flags = itf->type;
	//get iface from os device
	if (get_eth_iface_info(iface_info, name))
		goto err_ret;
	//get rest of info from config 
	if (get_dpa_eth_iface_info(&iface_info->eth_info, name)) {
		DPA_ERROR("%s::get_dpa_eth_iface_info failed %s\n", 
				__func__, name);
		goto err_ret;
	}

	if (cdx_create_dir_in_procfs(&iface_info->tx_proc_entry, name, TX_DIR)) {
		DPA_ERROR("%s:: create tx proc entry failed %s\n", 
				__func__, name);
		goto err_ret;
	}
	if (cdx_create_dir_in_procfs(&iface_info->pcd_proc_entry, name, PCD_DIR)) {
		DPA_ERROR("%s:: create pcd proc entry failed %s\n", 
				__func__, name);
		goto err_ret1;
	}

	priv = netdev_priv(iface_info->eth_info.net_dev);
	mac_dev = priv->mac_dev;
	iface_info->eth_info.hardwarePortId = fm_port_get_hwid(mac_dev->port_dev[RX]);
#ifdef CDX_DPA_DEBUG
	printk("%s::port %s hwid %d\n", __func__,
			iface_info->name, iface_info->eth_info.hardwarePortId);
#endif
#ifdef INCLUDE_ETHER_IFSTATS
	if (alloc_iface_stats(itf->type, iface_info) != SUCCESS) {
		DPA_ERROR("%s:: alloc_iface_stats failed\n", __func__);
		goto err_ret2;
	}
	dpa_set_eth_ifinfo(priv, iface_info->stats);
	dpa_update_eth_if(priv);
	iface_info->if_flags |= IF_STATS_ENABLED;
#endif
	port_counters_prime(&iface_info->eth_info);
	//add to list
	if (dpa_add_port_to_list(iface_info)) {
		DPA_ERROR("%s::dpa_add_port_to_list failed\n",
				__func__);
		goto err_stats;
	}

	if(dpa_add_virt_storage_profile(iface_info->eth_info.net_dev ,&iface_info->eth_info)){
		DPA_ERROR("%s::dpa_add_virt_storage_porfile_config failed\n",
				__func__);
		goto err_ret3;
	}
	//add policer profile to port
	if (dpa_add_ethport_ff_policier_profile(iface_info)) {
		DPA_ERROR("%s::dpa_add_policier_profile failed\n",
				__func__);
		goto err_ret4;
	}

#ifdef DPA_IPSEC_OFFLOAD 
	/* Turn off PRS_HDR_ERR and BLOCK_LIMIT_EXCEEDED FD error bits. */
	/* fd.cmd/status word last byte dentores the NH type in the ESP trailer. */
	/* for IPv6 traffic NH type is 0x29(32+8+1), bit 32 and 8 are matching */
	/* with the above errors in bman driver, so turning off them. */
	if (dpa_bman_reconfigure_discard_mask(iface_info)) {
		DPA_ERROR("%s::dpa_add_policier_profile failed\n",
				__func__);
		goto err_ret5;
	}
#endif

#ifdef ENABLE_EGRESS_QOS
	/* enable CEETM on this interface */
	if (cdx_enable_ceetm_on_iface(iface_info)) {
		DPA_ERROR("%s::cdx_enable_ceetm_on_iface failed\n",
				__func__);
		goto err_ret6;
	}
#endif
	/* no CEETM, create fwd Fqs */
	rc = create_fwd_tx_fqs(iface_info);
	if (rc) {
		DPA_ERROR("%s::create_fwd_tx_fqs failed\n",
				__func__);
		/* A queue it made could not be taken out again: it lives in
		 * the record, which stays. */
		keep = rc == -EBUSY;
		goto err_ret7;
	}
	iface_count++;
	return SUCCESS;
err_ret7:
#ifdef ENABLE_EGRESS_QOS
	cdx_disable_ceetm_on_iface(iface_info);
err_ret6:
#endif
#ifdef DPA_IPSEC_OFFLOAD
	/* not nested under ENABLE_EGRESS_QOS: the discard mask was
	 * reconfigured regardless of CEETM, so later failures must
	 * restore it even in builds without egress QoS */
	dpa_bman_restore_discard_mask(iface_info);
err_ret5:
#endif
	dpa_remove_ethport_ff_policier_profile(iface_info);
err_ret4:
	dpa_remove_virt_storage_profile(&iface_info->eth_info);
err_ret3:
	dpa_remove_port_from_list(iface_info);
err_stats:
#ifdef INCLUDE_ETHER_IFSTATS
	if (iface_info->if_flags & IF_STATS_ENABLED) {
		/* unpublish before the slot goes back to the freelist —
		 * priv->ifinfo would otherwise keep pointing at recycled
		 * stats memory the datapath writes through */
		dpa_reset_eth_ifinfo(priv);
		free_iface_stats(itf->type, iface_info);
	}
#endif
err_ret2:
	cdx_remove_dir_in_procfs(&iface_info->pcd_proc_entry);
err_ret1:
	cdx_remove_dir_in_procfs(&iface_info->tx_proc_entry);
err_ret:
	/* get_eth_iface_info holds a dev_get_by_name ref once net_dev is
	 * set; released on no other error path (normal release is in
	 * dpa_release_interface) */
	if (iface_info->eth_info.net_dev)
		dev_put(iface_info->eth_info.net_dev);
	if (!keep)
		kfree(iface_info);
	return FAILURE;
}

//get interface information from OS device priv structure
static int get_wlan_iface_info(struct dpa_iface_info *iface_info)
{
	struct net_device *device;
	uint32_t ohport_handle;
	int ret = 0;

	device = dev_get_by_name(&init_net, iface_info->name);
	if (!device) {
		DPA_INFO("%s::could not find device %s\n", __func__, iface_info->name);
		return FAILURE;
	}
	/* Borrowed, exactly as the ethernet arm borrows its own: compared to
	 * resolve a netdev back to this iface, never dereferenced, and gone
	 * when the VAP is retired. The index is what finds it again, listed
	 * and alive, whatever it is called by then (dpa_iface_dev_get()). */
	iface_info->wlan_info.net_dev = device;
	iface_info->osid = device->ifindex;
	dev_put(device);

	dpaa_get_wifi_ohport_handle(&ohport_handle);
	DPA_INFO("%s::OH port handle  %d\n", __func__, ohport_handle);

	ret = get_ofport_fman_and_portindex(FMAN_IDX, ohport_handle, &iface_info->wlan_info.fman_idx, 
			&iface_info->wlan_info.port_idx, &iface_info->wlan_info.portid);
	if (ret) {
		DPA_ERROR("%s::get_ofport_fman_and_portindex failed\n", __func__);
		return FAILURE;
	}

	DPA_INFO("%s::fman_idx: %d port_idx: %d\n", __func__, iface_info->wlan_info.fman_idx, iface_info->wlan_info.port_idx);
	return SUCCESS;
}

int dpa_add_wlan_if(char *name, struct _itf *itf, uint32_t vap_id, unsigned char* mac)
{
	struct dpa_iface_info *iface_info;

	if(iface_count >= (MAX_LOGICAL_INTERFACES - MAX_PPPoE_INTERFACES))
	{
		DPA_ERROR("%s::Number of interfaces support in fast path is only %d\n",
				__func__,
				(MAX_LOGICAL_INTERFACES - MAX_PPPoE_INTERFACES));
		return FAILURE;
	}
	//ethernet/physical iface type
	iface_info = (struct dpa_iface_info *)
		kzalloc(sizeof(struct dpa_iface_info), GFP_KERNEL);
	if (!iface_info) {
		DPA_ERROR("%s::no mem for eth dev info size %d\n",
				__func__,
				(uint32_t)sizeof(struct dpa_iface_info));
		return FAILURE;
	}
	memset(iface_info, 0, sizeof(struct dpa_iface_info));
	iface_info->itf_id = itf->index;
	iface_info->if_flags = itf->type;
	strncpy(&iface_info->name[0], name, IF_NAME_SIZE);
	iface_info->wlan_info.vap_id = vap_id;
	memcpy(&iface_info->wlan_info.mac_addr[0], mac, ETH_ALEN);
	if (get_wlan_iface_info(iface_info)) {
		DPA_ERROR("%s::get_wlan_iface_info failed\n", __func__);
		goto err_ret;
	}

	//add to list
	if (dpa_add_port_to_list(iface_info)) {
		DPA_ERROR("%s::dpa_add_port_to_list failed\n",
				__func__);
		goto err_ret;
	}
	/* dpa_release_interface decrements iface_count for WLAN entries;
	 * without this increment repeated vap add/remove cycles underflow
	 * the u8 counter and the cap checks then reject every add */
	iface_count++;

	return SUCCESS;
err_ret:
	kfree(iface_info);
	return FAILURE;
}

/* A WireGuard device's record (cdx_wg_dev_add()). No port behind it and so
 * nothing to look up: the device and the address are the caller's, and the
 * seal queues are named by id at encode time (dpa_l2_wg_egress()). */
int dpa_add_wg_if(char *name, struct _itf *itf, uint16_t wg_id,
		  const unsigned char *mac, struct net_device *dev)
{
	struct dpa_iface_info *iface_info;

	if (iface_count >= (MAX_LOGICAL_INTERFACES - MAX_PPPoE_INTERFACES)) {
		DPA_ERROR("%s::Number of interfaces support in fast path is only %d\n",
			  __func__, (MAX_LOGICAL_INTERFACES - MAX_PPPoE_INTERFACES));
		return FAILURE;
	}
	iface_info = kzalloc(sizeof(*iface_info), GFP_KERNEL);
	if (!iface_info)
		return FAILURE;
	iface_info->itf_id = itf->index;
	iface_info->if_flags = itf->type;
	strscpy(iface_info->name, name, sizeof(iface_info->name));
	iface_info->wg_info.net_dev = dev;
	iface_info->wg_info.wg_id = wg_id;
	memcpy(iface_info->wg_info.mac_addr, mac, ETH_ALEN);
	if (dpa_add_port_to_list(iface_info)) {
		kfree(iface_info);
		return FAILURE;
	}
	/* dpa_release_interface() decrements it for every record. */
	iface_count++;
	return SUCCESS;
}

//get fm and port index from itf_index
int dpa_get_fm_port_index(uint32_t itf_index, uint32_t underlying_iif_index , 
		uint32_t *fm_index, uint32_t *port_index,
		uint32_t *portid)
{
	struct dpa_iface_info *iface_info;

	iface_info = dpa_interface_info;
	while (1) {
		if (!iface_info)
			break;
		/* match itf index */
		if (iface_info->itf_id == itf_index) {
			if (iface_info->if_flags & IF_TYPE_ETHERNET) {
				/* ensure it is ethernet and return params */
				*fm_index = iface_info->eth_info.fman_idx;
				*port_index = iface_info->eth_info.port_idx;
				if (portid)
					*portid = iface_info->eth_info.portid;
				return 0;
			}
			if (iface_info->if_flags & IF_TYPE_WLAN) {
				/* ensure it is wifi and return params */
				*fm_index = iface_info->wlan_info.fman_idx;
				*port_index = iface_info->wlan_info.port_idx;
				if (portid)
					*portid = iface_info->wlan_info.portid;
				return 0;
			}
			DPA_ERROR("%s::unsupported type 0x%x\n",
					__func__, iface_info->if_flags);
			break;
		}
		iface_info = iface_info->next;
	}
	return -1;
}

void dpa_update_timestamp(uint32_t ts)
{
	FM_PCD_UpdateExtTimeStamp(EXTERNAL_TIMESTAMP_TIMERID, cpu_to_be32(ts));
}

uint32_t dpa_get_timestamp_addr(uint32_t id)
{
	return(FM_PCD_GetExtTimeStampAddr(id));
}


int cdx_copy_eth_rx_channel_info(uint32_t fman_idx, struct dpa_fq *dpa_fq)
{
	struct dpa_iface_info *iface_info;

	/* reachable from vwd init and the injection path — outside the
	 * ctrl mutex — so walk and copy under the list lock; the caller
	 * keeps only the copied channel id */
	spin_lock(&dpa_devlist_lock);
	iface_info = dpa_interface_info;
	while(1) {
		if (!iface_info)
			break;
		if (iface_info->if_flags & IF_TYPE_ETHERNET) {
			if (iface_info->eth_info.fman_idx == fman_idx) {
				dpa_fq->channel = iface_info->eth_info.rx_channel_id;
				spin_unlock(&dpa_devlist_lock);
				return 0;
			}
		}
		iface_info = iface_info->next;
	}
	spin_unlock(&dpa_devlist_lock);
	return -1;
}

/* The queue a classifier entry enqueues to when what it matched is to be
 * dropped in hardware rather than reach the CPU.
 *
 * Parked, so nothing ever dequeues it, and tail-dropping at zero bytes, so
 * QMan rejects every enqueue once it holds a frame. An FMan enqueue it rejects
 * is discarded by QMan with no ERN, both FMan portals being set up that way at
 * boot (qman_config.c) -- the path a CEETM class's tail drop takes. A parked
 * queue raises no error on an enqueue, where one out of service would. At most
 * the one frame is held, and its buffers go back to their pool when the queue
 * is torn down, by the drain callback every forwarding queue here uses.
 *
 * Created on first use, under the control lock, so a box that never drops a
 * stream this way never allocates it. */
static struct qman_fq cdx_discard_fq;
static bool cdx_discard_ready;

int cdx_discard_fqid(uint32_t *fqid)
{
	struct qman_fq *fq = &cdx_discard_fq;
	struct qm_mcc_initfq opts;

	cdx_ft_assert_held();
	if (!cdx_discard_ready) {
		memset(fq, 0, sizeof(*fq));
		fq->cb.dqrr = fwd_tx_drain_dqrr;
		if (qman_create_fq(0, QMAN_FQ_FLAG_DYNAMIC_FQID, fq))
			return -ENOMEM;
		memset(&opts, 0, sizeof(opts));
		opts.fqid = fq->fqid;
		opts.count = 1;
		opts.we_mask = QM_INITFQ_WE_FQCTRL | QM_INITFQ_WE_TDTHRESH;
		opts.fqd.fq_ctrl = QM_FQCTRL_TDE;
		qm_fqd_taildrop_set(&opts.fqd.td, 0, 0);
		/* No QMAN_INITFQ_FLAG_SCHED: parked. */
		if (qman_init_fq(fq, 0, &opts)) {
			DPA_ERROR("%s::qman_init_fq failed for fqid %u\n",
				  __func__, fq->fqid);
			qman_destroy_fq(fq, 0);
			return -EIO;
		}
		cdx_discard_ready = true;
	}
	*fqid = fq->fqid;
	return 0;
}

/* Unload only, once the ports are stopped and before the pools a held frame
 * came from are released. The adapter that built the entries naming the queue
 * pins CDX, so they went with it. */
void cdx_discard_exit(void)
{
	if (!cdx_discard_ready)
		return;
	/* Static: one left as it is just stays. */
	if (!cdx_destroy_fq(&cdx_discard_fq))
		cdx_discard_ready = false;
}

/* Every queue of the list out of service, together (cdx_drain_fqs()); one left
 * as it is stays in service, which cdx_destroy_fq_list() then finds. */
void cdx_drain_fq_list(struct dpa_fq *head)
{
	struct cdx_fq_drain *d;
	struct dpa_fq *fq;
	unsigned int n = 0;

	if (!head)
		return;
	for (fq = head; fq; fq = (struct dpa_fq *)fq->list.next)
		n++;
	d = kcalloc(n, sizeof(*d), GFP_KERNEL);
	if (d) {
		n = 0;
		for (fq = head; fq; fq = (struct dpa_fq *)fq->list.next)
			d[n++].fq = &fq->fq_base;
		cdx_drain_fqs(d, n, ktime_get_ns() + CDX_FQ_TEARDOWN_NS);
		kfree(d);
	} else {
		/* No room for one drain: CDX_FQ_CHUNK queues at a time, each
		 * chunk its own bound, so a queue stuck in one leaves none of
		 * the next behind it. */
		struct cdx_fq_drain chunk[CDX_FQ_CHUNK];

		fq = head;
		while (fq) {
			for (n = 0; fq && n < CDX_FQ_CHUNK;
			     fq = (struct dpa_fq *)fq->list.next)
				chunk[n++].fq = &fq->fq_base;
			cdx_drain_fqs(chunk, n, ktime_get_ns() + CDX_FQ_TEARDOWN_NS);
		}
	}
	/* Finish callbacks while retaining queue storage for dependent teardown. */
	synchronize_net();
}

void cdx_destroy_fq_list(struct dpa_fq **head)
{
	struct dpa_fq *fq;

	cdx_drain_fq_list(*head);
	while (*head) {
		fq = *head;
		*head = (struct dpa_fq *)fq->list.next;
		/* Left as it is: in no list now, and never freed. */
		if (!cdx_fq_is_oos(&fq->fq_base))
			continue;
		cdx_remove_fqid_info_in_procfs(fq->fq_base.fqid);
		qman_destroy_fq(&fq->fq_base, 0);
		kfree(fq);
	}
}


/* Create a queue to the CPU, joining the congestion group cgr when there is
 * one. */
int cdx_create_fq(struct dpa_fq *dpa_fq, uint32_t flags, void *pcd_proc_entry,
		  const struct qman_cgr *cgr)
{
	struct qman_fq *fq;
	struct qm_mcc_initfq opts;

	fq = &dpa_fq->fq_base;
	if (qman_create_fq(dpa_fq->fqid, flags, fq)) {
		DPA_ERROR("%s::qman_create_fq failed for fqid %d\n",
				__func__, dpa_fq->fqid);
		return -1;
	}
	memset(&opts, 0, sizeof(struct qm_mcc_initfq));
	if (flags & QMAN_FQ_FLAG_DYNAMIC_FQID)
		dpa_fq->fqid = fq->fqid;
	opts.fqid = dpa_fq->fqid;
	opts.count = 1;
	opts.we_mask = (QM_INITFQ_WE_DESTWQ | QM_INITFQ_WE_FQCTRL |
			QM_INITFQ_WE_CONTEXTB | QM_INITFQ_WE_CONTEXTA);
	//opts.fqd.fq_ctrl = (QM_FQCTRL_PREFERINCACHE | QM_FQCTRL_HOLDACTIVE);
	opts.fqd.fq_ctrl = QM_FQCTRL_PREFERINCACHE;
	opts.fqd.dest.channel = dpa_fq->channel;
	opts.fqd.dest.wq = dpa_fq->wq;
	opts.fqd.context_a.stashing.exclusive =
		(QM_STASHING_EXCL_DATA | QM_STASHING_EXCL_ANNOTATION);
	opts.fqd.context_a.stashing.data_cl = NUM_PKT_DATA_LINES_IN_CACHE;
	opts.fqd.context_a.stashing.annotation_cl = NUM_ANN_LINES_IN_CACHE;
	if (cgr) {
		opts.we_mask |= QM_INITFQ_WE_CGID;
		opts.fqd.fq_ctrl |= QM_FQCTRL_CGE;
		opts.fqd.cgid = (u8)cgr->cgrid;
	}
	if (qman_init_fq(fq, QMAN_INITFQ_FLAG_SCHED, &opts)) {
		DPA_ERROR("%s::qman_init_fq failed for fqid %d\n",
				__func__, dpa_fq->fqid);
		qman_destroy_fq(fq, 0);
		return -1;
	}

	cdx_create_type_fqid_info_in_procfs(fq, PCD_DIR, pcd_proc_entry, NULL);
#ifdef DEVMAN_DEBUG
	DPA_INFO("%s::created fq 0x%x channel 0x%x\n", __func__, 
			dpa_fq->fqid, dpa_fq->channel);
#endif
	return 0;
}


//routine to create all FQs required by distribution in xml file
static int cdxdrv_create_pcd_fqs(struct dpa_iface_info *iface_info)
{
	uint32_t ii;
	uint32_t jj;
	struct dpa_fq *dpa_fq;
	uint32_t fqid;	
	uint32_t max_dist;
	struct cdx_dist_info *dist_info;
	uint32_t portal_channel[NR_CPUS];
	uint32_t num_portals;
	uint32_t next_portal_ch_idx;
	const cpumask_t *affine_cpus;
	struct eth_iface_info *eth_iface_info = &(iface_info->eth_info);

	max_dist = eth_iface_info->max_dist;
	dist_info = eth_iface_info->dist_info;

	num_portals = 0;
	next_portal_ch_idx = 0;
	affine_cpus = qman_affine_cpus();
	/* get channel used by portals affined to each cpu */
	for_each_cpu(ii, affine_cpus) {
		portal_channel[num_portals] = qman_affine_channel(ii);
		num_portals++;
	}
	if (!num_portals) {
		DPA_ERROR("%s::unable to get affined portal info\n",
				__func__);
		return -1;
	}
#ifdef DEVMAN_DEBUG
	DPA_INFO("%s::num_portals %d ::", __func__, num_portals);
	for (ii = 0; ii < num_portals; ii++)
		DPA_INFO("%d ", portal_channel[ii]);
	DPA_INFO("\n");
#endif

#ifdef DEVMAN_DEBUG
	DPA_INFO("%s::max dist %d\n", __func__, max_dist);	
#endif
	for (ii = 0; ii < max_dist; ii++) {
		fqid = (dist_info->base_fqid + 
				(eth_iface_info->portid << PORTID_SHIFT_VAL));
#ifdef DEVMAN_DEBUG
		DPA_INFO("%s::dist %d, count %d, base %x(%d) fqid %x(%d)\n",
				__func__, ii, dist_info->count, 
				dist_info->base_fqid, dist_info->base_fqid,
				fqid, fqid);
#endif
		for (jj = 0; jj < dist_info->count; jj++) {
			if (find_pcd_fq_info(fqid)) {
				dpa_fq = kzalloc(sizeof(struct dpa_fq), GFP_KERNEL);
				if (!dpa_fq) {
					DPA_ERROR("%s::unable to alloc mem for fqid %d\n",
							__func__, fqid);
					return -1;
				}
				memset(dpa_fq, 0, sizeof(struct dpa_fq));
#ifdef DEVMAN_DEBUG
				DPA_INFO("%s::net dev %p\n", __func__,
						eth_iface_info->net_dev);
#endif
				dpa_fq->net_dev = eth_iface_info->net_dev;
				dpa_fq->fqid = fqid;
				dpa_fq->fq_type = FQ_TYPE_RX_PCD;
				//round robin channel ids
				dpa_fq->channel = portal_channel[next_portal_ch_idx];
				if (next_portal_ch_idx == (num_portals - 1))
					next_portal_ch_idx = 0;
				else
					next_portal_ch_idx++;
				//use same wq used by ethernet RX PCD FQs for port
				dpa_fq->wq = eth_iface_info->rx_pcd_wq;
				//use same callback used by ethernet driver 
				dpa_fq->fq_base.cb.dqrr = eth_iface_info->dqrr;
				/* Every classifier miss on the port ends on
				 * one of these, for the CPU: in the driver's
				 * group for its own such queues, so a flood
				 * the CPU cannot keep up with holds no more
				 * of the pool than that allows (A347). */
				if (cdx_create_fq(dpa_fq, 0, iface_info->pcd_proc_entry,
						  eth_iface_info->rx_cgr)) {
					DPA_ERROR("%s::cdx_create_fq failed for fqid %d\n",
							__func__, fqid);
					kfree(dpa_fq);
					return -1;
				}
				add_pcd_fq_info(dpa_fq);
				if (cdx_dpa_init_fault())
					return -EIO;
#ifdef DEVMAN_DEBUG
				DPA_INFO("%s::netdev %s fqid 0x%x created chnl 0x%x\n", 
						__func__, dpa_fq->net_dev->name, fqid, dpa_fq->channel);
#endif
			} 
#ifdef DEVMAN_DEBUG
			else {
				DPA_INFO("%s::fqid 0x%x already created\n", 
						__func__, fqid);
			}
#endif
			fqid++;
		}
		dist_info++;	
	}
	return 0;
}


int cdx_create_port_fqs(void)
{
	struct dpa_iface_info *iface_info;

	iface_info = dpa_interface_info;
	while(1) {
		if (!iface_info)
			break;
#ifdef DEVMAN_DEBUG
		printk("%s::%s type %x\n", __func__,
				iface_info->name, iface_info->if_flags);
#endif
		if (iface_info->if_flags & IF_TYPE_ETHERNET) {
			if (cdxdrv_create_pcd_fqs(iface_info)) {
				DPA_ERROR("%s::create pcd fq for %s failed\n",
						__func__, iface_info->name);
				return -1;
			}
		} else {
			if (iface_info->if_flags & IF_TYPE_OFPORT) {
				if (cdxdrv_create_of_fqs(iface_info)) {
					DPA_ERROR("%s::create of fq for %s failed\n",
							__func__, iface_info->name);
					return -1;
				}
			}
		}
		iface_info = iface_info->next;
	}
	return 0;
}

int get_phys_port_poolinfo_bysize(uint32_t size, struct port_bman_pool_info *pool_info)
{
	uint32_t ii;
	struct dpa_iface_info *iface_info;

	iface_info = dpa_interface_info;
	while(1) {
		if (!iface_info)
			break;
		if (iface_info->if_flags & IF_TYPE_ETHERNET) {
			for (ii = 0; ii < iface_info->eth_info.num_pools; ii++) {
				if (iface_info->eth_info.pool_info[ii].buf_size >= size) {
					memcpy(pool_info, &iface_info->eth_info.pool_info[ii],
							sizeof(struct port_bman_pool_info));
					return 0;
				}
			}
		}
		iface_info = iface_info->next;
	}
	printk("%s::failed\n", __func__);
	return -1;
}

/* The first physical Ethernet port on record, held. For consumers that need
 * a DPAA port's private data for what every port shares -- the buffer layout
 * and errata handling -- rather than for any one port in particular. Pairs
 * with dev_put() on the returned priv's net_dev. */
struct dpa_priv_s *dpa_first_eth_priv(void)
{
	struct dpa_iface_info *iface;
	struct net_device *device = NULL;

	spin_lock(&dpa_devlist_lock);
	for (iface = dpa_interface_info; iface; iface = iface->next) {
		if ((iface->if_flags & IF_TYPE_ETHERNET) && iface->eth_info.net_dev) {
			device = iface->eth_info.net_dev;
			dev_hold(device);
			break;
		}
	}
	spin_unlock(&dpa_devlist_lock);
	if (!device) {
		DPA_INFO("%s::no Ethernet port on record\n", __func__);
		return NULL;
	}
	return netdev_priv(device);
}


/* A 64-bit mEMAC statistics counter, read upper half, lower, upper again, so
 * that a carry into the upper half between the two reads -- the octet
 * count's lower half wraps every few seconds at 10G -- cannot tear it. */
static u64 memac_counter(u32 __iomem *low, u32 __iomem *high)
{
	u32 upper, lower;

	do {
		upper = ioread32be(high);
		lower = ioread32be(low);
	} while (upper != ioread32be(high));
	return (u64)upper << 32 | lower;
}

/* The octets of a PAUSE frame on the wire, FCS included: a minimum frame. */
#define MEMAC_PAUSE_OCTETS	(ETH_ZLEN + ETH_FCS_LEN)
/* How many times a reading of the MAC's counts is taken again when something
 * left the port while it was under way. */
#define MEMAC_TX_TRIES		4
/* Where transmit counts carry on from is read twice, a frame's time apart on
 * the port's wire and this margin besides (port_tx_gap_us()). */
#define MEMAC_TX_PRIME_GAP_US	5
/* How long CDX holds the kernel's transmit at most while it reads that, as it
 * takes a port (port_counters_prime()): a few readings apart even for a
 * full-size frame at 10 Mbit/s. */
#define MEMAC_TX_PRIME_BUDGET_US 5000
/* And the longest gap the statistics hook waits for it (port_tx_prime_late()):
 * a 9600-byte frame at 1G, or a full-size one at 100M. */
#define MEMAC_TX_LATE_GAP_MAX_US 150

/* The good frames the port's MAC sent for somebody: its unicast, multicast and
 * broadcast counts, which -- measured on the rig -- leave out the PAUSE frames
 * it sends itself, where its count of all good frames (TFRM) has them. A sum
 * of counts that only grow, so a later reading is never below an earlier one,
 * whenever each of its three counts was read. */
static u64 memac_tx_frames(struct memac_regs __iomem *regs)
{
	return memac_counter(&regs->tuca_l, &regs->tuca_u) +
	       memac_counter(&regs->tmca_l, &regs->tmca_u) +
	       memac_counter(&regs->tbca_l, &regs->tbca_u);
}

/* What the port's MAC has transmitted for somebody: every good frame that left
 * by it, whoever queued it, and their octets with the FCS. Its octet count has
 * the PAUSE frames it sends itself among them -- transmit pause is on by
 * default -- which no one sent, so they come out, and nothing counts those
 * octets alone: a PAUSE frame sent between the reads of the two counts would
 * read as 64 octets of data, and a data frame between the frames' read and the
 * octets' as octets without a frame. So the reading is taken whole, between
 * two reads of the frames and PAUSE counts that agree, or again, `tries' times
 * in all; *whole says whether one was. One that was not is a moment off, with
 * the frames and PAUSE counts read after the octets: whatever left meanwhile
 * then reads as fewer octets, never more, which a reading measured from a whole
 * one keeps no count of (port_tx_from_wire()) -- but which, taken as where
 * every later reading is measured from, would read each of them high for good,
 * so no base is ever taken from one (port_counters_prime()). Every MAC of the
 * FMan v3 CDX drives is an mEMAC. False for a port that has no MAC to read.
 * Registers only; any context. */
static bool port_mac_tx(const struct eth_iface_info *eth, int tries, bool *whole,
			u64 *frames, u64 *octets)
{
	struct mac_device *mac;
	struct memac_regs __iomem *regs;
	u64 frames_before, pause_before, pause, all;

	if (!dpa_netdev_is_dpaa(eth->net_dev))
		return false;
	mac = ((struct dpa_priv_s *)netdev_priv(eth->net_dev))->mac_dev;
	regs = mac ? (struct memac_regs __iomem *)mac->vaddr : NULL;
	if (!regs)
		return false;
	do {
		frames_before = memac_tx_frames(regs);
		pause_before = memac_counter(&regs->txpf_l, &regs->txpf_u);
		all = memac_counter(&regs->toct_l, &regs->toct_u);
		pause = memac_counter(&regs->txpf_l, &regs->txpf_u);
		*frames = memac_tx_frames(regs);
		*whole = pause == pause_before && *frames == frames_before;
	} while (!*whole && --tries);
	*octets = all - pause * MEMAC_PAUSE_OCTETS;
	return true;
}

/* Add what `count' of CDX's queues to the port hold to *frames and *bytes;
 * queues never made have no FQID. */
static bool port_cdx_queued(struct qman_fq *fqs, int count, u64 *frames, u64 *bytes)
{
	struct qm_mcr_queryfq_np np;
	int ii;

	for (ii = 0; ii < count; ii++) {
		if (!fqs[ii].fqid)
			continue;
		if (qman_query_fq_np(&fqs[ii], &np))
			return false;
		*frames += np.frm_cnt;
		*bytes += np.byte_cnt;
	}
	return true;
}

/* What the port's plain queues hold -- those on its dedicated channel, which
 * QMan does not serve while a hardware qdisc has the port in CEETM mode: the
 * driver's transmit queues, and CDX's to it, the classifier's forwarding
 * queues and those the IPsec offline port sends SEC's output to the wire by --
 * as QMan counts them: frame descriptors' lengths, the units the driver's
 * tx_bytes and the port's record count in. Each of the driver's queues once:
 * its egress_fqs[] names one again when there are fewer queues than CPUs.
 * False when a queue cannot be read. Any context. */
bool cdx_port_plain_queued(const struct eth_iface_info *eth, u64 *frames, u64 *bytes)
{
	struct dpa_priv_s *priv = netdev_priv(eth->net_dev);
	struct qm_mcr_queryfq_np np;
	struct dpa_fq *fq;

	*frames = *bytes = 0;
	list_for_each_entry(fq, &priv->dpa_fq_list, list) {
		if (fq->fq_type != FQ_TYPE_TX)
			continue;
		if (qman_query_fq_np(&fq->fq_base, &np))
			return false;
		*frames += np.frm_cnt;
		*bytes += np.byte_cnt;
	}
	return port_cdx_queued((struct qman_fq *)eth->fwd_tx_fqinfo, DPAA_FWD_TX_QUEUES,
			       frames, bytes) &&
	       port_cdx_queued((struct qman_fq *)eth->sec_tx_fqinfo, DPAA_FWD_TX_QUEUES,
			       frames, bytes);
}

/* What is queued for the port to send and not yet taken by FMan, for its
 * counts: its plain queues' frames and bytes. False when a queue cannot be
 * read, and on a port a hardware qdisc owns: its class queues count no bytes.
 * Any context. */
static bool port_tx_queued(const struct eth_iface_info *eth, u64 *frames, u64 *bytes)
{
#ifdef CONFIG_CPE_FAST_PATH
	if (((struct dpa_priv_s *)netdev_priv(eth->net_dev))->ceetm_en) {
		*frames = *bytes = 0;
		return false;
	}
#endif
	return cdx_port_plain_queued(eth, frames, bytes);
}

/* How long the largest frame the port sends -- its MTU, two tags, preamble,
 * gap and FCS -- takes on its wire at `speed' Mbit/s, the longest a frame FMan
 * has taken from a queue can be on its way to the MAC's count; and a margin.
 * The speed is the link's as its PHY reported it: the driver's mac_dev record
 * of it is set at probe, to the MAC's fastest, and never again. */
static unsigned int port_tx_gap_us(const struct net_device *dev, uint32_t speed)
{
	unsigned int bits = 8 * (READ_ONCE(dev->mtu) + VLAN_ETH_HLEN + VLAN_HLEN +
				 FWD_CGR_WIRE_OVERHEAD);

	return DIV_ROUND_UP(bits, max(speed, 1U)) + MEMAC_TX_PRIME_GAP_US;
}

/* Where the port's transmit stands, for the counts to carry on from: the
 * driver's own counts, the MAC's, whole, and what is still queued for it, read
 * twice `gap' microseconds apart (port_tx_gap_us()) and taken only when none
 * moved. A frame the driver counted is then among what the MAC sent or still
 * queued, not taken from a queue and on its way between, and no count is
 * taken a moment off another. The driver's counts are compared as well as the
 * queues because nothing the kernel offers holds its transmit entirely still:
 * the driver sends without the queues' lock, which a freeze waits on, and a
 * noqueue device's transmit and netpoll do not look at the freeze at all. A
 * paused port, and likely one whose link is down, stands still with what it
 * was sending in its FIFO, and those few frames are counted twice. False,
 * without the wait, for a port with no MAC or with a hardware qdisc; false
 * for one whose transmit moved. Any context. */
static bool port_tx_still(const struct eth_iface_info *eth, unsigned int gap,
			  u64 *packets, u64 *bytes, u64 *frames, u64 *octets,
			  u64 *queued, u64 *queued_bytes)
{
	const struct net_device_ops *ops = eth->net_dev->netdev_ops;
	struct rtnl_link_stats64 before = { 0 }, after = { 0 };
	u64 frames_before, octets_before, queued_before, bytes_before;
	bool whole_before, whole, read;

	ops->ndo_get_stats64(eth->net_dev, &before);
	if (!port_mac_tx(eth, 1, &whole_before, &frames_before, &octets_before) ||
	    !port_tx_queued(eth, &queued_before, &bytes_before))
		return false;
	udelay(gap);
	read = port_mac_tx(eth, 1, &whole, frames, octets) &&
	       port_tx_queued(eth, queued, queued_bytes);
	ops->ndo_get_stats64(eth->net_dev, &after);
	*packets = after.tx_packets;
	*bytes = after.tx_bytes;
	return read && whole_before && whole &&
	       *frames == frames_before && *octets == octets_before &&
	       *queued == queued_before && *queued_bytes == bytes_before &&
	       after.tx_packets == before.tx_packets && after.tx_bytes == before.tx_bytes;
}

/* Carry the port's transmit counts on from `packets' and `bytes', what the
 * netdev reported as CDX took it, by what the MAC sends from `frames' and
 * `octets' on. What was still queued then was counted where it was enqueued
 * and is counted again by the MAC when it leaves, so where the MAC's advance
 * is added to leaves it out; the counts reported stay where they were until
 * the MAC has sent it, and never step back. */
static void port_tx_base(struct eth_iface_info *eth, u64 packets, u64 bytes,
			 u64 frames, u64 octets, u64 queued, u64 queued_bytes)
{
	eth->tx_wire.packets = packets;
	eth->tx_wire.bytes = bytes;
	eth->tx_wire.base_packets = packets - min(queued, packets);
	eth->tx_wire.base_bytes = bytes - min(queued_bytes, bytes);
	eth->tx_wire.mac_frames = eth->tx_wire.last_frames = frames;
	eth->tx_wire.mac_octets = octets;
	eth->tx_wire.ready = true;
}

/* A port's transmit counters as what its MAC sent (A338). An offloaded frame
 * the classifier enqueues was counted where it was enqueued, before QMan
 * decided; one an egress congestion group then refused never left, and a
 * paused or congested port read as sending what it dropped. The MAC counts
 * only what left -- the kernel's own frames, offloaded unicast and multicast
 * alike -- so the netdev's counts as CDX took the port carry on by the MAC's
 * advance since: its counts now less those it had then, not a sum of steps,
 * so a reading a moment off -- one whose retries ran out, which can only read
 * low -- is passed over rather than kept, and nothing is reported below what
 * was reported before (A349). Octets come with the FCS, which a netdev's
 * bytes leave out.
 *
 * Where they carry on from is only ever taken from a reading that stood still
 * (port_tx_still()). A port whose transmit never did while CDX took it
 * (port_counters_prime()) goes on as one without a MAC -- the driver's counts
 * and the enqueue's -- until one does (port_tx_prime_late()), and carries on
 * from what it reported then. Nothing clears the MAC's counts at run time;
 * were they reset, the frames would read fewer, and the counts carry on from
 * where they stood, at the first whole reading after. */
static bool port_tx_from_wire(struct eth_iface_info *eth,
			      struct rtnl_link_stats64 *storage)
{
	u64 frames, octets, sent;
	bool whole;
	s64 bytes;

	if (!eth->tx_wire.ready || !port_mac_tx(eth, MEMAC_TX_TRIES, &whole, &frames, &octets))
		return false;
	/* The frames only grow, whole reading or not, so fewer than the last
	 * reading had is a reset. One not whole leaves the last reading as it
	 * was, so that the next whole one sees the reset too, and counts on. */
	if (frames < eth->tx_wire.last_frames) {
		if (!whole) {
			storage->tx_packets = eth->tx_wire.packets;
			storage->tx_bytes = eth->tx_wire.bytes;
			return true;
		}
		eth->tx_wire.base_packets = eth->tx_wire.packets;
		eth->tx_wire.base_bytes = eth->tx_wire.bytes;
		eth->tx_wire.mac_frames = frames;
		eth->tx_wire.mac_octets = octets;
	}
	eth->tx_wire.last_frames = frames;
	sent = frames - eth->tx_wire.mac_frames;
	bytes = (s64)eth->tx_wire.base_bytes + (s64)(octets - eth->tx_wire.mac_octets) -
		ETH_FCS_LEN * (s64)sent;
	eth->tx_wire.packets = max(eth->tx_wire.packets, eth->tx_wire.base_packets + sent);
	if (bytes > (s64)eth->tx_wire.bytes)
		eth->tx_wire.bytes = bytes;
	storage->tx_packets = eth->tx_wire.packets;
	storage->tx_bytes = eth->tx_wire.bytes;
	return true;
}

/* One of the receive port's BMI counts. FMan drops a frame the port took in
 * with nothing told when an enqueue of it is refused -- a congestion group
 * full, the discard queue's tail drop -- which the port counts as a discard,
 * and when the buffer pool has nothing to take it in, which it counts apart:
 * the pools every DPAA port shares, which frames queued for a stalled port can
 * hold. */
static bool port_bmi_read(const struct eth_iface_info *eth, e_FmPortCounters counter,
			  u32 *count)
{
	struct mac_device *mac;
	t_LnxWrpFmPortDev *port;

	if (!dpa_netdev_is_dpaa(eth->net_dev))
		return false;
	mac = ((struct dpa_priv_s *)netdev_priv(eth->net_dev))->mac_dev;
	port = mac ? (t_LnxWrpFmPortDev *)mac->port_dev[RX] : NULL;
	if (!port || !port->h_Dev)
		return false;
	*count = FM_PORT_GetCounter(port->h_Dev, counter);
	return true;
}

/* Carry a 32-bit count past its wrap into the port's total since CDX took
 * it; the first reading only sets where that total starts. */
static void port_bmi_advance(const struct eth_iface_info *eth, e_FmPortCounters counter,
			     struct port_bmi_count *count)
{
	u32 now;

	if (!port_bmi_read(eth, counter, &now))
		return;
	if (count->ready)
		count->total += (u32)(now - count->last);
	count->last = now;
	count->ready = true;
}

/* The frames the receive MAC dropped itself, its FIFO full because FMan had
 * not yet drained it (A352): those it cut short and passed on marked bad,
 * which the BMI then discards, and those it dropped whole. FMan never counts
 * either among the drops above. Registers only; any context. */
static void port_mac_rx_advance(struct eth_iface_info *eth)
{
	struct port_mac_count *count = &eth->rx_mac_dropped;
	struct mac_device *mac;
	struct memac_regs __iomem *regs;
	u64 now;

	if (!dpa_netdev_is_dpaa(eth->net_dev))
		return;
	mac = ((struct dpa_priv_s *)netdev_priv(eth->net_dev))->mac_dev;
	regs = mac ? (struct memac_regs __iomem *)mac->vaddr : NULL;
	if (!regs)
		return;
	now = memac_counter(&regs->rdrp_l, &regs->rdrp_u);
	/* The count is 64 bits and never wraps: fewer than last time is the
	 * MAC's counters reset, and everything counted since is new. */
	if (count->ready)
		count->total += now >= count->last ? now - count->last : now;
	count->last = now;
	count->ready = true;
}

/* The BMI's filter count is every frame it discarded for a status bit its
 * discard mask holds. That is any discard an FMan engine chose -- a policer's
 * red or yellow (the punt and SEC meters, an offloaded tc police), the
 * microcode's for a frame whose headers ran past the 160 bytes the parser
 * reaches (the first 256-byte internal buffer, less the DTS buffer-layout's
 * 96 bytes of manipulation headroom; A367) or a header it found in error --
 * a frame longer than the port's maximum, and the frames the MAC passed on cut
 * short. Those last are the bad-frame count, which the MAC's own drop count
 * below already has; the rest are refused. Each was taken in whole and
 * delivered nowhere. Subtracting holds while the bad frames stay in the
 * discard mask, as they are by default (FM_RFSDM_DEFAULT): moved to the error
 * queue they would leave the filter count and the difference would stop
 * moving. The filter count is read first, so a bad frame between the two
 * reads goes missing from the difference for a reading rather than counting
 * twice, and the difference is never reported lower than it was. */
static void port_rx_drops_advance(struct eth_iface_info *eth)
{
	port_bmi_advance(eth, e_FM_PORT_COUNTERS_DISCARD_FRAME, &eth->rx_discarded);
	port_bmi_advance(eth, e_FM_PORT_COUNTERS_RX_FILTER_FRAME, &eth->rx_filtered);
	port_bmi_advance(eth, e_FM_PORT_COUNTERS_RX_BAD_FRAME, &eth->rx_bad);
	if (eth->rx_filtered.total > eth->rx_bad.total &&
	    eth->rx_filtered.total - eth->rx_bad.total > eth->rx_refused)
		eth->rx_refused = eth->rx_filtered.total - eth->rx_bad.total;
	port_bmi_advance(eth, e_FM_PORT_COUNTERS_RX_OUT_OF_BUFFERS_DISCARD,
			 &eth->rx_no_buffer);
	port_mac_rx_advance(eth);
}

/* Where the port's counts stand as CDX takes it, before anything can be
 * offloaded through it: the driver's own transmit counts, what of them is
 * still queued, and the MAC's, which transmit carries on from
 * (port_tx_base()); and the BMI's and the MAC's receive drops, which receive
 * adds from. Read here rather than at the first dev_get_stats(), which nothing
 * promises comes before the first offloaded frame. The port is not yet on the
 * list. The kernel's transmit is held meanwhile (netif_tx_lock_bh()), so that
 * what it sends by the qdisc does not join the queues while they are read: a
 * port that is sending drains and stands still, and a paused one stands still
 * with its queue counted. One that does not within MEMAC_TX_PRIME_BUDGET_US,
 * or whose link is too slow for a reading in it, is left to
 * port_tx_prime_late(). Process context, RTNL held: the link's speed is read
 * from its PHY. Holds the kernel's transmit that long, and one reading's
 * queries besides, at the most. */
static void port_counters_prime(struct eth_iface_info *eth)
{
	struct net_device *dev = eth->net_dev;
	u64 packets, bytes, frames, octets, queued, queued_bytes;
	bool still = false, whole;
	unsigned int gap;
	ktime_t start;

	/* Nor is it held for a port that can never be read standing still in
	 * the time: one whose link is too slow, with no MAC, or whose queues a
	 * hardware qdisc owns. A link that is down reports no speed, and the
	 * MAC's fastest serves: one never up has sent nothing, though what one
	 * that just went down had queued may still be leaving at its speed. */
	gap = dpa_netdev_is_dpaa(dev) ?
	      port_tx_gap_us(dev, fwd_cgr_link_speed(dev, eth->speed)) : 0;
	if (dev->netdev_ops->ndo_get_stats64 && gap && gap <= MEMAC_TX_PRIME_BUDGET_US &&
	    port_mac_tx(eth, 1, &whole, &frames, &octets) &&
	    port_tx_queued(eth, &queued, &queued_bytes)) {
		start = ktime_get();
		netif_tx_lock_bh(dev);
		while (!still && ktime_us_delta(ktime_get(), start) + gap <= MEMAC_TX_PRIME_BUDGET_US)
			still = port_tx_still(eth, gap, &packets, &bytes, &frames, &octets,
					      &queued, &queued_bytes);
		netif_tx_unlock_bh(dev);
	}
	if (still)
		port_tx_base(eth, packets, bytes, frames, octets, queued, queued_bytes);
	port_rx_drops_advance(eth);
}

/* A port port_counters_prime() could not read standing still carries on from
 * the first reading here that does, with the enqueue's record unchanged across
 * it too: from what the port reported until then, the driver's counts and the
 * record's summed. The kernel's transmit is not held here, so a reading it
 * moved is passed over, as is one an offloaded frame moved, and none is tried
 * on a link too slow for a gap of MEMAC_TX_LATE_GAP_MAX_US. The link's speed
 * is tx_wire.link_speed, the one it ran at as CDX took the port or last
 * reported since (dpa_fwd_cgr_follow_link()): its PHY cannot be read under the
 * lock, and a change reaches that only as the kernel signals it, within a
 * second. None is tried before the port's queues are all made, as CDX is
 * still taking it. A port a hardware qdisc owns by then is never read
 * standing still, and goes on reporting the driver's counts and the record's,
 * which count frames its classes refused as sent. Called with dpa_devlist_lock
 * held, from the statistics hook: registers, the driver's counts and QMan
 * queries, and a wait of MEMAC_TX_LATE_GAP_MAX_US at most. */
static void port_tx_prime_late(struct dpa_iface_info *iface_info)
{
	struct eth_iface_info *eth = &iface_info->eth_info;
	struct cdx_ft_stats rx, tx_before, tx_after;
	u64 packets, bytes, frames, octets, queued, queued_bytes;
	unsigned int gap;

	if (eth->tx_wire.ready || !eth->tx_wire.link_speed ||
	    !eth->net_dev->netdev_ops->ndo_get_stats64 || !dpa_netdev_is_dpaa(eth->net_dev))
		return;
	gap = port_tx_gap_us(eth->net_dev, eth->tx_wire.link_speed);
	if (gap > MEMAC_TX_LATE_GAP_MAX_US)
		return;
	cdx_ifstats_read(iface_info->stats, &rx, &tx_before);
	if (!port_tx_still(eth, gap, &packets, &bytes, &frames, &octets, &queued, &queued_bytes))
		return;
	cdx_ifstats_read(iface_info->stats, &rx, &tx_after);
	if (tx_after.packets != tx_before.packets || tx_after.bytes != tx_before.bytes)
		return;
	port_tx_base(eth, packets + tx_after.packets, bytes + tx_after.bytes,
		     frames, octets, queued, queued_bytes);
}

/* Read every registered port's receive drops, the BMI's 32-bit counts often
 * enough that none comes round twice between two reads: at 10G, minimum-size
 * frames take one round in under five minutes. The MAC's count does not wrap
 * and is read along with them. Process context, from the statistics sampler;
 * takes dpa_devlist_lock. */
void dpa_port_counters_sample(void)
{
	struct dpa_iface_info *info;

	spin_lock(&dpa_devlist_lock);
	for (info = dpa_interface_info; info; info = info->next)
		if (fwd_cgr_owner(info))
			port_rx_drops_advance(&info->eth_info);
	spin_unlock(&dpa_devlist_lock);
}

static void virt_iface_stats_callback(struct net_device *dev, struct rtnl_link_stats64 *storage)
{
	struct dpa_iface_info *iface_info;
	struct cdx_ft_stats rx, tx;

	spin_lock(&dpa_devlist_lock);
	iface_info = dpa_interface_info;
	while(1)
	{
		//more interfaces to scan?
		if (!iface_info)
			break;		
		//check if this the iface we want
		if ((iface_info->if_flags & IF_TYPE_ETHERNET) ?
		    iface_info->eth_info.net_dev != dev :
		    strcmp(dev->name, iface_info->name)) {
			iface_info = iface_info->next;
			continue;
		}
		//if stats is disabled on the iface do nothing
		if (!(iface_info->if_flags & IF_STATS_ENABLED))
			break;
		/* Every arm reads its record through cdx_ifstats_read(), which
		 * carries the firmware's 32-bit packet count past its wrap; the
		 * raw count would step the device's packets back by 2^32 there.
		 * That nests dpa_statslist_lock inside this lock. */
		if (iface_info->if_flags & IF_TYPE_ETHERNET) {
			/* The port's record: what UPDATE_ETH_RX_STATS counted on
			 * ingress and the enqueue counted on egress, both as
			 * whole frames. The driver's own rx_bytes excludes the
			 * Ethernet header, so the record is restated to match
			 * before the two are added. Transmit comes from the MAC
			 * instead, once a reading of it that stood still has
			 * been taken, and the enqueue's count is then left out:
			 * it includes what never left. */
			bool wire;

			port_tx_prime_late(iface_info);
			cdx_ifstats_read(iface_info->stats, &rx, &tx);
			wire = port_tx_from_wire(&iface_info->eth_info, storage);
			cdx_ifstats_fold(storage, rx.bytes, rx.packets,
					 wire ? 0 : tx.bytes, wire ? 0 : tx.packets,
					 CDX_IFSTATS_PORT_RX_OVERHEAD, 0);
			/* Received, then dropped by FMan: refused at the
			 * enqueue, by a policer or by the classifier, or with
			 * no buffer to take it in (A339, A367). Or never handed
			 * to it whole, the MAC's FIFO full (A352): missed, as a
			 * frame there was no room for. */
			port_rx_drops_advance(&iface_info->eth_info);
			storage->rx_dropped += iface_info->eth_info.rx_discarded.total +
					       iface_info->eth_info.rx_refused;
			storage->rx_missed_errors += iface_info->eth_info.rx_no_buffer.total +
						     iface_info->eth_info.rx_mac_dropped.total;
			break;
		}
		printk("%s::unknown iface type,no stats available\n",
				__func__);
		iface_info = iface_info->next;
	}
	spin_unlock(&dpa_devlist_lock);
	/* The flowtable owner registers no logical interfaces, so its VLAN
	 * devices are not on the list above; their records are published to the
	 * device by index and folded here. Outside the device-list lock: the two
	 * are independent, and nothing needs them nested. */
	cdx_ft_ifstats_fold(dev, storage);
}

static void devman_deinit_linux_stats(void)
{
	dev_fp_stats_get_deregister();
	cdx_ifstats_stop();
	return;
}

int devman_init_linux_stats(void)
{
	dev_fp_stats_get_register(virt_iface_stats_callback);
	/* The records the hook folds count packets in 32 bits, which wrap in
	 * minutes at line rate; the sampler reads them often enough that no
	 * wrap goes unseen, for as long as the hook can be called. */
	cdx_ifstats_start();
	register_cdx_deinit_func(devman_deinit_linux_stats);
	return 0;
}
