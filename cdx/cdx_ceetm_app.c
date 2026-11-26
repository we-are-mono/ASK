/*
 *  Copyright 2014-2016 Freescale Semiconductor, Inc.
 *  Copyright 2017,2021 NXP
 *
 * SPDX-License-Identifier:    GPL-2.0+
 * The GPL-2.0+ license for this file can be found in the COPYING.GPL file
 * included with this distribution or at http://www.gnu.org/licenses/gpl-2.0.html
 *
 */
#include <dpaa_eth.h>
#include <dpaa_eth_common.h>
#include <mac.h>
#include <linux/cpu.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/of.h>
#include <linux/workqueue.h>
#include "cdx.h"
#include "control_ipv4.h"
#include "lnxwrp_fm.h"
#include "portdefs.h"
#include "module_qm.h"
#include "cdx_ceetm_app.h"
#include "cdx_ceetm_gdef.h"
#include "cdx_common.h"
#include "cdx_flowtable_backend.h"
#include "cdx_htb.h"

/* The flowtable adapter decodes a conntrack mark into a channel and class
 * queue, and bounds the channel with its own constant because it must not
 * include CEETM headers. The number belongs to this file, so the check does
 * too: widening the channel count here fails the build until the rule's
 * encoding is widened to match, rather than silently admitting flows onto a
 * channel the adapter would have rejected. */
static_assert(CDX_FT_QOS_MAX_CHANNEL == CDX_CEETM_MAX_CHANNELS,
	      "cdx_ft_rule.qos channel bound must track CEETM's channel count");

static struct ceetm_chnl_info qm_chnl_info[CDX_CEETM_MAX_CHANNELS];
/* How many of those the hardware has, from the device tree, set once by
 * ceetm_init_channels() before any channel is built. The rest of the table
 * stays zeroed and is never named: every walk below stops here, and every
 * channel number is checked against it -- a row past it has no channel built
 * into it, so mapping it, or configuring a queue on it, would dereference
 * nothing. */
static uint32_t ceetm_channels;
static bool ceetm_callbacks_registered;

static int ceetm_release_channels(void);
static int ceetm_pop_leftovers(struct classque_info *cqinfo);

uint32_t ceetm_channel_count(void)
{
	return ceetm_channels;
}


/* The class queue a (channel, class queue) pair names, or NULL.
 *
 * Channel zero means "whichever channel this port owns", which is how a
 * conntrack mark spells a class that does not care; every other value is
 * one-based. The qman_fq is shared by every caller and never written here.
 */
/* The channel index a mark's channel field names, or negative for none: past
 * the channels the device tree gave, none.
 *
 * Zero means "whichever channel this port owns", which is the highest one it
 * holds; every other value is one-based. One
 * rule, because both readings below resolve the same pair and a second copy of
 * this would be a second answer to keep in step. */
static int ceetm_resolve_channel(struct tQM_context_ctl *qm_ctx, uint32_t channel)
{
	if (channel > ceetm_channel_count())
		return -1;
	if (!qm_ctx || !qm_ctx->chnl_map)
		return -1;
	if (channel)
		return (int)channel - 1;
	/* least prio channel on this interface */
	ceetm_dbg("%s::incoming channel reassigned as %d\n", __func__,
		  fls(qm_ctx->chnl_map) - 1);
	return fls(qm_ctx->chnl_map) - 1;
}

static struct qman_fq *ceetm_get_egressfq(void *ctx, uint32_t channel, uint32_t classque)
{
	struct ceetm_chnl_info *chnl_ctx;
	struct tQM_context_ctl *qm_ctx = ctx;
	int resolved = ceetm_resolve_channel(qm_ctx, channel);

	if (resolved < 0 || classque >= CDX_CEETM_MAX_QUEUES_PER_CHANNEL)
		return NULL;
	chnl_ctx = &qm_chnl_info[resolved];
	if (chnl_ctx->qm_ctx != qm_ctx || !chnl_ctx->cq_info[classque].fq_created)
		return NULL;
	return &chnl_ctx->cq_info[classque].ceetmfq.egress_fq;
}

/* The same queue's fqid as the microcode wants it, or zero if there is no
 * such queue. A frame the CPU enqueues goes to the FQ object; a frame the
 * hardware forwards is described by a number in a parameter block, and that
 * number is this one. The microcode reads the byte above the 24-bit fqid as a
 * class-queue policer's profile; cdx creates none, so that byte stays clear.
 */
uint32_t ceetm_egress_fqid(void *ctx, uint32_t channel, uint32_t classque)
{
	struct qman_fq *fq = ceetm_get_egressfq(ctx, channel, classque);

	return fq ? fq->fqid & 0x00FFFFFF : 0;
}

/* The Tx path's hook keeps the SDK's four-argument shape, whose last argument
 * asked for the fast-forward reading of the fqid. That reading is a value
 * rather than an object, so it comes from ceetm_egress_fqid() at the one place
 * that wants it; cpe_fp_tx() has always passed zero here and wants the queue
 * itself. Narrowing the typedef means changing sdk_dpaa (the SDK copy,
 * sdk/linux) for a parameter that is already dead at its only caller.
 */
static struct qman_fq *ceetm_egressfq_hook(void *ctx, uint32_t channel,
					   uint32_t classque, uint32_t ff)
{
	return ceetm_get_egressfq(ctx, channel, classque);
}

/* The fqid a classifier entry's action should carry for this mark, or zero if
 * the class it names does not exist. A value rather than the queue itself,
 * because what the caller writes into the entry is a number, which is what
 * the microcode reads its queue from (ceetm_egress_fqid()).
 *
 * Zero too for a port that is not a DPAA netdev: its forwarding queues are
 * this driver's, and its private area is not a dpa_priv_s to read CEETM state
 * from. Registration refuses such a port (get_eth_iface_info()), so this is
 * the backstop for a record that did not come through it.
 *
 * hash is the flow's (zero where there is no single flow), which picks the
 * forwarding queue on a port no hardware qdisc owns, from fwd.
 */
static uint32_t txfqid(struct eth_iface_info *eth_info, void *info,
		       uint32_t hash, const struct qman_fq *fwd)
{
	union ctentry_qosmark *qosmark = (union ctentry_qosmark *)info;
	uint32_t quenum;
#ifdef ENABLE_EGRESS_QOS
	struct dpa_priv_s *priv;
	uint32_t fqid, channel, queue;
#endif

	if (!dpa_netdev_is_dpaa(eth_info->net_dev))
		return 0;
#ifdef ENABLE_EGRESS_QOS
	priv = netdev_priv(eth_info->net_dev);
	if (priv->ceetm_en) {
		/* On a port a hardware qdisc owns, the tree decides what a class
		 * means: its leaf, or for no class and for a class no leaf holds
		 * the queue unclassified traffic takes -- the default leaf, or
		 * the top channel's class queue 0. That covers every rule built
		 * here: flows, multicast members, SAs. Anywhere else the mark's
		 * own pair is the answer, as it always was. */
		channel = qosmark->chnl_id;
		queue = qosmark->queue;
		cdx_htb_resolve_class(priv->qm_ctx, &channel, &queue);
		fqid = ceetm_egress_fqid(priv->qm_ctx, channel, queue);
		if (!fqid)
			ceetm_err("%s::unable to get ceetm fqid for markval %x\n",
				__func__, qosmark->markval);
		return fqid;
	}
#endif
	/* No hardware qdisc. The port's forwarding queues share one work
	 * queue, which QMan serves round-robin, so a mark's queue number
	 * orders nothing here; spread flows over them by their hash instead.
	 * A bulk flow then queues behind itself rather than in front of every
	 * other flow's packets -- the ACKs of the opposite direction among
	 * them (A313) -- and each flow keeps one queue, so its order holds. */
	quenum = hash & (DPAA_FWD_TX_QUEUES - 1);
	return fwd[quenum].fqid;
}

uint32_t cdx_get_txfqid(struct eth_iface_info *eth_info, void *info,
			uint32_t hash)
{
	return txfqid(eth_info, info, hash, eth_info->fwd_tx_fqinfo);
}

/* The same, for an entry of the IPsec offline port: what it sends is in
 * buffers of SEC's output pool, which the port's own forwarding queues bound
 * only by bytes. On a port a hardware qdisc owns, the frame takes its class
 * queue like any other; those count frames, but each holds more than a port's
 * share of the pool (A337). */
uint32_t cdx_get_sec_txfqid(struct eth_iface_info *eth_info, void *info,
			    uint32_t hash)
{
	return txfqid(eth_info, info, hash, eth_info->sec_tx_fqinfo);
}

int cdx_get_tx_dscp_fq_map(struct eth_iface_info *eth_info, uint8_t *is_dscp_fq_map, void* info)
{
#ifdef ENABLE_EGRESS_QOS
	struct dpa_priv_s *priv;
	U32 mark = 0; /* Default queue */
	union ctentry_qosmark *qosmark = (union ctentry_qosmark *)&mark;

	if (is_dscp_fq_map)
	{
		if(info)
			qosmark = info;

		*is_dscp_fq_map = 0;
		if (!dpa_netdev_is_dpaa(eth_info->net_dev))
			return 0;
		priv = netdev_priv(eth_info->net_dev);
		if ((priv) && (priv->ceetm_en)) {
			/* Only the egress half of the mark decides this. The
			 * map answers for a frame that names no class, and a
			 * class is a channel and a class queue; the iqid beside
			 * them names an *ingress* policer profile and says
			 * nothing about which queue a frame leaves by.
			 *
			 * Testing the whole word instead read iqid_valid, which
			 * cdx_ft_hw_add() raises for every offloaded flow --
			 * profile zero is a real answer, so the bit is not a
			 * "policer wanted" flag -- and so never let an
			 * offloaded flow reach the map at all. */
			if ((!qosmark->queue && !qosmark->chnl_id) &&
				rcu_access_pointer(((struct tQM_context_ctl *)priv->qm_ctx)->dscp_fq_map)) /* DSCP FQ MAP published */
				*is_dscp_fq_map = 1;
			else
				*is_dscp_fq_map = 0;
		}
	} 
#endif
	return 0;
}

/* The frame queue a DSCP names on this port, for the software Tx path, or NULL.
 *
 * cpe_fp_tx() calls this without any lock of the map's, from inside the
 * transmit path's RCU-bh section, while a filter change can unpublish and free
 * the table. So the table is read through RCU and freed after a grace period
 * (ceetm_dscp_map_release()); reading it plainly was a use-after-free against
 * the last filter being deleted. */
static struct qman_fq *ceetm_get_dscp_fq(void *ctx, uint8_t dscp)
{
	struct tQM_context_ctl *qm_ctx = (struct tQM_context_ctl *)ctx;
	struct qm_dscp_fq_map *map;
	struct qman_fq *fq;

	if (dscp >= MAX_DSCP)
		return NULL;
	/* The table is freed with kfree_rcu() once unpublished. The section is
	 * taken here rather than assumed of the transmit path that calls this;
	 * the queue read out of it is a class queue's, which outlives it. */
	rcu_read_lock_bh();
	map = rcu_dereference_bh(qm_ctx->dscp_fq_map);
	fq = map ? READ_ONCE(map->dscp_fq[dscp]) : NULL;
	rcu_read_unlock_bh();
	return fq;
}

/* get count of frames on a CEETM class queue */
static int ceetm_get_fqcount(struct classque_info *cqinfo, uint32_t *fqcount)
{
	struct qm_mcr_ceetm_cq_query query;
	struct qm_ceetm_cq *cq;

	cq = cqinfo->cq;
	if (!cq)
		return CEETM_FAILURE;
	if (qman_ceetm_query_cq((cq->parent->idx << 4) | cq->idx,
			      cq->parent->dcp_idx, &query)) {
		ceetm_err("%s::error getting ceetm cq fields\n", __func__);
		return CEETM_FAILURE;
	}
	*fqcount = query.frm_cnt;
	return CEETM_SUCCESS;
}

/* program lni shaper */
static int ceetm_program_port_shaper(struct tQM_context_ctl *qm_ctx, struct qm_ceetm_rate *rate,
				struct qm_ceetm_rate *limit, uint32_t bsize)
{
	struct qm_ceetm_lni *lni;

	/* program lni shaper */	
	ceetm_dbg("%s::port rate whole %x, fraction %x, limit whole %x, fraction %x, bsize %d\n",
		__func__, rate->whole, rate->fraction, 
		limit->whole, limit->fraction, bsize);
	lni = qm_ctx->lni;
	if (qman_ceetm_lni_set_commit_rate(lni, rate, bsize)) {
		ceetm_err("%s %d. qman_ceetm_lni_set_commit_rate failed \n", __func__, __LINE__);
		return CEETM_FAILURE;
	}
	if (qman_ceetm_lni_set_excess_rate(lni, limit, bsize)) {  
		ceetm_err("%s %d. qman_ceetm_lni_set_commit_rate failed \n", __func__, __LINE__);
		return CEETM_FAILURE;
	}
	ceetm_dbg("%s::port shaper programmed\n", __func__); 
	return CEETM_SUCCESS;
}

static int ceetm_program_channel_shaper(struct ceetm_chnl_info *chnl_ctx, struct qm_ceetm_rate *rate,
				struct qm_ceetm_rate *limit, uint32_t bsize)
{
	struct qm_ceetm_channel *channel;

	/* program channel shaper */	
	ceetm_dbg("%s::channel rate whole %x, fraction %x, limit whole %x, fraction %x, bsize %d\n",
		__func__, rate->whole, rate->fraction, 
		limit->whole, limit->fraction, bsize);
	channel = chnl_ctx->channel;
	if (qman_ceetm_channel_set_commit_rate(channel, rate, bsize)) {
		ceetm_err("%s %d. qman_ceetm_lni_set_commit_rate failed \n", __func__, __LINE__);
		return CEETM_FAILURE;
	}
	if (qman_ceetm_channel_set_excess_rate(channel, limit, bsize)) {  
		ceetm_err("%s %d. qman_ceetm_lni_set_commit_rate failed \n", __func__, __LINE__);
		return CEETM_FAILURE;
	}
	ceetm_dbg("%s::channel shaper programmed\n", __func__); 
	return CEETM_SUCCESS;
}

/* alloc lni and isp for the interface */
int ceetm_create_lni(struct tQM_context_ctl *qm_ctx)
{
	int index;
	struct qm_ceetm_lni *lni;
	struct qm_ceetm_sp *sp;

	/* use idx as lower part of tx_channel_id */
	index = (qm_ctx->iface_info->eth_info.tx_channel_id & 0xf);
	ceetm_dbg("%s::lni index %d\n", __func__, index);
	/* claim a sub portal */
	sp = NULL;
	lni = NULL;
	ceetm_dbg("%s::claiming sp\n", __func__);
	if(qman_ceetm_sp_claim(&sp, qm_ctx->port_info->fm_index, index)) {
    		ceetm_err("%s::unable to claim sp_index %d\n", __func__, index);
		goto err_ret;
	}
	/* claim a LNI */
	ceetm_dbg("%s::claiming lni\n", __func__);
	if(qman_ceetm_lni_claim(&lni, qm_ctx->port_info->fm_index, index)) {
		ceetm_err("%s %d. qman_ceetm_lni_claim failed \n", __func__, __LINE__);
		goto err_ret;
	}
	qm_ctx->lni = lni;
	qm_ctx->sp = sp;
	ceetm_dbg("%s::allocated lni %p for index %d\n", __func__, lni, lni->idx);
	return CEETM_SUCCESS;
err_ret:
	if(lni)
		qman_ceetm_lni_release(lni);
	if(sp)
		qman_ceetm_sp_release(sp);
	return CEETM_FAILURE;
}

/* set up lni, disable shaping by default */
static int ceetm_setup_lni(struct tQM_context_ctl *qm_ctx)
{
	struct shaper_info *shinfo;

	ceetm_dbg("%s::setting lni,sp\n", __func__);
	if(qman_ceetm_sp_set_lni(qm_ctx->sp, qm_ctx->lni)) {
		ceetm_err("%s %d. qman_ceetm_sp_set_lni failed \n", __func__, __LINE__);
		return CEETM_FAILURE;
	}
	qm_ctx->lni->sp = qm_ctx->sp;
	/* enable lni shaper coupled */
	if (qman_ceetm_lni_enable_shaper(qm_ctx->lni, 1, CEETM_DEFA_OAL)) {
		ceetm_err("%s %d. qman_ceetm_lni_enable_shaper failed \n", __func__, __LINE__);
		return CEETM_FAILURE;
	}
	/* disable shaper by setting large values for port shaper*/
	shinfo = &qm_ctx->shaper_info;
	shinfo->enable = 0;
	shinfo->token_cr.whole = CEETM_TOKEN_WHOLE_MAXVAL;
	shinfo->token_cr.fraction = CEETM_TOKEN_FRAC_MAXVAL;
	/* An LNI's shaper is coupled (above), so its excess rate is whatever the
	 * committed one leaves unused rather than a rate of its own. */
	shinfo->token_er.whole = 0;
	shinfo->token_er.fraction = 0;
	shinfo->bsize = CEETM_DEFA_BSIZE;
	if (ceetm_program_port_shaper(qm_ctx, &shinfo->token_cr, &shinfo->token_er,
			shinfo->bsize)) {
		ceetm_err("%s::unable to program lni shaper, idx %d\n", __func__, qm_ctx->lni->idx);
		return CEETM_FAILURE;
	}	
	ceetm_dbg("%s:setup for lni %p, index %d complete\n", __func__, qm_ctx->lni, qm_ctx->lni->idx);
	return CEETM_SUCCESS;
}


/* release lni and its sub-portal.
 *
 * sp_handle must be the sub-portal claimed alongside the lni in
 * ceetm_create_lni (the caller's qm_ctx->sp). lni->sp cannot be used
 * here: it is bound only in ceetm_setup_lni, which runs on the first
 * QoS configuration command — a port that is torn down before any QoS
 * config (module-init failure, interface removed early) still holds
 * the sp claim while lni->sp is NULL, and qman_ceetm_sp_release
 * dereferences its argument unconditionally.
 */
int ceetm_release_lni(void *handle, void *sp_handle)
{
	struct qm_ceetm_lni *lni;
	struct qm_ceetm_sp *sp;
	uint32_t lni_index;
	int ret = CEETM_SUCCESS;

	lni = (struct qm_ceetm_lni *)handle;
	sp = (struct qm_ceetm_sp *)sp_handle;
	lni_index = lni ? lni->idx : 0;
	ceetm_dbg("%s::releasing lni %p index %d sp %p\n", __func__, lni,
			lni_index, sp);
	if (lni && qman_ceetm_lni_release(lni)) {
		ceetm_err("%s:lni %p(%d) release failed\n", __func__, handle, lni_index);
		ret = CEETM_FAILURE;
	}
	if (sp && qman_ceetm_sp_release(sp)) {
		ceetm_err("%s:sp release failed on lni %p(%d)\n",
			__func__, lni, lni_index);
		ret = CEETM_FAILURE;
	}
	return ret;
}

static int ceetm_create_ccg_for_class_queue(struct ceetm_chnl_info *chnl_ctx, uint32_t classque)
{
	struct qm_ceetm_channel *channel;
	struct qm_ceetm_ccg *ccg;

	channel = (struct qm_ceetm_channel *)chnl_ctx->channel;
	ceetm_dbg("%s::congestion state change notification disabled\n", __func__);
	if (qman_ceetm_ccg_claim(&ccg, channel, chnl_ctx->cq_info[classque].ceetm_idx, NULL, NULL)) {
		ceetm_err("%s::qman_ceetm_ccg_claim failed for channel %p\n", __func__,
			channel);
		return CEETM_FAILURE;
	}
	ceetm_dbg("%s::CCG claimed ccg %p for class queue %d\n", __func__, ccg, classque);
	chnl_ctx->cq_info[classque].ccg = ccg;
	return CEETM_SUCCESS;
}

static void ceetm_num_to_2powN_multiple(uint32_t num_in, uint32_t *num, uint32_t *mul, 
                               uint32_t maxbits, uint32_t maxbits_mul)
{
	int ii;
	int msbbit;

	msbbit = 0;
	for(ii = 0; ii < (sizeof(ii) * 8); ii++) {
		if(num_in & (1U << ii))
			msbbit = ii;
	}

	if(msbbit < maxbits_mul) {
		*num = 0;
		*mul = num_in;
	} else { 
		if(msbbit < (maxbits_mul + (1 << maxbits) - 1)) {
			*num = msbbit - maxbits_mul + 1;
			*mul = num_in >> (*num);
		} else {
			*num = maxbits;
			*mul = (1 << maxbits_mul) - 1;
		}
	}
}

static int ceetm_cfg_td_on_class_queue(struct ceetm_chnl_info *chnl_ctx, uint32_t index, uint32_t tdthresh)
{
	struct qm_ceetm_ccg *ccg;
	struct qm_ceetm_ccg_params params;
	uint16_t mask;
	unsigned int uiNum, uiMul;

	memset(&params, 0, sizeof(struct qm_ceetm_ccg_params));
	params.mode = 1; /* use framecount not bytes */
	mask =  (QM_CCGR_WE_TD_EN | QM_CCGR_WE_MODE | QM_CCGR_WE_TD_MODE); 
	if (!tdthresh) {
		params.td_en = 0; /* enable taildrop congestion avoidance algo */
		params.td_mode = 1; /* use congestion threshold not state */
		params.cscn_en = 0; /* no congestion state change notification */
		params.td_thres.Tn = 0;
		params.td_thres.TA = 0;
	} else {
		params.td_en = 1; /* enable taildrop congestion avoidance algo */
		params.td_mode = 1; /* use congestion threshold not state */
		ceetm_num_to_2powN_multiple(tdthresh, &uiNum, &uiMul, 5, 8);
		params.td_thres.Tn = uiNum;
		params.td_thres.TA = uiMul;
		mask |= (QM_CCGR_WE_TD_THRES); 
		params.cscn_en = 0; /* no congestion state change notification */
		ceetm_dbg("%s::setting congestion algo as QOS_CEETM_TAIL_DROP\n", __func__);
	}
	ccg = (struct qm_ceetm_ccg *)chnl_ctx->cq_info[index].ccg;
	if (qman_ceetm_ccg_set(ccg, mask, &params)) {
		ceetm_err("%s::unable to set ccg parameters\n", __func__);
		return CEETM_FAILURE;
	}
	chnl_ctx->cq_info[index].qdepth = tdthresh;
	return CEETM_SUCCESS;
}

/* Turn a class queue's WRED curve off, leaving its tail drop as it is.
 *
 * Only ceetm_set_class_wred() ever turns a curve on, for a RED qdisc on an HTB
 * leaf, and the curve survives everything that reconfigures a class queue's
 * depth: ceetm_cfg_td_on_class_queue() writes the tail-drop fields and nothing
 * else. So every path that hands a class queue to a new class, or back to its
 * defaults, turns it off here -- otherwise the next class on the queue inherits
 * a curve drawn for another class's depth, which no RED qdisc describes and
 * nothing will ever take away.
 */
static int ceetm_cq_wred_off(struct classque_info *cqinfo)
{
	struct qm_ceetm_ccg_params params;

	if (!cqinfo->ccg)
		return -ENODEV;
	memset(&params, 0, sizeof(params));
	if (qman_ceetm_ccg_set(cqinfo->ccg, QM_CCGR_WE_WR_EN_G | QM_CCGR_WE_WR_EN_Y |
			       QM_CCGR_WE_WR_EN_R, &params))
		return -EIO;
	cqinfo->wred = false;
	return 0;
}

/* Park a class queue no class uses any more: no curve, and a frame of tail
 * drop (CEETM_PARKED_CQ_DEPTH). What it holds already stays -- a lower tail
 * drop evicts nothing. */
static int ceetm_park_class_queue(struct ceetm_chnl_info *chnl_ctx,
				  uint32_t quenum)
{
	int ret = 0;

	if (ceetm_cq_wred_off(&chnl_ctx->cq_info[quenum]))
		ret = -EIO;
	if (ceetm_cfg_td_on_class_queue(chnl_ctx, quenum,
					CEETM_PARKED_CQ_DEPTH))
		ret = -EIO;
	return ret;
}

static void ceetm_release_fd(struct net_device *net_dev, const struct qm_fd *fd)
{
	struct sk_buff *skb;
	const struct dpa_priv_s *priv;

	if (fd->bpid != 0xff) {
		dpa_fd_release(net_dev, fd);
	} else {
		/* release SKB */
		if (!net_dev) {
			pr_warn_ratelimited("cdx: TX descriptor without a CEETM device\n");
			return;
		}
		priv = netdev_priv(net_dev);
		skb = _dpa_cleanup_tx_fd(priv, fd);
		dev_kfree_skb_any(skb); 
	}
}

/* enqueue rejection notification handler */
static void egress_ern_handler(struct qman_portal *portal, struct qman_fq *fq, const struct qm_mr_entry *msg)
{
	struct ceetm_fq *ceetmfq = container_of(fq, struct ceetm_fq, egress_fq);

	ceetm_release_fd(ceetmfq->net_dev, &msg->ern.fd);
}

/* configure any of the prio or wbfq class queue of a channel */
/* queues 0-7 are strict prio and queues 8-15 are in single WBFQ group */
static int ceetm_create_cq(struct ceetm_chnl_info *chnl_ctx, uint32_t classque) 
{
	struct qm_ceetm_channel *channel;
	struct qm_ceetm_ccg *ccg;
	struct qm_ceetm_cq *cq;
	struct qm_ceetm_lfq *lfq;
	uint64_t context_a;
	struct classque_info *cqinfo;
	uint32_t type;
	uint32_t ceetm_quenum;

	if (classque < CEETM_WBFS_START)
		type = CEETM_PRIO_QUEUE; 
	else {
		if (classque >= CDX_CEETM_MAX_QUEUES_PER_CHANNEL) {
			ceetm_err("%s::invalid value %d for channel index\n", 
				__func__, classque);
			return CEETM_FAILURE;
		}
		type = CEETM_WBFQ_QUEUE; 
	}
	ceetm_quenum = chnl_ctx->cq_info[classque].ceetm_idx;
	ceetm_dbg("%s::channel %p chnl_idx %d, cq %d, ceetm_cq %d\n", __func__,
			chnl_ctx, chnl_ctx->idx, classque, ceetm_quenum);
	channel = (struct qm_ceetm_channel *)chnl_ctx->channel;
	cqinfo = &chnl_ctx->cq_info[classque];
	ccg = (struct qm_ceetm_ccg *)cqinfo->ccg;
	if (!ccg) {
		ceetm_err("%s::No CCG for Class Queue %d, chnl %p(%d)\n", 
			__func__, classque, channel, channel->idx);
		return CEETM_FAILURE;
	}
	if (type == CEETM_PRIO_QUEUE) {
		/* claim a prio class queue */
		ceetm_dbg("%s::claiming class que\n", __func__);
		if (qman_ceetm_cq_claim(&cq, channel, ceetm_quenum, ccg)) {
			ceetm_err("%s::Failed to claim Class Queue %d for chnl %p(%d)\n", 
				__func__, classque, channel, channel->idx);
			return CEETM_FAILURE;
		}
		cqinfo->cq = cq;
		cqinfo->ch_shaper_enable = 0;
		ceetm_dbg("%s::setting CR eligibility\n", __func__);
		/* no CR eligibility */
		if (qman_ceetm_channel_set_cq_cr_eligibility(channel, ceetm_quenum, 0)) {
			ceetm_err("%s::Failed to set cr eligibility of cq %d chnl %p(%d)\n", __func__,
				classque, channel,  channel->idx);			
			goto err_ret;
		}
		ceetm_dbg("%s::setting ER eligibility\n", __func__);
		/* Set ER eligibility, disabling shaping */
		if (qman_ceetm_channel_set_cq_er_eligibility(channel, ceetm_quenum, 1)) {
			ceetm_err("%s::Failed to set er eligibility of cq %d chnl %p(%d)\n", __func__,
				classque, channel,  channel->idx);			
			goto err_ret;
		}
	} else {
  		struct qm_ceetm_weight_code weight_code;

		/* all wbfq cq are in a single group, GRP A */
		ceetm_dbg("%s::Claiming group A\n", __func__);
		if (qman_ceetm_cq_claim_A(&cq, channel, ceetm_quenum, ccg)) {
			ceetm_err("%s::Failed to claim Class Queue A for CH %d\n", 
				__func__, channel->idx);
			return CEETM_FAILURE;
		}
		cqinfo->cq = cq;
		/* set shaper eligiblity */
		if (qman_ceetm_channel_set_group_cr_eligibility(channel, 0, 0)) {
			ceetm_err("%s::Failed to set group cr eligibility of cq %d chnl %p(%d)\n", __func__,
				classque, channel,  channel->idx);			
			return CEETM_FAILURE;
		}
		if (qman_ceetm_channel_set_group_er_eligibility(channel, 0, 1)) {
			ceetm_err("%s::Failed to set group er eligibility of cq %d chnl %p(%d)\n", __func__,
				classque, channel,  channel->idx);			
			return CEETM_FAILURE;
		}

		/* Set the Queue Weight */
		cqinfo->weight = DEFAULT_WBFQ_WEIGHT;	
		if (qman_ceetm_ratio2wbfs(DEFAULT_WBFQ_WEIGHT, 1, &weight_code, 0)) {
			ceetm_err("%s::Failed to convert weight %d channel %d\n",
				__func__, DEFAULT_WBFQ_WEIGHT, channel->idx);
			return CEETM_FAILURE;
		}
		ceetm_dbg("%s::setting weight\n", __func__);
		if (qman_ceetm_set_queue_weight(cq, &weight_code)) {
			ceetm_err("%s::Failed to set weight %d for channel %d\n",
				__func__, DEFAULT_WBFQ_WEIGHT, channel->idx);
			return CEETM_FAILURE;
		}
	}
	ceetm_dbg("%s::claimed cq %p, channel %p(%d), cqid %d\n", __func__, cq, channel,
			channel->idx, classque);
	/* Claim a LFQ */
	ceetm_dbg("%s::claiming lfq\n", __func__);
	if (qman_ceetm_lfq_claim(&lfq, cq)) {
		ceetm_err("%s::Failed to claim LFQ for cq %p(%d)\n", __func__, 
			cq, cq->idx);
		goto err_ret;
	}
	ceetm_dbg("%s::claimed lfq %p idx %x for cq %p(%d, ceetm_que %d)\n", __func__, lfq, lfq->idx, 
			cq, classque, ceetm_quenum);
	cqinfo->lfq = lfq;
	context_a = (uint64_t)VQA_DPAA_VAL_TO_RELEASE_BUFFER;
	ceetm_dbg("%s::set context\n", __func__);
	if (qman_ceetm_lfq_set_context(lfq, context_a, 0)) { 
		ceetm_err("%s::set context_a for lfq %p failed\n",__func__,
			lfq); 
		goto err_ret;
	}
	/* set Enque Rejection Notification handler */	
	lfq->ern = egress_ern_handler;
	/* create LFQ for egress */
	ceetm_dbg("%s::creating lfq\n", __func__);
	if (qman_ceetm_create_fq(lfq, &cqinfo->ceetmfq.egress_fq)) {
		ceetm_err("%s::unable to create lfq %p\n",__func__,
			lfq); 
		goto err_ret;
	}
	cqinfo->fq_created = true;
	ceetm_dbg("%s::created fq %p, fqid %x(%d) for lfq %p, classque %d, channel %d\n", 
			__func__, &cqinfo->ceetmfq, 
			cqinfo->ceetmfq.egress_fq.fqid, 
			cqinfo->ceetmfq.egress_fq.fqid, 
			lfq, classque, channel->idx);
	return CEETM_SUCCESS;
err_ret:
	return CEETM_FAILURE;
}

static int ceetm_create_queues(struct ceetm_chnl_info *chnl_ctx) 
{
	uint32_t ii; 
	struct qm_ceetm_channel *channel;

	channel = (struct qm_ceetm_channel *)chnl_ctx->channel;
	/* set WBFQ priority */
	chnl_ctx->wbfq_priority = CEETM_DEFA_WBFQ_PRIORITY;
	ii = GET_CEETM_PRIORITY(CEETM_DEFA_WBFQ_PRIORITY);
	ceetm_dbg("setting wbfq priority\n");
	ceetm_dbg("%s::setting wbfq priority, cfg->prio %d, ceetm_prio %d\n",
		__func__, chnl_ctx->wbfq_priority, ii);
	if(qman_ceetm_channel_set_group(channel, 0, ii, ii)) {
		ceetm_err("%s::qman_ceetm_channel_set_group failed\n", __func__);
		return CEETM_FAILURE;
	}
	/* set ceetm_cq ids in the cq structure */
	for (ii = 0; ii < NUM_CLASS_QUEUES; ii++) {
		chnl_ctx->cq_info[ii].ceetm_idx = GET_CEETM_PRIORITY(ii);
	}
	for (ii = 0; ii < NUM_CLASS_QUEUES; ii++) {
		/* create ccg for class queue */
		ceetm_dbg("......................................................\n");
		if (ceetm_create_ccg_for_class_queue(chnl_ctx, ii)) {
			ceetm_err("%s::ceetm_create_for_class_queue failed %p\n", __func__, channel);
			return CEETM_FAILURE;
		}
		/* set TD */
		if (ceetm_cfg_td_on_class_queue(chnl_ctx, ii, DEFAULT_CQ_DEPTH)) {
			ceetm_err("%s::ceetm_cfg_ccg_to_class_queue failed on chnl %p\n", __func__, channel);
			return CEETM_FAILURE;
		}
		ceetm_dbg("%s::ccg configured to class que\n", __func__); 
		/* create class queues */
		if (ceetm_create_cq(chnl_ctx, ii)) {
			ceetm_err("%s::ceetm_cfg_prio_class_queue failed on chnl %p\n", __func__, channel);
			return CEETM_FAILURE;
		}
		ceetm_dbg("%s::ceetm_create_cq done on sp chnl %p\n", __func__, channel); 
	}
	return CEETM_SUCCESS;
}

static int ceetm_create_channel(struct ceetm_chnl_info *qm_channel)
{
	struct qm_ceetm_channel *channel;

	channel = kzalloc(sizeof(*channel), GFP_KERNEL);
	if (!channel) {
		ceetm_err("%s::unable to allocate channel structure\n", __func__);
		return CEETM_FAILURE;
	}
	if (qman_alloc_ceetm0_channel(&channel->idx)) {
		ceetm_err("%s::unable to allocate channel on ceetm0\n", __func__);
		kfree(channel);
		return CEETM_FAILURE;
	}
	INIT_LIST_HEAD(&channel->node);
	INIT_LIST_HEAD(&channel->class_queues);
        INIT_LIST_HEAD(&channel->ccgs);
	qm_channel->channel = channel;
	/* Enable the shaper, coupling the two token buckets so committed-rate
	 * tokens a channel does not use top up its excess-rate ones. That is
	 * what makes a finite excess rate an actual ceiling on the channel
	 * rather than a second allowance on top of the committed one, which is
	 * what a qdisc naming a rate and a ceil is asking for, and is how the
	 * SDK's own CEETM qdisc programs the same pair. It changes nothing for
	 * a channel whose excess rate is the maximum: surplus added to a bucket
	 * already refilling at full rate is surplus still. Coupling cannot be
	 * changed afterwards without disabling the shaper, so it is decided
	 * here. */
	if (qman_ceetm_channel_enable_shaper(channel, 1)) {
		ceetm_err("%s::unable to enable shaper for chnl %p\n",
			__func__, channel);
		return CEETM_FAILURE;
	}
	/* set max possible rate as default value */
	if (ceetm_program_channel_shaper(qm_channel, &qm_channel->shaper_info.token_cr,
		&qm_channel->shaper_info.token_er,
		qm_channel->shaper_info.bsize)) {
		ceetm_err("%s::unable to configure shaper for chnl %p\n",
			__func__, qm_channel);
		return CEETM_FAILURE;
	}
	ceetm_dbg("%s::created channel %d::%p\n", __func__, qm_channel->idx, channel);
	if (ceetm_create_queues(qm_channel)) {
		ceetm_err("%s::unable to create queues on channel %p\n", __func__, channel);
		return CEETM_FAILURE;
	}
	return CEETM_SUCCESS;
}

/* The channels the device tree gives fman0's CEETM instance: the count cell of
 * its fsl,ceetm-channel-range, which is what fsl_ceetm_init() seeded the
 * allocator qman_alloc_ceetm0_channel() draws from. The instance is found the
 * way that function tells them apart, by the DCP portal its
 * fsl,ceetm-lfqid-range names in bits 16-19 of its base; a node of fman1's is
 * another FMan's channels and is passed over. Each range is read only as the
 * two cells fsl_ceetm_init() accepts, so a node it refused gives nothing here
 * either.
 *
 * Zero with no such node or no such range. The allocator then holds no
 * channel either, and ceetm_init_channels() fails the load, as it did when
 * the first allocation failed. More than CDX_CEETM_MAX_CHANNELS is more than
 * one instance has; the tables hold that many, the rest stay the allocator's,
 * and the board is told so. */
static uint32_t ceetm_dt_channel_count(void)
{
	struct device_node *np;
	uint32_t range[2];
	uint32_t count = 0;

	for_each_compatible_node(np, NULL, "fsl,qman-ceetm") {
		if (of_property_read_variable_u32_array(np, "fsl,ceetm-lfqid-range",
							range, 2, 2) != 2 ||
		    ((range[0] & 0x0F0000) >> 16) != qm_dc_portal_fman0)
			continue;
		if (of_property_read_variable_u32_array(np, "fsl,ceetm-channel-range",
							range, 2, 2) == 2)
			count = range[1];
		of_node_put(np);
		break;
	}
	if (count > CDX_CEETM_MAX_CHANNELS) {
		pr_warn("cdx: the device tree gives CEETM %u channels; %u are used\n",
			count, CDX_CEETM_MAX_CHANNELS);
		count = CDX_CEETM_MAX_CHANNELS;
	}
	return count;
}

int ceetm_init_channels(void)
{
	uint32_t ii;
	uint32_t jj;
	struct ceetm_chnl_info *chinfo;
	struct classque_info *cqinfo;
	struct qm_ceetm_rate cr;
	uint64_t rate;

	memset(&qm_chnl_info, 0, (CDX_CEETM_MAX_CHANNELS * sizeof(struct ceetm_chnl_info)));
	ceetm_channels = ceetm_dt_channel_count();
	if (!ceetm_channels) {
		ceetm_err("%s::the device tree gives CEETM no channels\n", __func__);
		return CEETM_FAILURE;
	}
	chinfo = &qm_chnl_info[0];
	cr.whole = CEETM_TOKEN_WHOLE_MAXVAL;
	cr.fraction = CEETM_TOKEN_FRAC_MAXVAL;
	if (qman_ceetm_tokenrate2bps(&cr, &rate, 0)) {
		ceetm_err("%s::unable to deduce rate for shaper\n", __func__);
		return CEETM_FAILURE;
	}
	for (ii = 0; ii < ceetm_channels; ii++) {
		chinfo->wbfq_priority = CEETM_DEFA_WBFQ_PRIORITY;
		chinfo->wbfq_chshaper = 0;
		chinfo->shaper_info.bsize = CEETM_DEFA_BSIZE;
		chinfo->shaper_info.token_cr = cr;
		/* Unbounded until a class names a ceil. The shaper is coupled
		 * (ceetm_create_channel()), so committed tokens a channel does
		 * not use top up its excess bucket; at the maximum rate that
		 * surplus changes nothing. */
		chinfo->shaper_info.token_er = cr;
		chinfo->shaper_info.rate = rate;
		chinfo->shaper_info.enable = 0;
		chinfo->idx = ii;
		cqinfo = &chinfo->cq_info[0];
		for (jj = 0; jj < MAX_SCHEDULER_QUEUES; jj++) { 
			if (jj >= NUM_PQS)
				cqinfo->weight = DEFAULT_WBFQ_WEIGHT;
			else
				cqinfo->ch_shaper_enable = 0;
			cqinfo->qdepth = DEFAULT_CQ_DEPTH;
			cqinfo++;
		}
		if (ceetm_create_channel(chinfo))
			goto err_release;
		chinfo++;
	}
	/* register functions to return CEETM egress FQID */
	if (dpa_register_ceetm_get_egress_fq(ceetm_egressfq_hook, ceetm_get_dscp_fq)) {
		ceetm_err("%s::unable to register ceetmFq functions\n", __func__);
		goto err_release;
	}
	ceetm_callbacks_registered = true;
	ceetm_dbg("%s::registered ceetmFq functions\n", __func__);
	return CEETM_SUCCESS;

err_release:
	ceetm_release_channels();
	return CEETM_FAILURE;
}

int ceetm_reset_qos(struct tQM_context_ctl *qm_ctx)
{
	uint32_t ii;
	uint32_t jj;
	uint64_t rate;

	/* turn off port shaper */
	/* set limits very high, disable shaper */
	qm_ctx->shaper_info.token_cr.whole = CEETM_TOKEN_WHOLE_MAXVAL;
	qm_ctx->shaper_info.token_cr.fraction = CEETM_TOKEN_FRAC_MAXVAL;
	qm_ctx->shaper_info.token_er.whole = 0;
	qm_ctx->shaper_info.token_er.fraction = 0;
	qm_ctx->shaper_info.bsize = CEETM_DEFA_BSIZE;
	qm_ctx->shaper_info.enable = 0;
	if (qman_ceetm_tokenrate2bps(&qm_ctx->shaper_info.token_cr, &rate, 0)) {
		ceetm_err("%s::qman_ceetm_tokenrate2bps failed\n", __func__);
		return CEETM_FAILURE;
	}
	qm_ctx->shaper_info.rate = rate;
	ceetm_dbg("%s::turning port shaper off\n", __func__);
	if (ceetm_program_port_shaper(qm_ctx, &qm_ctx->shaper_info.token_cr,
		&qm_ctx->shaper_info.token_er, qm_ctx->shaper_info.bsize)) {
		ceetm_err("%s:ceetm_program_shaper failed \n", __func__);
		return CEETM_FAILURE;
	}
	for (ii = 0; ii < ceetm_channel_count(); ii++) {
		struct ceetm_chnl_info *qm_channel;
		struct qm_ceetm_channel *channel;
		struct classque_info *cqinfo;
		uint32_t priority;

		/* program all mapped channels */
		if (qm_ctx->chnl_map & BIT(ii)) {

			qm_channel = &qm_chnl_info[ii];
			channel = qm_channel->channel;
			/* disable channel shaper */
			qm_channel->wbfq_priority = CEETM_DEFA_WBFQ_PRIORITY;
			qm_channel->wbfq_chshaper = 0;
			qm_channel->shaper_info.token_cr.whole = CEETM_TOKEN_WHOLE_MAXVAL;
		        qm_channel->shaper_info.token_cr.fraction = CEETM_TOKEN_FRAC_MAXVAL;
			qm_channel->shaper_info.token_er = qm_channel->shaper_info.token_cr;
			qm_channel->shaper_info.bsize = CEETM_DEFA_BSIZE;
			qm_channel->shaper_info.rate = rate;
			qm_channel->shaper_info.enable = 0;
			priority = GET_CEETM_PRIORITY(qm_channel->wbfq_priority);
			ceetm_dbg("%s::cfg prio %d, ceetm prio %d\n", __func__,
				qm_channel->wbfq_priority, priority);
			if(qman_ceetm_channel_set_group(channel, 0, priority, priority)) {
				ceetm_err("%s::qman_ceetm_channel_set_group failed\n", __func__);
				return CEETM_FAILURE;
			}
			ceetm_dbg("%s::turning channel %d shaper off\n", __func__, ii); 
			if (ceetm_program_channel_shaper(qm_channel, &qm_channel->shaper_info.token_cr,
				&qm_channel->shaper_info.token_er, qm_channel->shaper_info.bsize)) {
				ceetm_err("%s:ceetm_program_shaper failed \n", __func__);
				return CEETM_FAILURE;
			}
			/* program default weights and depths on all class queues */
			cqinfo = &qm_channel->cq_info[0];
			for (jj = 0; jj < MAX_SCHEDULER_QUEUES; jj++) {
  				struct qm_ceetm_weight_code weight_code;

				if (!jj) {
					if (qman_ceetm_ratio2wbfs(DEFAULT_CQ_DEPTH, 1, &weight_code, 0)) {
						ceetm_err("%s::Failed to convert weight %d\n",
							__func__, cqinfo->weight);
						return CEETM_FAILURE;
					}
				}
				/* Parked: no curve -- a RED qdisc's own
				 * destroy arrives after the tree's, finds
				 * no qdisc, and so cannot take one off --
				 * and a frame of tail drop rather than the
				 * module-load default, since the port's
				 * classifier entries name these queues
				 * until they are retired or rebuilt, after
				 * the drain and after the port has stopped
				 * serving them (CEETM_PARKED_CQ_DEPTH).
				 * Recorded once the group took it, so the
				 * next tree on the channel reads what it
				 * holds (ceetm_class_queue_state()). */
				if (ceetm_park_class_queue(qm_channel, jj)) {
					ceetm_err("%s::cannot park chnl %d cq %d\n",
						  __func__, ii, jj);
					return CEETM_FAILURE;
				}
				if (jj >= NUM_PQS) {
					/* wbfq */
					/* reset weight */
					/* Set the Queue Weight */
					cqinfo->weight = DEFAULT_WBFQ_WEIGHT;
					ceetm_dbg("%s::resetting weight on classque %d\n", __func__, jj);
					if (qman_ceetm_set_queue_weight(cqinfo->cq, &weight_code)) {
						ceetm_err("%s::qman_ceetm_set_queue_weight failed\n", __func__);
						return CEETM_FAILURE;
					}
					/* turn off class que shapers */
					if (qman_ceetm_channel_set_group_cr_eligibility(channel, 0, 0)) {
						ceetm_err("%s::Failed to set group cr eligibility"
							"of cq %d chnl %d\n", __func__, jj, ii);			
						return CEETM_FAILURE;
					}
					if (qman_ceetm_channel_set_group_er_eligibility(channel, 0, 1)) {
						ceetm_err("%s::Failed to set group er eligibility" 
							"of cq %d chnl %d\n", __func__, jj, ii);			
						return CEETM_FAILURE;
					}
				} else {
					cqinfo->ch_shaper_enable = 0;
					/* priority que */
					/* Set CR eligibility */
					ceetm_dbg("%s::resetting CR eligibility on cq %d\n", __func__, jj);
					if (qman_ceetm_channel_set_cq_cr_eligibility(qm_channel->channel, jj, 0)) {
						ceetm_err("%s::Failed to set cr eligibility of cq %d\n", 
							__func__, jj);
						return CEETM_FAILURE;
					}
					ceetm_dbg("%s::resetting ER eligibility\n", __func__);
					/* Set ER eligibility */
					ceetm_dbg("%s::resetting ER eligibility on cq %d\n", __func__, jj);
					if (qman_ceetm_channel_set_cq_er_eligibility(qm_channel->channel, jj, 1)) {
						ceetm_err("%s::Failed to set er eligibility of cq %d\n", 
							__func__, jj);
						return CEETM_FAILURE;
					}
				}
				cqinfo++;
			}
		}		
	}
	return CEETM_SUCCESS;
}

/* How long the plain queues get to drain with the sub-portal out of CEETM
 * mode, and how often they are read meanwhile: the class queues wait that
 * long, under cdx_htb_mutex. At 10 Gbit/s a port frees its whole forwarding
 * share in under two milliseconds; a slower link frees what it can and the
 * rest goes on a later try, as for a port its link partner pauses, which
 * sends nothing however long it gets. */
#define CEETM_FLUSH_US		10000
#define CEETM_FLUSH_POLL_US	200

/* Send what the port's plain queues still hold after a tree switched it to
 * CEETM (A458). Called once nothing puts frames there any more: the port's
 * flowtable entries rebuilt against its class queues, and ceetm_en set before
 * the switch, with a synchronize_net() since, which the caller makes before it
 * takes cdx_htb_mutex, finishing any software sender that read it clear. QMan
 * serves those queues' dedicated channel only outside CEETM mode, so the
 * sub-portal is taken out of it until they are empty, or for CEETM_FLUSH_US
 * at most, and put back: the tree's class queues wait meanwhile, as they
 * waited for the switch, and its shapers send what tokens they gathered in
 * one burst after.
 *
 * Under cdx_htb_mutex: DCP_CFG is one register for every sub-portal of a
 * portal, written read-modify-write, and every runtime change of a
 * sub-portal's mode is made under it -- an HTB command's enable and teardown,
 * and this. Releasing an interface's LNI and sub-portal (ceetm_release_iface())
 * writes it under the control mutex alone, but only at unload and init
 * rollback, after cdx_htb_exit() has stopped the work that calls this.
 *
 * Returns the frames still there -- zero once the queues are empty, more when
 * the port could not send them, for the caller to try again later -- or a
 * negative errno when a queue cannot be read. *flushed is what left. */
long ceetm_flush_plain(struct tQM_context_ctl *qm_ctx, u64 *flushed)
{
	/* The port's own record, load-once like the port: read without the
	 * control mutex, which ranks above cdx_htb_mutex. */
	struct dpa_iface_info *iface = qm_ctx->iface_info;
	u64 before, frames, bytes;
	ktime_t deadline;
	long rc;

	*flushed = 0;
	if (!qm_ctx->qos_enabled || !qm_ctx->lni)
		return 0;
	if (!iface || !(iface->if_flags & IF_TYPE_ETHERNET))
		return -ENODEV;
	if (!cdx_port_plain_queued(&iface->eth_info, &before, &bytes))
		return -EIO;
	if (!before)
		return 0;
	qman_sp_disable_ceetm_mode(qm_ctx->lni->sp->dcp_idx, qm_ctx->lni->sp->idx);
	frames = before;
	rc = 0;
	deadline = ktime_add_us(ktime_get(), CEETM_FLUSH_US);
	while (frames && ktime_before(ktime_get(), deadline)) {
		usleep_range(CEETM_FLUSH_POLL_US, 2 * CEETM_FLUSH_POLL_US);
		if (!cdx_port_plain_queued(&iface->eth_info, &frames, &bytes)) {
			rc = -EIO;
			break;
		}
	}
	qman_sp_enable_ceetm_mode(qm_ctx->lni->sp->dcp_idx, qm_ctx->lni->sp->idx);
	if (rc)
		return rc;
	*flushed = before > frames ? before - frames : 0;
	return frames;
}

int ceetm_enable_or_disable_qos(struct tQM_context_ctl *qm_ctx, uint32_t oper)
{
	struct qm_ceetm_rate token;
	struct ceetm_chnl_info *chnl_ctx;
	uint32_t ii;

	/* if context was notconfigured fully return error */
	if (!qm_ctx->chnl_map)
		return QOS_ENERR_NOT_CONFIGURED;
	if (oper) {
		if (!qm_ctx->qos_enabled) {
			/* Every sender chooses the tree's class queues from
			 * here on -- the driver's transmit, cdx_get_txfqid()
			 * and the WireGuard fast path read the flag per frame
			 * -- before the sub-portal stops serving the plain
			 * queues, which ceetm_setup_lni() makes it do
			 * (qman_ceetm_sp_set_lni() turns its CEETM mode on): a
			 * frame sent meanwhile waits on its class queue for the
			 * switch, where on a plain queue it would wait for the
			 * tree to go (A458). What the plain queues hold
			 * already, and what a sender that read the flag just
			 * before puts there, is sent once the port's entries
			 * have been rebuilt (ceetm_flush_plain()). */
			dpa_enable_ceetm(qm_ctx->net_dev);

			/* initialize lni */
			if (ceetm_setup_lni(qm_ctx)) {
				ceetm_err("%s:ceetm_setup_lni failed \n", __func__);
				goto unwind;
			}

			/* configure all shapers as per configuration in the context */
			/* program lni, port shaper */
			if (ceetm_program_port_shaper(qm_ctx, &qm_ctx->shaper_info.token_cr,
						&qm_ctx->shaper_info.token_er,
						qm_ctx->shaper_info.bsize)) {
				ceetm_err("%s:ceetm_program_shaper failed \n", __func__);
				goto unwind;
			}
			/* Every channel the port holds, whichever of the SoC's
			 * it is. This walk used to stop at eight, the channels
			 * NXP's tree had, so a channel past them kept whatever
			 * shaper it was last left with. */
			for (ii = 0; ii < ceetm_channel_count(); ii++) {
				if (qm_ctx->chnl_map & BIT(ii)) {
					chnl_ctx = &qm_chnl_info[ii];
					/* Configure the channel shaper from the two
					 * rates the context holds. This used to pass
					 * a zero excess rate for a channel whose
					 * shaper was enabled, which left its class
					 * queues -- all excess-eligible by default --
					 * with nothing to transmit against. */
					if (ceetm_program_channel_shaper(chnl_ctx, &chnl_ctx->shaper_info.token_cr,
							&chnl_ctx->shaper_info.token_er,
							chnl_ctx->shaper_info.bsize)) {
						ceetm_err("%s:ceetm_program_shaper failed \n", __func__);
						goto unwind;
					}
				}
			}
			ceetm_dbg("%s::calling qman_sp_enable_ceetm_mode sp %p\n", __func__,
				qm_ctx->lni->sp);
			/* Set by qman_ceetm_sp_set_lni() already; said again as
			 * the mode this leaves the sub-portal in. */
			if (qman_sp_enable_ceetm_mode(qm_ctx->lni->sp->dcp_idx,
					qm_ctx->lni->sp->idx)) {
				ceetm_err("%s:qman_sp_enable_ceetm_mode failed \n", __func__);
				goto unwind;
			}
			qm_ctx->qos_enabled = 1;
			ceetm_dbg("%s::CEETM enabled on iface %s\n", __func__,
				qm_ctx->iface_info->name);
		} else {
			ceetm_dbg("%s::already enabled\n",__func__);
		}
	} else {
		if (qm_ctx->qos_enabled) {
			
			/* disable port shaper */
			token.whole = CEETM_TOKEN_WHOLE_MAXVAL;
			token.fraction = CEETM_TOKEN_FRAC_MAXVAL;
			if (ceetm_program_port_shaper(qm_ctx, &token, &token, CEETM_DEFA_BSIZE)) {
				ceetm_err("%s:ceetm_program_shaper failed \n", __func__);
				return QOS_ENERR_IO;
			}
			/* disable channel shapers */
			for (ii = 0; ii < ceetm_channel_count(); ii++) {
				if (qm_ctx->chnl_map & BIT(ii)) {
					chnl_ctx = &qm_chnl_info[ii];
					if (ceetm_program_channel_shaper(chnl_ctx, &token, &token, CEETM_DEFA_BSIZE)) {
						ceetm_err("%s:ceetm_program_shaper failed \n", __func__);
						return QOS_ENERR_IO;
					}
				}
			}
			/* Undo what ceetm_setup_lni() did on the way in. The SDK
			 * refuses to enable an LNI shaper that is already
			 * enabled, so leaving it on makes the next enable fail
			 * inside setup with the port half committed -- which is
			 * what a qdisc torn down and built again does. */
			if (qm_ctx->lni && qman_ceetm_lni_disable_shaper(qm_ctx->lni)) {
				ceetm_err("%s:qman_ceetm_lni_disable_shaper failed\n", __func__);
				return QOS_ENERR_IO;
			}
			qm_ctx->qos_enabled = 0;
		} else {
			ceetm_dbg("%s::already disabled\n",__func__);
		}
	}
	return CEETM_SUCCESS;

unwind:
	/* An enable that failed leaves the port as it found it, so the next
	 * attempt starts afresh: the senders back on the plain queues, the
	 * LNI's shaper off -- the SDK refuses to enable one already on -- and
	 * the sub-portal serving the plain queues' channel again. What a
	 * sender put on a class queue meanwhile waits there for the next
	 * attempt, or the tree's teardown drains it. This used to leave the
	 * mode on with ceetm_en clear, so the port sent nothing until its
	 * interface went, and every retry failed on the shaper. */
	dpa_disable_ceetm(qm_ctx->net_dev);
	synchronize_net();
	if (qm_ctx->lni && qman_ceetm_lni_is_shaper_enabled(qm_ctx->lni) &&
	    qman_ceetm_lni_disable_shaper(qm_ctx->lni))
		ceetm_err("%s:qman_ceetm_lni_disable_shaper failed\n", __func__);
	if (qm_ctx->sp)
		qman_sp_disable_ceetm_mode(qm_ctx->sp->dcp_idx, qm_ctx->sp->idx);
	return QOS_ENERR_IO;
}


/* Whether a drain of one of the channel's class queues failed, which keeps it
 * out of service for good: the queue retains its buffers and device
 * reference. */
static bool ceetm_chnl_failed(const struct ceetm_chnl_info *chnl_ctx)
{
	uint32_t ii;

	for (ii = 0; ii < NUM_CLASS_QUEUES; ii++)
		if (chnl_ctx->cq_info[ii].drain_failed)
			return true;
	return false;
}

int ceetm_assign_chnl(struct tQM_context_ctl *qm_ctx, uint32_t channel_num)
{
	uint32_t ii;
	struct ceetm_chnl_info *chnl_ctx;
	struct qm_ceetm_channel *channel;
	struct qm_ceetm_lni *lni;
	struct qm_mcc_ceetm_mapping_shaper_tcfc_config config_opts;

	if (channel_num >= ceetm_channel_count()) {
		ceetm_err("%s::invalid channel number %d\n", __func__,
			channel_num);
		return CEETM_FAILURE;
	}
	chnl_ctx = &qm_chnl_info[channel_num];
	if (ceetm_chnl_failed(chnl_ctx))
		return CEETM_FAILURE;
	if (chnl_ctx->qm_ctx) {
		ceetm_err("%s::channel number %d already assigned to iface %s\n",
			__func__, channel_num, qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}
	/* A channel a tree taken down gave back is another port's while that
	 * port's classifier entries may still send to it: mapped here, what
	 * they send would leave by this port (ceetm_stop_qos()). The port it
	 * came from may have it back at once -- what is sent to it then leaves
	 * by the port it was meant for. Refused quietly, as the claim tries
	 * the next channel. */
	if (chnl_ctx->quarantine && chnl_ctx->quarantine != qm_ctx)
		return CEETM_FAILURE;
	/* What a tree taken down left on the channel goes before the channel
	 * is mapped to a port again (ceetm_pop_leftovers()). A queue that
	 * cannot be emptied keeps the channel out of service, as a failed
	 * drain does. */
	for (ii = 0; ii < NUM_CLASS_QUEUES; ii++)
		if (chnl_ctx->cq_info[ii].cq &&
		    ceetm_pop_leftovers(&chnl_ctx->cq_info[ii])) {
			ceetm_err("%s::channel %d queue %d holds frames it cannot give up\n",
				  __func__, channel_num, ii);
			return CEETM_FAILURE;
		}
	channel = chnl_ctx->channel;
	lni = qm_ctx->lni;
	ceetm_dbg("%s::assigning channel %d(%d) to iface %s\n", __func__, 
			channel_num, chnl_ctx->idx, qm_ctx->iface_info->name);
	memset(&config_opts, 0, sizeof(struct qm_mcc_ceetm_mapping_shaper_tcfc_config));
	config_opts.cid = cpu_to_be16(CEETM_COMMAND_CHANNEL_MAPPING |
				channel->idx);
	config_opts.dcpid = lni->dcp_idx;
	config_opts.channel_mapping.map_lni_id = lni->idx;
	config_opts.channel_mapping.map_shaped = 1;
	if (qman_ceetm_configure_mapping_shaper_tcfc(&config_opts)) {
		ceetm_err("%s::Can't map channel %d for LNI on %s\n", __func__, 
			channel_num, qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}
	channel->dcp_idx = lni->dcp_idx;
	channel->lni_idx = lni->idx;
	list_add_tail(&channel->node, &lni->channels);
	chnl_ctx->qm_ctx = qm_ctx;
	chnl_ctx->quarantine = NULL;
	qm_ctx->chnl_map |= BIT(chnl_ctx->idx);
	ceetm_dbg("%s::lni %d, dcp %d, chnl_map %x\n", __func__, lni->idx, lni->dcp_idx, qm_ctx->chnl_map);
	/* if qos is enabled on port and channel shaper is on program values into shaper */

	for (ii = 0; ii < NUM_CLASS_QUEUES; ii++) {
		dev_hold(qm_ctx->net_dev);
		chnl_ctx->cq_info[ii].ceetmfq.net_dev = qm_ctx->net_dev;
	}
	return CEETM_SUCCESS;
}

/* The calls below are the hardware qdisc's half of this file. They return plain
 * negative error codes rather than CEETM_FAILURE, because the caller hands them
 * back to tc, which reports them to the operator. Nothing here claims an
 * object: every channel, class queue and logical FQ was built at module load,
 * and configuring one is all a qdisc ever needs.
 */

/* Bind whichever channel is free to this port, and say which one it was.
 * Channel allocation is this file's policy: lowest free index, skipping any
 * whose earlier drain failed, and any a tree on another port gave back while
 * that port's entries may still send to it -- ceetm_assign_chnl() refuses
 * those, and refusing is how a channel that may still hold or take frames
 * stays out of service.
 *
 * -ENOSPC when no channel is left. -EBUSY when the only ones left are held
 * that way for another port: those come free once its entries have been
 * retired or rebuilt, normally within moments, so the caller can say to try
 * again rather than that the SoC has run out. */
int ceetm_claim_channel(struct tQM_context_ctl *qm_ctx, uint32_t *channel_num)
{
	bool held = false;
	uint32_t ii;

	for (ii = 0; ii < ceetm_channel_count(); ii++) {
		struct ceetm_chnl_info *chnl_ctx = &qm_chnl_info[ii];

		if (chnl_ctx->qm_ctx || ceetm_chnl_failed(chnl_ctx))
			continue;
		if (chnl_ctx->quarantine && chnl_ctx->quarantine != qm_ctx) {
			held = true;
			continue;
		}
		if (ceetm_assign_chnl(qm_ctx, ii))
			continue;
		*channel_num = ii;
		return 0;
	}
	return held ? -EBUSY : -ENOSPC;
}

/* Who a channel is with, for a claim's refusal or a report of what is held:
 * the port it is mapped to and the port it is quarantined for
 * (ceetm_stop_qos()), each NULL for none, and whether a failed drain keeps it
 * out of service for good. -EINVAL past the channels there are.
 *
 * Read as the claim reads them. A claim, a tree's teardown and the end of a
 * quarantine are each made under the hardware qdisc's mutex, which the callers
 * of this hold; a port's context release clears both words under the control
 * mutex instead (ceetm_release_iface()), so a caller holding only the first
 * sees each one as it was or cleared -- never another port's. */
int ceetm_channel_holder(uint32_t channel_num, struct tQM_context_ctl **mapped,
			 struct tQM_context_ctl **quarantine, bool *failed)
{
	struct ceetm_chnl_info *chnl_ctx;

	if (channel_num >= ceetm_channel_count())
		return -EINVAL;
	chnl_ctx = &qm_chnl_info[channel_num];
	*mapped = READ_ONCE(chnl_ctx->qm_ctx);
	*quarantine = READ_ONCE(chnl_ctx->quarantine);
	*failed = ceetm_chnl_failed(chnl_ctx);
	return 0;
}

/* The frame queue a class queue on a channel sends through, by the indices
 * this file numbers them with. ceetm_get_egressfq() takes the conntrack mark's
 * numbering instead, where zero means "whichever channel this port owns"
 * rather than channel zero, so a caller that already knows the channel has to
 * say so by naming it one higher. */
struct qman_fq *ceetm_class_fq(struct tQM_context_ctl *qm_ctx, uint32_t channel,
			       uint32_t quenum)
{
	if (channel >= ceetm_channel_count())
		return NULL;
	return ceetm_get_egressfq(qm_ctx, channel + 1, quenum);
}

/* The WRED curve a tc RED qdisc describes, in the congestion group's own
 * encoding.
 *
 * RED names a minimum and a maximum queue depth and a maximum drop
 * probability: below the minimum nothing is dropped, at the maximum the
 * probability reaches its own, and in between it rises linearly. The CCG names
 * the same curve by its top and its gradient instead --
 *
 *   MaxTH = MA * 2^Mn	   the depth at which the probability reaches MaxP
 *   Slope = SA / 2^Sn	   how steeply it gets there
 *   MaxP  = 4 * (Pn + 1)  the probability at MaxTH
 *
 * -- so the minimum is implied at MaxTH - MaxP/Slope, and converting means
 * putting MaxTH at RED's maximum and choosing the slope that lands the implied
 * minimum on RED's minimum.
 *
 * What MaxP is a fraction of is the one thing the SDK headers state no units
 * for. Two hundred and fifty-sixths is the reading under which 4 * (Pn + 1)
 * spans exactly 1/64 to 1 across Pn's six bits, which is the only reading that
 * uses the field's whole range and reaches certainty. It is calibrated against
 * the rejected-frame counters on hardware rather than taken on faith; see
 * docs/flowtable/qos.md.
 */
#define CEETM_WRED_MAXP_UNITS	256u
/* The steepest slope the encoding holds: SA at the top of its seven bits, at
 * Sn 0. */
#define CEETM_WRED_SA_MAX	127u

/* The probability at MaxTH as the field holds it, in CEETM_WRED_MAXP_UNITS:
 * the asked-for one, a fraction of 2^32, within the field's range and rounded
 * down to the steps of four Pn counts in. */
static uint32_t ceetm_wred_maxp(uint32_t probability)
{
	uint32_t maxp = (uint32_t)(((uint64_t)probability * CEETM_WRED_MAXP_UNITS) >> 32);

	if (maxp < 4)
		maxp = 4;
	if (maxp > CEETM_WRED_MAXP_UNITS)
		maxp = CEETM_WRED_MAXP_UNITS;
	return maxp & ~3u;
}

/* The narrowest band, max minus min in frames, whose curve the encoding draws
 * with its implied minimum where it was asked for. The slope climbs to MaxP
 * across the band and is at most CEETM_WRED_SA_MAX per frame, so a band
 * narrower than MaxP / CEETM_WRED_SA_MAX frames is drawn gentler than asked,
 * its implied minimum below the asked one. Never under two frames, so a minimum
 * and a maximum rounded down from bytes stay apart. For a caller converting a
 * curve into frames, which has to widen a band this narrow before asking. */
uint32_t ceetm_wred_min_band(uint32_t probability)
{
	return max_t(uint32_t, 2,
		     DIV_ROUND_UP(ceetm_wred_maxp(probability), CEETM_WRED_SA_MAX));
}

/* MaxTH = MA * 2^Mn, with MA eight bits wide: exact up to 255. */
static void ceetm_wred_maxth(uint32_t frames, struct qm_cgr_wr_parm *parm)
{
	uint32_t e = 0;

	while (frames > 0xff && e < 0x1f) {
		frames >>= 1;
		e++;
	}
	parm->MA = frames > 0xff ? 0xff : frames;
	parm->Mn = e;
}

/* Slope = SA / 2^Sn, where SA has to land between 64 and 127 -- the encoding
 * keeps the gradient's precision by normalising it into the top half of a
 * seven-bit mantissa. */
static void ceetm_wred_slope(uint32_t maxp, uint32_t span,
			     struct qm_cgr_wr_parm *parm)
{
	uint64_t num = maxp;
	uint64_t sa;
	uint32_t sn = 0;

	if (!span)
		span = 1;
	/* Shift until SA would reach 64, bounded well before the shift could
	 * overflow: a span wide enough to still be short of it by then wants a
	 * gentler slope than this encoding has, and gets the gentlest. */
	while (sn < 40 && num < 64ull * span) {
		num <<= 1;
		sn++;
	}
	sa = div64_u64(num, span);
	if (sa < 64)
		sa = 64;
	if (sa > CEETM_WRED_SA_MAX)
		sa = CEETM_WRED_SA_MAX;
	parm->SA = sa;
	parm->Sn = sn;
}

/* Put a class queue's congestion group on a WRED curve, and its tail drop at
 * the queue limit the same qdisc names: min, max and limit are all frames.
 *
 * Frames, as every class queue's group counts, with a curve or without one.
 * A queued frame holds a buffer of the pool it arrived in until it is sent,
 * however short the frame, so a bound in bytes is no bound on buffers: a RED
 * limit of four megabytes held every buffer of the Ethernet pool with 64-byte
 * frames, and the ports missed what they received (A337). The caller converts
 * RED's byte thresholds into frames (cdx_htb.c). And one mode for every group,
 * so none is ever switched between the two: a group does not convert the count
 * it holds when its mode changes, and switched with frames queued it would go
 * on counting in the new unit what it had counted in the old.
 */
int ceetm_set_class_wred(uint32_t channel_num, uint32_t quenum, uint32_t min,
			 uint32_t max, uint32_t probability, uint32_t limit)
{
	struct qm_ceetm_ccg_params params;
	struct ceetm_chnl_info *chnl_ctx;
	struct qm_ceetm_ccg *ccg;
	uint32_t maxp, maxth;
	uint16_t mask;

	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES)
		return -EINVAL;
	if (!limit || !max || max <= min)
		return -EINVAL;
	chnl_ctx = &qm_chnl_info[channel_num];
	ccg = chnl_ctx->cq_info[quenum].ccg;
	if (!ccg)
		return -ENODEV;

	memset(&params, 0, sizeof(params));
	params.mode = 1;	/* frames */
	params.td_en = 1;
	params.td_mode = 1;
	qm_cgr_cs_thres_set64(&params.td_thres, limit, 0);

	/* Derive the slope from the probability the field holds rather than
	 * the one asked for. Pn steps in quarters of a 256th, so the curve's top
	 * is not quite what was asked for -- and a slope drawn to the asked-for
	 * top would put the curve's implied minimum somewhere else entirely. */
	maxp = ceetm_wred_maxp(probability);
	params.wr_parm_g.Pn = maxp / 4 - 1;
	ceetm_wred_maxth(max, &params.wr_parm_g);
	/* Draw the slope to the top the field actually holds rather than the one
	 * that was asked for. MaxTH rounds down to an eight-bit mantissa, and on
	 * a band that is narrow beside its own depth that rounding is most of the
	 * band -- a slope drawn to the requested top would then put the implied
	 * minimum well below the requested one. */
	maxth = (uint32_t)params.wr_parm_g.MA << params.wr_parm_g.Mn;
	ceetm_wred_slope(maxp, maxth > min ? maxth - min : 1, &params.wr_parm_g);
	/* One curve for every colour. A RED qdisc describes one; giving the
	 * colours separate curves is what GRED is for, and is not this. */
	params.wr_parm_y = params.wr_parm_g;
	params.wr_parm_r = params.wr_parm_g;
	params.wr_en_g = 1;
	params.wr_en_y = 1;
	params.wr_en_r = 1;

	/* What the group already holds is not written again. A tree's cap draws
	 * every RED leaf again whenever any of its shares moves (cdx_htb.c), and
	 * a write that would change nothing could still fail, and the leaf lose
	 * its curve for it. */
	if (chnl_ctx->cq_info[quenum].wred && chnl_ctx->cq_info[quenum].qdepth == limit &&
	    chnl_ctx->cq_info[quenum].wred_parm == params.wr_parm_g.word)
		return 0;

	mask = QM_CCGR_WE_MODE | QM_CCGR_WE_TD_EN | QM_CCGR_WE_TD_MODE |
	       QM_CCGR_WE_TD_THRES |
	       QM_CCGR_WE_WR_EN_G | QM_CCGR_WE_WR_EN_Y | QM_CCGR_WE_WR_EN_R |
	       QM_CCGR_WE_WR_PARM_G | QM_CCGR_WE_WR_PARM_Y | QM_CCGR_WE_WR_PARM_R;
	if (qman_ceetm_ccg_set(ccg, mask, &params))
		return -EIO;
	chnl_ctx->cq_info[quenum].qdepth = limit;
	chnl_ctx->cq_info[quenum].wred = true;
	chnl_ctx->cq_info[quenum].wred_parm = params.wr_parm_g.word;
	return 0;
}

/* Take the curve away again, back to the frame-counted tail drop a leaf class
 * has without a RED qdisc on it, at `depth' frames. */
int ceetm_clear_class_wred(uint32_t channel_num, uint32_t quenum, uint32_t depth)
{
	int rc;

	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES ||
	    !depth)
		return -EINVAL;
	rc = ceetm_cq_wred_off(&qm_chnl_info[channel_num].cq_info[quenum]);
	if (rc)
		return rc;
	if (ceetm_cfg_td_on_class_queue(&qm_chnl_info[channel_num], quenum, depth))
		return -EIO;
	return 0;
}

/* Move a class queue's tail drop to `depth' frames, and change nothing else:
 * a curve running there, the queue's weight and its eligibility all stay. For
 * a caller resizing queues against a budget of buffers (cdx_htb.c). Lowering
 * a depth evicts nothing -- a queue holding more refuses frames until it has
 * sent down to the new depth. Zero is refused: the group would take it as no
 * tail drop at all. */
int ceetm_set_class_depth(uint32_t channel_num, uint32_t quenum, uint32_t depth)
{
	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES ||
	    !depth)
		return -EINVAL;
	if (!qm_chnl_info[channel_num].cq_info[quenum].ccg)
		return -ENODEV;
	if (ceetm_cfg_td_on_class_queue(&qm_chnl_info[channel_num], quenum, depth))
		return -EIO;
	return 0;
}

/* What a class queue's congestion group was last given: its tail-drop depth
 * in frames, and whether a WRED curve runs on it. Each setter records it once
 * the group took the change, so it is what the hardware holds. For a caller
 * that shrinks some queues before it grows others, and so has to know which
 * way each one moves. */
int ceetm_class_queue_state(uint32_t channel_num, uint32_t quenum,
			    uint32_t *depth, bool *wred)
{
	struct classque_info *cqinfo;

	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES)
		return -EINVAL;
	cqinfo = &qm_chnl_info[channel_num].cq_info[quenum];
	if (!cqinfo->ccg)
		return -ENODEV;
	*depth = cqinfo->qdepth;
	*wred = cqinfo->wred;
	return 0;
}

/* The frames a class queue holds right now, as QMan counts them. Each class
 * queue has a congestion group of its own counting frames, so this is also
 * what that group compares with its tail drop.
 *
 * For a caller that bounds what the queues may hold rather than only what
 * they are configured to: lowering a tail drop evicts nothing, so a queue
 * that held more than its new depth keeps it until it sends it -- never, while
 * its port is paused or a strict-priority sibling takes every token -- and a
 * queue a class gives back keeps whatever was on it. Above the tail drop
 * the count can only fall, which is what makes one reading of it a bound from
 * then on. -ENODEV for a queue that was never built. */
int ceetm_class_queue_backlog(uint32_t channel_num, uint32_t quenum,
			      uint32_t *frames)
{
	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES)
		return -EINVAL;
	if (!qm_chnl_info[channel_num].cq_info[quenum].cq)
		return -ENODEV;
	if (ceetm_get_fqcount(&qm_chnl_info[channel_num].cq_info[quenum],
			      frames))
		return -EIO;
	return 0;
}

/* What a class queue actually dequeued, and what its congestion group
 * rejected. Read without QMAN_CEETM_FLAG_CLEAR_STATISTICS_COUNTER, so
 * repeated reads report totals rather than deltas -- these counters have one
 * owner in hardware, and CMD_QM_QUERY_QUEUE can clear them, which moves the
 * baseline underneath anyone else reading. */
int ceetm_class_counters(uint32_t channel_num, uint32_t quenum,
			 uint64_t *deq_frames, uint64_t *deq_bytes,
			 uint64_t *rej_frames)
{
	struct classque_info *cqinfo;
	uint64_t pkts, bytes;

	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES)
		return -EINVAL;
	cqinfo = &qm_chnl_info[channel_num].cq_info[quenum];
	if (!cqinfo->cq || !cqinfo->ccg)
		return -ENODEV;
	if (qman_ceetm_cq_get_dequeue_statistics(cqinfo->cq, 0, &pkts, &bytes))
		return -EIO;
	*deq_frames = pkts;
	*deq_bytes = bytes;
	if (qman_ceetm_ccg_get_reject_statistics(cqinfo->ccg, 0, &pkts, &bytes))
		return -EIO;
	*rej_frames = pkts;
	return 0;
}

/* A shaper rate in bits per second as a token rate, or -EINVAL for one the
 * token rate cannot hold.
 *
 * The token rate's whole part is eleven bits, some 16 Gbit/s at the default
 * update period, and the SDK's conversion narrows into it without a word:
 * 16.5 Gbit/s shaped a hundred times slower, and far past that its shifts
 * wrap. So the rate is held to the largest token rate first, taken a step
 * below the top so that the conversion's rounding to nearest cannot carry
 * past it. */
static int ceetm_bps2tokenrate(uint64_t bps, struct qm_ceetm_rate *token)
{
	struct qm_ceetm_rate most_rate = {
		.whole = CEETM_TOKEN_WHOLE_MAXVAL,
		.fraction = CEETM_TOKEN_FRAC_MAXVAL - 1,
	};
	uint64_t most;

	if (qman_ceetm_tokenrate2bps(&most_rate, &most, -1) || bps > most)
		return -EINVAL;
	return qman_ceetm_bps2tokenrate(bps, token, 0);
}

/* Program a channel's committed and excess rates, in bits per second.
 *
 * A zero committed rate means no shaping at all: both buckets go to the token
 * rate's maximum, which is how this file has always spelled "unshaped". A zero
 * excess rate with a committed one is a real zero — a channel that may not
 * exceed what it was committed. The two are separate because the buckets are
 * additive: what the channel can send approaches their sum.
 */
int ceetm_set_channel_rates(uint32_t channel_num, uint64_t cir_bps, uint64_t eir_bps)
{
	struct ceetm_chnl_info *chnl_ctx;
	struct shaper_info *shinfo;
	struct qm_ceetm_rate cr, er;
	uint64_t rate;

	if (channel_num >= ceetm_channel_count())
		return -EINVAL;
	chnl_ctx = &qm_chnl_info[channel_num];
	shinfo = &chnl_ctx->shaper_info;
	cr.whole = CEETM_TOKEN_WHOLE_MAXVAL;
	cr.fraction = CEETM_TOKEN_FRAC_MAXVAL;
	er = cr;
	if (cir_bps) {
		if (ceetm_bps2tokenrate(cir_bps, &cr)) {
			ceetm_err("%s::cannot shape channel %u at %llu bps\n",
				__func__, channel_num, cir_bps);
			return -EINVAL;
		}
		er.whole = 0;
		er.fraction = 0;
		if (eir_bps && ceetm_bps2tokenrate(eir_bps, &er)) {
			ceetm_err("%s::cannot cap channel %u at %llu bps\n",
				__func__, channel_num, eir_bps);
			return -EINVAL;
		}
	}
	if (qman_ceetm_tokenrate2bps(&cr, &rate, 0))
		rate = cir_bps;
	shinfo->token_cr = cr;
	shinfo->token_er = er;
	shinfo->bsize = CEETM_DEFA_BSIZE;
	shinfo->rate = rate;
	shinfo->enable = cir_bps ? 1 : 0;
	if (ceetm_program_channel_shaper(chnl_ctx, &cr, &er, shinfo->bsize))
		return -EIO;
	return 0;
}

/* Put a leaf class's frames on a class queue.
 *
 * A weight makes it one of the eight weighted queues, sharing what its
 * priority level is given; no weight makes it one of the eight strict-priority
 * queues, where its index alone decides who pre-empts whom. Either way it is
 * made eligible for both of its channel's token buckets, so it transmits
 * against the committed rate and then borrows from the excess one -- which is
 * what a class with a rate and a ceil is asking for.
 */
int ceetm_set_class_queue(uint32_t channel_num, uint32_t quenum, uint32_t weight,
			  uint32_t depth)
{
	struct qm_ceetm_weight_code weight_code;
	struct ceetm_chnl_info *chnl_ctx;
	struct classque_info *cqinfo;
	uint32_t ceetm_quenum;

	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES)
		return -EINVAL;
	if ((weight != 0) != (quenum >= NUM_PQS))
		return -EINVAL;
	chnl_ctx = &qm_chnl_info[channel_num];
	cqinfo = &chnl_ctx->cq_info[quenum];
	ceetm_quenum = cqinfo->ceetm_idx;
	/* A class queue starts on plain tail drop whoever had it before; a RED
	 * qdisc on the new class puts its own curve back afterwards. */
	if (ceetm_cq_wred_off(cqinfo))
		return -EIO;
	if (ceetm_cfg_td_on_class_queue(chnl_ctx, quenum, depth))
		return -EIO;
	if (weight) {
		if (qman_ceetm_ratio2wbfs(weight, 1, &weight_code, 0))
			return -ERANGE;
		if (qman_ceetm_set_queue_weight(cqinfo->cq, &weight_code))
			return -EIO;
		cqinfo->weight = weight;
		/* Eligibility is per group, not per queue, so this says the
		 * same thing every time another weighted class arrives. */
		if (qman_ceetm_channel_set_group_cr_eligibility(chnl_ctx->channel, 0, 1) ||
		    qman_ceetm_channel_set_group_er_eligibility(chnl_ctx->channel, 0, 1))
			return -EIO;
		return 0;
	}
	if (qman_ceetm_channel_set_cq_cr_eligibility(chnl_ctx->channel, ceetm_quenum, 1) ||
	    qman_ceetm_channel_set_cq_er_eligibility(chnl_ctx->channel, ceetm_quenum, 1))
		return -EIO;
	cqinfo->ch_shaper_enable = 1;
	return 0;
}

/* Return a class queue to the state ceetm_reset_qos() would leave it in: no
 * WRED curve, parked at a frame (CEETM_PARKED_CQ_DEPTH), and out of contention
 * for the channel's committed rate. Group eligibility is deliberately left
 * alone -- it belongs to all eight weighted queues, and the surviving ones
 * still want it.
 *
 * The curve matters because nothing else will take it off. A leaf deleted with
 * a RED qdisc on it is deleted before that qdisc is destroyed, and the destroy
 * then names a class that no longer exists. The depth matters because the
 * classifier entries installed for the class still send to the queue until
 * they are retired or rebuilt, and a caller that bounds what its queues may
 * hold charges this one that depth until then (cdx_htb.c): a frame, for as
 * long as the retirement takes. What it already holds stays: a lower tail
 * drop evicts nothing. */
int ceetm_reset_class_queue(uint32_t channel_num, uint32_t quenum)
{
	struct qm_ceetm_weight_code weight_code;
	struct ceetm_chnl_info *chnl_ctx;
	struct classque_info *cqinfo;
	int ret = 0;

	if (channel_num >= ceetm_channel_count() || quenum >= MAX_SCHEDULER_QUEUES)
		return -EINVAL;
	chnl_ctx = &qm_chnl_info[channel_num];
	cqinfo = &chnl_ctx->cq_info[quenum];
	ret = ceetm_park_class_queue(chnl_ctx, quenum);
	if (quenum >= NUM_PQS) {
		cqinfo->weight = DEFAULT_WBFQ_WEIGHT;
		if (qman_ceetm_ratio2wbfs(DEFAULT_WBFQ_WEIGHT, 1, &weight_code, 0) ||
		    qman_ceetm_set_queue_weight(cqinfo->cq, &weight_code))
			ret = -EIO;
		return ret;
	}
	if (qman_ceetm_channel_set_cq_cr_eligibility(chnl_ctx->channel, cqinfo->ceetm_idx, 0) ||
	    qman_ceetm_channel_set_cq_er_eligibility(chnl_ctx->channel, cqinfo->ceetm_idx, 1))
		ret = -EIO;
	cqinfo->ch_shaper_enable = 0;
	return ret;
}

/* ---- the DSCP map's lifetime ---------------------------------------------
 *
 * The microcode's copy of the map is one table with no port in it: an entry
 * carrying the DSCP bit reads whichever port's queues the table holds. So
 * handing the table from one port to another is only safe once no entry
 * installed while the first port held it is left in the classifier, and that
 * takes the flowtable's retirement -- which is why claiming, publishing,
 * unpublishing and releasing are four steps here rather than one switch. The
 * caller sequences them around retirement (cdx_dscp.c).
 */

/* Take the microcode's map for this port and give it an empty slow-path table,
 * unpublished: until ceetm_dscp_map_publish(), no new entry gets the DSCP bit
 * and the software path does not read the table. Fails while another port
 * holds the map. Holding the claim already is success. */
int ceetm_dscp_map_claim(struct tQM_context_ctl *qm_ctx)
{
#ifdef ENABLE_EGRESS_QOS
	struct qm_dscp_fq_map *map;

	if (qm_ctx->dscp_fq_claimed)
		return CEETM_SUCCESS;
	map = kzalloc(sizeof(*map), GFP_KERNEL);
	if (!map)
		return CEETM_FAILURE;
	if (enable_dscp_fqid_map(qm_ctx->port_info->portid)) {
		kfree(map);
		return CEETM_FAILURE;
	}
	qm_ctx->dscp_fq_claimed = map;
#endif
	return CEETM_SUCCESS;
}

/* New classifier entries on this port get the DSCP bit from here, and the
 * software Tx path reads the table. */
void ceetm_dscp_map_publish(struct tQM_context_ctl *qm_ctx)
{
	rcu_assign_pointer(qm_ctx->dscp_fq_map, qm_ctx->dscp_fq_claimed);
}

/* And no longer. Entries already carrying the bit still read the microcode's
 * table, which stays this port's until the release. */
void ceetm_dscp_map_unpublish(struct tQM_context_ctl *qm_ctx)
{
	RCU_INIT_POINTER(qm_ctx->dscp_fq_map, NULL);
}

/* Give the microcode's map back, cleared, for any port to claim, and free the
 * slow-path table once no transmit can still be reading it. Only after nothing
 * installed under the claim is left in the classifier. */
int ceetm_dscp_map_release(struct tQM_context_ctl *qm_ctx)
{
	int ret = CEETM_SUCCESS;
#ifdef ENABLE_EGRESS_QOS
	struct qm_dscp_fq_map *map = qm_ctx->dscp_fq_claimed;

	if (!map)
		return CEETM_SUCCESS;
	RCU_INIT_POINTER(qm_ctx->dscp_fq_map, NULL);
	if (disable_dscp_fqid_map(qm_ctx->port_info->portid)) {
		ceetm_err("failed to disable dscp fqid mapping for port %s\n",
			  qm_ctx->iface_info->name);
		ret = CEETM_FAILURE;
	}
	qm_ctx->dscp_fq_claimed = NULL;
	kfree_rcu(map, rcu);
#endif
	return ret;
}

/*
 * This function unmaps the dscp fq mapping in corresponding interface QM ctx
 * for slow path.  It does unmapping only for slow path case. On success returns
 * CEETM_SUCCESS otherwise CEETM_FAILURE.
*/
static int dscp_fq_unmap(struct tQM_context_ctl *qm_ctx, uint8_t dscp)
{
	if (!qm_ctx->dscp_fq_claimed)
	{
		ceetm_err("dscp to fq map is not enabled on this interface <%s>\n", qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}
	WRITE_ONCE(qm_ctx->dscp_fq_claimed->dscp_fq[dscp], NULL);

	return CEETM_SUCCESS;
}

/*
 * This function reset all the dscp fq mappings on that interface for fast path.
 * It does for fast path only. It returns always CEETM_SUCCESS.
*/
int reset_all_dscp_fq_map_ff(cdx_dscp_fqid_t *muram_dscp_fqid_map)
{
	int index;

	for (index = 0; index < MAX_DSCP; index++)
	{
		/* In this function not using functions related to copy content from muram to ddr*/
		/* Do the modifications on ddr memory and write back them to muram memory. */
		/* Basically these functions used to avoid issue with 16 bit instruction with muram memory address.*/
		/* But in this structure all variables are 32 bit, so it is not required. */
		muram_dscp_fqid_map->fqid[index] = 0;
	}

	return CEETM_SUCCESS;
}

/*
 * This function resets the specific dscp value fq mapping on corresponding interface.
 * this is for fastpath. It always returns CEETM_SUCCESS>
*/
int reset_dscp_fq_map_ff(cdx_dscp_fqid_t *muram_dscp_fqid_map, uint8_t dscp)
{
	/* In this function not using functions related to copy content from muram to ddr*/
	/* Do the modifications on ddr memory and write back them to muram memory. */
	/* Basically these functions used to avoid issue with 16 bit instruction with muram memory address.*/
	/* But in this structure all variables are 32 bit, so it is not required. */
	/* Resetting the dscp fqid */
	muram_dscp_fqid_map->fqid[dscp] = 0;

	return CEETM_SUCCESS;
}

/*
 * This function umap dscp fa mapping in fast path. *
 * It returns CEETM_SUCCESS in success case otherwise returns CEETM_FAILURE *
*/
static int dscp_fq_unmap_ff(struct tQM_context_ctl *qm_ctx, uint8_t dscp)
{
	cdx_dscp_fqid_t	*dscp_fqid_map;

	if ((dscp_fqid_map = get_dscp_fqid_map(qm_ctx->port_info->portid)) == NULL)
		return CEETM_FAILURE;

	if (reset_dscp_fq_map_ff(dscp_fqid_map, dscp))
		return CEETM_FAILURE;

	return CEETM_SUCCESS;
}

/*
 * This function umap dscp fa mapping in slow path. *
 * It returns CEETM_SUCCESS in success case otherwise returns CEETM_FAILURE *
*/
int ceetm_dscp_fq_unmap(struct tQM_context_ctl *qm_ctx, uint8_t dscp)
{
	if (dscp_fq_unmap(qm_ctx, dscp))
	{
		ceetm_err("dscp to fq unmap is failed on interface <%s>\n", qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}
	if (dscp_fq_unmap_ff(qm_ctx, dscp))
	{
		ceetm_err("%s::%d dscp to fq unmap is failed on interface <%s>\n", 
				__func__, __LINE__, qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}
	return CEETM_SUCCESS;
}

/*
 * This function add one dscp fq mapping in slow path. It returns CEETM_SUCCESS
 * in success case otherwise returns CEETM_FAILURE.
*/
static int add_dscp_fq_map(struct tQM_context_ctl *qm_ctx, uint8_t dscp, struct qman_fq *egress_fq)
{
	if (!qm_ctx->dscp_fq_claimed)
	{
		ceetm_err("dscp to fq map is not enabled on this interface <%s>\n", qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}
	WRITE_ONCE(qm_ctx->dscp_fq_claimed->dscp_fq[dscp], egress_fq);

	return CEETM_SUCCESS;
}

/*
 * This function add one dscp fq mapping in fast path. It returns CEETM_SUCCESS
 * in success case otherwise returns CEETM_FAILURE.
*/
static int add_dscp_fq_map_ff(struct tQM_context_ctl *qm_ctx, uint8_t dscp, uint32_t fqid)
{
	cdx_dscp_fqid_t	*dscp_fqid_map;

	if ((dscp_fqid_map = get_dscp_fqid_map(qm_ctx->port_info->portid)) == NULL)
		return CEETM_FAILURE;

	dscp_fqid_map->fqid[dscp] = cpu_to_be32(fqid);

	return CEETM_SUCCESS;
}

/*
 * This function finds the CEETM FQ using channel and classqueue corresponding interface. It maps *
 * the dscp fq in slow path and fast path.  It returns CEETM_SUCCESS in success case otherwise *
 *  returns CEETM_FAILURE. *
*/
int ceetm_dscp_fq_map(struct tQM_context_ctl *qm_ctx, uint8_t dscp, uint8_t channel_num, uint8_t clsqueue_num)
{
	struct qman_fq *egress_fq;
	uint32_t fqid;

		/* slow path get egress fq*/
	egress_fq = ceetm_get_egressfq(qm_ctx, channel_num, clsqueue_num);
	if (!egress_fq)
	{
		ceetm_err("Failed to find egress fq for channel %d and class queue %d on %s\n",
				channel_num, clsqueue_num, qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}

	if (add_dscp_fq_map(qm_ctx, dscp, egress_fq))
	{
		ceetm_err("Failed to add dscp %d fq %d map on %s\n",
				dscp, egress_fq->fqid, qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}

		/* fast path wants the same queue as a number */
	fqid = ceetm_egress_fqid(qm_ctx, channel_num, clsqueue_num);
	if (!fqid || add_dscp_fq_map_ff(qm_ctx, dscp, fqid))
	{
		ceetm_err("Failed to add dscp %d fq %x map on %s\n",
				dscp, fqid, qm_ctx->iface_info->name);
		if (dscp_fq_unmap(qm_ctx, dscp))
			ceetm_err("dscp to fq unmap is failed on interface <%s>\n", qm_ctx->iface_info->name);
		return CEETM_FAILURE;
	}

	return CEETM_SUCCESS;
}

/* Runs on the portal's own CPU. Interrupts off stop this CPU's producers (a
 * transmit, a forwarding softirq) while QMan consumes their enqueue ring;
 * then the ERNs pending for it are processed before the caller releases
 * their FQs. A worker rather than an IPI: the message ring also carries FQ
 * state changes and ERNs whose callbacks take spinlock_t (FQLOCK, the ERN
 * handlers' own), which a non-threaded hard interrupt must not take. */
static long ceetm_sync_portal(void *arg)
{
	unsigned long flags;
	long ret = 0;
	int ii;

	local_irq_save(flags);
	for (ii = 0; ii < 1000; ii++) {
		if (qman_eqcr_is_empty())
			break;
		udelay(1);
	}
	if (ii == 1000) {
		ceetm_err("QMan enqueue ring of CPU %d did not drain\n", smp_processor_id());
		ret = -ETIMEDOUT;
	}
	qman_drain_ern();
	local_irq_restore(flags);
	return ret;
}

static int ceetm_sync_portals(void)
{
	int cpu, ret = 0;

	/* Held across the walk, so no CPU goes offline between its check and
	 * its sync. */
	cpus_read_lock();
	for_each_cpu(cpu, qman_affine_cpus())
		if (cpu_online(cpu) && work_on_cpu(cpu, ceetm_sync_portal, NULL))
			ret = -ETIMEDOUT;
	cpus_read_unlock();
	return ret;
}

/* As many frames as a drain pops: all of them, until the queue reads empty. */
#define CEETM_DRAIN_ALL	UINT_MAX

/* Pop a class queue's frames and free them, until it reads empty or `limit'
 * of them have gone. */
static int ceetm_drain_queue(struct classque_info *cqinfo, unsigned int limit)
{
	unsigned long timeout = jiffies + msecs_to_jiffies(1000);
	struct qm_fd fd;
	int ret;

	/* A CQ pop transfers ownership to us; it does not generate a TX
	 * confirmation or return buffers to BMan. Keep the interface alive
	 * until every descriptor has been reclaimed, including the last one. */
	for (;;) {
		ret = qman_ceetm_cq_pop(cqinfo->cq, &fd);
		if (!ret) {
			cqinfo->drain_failed = false;
			return CEETM_SUCCESS;
		}
		if (ret == 1) {
			ceetm_release_fd(cqinfo->ceetmfq.net_dev, &fd);
			if (!--limit) {
				cqinfo->drain_failed = false;
				return CEETM_SUCCESS;
			}
		}
		if (time_after_eq(jiffies, timeout)) {
			cqinfo->drain_failed = true;
			return CEETM_FAILURE;
		}
		if (ret == 1)
			continue;
		if (ret != -EAGAIN)
			pr_warn_ratelimited("cdx: cannot pop CEETM FQ %u: %d\n",
					    cqinfo->ceetmfq.egress_fq.fqid, ret);
		usleep_range(1000, 2000);
	}
}

static int ceetm_drain_channel(struct ceetm_chnl_info *chinfo)
{
	uint32_t count;
	int jj;
	int ret = CEETM_SUCCESS;

	for (jj = 0; jj < MAX_SCHEDULER_QUEUES; jj++) {
		unsigned long timeout = jiffies + msecs_to_jiffies(1000);
		bool force_drain = false;

		if (!chinfo->cq_info[jj].cq)
			continue;
		/* Prefer normal transmission, then reclaim any stranded frames. */
		for (;;) {
			if (ceetm_get_fqcount(&chinfo->cq_info[jj], &count)) {
				ret = CEETM_FAILURE;
				force_drain = true;
				break;
			}
			if (!count)
				break;
			if (time_after_eq(jiffies, timeout)) {
				ceetm_err("channel %u queue %d did not drain\n", chinfo->idx, jj);
				ret = CEETM_FAILURE;
				force_drain = true;
				break;
			}
			usleep_range(1000, 2000);
		}
		if (force_drain &&
		    ceetm_drain_queue(&chinfo->cq_info[jj], CEETM_DRAIN_ALL))
			ret = CEETM_FAILURE;
	}
	return ret;
}

/* Pop and free the frames a class queue no port serves still holds.
 *
 * A tree taken down drains its queues and stops its port serving them, but the
 * classifier entries installed while it was live can go on sending to them
 * until they are retired or rebuilt. A flow's retirement starts with the first
 * class the teardown takes away and has normally finished by its end; a
 * multicast group's listener entries are rebuilt only after it, once a worker
 * holds RTNL or a drain gets to them, and a burst of churn can leave a
 * retirement unfinished. Parked (CEETM_PARKED_CQ_DEPTH),
 * each such queue keeps a frame of that: its channel stays mapped to the port
 * it left, which dequeues nothing from it until a tree there starts the
 * scheduler again. Mapped to another port, the frame would go out of that one,
 * to a neighbour it was not addressed to -- which the channel's quarantine
 * prevents while the entries can still send (ceetm_stop_qos()) -- and at
 * module unload the queue would be freed with it, and its buffer lost. So the
 * quarantine's end, a channel's next mapping and its release all pop it first
 * (ceetm_end_quarantine(), ceetm_assign_chnl(), ceetm_release_queue()).
 *
 * A frame the CPU sent cannot be among them: the port's transmit path stops
 * resolving its CEETM queues, and is waited out, before the drain
 * (ceetm_quiesce_port()). The frames are the hardware's, in buffers of a pool
 * dpa_fd_release() returns them to by pool id alone, with or without the
 * netdev the queue was last held for. At most as many as were counted before:
 * what the entries send meanwhile is not chased -- a stream refilling the
 * queue as fast as it is popped would otherwise hold this for the drain's whole
 * second and mark the queue failed. A count that cannot be read is a failure,
 * as is a pop that keeps failing (ceetm_drain_queue()). */
static int ceetm_pop_leftovers(struct classque_info *cqinfo)
{
	uint32_t count;

	if (ceetm_get_fqcount(cqinfo, &count))
		return CEETM_FAILURE;
	if (!count)
		return CEETM_SUCCESS;
	return ceetm_drain_queue(cqinfo, count);
}

/* Take a port's scheduling down and hand its channels back: stop software
 * senders resolving CEETM frame queues, let what is queued leave, widen the
 * shapers, and take each channel off the LNI's list. Reports which channels
 * were detached, so their interface references can be dropped once the readers
 * that might still hold one are known to be finished.
 *
 * A channel whose drain failed is still detached. It keeps its drain_failed
 * mark, and that is what stops ceetm_assign_chnl() handing it out again.
 *
 * With `quarantine', every channel detached is kept for this port until its
 * caller ends that (ceetm_stop_qos()): for a port whose classifier still runs,
 * whose entries can send to the queues after their drain. */
static int ceetm_quiesce_port(struct tQM_context_ctl *qm_ctx,
			      uint32_t *detached, bool quarantine)
{
	int ret = CEETM_SUCCESS;
	uint32_t ii;
	int jj;

	*detached = 0;
	if (qm_ctx->net_dev) {
		dpa_disable_ceetm(qm_ctx->net_dev);
		/* Finish TX readers before changing their context or queues. */
		synchronize_net();
		if (ceetm_sync_portals())
			ret = CEETM_FAILURE;
	}
	if (qm_ctx->qos_enabled && ceetm_enable_or_disable_qos(qm_ctx, 0))
		ret = CEETM_FAILURE;
	for (ii = 0; ii < ceetm_channel_count(); ii++) {
		struct ceetm_chnl_info *chinfo = &qm_chnl_info[ii];

		if (chinfo->qm_ctx != qm_ctx)
			continue;
		/* Every queue the channel had is given back with it, and is
		 * parked before the drain, as a queue a class gives back is
		 * (CEETM_PARKED_CQ_DEPTH): whatever still names it puts no
		 * more than a frame on it once the drain has finished, and
		 * the next tree on the channel finds it holding no more than
		 * that. Already so after ceetm_reset_qos(); not when the
		 * interface itself goes, which leaves the tree's own depths. */
		for (jj = 0; jj < MAX_SCHEDULER_QUEUES; jj++)
			if (chinfo->cq_info[jj].ccg &&
			    ceetm_park_class_queue(chinfo, jj))
				ret = CEETM_FAILURE;
		if (ceetm_drain_channel(chinfo))
			ret = CEETM_FAILURE;
		list_del_init(&chinfo->channel->node);
		if (quarantine)
			chinfo->quarantine = qm_ctx;
		chinfo->qm_ctx = NULL;
		*detached |= BIT(ii);
	}
	qm_ctx->chnl_map &= ~*detached;
	/* And take the sub-portal back out of CEETM mode, which is the other
	 * half of what enabling it did and was missing entirely.
	 *
	 * Without this the port is dead the moment its tree is removed, in a
	 * way that reads as healthy everywhere an operator would look:
	 * dpa_disable_ceetm() above has already put the transmit path back on
	 * the ordinary egress frame queues, and those live on the sub-portal's
	 * dedicated channel -- which QMan stops servicing while CEETM mode is
	 * set. qman_enqueue() succeeds, the driver counts the frame, tx_errors
	 * stays zero, the link stays up, and nothing reaches the wire. Only a
	 * reset clears it, because the sole other caller of the disable is
	 * interface removal.
	 *
	 * After the drain, never before it. ceetm_drain_channel() prefers
	 * normal transmission and polls the queues empty; clearing the bit
	 * first stops the scheduler feeding the port, so every teardown would
	 * burn the drain timeout per class queue and end in drain_failed,
	 * which blacklists the channel from any later claim.
	 *
	 * The claims themselves are deliberately kept, so the same port can be
	 * configured again without an interface event; only the mode goes.
	 * The SDK's own CEETM qdisc pairs these two calls in ceetm_destroy()
	 * for exactly this reason. */
	if (qm_ctx->sp && qman_sp_disable_ceetm_mode(qm_ctx->sp->dcp_idx,
						     qm_ctx->sp->idx)) {
		ceetm_err("%s::qman_sp_disable_ceetm_mode failed\n", __func__);
		ret = CEETM_FAILURE;
	}
	return ret;
}

static void ceetm_put_channel_devices(uint32_t detached)
{
	uint32_t ii;
	int jj;

	for (ii = 0; ii < ceetm_channel_count(); ii++) {
		if (!(detached & BIT(ii)))
			continue;
		for (jj = 0; jj < MAX_SCHEDULER_QUEUES; jj++) {
			struct classque_info *cqinfo = &qm_chnl_info[ii].cq_info[jj];

			if (!cqinfo->drain_failed && cqinfo->ceetmfq.net_dev) {
				dev_put(cqinfo->ceetmfq.net_dev);
				cqinfo->ceetmfq.net_dev = NULL;
			}
		}
	}
}

/* Stop scheduling on a port whose interface stays up: a qdisc being torn down
 * rather than a netdev going away. The LNI and sub-portal are left claimed, so
 * the same port can be configured again without an interface event, and every
 * class queue goes back to the defaults it had before any of this.
 *
 * The caller cannot act on a failure -- sch_htb discards the return value of
 * both its destroy commands -- so this reports what went wrong and keeps going
 * rather than stopping at the first error.
 *
 * The channels come back quarantined for this port. Its transmit path stops
 * at once, but whatever classifier entries still send to the class queues --
 * a multicast group's listener entries, rebuilt only after the teardown, or a
 * flow whose retirement, started when the tree's first class went, has not
 * finished -- would refill a parked frame a queue after the drain. Another
 * port claiming such a channel meanwhile would send those frames out of its
 * own link (A350); so no other port may have it until the caller has seen
 * that nothing sends to the queues any more and ended the quarantine
 * (ceetm_end_quarantine()). This port may take it back at once. */
int ceetm_stop_qos(struct tQM_context_ctl *qm_ctx)
{
	uint32_t detached;
	int ret = CEETM_SUCCESS;

	if (!qm_ctx->chnl_map && !qm_ctx->qos_enabled)
		return CEETM_SUCCESS;
	if (ceetm_reset_qos(qm_ctx))
		ret = CEETM_FAILURE;
	if (ceetm_quiesce_port(qm_ctx, &detached, true))
		ret = CEETM_FAILURE;
	if (qm_ctx->net_dev) {
		if (ceetm_sync_portals())
			ret = CEETM_FAILURE;
		synchronize_net();
	}
	ceetm_put_channel_devices(detached);
	return ret;
}

/* End the quarantine of every channel a tree on this port gave back
 * (ceetm_stop_qos()), for a caller that knows nothing sends to its queues any
 * more: the port's classifier entries have been retired or rebuilt since, or
 * classification has stopped. What they put on the queues meanwhile is popped
 * and freed first (ceetm_pop_leftovers()), and the channel is any port's to
 * claim. A queue whose drain failed is left to that: its channel stays out of
 * service by it, and a pop failing now marks the queue so too. Returns whether
 * every queue gave its frames up. */
int ceetm_end_quarantine(struct tQM_context_ctl *qm_ctx)
{
	int ret = CEETM_SUCCESS;
	uint32_t ii, jj;

	for (ii = 0; ii < ceetm_channel_count(); ii++) {
		struct ceetm_chnl_info *chinfo = &qm_chnl_info[ii];

		if (!qm_ctx || chinfo->quarantine != qm_ctx)
			continue;
		for (jj = 0; jj < MAX_SCHEDULER_QUEUES; jj++) {
			struct classque_info *cqinfo = &chinfo->cq_info[jj];

			if (cqinfo->cq && !cqinfo->drain_failed &&
			    ceetm_pop_leftovers(cqinfo))
				ret = CEETM_FAILURE;
		}
		chinfo->quarantine = NULL;
	}
	return ret;
}

int ceetm_release_iface(struct tQM_context_ctl *qm_ctx)
{
	int ret = CEETM_SUCCESS;
	uint32_t detached;

	if (ceetm_quiesce_port(qm_ctx, &detached, false))
		ret = CEETM_FAILURE;
	/* Classification has stopped by the time a port's context is released
	 * (dpa_release_interface()'s callers): nothing sends to the queues of
	 * the channels its trees gave back, and their quarantine ends with
	 * whatever they hold popped. */
	if (ceetm_end_quarantine(qm_ctx))
		ret = CEETM_FAILURE;
	if (qm_ctx->net_dev) {
		struct dpa_priv_s *priv = netdev_priv(qm_ctx->net_dev);

		if (ceetm_sync_portals())
			ret = CEETM_FAILURE;
		synchronize_net();
		priv->qm_ctx = NULL;
	}
	ceetm_put_channel_devices(detached);
	/* Held or not, published or not: the port is going, and its claim on
	 * the microcode's map goes with it. */
	if (ceetm_dscp_map_release(qm_ctx))
		ret = CEETM_FAILURE;
	if (ceetm_release_lni(qm_ctx->lni, qm_ctx->sp))
		ret = CEETM_FAILURE;
	memset(qm_ctx, 0, sizeof(*qm_ctx));
	return ret;
}

static int ceetm_release_queue(struct classque_info *cqinfo)
{
	int ret = CEETM_SUCCESS;

	/* Never hand an undrained CQ to the SDK's descriptor-discarding free:
	 * not one whose drain failed, nor one holding what a tree taken down
	 * left on it after its drain (ceetm_pop_leftovers()). Nothing sends to
	 * it any more -- this runs at module unload, once classification has
	 * stopped, or when loading failed -- so popping what it held empties
	 * it. A pop that keeps failing marks it failed, and the unload tries
	 * again (qm_quiesce()). */
	if (cqinfo->drain_failed) {
		if (ceetm_drain_queue(cqinfo, CEETM_DRAIN_ALL))
			return CEETM_FAILURE;
	} else if (cqinfo->cq && ceetm_pop_leftovers(cqinfo)) {
		return CEETM_FAILURE;
	}
	if (cqinfo->fq_created) {
		qman_destroy_fq(&cqinfo->ceetmfq.egress_fq, 0);
		cqinfo->fq_created = false;
	}
	if (cqinfo->lfq) {
		if (qman_ceetm_lfq_release(cqinfo->lfq))
			return CEETM_FAILURE;
		cqinfo->lfq = NULL;
	}
	if (cqinfo->cq) {
		if (qman_ceetm_cq_release(cqinfo->cq))
			return CEETM_FAILURE;
		cqinfo->cq = NULL;
	}
	if (cqinfo->ceetmfq.net_dev) {
		synchronize_net();
		dev_put(cqinfo->ceetmfq.net_dev);
		cqinfo->ceetmfq.net_dev = NULL;
	}
	if (cqinfo->ccg) {
		if (qman_ceetm_ccg_release(cqinfo->ccg))
			ret = CEETM_FAILURE;
		/* CCG release frees the object even on a hardware error. */
		cqinfo->ccg = NULL;
	}
	return ret;
}

static int ceetm_release_channels(void)
{
	int ii, jj;
	int ret = CEETM_SUCCESS;

	for (ii = (int)ceetm_channel_count() - 1; ii >= 0; ii--) {
		struct ceetm_chnl_info *chinfo = &qm_chnl_info[ii];

		if (!chinfo->channel)
			continue;
		for (jj = MAX_SCHEDULER_QUEUES - 1; jj >= 0; jj--) {
			if (ceetm_release_queue(&chinfo->cq_info[jj])) {
				ceetm_err("unable to release channel %d queue %d\n", ii, jj);
				ret = CEETM_FAILURE;
			}
		}
		if (qman_ceetm_channel_release(chinfo->channel)) {
			ceetm_err("unable to release channel %d\n", ii);
			ret = CEETM_FAILURE;
		} else {
			chinfo->channel = NULL;
		}
	}
	return ret;
}

#ifdef ENABLE_EGRESS_QOS
int ceetm_exit(void)
{
	int ii;
	int ret = CEETM_SUCCESS;

	for (ii = 0; ii < ARRAY_SIZE(gQMCtx); ii++) {
		if (gQMCtx[ii].net_dev)
			dpa_disable_ceetm(gQMCtx[ii].net_dev);
	}
	if (ceetm_callbacks_registered) {
		dpa_unregister_ceetm_get_egress_fq();
		ceetm_callbacks_registered = false;
	}
	for (ii = 0; ii < ARRAY_SIZE(gQMCtx); ii++) {
		if (ceetm_release_iface(&gQMCtx[ii]))
			ret = CEETM_FAILURE;
	}
	if (ceetm_release_channels())
		return CEETM_FAILURE;
	return ret;
}
#endif
