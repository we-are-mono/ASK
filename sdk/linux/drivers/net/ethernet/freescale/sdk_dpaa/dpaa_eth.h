/* Copyright 2008-2012 Freescale Semiconductor Inc.
 * Copyright 2019 NXP
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *     * Redistributions of source code must retain the above copyright
 *	 notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above copyright
 *	 notice, this list of conditions and the following disclaimer in the
 *	 documentation and/or other materials provided with the distribution.
 *     * Neither the name of Freescale Semiconductor nor the
 *	 names of its contributors may be used to endorse or promote products
 *	 derived from this software without specific prior written permission.
 *
 *
 * ALTERNATIVELY, this software may be distributed under the terms of the
 * GNU General Public License ("GPL") as published by the Free Software
 * Foundation, either version 2 of that License or (at your option) any
 * later version.
 *
 * THIS SOFTWARE IS PROVIDED BY Freescale Semiconductor ``AS IS'' AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL Freescale Semiconductor BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef __DPA_H
#define __DPA_H

#include <linux/netdevice.h>
#include <linux/workqueue.h>
#include <linux/if_vlan.h>	/* VLAN_HLEN */
#include <linux/fsl_qman.h>	/* struct qman_fq */

#include "fm_ext.h"
#include "fm_ehash.h"
#include "dpaa_eth_trace.h"

extern int dpa_rx_extra_headroom;
extern int dpa_max_frm;
extern int dpa_num_cpus;

#define dpa_get_rx_extra_headroom() dpa_rx_extra_headroom
#define dpa_get_max_frm() dpa_max_frm

#define dpa_get_max_mtu()	\
	(dpa_get_max_frm() - (VLAN_ETH_HLEN + ETH_FCS_LEN))

#define __hot

/* Simple enum of FQ types - used for array indexing */
enum port_type {RX, TX};

/* TODO: This structure should be renamed & moved to the FMD wrapper */
struct dpa_buffer_layout_s {
	uint16_t	priv_data_size;
	bool		parse_results;
	bool		time_stamp;
	bool		hash_results;
	uint8_t		manip_extra_space;
	uint16_t	data_align;
};

/* An assertion the SDK compiled in only for its debug builds, which nothing
 * builds: it checks nothing. */
static inline void DPA_BUG_ON(bool cond)
{
}

#define DPA_TX_PRIV_DATA_SIZE	16
#define DPA_PARSE_RESULTS_SIZE sizeof(fm_prs_result_t)
#define DPA_TIME_STAMP_SIZE 8
#define DPA_HASH_RESULTS_SIZE 8
#define DPA_RX_PRIV_DATA_SIZE   (DPA_TX_PRIV_DATA_SIZE + \
					dpa_get_rx_extra_headroom())

#define FM_FD_STAT_RX_ERRORS						\
	(FM_PORT_FRM_ERR_DMA | FM_PORT_FRM_ERR_PHYSICAL	| \
	 FM_PORT_FRM_ERR_SIZE | FM_PORT_FRM_ERR_CLS_DISCARD | \
	 FM_PORT_FRM_ERR_EXTRACTION | FM_PORT_FRM_ERR_NO_SCHEME	| \
	 FM_PORT_FRM_ERR_ILL_PLCR | FM_PORT_FRM_ERR_PRS_TIMEOUT	| \
	 FM_PORT_FRM_ERR_PRS_ILL_INSTRUCT | FM_PORT_FRM_ERR_PRS_HDR_ERR)

#define FM_FD_STAT_TX_ERRORS \
	(FM_PORT_FRM_ERR_UNSUPPORTED_FORMAT | \
	 FM_PORT_FRM_ERR_LENGTH | FM_PORT_FRM_ERR_DMA)

/* The raw buffer size must be cacheline aligned.
 * As 1518 byte packets are received in scatter gather buffers from DPAA,
 * and these buffers are used by WIFI which requires contiguous buffers,
 * the buffer size is increased from 2048 to 2176, to accommodate them in a
 * contiguous fd.
 */
#define DPA_BP_RAW_SIZE_STD	2176
#ifndef CONFIG_FSL_DPAA_ETH_JUMBO_FRAME
#define DPA_BP_RAW_SIZE		DPA_BP_RAW_SIZE_STD
#else
/* For jumbo frames, buffers large enough to hold a 9.6K frame, the FD's
 * maximum offset, the skb shared info and some room for further alignment.
 * With erratum A050385 a buffer must not cross a 4K boundary, so it stays
 * a standard one, in a page of its own (_dpa_bp_add_8_bufs()).
 */
#define DPA_MAX_FRM_SIZE	9600
#define DPA_BP_RAW_SIZE_JUMBO \
	((DPA_MAX_FRM_SIZE + DPA_MAX_FD_OFFSET + \
	  sizeof(struct skb_shared_info) + 128) & ~(SMP_CACHE_BYTES - 1))
#define DPA_BP_RAW_SIZE ((unlikely(fm_has_errata_a050385())) ? \
			 DPA_BP_RAW_SIZE_STD : DPA_BP_RAW_SIZE_JUMBO)
#endif

/* What FMan may write into a receive buffer of raw size @raw: all of it but
 * the cache line ahead, which holds the back-pointer to the skb built on the
 * buffer, and the skb's shared info behind. FMan-DMA requires 16-byte
 * alignment for Rx buffers, but SKB_DATA_ALIGN is even stronger
 * (SMP_CACHE_BYTES-aligned), so we just get away with that, via
 * SKB_WITH_OVERHEAD().
 */
#define DPA_BP_SIZE(raw)	(SKB_WITH_OVERHEAD(raw) - SMP_CACHE_BYTES)
/* We must ensure that skb_shinfo is always cacheline-aligned. */
#define DPA_SKB_SIZE(size)	((size) & ~(SMP_CACHE_BYTES - 1))
/* The raw size of a receive buffer FMan may write @size bytes of: what
 * build_skb() is given for it (_dpa_bp_add_8_bufs()).
 */
#define DPA_BP_RAW(size)	(SMP_CACHE_BYTES + DPA_SKB_SIZE(size) + \
				 SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))

/* The jumbo class's buffer size (dpa_priv_bp_probe()): the largest receive
 * buffer, which holds whole the largest frame a port takes. SEC's output pool
 * and the fragment pool take frames that large into one buffer, so they are
 * this size too. With erratum A050385, or without the jumbo layout, it is the
 * one class there is, of DPA_BP_RAW_SIZE_STD.
 */
#define dpa_bp_jumbo_size()	DPA_BP_SIZE(DPA_BP_RAW_SIZE)

/* Bytes FMan leaves unwritten at the end of every buffer it receives a frame
 * into, and reckons with as it picks the pool whose buffers hold the frame
 * (dpaa_eth_init_rx_port()): every received frame has that much tailroom,
 * whichever pool's buffer it is in. WireGuard's seal grows a frame where it
 * lies by its padding to 16 bytes and its 16-byte tag, 31 bytes at most. A
 * multiple of 16, as FMan takes it.
 */
#define DPA_BP_END_MARGIN	32

/* The largest frame of a port at the standard MTU: 1500 bytes of payload, the
 * Ethernet header, two VLAN tags and the FCS.
 */
#define DPA_STD_FRM_LEN		(ETH_DATA_LEN + ETH_HLEN + 2 * VLAN_HLEN + \
				 ETH_FCS_LEN)

/* The most receive pools a private port has (dpa_priv_bp_probe()). */
#define DPA_PRIV_BP_MAX		2

/* The standard class's buffer size (dpa_priv_bp_probe()): a frame of
 * DPA_STD_FRM_LEN behind a port's receive headroom @headroom and ahead of the
 * end margin, rounded up to what fills a page fragment cache's page evenly,
 * which the buffers are carved from (_dpa_bp_add_8_bufs()). The board's
 * 256-byte headroom gives 1,920 bytes: fourteen 2,304-byte buffers to the
 * 32 KiB page, an skb built over one charged 2,560 bytes.
 */
static inline size_t dpa_bp_std_size(unsigned int headroom)
{
	unsigned int raw = DPA_BP_RAW(ALIGN(headroom + DPA_STD_FRM_LEN +
					    DPA_BP_END_MARGIN,
					    SMP_CACHE_BYTES));

	raw = ALIGN_DOWN(PAGE_FRAG_CACHE_MAX_SIZE /
			 (PAGE_FRAG_CACHE_MAX_SIZE / raw), SMP_CACHE_BYTES);
	return DPA_BP_SIZE(raw);
}

/* Maximum size of a buffer for which recycling is allowed.
 * We need an upper limit such that forwarded skbs that get reallocated on Tx
 * aren't allowed to grow unboundedly. On the other hand, we need to make sure
 * that skbs allocated by us will not fail to be recycled due to their size.
 *
 * For a requested size, the kernel allocator provides the next power of two
 * sized block, which the stack will use as is, regardless of the actual size
 * it required; since we must accommodate at most 9.6K buffers (L2 maximum
 * supported frame size), set the recycling upper limit to 16K.
 */
#define DPA_RECYCLE_MAX_SIZE	16384

#define DPAA_ETH_FQ_DELTA	0x10000

#define DPAA_ETH_PCD_FQ_BASE(device_addr) \
	(((device_addr) & 0x1fffff) >> 6)

#define DPAA_ETH_PCD_FQ_HI_PRIO_BASE(device_addr) \
	(DPAA_ETH_FQ_DELTA + DPAA_ETH_PCD_FQ_BASE(device_addr))

/* Largest value that the FQD's OAL field can hold.
 * This is DPAA-1.x specific.
 * TODO: This rather belongs in fsl_qman.h
 */
#define FSL_QMAN_MAX_OAL	127

/* Maximum offset value for a contig or sg FD (represented on 9 bits) */
#define DPA_MAX_FD_OFFSET	((1 << 9) - 1)

/* Default alignment for start of data in an Rx FD */
#define DPA_FD_DATA_ALIGNMENT  16

/* Values for the L3R field of the FM Parse Results
 */
/* L3 Type field: First IP Present IPv4 */
#define FM_L3_PARSE_RESULT_IPV4	0x8000
/* L3 Type field: First IP Present IPv6 */
#define FM_L3_PARSE_RESULT_IPV6	0x4000

/* Values for the L4R field of the FM Parse Results
 * See $8.8.4.7.20 - L4 HXS - L4 Results from DPAA-Rev2 Reference Manual.
 */
/* L4 Type field: UDP */
#define FM_L4_PARSE_RESULT_UDP	0x40
/* L4 Type field: TCP */
#define FM_L4_PARSE_RESULT_TCP	0x20
/* FD status field indicating whether the FM Parser has attempted to validate
 * the L4 csum of the frame.
 * Note that having this bit set doesn't necessarily imply that the checksum
 * is valid. One would have to check the parse results to find that out.
 */
#define FM_FD_STAT_L4CV		0x00000004


#define FM_FD_STAT_ERR_PHYSICAL	FM_PORT_FRM_ERR_PHYSICAL

/* Check if the parsed frame was found to be a TCP segment.
 *
 * @parse_result_ptr must be of type (fm_prs_result_t *).
 */
#define fm_l4_frame_is_tcp(parse_result_ptr) \
	((parse_result_ptr)->l4r & FM_L4_PARSE_RESULT_TCP)

/* Number of Tx queues to FMan that carry ordinary, unclassified traffic.
 *
 * These are the queues the CPU sends through: locally generated traffic, flows
 * that were never offloaded, and the punt path. A hardware-offloaded flow
 * never reaches one, so this count says nothing about offload capacity.
 *
 * It was NR_CPUS, which is a distribution's build-time ceiling rather than a
 * property of the board: the same driver offered 16 queues under one kernel
 * configuration and 64 under another, and sized egress_fqs[] and conf_fqs[] to
 * match. A hardware qdisc allocates its leaf classes out of the queues above
 * this count, so a budget that moves with someone else's Kconfig cannot be
 * part of an interface contract.
 *
 * Sixteen is chosen because it is what the more constrained of those two
 * configurations already ran, which makes this a fixed number rather than a
 * new one. It stays a power of two because the Tx paths index conf_fqs[] with
 * & (DPAA_ETH_TX_QUEUES - 1). Queues are picked by flow hash rather than by
 * CPU -- this driver installs no XPS maps -- so the count trades qdisc
 * contention between concurrent software senders against the frame queues each
 * one costs, and is not bounded by the core count in either direction.
 */
#define DPAA_ETH_TX_QUEUES	16

/* Headroom above the direct queues, one slot per leaf class a hardware qdisc
 * can hold on this port, reserved so it can hand sch_htb a real and
 * exclusively owned netdev_queue index for each. Nothing allocates an egress
 * FQ for these: a leaf's frames leave through a CEETM logical FQ that the
 * scheduler owns, not through egress_fqs[].
 *
 * A tree's leaves spread over its CEETM channels, one for each class under
 * its root, so the count is not one channel's sixteen class queues: sixty-four
 * is a leaf on each of a CEETM instance's thirty-two channels twice over. Each
 * slot is a netdev queue, which the stack's default root qdisc also gives a
 * child qdisc of its own until a hardware qdisc takes the port. And each
 * slot's ethtool counters are named by its index, which a hundred would not
 * fit (dpa_get_strings()).
 */
#define DPAA_ETH_CEETM_LEAF_QUEUES	64
#define DPAA_ETH_TX_QUEUES_MAX	(DPAA_ETH_TX_QUEUES + DPAA_ETH_CEETM_LEAF_QUEUES)

#define DPAA_ETH_RX_QUEUES	128
#define DPAA_IP_VERSION_4  4

/* Convenience macros for storing/retrieving the skb back-pointers. They must
 * accommodate both recycling and confirmation paths - i.e. cases when the buf
 * was allocated by ourselves, respectively by the stack. In the former case,
 * we could store the skb at negative offset; in the latter case, we can't,
 * so we'll use 0 as offset.
 *
 * NB: @off is an offset from a (struct sk_buff **) pointer!
 */
#define DPA_WRITE_SKB_PTR(skb, skbh, addr, off) \
{ \
	skbh = (struct sk_buff **)addr; \
	*(skbh + (off)) = skb; \
}
#define DPA_READ_SKB_PTR(skb, skbh, addr, off) \
{ \
	skbh = (struct sk_buff **)addr; \
	skb = *(skbh + (off)); \
}

#ifdef CONFIG_PM
/* Magic Packet wakeup */
#define DPAA_WOL_MAGIC		0x00000001
#endif

/* More detailed FQ types - used for fine-grained WQ assignments */
enum dpa_fq_type {
	FQ_TYPE_RX_DEFAULT = 1, /* Rx Default FQs */
	FQ_TYPE_RX_ERROR,       /* Rx Error FQs */
	FQ_TYPE_RX_PCD,         /* User-defined PCDs */
	FQ_TYPE_TX,             /* "Real" Tx FQs */
	FQ_TYPE_TX_CONFIRM,     /* Tx default Conf FQ (actually an Rx FQ) */
	FQ_TYPE_TX_CONF_MQ,     /* Tx conf FQs (one for each Tx FQ) */
	FQ_TYPE_TX_ERROR,       /* Tx Error FQs (these are actually Rx FQs) */
	FQ_TYPE_RX_PCD_HI_PRIO, /* User-defined high-priority PCDs */
};

struct dpa_fq {
	struct qman_fq		 fq_base;
	struct list_head	 list;
	struct net_device	*net_dev;
	bool			 init;
	uint32_t fqid;
	uint32_t flags;
	uint16_t channel;
	uint8_t wq;
	enum dpa_fq_type fq_type;
};

struct dpa_fq_cbs_t {
	struct qman_fq rx_defq;
	struct qman_fq tx_defq;
	struct qman_fq rx_errq;
	struct qman_fq tx_errq;
	struct qman_fq egress_ern;
};

struct fqid_cell {
	uint32_t start;
	uint32_t count;
};

struct dpa_bp {
	struct bman_pool		*pool;
	uint8_t				bpid;
	struct device			*dev;
	union {
		/* The buffer pools used for the private ports are initialized
		 * with target_count buffers for each CPU; at runtime the
		 * number of buffers per CPU is constantly brought back to this
		 * level
		 */
		int target_count;
		/* The configured value for the number of buffers in the pool,
		 * used for shared port buffer pools
		 */
		int config_count;
	};
	size_t				size;
	bool				seed_pool;
	/* physical address of the contiguous memory used by the pool to store
	 * the buffers
	 */
	dma_addr_t			paddr;
	/* virtual address of the contiguous memory used by the pool to store
	 * the buffers
	 */
	void __iomem			*vaddr;
	atomic_t refs;
	/* some bpools need to be emptied before freeing; this cb is used
	 * for freeing of individual buffers taken from the pool
	 */
	void (*free_buf_cb)(void *addr);
	/* A private port's receive pool: what each CPU seeded it with and has
	 * not taken out since (dpaa_eth_refill_bpools()), counted once for
	 * every private port, as they all receive into the same pools. NULL
	 * for any other pool.
	 */
	int __percpu			*percpu_count;
	/* A private port's receive pool: the frames each CPU received into a
	 * larger pool than this one, which they fit (dpa_rx_spill()). FMan
	 * takes a frame into a larger pool when this one has no buffer, so
	 * the pool watch reads them as this pool's dry signal. NULL for any
	 * other pool.
	 */
	unsigned long __percpu		*percpu_spill;
};

struct dpa_rx_errors {
	u64 dme;		/* DMA Error */
	u64 fpe;		/* Frame Physical Error */
	u64 fse;		/* Frame Size Error */
	u64 phe;		/* Header Error */
	u64 cse;		/* Checksum Validation Error */
};

/* Counters for QMan ERN frames - one counter per rejection code */
struct dpa_ern_cnt {
	u64 cg_tdrop;		/* Congestion group taildrop */
	u64 wred;		/* WRED congestion */
	u64 err_cond;		/* Error condition */
	u64 early_window;	/* Order restoration, frame too early */
	u64 late_window;	/* Order restoration, frame too late */
	u64 fq_tdrop;		/* FQ taildrop */
	u64 fq_retired;		/* FQ is retired */
	u64 orp_zero;		/* ORP disabled */
};

struct dpa_napi_portal {
	struct napi_struct napi;
	struct qman_portal *p;
};

struct dpa_percpu_priv_s {
	struct net_device *net_dev;
	struct dpa_napi_portal np;
	u64 in_interrupt;
	u64 tx_returned;
	u64 tx_confirm;
	/* fragmented (non-linear) skbuffs received from the stack */
	u64 tx_frag_skbuffs;
	/* number of S/G frames received */
	u64 rx_sg;
#if defined(CONFIG_INET_IPSEC_OFFLOAD) && defined(CONFIG_CPE_FAST_PATH)
	u64 tx_caam_enc;
	u64 tx_caam_dec;
#endif
	struct rtnl_link_stats64 stats;
	struct dpa_rx_errors rx_errors;
	struct dpa_ern_cnt ern_cnt;
};


struct dpa_priv_s {
	struct dpa_percpu_priv_s	__percpu *percpu_priv;
	/* The port's receive pools, bp_count of them, in ascending order of
	 * buffer size, as FMan is given them; a private port's are the ones
	 * every private port shares (dpa_priv_bp_probe()).
	 */
	struct dpa_bp *dpa_bp;
	/* Store here the needed Tx headroom for convenience and speed
	 * (even though it can be computed based on the fields of buf_layout)
	 */
	uint16_t tx_headroom;
	struct net_device *net_dev;
	struct mac_device	*mac_dev;
	struct qman_fq		*egress_fqs[DPAA_ETH_TX_QUEUES];
	struct qman_fq		*conf_fqs[DPAA_ETH_TX_QUEUES];

	size_t bp_count;

	uint16_t		 channel;	/* "fsl,qman-channel-id" */
	struct list_head	 dpa_fq_list;


	uint32_t		 msg_enable;	/* net_device message level */
#ifdef CONFIG_FSL_DPAA_1588
	struct dpa_ptp_tsu	 *tsu;
#endif

	struct {
		/**
		 * All egress queues to a given net device belong to one
		 * (and the same) congestion group.
		 */
		struct qman_cgr cgr;
		/* If congested, when it began. Used for performance stats. */
		u32 congestion_start_jiffies;
		/* Number of jiffies the Tx port was congested. */
		u32 congested_jiffies;
		/**
		 * Counter for the number of times the CGR
		 * entered congestion state
		 */
		u32 cgr_congested_count;
	} cgr_data;
	/* Use a per-port CGR for ingress traffic. */
	bool use_ingress_cgr;
	struct qman_cgr ingress_cgr;
	struct qman_cgr ingress_cgr_hi_prio;

#ifdef CONFIG_FSL_DPAA_TS
	bool ts_tx_en; /* Tx timestamping enabled */
	bool ts_rx_en; /* Rx timestamping enabled */
#endif /* CONFIG_FSL_DPAA_TS */

	struct dpa_buffer_layout_s *buf_layout;
	uint16_t rx_headroom;
	char if_type[30];

	void *peer;
#ifdef CONFIG_PM
	u32 wol;
#endif
#ifdef CONFIG_CPE_FAST_PATH
	bool ceetm_en; /* CEETM QoS enabled */
	void *qm_ctx;  /* CEETM context */
#endif
	void *ifinfo;
	/* The receive pool's watch (dpaa_eth_pool.c), private ports only:
	 * the port on its list, and the port's out-of-buffer discard count
	 * as last read. Under dpa_pool_lock. */
	struct list_head pool_watch;
	u32 pool_discards;

	/* Fixed-rate SFP port, from a successful open to ndo_stop. */
	struct delayed_work sfp_work;
	struct device_node *sfp_socket, *sfp_mdio;
	struct device *sfp_mac;
	int sfp_addr;
	int sfp_read_error, sfp_carrier_error;
	u64 sfp_binding;
	bool sfp_c45, sfp_up, sfp_down_pending;
};

struct fm_port_fqs {
	struct dpa_fq *tx_defq;
	struct dpa_fq *tx_errq;
	struct dpa_fq *rx_defq;
	struct dpa_fq *rx_errq;
};

/* The receive pool of @priv's that BMan pool @bpid is, or NULL: for a frame
 * the port received, its own pool, the smallest whose buffers hold it, which
 * FMan took its buffer from.
 */
static inline struct dpa_bp *dpa_priv_bp(const struct dpa_priv_s *priv,
					 u8 bpid)
{
	size_t i;

	for (i = 0; i < priv->bp_count; i++)
		if (priv->dpa_bp[i].bpid == bpid)
			return &priv->dpa_bp[i];
	return NULL;
}

/* The count a buffer of @dpa_bp's moves as this CPU takes it out of the pool
 * or puts it back: the pool's own per-CPU count, which every private port's
 * receive pool keeps, or for any other pool the caller's @balance.
 */
static inline int *dpa_bp_count(const struct dpa_bp *dpa_bp, int *balance)
{
	return dpa_bp->percpu_count ? raw_cpu_ptr(dpa_bp->percpu_count) :
				      balance;
}

int dpaa_eth_refill_bpools(struct dpa_bp *dpa_bp, int *count_ptr, int threshold);
int dpaa_eth_reseed_bpool(struct dpa_bp *dpa_bp, int count);
void dpa_pool_watch_add(struct dpa_priv_s *priv);
void dpa_pool_watch_del(struct dpa_priv_s *priv);
void dpa_pool_watch_stop(void);
void dpa_pool_watch_stats(const struct dpa_bp *bp, u64 *episodes,
			  u64 *reseeded);
u64 dpa_pool_spilled(const struct dpa_bp *bp);
void __hot _dpa_rx(struct net_device *net_dev,
		struct qman_portal *portal,
		const struct dpa_priv_s *priv,
		struct dpa_percpu_priv_s *percpu_priv,
		struct dpa_bp *dpa_bp,
		const struct qm_fd *fd,
		u32 fqid,
		int *count_ptr,
		struct qman_poll_ctx *ctx);
int __hot dpa_tx(struct sk_buff *skb, struct net_device *net_dev);
int __hot dpa_tx_extended(struct sk_buff *skb, struct net_device *net_dev,
		struct qman_fq *egress_fq, struct qman_fq *conf_fq);
struct sk_buff *_dpa_cleanup_tx_fd(const struct dpa_priv_s *priv,
				   const struct qm_fd *fd);
void __hot _dpa_process_parse_results(const fm_prs_result_t *parse_results,
				      const struct qm_fd *fd,
				      struct sk_buff *skb, bool *use_gro,
				      bool dcl4c_valid);
#ifndef CONFIG_FSL_DPAA_TS
bool dpa_skb_is_recyclable(struct sk_buff *skb);
bool dpa_buf_is_recyclable(struct sk_buff *skb,
			   uint32_t min_size,
			   uint16_t min_offset,
			   unsigned char **new_buf_start);
#endif
int __hot skb_to_contig_fd(struct dpa_priv_s *priv,
			   struct sk_buff *skb, struct qm_fd *fd,
			   int *offset);
int __hot skb_to_sg_fd(struct dpa_priv_s *priv,
		       struct sk_buff *skb, struct qm_fd *fd);
int __cold __attribute__((nonnull))
	_dpa_fq_free(struct device *dev, struct qman_fq *fq);

/* Turn on HW checksum computation for this outgoing frame.
 * If the current protocol is not something we support in this regard
 * (or if the stack has already computed the SW checksum), we do nothing.
 *
 * Returns 0 if all goes well (or HW csum doesn't apply), and a negative value
 * otherwise.
 *
 * Note that this function may modify the fd->cmd field and the skb data buffer
 * (the Parse Results area).
 */
int dpa_enable_tx_csum(struct dpa_priv_s *priv,
	struct sk_buff *skb, struct qm_fd *fd, char *parse_results);

static inline int dpaa_eth_napi_schedule(struct dpa_percpu_priv_s *percpu_priv,
					 struct qman_portal *portal,
					 bool sched_napi)
{
	if (sched_napi) {
		/* Disable QMan IRQ and invoke NAPI */
		qman_p_irqsource_remove(portal, QM_PIRQ_DQRI);

		percpu_priv->np.p = portal;
		napi_schedule(&percpu_priv->np.napi);
		percpu_priv->in_interrupt++;
		return 1;
	}
	return 0;
}

static inline ssize_t __must_check __attribute__((nonnull))
dpa_fd_length(const struct qm_fd *fd)
{
	return fd->length20;
}

static inline ssize_t __must_check __attribute__((nonnull))
dpa_fd_offset(const struct qm_fd *fd)
{
	return fd->offset;
}

/* FMan takes a frame into the smallest of the port's pools whose buffers hold
 * it whole, its start margin, the frame and the end margin, and into a larger
 * one when that pool has no buffer: it neither discards the frame nor says
 * so, and the CPU, refilling a pool only as it takes the pool's buffers, would
 * never put the smaller pool's back. A contiguous frame of @dpa_bp, a pool of
 * @priv's, that the smallest pool holding it is not, is counted on that pool
 * (percpu_spill), whose dry signal the pool watch reads it as. Every receive
 * of a frame from a port's pools counts it once, as it takes the frame from
 * its queue: the port's own (priv_rx_default_dqrr()), WireGuard's steer
 * queues and the Wi-Fi forwarder's (cdx). Where the frame ends in its buffer,
 * offset and length, is where FMan wrote it, a header taken off or put on at
 * the front since leaving the end in place. Scatter/gather frames are larger
 * than every pool; a copied frame landed where it did all the same.
 */
static inline void dpa_rx_spill(const struct dpa_priv_s *priv,
				const struct dpa_bp *dpa_bp,
				const struct qm_fd *fd)
{
	size_t need = dpa_fd_offset(fd) + dpa_fd_length(fd) + DPA_BP_END_MARGIN;
	const struct dpa_bp *bp;

	if (fd->format != qm_fd_contig)
		return;
	for (bp = priv->dpa_bp; bp < dpa_bp; bp++) {
		if (bp->size < need)
			continue;
		if (likely(bp->percpu_spill))
			this_cpu_inc(*bp->percpu_spill);
		return;
	}
}

static inline uint16_t dpa_get_headroom(struct dpa_buffer_layout_s *bl)
{
	uint16_t headroom;
	/* The frame headroom must accommodate:
	 * - the driver private data area
	 * - parse results, hash results, timestamp if selected
	 * - manip extra space
	 * If either hash results or time stamp are selected, both will
	 * be copied to/from the frame headroom, as TS is located between PR and
	 * HR in the IC and IC copy size has a granularity of 16bytes
	 * (see description of FMBM_RICP and FMBM_TICP registers in DPAARM)
	 *
	 * Also make sure the headroom is a multiple of data_align bytes
	 */
	headroom = (uint16_t)(bl->priv_data_size +
		   (bl->parse_results ? DPA_PARSE_RESULTS_SIZE : 0) +
		   (bl->hash_results || bl->time_stamp ?
		    DPA_TIME_STAMP_SIZE + DPA_HASH_RESULTS_SIZE : 0) +
		   bl->manip_extra_space);

	return bl->data_align ? ALIGN(headroom, bl->data_align) : headroom;
}

int fm_mac_dump_regs(struct mac_device *h_dev, char *buf, int n);
int fm_mac_dump_rx_stats(struct mac_device *h_dev, char *buf, int n);
int fm_mac_dump_tx_stats(struct mac_device *h_dev, char *buf, int n);

void dpaa_eth_sysfs_remove(struct device *dev);
void dpaa_eth_sysfs_init(struct device *dev);
int dpaa_eth_poll(struct napi_struct *napi, int budget);

void dpa_private_napi_del(struct net_device *net_dev);

/* Equivalent to a memset(0), but works faster */
static inline void clear_fd(struct qm_fd *fd)
{
	fd->opaque_addr = 0;
	fd->opaque = 0;
	fd->cmd = 0;
}

static inline int _dpa_tx_fq_to_id(const struct dpa_priv_s *priv,
		struct qman_fq *tx_fq)
{
	int i;

	for (i = 0; i < DPAA_ETH_TX_QUEUES; i++)
		if (priv->egress_fqs[i] == tx_fq)
			return i;

	return -EINVAL;
}

static inline int __hot dpa_xmit(struct dpa_priv_s *priv,
			struct rtnl_link_stats64 *percpu_stats,
			struct qm_fd *fd, struct qman_fq *egress_fq,
			struct qman_fq *conf_fq)
{
	int err, i;

	if (fd->bpid == 0xff)
		fd->cmd |= qman_fq_fqid(conf_fq);

	/* Trace this Tx fd */
	trace_dpa_tx_fd(priv->net_dev, egress_fq, fd);

	for (i = 0; i < 100000; i++) {
		err = qman_enqueue(egress_fq, fd, 0);
		if (err != -EBUSY)
			break;
	}

	if (unlikely(err < 0)) {
		/* TODO differentiate b/w -EBUSY (EQCR full) and other codes? */
		percpu_stats->tx_errors++;
		percpu_stats->tx_fifo_errors++;
		return err;
	}

	percpu_stats->tx_packets++;
	percpu_stats->tx_bytes += dpa_fd_length(fd);

	return 0;
}

/* Use multiple WQs for FQ assignment:
 *	- Tx Confirmation queues go to WQ1.
 *	- Rx Default, Tx and PCD queues go to WQ3 (no differentiation between
 *	  Rx and Tx traffic, or between Rx Default and Rx PCD frames).
 *	- Rx Error and Tx Error queues go to WQ2 (giving them a better chance
 *	  to be scheduled, in case there are many more FQs in WQ3).
 * This ensures that Tx-confirmed buffers are timely released. In particular,
 * it avoids congestion on the Tx Confirm FQs, which can pile up PFDRs if they
 * are greatly outnumbered by other FQs in the system (usually PCDs), while
 * dequeue scheduling is round-robin.
 */
static inline void _dpa_assign_wq(struct dpa_fq *fq)
{
	switch (fq->fq_type) {
	case FQ_TYPE_TX_CONFIRM:
	case FQ_TYPE_TX_CONF_MQ:
		fq->wq = 1;
		break;
	case FQ_TYPE_RX_DEFAULT:
	case FQ_TYPE_TX:
		fq->wq = 3;
		break;
	case FQ_TYPE_RX_ERROR:
	case FQ_TYPE_TX_ERROR:
	case FQ_TYPE_RX_PCD_HI_PRIO:
		fq->wq = 2;
		break;
	case FQ_TYPE_RX_PCD:
		fq->wq = 5;
		break;
	default:
		WARN(1, "Invalid FQ type %d for FQID %d!\n",
		       fq->fq_type, fq->fqid);
	}
}

#define dpa_get_queue_mapping(skb) skb_get_queue_mapping(skb)

static inline void _dpa_bp_free_pf(void *addr)
{
	put_page(virt_to_head_page(addr));
}

/* LS1043A SoC has a HW issue regarding FMan DMA transactions; The issue
 * manifests itself at high traffic rates when frames cross 4K memory
 * boundaries, when they are not aligned to 16 bytes or when they have
 * Scatter/Gather fragments; For the moment, we use a SW workaround that
 * realigns frames to 256 bytes. Scatter/Gather frames aren't supported
 * on egress.
 */

#define CROSS_4K(start, size) \
	(((uintptr_t)(start) + (size)) > \
	 (((uintptr_t)(start) + 0x1000) & ~0xFFF))
/* The headroom needs to accommodate our private data (64 bytes) but
 * we reserve 256 bytes instead to guarantee 256 data alignment.
 */
#define DPAA_A050385_HEADROOM	256

/* ASK fast-path exports (dpaa_eth_sg.c / dpaa_eth_common.c); also
 * consumed by the out-of-tree cdx module. */
int dpaa_bp_alloc_n_add_buffs(const struct dpa_bp *dpa_bp, uint32_t nbuffs,
			      bool act_skb);

void dpaa_sec_sg_release(const struct qm_fd *fd, bool free_skb);
unsigned int dpaa_sec_sg_reap(unsigned int budget);

#endif	/* __DPA_H */
