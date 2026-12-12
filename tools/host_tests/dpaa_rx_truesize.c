/* What a received frame is charged, against what it pins, compiled from the
 * kernel source: the SDK's receive pools as the first port makes, programs
 * and seeds them (dpa_priv_bp_probe(), dpaa_eth_init_rx_port(),
 * dpa_priv_bp_seed()), its refill and the buffers it carves, its receive
 * from the DQRR callback down (priv_rx_default_dqrr(), _dpa_rx(),
 * contig_fd_to_skb() and what they call), the Wi-Fi forwarder's
 * (process_vap_rx_fwd_pkt(), contig_fd_to_vwd_skb()) and WireGuard's for a
 * packet it opened in place (cdx_wg_rx_open_stack()); a frame on the error
 * queue (priv_rx_error_dqrr()); and, built without timestamping
 * (DPAA_NO_TS), a scatter/gather frame over both pools (sg_fd_to_skb()) and
 * a sent buffer recycled into a pool (skb_to_contig_fd()).
 *
 * The model keeps what that code relies on: pages with reference counts, the
 * page fragment cache, the DMA mappings (a buffer the CPU reads is unmapped,
 * one BMan holds mapped), each pool as BMan's last-in first-out stack, whose
 * buffers are poisoned as they go back so a read after release shows and
 * which takes back only buffers it handed out, FMan's choice of pool -- the
 * smallest of the port's whose buffers hold the frame whole behind the start
 * margin, the end margin left free, and that has a buffer -- and the
 * kernel's truesize arithmetic:
 * build_skb() charges what it is given less the shared info, napi_alloc_skb()
 * what it allocates. An skb pins its head's allocation -- for a head carved
 * from a page, its share of the page -- and the sk_buff; it has to be charged
 * that, within a tenth, and a standard frame no more than 3 KiB. A sent
 * buffer recycled into a pool is charged as one of its buffers, so its head
 * may be no larger than one, and the frame it sends has to lie within the
 * pool's buffer size, which is all it is mapped for.
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* The shipped build: arm64, and the SDK options ASK's defconfig sets; built
 * with DPAA_NO_TS, the perf build's (ask-perf.cfg), without timestamping,
 * where a transmitted skb's buffer may be recycled into a receive pool. */
#define CONFIG_FSL_DPAA_ETH_JUMBO_FRAME		1
#ifndef DPAA_NO_TS
#define CONFIG_FSL_DPAA_TS			1
#define CONFIG_FSL_DPAA_1588			1
#endif
#define CONFIG_FSL_ASK_QMAN_PORTAL_NAPI		1
#define CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT	640
#define CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD	80
#define CONFIG_FSL_FM_RX_EXTRA_HEADROOM		64
#define SMP_CACHE_BYTES		64
#define PAGE_SIZE		4096UL
#define PAGE_FRAG_CACHE_MAX_SIZE	32768
#define NET_SKB_PAD		64	/* max(32, L1_CACHE_BYTES) */
#define NET_IP_ALIGN		0
#define ETH_HLEN		14
#define ETH_DATA_LEN		1500
#define ETH_FCS_LEN		4
#define VLAN_HLEN		4
#define FM_PORT_MAX_NUM_OF_EXT_POOLS	8
#define DPA_SGT_MAX_ENTRIES	16
/* sizeof(struct sk_buff) on arm64, which SKB_TRUESIZE() charges aligned;
 * the model's own struct is smaller. */
#define SK_BUFF_SIZE		232
/* The board's buffer-layout = <0x60 0x40> (mono-gateway-dk.dts). */
#define BOARD_MANIP_EXTRA_SPACE	0x60
#define BOARD_DATA_ALIGN	0x40
/* What a standard frame -- 1500 bytes of payload, its Ethernet header, two
 * VLAN tags and the FCS -- may be charged at most. */
#define STD_FRAME		1526
#define STD_CHARGE_MAX		3072
/* The largest frame a port takes (FSL_FM_MAX_FRAME_SIZE). */
#define MAX_FRAME		9600

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint64_t dma_addr_t;
typedef unsigned int gfp_t;
typedef u16 __be16;

#define likely(x)		__builtin_expect(!!(x), 1)
#define unlikely(x)		__builtin_expect(!!(x), 0)
#define __hot
#define __cold
#define __percpu
#define __must_check
#define ALIGN(x, a)		(((x) + (a) - 1) & ~((typeof(x))(a) - 1))
#define ALIGN_DOWN(x, a)	((x) & ~((typeof(x))(a) - 1))
#define PTR_ALIGN(p, a)		((typeof(p))ALIGN((uintptr_t)(p), (a)))
#define IS_ALIGNED(x, a)	(((x) & ((typeof(x))(a) - 1)) == 0)
#define ARRAY_SIZE(a)		(sizeof(a) / sizeof((a)[0]))
#define min(a, b)		((a) < (b) ? (a) : (b))
#define max_t(t, a, b)		((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define min_t(t, a, b)		((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define clamp_t(t, v, lo, hi)	min_t(t, max_t(t, v, lo), hi)
#define READ_ONCE(x)		(x)
#define smp_load_acquire(p)	(*(p))
#define raw_cpu_ptr(p)		(p)
#define get_cpu_ptr(p)		(p)
#define put_cpu_ptr(p)		((void)(p))
/* One CPU: its count is the pool's. */
#define for_each_possible_cpu(cpu)	for ((cpu) = 0; (cpu) < 1; (cpu)++)
#define per_cpu_ptr(p, cpu)	((void)(cpu), (p))
#define raw_smp_processor_id()	0
#define prefetch(p)		((void)(p))
#define cpu_relax()		((void)0)
#define rcu_read_lock()		((void)0)
#define rcu_read_unlock()	((void)0)
#define printk_ratelimit()	0
#define net_ratelimit()		0
#define netif_msg_hw(priv)	0
#define netdev_warn(...)	((void)0)
#define dev_err(dev, ...)	((void)(dev))
#define dev_err_ratelimited(dev, ...)	((void)(dev))
#define DPAWIFI_ERROR(...)	((void)0)
#define DPAWIFI_INFO(...)	((void)0)
#define netdev_dbg(dev, ...)	((void)(dev))
#define netdev_err(dev, ...)	((void)(dev))
#define pr_warn_once(...)	((void)0)
#define netif_msg_tx_err(priv)	0
#define WARN_ONCE(cond, ...)	((void)(cond))
#define ERR_PTR(err)		((void *)(intptr_t)(err))
/* The SDK's checks nothing; here it holds. */
#define DPA_BUG_ON(cond)	assert(!(cond))
#define GFP_ATOMIC		0x1u
#define GFP_DMA			0x2u
#define __GFP_COMP		0x4u
#define __GFP_NOWARN		0x8u
#define GFP_KERNEL		0x10u
#define DMA_BIDIRECTIONAL	0
#define DMA_TO_DEVICE		1
#define CHECKSUM_NONE		0
#define CHECKSUM_UNNECESSARY	1
#define NETIF_F_RXCSUM		(1ul << 0)
#define NETIF_F_GRO		(1ul << 1)
/* The receive error bits, as far as _dpa_rx_error() tells them apart. */
#define FM_PORT_FRM_ERR_DMA		0x01000000u
#define FM_PORT_FRM_ERR_PHYSICAL	0x00080000u
#define FM_PORT_FRM_ERR_SIZE		0x00040000u
#define FM_PORT_FRM_ERR_PRS_HDR_ERR	0x00000020u
#define FM_FD_STAT_ERR_PHYSICAL		FM_PORT_FRM_ERR_PHYSICAL
#define FM_FD_STAT_RX_ERRORS	(FM_PORT_FRM_ERR_DMA | FM_PORT_FRM_ERR_PHYSICAL | \
				 FM_PORT_FRM_ERR_SIZE | FM_PORT_FRM_ERR_PRS_HDR_ERR)
#define FM_FD_CMD_FCO		0x80000000u
#define SKBFL_ZEROCOPY_ENABLE	0x1u
#define SKB_FCLONE_UNAVAILABLE	0
#define VAP_ST_OPEN		1
#define ETH_P_IP		0x0800
#define ETH_P_IPV6		0x86DD
#define PACKET_HOST		0
#define htons(x)		__builtin_bswap16(x)
#define this_cpu_inc(x)		((x)++)

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL (line %d): ", __LINE__);		\
		fprintf(stderr, __VA_ARGS__);				\
		fputc('\n', stderr);					\
		_exit(1);						\
	}								\
} while (0)

/* arm64 with MAX_SKB_FRAGS 17; only the flags are read. */
struct skb_shared_info { u8 flags; unsigned char bytes[319]; };
#define SKB_DATA_ALIGN(x)	ALIGN((x), SMP_CACHE_BYTES)
#define SKB_WITH_OVERHEAD(x)	((x) - SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))
#define SKB_HEAD_ALIGN(x)	(SKB_DATA_ALIGN(x) + SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))
#define SKB_TRUESIZE(x)		((x) + SKB_DATA_ALIGN(SK_BUFF_SIZE) +		\
				 SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))

struct device { int unused; };
struct bman_pool { unsigned int idx; };
struct net_device;
struct napi_struct { struct net_device *dev; };
struct qman_portal { int unused; };
struct qman_poll_ctx { int unused; };
struct qman_fq { u32 fqid; };
struct skb_shared_hwtstamps { u64 hwtstamp; };

struct page;
struct skb_frag { struct page *page; unsigned int off, len; };

struct sk_buff {
	unsigned char *head, *data, *tail, *end;
	unsigned int len, truesize;
	u8 ip_summed, pkt_type, csum_level, fclone;
	bool head_frag, cloned;
	int users;
	__be16 protocol;
	unsigned char *mac_header, *network_header;
	u16 queue_mapping;
	struct net_device *dev;
	struct skb_shared_hwtstamps hwtstamps;
	int skb_iif;
	/* The model's: a head carved from a page of the page model, or one
	 * of its own of `alloc` bytes; its page fragments; and, for an skb a
	 * buffer was seeded with, the pool the buffer went into first (its
	 * index, plus one). */
	bool carved;
	size_t alloc;
	struct skb_frag frags[17];
	unsigned int nr_frags;
	unsigned int home;
};

enum { qm_fd_contig = 0, qm_fd_sg = 4 };
struct qm_fd { u8 format; u8 bpid; u16 offset; u32 length20; u32 cmd; u32 status; u64 addr; };
/* A scatter/gather table entry, as the accessors below read it. */
struct qm_sg_entry { u64 addr; u32 len; u16 offset; u8 bpid; bool final, ext; };
static dma_addr_t qm_sg_addr(const struct qm_sg_entry *e) { return e->addr; }
static u32 qm_sg_entry_get_len(const struct qm_sg_entry *e) { return e->len; }
static u16 qm_sg_entry_get_offset(const struct qm_sg_entry *e) { return e->offset; }
static u8 qm_sg_entry_get_bpid(const struct qm_sg_entry *e) { return e->bpid; }
static bool qm_sg_entry_get_final(const struct qm_sg_entry *e) { return e->final; }
static bool qm_sg_entry_get_ext(const struct qm_sg_entry *e) { return e->ext; }
static void qm_fd_addr_set64(struct qm_fd *fd, u64 addr) { fd->addr = addr; }
enum dma_data_direction { DMA_DIR_MODEL };
struct qm_dqrr_entry { u32 fqid; struct qm_fd fd; };
enum qman_cb_dqrr_result { qman_cb_dqrr_consume, qman_cb_dqrr_stop };
struct bm_buffer { u64 opaque; u16 bpid; u64 addr; };

struct dpa_bp {
	struct bman_pool *pool;
	u8 bpid;
	struct device *dev;
	union { int target_count; int config_count; };
	size_t size;
	void (*free_buf_cb)(void *addr);
	int *percpu_count;
	unsigned long *percpu_spill;
};

enum port_type { RX, TX };
struct dpa_ptp_tsu { bool valid, hwts_rx_en_ioctl; };
struct rtnl_link_stats64 { u64 rx_packets, rx_bytes, rx_errors, rx_dropped; };
struct dpa_napi_portal { struct napi_struct napi; struct qman_portal *p; };
struct dpa_rx_errors { u64 dme, fpe, fse, phe, cse; };
struct dpa_percpu_priv_s {
	struct dpa_napi_portal np;
	struct rtnl_link_stats64 stats;
	struct dpa_rx_errors rx_errors;
	u64 rx_sg;
};
struct dpa_priv_s {
	struct net_device *net_dev;
	struct dpa_bp *dpa_bp;
	size_t bp_count;
	u16 rx_headroom, tx_headroom;
	struct dpa_percpu_priv_s *percpu_priv;
	/* A driver of one shared pool keeps its count here. */
	int *percpu_count;
	struct dpa_ptp_tsu *tsu;
	bool ts_rx_en;
};
struct net_device {
	unsigned long features;
	void *priv;
	void *wifi_offload_dev;
	bool running;
	int ifindex;
};
struct dpa_fq { struct qman_fq fq_base; struct net_device *net_dev; u32 fqid; };
/* 32 bytes, as FMan's; only these two fields are read. */
typedef struct { u8 pad0[20]; u8 l4r; u8 pad1; u16 cksum; u8 pad2[8]; } fm_prs_result_t;

/* What the port is programmed with (fm_set_rx_port_params()). */
struct fm_port { int unused; };
struct fm_port_pool_param { u8 id; u16 size; };
struct fm_port_params {
	u32 errq, defq;
	u8 num_pools;
	struct fm_port_pool_param pool_param[FM_PORT_MAX_NUM_OF_EXT_POOLS];
	u16 priv_data_size;
	bool parse_results, hash_results, time_stamp, frag_enable;
	u16 data_align;
	u8 manip_extra_space;
	u16 buf_end_margin;
};

struct vap_stats_s { u32 pkts_rx_fast_forwarded, pkts_rx_ipsec; };
struct vap_desc_s { unsigned int state; struct vap_stats_s *vap_stats; };
struct vwd_global_stats_s { u32 pkts_slow_fail, pkts_dev_down_drop; };
struct dpaa_vwd_priv_s { struct dpa_priv_s *eth_priv; struct vwd_global_stats_s *vwd_global_stats; };

/* A WireGuard steer queue, as far as its receive reads it. */
struct cdx_wg_pc { unsigned long dropped, opened, to_stack, delivered; };
struct cdx_wg_rxq { struct net_device *port; struct cdx_wg_pc *pc; bool quarantined; };
/* A steer queue's receive (cdx_wg_rxq_rx()), as far as a frame the port's
 * own receive is to run takes it (cdx_wg_rx_tc()): the frame's place in the
 * queue's order, and the paths it does not take. */
struct cdx_wg_seq { int unused; };
enum { CDX_WG_RX_DROP, CDX_WG_RX_DELIVER, CDX_WG_RX_STACK };
struct cdx_wg_ops { void (*receive)(struct net_device *wg, struct sk_buff *skb); };
static const struct cdx_wg_ops *cdx_wg_ops;
#define rcu_dereference(p)	(p)
#define fallthrough		__attribute__((__fallthrough__))
static void cdx_wg_skip(struct cdx_wg_rxq *q, struct cdx_wg_seq *s) {}

static int dpa_rx_extra_headroom = CONFIG_FSL_FM_RX_EXTRA_HEADROOM;
static bool errata_a050385;
static struct dpaa_vwd_priv_s vwd;
static struct device dev;
static struct bman_pool bman[4] = { { 0 }, { 1 }, { 2 }, { 3 } };
static struct dpa_bp ipsec_bp, frag_bp;
static struct net_device port, wlan;
static struct dpa_percpu_priv_s percpu;
static struct dpa_ptp_tsu tsu = { .valid = true, .hwts_rx_en_ioctl = true };
static struct dpa_priv_s priv;
static unsigned int rx_headroom;
static u8 frame[10240];		/* the frame in flight, as sent */

static bool fm_has_errata_a050385(void) { return errata_a050385; }
static void *netdev_priv(const struct net_device *d) { return d->priv; }
static bool netif_running(const struct net_device *d) { return d->running; }
static void *phys_to_virt(dma_addr_t a) { return (void *)(uintptr_t)a; }
static dma_addr_t qm_fd_addr(const struct qm_fd *fd) { return fd->addr; }
static struct skb_shared_hwtstamps *skb_hwtstamps(struct sk_buff *skb) { return &skb->hwtstamps; }
static void skb_record_rx_queue(struct sk_buff *skb, u16 q) { skb->queue_mapping = q + 1; }
static void trace_dpa_rx_fd(struct net_device *d, struct qman_fq *fq, const struct qm_fd *fd) {}
static struct dpa_bp *dpa_bpid2pool(int bpid)
{
	for (size_t i = 0; i < priv.bp_count; i++)
		if (priv.dpa_bp[i].bpid == bpid)
			return &priv.dpa_bp[i];
	return bpid == ipsec_bp.bpid ? &ipsec_bp : bpid == frag_bp.bpid ? &frag_bp : NULL;
}
static struct dpa_bp *get_ipsec_bp(void) { return &ipsec_bp; }

/* Device memory, which a probe's failure or the port's removal would free:
 * here it lasts the run. */
static unsigned char devm_arena[4096] __attribute__((aligned(64)));
static size_t devm_used;
/* Per-CPU device memory, one CPU's: a slot as large as any type asked for. */
static u64 devm_percpu[16] __attribute__((unused));
static unsigned int devm_npercpu __attribute__((unused));

static void *devm_kcalloc(struct device *d, size_t n, size_t size, gfp_t gfp)
{
	void *p = devm_arena + devm_used;

	devm_used += ALIGN(n * size, 64);
	assert(devm_used <= sizeof(devm_arena));
	memset(p, 0, n * size);
	return p;
}
#define devm_alloc_percpu(d, type) \
	((void)(d), assert(devm_npercpu < ARRAY_SIZE(devm_percpu) && sizeof(type) <= sizeof(u64)), \
	 (type *)&devm_percpu[devm_npercpu++])

/* Pages: a compound page is one allocation with one reference count, and
 * the buffers carved from it share it. What a buffer on it pins is its share:
 * a page fragment cache's page (frag), which any user's fragments may share,
 * divided among as many as fit (slots); a page a pool's buffers have to
 * themselves, among the buffers built on it (held). */
struct page {
	unsigned char *addr;
	unsigned int order;
	int refs;
	unsigned int slots, held;
	bool frag;
};
#define MAX_PAGES 2048
static struct page pages[MAX_PAGES];
static unsigned int pages_live, page_allocs;

static unsigned int get_order(size_t size)
{
	unsigned int order = 0;

	while ((PAGE_SIZE << order) < size)
		order++;
	return order;
}
static struct page *alloc_pages(gfp_t gfp, unsigned int order)
{
	for (struct page *p = pages; p < pages + MAX_PAGES; p++) {
		if (p->refs)
			continue;
		p->addr = aligned_alloc(PAGE_SIZE << order, PAGE_SIZE << order);
		assert(p->addr);
		p->order = order;
		p->refs = 1;
		p->slots = 0;
		p->held = 0;
		p->frag = false;
		pages_live++;
		page_allocs++;
		return p;
	}
	CHECK(0, "out of model pages: %u live", pages_live);
	return NULL;
}
static struct page *alloc_page(gfp_t gfp) { return alloc_pages(gfp, 0); }
static void *page_address(struct page *p) { return p->addr; }
static unsigned long page_size(struct page *p) { return PAGE_SIZE << p->order; }
static void get_page(struct page *p) { p->refs++; }
/* A carve hands out one buffer per reference its page holds. */
static void page_ref_add(struct page *p, int n)
{
	if (!p->slots)
		p->slots = p->refs + n;
	p->refs += n;
}
static struct page *virt_to_head_page(const void *x)
{
	const unsigned char *a = x;

	for (struct page *p = pages; p < pages + MAX_PAGES; p++)
		if (p->refs && a >= p->addr && a < p->addr + (PAGE_SIZE << p->order))
			return p;
	CHECK(0, "%p is in no live page", x);
	return NULL;
}
static void put_page(struct page *p)
{
	CHECK(p->refs > 0, "a page put more often than referenced");
	if (--p->refs)
		return;
	free(p->addr);
	p->addr = NULL;
	pages_live--;
}
/* The 4 KiB page an address is in, a tail page of a compound one: only its
 * address is read (sg_fd_to_skb()). */
static struct page *virt_to_page(const void *x)
{
	static struct page tails[4];
	static unsigned int next;
	struct page *t = &tails[next++ % 4];

	t->addr = (unsigned char *)((uintptr_t)x & ~(PAGE_SIZE - 1));
	return t;
}

/* A page fragment cache: pages of PAGE_FRAG_CACHE_MAX_SIZE, carved from the
 * top down at the alignment asked for, each fragment holding a reference on
 * its page and the cache one on its current page, which a drain drops. The
 * receive path's is the per-CPU one (netdev_alloc_frag_align()). */
struct page_frag_cache { struct page *page; unsigned int offset; };
static struct page_frag_cache netdev_frags;

static void *page_frag_alloc_align(struct page_frag_cache *nc, unsigned int fragsz, gfp_t gfp,
				   unsigned int align)
{
	CHECK(fragsz <= PAGE_SIZE, "a %u-byte fragment, larger than a page, which the cache refuses",
	      fragsz);
	if (!nc->page || nc->offset < fragsz) {
		if (nc->page)
			put_page(nc->page);
		nc->page = alloc_pages(gfp, get_order(PAGE_FRAG_CACHE_MAX_SIZE));
		nc->page->slots = PAGE_FRAG_CACHE_MAX_SIZE / fragsz;
		nc->page->frag = true;
		nc->offset = PAGE_FRAG_CACHE_MAX_SIZE;
	}
	nc->offset = (nc->offset - fragsz) & ~(align - 1);
	nc->page->refs++;
	return nc->page->addr + nc->offset;
}
static void *netdev_alloc_frag_align(unsigned int fragsz, unsigned int align)
{
	return page_frag_alloc_align(&netdev_frags, fragsz, GFP_ATOMIC, align);
}
static void __attribute__((unused)) page_frag_cache_drain(struct page_frag_cache *nc)
{
	if (nc->page)
		put_page(nc->page);
	nc->page = NULL;
}

/* DMA: what is mapped is the device's, what is not the CPU's. */
#define MAX_MAPS 4096
#define DMA_MAPPING_ERROR (~(dma_addr_t)0)
static struct { dma_addr_t addr; size_t size; } maps[MAX_MAPS];
static unsigned int nmaps;
static int map_fail;		/* the next this many mappings fail */

static int find_map(dma_addr_t a)
{
	for (unsigned int i = 0; i < nmaps; i++)
		if (maps[i].addr == a)
			return i;
	return -1;
}
static bool mapped(const void *p) { return find_map((uintptr_t)p) >= 0; }
static dma_addr_t dma_map_single(struct device *d, void *p, size_t size, int dir)
{
	if (map_fail) {
		map_fail--;
		return DMA_MAPPING_ERROR;
	}
	CHECK(!mapped(p), "%p mapped twice", p);
	assert(nmaps < MAX_MAPS);
	maps[nmaps].addr = (uintptr_t)p;
	maps[nmaps].size = size;
	nmaps++;
	return (uintptr_t)p;
}
static int dma_mapping_error(struct device *d, dma_addr_t a) { return a == DMA_MAPPING_ERROR; }
static void dma_unmap_single(struct device *d, dma_addr_t a, size_t size, int dir)
{
	int i = find_map(a);

	CHECK(i >= 0, "%#llx unmapped, but not mapped", (unsigned long long)a);
	CHECK(maps[i].size == size, "%#llx unmapped for %zu bytes, mapped for %zu",
	      (unsigned long long)a, size, maps[i].size);
	maps[i] = maps[--nmaps];
}

/* BMan: each pool hands out the buffer released into it last, which the
 * next frame may land in at once. A released buffer is poisoned, its frame
 * and private area, so whatever reads it after its release reads something
 * else; and a pool takes back only the buffers it was first given, which the
 * skb each was seeded with remembers. */
#define POOL_MAX 4096
#define POISON 0xa5
static struct { dma_addr_t buf[POOL_MAX]; unsigned int n; } stack[4];

static void bm_buffer_set64(struct bm_buffer *b, u64 addr) { b->addr = addr; }
static int bman_release(struct bman_pool *p, const struct bm_buffer *bufs, u8 num, u32 flags)
{
	for (unsigned int i = 0; i < num; i++) {
		int m = find_map(bufs[i].addr);
		struct sk_buff *seeded;

		CHECK(m >= 0, "BMan given %#llx, which the CPU still owns (unmapped)",
		      (unsigned long long)bufs[i].addr);
		memcpy(&seeded, (u8 *)(uintptr_t)bufs[i].addr - sizeof(void *), sizeof(seeded));
		if (!seeded->home)
			seeded->home = p->idx + 1;
		CHECK(seeded->home == p->idx + 1,
		      "a buffer of pool %u released into pool %u", seeded->home - 1, p->idx);
		memset((void *)(uintptr_t)bufs[i].addr, POISON, maps[m].size);
		assert(stack[p->idx].n < POOL_MAX);
		stack[p->idx].buf[stack[p->idx].n++] = bufs[i].addr;
	}
	return 0;
}
static bool in_pool(const void *v)
{
	for (unsigned int s = 0; s < ARRAY_SIZE(stack); s++)
		for (unsigned int i = 0; i < stack[s].n; i++)
			if (stack[s].buf[i] == (uintptr_t)v)
				return true;
	return false;
}

/* skbs, with the kernel's truesize arithmetic. */
static unsigned int skbs_live;
static int napi_fail;		/* the next this many napi_alloc_skb() fail */
static int build_fail_in;	/* the build_skb() this many calls on fails */

static struct sk_buff *build_skb(void *data, unsigned int frag_size)
{
	struct sk_buff *skb;

	if (build_fail_in && !--build_fail_in)
		return NULL;
	skb = calloc(1, sizeof(*skb));
	assert(skb);
	CHECK(IS_ALIGNED((uintptr_t)data, SMP_CACHE_BYTES), "an skb built on %p, off a cache line",
	      data);
	virt_to_head_page(data)->held++;
	frag_size -= SKB_DATA_ALIGN(sizeof(struct skb_shared_info));
	skb->truesize = SKB_TRUESIZE(frag_size);
	skb->head = skb->data = skb->tail = data;
	skb->end = skb->head + frag_size;
	memset(skb->end, 0, sizeof(struct skb_shared_info));
	skb->carved = skb->head_frag = true;
	skb->users = 1;
	skbs_live++;
	return skb;
}
static struct skb_shared_info *skb_shinfo(const struct sk_buff *skb)
{
	return (struct skb_shared_info *)skb->end;
}
static unsigned char *skb_end_pointer(const struct sk_buff *skb) { return skb->end; }
static unsigned int skb_end_offset(const struct sk_buff *skb) { return skb->end - skb->head; }
static unsigned char *skb_tail_pointer(const struct sk_buff *skb) { return skb->tail; }
static unsigned int skb_headroom(const struct sk_buff *skb) { return skb->data - skb->head; }
static bool skb_shared(const struct sk_buff *skb) { return skb->users > 1; }
static bool skb_cloned(const struct sk_buff *skb) { return skb->cloned; }
/* A page fragment the conversion adds to an skb holds a reference of its
 * own on its page, which the skb drops when it is freed. */
static void skb_add_rx_frag(struct sk_buff *skb, int i, struct page *page, int off, int size,
			    unsigned int truesize)
{
	CHECK(i == (int)skb->nr_frags && i < 17, "fragment %d added as the %uth", i, skb->nr_frags);
	skb->frags[i] = (struct skb_frag){ page, off, size };
	skb->nr_frags++;
	skb->len += size;
	skb->truesize += truesize;
}
static void dma_sync_single_for_cpu(struct device *d, dma_addr_t a, size_t size, int dir) {}
static void skb_reserve(struct sk_buff *skb, int len)
{
	skb->data += len;
	skb->tail += len;
	CHECK(skb->tail <= skb->end, "reserved past the end");
}
static void *skb_put(struct sk_buff *skb, unsigned int len)
{
	void *tail = skb->tail;

	skb->tail += len;
	skb->len += len;
	CHECK(skb->tail <= skb->end, "put past the end");
	return tail;
}
static void *skb_put_data(struct sk_buff *skb, const void *data, unsigned int len)
{
	return memcpy(skb_put(skb, len), data, len);
}
static void skb_reset_tail_pointer(struct sk_buff *skb) { skb->tail = skb->data; }
static void *__skb_pull(struct sk_buff *skb, unsigned int len)
{
	CHECK(len <= skb->len, "pulled past the data");
	skb->len -= len;
	return skb->data += len;
}
static void __skb_trim(struct sk_buff *skb, unsigned int len)
{
	CHECK(len <= skb->len, "trimmed past the data");
	skb->len = len;
	skb->tail = skb->data + len;
}
static void skb_reset_mac_header(struct sk_buff *skb) { skb->mac_header = skb->data; }
static void skb_reset_network_header(struct sk_buff *skb) { skb->network_header = skb->data; }
static struct sk_buff *napi_alloc_skb(struct napi_struct *napi, unsigned int len)
{
	struct sk_buff *skb;

	CHECK(napi && napi->dev, "napi_alloc_skb() without a NAPI context");
	if (napi_fail) {
		napi_fail--;
		return NULL;
	}
	skb = calloc(1, sizeof(*skb));
	assert(skb);
	len += NET_SKB_PAD + NET_IP_ALIGN;
	skb->alloc = SKB_HEAD_ALIGN(len);
	skb->head = skb->data = skb->tail = aligned_alloc(SMP_CACHE_BYTES, skb->alloc);
	assert(skb->head);
	skb->end = skb->head + SKB_DATA_ALIGN(len);
	memset(skb->end, 0, sizeof(struct skb_shared_info));
	skb->truesize = SKB_TRUESIZE(SKB_DATA_ALIGN(len));
	skb->users = 1;
	skb_reserve(skb, NET_SKB_PAD + NET_IP_ALIGN);
	skb->dev = napi->dev;
	skbs_live++;
	return skb;
}
static void kfree_skb(struct sk_buff *skb)
{
	for (unsigned int i = 0; i < skb->nr_frags; i++)
		put_page(skb->frags[i].page);
	if (skb->carved)
		put_page(virt_to_head_page(skb->head));
	else
		free(skb->head);
	free(skb);
	skbs_live--;
}
#define dev_kfree_skb(skb)	kfree_skb(skb)
#define dev_kfree_skb_any(skb)	kfree_skb(skb)
static __be16 eth_type_trans(struct sk_buff *skb, struct net_device *d)
{
	__be16 type;

	memcpy(&type, skb->data + 12, sizeof(type));
	skb->dev = d;
	skb->data += ETH_HLEN;
	skb->len -= ETH_HLEN;
	return type;
}

/* Where a frame ends up. */
static struct sk_buff *delivered;
static bool via_gro;
static int netif_receive_skb(struct sk_buff *skb)
{
	assert(!delivered);
	delivered = skb;
	via_gro = false;
	return 0;
}
static void qman_portal_napi_gro_receive(struct qman_poll_ctx *ctx, struct napi_struct *napi,
					 struct sk_buff *skb)
{
	assert(!delivered && napi == &percpu.np.napi);
	delivered = skb;
	via_gro = true;
}
static bool vwd_send_to_vap(struct sk_buff *skb)
{
	assert(!delivered);
	delivered = skb;
	return true;
}

/* What the port is programmed with, as FMan takes it: its pools in
 * ascending order of buffer size, as SetExtBufferPools() orders them, and
 * the end margin. */
static struct fm_port_params fm_rx;
static bool fm_programmed;

static void fm_set_rx_port_params(struct fm_port *p, struct fm_port_params *params)
{
	fm_rx = *params;
	fm_programmed = true;
	for (unsigned int i = 1; i < fm_rx.num_pools; i++)
		for (unsigned int j = i; j && fm_rx.pool_param[j - 1].size > fm_rx.pool_param[j].size; j--) {
			struct fm_port_pool_param t = fm_rx.pool_param[j];

			fm_rx.pool_param[j] = fm_rx.pool_param[j - 1];
			fm_rx.pool_param[j - 1] = t;
		}
}

/* The pool FMan takes a frame of @len bytes into: the smallest of the
 * port's whose buffers hold it whole, behind the start margin -- the
 * receive headroom -- with the end margin left free, and that has a buffer:
 * an empty one it passes over for the next larger (as the DK shows). Of
 * none, it would scatter the frame over several buffers, which no path here
 * may take. */
static struct dpa_bp *fman_pool(unsigned int len)
{
	CHECK(fm_programmed, "the port was never programmed with its pools");
	for (unsigned int i = 0; i < fm_rx.num_pools; i++) {
		struct dpa_bp *bp = dpa_bpid2pool(fm_rx.pool_param[i].id);

		if (fm_rx.pool_param[i].size >= rx_headroom + len + fm_rx.buf_end_margin &&
		    stack[bp->pool->idx].n)
			return bp;
	}
	CHECK(0, "no pool of the port's holds a %u-byte frame whole: it would be scattered", len);
	return NULL;
}

/* A steer queue's frame the port's own receive runs: not WireGuard's
 * download fast path, nor its checks. tc on the port sends it that way,
 * unless a case says the port runs none. */
static bool steer_port_tc = true;
static bool cdx_wg_rx_tc(const struct net_device *p) { return steer_port_tc; }
/* A tripped queue's meter (cdx_wg_rx_tripped(), wireguard_rx_hooks.c runs
 * it): asked only of a tripped queue's frame, with its length; whether the
 * case lets it through. */
static bool meter_passes = true;
static unsigned int meter_asked, meter_len;
static bool cdx_wg_rx_tripped(struct cdx_wg_rxq *q, unsigned int len)
{
	CHECK(q->quarantined, "an untripped queue's frame metered");
	meter_asked++;
	meter_len = len;
	return meter_passes;
}
/* Not asked once tc is: the port's receive takes the frame either way. */
static bool cdx_wg_may_receive(struct cdx_wg_rxq *q)
{
	CHECK(0, "the router's hooks asked of a frame tc already sends the port's way");
	return false;
}
static bool cdx_wg_rx_raw(struct cdx_wg_rxq *q, const struct qm_fd *fd, struct cdx_wg_seq *s)
{
	CHECK(0, "a frame the port's receive runs taken by WireGuard's fast path");
	return false;
}
static int cdx_wg_rx_check(struct sk_buff *skb)
{
	CHECK(0, "a frame the port's receive runs checked for WireGuard");
	return CDX_WG_RX_DROP;
}
static struct net_device *cdx_wg_rxq_dev(struct cdx_wg_rxq *q) { return NULL; }
static void dev_core_stats_rx_dropped_inc(struct net_device *d)
{
	CHECK(0, "a steered frame dropped");
}

/* Paths no frame here takes. */
static struct sk_buff *sec_frag_fd_to_vwd_skb(const struct qm_dqrr_entry *dq, struct dpa_bp *b)
{
	CHECK(0, "an Ethernet pool's frame taken as SEC's or the fragmenter's");
	return NULL;
}
/* A transmitted frame's checksum offload, which nothing here asks for. */
static int dpa_enable_tx_csum(struct dpa_priv_s *p, struct sk_buff *skb, struct qm_fd *fd,
			      char *parse_results)
{
	return 0;
}
/* Only a frame in no pool of the port's, or one the port flagged in error,
 * may be given back unconverted: its buffer, still mapped, goes back into
 * the pool the FD names, as dpa_fd_release() releases it, uncounted. */
static bool expect_release;
static struct qm_fd released;
static void dpa_fd_release(const struct net_device *d, const struct qm_fd *fd)
{
	CHECK(expect_release, "a frame given back unconverted");
	expect_release = false;
	released = *fd;
	for (size_t i = 0; i < priv.bp_count; i++)
		if (priv.dpa_bp[i].bpid == fd->bpid) {
			struct bm_buffer b = { .addr = fd->addr };

			bman_release(priv.dpa_bp[i].pool, &b, 1, 0);
		}
}

/* Read from the frame's private area; defined below the production code,
 * whose layout macros they use. */
static void dpa_ptp_store_rxstamp(const struct dpa_priv_s *p, struct sk_buff *skb, void *data);
static int dpa_get_ts(const struct dpa_priv_s *p, enum port_type rx_tx,
		      struct skb_shared_hwtstamps *ts, const void *data);

#include "dpaa_rx_truesize_production.inc"

/* The driver's threshold; a driver without the copy copies nothing, which
 * the cases below hold to the same line. */
#ifndef DPA_RX_COPYBREAK
#define DPA_RX_COPYBREAK	256
#endif
#define RX_HEADROOM	rx_headroom
#define STAMP_OFFSET	(DPA_RX_PRIV_DATA_SIZE + sizeof(fm_prs_result_t))

static unsigned int stamps_read;

static void cpu_owns(const void *vaddr, const char *what)
{
	CHECK(!mapped(vaddr) && !in_pool(vaddr),
	      "%s read from a buffer already back in the pool", what);
}
static void dpa_ptp_store_rxstamp(const struct dpa_priv_s *p, struct sk_buff *skb, void *data)
{
	cpu_owns(data, "the PTP timestamp");
	CHECK(!memcmp(skb->data, frame, ETH_HLEN), "the PTP parse saw an skb not at its frame");
	stamps_read++;
}
static int dpa_get_ts(const struct dpa_priv_s *p, enum port_type rx_tx,
		      struct skb_shared_hwtstamps *ts, const void *data)
{
	cpu_owns(data, "the hardware timestamp");
	memcpy(&ts->hwtstamp, (const u8 *)data + STAMP_OFFSET, sizeof(ts->hwtstamp));
	return 0;
}

/* The count of a pool of the port's: its own, or a driver of one shared
 * pool's. */
static int *count_of(const struct dpa_bp *bp)
{
	return bp->percpu_count ? bp->percpu_count : priv.percpu_count;
}

/* Every pool's count is what its stack holds: one CPU, nothing in flight. */
static void check_pools(const char *when)
{
	for (size_t i = 0; i < priv.bp_count; i++) {
		const struct dpa_bp *bp = &priv.dpa_bp[i];

		CHECK(*count_of(bp) == (int)stack[bp->pool->idx].n,
		      "%s: pool %u's count is %d, BMan holds %u of its buffers", when, bp->bpid,
		      *count_of(bp), stack[bp->pool->idx].n);
	}
}

static size_t pinned(const struct sk_buff *skb);

/* Every buffer the pools hold is charged exactly what it pins, and in
 * @pool, some on a page holding @fewer of them, fewer than fit (0: none
 * asked for). */
static void check_charges(const char *when, const struct dpa_bp *pool, unsigned int fewer)
{
	unsigned int found = 0;

	for (size_t i = 0; i < priv.bp_count; i++) {
		const struct dpa_bp *bp = &priv.dpa_bp[i];
		unsigned int s = bp->pool->idx;

		for (unsigned int j = 0; j < stack[s].n; j++) {
			u8 *buf = phys_to_virt(stack[s].buf[j]);
			struct sk_buff *seeded;

			memcpy(&seeded, buf - sizeof(void *), sizeof(seeded));
			CHECK(seeded->truesize == pinned(seeded),
			      "%s: a buffer of pool %u, its page holding %u, is charged %u and pins %zu",
			      when, bp->bpid, virt_to_head_page(buf)->held, seeded->truesize,
			      pinned(seeded));
			found += bp == pool && virt_to_head_page(buf)->held == fewer;
		}
	}
	CHECK(!pool || found, "%s: no buffer of pool %u is on a page holding %u", when, pool->bpid,
	      fewer);
}

/* What an skb holds until it is freed: for a head on a page, its share of
 * the page (struct page). */
static size_t pinned(const struct sk_buff *skb)
{
	size_t head = skb->alloc;

	if (skb->carved) {
		const struct page *p = virt_to_head_page(skb->head);
		unsigned int n = p->frag ? p->slots : p->held;

		head = (PAGE_SIZE << p->order) / (n ? n : 1);
	}
	return head + SKB_DATA_ALIGN(SK_BUFF_SIZE);
}

/* A frame as FMan leaves it: in the buffer BMan handed out of the pool FMan
 * chose, with the parse results and the timestamp ahead of it. */
struct rx {
	struct qm_fd fd;
	u8 *vaddr;
	struct dpa_bp *bp;		/* the pool FMan took the buffer from */
	struct sk_buff *seeded;		/* the skb the buffer was seeded with */
	unsigned int seeded_truesize;
	struct page *page;
	int page_refs;
	unsigned int pool_n;		/* the pool and count before the frame */
	int count;
	unsigned int stamps;
	u64 stamp;
};

static struct rx fman_receive(unsigned int len)
{
	static u64 stamps = 0x1588000;
	struct rx r = { .stamp = ++stamps, .stamps = stamps_read };
	unsigned int s;
	fm_prs_result_t *pr;
	dma_addr_t a;

	r.bp = fman_pool(len);
	s = r.bp->pool->idx;
	CHECK(stack[s].n, "pool %u is empty", r.bp->bpid);
	r.pool_n = stack[s].n;
	r.count = *count_of(r.bp);
	a = stack[s].buf[--stack[s].n];
	r.vaddr = phys_to_virt(a);
	CHECK(mapped(r.vaddr), "BMan handed out a buffer the CPU owns");
	memcpy(&r.seeded, r.vaddr - sizeof(void *), sizeof(r.seeded));
	r.seeded_truesize = r.seeded->truesize;
	r.page = virt_to_head_page(r.vaddr);
	r.page_refs = r.page->refs;

	/* An IPv4 TCP frame; the rest a pattern that tells frames apart. */
	memset(frame, 0, ETH_HLEN + 20);
	memcpy(frame, "\x02\0\0\0\0\x01\x02\0\0\0\0\x02\x08\x00\x45", 15);
	frame[23] = 6;
	for (unsigned int i = ETH_HLEN + 20; i < len; i++)
		frame[i] = (u8)(i * 7 + len + r.stamp);
	memcpy(r.vaddr + RX_HEADROOM, frame, len);
	pr = (fm_prs_result_t *)(r.vaddr + DPA_RX_PRIV_DATA_SIZE);
	memset(pr, 0, sizeof(*pr));
	pr->l4r = FM_L4_PARSE_RESULT_TCP;
	pr->cksum = DPA_CSUM_VALID;
	memcpy(r.vaddr + STAMP_OFFSET, &r.stamp, sizeof(r.stamp));

	r.fd.format = qm_fd_contig;
	r.fd.bpid = r.bp->bpid;
	r.fd.offset = RX_HEADROOM;
	r.fd.length20 = len;
	r.fd.status = FM_FD_STAT_L4CV;
	r.fd.addr = a;
	return r;
}

static struct qman_portal portal;
static struct qman_poll_ctx ctx;
static struct dpa_fq rx_fq = { .fq_base = { .fqid = 0x100 }, .net_dev = &port, .fqid = 0x100 };
static struct dpa_fq err_fq = { .fq_base = { .fqid = 0x101 }, .net_dev = &port, .fqid = 0x101 };
static struct dpa_fq vap_fq = { .fq_base = { .fqid = 0x200 }, .net_dev = &wlan };

/* The port's receive, from its DQRR callback. */
static struct sk_buff *port_rx(const struct rx *r)
{
	struct qm_dqrr_entry dq = { .fqid = rx_fq.fq_base.fqid, .fd = r->fd };

	delivered = NULL;
	CHECK(priv_rx_default_dqrr(&portal, &rx_fq.fq_base, &dq, false, &ctx) ==
	      qman_cb_dqrr_consume, "the frame was not consumed");
	CHECK(delivered, "the frame was not delivered");
	return delivered;
}

/* The Wi-Fi forwarder's, for a VAP's queue. */
static struct sk_buff *vap_rx(const struct rx *r)
{
	struct qm_dqrr_entry dq = { .fqid = vap_fq.fq_base.fqid, .fd = r->fd };

	delivered = NULL;
	process_vap_rx_fwd_pkt(&portal, &vap_fq.fq_base, &dq);
	CHECK(delivered, "the frame was not forwarded");
	return delivered;
}

/* Every delivered skb: charged what it pins, the frame whole behind the
 * headroom an skb over its buffer has -- the cache line the back-pointer
 * takes, then the frame's offset -- so a copy forwarded on needs no more room
 * than that skb would have. A standard frame is charged no more than
 * STD_CHARGE_MAX. `pulled` is what the receive took off the front (the
 * Ethernet header, for the stack). */
static void check_charge(const char *path, unsigned int len, const struct sk_buff *skb)
{
	size_t pins = pinned(skb);

	CHECK(len > STD_FRAME || skb->truesize <= STD_CHARGE_MAX,
	      "%s: a standard %u-byte frame is charged %u bytes, more than %u", path, len,
	      skb->truesize, STD_CHARGE_MAX);
	CHECK(skb->truesize * 10 >= pins * 9 && skb->truesize * 9 <= pins * 10,
	      "%s: a %u-byte frame is charged %u bytes and pins %zu (%.1f times its charge)",
	      path, len, skb->truesize, pins, (double)pins / skb->truesize);
}

static void check_skb(const char *path, const struct rx *r, const struct sk_buff *skb,
		      unsigned int pulled)
{
	unsigned int len = r->fd.length20;

	check_charge(path, len, skb);
	CHECK(skb->len == len - pulled && !memcmp(skb->data, frame + pulled, len - pulled),
	      "%s: the %u-byte frame arrived altered", path, len);
	CHECK(skb->data - pulled - skb->head >= SMP_CACHE_BYTES + RX_HEADROOM,
	      "%s: %td bytes of headroom, an skb over the buffer has %d", path,
	      skb->data - pulled - skb->head, SMP_CACHE_BYTES + (int)RX_HEADROOM);
}

/* And for the stack, the parse results' verdict and the timestamp. */
static void check_stack(const struct rx *r, const struct sk_buff *skb)
{
	check_skb("port", r, skb, ETH_HLEN);
	CHECK(skb->ip_summed == CHECKSUM_UNNECESSARY && via_gro,
	      "port: the parser's checksum verdict was lost (ip_summed %u, GRO %d)",
	      skb->ip_summed, via_gro);
#ifdef CONFIG_FSL_DPAA_TS
	CHECK(skb->hwtstamps.hwtstamp == r->stamp && stamps_read == r->stamps + 1,
	      "port: the frame's timestamp was lost");
#endif
}

/* A small frame: copied, its buffer back in its pool as it was. */
static void check_copied(const char *path, const struct rx *r, const struct sk_buff *skb)
{
	unsigned int len = r->fd.length20, s = r->bp->pool->idx;
	struct sk_buff *seeded = r->seeded;

	CHECK(skb != seeded && !skb->carved,
	      "%s: a %u-byte frame was not copied; it holds its buffer", path, len);
	CHECK(stack[s].n == r->pool_n && stack[s].buf[stack[s].n - 1] == r->fd.addr &&
	      mapped(r->vaddr), "%s: a copied frame's buffer is not back in its pool", path);
	CHECK(*count_of(r->bp) == r->count,
	      "%s: the per-CPU count moved by %d for a buffer back in the pool", path,
	      *count_of(r->bp) - r->count);
	CHECK(r->page->refs == r->page_refs,
	      "%s: a copied frame's page references went from %d to %d", path, r->page_refs,
	      r->page->refs);
	CHECK(seeded->data == seeded->head + SMP_CACHE_BYTES && seeded->tail == seeded->data &&
	      !seeded->len && seeded->truesize == r->seeded_truesize,
	      "%s: the skb the buffer was seeded with was changed", path);
}

/* A large one: built over its buffer, which left its pool. */
static void check_built(const char *path, const struct rx *r, const struct sk_buff *skb)
{
	unsigned int len = r->fd.length20, s = r->bp->pool->idx;

	CHECK(skb == r->seeded, "%s: a %u-byte frame was copied", path, len);
	CHECK(stack[s].n == r->pool_n - 1 && *count_of(r->bp) == r->count - 1 &&
	      !mapped(r->vaddr),
	      "%s: a %u-byte frame's buffer did not leave its pool (pool %u from %u, count %d from %d)",
	      path, len, stack[s].n, r->pool_n, *count_of(r->bp), r->count);
}

static void check_taken(const char *path, const struct rx *r, const struct sk_buff *skb)
{
	if (r->fd.length20 <= DPA_RX_COPYBREAK)
		check_copied(path, r, skb);
	else
		check_built(path, r, skb);
	check_pools(path);
}

static void port_case(unsigned int len)
{
	struct rx r = fman_receive(len);
	struct sk_buff *skb = port_rx(&r);

	check_stack(&r, skb);
	check_taken("port", &r, skb);
	kfree_skb(skb);
}

static void vap_case(unsigned int len)
{
	struct rx r = fman_receive(len);
	struct sk_buff *skb = vap_rx(&r);

	check_skb("Wi-Fi", &r, skb, 0);
	check_taken("Wi-Fi", &r, skb);
	kfree_skb(skb);
}

/* A WireGuard packet the open path decrypted where it lies and hands the
 * stack (cdx_wg_rx_open_stack()): the plaintext WG_INNER bytes into the
 * frame, ahead of the 16-byte tag, its IP version in its first nibble. The
 * version has to be read from the skb: a copied frame's buffer is back in
 * the pool when the conversion returns, poisoned here. */
#define WG_INNER	(ETH_HLEN + 20 + 8 + 16)
static struct net_device wgdev;

static void wg_case(unsigned int len, u8 version)
{
	static struct cdx_wg_pc pc;
	struct cdx_wg_rxq q = { .port = &port, .pc = &pc };
	unsigned int ilen = len - WG_INNER - 16;
	struct rx r = fman_receive(len);
	u8 *data = r.vaddr + RX_HEADROOM;
	struct sk_buff *skb;

	frame[WG_INNER] = version << 4 | 5;
	data[WG_INNER] = frame[WG_INNER];
	delivered = NULL;
	cdx_wg_rx_open_stack(&q, &wgdev, &r.fd, data, data + WG_INNER, ilen);
	CHECK(delivered, "WireGuard: the opened packet was not delivered");
	skb = delivered;
	check_charge("WireGuard", len, skb);
	CHECK(skb->protocol == htons(version == 4 ? ETH_P_IP : ETH_P_IPV6),
	      "WireGuard: the IPv%u packet a %u-byte frame carried was handed on as protocol %#x",
	      version, len, htons(skb->protocol));
	CHECK(skb->dev == &wgdev && skb->len == ilen && skb->network_header == skb->data &&
	      !memcmp(skb->data, frame + WG_INNER, ilen),
	      "WireGuard: the opened packet arrived altered");
	check_taken("WireGuard", &r, skb);
	kfree_skb(skb);
}

/* The largest pool of the port's. */
static const struct dpa_bp *largest(void)
{
	const struct dpa_bp *bp = &priv.dpa_bp[0];

	for (size_t i = 1; i < priv.bp_count; i++)
		if (priv.dpa_bp[i].size > bp->size)
			bp = &priv.dpa_bp[i];
	return bp;
}

static void setup(void)
{
	static struct vap_stats_s vap_stats;
	static struct vap_desc_s vap = { .state = VAP_ST_OPEN, .vap_stats = &vap_stats };
	static struct vwd_global_stats_s vwd_stats;
	/* The board's receive layout, as dpa_set_buffers_layout() sets it. */
	struct dpa_buffer_layout_s layout = {
		.priv_data_size = DPA_RX_PRIV_DATA_SIZE, .parse_results = true,
		.time_stamp = true, .hash_results = true,
		.manip_extra_space = BOARD_MANIP_EXTRA_SPACE, .data_align = BOARD_DATA_ALIGN,
	};
	static struct fm_port fmport;
	struct dpa_bp *pools;
	size_t count = 1;
	static int one_count;

	rx_headroom = dpa_get_headroom(&layout);
	layout.priv_data_size = DPA_TX_PRIV_DATA_SIZE;
	priv.tx_headroom = dpa_get_headroom(&layout);
	layout.priv_data_size = DPA_RX_PRIV_DATA_SIZE;
	ipsec_bp.bpid = 8;
	frag_bp.bpid = 9;
	port.features = NETIF_F_RXCSUM | NETIF_F_GRO;
	port.priv = &priv;
	port.running = true;
	percpu.np.napi.dev = &port;
	priv.net_dev = &port;
	priv.rx_headroom = rx_headroom;
	priv.percpu_priv = &percpu;
	priv.tsu = &tsu;
	priv.ts_rx_en = true;
	wlan.running = true;
	wlan.wifi_offload_dev = &vap;
	vwd.eth_priv = &priv;
	vwd.vwd_global_stats = &vwd_stats;

	/* The pools the first port makes, and BMan gives a pool ID each as
	 * dpa_bp_alloc() asks it to. */
#ifdef DPA_BP_END_MARGIN
	pools = dpa_priv_bp_probe(&dev, rx_headroom, &count);
	CHECK(pools && (uintptr_t)pools < (uintptr_t)-4095, "no receive pools were made");
#else
	{
		static struct dpa_bp one;

		one.target_count = CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT;
		one.size = dpa_bp_size(NULL);
		pools = &one;
		priv.percpu_count = &one_count;
	}
#endif
	(void)one_count;
	for (size_t i = 0; i < count; i++) {
		pools[i].pool = &bman[i];
		pools[i].bpid = 40 + i;
		pools[i].dev = &dev;
	}
	priv.dpa_bp = pools;
	priv.bp_count = count;

	/* As the probe programs the port, and seeds the pools. */
	dpaa_eth_init_rx_port(&fmport, priv.dpa_bp, priv.bp_count, &err_fq, &rx_fq, &layout);
	dpa_priv_bp_seed(&port);
	for (size_t i = 0; i < count; i++)
		CHECK(*count_of(&pools[i]) == CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT,
		      "pool %u was not seeded: count %d", pools[i].bpid, *count_of(&pools[i]));
	check_pools("seeded");
	/* Eight jumbo buffers a call, three to a page: every third page holds
	 * two. */
	check_charges("seeded", largest(), 2);
}

/* A frame on the port's error queue: the frame's own pool is refilled, as a
 * frame on the default queue refills its own (priv_rx_error_dqrr()), and its
 * buffer goes back to that pool unconverted, counted as the error it is. */
static void error_case(void)
{
	const struct dpa_bp *jumbo = largest();
	struct sk_buff *held[CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD + 2];
	struct qm_dqrr_entry dq = { .fqid = err_fq.fq_base.fqid };
	u64 errors = percpu.stats.rx_errors, fse = percpu.rx_errors.fse;
	unsigned int n = 0, s = jumbo->pool->idx;
	struct rx r;

	/* Jumbo frames the stack holds take the jumbo pool's count down to
	 * where the next frame of its refills it. */
	while (*count_of(jumbo) > jumbo->config_count - CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD) {
		CHECK(n < ARRAY_SIZE(held), "the jumbo pool's count stays at %d", *count_of(jumbo));
		r = fman_receive(9014);
		held[n++] = port_rx(&r);
	}
	r = fman_receive(9014);
	CHECK(r.bp == jumbo, "a 9014-byte frame was not taken into the jumbo pool");
	dq.fd = r.fd;
	dq.fd.status |= FM_PORT_FRM_ERR_SIZE;
	expect_release = true;
	delivered = NULL;
	CHECK(priv_rx_error_dqrr(&portal, &err_fq.fq_base, &dq, false, &ctx) == qman_cb_dqrr_consume &&
	      !delivered && !expect_release && released.addr == r.fd.addr,
	      "a frame in error was not given back as it came");
	CHECK(*count_of(jumbo) >= jumbo->config_count,
	      "a frame in error in the jumbo pool did not refill it: its count is %d", *count_of(jumbo));
	CHECK(stack[s].n && stack[s].buf[stack[s].n - 1] == r.fd.addr && mapped(r.vaddr),
	      "the buffer of a frame in error is not back in its pool");
	CHECK(percpu.stats.rx_errors == errors + 1 && percpu.rx_errors.fse == fse + 1,
	      "a frame in error was counted as %llu errors, %llu of size",
	      (unsigned long long)(percpu.stats.rx_errors - errors),
	      (unsigned long long)(percpu.rx_errors.fse - fse));
	check_pools("a frame in error");
	while (n)
		kfree_skb(held[--n]);
}

/* A frame FMan took into the jumbo pool for want of a standard buffer is
 * counted against the standard pool (dpa_rx_spill()), whose dry signal the
 * pool watch reads it as, small and copied or not; a frame in the pool it
 * fits, or one only the jumbo pool holds, is not. */
static void spill_case(void)
{
	struct dpa_bp *std = &priv.dpa_bp[0], *jumbo = (struct dpa_bp *)largest();
	unsigned int s = std->pool->idx, n;
	unsigned int std_max = std->size - RX_HEADROOM - DPA_BP_END_MARGIN;
	static const unsigned int lens[] = { 60, 1514 };
	unsigned long before;
	struct sk_buff *skb;
	struct rx r;

	CHECK(std->percpu_spill && jumbo->percpu_spill,
	      "the receive pools keep no count of the frames taken into a larger pool");
	before = *std->percpu_spill;
	port_case(1514);
	port_case(std_max + 1);
	CHECK(*std->percpu_spill == before && !*jumbo->percpu_spill,
	      "a frame in the pool it fits, or one only the jumbo pool holds, was counted as spilled");

	/* The standard pool empty: FMan takes standard frames into the jumbo
	 * one. */
	for (unsigned int i = 0; i < ARRAY_SIZE(lens); i++) {
		n = stack[s].n;
		stack[s].n = 0;
		r = fman_receive(lens[i]);
		CHECK(r.bp == jumbo, "a %u-byte frame, the standard pool empty, was not taken into the jumbo pool",
		      lens[i]);
		skb = port_rx(&r);
		stack[s].n = n;
		/* Charged the jumbo buffer it is in, until the watch reseeds
		 * the standard pool. */
		CHECK(skb->len == lens[i] - ETH_HLEN &&
		      !memcmp(skb->data, frame + ETH_HLEN, lens[i] - ETH_HLEN) &&
		      skb->truesize == pinned(skb),
		      "port, the standard pool empty: a %u-byte frame arrived altered, or charged %u and pinning %zu",
		      lens[i], skb->truesize, pinned(skb));
		check_taken("port, the standard pool empty", &r, skb);
		kfree_skb(skb);
	}
	CHECK(*std->percpu_spill == before + ARRAY_SIZE(lens) && !*jumbo->percpu_spill,
	      "%lu of %zu frames taken into the jumbo pool for want of a standard buffer were counted",
	      *std->percpu_spill - before, ARRAY_SIZE(lens));

	/* And so does a frame WireGuard's steer queue, or the Wi-Fi
	 * forwarder's, takes: frames to the CPU need not come by the port's
	 * own queue for the standard pool to be seen dry. */
	for (unsigned int path = 0; path < 2; path++) {
		static struct cdx_wg_pc pc;
		struct cdx_wg_rxq q = { .port = &port, .pc = &pc };
		struct cdx_wg_seq seq = { 0 };
		const char *name = path ? "Wi-Fi" : "WireGuard's steer queue";

		before = *std->percpu_spill;
		n = stack[s].n;
		stack[s].n = 0;
		r = fman_receive(1514);
		if (path) {
			skb = vap_rx(&r);
		} else {
			delivered = NULL;
			cdx_wg_rxq_rx(&q, &r.fd, &seq);
			CHECK(delivered && pc.to_stack, "%s: the frame was not delivered", name);
			skb = delivered;
		}
		stack[s].n = n;
		CHECK(*std->percpu_spill == before + 1 && !*jumbo->percpu_spill,
		      "%s: a frame taken into the jumbo pool for want of a standard buffer was not counted",
		      name);
		check_taken(name, &r, skb);
		kfree_skb(skb);
	}

	/* A steer queue past its burst of refusals (A535), waiting for the
	 * tick to take its entry out: its frames, the real peer's with the
	 * forger's, take the port's own receive, tc on the port or none, and
	 * nothing is asked of the router's hooks, the raw forward or
	 * WireGuard, which would check a tag -- as far as the queue's meter
	 * lets them, by their whole length; past it, they are dropped, their
	 * buffers given back. */
	for (unsigned int tc = 0; tc < 2; tc++) {
		static struct cdx_wg_pc pc;
		struct cdx_wg_rxq q = { .port = &port, .pc = &pc, .quarantined = true };
		struct cdx_wg_seq seq = { 0 };

		pc = (struct cdx_wg_pc){ 0 };
		steer_port_tc = tc;
		meter_asked = 0;
		r = fman_receive(1514);
		delivered = NULL;
		cdx_wg_rxq_rx(&q, &r.fd, &seq);
		steer_port_tc = true;
		CHECK(delivered && pc.to_stack == 1 && !pc.dropped && !pc.delivered,
		      "a tripped steer queue's frame (tc on the port: %u) did not take the port's own receive",
		      tc);
		CHECK(meter_asked == 1 && meter_len == 1514, "a tripped queue's frame was not metered whole");
		check_taken("a tripped steer queue", &r, delivered);
		kfree_skb(delivered);
	}
	{
		static struct cdx_wg_pc pc;
		struct cdx_wg_rxq q = { .port = &port, .pc = &pc, .quarantined = true };
		struct cdx_wg_seq seq = { 0 };

		meter_passes = false;
		expect_release = true;
		r = fman_receive(1514);
		delivered = NULL;
		cdx_wg_rxq_rx(&q, &r.fd, &seq);
		meter_passes = true;
		CHECK(!delivered && !expect_release && pc.dropped == 1 && !pc.to_stack,
		      "a tripped queue's frame past its meter was not dropped");
		CHECK(released.addr == r.fd.addr, "the dropped frame's buffer was not given back");
	}
}

/* A refill whose fifth sk_buff cannot be had: the four buffers built go into
 * the jumbo pool, the page the fourth is on holding it alone, which its
 * charge has to say (dpa_bp_charge_bufs()). */
static void carve_case(void)
{
	struct dpa_bp *jumbo = (struct dpa_bp *)largest();
	unsigned int s = jumbo->pool->idx, n = stack[s].n;
	int added;

	build_fail_in = 5;
	added = _dpa_bp_add_8_bufs(jumbo, GFP_ATOMIC, NULL);
	CHECK(added == 4 && stack[s].n == n + 4 && !build_fail_in,
	      "a refill whose fifth sk_buff failed added %d buffers", added);
	*count_of(jumbo) += added;
	check_pools("a refill cut short");
	check_charges("a refill cut short", jumbo, 1);
}

#ifdef DPAA_NO_TS
/* What the stack hands the port to send of a frame the port received: the
 * Ethernet header eth_type_trans() pulled, back in front. */
static struct sk_buff *forwarded(struct sk_buff *skb)
{
	skb->data -= ETH_HLEN;
	skb->len += ETH_HLEN;
	return skb;
}

/* An skb of the stack's own, received nowhere here: built over @frag_size
 * bytes at @buf, a page fragment it holds a reference on, with @len bytes of
 * frame @headroom bytes into it. */
static struct sk_buff *stack_skb(u8 *buf, unsigned int frag_size, unsigned int headroom,
				 unsigned int len)
{
	struct sk_buff *skb = calloc(1, sizeof(*skb));

	assert(skb);
	skb->head = buf;
	skb->end = buf + SKB_WITH_OVERHEAD(frag_size);
	memset(skb->end, 0, sizeof(struct skb_shared_info));
	skb->truesize = SKB_TRUESIZE(SKB_WITH_OVERHEAD(frag_size));
	skb->carved = skb->head_frag = true;
	skb->users = 1;
	skb->data = skb->tail = buf + headroom;
	memset(skb_put(skb, len), 0x5a, len);
	skbs_live++;
	return skb;
}

/* What an skb recycled into @bp is charged as one of its buffers
 * (dpa_tx_extended()). */
static unsigned int charged_as(struct sk_buff *skb, const struct dpa_bp *bp)
{
#if defined(HAVE_DPA_BP_RECYCLE_CHARGE)
	dpa_bp_recycle_charge(skb, DPA_BP_RAW(bp->size));
	return skb->truesize;
#elif defined(HAVE_DPA_BP_CHARGE)
	dpa_bp_charge(skb, skb->head, DPA_BP_RAW(bp->size));
	return skb->truesize;
#else
	return SKB_TRUESIZE(SKB_WITH_OVERHEAD(DPA_BP_RAW(bp->size)));
#endif
}

/* A frame sent from @skb, as dpa_tx_extended() hands it to
 * skb_to_contig_fd(), and the receive pool its buffer is recycled into, or
 * NULL. The frame lies within what its buffer is mapped for; a recycled
 * buffer is mapped for its pool's buffer size, and its skb charged as one of
 * the pool's buffers, exactly what it pins. Once FMan has sent the
 * frame, a recycled buffer goes into its pool, the skb reset as a seeded
 * one is; one not recycled is confirmed and freed. */
static struct dpa_bp *transmit(const char *what, struct sk_buff *skb)
{
	unsigned int len = skb->len, charge;
	struct qm_fd fd = { 0 };
	struct bm_buffer b;
	struct dpa_bp *bp;
	int offset = 0, m;
	size_t pins;

	CHECK(!skb_to_contig_fd(&priv, skb, &fd, &offset), "%s: the frame was not converted", what);
	m = find_map(fd.addr);
	CHECK(m >= 0 && fd.length20 == len && fd.offset + len <= maps[m].size,
	      "%s: a %u-byte frame at offset %u of a buffer mapped for %zu bytes", what, len,
	      fd.offset, m >= 0 ? maps[m].size : 0);
	if (fd.bpid == 0xff) {
		dma_unmap_single(&dev, fd.addr, maps[m].size, DMA_TO_DEVICE);
		kfree_skb(skb);
		return NULL;
	}
	bp = dpa_bpid2pool(fd.bpid);
	CHECK(bp && bp != &ipsec_bp && bp != &frag_bp, "%s: recycled into pool %u, not the port's",
	      what, fd.bpid);
	CHECK(maps[m].size == bp->size, "%s: recycled into pool %u, its buffer mapped for %zu bytes, not %zu",
	      what, bp->bpid, maps[m].size, bp->size);
	charge = charged_as(skb, bp);
	pins = pinned(skb);
	CHECK(charge == pins,
	      "%s: recycled into pool %u of %zu-byte buffers, charged %u and pins %zu", what,
	      bp->bpid, bp->size, charge, pins);
	skb->truesize = charge;
	skb->data = skb->head + offset;
	skb->tail = skb->data;
	skb->len = 0;
	(*count_of(bp))++;
	b.addr = fd.addr;
	bman_release(bp->pool, &b, 1, 0);
	return bp;
}

/* The next frame of @len lands in the buffer just recycled, built over it. */
static void reused(unsigned int len, const struct rx *was)
{
	struct rx r = fman_receive(len);
	struct sk_buff *skb;

	CHECK(r.vaddr == was->vaddr, "the recycled buffer did not take the next frame");
	skb = port_rx(&r);
	check_stack(&r, skb);
	check_taken("port, into a recycled buffer", &r, skb);
	kfree_skb(skb);
}

/* Puts on top of @bp's stack, for the next frame to land in, a buffer of a
 * page holding @held of its buffers. */
static void next_from_page_holding(const struct dpa_bp *bp, unsigned int held)
{
	unsigned int s = bp->pool->idx;

	for (unsigned int i = stack[s].n; i--;) {
		dma_addr_t a = stack[s].buf[i];

		if (virt_to_head_page(phys_to_virt(a))->held != held)
			continue;
		stack[s].buf[i] = stack[s].buf[stack[s].n - 1];
		stack[s].buf[stack[s].n - 1] = a;
		return;
	}
	CHECK(0, "pool %u has no buffer on a page holding %u", bp->bpid, held);
}

/* Frames of @len taken out of their pool until its count on this CPU is
 * short of what it is kept at, so a sent buffer may join it. */
static void short_of_target(unsigned int len)
{
	const struct dpa_bp *bp = fman_pool(len);

	while (*count_of(bp) >= bp->target_count) {
		struct rx r = fman_receive(len);

		kfree_skb(port_rx(&r));
	}
}

/* Without timestamping, the buffer of a frame the port sends may join one of
 * its receive pools (skb_to_contig_fd()): one it was received into goes back
 * to its own class; a head larger than the class's buffer, or a frame
 * reaching past the class's buffer size from where the buffer would start,
 * is not taken into it. */
static void recycle_cases(void)
{
	struct dpa_bp *std = &priv.dpa_bp[0], *jumbo = (struct dpa_bp *)largest();
	unsigned int raw = DPA_BP_RAW(std->size), std_max = std->size - RX_HEADROOM - DPA_BP_END_MARGIN;
	struct page_frag_cache nc = { 0 };
	struct sk_buff *skb;
	int count;
	u8 *buf;
	struct rx r;

	r = fman_receive(1514);
	CHECK(transmit("a forwarded standard frame", forwarded(port_rx(&r))) == std,
	      "a forwarded standard frame's buffer was not recycled into the standard pool");
	check_pools("a standard buffer recycled");
	reused(1514, &r);

	/* Jumbo buffers from a page holding three, and from one holding two,
	 * which each pin more of: each keeps its charge. */
	for (unsigned int held = 3; held >= 2; held--) {
		next_from_page_holding(jumbo, held);
		r = fman_receive(9014);
		CHECK(transmit("a forwarded jumbo frame", forwarded(port_rx(&r))) == jumbo,
		      "a forwarded jumbo frame's buffer was not recycled into the jumbo pool");
		check_pools("a jumbo buffer recycled");
		reused(9014, &r);
	}

	/* The jumbo pool full: a jumbo buffer holding a frame short enough
	 * for a standard one would pin four times a standard one's charge. */
	short_of_target(1514);
	r = fman_receive(std_max + 68);
	CHECK(r.bp == jumbo, "a %u-byte frame was not taken into the jumbo pool", std_max + 68);
	skb = forwarded(port_rx(&r));
	count = *count_of(jumbo);
	*count_of(jumbo) = jumbo->target_count;
	CHECK(!transmit("a jumbo buffer, its pool full", skb),
	      "a jumbo buffer was recycled though its pool is full");
	*count_of(jumbo) = count;
	check_pools("a jumbo buffer not recycled");

	/* A head between the classes, a page of its own, fits neither. */
	short_of_target(1514);
	buf = page_address(alloc_page(GFP_ATOMIC));
	CHECK(!transmit("a page-sized head", stack_skb(buf, PAGE_SIZE, SMP_CACHE_BYTES + RX_HEADROOM, 1514)),
	      "a page-sized head was recycled into a receive pool");
	check_pools("a page-sized head not recycled");

	/* A head a standard buffer's size, off a cache line: where its buffer
	 * would start, a cache line back from the transmit headroom, the
	 * frame reaches past a standard buffer's size. */
	short_of_target(1514);
	buf = (u8 *)page_frag_alloc_align(&nc, raw + SMP_CACHE_BYTES, GFP_ATOMIC, SMP_CACHE_BYTES) +
	      SMP_CACHE_BYTES / 2;
	CHECK(!transmit("a frame past the standard size",
			stack_skb(buf, raw, SMP_CACHE_BYTES / 2 + priv.tx_headroom,
				  SKB_WITH_OVERHEAD(raw) - SMP_CACHE_BYTES / 2 - priv.tx_headroom)),
	      "a frame reaching past a standard buffer was recycled into the standard pool");
	page_frag_cache_drain(&nc);
	check_pools("a frame past the standard size not recycled");
}

/* A scatter/gather frame over buffers of both pools: its table in a standard
 * buffer, its data in a standard, a jumbo and a standard one. Each buffer is
 * unmapped for its own pool and leaves that pool's count, the table goes
 * back into its pool, and the skb holds the frame, each fragment charged its
 * own pool's buffer size. */
static void sg_case(void)
{
	struct dpa_bp *std = &priv.dpa_bp[0], *jumbo = (struct dpa_bp *)largest();
	struct dpa_bp *pools[] = { std, jumbo, std };
	static const unsigned int lens[] = { 1000, 3000, 500 };
	struct qm_dqrr_entry dq = { .fqid = rx_fq.fq_base.fqid };
	unsigned int s = std->pool->idx, total = 0, at;
	struct sk_buff *seeded, *skb;
	struct qm_sg_entry *sgt;
	u64 sg = percpu.rx_sg;
	unsigned int truesize;
	fm_prs_result_t *pr;
	u8 *table, *bufs[3];

	table = phys_to_virt(stack[s].buf[--stack[s].n]);
	for (unsigned int i = 0; i < ARRAY_SIZE(lens); i++) {
		unsigned int p = pools[i]->pool->idx;

		CHECK(stack[p].n, "pool %u is empty", pools[i]->bpid);
		bufs[i] = phys_to_virt(stack[p].buf[--stack[p].n]);
		total += lens[i];
	}
	memcpy(&seeded, bufs[0] - sizeof(void *), sizeof(seeded));
	truesize = seeded->truesize;
	memcpy(frame, "\x02\0\0\0\0\x01\x02\0\0\0\0\x02\x08\x00\x45", 15);
	for (unsigned int i = 15; i < total; i++)
		frame[i] = (u8)(i * 13 + 7);

	sgt = (struct qm_sg_entry *)(table + RX_HEADROOM);
	memset(sgt, 0, 3 * sizeof(*sgt));
	for (unsigned int i = 0, off = 0; i < ARRAY_SIZE(lens); off += lens[i], i++) {
		unsigned int start = i ? 0 : RX_HEADROOM;

		memcpy(bufs[i] + start, frame + off, lens[i]);
		sgt[i] = (struct qm_sg_entry){ .addr = (uintptr_t)bufs[i], .len = lens[i],
					       .offset = start, .bpid = pools[i]->bpid,
					       .final = i == ARRAY_SIZE(lens) - 1 };
	}
	pr = (fm_prs_result_t *)(table + DPA_RX_PRIV_DATA_SIZE);
	memset(pr, 0, sizeof(*pr));
	pr->l4r = FM_L4_PARSE_RESULT_TCP;
	pr->cksum = DPA_CSUM_VALID;
	dq.fd = (struct qm_fd){ .format = qm_fd_sg, .bpid = std->bpid, .offset = RX_HEADROOM,
				.length20 = total, .status = FM_FD_STAT_L4CV,
				.addr = (uintptr_t)table };

	delivered = NULL;
	CHECK(priv_rx_default_dqrr(&portal, &rx_fq.fq_base, &dq, false, &ctx) == qman_cb_dqrr_consume &&
	      delivered, "the scatter/gather frame was not delivered");
	skb = delivered;
	CHECK(skb == seeded && percpu.rx_sg == sg + 1, "the frame was not built over its first buffer");
	CHECK(skb->len == total - ETH_HLEN && skb->tail - skb->data == lens[0] - ETH_HLEN &&
	      !memcmp(skb->data, frame + ETH_HLEN, lens[0] - ETH_HLEN) && skb->nr_frags == 2,
	      "the frame's first buffer arrived altered");
	at = lens[0];
	for (unsigned int i = 0; i < skb->nr_frags; i++) {
		const struct skb_frag *f = &skb->frags[i];

		CHECK(f->len == lens[i + 1] && !memcmp(f->page->addr + f->off, frame + at, f->len),
		      "the frame's buffer %u arrived altered", i + 1);
		at += f->len;
	}
	CHECK(skb->truesize == truesize + jumbo->size + std->size,
	      "the fragments are charged %u, not their own pools' buffer sizes %zu",
	      skb->truesize - truesize, jumbo->size + std->size);
	for (unsigned int i = 0; i < ARRAY_SIZE(lens); i++)
		CHECK(!mapped(bufs[i]) && !in_pool(bufs[i]), "data buffer %u is still the device's", i);
	CHECK(stack[s].n && stack[s].buf[stack[s].n - 1] == (uintptr_t)table && mapped(table),
	      "the table's buffer is not back in its pool");
	check_pools("a scatter/gather frame over both pools");
	kfree_skb(skb);
}
#endif

int main(void)
{
	unsigned int allocs, before, i, std_max = 0;
	struct sk_buff *skb;
	struct rx r;

	setup();

	/* A full-size standard frame first: the charge A471 made the buffer's
	 * has to be a buffer its size. Then the smallest frame and the
	 * largest the driver copies; one byte more, a standard frame with two
	 * tags, and jumbo ones up to the largest a port takes. */
	port_case(1514);
	port_case(60);
	port_case(DPA_RX_COPYBREAK);
	port_case(DPA_RX_COPYBREAK + 1);
	port_case(STD_FRAME);
	port_case(9014);
	port_case(MAX_FRAME);
	vap_case(60);
	vap_case(DPA_RX_COPYBREAK);
	vap_case(DPA_RX_COPYBREAK + 1);
	vap_case(1514);
	vap_case(9014);
	wg_case(128, 4);
	wg_case(128, 6);
	wg_case(1514, 4);
	wg_case(1514, 6);
	wg_case(9014, 4);

	/* A standard frame and a jumbo one each land whole in a buffer of
	 * their own class: the standard pool's largest frame in it, one byte
	 * more in the jumbo pool, charged its buffer. */
	CHECK(priv.bp_count == 2, "the port receives into %zu pools, not a standard and a jumbo one",
	      priv.bp_count);
	std_max = fm_rx.pool_param[0].size - RX_HEADROOM - fm_rx.buf_end_margin;
	CHECK(std_max >= STD_FRAME, "a standard pool's buffer holds a %u-byte frame, not a %u-byte one",
	      std_max, STD_FRAME);
	r = fman_receive(std_max);
	CHECK(r.bp != largest(), "a %u-byte frame was taken into the jumbo pool", std_max);
	skb = port_rx(&r);
	check_stack(&r, skb);
	check_taken("port", &r, skb);
	kfree_skb(skb);
	r = fman_receive(std_max + 1);
	CHECK(r.bp == largest(), "a %u-byte frame was not taken into the jumbo pool", std_max + 1);
	skb = port_rx(&r);
	check_stack(&r, skb);
	check_taken("port", &r, skb);
	CHECK(skb->truesize > STD_CHARGE_MAX, "a jumbo buffer charged only %u", skb->truesize);
	kfree_skb(skb);

	/* A buffer a copy gave back takes the next frame, built over it as
	 * well as if it had never been received into. */
	r = fman_receive(60);
	kfree_skb(port_rx(&r));
	before = stack[r.bp->pool->idx].n;
	port_case(1514);
	CHECK(stack[r.bp->pool->idx].n == before - 1 && !in_pool(r.vaddr),
	      "the recycled buffer was not reused");

	/* No memory for the copy: built over the buffer, charged for it. */
	napi_fail = 1;
	r = fman_receive(60);
	skb = port_rx(&r);
	check_stack(&r, skb);
	check_built("port without memory for the copy", &r, skb);
	kfree_skb(skb);

	/* The buffer cannot be mapped again: the copy is delivered, the buffer
	 * goes with the skb it was seeded with, and the count says it left. */
	map_fail = 1;
	r = fman_receive(60);
	before = skbs_live;
	skb = port_rx(&r);
	check_stack(&r, skb);
	CHECK(skb != r.seeded && stack[r.bp->pool->idx].n == r.pool_n - 1 &&
	      *count_of(r.bp) == r.count - 1 && skbs_live == before &&
	      r.page->refs == r.page_refs - 1,
	      "a buffer that cannot be mapped again is not let go");
	kfree_skb(skb);

	/* A frame in a pool that is not the port's -- SEC's output pool --
	 * on the port's queue goes back where it came from, unconverted, and
	 * no count of the port's moves. */
	{
		static u8 foreign[256] __attribute__((aligned(64)));
		struct qm_dqrr_entry dq = { .fqid = rx_fq.fq_base.fqid };
		u64 dropped = percpu.stats.rx_dropped;

		dq.fd.format = qm_fd_contig;
		dq.fd.bpid = ipsec_bp.bpid;
		dq.fd.offset = 64;
		dq.fd.length20 = 60;
		dq.fd.addr = (uintptr_t)foreign;
		expect_release = true;
		delivered = NULL;
		CHECK(priv_rx_default_dqrr(&portal, &rx_fq.fq_base, &dq, false, &ctx) ==
		      qman_cb_dqrr_consume && !delivered && !expect_release &&
		      released.addr == dq.fd.addr && percpu.stats.rx_dropped == dropped + 1,
		      "a frame of SEC's pool on the port's queue was not given back as it came");
		check_pools("a frame of another pool");
	}

	/* A stream of small frames neither drains a pool nor allocates. */
	allocs = page_allocs;
	before = stack[fman_pool(60)->pool->idx].n;
	for (i = 0; i < 20000; i++) {
		r = fman_receive(60 + i % (DPA_RX_COPYBREAK - 59));
		kfree_skb(port_rx(&r));
	}
	CHECK(stack[fman_pool(60)->pool->idx].n == before && page_allocs == allocs,
	      "small frames moved their pool from %u to %u and allocated %u pages", before,
	      stack[fman_pool(60)->pool->idx].n, page_allocs - allocs);
	check_pools("small frames");

	/* Standard and jumbo frames interleaved: each pool is refilled as its
	 * own count runs low, and every buffer goes back to the pool it came
	 * from. */
	for (i = 0; i < 6000; i++) {
		static const unsigned int lens[] = { 1514, 9014, 60, STD_FRAME, 4000, MAX_FRAME };

		r = fman_receive(lens[i % ARRAY_SIZE(lens)]);
		kfree_skb(port_rx(&r));
		check_pools("interleaved frames");
		for (size_t p = 0; p < priv.bp_count; p++)
			CHECK(*count_of(&priv.dpa_bp[p]) >
			      CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT - CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD - 2 &&
			      *count_of(&priv.dpa_bp[p]) <= CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT,
			      "pool %u's refill lost track: count %d", priv.dpa_bp[p].bpid,
			      *count_of(&priv.dpa_bp[p]));
	}

	error_case();
#ifdef DPAA_NO_TS
	recycle_cases();
	sg_case();
#endif
	spill_case();
	carve_case();
	check_charges("all cases", NULL, 0);

	/* What the pools hold is all there is: drained, nothing is left. */
	for (size_t p = 0; p < priv.bp_count; p++) {
		unsigned int s = priv.dpa_bp[p].pool->idx;

		while (stack[s].n) {
			dma_addr_t a = stack[s].buf[--stack[s].n];
			struct sk_buff *seeded;

			dma_unmap_single(&dev, a, priv.dpa_bp[p].size, DMA_BIDIRECTIONAL);
			memcpy(&seeded, (u8 *)phys_to_virt(a) - sizeof(void *), sizeof(seeded));
			kfree_skb(seeded);
		}
	}
	/* The page fragment cache lets go of its page. */
	page_frag_cache_drain(&netdev_frags);
	CHECK(!pages_live && !skbs_live && !nmaps,
	      "drained, %u pages, %u skbs and %u mappings are left", pages_live, skbs_live, nmaps);
	puts("DPAA receive charge: every case holds");
	return 0;
}
