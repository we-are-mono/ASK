/* What a received frame is charged, against what it pins, compiled from the
 * kernel source: the SDK's pool refill and jumbo carve, its receive from the
 * DQRR callback down (priv_rx_default_dqrr(), _dpa_rx(), contig_fd_to_skb()
 * and what they call), the Wi-Fi forwarder's (process_vap_rx_fwd_pkt(),
 * contig_fd_to_vwd_skb()) and WireGuard's for a packet it opened in place
 * (cdx_wg_rx_open_stack()).
 *
 * The model keeps what that code relies on: pages with reference counts, the
 * DMA mappings (a buffer the CPU reads is unmapped, one BMan holds mapped),
 * the pool as BMan's last-in first-out stack, whose buffers are poisoned as
 * they go back so a read after release shows, and the kernel's truesize
 * arithmetic: build_skb() charges what it is given less the shared info,
 * napi_alloc_skb() what it allocates. An skb pins its head's allocation --
 * for a head carved from a compound page, its share of the page -- and the
 * sk_buff; it has to be charged that, within a tenth.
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

/* The shipped build: arm64, and the SDK options ASK's defconfig sets. */
#define CONFIG_FSL_DPAA_ETH_JUMBO_FRAME		1
#define CONFIG_FSL_DPAA_TS			1
#define CONFIG_FSL_DPAA_1588			1
#define CONFIG_FSL_ASK_QMAN_PORTAL_NAPI		1
#define CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT	640
#define CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD	80
#define CONFIG_FSL_FM_RX_EXTRA_HEADROOM		64
#define SMP_CACHE_BYTES		64
#define PAGE_SIZE		4096UL
#define NET_SKB_PAD		64	/* max(32, L1_CACHE_BYTES) */
#define NET_IP_ALIGN		0
#define ETH_HLEN		14
/* sizeof(struct sk_buff) on arm64, which SKB_TRUESIZE() charges aligned;
 * the model's own struct is smaller. */
#define SK_BUFF_SIZE		232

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
#define __must_check
#define ALIGN(x, a)		(((x) + (a) - 1) & ~((typeof(x))(a) - 1))
#define PTR_ALIGN(p, a)		((typeof(p))ALIGN((uintptr_t)(p), (a)))
#define IS_ALIGNED(x, a)	(((x) & ((typeof(x))(a) - 1)) == 0)
#define max_t(t, a, b)		((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define min_t(t, a, b)		((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define READ_ONCE(x)		(x)
#define smp_load_acquire(p)	(*(p))
#define raw_cpu_ptr(p)		(p)
#define get_cpu_ptr(p)		(p)
#define put_cpu_ptr(p)		((void)(p))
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
/* The SDK's checks nothing; here it holds. */
#define DPA_BUG_ON(cond)	assert(!(cond))
#define GFP_ATOMIC		0x1u
#define GFP_DMA			0x2u
#define __GFP_COMP		0x4u
#define __GFP_NOWARN		0x8u
#define DMA_BIDIRECTIONAL	0
#define CHECKSUM_NONE		0
#define CHECKSUM_UNNECESSARY	1
#define NETIF_F_RXCSUM		(1ul << 0)
#define NETIF_F_GRO		(1ul << 1)
/* Any error bit will do: no frame here carries one. */
#define FM_FD_STAT_RX_ERRORS	0x00ff0000u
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

/* arm64 with MAX_SKB_FRAGS 17. */
struct skb_shared_info { unsigned char bytes[320]; };
#define SKB_DATA_ALIGN(x)	ALIGN((x), SMP_CACHE_BYTES)
#define SKB_WITH_OVERHEAD(x)	((x) - SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))
#define SKB_HEAD_ALIGN(x)	(SKB_DATA_ALIGN(x) + SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))
#define SKB_TRUESIZE(x)		((x) + SKB_DATA_ALIGN(SK_BUFF_SIZE) +		\
				 SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))

struct device { int unused; };
struct bman_pool { int unused; };
struct net_device;
struct napi_struct { struct net_device *dev; };
struct qman_portal { int unused; };
struct qman_poll_ctx { int unused; };
struct qman_fq { u32 fqid; };
struct skb_shared_hwtstamps { u64 hwtstamp; };

struct sk_buff {
	unsigned char *head, *data, *tail, *end;
	unsigned int len, truesize;
	u8 ip_summed, pkt_type, csum_level;
	__be16 protocol;
	unsigned char *mac_header, *network_header;
	u16 queue_mapping;
	struct net_device *dev;
	struct skb_shared_hwtstamps hwtstamps;
	/* The model's: a head carved from a page of the page model, or one
	 * of its own of `alloc` bytes. */
	bool carved;
	size_t alloc;
};

enum { qm_fd_contig = 0, qm_fd_sg = 4 };
struct qm_fd { u8 format; u8 bpid; u16 offset; u32 length20; u32 cmd; u32 status; u64 addr; };
struct qm_dqrr_entry { u32 fqid; struct qm_fd fd; };
enum qman_cb_dqrr_result { qman_cb_dqrr_consume, qman_cb_dqrr_stop };
struct bm_buffer { u64 opaque; u16 bpid; u64 addr; };

struct dpa_bp {
	struct bman_pool *pool;
	u8 bpid;
	struct device *dev;
	union { int target_count; int config_count; };
	size_t size;
};

enum port_type { RX, TX };
struct dpa_ptp_tsu { bool valid, hwts_rx_en_ioctl; };
struct rtnl_link_stats64 { u64 rx_packets, rx_bytes, rx_errors; };
struct dpa_napi_portal { struct napi_struct napi; struct qman_portal *p; };
struct dpa_percpu_priv_s { struct dpa_napi_portal np; struct rtnl_link_stats64 stats; u64 rx_sg; };
struct dpa_priv_s {
	struct net_device *net_dev;
	struct dpa_bp *dpa_bp;
	u16 rx_headroom;
	struct dpa_percpu_priv_s *percpu_priv;
	int *percpu_count;
	struct dpa_ptp_tsu *tsu;
	bool ts_rx_en;
};
struct net_device { unsigned long features; void *priv; void *wifi_offload_dev; bool running; };
struct dpa_fq { struct qman_fq fq_base; struct net_device *net_dev; };
/* 32 bytes, as FMan's; only these two fields are read. */
typedef struct { u8 pad0[20]; u8 l4r; u8 pad1; u16 cksum; u8 pad2[8]; } fm_prs_result_t;

struct vap_stats_s { u32 pkts_rx_fast_forwarded, pkts_rx_ipsec; };
struct vap_desc_s { unsigned int state; struct vap_stats_s *vap_stats; };
struct vwd_global_stats_s { u32 pkts_slow_fail, pkts_dev_down_drop; };
struct dpaa_vwd_priv_s { struct dpa_priv_s *eth_priv; struct vwd_global_stats_s *vwd_global_stats; };

/* A WireGuard steer queue, as far as its receive reads it. */
struct cdx_wg_pc { unsigned long dropped, opened; };
struct cdx_wg_rxq { struct net_device *port; struct cdx_wg_pc *pc; };

static int dpa_rx_extra_headroom = CONFIG_FSL_FM_RX_EXTRA_HEADROOM;
static struct dpaa_vwd_priv_s vwd;
static struct device dev;
static struct bman_pool bman;
static struct dpa_bp bp, ipsec_bp, frag_bp;
static struct net_device port, wlan;
static struct dpa_percpu_priv_s percpu;
static struct dpa_ptp_tsu tsu = { .valid = true, .hwts_rx_en_ioctl = true };
static struct dpa_priv_s priv;
static int count;		/* the per-CPU count of the pool */
static u8 frame[10240];		/* the frame in flight, as sent */

static bool fm_has_errata_a050385(void) { return false; }
static void *netdev_priv(const struct net_device *d) { return d->priv; }
static bool netif_running(const struct net_device *d) { return d->running; }
static void *phys_to_virt(dma_addr_t a) { return (void *)(uintptr_t)a; }
static dma_addr_t qm_fd_addr(const struct qm_fd *fd) { return fd->addr; }
static struct skb_shared_hwtstamps *skb_hwtstamps(struct sk_buff *skb) { return &skb->hwtstamps; }
static void skb_record_rx_queue(struct sk_buff *skb, u16 q) { skb->queue_mapping = q + 1; }
static void trace_dpa_rx_fd(struct net_device *d, struct qman_fq *fq, const struct qm_fd *fd) {}
static struct dpa_bp *dpa_bpid2pool(int bpid)
{
	return bpid == bp.bpid ? &bp : bpid == ipsec_bp.bpid ? &ipsec_bp :
	       bpid == frag_bp.bpid ? &frag_bp : NULL;
}
static struct dpa_bp *get_ipsec_bp(void) { return &ipsec_bp; }
static struct dpa_bp *get_frag_bp(void) { return &frag_bp; }

/* Pages: a compound page is one allocation with one reference count. */
struct page { unsigned char *addr; unsigned int order; int refs; };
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
		pages_live++;
		page_allocs++;
		return p;
	}
	CHECK(0, "out of model pages: %u live", pages_live);
	return NULL;
}
static struct page *alloc_page(gfp_t gfp) { return alloc_pages(gfp, 0); }
static void *page_address(struct page *p) { return p->addr; }
static void page_ref_add(struct page *p, int n) { p->refs += n; }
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

/* BMan: hands out the buffer released last, which the next frame may land in
 * at once. A released buffer is poisoned, its frame and private area, so
 * whatever reads it after its release reads something else. */
#define POOL_MAX 8192
#define POISON 0xa5
static dma_addr_t pool[POOL_MAX];
static unsigned int pool_n;

static void bm_buffer_set64(struct bm_buffer *b, u64 addr) { b->addr = addr; }
static int bman_release(struct bman_pool *p, const struct bm_buffer *bufs, u8 num, u32 flags)
{
	for (unsigned int i = 0; i < num; i++) {
		int m = find_map(bufs[i].addr);

		CHECK(m >= 0, "BMan given %#llx, which the CPU still owns (unmapped)",
		      (unsigned long long)bufs[i].addr);
		memset((void *)(uintptr_t)bufs[i].addr, POISON, maps[m].size);
		assert(pool_n < POOL_MAX);
		pool[pool_n++] = bufs[i].addr;
	}
	return 0;
}
static bool in_pool(const void *v)
{
	for (unsigned int i = 0; i < pool_n; i++)
		if (pool[i] == (uintptr_t)v)
			return true;
	return false;
}

/* skbs, with the kernel's truesize arithmetic. */
static unsigned int skbs_live;
static int napi_fail;		/* the next this many napi_alloc_skb() fail */

static struct sk_buff *build_skb(void *data, unsigned int frag_size)
{
	struct sk_buff *skb = calloc(1, sizeof(*skb));

	assert(skb);
	frag_size -= SKB_DATA_ALIGN(sizeof(struct skb_shared_info));
	skb->truesize = SKB_TRUESIZE(frag_size);
	skb->head = skb->data = skb->tail = data;
	skb->end = skb->head + frag_size;
	skb->carved = true;
	skbs_live++;
	return skb;
}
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
	skb->truesize = SKB_TRUESIZE(SKB_DATA_ALIGN(len));
	skb_reserve(skb, NET_SKB_PAD + NET_IP_ALIGN);
	skb->dev = napi->dev;
	skbs_live++;
	return skb;
}
static void kfree_skb(struct sk_buff *skb)
{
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
static void vwd_send_to_vap(struct sk_buff *skb)
{
	assert(!delivered);
	delivered = skb;
}

/* Paths no frame here takes. */
static struct sk_buff *sg_fd_to_skb(const struct dpa_priv_s *p, const struct qm_fd *fd,
				    bool *use_gro, int *count_ptr, bool dcl4c_valid)
{
	CHECK(0, "a contiguous frame taken as scatter/gather");
	return NULL;
}
static struct sk_buff *sec_frag_fd_to_vwd_skb(const struct qm_dqrr_entry *dq, struct dpa_bp *b)
{
	CHECK(0, "an Ethernet pool's frame taken as SEC's or the fragmenter's");
	return NULL;
}
static void dpa_fd_release(const struct net_device *d, const struct qm_fd *fd)
{
	CHECK(0, "a frame given back unconverted");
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
#define RX_HEADROOM	ALIGN(DPA_RX_PRIV_DATA_SIZE + (int)sizeof(fm_prs_result_t) + 16, 16)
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

/* What an skb holds until it is freed. */
static size_t pinned(const struct sk_buff *skb)
{
	size_t head = skb->alloc;

	if (skb->carved) {
		const struct page *p = virt_to_head_page(skb->head);
		size_t bytes = PAGE_SIZE << p->order;

		head = bytes / (bytes / (SMP_CACHE_BYTES + DPA_BP_RAW_SIZE_JUMBO));
	}
	return head + SKB_DATA_ALIGN(SK_BUFF_SIZE);
}

/* A frame as FMan leaves it: in the buffer BMan handed out, with the parse
 * results and the timestamp ahead of it. */
struct rx {
	struct qm_fd fd;
	u8 *vaddr;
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
	fm_prs_result_t *pr;
	dma_addr_t a;

	CHECK(pool_n, "the pool is empty");
	r.pool_n = pool_n;
	r.count = count;
	a = pool[--pool_n];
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
	r.fd.bpid = bp.bpid;
	r.fd.offset = RX_HEADROOM;
	r.fd.length20 = len;
	r.fd.status = FM_FD_STAT_L4CV;
	r.fd.addr = a;
	return r;
}

static struct qman_portal portal;
static struct qman_poll_ctx ctx;
static struct dpa_fq rx_fq = { .fq_base = { .fqid = 0x100 }, .net_dev = &port };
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
 * than that skb would have. `pulled` is what the receive took off the front
 * (the Ethernet header, for the stack). */
static void check_charge(const char *path, unsigned int len, const struct sk_buff *skb)
{
	size_t pins = pinned(skb);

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
	CHECK(skb->hwtstamps.hwtstamp == r->stamp && stamps_read == r->stamps + 1,
	      "port: the frame's timestamp was lost");
}

/* A small frame: copied, its buffer back in the pool as it was. */
static void check_copied(const char *path, const struct rx *r, const struct sk_buff *skb)
{
	unsigned int len = r->fd.length20;
	struct sk_buff *s = r->seeded;

	CHECK(skb != s && !skb->carved,
	      "%s: a %u-byte frame was not copied; it holds its jumbo buffer", path, len);
	CHECK(pool_n == r->pool_n && pool[pool_n - 1] == r->fd.addr && mapped(r->vaddr),
	      "%s: a copied frame's buffer is not back in the pool", path);
	CHECK(count == r->count,
	      "%s: the per-CPU count moved by %d for a buffer back in the pool", path,
	      count - r->count);
	CHECK(r->page->refs == r->page_refs,
	      "%s: a copied frame's page references went from %d to %d", path, r->page_refs,
	      r->page->refs);
	CHECK(s->data == s->head + SMP_CACHE_BYTES && s->tail == s->data && !s->len &&
	      s->truesize == r->seeded_truesize,
	      "%s: the skb the buffer was seeded with was changed", path);
}

/* A large one: built over its buffer, which left the pool. */
static void check_built(const char *path, const struct rx *r, const struct sk_buff *skb)
{
	unsigned int len = r->fd.length20;

	CHECK(skb == r->seeded, "%s: a %u-byte frame was copied", path, len);
	CHECK(pool_n == r->pool_n - 1 && count == r->count - 1 && !mapped(r->vaddr),
	      "%s: a %u-byte frame's buffer did not leave the pool (pool %u from %u, count %d from %d)",
	      path, len, pool_n, r->pool_n, count, r->count);
}

static void port_case(unsigned int len)
{
	struct rx r = fman_receive(len);
	struct sk_buff *skb = port_rx(&r);

	check_stack(&r, skb);
	if (len <= DPA_RX_COPYBREAK)
		check_copied("port", &r, skb);
	else
		check_built("port", &r, skb);
	kfree_skb(skb);
}

static void vap_case(unsigned int len)
{
	struct rx r = fman_receive(len);
	struct sk_buff *skb = vap_rx(&r);

	check_skb("Wi-Fi", &r, skb, 0);
	if (len <= DPA_RX_COPYBREAK)
		check_copied("Wi-Fi", &r, skb);
	else
		check_built("Wi-Fi", &r, skb);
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
	if (len <= DPA_RX_COPYBREAK)
		check_copied("WireGuard", &r, skb);
	else
		check_built("WireGuard", &r, skb);
	kfree_skb(skb);
}

static void setup(void)
{
	static struct vap_stats_s vap_stats;
	static struct vap_desc_s vap = { .state = VAP_ST_OPEN, .vap_stats = &vap_stats };
	static struct vwd_global_stats_s vwd_stats;

	bp.pool = &bman;
	bp.bpid = 7;
	bp.dev = &dev;
	bp.config_count = CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT;
	bp.size = dpa_bp_size(NULL);
	ipsec_bp.bpid = 8;
	frag_bp.bpid = 9;
	port.features = NETIF_F_RXCSUM | NETIF_F_GRO;
	port.priv = &priv;
	port.running = true;
	percpu.np.napi.dev = &port;
	priv.net_dev = &port;
	priv.dpa_bp = &bp;
	priv.rx_headroom = RX_HEADROOM;
	priv.percpu_priv = &percpu;
	priv.percpu_count = &count;
	priv.tsu = &tsu;
	priv.ts_rx_en = true;
	wlan.running = true;
	wlan.wifi_offload_dev = &vap;
	vwd.eth_priv = &priv;
	vwd.vwd_global_stats = &vwd_stats;

	/* The pool as the port's open seeds it: the refill from empty. */
	CHECK(!dpaa_eth_refill_bpools(&bp, &count, CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD) &&
	      count == CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT && pool_n == (unsigned int)count,
	      "the pool was not seeded: count %d, pool %u", count, pool_n);
}

int main(void)
{
	unsigned int allocs, before, i;
	struct sk_buff *skb;
	struct rx r;

	setup();

	/* The smallest frame and the largest the driver copies; then one byte
	 * more, a standard full-size frame and a jumbo one. */
	port_case(60);
	port_case(DPA_RX_COPYBREAK);
	port_case(DPA_RX_COPYBREAK + 1);
	port_case(1514);
	port_case(9014);
	vap_case(60);
	vap_case(DPA_RX_COPYBREAK);
	vap_case(DPA_RX_COPYBREAK + 1);
	vap_case(1514);
	wg_case(128, 4);
	wg_case(128, 6);
	wg_case(1514, 4);
	wg_case(1514, 6);

	/* A buffer a copy gave back takes the next frame, built over it as
	 * well as if it had never been received into. */
	r = fman_receive(60);
	kfree_skb(port_rx(&r));
	before = pool_n;
	port_case(1514);
	CHECK(pool_n == before - 1 && !in_pool(r.vaddr), "the recycled buffer was not reused");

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
	CHECK(skb != r.seeded && pool_n == r.pool_n - 1 && count == r.count - 1 &&
	      skbs_live == before && r.page->refs == r.page_refs - 1,
	      "a buffer that cannot be mapped again is not let go");
	kfree_skb(skb);

	/* A stream of small frames neither drains the pool nor allocates. */
	allocs = page_allocs;
	before = pool_n;
	for (i = 0; i < 20000; i++) {
		r = fman_receive(60 + i % (DPA_RX_COPYBREAK - 59));
		kfree_skb(port_rx(&r));
	}
	CHECK(pool_n == before && page_allocs == allocs,
	      "small frames moved the pool from %u to %u and allocated %u pages", before, pool_n,
	      page_allocs - allocs);

	/* A stream of large ones is refilled as the count runs low. */
	for (i = 0; i < 3000; i++) {
		r = fman_receive(1514);
		kfree_skb(port_rx(&r));
		CHECK(count > CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT - CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD - 2 &&
		      count <= CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT && pool_n == (unsigned int)count,
		      "the refill lost track: count %d, pool %u", count, pool_n);
	}

	/* What the pool holds is all there is: drained, nothing is left. */
	while (pool_n) {
		dma_addr_t a = pool[--pool_n];
		struct sk_buff *s;

		dma_unmap_single(&dev, a, bp.size, DMA_BIDIRECTIONAL);
		memcpy(&s, (u8 *)phys_to_virt(a) - sizeof(void *), sizeof(s));
		kfree_skb(s);
	}
	CHECK(!pages_live && !skbs_live && !nmaps,
	      "drained, %u pages, %u skbs and %u mappings are left", pages_live, skbs_live, nmaps);
	puts("DPAA receive charge: every case holds");
	return 0;
}
