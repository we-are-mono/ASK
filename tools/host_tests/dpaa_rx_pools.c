/* The receive pools every private DPAA port shares, and what each consumer
 * is given of them, compiled from the kernel source and cdx:
 *
 *  - the classes the first port's probe makes (dpa_priv_bp_probe()): a
 *    standard pool whose buffer holds a standard frame whole behind the
 *    board's receive headroom, the end margin free, carved from the page
 *    fragment cache and charged no more than 3 KiB, and a jumbo pool whose
 *    buffer holds the largest frame a port takes; one pool of the old
 *    standard size with erratum A050385;
 *  - what the port is programmed with (dpaa_eth_init_rx_port()): both pools
 *    and the end margin, which WireGuard's seal grows a frame into;
 *  - FMan's own setters of that end margin, for the port and for a storage
 *    profile (FM_PORT_ConfigBufEndMargin(), FM_VSP_ConfigBufEndMargin());
 *  - the storage profile cdx gives Wi-Fi egress copies
 *    (dpa_add_virt_storage_profile()): both pools, the end margin;
 *  - the port pool SEC's output pool, the fragment pool and SEC's
 *    scatter/gather pools borrow their buffers' device from, found by size
 *    among a port's pools as devman records them (get_eth_pool_info(),
 *    get_phys_port_poolinfo_bysize()): the jumbo pool, for the two that
 *    take whole frames.
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CONFIG_FSL_DPAA_ETH_JUMBO_FRAME		1
#define CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT	640
#define CONFIG_FSL_FM_RX_EXTRA_HEADROOM		64
#define SMP_CACHE_BYTES		64
#define PAGE_SIZE		4096UL
#define PAGE_FRAG_CACHE_MAX_SIZE	32768
#define ETH_HLEN		14
#define ETH_DATA_LEN		1500
#define ETH_FCS_LEN		4
#define VLAN_HLEN		4
#define SK_BUFF_SIZE		232
#define FM_PORT_MAX_NUM_OF_EXT_POOLS	8
#define BOARD_MANIP_EXTRA_SPACE	0x60
#define BOARD_DATA_ALIGN	0x40
#define STD_FRAME		1526
#define STD_CHARGE_MAX		3072
#define MAX_FRAME		9600
/* WireGuard's seal: padding to 16 bytes and a 16-byte tag. */
#define SEAL_GROWTH		31

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned int gfp_t;
typedef void *t_Handle;
typedef uint32_t t_Error;

#define likely(x)		__builtin_expect(!!(x), 1)
#define unlikely(x)		__builtin_expect(!!(x), 0)
#define __cold
#define __percpu
#define ALIGN(x, a)		(((x) + (a) - 1) & ~((typeof(x))(a) - 1))
#define ALIGN_DOWN(x, a)	((x) & ~((typeof(x))(a) - 1))
#define ARRAY_SIZE(a)		(sizeof(a) / sizeof((a)[0]))
#define min(a, b)		((a) < (b) ? (a) : (b))
#define dev_err(dev, ...)	((void)(dev))
#define netdev_err(dev, ...)	((void)(dev))
#define DPA_ERROR(...)		((void)0)
#define printk(...)		((void)0)
#define ERR_PTR(err)		((void *)(intptr_t)(err))
#define GFP_KERNEL		0x10u
#define SUCCESS			0
#define FAILURE			-1
#define IF_TYPE_ETHERNET	(1 << 0)
#define RX			0

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL (line %d): ", __LINE__);		\
		fprintf(stderr, __VA_ARGS__);				\
		fputc('\n', stderr);					\
		_exit(1);						\
	}								\
} while (0)

struct skb_shared_info { unsigned char bytes[320]; };
#define SKB_DATA_ALIGN(x)	ALIGN((x), SMP_CACHE_BYTES)
#define SKB_WITH_OVERHEAD(x)	((x) - SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))
#define SKB_TRUESIZE(x)		((x) + SKB_DATA_ALIGN(SK_BUFF_SIZE) +		\
				 SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))

struct device { int unused; };
struct page;
struct bman_pool { int unused; };
struct dpa_bp {
	struct bman_pool *pool;
	u8 bpid;
	struct device *dev;
	union { int target_count; int config_count; };
	size_t size;
	u64 paddr;
	void (*free_buf_cb)(void *addr);
	int *percpu_count;
	unsigned long *percpu_spill;
};
struct mac_device { void *port_dev[2]; };
struct dpa_priv_s {
	struct dpa_bp *dpa_bp;
	size_t bp_count;
	struct mac_device *mac_dev;
};
struct net_device { void *priv; };
struct dpa_fq { u32 fqid; };
typedef struct { u8 bytes[32]; } fm_prs_result_t;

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

/* FMan's driver, as far as the end margin's setters read it. */
#define E_OK			0
#define E_INVALID_HANDLE	1
#define E_INVALID_OPERATION	2
#define E_INVALID_VALUE		3
#define SANITY_CHECK_RETURN_ERROR(cond, err) do { if (!(cond)) return (err); } while (0)
#define RETURN_ERROR(sev, err, msg)	return (err)
typedef enum { e_FM_PORT_TYPE_OH_OFFLINE_PARSING, e_FM_PORT_TYPE_RX,
	       e_FM_PORT_TYPE_RX_10G, e_FM_PORT_TYPE_TX } e_FmPortType;
typedef struct { uint16_t startMargins, endMargins; } t_FmSpBufMargins;
typedef struct { t_FmSpBufMargins bufMargins; } t_FmPortDriverParam;
typedef struct { e_FmPortType portType; t_FmPortDriverParam *p_FmPortDriverParam; } t_FmPort;
typedef struct { uint8_t id; uint16_t size; } t_FmExtPoolParams;
typedef struct {
	uint8_t numOfPoolsUsed;
	t_FmExtPoolParams extBufPool[FM_PORT_MAX_NUM_OF_EXT_POOLS];
} t_FmExtPools;
typedef struct { int unused; } t_FmBufferPrefixContent;
typedef struct {
	t_Handle h_Fm;
	struct { e_FmPortType portType; uint8_t portId; } portParams;
	uint8_t relativeProfileId;
	uint16_t liodnOffset;
	t_FmExtPools extBufPools;
} t_FmVspParams;
/* A storage profile: what FM_VSP_Config() was given, the end margin. */
typedef struct {
	void *p_FmVspEntryDriverParams;
	t_FmSpBufMargins bufMargins;
	t_FmVspParams params;
	bool init;
} t_FmVspEntry;
typedef struct { t_Handle h_Dev; } t_LnxWrpFmDev;
typedef struct {
	struct {
		struct {
			e_FmPortType portType;
			uint8_t portId;
			struct { struct { uint16_t liodnOffset; } rxParams; } specificParams;
		} param;
	} settings;
	t_Handle h_DfltVsp;
	t_LnxWrpFmDev *h_LnxWrpFmDev;
	t_FmBufferPrefixContent buffPrefixContent;
} t_LnxWrpFmPortDev;

static bool errata_a050385;
static bool fm_has_errata_a050385(void) { return errata_a050385; }
static void put_page(struct page *p) {}
static struct page *virt_to_head_page(const void *x) { return NULL; }
static int dpa_rx_extra_headroom = CONFIG_FSL_FM_RX_EXTRA_HEADROOM;
static void *netdev_priv(const struct net_device *d) { return d->priv; }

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

/* What the port is programmed with. */
static struct fm_port_params fm_rx;
static void fm_set_rx_port_params(struct fm_port *p, struct fm_port_params *params)
{
	fm_rx = *params;
}

/* The pools BMan knows, by pool ID. */
static struct dpa_bp *pools_by_id[64];
static struct dpa_bp *dpa_bpid2pool(int bpid) { return pools_by_id[bpid]; }

/* FMan's storage profiles, as cdx configures one. */
static t_FmVspEntry profile;
static bool profile_freed;
static t_Handle FM_VSP_Config(t_FmVspParams *params)
{
	memset(&profile, 0, sizeof(profile));
	profile.p_FmVspEntryDriverParams = &profile;
	profile.params = *params;
	return &profile;
}
static t_Error FM_VSP_ConfigBufferPrefixContent(t_Handle h, t_FmBufferPrefixContent *c)
{
	return E_OK;
}
static t_Error FM_VSP_Init(t_Handle h)
{
	((t_FmVspEntry *)h)->init = true;
	return E_OK;
}
static t_Error FM_VSP_Free(t_Handle h)
{
	profile_freed = true;
	return E_OK;
}

/* devman's record of a port. */
struct port_bman_pool_info { uint32_t pool_id, buf_size, count; uint64_t base_addr; };
#define MAX_PORT_BMAN_POOLS	8
struct eth_iface_info {
	uint32_t num_pools;
	struct port_bman_pool_info pool_info[MAX_PORT_BMAN_POOLS];
	t_Handle vsp_h;
};
struct dpa_iface_info {
	struct dpa_iface_info *next;
	uint32_t if_flags;
	struct eth_iface_info eth_info;
};
static struct dpa_iface_info *dpa_interface_info;

#include "dpaa_rx_pools_production.inc"

#ifndef HAVE_VSP_END_MARGIN
/* A driver without the setter configures no end margin. */
static t_Error FM_VSP_ConfigBufEndMargin(t_Handle h, uint16_t margin) { return E_OK; }
#endif

static struct device dev;
static struct bman_pool bman;

/* The pools the first port makes, with the receive headroom of the board's
 * buffer layout, each given a pool ID as dpa_bp_alloc() asks BMan for one. */
static struct dpa_bp *make_pools(size_t *count, unsigned int headroom)
{
	struct dpa_bp *pools;

#ifdef DPA_BP_END_MARGIN
	pools = dpa_priv_bp_probe(&dev, headroom, count);
	CHECK(pools && (uintptr_t)pools < (uintptr_t)-4095, "no receive pools were made");
#else
	static struct dpa_bp one;

	one.target_count = CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT;
	one.size = dpa_bp_size(NULL);
	pools = &one;
	*count = 1;
#endif
	for (size_t i = 0; i < *count; i++) {
		pools[i].pool = &bman;
		pools[i].bpid = 40 + i + 2 * (unsigned int)errata_a050385;
		pools[i].dev = &dev;
		pools_by_id[pools[i].bpid] = &pools[i];
	}
	return pools;
}

/* What an skb built over a buffer of @size is charged: build_skb()'s
 * truesize for the buffer's raw size, as _dpa_bp_add_8_bufs() builds it. */
static unsigned int charge(size_t size)
{
	size_t raw = SMP_CACHE_BYTES + (size & ~(size_t)(SMP_CACHE_BYTES - 1)) +
		     SKB_DATA_ALIGN(sizeof(struct skb_shared_info));

	return SKB_TRUESIZE(raw - SKB_DATA_ALIGN(sizeof(struct skb_shared_info)));
}

int main(void)
{
	struct dpa_buffer_layout_s layout = {
		.priv_data_size = DPA_RX_PRIV_DATA_SIZE, .parse_results = true,
		.time_stamp = true, .hash_results = true,
		.manip_extra_space = BOARD_MANIP_EXTRA_SPACE, .data_align = BOARD_DATA_ALIGN,
	};
	unsigned int headroom = dpa_get_headroom(&layout);
	struct dpa_fq errq = { 0x101 }, defq = { 0x100 };
	struct fm_port fmport;
	struct dpa_bp *pools;
	size_t count = 0;

	/* The classes. */
	pools = make_pools(&count, headroom);
	CHECK(count == 2, "the first port makes %zu receive pools, not a standard and a jumbo one",
	      count);
#ifdef DPA_BP_END_MARGIN
	CHECK(pools[0].size < pools[1].size, "the pools are not in ascending order of size: %zu, %zu",
	      pools[0].size, pools[1].size);
	CHECK(pools[1].size == dpa_bp_jumbo_size() &&
	      pools[1].size >= headroom + MAX_FRAME + DPA_BP_END_MARGIN,
	      "the jumbo pool's %zu-byte buffers do not hold a %u-byte frame whole",
	      pools[1].size, MAX_FRAME);
	CHECK(pools[0].size >= headroom + STD_FRAME + DPA_BP_END_MARGIN,
	      "the standard pool's %zu-byte buffers do not hold a %u-byte frame behind %u bytes of headroom",
	      pools[0].size, STD_FRAME, headroom);
	CHECK(DPA_BP_RAW(pools[0].size) <= PAGE_SIZE &&
	      PAGE_FRAG_CACHE_MAX_SIZE / DPA_BP_RAW(pools[0].size) ==
	      PAGE_FRAG_CACHE_MAX_SIZE / DPA_BP_RAW(ALIGN(headroom + STD_FRAME + DPA_BP_END_MARGIN,
						     SMP_CACHE_BYTES)),
	      "the standard pool's %zu-byte buffers fill a page fragment cache's page with fewer than fit",
	      pools[0].size);
	CHECK(charge(pools[0].size) <= STD_CHARGE_MAX,
	      "an skb over a standard buffer is charged %u bytes, more than %u",
	      charge(pools[0].size), STD_CHARGE_MAX);
	for (size_t i = 0; i < count; i++)
		CHECK(pools[i].target_count == CONFIG_FSL_DPAA_ETH_MAX_BUF_COUNT &&
		      pools[i].percpu_count && pools[i].free_buf_cb == _dpa_bp_free_pf &&
		      (i == 0 || pools[i].percpu_count != pools[i - 1].percpu_count),
		      "pool %zu does not keep a count of its own at one port's share", i);
	for (size_t i = 0; i < count; i++)
		CHECK(pools[i].percpu_spill && (void *)pools[i].percpu_spill != pools[i].percpu_count &&
		      (i == 0 || pools[i].percpu_spill != pools[i - 1].percpu_spill),
		      "pool %zu keeps no count of its own of the frames taken into a larger pool", i);
	printf("pools: standard %zu bytes (charged %u), jumbo %zu bytes (charged %u)\n",
	       pools[0].size, charge(pools[0].size), pools[1].size, charge(pools[1].size));
#endif

	/* The port, programmed with both, and the end margin a seal grows a
	 * frame into. */
	dpaa_eth_init_rx_port(&fmport, pools, count, &errq, &defq, &layout);
	CHECK(fm_rx.num_pools == count, "the port was given %u pools of %zu", fm_rx.num_pools, count);
	for (size_t i = 0; i < count; i++)
		CHECK(fm_rx.pool_param[i].id == pools[i].bpid && fm_rx.pool_param[i].size == pools[i].size,
		      "the port's pool %zu is %u of %u bytes, not %u of %zu", i, fm_rx.pool_param[i].id,
		      fm_rx.pool_param[i].size, pools[i].bpid, pools[i].size);
	CHECK(fm_rx.buf_end_margin >= SEAL_GROWTH && fm_rx.buf_end_margin % 16 == 0 &&
	      fm_rx.buf_end_margin <= 511,
	      "the port leaves %u bytes free at the end of a buffer: a seal grows a frame by %u, in 16-byte units up to 511",
	      fm_rx.buf_end_margin, SEAL_GROWTH);

#ifdef HAVE_PORT_END_MARGIN
	/* FMan's setters keep the end margin for FM_PORT_Init() and
	 * FM_VSP_Init(), for receive ports only, in 16-byte units. */
	{
		t_FmPortDriverParam param = { { 0, 0 } };
		t_FmPort rx = { e_FM_PORT_TYPE_RX_10G, &param }, tx = { e_FM_PORT_TYPE_TX, &param };
		t_FmVspEntry vsp = { .p_FmVspEntryDriverParams = &vsp };

		CHECK(FM_PORT_ConfigBufEndMargin(&rx, 32) == E_OK &&
		      param.bufMargins.endMargins == 32, "a receive port's end margin was not kept");
		CHECK(FM_PORT_ConfigBufEndMargin(&tx, 32) != E_OK,
		      "a transmit port took an end margin");
		CHECK(FM_PORT_ConfigBufEndMargin(&rx, 24) != E_OK &&
		      FM_PORT_ConfigBufEndMargin(&rx, 512) != E_OK &&
		      param.bufMargins.endMargins == 32, "a port took an end margin FMan cannot");
		CHECK(FM_VSP_ConfigBufEndMargin(&vsp, 48) == E_OK && vsp.bufMargins.endMargins == 48,
		      "a storage profile's end margin was not kept");
		CHECK(FM_VSP_ConfigBufEndMargin(&vsp, 40) != E_OK && vsp.bufMargins.endMargins == 48,
		      "a storage profile took an end margin FMan cannot");
	}
#endif

	/* The storage profile Wi-Fi egress copies are stored by: both pools,
	 * the end margin. */
	{
		t_LnxWrpFmDev fman = { &fman };
		t_LnxWrpFmPortDev rxport = { .h_DfltVsp = &rxport, .h_LnxWrpFmDev = &fman };
		struct mac_device mac = { { &rxport, NULL } };
		struct dpa_priv_s priv = { .dpa_bp = pools, .bp_count = count, .mac_dev = &mac };
		struct net_device net = { &priv };
		struct eth_iface_info eth = { 0 };

		rxport.settings.param.portType = e_FM_PORT_TYPE_RX;
		CHECK(dpa_add_virt_storage_profile(&net, &eth) == 0 && eth.vsp_h == &profile &&
		      profile.init && !profile_freed, "no storage profile for Wi-Fi egress");
		CHECK(profile.params.extBufPools.numOfPoolsUsed == count,
		      "Wi-Fi egress copies are stored in %u pools of the port's %zu",
		      profile.params.extBufPools.numOfPoolsUsed, count);
		for (size_t i = 0; i < count; i++)
			CHECK(profile.params.extBufPools.extBufPool[i].id == pools[i].bpid &&
			      profile.params.extBufPools.extBufPool[i].size == pools[i].size,
			      "the profile's pool %zu is not the port's", i);
		CHECK(profile.bufMargins.endMargins == fm_rx.buf_end_margin,
		      "Wi-Fi egress copies leave %u bytes free at a buffer's end, the port's frames %u",
		      profile.bufMargins.endMargins, fm_rx.buf_end_margin);
	}

#ifdef HAVE_POOL_INFO
	/* The port pool a pool of cdx's borrows its buffers' device from, by
	 * size: the jumbo pool for SEC's output and the fragments, which take
	 * whole frames. */
	{
		struct dpa_priv_s priv = { .dpa_bp = pools, .bp_count = count };
		struct dpa_iface_info port = { .if_flags = IF_TYPE_ETHERNET };
		struct port_bman_pool_info found;

		CHECK(get_eth_pool_info(&port.eth_info, &priv) == SUCCESS &&
		      port.eth_info.num_pools == count, "devman did not record the port's pools");
		dpa_interface_info = &port;
		CHECK(!get_phys_port_poolinfo_bysize(IPSEC_BUFSIZE, &found) &&
		      found.pool_id == pools[count - 1].bpid,
		      "SEC's output pool borrows from pool %u, not the jumbo pool %u", found.pool_id,
		      pools[count - 1].bpid);
		CHECK(IPSEC_BUFSIZE == pools[count - 1].size,
		      "SEC's output buffers are %zu bytes, the jumbo pool's %zu", (size_t)IPSEC_BUFSIZE,
		      pools[count - 1].size);
		CHECK(!get_phys_port_poolinfo_bysize(CDX_FRAG_BUFF_SIZE, &found) &&
		      found.pool_id == pools[count - 1].bpid && CDX_FRAG_BUFF_SIZE == pools[count - 1].size,
		      "the fragment pool borrows from pool %u, not the jumbo pool %u", found.pool_id,
		      pools[count - 1].bpid);
		CHECK(!get_phys_port_poolinfo_bysize(CDX_MAX_SG_BUFF_SIZE, &found) &&
		      found.pool_id == pools[0].bpid,
		      "SEC's scatter/gather pools find no port pool to borrow a device from");
		dpa_interface_info = NULL;
	}
#endif

#ifdef DPA_BP_END_MARGIN
	/* With erratum A050385, one pool, of the old standard size, a buffer to
	 * a page. */
	errata_a050385 = true;
	pools = make_pools(&count, headroom);
	CHECK(count == 1 && pools[0].size == DPA_BP_SIZE(DPA_BP_RAW_SIZE_STD),
	      "with erratum A050385 the first port makes %zu pools, the first of %zu bytes", count,
	      pools[0].size);
	errata_a050385 = false;
#endif

	puts("DPAA receive pools: every case holds");
	return 0;
}
