/*
 * Host harness for the format a frame needs to be sealed (cdx_wg_seal(),
 * cdx/cdx_wg.c), compiled from the source with cdx_wg_seal_slow(), the
 * path a frame the seal declines takes.
 *
 * The seal reads and rewrites a frame as one buffer and sends its FD on with
 * the format it came with: a scatter/gather frame would have its table
 * sealed as if it were the frame, and the port would then read the
 * rewritten entries as buffer addresses. Such a frame is never handed to
 * the seal; the slow path drops it, counted.
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __be16;
typedef uint32_t __be32;

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define rcu_dereference(p) (p)
#define this_cpu_inc(v) ((v)++)
#define smp_processor_id() 0
#define phys_to_virt(a) ((void *)(uintptr_t)(a))
#define ETH_HLEN 14
#define DPAA_FWD_TX_QUEUES 4

enum qm_fd_format { qm_fd_contig = 0, qm_fd_contig_big = 2, qm_fd_sg = 4, qm_fd_sg_big = 6,
		    qm_fd_compound = 8 };

struct qm_fd {
	enum qm_fd_format format;
	u8 bpid;
	u16 offset;
	u32 length20;
	u32 cmd;
	u64 addr;
};

static u64 qm_fd_addr(const struct qm_fd *fd) { return fd->addr; }
static unsigned int dpa_fd_offset(const struct qm_fd *fd) { return fd->offset; }
static unsigned int dpa_fd_length(const struct qm_fd *fd) { return fd->length20; }

struct net_device { int ifindex; };
struct dpa_bp { size_t size; };
struct qman_fq { u32 fqid; };
struct eth_iface_info { struct qman_fq fwd_tx_fqinfo[DPAA_FWD_TX_QUEUES]; };
struct cdx_wg_dev_pc { unsigned long sealed, slow, tx_fail, down; };
struct cdx_wg_dev;
struct cdx_wg_sealq {
	struct qman_fq fq; struct cdx_wg_dev *w; u32 gen; struct cdx_wg_dev_pc *pc; unsigned int cpu;
};
struct cdx_wg_dev { unsigned int nq; struct cdx_wg_sealq *sq; struct cdx_wg_dev_pc *pc; };

struct wg_fastpath_outer;
struct wg_fastpath_tx {
	struct net_device *dev;
	unsigned int off, len;
	__be32 saddr, daddr;
	__be16 sport, dport;
};
typedef bool (*wg_fastpath_can_tx_t)(const struct net_device *dev);
typedef bool (*wg_fastpath_may_send_t)(const struct wg_fastpath_outer *o, unsigned long *cookie);

struct cdx_wg_ops {
	int (*seal)(struct net_device *wg_dev, wg_fastpath_can_tx_t can_tx,
		    wg_fastpath_may_send_t may_send, u8 *buf, unsigned int off, unsigned int len,
		    unsigned int size, struct wg_fastpath_tx *tx);
};

struct ethhdr { u8 h_dest[6], h_source[6]; __be16 h_proto; };
struct sk_buff { __be16 protocol; unsigned int len; };

/* What the seal and the queues saw. */
static unsigned int seals, enqueued, released, xmits;
static struct qm_fd last_enqueued;
static struct net_device port = { 7 }, wg = { 9 };
static struct eth_iface_info eth;

static int seal(struct net_device *wg_dev, wg_fastpath_can_tx_t can_tx,
		wg_fastpath_may_send_t may_send, u8 *buf, unsigned int off, unsigned int len,
		unsigned int size, struct wg_fastpath_tx *tx)
{
	/* Seals whatever it is given, as one buffer. */
	seals++;
	memset(buf + off, 0xa5, len);
	tx->dev = &port;
	tx->off = off - 44;
	tx->len = len + 60;
	return 0;
}

static const struct cdx_wg_ops ops = { .seal = seal };
static const struct cdx_wg_ops *cdx_wg_ops = &ops;

static bool cdx_wg_can_tx(const struct net_device *dev) { return true; }
static bool cdx_wg_may_send(const struct wg_fastpath_outer *o, unsigned long *cookie) { return true; }
static void cdx_wg_steer_note(struct net_device *dev, const struct wg_fastpath_tx *tx) {}

static struct eth_iface_info *cdx_wg_port(const struct net_device *dev, void *unused)
{
	return dev == &port ? &eth : NULL;
}

static int cdx_wg_enqueue(struct qman_fq *fq, const struct qm_fd *fd)
{
	enqueued++;
	last_enqueued = *fd;
	return 0;
}

static void dpa_fd_release(const struct net_device *dev, const struct qm_fd *fd)
{
	released++;
}

static struct sk_buff *netdev_alloc_skb(struct net_device *dev, unsigned int len)
{
	struct sk_buff *skb = calloc(1, sizeof(*skb));

	if (!skb)
		abort();
	return skb;
}

static void skb_put_data(struct sk_buff *skb, const void *data, unsigned int len) { skb->len = len; }
static void skb_reset_mac_header(struct sk_buff *skb) {}
static void skb_reset_network_header(struct sk_buff *skb) {}

/* The device's transmit, through what fragments a packet above its MTU
 * (cpu_egress_xmit.py proves that). */
static bool cdx_cpu_egress_xmit(struct sk_buff *skb, unsigned int l2_len)
{
	xmits++;
	free(skb);
	return true;
}

#include "wireguard_seal_format_production.inc"

static int failed;

static void expect(bool ok, const char *what)
{
	if (!ok) {
		printf("FAIL: %s\n", what);
		failed = 1;
	}
}

static void reset(void)
{
	seals = enqueued = released = xmits = 0;
	memset(&last_enqueued, 0, sizeof(last_enqueued));
}

/* One frame through the seal queue's dequeue: the seal, else the slow path. */
static bool dequeue(struct cdx_wg_sealq *sq, struct cdx_wg_dev *w, struct dpa_bp *bp,
		    const struct qm_fd *fd)
{
	bool sealed = cdx_wg_seal(sq, &wg, bp, fd);

	assert(sq->w == w);
	if (!sealed)
		cdx_wg_seal_slow(sq, &wg, fd);
	return sealed;
}

int main(void)
{
	static const enum qm_fd_format others[] = { qm_fd_contig_big, qm_fd_sg, qm_fd_sg_big,
						     qm_fd_compound };
	static u8 buffer[2048];
	struct cdx_wg_dev_pc pc = { 0 };
	struct cdx_wg_dev w = { .nq = 1, .pc = &pc };
	struct cdx_wg_sealq sq = { .w = &w, .pc = &pc };
	struct dpa_bp bp = { sizeof(buffer) };
	struct qm_fd fd = { .format = qm_fd_contig, .offset = 256, .length20 = 1000,
			    .addr = (uintptr_t)buffer };
	unsigned int i;

	w.sq = &sq;
	((struct ethhdr *)(buffer + 256))->h_proto = 8;

	reset();
	expect(dequeue(&sq, &w, &bp, &fd), "a contiguous frame was not sealed");
	expect(seals == 1 && enqueued == 1 && last_enqueued.format == qm_fd_contig &&
	       last_enqueued.offset == 212 && last_enqueued.length20 == 1060,
	       "a contiguous frame was not sent as the seal left it");

	for (i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
		reset();
		memset(&pc, 0, sizeof(pc));
		memset(buffer, 0x3c, sizeof(buffer));
		fd.format = others[i];
		expect(!dequeue(&sq, &w, &bp, &fd), "a frame not contiguous was sealed");
		expect(!seals, "a frame not contiguous was handed to the seal");
		expect(buffer[256] == 0x3c, "a frame not contiguous was written");
		expect(!enqueued && !xmits && released == 1 && pc.tx_fail == 1 && !pc.slow,
		       "a frame not contiguous was not dropped, once and counted, by the slow path");
	}
	if (!failed)
		printf("only a contiguous frame is sealed\n");
	return failed;
}
