/* Host harness for a WireGuard steer queue's teardown
 * (wireguard_steer_teardown.py).
 *
 * The production code -- cdx's steer install, hold and clear, its dequeue
 * callback and queue drain, and the SDK's portal rings, dequeue and message
 * dispatch, frame-queue lookup, management commands and enqueues -- runs
 * against a modelled QMan with one software portal per CPU. The model is
 * register-level: QMan writes dequeue and message ring entries with their valid
 * bits, takes enqueue commands by theirs, answers management commands in the
 * response registers, and reads the consumer indices the SDK writes. Each CPU's
 * interrupt handler and portal NAPI run whenever the code under test sleeps or
 * waits, unless the scenario has muted that CPU's portal interrupt; while it
 * spins, QMan alone moves on.
 *
 * Only what the steer's frames meet is modelled: frames the classifier
 * enqueues while the steer's entry is linked; dequeues onto the portals whose
 * channel a queue is on, a pool channel's onto every one; order restoration,
 * the frames sent on through the port's forwarding queues, which transmit them
 * and give their buffers back; retirement, its notifications, and volatile
 * dequeues. Where the reference manual this tree has no copy of would decide,
 * the model takes NXP's own shutdown sequence's reading (qm_shutdown_fq()): an
 * order restoration point whose queue is retired rejects what is sent on it
 * (ORPWINDOW_RETIRED), and its held fragments come back as rejections before
 * the FQRL.
 *
 * QMan's side of each invariant is checked as it is reached: nothing is taken
 * out of service, or released, while a ring still holds anything naming it; no
 * frame is dispatched to an object other than the one it was queued for; no
 * order restoration command names a queue out of service, or settles a
 * sequence number its current restoration point never gave out; no rejection
 * names the queue whose restoration point it is about, which it can outlive;
 * every buffer comes back; and nothing waits without bound.
 */
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- What the production code takes from the kernel ---- */

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
typedef u64 dma_addr_t;
typedef u32 __be32;
typedef u16 __be16;
typedef struct { int unused; } spinlock_t;
typedef struct { int unused; } raw_spinlock_t;
struct list_head { struct list_head *next, *prev; };
struct rb_node { int unused; };
struct cpumask { unsigned long bits; };
typedef struct cpumask cpumask_t;
#define for_each_cpu(cpu, mask) \
	for ((cpu) = 0; (cpu) < NCPU; (cpu)++) if ((mask)->bits & (1UL << (cpu)))
struct device { int unused; };
struct platform_device { struct device dev; };
struct napi_struct { int unused; };
struct net_device { void *priv; const char *name; };
/* cdx as a loaded module: live, or in its init or exit, when the kernel frees
 * it whatever its count. */
struct module { int state; };
enum { MODULE_STATE_LIVE, MODULE_STATE_COMING, MODULE_STATE_GOING };
static struct module this_module = { MODULE_STATE_LIVE };
#define MODULE			1

#define NCPU			4
#define NR_CPUS			NCPU
#define __iomem
#define __packed		__attribute__((packed))
#define __aligned(x)		__attribute__((aligned(x)))
#define ____cacheline_aligned	__attribute__((aligned(64)))
#define __maybe_unused		__attribute__((unused))
#define __always_unused		__attribute__((unused))
#define noinline		__attribute__((noinline))
#define fallthrough		__attribute__((__fallthrough__))
#define __percpu
#define __rcu
#define register
#define likely(x)		(x)
#define unlikely(x)		(x)
#define GENMASK(h, l)		(((~0U) << (l)) & (~0U >> (31 - (h))))
#define BIT(n)			(1UL << (n))
#define ARRAY_SIZE(a)		(sizeof(a) / sizeof((a)[0]))
#define min(a, b)		((a) < (b) ? (a) : (b))
#define min_t(t, a, b)		((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define max(a, b)		((a) > (b) ? (a) : (b))
#define container_of(p, t, m)	((t *)((char *)(p) - offsetof(t, m)))
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v)	(*(volatile __typeof__(x) *)&(x) = (v))
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v)	__atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define smp_wmb()		__atomic_thread_fence(__ATOMIC_RELEASE)
#define smp_rmb()		__atomic_thread_fence(__ATOMIC_ACQUIRE)
#define smp_mb()		__atomic_thread_fence(__ATOMIC_SEQ_CST)
/* The model keeps every field in CPU order. */
#define be16_to_cpu(x)		(x)
#define be32_to_cpu(x)		(x)
#define be64_to_cpu(x)		(x)
#define cpu_to_be16(x)		(x)
#define cpu_to_be32(x)		(x)
#define cpu_to_be64(x)		(x)
#define htons(x)		__builtin_bswap16(x)
#define ntohs(x)		__builtin_bswap16(x)
#define htonl(x)		__builtin_bswap32(x)
#define DPA_ASSERT(x)		do { } while (0)
#define lwsync()		do { } while (0)
#define hwsync()		do { } while (0)
#define rmb()			__atomic_thread_fence(__ATOMIC_ACQUIRE)
#define might_sleep()		assert(!irqs_off[current_cpu])
#define dcbf(p)			((void)(p))
#define dcbi(p)			((void)(p))
#define dcbt_ro(p)		((void)(p))
#define dcbt_rw(p)		((void)(p))
#define dcbit_ro(p)		((void)(p))
#define WARN_ON_ONCE(c)		(c)
#define spin_lock_init(l)	((void)(l))
#define spin_lock(l)		((void)(l))
#define spin_unlock(l)		((void)(l))
#define spin_lock_irqsave(l, f)	((void)(l), (f) = 0)
#define spin_unlock_irqrestore(l, f) ((void)(l), (void)(f))
#define raw_spin_lock_irqsave(l, f) ((void)(l), (f) = 0)
#define raw_spin_unlock_irqrestore(l, f) ((void)(l), (void)(f))
#define list_for_each_entry(pos, head, member) \
	for ((pos) = container_of((head)->next, __typeof__(*(pos)), member); \
	     &(pos)->member != (head); \
	     (pos) = container_of((pos)->member.next, __typeof__(*(pos)), member))
#define wake_up(q)		((void)(q))
#define wait_event(q, cond) \
	do { while (!(cond)) model_schedule(); } while (0)
#define wait_event_interruptible(q, cond) \
	({ while (!(cond)) model_schedule(); 0; })
#define dma_map_single(d, p, s, dir) ((dma_addr_t)(uintptr_t)(p))
#define dma_mapping_error(d, a)	((void)(d), (void)(a), 0)
#define DMA_TO_DEVICE		1
#define NSEC_PER_USEC		1000ULL
#define NSEC_PER_MSEC		1000000ULL
#define NSEC_PER_SEC		1000000000ULL
#define USEC_PER_SEC		1000000UL
#define div_u64(a, b)		((u64)(a) / (b))
#define GFP_KERNEL		0
#define upper_32_bits(v)	((u32)((u64)(v) >> 32))
#define lower_32_bits(v)	((u32)(v))
#define IS_ERR(p)		((unsigned long)(p) >= (unsigned long)-4095)
#define PTR_ERR(p)		((long)(p))
#define ERR_PTR(e)		((void *)(long)(e))
#define MAX_IRQNAME		16
#define THIS_MODULE		(&this_module)
#define be24_to_cpu(x)		(x)
#define U8_MAX			0xff
typedef struct { int counter; } atomic_t;
#define atomic_set(v, i)	__atomic_store_n(&(v)->counter, (i), __ATOMIC_RELAXED)
#define atomic_inc(v)		__atomic_fetch_add(&(v)->counter, 1, __ATOMIC_RELAXED)
#define atomic_xchg(v, i)	__atomic_exchange_n(&(v)->counter, (i), __ATOMIC_SEQ_CST)

#define CONFIG_FSL_QMAN_FQ_LOOKUP	1
#define CONFIG_FSL_DPA_CAN_WAIT		1
#define CONFIG_FSL_DPA_CAN_WAIT_SYNC	1
#define CONFIG_FSL_DPA_PORTAL_SHARE	1
#define CONFIG_FSL_ASK_QMAN_PORTAL_NAPI	1

static void model_log(const char *fmt, ...);
static void model_bug(const char *what, const char *where);
static void model_schedule(void);
#define pr_err(...)			model_log(__VA_ARGS__)
#define pr_crit(...)			model_log(__VA_ARGS__)
#define pr_warn(...)			model_log(__VA_ARGS__)
#define pr_info(...)			model_log(__VA_ARGS__)
#define pr_debug(...)			do { } while (0)
#define pr_warn_ratelimited(...)	model_log(__VA_ARGS__)
#define pr_err_ratelimited(...)		model_log(__VA_ARGS__)
#define dev_err(d, ...)			model_log(__VA_ARGS__)
#define BUG_ON(c)	do { if (c) model_bug(#c, __func__); } while (0)

#include "wgst_qman.inc"

struct qm_portal_config { struct qman_portal_config public_cfg; };

/* The portal's registers, as the model answers them. */
static u32 model_readl(const volatile void *a);
static void model_writel(u32 v, volatile void *a);
static u8 model_readb(const volatile void *a);
#define __raw_readl(a)		model_readl(a)
#define __raw_writel(v, a)	model_writel((v), (a))
#define __raw_readb(a)		model_readb(a)
static void cpu_relax(void);
static void udelay(unsigned long us);
static void usleep_range(unsigned long lo, unsigned long hi);
static void synchronize_rcu(void);
static void synchronize_rcu_expedited(void);
static u64 now_ns;
static u64 ktime_get_ns(void) { return now_ns; }
/* What a queue's window of refused datagrams starts at (cdx_wg_rxq_create()). */
static unsigned long jiffies;
/* The CPUs: which runs the code now, with what masked. */
static int current_cpu;
static bool irqs_off[NCPU];
/* linux/iopoll.h, on the modelled clock. */
#define read_poll_timeout_atomic(op, val, cond, delay_us, timeout_us, delay_before_read, args...) \
	({ \
		u64 __timeout = now_ns + (u64)(timeout_us) * 1000; \
		for (;;) { \
			(val) = op(args); \
			if (cond) \
				break; \
			if (now_ns > __timeout) { \
				(val) = op(args); \
				break; \
			} \
			udelay(delay_us); \
		} \
		(cond) ? 0 : -ETIMEDOUT; \
	})

#include "wgst_private.inc"
#include "wgst_low.inc"

/* The retirement table: a handful of queues retire at once here. */
struct dpa_rbtree { struct qman_fq *fq[16]; };
static int fqtree_push(struct dpa_rbtree *t, struct qman_fq *fq)
{
	for (unsigned int i = 0; i < ARRAY_SIZE(t->fq); i++)
		if (t->fq[i] && t->fq[i]->fqid == fq->fqid)
			return -EBUSY;
	for (unsigned int i = 0; i < ARRAY_SIZE(t->fq); i++)
		if (!t->fq[i]) {
			t->fq[i] = fq;
			return 0;
		}
	model_bug("retirement table full", __func__);
	return -ENOMEM;
}
static void fqtree_del(struct dpa_rbtree *t, struct qman_fq *fq)
{
	for (unsigned int i = 0; i < ARRAY_SIZE(t->fq); i++)
		if (t->fq[i] == fq)
			t->fq[i] = NULL;
}
static struct qman_fq *fqtree_find(struct dpa_rbtree *t, u32 fqid)
{
	for (unsigned int i = 0; i < ARRAY_SIZE(t->fq); i++)
		if (t->fq[i] && t->fq[i]->fqid == fqid)
			return t->fq[i];
	return NULL;
}

static u64 masked_since[NCPU];
static int preempt;

static unsigned long model_irq_save(void)
{
	unsigned long was = irqs_off[current_cpu];

	if (!was)
		masked_since[current_cpu] = now_ns;
	irqs_off[current_cpu] = true;
	return was;
}
#define PORTAL_IRQ_LOCK(p, f)	do { (void)(p); (f) = model_irq_save(); } while (0)
#define PORTAL_IRQ_UNLOCK(p, f)	do { (void)(p); irqs_off[current_cpu] = (f); } while (0)
#define FQLOCK(fq)		((void)(fq))
#define FQUNLOCK(fq)		((void)(fq))

void *affine_portals[NR_CPUS];
/* The portal of the CPU the code runs on, the CPU kept. */
static struct qman_portal *get_affine_portal(void)
{
	preempt++;
	return affine_portals[current_cpu];
}
static void put_affine_portal(void)
{
	assert(preempt > 0);
	preempt--;
}

static void *lookup[64];
static void **qman_fq_lookup_table = lookup;
static size_t qman_fq_lookup_table_size = ARRAY_SIZE(lookup);
static int fq_hash_table_lock;
static int affine_queue;
static qman_cb_dc_ern cb_dc_ern;
static u8 num_ceetms;
u16 qm_channel_pool1 = 0x21;

static inline void set_bits(unsigned long mask, volatile unsigned long *p) { *p |= mask; }
static inline void clear_bits(unsigned long mask, volatile unsigned long *p) { *p &= ~mask; }

/* What safe_copy_dqrr() orders on the SoC with a data dependency. */
static void safe_copy_dqrr(struct qm_dqrr_entry *dst, const struct qm_dqrr_entry *src)
{
	memcpy(dst, src, 32);
}

#include "wgst_high.inc"

static struct qman_portal portals[NCPU];

/* ---- What cdx takes from the rest of cdx ---- */

#define DPAA_FWD_TX_QUEUES		8
#define NUM_PKT_DATA_LINES_IN_CACHE	2
#define NUM_ANN_LINES_IN_CACHE		1
#define UNSPECIFIED			0
#define EN_EHASH_DELETE_UNSYNCED	7
#define alloc_percpu(t)			((t *)calloc(1, sizeof(t)))
#define free_percpu(p)			free(p)
#define this_cpu_inc(x)			((x)++)
#define kzalloc(s, g)			calloc(1, (s))
#define kfree(p)			free(p)

struct hw_ct { u32 fqid; bool linked; u64 next_ns; };
struct cdx_wg_dev { struct net_device *dev; unsigned int state; u32 gen; int rx_cpu; };
struct dpa_priv_s { u16 channel; };
static void *netdev_priv(const struct net_device *d) { return d->priv; }
static const char *netdev_name(const struct net_device *d) { return d->name; }

static unsigned int wg_rx_spread = 1;
static unsigned int cdx_wg_steer_cpu;
static struct qman_cgr cdx_wg_rx_cgr = { .cgrid = 9 };
static unsigned int module_pins;
static int rcu_depth;
static void rcu_read_lock(void) { rcu_depth++; }
static void rcu_read_unlock(void) { assert(rcu_depth > 0); rcu_depth--; }
static void violation(const char *fmt, ...);
/* A pin keeps cdx's code under a queue left in service only while cdx is live:
 * in its init or exit the module goes anyway. */
static void __module_get(struct module *m)
{
	assert(m == THIS_MODULE);
	if (m->state != MODULE_STATE_LIVE)
		violation("a queue was left in service while cdx was not live: the module is freed whatever its count, and QMan calls into freed text");
	module_pins++;
}
static bool cdx_ft_failed(void) { return false; }
/* The scenarios run as the control mutex's holder. */
static void cdx_ft_assert_held(void) { }
static void cdx_create_type_fqid_info_in_procfs(struct qman_fq *fq, int dir, void *e, void *a)
{
	(void)fq; (void)dir; (void)e; (void)a;
}
static void cdx_remove_fqid_info_in_procfs(u32 fqid) { (void)fqid; }
static void synchronize_net(void);

static const cpumask_t affine_mask = { (1UL << NCPU) - 1 };
const cpumask_t *qman_affine_cpus(void) { return &affine_mask; }
u16 qman_affine_channel(unsigned int cpu) { return (u16)cpu; }
static unsigned int cpumask_weight(const struct cpumask *m) { return __builtin_popcountl(m->bits); }
static unsigned int cpumask_nth(unsigned int n, const struct cpumask *m)
{
	for (unsigned int cpu = 0; cpu < NCPU; cpu++)
		if ((m->bits & (1UL << cpu)) && !n--)
			return cpu;
	return NCPU;
}

#include "wgst_cdx_types.inc"

static void cdx_wg_rxq_rx(struct cdx_wg_rxq *q, const struct qm_fd *fd, struct cdx_wg_seq *s);
static int cdx_ehash_steer4_add(struct net_device *in, __be32 saddr, __be32 daddr, __be16 sport,
				__be16 dport, u32 fqid, struct hw_ct **out);
static int cdx_ehash_steer_del(struct hw_ct *ct);

#include "wireguard_punt_meter.h"
#include "wgst_cdx.inc"

/* ======================================================================== */
/* The model                                                                 */
/* ======================================================================== */

#define POOL		0x21	/* the port's pool channel, every portal's */
#define TX_CHANNEL	0x40	/* a port's transmit channel: frames leave */
#define FQID_BASE	0x100
#define MFQS		48
#define FRAMES		1024
#define SEQS		4096
#define BUFS		65536
#define BUF_BASE	0x1000000ULL
#define DEQ_BURST	2	/* frames QMan hands one portal per step */
#define FRAME_NS	40000	/* the classifier's pace: 25 frames a millisecond */
#define TICK_NS		50000
#define MS		1000000ULL
#define SEC		(1000 * MS)
/* Longer than any wait a teardown could mean to make. */
#define TEARDOWN_BOUND	(60 * SEC)
/* A CPU spinning this long with interrupts masked is a hard lockup. */
#define MASKED_BOUND	(1 * SEC)

enum { MF_FREE, MF_OOS, MF_SCHED, MF_RETIRED };
enum { SEQ_NONE, SEQ_GIVEN, SEQ_SETTLED };

/* A frame the ORL holds until the sequence before it is settled. */
struct mfrag { u32 rel; u32 buf; u32 target; u32 tag; u8 verb; u16 seqnum; int cpu; };

/* QMan's state for one FQID. */
static struct mfq {
	int state;
	bool retiring, fqrl_owed;
	int retire_cpu;
	u16 channel;
	u32 context_b;
	bool orp, holdactive;
	unsigned int life;
	u32 frames[FRAMES];
	unsigned int head, count;
	/* The restoration point of the current life. */
	u16 seq_start;
	u32 issued, nesn;
	u8 seq[SEQS];
	struct mfrag orl[2048];
	unsigned int norl;
	/* Hold-active: entries in a portal's ring keep it active there. */
	int held_cpu;
	unsigned int held;
} mfqs[MFQS];

/* Every INITFQ starts a life: the FQID, the lookup key its descriptor names
 * and the object that held that key then. */
static struct { u32 fqid, key; const struct qman_fq *obj; } lives[2048];
static unsigned int nlives = 1;

static struct { unsigned int life; bool out; } bufs[BUFS];
static unsigned int nbufs, returned;

/* A message QMan has for a portal's ring, and what it names. */
struct mmsg { struct qm_mr_entry e; const void *issuer; };

static struct mport {
	/* Enqueue ring: the next entry QMan takes, the valid bit it expects. */
	u8 eq_ci, eq_vbit;
	/* Dequeue ring: written, consumed (DCA), in between. */
	u8 dq_pi, dq_ci, dq_vbit;
	unsigned int dq_fill;
	bool dq_done[QM_DQRR_SIZE];
	bool dq_held[QM_DQRR_SIZE];
	/* Message ring, and what waits for room in it. */
	u8 mr_pi, mr_ci, mr_vbit;
	struct mmsg mr_meta[QM_MR_SIZE];
	struct mmsg backlog[512];
	unsigned int nbacklog;
	bool vdq;
	u32 vdq_fqid;
	u8 mc_vbit, mc_slot;
	/* Faults. */
	bool muted;
	u64 unmute_at;
	u32 eq_stall_until_retired;
	bool mc_silent;
	u64 mc_answer_at;
	bool in_handler;
} mp[NCPU];

static u8 ce_mem[NCPU][0x4000] __attribute__((aligned(0x4000)));
static u8 ci_mem[NCPU][0x4000] __attribute__((aligned(0x4000)));
static struct qm_portal_config pconfig[NCPU];
static struct platform_device pdev[NCPU];

static u32 no_fqrl_fqid;
static bool in_teardown;
static u64 teardown_start;
static u32 teardown_fqid;
static unsigned int spins;

/* ---- Findings ---- */

static struct { char text[240]; unsigned int count; } found[64];
static unsigned int nfound;
static const char *scenario;

static void report(void)
{
	for (unsigned int i = 0; i < nfound; i++)
		printf("VIOLATION (%ux): %s\n", found[i].count, found[i].text);
}

static void violation(const char *fmt, ...)
{
	char text[240];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	for (unsigned int i = 0; i < nfound; i++)
		if (!strcmp(found[i].text, text)) {
			found[i].count++;
			return;
		}
	if (nfound < ARRAY_SIZE(found)) {
		strcpy(found[nfound].text, text);
		found[nfound++].count = 1;
		printf("[%8.3f ms] VIOLATION: %s\n", now_ns / 1e6, text);
	}
}

/* What the code under test would never return from. */
static void fatal(const char *fmt, ...)
{
	char text[240];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	violation("%s", text);
	printf("%s: %u violations, the last unbounded\n", scenario, nfound);
	report();
	fflush(stdout);
	exit(1);
}

static void model_bug(const char *what, const char *where)
{
	fatal("BUG_ON(%s) in %s", what, where);
}

static unsigned int logged;
/* Holes said rejected one by one, and teardowns' summaries of them. */
static unsigned int hole_lines, hole_summaries;

static void model_log(const char *fmt, ...)
{
	char text[240];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	if (strstr(text, "no fq for dq"))
		violation("the SDK found no queue for a frame in cpu %d's dequeue ring and dropped it, its buffer never returned (QMan: no fq for dq)",
			  current_cpu);
	hole_lines += !!strstr(text, "rx order: hole ");
	hole_summaries += !!strstr(text, "holes of fqid");
	if (logged++ < 200)
		printf("[%8.3f ms] cpu%d: %s%s", now_ns / 1e6, current_cpu, text,
		       text[0] && text[strlen(text) - 1] == '\n' ? "" : "\n");
}

/* ---- FQIDs and lives ---- */

static struct mfq *mfq_of(u32 fqid)
{
	if (fqid < FQID_BASE || fqid >= FQID_BASE + MFQS)
		return NULL;
	return &mfqs[fqid - FQID_BASE];
}

static u32 key_of(u32 fqid)
{
	struct mfq *f = mfq_of(fqid);

	return f && f->life ? lives[f->life].key : 0;
}

int qman_alloc_fqid_range(u32 *result, u32 count, u32 align, int partial)
{
	(void)align; (void)partial;
	assert(count == 1);
	/* Lowest free first, as dpa_alloc's first fit over a sorted list. */
	for (unsigned int i = 0; i < MFQS; i++)
		if (mfqs[i].state == MF_FREE) {
			memset(&mfqs[i], 0, sizeof(mfqs[i]));
			mfqs[i].state = MF_OOS;
			*result = FQID_BASE + i;
			return 1;
		}
	return -ENOMEM;
}

static void names_check(u32 fqid, const char *what);

void qman_release_fqid_range(u32 fqid, unsigned int count)
{
	struct mfq *f = mfq_of(fqid);

	assert(count == 1 && f && f->state != MF_FREE);
	names_check(fqid, "released");
	if (f->state != MF_OOS)
		violation("fqid 0x%x released while QMan still has it in service", fqid);
	f->state = MF_FREE;
}

/* ---- Buffers ---- */

static u32 buf_new(unsigned int life)
{
	assert(nbufs < BUFS);
	bufs[nbufs].life = life;
	bufs[nbufs].out = true;
	return nbufs++;
}

static u32 buf_of(const struct qm_fd *fd)
{
	u64 addr = fd->addr;

	assert(addr >= BUF_BASE && (addr - BUF_BASE) % 64 == 0 && (addr - BUF_BASE) / 64 < nbufs);
	return (u32)((addr - BUF_BASE) / 64);
}

static void buf_fd(struct qm_fd *fd, u32 buf)
{
	memset(fd, 0, sizeof(*fd));
	fd->addr = BUF_BASE + (u64)buf * 64;
	fd->bpid = 1;
	fd->format = qm_fd_contig;
	fd->length20 = 64;
}

static void buf_release(const struct qm_fd *fd)
{
	u32 buf = buf_of(fd);

	if (!bufs[buf].out)
		violation("buffer %u given back twice", buf);
	bufs[buf].out = false;
	returned++;
}

/* ---- The rings ---- */

static struct qm_dqrr_entry *dq_entry(int cpu, unsigned int i)
{
	return (struct qm_dqrr_entry *)(ce_mem[cpu] + QM_CL_DQRR + i * 64);
}

static struct qm_eqcr_entry *eq_entry(int cpu, unsigned int i)
{
	return (struct qm_eqcr_entry *)(ce_mem[cpu] + QM_CL_EQCR + i * 64);
}

static struct qm_mr_entry *mr_entry(int cpu, unsigned int i)
{
	return (struct qm_mr_entry *)(ce_mem[cpu] + QM_CL_MR + i * 64);
}

static void mr_post(int cpu, const struct qm_mr_entry *e, const void *issuer)
{
	struct mport *m = &mp[cpu];

	assert(m->nbacklog < ARRAY_SIZE(m->backlog));
	m->backlog[m->nbacklog].e = *e;
	m->backlog[m->nbacklog++].issuer = issuer;
}

static void mr_flush(int cpu)
{
	struct mport *m = &mp[cpu];

	while (m->nbacklog && ((m->mr_pi - m->mr_ci) & (QM_MR_SIZE - 1)) < QM_MR_SIZE - 1) {
		struct qm_mr_entry *e = mr_entry(cpu, m->mr_pi);
		u8 verb = m->backlog[0].e.verb;

		*e = m->backlog[0].e;
		e->verb = 0;
		m->mr_meta[m->mr_pi] = m->backlog[0];
		e->verb = (verb & ~QM_MR_VERB_VBIT) | m->mr_vbit;
		m->mr_pi = (m->mr_pi + 1) & (QM_MR_SIZE - 1);
		if (!m->mr_pi)
			m->mr_vbit ^= QM_MR_VERB_VBIT;
		memmove(m->backlog, m->backlog + 1, --m->nbacklog * sizeof(m->backlog[0]));
	}
}

/* Each ring's unconsumed entries naming `fqid` (or its key). */
static void names_check(u32 fqid, const char *what)
{
	u32 key = key_of(fqid);

	for (int cpu = 0; cpu < NCPU; cpu++) {
		struct mport *m = &mp[cpu];
		unsigned int dq = 0, eq = 0, mr = 0, i, vbit;

		for (i = m->dq_ci; i != m->dq_pi; i = (i + 1) & (QM_DQRR_SIZE - 1)) {
			const struct qm_dqrr_entry *e = dq_entry(cpu, i);

			if (!m->dq_done[i] && (e->fqid == fqid ||
					       (!(e->stat & QM_DQRR_STAT_UNSCHEDULED) && key &&
						e->contextB == key)))
				dq++;
		}
		for (i = m->eq_ci, vbit = m->eq_vbit;;) {
			const struct qm_eqcr_entry *e = eq_entry(cpu, i);

			if ((e->__dont_write_directly__verb & QM_EQCR_VERB_VBIT) != vbit)
				break;
			if (e->fqid == fqid || e->tag == key ||
			    ((e->__dont_write_directly__verb & QM_EQCR_VERB_ORP) && e->orp == fqid))
				eq++;
			i = (i + 1) & (QM_EQCR_SIZE - 1);
			if (!i)
				vbit ^= QM_EQCR_VERB_VBIT;
			if (i == m->eq_ci)
				break;
		}
		for (i = m->mr_ci; i != m->mr_pi; i = (i + 1) & (QM_MR_SIZE - 1)) {
			const struct qm_mr_entry *e = &m->mr_meta[i].e;

			if (e->ern.fqid == fqid || (!(e->verb & 0x20) && (e->ern.orp == fqid ||
									  e->ern.tag == key)))
				mr++;
		}
		for (i = 0; i < m->nbacklog; i++) {
			const struct qm_mr_entry *e = &m->backlog[i].e;

			if (e->ern.fqid == fqid || (!(e->verb & 0x20) && (e->ern.orp == fqid ||
									  e->ern.tag == key)))
				mr++;
		}
		if (dq)
			violation("fqid 0x%x %s while cpu %d's dequeue ring still holds its frames",
				  fqid, what, cpu);
		if (eq)
			violation("fqid 0x%x %s while cpu %d's enqueue ring still holds commands naming it",
				  fqid, what, cpu);
		if (mr)
			violation("fqid 0x%x %s while cpu %d's message ring still holds messages naming it",
				  fqid, what, cpu);
	}
}

static void dq_write(int cpu, u32 fqid, struct mfq *f, u8 stat, bool frame)
{
	struct mport *m = &mp[cpu];
	struct qm_dqrr_entry *e = dq_entry(cpu, m->dq_pi);
	u32 buf = 0;

	memset(e, 0, sizeof(*e));
	if (frame) {
		buf = f->frames[f->head];
		f->head = (f->head + 1) % FRAMES;
		f->count--;
		buf_fd(&e->fd, buf);
		stat |= QM_DQRR_STAT_FD_VALID;
		if (f->orp) {
			assert(f->issued < SEQS);
			e->seqnum = (f->seq_start + f->issued) & QM_EQCR_SEQNUM_SEQMASK;
			f->seq[f->issued++] = SEQ_GIVEN;
		}
	}
	m->dq_held[m->dq_pi] = false;
	if (f->holdactive && !(stat & QM_DQRR_STAT_UNSCHEDULED)) {
		stat |= QM_DQRR_STAT_FQ_HELDACTIVE;
		f->held_cpu = cpu;
		f->held++;
		m->dq_held[m->dq_pi] = true;
	}
	e->stat = stat;
	e->fqid = fqid;
	e->contextB = f->context_b;
	m->dq_done[m->dq_pi] = false;
	e->verb = m->dq_vbit | QM_DQRR_VERB_FRAME_DEQUEUE;
	m->dq_pi = (m->dq_pi + 1) & (QM_DQRR_SIZE - 1);
	if (!m->dq_pi)
		m->dq_vbit ^= QM_DQRR_VERB_VBIT;
	m->dq_fill++;
}

static void dq_consume(int cpu, unsigned int idx)
{
	struct mport *m = &mp[cpu];

	assert(idx < QM_DQRR_SIZE && !m->dq_done[idx]);
	m->dq_done[idx] = true;
	if (m->dq_held[idx]) {
		struct mfq *f = mfq_of(dq_entry(cpu, idx)->fqid);

		assert(f && f->held);
		f->held--;
		m->dq_held[idx] = false;
	}
	while (m->dq_fill && m->dq_done[m->dq_ci]) {
		m->dq_ci = (m->dq_ci + 1) & (QM_DQRR_SIZE - 1);
		m->dq_fill--;
	}
}

/* ---- QMan ---- */

static void frame_enqueue(u32 fqid, u32 buf, const char *who)
{
	struct mfq *f = mfq_of(fqid);
	struct qm_fd fd;

	if (!f || f->state == MF_FREE || f->state == MF_OOS) {
		violation("%s enqueued to fqid 0x%x, out of service", who, fqid);
		buf_fd(&fd, buf);
		buf_release(&fd);
		return;
	}
	/* Transmitted; or tail-dropped by the steer queues' congestion group
	 * (CDX_WG_RX_QUEUE_FRAMES), FMan giving the buffer back. */
	if (f->channel == TX_CHANNEL || f->count >= 1024) {
		buf_fd(&fd, buf);
		buf_release(&fd);
		return;
	}
	f->frames[(f->head + f->count++) % FRAMES] = buf;
}

static void ern(int cpu, const struct qm_eqcr_entry *e, u8 rc, const void *issuer,
		const struct mfq *orp)
{
	struct qm_mr_entry m;
	u8 *orp_bytes = (u8 *)&m + offsetof(struct qm_mr_entry, ern.rc) + 1;

	memset(&m, 0, sizeof(m));
	m.ern.verb = e->__dont_write_directly__verb & ~QM_EQCR_VERB_VBIT;
	m.ern.seqnum = e->seqnum;
	m.ern.rc = rc;
	/* As QMan writes it, most significant byte first, whatever the CPU's
	 * byte order makes of the SDK's bit-field. */
	orp_bytes[0] = e->orp >> 16;
	orp_bytes[1] = e->orp >> 8;
	orp_bytes[2] = e->orp;
	m.ern.fqid = e->fqid;
	m.ern.tag = e->tag;
	m.ern.fd = e->fd;
	if (orp && issuer && issuer == lives[orp->life].obj)
		violation("a rejection on fqid 0x%x's restoration point is tagged with that queue itself (key %u): it can come back after the queue is released",
			  e->orp, e->tag);
	mr_post(cpu, &m, issuer);
}

static void orl_release(struct mfq *f)
{
	while (f->nesn < f->issued && f->seq[f->nesn] == SEQ_SETTLED) {
		for (unsigned int i = 0; i < f->norl;) {
			if (f->orl[i].rel != f->nesn) {
				i++;
				continue;
			}
			frame_enqueue(f->orl[i].target, f->orl[i].buf, "an order restoration point");
			f->orl[i] = f->orl[--f->norl];
		}
		f->nesn++;
	}
}

static void orp_command(int cpu, const struct qm_eqcr_entry *e, const void *issuer)
{
	u8 verb = e->__dont_write_directly__verb;
	bool frame = verb & QM_EQCR_VERB_CMD_ENQUEUE;
	u16 seq = e->seqnum & QM_EQCR_SEQNUM_SEQMASK;
	struct mfq *o = mfq_of(e->orp);
	const char *kind = frame ? "frame" : "hole";
	u32 rel;

	if (!o || o->state == MF_FREE || o->state == MF_OOS) {
		violation("cpu %d's %s names fqid 0x%x as its restoration point, out of service",
			  cpu, kind, e->orp);
		if (frame)
			buf_release(&e->fd);
		return;
	}
	rel = (u16)(seq - o->seq_start) & QM_EQCR_SEQNUM_SEQMASK;
	if (rel >= o->issued || o->seq[rel] != SEQ_GIVEN) {
		violation("cpu %d's %s settles a sequence number fqid 0x%x's restoration point (life %u) never gave out",
			  cpu, kind, e->orp, o->life);
		ern(cpu, e, QM_MR_RC_ORPWINDOW_LATE, issuer, o);
		return;
	}
	o->seq[rel] = SEQ_SETTLED;
	if (o->state == MF_RETIRED) {
		ern(cpu, e, QM_MR_RC_ORPWINDOW_RETIRED, issuer, o);
		return;
	}
	if (e->seqnum & QM_EQCR_SEQNUM_NESN) {
		for (u32 r = o->nesn; r < rel; r++)
			if (o->seq[r] == SEQ_GIVEN)
				o->seq[r] = SEQ_SETTLED;
	}
	if (frame) {
		assert(o->norl < ARRAY_SIZE(o->orl));
		o->orl[o->norl++] = (struct mfrag){ .rel = rel, .buf = buf_of(&e->fd),
			.target = e->fqid, .tag = e->tag, .verb = verb & ~QM_EQCR_VERB_VBIT,
			.seqnum = e->seqnum, .cpu = cpu };
	}
	orl_release(o);
}

static void eq_take(int cpu)
{
	struct mport *m = &mp[cpu];
	struct mfq *stall = mfq_of(m->eq_stall_until_retired);

	if (stall && stall->state != MF_RETIRED && stall->state != MF_OOS)
		return;
	m->eq_stall_until_retired = 0;
	for (;;) {
		struct qm_eqcr_entry *e = eq_entry(cpu, m->eq_ci);
		u8 verb = e->__dont_write_directly__verb;
		const void *issuer;

		if ((verb & QM_EQCR_VERB_VBIT) != m->eq_vbit)
			break;
		/* A command may be rejected, and its rejection needs room in
		 * the portal's message ring: none, and QMan takes no more. */
		if (m->nbacklog)
			break;
		issuer = e->tag < ARRAY_SIZE(lookup) ? lookup[e->tag] : NULL;
		if (verb & QM_EQCR_VERB_ORP)
			orp_command(cpu, e, issuer);
		else if (verb & QM_EQCR_VERB_CMD_ENQUEUE)
			frame_enqueue(e->fqid, buf_of(&e->fd), "a CPU");
		m->eq_ci = (m->eq_ci + 1) & (QM_EQCR_SIZE - 1);
		if (!m->eq_ci)
			m->eq_vbit ^= QM_EQCR_VERB_VBIT;
		*(u32 *)(ce_mem[cpu] + QM_CL_EQCR_CI_CENA) = m->eq_ci;
	}
}

/* The ORL's fragments come back as rejections, then the FQRL. */
static void orl_flush(struct mfq *f, u32 fqid)
{
	for (unsigned int i = 0; i < f->norl; i++) {
		struct qm_eqcr_entry e;

		memset(&e, 0, sizeof(e));
		e.__dont_write_directly__verb = f->orl[i].verb;
		e.seqnum = f->orl[i].seqnum;
		e.orp = fqid;
		e.fqid = f->orl[i].target;
		e.tag = f->orl[i].tag;
		buf_fd(&e.fd, f->orl[i].buf);
		ern(f->orl[i].cpu, &e, QM_MR_RC_ORPWINDOW_RETIRED,
		    e.tag < ARRAY_SIZE(lookup) ? lookup[e.tag] : NULL, f);
	}
	f->norl = 0;
	if (fqid != no_fqrl_fqid) {
		struct qm_mr_entry m;

		memset(&m, 0, sizeof(m));
		m.fq.verb = QM_MR_VERB_FQRL;
		m.fq.fqid = fqid;
		m.fq.contextB = f->context_b;
		mr_post(f->retire_cpu, &m, NULL);
		f->fqrl_owed = false;
	} else {
		f->fqrl_owed = true;
	}
}

static void retired(struct mfq *f, u32 fqid)
{
	f->state = MF_RETIRED;
	f->retiring = false;
	if (f->norl)
		orl_flush(f, fqid);
}

static void retirements(void)
{
	for (unsigned int i = 0; i < MFQS; i++) {
		struct mfq *f = &mfqs[i];
		struct qm_mr_entry m;

		if (!f->retiring || f->held)
			continue;
		memset(&m, 0, sizeof(m));
		m.fq.verb = QM_MR_VERB_FQRN;
		m.fq.fqs = (f->count ? QM_MR_FQS_NOTEMPTY : 0) | (f->norl ? QM_MR_FQS_ORLPRESENT : 0);
		m.fq.fqid = FQID_BASE + i;
		m.fq.contextB = f->context_b;
		mr_post(f->retire_cpu, &m, NULL);
		retired(f, FQID_BASE + i);
	}
}

/* The portal a pool channel's next frame goes to first: QMan hands each to
 * any portal with room, round robin here. */
static unsigned int rotation;
static void dequeues(void)
{
	for (unsigned int i = 0; i < MFQS; i++) {
		struct mfq *f = &mfqs[i];

		if (f->state != MF_SCHED || f->retiring || !f->count)
			continue;
		if (f->channel == TX_CHANNEL) {
			while (f->count) {
				struct qm_fd fd;

				buf_fd(&fd, f->frames[f->head]);
				buf_release(&fd);
				f->head = (f->head + 1) % FRAMES;
				f->count--;
			}
			continue;
		}
		for (int n = 0; n < NCPU && f->count; n++) {
			int cpu = (n + rotation) % NCPU;

			if (f->channel != POOL && f->channel != cpu)
				continue;
			if (f->holdactive && f->held && f->held_cpu != cpu)
				continue;
			for (int k = 0; k < DEQ_BURST && f->count && mp[cpu].dq_fill < 15; k++) {
				dq_write(cpu, FQID_BASE + i, f, f->count == 1 ? QM_DQRR_STAT_FQ_EMPTY : 0, true);
				if (f->channel == POOL)
					rotation++;
			}
		}
	}
	for (int cpu = 0; cpu < NCPU; cpu++) {
		struct mport *m = &mp[cpu];
		struct mfq *f = mfq_of(m->vdq_fqid);

		while (m->vdq && m->dq_fill < 15) {
			u8 stat = QM_DQRR_STAT_UNSCHEDULED;

			assert(f && f->state == MF_RETIRED);
			if (f->count <= 1) {
				stat |= QM_DQRR_STAT_FQ_EMPTY | QM_DQRR_STAT_DQCR_EXPIRED;
				m->vdq = false;
			}
			dq_write(cpu, m->vdq_fqid, f, stat, f->count > 0);
		}
	}
}

static void mc_initfq(int cpu, const struct qm_mcc_initfq *c, struct qm_mc_result *r, bool sched)
{
	struct mfq *f = mfq_of(c->fqid);

	if (!f || f->state != MF_OOS) {
		r->result = QM_MCR_RESULT_ERR_FQSTATE;
		return;
	}
	assert(!f->count && nlives < ARRAY_SIZE(lives));
	(void)cpu;
	f->state = sched ? MF_SCHED : MF_OOS;
	f->channel = c->fqd.dest.channel;
	f->context_b = c->fqd.context_b;
	f->orp = (c->we_mask & QM_INITFQ_WE_FQCTRL) && (c->fqd.fq_ctrl & QM_FQCTRL_ORP);
	f->holdactive = (c->we_mask & QM_INITFQ_WE_FQCTRL) && (c->fqd.fq_ctrl & QM_FQCTRL_HOLDACTIVE);
	f->life = nlives++;
	lives[f->life].fqid = c->fqid;
	lives[f->life].key = c->fqd.context_b;
	lives[f->life].obj = c->fqd.context_b < ARRAY_SIZE(lookup) ? lookup[c->fqd.context_b] : NULL;
	f->seq_start = (u16)(f->life * 0x200) & QM_EQCR_SEQNUM_SEQMASK;
	f->issued = f->nesn = 0;
	memset(f->seq, 0, sizeof(f->seq));
	f->norl = 0;
	f->held = 0;
	f->retiring = f->fqrl_owed = false;
}

/* A queue whose pending retirement meets a stale FQRNI for its FQID. */
static u32 stale_fqrni_fqid;

static void mc_retire(int cpu, u32 fqid, struct qm_mc_result *r)
{
	struct mfq *f = mfq_of(fqid);
	struct qm_mr_entry m;

	if (!f || f->state != MF_SCHED || f->retiring) {
		r->result = QM_MCR_RESULT_ERR_FQSTATE;
		return;
	}
	f->retire_cpu = cpu;
	f->retiring = true;
	/* Truly scheduled, or held active in a portal: the FQRN comes later. */
	if (f->count || f->held) {
		r->result = QM_MCR_RESULT_PENDING;
		/* An earlier owner's FQRNI for this FQID, late in the ring: it
		 * must not end this retirement. */
		if (fqid == stale_fqrni_fqid) {
			stale_fqrni_fqid = 0;
			memset(&m, 0, sizeof(m));
			m.fq.verb = QM_MR_VERB_FQRNI;
			m.fq.fqid = fqid;
			mr_post(cpu, &m, NULL);
		}
		return;
	}
	r->alterfq.fqs = f->norl ? QM_MR_FQS_ORLPRESENT : 0;
	/* At once: the answer says so, and an FQRNI follows in the portal's
	 * message ring. */
	memset(&m, 0, sizeof(m));
	m.fq.verb = QM_MR_VERB_FQRNI;
	m.fq.fqs = r->alterfq.fqs;
	m.fq.fqid = fqid;
	m.fq.contextB = f->context_b;
	mr_post(cpu, &m, NULL);
	retired(f, fqid);
}

/* A queue whose next out of service QMan refuses once, empty as it is. */
static u32 oos_refuse_fqid;

static void mc_oos(u32 fqid, struct qm_mc_result *r)
{
	struct mfq *f = mfq_of(fqid);

	if (fqid == oos_refuse_fqid) {
		oos_refuse_fqid = 0;
		r->result = QM_MCR_RESULT_ERR_NOTEMPTY;
		return;
	}
	if (!f || f->state != MF_RETIRED) {
		r->result = QM_MCR_RESULT_ERR_FQSTATE;
		return;
	}
	if (f->count || f->norl || f->fqrl_owed) {
		r->result = QM_MCR_RESULT_ERR_NOTEMPTY;
		return;
	}
	names_check(fqid, "taken out of service");
	f->state = MF_OOS;
}

static void mc_query_np(u32 fqid, struct qm_mc_result *r)
{
	struct mfq *f = mfq_of(fqid);

	if (!f) {
		r->result = QM_MCR_RESULT_ERR_FQID;
		return;
	}
	r->queryfq_np.state = f->state == MF_OOS ? QM_MCR_NP_STATE_OOS :
			      f->state == MF_RETIRED ? QM_MCR_NP_STATE_RETIRED :
			      QM_MCR_NP_STATE_TEN_SCHED;
	if (f->retiring)
		r->queryfq_np.state |= QM_MCR_NP_STATE_R;
	r->queryfq_np.frm_cnt = f->count;
}

/* Answers the command its valid bit marks as new, into the slot after the last
 * answer, while it answers that portal at all. */
static void mc_answer(int cpu)
{
	struct mport *m = &mp[cpu];
	struct qm_mc_command *cr = (struct qm_mc_command *)(ce_mem[cpu] + QM_CL_CR);
	struct qm_mc_result *rr = (struct qm_mc_result *)(ce_mem[cpu] + QM_CL_RR0);
	u8 verb = cr->__dont_write_directly__verb;
	struct qm_mc_result r;

	if (!verb || (verb & QM_MCC_VERB_VBIT) != m->mc_vbit)
		return;
	if (m->mc_silent && now_ns < m->mc_answer_at)
		return;
	memset(&r, 0, sizeof(r));
	r.verb = verb & QM_MCC_VERB_MASK;
	r.result = QM_MCR_RESULT_OK;
	switch (verb & QM_MCC_VERB_MASK) {
	case QM_MCC_VERB_INITFQ_SCHED:
	case QM_MCC_VERB_INITFQ_PARKED:
		mc_initfq(cpu, &cr->initfq, &r, (verb & QM_MCC_VERB_MASK) == QM_MCC_VERB_INITFQ_SCHED);
		break;
	case QM_MCC_VERB_ALTER_RETIRE:
		mc_retire(cpu, cr->alterfq.fqid, &r);
		break;
	case QM_MCC_VERB_ALTER_OOS:
		mc_oos(cr->alterfq.fqid, &r);
		break;
	case QM_MCC_VERB_QUERYFQ_NP:
		mc_query_np(cr->queryfq_np.fqid, &r);
		break;
	default:
		fatal("unmodelled management command 0x%02x", verb & QM_MCC_VERB_MASK);
	}
	rr[m->mc_slot ^ 1].verb = 0;
	rr[m->mc_slot] = r;
	m->mc_slot ^= 1;
	m->mc_vbit ^= QM_MCC_VERB_VBIT;
}

static bool stepping;
static void qman_step(void)
{
	if (stepping)
		return;
	stepping = true;
	for (int cpu = 0; cpu < NCPU; cpu++)
		mc_answer(cpu);
	for (int cpu = 0; cpu < NCPU; cpu++)
		eq_take(cpu);
	retirements();
	dequeues();
	for (int cpu = 0; cpu < NCPU; cpu++)
		mr_flush(cpu);
	stepping = false;
}

/* ---- Registers ---- */

static int portal_of(const volatile void *a, u8 (*mem)[0x4000], unsigned int *off)
{
	for (int cpu = 0; cpu < NCPU; cpu++)
		if ((const volatile u8 *)a >= mem[cpu] && (const volatile u8 *)a < mem[cpu] + 0x4000) {
			*off = (unsigned int)((const volatile u8 *)a - mem[cpu]);
			return cpu;
		}
	return -1;
}

static u32 model_readl(const volatile void *a)
{
	unsigned int off;
	int cpu = portal_of(a, ce_mem, &off);

	if (cpu >= 0)
		return *(const volatile u32 *)a;
	cpu = portal_of(a, ci_mem, &off);
	assert(cpu >= 0);
	switch (off) {
	case QM_REG_EQCR_CI_CINH:
		return mp[cpu].eq_ci;
	case QM_REG_DQRR_PI_CINH:
		return mp[cpu].dq_pi;
	case QM_REG_DQRR_CI_CINH:
		return mp[cpu].dq_ci;
	case QM_REG_MR_PI_CINH:
		/* The index and the wrap bit, which flips with the valid bit. */
		return mp[cpu].mr_pi | ((mp[cpu].mr_vbit & QM_MR_VERB_VBIT) ? 0 : QM_MR_SIZE);
	case QM_REG_MR_CI_CINH:
		return mp[cpu].mr_ci;
	default:
		return 0;
	}
}

static void model_writel(u32 v, volatile void *a)
{
	unsigned int off;
	int cpu = portal_of(a, ce_mem, &off);

	if (cpu >= 0) {
		*(volatile u32 *)a = v;
		return;
	}
	cpu = portal_of(a, ci_mem, &off);
	assert(cpu >= 0);
	switch (off) {
	case QM_REG_DQRR_DCAP:
		assert(!(v & (1 << 8)));
		dq_consume(cpu, v & (QM_DQRR_SIZE - 1));
		break;
	case QM_REG_DQRR_VDQCR: {
		struct mfq *f = mfq_of(v & QM_VDQCR_FQID_MASK);

		assert(!mp[cpu].vdq);
		/* Its one entry would carry no frame, which the classifier's
		 * queues' receive callbacks take for one. */
		if (f && !f->count)
			violation("cpu %d dequeued fqid 0x%x, empty: the completion carries no frame",
				  cpu, v & QM_VDQCR_FQID_MASK);
		mp[cpu].vdq = true;
		mp[cpu].vdq_fqid = v & QM_VDQCR_FQID_MASK;
		break;
	}
	case QM_REG_MR_CI_CINH:
		mp[cpu].mr_ci = v & (QM_MR_SIZE - 1);
		break;
	default:
		break;
	}
}

static u8 model_readb(const volatile void *a)
{
	unsigned int off;
	int cpu = portal_of(a, ce_mem, &off);

	assert(cpu >= 0);
	if (off >= QM_CL_RR0 && off < QM_CL_RR1 + 64)
		mc_answer(cpu);
	return *(const volatile u8 *)a;
}

/* ---- Time, and the CPUs ---- */

static void check_bounds(void)
{
	if (in_teardown && now_ns - teardown_start > TEARDOWN_BOUND) {
		struct mfq *f = mfq_of(teardown_fqid);

		fatal("the teardown of fqid 0x%x waited %llu s for QMan (retiring %d, state %d, %u frames, %s): it never returns",
		      teardown_fqid, (unsigned long long)(TEARDOWN_BOUND / SEC), f ? f->retiring : -1,
		      f ? f->state : -1, f ? f->count : 0,
		      f && f->fqrl_owed ? "its FQRL owed" : "no FQRL owed");
	}
	if (irqs_off[current_cpu] && now_ns - masked_since[current_cpu] > MASKED_BOUND)
		fatal("cpu %d spun %llu ms with its interrupts masked, waiting for QMan to answer: a hard lockup",
		      current_cpu, (unsigned long long)((now_ns - masked_since[current_cpu]) / MS));
}

static void ern_guard(int cpu)
{
	struct mport *m = &mp[cpu];

	for (unsigned int i = m->mr_ci; i != m->mr_pi; i = (i + 1) & (QM_MR_SIZE - 1)) {
		struct qm_mr_entry *e = mr_entry(cpu, i);
		const void *now;

		if (e->verb & 0x20)
			continue;
		now = e->ern.tag < ARRAY_SIZE(lookup) ? lookup[e->ern.tag] : NULL;
		if (!now) {
			violation("cpu %d's message ring holds a rejection tagged with key %u, which no queue holds any more: the SDK's dispatch would call through NULL",
				  cpu, e->ern.tag);
			/* What the SDK drops on the floor, rather than crash. */
			e->verb = (e->verb & QM_MR_VERB_VBIT) | QM_MR_VERB_FQRNI;
		} else if (now != m->mr_meta[i].issuer) {
			violation("cpu %d's message ring holds a rejection of one queue's command that the SDK will hand to another, now holding key %u",
				  cpu, e->ern.tag);
		}
	}
}

/* A CPU's portal interrupt handler and NAPI, as they run while it is not
 * running anything that masks them. */
static void run_cpu(int cpu)
{
	struct mport *m = &mp[cpu];
	struct qman_poll_ctx ctx;
	int was = current_cpu;
	unsigned long flags;

	if (m->muted || irqs_off[cpu] || m->in_handler)
		return;
	m->in_handler = true;
	current_cpu = cpu;
	memset(&ctx, 0, sizeof(ctx));
	ern_guard(cpu);
	flags = model_irq_save();
	__poll_portal_slow(&portals[cpu], QM_PIRQ_MRI);
	irqs_off[cpu] = flags;
	for (int n = 0; n < 8 && __poll_portal_fast(&portals[cpu], 16, false, &ctx); n++)
		;
	assert(!rcu_depth);
	current_cpu = was;
	m->in_handler = false;
}

static struct hw_ct entries[8];

static void classify(void)
{
	for (unsigned int i = 0; i < ARRAY_SIZE(entries); i++) {
		struct hw_ct *ct = &entries[i];

		if (!ct->linked)
			continue;
		for (int n = 0; ct->next_ns <= now_ns && n < 32; n++) {
			struct mfq *f = mfq_of(ct->fqid);

			ct->next_ns += FRAME_NS;
			frame_enqueue(ct->fqid, buf_new(f ? f->life : 0), "the classifier");
		}
		if (ct->next_ns <= now_ns)
			ct->next_ns = now_ns + FRAME_NS;
	}
}

static void timers(void)
{
	for (int cpu = 0; cpu < NCPU; cpu++)
		if (mp[cpu].muted && now_ns >= mp[cpu].unmute_at) {
			mp[cpu].muted = false;
			printf("[%8.3f ms] cpu%d: portal interrupt enabled again\n", now_ns / 1e6, cpu);
		}
}

static bool ticking;
static void model_tick(void)
{
	if (ticking)
		return;
	ticking = true;
	timers();
	classify();
	qman_step();
	for (int cpu = 0; cpu < NCPU; cpu++)
		run_cpu(cpu);
	qman_step();
	for (int cpu = 0; cpu < NCPU; cpu++)
		run_cpu(cpu);
	spins = 0;
	ticking = false;
}

static void cpu_relax(void)
{
	now_ns += 2000;
	qman_step();
	check_bounds();
	if (++spins > 2000000)
		fatal("cpu %d spun 4 s waiting for QMan", current_cpu);
}

static void udelay(unsigned long us)
{
	now_ns += us * 1000;
	qman_step();
	check_bounds();
}

static void usleep_range(unsigned long lo, unsigned long hi)
{
	(void)hi;
	assert(!irqs_off[current_cpu] && !rcu_depth);
	now_ns += lo * 1000;
	check_bounds();
	model_tick();
}

static void model_schedule(void)
{
	assert(!irqs_off[current_cpu]);
	now_ns += 100000;
	check_bounds();
	model_tick();
}

/* Every CPU passes a quiescent state: a muted one too, without polling. */
static void synchronize_net(void)
{
	assert(!irqs_off[current_cpu] && !rcu_depth);
	now_ns += MS;
	check_bounds();
	model_tick();
}

static void synchronize_rcu(void)
{
	synchronize_net();
}

/* The quiesce's grace period: one per wait for the portals. */
static unsigned int quiesces;
static void synchronize_rcu_expedited(void)
{
	quiesces++;
	synchronize_net();
}

static void model_run(u64 ns)
{
	u64 end = now_ns + ns;

	while (now_ns < end) {
		now_ns += TICK_NS;
		model_tick();
	}
}

/* ---- The stand-ins cdx calls ---- */

static int cdx_ehash_steer4_add(struct net_device *in, __be32 saddr, __be32 daddr, __be16 sport,
				__be16 dport, u32 fqid, struct hw_ct **out)
{
	(void)in; (void)saddr; (void)daddr; (void)sport; (void)dport;
	for (unsigned int i = 0; i < ARRAY_SIZE(entries); i++)
		if (!entries[i].linked) {
			entries[i] = (struct hw_ct){ .fqid = fqid, .linked = true, .next_ns = now_ns };
			*out = &entries[i];
			return 0;
		}
	return -ENOSPC;
}

static int cdx_ehash_steer_del(struct hw_ct *ct)
{
	assert(ct && ct->linked);
	ct->linked = false;
	return 0;
}

static struct qman_fq fwd[DPAA_FWD_TX_QUEUES];

/* A steered frame: one the raw forward sends on through the port's
 * forwarding queue, in order where the queue restores it; one in four goes to
 * the stack, giving its place up (the caller's cdx_wg_skip()). Each is checked
 * against the queue it was queued to. */
static void cdx_wg_rxq_rx(struct cdx_wg_rxq *q, const struct qm_fd *fd, struct cdx_wg_seq *s)
{
	u32 buf = buf_of(fd);
	unsigned int life = bufs[buf].life;
	int err = -ENODEV;

	if (lives[life].obj != &q->fq)
		violation("cpu %d dispatched a frame queued to fqid 0x%x (life %u) to the queue object that holds key %u now",
			  current_cpu, lives[life].fqid, life, lives[life].key);
	if (READ_ONCE(q->wg) && buf % 4) {
		if (s->owed) {
			err = cdx_wg_orp_enqueue(q, &fwd[q->txq], fd, 0, s->seq);
			s->owed = !!err;
		} else {
			err = cdx_wg_enqueue(&fwd[current_cpu & (DPAA_FWD_TX_QUEUES - 1)], fd);
		}
	}
	if (err)
		buf_release(fd);
}

static void fwd_ern(struct qman_portal *p, struct qman_fq *fq, const struct qm_mr_entry *msg)
{
	(void)p; (void)fq;
	buf_release(&msg->ern.fd);
}

/* ---- Scenarios ---- */

static struct dpa_priv_s port_priv = { .channel = POOL };
static struct net_device port = { .priv = &port_priv, .name = "eth4" };
static struct net_device wgdev = { .name = "wgt0" };
static struct cdx_wg_dev wgreg = { .dev = &wgdev, .state = 1, .gen = 1, .rx_cpu = -1 };

static void setup(void)
{
	for (int cpu = 0; cpu < NCPU; cpu++) {
		struct qman_portal *p = &portals[cpu];
		struct qm_portal *qp = &p->p;
		u8 *ce = ce_mem[cpu];

		qp->addr.addr_ce = ce;
		qp->addr.addr_ci = ci_mem[cpu];
		qp->eqcr.ring = (struct qm_eqcr_entry *)(ce + QM_CL_EQCR);
		qp->eqcr.cursor = qp->eqcr.ring;
		qp->eqcr.ci = 0;
		qp->eqcr.available = QM_EQCR_SIZE - 1;
		qp->eqcr.vbit = QM_EQCR_VERB_VBIT;
		qp->dqrr.ring = (const struct qm_dqrr_entry *)(ce + QM_CL_DQRR);
		qp->dqrr.cursor = qp->dqrr.ring;
		qp->dqrr.vbit = QM_DQRR_VERB_VBIT;
		qp->mr.ring = (const struct qm_mr_entry *)(ce + QM_CL_MR);
		qp->mr.cursor = qp->mr.ring;
		qp->mr.vbit = QM_MR_VERB_VBIT;
		/* qm_mc_init() on a portal that has answered nothing since reset. */
		qp->mc.cr = (struct qm_mc_command *)(ce + QM_CL_CR);
		qp->mc.rr = (struct qm_mc_result *)(ce + QM_CL_RR0);
		qp->mc.rridx = 1;
		qp->mc.vbit = QM_MCC_VERB_VBIT;
		p->use_eqcr_ci_stashing = 1;
		pconfig[cpu].public_cfg.cpu = cpu;
		pconfig[cpu].public_cfg.channel = cpu;
		p->config = &pconfig[cpu];
		p->pdev = &pdev[cpu];
		affine_portals[cpu] = p;
		mp[cpu].eq_vbit = QM_EQCR_VERB_VBIT;
		mp[cpu].dq_vbit = QM_DQRR_VERB_VBIT;
		mp[cpu].mr_vbit = QM_MR_VERB_VBIT;
		mp[cpu].mc_vbit = QM_MCC_VERB_VBIT;
		mp[cpu].mc_slot = 1;
	}
	/* The port's forwarding queues, on its transmit channel. */
	for (unsigned int i = 0; i < DPAA_FWD_TX_QUEUES; i++) {
		struct qm_mcc_initfq opts;

		fwd[i].cb.ern = fwd_ern;
		assert(!qman_create_fq(0, QMAN_FQ_FLAG_DYNAMIC_FQID, &fwd[i]));
		memset(&opts, 0, sizeof(opts));
		opts.fqid = fwd[i].fqid;
		opts.we_mask = QM_INITFQ_WE_DESTWQ;
		opts.fqd.dest.channel = TX_CHANNEL;
		assert(!qman_init_fq(&fwd[i], QMAN_INITFQ_FLAG_SCHED, &opts));
	}
	assert(!cdx_wg_holes_create());
}

static void steer_tuple(struct cdx_wg_steer *s, u16 sport)
{
	s->wg = &wgdev;
	s->port = &port;
	s->saddr = htonl(0xc6336402);
	s->daddr = htonl(0xc6336401);
	s->sport = htons(sport);
	s->dport = htons(51840);
}

static struct cdx_wg_rxq *install(struct cdx_wg_steer *s)
{
	int rc = cdx_wg_steer_install(s, &wgreg, wgreg.gen);

	if (rc)
		fatal("steer install failed: %d", rc);
	smp_store_release(&s->state, CDX_WG_STEER_INSTALLED);
	return s->rxq;
}

static void teardown(struct cdx_wg_steer *s, bool hold)
{
	struct cdx_wg_rxq *q = s->rxq;

	in_teardown = true;
	teardown_start = now_ns;
	teardown_fqid = q ? q->fq.fqid : 0;
	printf("[%8.3f ms] %s the steer on fqid 0x%x\n", now_ns / 1e6, hold ? "hold" : "clear",
	       teardown_fqid);
	for (int c = 0; c < NCPU; c++)
		if (mp[c].dq_fill)
			printf("[%8.3f ms] cpu%d's dequeue ring holds %u entries\n", now_ns / 1e6, c,
			       mp[c].dq_fill);
	if (hold)
		cdx_wg_steer_hold(s);
	else
		cdx_wg_steer_clear(s);
	in_teardown = false;
	printf("[%8.3f ms] the unlink returned after %.3f ms\n", now_ns / 1e6,
	       (now_ns - teardown_start) / 1e6);
}

/* The device's steers taken out together, as its release does
 * (cdx_wg_dev_del()): one drain, one wait for the portals, one bound. */
static void teardown_device(void)
{
	struct cdx_fq_drain d[CDX_WG_STEERS];
	unsigned int n, waits = quiesces;

	in_teardown = true;
	teardown_start = now_ns;
	teardown_fqid = cdx_wg_steers[0].rxq ? cdx_wg_steers[0].rxq->fq.fqid : 0;
	printf("[%8.3f ms] release the device's steers\n", now_ns / 1e6);
	n = cdx_wg_steers_take(&wgdev, d);
	cdx_destroy_fqs(d, n);
	cdx_wg_rxqs_release(d, n);
	cdx_wg_steer_unlinked();
	in_teardown = false;
	printf("[%8.3f ms] the release of %u steer queues returned after %.3f ms, %u waits for the portals\n",
	       now_ns / 1e6, n, (now_ns - teardown_start) / 1e6, quiesces - waits);
	if (n != 2)
		violation("the device's release took %u steer queues, not its two", n);
	/* None when the queues never settled: their ORL held behind the muted
	 * portal until the bound. */
	if (quiesces - waits > 1)
		violation("the device's release waited for the portals %u times, not once for all its queues",
			  quiesces - waits);
	if (now_ns - teardown_start > CDX_FQ_TEARDOWN_NS + 500 * MS)
		violation("the device's release took %.3f s, past its one bound",
			  (now_ns - teardown_start) / 1e9);
}

static void mute(int cpu, u64 ns)
{
	mp[cpu].muted = true;
	mp[cpu].unmute_at = now_ns + ns;
	printf("[%8.3f ms] cpu%d: portal interrupt muted for %.3f ms\n", now_ns / 1e6, cpu, ns / 1e6);
}

/* Faults lifted and every steer taken out, nothing more arriving: whatever
 * came in has to have gone out again, or to sit in a queue left in service. */
static void finish(void)
{
	unsigned int held = 0;

	for (int cpu = 0; cpu < NCPU; cpu++) {
		mp[cpu].muted = false;
		mp[cpu].eq_stall_until_retired = 0;
		mp[cpu].mc_silent = false;
	}
	model_run(5 * MS);
	for (unsigned int i = 0; i < CDX_WG_STEERS; i++) {
		struct cdx_wg_steer *s = &cdx_wg_steers[i];

		if (s->state == CDX_WG_STEER_INSTALLED || s->state == CDX_WG_STEER_HELD)
			teardown(s, false);
	}
	model_run(20 * MS);
	/* What a queue left in service still holds. */
	for (unsigned int i = 0; i < MFQS; i++)
		held += mfqs[i].count + mfqs[i].norl;
	for (int cpu = 0; cpu < NCPU; cpu++)
		for (unsigned int i = mp[cpu].dq_ci; i != mp[cpu].dq_pi; i = (i + 1) & (QM_DQRR_SIZE - 1))
			held += !mp[cpu].dq_done[i] && (dq_entry(cpu, i)->stat & QM_DQRR_STAT_FD_VALID);
	if (nbufs - returned > held)
		violation("%u of %u frames' buffers never came back", nbufs - returned - held, nbufs);
	assert(!rcu_depth && !preempt);
}

static void ordered_steady(void)
{
	wg_rx_spread = 1;
	steer_tuple(&cdx_wg_steers[0], 51820);
	install(&cdx_wg_steers[0]);
	model_run(5 * MS);
}

/* The router's hooks hold the steer, and an answer clears it again: muted
 * from the unlink until after the reinstall, or while the steer is held. */
static void scenario_held(bool reinstalled)
{
	ordered_steady();
	/* As the DUT's knob mutes it at the unlink: the frames QMan hands that
	 * portal meanwhile stay in its ring. */
	mute(2, reinstalled ? 30 * MS : 5 * MS);
	model_run(MS);
	teardown(&cdx_wg_steers[0], true);
	model_run(2 * MS);
	if (!reinstalled)
		model_run(mp[2].unmute_at - now_ns + MS);
	printf("[%8.3f ms] the hooks let the peer through again: reinstall\n", now_ns / 1e6);
	install(&cdx_wg_steers[0]);
	model_run(40 * MS);
}

static void scenario_cleared(u64 mute_ns)
{
	ordered_steady();
	mute(2, mute_ns);
	model_run(MS);
	teardown(&cdx_wg_steers[0], false);
	/* Another tunnel's steer, installed by the next tick. */
	steer_tuple(&cdx_wg_steers[1], 51821);
	install(&cdx_wg_steers[1]);
	model_run(40 * MS);
}

static void scenario_unordered(void)
{
	wg_rx_spread = 0;
	wgreg.rx_cpu = 2;
	steer_tuple(&cdx_wg_steers[0], 51820);
	install(&cdx_wg_steers[0]);
	model_run(5 * MS);
	mute(2, 30 * MS);
	model_run(MS);
	teardown(&cdx_wg_steers[0], false);
	steer_tuple(&cdx_wg_steers[1], 51821);
	install(&cdx_wg_steers[1]);
	model_run(40 * MS);
}

static void scenario_rejections(void)
{
	struct cdx_wg_rxq *q;

	ordered_steady();
	q = cdx_wg_steers[0].rxq;
	/* QMan leaves cpu 1's enqueue ring until the queue has retired, and
	 * the rejections of what it held come back to that CPU's message ring
	 * while its interrupt is muted. */
	mp[1].eq_stall_until_retired = q->fq.fqid;
	model_run(200000);
	mute(1, 30 * MS);
	model_run(300000);
	teardown(&cdx_wg_steers[0], false);
	steer_tuple(&cdx_wg_steers[1], 51821);
	install(&cdx_wg_steers[1]);
	model_run(40 * MS);
}

static void scenario_unanswered(void)
{
	ordered_steady();
	/* QMan stops answering the portal the teardown issues its commands
	 * on, and answers again five seconds later. */
	mp[0].mc_silent = true;
	mp[0].mc_answer_at = now_ns + 5 * SEC;
	teardown(&cdx_wg_steers[0], false);
	while (now_ns < mp[0].mc_answer_at + MS)
		model_run(MS);
	steer_tuple(&cdx_wg_steers[1], 51821);
	install(&cdx_wg_steers[1]);
	model_run(10 * MS);
}

static void scenario_no_fqrl(void)
{
	ordered_steady();
	/* Fragments held behind sequence numbers a muted portal holds, and the
	 * FQRL that says they are gone never comes. */
	no_fqrl_fqid = cdx_wg_steers[0].rxq->fq.fqid;
	mute(2, 5 * MS);
	model_run(MS);
	teardown(&cdx_wg_steers[0], false);
	model_run(10 * MS);
}

/* The device goes with two tunnels' steers, a CPU's portal muted across its
 * release: ending inside the bound, or past it. */
static void scenario_deleted(u64 mute_ns)
{
	wg_rx_spread = 1;
	steer_tuple(&cdx_wg_steers[0], 51820);
	install(&cdx_wg_steers[0]);
	steer_tuple(&cdx_wg_steers[1], 51821);
	install(&cdx_wg_steers[1]);
	model_run(5 * MS);
	mute(2, mute_ns);
	model_run(MS);
	teardown_device();
	model_run(mute_ns + 10 * MS);
}

/* cdx in its exit -- or its failed init -- tears a queue down past the
 * bound: the module goes whatever its count, so the queue may not be left;
 * the teardown waits on, saying so, until the portal gets there. */
static void scenario_not_live(void)
{
	ordered_steady();
	this_module.state = MODULE_STATE_GOING;
	mute(2, 5 * SEC);
	model_run(MS);
	teardown(&cdx_wg_steers[0], false);
	if (now_ns - teardown_start < 5 * SEC)
		violation("the teardown returned %.3f s in, before the muted portal had taken the queue's frames, cdx not live",
			  (now_ns - teardown_start) / 1e9);
	this_module.state = MODULE_STATE_LIVE;
	model_run(10 * MS);
}

/* The device goes with two steers, one of whose ORL never empties: the other
 * goes on without it, and it alone is left. */
static void scenario_stuck_one(void)
{
	wg_rx_spread = 1;
	steer_tuple(&cdx_wg_steers[0], 51820);
	install(&cdx_wg_steers[0]);
	steer_tuple(&cdx_wg_steers[1], 51821);
	install(&cdx_wg_steers[1]);
	model_run(5 * MS);
	/* Fragments held behind sequence numbers a muted portal holds, the
	 * first queue's FQRL never coming. */
	no_fqrl_fqid = cdx_wg_steers[0].rxq->fq.fqid;
	mute(2, 5 * MS);
	model_run(MS);
	teardown_device();
	model_run(10 * MS);
}

/* A queue on one CPU's channel, its frames behind a muted portal's full ring,
 * its retirement pending -- and an FQRNI for its FQID, an earlier owner's, late
 * in the message ring: it must not end the retirement QMan has not done. */
static void scenario_stale_fqrni(void)
{
	wg_rx_spread = 0;
	wgreg.rx_cpu = 2;
	steer_tuple(&cdx_wg_steers[0], 51820);
	install(&cdx_wg_steers[0]);
	model_run(5 * MS);
	stale_fqrni_fqid = cdx_wg_steers[0].rxq->fq.fqid;
	mute(2, 30 * MS);
	model_run(MS);
	teardown(&cdx_wg_steers[0], false);
	if (stale_fqrni_fqid)
		fatal("the retirement was never pending");
	model_run(10 * MS);
}

/* cdx not live, and the teardown's retirement answered only past its bound,
 * at once: its FQRNI is what says the queue retired, and the drain goes on. */
static void scenario_late_retire(void)
{
	ordered_steady();
	this_module.state = MODULE_STATE_GOING;
	mp[0].mc_silent = true;
	mp[0].mc_answer_at = now_ns + 50 * MS;
	teardown(&cdx_wg_steers[0], false);
	this_module.state = MODULE_STATE_LIVE;
	model_run(10 * MS);
}

/* The teardown's portal still owes an earlier command's answer, which comes
 * well inside the bound: nothing was written, so the command goes again. */
static void scenario_owed_answer(void)
{
	struct qm_mcr_queryfq_np np;

	ordered_steady();
	mp[0].mc_silent = true;
	mp[0].mc_answer_at = now_ns + 50 * MS;
	if (qman_query_fq_np_timeout(&cdx_wg_steers[0].rxq->fq, &np, 1000) != -ETIMEDOUT)
		fatal("a silent portal answered the query");
	teardown(&cdx_wg_steers[0], false);
	model_run(10 * MS);
}

/* QMan refuses the queue's out of service once, empty as it is: settled and
 * taken out again, never dequeued empty. */
static void scenario_refused(void)
{
	ordered_steady();
	oos_refuse_fqid = cdx_wg_steers[0].rxq->fq.fqid;
	teardown(&cdx_wg_steers[0], false);
	if (oos_refuse_fqid)
		fatal("the refusal was never asked for");
	model_run(10 * MS);
}

int main(int argc, char **argv)
{
	/* Queues the scenario leaves in service, cdx pinned for each; -1 when it
	 * does not say. */
	int pins = -1;

	assert(argc == 2);
	scenario = argv[1];
	setup();
	if (!strcmp(scenario, "held-reinstalled"))
		scenario_held(true);
	else if (!strcmp(scenario, "held-released"))
		scenario_held(false);
	else if (!strcmp(scenario, "cleared-reused"))
		scenario_cleared(30 * MS);
	else if (!strcmp(scenario, "cleared-brief"))
		scenario_cleared(1500000);
	else if (!strcmp(scenario, "unordered"))
		scenario_unordered();
	else if (!strcmp(scenario, "rejections"))
		scenario_rejections();
	else if (!strcmp(scenario, "unanswered"))
		scenario_unanswered();
	else if (!strcmp(scenario, "no-fqrl"))
		scenario_no_fqrl();
	else if (!strcmp(scenario, "deleted"))
		scenario_deleted(30 * MS), pins = 0;
	else if (!strcmp(scenario, "deleted-stuck"))
		scenario_deleted(5 * SEC), pins = 2;
	else if (!strcmp(scenario, "stuck-one"))
		scenario_stuck_one(), pins = 1;
	else if (!strcmp(scenario, "not-live"))
		scenario_not_live(), pins = 0;
	else if (!strcmp(scenario, "late-retire"))
		scenario_late_retire(), pins = 0;
	else if (!strcmp(scenario, "stale-fqrni"))
		scenario_stale_fqrni(), pins = 0;
	else if (!strcmp(scenario, "owed-answer"))
		scenario_owed_answer(), pins = 0;
	else if (!strcmp(scenario, "refused"))
		scenario_refused(), pins = 0;
	else
		fatal("no scenario %s", scenario);
	finish();
	if (pins >= 0 && module_pins != (unsigned int)pins)
		violation("%u queues left in service, not %d", module_pins, pins);
	/* With no queue left, every hole rejected was a teardown's own, which
	 * its release sums up in a line rather than saying each. */
	if (!module_pins && hole_lines)
		violation("%u holes rejected during cdx's own teardowns were said one by one",
			  hole_lines);
	if (nfound) {
		printf("%s: %u violations\n", scenario, nfound);
		report();
		return 1;
	}
	printf("%s: ok (%u frames, %u module pins, %u hole summaries)\n", scenario, nbufs,
	       module_pins, hole_summaries);
	return 0;
}
