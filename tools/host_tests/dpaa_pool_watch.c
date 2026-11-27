/* The receive pool watch's verdicts are production code (dpa_pool_step(),
 * dpa_pool_wants_queued() and dpa_pool_added() in dpaa_eth_pool.c); the
 * readings that feed them -- BMan's count, the ports' discards, the per-CPU
 * counts, the frames waiting for the CPU -- are given here, as the work
 * function reads them on the DK: 640 buffers per port per CPU, five ports,
 * four CPUs, a refill threshold of 80. What a reseed puts in is modelled as
 * dpaa_eth_reseed_bpool() adds it, eight at a time and never past what was
 * asked, or less where a case has an allocation fail.
 *
 * Each case checks what a reading decides: when an episode begins and how
 * many buffers it puts back; that a single dry reading is none, nor an empty
 * pool nothing is lost from, while one frame lost in two dry seconds is; that
 * frames waiting for the CPU and the pool's size bound the reseed; that an
 * idle second does not end an episode, and half the pool does; that a pool
 * left short of half is topped up; that an episode adds at most the pool's
 * size and says once that it is spent; and that a later loss is an episode
 * of its own.
 *
 * The work function that takes those readings is production code too
 * (dpa_pool_watch_fn() and what it calls), over the two pools every port
 * shares, a standard and a jumbo one, with BMan's counts, the ports' discard
 * counters, the frames waiting for the CPU and the reseed modelled: each pool
 * has to be watched on its own, a port's discards counting toward each pool
 * dry at the reading, and the frames waiting read once for all of them; and
 * the frames FMan took into the jumbo pool for want of a standard buffer,
 * which no port discards, counting as the standard pool's loss. */
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;

#define S32_MAX INT32_MAX
#define U32_MAX UINT32_MAX
#define min(x, y) ({ __typeof__(x) __x = (x); __typeof__(y) __y = (y); \
		     (void)(&__x == &__y); __x < __y ? __x : __y; })
#define min_t(type, x, y) ({ type __x = (x); type __y = (y); __x < __y ? __x : __y; })
#define max_t(type, x, y) ({ type __x = (x); type __y = (y); __x > __y ? __x : __y; })
#define clamp_t(type, val, lo, hi) min_t(type, max_t(type, val, lo), hi)
#define WRITE_ONCE(x, val) ((x) = (val))

#include "dpaa_pool_watch_production.inc"

/* What the work function reads and calls, modelled. */
typedef uint8_t u8;
#define CPUS 4
#define CONFIG_FSL_DPAA_ETH_REFILL_THRESHOLD 80
#define HZ 100
#define RX 0
#define __percpu
#define READ_ONCE(x) (x)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD(name) struct list_head name = { &(name), &(name) }
#define DEFINE_MUTEX(name) int name
#define DEFINE_RATELIMIT_STATE(name, interval, burst) int name
#define DECLARE_DELAYED_WORK(name, fn) int name
struct work_struct { int unused; };
#define container_of(p, type, member) ((type *)((char *)(p) - offsetof(type, member)))
#define list_first_entry_or_null(head, type, member) \
	((head)->next != (head) ? container_of((head)->next, type, member) : NULL)
#define list_for_each_entry(pos, head, member) \
	for (pos = container_of((head)->next, __typeof__(*pos), member); \
	     &pos->member != (head); \
	     pos = container_of(pos->member.next, __typeof__(*pos), member))
static void list_add_tail(struct list_head *n, struct list_head *head)
{
	n->prev = head->prev;
	n->next = head;
	head->prev->next = n;
	head->prev = n;
}
static unsigned long jiffies;
static unsigned int works_queued, warned, erred, informed, cgr_queries, reseeds;
#define mutex_lock(m) ((void)(m))
#define mutex_unlock(m) ((void)(m))
#define queue_delayed_work(wq, work, delay) ((void)(work), works_queued++)
#define system_long_wq NULL
#define msecs_to_jiffies(ms) (ms)
#define jiffies_to_msecs(j) ((unsigned int)(j))
#define __ratelimit(rs) ((void)(rs), 1)
/* Said, its arguments read as the kernel's printk reads them. */
static void said(const char *fmt, ...)
{
	va_list ap;
	char line[512];

	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
}
#define pr_warn(...) (warned++, said(__VA_ARGS__))
#define pr_err(...) (erred++, said(__VA_ARGS__))
#define pr_info(...) (informed++, said(__VA_ARGS__))
#define num_possible_cpus() CPUS
#define for_each_possible_cpu(cpu) for ((cpu) = 0; (cpu) < CPUS; (cpu)++)
#define per_cpu_ptr(p, cpu) (&(p)[cpu])
static int scnprintf(char *buf, size_t size, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (!size)
		return 0;
	va_start(ap, fmt);
	n = vsnprintf(buf, size, fmt, ap);
	va_end(ap);
	return n < 0 ? 0 : (size_t)n >= size ? (int)size - 1 : n;
}
struct bman_pool { u32 free; };
static u32 bman_query_free_buffers(struct bman_pool *p) { return p->free; }
struct dpa_bp {
	struct bman_pool *pool;
	u8 bpid;
	union { int target_count; int config_count; };
	int *percpu_count;
	unsigned long *percpu_spill;
};
struct net_device { const char *name; };
#define netdev_name(d) ((d)->name)
struct qman_cgr { u64 frames; };
struct qm_mcr_querycgr { u64 frames; };
static int qman_query_cgr(struct qman_cgr *cgr, struct qm_mcr_querycgr *q)
{
	cgr_queries++;
	q->frames = cgr->frames;
	return 0;
}
#define qm_mcr_querycgr_i_get64(q) ((q)->frames)
struct mac_device { void *port_dev[2]; };
typedef struct { void *h_Dev; } t_LnxWrpFmPortDev;
struct model_port { u32 discards; };
enum { e_FM_PORT_COUNTERS_RX_OUT_OF_BUFFERS_DISCARD = 7 };
static u32 FM_PORT_GetCounter(void *h, int counter)
{
	return ((struct model_port *)h)->discards;
}
struct dpa_priv_s {
	struct net_device *net_dev;
	struct mac_device *mac_dev;
	struct dpa_bp *dpa_bp;
	size_t bp_count;
	/* A driver of one shared pool keeps its count here. */
	int *percpu_count;
	bool use_ingress_cgr;
	struct qman_cgr ingress_cgr, ingress_cgr_hi_prio;
	struct list_head pool_watch;
	u32 pool_discards;
};
/* As dpaa_eth_reseed_bpool(): eight at a time, while eight more fit. */
static int dpaa_eth_reseed_bpool(struct dpa_bp *bp, int count)
{
	int added = count - count % 8;

	bp->pool->free += added;
	reseeds++;
	return added;
}
#ifndef DPA_PRIV_BP_MAX
#define DPA_PRIV_BP_MAX 2
#endif

#include "dpaa_pool_watch_fn_production.inc"

#define SIZE (640 * 5 * 4)
#define LOW (80 * 4)

static unsigned int failures;

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		failures++;						\
		printf("FAIL %s:%d: %s: ", __func__, __LINE__, #cond);	\
		printf(__VA_ARGS__);					\
		printf("\n");						\
	}								\
} while (0)

/* One reading, as dpa_pool_watch_fn() takes it: the waiting frames only
 * where the watch reads them. */
static enum dpa_pool_verdict reading(struct dpa_pool_episode *e, u32 free, u32 discards,
				     s64 seeded, u64 queued, u32 *want)
{
	if (!dpa_pool_wants_queued(e, free, SIZE, LOW))
		queued = 0;
	return dpa_pool_step(e, free, discards, seeded, queued, SIZE, LOW, want);
}

/* As dpaa_eth_reseed_bpool(): eight at a time, while eight more fit. */
static u32 reseed(struct dpa_pool_episode *e, u32 want)
{
	u32 added = want - want % DPA_POOL_BATCH;

	dpa_pool_added(e, added);
	return added;
}

static void healthy_pool_is_quiet(void)
{
	struct dpa_pool_episode e = {0};
	u32 want = 99;

	for (int i = 0; i < 5; i++)
		CHECK(reading(&e, SIZE, 0, SIZE, 0, &want) == DPA_POOL_QUIET && !want, "%u", want);
	/* Discards with buffers to spare are some other port's trouble. */
	CHECK(reading(&e, LOW, 50, SIZE, 0, &want) == DPA_POOL_QUIET, "at the threshold");
	CHECK(reading(&e, LOW, 50, SIZE, 0, &want) == DPA_POOL_QUIET, "at the threshold");
	CHECK(e.episodes == 0 && e.reseeded == 0, "%llu %llu",
	      (unsigned long long)e.episodes, (unsigned long long)e.reseeded);
}

static void one_dry_reading_is_none(void)
{
	struct dpa_pool_episode e = {0};
	u32 want;

	CHECK(reading(&e, 0, 30, SIZE, 0, &want) == DPA_POOL_QUIET, "first dry reading");
	CHECK(reading(&e, 5000, 0, SIZE, 0, &want) == DPA_POOL_QUIET, "buffers again");
	CHECK(reading(&e, 0, 30, SIZE, 0, &want) == DPA_POOL_QUIET, "dry again, once");
	CHECK(e.episodes == 0, "%llu", (unsigned long long)e.episodes);
}

/* An empty pool nothing arrives at loses nothing by waiting; the first frame
 * it loses, however sparse the traffic, makes the episode. */
static void sparse_traffic_still_counts(void)
{
	struct dpa_pool_episode e = {0};
	u32 want;

	for (int i = 0; i < 10; i++)
		CHECK(reading(&e, 0, 0, 12720, 0, &want) == DPA_POOL_QUIET, "idle and empty");
	CHECK(reading(&e, 0, 1, 12720, 0, &want) == DPA_POOL_OPEN && want == 12720,
	      "one frame lost, %u", want);

	/* The frame lost in the first of the two dry seconds counts. */
	e = (struct dpa_pool_episode){0};
	CHECK(reading(&e, 0, 1, 12720, 0, &want) == DPA_POOL_QUIET, "first dry reading");
	CHECK(reading(&e, 0, 0, 12720, 0, &want) == DPA_POOL_OPEN, "second, quiet");
}

/* The latch itself: everything lost, the counts as they were. */
static void dry_pool_is_put_back(void)
{
	struct dpa_pool_episode e = {0};
	u32 want;

	CHECK(reading(&e, 0, 159, 12720, 0, &want) == DPA_POOL_QUIET, "first dry reading");
	CHECK(reading(&e, 0, 111, 12720, 0, &want) == DPA_POOL_OPEN, "second dry reading");
	CHECK(want == 12720, "put back what the counts hold, %u", want);
	CHECK(e.episodes == 1, "%llu", (unsigned long long)e.episodes);
	reseed(&e, want);
	CHECK(reading(&e, 12720, 0, 12720, 0, &want) == DPA_POOL_CLOSE && !want, "receiving again");
	CHECK(e.added == 12720 && e.reseeded == 12720, "%llu %llu",
	      (unsigned long long)e.added, (unsigned long long)e.reseeded);
	CHECK(reading(&e, 12720, 0, 12720, 0, &want) == DPA_POOL_QUIET, "over");
}

static void reseed_is_bounded(void)
{
	struct dpa_pool_episode e = {0};
	u32 want;

	/* Frames waiting for the CPU are still in the counts until it takes
	 * them, and hold buffers BMan does not have. */
	reading(&e, 0, 10, 12720, 1000, &want);
	CHECK(reading(&e, 10, 10, 12720, 1000, &want) == DPA_POOL_OPEN && want == 11710,
	      "less what waits, %u", want);

	/* Never past the pool's size, whatever the counts say. */
	e = (struct dpa_pool_episode){0};
	reading(&e, 100, 10, 20000, 0, &want);
	CHECK(reading(&e, 100, 10, 20000, 0, &want) == DPA_POOL_OPEN && want == SIZE - 100,
	      "within the size, %u", want);

	/* Dry with nothing missing by the counts: the buffers are held, not
	 * lost. The episode is counted and said, and nothing added. */
	e = (struct dpa_pool_episode){0};
	reading(&e, 100, 10, 300, 500, &want);
	CHECK(reading(&e, 100, 10, 300, 500, &want) == DPA_POOL_OPEN && want == 0,
	      "nothing missing, %u", want);
	CHECK(e.episodes == 1, "%llu", (unsigned long long)e.episodes);
}

/* An idle second, the pool still empty, does not end the episode, nor a
 * pool past the threshold but short of half its size, which is topped up
 * instead; half the pool does. */
static void episode_ends_at_half_the_pool(void)
{
	struct dpa_pool_episode e = {0};
	enum dpa_pool_verdict v;
	u32 want;

	reading(&e, 0, 10, 12720, 0, &want);
	CHECK(reading(&e, 0, 10, 12720, 0, &want) == DPA_POOL_OPEN, "open");
	reseed(&e, 1000);
	/* All of it lost again, and nothing arriving this second. */
	v = reading(&e, 0, 0, 12720, 0, &want);
	CHECK(v == DPA_POOL_TOPUP && want == SIZE - 1000, "idle second, within the allowance: %d %u",
	      v, want);
	reseed(&e, 1000);
	/* Short of half, with frames waiting for the CPU: topped up less
	 * those. */
	v = reading(&e, 2000, 0, 12720, 100, &want);
	CHECK(v == DPA_POOL_TOPUP && want == 12720 - 2000 - 100, "short of half: %d %u", v, want);
	CHECK(reseed(&e, want) == 10616, "eight at a time");
	CHECK(reading(&e, SIZE / 2, 0, 12720, 0, &want) == DPA_POOL_CLOSE, "half the pool");
	CHECK(e.episodes == 1 && e.added == 1000 + 1000 + 10616, "%llu %llu",
	      (unsigned long long)e.episodes, (unsigned long long)e.added);
}

/* Buffers lost as fast as they go back: the episode adds the pool's size in
 * all and says once that it is spent; a later loss is an episode of its
 * own, with its own allowance. */
static void episode_adds_at_most_the_size(void)
{
	struct dpa_pool_episode e = {0};
	enum dpa_pool_verdict v;
	unsigned int spent = 0;
	u32 want;

	reading(&e, 0, 10, 12720, 0, &want);
	CHECK(reading(&e, 0, 10, 12720, 0, &want) == DPA_POOL_OPEN && want == 12720, "%u", want);
	reseed(&e, want);
	for (int i = 0; i < 10; i++) {
		v = reading(&e, 0, 10, 12720, 0, &want);
		CHECK(v == DPA_POOL_TOPUP || v == DPA_POOL_SPENT || v == DPA_POOL_QUIET, "%d", v);
		CHECK(v == DPA_POOL_TOPUP || !want, "%d %u", v, want);
		spent += v == DPA_POOL_SPENT;
		reseed(&e, want);
	}
	CHECK(e.added == SIZE && e.reseeded == SIZE, "the episode added %llu",
	      (unsigned long long)e.added);
	CHECK(spent == 1, "said %u times", spent);
	CHECK(reading(&e, SIZE / 2, 0, 12720, 0, &want) == DPA_POOL_CLOSE, "over");
	reading(&e, 0, 10, 12720, 0, &want);
	CHECK(reading(&e, 0, 10, 12720, 0, &want) == DPA_POOL_OPEN && want == 12720, "%u", want);
	CHECK(e.episodes == 2 && e.allowance == SIZE, "%llu %u",
	      (unsigned long long)e.episodes, e.allowance);
}

/* A reseed short of what was asked -- an allocation that failed, or eight
 * at a time leaving a few over -- is made up at the next reading, and an
 * allowance left too small for a batch is spent. */
static void short_reseed_is_made_up(void)
{
	struct dpa_pool_episode e = {0};
	u32 want;

	reading(&e, 0, 10, 12720, 0, &want);
	CHECK(reading(&e, 0, 10, 12720, 0, &want) == DPA_POOL_OPEN && want == 12720, "%u", want);
	dpa_pool_added(&e, 0);
	CHECK(reading(&e, 0, 10, 12720, 0, &want) == DPA_POOL_TOPUP && want == 12720, "%u", want);
	dpa_pool_added(&e, 3000);
	/* Receiving again, but on less than half the pool. */
	CHECK(reading(&e, 3000, 0, 12720, 0, &want) == DPA_POOL_TOPUP && want == 9720, "%u", want);
	reseed(&e, want);
	CHECK(reading(&e, 12720, 0, 12720, 0, &want) == DPA_POOL_CLOSE, "receiving again");
	CHECK(e.added == 12720, "%llu", (unsigned long long)e.added);

	/* Five left, less than a batch: spent, not stuck. */
	e = (struct dpa_pool_episode){0};
	reading(&e, 0, 10, SIZE, 0, &want);
	CHECK(reading(&e, 0, 10, SIZE, 0, &want) == DPA_POOL_OPEN && want == SIZE, "%u", want);
	dpa_pool_added(&e, SIZE - 85);
	CHECK(reading(&e, 0, 10, SIZE, 0, &want) == DPA_POOL_TOPUP && want == 85, "%u", want);
	CHECK(reseed(&e, want) == 80, "eight at a time");
	CHECK(reading(&e, 0, 10, SIZE, 0, &want) == DPA_POOL_SPENT && want == 0, "%u", want);
	CHECK(reading(&e, 0, 10, SIZE, 0, &want) == DPA_POOL_QUIET, "said once");
}

/* Two ports and the two pools they share, a standard and a jumbo one, as the
 * work function reads them each second: BMan holds 12,800 of each, which the
 * per-CPU counts hold it to. */
static struct bman_pool watch_bman[2];
static int watch_counts[2][CPUS];
static struct dpa_bp watch_pools[2];
static struct model_port hw[2];
static struct net_device netdevs[2] = { { "eth3" }, { "eth4" } };
static t_LnxWrpFmPortDev fmports[2];
static struct mac_device macs[2];
static struct dpa_priv_s ports[2];

static void watch_reading(void)
{
	jiffies += 1000;
	dpa_pool_watch_fn(NULL);
}

/* What ethtool -S reports of the shared pool at @p. */
static void pool_stats(int p, u64 *episodes, u64 *reseeded)
{
#ifdef POOL_STATS_BY_INDEX
	dpa_pool_watch_stats(p, episodes, reseeded);
#else
	dpa_pool_watch_stats(&watch_pools[p], episodes, reseeded);
#endif
}

static void each_pool_is_watched_on_its_own(void)
{
	u64 episodes, reseeded;

	for (int p = 0; p < 2; p++) {
		watch_bman[p].free = SIZE;
		watch_pools[p].pool = &watch_bman[p];
		watch_pools[p].bpid = 40 + p;
		watch_pools[p].config_count = 640 * 5;
		watch_pools[p].percpu_count = watch_counts[p];
		for (int cpu = 0; cpu < CPUS; cpu++)
			watch_counts[p][cpu] = 640 * 5;
	}
	for (int i = 0; i < 2; i++) {
		fmports[i].h_Dev = &hw[i];
		macs[i].port_dev[RX] = &fmports[i];
		ports[i] = (struct dpa_priv_s){
			.net_dev = &netdevs[i], .mac_dev = &macs[i], .dpa_bp = watch_pools,
			.bp_count = 2, .percpu_count = watch_counts[0], .use_ingress_cgr = true,
		};
		dpa_pool_watch_add(&ports[i]);
	}

	watch_reading();
	CHECK(!reseeds && !warned && !erred, "healthy pools: %u reseeds, %u said", reseeds, warned);

	/* The jumbo pool loses every buffer, and frames are discarded for
	 * want of one: its episode, its reseed, and the standard pool, which
	 * has its buffers, left alone however many frames were discarded. */
	watch_bman[1].free = 0;
	hw[0].discards += 50;
	watch_reading();
	CHECK(!watch_bman[1].free && !warned, "a single dry reading is no episode");
	hw[1].discards += 30;
	watch_reading();
	CHECK(watch_bman[1].free == SIZE && warned == 1,
	      "the jumbo pool, dry with frames discarded, holds %u of %u after its reading (%u said)",
	      watch_bman[1].free, SIZE, warned);
	CHECK(watch_bman[0].free == SIZE && reseeds == 1,
	      "the standard pool was reseeded too: %u buffers, %u reseeds", watch_bman[0].free, reseeds);
	watch_reading();
	CHECK(informed == 1, "the jumbo pool's episode did not end once it held its buffers (%u)",
	      informed);

	/* Both dry, frames waiting for the CPU: the waiting frames read once a
	 * reading, and both pools put back what their counts hold less them. */
	watch_bman[0].free = 0;
	watch_bman[1].free = 0;
	ports[0].ingress_cgr.frames = 60;
	ports[1].ingress_cgr_hi_prio.frames = 40;
	hw[0].discards += 5;
	cgr_queries = 0;
	watch_reading();
	CHECK(cgr_queries == 4, "the waiting frames were read %u times a reading, not once (4 groups)",
	      cgr_queries);
	hw[0].discards += 5;
	watch_reading();
	CHECK(watch_bman[0].free == 12696 && watch_bman[1].free == 12696 && warned == 3,
	      "both pools dry: they hold %u and %u, %u said; 12,700 asked for each, eight at a time",
	      watch_bman[0].free, watch_bman[1].free, warned);
	pool_stats(0, &episodes, &reseeded);
	CHECK(episodes == 1 && reseeded == 12696,
	      "ethtool -S: the standard pool's %llu episodes and %llu reseeded, not 1 and 12696",
	      (unsigned long long)episodes, (unsigned long long)reseeded);
	pool_stats(1, &episodes, &reseeded);
	CHECK(episodes == 2 && reseeded == SIZE + 12696,
	      "ethtool -S: the jumbo pool's %llu episodes and %llu reseeded, not 2 and %u",
	      (unsigned long long)episodes, (unsigned long long)reseeded, SIZE + 12696);
#ifndef POOL_STATS_BY_INDEX
	/* A non-private port's own pool, which the watch never reads. */
	{
		static struct dpa_bp own;

		dpa_pool_watch_stats(&own, &episodes, &reseeded);
		CHECK(!episodes && !reseeded, "ethtool -S: a pool the watch never read shows its episodes");
	}
#endif
}

/* FMan takes a frame into the jumbo pool when the standard pool, which it
 * fits, has no buffer, and the port discards nothing: the receive counts the
 * frame against the standard pool (dpa_rx_spill()). With the standard pool
 * dry two readings in a row, those frames are its loss, and its episode puts
 * back what its counts hold; the jumbo pool, holding its buffers, is left
 * alone. A pool empty at one reading only -- its refill not yet in, frames
 * meanwhile in the jumbo pool -- is no episode, nor are frames taken into the
 * jumbo pool while the standard pool holds its buffers. */
static unsigned long watch_spill[2][CPUS];

static void spilled_frames_are_a_dry_signal(void)
{
	unsigned int said, seeds, told;
	u64 episodes, reseeded, before;

	for (int p = 0; p < 2; p++) {
		watch_pools[p].percpu_spill = watch_spill[p];
		watch_bman[p].free = SIZE;
	}
	ports[0].ingress_cgr.frames = 0;
	ports[1].ingress_cgr_hi_prio.frames = 0;
	watch_reading();
	watch_reading();
	said = warned;
	seeds = reseeds;
	told = informed;
	pool_stats(0, &before, &reseeded);

	watch_bman[0].free = 0;
	watch_spill[0][1] += 40;
	watch_reading();
	watch_bman[0].free = SIZE;
	watch_spill[0][2] += 10;
	watch_reading();
	watch_spill[0][0] += 100;
	watch_reading();
	watch_reading();
	CHECK(warned == said && reseeds == seeds,
	      "frames in the jumbo pool, the standard pool dry at one reading or none: %u said, %u reseeds",
	      warned - said, reseeds - seeds);

	watch_bman[0].free = 0;
	watch_spill[0][0] += 3;
	watch_reading();
	watch_spill[0][3] += 2;
	watch_reading();
	CHECK(watch_bman[0].free == SIZE && warned == said + 1 && reseeds == seeds + 1,
	      "the standard pool, dry with frames in the jumbo pool and none discarded, holds %u of %u after its reading (%u said, %u reseeds)",
	      watch_bman[0].free, SIZE, warned - said, reseeds - seeds);
	CHECK(watch_bman[1].free == SIZE, "the jumbo pool was touched: %u", watch_bman[1].free);
	pool_stats(0, &episodes, &reseeded);
	CHECK(episodes == before + 1, "ethtool -S: the standard pool's episodes went from %llu to %llu",
	      (unsigned long long)before, (unsigned long long)episodes);
	watch_reading();
	CHECK(informed == told + 1 && reseeds == seeds + 1,
	      "the standard pool's episode did not end once it held its buffers");
}

int main(void)
{
	healthy_pool_is_quiet();
	one_dry_reading_is_none();
	sparse_traffic_still_counts();
	dry_pool_is_put_back();
	reseed_is_bounded();
	episode_ends_at_half_the_pool();
	episode_adds_at_most_the_size();
	short_reseed_is_made_up();
	each_pool_is_watched_on_its_own();
	spilled_frames_are_a_dry_signal();
	if (failures) {
		printf("%u failures\n", failures);
		return 1;
	}
	printf("pool watch: every case holds\n");
	return 0;
}
