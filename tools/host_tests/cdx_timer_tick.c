/* Run the production control timer's tick: it holds CDX's control mutex only
 * through the transaction's entry points, so flowtable_hold_ms times a tick as
 * it times every other holder, and the health probe sees one that keeps it.
 * And the classifier's clock, which a timer keeps without the tick or the
 * transaction: the tick set it only once it held the transaction, which a
 * holder can keep for seconds, and every hit meanwhile was stamped with the
 * time it last did. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t u32;
#define HZ 100
#define KERN_INFO ""
#define printk(...) ((void)0)

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define hlist_entry_safe(ptr, type, member) \
    ({ __typeof__(ptr) ____ptr = (ptr); ____ptr ? container_of(____ptr, type, member) : NULL; })
#define hlist_for_each_entry_safe(pos, n, head, member) \
    for (pos = hlist_entry_safe((head)->first, __typeof__(*pos), member); \
         pos && ({ n = pos->member.next; 1; }); \
         pos = hlist_entry_safe(n, __typeof__(*pos), member))

static void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
    n->next = h->first;
    if (h->first) h->first->pprev = &n->next;
    h->first = n;
    n->pprev = &h->first;
}

static void hlist_del(struct hlist_node *n)
{
    *n->pprev = n->next;
    if (n->next) n->next->pprev = n->pprev;
}

struct _cdx_ctrl { bool mutex; struct hlist_head *timer_inner_wheel, *timer_outer_wheel; };
static struct { struct _cdx_ctrl ctrl; } instance, *cdx_info = &instance;
static unsigned long jiffies = 1000;
#include "cdx_timer.h"

u32 x_inner, x_outer;
/* Whether the hold is one cdx_ft_begin() took, which flowtable_hold_ms times. */
static bool timed;
static unsigned begins, ends, ticks, stamps, handled, moved;
static unsigned stop_after;

/* A hold taken past the transaction's entry points is one the probe's
 * flowtable_hold_ms reads as a free transaction, however long it lasts.
 * Either pair may go unused: the tick is to call only the second. */
static __attribute__((unused)) void mutex_lock(bool *lock)
{
    (void)lock;
    assert(!"ctrl.mutex taken directly: flowtable_hold_ms cannot time the tick");
}

static __attribute__((unused)) void mutex_unlock(bool *lock)
{
    (void)lock;
    assert(!"ctrl.mutex released directly");
}

static __attribute__((unused)) void cdx_ft_begin(void)
{
    assert(!cdx_info->ctrl.mutex && !timed);
    cdx_info->ctrl.mutex = timed = true;
    begins++;
}

static __attribute__((unused)) void cdx_ft_end(void)
{
    assert(cdx_info->ctrl.mutex && timed);
    cdx_info->ctrl.mutex = timed = false;
    ends++;
}

static bool kthread_should_stop(void) { return ticks >= stop_after; }

/* The sleep between ticks, which holds nothing. */
static void schedule_timeout_idle(long period)
{
    assert(!cdx_info->ctrl.mutex);
    jiffies += (unsigned long)period;
    ticks++;
}

/* The classifier's clock: written by its timer alone, in softirq, holding
 * nothing -- not by the tick, which holds the transaction. */
static uint32_t stamped;
void dpa_update_timestamp(uint32_t ts)
{
    assert(!cdx_info->ctrl.mutex && !timed);
    stamped = ts;
    stamps++;
}

/* The timer that keeps it: armed again from its own callback, never
 * deferrable, since a flow the hardware carries whole leaves the CPUs idle. */
struct timer_list { void (*function)(struct timer_list *); unsigned int flags; unsigned long expires; };
#define DEFINE_TIMER(name, fn) struct timer_list name = { .function = (fn) }
static unsigned rearms;
static int mod_timer(struct timer_list *timer, unsigned long expires)
{
    assert(timer->function && !timer->flags);
    timer->expires = expires;
    rearms++;
    return 1;
}

static void __timer_del(TIMER_ENTRY *timer)
{
    assert(cdx_info->ctrl.mutex && timed);
    hlist_del(&timer->node);
    timer->period = 0;
}

static void __timer_add(struct _cdx_ctrl *ctrl, TIMER_ENTRY *timer)
{
    assert(ctrl == &cdx_info->ctrl && ctrl->mutex && timed);
    hlist_add_head(&timer->node, &ctrl->timer_inner_wheel[(x_inner + 1) & (INNER_WHEEL_SIZE - 1)]);
    moved++;
}

/* A handler runs inside the tick's hold and keeps its timer. */
static int handler(TIMER_ENTRY *timer)
{
    (void)timer;
    assert(cdx_info->ctrl.mutex && timed);
    handled++;
    return 1;
}

#include "cdx_timer_tick.inc"

int main(void)
{
    static struct hlist_head inner[INNER_WHEEL_SIZE], outer[OUTER_WHEEL_SIZE];
    TIMER_ENTRY due = {.handler = handler, .period = 1}, far = {.handler = handler, .period = 1};

    cdx_info->ctrl.timer_inner_wheel = inner;
    cdx_info->ctrl.timer_outer_wheel = outer;
    /* One timer due at the first tick and kept by its handler, and one on
     * the outer wheel, which the tick moves inward once it gets there. */
    hlist_add_head(&due.node, &inner[0]);
    hlist_add_head(&far.node, &outer[0]);
    stop_after = OUTER_WHEEL_COUNTER;
    assert(cdx_ctrl_timer(&cdx_info->ctrl) == 0);
    assert(ticks == stop_after && begins == ticks && ends == ticks && !stamps);
    assert(!cdx_info->ctrl.mutex && !timed);
    /* The due timer ran at every tick, and the far one came inward once. */
    assert(handled == ticks && moved == ticks + 1);
    printf("CDX timer ticks held through the transaction: %u\n", ticks);

    /* The thread never runs again; the clock goes on, a stamp each period,
     * each the time it is written, holding nothing. */
    begins = ends = 0;
    for (unsigned i = 0; i < 50; i++) {
        cdx_clock.function(&cdx_clock);
        assert(stamps == i + 1 && stamped == (uint32_t)jiffies);
        assert(rearms == i + 1 && cdx_clock.expires == jiffies + INNER_WHEEL_PERIOD);
        jiffies = cdx_clock.expires;
    }
    assert(!begins && !ends);
    printf("CDX classifier clock kept without the tick: %u stamps\n", stamps);
    return 0;
}
