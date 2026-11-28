/* RTNL's hold time as the line's patched rtnetlink.c keeps it (patch 095),
 * its helpers compiled against a stand-in mutex and clock: every way to take
 * RTNL stamps it, a failed attempt leaves the stamp alone, the stamp is gone
 * before the mutex is let go, and its age reads in milliseconds, never
 * wrapped. A path that took RTNL unstamped would read as a free RTNL however
 * long its holder kept it, and a wedge would never fail the health probe. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>

#define HZ 250
static unsigned long jiffies = 1000;
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define time_before(a, b) ((long)((a) - (b)) < 0)
#define time_after(a, b) time_before(b, a)
#define WARN_ON(cond) ((void)(cond))
static unsigned int jiffies_to_msecs(unsigned long j)
{
    return (unsigned int)(j * (1000 / HZ));
}

struct sk_buff { struct sk_buff *next; };
static struct sk_buff *defer_kfree_skb_list;
static void kfree_skb(struct sk_buff *skb) { (void)skb; }
static void cond_resched(void) {}
struct list_head { struct list_head *next, *prev; };
static struct list_head net_todo_list = {&net_todo_list, &net_todo_list};
static int list_empty(const struct list_head *head) { return head->next == head; }

typedef struct { int refs; } refcount_t;
struct mutex { bool locked; };
static struct mutex rtnl_mutex;
/* Declared here for the stand-ins; the production line defines it again. */
static unsigned long rtnl_held_since;
/* Whether the next wait for the mutex is cut short by a signal. */
static bool signalled;
/* The stamp as the mutex's release found it. */
static unsigned long stamp_at_release = ~0UL;

static void mutex_lock(struct mutex *m)
{
    assert(!m->locked);
    m->locked = true;
}

static int mutex_lock_signalled(struct mutex *m)
{
    if (signalled)
        return -EINTR;
    mutex_lock(m);
    return 0;
}

#define mutex_lock_killable mutex_lock_signalled
#define mutex_lock_interruptible mutex_lock_signalled

static int mutex_trylock(struct mutex *m)
{
    if (m->locked)
        return 0;
    m->locked = true;
    return 1;
}

static void mutex_unlock(struct mutex *m)
{
    assert(m->locked);
    stamp_at_release = rtnl_held_since;
    m->locked = false;
}

static bool refcount_dec_and_mutex_lock(refcount_t *r, struct mutex *m)
{
    if (--r->refs)
        return false;
    mutex_lock(m);
    return true;
}

#include "rtnl_hold_production.inc"

/* RTNL just taken: stamped now, read as held for as long as it is, and
 * cleared before the mutex is let go. */
static void taken_then_released(void)
{
    /* Never 0, the free value: taken at jiffy 0 it reads a tick late. */
    unsigned int late = jiffies ? 0 : 1000 / HZ;

    assert(rtnl_mutex.locked);
    assert(rtnl_held_since == (jiffies ? jiffies : 1));
    assert(rtnl_held_ms() == 0);
    /* A reader on another CPU may see the stamp before the tick it was
     * taken in: that reads 0, never a wrapped age. */
    jiffies--;
    assert(rtnl_held_ms() == 0);
    jiffies++;
    jiffies += HZ / 2;
    assert(rtnl_held_ms() == 500 - late);
    jiffies += 60 * HZ;
    assert(rtnl_held_ms() == 60500 - late);
    stamp_at_release = ~0UL;
    __rtnl_unlock();
    assert(stamp_at_release == 0);
    assert(!rtnl_mutex.locked && rtnl_held_since == 0 && rtnl_held_ms() == 0);
}

/* Another holder keeps RTNL: an attempt that fails leaves its stamp. */
static void held_elsewhere(unsigned long since)
{
    rtnl_mutex.locked = true;
    rtnl_held_since = since;
}

static void released_elsewhere(void)
{
    rtnl_mutex.locked = false;
    rtnl_held_since = 0;
}

int main(void)
{
    refcount_t refs = {2};

    assert(rtnl_held_ms() == 0);
    rtnl_lock();
    taken_then_released();
#ifdef RTNL_INTERRUPTIBLE
    signalled = true;
    assert(rtnl_lock_interruptible() == -EINTR && rtnl_held_since == 0);
    signalled = false;
    assert(rtnl_lock_interruptible() == 0);
    taken_then_released();
#endif
    signalled = true;
    assert(rtnl_lock_killable() == -EINTR && rtnl_held_since == 0);
    signalled = false;
    assert(rtnl_lock_killable() == 0);
    taken_then_released();
    held_elsewhere(jiffies - 3);
    assert(!rtnl_trylock() && rtnl_held_since == jiffies - 3);
    released_elsewhere();
    assert(rtnl_trylock());
    taken_then_released();
    assert(!refcount_dec_and_rtnl_lock(&refs) && rtnl_held_since == 0);
    assert(refcount_dec_and_rtnl_lock(&refs));
    taken_then_released();
    /* Taken at jiffy 0, RTNL still reads as held. */
    jiffies = 0;
    rtnl_lock();
    taken_then_released();
    return 0;
}
