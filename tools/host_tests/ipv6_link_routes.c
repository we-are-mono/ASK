/* IPv6's link sync, compiled from the line's kernel tree: fib6_ifdown() and
 * fib6_ifup(), with the multipath rebalance they run, over a modelled FIB.
 * Each change to a route that lookups see -- a nexthop passed over or taken
 * again -- is reported as the route's prefix (patch 140), which is the only
 * thing that tells a flowtable driver the lookups under it moved; a change no
 * lookup sees, and a route the walk deletes, which reports itself as it goes,
 * are not. A rebalance that gives a multipath member a share or takes one
 * away moves the route's lookups whichever member's transition ran it, and
 * is reported too. */
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define RTNH_F_DEAD 1
#define RTNH_F_LINKDOWN 16
#define RTF_ADDRCONF 0x00040000
#define RTF_ANYCAST 0x00100000
#define RTF_LOCAL 0x80000000
#define DIV_ROUND_CLOSEST_ULL(x, d) (((x) + (d) / 2) / (d))
#define WARN_ON_ONCE(c) ({ bool __c = (c); assert(!__c); __c; })
#define rcu_dereference_protected(p, c) (p)
#define lockdep_is_held(l) 1
#define rcu_read_lock()
#define rcu_read_unlock()
enum { NETDEV_DOWN = 2, NETDEV_CHANGE = 4, NETDEV_UNREGISTER = 6 };

struct list_head { struct list_head *next, *prev; };
#define list_entry(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define list_for_each_entry(p, h, m) \
    for (p = list_entry((h)->next, typeof(*p), m); &p->m != (h); \
         p = list_entry(p->m.next, typeof(*p), m))

struct fib6_info;
struct net { struct { struct fib6_info *fib6_null_entry; } ipv6; };
/* Whether the device ignores routes whose link is down: its
 * ignore_routes_with_linkdown, as ip6_ignore_linkdown() reads it. */
struct net_device { struct net *net; bool ignore_linkdown; };
static struct net *dev_net(const struct net_device *dev) { return dev->net; }
static bool ip6_ignore_linkdown(const struct net_device *dev) { return dev->ignore_linkdown; }
struct rt6key { struct in6_addr addr; int plen; };
/* A nexthop: a gateway's, so its route may be a multipath member, its weight,
 * and its share of a multipath route as the last rebalance set it, -1 for
 * one multipath lookups pass over. */
typedef struct { int counter; } atomic_t;
static __attribute__((unused)) int atomic_read(const atomic_t *v) { return v->counter; }
static void atomic_set(atomic_t *v, int i) { v->counter = i; }
struct fib6_nh {
    struct net_device *fib_nh_dev;
    unsigned char fib_nh_flags;
    u8 fib_nh_gw_family;
    int fib_nh_weight;
    atomic_t fib_nh_upper_bound;
};
/* The tree node a route hangs off, and its table. A multipath route's
 * members are leaves of one node, chained in order. */
struct fib6_node { struct fib6_info *leaf; };
struct fib6_table { int tb6_lock; };
struct fib6_info {
    struct rt6key fib6_dst;
    struct fib6_node *fib6_node;
    struct fib6_table *fib6_table;
    struct fib6_info *fib6_next;
    u32 fib6_metric;
    struct list_head fib6_siblings;
    unsigned int fib6_nsiblings;
    u32 fib6_flags;
    void *nh;
    unsigned int should_flush:1;
    struct fib6_nh fib6_nh[1];
    /* The node a route not yet joined to another hangs off. */
    struct fib6_node own_node;
};

static void fib6_update_sernum(struct net *net, struct fib6_info *rt) { }
static void fib6_update_sernum_upto_root(struct net *net, struct fib6_info *rt) { }

/* The route events raised, as patch 140's notifier hands them on. */
static const struct fib6_info *reported[8];
static unsigned reports;
void fib6_notify_route_change(struct net *net, const struct fib6_info *rt);
void fib6_notify_route_change(struct net *net, const struct fib6_info *rt)
{
    assert(reports < sizeof(reported) / sizeof(*reported));
    reported[reports++] = rt;
}

#include "ipv6_link_production.inc"

static struct net net;
static struct fib6_info null_entry;
static struct fib6_table table;
static struct net_device wan1 = { .net = &net }, wan2 = { .net = &net };

/* A route through a gateway on @dev, alone on its node. */
static void route(struct fib6_info *rt, struct net_device *dev, u32 prefix, int plen)
{
    memset(rt, 0, sizeof(*rt));
    rt->fib6_dst.addr.s6_addr32[0] = htonl(prefix);
    rt->fib6_dst.plen = plen;
    rt->fib6_siblings.next = rt->fib6_siblings.prev = &rt->fib6_siblings;
    rt->fib6_nh->fib_nh_dev = dev;
    rt->fib6_nh->fib_nh_gw_family = AF_INET6;
    rt->fib6_nh->fib_nh_weight = 1;
    rt->own_node.leaf = rt;
    rt->fib6_node = &rt->own_node;
    rt->fib6_table = &table;
}

/* @rt joins @first's multipath route, after its last member. */
static void sibling(struct fib6_info *first, struct fib6_info *rt)
{
    struct list_head *tail = first->fib6_siblings.prev;
    struct fib6_info *last = first;

    while (last->fib6_next)
        last = last->fib6_next;
    last->fib6_next = rt;
    rt->fib6_node = first->fib6_node;
    rt->fib6_dst = first->fib6_dst;
    rt->fib6_siblings.next = &first->fib6_siblings;
    rt->fib6_siblings.prev = tail;
    tail->next = &rt->fib6_siblings;
    first->fib6_siblings.prev = &rt->fib6_siblings;
    first->fib6_nsiblings++;
    rt->fib6_nsiblings = first->fib6_nsiblings;
    for (struct list_head *p = first->fib6_siblings.next; p != &first->fib6_siblings; p = p->next)
        list_entry(p, struct fib6_info, fib6_siblings)->fib6_nsiblings = first->fib6_nsiblings;
}

static int ifdown(struct fib6_info *rt, struct net_device *dev, unsigned long event)
{
    struct arg_netdev_event arg = { .dev = dev, { .event = event } };

    return fib6_ifdown(rt, &arg);
}

static int ifup(struct fib6_info *rt, struct net_device *dev, unsigned char flags)
{
    struct arg_netdev_event arg = { .dev = dev, { .nh_flags = flags } };

    return fib6_ifup(rt, &arg);
}

int main(void)
{
    struct fib6_info dflt, local, other, m1, m2, m3, only, a1, a2;

    net.ipv6.fib6_null_entry = &null_entry;

    /* A dual WAN's RA default on wan1, the device ignoring routes with their
     * link down: carrier lost, the route is passed over, and its prefix,
     * ::/0, is reported once however often the sync comes by. Carrier back,
     * taken again: reported again. */
    wan1.ignore_linkdown = true;
    route(&dflt, &wan1, 0, 0);
    assert(ifdown(&dflt, &wan1, NETDEV_CHANGE) == 0);
    assert(dflt.fib6_nh->fib_nh_flags & RTNH_F_LINKDOWN && rt6_is_dead(&dflt));
    assert(reports == 1 && reported[0] == &dflt);
    assert(ifdown(&dflt, &wan1, NETDEV_CHANGE) == 0 && reports == 1);
    assert(ifup(&dflt, &wan1, RTNH_F_LINKDOWN) == 0 && !rt6_is_dead(&dflt));
    assert(reports == 2 && reported[1] == &dflt);
    assert(ifup(&dflt, &wan1, RTNH_F_LINKDOWN) == 0 && reports == 2);

    /* Without ignore_routes_with_linkdown lookups never pass a link-down
     * route over: the flag comes and goes, and nothing is reported. */
    wan1.ignore_linkdown = false;
    reports = 0;
    assert(ifdown(&dflt, &wan1, NETDEV_CHANGE) == 0);
    assert(dflt.fib6_nh->fib_nh_flags & RTNH_F_LINKDOWN && !rt6_is_dead(&dflt));
    assert(ifup(&dflt, &wan1, RTNH_F_LINKDOWN) == 0 && !dflt.fib6_nh->fib_nh_flags);
    assert(!reports);
    wan1.ignore_linkdown = true;

    /* A local route keeps no link state, a route on another device is not
     * this one's, and neither is reported. */
    route(&local, &wan1, 0x20010db8, 128);
    local.fib6_flags = RTF_LOCAL;
    route(&other, &wan2, 0x20010db8, 32);
    assert(ifdown(&local, &wan1, NETDEV_CHANGE) == 0 && !local.fib6_nh->fib_nh_flags);
    assert(ifdown(&other, &wan1, NETDEV_CHANGE) == 0 && !other.fib6_nh->fib_nh_flags);
    assert(ifdown(&null_entry, &wan1, NETDEV_CHANGE) == 0 && !reports);

    /* A three-member multipath route, one member on wan1: wan1 going down
     * leaves the route to the other two, rebalanced, and reports its prefix
     * once for the group, the walk skipping the siblings. Back up, the dead
     * member is taken again and reported; the others are not wan1's. */
    route(&m1, &wan1, 0x20010db8, 48);
    route(&m2, &wan2, 0, 0);
    route(&m3, &wan2, 0, 0);
    sibling(&m1, &m2);
    sibling(&m1, &m3);
    assert(ifdown(&m1, &wan1, NETDEV_DOWN) == -2);
    assert(m1.fib6_nh->fib_nh_flags & RTNH_F_DEAD && !m2.fib6_nh->fib_nh_flags);
    assert(m1.fib6_nh->fib_nh_upper_bound.counter == -1 &&
           m2.fib6_nh->fib_nh_upper_bound.counter >= 0);
    assert(reports == 1 && reported[0] == &m1);
    assert(ifup(&m1, &wan1, RTNH_F_DEAD | RTNH_F_LINKDOWN) == 0 && !m1.fib6_nh->fib_nh_flags);
    assert(ifup(&m2, &wan1, RTNH_F_DEAD | RTNH_F_LINKDOWN) == 0);
    assert(reports == 2 && reported[1] == &m1);
    /* A member's carrier lost rebalances the rest too. */
    assert(ifdown(&m1, &wan1, NETDEV_CHANGE) == 0);
    assert(reports == 3 && reported[2] == &m1);
    assert(ifup(&m1, &wan1, RTNH_F_LINKDOWN) == 0 && reports == 4);

    /* What the walk deletes reports itself from fib6_del_route(): a
     * single-path route of the device going down, a multipath route all of
     * whose members do, and every route of a device going away. */
    reports = 0;
    route(&only, &wan1, 0x20010db8, 64);
    assert(ifdown(&only, &wan1, NETDEV_DOWN) == -1);
    route(&a1, &wan1, 0x20010db9, 48);
    route(&a2, &wan1, 0, 0);
    sibling(&a1, &a2);
    assert(ifdown(&a1, &wan1, NETDEV_DOWN) == -1 && a1.should_flush && a2.should_flush);
    assert(ifdown(&dflt, &wan1, NETDEV_UNREGISTER) == -1);
    assert(!reports);

    /* The setting turned off while a carrier is gone. A single route's
     * lookups read it as they run and take the link-down route from then
     * on, so the carrier back moves nothing more. A multipath member is
     * picked by the share the last rebalance left it, none, so lookups go on
     * passing it over until the carrier comes back and rebalances the
     * route: that is reported. */
    struct fib6_info s1, s2, solo;
    struct net_device wan3 = { .net = &net, .ignore_linkdown = true },
        wan4 = { .net = &net, .ignore_linkdown = true };
    route(&solo, &wan4, 0x20010dba, 48);
    route(&s1, &wan3, 0x20010dbb, 48);
    route(&s2, &wan2, 0, 0);
    sibling(&s1, &s2);
    rt6_multipath_rebalance(&s1);
    assert(ifdown(&solo, &wan4, NETDEV_CHANGE) == 0 && ifdown(&s1, &wan3, NETDEV_CHANGE) == 0);
    assert(reports == 2 && s1.fib6_nh->fib_nh_upper_bound.counter == -1);
    wan3.ignore_linkdown = wan4.ignore_linkdown = false;
    assert(ifup(&solo, &wan4, RTNH_F_LINKDOWN) == 0 && reports == 2);
    assert(ifup(&s1, &wan3, RTNH_F_LINKDOWN) == 0);
    assert(reports == 3 && reported[2] == &s1 && s1.fib6_nh->fib_nh_upper_bound.counter >= 0);

    /* And another member's transition rebalances it. X is link-down with no
     * share, the setting turned off since; Y's carrier then goes and comes
     * back where its device does not ignore link-down routes, which changes
     * nothing about Y that lookups read. The first rebalance gives X its
     * share, as the setting reads now -- multipath lookups move onto X --
     * and is reported as the group's prefix; the second moves no share and
     * reports nothing. */
    struct fib6_info x, y;
    struct net_device wan5 = { .net = &net, .ignore_linkdown = true },
        wan6 = { .net = &net };
    route(&x, &wan5, 0x20010dbc, 48);
    route(&y, &wan6, 0, 0);
    sibling(&x, &y);
    rt6_multipath_rebalance(&x);
    reports = 0;
    assert(ifdown(&x, &wan5, NETDEV_CHANGE) == 0);
    assert(reports == 1 && x.fib6_nh->fib_nh_upper_bound.counter == -1);
    wan5.ignore_linkdown = false;
    reports = 0;
    assert(ifdown(&y, &wan6, NETDEV_CHANGE) == 0);
    assert(reports == 1 && reported[0] == &y && x.fib6_nh->fib_nh_upper_bound.counter >= 0);
    assert(ifup(&y, &wan6, RTNH_F_LINKDOWN) == 0 && reports == 1);
    return 0;
}
