/* IPv4's nexthop sync, compiled from the line's kernel tree:
 * fib_sync_down_dev() and fib_sync_up() over a modelled FIB, and what they
 * hand the FIB notifier chain. A nexthop given back to lookups that passed it
 * over -- its device up again, its address back, or its carrier back where
 * the device ignores routes with their link down -- is reported as revived
 * (patch 140); a carrier back where the device does not ignore them clears a
 * link-down flag no lookup ever read, and its report says so, so that a
 * flowtable driver retires nothing for it (A511). A multipath member the last
 * rebalance gave no share is passed over whatever the setting says now, and
 * its return is a revival too. Every report the notifier chain had before is
 * still made: other consumers depend on each one. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { int counter; } atomic_t;
static void atomic_set(atomic_t *v, int i) { v->counter = i; }
static int atomic_read(const atomic_t *v) { return v->counter; }
#define DIV_ROUND_CLOSEST_ULL(x, d) (((x) + (d) / 2) / (d))

#define CONFIG_IP_ROUTE_MULTIPATH 1
#define RTNH_F_DEAD 1
#define RTNH_F_LINKDOWN 16
#define IFF_UP 0x1
#define IFF_RUNNING 0x40
#define IFF_LOWER_UP 0x10000
#define RT_SCOPE_UNIVERSE 0
#define RT_SCOPE_LINK 253
#define RT_SCOPE_HOST 254
#define RT_SCOPE_NOWHERE 255
#define fallthrough __attribute__((__fallthrough__))
#define BUG_ON(c) assert(!(c))
#define DEBUG_NET_WARN_ON_ONCE(c) assert(!(c))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
enum { NETDEV_UP = 1, NETDEV_DOWN, NETDEV_CHANGE, NETDEV_UNREGISTER };
enum fib_event_type {
    FIB_EVENT_ENTRY_REPLACE, FIB_EVENT_ENTRY_APPEND, FIB_EVENT_ENTRY_ADD,
    FIB_EVENT_ENTRY_DEL, FIB_EVENT_RULE_ADD, FIB_EVENT_RULE_DEL,
    FIB_EVENT_NH_ADD, FIB_EVENT_NH_DEL, FIB_EVENT_VIF_ADD, FIB_EVENT_VIF_DEL,
};
#define NOTIFY_DONE 0

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
#define hlist_entry_safe(p, t, m) ((p) ? container_of(p, t, m) : NULL)
#define hlist_for_each_entry(pos, head, member) \
    for (pos = hlist_entry_safe((head)->first, typeof(*(pos)), member); pos; \
         pos = hlist_entry_safe((pos)->member.next, typeof(*(pos)), member))

struct net { int unused; };
/* The device: its IFF_UP, its carrier, whether it ignores routes with their
 * link down (ip_ignore_linkdown()), its IPv4 configuration, and the
 * nexthops through it, as fib_nh_head() lists them. */
struct net_device {
    unsigned int flags;
    bool carrier, ignore_linkdown;
    void *ip_ptr;
    struct net *net;
    struct hlist_head nexthops;
};
static struct net *dev_net(const struct net_device *dev) { return dev->net; }
static bool ip_ignore_linkdown(const struct net_device *dev) { return dev->ignore_linkdown; }
static void *__in_dev_get_rtnl(const struct net_device *dev) { return dev->ip_ptr; }
static unsigned int netif_get_flags(const struct net_device *dev)
{
    return dev->flags | (dev->carrier ? IFF_RUNNING | IFF_LOWER_UP : 0);
}
/* Each under 6.18's name and 6.12's. */
static __attribute__((unused)) unsigned int dev_get_flags(const struct net_device *dev)
{
    return netif_get_flags(dev);
}
static __attribute__((unused)) struct hlist_head *fib_nh_head(struct net_device *dev)
{
    return &dev->nexthops;
}
static __attribute__((unused)) struct hlist_head *fib_info_devhash_bucket(struct net_device *dev)
{
    return fib_nh_head(dev);
}

struct fib_info;
/* A nexthop, with its weight and its share of a multipath route as
 * fib_rebalance() last set it: -1 for one multipath lookups pass over. */
struct fib_nh {
    struct net_device *fib_nh_dev;
    unsigned char fib_nh_flags, fib_nh_scope;
    int fib_nh_weight;
    atomic_t fib_nh_upper_bound;
    struct fib_info *nh_parent;
    struct hlist_node nh_hash;
};
struct fib_info {
    int fib_nhs;
    unsigned int fib_flags;
    struct fib_nh fib_nh[2];
};
static int fib_info_num_path(const struct fib_info *fi) { return fi->fib_nhs; }
struct fib_notifier_info { int family; void *extack; };

/* The route events a sync raised for every IPv4 route (patch 140's
 * NETEVENT_IPV4_ROUTE_UPDATE, 0/0), as a rebalance that gave a member a share
 * or took one away does. */
#define ASSERT_RTNL()
enum { NETEVENT_IPV4_ROUTE_UPDATE = 6 };
struct netevent_ipv4_route { struct net *net; uint32_t dst; u8 prefixlen; };
static unsigned rebalanced;
static int __attribute__((unused)) call_netevent_notifiers(unsigned long val, void *v)
{
    const struct netevent_ipv4_route *event = v;

    assert(val == NETEVENT_IPV4_ROUTE_UPDATE && !event->dst && !event->prefixlen);
    rebalanced++;
    return 0;
}

/* What the chain was handed: each report, as the nexthop stood. */
struct report {
    enum fib_event_type event;
    struct fib_nh *nh;
    unsigned char flags;
    bool revived;
};
static struct report reports[8];
static unsigned nreports;
static int call_fib4_notifiers(struct net *net, enum fib_event_type event_type,
                               struct fib_notifier_info *info);

#include "ipv4_link_production.inc"

static int call_fib4_notifiers(struct net *net, enum fib_event_type event_type,
                               struct fib_notifier_info *info)
{
    struct fib_nh_notifier_info *nh_info = container_of(info, struct fib_nh_notifier_info, info);

    assert(nreports < sizeof(reports) / sizeof(*reports));
    reports[nreports++] = (struct report){ event_type, nh_info->fib_nh,
                                           nh_info->fib_nh->fib_nh_flags, nh_info->revived };
    return NOTIFY_DONE;
}

static struct net net;
static int in_dev;

static void device(struct net_device *dev, bool ignore_linkdown)
{
    *dev = (struct net_device){ .flags = IFF_UP, .carrier = true,
                                .ignore_linkdown = ignore_linkdown, .ip_ptr = &in_dev,
                                .net = &net };
}

/* @fi's nexthop @i, through @dev, listed on it. */
static void nexthop(struct fib_info *fi, int i, struct net_device *dev, unsigned char scope)
{
    struct fib_nh *nh = &fi->fib_nh[i];

    *nh = (struct fib_nh){ .fib_nh_dev = dev, .fib_nh_scope = scope, .fib_nh_weight = 1,
                           .nh_parent = fi };
    nh->nh_hash.next = dev->nexthops.first;
    if (dev->nexthops.first)
        dev->nexthops.first->pprev = &nh->nh_hash.next;
    dev->nexthops.first = &nh->nh_hash;
    nh->nh_hash.pprev = &dev->nexthops.first;
    if (fi->fib_nhs <= i)
        fi->fib_nhs = i + 1;
}

/* The one report the last sync made, of @event for @nh. */
static const struct report *only(enum fib_event_type event, struct fib_nh *nh)
{
    assert(nreports == 1 && reports[0].event == event && reports[0].nh == nh);
    nreports = 0;
    return &reports[0];
}

/* A carrier lost and back. */
static void carrier(struct net_device *dev, bool up)
{
    dev->carrier = up;
    if (up)
        fib_sync_up(dev, RTNH_F_LINKDOWN);
    else
        fib_sync_down_dev(dev, NETDEV_CHANGE, false);
}

int main(void)
{
    struct net_device lan, wan;
    struct fib_info route = { 0 }, multi = { 0 };

    /* A connected route on a LAN port that does not ignore routes with their
     * link down, as OpenWrt leaves every port. Carrier lost: the nexthop goes
     * link-down, which no lookup reads, and nothing is reported. Carrier
     * back: the flag comes off and the nexthop is reported as before -- but
     * not as revived, since lookups never stopped taking it. */
    device(&lan, false);
    nexthop(&route, 0, &lan, RT_SCOPE_HOST);
    carrier(&lan, false);
    assert(route.fib_nh[0].fib_nh_flags == RTNH_F_LINKDOWN && !nreports);
    carrier(&lan, true);
    const struct report *r = only(FIB_EVENT_NH_ADD, &route.fib_nh[0]);
    assert(!r->flags && !r->revived);
    /* No flag to clear, nothing to report. */
    carrier(&lan, true);
    assert(!nreports);

    /* The same port ignoring routes with their link down: carrier lost, the
     * nexthop is passed over and reported dead; back, it is taken again and
     * reported revived. */
    lan.ignore_linkdown = true;
    carrier(&lan, false);
    r = only(FIB_EVENT_NH_DEL, &route.fib_nh[0]);
    assert(r->flags == RTNH_F_LINKDOWN);
    carrier(&lan, true);
    r = only(FIB_EVENT_NH_ADD, &route.fib_nh[0]);
    assert(!r->flags && r->revived);

    /* The device down and up again with its carrier, either way it ignores
     * link-down routes: dead, then revived. */
    for (int ignore = 0; ignore < 2; ignore++) {
        lan.ignore_linkdown = ignore;
        lan.flags = 0;
        fib_sync_down_dev(&lan, NETDEV_DOWN, false);
        r = only(FIB_EVENT_NH_DEL, &route.fib_nh[0]);
        assert(r->flags == (RTNH_F_DEAD | RTNH_F_LINKDOWN));
        lan.flags = IFF_UP;
        fib_sync_up(&lan, RTNH_F_DEAD);
        r = only(FIB_EVENT_NH_ADD, &route.fib_nh[0]);
        assert(!r->flags && r->revived);
    }

    /* Up again before its carrier is: no longer dead, still link-down.
     * Where link-down routes are ignored lookups still pass it over and
     * nothing is reported until the carrier comes, which revives it; where
     * they are not, it is revived at once, and the carrier coming clears a
     * flag no lookup reads. */
    for (int ignore = 0; ignore < 2; ignore++) {
        lan.ignore_linkdown = ignore;
        lan.flags = 0;
        fib_sync_down_dev(&lan, NETDEV_DOWN, false);
        only(FIB_EVENT_NH_DEL, &route.fib_nh[0]);
        lan.flags = IFF_UP;
        lan.carrier = false;
        fib_sync_up(&lan, RTNH_F_DEAD);
        if (ignore) {
            assert(route.fib_nh[0].fib_nh_flags == RTNH_F_LINKDOWN && !nreports);
        } else {
            r = only(FIB_EVENT_NH_ADD, &route.fib_nh[0]);
            assert(r->flags == RTNH_F_LINKDOWN && r->revived);
        }
        carrier(&lan, true);
        r = only(FIB_EVENT_NH_ADD, &route.fib_nh[0]);
        assert(!r->flags && r->revived == ignore);
    }

    /* The device's last address gone and one back: every nexthop through it
     * dies, whatever its scope, and the address revives it. */
    lan.ignore_linkdown = false;
    fib_sync_down_dev(&lan, NETDEV_DOWN, true);
    only(FIB_EVENT_NH_DEL, &route.fib_nh[0]);
    fib_sync_up(&lan, RTNH_F_DEAD);
    r = only(FIB_EVENT_NH_ADD, &route.fib_nh[0]);
    assert(!r->flags && r->revived);

    /* A multipath route with a member through each port: the LAN member's
     * carrier flaps, the WAN member is not the LAN port's, and only the LAN
     * member is reported, not revived; the route itself never stops being
     * taken. Where the LAN port ignores link-down routes, the member is
     * passed over and taken again, and is reported revived. */
    device(&wan, false);
    nexthop(&multi, 0, &lan, RT_SCOPE_LINK);
    nexthop(&multi, 1, &wan, RT_SCOPE_LINK);
    fib_rebalance(&multi);
    rebalanced = 0;
    carrier(&lan, false);
    assert(!nreports && !(multi.fib_flags & RTNH_F_LINKDOWN));
    carrier(&lan, true);
    assert(nreports == 2);
    /* Neither moved a share: no member's lookups changed. */
    assert(!rebalanced);
    for (unsigned i = 0; i < nreports; i++) {
        assert(reports[i].event == FIB_EVENT_NH_ADD && !reports[i].revived);
        assert(reports[i].nh == &route.fib_nh[0] || reports[i].nh == &multi.fib_nh[0]);
    }
    nreports = 0;
    lan.ignore_linkdown = true;
    carrier(&lan, false);
    assert(nreports == 2 && reports[0].event == FIB_EVENT_NH_DEL &&
           reports[1].event == FIB_EVENT_NH_DEL);
    nreports = 0;
    carrier(&lan, true);
    assert(nreports == 2);
    for (unsigned i = 0; i < nreports; i++)
        assert(reports[i].event == FIB_EVENT_NH_ADD && reports[i].revived);
    assert(!multi.fib_nh[1].fib_nh_flags);
    nreports = 0;

    /* The setting turned off while a member's carrier is gone. A single
     * route's lookup reads the setting as it runs, and takes the link-down
     * nexthop from then on, so the carrier coming back moves nothing more.
     * A multipath route's lookups pick a member by the shares the last
     * rebalance left, in which the member still has none: they go on
     * passing it over until the carrier comes back and rebalances the route,
     * and that is the move -- reported as a revival. */
    struct net_device solo, mlan, mwan;
    struct fib_info single = { 0 }, mp = { 0 };
    device(&solo, true);
    device(&mlan, true);
    device(&mwan, false);
    nexthop(&single, 0, &solo, RT_SCOPE_LINK);
    nexthop(&mp, 0, &mlan, RT_SCOPE_LINK);
    nexthop(&mp, 1, &mwan, RT_SCOPE_LINK);
    fib_rebalance(&mp);
    assert(atomic_read(&mp.fib_nh[0].fib_nh_upper_bound) >= 0);
    carrier(&solo, false);
    only(FIB_EVENT_NH_DEL, &single.fib_nh[0]);
    carrier(&mlan, false);
    only(FIB_EVENT_NH_DEL, &mp.fib_nh[0]);
    assert(atomic_read(&mp.fib_nh[0].fib_nh_upper_bound) == -1);
    solo.ignore_linkdown = mlan.ignore_linkdown = false;
    carrier(&solo, true);
    r = only(FIB_EVENT_NH_ADD, &single.fib_nh[0]);
    assert(!r->revived);
    carrier(&mlan, true);
    r = only(FIB_EVENT_NH_ADD, &mp.fib_nh[0]);
    assert(r->revived && atomic_read(&mp.fib_nh[0].fib_nh_upper_bound) >= 0);

    /* And another member's transition rebalances it. X is link-down with
     * no share, the setting turned off since; Y's carrier then goes and
     * comes back where its device does not ignore link-down routes, which
     * Y reports as nothing and as no revival. The first rebalance gives X
     * its share, as the setting reads now -- multipath lookups move onto X
     * -- and that sync announces every IPv4 route changed; the second
     * moves no share and announces nothing. */
    struct net_device xdev, ydev;
    struct fib_info xy = { 0 };
    device(&xdev, true);
    device(&ydev, false);
    nexthop(&xy, 0, &xdev, RT_SCOPE_LINK);
    nexthop(&xy, 1, &ydev, RT_SCOPE_LINK);
    fib_rebalance(&xy);
    nreports = rebalanced = 0;
    carrier(&xdev, false);
    only(FIB_EVENT_NH_DEL, &xy.fib_nh[0]);
    assert(atomic_read(&xy.fib_nh[0].fib_nh_upper_bound) == -1 && rebalanced == 1);
    xdev.ignore_linkdown = false;
    rebalanced = 0;
    carrier(&ydev, false);
    assert(!nreports && rebalanced == 1);
    assert(atomic_read(&xy.fib_nh[0].fib_nh_upper_bound) >= 0);
    carrier(&ydev, true);
    r = only(FIB_EVENT_NH_ADD, &xy.fib_nh[1]);
    assert(!r->revived && rebalanced == 1);
    return 0;
}
