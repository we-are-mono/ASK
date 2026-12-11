/* The ignore_routes_with_linkdown sysctls, compiled from the line's kernel
 * tree: devinet_conf_proc() for IPv4 and addrconf_fixup_linkdown() for IPv6,
 * over a modelled namespace. Lookups read the setting as they run, so a
 * change to the value they read moves every lookup whose route has its link
 * down; each handler announces it as a change to every route of its family
 * (the route netevent for 0/0 or ::/0, patch 140), once it has invalidated
 * every cached route, and only when the value lookups read changed: an
 * interface's own or the default's matter only while all's is clear in IPv4,
 * and in IPv6 all's matters only for the interfaces it changes (A546). */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>

typedef uint8_t u8;
typedef int32_t __s32;
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))

#include "linkdown_types.inc"
#define IPV4_DEVCONF_MAX (__IPV4_DEVCONF_MAX - 1)
enum { RTM_NEWNETCONF = 80 };
enum {
    NETCONFA_RP_FILTER = 3, NETCONFA_PROXY_NEIGH = 5,
    NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN = 6,
};
#define NETCONFA_IFINDEX_ALL -1
#define NETCONFA_IFINDEX_DEFAULT -2

struct ipv4_devconf {
    void *sysctl;
    int data[IPV4_DEVCONF_MAX];
    unsigned long state[(IPV4_DEVCONF_MAX + 63) / 64];
};
struct ipv6_devconf { int ignore_routes_with_linkdown; };
struct net {
    struct { struct ipv4_devconf *devconf_all, *devconf_dflt; } ipv4;
    struct { struct ipv6_devconf *devconf_all, *devconf_dflt; } ipv6;
};
#define IPV4_DEVCONF_ALL_RO(net, attr) \
    READ_ONCE((net)->ipv4.devconf_all->data[IPV4_DEVCONF_ ## attr - 1])
struct net_device;
struct in_device { struct ipv4_devconf cnf; struct net_device *dev; };
struct inet6_dev { struct ipv6_devconf cnf; struct net_device *dev; };
/* An interface: its IPv4 configuration and its IPv6 one. */
struct net_device {
    int ifindex;
    struct net *net;
    struct in_device in_dev;
    struct inet6_dev idev;
};
struct ctl_table { void *data; void *extra1; void *extra2; };

/* RTM_SETLINK's IFLA_AF_SPEC for IPv4: the attributes of its IFLA_INET_CONF
 * nest, each a setting's index and value, already validated in range
 * (inet_validate_link_af()). */
enum { IFLA_INET_UNSPEC, IFLA_INET_CONF, IFLA_INET_MAX = IFLA_INET_CONF };
struct netlink_ext_ack;
struct nlattr { int type; int value; struct nlattr *next, *nest; };
static int nla_parse_nested_deprecated(struct nlattr **tb, int maxtype, const struct nlattr *nla,
                                       const void *policy, struct netlink_ext_ack *extack)
{
    memset(tb, 0, sizeof(*tb) * (maxtype + 1));
    tb[IFLA_INET_CONF] = nla->nest;
    return 0;
}
#define nla_for_each_nested(pos, nla, rem) \
    for ((rem) = 1, (pos) = (nla)->nest; (pos) && (rem); (pos) = (pos)->next)
static int nla_type(const struct nlattr *a) { return a->type; }
static int nla_get_u32(const struct nlattr *a) { return a->value; }
static void set_bit(int nr, unsigned long *addr);
/* As include/linux/inetdevice.h sets one. */
static void ipv4_devconf_set(struct in_device *in_dev, int index, int val)
{
    index--;
    set_bit(index, in_dev->cnf.state);
    WRITE_ONCE(in_dev->cnf.data[index], val);
}

struct netevent_ipv4_route { struct net *net; uint32_t dst; u8 prefixlen; };
struct netevent_ipv6_route { struct net *net; struct in6_addr dst; u8 prefixlen; };
enum { NETEVENT_IPV4_ROUTE_UPDATE = 6, NETEVENT_IPV6_ROUTE_UPDATE = 7 };

static struct net net;
static struct ipv4_devconf all4, dflt4;
static struct ipv6_devconf all6, dflt6;
static struct net_device eth3 = { .ifindex = 3, .net = &net },
    eth4 = { .ifindex = 4, .net = &net };
static struct net_device *netdevs[] = { &eth3, &eth4, NULL };
#define for_each_netdev(n, d) for (struct net_device **__d = netdevs; ((d) = *__d); __d++)
static struct net *dev_net(const struct net_device *dev) { return dev->net; }
static struct inet6_dev *__in6_dev_get_rtnl_net(struct net_device *dev) { return &dev->idev; }
static struct in_device *__in_dev_get_rtnl(struct net_device *dev) { return &dev->in_dev; }

/* What happened, in order: route caches invalidated, route events raised. */
static unsigned steps, flushes4, flushes6, events4, events6, flushed4_at, flushed6_at,
    event4_at, event6_at;
static void rt_cache_flush(struct net *n) { assert(n == &net); flushes4++; flushed4_at = ++steps; }
static void __attribute__((unused)) rt_genid_bump_ipv6(struct net *n)
{ assert(n == &net); flushes6++; flushed6_at = ++steps; }
static int __attribute__((unused)) call_netevent_notifiers(unsigned long val, void *v)
{
    if (val == NETEVENT_IPV4_ROUTE_UPDATE) {
        const struct netevent_ipv4_route *e = v;

        assert(e->net == &net && !e->dst && !e->prefixlen);
        events4++;
        event4_at = ++steps;
    } else {
        const struct netevent_ipv6_route *e = v;
        static const struct in6_addr any;

        assert(val == NETEVENT_IPV6_ROUTE_UPDATE);
        assert(e->net == &net && !memcmp(&e->dst, &any, sizeof(any)) && !e->prefixlen);
        events6++;
        event6_at = ++steps;
    }
    return 0;
}

static int pending;
static int proc_dointvec(const struct ctl_table *ctl, int write, void *buffer, size_t *lenp,
                         loff_t *ppos)
{
    if (write)
        *(int *)ctl->data = pending;
    return 0;
}
static void set_bit(int nr, unsigned long *addr) { addr[nr / 64] |= 1UL << (nr % 64); }
static bool test_bit(int nr, const unsigned long *addr) { return (addr[nr / 64] >> (nr % 64)) & 1; }
/* The default reaches every interface that has not been set on its own. */
static void devinet_copy_dflt_conf(struct net *n, int i)
{
    for (struct net_device **d = netdevs; *d; d++)
        if (!test_bit(i, (*d)->in_dev.cnf.state))
            (*d)->in_dev.cnf.data[i] = n->ipv4.devconf_dflt->data[i];
}
static int devinet_conf_ifindex(struct net *n, struct ipv4_devconf *cnf) { return 0; }
static unsigned netconf4, netconf6;
static void inet_netconf_notify_devconf(struct net *n, int event, int type, int ifindex,
                                        struct ipv4_devconf *devconf)
{ netconf4++; }
static void inet6_netconf_notify_devconf(struct net *n, int event, int type, int ifindex,
                                         struct ipv6_devconf *devconf)
{ netconf6++; }
static bool rtnl_net_trylock(struct net *n) { return true; }
static void rtnl_net_unlock(struct net *n) { }
static int restart_syscall(void) { return -512; }

#include "linkdown_production.inc"

#define LINKDOWN (IPV4_DEVCONF_IGNORE_ROUTES_WITH_LINKDOWN - 1)

static void reset(void)
{
    steps = flushes4 = flushes6 = events4 = events6 = 0;
    flushed4_at = flushed6_at = event4_at = event6_at = 0;
}

/* @cnf's value of the setting at @index written as @value. */
static void write4(struct ipv4_devconf *cnf, int index, int value)
{
    struct ctl_table ctl = { .data = &cnf->data[index], .extra1 = cnf, .extra2 = &net };
    size_t len = 2;
    loff_t pos = 0;

    pending = value;
    reset();
    assert(devinet_conf_proc(&ctl, 1, NULL, &len, &pos) == 0);
}

static void write6(int *p, struct inet6_dev *idev, int value)
{
    struct ctl_table ctl = { .data = p, .extra1 = idev, .extra2 = &net };

    reset();
    assert(addrconf_fixup_linkdown(&ctl, p, value) == 0);
}

/* One route event of the family, after the family's caches were invalidated,
 * and nothing of the other family. */
static void announced4(void)
{
    assert(events4 == 1 && flushes4 >= 1 && flushed4_at < event4_at && !events6);
}

static void announced6(void)
{
    assert(events6 == 1 && flushes6 == 1 && flushed6_at < event6_at && !events4);
}

static void silent(void)
{
    assert(!events4 && !events6);
}

int main(void)
{
    net.ipv4.devconf_all = &all4;
    net.ipv4.devconf_dflt = &dflt4;
    net.ipv6.devconf_all = &all6;
    net.ipv6.devconf_dflt = &dflt6;
    eth3.idev.dev = &eth3;
    eth4.idev.dev = &eth4;

    /* IPv4: an interface's own value, while all's is clear, is what its
     * lookups read: on and off again, each announced; written unchanged,
     * nothing. */
    write4(&eth3.in_dev.cnf, LINKDOWN, 1);
    announced4();
    write4(&eth3.in_dev.cnf, LINKDOWN, 1);
    silent();
    write4(&eth3.in_dev.cnf, LINKDOWN, 0);
    announced4();

    /* All's set: every interface ignores link-down routes, so all's own
     * change is announced, and an interface's or the default's change
     * under it is not. */
    write4(&all4, LINKDOWN, 1);
    announced4();
    write4(&eth4.in_dev.cnf, LINKDOWN, 1);
    silent();
    write4(&dflt4, LINKDOWN, 1);
    silent();
    write4(&all4, LINKDOWN, 0);
    announced4();

    /* The default, with all's clear, reaches every interface not set on
     * its own: announced. */
    write4(&dflt4, LINKDOWN, 0);
    announced4();

    /* Another setting changes no route this way. */
    write4(&eth3.in_dev.cnf, IPV4_DEVCONF_RP_FILTER - 1, 1);
    silent();
    assert(netconf4);

    /* An interface's value set by RTM_SETLINK rather than its sysctl, the
     * way `ip link set ... ` with an IFLA_INET_CONF nest sets it: the same
     * change, announced the same, once however many settings the nest
     * carries; unchanged, or another setting, or under all's, nothing. */
    write4(&eth4.in_dev.cnf, LINKDOWN, 0);
    struct nlattr rp = { .type = IPV4_DEVCONF_RP_FILTER, .value = 2 },
        on = { .type = IPV4_DEVCONF_IGNORE_ROUTES_WITH_LINKDOWN, .value = 1, .next = &rp },
        conf = { .type = IFLA_INET_CONF, .nest = &on }, spec = { .nest = &conf };
    reset();
    assert(inet_set_link_af(&eth4, &spec, NULL) == 0);
    announced4();
    assert(eth4.in_dev.cnf.data[LINKDOWN] == 1);
    reset();
    assert(inet_set_link_af(&eth4, &spec, NULL) == 0);
    silent();
    conf.nest = &rp;
    rp.value = 1;
    reset();
    assert(inet_set_link_af(&eth4, &spec, NULL) == 0);
    silent();
    conf.nest = &on;
    on.value = 0;
    write4(&all4, LINKDOWN, 1);
    reset();
    assert(inet_set_link_af(&eth4, &spec, NULL) == 0);
    silent();
    write4(&all4, LINKDOWN, 0);

    /* IPv6: an interface's own value is what its lookups read. */
    write6(&eth3.idev.cnf.ignore_routes_with_linkdown, &eth3.idev, 1);
    announced6();
    write6(&eth3.idev.cnf.ignore_routes_with_linkdown, &eth3.idev, 1);
    silent();

    /* The default reaches only interfaces created after it. */
    write6(&dflt6.ignore_routes_with_linkdown, NULL, 1);
    silent();

    /* All's is written to every interface: announced where that changed
     * one, eth4 here, and not where every interface had it already. */
    write6(&all6.ignore_routes_with_linkdown, NULL, 1);
    announced6();
    assert(eth4.idev.cnf.ignore_routes_with_linkdown == 1);
    write6(&all6.ignore_routes_with_linkdown, NULL, 0);
    announced6();
    write6(&eth3.idev.cnf.ignore_routes_with_linkdown, &eth3.idev, 1);
    write6(&eth4.idev.cnf.ignore_routes_with_linkdown, &eth4.idev, 1);
    write6(&all6.ignore_routes_with_linkdown, NULL, 1);
    silent();
    assert(netconf6);
    return 0;
}
