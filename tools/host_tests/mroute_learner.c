/* The routed multicast learner's decision logic, compiled from the adapter
 * against stubs for everything below it.
 *
 * What this pins down is the part a rig cannot show cheaply. On the bench an
 * MFC entry arrives once, correct, from a daemon that only ever writes the
 * shape the contract already accepts -- (S,G) at threshold 1 in the default
 * table, one plain oif. Every refusal in the contract, and every way a
 * replication list can be re-derived under it, either does not occur there or
 * occurs once in a way nothing distinguishes from success.
 *
 * The other half is the oif walk. An oif is a device, and which listeners it
 * becomes depends on whether that device is a port, a VLAN device or a bridge,
 * and for a bridge on its VLAN configuration and on what has joined. A rig has
 * five ports and two with carrier; this has as many as a case needs.
 */
#include <assert.h>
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

#define ETH_ALEN 6
#define ETH_HLEN 14
#define VLAN_HLEN 4
#define IFNAMSIZ 16
#define ETH_P_8021Q 0x8100
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define BRIDGE_VLAN_INFO_UNTAGGED (1 << 2)
#define BR_MCAST_FLOOD (1UL << 11)
#define CDX_FT_VLAN_MAX 2
#define CDX_MC_MAX_LISTENERS 8
#define MAXVIFS 32
#define ARPHRD_PPP 512
#define AF_INET 2
#define AF_INET6 10
#define INADDR_ANY 0
#define RT_TABLE_DEFAULT 253
#define RT6_TABLE_DFLT 254
#define VIFF_TUNNEL 0x1
#define VIFF_REGISTER 0x4
#define MIFF_REGISTER 0x1
#define EOPNOTSUPP 95
#define ENOENT 2
#define E2BIG 7
#define ENOMEM 12
#define IPV6_ADDR_SCOPE_LINKLOCAL 0x02

/* The subset of fib_event_type the learner answers, with upstream's values so
 * a case names the same event the kernel would. */
#define FIB_EVENT_ENTRY_REPLACE 0
#define FIB_EVENT_ENTRY_ADD 2
#define FIB_EVENT_ENTRY_DEL 3
#define FIB_EVENT_RULE_ADD 4
#define FIB_EVENT_RULE_DEL 5
#define FIB_EVENT_VIF_ADD 8
#define FIB_EVENT_VIF_DEL 9

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define htons(x) __builtin_bswap16((uint16_t)(x))
#define htonl(x) __builtin_bswap32((uint32_t)(x))
#else
#define htons(x) ((uint16_t)(x))
#define htonl(x) ((uint32_t)(x))
#endif
#define ntohl(x) htonl(x)
#define ntohs(x) htons(x)

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))

struct in6_addr { uint8_t s6_addr[16]; };

/* The address union conntrack and the rule share; only the arms the learner
 * names. The shape has to match so a key compares the way production's does. */
union nf_inet_addr {
    u32 all[4];
    u32 ip;
    struct in6_addr in6;
};

static bool ipv6_addr_any(const struct in6_addr *a)
{
    static const struct in6_addr zero;

    return !memcmp(a, &zero, sizeof(*a));
}

static bool ipv6_addr_equal(const struct in6_addr *a, const struct in6_addr *b)
{
    return !memcmp(a, b, sizeof(*a));
}

static bool ipv6_addr_is_multicast(const struct in6_addr *a)
{
    return a->s6_addr[0] == 0xff;
}

/* A model of the two scope helpers, not a copy: the learner only ever asks
 * whether a multicast group's scope is above link-local, and for a multicast
 * address that is the low nibble of the second byte. */
static int __ipv6_addr_type(const struct in6_addr *a)
{
    return ipv6_addr_is_multicast(a) ? ((a->s6_addr[1] & 0x0f) << 16) : 0;
}

static int __ipv6_addr_src_scope(int type) { return type >> 16; }

static bool ipv4_is_multicast(u32 addr)
{
    return (addr & htonl(0xf0000000)) == htonl(0xe0000000);
}

/* --- list.h, enough of it -------------------------------------------- */
struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD_INIT(n) { &(n), &(n) }
#define LIST_HEAD(n) struct list_head n = LIST_HEAD_INIT(n)
static void INIT_LIST_HEAD(struct list_head *h) { h->next = h->prev = h; }
static void list_add(struct list_head *e, struct list_head *h)
{
    e->next = h->next; e->prev = h; h->next->prev = e; h->next = e;
}
static void list_add_tail(struct list_head *e, struct list_head *h)
{
    e->next = h; e->prev = h->prev; h->prev->next = e; h->prev = e;
}
static void list_del(struct list_head *e)
{
    e->prev->next = e->next; e->next->prev = e->prev;
    e->next = e->prev = e;
}
#define list_entry(ptr, type, member) container_of(ptr, type, member)
/* Every node a walk visits, list or hash bucket, so a case can bound what one
 * event costs the learner. */
static unsigned long walked;
#define list_for_each_entry(pos, head, member) \
    for (pos = list_entry((head)->next, __typeof__(*pos), member); \
         &pos->member != (head) && (++walked, 1); \
         pos = list_entry(pos->member.next, __typeof__(*pos), member))

/* --- hashtable.h, enough of it --------------------------------------- */
struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
#define DEFINE_HASHTABLE(name, bits) struct hlist_head name[1 << (bits)]
#define HASH_SIZE(name) (sizeof(name) / sizeof((name)[0]))
#define hash_init(name) memset(name, 0, sizeof(name))
static inline void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
    n->next = h->first;
    if (h->first)
        h->first->pprev = &n->next;
    h->first = n;
    n->pprev = &h->first;
}
/* hlist_del_init(): a node on no list is left alone. */
static inline void hash_del(struct hlist_node *n)
{
    if (!n->pprev)
        return;
    *n->pprev = n->next;
    if (n->next)
        n->next->pprev = n->pprev;
    n->next = NULL;
    n->pprev = NULL;
}
#define hash_add(name, node, key) hlist_add_head(node, &(name)[(key) % HASH_SIZE(name)])
#define hlist_entry_safe(ptr, type, member) \
    ((ptr) ? list_entry(ptr, type, member) : NULL)
#define hash_for_each_possible(name, obj, member, key) \
    for (obj = hlist_entry_safe((name)[(key) % HASH_SIZE(name)].first, __typeof__(*(obj)), member); \
         obj && (++walked, 1); \
         obj = hlist_entry_safe((obj)->member.next, __typeof__(*(obj)), member))

/* The adapter's per-boot seed, and a hash that mixes every word it is given. */
__attribute__((unused)) static u32 ft_hash_seed = 0x5eed;
static inline u32 jhash2(const u32 *k, u32 length, u32 initval)
{
    u32 h = initval ^ 0x9e3779b9;

    for (u32 i = 0; i < length; i++) {
        h ^= k[i];
        h *= 0x01000193;
        h ^= h >> 15;
    }
    return h;
}
#define lower_32_bits(n) ((u32)(n))
#define upper_32_bits(n) ((u32)((u64)(n) >> 32))

/* --- netdev ----------------------------------------------------------- */
struct net_device {
    char name[IFNAMSIZ];
    int ifindex;
    int type;
    /* The device MTU, and the IPv6 one where a case needs them to differ;
     * addrconf starts the second from the first. */
    unsigned int mtu;
    unsigned int ip6_mtu;
    bool physical;
    bool bridge_master;
    bool bridge_port;
    /* A VRF (an l3mdev master), or a device enslaved to one. */
    bool l3_master;
    bool l3_slave;
    bool vlan;
    u16 vlan_proto;
    u16 vlan_id;
    unsigned long port_flags;
    struct net_device *master;
    struct list_head lowers;
    /* Local group memberships, for the host-delivery refusal. */
    union nf_inet_addr joined[4];
    unsigned joins;
    bool joined_v6;
    /* How far unregistration has got, and the namespace the device is in:
     * either one leaving init_net's registered set is ipmr deleting every
     * VIF that names the device. */
    int reg_state;
    struct net *nd_net;
    /* The device's own address, which ipmr builds a copy's header with on
     * the oif it sends the copy through. */
    unsigned char dev_addr[ETH_ALEN];
    unsigned char addr_len;
};

static bool is_zero_ether_addr(const u8 *a)
{
    return !(a[0] | a[1] | a[2] | a[3] | a[4] | a[5]);
}
static bool is_multicast_ether_addr(const u8 *a) { return a[0] & 1; }
static bool is_valid_ether_addr(const u8 *a)
{
    return !is_multicast_ether_addr(a) && !is_zero_ether_addr(a);
}
static void ether_addr_copy(u8 *d, const u8 *s) { memcpy(d, s, ETH_ALEN); }
static bool ether_addr_equal(const u8 *a, const u8 *b)
{
    return !memcmp(a, b, ETH_ALEN);
}

#define NETREG_REGISTERED 1
#define NETREG_UNREGISTERING 2
#define XFRM_POLICY_OUT 1
#define XFRM_POLICY_MAX 3
#define XFRM_USERPOLICY_BLOCK 1
#define XFRM_USERPOLICY_ACCEPT 2
/* The two numbers the XFRM check's fast path reads: output policies by
 * direction, and what a lookup meeting none of them answers. */
struct net {
    struct {
        unsigned int policy_count[XFRM_POLICY_MAX * 2];
        u8 policy_default[XFRM_POLICY_MAX];
    } xfrm;
};
static struct net init_net, other_net;
__attribute__((unused))
static struct net *dev_net(const struct net_device *d) { return d->nd_net; }
__attribute__((unused))
static bool net_eq(const struct net *a, const struct net *b) { return a == b; }

struct ft_lower { struct list_head list; struct net_device *dev; };
static struct ft_lower lower_pool[64];
static unsigned lower_used;

#define netdev_for_each_lower_dev(d, lower, iter) \
    for ((iter) = (d)->lowers.next; \
         (iter) != &(d)->lowers && \
             (((lower) = list_entry((iter), struct ft_lower, list)->dev), 1); \
         (iter) = (iter)->next)

static bool netif_is_bridge_master(const struct net_device *d)
{
    return d->bridge_master;
}
static bool netif_is_bridge_port(const struct net_device *d)
{
    return d->bridge_port;
}
static bool is_vlan_dev(const struct net_device *d) { return d->vlan; }
__attribute__((unused))
static bool netif_is_l3_master(const struct net_device *d) { return d->l3_master; }
__attribute__((unused))
static bool netif_is_l3_slave(const struct net_device *d) { return d->l3_slave; }
static u16 vlan_dev_vlan_proto(const struct net_device *d)
{
    return htons(d->vlan_proto);
}
static u16 vlan_dev_vlan_id(const struct net_device *d) { return d->vlan_id; }

static unsigned holds;   /* net-device references outstanding */
static void dev_hold(struct net_device *d) { (void)d; holds++; }
static void dev_put(struct net_device *d) { (void)d; assert(holds); holds--; }

static bool cdx_mc_port_identity(struct net_device *d)
{
    return d && d->physical;
}

/* --- bridge ----------------------------------------------------------- */
struct bridge_vlan_info { u16 flags; u16 vid; };

static bool vlan_enabled;
static u16 vlan_proto = ETH_P_8021Q;
static u16 bridge_pvid;
static struct { struct net_device *port; u16 vid; bool untagged; }
    memberships[16];
static unsigned membership_count;

static bool br_vlan_enabled(const struct net_device *br)
{
    (void)br; return vlan_enabled;
}
static int br_vlan_get_proto(const struct net_device *br, u16 *p)
{
    (void)br; *p = vlan_proto; return 0;
}
static int br_vlan_get_pvid(const struct net_device *br, u16 *p)
{
    (void)br;
    if (!bridge_pvid)
        return -EOPNOTSUPP;
    *p = bridge_pvid;
    return 0;
}
static int br_vlan_get_info(const struct net_device *port, u16 vid,
                            struct bridge_vlan_info *info)
{
    for (unsigned i = 0; i < membership_count; i++)
        if (memberships[i].port == port && memberships[i].vid == vid) {
            info->vid = vid;
            info->flags = memberships[i].untagged ? BRIDGE_VLAN_INFO_UNTAGGED : 0;
            return 0;
        }
    return -EOPNOTSUPP;
}

/* Inputs for the kernel-snapshot stub below. */
static struct net_device *mdb_ports[CDX_MC_MAX_LISTENERS];
static int mdb_count = -ENOENT;
static u16 mdb_vid;
static u16 mdb_vid_seen;

struct br_ip {
    union { u32 ip4; struct in6_addr ip6; } src, dst;
    u16 proto, vid;
};

/* The kernel snapshot is executed separately by bridge_mcast_snapshot.c.
 * This stub controls which complete set (or failure) the adapter receives. */
static int snapshot_error;
static int br_multicast_list_ports(struct net_device *bridge,
                                  const struct br_ip *group,
                                  struct net_device *in_dev, unsigned *local,
                                  struct net_device **ports, unsigned max)
{
    struct net_device *port;
    struct list_head *iter;
    unsigned n = 0;
    /* A routed copy is sent by the host through the bridge device: there
     * is no ingress port to model, and nothing handed back up. */
    assert(!in_dev && !local);
    mdb_vid_seen = group->vid;
    if (snapshot_error)
        return snapshot_error;
    netdev_for_each_lower_dev(bridge, port, iter) {
        bool selected = (port->port_flags & BR_MCAST_FLOOD) != 0;
        if (mdb_count >= 0 && group->vid == mdb_vid) {
            selected = false;
            for (int i = 0; i < mdb_count; i++)
                selected |= mdb_ports[i] == port;
        }
        if (!selected)
            continue;
        if (vlan_enabled) {
            struct bridge_vlan_info info;
            if (br_vlan_get_info(port, group->vid, &info))
                continue;
        }
        if (n == max)
            return -E2BIG;
        ports[n++] = port;
    }
    return n;
}

/* --- multicast routing ------------------------------------------------ */
struct mr_mfc {
    unsigned short mfc_parent;
    int mfc_flags;
    union {
        struct {
            int minvif;
            int maxvif;
            long pkt;
            long bytes;
            unsigned long lastuse;
            unsigned char ttls[MAXVIFS];
            int refcount;
        } res;
    } mfc_un;
};

struct mfc_cache { struct mr_mfc _c; u32 mfc_mcastgrp; u32 mfc_origin; };
struct mfc6_cache {
    struct mr_mfc _c;
    struct in6_addr mf6c_mcastgrp;
    struct in6_addr mf6c_origin;
};

static unsigned cache_holds;
static void mr_cache_hold(struct mr_mfc *c) { c->mfc_un.res.refcount++; cache_holds++; }
static void mr_cache_put(struct mr_mfc *c)
{
    assert(cache_holds && c->mfc_un.res.refcount);
    c->mfc_un.res.refcount--;
    cache_holds--;
}

/* What the FIB chain hands a notifier, live or replaying a table: the family
 * as an RTNL one, and for an entry the table it is in. */
#define RTNL_FAMILY_IPMR 128
#define RTNL_FAMILY_IP6MR 129
struct fib_notifier_info { int family; };
/* A rule: whether it is the family's default one, and whether it is an
 * l3mdev rule, which a VRF's creation adds (vrf_add_fib_rules()). */
struct fib_rule { bool is_default; u8 l3mdev; };
struct fib_rule_notifier_info { struct fib_notifier_info info; struct fib_rule *rule; };
struct vif_entry_notifier_info {
    struct fib_notifier_info info;
    struct net_device *dev;
    unsigned short vif_index;
    unsigned short vif_flags;
    u32 tb_id;
};
struct mfc_entry_notifier_info {
    struct fib_notifier_info info;
    struct mr_mfc *mfc;
    u32 tb_id;
};
static bool ipmr_rule_default(const struct fib_rule *rule) { return rule->is_default; }
static bool ip6mr_rule_default(const struct fib_rule *rule) { return rule->is_default; }

/* --- the backend interface -------------------------------------------- */
/* The listener and group descriptions come from cdx_mcast_backend.h itself,
 * at the head of the generated include, so a field added there is a field
 * the harness has. */
struct cdx_ft_vlan { u16 proto; u16 id; };
struct cdx_mc_group;

/* --- the host's own memberships --------------------------------------- */
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(p) (p)

/* The learner reaches each list through in_dev->mc_list and idev->mc_list, so
 * those members are what the model has to provide; which device's list it is
 * follows from the accessor. */
struct ip_mc_list { u32 multiaddr; struct ip_mc_list *next_rcu; };
struct ifmcaddr6 { struct in6_addr mca_addr; struct ifmcaddr6 *next; };
struct in_device { struct net_device *dev; struct ip_mc_list *mc_list; };
struct inet6_dev {
    const struct net_device *dev;
    struct ifmcaddr6 *mc_list;
    struct { int mtu6; } cnf;
};

static struct ip_mc_list mc4_pool[8];
static struct ifmcaddr6 mc6_pool[8];
static struct { struct net_device *dev; struct ip_mc_list *v4; struct ifmcaddr6 *v6; }
    mc_lists[4];
static struct in_device in_dev_slots[4];
static struct inet6_dev in6_dev_slots[4];
static unsigned mc_list_count, mc4_used, mc6_used;

static struct in_device *__in_dev_get_rcu(struct net_device *dev)
{
    for (unsigned i = 0; i < mc_list_count; i++)
        if (mc_lists[i].dev == dev) {
            in_dev_slots[i].dev = dev;
            in_dev_slots[i].mc_list = mc_lists[i].v4;
            return &in_dev_slots[i];
        }
    return NULL;
}

/* Every device has an IPv6 view here, as every device addrconf has seen does:
 * the MTU walk asks for one on any device in a path, and the host-delivery
 * test on the ingress. Views rotate so two in use at once never alias. */
static struct inet6_dev *__in6_dev_get(const struct net_device *dev)
{
    static unsigned next;
    struct inet6_dev *view = &in6_dev_slots[next++ % ARRAY_SIZE(in6_dev_slots)];

    view->dev = dev;
    view->mc_list = NULL;
    view->cnf.mtu6 = dev->ip6_mtu ? dev->ip6_mtu : dev->mtu;
    for (unsigned i = 0; i < mc_list_count; i++)
        if (mc_lists[i].dev == dev)
            view->mc_list = mc_lists[i].v6;
    return view;
}

/* --- kernel odds and ends --------------------------------------------- */
#define lockdep_assert_held(x) ((void)(x))
#define ASSERT_RTNL() ((void)0)
#define READ_ONCE(x) (x)
#define U32_MAX 0xffffffffU
#define min(a, b) ((a) < (b) ? (a) : (b))
#define min_t(type, a, b) min((type)(a), (type)(b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define max_t(type, a, b) max((type)(a), (type)(b))
#define ETH_DATA_LEN 1500
#define kzalloc(n, f) calloc(1, (n))
#define kfree(p) free(p)
#define GFP_KERNEL 0
#define GFP_ATOMIC 1
#define scnprintf snprintf

static void strscpy(char *dst, const char *src, size_t size)
{
    size_t n = strlen(src);

    if (n >= size)
        n = size - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* --- the learner's own state ------------------------------------------ */
static LIST_HEAD(ft_mr_groups);
/* The groups by the entry each follows, and how many each family follows. */
__attribute__((unused)) static DEFINE_HASHTABLE(ft_mr_index, 10);
__attribute__((unused)) static unsigned int ft_mr_followed[2];
static int ft_mr_lock;
static unsigned int ft_mr_count;
/* The families an MFC entry was turned away in at FT_MR_MAX_GROUPS. */
static unsigned long ft_mr_capped;
static u64 ft_mr_capped_entries;
static void set_bit(unsigned int nr, unsigned long *addr) { *addr |= 1UL << nr; }
static unsigned int ft_mr_policy[2];
/* The `multicast` parameter both learners answer to, on at load. */
static bool ft_mc_enabled = true;
/* Set by a VIF change for the worker, which is not compiled here. */
static bool ft_mr_taps_stale;
__attribute__((unused)) static unsigned int ft_mr_installed;
static u64 ft_mr_refused;
__attribute__((unused)) static u64 ft_mr_install_errors;

/* --- the output route and policy an IPv4 copy meets ------------------- */
#define DST_NOXFRM 0x0002
#define IPPROTO_IPIP 4
#define ENETUNREACH 101
#define ERR_PTR(e) ((void *)(long)(e))
#define IS_ERR(p) ((unsigned long)(p) >= (unsigned long)-4095)
struct flowi4 { u32 daddr; u8 flowi4_proto; int flowi4_oif; };
struct flowi { struct flowi4 ip4; };
struct dst_entry { struct net_device *dev; unsigned short flags; };
struct rtable { struct dst_entry dst; };
static struct flowi *flowi4_to_flowi(struct flowi4 *fl4) { return (struct flowi *)fl4; }

static struct net_device *dev_by_index(int ifindex);
/* How the route answers: through the oif it names unless `route_via` says
 * otherwise, marked DST_NOXFRM through `route_noxfrm`, or not at all. */
static struct rtable route;
static struct net_device *route_via, *route_noxfrm;
static bool route_fails;
static unsigned route_lookups, route_held;
static struct rtable *__ip_route_output_key(struct net *net, struct flowi4 *fl4)
{
    /* The lookup ipmr_queue_xmit() makes: to the group, IPIP, no ports. */
    assert(net == &init_net && fl4->flowi4_proto == IPPROTO_IPIP && fl4->daddr);
    route_lookups++;
    if (route_fails)
        return ERR_PTR(-ENETUNREACH);
    route.dst.dev = route_via ? route_via : dev_by_index(fl4->flowi4_oif);
    route.dst.flags = route.dst.dev == route_noxfrm ? DST_NOXFRM : 0;
    route_held++;
    return &route;
}
static void ip_rt_put(struct rtable *rt) { assert(rt == &route && route_held--); }

/* The output policy, as patch 140 answers it: one device's flows meet a
 * blocking or bundling policy, another's an allowing one with no template,
 * and a flow no policy matches meets the default. The generation moves with
 * every policy change. */
static int xfrm_governed, xfrm_allowed;
static unsigned policy_asks;
static u64 xfrm_genid = 1;
static bool xfrm_flowtable_out_plain(struct net *net, const struct flowi *fl, u16 family)
{
    /* Asked of the flow the route rewrote, with the route put back. */
    assert(net == &init_net && family == AF_INET && !route_held);
    assert(fl->ip4.flowi4_oif == route.dst.dev->ifindex);
    policy_asks++;
    if (fl->ip4.flowi4_oif == xfrm_governed)
        return false;
    if (fl->ip4.flowi4_oif == xfrm_allowed)
        return true;
    return net->xfrm.policy_default[XFRM_POLICY_OUT] != XFRM_USERPOLICY_BLOCK;
}
static u64 xfrm_flowtable_genid(struct net *net) { return xfrm_genid; }

/* The VIF table is declared inside the generated include, between the struct
 * it is an array of and the functions that read it. */
#include "mroute_learner.inc"

/* --- the fixture ------------------------------------------------------ */

static struct net_device WAN, LAN, LAN2, LAN3, SOFT, PPP, BR, VWAN, VLAN_LAN,
	QINQ;
static struct mfc_cache MFC;
static struct mfc6_cache MFC6;

static struct net_device *dev_by_index(int ifindex)
{
    struct net_device *all[] = { &WAN, &LAN, &LAN2, &LAN3, &SOFT, &PPP, &BR,
                                 &VWAN, &VLAN_LAN, &QINQ };

    for (unsigned i = 0; i < ARRAY_SIZE(all); i++)
        if (all[i]->ifindex == ifindex)
            return all[i];
    assert(!"no such device");
    return NULL;
}

static void dev_init(struct net_device *d, const char *name, int ifindex)
{
    memset(d, 0, sizeof(*d));
    strscpy(d->name, name, sizeof(d->name));
    d->ifindex = ifindex;
    d->mtu = 1500;
    d->reg_state = NETREG_REGISTERED;
    d->nd_net = &init_net;
    INIT_LIST_HEAD(&d->lowers);
    /* One address per device, locally administered, so a copy says which
     * device it was framed from. */
    d->addr_len = ETH_ALEN;
    d->dev_addr[0] = 0x02;
    d->dev_addr[5] = (unsigned char)ifindex;
}

/* A VLAN device takes the address of the device below it when it is made,
 * which is what vlan_dev_init() does unless one is given. */
static void inherit_address(struct net_device *vlan, const struct net_device *lower)
{
    ether_addr_copy(vlan->dev_addr, lower->dev_addr);
}

static void lower_add(struct net_device *parent, struct net_device *child)
{
    struct ft_lower *l = &lower_pool[lower_used++];

    assert(lower_used <= ARRAY_SIZE(lower_pool));
    l->dev = child;
    list_add_tail(&l->list, &parent->lowers);
}

static u32 ip4(u8 a, u8 b, u8 c, u8 d)
{
    return htonl(((u32)a << 24) | ((u32)b << 16) | ((u32)c << 8) | d);
}

static struct in6_addr ip6(u16 first, u8 last)
{
    struct in6_addr a;

    memset(&a, 0, sizeof(a));
    a.s6_addr[0] = first >> 8;
    a.s6_addr[1] = first & 0xff;
    a.s6_addr[15] = last;
    return a;
}

static void host_join4(struct net_device *dev, u32 group)
{
    struct ip_mc_list *im = &mc4_pool[mc4_used++];

    im->multiaddr = group;
    im->next_rcu = NULL;
    for (unsigned i = 0; i < mc_list_count; i++)
        if (mc_lists[i].dev == dev) {
            im->next_rcu = mc_lists[i].v4;
            mc_lists[i].v4 = im;
            return;
        }
    mc_lists[mc_list_count].dev = dev;
    mc_lists[mc_list_count].v4 = im;
    mc_lists[mc_list_count].v6 = NULL;
    mc_list_count++;
}

static void host_join6(struct net_device *dev, struct in6_addr group)
{
    struct ifmcaddr6 *mc = &mc6_pool[mc6_used++];

    mc->mca_addr = group;
    mc->next = NULL;
    for (unsigned i = 0; i < mc_list_count; i++)
        if (mc_lists[i].dev == dev) {
            mc->next = mc_lists[i].v6;
            mc_lists[i].v6 = mc;
            return;
        }
    mc_lists[mc_list_count].dev = dev;
    mc_lists[mc_list_count].v4 = NULL;
    mc_lists[mc_list_count].v6 = mc;
    mc_list_count++;
}

/* A group in the shape ft_mr_apply() would have built it: the addresses are
 * copied out of the cache entry, never restated. */
static struct ft_mr_group *group4(struct mfc_cache *c, u32 src, u32 dst,
                                  unsigned short parent)
{
    struct ft_mr_group *g = calloc(1, sizeof(*g));

    memset(c, 0, sizeof(*c));
    c->mfc_origin = src;
    c->mfc_mcastgrp = dst;
    c->_c.mfc_parent = parent;
    c->_c.mfc_un.res.minvif = MAXVIFS;
    c->_c.mfc_un.res.maxvif = 0;
    memset(c->_c.mfc_un.res.ttls, 255, sizeof(c->_c.mfc_un.res.ttls));
    g->mfc = &c->_c;
    g->family = AF_INET;
    g->table = RT_TABLE_DEFAULT;
    g->src.ip = src;
    g->dst.ip = dst;
    return g;
}

static struct ft_mr_group *group6(struct mfc6_cache *c, struct in6_addr src,
                                  struct in6_addr dst, unsigned short parent)
{
    struct ft_mr_group *g = calloc(1, sizeof(*g));

    memset(c, 0, sizeof(*c));
    c->mf6c_origin = src;
    c->mf6c_mcastgrp = dst;
    c->_c.mfc_parent = parent;
    c->_c.mfc_un.res.minvif = MAXVIFS;
    c->_c.mfc_un.res.maxvif = 0;
    memset(c->_c.mfc_un.res.ttls, 255, sizeof(c->_c.mfc_un.res.ttls));
    g->mfc = &c->_c;
    g->family = AF_INET6;
    g->table = RT6_TABLE_DFLT;
    g->src.in6 = src;
    g->dst.in6 = dst;
    return g;
}

static void oif(struct ft_mr_group *g, int vif, unsigned char ttl)
{
    struct mr_mfc *c = g->mfc;

    c->mfc_un.res.ttls[vif] = ttl;
    if (vif < c->mfc_un.res.minvif)
        c->mfc_un.res.minvif = vif;
    if (vif + 1 > c->mfc_un.res.maxvif)
        c->mfc_un.res.maxvif = vif + 1;
}

static void vif_set(u8 family, int index, struct net_device *dev,
                    unsigned short flags)
{
    unsigned idx = ft_mr_idx(family);

    ft_mr_vif[idx][index].dev = dev;
    ft_mr_vif[idx][index].flags = flags;
}

static void reset(void)
{
    memset(ft_mr_vif, 0, sizeof(ft_mr_vif));
    memset(ft_mr_policy, 0, sizeof(ft_mr_policy));
    ft_mc_enabled = true;
    /* No policy, and the defaults a namespace starts with. */
    memset(&init_net.xfrm, 0, sizeof(init_net.xfrm));
    for (unsigned i = 0; i < XFRM_POLICY_MAX; i++)
        init_net.xfrm.policy_default[i] = XFRM_USERPOLICY_ACCEPT;
    route_via = route_noxfrm = NULL;
    route_fails = false;
    xfrm_governed = xfrm_allowed = 0;
    assert(route_held == 0);
    memset(memberships, 0, sizeof(memberships));
    membership_count = 0;
    vlan_enabled = false;
    vlan_proto = ETH_P_8021Q;
    bridge_pvid = 0;
    mdb_count = -ENOENT;
    snapshot_error = 0;
    mdb_vid = 0;
    mc_list_count = mc4_used = mc6_used = 0;
    lower_used = 0;
    assert(holds == 0);

    dev_init(&WAN, "eth4", 4);
    WAN.physical = true;
    dev_init(&LAN, "eth3", 3);
    LAN.physical = true;
    dev_init(&LAN2, "eth2", 2);
    LAN2.physical = true;
    dev_init(&LAN3, "eth1", 1);
    LAN3.physical = true;
    dev_init(&SOFT, "vx0", 20);
    dev_init(&PPP, "ppp0", 21);
    PPP.type = ARPHRD_PPP;
    dev_init(&BR, "br0", 22);
    BR.bridge_master = true;
    dev_init(&VWAN, "eth4.10", 23);
    VWAN.vlan = true;
    VWAN.vlan_proto = ETH_P_8021Q;
    VWAN.vlan_id = 10;
    lower_add(&VWAN, &WAN);
    inherit_address(&VWAN, &WAN);
    dev_init(&VLAN_LAN, "eth3.20", 24);
    VLAN_LAN.vlan = true;
    VLAN_LAN.vlan_proto = ETH_P_8021Q;
    VLAN_LAN.vlan_id = 20;
    lower_add(&VLAN_LAN, &LAN);
    inherit_address(&VLAN_LAN, &LAN);
    dev_init(&QINQ, "eth3.20.30", 25);
    QINQ.vlan = true;
    QINQ.vlan_proto = ETH_P_8021Q;
    QINQ.vlan_id = 30;
    lower_add(&QINQ, &VLAN_LAN);
    inherit_address(&QINQ, &VLAN_LAN);
}

static void bridge_port(struct net_device *port, unsigned long flags)
{
    port->master = &BR;
    port->bridge_port = true;
    port->port_flags = flags;
    lower_add(&BR, port);
}

static void member(struct net_device *p, u16 vid, bool untagged)
{
    memberships[membership_count].port = p;
    memberships[membership_count].vid = vid;
    memberships[membership_count].untagged = untagged;
    membership_count++;
}

static enum ft_mr_state derive(struct ft_mr_group *g, struct ft_mr_plan *plan)
{
    memset(plan, 0, sizeof(*plan));
    return ft_mr_derive(g, plan);
}

/* A refusal must leave nothing behind: the plan owns a reference per device
 * only on the one path that succeeds. */
static enum ft_mr_state refuse(struct ft_mr_group *g)
{
    struct ft_mr_plan plan;
    enum ft_mr_state state;
    unsigned before = holds;

    state = derive(g, &plan);
    assert(state != FT_MR_PENDING);
    assert(holds == before);
    assert(plan.spec.listeners == 0 && plan.spec.in == NULL);
    return state;
}

/* Let go of every group the way the worker does, so the references balance,
 * and start the learner's books again. */
static void drop_all(void)
{
    while (ft_mr_groups.next != &ft_mr_groups) {
        struct ft_mr_group *dead = list_entry(ft_mr_groups.next,
                                              struct ft_mr_group, list);
        list_del(&dead->list);
        mr_cache_put(dead->mfc);
        free(dead);
    }
    hash_init(ft_mr_index);
    memset(ft_mr_followed, 0, sizeof(ft_mr_followed));
    ft_mr_count = 0;
    ft_mr_capped = 0;
    assert(cache_holds == 0 && holds == 0);
}

/* An entry-event of `family` for `mfc` in `table`. */
static struct ft_mr_event entry_event(unsigned long event, u8 family, u32 table,
                                      struct mr_mfc *mfc)
{
    struct ft_mr_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.event = event;
    ev.family = family;
    ev.table = table;
    ev.mfc = mfc;
    return ev;
}

/* The most nodes one event may visit: a lookup in one bucket of the index,
 * never a walk of every group the learner follows. */
#define EVENT_WALK 16

int main(void)
{
    struct ft_mr_group *g;
    struct ft_mr_plan plan;

    /* ---- the group address ------------------------------------------ */

    /* An (*,G) entry has no key: the classifier composes an external hash
     * over the source and a masked field cannot match. ipmr's (*,*) form
     * likewise. */
    reset();
    g = group4(&MFC, htonl(INADDR_ANY), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    oif(g, 1, 1);
    vif_set(AF_INET, 1, &LAN, 0);
    assert(refuse(g) == FT_MR_REFUSED_WILDCARD);
    g->dst.ip = htonl(INADDR_ANY);
    assert(refuse(g) == FT_MR_REFUSED_WILDCARD);
    free(g);

    /* Link-local scope carries the membership protocols themselves, and an
     * address outside 224.0.0.0/4 is not a group at all. Both are refused
     * here as well as by the backend, so /proc says which. */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(224, 0, 0, 1), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    oif(g, 1, 1);
    assert(refuse(g) == FT_MR_REFUSED_SCOPE);
    g->dst.ip = ip4(10, 1, 1, 1);
    assert(refuse(g) == FT_MR_REFUSED_SCOPE);
    free(g);

    reset();
    g = group6(&MFC6, ip6(0xfc00, 0x99), ip6(0xff02, 0x05), 0);
    vif_set(AF_INET6, 0, &WAN, 0);
    vif_set(AF_INET6, 1, &LAN, 0);
    oif(g, 1, 1);
    assert(refuse(g) == FT_MR_REFUSED_SCOPE);   /* ff02:: is link-local */
    g->dst.in6 = ip6(0xff1e, 0x05);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.family == AF_INET6 && plan.spec.in == &WAN);
    ft_mr_plan_put(&plan);
    free(g);

    /* ---- the table and the policy ----------------------------------- */

    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    /* An entry of another table is never a group at all; see what another
     * table holds, below. Multicast acceleration switched off keeps every
     * group in software, ahead of the policy. Its oifs are named all the
     * same, so Linux forwarding it meanwhile confirms it for the moment the
     * switch comes back on. */
    ft_mc_enabled = false;
    ft_mr_policy[ft_mr_idx(AF_INET)] = 1;
    assert(refuse(g) == FT_MR_REFUSED_PAUSED);
    ft_mr_policy[ft_mr_idx(AF_INET)] = 0;
    assert(derive(g, &plan) == FT_MR_REFUSED_PAUSED);
    assert(plan.oifs_known && plan.oif_count == 1 && plan.oif[0] == LAN.ifindex);
    ft_mc_enabled = true;
    /* A non-default rule anywhere in the family keeps the whole family out
     * of hardware, because an entry that matches at the classifier is never
     * offered to the rule that would have redirected it. */
    ft_mr_policy[ft_mr_idx(AF_INET)] = 1;
    assert(refuse(g) == FT_MR_REFUSED_POLICY);
    /* Its oifs are named all the same, so Linux forwarding it meanwhile
     * confirms it for the moment the rule goes. */
    assert(derive(g, &plan) == FT_MR_REFUSED_POLICY);
    assert(plan.oifs_known && plan.oif_count == 1 && plan.oif[0] == LAN.ifindex);
    ft_mr_policy[ft_mr_idx(AF_INET)] = 0;
    /* And it is per family: an IPv6 rule does not refuse IPv4. */
    ft_mr_policy[ft_mr_idx(AF_INET6)] = 1;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    ft_mr_policy[ft_mr_idx(AF_INET6)] = 0;
    /* A VIF device in a VRF, or a VRF itself: the l3mdev rule takes what
     * arrives by it, or leaves through it, to the VRF's table, and the VRF
     * hands an IPv4 stream arriving on its slave to ipmr as its own
     * (vrf_ip_rcv()) -- neither of which this learner follows. The group
     * stays in software, for the parent's device and each oif's alike, its
     * oifs named all the same; out of the VRF, it is carried. A VRF beside
     * the group's devices holds nothing. */
    WAN.l3_slave = true;
    assert(!strcmp(ft_mr_state_text(refuse(g)), "refused-vrf"));
    assert(derive(g, &plan) != FT_MR_PENDING && plan.oifs_known &&
           plan.oif_count == 1 && plan.oif[0] == LAN.ifindex);
    WAN.l3_slave = false;
    WAN.l3_master = true;
    assert(!strcmp(ft_mr_state_text(refuse(g)), "refused-vrf"));
    WAN.l3_master = false;
    LAN.l3_slave = true;
    assert(!strcmp(ft_mr_state_text(refuse(g)), "refused-vrf"));
    LAN.l3_slave = false;
    LAN2.l3_master = true;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    LAN2.l3_master = false;
    free(g);

    /* ---- the contract's order --------------------------------------- */

    /* A group every clause refuses at once, and each one taken away in
     * turn: the reason /proc gives is always the first clause that holds.
     * The cheap tests come first, so the backend's own refusals of a
     * wildcard source or a link-local group never surface as
     * "refused-failed" four retries later; the threshold and the listeners
     * walk the oifs after them; the XFRM policy, which routes every oif, is
     * asked only of oifs everything else has let through. */
    reset();
    g = group4(&MFC, htonl(INADDR_ANY), ip4(224, 0, 0, 1), 0);
    vif_set(AF_INET, 1, &LAN, 0);       /* the parent VIF has no device */
    vif_set(AF_INET, 2, &LAN2, 0);
    oif(g, 1, 1);
    oif(g, 2, 16);                      /* a scoped threshold */
    host_join4(&WAN, ip4(239, 8, 1, 5));
    LAN.mtu = 1400;
    init_net.xfrm.policy_count[XFRM_POLICY_OUT] = 1;
    xfrm_governed = LAN.ifindex;
    LAN2.l3_slave = true;               /* an oif in a VRF */
    ft_mc_enabled = false;
    ft_mr_policy[ft_mr_idx(AF_INET)] = 1;
    assert(refuse(g) == FT_MR_REFUSED_PAUSED);
    ft_mc_enabled = true;
    assert(refuse(g) == FT_MR_REFUSED_POLICY);
    ft_mr_policy[ft_mr_idx(AF_INET)] = 0;
    assert(refuse(g) == FT_MR_REFUSED_VRF);
    LAN2.l3_slave = false;
    assert(refuse(g) == FT_MR_REFUSED_WILDCARD);
    g->src.ip = ip4(10, 0, 0, 52);
    assert(refuse(g) == FT_MR_REFUSED_SCOPE);
    g->dst.ip = ip4(239, 8, 1, 5);
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    vif_set(AF_INET, 0, &WAN, 0);
    assert(refuse(g) == FT_MR_REFUSED_HOST);
    mc_list_count = mc4_used = 0;
    assert(refuse(g) == FT_MR_REFUSED_THRESHOLD);
    g->mfc->mfc_un.res.ttls[2] = 1;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    LAN.mtu = 1500;
    assert(refuse(g) == FT_MR_REFUSED_XFRM && !route_held);
    init_net.xfrm.policy_count[XFRM_POLICY_OUT] = 0;
    assert(derive(g, &plan) == FT_MR_PENDING && plan.spec.listeners == 2);
    ft_mr_plan_put(&plan);
    free(g);

    /* ---- the XFRM output policy ------------------------------------- */

    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &LAN2, 0);
    oif(g, 1, 1);
    oif(g, 2, 1);
    /* No output policy under an accepting default: nothing is routed, and
     * the plan carries the generation the answer was given under. */
    xfrm_governed = LAN.ifindex;
    route_lookups = policy_asks = 0;
    xfrm_genid = 7;
    assert(derive(g, &plan) == FT_MR_PENDING && plan.xfrm_genid == 7);
    assert(!route_lookups && !policy_asks);
    ft_mr_plan_put(&plan);
    /* A policy anywhere: every oif's copy is routed as ipmr routes it, and
     * one governed oif keeps the whole group in software. Its oifs are
     * still named for the confirmations. */
    init_net.xfrm.policy_count[XFRM_POLICY_OUT] = 1;
    assert(refuse(g) == FT_MR_REFUSED_XFRM && route_lookups && !route_held);
    assert(derive(g, &plan) == FT_MR_REFUSED_XFRM && plan.oifs_known && plan.oif_count == 2);
    xfrm_governed = SOFT.ifindex;
    route_lookups = policy_asks = 0;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(route_lookups == 2 && policy_asks == 2);
    ft_mr_plan_put(&plan);
    /* The policy is asked of the device the route chose, as
     * ip_route_output_flow() rewrites the flow's oif. */
    route_via = &SOFT;
    assert(refuse(g) == FT_MR_REFUSED_XFRM);
    route_via = NULL;
    /* A route through a disable_xfrm device skips the policies and meets
     * only the default. */
    xfrm_governed = LAN.ifindex;
    route_noxfrm = &LAN;
    policy_asks = 0;
    assert(derive(g, &plan) == FT_MR_PENDING && policy_asks == 1);
    ft_mr_plan_put(&plan);
    /* The other oif allowed by a policy of its own, so only the bypassed
     * one's default can refuse. */
    xfrm_allowed = LAN2.ifindex;
    init_net.xfrm.policy_default[XFRM_POLICY_OUT] = XFRM_USERPOLICY_BLOCK;
    policy_asks = 0;
    assert(refuse(g) == FT_MR_REFUSED_XFRM && policy_asks == 0);
    route_noxfrm = NULL;
    /* A blocking default alone takes the slow path too: a copy no policy
     * allows meets it. */
    xfrm_governed = 0;
    init_net.xfrm.policy_count[XFRM_POLICY_OUT] = 0;
    policy_asks = 0;
    assert(refuse(g) == FT_MR_REFUSED_XFRM && policy_asks);
    /* A copy with no route is one Linux never sends. */
    init_net.xfrm.policy_default[XFRM_POLICY_OUT] = XFRM_USERPOLICY_ACCEPT;
    init_net.xfrm.policy_count[XFRM_POLICY_OUT] = 1;
    route_fails = true;
    assert(refuse(g) == FT_MR_REFUSED_XFRM && !route_held);
    route_fails = false;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    /* Asked last: a group the rest of the contract refuses keeps its own
     * word under any policy -- here an IPIP oif. */
    xfrm_governed = LAN.ifindex;
    init_net.xfrm.policy_count[XFRM_POLICY_OUT] = 1;
    vif_set(AF_INET, 2, &LAN2, VIFF_TUNNEL);
    route_lookups = 0;
    assert(refuse(g) == FT_MR_REFUSED_LISTENER && !route_lookups);
    free(g);
    /* IPv6: ip6mr's output route takes no XFRM step, so no policy governs
     * a copy either way, and none is asked. */
    reset();
    g = group6(&MFC6, ip6(0xfc00, 0x99), ip6(0xff1e, 0x05), 0);
    vif_set(AF_INET6, 0, &WAN, 0);
    vif_set(AF_INET6, 1, &LAN, 0);
    oif(g, 1, 1);
    init_net.xfrm.policy_count[XFRM_POLICY_OUT] = 1;
    init_net.xfrm.policy_default[XFRM_POLICY_OUT] = XFRM_USERPOLICY_BLOCK;
    xfrm_governed = LAN.ifindex;
    route_lookups = policy_asks = 0;
    assert(derive(g, &plan) == FT_MR_PENDING && !route_lookups && !policy_asks);
    ft_mr_plan_put(&plan);
    free(g);

    /* ---- the ingress ------------------------------------------------- */

    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 1, &LAN, 0);
    oif(g, 1, 1);
    /* No VIF at the parent index at all: no device a copy could have
     * arrived by, so nothing it sees confirms the group. */
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    assert(derive(g, &plan) == FT_MR_REFUSED_INGRESS && plan.oifs_known);
    assert(plan.parent == 0 && plan.oif[0] == LAN.ifindex);
    /* A register VIF is a software tunnel to the rendezvous point and an
     * IPIP VIF encapsulates; neither is a port. */
    vif_set(AF_INET, 0, &WAN, VIFF_REGISTER);
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    vif_set(AF_INET, 0, &WAN, VIFF_TUNNEL);
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    /* A bridge port's frames go to the bridge's rx handler, so a VIF above
     * one describes traffic that never arrives. */
    bridge_port(&WAN, BR_MCAST_FLOOD);
    vif_set(AF_INET, 0, &WAN, 0);
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    WAN.bridge_port = false;
    WAN.master = NULL;
    /* A ppp device, and anything else with no port beneath it. */
    vif_set(AF_INET, 0, &PPP, 0);
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    vif_set(AF_INET, 0, &SOFT, 0);
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    /* A VLAN device resolves to the port beneath it: the key names a port
     * and the per-listener rebuild strips whatever L2 arrived. The tag count
     * is kept because the counter fold has to subtract it, and the tag itself
     * goes to the root, which accepts only frames carrying it -- the same
     * key untagged, or on another VLAN of the port, is Linux's. */
    vif_set(AF_INET, 0, &VWAN, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.in == &WAN && plan.in_tags == 1);
    /* The parent a copy is judged as arriving by is the VIF, the VLAN
     * device ipmr saw it on, not the port beneath. */
    assert(plan.parent == VWAN.ifindex);
    assert(plan.spec.in_vlans == 1 && plan.spec.in_vlan[0].id == 10);
    assert(plan.spec.in_vlan[0].proto == htons(ETH_P_8021Q));
    /* Routed: no Ethernet pair to key on; each copy names its own. */
    assert(!plan.spec.bridged);
    /* A group installed on another VLAN of the same port is not the same
     * plan: the root it needs validates a different tag. */
    g->in = plan.spec.in;
    g->in_tags = plan.in_tags;
    g->mtu = plan.mtu;
    g->listeners = plan.spec.listeners;
    memcpy(g->listener, plan.spec.listener, sizeof(g->listener));
    memcpy(g->in_vlan, plan.spec.in_vlan, sizeof(g->in_vlan));
    assert(ft_mr_plan_same(g, &plan));
    g->in_vlan[0].id = 20;
    assert(!ft_mr_plan_same(g, &plan));
    g->in = NULL;
    g->listeners = 0;
    ft_mr_plan_put(&plan);
    /* And a plain port has no tag to validate. */
    vif_set(AF_INET, 0, &WAN, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.in_vlans == 0);
    ft_mr_plan_put(&plan);
    free(g);

    /* ---- a parent VIF on a bridge ------------------------------------- *
     *
     * The stream arrives on a bridge port and the bridge hands it to the
     * host, so its key is the bridged group's for that port -- which only
     * the bridged learner can learn. The plan names no ingress port and
     * installs nothing; it names where the VIF sits on the bridge, and its
     * copies are routed ones for the bridged group to carry. */
    reset();
    bridge_port(&WAN, BR_MCAST_FLOOD);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &BR, 0);
    vif_set(AF_INET, 1, &LAN2, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.in == NULL && plan.via == &BR && !plan.via_tagged);
    assert(plan.parent == BR.ifindex);   /* what the bridge hands ipmr */
    assert(plan.via_vid == 0 && plan.in_tags == 0 && plan.spec.in_vlans == 0);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN2);
    assert(plan.spec.listener[0].routed);
    /* The bridged group bounds the copies against the port the stream
     * arrives on; the plan carries the narrowest copy for it. */
    assert(plan.mtu == 1500);
    {
        unsigned before = holds;

        ft_mr_plan_put(&plan);
        assert(holds == before - 2);   /* the bridge and the listener */
    }
    /* A bridge device larger than its copies is not this group's bound:
     * the bridge hands up whatever arrived on the port. */
    BR.mtu = 9000;
    assert(derive(g, &plan) == FT_MR_PENDING && plan.mtu == 1500);
    ft_mr_plan_put(&plan);
    BR.mtu = 1500;
    /* The host having joined on the bridge is a local listener, as on a
     * port. */
    host_join4(&BR, ip4(239, 8, 1, 5));
    assert(refuse(g) == FT_MR_REFUSED_HOST);
    mc_list_count = mc4_used = 0;
    /* A copy may leave by any port, the one the stream arrived on
     * included: it leaves by a VIF other than the parent, which ipmr sends
     * even back out of that port. */
    vif_set(AF_INET, 1, &WAN, 0);
    WAN.bridge_port = false;
    assert(derive(g, &plan) == FT_MR_PENDING && plan.spec.listener[0].dev == &WAN);
    ft_mr_plan_put(&plan);
    free(g);

    /* An 802.1Q device above a filtering bridge receives exactly its VLAN,
     * tagged. Above a bridge that does not filter it receives nothing the
     * bridged learner could carry, and QinQ above a bridge is not a shape
     * the bridge hands up at all. */
    reset();
    {
        static struct net_device BRV, BRVV;

        dev_init(&BRV, "br0.289", 31);
        BRV.vlan = true;
        BRV.vlan_proto = ETH_P_8021Q;
        BRV.vlan_id = 289;
        lower_add(&BRV, &BR);
        dev_init(&BRVV, "br0.289.7", 32);
        BRVV.vlan = true;
        BRVV.vlan_proto = ETH_P_8021Q;
        BRVV.vlan_id = 7;
        lower_add(&BRVV, &BRV);

        g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
        vif_set(AF_INET, 0, &BRV, 0);
        vif_set(AF_INET, 1, &LAN2, 0);
        oif(g, 1, 1);
        assert(refuse(g) == FT_MR_REFUSED_INGRESS);   /* not filtering */
        vlan_enabled = true;
        assert(derive(g, &plan) == FT_MR_PENDING);
        assert(plan.via == &BR && plan.via_tagged && plan.via_vid == 289);
        assert(plan.spec.in == NULL);
        /* Where the VIF sits is part of the plan: another VLAN, the bridge
         * device itself, or a narrower copy is a different contribution. */
        g->via = plan.via;
        g->via_vid = plan.via_vid;
        g->via_tagged = plan.via_tagged;
        g->mtu = plan.mtu;
        g->listeners = plan.spec.listeners;
        memcpy(g->listener, plan.spec.listener, sizeof(g->listener));
        assert(ft_mr_plan_same(g, &plan));
        g->via_vid = 288;
        assert(!ft_mr_plan_same(g, &plan));
        g->via_vid = 289;
        g->via_tagged = false;
        assert(!ft_mr_plan_same(g, &plan));
        g->via_tagged = true;
        g->mtu = 1400;
        assert(!ft_mr_plan_same(g, &plan));
        g->via = NULL;
        g->listeners = 0;
        ft_mr_plan_put(&plan);
        /* 802.1ad above the bridge is declined, as everywhere. */
        BRV.vlan_proto = 0x88a8;
        assert(refuse(g) == FT_MR_REFUSED_INGRESS);
        BRV.vlan_proto = ETH_P_8021Q;
        vif_set(AF_INET, 0, &BRVV, 0);
        assert(refuse(g) == FT_MR_REFUSED_INGRESS);
        free(g);
    }

    /* ---- local delivery ---------------------------------------------- */

    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    oif(g, 1, 1);
    /* The box itself has joined on the interface the stream arrives on, so
     * ip_mr_input() delivers locally as well as forwarding -- and a hardware
     * entry replicates to ports without the frame reaching the CPU. */
    host_join4(&WAN, ip4(239, 8, 1, 5));
    assert(refuse(g) == FT_MR_REFUSED_HOST);
    /* A different group on the same device is not this group's listener. */
    mc_list_count = mc4_used = 0;
    host_join4(&WAN, ip4(239, 8, 1, 9));
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    /* Joined on an oif is a listener too: ip_mc_output() loops each
     * forwarded copy back to the host on the device it leaves by, and a
     * copy the classifier replicates never comes back up. */
    mc_list_count = mc4_used = 0;
    host_join4(&LAN, ip4(239, 8, 1, 5));
    assert(refuse(g) == FT_MR_REFUSED_HOST);
    /* The same group on a device the stream neither arrives on nor leaves
     * by is nobody's listener. */
    mc_list_count = mc4_used = 0;
    host_join4(&LAN2, ip4(239, 8, 1, 5));
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    /* Nor is a VIF inside the entry's range that it does not forward to. */
    vif_set(AF_INET, 2, &LAN2, 0);
    oif(g, 2, 255);
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    free(g);

    reset();
    g = group6(&MFC6, ip6(0xfc00, 0x99), ip6(0xff1e, 0x05), 0);
    vif_set(AF_INET6, 0, &WAN, 0);
    vif_set(AF_INET6, 1, &LAN, 0);
    oif(g, 1, 1);
    host_join6(&WAN, ip6(0xff1e, 0x05));
    assert(refuse(g) == FT_MR_REFUSED_HOST);
    /* ip6_finish_output2() loops a forwarded copy back the same way. */
    mc_list_count = mc6_used = 0;
    host_join6(&LAN, ip6(0xff1e, 0x05));
    assert(refuse(g) == FT_MR_REFUSED_HOST);
    free(g);

    /* ---- thresholds --------------------------------------------------- */

    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &LAN2, 0);
    /* ip_mr_forward() forwards when ttl > ttls[vif]; the parser refuses to
     * classify a frame with a TTL below 2, which is threshold 1 and nothing
     * else. A scoped threshold is a decision the classifier cannot make. */
    oif(g, 1, 1);
    oif(g, 2, 16);
    assert(refuse(g) == FT_MR_REFUSED_THRESHOLD);
    g->mfc->mfc_un.res.ttls[2] = 1;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 2);
    ft_mr_plan_put(&plan);
    /* 255 means "not an oif" and is skipped rather than refused. */
    g->mfc->mfc_un.res.ttls[2] = 255;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN);
    assert(!strcmp(plan.oifs, "eth3"));
    ft_mr_plan_put(&plan);
    free(g);

    /* ---- listeners ---------------------------------------------------- */

    /* An oif that is a VLAN device is the port beneath it plus its tag, and
     * a QinQ pair is two tags, outermost first as the wire carries them. */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &VLAN_LAN, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1);
    assert(plan.spec.listener[0].dev == &LAN);
    assert(plan.spec.listener[0].vlans == 1);
    assert(plan.spec.listener[0].vlan[0].id == 20);
    assert(plan.spec.listener[0].vlan[0].proto == htons(ETH_P_8021Q));
    assert(!strcmp(plan.oifs, "eth3.20"));
    ft_mr_plan_put(&plan);
    vif_set(AF_INET, 1, &QINQ, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listener[0].vlans == 2);
    assert(plan.spec.listener[0].vlan[0].id == 20);   /* outermost */
    assert(plan.spec.listener[0].vlan[1].id == 30);
    ft_mr_plan_put(&plan);
    /* 802.1ad is declined rather than reproduced blind. */
    QINQ.vlan_proto = 0x88a8;
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    QINQ.vlan_proto = ETH_P_8021Q;
    /* Anything else above a port -- a bond, a MACVLAN, a ppp device -- is
     * refused rather than approximated. */
    vif_set(AF_INET, 1, &SOFT, 0);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    vif_set(AF_INET, 1, &PPP, 0);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    /* A listener equal to the ingress is a copy a router never sends. */
    vif_set(AF_INET, 1, &WAN, 0);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    /* And the parent VIF named as its own oif, which is the same thing said
     * one level up. */
    vif_set(AF_INET, 1, &LAN, 0);
    oif(g, 0, 1);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    free(g);

    /* Two oifs resolving to one port with different framing are two copies,
     * and both are carried: the backend identifies a listener by its whole
     * framing rather than by its device, and each gets its own entry in the
     * chain. A gateway serving several VLANs out of one port replicates that
     * way -- and so does the bench, which is the only place it can be
     * measured: the rig has one LAN port with carrier and every group's other
     * port is its ingress, so two tagged oifs on it are the only route to
     * multi-listener replication and the chain swap (issues/A158.md). */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);         /* untagged out eth3 */
    vif_set(AF_INET, 2, &VLAN_LAN, 0);    /* eth3.20 */
    oif(g, 1, 1);
    oif(g, 2, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    /* Every MFC oif, in VIF order, by the device ipmr sends each copy
     * through: what a copy is seen leaving by at POST_ROUTING. */
    assert(plan.oifs_known && plan.oif_count == 2);
    assert(plan.oif[0] == LAN.ifindex && plan.oif[1] == VLAN_LAN.ifindex);
    assert(plan.spec.listeners == 2);
    assert(plan.spec.listener[0].dev == &LAN && plan.spec.listener[0].vlans == 0);
    assert(plan.spec.listener[1].dev == &LAN && plan.spec.listener[1].vlans == 1);
    assert(plan.spec.listener[1].vlan[0].id == 20);
    ft_mr_plan_put(&plan);
    /* The same framing twice is one copy and collapses rather than being
     * programmed twice, which would put two identical frames on the wire. */
    vif_set(AF_INET, 2, &LAN, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1);
    ft_mr_plan_put(&plan);
    free(g);

    /* One port in and out, on different VLANs: eth3.10 receives and eth3.20
     * gets the copy. ft_parse() admits the unicast form of this already --
     * re-entering the ingress port is refused only when the two tag stacks
     * match -- and the hardware enqueues back to the port a frame arrived on,
     * measured as the hairpin double-NAT case. */
    reset();
    {
        static struct net_device IN10;

        dev_init(&IN10, "eth3.10", 30);
        IN10.vlan = true;
        IN10.vlan_proto = ETH_P_8021Q;
        IN10.vlan_id = 10;
        lower_add(&IN10, &LAN);

        g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
        vif_set(AF_INET, 0, &IN10, 0);      /* iif eth3.10 */
        vif_set(AF_INET, 1, &VLAN_LAN, 0);  /* oif eth3.20 */
        oif(g, 1, 1);
        assert(derive(g, &plan) == FT_MR_PENDING);
        assert(plan.spec.in == &LAN && plan.in_tags == 1);
        assert(plan.spec.listeners == 1);
        assert(plan.spec.listener[0].dev == &LAN);
        assert(plan.spec.listener[0].vlan[0].id == 20);
        ft_mr_plan_put(&plan);

        /* The same VLAN out as in is not a copy a router sends, and is
         * refused on the framing rather than on the device. */
        vif_set(AF_INET, 1, &IN10, 0);
        assert(refuse(g) == FT_MR_REFUSED_LISTENER);
        /* Untagged out of the same port is a different stack, so it is
         * carried -- the port is not the test, the framing is. */
        vif_set(AF_INET, 1, &LAN, 0);
        assert(derive(g, &plan) == FT_MR_PENDING);
        assert(plan.spec.listener[0].dev == &LAN &&
               plan.spec.listener[0].vlans == 0);
        ft_mr_plan_put(&plan);
        free(g);
    }

    /* And an untagged ingress with an untagged listener on the same port is
     * still refused: identical framing, and a group has no NAT to make it a
     * distinct path the way a unicast hairpin does. */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &WAN, 0);
    oif(g, 1, 1);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    free(g);

    /* The ceiling. Nine oifs cannot be nine listeners. */
    reset();
    {
        static struct net_device ports[CDX_MC_MAX_LISTENERS + 1];

        g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
        vif_set(AF_INET, 0, &WAN, 0);
        for (int i = 0; i <= CDX_MC_MAX_LISTENERS; i++) {
            dev_init(&ports[i], "p", 100 + i);
            ports[i].physical = true;
            vif_set(AF_INET, i + 1, &ports[i], 0);
            oif(g, i + 1, 1);
        }
        assert(refuse(g) == FT_MR_REFUSED_LISTENER);
        /* Eight is carried. */
        g->mfc->mfc_un.res.ttls[CDX_MC_MAX_LISTENERS] = 255;
        assert(derive(g, &plan) == FT_MR_PENDING);
        assert(plan.spec.listeners == CDX_MC_MAX_LISTENERS);
        ft_mr_plan_put(&plan);
        free(g);
    }

    /* A VIF the kernel has removed is dropped rather than refused: what is
     * left is a shorter replication list, and an empty one is refused. */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &LAN2, 0);
    oif(g, 1, 1);
    oif(g, 2, 1);
    vif_set(AF_INET, 2, NULL, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN);
    ft_mr_plan_put(&plan);
    vif_set(AF_INET, 1, NULL, 0);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    /* The parent's VIF going is an ingress refusal, not a listener one. */
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 0, NULL, 0);
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    free(g);

    /* `ip link del` of a VLAN oif while the worker waits for RTNL. In the
     * one RTNL hold the VLAN device is unlinked from its port and
     * unregistered, and ipmr deletes its VIF -- but the VIF_DEL saying so is
     * still queued, so the mirror names the device when the derivation
     * runs. That VIF is gone as far as ipmr is concerned: it is dropped,
     * and the group keeps the listener that is left, rather than being
     * refused for a device it can no longer walk. */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 7), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &VLAN_LAN, 0);
    oif(g, 1, 1);
    oif(g, 2, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 2);
    ft_mr_plan_put(&plan);
    INIT_LIST_HEAD(&VLAN_LAN.lowers);   /* netdev_upper_dev_unlink() */
    VLAN_LAN.reg_state = NETREG_UNREGISTERING;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN &&
           plan.spec.listener[0].vlans == 0);
    /* And the confirmation list agrees: only the oif ipmr still forwards to
     * has to have been seen. */
    assert(plan.oif_count == 1 && plan.oif[0] == LAN.ifindex);
    ft_mr_plan_put(&plan);
    /* A device moved to another namespace takes its VIFs with it the same
     * way -- ipmr sees NETDEV_UNREGISTER -- while it is still registered. */
    reset();
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &VLAN_LAN, 0);
    VLAN_LAN.nd_net = &other_net;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN);
    ft_mr_plan_put(&plan);
    /* And a parent that went is the ingress refusal it always was. */
    VLAN_LAN.nd_net = &init_net;
    WAN.reg_state = NETREG_UNREGISTERING;
    assert(refuse(g) == FT_MR_REFUSED_INGRESS);
    free(g);
    /* ip6mr deletes a device's MIFs the same way, in its own table. */
    reset();
    g = group6(&MFC6, ip6(0xfc00, 0x99), ip6(0xff1e, 0x07), 0);
    vif_set(AF_INET6, 0, &WAN, 0);
    vif_set(AF_INET6, 1, &LAN, 0);
    vif_set(AF_INET6, 2, &VLAN_LAN, 0);
    oif(g, 1, 1);
    oif(g, 2, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 2);
    ft_mr_plan_put(&plan);
    INIT_LIST_HEAD(&VLAN_LAN.lowers);
    VLAN_LAN.reg_state = NETREG_UNREGISTERING;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN &&
           plan.spec.listener[0].vlans == 0);
    assert(plan.oif_count == 1 && plan.oif[0] == LAN.ifindex);
    ft_mr_plan_put(&plan);
    /* The IPv4 table is not the one this group is derived from. */
    reset();
    vif_set(AF_INET6, 0, &WAN, 0);
    vif_set(AF_INET6, 1, &LAN, 0);
    vif_set(AF_INET, 2, &VLAN_LAN, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN);
    ft_mr_plan_put(&plan);
    free(g);

    /* ---- an oif that is a bridge -------------------------------------- */

    /* Plain bridge, no snooping: br_flood() copies to every port that floods
     * multicast, and nothing else. */
    reset();
    bridge_port(&LAN, BR_MCAST_FLOOD);
    bridge_port(&LAN2, BR_MCAST_FLOOD);
    bridge_port(&LAN3, 0);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &BR, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    /* The bridge is the oif ipmr sends to and the one a copy is seen
     * leaving by; it leaves through the bridge's own hooks after that. */
    assert(plan.oif_count == 1 && plan.oif[0] == BR.ifindex && plan.out_bridged);
    assert(plan.spec.listeners == 2);
    assert(plan.spec.listener[0].dev == &LAN &&
           plan.spec.listener[1].dev == &LAN2);
    assert(plan.spec.listener[0].vlans == 0);
    assert(!strcmp(plan.oifs, "br0"));
    g->in = plan.spec.in;
    g->in_tags = plan.in_tags;
    g->mtu = plan.mtu;
    g->listeners = plan.spec.listeners;
    memcpy(g->listener, plan.spec.listener, sizeof(g->listener));
    assert(ft_mr_plan_same(g, &plan));
    g->listener[0].vlans = 1;
    assert(!ft_mr_plan_same(g, &plan));
    g->listener[0].vlans = 0;
    g->listener[0].dev = &LAN3;
    assert(!ft_mr_plan_same(g, &plan));
    g->listener[0].dev = &LAN;
    g->listeners--;
    assert(!ft_mr_plan_same(g, &plan));
    g->listeners++;
    g->in = &LAN3;
    assert(!ft_mr_plan_same(g, &plan));
    g->in = NULL;
    g->listeners = 0;

    ft_mr_plan_put(&plan);

    /* One port the hardware cannot carry refuses the whole bridge: the
     * matched frame never reaches it, so a port left out does not fall back
     * to software, it stops receiving. */
    LAN3.physical = false;
    SOFT.master = &BR;
    SOFT.port_flags = BR_MCAST_FLOOD;
    SOFT.bridge_port = true;
    lower_add(&BR, &SOFT);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    free(g);

    /* A bridge with nothing that floods is not installable. */
    reset();
    bridge_port(&LAN, 0);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &BR, 0);
    oif(g, 1, 1);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    free(g);

    /* Snooping on, with a membership: br_dev_xmit() hands the frame to
     * br_multicast_flood(), so the copy set is exactly that port group --
     * one port of the two, even though both flood. */
    reset();
    bridge_port(&LAN, BR_MCAST_FLOOD);
    bridge_port(&LAN2, BR_MCAST_FLOOD);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &BR, 0);
    oif(g, 1, 1);
    mdb_ports[0] = &LAN2;
    mdb_count = 1;
    mdb_vid = 0;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN2);
    ft_mr_plan_put(&plan);
    /* A second set-top box joining on the other port grows the set, which is
     * what the switchdev handler's kick exists for. */
    mdb_ports[1] = &LAN;
    mdb_count = 2;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 2);
    ft_mr_plan_put(&plan);
    free(g);

    /* A vlan-aware bridge below a VLAN device: the bridge forwards within
     * the tag the frame already carries, and each port's own membership
     * decides whether the copy leaves tagged. That is the shipping br-lan.N
     * shape. */
    reset();
    bridge_port(&LAN, BR_MCAST_FLOOD);
    bridge_port(&LAN2, BR_MCAST_FLOOD);
    vlan_enabled = true;
    bridge_pvid = 1;
    member(&LAN, 3999, false);      /* tagged member */
    member(&LAN2, 3999, true);      /* untagged member */
    dev_init(&SOFT, "br0.3999", 26);
    SOFT.vlan = true;
    SOFT.vlan_proto = ETH_P_8021Q;
    SOFT.vlan_id = 3999;
    lower_add(&SOFT, &BR);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &SOFT, 0);
    oif(g, 1, 1);
    mdb_ports[0] = &LAN;
    mdb_ports[1] = &LAN2;
    mdb_count = 2;
    mdb_vid = 3999;
    assert(derive(g, &plan) == FT_MR_PENDING);
    /* The MDB was consulted for the VLAN the bridge forwards within, not for
     * the bridge's PVID. */
    assert(mdb_vid_seen == 3999);
    assert(plan.spec.listeners == 2);
    assert(plan.spec.listener[0].dev == &LAN);
    assert(plan.spec.listener[0].vlans == 1);
    assert(plan.spec.listener[0].vlan[0].id == 3999);
    assert(plan.spec.listener[1].dev == &LAN2);
    assert(plan.spec.listener[1].vlans == 0);
    ft_mr_plan_put(&plan);
    /* The snapshot excludes a port outside this VLAN; it must never be
     * carried untagged onto a different network. */
    membership_count = 0;
    member(&LAN, 3999, false);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN);
    ft_mr_plan_put(&plan);
    snapshot_error = -E2BIG;
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    snapshot_error = -EOPNOTSUPP;
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    free(g);

    /* ---- the address a copy leaves with ------------------------------ *
     *
     * ipmr builds each copy's header on the oif it sends it through, and a
     * bridge or a VLAN device passes it on unchanged, so a copy leaves with
     * its oif's address -- which is its port's only when the oif is the
     * port. Every listener an oif becomes carries that address, read from
     * the oif and never from the port the walk ends on. */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    oif(g, 1, 1);
    /* A port's copy leaves with the port's own. */
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listener[0].routed);
    assert(ether_addr_equal(plan.spec.listener[0].src_mac, LAN.dev_addr));
    ft_mr_plan_put(&plan);
    /* A VLAN device's with its own: the port's while it still has the one
     * it took from the port... */
    vif_set(AF_INET, 1, &VLAN_LAN, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(ether_addr_equal(plan.spec.listener[0].src_mac, LAN.dev_addr));
    ft_mr_plan_put(&plan);
    /* ...and not once it is given another. */
    VLAN_LAN.dev_addr[4] = 0x20;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listener[0].dev == &LAN);
    assert(ether_addr_equal(plan.spec.listener[0].src_mac, VLAN_LAN.dev_addr));
    assert(!ether_addr_equal(plan.spec.listener[0].src_mac, LAN.dev_addr));
    /* An address change is a different plan. Nothing in the MFC follows
     * one -- NETDEV_CHANGEADDR asks every group again -- and the chain
     * installed from the old plan writes the old address until it is
     * replaced, so a refresh must not take the two for the same. */
    g->in = plan.spec.in;
    g->in_tags = plan.in_tags;
    g->mtu = plan.mtu;
    g->listeners = plan.spec.listeners;
    memcpy(g->listener, plan.spec.listener, sizeof(g->listener));
    memcpy(g->in_vlan, plan.spec.in_vlan, sizeof(g->in_vlan));
    assert(ft_mr_plan_same(g, &plan));
    ft_mr_plan_put(&plan);
    VLAN_LAN.dev_addr[4] = 0x21;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(!ft_mr_plan_same(g, &plan));
    ft_mr_plan_put(&plan);
    VLAN_LAN.dev_addr[4] = 0x20;
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(ft_mr_plan_same(g, &plan));
    ft_mr_plan_put(&plan);
    g->in = NULL;
    g->listeners = 0;
    /* An oif with no unicast address of its own names no frame the
     * hardware could write, and the port's is not what Linux would send:
     * refused, never approximated. */
    memset(VLAN_LAN.dev_addr, 0, ETH_ALEN);
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    VLAN_LAN.dev_addr[0] = 0x01;   /* a group's address is no station's */
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    inherit_address(&VLAN_LAN, &LAN);
    VLAN_LAN.addr_len = 0;
    assert(refuse(g) == FT_MR_REFUSED_LISTENER);
    VLAN_LAN.addr_len = ETH_ALEN;
    free(g);

    /* A bridge's copies leave with the bridge's address, whichever port
     * each goes out of; none of its ports shares it here. */
    reset();
    bridge_port(&LAN, BR_MCAST_FLOOD);
    bridge_port(&LAN2, BR_MCAST_FLOOD);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &BR, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 2);
    assert(!ether_addr_equal(BR.dev_addr, LAN.dev_addr) &&
           !ether_addr_equal(BR.dev_addr, LAN2.dev_addr));
    for (unsigned i = 0; i < plan.spec.listeners; i++)
        assert(ether_addr_equal(plan.spec.listener[i].src_mac, BR.dev_addr));
    ft_mr_plan_put(&plan);
    /* And the br-lan.N shape: a VLAN device on the bridge sends with the
     * address it took from the bridge, and with its own once given one. */
    vlan_enabled = true;
    bridge_pvid = 1;
    member(&LAN, 3999, false);
    member(&LAN2, 3999, true);
    dev_init(&SOFT, "br0.3999", 26);
    SOFT.vlan = true;
    SOFT.vlan_proto = ETH_P_8021Q;
    SOFT.vlan_id = 3999;
    lower_add(&SOFT, &BR);
    inherit_address(&SOFT, &BR);
    vif_set(AF_INET, 1, &SOFT, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 2);
    for (unsigned i = 0; i < plan.spec.listeners; i++)
        assert(ether_addr_equal(plan.spec.listener[i].src_mac, BR.dev_addr));
    ft_mr_plan_put(&plan);
    SOFT.dev_addr[4] = 0x39;
    assert(derive(g, &plan) == FT_MR_PENDING);
    for (unsigned i = 0; i < plan.spec.listeners; i++)
        assert(ether_addr_equal(plan.spec.listener[i].src_mac, SOFT.dev_addr));
    ft_mr_plan_put(&plan);
    free(g);

    /* Two oifs with one port and one framing but different addresses are
     * two frames on the wire in Linux, and two copies here: the port
     * itself, and a bridge over it with an address of its own. With the
     * port's address the bridge's copy is the port's, and collapses. */
    reset();
    bridge_port(&LAN, BR_MCAST_FLOOD);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &BR, 0);
    oif(g, 1, 1);
    oif(g, 2, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 2);
    assert(plan.spec.listener[0].dev == &LAN && plan.spec.listener[1].dev == &LAN);
    assert(plan.spec.listener[0].vlans == 0 && plan.spec.listener[1].vlans == 0);
    assert(ether_addr_equal(plan.spec.listener[0].src_mac, LAN.dev_addr));
    assert(ether_addr_equal(plan.spec.listener[1].src_mac, BR.dev_addr));
    ft_mr_plan_put(&plan);
    ether_addr_copy(BR.dev_addr, LAN.dev_addr);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1);
    ft_mr_plan_put(&plan);
    free(g);

    /* A parent VIF on the bridge and an oif on it too -- IPTV bridged to
     * the set-top box on one VLAN and routed into another of the same LAN
     * port. The copy the plan publishes for the bridged group leaves with
     * the routed VLAN device's address, which it took from the bridge, and
     * not with the port's it goes out of. */
    reset();
    {
        static struct net_device IPTV, ROUTED;

        bridge_port(&LAN, BR_MCAST_FLOOD);
        vlan_enabled = true;
        bridge_pvid = 1;
        member(&BR, 289, false);
        member(&LAN, 289, false);
        member(&LAN, 290, false);
        dev_init(&IPTV, "br0.289", 33);
        IPTV.vlan = true;
        IPTV.vlan_proto = ETH_P_8021Q;
        IPTV.vlan_id = 289;
        lower_add(&IPTV, &BR);
        inherit_address(&IPTV, &BR);
        dev_init(&ROUTED, "br0.290", 34);
        ROUTED.vlan = true;
        ROUTED.vlan_proto = ETH_P_8021Q;
        ROUTED.vlan_id = 290;
        lower_add(&ROUTED, &BR);
        inherit_address(&ROUTED, &BR);
        g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
        vif_set(AF_INET, 0, &IPTV, 0);
        vif_set(AF_INET, 1, &ROUTED, 0);
        oif(g, 1, 1);
        assert(derive(g, &plan) == FT_MR_PENDING);
        assert(plan.via == &BR && plan.via_vid == 289 && !plan.spec.in);
        assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN);
        assert(plan.spec.listener[0].vlans == 1 &&
               plan.spec.listener[0].vlan[0].id == 290);
        assert(ether_addr_equal(plan.spec.listener[0].src_mac, BR.dev_addr));
        assert(!ether_addr_equal(plan.spec.listener[0].src_mac, LAN.dev_addr));
        ft_mr_plan_put(&plan);
        free(g);
    }

    /* ---- the MTU bound ----------------------------------------------- *
     *
     * A listener's entry ends in ENQUEUE_PKT, which fragments any replica
     * larger than its MTU, and nothing in front of it hands such a packet to
     * Linux. ip6mr would answer it with Packet Too Big and ipmr drop it with
     * DF set, so a group is carried only while nothing its parent VIF can
     * deliver is larger than the smallest MTU a copy leaves by. */
    reset();
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &LAN, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);   /* 1500 into 1500 */
    ft_mr_plan_put(&plan);
    LAN.mtu = 1400;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    /* The oifs are named all the same -- by ifindex, holding nothing -- so
     * the worker watches for Linux forwarding to them while the group waits
     * for its MTU. */
    assert(derive(g, &plan) == FT_MR_REFUSED_MTU);
    assert(plan.oifs_known && plan.oif_count == 1 && plan.oif[0] == LAN.ifindex);
    assert(!plan.out_bridged);
    /* Larger is fine: nothing that arrives can exceed it. */
    LAN.mtu = 9000;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    LAN.mtu = 1500;
    /* IPv4 counts what the parent's port delivers, not the VIF's MTU: its
     * MAC takes the port's own MTU and never less than a full frame. A
     * 1400-byte VLAN parent over a 1500-byte port delivers 1500. */
    VWAN.mtu = 1400;
    LAN.mtu = 1400;
    vif_set(AF_INET, 0, &VWAN, 0);
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    LAN.mtu = 1500;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    /* And a port lowered under it too: 1400 everywhere is still 1500 in. */
    WAN.mtu = 1400;
    LAN.mtu = 1400;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    /* A 1500-byte VLAN parent over a 9000-byte port delivers 9000. */
    VWAN.mtu = LAN.mtu = 1500;
    WAN.mtu = 9000;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    LAN.mtu = 9000;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    WAN.mtu = LAN.mtu = 1500;
    vif_set(AF_INET, 0, &WAN, 0);
    /* A listener's own VLAN device is what ipmr sends against, so a
     * smaller one refuses the group even over a 1500-byte port. */
    VLAN_LAN.mtu = 1400;
    vif_set(AF_INET, 1, &VLAN_LAN, 0);
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    VLAN_LAN.mtu = 1500;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    /* One narrow copy among several refuses the group whole, like any other
     * copy the hardware cannot make as Linux would. */
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &LAN2, 0);
    oif(g, 2, 1);
    LAN2.mtu = 1280;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    /* And a VIF the kernel removed takes its MTU with it. */
    vif_set(AF_INET, 2, NULL, 0);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1);
    ft_mr_plan_put(&plan);
    /* The IPv6 MTU does not bound an IPv4 group. */
    LAN2.mtu = 1500;
    LAN.ip6_mtu = 1280;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    free(g);

    /* IPv6 is bounded as IPv4 is, by what the parent's port delivers, never
     * by the IPv6 MTU its link advertises, which a source may ignore. Each
     * copy is held to its listener's IPv6 MTU, what ip6mr sends against and
     * what its Packet Too Big quotes. Equal 1500-byte paths are carried; a
     * listener advertising less is not, and a parent advertising the same
     * smaller MTU over a 1500-byte port no longer makes up for it. */
    reset();
    g = group6(&MFC6, ip6(0xfc00, 0x99), ip6(0xff1e, 0x05), 0);
    vif_set(AF_INET6, 0, &WAN, 0);
    vif_set(AF_INET6, 1, &LAN, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);   /* 1500 into 1500 */
    ft_mr_plan_put(&plan);
    LAN.ip6_mtu = 1280;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    WAN.ip6_mtu = 1280;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    /* Nor does a parent lowered under the port: 1280 everywhere is still
     * 1500 in, as for IPv4. */
    WAN.mtu = LAN.mtu = 1280;
    WAN.ip6_mtu = LAN.ip6_mtu = 0;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    WAN.mtu = LAN.mtu = 1500;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    /* A 1500-byte VLAN parent over a 9000-byte port delivers 9000. */
    VWAN.mtu = 1500;
    WAN.mtu = 9000;
    vif_set(AF_INET6, 0, &VWAN, 0);
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    LAN.mtu = 9000;
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    WAN.mtu = LAN.mtu = 1500;
    free(g);

    /* Into a bridge, both limits count: the bridge device's, which ip6mr and
     * ipmr send against, and each chosen port's, which the bridge drops at
     * rather than fragmenting. A collapsed copy keeps the narrower path. */
    reset();
    bridge_port(&LAN, BR_MCAST_FLOOD);
    bridge_port(&LAN2, BR_MCAST_FLOOD);
    g = group4(&MFC, ip4(10, 0, 0, 52), ip4(239, 8, 1, 5), 0);
    vif_set(AF_INET, 0, &WAN, 0);
    vif_set(AF_INET, 1, &BR, 0);
    oif(g, 1, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    ft_mr_plan_put(&plan);
    LAN2.mtu = 1400;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    LAN2.mtu = 1500;
    BR.mtu = 1400;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    BR.mtu = 1500;
    /* eth3 directly and eth3 through a bridge that took its address are one
     * copy. The direct oif comes first and the bridge's copy collapses into
     * it, yet the bridge path is the narrower one and still bounds the
     * group. */
    LAN2.port_flags = 0;
    LAN.mtu = 9000;
    ether_addr_copy(BR.dev_addr, LAN.dev_addr);
    vif_set(AF_INET, 1, &LAN, 0);
    vif_set(AF_INET, 2, &BR, 0);
    oif(g, 2, 1);
    assert(derive(g, &plan) == FT_MR_PENDING);
    assert(plan.spec.listeners == 1 && plan.spec.listener[0].dev == &LAN);
    ft_mr_plan_put(&plan);
    BR.mtu = 1400;
    assert(refuse(g) == FT_MR_REFUSED_MTU);
    free(g);

    /* ---- what the chain does to the list ------------------------------ */

    reset();
    {
        struct mfc_cache a, b;
        struct ft_mr_event ev;
        struct ft_mr_group *ga, *gb;

        memset(&a, 0, sizeof(a));
        a.mfc_origin = ip4(10, 0, 0, 52);
        a.mfc_mcastgrp = ip4(239, 8, 1, 5);
        a._c.mfc_parent = 3;
        memset(&b, 0, sizeof(b));
        b.mfc_origin = ip4(10, 0, 0, 52);
        b.mfc_mcastgrp = ip4(239, 8, 1, 6);

        /* An add creates a group keyed on the cache entry and holds it. */
        memset(&ev, 0, sizeof(ev));
        ev.event = FIB_EVENT_ENTRY_ADD;
        ev.family = AF_INET;
        ev.table = RT_TABLE_DEFAULT;
        ev.mfc = &a._c;
        ft_mr_apply(&ev);
        assert(ft_mr_count == 1 && cache_holds == 1);
        ga = ft_mr_find(&a._c);
        assert(ga && ga->dirty && !ga->gone);
        /* The addresses come out of the entry rather than being restated. */
        assert(ga->src.ip == a.mfc_origin && ga->dst.ip == a.mfc_mcastgrp);

        /* A replace names the same pointer -- ipmr updates the entry in
         * place -- so it re-derives rather than creating a second group. */
        ga->dirty = false;
        ga->retries = 3;
        ev.event = FIB_EVENT_ENTRY_REPLACE;
        ft_mr_apply(&ev);
        assert(ft_mr_count == 1 && cache_holds == 1);
        assert(ga->dirty && ga->retries == 0);

        /* A second entry is a second group. */
        ev.event = FIB_EVENT_ENTRY_ADD;
        ev.mfc = &b._c;
        ft_mr_apply(&ev);
        assert(ft_mr_count == 2 && cache_holds == 2);
        gb = ft_mr_find(&b._c);
        assert(gb && gb != ga);

        /* A delete marks it for retirement rather than freeing it here: the
         * worker has hardware to take out first. */
        ev.event = FIB_EVENT_ENTRY_DEL;
        ft_mr_apply(&ev);
        assert(gb->gone && gb->dirty && ft_mr_count == 2);
        /* And a delete for an entry this learner never took on is inert. */
        ev.mfc = (struct mr_mfc *)&a;   /* not a key in the list */
        ft_mr_apply(&ev);
        assert(ft_mr_count == 2);

        /* A VIF add fills the table and re-derives the family; a VIF delete
         * empties it and does the same, because an index only means
         * anything against the table it indexes. */
        ga->dirty = false;
        gb->dirty = false;
        memset(&ev, 0, sizeof(ev));
        ev.event = FIB_EVENT_VIF_ADD;
        ev.family = AF_INET;
        ev.table = RT_TABLE_DEFAULT;
        ev.vif_index = 3;
        ev.vif_flags = VIFF_REGISTER;
        ev.dev = &WAN;
        ft_mr_apply(&ev);
        assert(ft_mr_vif[ft_mr_idx(AF_INET)][3].dev == &WAN);
        assert(ft_mr_vif[ft_mr_idx(AF_INET)][3].flags == VIFF_REGISTER);
        assert(ga->dirty && gb->dirty && holds == 1);

        /* A VIF in another table is not this learner's. */
        ga->dirty = false;
        ev.vif_index = 4;
        ev.table = 100;
        ft_mr_apply(&ev);
        assert(ft_mr_vif[ft_mr_idx(AF_INET)][4].dev == NULL);
        assert(!ga->dirty);

        ev.event = FIB_EVENT_VIF_DEL;
        ev.table = RT_TABLE_DEFAULT;
        ev.vif_index = 3;
        ft_mr_apply(&ev);
        assert(ft_mr_vif[ft_mr_idx(AF_INET)][3].dev == NULL);
        assert(ft_mr_vif[ft_mr_idx(AF_INET)][3].flags == 0);
        assert(holds == 0 && ga->dirty);

        /* Rules. Only a rule that is not the default one counts, and the
         * count is per family. */
        memset(&ev, 0, sizeof(ev));
        ev.event = FIB_EVENT_RULE_ADD;
        ev.family = AF_INET;
        ev.rule_inert = true;
        ft_mr_apply(&ev);
        assert(ft_mr_policy[ft_mr_idx(AF_INET)] == 0);
        ev.rule_inert = false;
        ft_mr_apply(&ev);
        ft_mr_apply(&ev);
        assert(ft_mr_policy[ft_mr_idx(AF_INET)] == 2);
        assert(ft_mr_policy[ft_mr_idx(AF_INET6)] == 0);
        ev.event = FIB_EVENT_RULE_DEL;
        ft_mr_apply(&ev);
        assert(ft_mr_policy[ft_mr_idx(AF_INET)] == 1);
        /* A delete that arrives without its add must not wrap the count to
         * four billion and refuse every group for ever. */
        ft_mr_apply(&ev);
        ft_mr_apply(&ev);
        assert(ft_mr_policy[ft_mr_idx(AF_INET)] == 0);

        /* An l3mdev rule -- each family gets one with the namespace's first
         * VRF (vrf_add_fib_rules()) and keeps it after the last VRF goes --
         * matches only a lookup through a device in a VRF, or a VRF itself
         * (l3mdev_fib_rule_match()). It holds no group back on its own:
         * counted by neither family, as the chain reports it added or
         * deleted, while any other rule still is. A group whose VIF device
         * is in a VRF is refused for that (ft_mr_derive()). */
        {
            static const int families[] = { RTNL_FAMILY_IPMR, RTNL_FAMILY_IP6MR };
            struct fib_rule l3mdev = { .l3mdev = 1 }, other = { 0 };

            for (unsigned f = 0; f < ARRAY_SIZE(families); f++) {
                struct fib_rule_notifier_info fri = { .info.family = families[f] };
                const u8 family = f ? AF_INET6 : AF_INET;
                struct ft_mr_event *e;

                fri.rule = &l3mdev;
                e = ft_mr_event_alloc(FIB_EVENT_RULE_ADD, &fri.info);
                assert(e && !IS_ERR(e) && e->family == family);
                assert(ft_mr_apply(e) && ft_mr_policy[ft_mr_idx(family)] == 0);
                free(e);
                fri.rule = &other;
                e = ft_mr_event_alloc(FIB_EVENT_RULE_ADD, &fri.info);
                assert(ft_mr_apply(e) && ft_mr_policy[ft_mr_idx(family)] == 1);
                free(e);
                fri.rule = &l3mdev;
                e = ft_mr_event_alloc(FIB_EVENT_RULE_DEL, &fri.info);
                assert(ft_mr_apply(e) && ft_mr_policy[ft_mr_idx(family)] == 1);
                free(e);
                fri.rule = &other;
                e = ft_mr_event_alloc(FIB_EVENT_RULE_DEL, &fri.info);
                assert(ft_mr_apply(e) && ft_mr_policy[ft_mr_idx(family)] == 0);
                free(e);
            }
        }

        drop_all();
    }

    /* ---- the cap on groups followed ----------------------------------- */

    reset();
    {
        static struct mfc_cache entries[FT_MR_MAX_GROUPS + 1];
        static struct mfc6_cache v6;
        struct ft_mr_event ev;
        u64 refused = ft_mr_refused, capped = ft_mr_capped_entries;

        memset(&ev, 0, sizeof(ev));
        ev.event = FIB_EVENT_ENTRY_ADD;
        ev.family = AF_INET;
        ev.table = RT_TABLE_DEFAULT;
        for (unsigned i = 0; i < ARRAY_SIZE(entries); i++) {
            entries[i].mfc_origin = ip4(10, 0, 0, 52);
            entries[i].mfc_mcastgrp = ip4(239, 9, i >> 8, i & 0xff);
            ev.mfc = &entries[i]._c;
            assert(ft_mr_apply(&ev));
        }
        /* One past the cap is not followed, not lost: counted capped, with
         * its family marked for a resync once a group is freed. */
        assert(ft_mr_count == FT_MR_MAX_GROUPS && cache_holds == FT_MR_MAX_GROUPS);
        assert(ft_mr_capped_entries == capped + 1 && ft_mr_refused == refused);
        assert(!ft_mr_find(&entries[FT_MR_MAX_GROUPS]._c));
        assert(ft_mr_capped == 1UL << ft_mr_idx(AF_INET));
        /* A group already followed is still answered at the cap. */
        ev.event = FIB_EVENT_ENTRY_REPLACE;
        ev.mfc = &entries[0]._c;
        ft_mr_find(&entries[0]._c)->dirty = false;
        assert(ft_mr_apply(&ev) && ft_mr_find(&entries[0]._c)->dirty);
        assert(ft_mr_count == FT_MR_MAX_GROUPS && ft_mr_capped_entries == capped + 1);
        /* The cap is per family, as the hardware's group ids are: IPv4 at
         * its limit leaves IPv6 room. */
        ev.event = FIB_EVENT_ENTRY_ADD;
        ev.family = AF_INET6;
        ev.table = RT6_TABLE_DFLT;
        ev.mfc = &v6._c;
        assert(ft_mr_apply(&ev) && ft_mr_find(&v6._c));
        assert(ft_mr_count == FT_MR_MAX_GROUPS + 1 && ft_mr_capped_entries == capped + 1);

        drop_all();
    }

    /* ---- what one event costs ----------------------------------------- */

    /* A daemon that writes an entry per source -- smcroute's wildcard
     * routes, pimd, igmpproxy -- fills a family to its cap and then offers
     * an entry for every new source, and a resync replays every entry the
     * kernel has under RTNL. Each is one lookup by the entry it names and
     * one count of its family, however many groups the learner follows: a
     * walk of all of them for each made one resync of 64k entries 66 million
     * visits (A467). */
    reset();
    {
        static struct mfc_cache full[FT_MR_MAX_GROUPS + 2];
        static struct mfc6_cache six;
        unsigned long before;
        struct ft_mr_event ev;

        for (unsigned i = 0; i < FT_MR_MAX_GROUPS; i++) {
            full[i].mfc_origin = ip4(10, 1, i >> 8, i & 0xff);
            full[i].mfc_mcastgrp = ip4(239, 10, 0, 1);
            ev = entry_event(FIB_EVENT_ENTRY_ADD, AF_INET, RT_TABLE_DEFAULT,
                             &full[i]._c);
            assert(ft_mr_apply(&ev));
        }
        assert(ft_mr_count == FT_MR_MAX_GROUPS);
        /* One past the cap, turned away. */
        ev = entry_event(FIB_EVENT_ENTRY_ADD, AF_INET, RT_TABLE_DEFAULT,
                         &full[FT_MR_MAX_GROUPS]._c);
        before = walked;
        assert(ft_mr_apply(&ev));
        assert(walked - before <= EVENT_WALK);
        assert(ft_mr_count == FT_MR_MAX_GROUPS && ft_mr_capped);
        /* A replace of one followed. */
        ev = entry_event(FIB_EVENT_ENTRY_REPLACE, AF_INET, RT_TABLE_DEFAULT,
                         &full[300]._c);
        ft_mr_find(&full[300]._c)->dirty = false;
        before = walked;
        assert(ft_mr_apply(&ev));
        assert(walked - before <= EVENT_WALK);
        assert(ft_mr_find(&full[300]._c)->dirty);
        /* A delete of one followed, and of one turned away. */
        ev.event = FIB_EVENT_ENTRY_DEL;
        before = walked;
        assert(ft_mr_apply(&ev));
        assert(walked - before <= EVENT_WALK && ft_mr_find(&full[300]._c)->gone);
        ev.mfc = &full[FT_MR_MAX_GROUPS + 1]._c;
        before = walked;
        assert(ft_mr_apply(&ev));
        assert(walked - before <= EVENT_WALK);
        /* The other family has room of its own, found as cheaply. */
        ev = entry_event(FIB_EVENT_ENTRY_ADD, AF_INET6, RT6_TABLE_DFLT, &six._c);
        before = walked;
        assert(ft_mr_apply(&ev));
        assert(walked - before <= EVENT_WALK);
        assert(ft_mr_count == FT_MR_MAX_GROUPS + 1 && ft_mr_find(&six._c));
        drop_all();
    }

    /* ---- what another table holds ------------------------------------- */

    /* Only the default table is ever carried, so an entry in any other is
     * not followed at all: it takes none of the family's places and never
     * counts as turned away, however many a daemon writes there (A467). The
     * two families do not share an id, so 253 is another table to ip6mr. */
    reset();
    {
        static struct mfc_cache other[FT_MR_MAX_GROUPS + 1];
        static struct mfc6_cache other6, mine6;
        static struct mfc_cache mine;
        u64 capped = ft_mr_capped_entries;
        struct ft_mr_event ev;

        for (unsigned i = 0; i < ARRAY_SIZE(other); i++) {
            other[i].mfc_origin = ip4(10, 2, i >> 8, i & 0xff);
            other[i].mfc_mcastgrp = ip4(239, 11, 0, 1);
            ev = entry_event(FIB_EVENT_ENTRY_ADD, AF_INET, 100, &other[i]._c);
            assert(ft_mr_apply(&ev));
        }
        ev = entry_event(FIB_EVENT_ENTRY_ADD, AF_INET6, RT_TABLE_DEFAULT, &other6._c);
        assert(ft_mr_apply(&ev));
        assert(!ft_mr_count && !cache_holds && !ft_mr_capped);
        assert(ft_mr_capped_entries == capped);
        /* And the default table's are followed as ever. */
        ev = entry_event(FIB_EVENT_ENTRY_ADD, AF_INET, RT_TABLE_DEFAULT, &mine._c);
        assert(ft_mr_apply(&ev) && ft_mr_find(&mine._c));
        ev = entry_event(FIB_EVENT_ENTRY_ADD, AF_INET6, RT6_TABLE_DFLT, &mine6._c);
        assert(ft_mr_apply(&ev) && ft_mr_find(&mine6._c));
        assert(ft_mr_count == 2 && cache_holds == 2);
        drop_all();
    }

    /* Nor is a resync made to hold one: its dump replays every table's
     * entries under RTNL, and an event the learner would only drop is never
     * allocated, nor its entry held. The live chain is answered the same. */
    {
        static struct mfc_cache entry4;
        static struct mfc6_cache entry6;
        struct mfc_entry_notifier_info men;
        struct ft_mr_event *ev;

        memset(&men, 0, sizeof(men));
        men.info.family = RTNL_FAMILY_IPMR;
        men.mfc = &entry4._c;
        men.tb_id = 100;
        assert(!ft_mr_event_alloc(FIB_EVENT_ENTRY_ADD, &men.info) && !cache_holds);
        assert(!ft_mr_event_alloc(FIB_EVENT_ENTRY_DEL, &men.info) && !cache_holds);
        men.tb_id = RT_TABLE_DEFAULT;
        ev = ft_mr_event_alloc(FIB_EVENT_ENTRY_ADD, &men.info);
        assert(ev && !IS_ERR(ev) && ev->family == AF_INET && ev->mfc == &entry4._c);
        assert(cache_holds == 1);
        mr_cache_put(ev->mfc);
        free(ev);
        men.info.family = RTNL_FAMILY_IP6MR;
        men.mfc = &entry6._c;
        assert(!ft_mr_event_alloc(FIB_EVENT_ENTRY_ADD, &men.info) && !cache_holds);
        men.tb_id = RT6_TABLE_DFLT;
        ev = ft_mr_event_alloc(FIB_EVENT_ENTRY_REPLACE, &men.info);
        assert(ev && !IS_ERR(ev) && ev->family == AF_INET6 && cache_holds == 1);
        mr_cache_put(ev->mfc);
        free(ev);
    }

    /* ---- the words /proc prints --------------------------------------- */

    {
        /* Every refusal has a word of its own: one "refused" would answer
         * ten different questions the same way. */
        static const enum ft_mr_state all[] = {
            FT_MR_PENDING, FT_MR_INSTALLED, FT_MR_BRIDGED, FT_MR_UNCONFIRMED,
            FT_MR_REFUSED_PAUSED,
            FT_MR_REFUSED_POLICY, FT_MR_REFUSED_VRF, FT_MR_REFUSED_WILDCARD,
            FT_MR_REFUSED_SCOPE, FT_MR_REFUSED_INGRESS, FT_MR_REFUSED_HOST,
            FT_MR_REFUSED_THRESHOLD, FT_MR_REFUSED_LISTENER,
            FT_MR_REFUSED_MTU, FT_MR_REFUSED_XFRM, FT_MR_REFUSED_FILTER,
            FT_MR_REFUSED_TC, FT_MR_REFUSED_XTABLES,
            FT_MR_REFUSED_PORTS, FT_MR_REFUSED_CONTESTED,
            FT_MR_REFUSED_FAILED, FT_MR_REFUSED_RESYNC,
        };

        for (unsigned i = 0; i < ARRAY_SIZE(all); i++) {
            assert(strcmp(ft_mr_state_text(all[i]), "unknown"));
            for (unsigned j = i + 1; j < ARRAY_SIZE(all); j++)
                assert(strcmp(ft_mr_state_text(all[i]),
                              ft_mr_state_text(all[j])));
            /* And the four that are not refusals are not counted as ones. */
            assert(ft_mr_refusal(all[i]) == (i >= 4));
        }
    }

    /* The default table is the only one read, and the two families do not
     * share an id. */
    assert(ft_mr_default_table(AF_INET) == RT_TABLE_DEFAULT);
    assert(ft_mr_default_table(AF_INET6) == RT6_TABLE_DFLT);
    assert(ft_mr_idx(AF_INET) != ft_mr_idx(AF_INET6));

    assert(holds == 0 && cache_holds == 0);
    printf("ok\n");
    return 0;
}
