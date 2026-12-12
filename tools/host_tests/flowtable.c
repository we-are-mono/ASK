/* Kernel shims for production adapter tests; no duplicate decoder or lifecycle. */
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>

typedef uint8_t u8;
typedef uint16_t u16, __be16;
typedef uint32_t u32, __be32;
typedef uint64_t u64, atomic64_t;
#define __force
static u32 rol32(u32 v, unsigned n) { return (v << n) | (v >> (32 - n)); }
#define fallthrough __attribute__((fallthrough))
#include "flowtable_hash.inc"
static u32 get_random_u32(void) { return 0x87654321; }
#define min_t(type, a, b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))
#define max_t(type, a, b) ((type)(a) > (type)(b) ? (type)(a) : (type)(b))
#define ETH_ALEN 6
#define ETH_HLEN 14
#define ETH_DATA_LEN 1500
#define VLAN_HLEN 4
#define PPPOE_SES_HLEN 8
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88a8
#define ETH_P_ALL 3
#define VLAN_VID_MASK 0x0fff
#define IPV6_MIN_MTU 1280
#define BIT(n) (1UL << (n))
#define BIT_ULL(n) (1ULL << (n))
/* struct in6_addr and in_addr come from <arpa/inet.h>, with the same field
 * names the kernel uses. Same shape as the kernel's UAPI union, which is what
 * makes a conntrack tuple and a cdx_ft_rule address comparable without
 * transcription. */
union nf_inet_addr {
    u32 all[4];
    __be32 ip;
    __be32 ip6[4];
    struct in_addr in;
    struct in6_addr in6;
};
static bool nf_inet_addr_cmp(const union nf_inet_addr *a, const union nf_inet_addr *b)
{ return !memcmp(a->all, b->all, sizeof(a->all)); }
/* An IPv4 value in the union always leaves the remaining words zero, and the
 * assertions below check that rather than only the first word: a decoder that
 * left stale bytes in the unused arm would mis-key every flow. */
static union nf_inet_addr v4(__be32 address)
{ union nf_inet_addr a; memset(&a, 0, sizeof(a)); a.ip = address; return a; }
static bool is4(const union nf_inet_addr *a, __be32 address)
{ union nf_inet_addr expected = v4(address); return nf_inet_addr_cmp(a, &expected); }
#define IPV6_ADDR_ANY 0x0000U
#define IPV6_ADDR_UNICAST 0x0001U
#define IPV6_ADDR_MULTICAST 0x0002U
#define IPV6_ADDR_LOOPBACK 0x0010U
#define IPV6_ADDR_LINKLOCAL 0x0020U
#define IPV6_ADDR_COMPATv4 0x0080U
#define IPV6_ADDR_MAPPED 0x1000U
/* The subset of __ipv6_addr_type() the decoder can actually observe. */
static int ipv6_addr_type(const struct in6_addr *a)
{
    if (a->s6_addr[0] == 0xff) return IPV6_ADDR_MULTICAST;
    if ((a->s6_addr[0] == 0xfe) && ((a->s6_addr[1] & 0xc0) == 0x80))
        return IPV6_ADDR_UNICAST | IPV6_ADDR_LINKLOCAL;
    if (!a->s6_addr32[0] && !a->s6_addr32[1] && !a->s6_addr32[2]) {
        if (!a->s6_addr32[3]) return IPV6_ADDR_ANY;
        if (a->s6_addr32[3] == htonl(1))
            return IPV6_ADDR_UNICAST | IPV6_ADDR_LOOPBACK;
        return IPV6_ADDR_UNICAST | IPV6_ADDR_COMPATv4;
    }
    if (!a->s6_addr32[0] && !a->s6_addr32[1] && a->s6_addr32[2] == htonl(0xffff))
        return IPV6_ADDR_UNICAST | IPV6_ADDR_MAPPED;
    return IPV6_ADDR_UNICAST;
}
static bool ipv6_prefix_equal(const struct in6_addr *a, const struct in6_addr *b,
                              unsigned prefixlen)
{
    unsigned whole = prefixlen / 8, bits = prefixlen & 7;

    assert(prefixlen <= 128);
    if (whole && memcmp(a->s6_addr, b->s6_addr, whole)) return false;
    if (bits && ((a->s6_addr[whole] ^ b->s6_addr[whole]) >> (8 - bits))) return false;
    return true;
}
/* The kernel's: the prefix's first address, every bit past it cleared. */
static void ipv6_addr_prefix(struct in6_addr *pfx, const struct in6_addr *addr, int plen)
{
    unsigned whole = plen / 8, bits = plen & 7;

    assert(plen >= 0 && plen <= 128);
    memset(pfx, 0, sizeof(*pfx));
    memcpy(pfx->s6_addr, addr->s6_addr, whole);
    if (bits)
        pfx->s6_addr[whole] = addr->s6_addr[whole] & (0xff00 >> bits);
}
#define BITS_PER_LONG 64
#define be32_to_cpu(x) ntohl(x)
/* The kernel's: the 1-based position of the most significant bit set. */
static int fls(unsigned int x) { return x ? 32 - __builtin_clz(x) : 0; }
struct ipv6hdr { u8 prefix[8]; struct in6_addr saddr, daddr; };
#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*(a)))
#define U8_MAX 0xffU
#define U16_MAX 0xffffU
#define __ffs(x) ((unsigned long)__builtin_ctzl(x))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_store_release(p, v) (*(p) = (v))
static void set_bit(unsigned int bit, unsigned long *p) { *p |= 1UL << bit; }
#define NETEVENT_XFRM_POLICY_UPDATE 190
#define GFP_KERNEL 0
#define GFP_ATOMIC 1
#define HZ 100
#define time_before(a, b) ((long)((a) - (b)) < 0)
/* A warn that fires is a bug the kernel would only log; here it fails the run,
 * which is what an invariant stated with WARN_ON_ONCE deserves from a test.
 * Still yields its value: production code branches on some of them. */
#define WARN_ON_ONCE(x) ({ int warned_ = !!(x); assert(!warned_); warned_; })
/* Nothing is printed, but the arguments are still consumed, exactly as the
 * kernel's own no_printk() consumes them: a message whose only use of a local
 * is the message itself must not turn that local into an unused variable
 * here, because production builds with the real printk and never sees it. No
 * format attribute, so a kernel-only specifier is not diagnosed either. */
static inline void no_print(const char *fmt, ...) { (void)fmt; }
#define pr_info(...) no_print(__VA_ARGS__)
/* The error paths keep the cheaper form: their messages name devices and bit
 * positions through kernel helpers this harness has no use for otherwise, and
 * none of them is a variable's only reader. */
#define pr_err(...) ((void)0)
#define pr_err_ratelimited(...) ((void)0)
#define pr_warn_ratelimited(...) ((void)0)
#define __init
#define __exit
#define CDX_DEBUG_FLOWTABLE
#define FLOW_ACTION_HW_STATS_DELAYED 1
#define IP_CT_DIR_ORIGINAL 0
#define IP_CT_DIR_REPLY 1
#define IPS_NAT_MASK 0x30
#define IPS_SRC_NAT 0x10
#define IPS_SRC_NAT_DONE 0x80
#define IPS_DST_NAT 0x20
#define IPS_DST_NAT_DONE 0x100
#define IS_ENABLED(x) 1
#define TCA_CSUM_UPDATE_FLAG_IPV4HDR 1
#define TCA_CSUM_UPDATE_FLAG_TCP 8
#define TCA_CSUM_UPDATE_FLAG_UDP 16
/* Named through rather than skipped over: a sit device's configuration is an
 * iphdr and the tunnel hop is checked against its TTL and TOS, so those fields
 * have to be here -- at the offsets the NAT edits already assume, which is why
 * the leading twelve bytes are spelled out rather than replaced. */
struct iphdr { u8 vhl, tos; __be16 tot_len, id, frag_off; u8 ttl, protocol;
               __be16 check; __be32 saddr, daddr; };
#define IPS_ASSURED 4
#define TCPHDR_FIN 1
#define TCPHDR_RST 4
#define TCP_CONNTRACK_ESTABLISHED 3
#define NUD_PERMANENT 128
#define NUD_NOARP 64
#define NUD_FAILED 32
#define NUD_PROBE 16
#define NUD_DELAY 8
#define NUD_STALE 4
#define NUD_REACHABLE 2
#define NUD_INCOMPLETE 1
#define NETEVENT_NEIGH_UPDATE 1
#define NETEVENT_IPV4_ROUTE_UPDATE 7
#define NETEVENT_IPV6_ROUTE_UPDATE 8
enum { FIB_EVENT_ENTRY_REPLACE, FIB_EVENT_ENTRY_APPEND, FIB_EVENT_ENTRY_ADD,
       FIB_EVENT_ENTRY_DEL, FIB_EVENT_RULE_ADD, FIB_EVENT_RULE_DEL, FIB_EVENT_NH_ADD, FIB_EVENT_NH_DEL };
enum { NETDEV_GOING_DOWN, NETDEV_UNREGISTER, NETDEV_CHANGEMTU, NETDEV_CHANGEADDR,
       NETDEV_CHANGEUPPER, NETDEV_CHANGENAME, NETDEV_REGISTER, NETDEV_CHANGE,
       NETDEV_UP, NETDEV_DOWN, NETDEV_CHANGEINFODATA };
enum { NEXTHOP_EVENT_DEL, NEXTHOP_EVENT_REPLACE, NEXTHOP_EVENT_RES_TABLE_PRE_REPLACE,
       NEXTHOP_EVENT_BUCKET_REPLACE, NEXTHOP_EVENT_HW_STATS_REPORT_DELTA };
struct fib_notifier_info { int family; };
/* What IPv4's nexthop sync hands the chain (call_fib_nh_notifiers()): the
 * nexthop with its flags, and through it the route entry it is built into, of
 * which only the count of its nexthops is modelled; and, for a nexthop taken
 * again, whether lookups passed it over until then (patch 140). */
#define RTNH_F_DEAD 1
#define RTNH_F_LINKDOWN 16
struct fib_info { int fib_nhs; };
struct fib_nh { struct fib_info *nh_parent; unsigned char fib_nh_flags; };
struct fib_nh_notifier_info { struct fib_notifier_info info; struct fib_nh *fib_nh; bool revived; };
struct netevent_ipv4_route { struct net *net; __be32 dst; u8 prefixlen; };
struct netevent_ipv6_route { struct net *net; struct in6_addr dst; u8 prefixlen; };
static __be32 inet_make_mask(unsigned plen) { assert(plen <= 32); return htonl(plen ? ~0U << (32 - plen) : 0); }
#define NOTIFY_DONE 0
#define cmpxchg(p, old, new) ({ typeof(*(p)) v = *(p); if (v == (old)) *(p) = (new); v; })
struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD(n) struct list_head n = { &n, &n }
#define LIST_HEAD_INIT(n) { &(n), &(n) }
#define list_entry(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define list_first_entry(h, t, m) list_entry((h)->next, t, m)
#define list_first_entry_or_null(h, t, m) ((h)->next != (h) ? list_first_entry(h, t, m) : NULL)
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
/* Only ever handed a const pointer here, which the kernel's keeps const. */
#define container_of_const(p, t, m) ((const t *)((const char *)(p) - offsetof(t, m)))
/* Every node a list or hash walk visits with ft_watch_lock held, and with it
 * or the backend transaction held: what a dependency notifier costs under the
 * lock every softirq notifier spins on, and what an event costs in all, the
 * worker's share included (A469). The walks below count through
 * watch_visit(), defined once the transaction's lock is. */
static bool ft_watch_lock;
static unsigned long watch_visits, locked_visits;
static void watch_visit(void);
#define list_for_each_entry(p, h, m) \
    for (p = list_entry((h)->next, typeof(*p), m); &p->m != (h) && (watch_visit(), 1); \
         p = list_entry(p->m.next, typeof(*p), m))
#define list_for_each_entry_safe(p, n, h, m) \
    for (p = list_entry((h)->next, typeof(*p), m), n = list_entry(p->m.next, typeof(*p), m); \
         &p->m != (h) && (watch_visit(), 1); p = n, n = list_entry(n->m.next, typeof(*n), m))
static void list_add_tail(struct list_head *e, struct list_head *h)
{ e->next = h; e->prev = h->prev; h->prev->next = e; h->prev = e; }
static void list_del(struct list_head *e) { e->prev->next = e->next; e->next->prev = e->prev; }
static void list_init(struct list_head *h) { h->next = h->prev = h; }
#define INIT_LIST_HEAD(h) list_init(h)
static bool list_empty(const struct list_head *h) { return h->next == h; }
static void list_del_init(struct list_head *e) { list_del(e); list_init(e); }
static void list_move_tail(struct list_head *e, struct list_head *h) { list_del(e); list_add_tail(e, h); }
static void list_move(struct list_head *e, struct list_head *h)
{ list_del(e); e->next = h->next; e->prev = h; h->next->prev = e; h->next = e; }
static void list_splice_init(struct list_head *from, struct list_head *to)
{
    if (list_empty(from)) return;
    from->next->prev = to; from->prev->next = to->next; to->next->prev = from->prev;
    to->next = from->next; list_init(from);
}
struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
struct seq_file { int unused; };
#define HASH_SIZE(t) ARRAY_SIZE(t)
#define hlist_entry list_entry
#define hlist_for_each_entry(p, h, m) \
    for (struct hlist_node *node_ = (h)->first; \
         node_ && ((p) = list_entry(node_, typeof(*(p)), m), watch_visit(), 1); node_ = node_->next)
#define DEFINE_HASHTABLE(n, bits) struct hlist_head n[1 << (bits)]
static unsigned long hash_ptr(const void *p, unsigned bits)
{ return ((uintptr_t)p * UINT64_C(0x61c8864680b583eb)) >> (64 - bits); }
#define hash_slot(t, k) (((uint64_t)(k) * UINT64_C(0x61c8864680b583eb)) >> (64 - __builtin_ctz(ARRAY_SIZE(t))))
static void hlist_add(struct hlist_head *h, struct hlist_node *n)
{ n->next = h->first; if (n->next) n->next->pprev = &n->next; h->first = n; n->pprev = &h->first; }
static void hash_del(struct hlist_node *n)
{ assert(n->pprev); *n->pprev = n->next; if (n->next) n->next->pprev = n->pprev; n->next = NULL; n->pprev = NULL; }
static bool hlist_unhashed(const struct hlist_node *n) { return !n->pprev; }
#define hash_add(t, n, k) hlist_add(&(t)[hash_slot(t, k)], n)
#define hash_for_each_possible(t, p, m, k) \
    for (struct hlist_node *node_ = (t)[hash_slot(t, k)].first; \
         node_ && ((p) = list_entry(node_, typeof(*(p)), m), watch_visit(), 1); node_ = node_->next)
/* Every entry of every bucket. */
#define hash_for_each(t, b, p, m) \
    for ((b) = 0; (b) < ARRAY_SIZE(t); (b)++) \
        for (struct hlist_node *node_ = (t)[b].first; \
             node_ && ((p) = list_entry(node_, typeof(*(p)), m), watch_visit(), 1); node_ = node_->next)
/* Every entry of every bucket, with the next node read before the body runs,
 * so the body may free the entry. */
#define hash_for_each_safe(t, b, n, p, m) \
    for ((b) = 0; (b) < ARRAY_SIZE(t); (b)++) \
        for (struct hlist_node *node_ = (t)[b].first; \
             node_ && ((n) = node_->next, (p) = list_entry(node_, typeof(*(p)), m), 1); node_ = (n))
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define PTR_ERR(p) ((int)(intptr_t)(p))
#define ERR_PTR(e) ((void *)(intptr_t)(e))
#define lockdep_assert_held(p) assert(*(p))
enum tc_setup_type { TC_SETUP_FT, TC_SETUP_CLSFLOWER };
enum { FLOW_CLS_REPLACE, FLOW_CLS_DESTROY, FLOW_CLS_STATS };
enum { FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS, FLOW_BLOCK_BIND, FLOW_BLOCK_UNBIND };
struct Qdisc { int unused; };
struct flow_block { struct list_head cb_list; };
struct flow_block_offload {
    struct flow_block *block;
    struct net *net;
    int binder_type, command;
    struct list_head *driver_block_list, cb_list;
};
struct flow_block_cb {
    struct list_head list, driver_list;
    int (*cb)(enum tc_setup_type, void *, void *);
    void *ident, *cb_priv;
    void (*release)(void *);
    /* Which route installed it. Netfilter unwinds only the indirect ones on
     * flow_indr_dev_unregister(); a direct callback stays its property until
     * somebody unbinds, which is what the adapter's own drain is for. */
    bool indirect;
    /* Netfilter's own list of every indirect callback, kept apart from the
     * table's block list: flow_indr_block_cb_alloc() links it here and only
     * flow_indr_block_cb_remove() or the unregister's cleanup unlinks it. */
    struct list_head indr_list;
};
static struct list_head flow_block_indr_list = { &flow_block_indr_list, &flow_block_indr_list };
struct net { int id; };
static struct net init_net;
/* One bridge VLAN membership, as `bridge vlan add dev D vid N [untagged]`
 * records it: on the master it carries the PVID, on a port it carries the
 * egress mode br_vlan_fill_forward_path_mode() reads. */
#define BR_MAX_VLANS 4
struct br_vlan_entry { u16 vid, flags; };
struct bridge_vlan_info { u16 vid, flags; };
#define BRIDGE_VLAN_INFO_PVID (1 << 1)
#define BRIDGE_VLAN_INFO_UNTAGGED (1 << 2)

/* real_dev is what makes a device a VLAN here, exactly as vlan_dev_priv's
 * presence does in the kernel; a physical port leaves it NULL. A bridge is
 * not a VLAN however its lower list is filled in, which is what lets the
 * bridge below carry a decoy first lower device.
 *
 * type separates a ppp device from every other one, as ARPHRD_PPP does in the
 * kernel. A ppp device has no real_dev on purpose: ppp_generic registers no
 * netdev adjacency, so there is nothing for a lower-device walk to find, which
 * is the whole reason the session hop has to be handed in from outside. */
#define ARPHRD_ETHER 1
#define ARPHRD_PPP 512
/* The two IP-in-IP tunnel devices the adapter recognises. A sit device carries
 * an IPv4 outer header around an IPv6 packet and an ip6tnl device in ipip6
 * mode an IPv6 one around an IPv4 packet. */
#define ARPHRD_TUNNEL6 769
#define ARPHRD_SIT 776
/* And a WireGuard device, which has no link layer at all and is told apart by
 * that and its link kind (cdx_ft_wg_dev(), compiled from the backend's
 * header). Only the kind is modelled of a device's link ops. */
#define ARPHRD_NONE 0xFFFE
struct rtnl_link_ops { const char *kind; };
/* addr_len and priv exist for those two alone. Both are NOARP but both have
 * header ops, so arp_constructor() and ndisc_constructor() copy dev_addr --
 * the tunnel's local endpoint, four bytes or sixteen -- into every neighbour
 * they build, and that is what Netfilter then writes into the Ethernet
 * destination of a flow leaving by one. priv is what netdev_priv() hands back,
 * which is where the adapter reads the tunnel's configuration from. */
/* The one hop of the forward-path walk the adapter asks itself: a ppp unit's,
 * for the session it runs now. Only what that hop fills in. */
enum net_device_path_type { DEV_PATH_ETHERNET, DEV_PATH_VLAN, DEV_PATH_BRIDGE,
                            DEV_PATH_PPPOE };
struct net_device_path {
    enum net_device_path_type type;
    const struct net_device *dev;
    struct { u16 id; __be16 proto; u8 h_dest[6]; } encap;
};
struct net_device_path_ctx { const struct net_device *dev; u8 daddr[6]; };
/* The whole walk, as a translated direction's admission asks it for the
 * physical port (dev_fill_forward_path(), defined with the devices). */
struct net_device_path_stack { int num_paths; struct net_device_path path[5]; };
struct net_device_ops {
    int (*ndo_fill_forward_path)(struct net_device_path_ctx *ctx, struct net_device_path *path);
};
/* The MTU unsigned, as the kernel's is; the IPv6 one as inet6_dev keeps it. */
/* rx_handler: what an upper device registers to see every frame the device
 * receives first (netdev_rx_handler_register()) -- a bridge's on its port, an
 * ipvlan's or a macvlan's on the device below it. */
struct net_device { int ifindex, refs; unsigned int mtu; int ip6_mtu; u8 dev_addr[6]; struct net *net;
                    bool carrier_lost, down; void *rx_handler;
                    unsigned short type; unsigned char addr_len; void *priv;
                    const struct net_device_ops *netdev_ops;
                    const struct rtnl_link_ops *rtnl_link_ops;
                    struct net_device *real_dev; u16 vlan_id; __be16 vlan_proto;
                    bool bridge, vlan_filtering, stp_blocked, mst; struct net_device *master;
                    u16 br_proto, pvid; struct br_vlan_entry br_vlans[BR_MAX_VLANS];
                    unsigned br_nvlans; u16 vid_blocked;
                    /* What its netdev hooks hold: the type of the op a case
                     * registers at ingress, whether it sits after a
                     * flowtable's hook there, and whether one is at egress. */
                    u8 nf_ingress_op; bool nf_ingress_late, nf_egress_op; };
#define netdev_priv(d) ((d)->priv)
/* A device's IPv6 MTU starts as the device's own, as addrconf sets it; a case
 * that writes the sysctl sets ip6_mtu. Only the egress side is read: what a
 * direction may be handed is bounded by the ingress port, never by this. */
struct inet6_dev { struct { int mtu6; } cnf; };
static struct inet6_dev inet6_view;
static struct inet6_dev *__in6_dev_get(const struct net_device *d)
{ inet6_view.cnf.mtu6 = d->ip6_mtu ? d->ip6_mtu : (int)d->mtu; return &inet6_view; }
#define rcu_read_lock() do { } while (0)
#define rcu_read_unlock() do { } while (0)
/* Devices are told apart by pointer here, never by name; the production
 * traces that print one only have to compile and consume their argument. */
static const char *netdev_name(const struct net_device *d) { (void)d; return "dev"; }
/* Only the parameters the hop is cross-checked against. Named as the kernel
 * names them, because the adapter reads them through those names. */
struct ip_tunnel_parm { struct iphdr iph; };
struct ip_tunnel { struct ip_tunnel_parm parms; };
#define IP6_TNL_F_USE_ORIG_TCLASS 0x8
struct __ip6_tnl_parm { struct in6_addr laddr, raddr; u8 hop_limit, proto; u32 flags; };
struct ip6_tnl { struct __ip6_tnl_parm parms; };
static bool ipv6_addr_equal(const struct in6_addr *a, const struct in6_addr *b)
{ return !memcmp(a, b, sizeof(*a)); }
static bool ipv6_addr_is_multicast(const struct in6_addr *a)
{ return a->s6_addr[0] == 0xff; }
static bool is_vlan_dev(const struct net_device *d) { return d->real_dev && !d->bridge; }
static bool netif_is_bridge_master(const struct net_device *d) { return d->bridge; }
static bool netif_is_bridge_port(const struct net_device *d) { return d->master && d->master->bridge; }
static struct net_device *netdev_master_upper_dev_get(struct net_device *d) { return d->master; }
static struct net_device *netdev_master_upper_dev_get_rcu(struct net_device *d) { return d->master; }
/* The upper walk ft_bridge_port() searches from a physical port: over every
 * device the fixtures build with (all_devices, defined with them), an upper
 * being any device whose real_dev chain reaches the port. Each is visited
 * twice, as the kernel's walk calls back again on backtracking through it. */
struct netdev_nested_priv { unsigned char flags; void *data; };
static int netdev_walk_all_upper_dev_rcu(struct net_device *dev,
                                         int (*fn)(struct net_device *upper,
                                                   struct netdev_nested_priv *priv),
                                         struct netdev_nested_priv *priv);
/* A port forwards unless a case blocks it, and MST is off unless a case turns
 * it on: the state every other case's bridge is in. */
#define BR_STATE_DISABLED 0
#define BR_STATE_LISTENING 1
#define BR_STATE_LEARNING 2
#define BR_STATE_FORWARDING 3
#define BR_STATE_BLOCKING 4
/* The bridge's own answer, which it derives from the port's STP state and,
 * with VLAN filtering, the port's and its own entry's state for that VLAN.
 * Modelled as the port's state and one VLAN a case can block on it. */
static bool br_port_forwarding(const struct net_device *d, u16 vid)
{
    assert(netif_is_bridge_port(d));
    return !d->stp_blocked && !(d->vid_blocked && d->vid_blocked == vid);
}
static bool br_mst_enabled(const struct net_device *d) { assert(d->bridge); return d->mst; }
/* The bridge queries the adapter mirrors br_vlan_fill_forward_path_pvid() and
 * br_vlan_fill_forward_path_mode() through. br_vlan_get_proto() reports host
 * order, and br_vlan_get_pvid() succeeds even with no PVID configured -- the
 * resulting zero then fails the membership lookup, exactly as in the kernel. */
static bool br_vlan_enabled(const struct net_device *d)
{ assert(d->bridge); return d->vlan_filtering; }
static int br_vlan_get_proto(const struct net_device *d, u16 *proto)
{ assert(d->bridge); *proto = d->br_proto; return 0; }
static int br_vlan_get_pvid(const struct net_device *d, u16 *pvid)
{ assert(d->bridge); *pvid = d->pvid; return 0; }
static int br_vlan_get_info(const struct net_device *d, u16 vid, struct bridge_vlan_info *info)
{
    unsigned i;

    for (i = 0; i < d->br_nvlans; i++)
        if (d->br_vlans[i].vid == vid) {
            info->vid = vid;
            info->flags = d->br_vlans[i].flags;
            return 0;
        }
    return -ENOENT;
}
/* Faithful to the kernel's own vlan_dev_real_dev(), which descends through
 * every stacked VLAN at once and returns the bottom device -- not the
 * immediate parent. Modelling it as the parent would make a QinQ stack look
 * one tag deep to the tests and exactly one tag deep on hardware. */
static struct net_device *vlan_dev_real_dev(const struct net_device *d)
{
    struct net_device *ret = d->real_dev;

    while (is_vlan_dev(ret)) ret = ret->real_dev;
    return ret;
}
static u16 vlan_dev_vlan_id(const struct net_device *d) { return d->vlan_id; }
static __be16 vlan_dev_vlan_proto(const struct net_device *d) { return d->vlan_proto; }
/* The immediate lower neighbour, which for a VLAN device is its parent and
 * nothing else. The kernel's list holds direct neighbours only, so a single
 * pointer models it exactly. */
#define netdev_for_each_lower_dev(dev, lower, iter)                       \
    for ((iter) = (struct list_head *)(dev), (lower) = (dev)->real_dev;   \
         (lower) && (iter); (iter) = NULL)
#define netif_carrier_ok(d) (!(d)->carrier_lost)
#define netif_running(d) (!(d)->down)
#define fallthrough __attribute__((fallthrough))
#define dev_net(d) ((d)->net ? (d)->net : &init_net)
struct netdev_notifier_info { struct net_device *dev; };
#define netdev_notifier_info_to_dev(p) (((struct netdev_notifier_info *)(p))->dev)
/* What NETDEV_CHANGEUPPER carries, leading with the common info as the
 * kernel's does. */
struct netdev_notifier_changeupper_info {
    struct netdev_notifier_info info;
    struct net_device *upper_dev;
    bool master;
    bool linking;
    void *upper_info;
};
/* The switchdev chains the bridge reports FDB and VLAN-membership changes on.
 * Both notifier info structs lead with the common one, which is what makes
 * switchdev_notifier_info_to_dev() work on either. */
enum switchdev_notifier_type {
    SWITCHDEV_FDB_ADD_TO_DEVICE = 1, SWITCHDEV_FDB_DEL_TO_DEVICE,
    SWITCHDEV_PORT_OBJ_ADD, SWITCHDEV_PORT_OBJ_DEL, SWITCHDEV_PORT_ATTR_SET,
};
enum switchdev_obj_id { SWITCHDEV_OBJ_ID_PORT_VLAN = 1, SWITCHDEV_OBJ_ID_PORT_MDB,
                        SWITCHDEV_OBJ_ID_HOST_MDB };
struct switchdev_notifier_info { struct net_device *dev; void *extack; const void *ctx; };
struct switchdev_notifier_fdb_info {
    struct switchdev_notifier_info info; /* must be first */
    const unsigned char *addr;
    u16 vid;
};
enum switchdev_attr_id {
    SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING = 1, SWITCHDEV_ATTR_ID_BRIDGE_VLAN_PROTOCOL,
    SWITCHDEV_ATTR_ID_BRIDGE_AGEING_TIME,
    SWITCHDEV_ATTR_ID_PORT_MROUTER, SWITCHDEV_ATTR_ID_BRIDGE_MC_DISABLED,
    SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS, SWITCHDEV_ATTR_ID_PORT_STP_STATE,
    SWITCHDEV_ATTR_ID_PORT_MST_STATE, SWITCHDEV_ATTR_ID_BRIDGE_MST,
    SWITCHDEV_ATTR_ID_VLAN_MSTI, SWITCHDEV_ATTR_ID_PORT_VLAN_STATE,
    SWITCHDEV_ATTR_ID_BRIDGE_MROUTER,
};
struct switchdev_obj { enum switchdev_obj_id id; };
struct switchdev_mst_state { u16 msti; u8 state; };
struct switchdev_vlan_state { u16 vid; u8 state; };
struct switchdev_attr {
    enum switchdev_attr_id id;
    union { u8 stp_state; struct switchdev_mst_state mst_state;
            struct switchdev_vlan_state vlan_state; bool mst; } u;
};
struct switchdev_notifier_port_obj_info {
    struct switchdev_notifier_info info; /* must be first */
    const struct switchdev_obj *obj;
    bool handled;
};
struct switchdev_notifier_port_attr_info {
    struct switchdev_notifier_info info; /* must be first */
    const struct switchdev_attr *attr;
    bool handled;
};
/* The multicast learner, which this harness does not compile: it has its own
 * file, because its state and stubs have nothing to do with a flow's. What
 * matters here is only that ft_swdev_event() routes an MDB object away from
 * the VLAN dependency logic and does not fall through into it, so the stub
 * records the call and claims nothing. */
static unsigned mc_objects;
static bool ft_mc_swdev_obj(unsigned long event,
                            struct switchdev_notifier_port_obj_info *obj)
{
    (void)event; (void)obj;
    mc_objects++;
    return false;
}
static void ft_mc_exit(void) { }
static unsigned mc_devices_gone, mc_rechecks;
static void ft_mc_device_gone(struct net_device *dev, bool unregistering)
{
    (void)dev;
    (void)unregistering;
    mc_devices_gone++;
}
static void ft_mc_kick_all(void) { mc_rechecks++; }
static unsigned mc_bridge_changes, mc_ports_moved;
static struct net_device *mc_port_left;
static void ft_mc_bridge_changed(struct net_device *dev) { (void)dev; mc_bridge_changes++; }
static void ft_mc_port_moved(struct net_device *dev, struct net_device *left)
{
    (void)dev;
    mc_ports_moved++;
    mc_port_left = left;
}
/* The routed learner has its own file and its own harness
 * (mroute_learner.c); here the chains' calls into it only count. The two
 * multicast families the FIB chain carries are ipmr's and ip6mr's, and this
 * adapter hands both of them straight over. */
#define RTNL_FAMILY_IPMR 128
#define RTNL_FAMILY_IP6MR 129
static unsigned mroute_events, mroute_kicks, mroute_devices_gone;
static unsigned long ft_mr_resync_pending;
static bool ft_mr_ready;
static int ft_mr_work;
/* The count of x_tables table changes, which the learner starts from: the
 * tables as they stand at load are no change to follow. */
static unsigned int ft_mr_xt_seen, xt_changes = 7;
static unsigned int nf_xt_seq(const struct net *net)
{
    assert(net == &init_net);
    return xt_changes;
}
static int ft_mr_fib_event(unsigned long event, struct fib_notifier_info *info)
{
    (void)event; (void)info;
    mroute_events++;
    return NOTIFY_DONE;
}
static void ft_mr_kick(void) { mroute_kicks++; }
/* XFRM policy changes the routed learner was kicked for. */
static atomic64_t ft_mr_xfrm_changes;
static void ft_mr_device_gone(struct net_device *dev)
{
    (void)dev;
    mroute_devices_gone++;
}
static void ft_mr_exit(void) { ft_mr_ready = false; ft_mr_resync_pending = 0; }
/* The bridged unicast learner has its own file (ask_flowtable_l2.c); here the
 * chains' calls into it only count. */
static unsigned l2_devices_changed, l2_fdb_events, l2_retire_alls;
static int ft_l2_init(void) { return 0; }
static void ft_l2_exit(void) { }
static void ft_l2_fdb_event(unsigned long event, const u8 *addr, u16 vid,
                            const struct net_device *port)
{
    (void)event; (void)addr; (void)vid; (void)port;
    l2_fdb_events++;
}
static void ft_l2_dev_changed(const struct net_device *dev) { (void)dev; l2_devices_changed++; }
static unsigned l2_refusal_resets;
static void ft_l2_refusals_reset(void) { l2_refusal_resets++; }
/* The tc sample (ask_flowtable_tc.c): what a case says a device runs in
 * software, found by pointer or by index as the adapter asks for it. Known
 * and empty unless a case says otherwise. */
struct tc_dev { const struct net_device *dev; int ifindex; u8 soft; };
static struct tc_dev tc_sample[6];
static unsigned tc_samples, tc_kicks, tc_exits;
static bool tc_unknown;
/* A sample as the adapter holds one, by pointer: the one published -- the
 * case's, above -- or one a case keeps aside, as the worker keeps the answer
 * a pass let go of to hand the walk it asks for (ft_tc_loosened()). */
struct ft_tc_sample { const struct tc_dev *dev; unsigned n; };
static const struct ft_tc_sample *ft_tc_now(void)
{
    static struct ft_tc_sample now;

    now = (struct ft_tc_sample){ tc_sample, tc_samples };
    return tc_unknown ? NULL : &now;
}
static u8 ft_tc_sample_bits(const struct ft_tc_sample *s, const struct net_device *dev, int ifindex)
{
    for (unsigned i = 0; s && (dev || ifindex) && i < s->n; i++)
        if (dev ? s->dev[i].dev == dev : s->dev[i].ifindex == ifindex)
            return s->dev[i].soft;
    return 0;
}
/* The devices whose answer the published one let go of something of, as the
 * worker's own iterator names them (flowtable_tc_sample.c runs that one). */
static const struct net_device *ft_tc_let_go(const struct ft_tc_sample *was,
                                             const struct ft_tc_sample *now, unsigned int *i)
{
    while (was && *i < was->n) {
        const struct tc_dev *d = &was->dev[(*i)++];

        if (d->soft & ~ft_tc_sample_bits(now, d->dev, 0))
            return d->dev;
    }
    return NULL;
}
/* What a case has happen elsewhere the next time admission asks whether a
 * sample is known, or kicks for one: once each. */
static void (*tc_known_hook)(void), (*tc_kick_hook)(void);
static void run_once(void (**hook)(void))
{
    void (*run)(void) = *hook;

    *hook = NULL;
    if (run)
        run();
}
static bool ft_tc_known(void) { run_once(&tc_known_hook); return !tc_unknown; }
static bool ft_tc_any(void) { return !tc_unknown && tc_samples; }
static u8 ft_tc_dev_bits(const struct net_device *dev)
{
    for (unsigned i = 0; dev && i < tc_samples; i++)
        if (tc_sample[i].dev == dev)
            return tc_sample[i].soft;
    return 0;
}
static u8 ft_tc_index_bits(int ifindex)
{
    for (unsigned i = 0; ifindex && i < tc_samples; i++)
        if (tc_sample[i].ifindex == ifindex)
            return tc_sample[i].soft;
    return 0;
}
static void ft_tc_kick(void) { tc_kicks++; run_once(&tc_kick_hook); }
static void ft_tc_exit(void) { tc_exits++; }
static bool ft_l2_retire_batch(void) { l2_retire_alls++; return false; }
/* Three buckets of bridged pairs' rows after the flows': two rows, none and
 * one, which the /proc walk has to hand off to, step through and resume
 * inside (ft_l2_row()). */
static struct list_head l2_rows[3];
static const unsigned int l2_row_bucket[3] = { 0, 0, 2 };
static unsigned int ft_l2_row_buckets(void) { return 3; }
static struct list_head *ft_l2_row(unsigned int bucket, unsigned int *skip)
{
    for (unsigned int i = 0; i < ARRAY_SIZE(l2_rows); i++) {
        if (l2_row_bucket[i] != bucket)
            continue;
        if (*skip) {
            (*skip)--;
            continue;
        }
        return &l2_rows[i];
    }
    return NULL;
}
static struct list_head *ft_l2_row_next(struct list_head *row)
{
    unsigned int i = row - l2_rows;

    assert(i < ARRAY_SIZE(l2_rows));
    return i + 1 < ARRAY_SIZE(l2_rows) && l2_row_bucket[i + 1] == l2_row_bucket[i] ?
           &l2_rows[i + 1] : NULL;
}
static unsigned l2_egress_drains;
/* The Wi-Fi VAP registration lives in its own file and has its own harness
 * (wifi_admission.c); here the notifier's calls into it only count. */
static unsigned wifi_reconsiders, wifi_address_changes, wifi_devices_gone;
static void ft_wifi_reconsider(struct net_device *dev) { (void)dev; wifi_reconsiders++; }
static void ft_wifi_address_changed(struct net_device *dev) { (void)dev; wifi_address_changes++; }
static void ft_wifi_device_gone(struct net_device *dev) { (void)dev; wifi_devices_gone++; }
static void ft_wifi_exit(void) { }
/* The WireGuard egress registration (ask_flowtable_wg.c) likewise: the same
 * worker machinery as the Wi-Fi one, and the same calls from the notifier,
 * counted. */
static unsigned wg_reconsiders, wg_devices_gone;
static void ft_wg_reconsider(struct net_device *dev) { (void)dev; wg_reconsiders++; }
static void ft_wg_device_gone(struct net_device *dev) { (void)dev; wg_devices_gone++; }
static void ft_wg_exit(void) { }
/* The outer headers' worker (ask_flowtable_outer.c): cdx's seal may ask for
 * it once WireGuard devices can register, and it is stopped with the tc
 * sample's, on either exit path, every failure past that point included. */
static unsigned outer_exits;
static bool netdev_registered, outer_judging;
static void ft_outer_init(void) { assert(netdev_registered && !outer_judging); outer_judging = true; }
static void ft_outer_exit(void) { assert(tc_exits > outer_exits); outer_exits++; outer_judging = false; }
#define switchdev_notifier_info_to_dev(p) (((struct switchdev_notifier_info *)(p))->dev)
struct dst_ops { unsigned family; };
/* Only the field the adapter reads off a transform: what leaves the port is
 * the outer packet, addressed to the SA's remote endpoint. */
typedef union { __be32 a4; u32 a6[4]; } xfrm_address_t;
struct xfrm_state { struct { xfrm_address_t daddr; } id; struct { u16 family; } props; };
struct dst_entry {
    struct dst_ops *ops;
    struct net_device *dev;
    struct xfrm_state *xfrm;
    /* The route under a transform. A bundle with none is a broken bundle,
     * which the walk must refuse rather than read past. */
    struct dst_entry *xfrm_child;
    void *lwtstate;
    int error;
    u32 cookie;
    bool valid;
    /* RTAX_MTU's lock bit, the one metric lock the adapter reads. */
    bool mtu_locked;
    /* What dst_mtu() answers, the device's own when zero; and the
     * references a translated admission's route lookups hand out, which it
     * gives back before it returns. */
    unsigned mtu;
    int refs;
};
#define RTAX_MTU 2
static bool dst_metric_locked(const struct dst_entry *d, int metric)
{ return metric == RTAX_MTU && d->mtu_locked; }
struct rtable { struct dst_entry dst; unsigned rt_type, rt_gw_family; __be32 rt_gw4; };
/* Only the fields the decoder reads; rt6i_dst is what an RTF_CACHE route
 * names as its own next hop. */
struct rt6_info { struct dst_entry dst; unsigned rt6i_flags;
    struct in6_addr rt6i_gateway; struct { struct in6_addr addr; } rt6i_dst; };
#define RTN_UNICAST 1
#define RTF_GATEWAY 0x0002
#define RTF_REJECT 0x0200
#define RTF_ANYCAST 0x00100000
#define RTF_CACHE 0x01000000
#define RTF_LOCAL 0x80000000
#define dst_xfrm(d) ((d)->xfrm)
#define xfrm_dst_child(d) ((d)->xfrm_child)
#define dst_rtable(d) ((struct rtable *)(d))
#define dst_rt6_info(d) ((struct rt6_info *)(d))
/* IPv4 ignores the cookie; IPv6 pins the destination to one FIB generation
 * and a mismatch must reject it, which is the whole reason the adapter has
 * to be handed the cookie its route was selected under. */
static struct dst_entry *dst_check(struct dst_entry *d, u32 cookie)
{ return d->valid && d->cookie == cookie ? d : NULL; }
static __be32 rt_nexthop(const struct rtable *r, __be32 address)
{ return r->rt_gw_family == AF_INET ? r->rt_gw4 : address; }
static const struct in6_addr *rt6_nexthop(const struct rt6_info *r,
                                          const struct in6_addr *address)
{
    if (r->rt6i_flags & RTF_GATEWAY) return &r->rt6i_gateway;
    if (r->rt6i_flags & RTF_CACHE) return &r->rt6i_dst.addr;
    return address;
}
/* A translated direction's routes, which its admission looks up itself as the
 * translator routes its own packets: an output route from the translated
 * source, any source allowed. A case says what each family's lookup finds,
 * NULL being unreachable; the last flow asked is kept, and every reference
 * handed out is counted on its route. */
#define FLOWI_FLAG_ANYSRC 0x01
struct flowi4 { __be32 saddr, daddr; u8 flowi4_proto; unsigned flowi4_flags; __be16 fl4_sport, fl4_dport; };
struct flowi6 { struct in6_addr saddr, daddr; u8 flowi6_proto; __be16 fl6_sport, fl6_dport; };
static struct rtable *xlat_route4;
static struct rt6_info *xlat_route6;
static struct rt6_info xlat_unreachable6 = { .dst = { .error = -ENETUNREACH } };
static struct flowi4 xlat_last_fl4;
static struct flowi6 xlat_last_fl6;
static struct rtable *__ip_route_output_key(struct net *net, struct flowi4 *fl4)
{
    assert(net == &init_net && (fl4->flowi4_flags & FLOWI_FLAG_ANYSRC));
    xlat_last_fl4 = *fl4;
    if (!xlat_route4) return ERR_PTR(-ENETUNREACH);
    xlat_route4->dst.refs++;
    return xlat_route4;
}
static struct dst_entry *ip6_route_output(struct net *net, const void *sk, struct flowi6 *fl6)
{
    struct rt6_info *rt = xlat_route6 ? xlat_route6 : &xlat_unreachable6;

    assert(net == &init_net && !sk);
    xlat_last_fl6 = *fl6;
    rt->dst.refs++;
    return &rt->dst;
}
static void dst_release(struct dst_entry *d) { assert(d->refs > 0); d->refs--; }
static u32 rt6_get_cookie(const struct rt6_info *r) { return r->dst.cookie; }
static unsigned dst_mtu(const struct dst_entry *d) { return d->mtu ? d->mtu : (unsigned)d->dev->mtu; }
/* The kernel's forwarding-path walk over the fixtures' devices: a device's own
 * hook where it has one (a ppp unit's), down a VLAN device to its lower, and
 * through a bridge by the one FDB entry a case teaches it; a device that is
 * none of those ends the walk as its Ethernet device. */
static const u8 *xlat_fdb_mac;
static struct net_device *xlat_fdb_port;
static int dev_fill_forward_path(const struct net_device *dev, const u8 *daddr,
                                 struct net_device_path_stack *stack)
{
    struct net_device_path_ctx ctx = { .dev = dev };

    memcpy(ctx.daddr, daddr, sizeof(ctx.daddr));
    stack->num_paths = 0;
    while (ctx.dev) {
        struct net_device_path *path;

        assert(stack->num_paths < (int)ARRAY_SIZE(stack->path));
        path = &stack->path[stack->num_paths++];
        memset(path, 0, sizeof(*path));
        path->dev = ctx.dev;
        if (ctx.dev->netdev_ops && ctx.dev->netdev_ops->ndo_fill_forward_path) {
            int rc = ctx.dev->netdev_ops->ndo_fill_forward_path(&ctx, path);

            if (rc)
                return rc;
        } else if (is_vlan_dev(ctx.dev)) {
            path->type = DEV_PATH_VLAN;
            ctx.dev = ctx.dev->real_dev;
        } else if (netif_is_bridge_master(ctx.dev)) {
            path->type = DEV_PATH_BRIDGE;
            if (!xlat_fdb_port || memcmp(ctx.daddr, xlat_fdb_mac, ETH_ALEN))
                return -1;
            ctx.dev = xlat_fdb_port;
        } else {
            path->type = DEV_PATH_ETHERNET;
            return 0;
        }
    }
    return 0;
}
struct neigh_table { unsigned key_len; int family; };
static struct neigh_table arp_tbl = { .key_len = 4, .family = AF_INET },
                          nd_tbl = { .key_len = 16, .family = AF_INET6 };
struct neighbour {
    struct neigh_table *tbl;
    struct net_device *dev;
    unsigned refs, nud_state;
    union nf_inet_addr primary_key;
    bool dead, lock;
    u8 ha[6];
};
struct notifier_block { int unused; };
static struct neighbour neighbour, gateway, alternate_gateway;
static void read_lock_bh(bool *lock) { assert(!*lock); *lock = true; }
static void read_unlock_bh(bool *lock) { assert(*lock); *lock = false; }
#define spin_lock read_lock_bh
#define spin_unlock read_unlock_bh
#define spin_lock_bh read_lock_bh
#define spin_unlock_bh read_unlock_bh
/* flow_block is embedded, not referenced: the direct route recovers its owner
 * with container_of on bo->block, so a harness that kept them apart would let
 * a wrong offset through. */
struct nf_flowtable { struct { int nelems; } rhashtable; struct flow_block flow_block;
    bool use_neigh, use_hw_handles, flow_block_lock; };
struct nf_conntrack_tuple {
    struct { union nf_inet_addr u3; union { __be16 all; } u; u16 l3num; } src;
    struct { union nf_inet_addr u3; union { __be16 all; } u; } dst;
};
struct nf_conn_nat { int masq_index; };
struct nf_conn { struct net *net; unsigned zone[2], mark, status, protonum, tcp_state;
    struct { struct nf_conntrack_tuple tuple; } tuplehash[2]; struct nf_conn_nat *nat; };
#define nfct_nat(c) ((c)->nat)
#define nf_ct_protonum(c) ((c)->protonum)
#define nf_ct_l3num(c) ((c)->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.l3num)
static bool nf_conntrack_tcp_established(const struct nf_conn *c)
{ return c->tcp_state == TCP_CONNTRACK_ESTABLISHED && (c->status & IPS_ASSURED); }
#define nf_ct_net(c) ((c)->net)
#define nf_ct_zone(c) ((c)->zone)
#define nf_ct_zone_id(z, dir) ((z)[dir])
#define net_eq(a, b) ((a) == (b))
static bool is_valid_ether_addr(const u8 *a)
{ return !(a[0] & 1) && memcmp(a, (u8[6]){0}, 6); }
static bool is_zero_ether_addr(const u8 *a) { return !memcmp(a, (u8[6]){0}, 6); }
#define ether_addr_equal(a, b) (!memcmp(a, b, 6))
#define ether_addr_copy(a, b) memcpy(a, b, 6)
#define ipv4_is_multicast(a) ((ntohl(a) & 0xf0000000) == 0xe0000000)
#define ipv4_is_zeronet(a) ((ntohl(a) & 0xff000000) == 0)
#define ipv4_is_loopback(a) ((ntohl(a) & 0xff000000) == 0x7f000000)
#define ipv4_is_lbcast(a) ((a) == htonl(0xffffffff))
enum { FLOW_DISSECTOR_KEY_META, FLOW_DISSECTOR_KEY_CONTROL, FLOW_DISSECTOR_KEY_BASIC,
       FLOW_DISSECTOR_KEY_IPV4_ADDRS, FLOW_DISSECTOR_KEY_IPV6_ADDRS,
       FLOW_DISSECTOR_KEY_PORTS, FLOW_DISSECTOR_KEY_TCP,
       FLOW_DISSECTOR_KEY_VLAN, FLOW_DISSECTOR_KEY_CVLAN };
struct flow_dissector { unsigned long long used_keys; };
/* Spelled out rather than a literal: adding a dissector key shifts every bit
 * above it, and a stale literal would quietly describe a different key set. */
#define FT_KEYS(addrs) (BIT_ULL(FLOW_DISSECTOR_KEY_META) | BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) | \
                        BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) | BIT_ULL(addrs) | \
                        BIT_ULL(FLOW_DISSECTOR_KEY_PORTS))
#define FT_KEYS4 FT_KEYS(FLOW_DISSECTOR_KEY_IPV4_ADDRS)
#define FT_KEYS6 FT_KEYS(FLOW_DISSECTOR_KEY_IPV6_ADDRS)
struct meta { int ingress_ifindex; u16 ingress_iftype; u8 l2_miss; };
struct control { u16 thoff, addr_type; u32 flags; };
struct basic { __be16 n_proto; u8 ip_proto, padding; };
struct ipv4_addrs { __be32 src, dst; };
struct ipv6_addrs { struct in6_addr src, dst; };
struct ports { __be16 src, dst; };
struct tcp { __be16 flags; };
/* Same field names and widths as flow_dissector_key_vlan, which is what the
 * decoder's exact-mask rules are written against. */
struct vlan { u16 vlan_id:12, vlan_dei:1, vlan_priority:3; __be16 vlan_tpid, vlan_eth_type; };
#define MATCH(t) struct flow_match_##t { struct t *key, *mask; }
MATCH(meta); MATCH(control); MATCH(basic); MATCH(ipv4_addrs); MATCH(ipv6_addrs);
MATCH(ports); MATCH(tcp); MATCH(vlan);
enum { FLOW_ACTION_MANGLE, FLOW_ACTION_REDIRECT, FLOW_ACTION_CSUM,
       FLOW_ACTION_VLAN_PUSH, FLOW_ACTION_VLAN_POP, FLOW_ACTION_PPPOE_PUSH };
enum flow_action_mangle_base { FLOW_ACT_MANGLE_HDR_TYPE_IP4, FLOW_ACT_MANGLE_HDR_TYPE_IP6,
       FLOW_ACT_MANGLE_HDR_TYPE_UDP, FLOW_ACT_MANGLE_HDR_TYPE_TCP, FLOW_ACT_MANGLE_HDR_TYPE_ETH };
struct flow_action_entry {
    unsigned id, csum_flags;
    struct { unsigned htype, offset; u32 mask, val; } mangle;
    struct { u16 vid; __be16 proto; u8 prio; } vlan;
    /* Everything FLOW_ACTION_PPPOE_PUSH carries. There is no pop counterpart
     * and no dissector key, which is why an ingress session is invisible in a
     * rule and has to be proven by the devices alone. */
    struct { u16 sid; } pppoe;
    struct net_device *dev;
};
/* NF_FLOW_RULE_ACTION_MAX, which is what Netfilter allocates and refuses to
 * exceed. The deepest list it can actually produce is four Ethernet rewrites,
 * two tags popped and two pushed, an IPv6 translation at five actions per edit
 * for both edits, and the redirect: nineteen. */
struct flow_action { unsigned num_entries; struct flow_action_entry entries[24]; };
struct flow_rule {
    struct { struct flow_dissector *dissector; } match;
    struct flow_action action;
    struct flow_match_meta meta;
    struct flow_match_control control;
    struct flow_match_basic basic;
    struct flow_match_ipv4_addrs ipv4_addrs;
    struct flow_match_ipv6_addrs ipv6_addrs;
    struct flow_match_ports ports;
    struct flow_match_tcp tcp;
    struct flow_match_vlan vlan, cvlan;
};
#define GETMATCH(t) static void flow_rule_match_##t(struct flow_rule *r, struct flow_match_##t *m) { *m = r->t; }
GETMATCH(meta) GETMATCH(control) GETMATCH(basic) GETMATCH(ipv4_addrs)
GETMATCH(ipv6_addrs) GETMATCH(ports) GETMATCH(tcp) GETMATCH(vlan)
/* The second visible tag arrives in its own key with the same value type. */
static void flow_rule_match_cvlan(struct flow_rule *r, struct flow_match_vlan *m) { *m = r->cvlan; }
struct flow_stats { u64 bytes, pkts; unsigned long lastused; };
/* With what the adapter reported through it, per direction: a direction's
 * last delta reaches the conntrack this way however the direction leaves. */
struct nf_flow_offload_handle { unsigned refs; bool invalid; u64 packets[2], bytes[2]; unsigned reports;
                                 unsigned long used, carried; unsigned used_reports; };
static struct nf_flow_offload_handle handle;
/* Every validity question is counted: a walk of the table for retired
 * generations asks one per entry, so a case can say no walk happened. */
static unsigned handle_validity_checks;
static bool nf_flow_offload_handle_valid(const struct nf_flow_offload_handle *h)
{ handle_validity_checks++; return h && !h->invalid; }
/* NULL as the kernel's take it: invalidate and put ignore a missing handle,
 * and get, a bare reference increment there, must never be handed one. */
static bool nf_flow_offload_handle_invalidate(struct nf_flow_offload_handle *h)
{ if (!h) return false; bool old = h->invalid; h->invalid = true; return !old; }
/* The handle the adapter last took policy invalidation over for. */
static const struct nf_flow_offload_handle *watched_handle;
static void nf_flow_offload_handle_watch(struct nf_flow_offload_handle *h)
{ assert(h && !h->invalid); watched_handle = h; }
static void nf_flow_offload_handle_get(struct nf_flow_offload_handle *h)
{ assert(h && h->refs); h->refs++; }
static void nf_flow_offload_handle_put(struct nf_flow_offload_handle *h)
{ if (!h) return; assert(h->refs > 1); h->refs--; }
/* Only while the adapter still holds the handle: the conntrack is the
 * handle's to keep, not the adapter's. With when the hardware last carried
 * the direction, which the conntrack's tracker judges a stream by. */
static void nf_flow_offload_handle_account(struct nf_flow_offload_handle *h, unsigned dir,
                                           u64 packets, u64 bytes, unsigned long lastused)
{
    assert(h->refs > 1 && dir < 2);
    h->packets[dir] += packets;
    h->bytes[dir] += bytes;
    h->reports++;
    h->carried = lastused;
}
/* When the adapter's own pass says the flow was last used. */
static void nf_flow_offload_handle_used(struct nf_flow_offload_handle *h, unsigned long lastused)
{ assert(h->refs > 1); h->used = lastused; h->used_reports++; }
/* Same shape as patch 140's, and filled the same way: nf_session belongs to
 * nf_dst and nf_session_reverse to nf_dst_reverse, so a direction's egress and
 * ingress sessions are named the way its two destinations are. A path with no
 * session reports a zero lower_ifindex rather than a null record. */
struct nf_flow_session { int lower_ifindex; u16 id; u8 h_dest[6]; };
/* Same shape as patch 143's, and paired with the two destinations the same
 * way a session is: nf_tunnel belongs to nf_dst and nf_tunnel_reverse to
 * nf_dst_reverse. A path crossing no tunnel reports a zero lower_ifindex
 * rather than a null record, so the record is always there to read. */
struct nf_flow_tunnel {
    int lower_ifindex;
    u8 family, proto, ttl, tos, flags, h_dest[6];
    __be32 flowlabel;
    union nf_inet_addr saddr, daddr, nexthop;
};
struct flow_cls_offload {
    const struct nf_conn *nf_ct;
    struct dst_entry *nf_dst, *nf_dst_reverse;
    const struct nf_flow_session *nf_session, *nf_session_reverse;
    const struct nf_flow_tunnel *nf_tunnel, *nf_tunnel_reverse;
    struct nf_flow_offload_handle *nf_handle;
    u32 nf_dst_cookie, nf_dst_reverse_cookie;
    u64 nf_xfrm_genid;
    /* The kernel fills it and the rule's meta key from one helper, so a case
     * that moves one moves the other. */
    int nf_ingress_ifindex;
    unsigned command;
    u16 nf_mtu;
    bool nf_counter;
    u8 nf_dir;
    struct { unsigned chain_index, protocol; } common;
    struct flow_rule *rule;
    unsigned long cookie;
    struct flow_stats stats;
};
static void flow_stats_update(struct flow_stats *s, u64 b, u64 p, u64 d, unsigned long t, int mode)
{ s->bytes += b; s->pkts += p; s->lastused = t; }
#include "flowtable_types.inc"
struct cdx_ft_hw { struct cdx_ft_counters stats; };
struct work_struct { int unused; };
static int ft_work, ft_retire_work, ft_settle_work, ft_dev_stats_work, ft_rearm_work;
/* The stopped-port sweep's own declarations are compiled from the adapter;
 * these let the stubs below name its work item before they appear. */
#define DECLARE_WORK(n, fn) int n
#define DEFINE_SPINLOCK(n) bool n
typedef struct { int unused; } netdevice_tracker;
DECLARE_WORK(ft_stopped_work, ft_stopped_workfn);
static void ft_stopped_workfn(struct work_struct *work);
static LIST_HEAD(ft_bindings);
static LIST_HEAD(ft_entries);
static DEFINE_HASHTABLE(ft_cookies, CDX_FT_HASH_BITS);
static DEFINE_HASHTABLE(ft_keys, CDX_FT_HASH_BITS);
static u32 ft_hash_seed;
static LIST_HEAD(ft_neigh_entries);
static DEFINE_HASHTABLE(ft_fdb_watch, CDX_FT_HASH_BITS);
static DEFINE_HASHTABLE(ft_neigh_watch, CDX_FT_HASH_BITS);
static DEFINE_HASHTABLE(ft_deps, FT_DEP_HASH_BITS);
/* The device and SA records that exist, each an allocation of its own: what
 * a case adds to the entries it counts allocations for. */
static unsigned dep_records(void)
{
    struct ft_dep *dep;
    unsigned b, n = 0;

    hash_for_each(ft_deps, b, dep, node)
        n++;
    return n;
}
static LIST_HEAD(ft_block_list);
static LIST_HEAD(ft_dev_stats);
static bool ft_dev_stats_lock;
static void drop_dev_records(void);
/* The production allocator asserts RTNL because the install runs under the
 * admission's rtnl_trylock(); this harness drives ft_replace() directly from
 * most cases, without one, so the assertion is a statement here rather than a
 * check. */
#define ASSERT_RTNL() do { } while (0)
static unsigned ft_count, ft_bound, ft_parked, ft_fail_stage, ft_init_fail_stage;
/* Module parameters in production; plain globals here so a case can set the
 * mask, drive ft_parse, and read the class back off the rule. */
static unsigned int ft_qos_mark_mask, ft_qos_default_class, ft_route_mark_mask;
static unsigned ft_neighbour_refs, ft_handle_refs;
static u64 ft_installs, ft_deletes, ft_errors, ft_validated, ft_rearms, ft_busy, ft_rejects;
static u64 ft_finals;
static u64 ft_stats_passes, ft_stats_requests;
static u64 ft_neigh_invalidations, ft_route_invalidations, ft_mtu_invalidations, ft_link_invalidations, ft_mac_invalidations, ft_fdb_invalidations, ft_stp_invalidations, ft_qos_invalidations, ft_admission_invalidations, ft_destroy_deferrals;
static u64 ft_tc_refused, ft_tc_invalidations;
static u64 ft_outer_refused, ft_outer_invalidations;
static u64 ft_rx_handler_refused;
static void atomic64_inc(u64 *v) { (*v)++; }
static void atomic64_add(u64 n, u64 *v) { *v += n; }
static u64 atomic64_inc_return(u64 *v) { return ++*v; }
static u64 atomic64_read_acquire(u64 *v) { return *v; }
static u64 ft_ipsec_genid, xfrm_genid, ft_ipsec_invalidations, ft_ipsec_policy_invalidations;
static u64 xfrm_flowtable_genid(struct net *net) { return xfrm_genid; }
static bool ft_observe, ft_stopping, ft_fatal, ft_invalid_done, ft_ready = true;
static int ft_invalid;
static unsigned long jiffies = 1000;
static unsigned allocated, live_hw, flushed, scheduled;
static bool allocation_fail, hardware_fail, invalidate_on_add, physical_ok = true, neigh_ok = true;
static int hardware_alloc_error;
static unsigned hardware_fail_nth;
static void (*add_hook)(void);
static bool change_neigh_on_add, change_neigh_on_lookup;
static bool change_policy_on_add, change_sa_on_add;
static unsigned neigh_lookups, neigh_uses;
static int neigh_send_error;
static int deletion_error;
static bool rtnl_busy, rtnl, quiesce_fail;
static bool callback_allocation_fail, invalidate_on_bind;
static unsigned private_pending, legacy_pending;
static int retry_error;
static void (*cleanup_hook)(void);
static struct { struct { bool mutex; } ctrl; } instance, *cdx_info = &instance;
static void watch_visit(void)
{
    watch_visits += ft_watch_lock;
    locked_visits += ft_watch_lock || cdx_info->ctrl.mutex;
}
static void mutex_lock(bool *m) { assert(!*m); *m = true; }
static void mutex_unlock(bool *m) { assert(*m); *m = false; }
/* Every attempt counts, won or lost: an offer answered without RTNL is one
 * that never asked. */
static unsigned rtnl_trylocks;
static bool rtnl_trylock(void)
{
    rtnl_trylocks++;
    if (rtnl_busy) return false;
    assert(!rtnl); rtnl = true; return true;
}
/* Only the stopped-port sweep waits for RTNL, and it must never do so inside
 * the backend transaction: the rule callbacks its flush waits for take that. */
static void rtnl_lock(void) { assert(!rtnl && !cdx_info->ctrl.mutex && !ft_watch_lock); rtnl = true; }
static void rtnl_unlock(void) { assert(rtnl); rtnl = false; }
static int dpa_cfg_quiesce(void) { assert(rtnl && cdx_info->ctrl.mutex); return quiesce_fail ? -EIO : 0; }
static bool transaction_busy;
/* Waiting for a transaction another thread holds would sleep behind it,
 * which is what a case setting transaction_busy says nothing may do. */
static void cdx_ft_begin(void)
{ assert(!ft_watch_lock && !transaction_busy); mutex_lock(&cdx_info->ctrl.mutex); }
static void cdx_ft_end(void) { assert(!ft_watch_lock); mutex_unlock(&cdx_info->ctrl.mutex); }
/* The transaction without waiting for it. A case holding it on another
 * thread's behalf sets transaction_busy; every try is counted, won or lost. */
static unsigned transaction_tries;
static bool cdx_ft_trybegin(void)
{
    transaction_tries++;
    if (transaction_busy || cdx_info->ctrl.mutex) return false;
    cdx_ft_begin();
    return true;
}
static void cdx_ft_assert_held(void) { assert(cdx_info->ctrl.mutex); }
static bool *block_write_lock;
static void down_write(bool *lock)
{ assert(!cdx_info->ctrl.mutex && !*lock && !block_write_lock); *lock = true; block_write_lock = lock; }
static void up_write(bool *lock)
{ assert(!cdx_info->ctrl.mutex && *lock && block_write_lock == lock); *lock = false; block_write_lock = NULL; }
/* The firmware's statistics pool, at its real depth: four timestamped records,
 * each a receive and a transmit half. Indices are what the header
 * manipulations carry, and index zero is never a valid one -- STATS_WITH_TS is
 * always set on a timestamped record -- which is what lets zero mean "no
 * record" everywhere one is passed on. */
#define STATS_WITH_TS 0x80
#define STATS_TIMESTAMPED_SLOTS 4
/* And a plain pool behind it, a few records deep, indexed from where the
 * timestamped records end -- in its own units, so the first plain index is
 * twelve and none of them carries the flag. */
#define STATS_PLAIN_SLOTS 8
#define STATS_PLAIN_BASE 12
struct cdx_ft_stats_slot { unsigned index; enum cdx_ft_stats_kind kind; u8 rx_index, tx_index;
                           struct cdx_ft_stats rx, tx;
                           int published_ifindex; unsigned published_rx_overhead, published_tx_overhead; };
static struct cdx_ft_stats_slot stats_pool[STATS_TIMESTAMPED_SLOTS + STATS_PLAIN_SLOTS];
static bool stats_taken[STATS_TIMESTAMPED_SLOTS + STATS_PLAIN_SLOTS];
static unsigned stats_allocations, stats_frees, stats_publications;
static int stats_alloc_fail;
static int cdx_ft_stats_alloc(enum cdx_ft_stats_kind kind, struct cdx_ft_stats_slot **slot)
{
    unsigned first = kind == CDX_FT_STATS_TIMESTAMPED ? 0 : STATS_TIMESTAMPED_SLOTS;
    unsigned end = kind == CDX_FT_STATS_TIMESTAMPED ? STATS_TIMESTAMPED_SLOTS
                                                    : STATS_TIMESTAMPED_SLOTS + STATS_PLAIN_SLOTS;

    assert(cdx_info->ctrl.mutex);
    *slot = NULL;
    if (stats_alloc_fail) return stats_alloc_fail;
    for (unsigned i = first; i < end; i++) {
        unsigned n = i - first;

        if (stats_taken[i]) continue;
        stats_taken[i] = true;
        stats_pool[i] = (struct cdx_ft_stats_slot){ .index = i, .kind = kind };
        if (kind == CDX_FT_STATS_TIMESTAMPED) {
            stats_pool[i].rx_index = (u8)((n * 2) | STATS_WITH_TS);
            stats_pool[i].tx_index = (u8)((n * 2 + 1) | STATS_WITH_TS);
        } else {
            stats_pool[i].rx_index = (u8)(STATS_PLAIN_BASE + n * 2);
            stats_pool[i].tx_index = (u8)(STATS_PLAIN_BASE + n * 2 + 1);
        }
        stats_allocations++;
        *slot = &stats_pool[i];
        return 0;
    }
    return -ENOSPC;
}
static void cdx_ft_stats_free(struct cdx_ft_stats_slot **slot)
{
    assert(cdx_info->ctrl.mutex);
    if (!*slot) return;
    assert(stats_taken[(*slot)->index]);
    stats_taken[(*slot)->index] = false;
    stats_frees++;
    *slot = NULL;
}
/* Publication is the backend's; here it is recorded on the slot so a case can
 * say which device a record reaches and in what units. */
static void cdx_ft_stats_publish(struct cdx_ft_stats_slot *slot, int ifindex,
                                 unsigned rx_overhead, unsigned tx_overhead)
{
    assert(cdx_info->ctrl.mutex && slot && stats_taken[slot->index] && ifindex);
    slot->published_ifindex = ifindex;
    slot->published_rx_overhead = rx_overhead;
    slot->published_tx_overhead = tx_overhead;
    stats_publications++;
}
/* Withdrawal takes no transaction -- the notifier calls it -- and tolerates a
 * record that never had a slot. */
static void cdx_ft_stats_unpublish(struct cdx_ft_stats_slot *slot)
{
    if (!slot) return;
    assert(stats_taken[slot->index]);
    slot->published_ifindex = 0;
}
static unsigned plain_in_use(void)
{
    unsigned n = 0;
    for (unsigned i = STATS_TIMESTAMPED_SLOTS; i < STATS_TIMESTAMPED_SLOTS + STATS_PLAIN_SLOTS; i++)
        n += stats_taken[i];
    return n;
}
static void cdx_ft_stats_read(const struct cdx_ft_stats_slot *slot,
                              struct cdx_ft_stats *rx, struct cdx_ft_stats *tx)
{
    assert(cdx_info->ctrl.mutex);
    if (rx) *rx = (struct cdx_ft_stats){};
    if (tx) *tx = (struct cdx_ft_stats){};
    if (!slot) return;
    if (rx) *rx = slot->rx;
    if (tx) *tx = slot->tx;
}
static unsigned stats_in_use(void)
{
    unsigned n = 0;
    for (unsigned i = 0; i < STATS_TIMESTAMPED_SLOTS; i++) n += stats_taken[i];
    return n;
}
static int cdx_ft_admission_begin(void) { return rtnl_trylock() ? 0 : -EAGAIN; }
static void cdx_ft_admission_end(void) { rtnl_unlock(); }
static bool cdx_ft_failed(void) { return ft_fatal; }
static bool cdx_ft_observing(void) { return ft_observe; }
/* Unlinks whose barrier is owed to the next settle: retired, so pending like
 * any other retirement until a barrier proves them. */
static unsigned owed;
static unsigned cdx_ft_pending(void) { return private_pending + legacy_pending + owed; }
/* The barrier a retry issues, and whether it completes. A completed one proves
 * every deletion before it, the backend's own and those CDX parked for itself,
 * so both pending counts go with it. A failed one leaves both, and reports
 * failure only for the backend's own, as the backend does. */
static unsigned recoveries;
static bool barrier_fails;
/* The latch's ports found stopped and idle behind a barrier: they stay so
 * until the restart, which clears the latch. */
static bool latch_stopped;
static int cdx_ft_recover(void)
{
    assert(cdx_info->ctrl.mutex);
    recoveries++;
    if (ft_fatal) {
        if (!rtnl_trylock()) return -EAGAIN;
        int rc = dpa_cfg_quiesce(); rtnl_unlock();
        if (rc) return -EAGAIN;
        latch_stopped = true;
    }
    if (!barrier_fails)
        private_pending = legacy_pending = owed = 0;
    return barrier_fails && (private_pending || owed) ? -EAGAIN : retry_error;
}
/* Whether every unlink is proven out of the hardware's reach: no latch whose
 * key may still be linked with the ports running, and nothing retired or
 * parked once the barrier it issues for them has run. */
static unsigned proofs;
static int cdx_ft_proven(void)
{
    assert(cdx_info->ctrl.mutex);
    proofs++;
    if (ft_fatal && !latch_stopped) return -EAGAIN;
    if (cdx_ft_pending() && !barrier_fails)
        private_pending = legacy_pending = owed = 0;
    return cdx_ft_pending() ? -EAGAIN : 0;
}
/* The parked rearm's retry is counted apart from the invalidation worker's,
 * so a case can say which of the two was asked to come back. */
static unsigned rearm_retries;
/* Which of the adapter's own work items are queued and not yet cancelled.
 * Cases mostly run a work function by hand instead of from the queue, so this
 * only means something across a stretch a case clears it for -- a load that
 * fails, which must leave nothing queued against text about to go. */
static bool work_queued_invalidate, work_queued_retire, work_queued_rearm, work_queued_dev_stats,
            work_queued_settle;
/* A rearm asked for at once, as CDX's restart does, rather than retried. */
static unsigned rearm_kicks;
static void delayed_work_queued(int *work, unsigned long delay)
{
    if (work == &ft_rearm_work && !delay) { rearm_kicks++; work_queued_rearm = true; return; }
    if (work == &ft_rearm_work) { assert(delay == HZ); rearm_retries++; work_queued_rearm = true; return; }
    assert(work == &ft_work);
    scheduled++;
    work_queued_invalidate = true;
}
static unsigned neigh_scheduled, dev_stats_scheduled, stopped_scheduled, follow_scheduled,
                settle_scheduled;
static int ft_ipsec_retire, ft_ipsec_follow, ft_ipsec_stats;
/* Every work item of the adapter's goes on cdx's control queue: unbound, so
 * never kept on the CPU that queued it, where the softirq load of the traffic
 * the retirement retires could starve it of everything but a sliver of that
 * CPU with the transaction held (A402), and at high priority, not at nice 0
 * behind every other task there (A504). */
static int cdx_ctl_wq_stub;
#define cdx_ctl_wq (&cdx_ctl_wq_stub)
static void work_queued(int *work);
static bool queue_work(int *wq, int *work)
{
    assert(wq == cdx_ctl_wq);
    work_queued(work);
    return true;
}
/* The counter pass, queued stats_ms ahead. */
static int ft_stats_work;
static unsigned stats_queued;
static unsigned long stats_delay;
static bool queue_delayed_work(int *wq, int *work, unsigned long delay)
{
    assert(wq == cdx_ctl_wq);
    if (work != &ft_stats_work) {
        delayed_work_queued(work, delay);
        return true;
    }
    stats_queued++;
    stats_delay = delay;
    return true;
}
#define msecs_to_jiffies(m) ((unsigned long)(m) * HZ / 1000)
static void ft_stats_kick(void);
/* The translated sessions' worker, which an offer queues and which requeues
 * itself after an offer that has to wait; the cases run it by hand. Declared
 * here for the stubs; the adapter's own declaration repeats it. */
#define DECLARE_DELAYED_WORK(n, fn) int n
static int ft_xlat_work;
static unsigned xlat_work_kicks;
static unsigned long xlat_work_delay;
static bool mod_delayed_work(int *wq, int *work, unsigned long delay)
{
    assert(wq == cdx_ctl_wq && work == &ft_xlat_work);
    xlat_work_kicks++;
    xlat_work_delay = delay;
    return true;
}
/* A batched job's turn to the others, with the transaction let go: what a
 * case has them do meanwhile, once. */
static unsigned let_waiters;
static void (*waiter)(void);
static void cdx_ft_let_waiters(void)
{
    void (*turn)(void) = waiter;

    assert(!cdx_info->ctrl.mutex);
    let_waiters++;
    waiter = NULL;
    if (turn)
        turn();
}
static void work_queued(int *work)
{
    if (work == &ft_mr_work) { mroute_kicks++; return; }
    if (work == &ft_stopped_work) { stopped_scheduled++; return; }
    if (work == &ft_ipsec_follow) { follow_scheduled++; return; }
    /* Asked for only with an unlink left owed under the transaction. */
    if (work == &ft_settle_work) {
        assert(cdx_info->ctrl.mutex && owed);
        settle_scheduled++; work_queued_settle = true; return;
    }
    assert(work == &ft_retire_work || work == &ft_dev_stats_work);
    if (work == &ft_dev_stats_work) { dev_stats_scheduled++; work_queued_dev_stats = true; }
    else { neigh_scheduled++; work_queued_retire = true; }
}
/* Which devices native cleanup was asked for, in order, and how many of those
 * calls ran under RTNL -- the stopped-port sweep's are all expected to. */
static struct net_device *swept[8];
static unsigned nswept, swept_under_rtnl;
static void nf_flow_table_cleanup(struct net_device *dev)
{
    assert(!cdx_info->ctrl.mutex);
    flushed++;
    if (nswept < ARRAY_SIZE(swept)) swept[nswept] = dev;
    nswept++;
    if (rtnl) swept_under_rtnl++;
    if (cleanup_hook) cleanup_hook();
}
static void dev_hold(struct net_device *d) { d->refs++; }
static void dev_put(struct net_device *d) { assert(d->refs > 0); d->refs--; }
static void netdev_hold(struct net_device *d, netdevice_tracker *t, int gfp)
{ (void)t; assert(gfp == GFP_ATOMIC); d->refs++; }
static void netdev_put(struct net_device *d, netdevice_tracker *t)
{ (void)t; assert(d->refs > 0); d->refs--; }
static unsigned grace_periods;
/* The stopped-port sweep's grace period starts under RTNL, after whichever
 * change raised its event before making it. */
static void synchronize_net(void) { assert(rtnl); grace_periods++; }
/* What for_each_netdev() walks: set by the case that needs a namespace's
 * whole device list, empty otherwise. */
static struct net_device **netdev_registry;
static unsigned netdev_registry_len;
#define for_each_netdev(n, d)                                                  \
    for (unsigned i_ = (assert((n) == &init_net), 0);                          \
         i_ < netdev_registry_len && ((d) = netdev_registry[i_], 1); i_++)
/* The IPsec side of the adapter, which the netdev notifier and the module's
 * own init and exit reach. Stubbed rather than compiled: attaching xfrmdev_ops
 * and resolving an SA pull in xfrm and the SA backend, neither of which this
 * harness simulates, and none of the behaviour under test here depends on
 * them. What must still hold is that the lifecycle calls them at all, so the
 * counters below let a case say so. */
static unsigned ipsec_attached, ipsec_detached, ipsec_detached_all;
static void ft_ipsec_attach(struct net_device *d) { ipsec_attached++; }
static void ft_ipsec_detach(struct net_device *d) { ipsec_detached++; }
static void ft_ipsec_detach_all(void) { ipsec_detached_all++; }
/* The count of what SEC refused, which the module takes at load to count
 * from and once more at unload, both inside the transaction. The fold itself
 * is compiled in ipsec_adapter.c. */
static unsigned sec_refusal_folds;
static void ft_sec_refusals_fold(void) { assert(cdx_info->ctrl.mutex); sec_refusal_folds++; }
static bool swdev_obj_registered, indirect_registered;
/* An SA rebuild an egress change asked for and that has not happened yet, on
 * this port; the follow pass clears it if `ipsec_rebuild_succeeds'. The watch
 * itself is compiled in ipsec_adapter.c. */
static struct net_device *ipsec_rebuild_pending_on;
static bool ipsec_rebuild_succeeds = true;
static bool ft_ipsec_rebuild_pending(const struct net_device *dev)
{ return dev && ipsec_rebuild_pending_on == dev; }
/* An SA deletion still on its way to the hardware, which the retire work,
 * compiled in ipsec_adapter.c, finishes inside the transaction; so it is
 * asked inside one. */
static bool ipsec_retiring;
static bool ft_ipsec_retire_pending(void)
{ assert(cdx_info->ctrl.mutex); return ipsec_retiring; }
/* Work items run where they are flushed, which is what flushing proves. The
 * adapter's own two run only if queued, as the workqueue's would; one that
 * requeues itself while it runs is pending again afterwards, which is what a
 * caller that has to see it finish asks. */
static void ft_retire_workfn(struct work_struct *work);
static void ft_settle_workfn(struct work_struct *work);
static void ft_invalidate_work(struct work_struct *work);
static unsigned stopped_flushes, follow_flushes, ipsec_retire_flushes, retire_flushes;
static bool retire_requeued_meanwhile;
static bool work_pending(int *work)
{
    assert(work == &ft_retire_work);
    return work_queued_retire;
}
static void flush_work(int *work)
{
    if (work == &ft_retire_work) {
        retire_flushes++;
        if (work_queued_retire) {
            work_queued_retire = false;
            ft_retire_workfn(NULL);
        }
        /* Retirements queued again as fast as each run finishes. */
        if (retire_requeued_meanwhile) work_queued_retire = true;
        return;
    }
    if (work == &ft_settle_work) {
        if (work_queued_settle) {
            work_queued_settle = false;
            ft_settle_workfn(NULL);
        }
        return;
    }
    if (work == &ft_stopped_work) {
        /* Only once nothing can queue it again; and on unload, while the
         * rule callbacks the sweep's native cleanup flushes are still
         * registered. A failed load's unwind sets ft_stopping as well, but
         * flushes only once ft_ready is clear and every bind is drained, so
         * the cleanup reaches none of them. Flushing runs whatever is still
         * queued. */
        assert(!swdev_obj_registered);
        assert(ft_ready ? indirect_registered : ft_block_list.next == &ft_block_list);
        stopped_flushes++;
        ft_stopped_workfn(NULL);
        return;
    }
    if (work == &ft_ipsec_follow) {
        assert(!cdx_info->ctrl.mutex);
        follow_flushes++;
        if (ipsec_rebuild_succeeds) ipsec_rebuild_pending_on = NULL;
        return;
    }
    assert(work == &ft_ipsec_retire);
    ipsec_retire_flushes++;
}
/* What retired SAs left for a re-add of them, dropped only once the
 * retirements that record it are drained. The records themselves are
 * compiled in ipsec_adapter.c. */
static unsigned ipsec_forgotten;
static void ft_ipsec_forget_all(void)
{
    assert(ipsec_retire_flushes > ipsec_forgotten);
    ipsec_forgotten++;
}
/* Set by a case to model a rearm landing while the egress drain waits for
 * the invalidation pass: the latch clears, and the done flag with it. */
static bool rearm_in_flush;
static void flush_delayed_work(int *work)
{
    assert(work == &ft_work);
    ft_invalidate_work(NULL);
    if (rearm_in_flush) {
        ft_invalid = 0;
        ft_invalid_done = false;
    }
}
#define might_sleep() do { } while (0)
static void ft_ipsec_watch_flush(void) { }
/* The SA next-hop watch, which the same dependency notifiers mark. What the
 * marking then does needs an installed SA and the backend behind it, so it is
 * compiled in the IPsec harness instead; here the counters only have to show
 * that a dependency change reaches the SAs as well as the flows. */
static unsigned ipsec_marked_neigh, ipsec_marked_route, ipsec_marked_all,
		ipsec_marked_device;
static void ft_ipsec_neigh_moved(struct neighbour *n) { ipsec_marked_neigh++; }
/* The route follow is asked once a pass, with what answers for the changes the
 * pass took over; a case names a peer and reads whether that was covered. */
static union nf_inet_addr ipsec_route_peer;
static u8 ipsec_route_peer_family;
static bool ipsec_route_peer_covered;
static void ft_ipsec_routes_moved(bool (*covered)(const void *changes, u8 family,
                                                  const union nf_inet_addr *addr),
                                  const void *changes)
{
    assert(ft_watch_lock);
    ipsec_marked_route++;
    ipsec_route_peer_covered = ipsec_route_peer_family &&
                               covered(changes, ipsec_route_peer_family, &ipsec_route_peer);
}
static void ft_ipsec_all_moved(void) { ipsec_marked_all++; }
static void ft_ipsec_device_moved(const struct net_device *d) { ipsec_marked_device++; }
/* Policy resolution for both ends of a direction, which needs xfrm. A case
 * sets what the answer should be; refusing must reject the direction rather
 * than install it, because an entry installed past a policy that says encrypt
 * forwards in the clear. */
static bool ipsec_ok = true;
static u16 ipsec_sa, ipsec_in_sa;
/* Whether any xfrm policy or blocking default is configured. With none, every
 * lookup the real resolver makes returns the plain route -- no SA, no denial --
 * so a case that wants either has to configure a policy first. That is also
 * what sends a table's packets past the software fast path, and so what stops
 * Linux offering its flows again. */
#define LOOPBACK_IFINDEX 1
static bool tunnel_policy_allowed = true;
struct flowi {
    union {
        struct { struct in6_addr saddr, daddr; u8 flowi6_proto; int flowi6_iif, flowi6_oif;
                 __be16 fl6_sport, fl6_dport; } ip6;
        struct { __be32 saddr, daddr; u8 flowi4_proto; int flowi4_iif, flowi4_oif;
                 __be16 fl4_sport, fl4_dport; } ip4;
    } u;
    u8 flowi_proto;
};
/* A policy as the walk reads one, and a selector that names exact source and
 * destination addresses (or none), ports under their masks, and a protocol,
 * as the kernel's __xfrm4_selector_match() judges them. */
struct xfrm_selector {
    union nf_inet_addr saddr, daddr;
    __be16 sport, sport_mask, dport, dport_mask;
    u8 prefixlen_s, prefixlen_d, proto;
    int ifindex;
};
struct xfrm_policy { u16 family; struct xfrm_selector selector; struct { u32 v, m; } mark; u32 if_id; };
struct xfrm_flowtable_change { struct net *net; const struct xfrm_policy *pol; };
static bool xfrm_selector_match(const struct xfrm_selector *sel, const struct flowi *fl,
                                unsigned short family)
{
    __be16 sport = family == AF_INET ? fl->u.ip4.fl4_sport : fl->u.ip6.fl6_sport;
    __be16 dport = family == AF_INET ? fl->u.ip4.fl4_dport : fl->u.ip6.fl6_dport;

    if ((sel->proto && sel->proto != fl->flowi_proto) ||
        ((sport ^ sel->sport) & sel->sport_mask) || ((dport ^ sel->dport) & sel->dport_mask))
        return false;
    if (family == AF_INET)
        return (!sel->prefixlen_s || sel->saddr.ip == fl->u.ip4.saddr) &&
               (!sel->prefixlen_d || sel->daddr.ip == fl->u.ip4.daddr);
    return (!sel->prefixlen_s || !memcmp(&sel->saddr.in6, &fl->u.ip6.saddr, 16)) &&
           (!sel->prefixlen_d || !memcmp(&sel->daddr.in6, &fl->u.ip6.daddr, 16));
}
/* The l3mdev (VRF) masters in init_net, as cdx's notifier counts them for
 * cdx_net_l3mdev(), whichever devices they enslave; and the device a case
 * registers as one, which the adapter's notifier asks netif_is_l3_master(). */
static int l3mdev_masters;
static const struct net_device *l3mdev_master;
static bool cdx_net_l3mdev(const struct net *net)
{
    assert(net == &init_net);
    return l3mdev_masters != 0;
}
static bool netif_is_l3_master(const struct net_device *dev)
{
    return dev == l3mdev_master;
}
/* Defined with the parser, asked by the retirement worker's walk ahead of it. */
bool ft_rule_tunnel(const struct cdx_ft_rule *rule);
static struct flowi last_tunnel_policy;
static bool xfrm_flowtable_in_plain(struct net *net, const struct flowi *flow, u16 family)
{
    assert(net == &init_net && (family == AF_INET || family == AF_INET6));
    last_tunnel_policy = *flow;
    return tunnel_policy_allowed;
}
/* What the router's own output and postrouting hooks make of the outer
 * packets a tunnel inserts (ask_flowtable_outer.c, judged in
 * flowtable_outer_hooks.py): through untouched unless a case says a rule
 * could act on them. Every direction asks, a tunnel or none. */
static bool tunnel_outer_clear = true;
static struct cdx_ft_tunnel last_tunnel_outer;
static unsigned tunnel_outer_asks;
static bool tunnel_outer_installed;
static bool ft_tunnel_outer_clear(const struct cdx_ft_tunnel *tunnel, bool installed)
{
    tunnel_outer_asks++;
    last_tunnel_outer = *tunnel;
    tunnel_outer_installed = installed;
    return !tunnel->present || tunnel_outer_clear;
}
/* And what its prerouting and input hooks make of those a tunnel's strip
 * takes in (A498), the same way. */
static bool tunnel_received_clear = true;
static struct cdx_ft_tunnel last_tunnel_received;
static unsigned tunnel_received_asks;
static bool tunnel_received_installed;
static bool ft_tunnel_received_clear(const struct cdx_ft_tunnel *tunnel, bool installed)
{
    tunnel_received_asks++;
    last_tunnel_received = *tunnel;
    tunnel_received_installed = installed;
    return !tunnel->present || tunnel_received_clear;
}
/* A counter pass found packets of a direction: the tunnel's outer conntrack
 * entry is pushed out (ask_flowtable_outer.c), which for a direction with no
 * tunnel there does nothing. Counted for the tunnels present. */
static struct cdx_ft_tunnel last_tunnel_used;
static unsigned tunnel_outer_uses;
static void ft_tunnel_outer_used(const struct cdx_ft_tunnel *tunnel)
{
    if (!tunnel->present)
        return;
    tunnel_outer_uses++;
    last_tunnel_used = *tunnel;
}
static bool xfrm_policies;
static bool xfrm_flowtable_enabled(struct net *net)
{
    assert(net == &init_net);
    return !xfrm_policies;
}
static bool ft_ipsec_handle(const struct flow_cls_offload *cls, struct cdx_ft_rule *out,
                            struct net_device *egress, struct net_device *ingress)
{
    assert(xfrm_policies || (ipsec_ok && !ipsec_sa && !ipsec_in_sa));
    out->sa_handle = ipsec_sa;
    out->in_sa_handle = ipsec_in_sa;
    return ipsec_ok;
}
/* Resolves the one device a session hop names. Defined past the device
 * declarations, which the production decoder is included ahead of. Takes no
 * reference, exactly as the kernel's does under RTNL. */
static struct net_device *__dev_get_by_index(struct net *net, int ifindex);
/* The same under RCU, which the recheck reads the tunnel's devices under. */
static struct net_device *dev_get_by_index_rcu(struct net *net, int ifindex)
{
    return __dev_get_by_index(net, ifindex);
}
#define rcu_access_pointer(p) (p)
/* A device's netdev hooks as cdx reads them (ask_flowtable_mc_hook.c, which
 * mcast_bridge_filter.c runs): at ingress an nftables chain or a netfilter
 * BPF program by the op's type, a flowtable's own not counted; at egress any
 * op at all. */
enum { NF_HOOK_OP_UNDEFINED, NF_HOOK_OP_NF_TABLES, NF_HOOK_OP_BPF, NF_HOOK_OP_FLOWTABLE };
static inline bool ft_dev_nf_ingress_hooked(const struct net_device *dev)
{
    return dev->nf_ingress_op == NF_HOOK_OP_NF_TABLES || dev->nf_ingress_op == NF_HOOK_OP_BPF;
}
/* Only a chain ahead of the flowtable's hook. */
static inline bool ft_dev_nf_ingress_ahead(const struct net_device *dev)
{
    return ft_dev_nf_ingress_hooked(dev) && !dev->nf_ingress_late;
}
static inline bool ft_dev_nf_egress_hooked(const struct net_device *dev)
{
    return dev->nf_egress_op;
}
/* The core's static keys: which netdev hooks anything is registered at on
 * some device. Both, unless a case says otherwise; and how many devices'
 * hooks were read meanwhile. */
static u8 nf_hooks_live = FT_TC_NF_RX | FT_TC_NF_RX_AHEAD | FT_TC_NF_TX;
static unsigned nf_hook_reads;
static inline u8 ft_nf_hooks_live(u8 want) { nf_hook_reads++; return want & nf_hooks_live; }
/* What a direct read refused for that the sample lacked, as the sample's
 * worker is told (flowtable_tc_sample.c runs its own): the last device and
 * what it held, and how many notes. */
static const struct net_device *unseen_dev;
static u8 unseen_soft;
static unsigned unseen_notes;
static void ft_tc_unseen(const struct net_device *dev, u8 soft)
{
    unseen_dev = dev;
    unseen_soft = soft;
    unseen_notes++;
}
typedef int atomic_t;
#define ATOMIC_INIT(n) (n)
#define ATOMIC64_INIT(n) (n)
static int atomic_read(const int *v) { return *v; }
static int atomic_xchg(int *v, int n) { int old = *v; *v = n; return old; }
/* The lock-free list deletions that found the transaction held leave their
 * records on: a stack, newest first, as the kernel's. */
struct llist_node { struct llist_node *next; };
struct llist_head { struct llist_node *first; };
#define LLIST_HEAD(name) struct llist_head name = { NULL }
/* Every record put on the list, the first time or again. */
static unsigned llist_adds;
static bool llist_add(struct llist_node *node, struct llist_head *head)
{ bool empty = !head->first; node->next = head->first; head->first = node; llist_adds++; return empty; }
static struct llist_node *llist_del_all(struct llist_head *head)
{ struct llist_node *first = head->first; head->first = NULL; return first; }
static bool llist_empty(const struct llist_head *head) { return !head->first; }
static struct llist_node *llist_reverse_order(struct llist_node *head)
{
    struct llist_node *reversed = NULL;

    while (head) {
        struct llist_node *next = head->next;

        head->next = reversed;
        reversed = head;
        head = next;
    }
    return reversed;
}
#define llist_entry(p, t, m) container_of(p, t, m)
#define llist_for_each_entry_safe(pos, n, node, member)                         \
    for (pos = llist_entry((node), typeof(*pos), member);                      \
         (uintptr_t)(pos) + offsetof(typeof(*pos), member) &&                  \
         (n = llist_entry(pos->member.next, typeof(*n), member), true);        \
         pos = n)
/* A record's allocation, which may not sleep: the deletion that makes it found
 * the transaction held and is not to wait. A case can fail it. */
#define GFP_NOWAIT 2
#define __GFP_NOWARN 4
static bool nowait_fail;
static unsigned nowait_allocations;
static void *kmalloc(size_t n, int flags)
{
    assert(flags == (GFP_NOWAIT | __GFP_NOWARN));
    if (nowait_fail) return NULL;
    nowait_allocations++; allocated++;
    return malloc(n);
}
static void atomic_set(int *v, int n) { *v = n; }
static void atomic_inc(int *v) { ++*v; }
static int ft_invalid_seq, ft_done_seq;
/* A global event, as the notifiers raise one: counted while anything is
 * parked, and latched. The pass it would queue is driven by each case. */
static unsigned events_counted;
static void ft_invalidate(void)
{
    if (ft_parked) { ft_invalid_seq++; events_counted++; }
    ft_invalid = 1;
}
/* The full barrier ft_rearm() puts between clearing the latch and reading the
 * count is where a notifier on another CPU can land; a case hooks it to raise
 * an event exactly there. */
static void (*barrier_hook)(void);
static void smp_mb(void) { if (barrier_hook) { void (*hook)(void) = barrier_hook; barrier_hook = NULL; hook(); } }
#define smp_mb__after_atomic() smp_mb()
/* The egress set is wider in production (an open VAP); the asymmetry has its
 * own harness (wifi_admission.c). Here the two sets coincide, except for the
 * one device a case names a VAP. */
static struct net_device *vap_dev;
static bool cdx_ft_port_supported(struct net_device *d) { return d && physical_ok && d != vap_dev; }
static bool cdx_ft_egress_supported(struct net_device *d)
{
    return cdx_ft_port_supported(d) || (d && d == vap_dev);
}
static unsigned int ft_passive;
/* ASK-DEBUG tracing is a printk in production; nothing to observe here. */
#define ask_refuse(err) (err)
#define ask_dbg(bit, fmt, ...) do { } while (0)
#define ask_dbg_ratelimited(bit, fmt, ...) do { } while (0)
/* Both tables read key_len bytes from the front of the address union, so the
 * caller hands over the same pointer for either family. */
static struct neighbour *neigh_lookup(struct neigh_table *table, const void *dst, struct net_device *dev)
{
    neigh_lookups++;
    if (!neigh_ok) return NULL;
    assert(table == &arp_tbl || table == &nd_tbl);
    struct neighbour *all[] = {&neighbour, &gateway, &alternate_gateway};
    for (unsigned i = 0; i < ARRAY_SIZE(all); i++) {
        struct neighbour *n = all[i];
        if (n->tbl != table || memcmp(&n->primary_key, dst, table->key_len) ||
            n->dev != dev) continue;
        if (change_neigh_on_lookup && neigh_lookups == 2) n->ha[5]++;
        n->refs++;
        return n;
    }
    return NULL;
}
static void neigh_release(struct neighbour *n) { assert(n->refs); n->refs--; }
/* The kernel routes an SA's endpoint in the SA's own family and names the
 * neighbour on the SA's device; a case says which one that is, or none. */
static struct neighbour *peer_neigh;
static unsigned peer_neigh_lookups;
static struct neighbour *xfrm_dev_peer_neigh(struct xfrm_state *x)
{
    (void)x;
    peer_neigh_lookups++;
    if (peer_neigh)
        peer_neigh->refs++;
    return peer_neigh;
}
static int neigh_event_send(struct neighbour *n, void *skb)
{
    assert(n->refs && !n->lock && !ft_watch_lock && !skb);
    neigh_uses++;
    return neigh_send_error;
}
/* Fails the allocation that many from now, once: the first is 1. */
static unsigned allocation_fail_nth;
static void *kzalloc(size_t n, int flags)
{
    if (allocation_fail || (allocation_fail_nth && !--allocation_fail_nth)) return NULL;
    allocated++;
    return calloc(1, n);
}
static void *kcalloc(size_t n, size_t size, int flags) { return kzalloc(n * size, flags); }
/* NULL is nothing to free, as for the kernel's. */
static void kfree(void *p) { if (!p) return; assert(allocated); allocated--; free(p); }
static int ft_rule_callback(enum tc_setup_type t, void *data, void *priv);
static int ft_neigh_event(struct notifier_block *nb, unsigned long event, void *ptr);
typedef int (*rule_callback_t)(enum tc_setup_type, void *, void *);
static struct flow_block_cb *flow_indr_block_cb_alloc(rule_callback_t fn, void *ident,
    void *priv, void (*release)(void *), struct flow_block_offload *bo,
    struct net_device *dev, struct Qdisc *sch, void *table, void *driver,
    void (*cleanup)(struct flow_block_cb *))
{
    if (callback_allocation_fail) return ERR_PTR(-ENOMEM);
    struct flow_block_cb *cb = kzalloc(sizeof(*cb), GFP_KERNEL); assert(cb);
    cb->cb = fn; cb->ident = ident; cb->cb_priv = priv; cb->release = release;
    cb->indirect = true;
    list_add_tail(&cb->indr_list, &flow_block_indr_list);
    if (invalidate_on_bind) { assert(ft_bound); ft_invalidate(); }
    return cb;
}
static void flow_block_cb_add(struct flow_block_cb *cb, struct flow_block_offload *bo)
{ list_add_tail(&cb->list, &bo->cb_list); }
static struct flow_block_cb *flow_block_cb_lookup(struct flow_block *block,
                                                 rule_callback_t fn, void *ident)
{
    struct flow_block_cb *cb;
    /* By callback as well as identity, as the kernel does: a passively bound
     * device and a programmed one carry different callbacks. */
    list_for_each_entry(cb, &block->cb_list, list)
        if (cb->ident == ident && cb->cb == fn) return cb;
    return NULL;
}
static void flow_indr_block_cb_remove(struct flow_block_cb *cb, struct flow_block_offload *bo)
{
    /* Moving a published callback must exclude native stats walkers before
     * it reaches the temporary list; protecting only its free is too late. */
    assert(block_write_lock && *block_write_lock);
    list_del(&cb->indr_list);
    list_del(&cb->list); list_add_tail(&cb->list, &bo->cb_list);
}
/* The filter layer's answer for a finished tuple. A tc police filter is the
 * more specific statement of the same intent as the mark, so a non-zero answer
 * replaces the mark's policer nibble -- and the rule carries the result, so
 * that what the hardware is told and what /proc reports are the same thing. */
static u8 police_lookup_profile;
static unsigned police_lookups;
/* cdx's `transit` parameter, on as the test image loads it; the cases that
 * need it off turn it off themselves. */
bool cdx_ft_transit = true;
/* The offline-port detour (cdx_detour.c): down, as on a board without its
 * port, except in the cases about it. */
static bool detour_up;
bool cdx_ft_detour_ready(void) { return detour_up; }
static u8 cdx_police_lookup(const struct cdx_ft_rule *rule)
{
    /* A filter matches on the finished tuple, so this has to be asked last --
     * with the ports, the protocol and the ingress device already decided.
     * Asking earlier would match some filters against a half-built rule. */
    assert(rule && rule->in && rule->out);
    assert(rule->family == AF_INET || rule->family == AF_INET6);
    assert(rule->proto == IPPROTO_TCP || rule->proto == IPPROTO_UDP ||
           (cdx_ft_portless(rule->family, rule->proto) && !rule->sport && !rule->dport));
    assert(rule->mtu);
    police_lookups++;
    return police_lookup_profile;
}

/* The direct route's pair. Netfilter holds flow_block_lock across the whole of
 * ndo_setup_tc there, so the exclusion the indirect move asserts has to hold
 * here too -- it is just the caller who established it. This is the route
 * every bind takes once the driver has an ndo_setup_tc, which it now does. */
static struct flow_block_cb *flow_block_cb_alloc(rule_callback_t fn, void *ident,
    void *priv, void (*release)(void *))
{
    if (callback_allocation_fail) return ERR_PTR(-ENOMEM);
    struct flow_block_cb *cb = kzalloc(sizeof(*cb), GFP_KERNEL); assert(cb);
    cb->cb = fn; cb->ident = ident; cb->cb_priv = priv; cb->release = release;
    cb->indirect = false;
    if (invalidate_on_bind) { assert(ft_bound); ft_invalidate(); }
    return cb;
}
/* Netfilter's own free: runs the release and drops the callback. Mirrors a
 * kernel API, so it stays declared whether or not this build calls it. */
__attribute__((unused))
static void flow_block_cb_free(struct flow_block_cb *cb)
{
    cb->release(cb->cb_priv);
    kfree(cb);
}
static void flow_block_cb_remove(struct flow_block_cb *cb, struct flow_block_offload *bo)
{
    assert(block_write_lock && *block_write_lock);
    list_del(&cb->list); list_add_tail(&cb->list, &bo->cb_list);
}
/* The registration the direct route arrives through. CDX holds the driver's
 * single ndo_setup_tc, because it serves the hardware qdisc on the same
 * callback, so the adapter registers with CDX rather than with the driver.
 * Exactly one handler may be live at a time, and a load that fails after taking
 * it has to give it back -- otherwise the next load finds the slot occupied by
 * a module that is no longer there. */
static int registered_setup_tc;
/* What a consumer does the moment a route opens while the load is still
 * running: bind, admit, and leave work queued. Run as each registration that
 * opens one -- the indirect route, then the direct route and what follows it
 * -- returns, so a load failing at any later stage has to unwind it. */
static void (*route_open_hook)(void);
static void route_opened(void) { if (route_open_hook) route_open_hook(); }
typedef int (*cdx_ft_setup_tc_handler)(struct net_device *, enum tc_setup_type, void *);
static int cdx_register_ft_setup_tc(cdx_ft_setup_tc_handler handler)
{
    assert(handler);
    if (registered_setup_tc) return -EBUSY;
    registered_setup_tc = 1;
    route_opened();
    return 0;
}
static void cdx_unregister_ft_setup_tc(void) { registered_setup_tc = 0; }
/* The classifier CDX borrows so the software Tx path resolves a frame's class
 * with the same function that gave the flow's hardware rule one. It is claimed
 * and returned alongside the handler above, and a load that fails after taking
 * it has to give both back. */
static int registered_qos_class;
struct sk_buff;
typedef bool (*cdx_ft_qos_class_fn)(const struct sk_buff *skb, unsigned int nhoff,
                                    u8 family, bool own, u32 *class);
/* What it hands over has a harness of its own (qos_flow_class.c); here only
 * the claim and its return are exercised. */
static bool ft_qos_flow_class(const struct sk_buff *skb, unsigned int nhoff,
                              u8 family, bool own, u32 *class)
{ return false; }
static int cdx_register_ft_qos_class(cdx_ft_qos_class_fn fn, bool remarks)
{
    assert(fn);
    if (registered_qos_class) return -EBUSY;
    registered_qos_class = 1;
    route_opened();
    return 0;
}
static void cdx_unregister_ft_qos_class(void) { registered_qos_class = 0; }
/* The hooks CDX calls when a port's egress changes under its entries, claimed
 * and returned with the two above. */
static int registered_egress_changed;
struct cdx_ft_egress_ops {
    void (*changed)(struct net_device *dev);
    int (*drain)(struct net_device *dev);
    void (*restarted)(void);
};
static void ft_egress_changed(struct net_device *dev);
static int ft_egress_drain(struct net_device *dev);
static void ft_egress_restarted(void);
static struct net_device *egress_change_on_add;
/* File-scope data in the adapter, so defined here beside what it points at. */
static const struct cdx_ft_egress_ops ft_egress_ops = {
    .changed = ft_egress_changed,
    .drain = ft_egress_drain,
    .restarted = ft_egress_restarted,
};
static int cdx_register_ft_egress(const struct cdx_ft_egress_ops *ops)
{
    assert(ops == &ft_egress_ops);
    if (registered_egress_changed) return -EBUSY;
    registered_egress_changed = 1;
    return 0;
}
static void cdx_unregister_ft_egress(void) { registered_egress_changed = 0; }
/* The IPsec half of an egress change, compiled and tested in ipsec_adapter.c;
 * here only whether the flow half hands it the port. */
static struct net_device *ipsec_egress_changed;
static u64 ft_egress_changes, egress_changes_seen_by_ipsec;
static void ft_ipsec_egress_changed(const struct net_device *dev)
{ ipsec_egress_changed = (struct net_device *)dev; egress_changes_seen_by_ipsec = ft_egress_changes; }
/* The multicast halves, compiled in mcast_learner.c and mroute_refresh.c; here
 * only whether the port reaches them, after the change is counted, and whether
 * a group they cannot vouch for holds the drain. */
static struct net_device *mc_egress_changed;
static u64 egress_changes_seen_by_mc;
static int mc_drain_rc, mr_drain_rc;
static unsigned mc_drains, mr_drains;
static void ft_mc_egress_changed(const struct net_device *dev)
{ mc_egress_changed = (struct net_device *)dev; egress_changes_seen_by_mc = ft_egress_changes; }
static int ft_mc_egress_drain(const struct net_device *dev)
{ assert(!cdx_info->ctrl.mutex); mc_drains++; return mc_drain_rc; }
static int ft_mr_egress_drain(const struct net_device *dev)
{ assert(!cdx_info->ctrl.mutex); mr_drains++; return mr_drain_rc; }
static int ft_l2_egress_drain(const struct net_device *dev)
{ (void)dev; assert(!cdx_info->ctrl.mutex); l2_egress_drains++; return 0; }
/* What the encoder would write into the two PPPoE opcodes, recorded so a test
 * can require the index rather than the slot pointer: a direction that strips
 * counts into its session's receive half, one that inserts into the transmit
 * half of its own, and a session with no record leaves zero. */
static u8 observed_in_stats, observed_out_stats;
static u8 observed_in_vlan[CDX_FT_VLAN_MAX], observed_out_vlan[CDX_FT_VLAN_MAX];
static u8 observed_in_tunnel, observed_out_tunnel;
/* The bucket a -ENOSPC add names, and the keys unlinked from it: a case
 * moves bucket_frees as a deletion from that bucket would, and full_bucket
 * as a refusal by another bucket would. */
static u32 full_bucket = 7, bucket_frees;
static void cdx_ft_full_bucket(struct cdx_ft_full *full)
{
    assert(cdx_info->ctrl.mutex);
    *full = (struct cdx_ft_full){ .table = &full_bucket, .bucket = full_bucket,
                                  .frees = bucket_frees };
}
static bool cdx_ft_full_unchanged(const struct cdx_ft_full *full)
{
    return full->bucket != full_bucket || full->frees == bucket_frees;
}
static int cdx_ft_add(const struct cdx_ft_rule *r,
                      const struct cdx_ft_stats_binding *stats, struct cdx_ft_hw **hw)
{
    assert(stats);
    assert(!stats->in_session || r->in_session.present);
    assert(!stats->out_session || r->out_session.present);
    observed_in_stats = stats->in_session ? stats->in_session->rx_index : 0;
    observed_out_stats = stats->out_session ? stats->out_session->tx_index : 0;
    /* And the tunnel device's slot, which takes its halves the same way: the
     * strip counts receives and the insert transmits. */
    assert(!stats->in_tunnel || r->in_tunnel.present);
    assert(!stats->out_tunnel || r->out_tunnel.present);
    observed_in_tunnel = stats->in_tunnel ? stats->in_tunnel->rx_index : 0;
    observed_out_tunnel = stats->out_tunnel ? stats->out_tunnel->tx_index : 0;
    /* A tag's slot is named only for a tag the rule carries, and the halves
     * are the record's: receive for what is stripped, transmit for what is
     * inserted. */
    for (unsigned i = 0; i < CDX_FT_VLAN_MAX; i++) {
        assert(!stats->in_vlan[i] || i < r->in_vlans);
        assert(!stats->out_vlan[i] || i < r->out_vlans);
        observed_in_vlan[i] = stats->in_vlan[i] ? stats->in_vlan[i]->rx_index : 0;
        observed_out_vlan[i] = stats->out_vlan[i] ? stats->out_vlan[i]->tx_index : 0;
    }
    /* What a case has happen elsewhere while an entry is being added. */
    run_once(&add_hook);
    /* The add a case counts down to, alone, fails: the second direction of a
     * pair, say, after the first went in. */
    if (hardware_fail_nth && !--hardware_fail_nth) return -EIO;
    if (hardware_fail) return -EIO;
    if (hardware_alloc_error) {
        assert(ft_handle_refs && ft_neighbour_refs);
        return hardware_alloc_error;
    }
    *hw = calloc(1, sizeof(**hw)); assert(*hw); live_hw++;
    (*hw)->stats.lastused = (u32)jiffies;
    if (invalidate_on_add) ft_invalidate();
    /* An egress change landing while the entry is being built. The change
     * holds RTNL and admission does not, so nothing orders the two but the
     * watch list. */
    if (egress_change_on_add) { assert(!rtnl); ft_egress_changed(egress_change_on_add); }
    if (change_policy_on_add) xfrm_genid++;
    if (change_sa_on_add) ft_ipsec_genid++;
    if (change_neigh_on_add) {
        neighbour.ha[5]++;
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
    }
    return 0;
}
/* The backend's deferred delete: an unlink retires an entry with its barrier
 * owed, and a settle issues one barrier for every unlink owed since the last.
 * deletion_error says how either goes: -EIO is the unlink's own hard failure,
 * latched as the backend latches it; -EAGAIN is a barrier that fails, which
 * the settle asking for it reports, as it does when the recovery's barrier
 * would fail too. A failed settle leaves what it owed as ordinary unproven
 * retirements, owed nothing more; a completed one proves every deletion
 * before it, as the recovery's does. */
static unsigned unlinks, settles;
static int cdx_ft_unlink(struct cdx_ft_hw **hw, struct cdx_ft_counters *final)
{
    assert(cdx_info->ctrl.mutex && *hw && live_hw);
    /* The direction's counters, read once it is unlinked. */
    if (final) *final = (*hw)->stats;
    live_hw--; free(*hw); *hw = NULL; unlinks++;
    if (deletion_error == -EIO) { ft_fatal = true; return -EIO; }
    owed++;
    return 0;
}
static unsigned cdx_ft_owed(void) { assert(cdx_info->ctrl.mutex); return owed; }
static int cdx_ft_settle(unsigned *unproven)
{
    assert(cdx_info->ctrl.mutex);
    *unproven = 0;
    if (!owed) return 0;
    settles++;
    if (deletion_error == -EAGAIN || barrier_fails) {
        *unproven = owed;
        private_pending += owed;
        owed = 0;
        return -EAGAIN;
    }
    owed = private_pending = legacy_pending = 0;
    return 0;
}
static void cdx_ft_stats(struct cdx_ft_hw *hw, struct cdx_ft_counters *stats) { *stats = hw->stats; }

/* Registration infrastructure; backend claim semantics are exercised against
 * production CDX in flowtable_hw.c. Here each acquisition can fail in turn. */
struct proc_dir_entry { int unused; };
static struct proc_dir_entry *ft_proc;
static struct notifier_block ft_netdev_nb, ft_neigh_nb, ft_fib_nb, ft_nexthop_nb;
static struct notifier_block ft_fdb_nb, ft_swdev_nb;
static unsigned registration_step, registration_failure, canceled;
static bool backend_claimed, neigh_registered, fib_registered, nexthop_registered, indirect_registered;
static bool fdb_registered, swdev_obj_registered;
static bool registration_fails(void) { return ++registration_step == registration_failure; }
/* /proc/ask_flowtable: the directory, then its files in it, in this order and
 * each root-only; any of them can fail, and the directory's removal takes
 * whatever was made in it. */
static const char *const proc_files[] = {
    "status", "stats", "devices", "flows", "l2", "mcast", "mroute", "qos_ports", "qos_classes",
};
static struct proc_dir_entry proc_dir, proc_file[ARRAY_SIZE(proc_files)];
static unsigned proc_made;
static bool proc_dir_made;
static struct proc_dir_entry *proc_mkdir(const char *name, struct proc_dir_entry *parent)
{
    assert(!strcmp(name, "ask_flowtable") && !parent && !proc_dir_made);
    if (registration_fails()) return NULL;
    proc_dir_made = true;
    return &proc_dir;
}
static struct proc_dir_entry *proc_child(const char *name, int mode, struct proc_dir_entry *parent)
{
    assert(parent == &proc_dir && proc_dir_made && mode == 0400);
    assert(proc_made < ARRAY_SIZE(proc_files) && !strcmp(name, proc_files[proc_made]));
    if (registration_fails()) return NULL;
    return &proc_file[proc_made++];
}
/* The shows and ops behind the files; what they render is tested where it
 * is written, and here only that each file is made with its own. */
static int ft_status_show(struct seq_file *seq, void *v) { return 0; }
static int ft_stats_show(struct seq_file *seq, void *v) { return 0; }
static int ft_devices_show(struct seq_file *seq, void *v) { return 0; }
static int ft_qos_ports_show(struct seq_file *seq, void *v) { return 0; }
static int ft_qos_classes_show(struct seq_file *seq, void *v) { return 0; }
struct seq_operations { int unused; };
struct proc_ops { int unused; };
static const struct seq_operations ft_flows_ops, ft_l2_ops;
static const struct proc_ops ft_mcast_proc_ops, ft_mroute_proc_ops;
static struct proc_dir_entry *proc_create_single(const char *name, int mode, struct proc_dir_entry *parent,
                                                 int (*show)(struct seq_file *, void *))
{
    static int (*const shows[])(struct seq_file *, void *) = {
        [0] = ft_status_show, [1] = ft_stats_show, [2] = ft_devices_show,
        [7] = ft_qos_ports_show, [8] = ft_qos_classes_show,
    };

    assert(proc_made < ARRAY_SIZE(shows) && shows[proc_made] && show == shows[proc_made]);
    return proc_child(name, mode, parent);
}
static struct proc_dir_entry *proc_create_seq(const char *name, int mode, struct proc_dir_entry *parent,
                                              const struct seq_operations *ops)
{
    assert(ops == (proc_made == 3 ? &ft_flows_ops : &ft_l2_ops));
    return proc_child(name, mode, parent);
}
static struct proc_dir_entry *proc_create(const char *name, int mode, struct proc_dir_entry *parent,
                                          const struct proc_ops *ops)
{
    assert(ops == (proc_made == 5 ? &ft_mcast_proc_ops : &ft_mroute_proc_ops));
    return proc_child(name, mode, parent);
}
static void proc_remove(struct proc_dir_entry *entry)
{
    assert(entry == &proc_dir && proc_dir_made);
    proc_dir_made = false;
    proc_made = 0;
}
static int cdx_ft_claim(void)
{
    assert(cdx_info->ctrl.mutex && !backend_claimed);
    if (ft_fatal) return -EOPNOTSUPP;
    if (registration_fails()) return -EBUSY;
    backend_claimed = true; return 0;
}
static int cdx_ft_release(void)
{
    assert(cdx_info->ctrl.mutex && backend_claimed && !live_hw);
    backend_claimed = false; return 0;
}
/* The egress hook is registered before anything that can build an entry: this
 * replay attaches the ports an SA is installed through, and the binds come
 * after it. An entry built first would miss an egress change made meanwhile. */
static int register_netdevice_notifier(struct notifier_block *nb)
{ assert(registered_egress_changed); if (registration_fails()) return -ENOMEM; netdev_registered=true; return 0; }
static int register_netevent_notifier(struct notifier_block *nb)
{ if (registration_fails()) return -ENOMEM; neigh_registered=true; return 0; }
static int register_fib_notifier(struct net *net, struct notifier_block *nb, void *cb, void *extack)
{ if (registration_fails()) return -ENOMEM; fib_registered=true; return 0; }
static int register_nexthop_notifier(struct net *net, struct notifier_block *nb, void *extack)
{ assert(net == &init_net && !cdx_info->ctrl.mutex); if (registration_fails()) return -ENOMEM; nexthop_registered=true; return 0; }
static void unregister_nexthop_notifier(struct net *net, struct notifier_block *nb)
{ assert(net == &init_net && nexthop_registered && !cdx_info->ctrl.mutex); nexthop_registered=false; }
static void unregister_netdevice_notifier(struct notifier_block *nb)
{ assert(netdev_registered); netdev_registered=false; }
static void unregister_netevent_notifier(struct notifier_block *nb)
{ assert(neigh_registered); neigh_registered=false; }
static void unregister_fib_notifier(struct net *net, struct notifier_block *nb)
{ assert(fib_registered); fib_registered=false; }
static int register_switchdev_notifier(struct notifier_block *nb)
{ if (registration_fails()) return -ENOMEM; fdb_registered=true; return 0; }
static void unregister_switchdev_notifier(struct notifier_block *nb)
{ assert(fdb_registered); fdb_registered=false; }
static int register_switchdev_blocking_notifier(struct notifier_block *nb)
{ if (registration_fails()) return -ENOMEM; swdev_obj_registered=true; return 0; }
static void unregister_switchdev_blocking_notifier(struct notifier_block *nb)
{ assert(swdev_obj_registered); swdev_obj_registered=false; }
/* The bridged multicast learner asks every bridge port for the memberships
 * it already holds: only once the blocking notifier is registered, so
 * nothing falls between the two, and before the adapter says it is ready. */
static unsigned mc_replays;
static void ft_mc_replay(void) { assert(swdev_obj_registered && !ft_ready); mc_replays++; }
/* Both learners are woken for the multicast switch once the adapter is
 * ready, answering a flip that fell while they were starting. */
static unsigned mc_switches;
static void ft_mc_switched(void) { assert(ft_ready); mc_switches++; }
static void cancel_work_sync(int *work)
{
    assert(work == &ft_retire_work || work == &ft_settle_work || work == &ft_ipsec_follow ||
           work == &ft_dev_stats_work);
    /* CDX's egress hook queues the first and the follower, and Linux's own
     * deletions the settle; nothing the adapter unregisters before the hook
     * excludes any of them, so cancelling one while it is still registered
     * could be undone by the next call. */
    if (work != &ft_dev_stats_work)
        assert(!registered_egress_changed);
    if (work == &ft_retire_work) work_queued_retire = false;
    if (work == &ft_settle_work) work_queued_settle = false;
    if (work == &ft_dev_stats_work) work_queued_dev_stats = false;
    canceled++;
}
static unsigned xlat_work_cancels;
static void cancel_delayed_work_sync(int *work)
{
    assert(work == &ft_work || work == &ft_ipsec_stats || work == &ft_rearm_work ||
           work == &ft_xlat_work);
    /* Never while holding the transaction, which the work takes. */
    assert(!cdx_info->ctrl.mutex);
    if (work == &ft_work) work_queued_invalidate = false;
    else if (work == &ft_rearm_work) work_queued_rearm = false;
    else if (work == &ft_xlat_work) xlat_work_cancels++;
    canceled++;
}
/* The counter pass is disabled, not cancelled, on the way out. */
static void disable_delayed_work_sync(int *work)
{
    assert(work == &ft_stats_work);
    canceled++;
}
static int register_indirect(void)
{
    assert(ft_ready);
    if (registration_fails()) return -ENOMEM;
    indirect_registered=true;
    route_opened();
    return 0;
}
static void unregister_indirect(void (*release)(void *))
{
    assert(indirect_registered && !cdx_info->ctrl.mutex);
    /* Both unwinds stop new binds first. Unload gives this route back last,
     * with all eight works cancelled -- retirement, the settle Linux's own
     * deletions left, the delayed installer, the parked rearm's retry, the SA
     * next-hop follower, the SA accounting pass, the counter pass and the
     * translated sessions' worker -- and every notifier already gone. A load
     * unwinding its own failure gives it back first and cancels the works
     * after, once nothing bound is left to queue them, with its notifiers
     * still registered: that is what tells the two apart; no translation
     * client can have registered before the load returned, so its worker was
     * never queued. */
    assert(ft_stopping);
    if (!netdev_registered) {
        assert(canceled == 8 && xlat_work_cancels);
        assert(!neigh_registered && !fib_registered && !nexthop_registered);
        assert(!fdb_registered && !swdev_obj_registered && !outer_judging);
    } else {
        assert(!canceled);
    }
    /* Only the indirect callbacks, and only those whose release is the one
     * given, exactly as __flow_block_indr_cleanup() selects them. Netfilter
     * tracks those itself and unwinds them here; a direct callback is the
     * flowtable's property and it has no idea the adapter is leaving.
     * Releasing those too -- as this stub used to -- models a cleanup the
     * kernel does not perform, and hid a use-after-free: the direct callback
     * survived unload, and the next offload work item called into freed
     * module text. Selecting by route rather than by release hid another: an
     * indirect callback with a release of its own stays on the indirect list
     * whatever route installed it. */
    struct flow_block_cb *cb, *next;
    list_for_each_entry_safe(cb, next, &flow_block_indr_list, indr_list) {
        assert(cb->indirect);
        if (cb->release != release)
            continue;
        list_del(&cb->indr_list);
        /* nf_flow_table_indr_cleanup(). */
        list_del(&cb->list); list_del(&cb->driver_list);
        cb->release(cb->cb_priv); kfree(cb);
    }
    indirect_registered=false;
}
#define flow_indr_dev_register(fn, priv) register_indirect()
#define flow_indr_dev_unregister(fn, priv, release) unregister_indirect(release)
static unsigned unload_sleeps, unload_failures;
static void msleep(unsigned ms)
{
    assert(ms == 1000 && backend_claimed && !cdx_info->ctrl.mutex && !rtnl);
    assert(!indirect_registered && !ft_count && !ft_bound && canceled == 8);
    assert(unload_failures);
    unload_sleeps++;
    if (!--unload_failures) { retry_error=0; quiesce_fail=false; }
}
/* Where a walk retiring entries a batch at a time lets the transaction go:
 * only ever outside it, and counted, so a case can say how many times. */
static unsigned reschedules;
/* An unload that begins while a batched walk has let the transaction go. */
static bool stop_on_reschedule;
static void cond_resched(void)
{
    assert(!cdx_info->ctrl.mutex);
    reschedules++;
    if (stop_on_reschedule) { stop_on_reschedule = false; ft_stopping = true; }
}
#define NF_BR_LOCAL_OUT 3
#define NF_BR_POST_ROUTING 4
static unsigned bridge_hooks;
/* A bridge hook a routed frame leaving by the bridge crosses: br_netfilter's
 * pass it untouched, so these are anything else. */
static bool ft_bridge_hooked_routed(unsigned hooks) { return bridge_hooks & hooks; }
/* Compiled after the translated sessions' unregistration, which waits on it. */
void ft_hw_settle(void);
#include "flowtable_production.inc"

/* Most cases drive admission and removal directly, standing in for the rule
 * callback that holds the transaction around both; both settle the barrier
 * their unlinks owe, which only the transaction may ask for. These take it for
 * a case that does not already hold it. */
static int replace_held(struct cdx_ft_binding *binding, struct flow_cls_offload *cls)
{
    bool held = cdx_info->ctrl.mutex;
    int rc;

    if (!held) cdx_ft_begin();
    rc = ft_replace(binding, cls);
    if (!held) cdx_ft_end();
    return rc;
}
static int remove_held(struct cdx_ft_entry *entry)
{
    bool held = cdx_info->ctrl.mutex;
    int rc;

    if (!held) cdx_ft_begin();
    rc = ft_remove(entry);
    if (!held) cdx_ft_end();
    return rc;
}
#define ft_replace(binding, cls) replace_held(binding, cls)
#define ft_remove(entry) remove_held(entry)

static struct net_device in = { .ifindex = 5, .mtu = 1500, .type = ARPHRD_ETHER,
                                .dev_addr = {2, 0, 0, 0, 0, 1} };
static struct net_device out = { .ifindex = 6, .mtu = 1500, .type = ARPHRD_ETHER,
                                 .dev_addr = {2, 0, 0, 0, 0, 2} };
/* A bridge over each physical port, and a VLAN device on top of one of them:
 * what OpenWrt spells br-lan and br-lan.N. `decoy` is each bridge's first
 * lower device and deliberately not the port a flow leaves by -- a walk that
 * descended a bridge through its adjacency list would land there, because a
 * bridge has many lower devices and the first is whichever was enslaved
 * first, never the one the FDB chose. */
static struct net_device decoy = { .ifindex = 11, .mtu = 1500, .type = ARPHRD_ETHER,
                                   .dev_addr = {2, 0, 0, 0, 0, 9} };
static struct net_device br = { .ifindex = 12, .mtu = 1500, .type = ARPHRD_ETHER,
                                .dev_addr = {2, 0, 0, 0, 0, 2},
                                .real_dev = &decoy, .bridge = true };
static struct net_device br_tag = { .ifindex = 13, .mtu = 1500, .type = ARPHRD_ETHER,
                                    .dev_addr = {2, 0, 0, 0, 0, 2},
                                    .real_dev = &br, .vlan_id = 100 };
static struct net_device in_br = { .ifindex = 14, .mtu = 1500, .type = ARPHRD_ETHER,
                                   .dev_addr = {2, 0, 0, 0, 0, 1},
                                   .real_dev = &decoy, .bridge = true };
/* br-lan.100.300: a second tag inside the bridge's own, so the bridge resolves
 * on an outermost tag that is not the only one. */
static struct net_device br_qinq = { .ifindex = 15, .mtu = 1500, .type = ARPHRD_ETHER,
                                     .dev_addr = {2, 0, 0, 0, 0, 2},
                                     .real_dev = &br_tag, .vlan_id = 300 };
/* Two ppp devices, one per direction. No address (addr_len is zero in the
 * kernel, so dev_addr stays the zero one arp_constructor leaves behind), no
 * lower device, and the reduced MTU pppd negotiates for a session. Each
 * answers the walk's hop for the session its unit runs (ppp_unit_ops). */
static const struct net_device_ops ppp_unit_ops;
static struct net_device ppp = { .ifindex = 16, .mtu = 1492, .type = ARPHRD_PPP,
                                 .netdev_ops = &ppp_unit_ops };
static struct net_device in_ppp = { .ifindex = 17, .mtu = 1492, .type = ARPHRD_PPP,
                                    .netdev_ops = &ppp_unit_ops };
static struct cdx_ft_binding binding = { .dev = &in, .entries = LIST_HEAD_INIT(binding.entries) };
static struct dst_ops ipv4_ops = { .family = AF_INET };
static struct dst_ops ipv6_ops6 = { .family = AF_INET6 };
static struct rtable route, reverse_route;
static struct rt6_info route6, reverse_route6;
static struct ipv6_addrs i6k, i6m;
static struct in6_addr addr6(u32 prefix, u32 tail)
{
    struct in6_addr a;

    memset(&a, 0, sizeof(a));
    a.s6_addr32[0] = htonl(prefix);
    a.s6_addr32[3] = htonl(tail);
    return a;
}
static union nf_inet_addr next_hop;
/* What patches 140 and 143 hand the callback: one record per direction, always
 * present and describing no session and no tunnel until a fixture fills one
 * in. */
static struct nf_flow_session egress_session, ingress_session;
static struct nf_flow_tunnel egress_tunnel, ingress_tunnel;
/* What each ppp unit runs, as its own hook reports it (ppp_fill_forward_path()
 * and pppoe_fill_forward_path() in the kernel): by default the session the
 * walk recorded for the direction its device sits on, which is what a flow
 * made a moment ago finds. A case can end it -- the unit left with no channel,
 * as pppd dialling on demand leaves it while the session is down -- or have
 * the unit run another. */
static struct ppp_unit {
    bool down;
    const struct nf_flow_session *running;
    unsigned asked;
} ppp_unit, in_ppp_unit;
static int ppp_unit_fill_forward_path(struct net_device_path_ctx *ctx, struct net_device_path *path)
{
    bool inbound = ctx->dev == &in_ppp;
    struct ppp_unit *unit = inbound ? &in_ppp_unit : &ppp_unit;
    const struct nf_flow_session *session = unit->running ? unit->running :
                                            inbound ? &ingress_session : &egress_session;

    assert(inbound || ctx->dev == &ppp);
    unit->asked++;
    if (unit->down)
        return -EAGAIN;
    path->type = DEV_PATH_PPPOE;
    path->dev = ctx->dev;
    path->encap.id = session->id;
    memcpy(path->encap.h_dest, session->h_dest, ETH_ALEN);
    memcpy(ctx->daddr, session->h_dest, ETH_ALEN);
    ctx->dev = __dev_get_by_index(&init_net, session->lower_ifindex);
    return 0;
}
static const struct net_device_ops ppp_unit_ops = {
    .ndo_fill_forward_path = ppp_unit_fill_forward_path,
};
static struct nf_conn ct;
static struct flow_dissector dissector;
static struct flow_rule rule;
static struct flow_cls_offload cls;
static struct meta mk, mm;
static struct control ck, cm;
static struct basic bk, bm;
static struct ipv4_addrs ik, im;
static struct ports pk, pm;
static struct tcp tk, tm;
/* The records of refusals for tc live in the ring, counted off the ring
 * itself: the adapter's own count, which spares it the search while it is
 * zero, has to agree -- never more, never fewer, never wrapped below zero. */
static unsigned held_live(void)
{
    unsigned n = 0;

    for (unsigned i = 0; i < FT_TC_HELD; i++)
        n += !!ft_tc_held[i].handle;
    assert(n == ft_tc_helds);
    return n;
}
static void fixture(void)
{
    /* Both ends plain by default: a case that wants a transform says so. */
    ipsec_ok = true;
    ipsec_sa = ipsec_in_sa = 0;
    xfrm_policies = false;
    in.mtu = 1500;
    in.ip6_mtu = out.ip6_mtu = 0;
    ft_ipsec_genid = xfrm_genid = 0;
    assert(!ft_handle_refs && handle.refs <= 1);
    handle = (struct nf_flow_offload_handle){ .refs = 1 };
    /* A new generation: the last one's deletion took any record of a
     * refusal for tc with it (ft_tc_held_forget()). Whatever a case left,
     * the count agreed with it. */
    held_live();
    memset(ft_tc_held, 0, sizeof(ft_tc_held));
    ft_tc_helds = 0;
    /* So too any record of a full bucket's refusal: the handle a case
     * offers is the same object each time. */
    memset(ft_full, 0, sizeof(ft_full));
    ft_fulls = 0;
    assert(!gateway.refs && !alternate_gateway.refs && !neighbour.refs && !ft_neighbour_refs && ft_neigh_entries.next == &ft_neigh_entries);
    neighbour = (struct neighbour){ .tbl = &arp_tbl, .nud_state = NUD_PERMANENT,
                                  .ha = {2,0x11,0x22,0x33,0x44,0x55}, .dev = &out,
                                  .primary_key.ip = htonl(0xc6336402) };
    gateway = alternate_gateway = neighbour;
    gateway.primary_key.ip = htonl(0xc6336401);
    alternate_gateway.primary_key.ip = htonl(0xc6336403);
    route = (struct rtable){ .dst = { .ops = &ipv4_ops, .dev = &out, .valid = true },
                             .rt_type = RTN_UNICAST };
    reverse_route = route;
    reverse_route.dst.dev = &in;
    neigh_lookups = 0;
    /* l3num on both tuples: the decoder requires the conntrack's family to
     * agree with the one the dissector described. */
    ct = (struct nf_conn){ .net = &init_net, .protonum = IPPROTO_UDP,
        .tuplehash = { { .tuple.src.l3num = AF_INET }, { .tuple.src.l3num = AF_INET } } };
    dissector.used_keys = FT_KEYS4;
    mk = (struct meta){ .ingress_ifindex = 5 }; mm = (struct meta){ .ingress_ifindex = -1 };
    ck = (struct control){ .addr_type = FLOW_DISSECTOR_KEY_IPV4_ADDRS };
    cm = (struct control){ .addr_type = 0xffff };
    bk = (struct basic){ .n_proto = htons(ETH_P_IP), .ip_proto = IPPROTO_UDP };
    bm = (struct basic){ .n_proto = htons(0xffff), .ip_proto = 0xff };
    ik = (struct ipv4_addrs){ htonl(0xc0000202), htonl(0xc6336402) };
    im = (struct ipv4_addrs){ 0xffffffff, 0xffffffff };
    pk = (struct ports){ htons(10000), htons(20000) }; pm = (struct ports){ 0xffff, 0xffff };
    rule = (struct flow_rule){ .match.dissector = &dissector, .action.num_entries = 5,
        .meta = {&mk, &mm}, .control = {&ck, &cm}, .basic = {&bk, &bm},
        .ipv4_addrs = {&ik, &im}, .ports = {&pk, &pm} };
    /* Independent byte fixtures for DA 02:11:22:33:44:55 and SA 02:00:00:00:00:02. */
    u8 values[4][4] = {{0,0,2,0}, {0,0,0,2}, {2,0x11,0x22,0x33}, {0x44,0x55,0,0}};
    const unsigned offsets[] = {4,8,0,4};
    const u32 masks[] = {0xffff,0,0,0xffff0000};
    for (unsigned i = 0; i < 4; i++) {
        rule.action.entries[i].id = FLOW_ACTION_MANGLE;
        rule.action.entries[i].mangle.htype = FLOW_ACT_MANGLE_HDR_TYPE_ETH;
        rule.action.entries[i].mangle.offset = offsets[i];
        rule.action.entries[i].mangle.mask = masks[i];
        memcpy(&rule.action.entries[i].mangle.val, values[i], 4);
    }
    rule.action.entries[4].id = FLOW_ACTION_REDIRECT;
    rule.action.entries[4].dev = &out;
    egress_session = ingress_session = (struct nf_flow_session){};
    egress_tunnel = ingress_tunnel = (struct nf_flow_tunnel){};
    ppp_unit = in_ppp_unit = (struct ppp_unit){};
    /* The path as large as the port the flow arrives on, the ordinary
     * Ethernet case: a case about a smaller one narrows it. */
    cls = (struct flow_cls_offload){ .rule = &rule, .nf_ct = &ct, .nf_dst = &route.dst, .nf_mtu = 1500,
        .nf_ingress_ifindex = mk.ingress_ifindex,
        .nf_dst_reverse = &reverse_route.dst, .nf_handle = &handle, .cookie = 123, .common.protocol = ETH_P_ALL,
        .nf_session = &egress_session, .nf_session_reverse = &ingress_session,
        .nf_tunnel = &egress_tunnel, .nf_tunnel_reverse = &ingress_tunnel };
    physical_ok = neigh_ok = true;
    /* Unbridged by default. A leftover master or VLAN membership from a
     * bridged case would change the path every later one walks. */
    in.master = out.master = decoy.master = NULL;
    in.br_nvlans = out.br_nvlans = 0;
}
/* The IPv4 fixture converted one family over: same devices, same Ethernet
 * rewrites and redirect, but IPv6 selectors, an rt6 destination carrying the
 * cookie it was selected under, and a neighbour-discovery next hop. */
#define V6_LAN 0x202
#define V6_WAN 0x401
#define V6_NAT 0x104
static void tcp_fixture(void);
static void tcp_flow(void);
static void udp_flow(void);

static void fixture6(void)
{
    fixture();
    dissector.used_keys = FT_KEYS6;
    ck.addr_type = FLOW_DISSECTOR_KEY_IPV6_ADDRS;
    bk.n_proto = htons(ETH_P_IPV6);
    i6k = (struct ipv6_addrs){ addr6(0xfc00dead, V6_LAN), addr6(0xfc00beef, V6_WAN) };
    memset(&i6m, 0xff, sizeof(i6m));
    rule.ipv6_addrs = (struct flow_match_ipv6_addrs){ &i6k, &i6m };
    ct.tuplehash[0].tuple = (struct nf_conntrack_tuple){
        .src = { .u3.in6 = i6k.src, .u.all = pk.src, .l3num = AF_INET6 },
        .dst = { .u3.in6 = i6k.dst, .u.all = pk.dst } };
    ct.tuplehash[1].tuple = (struct nf_conntrack_tuple){
        .src = { .u3.in6 = i6k.dst, .u.all = pk.dst, .l3num = AF_INET6 },
        .dst = { .u3.in6 = i6k.src, .u.all = pk.src } };
    route6 = (struct rt6_info){ .dst = { .ops = &ipv6_ops6, .dev = &out, .valid = true,
                                         .cookie = 0x5e1 } };
    reverse_route6 = route6;
    reverse_route6.dst.dev = &in;
    cls.nf_dst = &route6.dst; cls.nf_dst_reverse = &reverse_route6.dst;
    cls.nf_dst_cookie = cls.nf_dst_reverse_cookie = 0x5e1;
    neighbour.tbl = &nd_tbl;
    neighbour.primary_key = (union nf_inet_addr){ .in6 = i6k.dst };
    gateway = alternate_gateway = neighbour;
    /* A real IPv6 gateway is link-local, which a flow endpoint may never be. */
    gateway.primary_key.in6 = addr6(0xfe800000, 1);
    alternate_gateway.primary_key.in6 = addr6(0xfe800000, 2);
}

/* Lay out one native IPv6 source translation: four address words then the
 * port, where IPv4 spends one word and appends a checksum action. */
static void nat6_fixture(void)
{
    union nf_inet_addr translated = { .in6 = addr6(0xfc00beef, V6_NAT) };

    fixture6();
    ct.status = IPS_SRC_NAT | IPS_SRC_NAT_DONE;
    ct.tuplehash[1].tuple.dst = (typeof(ct.tuplehash[1].tuple.dst)){
        .u3 = translated, .u.all = htons(40000) };
    for (unsigned i = 0; i < 4; i++) {
        rule.action.entries[4 + i] = (struct flow_action_entry){
            .id = FLOW_ACTION_MANGLE,
            .mangle = { .htype = FLOW_ACT_MANGLE_HDR_TYPE_IP6,
                        .offset = offsetof(struct ipv6hdr, saddr) + i * 4,
                        .val = translated.all[i] } };
    }
    rule.action.entries[8] = (struct flow_action_entry){
        .id = FLOW_ACTION_MANGLE,
        .mangle = { .htype = FLOW_ACT_MANGLE_HDR_TYPE_UDP,
                    .mask = ~htonl(0xffff0000), .val = htonl(40000u << 16) } };
    rule.action.entries[9] = (struct flow_action_entry){ .id = FLOW_ACTION_REDIRECT, .dev = &out };
    rule.action.num_entries = 10;
}

static void test_ipv6(void)
{
    struct cdx_ft_rule decoded;
    union nf_inet_addr expected;

    fixture6();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.family == AF_INET6 && decoded.proto == IPPROTO_UDP);
    expected = (union nf_inet_addr){ .in6 = i6k.src };
    assert(nf_inet_addr_cmp(&decoded.src, &expected));
    expected = (union nf_inet_addr){ .in6 = i6k.dst };
    assert(nf_inet_addr_cmp(&decoded.dst, &expected) &&
           nf_inet_addr_cmp(&decoded.new_dst, &expected));
    /* On-link: the destination is its own next hop. Without NAT the
     * translated tuple must equal the match in every word. */
    assert(nf_inet_addr_cmp(&next_hop, &expected));
    assert(nf_inet_addr_cmp(&decoded.src, &decoded.new_src));
    assert(decoded.new_sport == pk.src && decoded.new_dport == pk.dst);
    assert(decoded.mtu == 1500 && decoded.in == &in && decoded.out == &out);
    /* The path is the egress device's IPv6 MTU, the route's unlocked. */
    assert(decoded.mtu_follows_dev);

    /* An IPv6 destination is only valid for the FIB generation it was chosen
     * in. Admission is handed that cookie; a zero one rejects every route. */
    fixture6(); cls.nf_dst_cookie = 0;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    fixture6(); route6.dst.cookie = 0x5e2;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    fixture6(); cls.nf_dst_reverse_cookie = 0;
    assert(!ft_routes_valid(&cls));

    /* A link-local gateway is a usable next hop even though it could never be
     * a flow endpoint. */
    fixture6(); route6.rt6i_flags = RTF_GATEWAY;
    route6.rt6i_gateway = gateway.primary_key.in6;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(nf_inet_addr_cmp(&next_hop, &gateway.primary_key) && !gateway.refs);
    for (unsigned flag = 0; flag < 3; flag++) {
        fixture6();
        route6.rt6i_flags = (unsigned[]){RTF_REJECT, RTF_LOCAL, RTF_ANYCAST}[flag];
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    }
    fixture6(); route6.dst.error = -ENETUNREACH;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    fixture6(); route6.dst.ops = &ipv4_ops;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);

#define V6_REJECT(...) do { fixture6(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
    /* Endpoints must be routable between the two ports. */
    V6_REJECT(i6k.src = addr6(0xfe800000, 3));
    V6_REJECT(i6k.dst = addr6(0xff020000, 1));
    V6_REJECT(memset(&i6k.src, 0, sizeof(i6k.src)));
    V6_REJECT(i6k.dst = (struct in6_addr){ .s6_addr32 = { 0, 0, htonl(0xffff), htonl(1) } });
    /* Exact masks only, in every word. */
    for (unsigned word = 0; word < 4; word++) {
        V6_REJECT(i6m.src.s6_addr32[word] = 0);
        V6_REJECT(i6m.dst.s6_addr32[word] = 0);
    }
    /* IPv6 cannot be described by the IPv4 selectors, or the other way round. */
    V6_REJECT(dissector.used_keys = FT_KEYS4);
    V6_REJECT(dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS));
    V6_REJECT(ck.addr_type = FLOW_DISSECTOR_KEY_IPV4_ADDRS);
    V6_REJECT(bk.n_proto = htons(ETH_P_IP));
    V6_REJECT(ct.tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.l3num = AF_INET);
    /* IPv6 never fragments in transit, so the floor is its minimum link MTU.
     * TCP, so that the floor and not the ingress bound below is what refuses. */
    V6_REJECT(tcp_flow(); cls.nf_mtu = IPV6_MIN_MTU - 1);
    fixture6(); tcp_flow(); cls.nf_mtu = IPV6_MIN_MTU;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == IPV6_MIN_MTU);
    /* Both families are bounded alike by what the microcode would fragment:
     * anything over the entry's MTU, whose fragments it builds without their
     * payload, and nothing it hands Linux for the Packet Too Big IPv6 needs.
     * What may arrive is what the ingress port's MAC accepts, never what the
     * link advertises -- the ingress bound never reads the IPv6 MTU sysctl,
     * only the egress recheck does -- and a 1500-byte LAN into PPPoE (1492)
     * or a 6in4 tunnel (1480) stays in software whatever its hosts are told.
     * A TCP direction is carried: the uplink clamps its MSS, and IPv4 TCP
     * sets DF besides. An IPv4 direction to or from SEC is never bounded:
     * its fragmenting happens after SEC, on the offline port, whose
     * fragments are whole. An IPv6 one is: the offline port would fragment
     * the decrypted packet itself, which a router must never do to IPv6. */
    for (unsigned v6 = 0; v6 < 2; v6++) {
        void (*family)(void) = v6 ? fixture6 : fixture;

        family(); cls.nf_mtu = 1492;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        family(); cls.nf_mtu = 1480;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        family(); cls.nf_mtu = 1499;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        /* A port lowered to the path still receives full Ethernet frames
         * from a host that ignores what it was told, so its MTU never counts
         * for less than that. */
        family(); cls.nf_mtu = in.mtu = 1492;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        family(); tcp_flow(); cls.nf_mtu = 1492;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1492);
        family(); tcp_flow(); cls.nf_mtu = 1480;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1480);
        family(); cls.nf_mtu = 1492; xfrm_policies = true; ipsec_sa = 7;
        assert(v6 ? ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP :
               ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1492);
        family(); cls.nf_mtu = 1492; xfrm_policies = true; ipsec_in_sa = 8;
        assert(v6 ? ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP :
               ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1492);
        /* Into a path what arrives fits, either SA is carried in both. */
        family(); xfrm_policies = true; ipsec_sa = 7;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 &&
               decoded.sa_handle && !decoded.in_sa_handle && decoded.mtu == 1500);
        family(); xfrm_policies = true; ipsec_in_sa = 8;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 &&
               !decoded.sa_handle && decoded.in_sa_handle && decoded.mtu == 1500);
        /* And TCP through an SA is carried into the smaller path in both. */
        family(); tcp_flow(); cls.nf_mtu = 1492; xfrm_policies = true; ipsec_sa = 7;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.sa_handle);
        /* Equal is enough, and a larger ingress counts at its own size. */
        family();
        assert(in.mtu == cls.nf_mtu && ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        family(); in.mtu = 9000;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        family(); tcp_flow(); in.mtu = 9000;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1500);
        family(); in.mtu = out.mtu = cls.nf_mtu = 9000;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 9000);
        out.mtu = 1500;
    }
    /* With the offline-port detour up (cdx_detour.c), an IPv4 UDP direction
     * into the smaller path from a standard port takes it, its port
     * fragmenting what must be, and it is the only one that does: IPv6 and a
     * jumbo port's stay refused, TCP and a direction through an SA are
     * carried as they were, and one whose path fits needs no detour. */
    detour_up = true;
    for (unsigned v6 = 0; v6 < 2; v6++) {
        void (*family)(void) = v6 ? fixture6 : fixture;

        family(); cls.nf_mtu = 1492;
        assert(v6 ? ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP :
               ft_parse(&binding, &cls, &decoded, &next_hop) == 0 &&
               decoded.detour && decoded.mtu == 1492);
        /* Not from a jumbo port, whose frames come in several buffers: a
         * flood of them through the offline port starves the FMan (A394). */
        family(); in.mtu = 9000;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_mtu_refused(&cls, binding.dev));
        family(); tcp_flow(); cls.nf_mtu = 1492;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !decoded.detour);
        family(); cls.nf_mtu = 1492; xfrm_policies = true; ipsec_sa = 7;
        assert(v6 ? ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP :
               ft_parse(&binding, &cls, &decoded, &next_hop) == 0 &&
               !decoded.detour && decoded.sa_handle);
        family();
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !decoded.detour);
    }
    detour_up = false;
    /* The neighbour must be discovered in the IPv6 table. */
    V6_REJECT(neighbour.tbl = &arp_tbl);
#undef V6_REJECT
    /* The ingress bound reads only device and route MTUs, whose changes
     * retire a flow through their own events. The egress one does not: an
     * unlocked IPv6 route's MTU is its device's IPv6 MTU, a sysctl no
     * notifier reports, so every stats pass rechecks an IPv6 direction over
     * an unlocked route. Raised or equal it stays; lowered under what the
     * entry was programmed with, Linux would answer with Packet Too Big
     * where the entry forwards, and it is retired. */
    fixture6(); out.mtu = 9000; out.ip6_mtu = 1500;
    assert(ft_replace(&binding, &cls) == 0);
    struct cdx_ft_entry *bounded = ft_find(&binding, cls.cookie);
    u64 mtu_invalidations = ft_mtu_invalidations;
    assert(bounded && bounded->rule.mtu_follows_dev && bounded->rule.mtu == 1500);
    assert(ft_stats(bounded, &cls) == 0 && !handle.invalid);
    out.ip6_mtu = 9000;
    assert(ft_stats(bounded, &cls) == 0 && !handle.invalid);
    out.ip6_mtu = 1500;
    assert(ft_stats(bounded, &cls) == 0 && !handle.invalid &&
           ft_mtu_invalidations == mtu_invalidations);
    out.ip6_mtu = 1400;
    assert(ft_stats(bounded, &cls) == -EOPNOTSUPP && handle.invalid &&
           ft_mtu_invalidations == mtu_invalidations + 1);
    assert(ft_remove(bounded) == 0); ft_invalid = 0;
    out.mtu = 1500;
    /* A path narrower than the device still follows it: an unlocked route's
     * MTU never exceeds its device's IPv6 MTU when the flow is made, so only
     * a sysctl written since can put it under the entry's. Lowered to the
     * path the direction stays; under it, it is retired. */
    fixture6(); tcp_flow(); cls.nf_mtu = 1492;
    assert(ft_replace(&binding, &cls) == 0);
    bounded = ft_find(&binding, cls.cookie);
    mtu_invalidations = ft_mtu_invalidations;
    assert(bounded && bounded->rule.mtu_follows_dev && bounded->rule.mtu == 1492);
    out.ip6_mtu = 1492;
    assert(ft_stats(bounded, &cls) == 0 && !handle.invalid &&
           ft_mtu_invalidations == mtu_invalidations);
    out.ip6_mtu = 1280;
    assert(ft_stats(bounded, &cls) == -EOPNOTSUPP && handle.invalid &&
           ft_mtu_invalidations == mtu_invalidations + 1);
    assert(ft_remove(bounded) == 0); ft_invalid = 0;
    out.ip6_mtu = 0;
    /* A locked route MTU ignores the sysctl and changes through a route
     * event, and IPv4 has none: neither is rechecked. */
    for (unsigned v6 = 0; v6 < 2; v6++) {
        if (v6) { fixture6(); route6.dst.mtu_locked = true; } else fixture();
        assert(ft_replace(&binding, &cls) == 0);
        bounded = ft_find(&binding, cls.cookie);
        mtu_invalidations = ft_mtu_invalidations;
        assert(bounded && !bounded->rule.mtu_follows_dev);
        out.ip6_mtu = 1280;
        assert(ft_stats(bounded, &cls) == 0 && !handle.invalid &&
               ft_mtu_invalidations == mtu_invalidations);
        assert(ft_remove(bounded) == 0);
        out.ip6_mtu = 0;
    }
    /* A flow Linux made before the egress IPv6 MTU dropped under its path is
     * refused at admission and retired, so that it is made again with the
     * MTU the egress carries now. Nothing is installed. Over a locked route
     * the same sysctl is not the path, and the direction is admitted. */
    for (unsigned locked = 0; locked < 2; locked++) {
        fixture6(); route6.dst.mtu_locked = locked;
        out.ip6_mtu = 1400;
        mtu_invalidations = ft_mtu_invalidations;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == (locked ? 0 : -EOPNOTSUPP));
        assert(handle.invalid == !locked && ft_mtu_invalidations == mtu_invalidations + !locked);
        fixture6(); route6.dst.mtu_locked = locked;
        out.ip6_mtu = 1400;
        mtu_invalidations = ft_mtu_invalidations;
        assert(ft_replace(&binding, &cls) == (locked ? 0 : -EOPNOTSUPP));
        assert(handle.invalid == !locked && ft_mtu_invalidations == mtu_invalidations + !locked);
        bounded = ft_find(&binding, cls.cookie);
        assert(locked ? bounded && !bounded->rule.mtu_follows_dev : !bounded && !ft_count);
        if (locked) assert(ft_remove(bounded) == 0);
        ft_invalid = 0;
        out.ip6_mtu = 0;
    }

    /* Translation: five actions per edit and no checksum action. */
    nat6_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    expected = (union nf_inet_addr){ .in6 = addr6(0xfc00beef, V6_NAT) };
    assert(nf_inet_addr_cmp(&decoded.new_src, &expected));
    assert(decoded.new_sport == htons(40000) && decoded.new_dport == pk.dst);
#define NAT6_REJECT(...) do { nat6_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
    /* An IPv4-shaped translation, one word plus a checksum action, is not it. */
    NAT6_REJECT(rule.action.entries[5] = rule.action.entries[8];
                rule.action.entries[6] = (struct flow_action_entry){
                    .id = FLOW_ACTION_CSUM, .csum_flags = 17 };
                rule.action.entries[7] = rule.action.entries[9];
                rule.action.num_entries = 8);
    NAT6_REJECT(rule.action.entries[4].mangle.htype = FLOW_ACT_MANGLE_HDR_TYPE_IP4);
    NAT6_REJECT(rule.action.entries[6].mangle.offset += 4);
    NAT6_REJECT(rule.action.entries[7].mangle.val ^= 1);
    NAT6_REJECT(rule.action.entries[4].mangle.mask = 1);
    NAT6_REJECT(rule.action.num_entries = 9);
#undef NAT6_REJECT

    /* Stateless NPT has no IPS_NAT bits. Both directions must validate
     * the tuple-derived rewrites, including unchanged transport ports. */
    for (unsigned translated = 1; translated <= 3; translated++) {
        for (unsigned variant = 0; variant < 4; variant++) {
            bool reverse = variant & 1, tcp = variant & 2;
            fixture6();
            if (tcp) tcp_flow();
            if (translated & 1)
                ct.tuplehash[1].tuple.dst.u3.in6 = addr6(0xfc00abcd, V6_LAN);
            if (translated & 2)
                ct.tuplehash[1].tuple.src.u3.in6 = addr6(0xfc00abcd, V6_WAN);
            const struct nf_conntrack_tuple *match = &ct.tuplehash[reverse].tuple;
            const struct nf_conntrack_tuple *other = &ct.tuplehash[!reverse].tuple;
            i6k.src = match->src.u3.in6; i6k.dst = match->dst.u3.in6;
            pk.src = match->src.u.all; pk.dst = match->dst.u.all;
            neighbour.primary_key = other->src.u3;
            unsigned n = 4;
            for (unsigned which = 0; which < 2; which++) {
                if (!(translated & (1U << which))) continue;
                bool source = which == reverse;
                union nf_inet_addr addr = source ? other->dst.u3 : other->src.u3;
                for (unsigned word = 0; word < 4; word++)
                    rule.action.entries[n++] = (struct flow_action_entry){
                        .id = FLOW_ACTION_MANGLE,
                        .mangle = { .htype = FLOW_ACT_MANGLE_HDR_TYPE_IP6,
                            .offset = (source ? offsetof(struct ipv6hdr, saddr) :
                                               offsetof(struct ipv6hdr, daddr)) + 4 * word,
                            .val = addr.all[word] } };
                rule.action.entries[n++] = (struct flow_action_entry){
                    .id = FLOW_ACTION_MANGLE,
                    .mangle = { .htype = tcp ? FLOW_ACT_MANGLE_HDR_TYPE_TCP : FLOW_ACT_MANGLE_HDR_TYPE_UDP,
                        .mask = source ? ~htonl(0xffff0000) : ~htonl(0xffff),
                        .val = source ? htonl((u32)ntohs(pk.src) << 16) : htonl(ntohs(pk.dst)) } };
            }
            rule.action.entries[n++] = (struct flow_action_entry){ .id = FLOW_ACTION_REDIRECT, .dev = &out };
            rule.action.num_entries = n;
            assert(!(ct.status & IPS_NAT_MASK));
            assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
            assert(nf_inet_addr_cmp(&decoded.new_src, &other->dst.u3));
            assert(nf_inet_addr_cmp(&decoded.new_dst, &other->src.u3));
            assert(decoded.new_sport == pk.src && decoded.new_dport == pk.dst);
            rule.action.entries[4].mangle.val ^= 1;
            assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
            /* An old kernel's untranslated rule must never be accepted. */
            rule.action.entries[4] = rule.action.entries[n - 1];
            rule.action.num_entries = 5;
            assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        }
    }

    /* Installed IPv6 flows answer their own route notifications. */
    fixture6();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    struct netevent_ipv6_route event = { .net = &init_net, .prefixlen = 64,
                                        .dst = addr6(0xfc00beef, 0) };
    struct net foreign_net;
    u64 invalidations = ft_route_invalidations;
    event.net = &foreign_net;
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &event);
    event.net = &init_net;
    event.dst = addr6(0xfc00cafe, 0);
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &event);
    /* An IPv4 notification can never match an IPv6 flow, whatever it says. */
    struct netevent_ipv4_route legacy = { .net = &init_net, .dst = 0, .prefixlen = 0 };
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &legacy);
    ft_retire_workfn(NULL);
    assert(!handle.invalid && ft_route_invalidations == invalidations && ft_count == 1);
    /* The current egress destination, matched on its prefix rather than whole. */
    event.dst = addr6(0xfc00beef, 0);
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &event);
    ft_retire_workfn(NULL);
    assert(handle.invalid && ft_route_invalidations == invalidations + 1 && !ft_invalid);
    assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs);

    /* The reverse direction's egress is this flow's source, so a route change
     * there retires it too even though only one direction is installed. */
    fixture6();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    event.dst = addr6(0xfc00dead, 0);
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &event);
    ft_retire_workfn(NULL);
    assert(handle.invalid && !ft_count);

    /* A prefix length no address can have means the event cannot be matched
     * selectively, so everything is retired. */
    fixture6();
    assert(ft_replace(&binding, &cls) == 0);
    event.prefixlen = 129;
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &event);
    assert(ft_invalid); ft_invalid = 0;
    ft_remove(ft_find(&binding, cls.cookie));
    assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated);

    /* Neighbour discovery retires a flow exactly as ARP does. */
    fixture6();
    assert(ft_replace(&binding, &cls) == 0);
    neighbour.ha[5]++;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated);
    neighbour.tbl = &arp_tbl;
}

/* An IPv6 flow encrypted by an SA whose endpoints are IPv4. The route under
 * the bundle is the flow's own on-link route, which has no neighbour for an
 * IPv4 endpoint, so the next hop is the one the kernel resolves for the SA in
 * the SA's family, and the entry checks and watches it in that family. */
static struct xfrm_state cross_sa;
static struct dst_entry cross_bundle;
static void cross_fixture(u16 sa_family)
{
    fixture6();
    cross_sa = (struct xfrm_state){ .props.family = sa_family };
    if (sa_family == AF_INET)
        cross_sa.id.daddr.a4 = htonl(0x0a0000e8);
    else
        memcpy(cross_sa.id.daddr.a6, &i6k.dst, sizeof(cross_sa.id.daddr.a6));
    cross_bundle = (struct dst_entry){ .ops = &ipv6_ops6, .dev = &out, .xfrm = &cross_sa,
                                       .xfrm_child = &route6.dst, .valid = true,
                                       .cookie = cls.nf_dst_cookie };
    cls.nf_dst = &cross_bundle;
    /* The endpoint's ARP neighbour on the SA's port, carrying the address
     * the Ethernet rewrite names. */
    gateway.tbl = &arp_tbl;
    gateway.primary_key = (union nf_inet_addr){ .ip = htonl(0x0a0000e8) };
    peer_neigh = &gateway;
    peer_neigh_lookups = 0;
}

static void test_cross_family_sa(void)
{
    union nf_inet_addr peer = { .ip = htonl(0x0a0000e8) };
    union nf_inet_addr own = { .in6 = i6k.dst };
    struct cdx_ft_rule decoded;

    cross_fixture(AF_INET);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.family == AF_INET6 && decoded.next_hop_family == AF_INET);
    assert(nf_inet_addr_cmp(&next_hop, &peer) && peer_neigh_lookups == 1 && !gateway.refs);
    assert(ft_replace(&binding, &cls) == 0);
    struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
    assert(e && e->neigh == &gateway && gateway.refs == 1 && !neighbour.refs);
    /* The IPv4 neighbour is the dependency: its move retires the flow. */
    gateway.ha[5]++;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &gateway);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    assert(!ft_count && !gateway.refs && !ft_neighbour_refs && !allocated);

    /* No route to the endpoint on the SA's port: nothing to address the
     * frames to, so the direction stays in software. */
    cross_fixture(AF_INET);
    peer_neigh = NULL;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(!gateway.refs && !neighbour.refs);

    /* An SA of the flow's own family keeps asking the route under the
     * bundle, and never the endpoint lookup. */
    cross_fixture(AF_INET6);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.next_hop_family == AF_INET6 && !peer_neigh_lookups);
    assert(nf_inet_addr_cmp(&next_hop, &own) && !neighbour.refs);

    peer_neigh = NULL;
    neighbour.tbl = &arp_tbl;
}

/* out_tag is eth3.100 over the egress port, in_tag eth4.200 over the ingress
 * one, and out_qinq is 300 inside 100 -- what Linux spells eth3.100.300, and
 * what the wire carries as an outer 100 and an inner 300. A device that is
 * neither a VLAN, a bridge nor a physical port stands in for every other
 * upper device: a bond, a MACVLAN, a PPPoE session. */
static struct net_device out_tag = { .ifindex = 7, .mtu = 1500, .type = ARPHRD_ETHER,
                                     .dev_addr = {2, 0, 0, 0, 0, 2},
                                     .real_dev = &out, .vlan_id = 100 };
static struct net_device in_tag = { .ifindex = 8, .mtu = 1500, .type = ARPHRD_ETHER,
                                    .dev_addr = {2, 0, 0, 0, 0, 1},
                                    .real_dev = &in, .vlan_id = 200 };
static struct net_device out_qinq = { .ifindex = 9, .mtu = 1500, .type = ARPHRD_ETHER,
                                      .dev_addr = {2, 0, 0, 0, 0, 2},
                                      .real_dev = &out_tag, .vlan_id = 300 };
static struct net_device upper = { .ifindex = 10, .mtu = 1500, .type = ARPHRD_ETHER,
                                   .dev_addr = {2, 0, 0, 0, 0, 2} };
/* One tunnel device of each kind per direction: a sit device inserting an
 * IPv4 header around an IPv6 flow, and an ip6tnl device in ipip6 mode
 * inserting an IPv6 header around an IPv4 one. Their MTUs are the ones `ip
 * link add` derives, the port's less the outer header, and their addresses
 * are their local endpoints -- four bytes for sit, sixteen for ip6tnl, of
 * which only the first six ever reach an Ethernet header.
 *
 * The private areas are separate objects per device on purpose: the hop is
 * cross-checked against the device it names, so two devices sharing one
 * configuration would let a hop naming the wrong one through. */
static struct ip_tunnel sit_priv, in_sit_priv;
static struct ip6_tnl ip6tnl_priv, in_ip6tnl_priv;
static struct net_device sit = { .ifindex = 18, .mtu = 1480, .type = ARPHRD_SIT,
                                 .addr_len = 4, .priv = &sit_priv };
static struct net_device in_sit = { .ifindex = 19, .mtu = 1480, .type = ARPHRD_SIT,
                                    .addr_len = 4, .priv = &in_sit_priv };
static struct net_device ip6tnl = { .ifindex = 20, .mtu = 1452, .type = ARPHRD_TUNNEL6,
                                    .addr_len = 16, .priv = &ip6tnl_priv };
static struct net_device in_ip6tnl = { .ifindex = 21, .mtu = 1452, .type = ARPHRD_TUNNEL6,
                                       .addr_len = 16, .priv = &in_ip6tnl_priv };
/* Every device the fixtures build with, so a session or tunnel hop can name
 * any of them -- and an index naming none of them resolves to nothing, which
 * is the case a hop pointing at a device that has since gone away produces. */
static struct net_device *all_devices[] = { &in, &out, &out_tag, &in_tag, &out_qinq,
                                            &upper, &decoy, &br, &br_tag, &in_br,
                                            &br_qinq, &ppp, &in_ppp,
                                            &sit, &in_sit, &ip6tnl, &in_ip6tnl };
static int netdev_walk_all_upper_dev_rcu(struct net_device *dev,
                                         int (*fn)(struct net_device *upper,
                                                   struct netdev_nested_priv *priv),
                                         struct netdev_nested_priv *priv)
{
    for (unsigned i = 0; i < ARRAY_SIZE(all_devices); i++)
        for (struct net_device *d = all_devices[i]->real_dev; d; d = d->real_dev)
            if (d == dev) {
                int rc = fn(all_devices[i], priv) ?: fn(all_devices[i], priv);

                if (rc)
                    return rc;
                break;
            }
    return 0;
}
static struct net_device *__dev_get_by_index(struct net *net, int ifindex)
{
    assert(net == &init_net);
    for (unsigned i = 0; i < ARRAY_SIZE(all_devices); i++)
        if (all_devices[i]->ifindex == ifindex)
            return all_devices[i];
    return NULL;
}
static struct vlan vk[2], vm[2];
static void snat_fixture(bool forward, bool tcp);

/* Every mutable field is restored, because the rejection cases below work by
 * breaking one of them and the next case must not inherit the damage. */
static void vlan_fixture(void)
{
    fixture();
    /* htons() is not a constant expression, so the protocols are set here
     * rather than in the initialisers above. */
    out_tag.vlan_proto = in_tag.vlan_proto = out_qinq.vlan_proto = htons(ETH_P_8021Q);
    out_tag.mtu = in_tag.mtu = out_qinq.mtu = 1500;
    out_tag.real_dev = &out;
    in_tag.real_dev = &in;
    out_qinq.real_dev = &out_tag;
    out_tag.vlan_id = 100;
    in_tag.vlan_id = 200;
    out_qinq.vlan_id = 300;
    /* Inherited from the parent, as the kernel does by default. */
    ether_addr_copy(out_tag.dev_addr, out.dev_addr);
    ether_addr_copy(out_qinq.dev_addr, out.dev_addr);
    ether_addr_copy(in_tag.dev_addr, in.dev_addr);
    assert(!out_tag.refs && !in_tag.refs && !out_qinq.refs);
}

/* A bridge over each physical port, VLAN filtering off: the plain br-lan an
 * untagged LAN is built as. The ports are enslaved, the bridge takes its
 * lowest port's address as Linux does by default, and br_tag sits on top for
 * the vlan-aware cases. Every mutable field is restored, because the
 * rejection cases work by breaking one of them. */
static void bridge_fixture(void)
{
    vlan_fixture();
    br.real_dev = in_br.real_dev = &decoy;
    br.bridge = in_br.bridge = true;
    br.vlan_filtering = in_br.vlan_filtering = false;
    br.br_proto = in_br.br_proto = ETH_P_8021Q;
    br.pvid = in_br.pvid = 0;
    br.br_nvlans = in_br.br_nvlans = 0;
    br.mtu = in_br.mtu = 1500;
    br_tag.real_dev = &br;
    br_tag.vlan_id = 100;
    br_tag.vlan_proto = htons(ETH_P_8021Q);
    br_tag.mtu = 1500;
    br_qinq.real_dev = &br_tag;
    br_qinq.vlan_id = 300;
    br_qinq.vlan_proto = htons(ETH_P_8021Q);
    br_qinq.mtu = 1500;
    out.master = &br;
    in.master = &in_br;
    decoy.master = &br;
    /* Only the port itself, unless a case enslaves a VLAN device on it. */
    out_tag.master = out_qinq.master = in_tag.master = NULL;
    out_tag.br_nvlans = 0;
    out.stp_blocked = in.stp_blocked = false;
    out.vid_blocked = in.vid_blocked = 0;
    ether_addr_copy(br.dev_addr, out.dev_addr);
    ether_addr_copy(br_tag.dev_addr, out.dev_addr);
    ether_addr_copy(br_qinq.dev_addr, out.dev_addr);
    ether_addr_copy(in_br.dev_addr, in.dev_addr);
    assert(!br.refs && !br_tag.refs && !br_qinq.refs && !in_br.refs && !decoy.refs);
}

/* Make the bridge VLAN-aware and give the egress port one membership. */
static void bridge_vlan(u16 pvid, u16 vid, u16 flags)
{
    br.vlan_filtering = true;
    br.pvid = pvid;
    out.br_nvlans = 1;
    out.br_vlans[0] = (struct br_vlan_entry){ .vid = vid, .flags = flags };
}

/* Egress through a plain bridge: the route names br-lan, the redirect still
 * names the port under it, and no tag lies between. */
static void bridge_out_fixture(void)
{
    bridge_fixture();
    route.dst.dev = &br;
    neighbour.dev = &br;
}

/* Splice an encapsulation block in after the four Ethernet mangles, sliding
 * whatever the fixture already laid out from index four onward up behind it.
 * Pushes are given outermost first, the order Netfilter emits them in. */
static void encap_actions(unsigned pops, const u16 *pushes, unsigned num_pushes)
{
    unsigned encaps = pops + num_pushes, i;

    assert(rule.action.num_entries + encaps <= ARRAY_SIZE(rule.action.entries));
    for (i = rule.action.num_entries; i-- > 4; )
        rule.action.entries[i + encaps] = rule.action.entries[i];
    rule.action.num_entries += encaps;
    for (i = 0; i < pops; i++)
        rule.action.entries[4 + i] = (struct flow_action_entry){ .id = FLOW_ACTION_VLAN_POP };
    for (i = 0; i < num_pushes; i++)
        rule.action.entries[4 + pops + i] = (struct flow_action_entry){
            .id = FLOW_ACTION_VLAN_PUSH,
            .vlan = { .vid = pushes[i], .proto = htons(ETH_P_8021Q) } };
}

/* The outermost visible ingress tag is recorded in KEY_VLAN and the next one
 * in KEY_CVLAN, each with an exact VID and TPID and no priority or DEI.
 * used_keys is deliberately left alone: nf_flow_rule_match() registers these
 * two offsets and fills their values but never advertises either key, so a
 * tagged rule describes exactly the same key set as an untagged one. A
 * fixture that advertised them would be testing a kernel that does not
 * exist. */
static void encap_keys(const u16 *ingress, unsigned count)
{
    unsigned i;

    for (i = 0; i < count; i++) {
        vk[i] = (struct vlan){ .vlan_id = ingress[i], .vlan_tpid = htons(ETH_P_8021Q) };
        vm[i] = (struct vlan){ .vlan_id = VLAN_VID_MASK, .vlan_tpid = htons(0xffff) };
    }
    rule.vlan = (struct flow_match_vlan){ &vk[0], &vm[0] };
    rule.cvlan = (struct flow_match_vlan){ &vk[1], &vm[1] };
}

/* Rewrite the Ethernet source mangle words to name a different port, the way
 * flow_offload_eth_src() does. A hairpin needs it because the frame leaves by
 * the port it arrived on, whose address is not the fixture's egress one. */
static void source_mac(const struct net_device *dev)
{
    u16 leading;

    memcpy(&leading, dev->dev_addr, 2);
    rule.action.entries[0].mangle.val = (u32)leading << 16;
    memcpy(&rule.action.entries[1].mangle.val, dev->dev_addr + 2, 4);
}

/* Egress tagged with 100: the redirect still names the physical port, the
 * route still names the VLAN device, and the tag is what lies between. */
static void egress_tag_fixture(void)
{
    const u16 push[] = { 100 };

    vlan_fixture();
    route.dst.dev = &out_tag;
    /* A neighbour is discovered on the device the route names. The one the
     * plain fixture puts on the physical port is a different neighbour. */
    neighbour.dev = &out_tag;
    encap_actions(0, push, ARRAY_SIZE(push));
}

/* Ingress tagged with 200, egress untagged: the asymmetric shape of a tagged
 * LAN behind an untagged WAN, and the one a real bench is wired as. */
static void ingress_tag_fixture(void)
{
    const u16 ingress[] = { 200 };

    vlan_fixture();
    reverse_route.dst.dev = &in_tag;
    encap_actions(1, NULL, 0);
    encap_keys(ingress, ARRAY_SIZE(ingress));
}

static void test_vlan(void)
{
    struct cdx_ft_rule decoded;
    const u16 push_one[] = { 100 }, push_qinq[] = { 100, 300 }, ingress_one[] = { 200 };

    /* An untagged flow names the physical ports as its own logical devices,
     * which is what keeps every reference balanced without a special case. */
    vlan_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(!decoded.in_vlans && !decoded.out_vlans);
    assert(decoded.in_logical == &in && decoded.out_logical == &out);

    /* One egress tag. The hardware ports are unchanged; only the stack and
     * the logical device move. */
    egress_tag_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_vlans == 1 && decoded.out_vlan[0].id == 100 &&
           decoded.out_vlan[0].proto == htons(ETH_P_8021Q));
    assert(!decoded.in_vlans && decoded.out == &out && decoded.in == &in);
    assert(decoded.out_logical == &out_tag && decoded.in_logical == &in);
    /* The Ethernet source stays the physical port's: that is the address
     * Netfilter writes for a neighbour-output flow. */
    assert(!memcmp(decoded.src_mac, out.dev_addr, ETH_ALEN));

    /* One ingress tag and no egress tag. */
    ingress_tag_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_vlans == 1 && decoded.in_vlan[0].id == 200 && !decoded.out_vlans);
    assert(decoded.in_logical == &in_tag && decoded.out_logical == &out);

    /* QinQ: the rule orders its tags outermost first, so the outer 100 the
     * lower VLAN device carries comes before the inner 300 of the upper one.
     * The trap this pins down is that vlan_dev_real_dev() reports the bottom
     * device rather than the immediate parent, so a decoder built on it sees
     * one tag where the wire carries two. */
    vlan_fixture();
    assert(vlan_dev_real_dev(&out_qinq) == &out && out_qinq.real_dev == &out_tag);
    route.dst.dev = &out_qinq;
    neighbour.dev = &out_qinq;
    encap_actions(0, push_qinq, ARRAY_SIZE(push_qinq));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_vlans == 2 &&
           decoded.out_vlan[0].id == 100 && decoded.out_vlan[1].id == 300);

#define VLAN_REJECT(...) do { egress_tag_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
    /* The PUSH actions must agree with the devices, in identity and in order. */
    VLAN_REJECT(rule.action.entries[4].vlan.vid = 101);
    VLAN_REJECT(rule.action.entries[4].vlan.proto = htons(ETH_P_8021AD));
    VLAN_REJECT(rule.action.entries[4].vlan.prio = 1);
    VLAN_REJECT(rule.action.entries[4].id = FLOW_ACTION_VLAN_POP);
    VLAN_REJECT(rule.action.entries[4].id = FLOW_ACTION_PPPOE_PUSH);
    /* A tag the device walk derived but the action list omits, and the other
     * way round, are both action-count mismatches. */
    VLAN_REJECT(rule.action.entries[4] = rule.action.entries[5];
                rule.action.num_entries = 5);
    VLAN_REJECT(route.dst.dev = &out);
    /* Only 802.1Q, and only as deep as a tuple can describe. */
    VLAN_REJECT(out_tag.vlan_proto = htons(ETH_P_8021AD));
    /* Made to agree with itself, so only the device walk can decline it: an
     * 802.1ad stack is outside the contract on its own terms, not merely
     * because some action disagreed with it. */
    VLAN_REJECT(out_tag.vlan_proto = htons(ETH_P_8021AD);
                rule.action.entries[4].vlan.proto = htons(ETH_P_8021AD));
    VLAN_REJECT(route.dst.dev = &upper);
    VLAN_REJECT(out_tag.real_dev = &upper);
    /* The payload bound belongs to the logical device, not the port. */
    VLAN_REJECT(out_tag.mtu = 1491);
    /* A VLAN device with an address of its own sends with it, so the
     * direction carries that address as its Ethernet source, not the port's. */
    egress_tag_fixture();
    out_tag.dev_addr[5]++;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(ether_addr_equal(decoded.src_mac, out_tag.dev_addr) &&
           !ether_addr_equal(decoded.src_mac, out.dev_addr));
    ether_addr_copy(out_tag.dev_addr, out.dev_addr);
    /* A neighbour on the physical port is not this flow's neighbour. */
    VLAN_REJECT(neighbour.dev = &out);
#undef VLAN_REJECT

    /* A QinQ stack one tag deeper than a tuple can carry is declined rather
     * than silently truncated to its outer two tags. */
    vlan_fixture();
    struct net_device deeper = out_qinq;
    deeper.real_dev = &out_qinq;
    deeper.vlan_id = 400;
    route.dst.dev = &deeper;
    encap_actions(0, push_qinq, ARRAY_SIZE(push_qinq));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);

#define KEY_REJECT(...) do { ingress_tag_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
    /* The ingress selectors must name the tags the devices derived, under
     * Netfilter's own exact masks and imposing nothing else. */
    KEY_REJECT(vk[0].vlan_id = 201);
    KEY_REJECT(vk[0].vlan_tpid = htons(ETH_P_8021AD));
    KEY_REJECT(in_tag.vlan_proto = htons(ETH_P_8021AD);
               vk[0].vlan_tpid = htons(ETH_P_8021AD));
    KEY_REJECT(vk[0].vlan_priority = 1);
    KEY_REJECT(vk[0].vlan_dei = 1);
    KEY_REJECT(vm[0].vlan_id = 0);
    KEY_REJECT(vm[0].vlan_tpid = 0);
    KEY_REJECT(vm[0].vlan_priority = 7);
    KEY_REJECT(vm[0].vlan_eth_type = htons(0xffff));
    /* A tagged rule describes the same key set as an untagged one, so a rule
     * that advertises a VLAN selector is not one this kernel produced. */
    KEY_REJECT(dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_VLAN));
    KEY_REJECT(dissector.used_keys |= BIT_ULL(FLOW_DISSECTOR_KEY_CVLAN));
    KEY_REJECT(rule.action.entries[4].id = FLOW_ACTION_VLAN_PUSH);
#undef KEY_REJECT

    /* Re-entering the port a frame arrived on is only a distinct path when
     * the two stacks differ; without that it still needs full NAT. */
    vlan_fixture();
    route.dst.dev = &in_tag;
    reverse_route.dst.dev = &in;
    neighbour.dev = &in_tag;
    source_mac(&in);
    encap_actions(0, (const u16[]){ 200 }, 1);
    rule.action.entries[rule.action.num_entries - 1].dev = &in;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in == decoded.out && decoded.out_vlans == 1 && !decoded.in_vlans);
    /* The same port with the same stack on both sides is the shape that still
     * needs full NAT to be a distinct path. */
    vlan_fixture();
    route.dst.dev = &in;
    reverse_route.dst.dev = &in;
    neighbour.dev = &in;
    source_mac(&in);
    rule.action.entries[4].dev = &in;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);

    /* Translation indices move with the encapsulation block: the NAT edits
     * and the checksum sit behind the pops and pushes, not at a fixed four. */
    snat_fixture(true, false);
    out_tag.vlan_proto = in_tag.vlan_proto = htons(ETH_P_8021Q);
    route.dst.dev = &out_tag;
    reverse_route.dst.dev = &in_tag;
    neighbour.dev = &out_tag;
    encap_actions(1, push_one, ARRAY_SIZE(push_one));
    encap_keys(ingress_one, ARRAY_SIZE(ingress_one));
    assert(rule.action.num_entries == 10);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_vlans == 1 && decoded.out_vlans == 1);
    assert(decoded.new_src.ip == htonl(0xcb007104) && decoded.new_sport == htons(40000));
    /* The same list with the block removed no longer describes those indices. */
    rule.action.entries[4] = rule.action.entries[6];
    rule.action.entries[5] = rule.action.entries[7];
    rule.action.entries[6] = rule.action.entries[8];
    rule.action.entries[7] = rule.action.entries[9];
    rule.action.num_entries = 8;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);

    /* Two tags on ingress, which is the only shape that reads the second
     * selector: the first arrives in KEY_VLAN and the second in KEY_CVLAN. */
    vlan_fixture();
    reverse_route.dst.dev = &out_qinq;
    out_qinq.real_dev = &out_tag;
    out_tag.real_dev = &out;
    binding.dev = &out;
    cls.nf_ingress_ifindex = mk.ingress_ifindex = out.ifindex;
    /* The frame leaves by `in` here, so that is whose address the Ethernet
     * source names. */
    source_mac(&in);
    rule.action.entries[4].dev = &in;
    route.dst.dev = &in;
    neighbour.dev = &in;
    encap_actions(2, NULL, 0);
    encap_keys(push_qinq, ARRAY_SIZE(push_qinq));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_vlans == 2 && !decoded.out_vlans);
    assert(decoded.in_vlan[0].id == 100 && decoded.in_vlan[1].id == 300);
    /* The inner tag is described by the second selector, so a wrong one there
     * must be refused exactly as a wrong outer one is. */
    vk[1].vlan_id = 301;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    binding.dev = &in;
    cls.nf_ingress_ifindex = mk.ingress_ifindex = in.ifindex;

    /* Tagged on both sides: three distinct devices are pinned, which no
     * single-sided case reaches. */
    vlan_fixture();
    route.dst.dev = &out_tag;
    reverse_route.dst.dev = &in_tag;
    neighbour.dev = &out_tag;
    encap_actions(1, push_one, ARRAY_SIZE(push_one));
    encap_keys(ingress_one, ARRAY_SIZE(ingress_one));
    /* Under the transaction, as production installs are: a tagged flow now
     * claims a VLAN device record, and that claim asserts it. */
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    assert(out.refs == 1 && out_tag.refs == 1 && in_tag.refs == 1 && !in.refs);
    /* The tags name the VLAN devices the rule names already: four records,
     * linked once each, the links sized to exactly those. */
    {
        struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);

        assert(e->rule.out_vlan[0].ifindex == out_tag.ifindex && !e->ncrossed);
        assert(e->ndeps == 4 && dep_records() == 4);
    }
    ft_device_retire(&in_tag, &ft_mtu_invalidations);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !out.refs && !out_tag.refs && !in_tag.refs && !allocated);

    /* Every device the rule names is pinned for the life of the entry, and a
     * VLAN device carries its own MTU and administrative state. */
    egress_tag_fixture();
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    assert(out.refs == 1 && out_tag.refs == 1 && !in.refs);
    ft_device_retire(&out_tag, &ft_mtu_invalidations);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    assert(!ft_count && !out.refs && !out_tag.refs && !ft_handle_refs && !ft_neighbour_refs);

    ingress_tag_fixture();
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    assert(in_tag.refs == 1 && out.refs == 1);
    ft_device_retire(&in_tag, &ft_link_invalidations);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !in_tag.refs && !out.refs && !allocated);
}

static void test_bridge(void)
{
    struct cdx_ft_rule decoded;
    const u16 push_one[] = { 100 }, ingress_one[] = { 100 };

    /* A plain br-lan, VLAN filtering off: the route names the bridge, the
     * redirect names the port, and the wire carries no tag. This is the
     * untagged LAN OpenWrt ships by default. */
    bridge_out_fixture();
    /* The trap this pins down: the bridge's first lower device is not the
     * port the flow leaves by, so a walk that descended it by adjacency the
     * way it descends a VLAN would derive the wrong port for every case
     * below. Only the redirect and the enslavement name the right one. */
    assert(br.real_dev == &decoy && &decoy != &out && out.master == &br);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(!decoded.out_vlans && !decoded.in_vlans);
    assert(decoded.out == &out && decoded.in == &in);
    assert(decoded.out_logical == &br && decoded.out_bridge == &br &&
           decoded.out_bridge_vid == 0);
    assert(!decoded.in_bridge && decoded.in_logical == &in);
    /* The Ethernet source is still the port's, because that is the address
     * flow_offload_eth_src() writes for a neighbour-output flow. */
    assert(!memcmp(decoded.src_mac, out.dev_addr, ETH_ALEN));
    /* The bridge forwards nothing through a port STP has taken out of
     * FORWARDING, and admission runs asynchronously to the event that
     * retires such a port's flows, so it asks the bridge. MST stays in
     * software: a VID-to-MSTI remap moves per-VLAN states under one
     * bridge-wide event. */
    out.stp_blocked = true;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    out.stp_blocked = false;
    br.mst = true;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    br.mst = false;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    /* A bridge's MTU may be raised above its port's, and Linux then drops
     * at the port whatever the port's own MTU forbids, so the direction
     * describes the port's MTU rather than the route's (A340): what arrives
     * fits it, so it stays in hardware at 1500. A port as large carries the
     * bridge's whole; one smaller than what may arrive keeps a UDP direction
     * in software and a TCP one in hardware at the port's. */
    br.mtu = cls.nf_mtu = 9000;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1500);
    out.mtu = 9000;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 9000);
    out.mtu = 1400;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    bridge_out_fixture(); tcp_flow();
    br.mtu = cls.nf_mtu = 9000; out.mtu = 1400;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1400);
    br.mtu = out.mtu = 1500;
    bridge_out_fixture();

    for (unsigned hook = NF_BR_LOCAL_OUT; hook <= NF_BR_POST_ROUTING; hook++) {
        bridge_hooks = BIT(hook);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        bridge_hooks = 0;
        for (unsigned stats = 0; stats < 2; stats++) {
            bridge_out_fixture();
            cls.command = FLOW_CLS_REPLACE;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            u64 invalidations = ft_admission_invalidations;
            bridge_hooks = BIT(hook);
            cls.command = stats ? FLOW_CLS_STATS : FLOW_CLS_REPLACE;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
            assert(handle.invalid && ft_admission_invalidations == invalidations + 1);
            ft_retire_workfn(NULL);
            assert(!ft_count && !allocated);
            bridge_hooks = 0;
        }
    }
    /* Bridge hooks do not forbid a direction with no egress bridge. */
    fixture();
    bridge_hooks = BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    bridge_hooks = 0;

    /* br-lan.100 over a bridge whose egress port is tagged for 100: the tag
     * comes from the VLAN device and the bridge keeps it. */
    bridge_fixture();
    bridge_vlan(1, 100, 0);
    route.dst.dev = &br_tag;
    neighbour.dev = &br_tag;
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_vlans == 1 && decoded.out_vlan[0].id == 100 &&
           decoded.out_vlan[0].proto == htons(ETH_P_8021Q));
    assert(decoded.out_bridge == &br && decoded.out_bridge_vid == 100);
    assert(decoded.out_logical == &br_tag && decoded.out == &out);
    /* The question is asked per VLAN, of the VLAN the bridge resolved: a
     * blocked VLAN refuses the flow while its port forwards, and another
     * VLAN blocked on the same port does not. */
    out.vid_blocked = 100;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    out.vid_blocked = 200;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    out.vid_blocked = 0;

    /* The same devices with the port untagged for 100 -- the access port a
     * vlan-aware br-lan actually ships with. The bridge strips the tag, so
     * the wire carries none and the rule pushes none, even though a device
     * walk that stopped at the netdevs would have derived one. */
    bridge_fixture();
    bridge_vlan(100, 100, BRIDGE_VLAN_INFO_UNTAGGED | BRIDGE_VLAN_INFO_PVID);
    route.dst.dev = &br_tag;
    neighbour.dev = &br_tag;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(!decoded.out_vlans && decoded.out_bridge == &br &&
           decoded.out_bridge_vid == 100);

    /* Routing through br-lan itself on a vlan-aware bridge: the frame enters
     * on the PVID and the port is tagged for it, so the bridge inserts a tag
     * that no netdev anywhere describes. */
    bridge_out_fixture();
    bridge_vlan(100, 100, BRIDGE_VLAN_INFO_PVID);
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_vlans == 1 && decoded.out_vlan[0].id == 100 &&
           decoded.out_vlan[0].proto == htons(ETH_P_8021Q));
    assert(decoded.out_bridge_vid == 100 && decoded.out_logical == &br);

    /* Untagged for the PVID is the ordinary access port, and adds nothing. */
    bridge_out_fixture();
    bridge_vlan(100, 100, BRIDGE_VLAN_INFO_UNTAGGED | BRIDGE_VLAN_INFO_PVID);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(!decoded.out_vlans && decoded.out_bridge_vid == 100);

    /* A bridge on the ingress side, which is the shipping shape: the LAN is
     * bridged and the WAN is not. */
    bridge_fixture();
    reverse_route.dst.dev = &in_br;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(!decoded.in_vlans && decoded.in_bridge == &in_br &&
           decoded.in_logical == &in_br && !decoded.out_bridge);

    /* Ingress through br-lan.100 on an access port: the frame arrives
     * untagged, so there is no POP and no ingress selector to check. */
    bridge_fixture();
    in_br.vlan_filtering = true;
    in_br.pvid = 100;
    in.br_nvlans = 1;
    in.br_vlans[0] = (struct br_vlan_entry){ .vid = 100,
        .flags = BRIDGE_VLAN_INFO_UNTAGGED | BRIDGE_VLAN_INFO_PVID };
    br_tag.real_dev = &in_br;
    reverse_route.dst.dev = &br_tag;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(!decoded.in_vlans && decoded.in_bridge == &in_br &&
           decoded.in_bridge_vid == 100);
    /* Tagged on that port instead, and the tag reappears on both the POP and
     * the ingress selector. This is also the only shape where the bridge is
     * neither logical device, so it is the one that proves a bridge is pinned
     * and watched in its own right rather than as somebody's route target. */
    bridge_fixture();
    in_br.vlan_filtering = true;
    in_br.pvid = 1;
    in.br_nvlans = 1;
    in.br_vlans[0] = (struct br_vlan_entry){ .vid = 100, .flags = 0 };
    br_tag.real_dev = &in_br;
    reverse_route.dst.dev = &br_tag;
    encap_actions(1, NULL, 0);
    encap_keys(ingress_one, ARRAY_SIZE(ingress_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_vlans == 1 && decoded.in_vlan[0].id == 100 &&
           decoded.in_bridge == &in_br && decoded.in_bridge_vid == 100);
    assert(decoded.in_logical == &br_tag && !decoded.out_bridge);
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    assert(out.refs == 1 && br_tag.refs == 1 && in_br.refs == 1 && !in.refs);
    ft_device_retire(&in_br, &ft_link_invalidations);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !out.refs && !br_tag.refs && !in_br.refs && !allocated);

    /* A second tag inside the bridge's own: the bridge resolves on the
     * outermost tag, which is 100 and not the 300 above it. The egress port
     * is untagged for 100 and a member of 300, so the bridge strips its own
     * tag and the inner one survives. Resolving on the wrong end of the stack
     * would key the FDB on 300 and leave both tags on the wire. */
    bridge_fixture();
    br.vlan_filtering = true;
    br.pvid = 1;
    out.br_nvlans = 2;
    out.br_vlans[0] = (struct br_vlan_entry){ .vid = 100,
        .flags = BRIDGE_VLAN_INFO_UNTAGGED };
    out.br_vlans[1] = (struct br_vlan_entry){ .vid = 300, .flags = 0 };
    route.dst.dev = &br_qinq;
    neighbour.dev = &br_qinq;
    encap_actions(0, (const u16[]){ 300 }, 1);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_vlans == 1 && decoded.out_vlan[0].id == 300);
    assert(decoded.out_bridge == &br && decoded.out_bridge_vid == 100);

    /* A bridge port that is a VLAN device on the physical one -- br-lan over
     * eth3.100: the walk finds the port from below and descends from it, so
     * the device's tag is pushed, recorded against it, and the bridge, which
     * filters nothing, adds none. */
    bridge_out_fixture();
    out.master = NULL;
    out_tag.master = &br;
    encap_actions(0, (const u16[]){ 100 }, 1);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_vlans == 1 && decoded.out_vlan[0].id == 100 &&
           decoded.out_vlan[0].ifindex == out_tag.ifindex);
    assert(decoded.out_bridge == &br && decoded.out_bridge_vid == 0);
    /* The same port as a tagged member of a vlan-aware bridge: two tags on
     * the wire, the port's device's outermost and the bridge's inside it,
     * as Netfilter pushes them. */
    bridge_out_fixture();
    out.master = NULL;
    out_tag.master = &br;
    br.vlan_filtering = true;
    br.pvid = 200;
    out_tag.br_nvlans = 1;
    out_tag.br_vlans[0] = (struct br_vlan_entry){ .vid = 200, .flags = 0 };
    encap_actions(0, (const u16[]){ 100, 200 }, 2);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_vlans == 2);
    assert(decoded.out_vlan[0].id == 100 && decoded.out_vlan[0].ifindex == out_tag.ifindex);
    assert(decoded.out_vlan[1].id == 200 && !decoded.out_vlan[1].ifindex);
    assert(decoded.out_bridge == &br && decoded.out_bridge_vid == 200);
    /* And the port's MTU, not the physical one's, bounds the direction. */
    out_tag.mtu = 1400;
    assert(ft_port_mtu(&decoded) == 1400);
    out_tag.mtu = 1500;

#define BRIDGE_REJECT(...) do { bridge_out_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
    /* The port a bridged flow leaves by is the one the FDB chose, and the
     * redirect names it. A bridge the port is not enslaved to describes a
     * different path entirely. */
    BRIDGE_REJECT(out.master = NULL);
    BRIDGE_REJECT(out.master = &in_br);
    /* Two VLAN devices of the port both enslaved to the bridge: which one
     * the FDB chose cannot be told from below, so the walk declines. */
    BRIDGE_REJECT(out.master = NULL; out_tag.master = &br; out_qinq.master = &br);
    /* A vlan-aware bridge whose egress port is not a member of the resolved
     * VLAN would have failed the path walk outright, so Netfilter would never
     * have described this flow. The action list is made to agree with the tag
     * the PVID implies, so only the membership lookup can decline it. */
    BRIDGE_REJECT(bridge_vlan(100, 200, 0);
                  encap_actions(0, push_one, ARRAY_SIZE(push_one)));
    /* No PVID configured is the same refusal: VID zero is nobody's member. */
    BRIDGE_REJECT(bridge_vlan(0, 100, 0);
                  encap_actions(0, (const u16[]){ 0 }, 1));
    /* A bridge filtering in 802.1ad is declined for the reason a VLAN device
     * in 802.1ad is: the kernel describes no selector for such a tag and
     * emits no push action for one. Made to agree with itself, so only the
     * protocol check can refuse it. */
    BRIDGE_REJECT(bridge_vlan(100, 100, BRIDGE_VLAN_INFO_PVID);
                  br.br_proto = ETH_P_8021AD;
                  encap_actions(0, push_one, ARRAY_SIZE(push_one));
                  rule.action.entries[4].vlan.proto = htons(ETH_P_8021AD));
    /* The bridge carries its own MTU and its own address, exactly as a VLAN
     * device does, and both belong to the flow that routes through it. */
    BRIDGE_REJECT(br.mtu = 1491);
    /* A bridge whose address is not its egress port's -- every port of
     * OpenWrt's br-lan but the one it took its address from -- is admitted,
     * and the direction carries the bridge's address, as Linux sends with. */
    {
        u8 port_mac[ETH_ALEN];

        bridge_out_fixture();
        ether_addr_copy(port_mac, br.dev_addr);
        br.dev_addr[5]++;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(ether_addr_equal(decoded.src_mac, br.dev_addr) &&
               !ether_addr_equal(decoded.src_mac, out.dev_addr));
        /* A VAP behind the bridge keeps the older rule until its own source
         * is proved on the air: the bridge's address must be the VAP's. */
        ether_addr_copy(br.dev_addr, port_mac);
        vap_dev = &out;
        bridge_out_fixture();
        br.dev_addr[5]++;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        ether_addr_copy(br.dev_addr, port_mac);
        bridge_out_fixture();
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(ether_addr_equal(decoded.src_mac, out.dev_addr));
        vap_dev = NULL;
    }
    /* A neighbour on the port underneath is not this flow's neighbour. */
    BRIDGE_REJECT(neighbour.dev = &out);
    /* An inserted tag the action list does not push, and a pushed tag the
     * bridge does not insert, are both refused. */
    BRIDGE_REJECT(bridge_vlan(100, 100, BRIDGE_VLAN_INFO_PVID));
    BRIDGE_REJECT(encap_actions(0, push_one, ARRAY_SIZE(push_one)));
#undef BRIDGE_REJECT

    /* Two bridges, one per direction, is three distinct devices pinned plus
     * the egress port -- and each is a dependency the flow retires on. */
    bridge_fixture();
    route.dst.dev = &br;
    neighbour.dev = &br;
    reverse_route.dst.dev = &in_br;
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    assert(out.refs == 1 && br.refs == 1 && in_br.refs == 1 && !in.refs && !br_tag.refs);
    ft_device_retire(&br, &ft_mtu_invalidations);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    assert(!ft_count && !out.refs && !br.refs && !in_br.refs && !allocated);

    /* The ingress bridge is watched too, and so is a VLAN device above one:
     * br-lan.100 and br-lan are separate objects and both are pinned. */
    bridge_fixture();
    bridge_vlan(1, 100, 0);
    route.dst.dev = &br_tag;
    neighbour.dev = &br_tag;
    reverse_route.dst.dev = &in_br;
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    assert(out.refs == 1 && br.refs == 1 && br_tag.refs == 1 && in_br.refs == 1);
    ft_device_retire(&in_br, &ft_link_invalidations);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !out.refs && !br.refs && !br_tag.refs && !in_br.refs && !allocated);

    /* One bridge carrying both directions is counted once, which is what an
     * inter-VLAN route across a single vlan-aware bridge looks like. */
    bridge_fixture();
    bridge_vlan(1, 100, 0);
    in.master = &br;
    in.br_nvlans = 1;
    in.br_vlans[0] = (struct br_vlan_entry){ .vid = 1,
        .flags = BRIDGE_VLAN_INFO_UNTAGGED | BRIDGE_VLAN_INFO_PVID };
    route.dst.dev = &br_tag;
    neighbour.dev = &br_tag;
    reverse_route.dst.dev = &br;
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_bridge == &br && decoded.in_bridge == &br);
    assert(decoded.out_bridge_vid == 100 && decoded.in_bridge_vid == 1);
    assert(!decoded.in_vlans && decoded.out_vlans == 1);
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    /* The bridge is both this direction's ingress logical device and the
     * egress path's bridge, so it is pinned once for each -- what matters is
     * that the puts mirror the holds, which the teardown below proves. */
    assert(br.refs == 2 && br_tag.refs == 1 && out.refs == 1);
    ft_device_retire(&br, &ft_link_invalidations);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !br.refs && !br_tag.refs && !out.refs && !allocated);
}

/* The FDB pins a bridged flow's egress port, and nothing else here watches
 * it. Each case installs one entry, delivers one event and requires the
 * handle to move or stay exactly as the pinning did. */
static void test_bridge_fdb(void)
{
    const u8 *dst = neighbour.ha;
    struct switchdev_notifier_fdb_info info;
    u64 before;

    /* Install a bridged egress direction whose destination MAC is the one the
     * bridge would have looked up. */
#define FDB_FIXTURE() do { bridge_out_fixture(); bridge_vlan(100, 100, \
        BRIDGE_VLAN_INFO_UNTAGGED | BRIDGE_VLAN_INFO_PVID); \
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1); \
    info = (struct switchdev_notifier_fdb_info){ .info.dev = &out, .addr = dst, .vid = 100 }; \
    before = ft_fdb_invalidations; } while (0)
#define FDB_DRAIN() do { ft_handle_invalidate(&handle, &ft_mac_invalidations); \
    ft_retire_workfn(NULL); assert(!ft_count && !allocated); } while (0)

    /* The event finds the entry by the address and VID it carries, and an
     * entry holding a neighbour by that neighbour, rather than walking every
     * flow: both fire at the rate stations learn and resolve. */
    FDB_FIXTURE();
    {
        struct cdx_ft_entry *e = list_entry(ft_entries.next, struct cdx_ft_entry, list);

        assert(!hlist_unhashed(&e->fdb_node));
        assert(hlist_unhashed(&e->neigh_node) == !e->neigh);
    }
    FDB_DRAIN();

    /* A delete against the port the flow leaves by withdraws the pinning. */
    FDB_FIXTURE();
    assert(ft_fdb_event(NULL, SWITCHDEV_FDB_DEL_TO_DEVICE, &info) == NOTIFY_DONE);
    assert(handle.invalid && ft_fdb_invalidations == before + 1);
    FDB_DRAIN();

    /* An add naming the same port re-states it and changes nothing. */
    FDB_FIXTURE();
    assert(ft_fdb_event(NULL, SWITCHDEV_FDB_ADD_TO_DEVICE, &info) == NOTIFY_DONE);
    assert(!handle.invalid && ft_fdb_invalidations == before);
    /* An add naming another port is a station that roamed, and the hardware
     * entry would otherwise keep forwarding to the old one. */
    info.info.dev = &decoy;
    assert(ft_fdb_event(NULL, SWITCHDEV_FDB_ADD_TO_DEVICE, &info) == NOTIFY_DONE);
    assert(handle.invalid && ft_fdb_invalidations == before + 1);
    FDB_DRAIN();

    /* Another station's address, and another VLAN, are other flows' pinnings. */
    FDB_FIXTURE();
    info.info.dev = &decoy;
    info.vid = 101;
    assert(ft_fdb_event(NULL, SWITCHDEV_FDB_DEL_TO_DEVICE, &info) == NOTIFY_DONE);
    assert(!handle.invalid);
    info.vid = 100;
    info.addr = in.dev_addr;
    assert(ft_fdb_event(NULL, SWITCHDEV_FDB_DEL_TO_DEVICE, &info) == NOTIFY_DONE);
    assert(!handle.invalid);
    /* Neither is an unrelated event on the same chain. */
    assert(ft_fdb_event(NULL, SWITCHDEV_PORT_ATTR_SET, &info) == NOTIFY_DONE);
    assert(!handle.invalid && ft_fdb_invalidations == before);
    FDB_DRAIN();

    /* An unbridged flow has no FDB dependency, so the same event leaves it
     * alone however well its address matches. */
    fixture();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    assert(hlist_unhashed(&list_entry(ft_entries.next, struct cdx_ft_entry, list)->fdb_node));
    info = (struct switchdev_notifier_fdb_info){ .info.dev = &decoy, .addr = dst, .vid = 0 };
    before = ft_fdb_invalidations;
    assert(ft_fdb_event(NULL, SWITCHDEV_FDB_DEL_TO_DEVICE, &info) == NOTIFY_DONE);
    assert(!handle.invalid && ft_fdb_invalidations == before);
    FDB_DRAIN();
#undef FDB_FIXTURE
#undef FDB_DRAIN

    /* Per-port VLAN membership decides whether a frame leaves tagged, and
     * reconfiguring it emits no netdev event, so this is the only thing that
     * notices: every flow through the port is retired and its software flows
     * are swept, the bindings and admission left up. It must never claim the
     * object: a handled port-VLAN object makes the bridge skip vlan_vid_add()
     * and filter the VLAN out of the port entirely. */
    struct switchdev_obj vlan_obj = { .id = SWITCHDEV_OBJ_ID_PORT_VLAN };
    struct switchdev_obj mdb_obj = { .id = SWITCHDEV_OBJ_ID_PORT_MDB };
    struct switchdev_notifier_port_obj_info obj = { .info.dev = &out, .obj = &vlan_obj };
    const unsigned long vlan_events[] = { SWITCHDEV_PORT_OBJ_ADD, SWITCHDEV_PORT_OBJ_DEL };

    bridge_out_fixture();
    assert(ft_replace(&binding, &cls) == 0);
    assert(!atomic_read(&ft_invalid));
    unsigned vlan_changes = mc_bridge_changes;
    for (unsigned i = 0; i < ARRAY_SIZE(vlan_events); i++) {
        u64 links = ft_link_invalidations;
        unsigned sweeps = stopped_scheduled;
        assert(ft_swdev_event(NULL, vlan_events[i], &obj) == NOTIFY_DONE);
        assert(!atomic_read(&ft_invalid) && !obj.handled);
        assert(handle.invalid && ft_link_invalidations == links + 1);
        assert(stopped_scheduled == sweeps + 1);
        nswept = swept_under_rtnl = 0;
        ft_stopped_workfn(NULL);
        assert(nswept == 1 && swept_under_rtnl == 1 && swept[0] == &out);
        handle.invalid = false;
    }
    /* The bridged multicast learner holds the same VLAN decisions for its
     * flows' copies and ingress, and hears both. */
    assert(mc_bridge_changes == vlan_changes + 2);
    /* A device nothing here depends on is somebody else's bridge. Every
     * bridge installs its default PVID on a port the moment it is enslaved,
     * whatever its VLAN filtering setting, so a scope test that let this
     * through would retire every flow whenever any device anywhere was
     * enslaved to anything. */
    obj.info.dev = &upper;
    unsigned unrelated_sweeps = stopped_scheduled;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_OBJ_ADD, &obj) == NOTIFY_DONE);
    assert(!atomic_read(&ft_invalid) && !obj.handled && !handle.invalid);
    assert(stopped_scheduled == unrelated_sweeps);
    obj.info.dev = &out;
    /* An MDB object goes to the multicast learner and must not reach the VLAN
     * arm: it is a membership to install rather than a dependency that
     * changed, so retiring every flow that touches this device for one would
     * be both wrong and expensive -- a channel change would flush the
     * unicast table. */
    obj.obj = &mdb_obj;
    mc_objects = 0;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_OBJ_ADD, &obj) == NOTIFY_DONE);
    assert(mc_objects == 1);
    assert(!atomic_read(&ft_invalid) && !obj.handled);
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_OBJ_DEL, &obj) == NOTIFY_DONE);
    assert(mc_objects == 2);
    assert(!atomic_read(&ft_invalid) && !obj.handled);
    /* A host membership takes the same route. */
    mdb_obj.id = SWITCHDEV_OBJ_ID_HOST_MDB;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_OBJ_ADD, &obj) == NOTIFY_DONE);
    assert(mc_objects == 3);
    assert(!atomic_read(&ft_invalid) && !obj.handled);
    mdb_obj.id = SWITCHDEV_OBJ_ID_PORT_MDB;
    obj.obj = &vlan_obj;

    /* Whether the bridge filters by VLAN at all, and in which protocol, are
     * the other two inputs to the derivation, and both arrive as attributes
     * against the bridge rather than as objects against a port. Neither emits
     * a netdev event, so dropping them would leave the hardware pushing a tag
     * software had stopped pushing. Each retires every flow through the
     * bridge and sweeps its ports -- this harness gives it one, decoy. */
    struct switchdev_attr filtering = { .id = SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING };
    struct switchdev_attr protocol = { .id = SWITCHDEV_ATTR_ID_BRIDGE_VLAN_PROTOCOL };
    struct switchdev_attr ageing = { .id = SWITCHDEV_ATTR_ID_BRIDGE_AGEING_TIME };
    struct switchdev_notifier_port_attr_info set = { .info.dev = &br, .attr = &filtering };
    struct switchdev_attr *bridge_vlan[] = { &filtering, &protocol };

    for (unsigned i = 0; i < ARRAY_SIZE(bridge_vlan); i++) {
        u64 links = ft_link_invalidations;
        unsigned sweeps = stopped_scheduled;
        set.attr = bridge_vlan[i];
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
        assert(!atomic_read(&ft_invalid) && !set.handled);
        assert(handle.invalid && ft_link_invalidations == links + 1);
        assert(stopped_scheduled == sweeps + 1);
        nswept = swept_under_rtnl = 0;
        ft_stopped_workfn(NULL);
        assert(nswept == 1 && swept_under_rtnl == 1 && swept[0] == &decoy);
        handle.invalid = false;
    }
    /* Another attribute of the same bridge changes nothing this derivation
     * reads, and neither does either attribute on an unrelated bridge. */
    unsigned bridge_sweeps = stopped_scheduled;
    set.attr = &ageing;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    assert(!atomic_read(&ft_invalid) && !set.handled && !handle.invalid);
    set.attr = &filtering;
    set.info.dev = &upper;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    assert(!atomic_read(&ft_invalid) && !set.handled && !handle.invalid);
    assert(stopped_scheduled == bridge_sweeps);
    /* Multicast router, snooping and forwarding changes -- the bridge's own
     * router state among them -- refresh routed groups and ask the bridge
     * about every bridged flow again, without claiming the attribute or
     * retiring unrelated unicast entries. */
    enum switchdev_attr_id changes[] = {
        SWITCHDEV_ATTR_ID_BRIDGE_MROUTER,
        SWITCHDEV_ATTR_ID_PORT_MROUTER, SWITCHDEV_ATTR_ID_BRIDGE_MC_DISABLED,
        SWITCHDEV_ATTR_ID_PORT_BRIDGE_FLAGS, SWITCHDEV_ATTR_ID_PORT_STP_STATE,
        SWITCHDEV_ATTR_ID_PORT_MST_STATE, SWITCHDEV_ATTR_ID_BRIDGE_MST,
        SWITCHDEV_ATTR_ID_PORT_VLAN_STATE,
    };
    for (unsigned i = 0; i < ARRAY_SIZE(changes); i++) {
        /* A port going (or staying) FORWARDING retires nothing and queues
         * no sweep, and neither does switching MST on, which only stops
         * the ports' own STP states from applying. */
        struct switchdev_attr change = { .id = changes[i] };
        unsigned kicks = mroute_kicks, sweeps = stopped_scheduled, bridges = mc_bridge_changes;
        if (changes[i] == SWITCHDEV_ATTR_ID_PORT_STP_STATE)
            change.u.stp_state = BR_STATE_FORWARDING;
        if (changes[i] == SWITCHDEV_ATTR_ID_PORT_MST_STATE)
            change.u.mst_state.state = BR_STATE_FORWARDING;
        if (changes[i] == SWITCHDEV_ATTR_ID_PORT_VLAN_STATE)
            change.u.vlan_state = (struct switchdev_vlan_state){ 100, BR_STATE_FORWARDING };
        if (changes[i] == SWITCHDEV_ATTR_ID_BRIDGE_MST)
            change.u.mst = true;
        set.attr = &change;
        set.info.dev = changes[i] == SWITCHDEV_ATTR_ID_BRIDGE_MROUTER ? &br : &out;
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
        assert(mroute_kicks == kicks + 1 && stopped_scheduled == sweeps);
        assert(mc_bridge_changes == bridges + 1);
        assert(!atomic_read(&ft_invalid) && !set.handled && !handle.invalid);
        set.info.dev = NULL;
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
        assert(mroute_kicks == kicks + 1 && mc_bridge_changes == bridges + 1);
    }
    set.attr = NULL;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);

    /* A port STP takes out of FORWARDING retires every flow through it:
     * software stops forwarding there at once, and the hardware would carry
     * on in both directions under the shared handle. Blocking, disabled and
     * an MSTI leaving FORWARDING all count, and so does one VLAN of the port.
     * Other ports' entries are left alone. */
    const u8 stopped[] = { BR_STATE_BLOCKING, BR_STATE_DISABLED, BR_STATE_LISTENING };
    unsigned records = allocated, sweeps = stopped_scheduled;
    int decoy_refs = decoy.refs, out_refs = out.refs;
    for (unsigned i = 0; i < ARRAY_SIZE(stopped); i++) {
        struct switchdev_attr stp = { .id = SWITCHDEV_ATTR_ID_PORT_STP_STATE,
                                      .u.stp_state = stopped[i] };
        u64 before = ft_stp_invalidations;
        set.attr = &stp;
        set.info.dev = &decoy;
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
        assert(ft_stp_invalidations == before);
        set.info.dev = &out;
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
        assert(ft_stp_invalidations == before + 1);
        assert(!atomic_read(&ft_invalid) && !set.handled);
        handle.invalid = false;
    }
    struct switchdev_attr msti = { .id = SWITCHDEV_ATTR_ID_PORT_MST_STATE,
                                   .u.mst_state = { .msti = 1, .state = BR_STATE_BLOCKING } };
    u64 before_mst = ft_stp_invalidations;
    set.attr = &msti;
    set.info.dev = &out;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    assert(ft_stp_invalidations == before_mst + 1);
    handle.invalid = false;
    struct switchdev_attr vlan_state = { .id = SWITCHDEV_ATTR_ID_PORT_VLAN_STATE,
                                         .u.vlan_state = { .vid = 100, .state = BR_STATE_BLOCKING } };
    u64 before_vlan = ft_stp_invalidations;
    set.attr = &vlan_state;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    assert(ft_stp_invalidations == before_vlan + 1 && !set.handled);
    handle.invalid = false;

    /* Software flows through a stopped port go too, whoever owns them: one
     * this adapter refused, or another table's, names the port as its ingress,
     * and the flowtable hook runs before the bridge could drop the frame --
     * so the untouched decoy port is swept as well. The sweep is queued, one
     * record per port however many events named it, holding the device until
     * it runs: an MSTI's state arrives in an RCU section and native cleanup
     * sleeps. It takes RTNL first, so a change whose event came before it is
     * in place, then waits out a grace period, so a flow a walk described
     * just before the change is in the table to be found, and cleans outside
     * the backend transaction. */
    assert(stopped_scheduled == sweeps + 2 && allocated == records + 2);
    assert(decoy.refs == decoy_refs + 1 && out.refs == out_refs + 1);
    unsigned grace = grace_periods;
    nswept = swept_under_rtnl = 0;
    ft_stopped_workfn(NULL);
    assert(grace_periods == grace + 1 && !rtnl);
    assert(nswept == 2 && swept_under_rtnl == 2 && swept[0] == &decoy && swept[1] == &out);
    assert(allocated == records && decoy.refs == decoy_refs && out.refs == out_refs);
    /* Drained: the next event queues afresh. */
    set.info.dev = &out;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    assert(stopped_scheduled == sweeps + 3);
    handle.invalid = false;
    nswept = swept_under_rtnl = 0;
    ft_stopped_workfn(NULL);
    assert(nswept == 1 && swept_under_rtnl == 1 && swept[0] == &out);
    assert(allocated == records && out.refs == out_refs);

    /* A VLAN of the bridge's own entry reaches every flow through the bridge
     * and every port of it; this harness gives the bridge one lower, decoy.
     * A port that is itself a VLAN device is swept at the real device too,
     * because that is where the forward-path walk ends. */
    u64 before_entry = ft_stp_invalidations;
    int br_refs = br.refs, tag_refs = out_tag.refs;
    set.info.dev = &br;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    assert(ft_stp_invalidations == before_entry + 1 && handle.invalid);
    handle.invalid = false;
    set.info.dev = &out_tag;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    nswept = swept_under_rtnl = 0;
    ft_stopped_workfn(NULL);
    assert(nswept == 3 && swept_under_rtnl == 3);
    assert(swept[0] == &decoy && swept[1] == &out_tag && swept[2] == &out);
    assert(allocated == records && br.refs == br_refs && out_tag.refs == tag_refs);

    /* The two bridge-wide MST events stop the whole bridge as well, and still
     * refresh routed groups. A VLAN moved to another MSTI takes up that
     * MSTI's state on every port, DISABLED where it has none, and no port
     * event reports it; switching MST off lets each port's own STP state
     * apply again. Neither says which port stopped, so every port is swept. */
    struct switchdev_attr remap = { .id = SWITCHDEV_ATTR_ID_VLAN_MSTI };
    struct switchdev_attr mst_off = { .id = SWITCHDEV_ATTR_ID_BRIDGE_MST, .u.mst = false };
    struct switchdev_attr *bridge_wide[] = { &remap, &mst_off };
    for (unsigned i = 0; i < ARRAY_SIZE(bridge_wide); i++) {
        u64 before_wide = ft_stp_invalidations;
        unsigned kicks = mroute_kicks, queued = stopped_scheduled;
        set.attr = bridge_wide[i];
        set.info.dev = &br;
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
        assert(mroute_kicks == kicks + 1 && stopped_scheduled == queued + 1);
        assert(ft_stp_invalidations == before_wide + 1 && handle.invalid);
        assert(!atomic_read(&ft_invalid) && !set.handled);
        handle.invalid = false;
        nswept = swept_under_rtnl = 0;
        ft_stopped_workfn(NULL);
        assert(nswept == 1 && swept_under_rtnl == 1 && swept[0] == &decoy);
        assert(allocated == records && br.refs == br_refs);
    }
    set.attr = &vlan_state;

    /* Losing the record to a failed allocation must not lose the sweep: the
     * work then cleans every bridge port in the namespace. */
    struct net_device *registry[] = { &in, &out, &upper, &decoy, &br };
    netdev_registry = registry;
    netdev_registry_len = ARRAY_SIZE(registry);
    allocation_fail = true;
    set.info.dev = &out;
    assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
    allocation_fail = false;
    assert(stopped_scheduled == sweeps + 8 && allocated == records && out.refs == out_refs);
    handle.invalid = false;
    nswept = swept_under_rtnl = 0;
    ft_stopped_workfn(NULL);
    assert(nswept == 3 && swept_under_rtnl == 3);
    assert(swept[0] == &in && swept[1] == &out && swept[2] == &decoy);
    /* Once, not on every run after. */
    nswept = 0;
    ft_stopped_workfn(NULL);
    assert(!nswept);
    netdev_registry = NULL;
    netdev_registry_len = 0;
    set.attr = NULL;

    /* switchdev's chain is global. Foreign-namespace bridge changes must
     * never reach init_net's learners or queue stopped-port cleanup. Use
     * the same device identity to make every missing guard observable. */
    struct net foreign_bridge_net = {0};
    unsigned foreign_kicks = mroute_kicks, foreign_bridges = mc_bridge_changes;
    unsigned foreign_objects = mc_objects, foreign_sweeps = stopped_scheduled;
    u64 foreign_invalidations = ft_stp_invalidations;
    out.net = &foreign_bridge_net;
    set.info.dev = &out;
    const struct switchdev_attr *foreign_attrs[] = {
        &filtering, &protocol, &msti, &vlan_state, &remap, &mst_off,
    };
    for (unsigned i = 0; i < ARRAY_SIZE(foreign_attrs); i++) {
        set.attr = foreign_attrs[i];
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_ATTR_SET, &set) == NOTIFY_DONE);
        assert(!set.handled);
    }
    struct switchdev_obj *foreign_objs[] = { &vlan_obj, &mdb_obj };
    obj.info.dev = &out;
    for (unsigned i = 0; i < ARRAY_SIZE(foreign_objs); i++) {
        obj.obj = foreign_objs[i];
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_OBJ_ADD, &obj) == NOTIFY_DONE);
        assert(ft_swdev_event(NULL, SWITCHDEV_PORT_OBJ_DEL, &obj) == NOTIFY_DONE);
        assert(!obj.handled);
    }
    assert(mroute_kicks == foreign_kicks && mc_bridge_changes == foreign_bridges);
    assert(mc_objects == foreign_objects && stopped_scheduled == foreign_sweeps);
    assert(ft_stp_invalidations == foreign_invalidations && !atomic_read(&ft_invalid));
    assert(!handle.invalid && allocated == records && out.refs == out_refs);
    out.net = NULL;
    set.attr = NULL;

    /* A port whose egress queues changed under it -- an HTB tree coming or
     * going -- re-installs everything that transmits on it: its flows are
     * retired to be readmitted against the new queues, and its SAs and
     * multicast groups are handed on to be rebuilt, each only after the
     * change is counted, which is what something built meanwhile compares
     * against. Other ports are left alone. */
    u64 before_qos = ft_qos_invalidations, counted = ft_egress_changes;
    ipsec_egress_changed = mc_egress_changed = NULL;
    ft_egress_changed(&decoy);
    assert(ft_qos_invalidations == before_qos && ipsec_egress_changed == &decoy);
    assert(mc_egress_changed == &decoy && ft_egress_changes == counted + 1);
    ft_egress_changed(&out);
    assert(ft_qos_invalidations == before_qos + 1 && handle.invalid);
    assert(ipsec_egress_changed == &out && mc_egress_changed == &out);
    assert(ft_egress_changes == counted + 2);
    assert(egress_changes_seen_by_ipsec == counted + 2 && egress_changes_seen_by_mc == counted + 2);
    handle.invalid = false;

    ft_handle_invalidate(&handle, &ft_mac_invalidations);
    ft_retire_workfn(NULL);
    assert(!ft_count && !allocated);
}

/* The concentrator's address, which is the Ethernet destination a session
 * imposes and the one thing about the hop that no action, selector or device
 * can be cross-checked against. */
static const u8 AC_MAC[6] = { 2, 0xac, 0, 0, 0, 1 };
#define SESSION_ID 0x1234

/* Zero the two Ethernet-destination mangle words, which is what Netfilter
 * really writes for a session: flow_offload_eth_dst() resolves the NOARP
 * neighbour arp_constructor() builds on a ppp device, and that neighbour's
 * hardware address is the zero one a device with no address length leaves
 * behind. Entries 0 and 1 carry the source and are untouched. */
static void zero_ethernet_dest(void)
{
    rule.action.entries[2].mangle.val = 0;
    rule.action.entries[3].mangle.val = 0;
}

/* The same two words with an address in them, laid out the way
 * flow_offload_eth_dst() lays one out: the first four bytes in one action and
 * the last two in the next, whose remaining half belongs to the source. */
static void ethernet_dest(const u8 *mac)
{
    const u8 first[4] = { mac[0], mac[1], mac[2], mac[3] };
    const u8 second[4] = { mac[4], mac[5], 0, 0 };

    memcpy(&rule.action.entries[2].mangle.val, first, 4);
    memcpy(&rule.action.entries[3].mangle.val, second, 4);
}

/* What a NOARP device that still has header ops leaves in every neighbour
 * built on it: arp_constructor() and ndisc_constructor() copy dev_addr into
 * neigh->ha, and flow_offload_eth_dst() then writes the first six bytes of
 * that. For a tunnel device dev_addr is its local endpoint -- four bytes for
 * sit, sixteen for ip6tnl -- so the words carry the address zero-padded or
 * truncated, never zero and never a real Ethernet address. */
static void tunnel_ethernet_dest(const struct net_device *dev)
{
    u8 own[ETH_ALEN] = {};

    memcpy(own, dev->dev_addr, min_t(unsigned int, dev->addr_len, ETH_ALEN));
    ethernet_dest(own);
}

/* Append one PPPoE push after whatever encapsulation actions are already
 * there, which is where nf_flow_rule_route_common() puts it: the pushes are
 * emitted outermost first and the session is the innermost header, so it
 * comes after every tag. */
static void session_push(u16 sid)
{
    unsigned at = rule.action.num_entries - 1;

    assert(rule.action.num_entries + 1 <= ARRAY_SIZE(rule.action.entries));
    rule.action.entries[at + 1] = rule.action.entries[at];
    rule.action.entries[at] = (struct flow_action_entry){
        .id = FLOW_ACTION_PPPOE_PUSH, .pppoe = { .sid = sid } };
    rule.action.num_entries++;
}

/* A session on the egress path, running straight on the physical port. The
 * route names the ppp device, the redirect still names the port, and the
 * session is what lies between. No neighbour moves to the ppp device: there
 * is none to move, which is half the point. The path is the session's, and
 * the flow is TCP, the kind carried into a path smaller than the LAN's; see
 * the reject case for UDP. */
static void pppoe_out_fixture(void)
{
    vlan_fixture();
    tcp_flow();
    assert(!ppp.refs && !in_ppp.refs);
    route.dst.dev = &ppp;
    cls.nf_mtu = ppp.mtu;
    egress_session = (struct nf_flow_session){ .lower_ifindex = out.ifindex,
                                               .id = SESSION_ID };
    memcpy(egress_session.h_dest, AC_MAC, ETH_ALEN);
    zero_ethernet_dest();
    session_push(SESSION_ID);
}

/* A session on the ingress path. The rule is indistinguishable from an
 * unencapsulated one -- no pop action, no dissector key, the same action count
 * -- so the devices are the only thing that says the frames arrive
 * encapsulated at all. */
static void pppoe_in_fixture(void)
{
    vlan_fixture();
    assert(!ppp.refs && !in_ppp.refs);
    reverse_route.dst.dev = &in_ppp;
    ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                .id = SESSION_ID + 1 };
    memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
}

#define PPPOE_REJECT(...) do { pppoe_out_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
#define PPPOE_IN_REJECT(...) do { pppoe_in_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)

static void test_pppoe(void)
{
    struct cdx_ft_rule decoded;
    const u16 push_one[] = { 100 };

    /* Egress session on the port itself. The destination comes from the
     * session, not from the rule, because the rule carries zeros. */
    pppoe_out_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_session.present && decoded.out_session.id == SESSION_ID);
    assert(!memcmp(decoded.out_session.mac, AC_MAC, ETH_ALEN));
    assert(!memcmp(decoded.dst_mac, AC_MAC, ETH_ALEN));
    assert(!decoded.in_session.present && !decoded.out_vlans && !decoded.in_vlans);
    assert(decoded.out_logical == &ppp && decoded.out == &out && decoded.in == &in);
    /* The Ethernet source is still the port's, exactly as for a tagged flow. */
    assert(!memcmp(decoded.src_mac, out.dev_addr, ETH_ALEN));
    /* The MTU is the ppp device's, which already accounts for the eight bytes
     * the session header costs. */
    assert(decoded.mtu == 1492 && ppp.mtu == 1492);
    /* A ppp device set larger than that is held to what the port carries
     * with the session header on, which is what the hardware inserts (A340). */
    pppoe_out_fixture(); ppp.mtu = cls.nf_mtu = 1500;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1492);
    ppp.mtu = 1492;
    /* UDP from a 1500-byte LAN into the session would be fragmented by the
     * microcode, so it stays in software; the other way it fits the LAN.
     * An ingress session counts eight bytes less of the frame. */
    PPPOE_REJECT(udp_flow());
    pppoe_in_fixture(); cls.nf_mtu = 1492;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1492);
    pppoe_in_fixture(); cls.nf_mtu = 1491;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* A ppp device set smaller counts for no less: the concentrator may still
     * send what the Ethernet below carries. */
    pppoe_in_fixture(); in_ppp.mtu = cls.nf_mtu = 1480;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    in_ppp.mtu = 1492;

    /* No neighbour is consulted at all. Making every lookup fail leaves the
     * decode untouched, which an ordinary flow would not survive. */
    pppoe_out_fixture();
    neigh_ok = false;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    neigh_ok = true;

    /* Ingress session. Netfilter describes it with nothing: no pop, no key,
     * five actions -- the same rule an unencapsulated flow produces. */
    pppoe_in_fixture();
    assert(rule.action.num_entries == 5);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_session.present && !decoded.out_session.present);
    assert(decoded.in_logical == &in_ppp && decoded.in == &in);
    /* An ingress session carries no identity into the rule, because the strip
     * validates none. What it must not do is disturb the egress destination. */
    assert(!memcmp(decoded.dst_mac, neighbour.ha, ETH_ALEN));

    /* The shape the bench runs: the session over a VLAN device over the port.
     * The tag below the session is still derived by the walk, and its push
     * comes before the session's. */
    pppoe_out_fixture();
    egress_session.lower_ifindex = out_tag.ifindex;
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_session.present && decoded.out_vlans == 1 &&
           decoded.out_vlan[0].id == 100);
    assert(rule.action.entries[4].id == FLOW_ACTION_VLAN_PUSH &&
           rule.action.entries[5].id == FLOW_ACTION_PPPOE_PUSH);

    /* And over a bridge, where the device below the session has no tag of its
     * own but does have a bridge hop the walk must still cross. */
    bridge_fixture();
    tcp_flow();
    route.dst.dev = &ppp;
    cls.nf_mtu = ppp.mtu;
    egress_session = (struct nf_flow_session){ .lower_ifindex = br.ifindex,
                                               .id = SESSION_ID };
    memcpy(egress_session.h_dest, AC_MAC, ETH_ALEN);
    zero_ethernet_dest();
    session_push(SESSION_ID);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_session.present && decoded.out_bridge == &br &&
           !decoded.out_vlans);

    /* Both directions over sessions, with different ids, which is what a
     * router between two PPPoE accesses looks like. */
    pppoe_out_fixture();
    reverse_route.dst.dev = &in_ppp;
    ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                .id = SESSION_ID + 1 };
    memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_session.present && decoded.in_session.present);
    assert(decoded.out_session.id == SESSION_ID &&
           decoded.in_session.id == SESSION_ID + 1);

    /* Re-entering the port a frame arrived on, with a session on one side
     * only: two distinct paths, exactly as two different tag stacks are, so
     * the hairpin rule must not collapse them into one. */
    pppoe_out_fixture();
    rule.action.entries[rule.action.num_entries - 1].dev = &in;
    source_mac(&in);
    egress_session.lower_ifindex = in.ifindex;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out == &in && decoded.in == &in && decoded.out_session.present);

    /* Every way the hop can fail to describe something the hardware could
     * reproduce. */
    PPPOE_REJECT(egress_session.lower_ifindex = 0);      /* device named none */
    PPPOE_REJECT(egress_session.lower_ifindex = 9999);   /* named one that is gone */
    PPPOE_REJECT(egress_session.lower_ifindex = ppp.ifindex); /* named itself */
    /* A second session below the first: one record for the path means the
     * hop below resolves to the device this one already named. */
    PPPOE_REJECT(egress_session.lower_ifindex = in_ppp.ifindex);
    /* A session below a tag, which is the wrong way round on the wire. */
    PPPOE_REJECT(route.dst.dev = &out_tag; out_tag.real_dev = &ppp;
                 encap_actions(0, push_one, ARRAY_SIZE(push_one)));
    out_tag.real_dev = &out;
    /* Session zero is reserved for discovery. The pushed sid is zeroed to
     * agree with it, so the id test is the only thing left that can decline
     * this -- without that, the action cross-check refuses it instead and the
     * case passes while the guard it names does nothing. */
    PPPOE_REJECT(egress_session.id = 0;
                 rule.action.entries[4].pppoe.sid = 0);
    PPPOE_REJECT(memset(egress_session.h_dest, 0, ETH_ALEN));
    PPPOE_REJECT(egress_session.h_dest[0] |= 1);         /* multicast concentrator */
    PPPOE_REJECT(cls.nf_session = NULL);
    /* The push must agree with the walk, which is the only cross-check the
     * hop has. */
    PPPOE_REJECT(rule.action.entries[4].pppoe.sid = SESSION_ID + 1);
    PPPOE_REJECT(rule.action.entries[4].id = FLOW_ACTION_VLAN_PUSH);
    PPPOE_REJECT(rule.action.entries[4].id = FLOW_ACTION_VLAN_POP);
    /* A push where the walk found no session, and a session where the rule
     * pushed nothing. */
    PPPOE_REJECT(route.dst.dev = &out);
    PPPOE_REJECT(rule.action.entries[4] = rule.action.entries[5];
                 rule.action.num_entries--);
    /* The Ethernet destination must be the zero one Netfilter writes. A
     * kernel that started resolving something there would otherwise be
     * silently overridden by the session's address. */
    PPPOE_REJECT(rule.action.entries[2].mangle.val = 0x33221102);
    /* The device below the session may carry an address of its own -- an
     * ISP's MAC binding -- and pppoe_xmit() builds the header against it, so
     * the direction carries it as its source. */
    pppoe_out_fixture();
    egress_session.lower_ifindex = out_tag.ifindex;
    out_tag.dev_addr[5]++;
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(ether_addr_equal(decoded.src_mac, out_tag.dev_addr) &&
           !ether_addr_equal(decoded.src_mac, out.dev_addr));
    ether_addr_copy(out_tag.dev_addr, out.dev_addr);
    /* A session plus a full tag stack exceeds the encapsulation budget. */
    PPPOE_REJECT(egress_session.lower_ifindex = out_qinq.ifindex;
                 encap_actions(0, (const u16[]){ 100, 300 }, 2));
    /* Netfilter named a session on a path this walk never crossed one on. */
    PPPOE_IN_REJECT(reverse_route.dst.dev = &in);
    PPPOE_IN_REJECT(cls.nf_session_reverse = NULL);
    PPPOE_IN_REJECT(ingress_session.lower_ifindex = 0);
    /* An ingress session must not be given a pop the kernel never emits. */
    PPPOE_IN_REJECT(encap_actions(1, NULL, 0));

    /* IPv6 over a session, which the firmware carries: the insert opcode
     * names no PPP protocol id, so the ucode picks one, and it picks the
     * IPv6 one -- measured on hardware at line rate with the peer parsing
     * every frame. Nothing about the family reaches this decode, which is
     * the point: the session is described identically either way. TCP, the
     * kind carried from a 1500-byte LAN into the session's smaller path. */
    fixture6();
    tcp_flow();
    route6.dst.dev = &ppp;
    cls.nf_mtu = ppp.mtu;
    egress_session = (struct nf_flow_session){ .lower_ifindex = out.ifindex,
                                               .id = SESSION_ID };
    memcpy(egress_session.h_dest, AC_MAC, ETH_ALEN);
    zero_ethernet_dest();
    session_push(SESSION_ID);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.family == AF_INET6 && decoded.out_session.present);
    assert(decoded.out_session.id == SESSION_ID);
    assert(!memcmp(decoded.dst_mac, AC_MAC, ETH_ALEN));
    assert(!decoded.in_session.present && decoded.mtu == 1492);
    /* A UDP upload into it stays in software, where an oversized packet
     * gets its Packet Too Big rather than the microcode's empty fragments. */
    udp_flow();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* And the other way round, where the rule describes the session with
     * nothing at all and only the devices say it is there. */
    fixture6();
    reverse_route6.dst.dev = &in_ppp;
    ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                .id = SESSION_ID + 1 };
    memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
    assert(rule.action.num_entries == 5);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.family == AF_INET6 && decoded.in_session.present);
    assert(decoded.in_session.id == SESSION_ID + 1 && !decoded.out_session.present);

    /* Lifecycle. A session direction holds no neighbour, so it has to reach
     * the watch list by another route -- and a device event has to find it
     * there. The reference counts prove the ppp device is pinned like any
     * other logical device, and the teardown proves the unlink happens even
     * with nothing to release. */
    pppoe_out_fixture();
    u64 links = ft_link_invalidations;
    /* Admission and removal run inside the backend transaction the rule
     * callback holds, which is also what serializes the session statistics
     * records a session direction claims. ft_retire_workfn takes it itself,
     * so it stays outside. */
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    assert(!ft_neighbour_refs && ppp.refs == 1 && out.refs == 1);
    assert(ft_neigh_entries.next != &ft_neigh_entries);
    ft_device_retire(&ppp, &ft_link_invalidations);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !ppp.refs && !out.refs && !allocated);
    assert(ft_neigh_entries.next == &ft_neigh_entries);

    /* Statistics on a session direction must not reach for a neighbour that
     * is not there, and must not report the flow as unused. */
    pppoe_out_fixture();
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    struct cdx_ft_entry *entry = ft_find(&binding, cls.cookie);
    assert(entry && !entry->neigh);
    cls.command = FLOW_CLS_STATS;
    assert(ft_stats(entry, &cls) == 0);
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_remove(entry) == 0 && !ft_count);
    cdx_ft_end();
    drop_dev_records();
    assert(!ppp.refs && !out.refs && !allocated);
}

/* One more flow over a named session, on top of a fixture already laid out.
 * Mutates only what varies, because re-running a fixture while an entry is
 * live trips its own assertions. Every guard other than the one a case is
 * about is made to agree: the push carries the same id the session record
 * does, so a case that expects a refusal gets it from the guard it names
 * rather than from the action cross-check. */
static void session_rule(unsigned long cookie, u16 sport, u16 sid, int lower_ifindex)
{
    cls.cookie = cookie;
    cls.stats = (struct flow_stats){0};
    pk.src = htons(sport);
    egress_session.id = sid;
    egress_session.lower_ifindex = lower_ifindex;
    rule.action.entries[4].pppoe.sid = sid;
}

static unsigned dev_record_count(void)
{
    struct cdx_ft_dev_stats *record;
    unsigned n = 0;

    list_for_each_entry(record, &ft_dev_stats, list) n++;
    return n;
}

static struct cdx_ft_dev_stats *dev_record(int ifindex)
{
    struct cdx_ft_dev_stats *record;

    list_for_each_entry(record, &ft_dev_stats, list)
        if (record->ifindex == ifindex && !record->gone) return record;
    return NULL;
}

static void device_unregistered(struct net_device *dev)
{
    struct netdev_notifier_info info = { .dev = dev };

    assert(!cdx_info->ctrl.mutex);
    ft_netdev_event(NULL, NETDEV_UNREGISTER, &info);
    /* The backstop latch an UNREGISTER with no close before it raises for a
     * port still in use is another case's business (test_removal_order). */
    ft_invalid = 0;
}

static unsigned session_record_count(void)
{
    struct cdx_ft_dev_stats *record;
    unsigned n = 0;

    list_for_each_entry(record, &ft_dev_stats, list)
        n += record->kind == CDX_FT_STATS_TIMESTAMPED;
    return n;
}

/* Interface-level counters for a ppp device: one timestamped record per
 * device, claimed by the first direction crossing its session and kept for the
 * device's life, published to the device with the session's framing. The
 * firmware pool is four records deep and shared with the legacy owner, so
 * running out is an expected outcome and not a failure -- the flow installs
 * and forwards, and the record says it is counting nowhere so the degradation
 * can be seen.
 *
 * Admission and removal run inside the backend transaction the rule callback
 * holds, which is what serializes the record list as well; the fixtures do not
 * touch it, so it is held across each section. Dropping the records between
 * sections stands in for the devices going away.
 */
static void test_pppoe_stats(void)
{
    struct cdx_ft_entry *first, *second;
    struct cdx_ft_dev_stats *record;
    struct cdx_ft_stats rx, tx;
    unsigned allocations, frees;

    cdx_ft_begin();
    assert(!stats_in_use() && !dev_record_count());
    allocations = stats_allocations;

    /* First admission of a session claims the ppp device's record, publishes
     * it to that device with the PPPoE framing, and hands the encoder the
     * transmit half's index -- never zero, which is somebody else's. */
    pppoe_out_fixture();
    session_rule(1, 10000, 0x1234, out.ifindex);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    assert(stats_in_use() == 1 && stats_allocations == allocations + 1);
    first = ft_find(&binding, 1);
    assert(first && first->out_stats && !first->in_stats);
    record = first->out_stats;
    assert(record == dev_record(ppp.ifindex) && record->kind == CDX_FT_STATS_TIMESTAMPED);
    assert(record->refs == 1 && record->slot && record->slot->kind == CDX_FT_STATS_TIMESTAMPED);
    assert(record->slot->published_ifindex == ppp.ifindex);
    /* The strip counts the frame less the session header alone -- the tags
     * under the session, none here, stay in -- and the insert has put the
     * session header on; the device counts the payload alone. */
    assert(record->slot->published_rx_overhead == ft_ppp_rx_overhead(0));
    assert(record->slot->published_tx_overhead == FT_PPP_TX_OVERHEAD);
    assert(ft_ppp_rx_overhead(0) == ETH_HLEN && ft_ppp_rx_overhead(1) == ETH_HLEN + VLAN_HLEN);
    assert(FT_PPP_TX_OVERHEAD == ETH_HLEN + PPPOE_SES_HLEN);
    assert(observed_out_stats == record->slot->tx_index);
    assert(observed_out_stats && !observed_in_stats);
    assert(session_record_count() == 1 && dev_record_count() == 1);
    /* The row carries the session the walk resolved, in full. */
    assert(record->session.present && record->session.id == 0x1234);
    assert(record->session.lower_ifindex == out.ifindex);
    assert(!memcmp(record->session.mac, AC_MAC, ETH_ALEN));

    /* Read-back. A fresh record has counted nothing; what the firmware puts
     * there is reported per half; and a device with no record reads as zeroes
     * rather than as an error, which is what it has to show. */
    cdx_ft_stats_read(record->slot, &rx, &tx);
    assert(!rx.packets && !rx.bytes && !tx.packets && !tx.bytes);
    record->slot->tx = (struct cdx_ft_stats){ .bytes = 4096, .packets = 32 };
    cdx_ft_stats_read(record->slot, &rx, &tx);
    assert(tx.packets == 32 && tx.bytes == 4096 && !rx.packets && !rx.bytes);
    cdx_ft_stats_read(NULL, &rx, &tx);
    assert(!rx.packets && !rx.bytes && !tx.packets && !tx.bytes);

    /* A second connection over the same device shares the record: one slot,
     * two references. */
    session_rule(2, 10001, 0x1234, out.ifindex);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 2);
    second = ft_find(&binding, 2);
    assert(second && second->out_stats == record && record->refs == 2);
    assert(stats_in_use() == 1 && session_record_count() == 1);

    /* A session renegotiated under a device that stays is that device's
     * traffic: a different id on the same ppp device finds the same record,
     * and the row follows the newest direction. */
    session_rule(3, 10002, 0x1235, out.ifindex);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 3);
    assert(ft_find(&binding, 3)->out_stats == record && record->refs == 3);
    assert(record->session.id == 0x1235 && session_record_count() == 1);

    /* The record outlives its flows: retiring them returns the references
     * and nothing else, so the device's totals survive a connection going
     * idle, and the next one finds the same record and the same slot. */
    frees = stats_frees;
    assert(ft_remove(first) == 0 && record->refs == 2);
    assert(ft_remove(second) == 0 && ft_remove(ft_find(&binding, 3)) == 0 && !ft_count);
    assert(record->refs == 0 && !record->gone && stats_frees == frees);
    assert(stats_in_use() == 1 && session_record_count() == 1);
    assert(dev_record(ppp.ifindex) == record && record->slot);
    {
        struct cdx_ft_stats_slot *slot = record->slot;

        session_rule(4, 10003, 0x1236, out.ifindex);
        assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
        assert(ft_find(&binding, 4)->out_stats == record && record->refs == 1);
        assert(record->slot == slot && record->session.id == 0x1236);
        assert(ft_remove(ft_find(&binding, 4)) == 0 && !ft_count && record->refs == 0);
    }

    /* Only the device going frees it -- here with nothing naming it, so the
     * reaper does the freeing -- and a new device under the same index then
     * starts a record of its own. */
    cdx_ft_end();
    dev_stats_scheduled = 0;
    device_unregistered(&ppp);
    assert(dev_stats_scheduled == 1);
    ft_dev_stats_reap(NULL);
    cdx_ft_begin();
    assert(!dev_record_count() && !stats_in_use() && stats_frees == frees + 1);

    /* Exhaustion. The pool has nothing: the device's record exists and says
     * so, the encoder is told there is none, and the flow installs regardless.
     * Returning a slot later does not retrofit one -- the answer a device got
     * is the answer it keeps, so a live connection's counters never begin
     * halfway through its life -- and the record, slotless, still outlives its
     * flows. */
    pppoe_out_fixture();
    stats_alloc_fail = -ENOSPC;
    session_rule(20, 12000, 0x3000, out.ifindex);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    stats_alloc_fail = 0;
    first = ft_find(&binding, 20);
    record = first->out_stats;
    assert(record && !record->slot && record->refs == 1 && !observed_out_stats);
    assert(session_record_count() == 1 && !stats_in_use());
    session_rule(21, 12001, 0x3000, out.ifindex);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 2);
    assert(ft_find(&binding, 21)->out_stats == record && !record->slot && !observed_out_stats);
    assert(ft_remove(first) == 0 && ft_remove(ft_find(&binding, 21)) == 0 && !ft_count);
    assert(dev_record(ppp.ifindex) == record && !record->slot && !record->refs);
    /* Gone and unreferenced, it is reaped like any other; the device that
     * comes back under the index gets a slot if the pool has one. This one
     * runs its session over a VLAN device, the shape the bench has: the tag
     * under the session stays in what the strip counts, so the device's
     * receive framing grows by it, and the tag's own record sits alongside. */
    cdx_ft_end();
    device_unregistered(&ppp);
    ft_dev_stats_reap(NULL);
    cdx_ft_begin();
    assert(!dev_record_count());
    pppoe_out_fixture();
    /* The session's push is named before the tag's is inserted ahead of it. */
    session_rule(22, 12002, 0x3001, out_tag.ifindex);
    encap_actions(0, (const u16[]){ 100 }, 1);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 22);
    record = first->out_stats;
    assert(stats_in_use() == 1 && record && record->slot);
    assert(record->slot->published_rx_overhead == ETH_HLEN + VLAN_HLEN);
    assert(record->slot->published_tx_overhead == FT_PPP_TX_OVERHEAD);
    assert(observed_out_stats == record->slot->tx_index);
    assert(first->out_vlan_stats[0] && first->out_vlan_stats[0]->ifindex == out_tag.ifindex);
    assert(plain_in_use() == 1 && dev_record_count() == 2);
    assert(ft_remove(first) == 0 && !ft_count);

    /* An allocation failing for any other reason lands in the same place: the
     * flow installs, counts nowhere, and holds a record saying so. */
    cdx_ft_end();
    drop_dev_records();
    pppoe_out_fixture();
    cdx_ft_begin();
    stats_alloc_fail = -ENOMEM;
    session_rule(31, 13001, 0x4001, out.ifindex);
    assert(ft_replace(&binding, &cls) == 0 && !observed_out_stats);
    assert(session_record_count() == 1 && !dev_record(ppp.ifindex)->slot);
    stats_alloc_fail = 0;
    assert(ft_remove(ft_find(&binding, 31)) == 0 && !ft_count);

    /* A flow whose hardware installation fails releases its reference with
     * everything else. */
    session_rule(32, 13002, 0x4002, out.ifindex);
    hardware_fail = true;
    assert(ft_replace(&binding, &cls) == -EIO && !ft_count);
    hardware_fail = false;
    assert(dev_record(ppp.ifindex) && !dev_record(ppp.ifindex)->refs);

    /* A record has two halves and the direction decides which one is counted
     * into: a direction that strips counts received frames, one that inserts
     * counts transmitted ones. The two halves of a connection therefore
     * describe the device between them. The ingress fixture's session runs on
     * another ppp device, which gets a record of its own. */
    cdx_ft_end();
    drop_dev_records();
    pppoe_in_fixture();
    cdx_ft_begin();
    /* Not session_rule(): that one names an egress session, and naming one
     * here would be a session the walk never crosses. The ingress fixture has
     * already described this direction's. */
    cls.cookie = 40;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 40);
    assert(first && first->in_stats && !first->out_stats);
    record = first->in_stats;
    assert(record == dev_record(in_ppp.ifindex) && record->slot && record->refs == 1);
    assert(record->slot->published_ifindex == in_ppp.ifindex);
    assert(observed_in_stats == record->slot->rx_index && !observed_out_stats);
    assert(record->slot->rx_index != record->slot->tx_index);
    assert(record->session.present && record->session.id == SESSION_ID + 1);
    assert(ft_remove(first) == 0 && !ft_count);
    assert(stats_in_use() == 1 && session_record_count() == 1 && !record->refs);

    /* A flow with no session claims nothing at all. */
    cdx_ft_end();
    drop_dev_records();
    fixture();
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0);
    assert(!stats_in_use() && !dev_record_count());
    assert(!observed_in_stats && !observed_out_stats);
    assert(ft_remove(ft_find(&binding, cls.cookie)) == 0 && !ft_count);
    cdx_ft_end();
}

/* The outer endpoints and the outer next hop, all distinct from every address
 * the flow fixtures use, so nothing can pass by matching the wrong one. */
#define TNL4_LOCAL   htonl(0xc0a80a01)	/* 192.168.10.1 */
#define TNL4_REMOTE  htonl(0xcb0071c8)	/* 203.0.113.200 */
#define TNL4_NEXTHOP htonl(0xc0a80afe)	/* 192.168.10.254 */
#define TNL6_PREFIX  0xfc00cafe
/* The outer next hop's Ethernet address, which is what a tunnel egress uses
 * as its destination -- the tunnel device resolves none of its own. */
static const u8 OUTER_MAC[6] = { 2, 0x0e, 0, 0, 0, 7 };
static struct in6_addr tnl6_local(void) { return addr6(TNL6_PREFIX, 1); }
static struct in6_addr tnl6_remote(void) { return addr6(TNL6_PREFIX, 2); }
static struct in6_addr tnl6_nexthop(void) { return addr6(0xfe800000, 9); }

static void sit_parms(struct ip_tunnel *priv)
{
    memset(priv, 0, sizeof(*priv));
    priv->parms.iph.saddr = TNL4_LOCAL;
    priv->parms.iph.daddr = TNL4_REMOTE;
    priv->parms.iph.ttl = 64;
    priv->parms.iph.tos = 0;
}

static void tnl6_parms(struct ip6_tnl *priv)
{
    memset(priv, 0, sizeof(*priv));
    priv->parms.laddr = tnl6_local();
    priv->parms.raddr = tnl6_remote();
    priv->parms.hop_limit = 63;
    priv->parms.proto = IPPROTO_IPIP;
}

/* Every tunnel device restored to the configuration the hops below agree
 * with, because the rejection cases work by pulling one of the two out of
 * step with the other. A device's address is its local endpoint, which is
 * what its neighbours -- and so Netfilter's Ethernet destination -- carry. */
static void tunnel_devices(void)
{
    __be32 local4 = TNL4_LOCAL;
    struct in6_addr local6 = tnl6_local();

    assert(!sit.refs && !in_sit.refs && !ip6tnl.refs && !in_ip6tnl.refs);
    sit.type = in_sit.type = ARPHRD_SIT;
    sit.addr_len = in_sit.addr_len = sizeof(local4);
    /* The MTUs `ip link add` derives: the port's less the outer header. */
    sit.mtu = in_sit.mtu = 1480;
    memset(sit.dev_addr, 0, ETH_ALEN);
    memcpy(sit.dev_addr, &local4, sizeof(local4));
    memcpy(in_sit.dev_addr, sit.dev_addr, ETH_ALEN);
    sit_parms(&sit_priv);
    sit_parms(&in_sit_priv);

    ip6tnl.type = in_ip6tnl.type = ARPHRD_TUNNEL6;
    ip6tnl.addr_len = in_ip6tnl.addr_len = sizeof(local6);
    ip6tnl.mtu = in_ip6tnl.mtu = 1452;
    memcpy(ip6tnl.dev_addr, &local6, ETH_ALEN);
    memcpy(in_ip6tnl.dev_addr, ip6tnl.dev_addr, ETH_ALEN);
    tnl6_parms(&ip6tnl_priv);
    tnl6_parms(&in_ip6tnl_priv);
}

/* One hop per mode, as the kernel's forwarding-path walk records it. */
static void tnl4_hop(struct nf_flow_tunnel *hop, int lower)
{
    memset(hop, 0, sizeof(*hop));
    hop->lower_ifindex = lower;
    hop->family = AF_INET;
    hop->proto = IPPROTO_IPV6;
    hop->ttl = 64;
    hop->tos = 0;
    hop->flags = CDX_FT_TUNNEL_DF;
    hop->saddr = v4(TNL4_LOCAL);
    hop->daddr = v4(TNL4_REMOTE);
    hop->nexthop = v4(TNL4_NEXTHOP);
    memcpy(hop->h_dest, OUTER_MAC, ETH_ALEN);
}

static void tnl6_hop(struct nf_flow_tunnel *hop, int lower)
{
    memset(hop, 0, sizeof(*hop));
    hop->lower_ifindex = lower;
    hop->family = AF_INET6;
    hop->proto = IPPROTO_IPIP;
    hop->ttl = 63;
    hop->flowlabel = htonl(0x12345);
    hop->saddr.in6 = tnl6_local();
    hop->daddr.in6 = tnl6_remote();
    hop->nexthop.in6 = tnl6_nexthop();
    memcpy(hop->h_dest, OUTER_MAC, ETH_ALEN);
}

/* The outer next hop's neighbour, which lives on the device below the tunnel
 * and in the outer header's family -- never on the tunnel device, which has
 * none, and not necessarily in the flow's family either. */
static void outer_neighbour(struct net_device *lower, u8 family)
{
    gateway = (struct neighbour){ .tbl = family == AF_INET6 ? &nd_tbl : &arp_tbl,
                                  .nud_state = NUD_PERMANENT, .dev = lower };
    memcpy(gateway.ha, OUTER_MAC, ETH_ALEN);
    if (family == AF_INET6)
        gateway.primary_key.in6 = tnl6_nexthop();
    else
        gateway.primary_key.ip = TNL4_NEXTHOP;
}

/* 6o4 egress: an IPv6 flow leaving by a sit device that runs straight on the
 * egress port. The route names the tunnel device, the redirect still names
 * the port, and the outer IPv4 header is what lies between. TCP, the kind
 * carried into the tunnel's path from a larger LAN; see the reject case for
 * UDP. */
static void sit_out_fixture(void)
{
    fixture6();
    tcp_flow();
    tunnel_devices();
    route6.dst.dev = &sit;
    cls.nf_mtu = sit.mtu;
    tnl4_hop(&egress_tunnel, out.ifindex);
    tunnel_ethernet_dest(&sit);
    outer_neighbour(&out, AF_INET);
}

/* 6o4 ingress. Netfilter describes it with nothing at all -- no pop, no key,
 * the same five actions an unencapsulated flow produces -- so the devices are
 * the only thing saying the frames arrive encapsulated. The egress side stays
 * an ordinary routed one, destination and all. */
static void sit_in_fixture(void)
{
    fixture6();
    tunnel_devices();
    reverse_route6.dst.dev = &in_sit;
    tnl4_hop(&ingress_tunnel, in.ifindex);
}

/* 4o6 egress: an IPv4 flow leaving by an ip6tnl device in ipip6 mode. Built on
 * the VLAN fixture so the cases that put a tag or a bridge under the tunnel
 * have the devices they need. TCP, the kind carried into the tunnel's path
 * from a larger LAN; see the reject case for UDP. */
static void ip6tnl_out_fixture(void)
{
    vlan_fixture();
    tcp_flow();
    tunnel_devices();
    route.dst.dev = &ip6tnl;
    cls.nf_mtu = ip6tnl.mtu;
    tnl6_hop(&egress_tunnel, out.ifindex);
    tunnel_ethernet_dest(&ip6tnl);
    outer_neighbour(&out, AF_INET6);
}

static void ip6tnl_in_fixture(void)
{
    vlan_fixture();
    tunnel_devices();
    reverse_route.dst.dev = &in_ip6tnl;
    tnl6_hop(&ingress_tunnel, in.ifindex);
}

#define TUNNEL_REJECT(...) do { sit_out_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
#define TUNNEL_IN_REJECT(...) do { sit_in_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
#define TUNNEL6_REJECT(...) do { ip6tnl_out_fixture(); __VA_ARGS__; \
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)

/* Declared with the device dependencies it belongs to; used here because a
 * tunnel device's events are the whole of its lifecycle. */
static void device_event(struct net_device *dev, unsigned long event, bool invalid);
static void upper_event(struct net_device *dev, unsigned devices);

static void test_tunnel(void)
{
    struct cdx_ft_rule decoded;
    const u16 push_one[] = { 100 };
    union nf_inet_addr expected;

    /* 6o4 egress. Everything about the hop reaches the rule, because nothing
     * else records it: no action describes the header and no selector
     * describes the one the reverse direction strips. */
    sit_out_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.present && !decoded.in_tunnel.present);
    assert(decoded.out_tunnel.mode == CDX_FT_TUNNEL_6O4);
    /* A 1500-byte port into the 1480-byte tunnel: the microcode would
     * fragment the outer packet and lose the inner one, so a UDP direction
     * stays in software, where the inner packet gets its Packet Too Big --
     * whatever MTU the LAN advertises, which a host may ignore. */
    TUNNEL_REJECT(udp_flow());
    sit_out_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.family == AF_INET);
    assert(decoded.out_tunnel.proto == IPPROTO_IPV6);
    assert(decoded.out_tunnel.ttl == 64 && !decoded.out_tunnel.tos);
    assert(decoded.out_tunnel.flags == CDX_FT_TUNNEL_DF);
    assert(decoded.out_tunnel.header_size == 20);
    expected = v4(TNL4_LOCAL);
    assert(nf_inet_addr_cmp(&decoded.out_tunnel.local, &expected));
    expected = v4(TNL4_REMOTE);
    assert(nf_inet_addr_cmp(&decoded.out_tunnel.remote, &expected));
    expected = v4(TNL4_NEXTHOP);
    assert(nf_inet_addr_cmp(&decoded.out_tunnel.nexthop, &expected));
    assert(!memcmp(decoded.out_tunnel.mac, OUTER_MAC, ETH_ALEN));
    assert(decoded.out_tunnel.ifindex == sit.ifindex);
    assert(decoded.out_tunnel.lower_ifindex == out.ifindex);
    /* The destination is the outer next hop, not anything the tunnel device
     * resolved and not what the mangle words carry. */
    assert(!memcmp(decoded.dst_mac, OUTER_MAC, ETH_ALEN));
    assert(!memcmp(decoded.src_mac, out.dev_addr, ETH_ALEN));
    /* The hardware ports are unchanged; only the logical device moves, the
     * way a tag moves it. No encapsulation slot is spent. */
    assert(decoded.out_logical == &sit && decoded.out == &out && decoded.in == &in);
    assert(!decoded.out_vlans && !decoded.in_vlans);
    assert(!decoded.out_session.present && !decoded.in_session.present);
    /* The MTU is the tunnel device's, already reduced by the outer header;
     * putting the header back on is the backend's business, not this one's. */
    assert(decoded.mtu == 1480 && sit.mtu == 1480);

    /* 6o4 ingress. The rule is indistinguishable from an unencapsulated one,
     * so the devices are the whole of the evidence, and the egress side is
     * unaffected -- its destination still comes from its own neighbour. */
    sit_in_fixture();
    assert(rule.action.num_entries == 5);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_tunnel.present && !decoded.out_tunnel.present);
    assert(decoded.in_tunnel.mode == CDX_FT_TUNNEL_6O4);
    /* Linux applies no inbound policy to a 6in4 outer packet: its protocol
     * handler is registered with no_policy (tunnel64_protocol), and
     * ipip6_rcv() checks none. So the strip asks none, and one that would
     * refuse its outer packet, on any device, leaves it carried. */
    memset(&last_tunnel_policy, 0, sizeof(last_tunnel_policy));
    tunnel_policy_allowed = false;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(!last_tunnel_policy.u.ip4.saddr && !last_tunnel_policy.u.ip4.daddr);
    tunnel_policy_allowed = true;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_tunnel.header_size == 20);
    assert(decoded.in_tunnel.ifindex == in_sit.ifindex);
    assert(decoded.in_tunnel.lower_ifindex == in.ifindex);
    assert(decoded.in_logical == &in_sit && decoded.in == &in);
    assert(decoded.out_logical == &out && decoded.mtu == 1500);
    assert(!memcmp(decoded.dst_mac, neighbour.ha, ETH_ALEN));
    /* What arrives through it is what a full outer packet carries past its
     * 20-byte header, so UDP needs that much path and no more. */
    sit_in_fixture(); cls.nf_mtu = 1480;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1480);
    sit_in_fixture(); cls.nf_mtu = 1479;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    sit_in_fixture(); tcp_flow(); cls.nf_mtu = 1479;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    /* Nor does the detour take an IPv4 UDP direction into a tunnel smaller
     * than what arrives: what its offline port would fragment is the outer
     * packet (ft_detours()), and the refusal is certain before RTNL too. */
    detour_up = true;
    vlan_fixture();
    tunnel_devices();
    route.dst.dev = &ip6tnl;
    cls.nf_mtu = ip6tnl.mtu;
    tnl6_hop(&egress_tunnel, out.ifindex);
    tunnel_ethernet_dest(&ip6tnl);
    outer_neighbour(&out, AF_INET6);
    assert(ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    tcp_flow();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !decoded.detour);
    detour_up = false;

    /* 4o6 egress: the other mode, the other family, and a flow label and hop
     * limit the IPv4 header has nowhere to put. */
    ip6tnl_out_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.present && decoded.out_tunnel.mode == CDX_FT_TUNNEL_4O6);
    assert(decoded.out_tunnel.family == AF_INET6);
    assert(decoded.out_tunnel.proto == IPPROTO_IPIP);
    assert(decoded.out_tunnel.ttl == 63);
    assert(decoded.out_tunnel.flowlabel == htonl(0x12345));
    assert(decoded.out_tunnel.header_size == 40);
    expected = (union nf_inet_addr){ .in6 = tnl6_local() };
    assert(nf_inet_addr_cmp(&decoded.out_tunnel.local, &expected));
    expected = (union nf_inet_addr){ .in6 = tnl6_remote() };
    assert(nf_inet_addr_cmp(&decoded.out_tunnel.remote, &expected));
    expected = (union nf_inet_addr){ .in6 = tnl6_nexthop() };
    assert(nf_inet_addr_cmp(&decoded.out_tunnel.nexthop, &expected));
    assert(decoded.family == AF_INET && decoded.out_logical == &ip6tnl);
    assert(!memcmp(decoded.dst_mac, OUTER_MAC, ETH_ALEN));
    assert(decoded.mtu == 1452);
    /* A 1500-byte LAN into the 1452-byte tunnel: the microcode would
     * fragment a UDP packet without DF, so that direction stays in software,
     * while a TCP one is carried -- DF set, its segments clamped. */
    TUNNEL6_REJECT(udp_flow());

    /* 4o6 ingress. */
    ip6tnl_in_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_tunnel.present && decoded.in_tunnel.mode == CDX_FT_TUNNEL_4O6);
    assert(!memcmp(&last_tunnel_policy.u.ip6.saddr, &ingress_tunnel.daddr.in6, 16));
    assert(!memcmp(&last_tunnel_policy.u.ip6.daddr, &ingress_tunnel.saddr.in6, 16));
    assert(last_tunnel_policy.u.ip6.flowi6_proto == IPPROTO_IPIP);
    assert(last_tunnel_policy.u.ip6.flowi6_iif == ingress_tunnel.lower_ifindex);
    assert(last_tunnel_policy.u.ip6.flowi6_oif == LOOPBACK_IFINDEX);
    /* With a VRF in the namespace it is held before policy is asked
     * (test_tunnel_vrf()). */
    tunnel_policy_allowed = false;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    tunnel_policy_allowed = true;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.in_tunnel.header_size == 40 && !decoded.out_tunnel.present);
    assert(decoded.in_logical == &in_ip6tnl);
    /* The one receive property only this mode has, the outer DSCP copied
     * over the inner, keeps the strip in software: the microcode's copy adds
     * the outer ECN bits into the codepoint. The tunnel's insert, which the
     * property does not touch, is still carried. */
    ingress_tunnel.flags = CDX_FT_TUNNEL_DSCP_COPY;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    ip6tnl_out_fixture();
    egress_tunnel.flags = CDX_FT_TUNNEL_DSCP_COPY;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.present && decoded.out_tunnel.flags == CDX_FT_TUNNEL_DSCP_COPY);
    /* What arrives through it is what a full outer packet carries past its
     * 40-byte header -- a peer need not add the encapsulation limit the
     * device's own MTU allows for -- so UDP needs that much path. */
    ip6tnl_in_fixture(); cls.nf_mtu = 1460;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    ip6tnl_in_fixture(); cls.nf_mtu = 1459;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);

    /* The tunnel over a VLAN device. A tunnel is above every tag, so the
     * device the outer packet leaves by is walked exactly as it would be
     * without one: the tag is derived, the port is still the port, and the
     * outer neighbour belongs to the VLAN device. */
    ip6tnl_out_fixture();
    egress_tunnel.lower_ifindex = out_tag.ifindex;
    outer_neighbour(&out_tag, AF_INET6);
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.present && decoded.out_vlans == 1);
    assert(decoded.out_vlan[0].id == 100 && decoded.out_vlan[0].ifindex == out_tag.ifindex);
    assert(decoded.out_tunnel.lower_ifindex == out_tag.ifindex);
    assert(decoded.out == &out && decoded.out_logical == &ip6tnl);
    assert(!memcmp(decoded.dst_mac, OUTER_MAC, ETH_ALEN));
    assert(decoded.mtu == ip6tnl.mtu);
    /* A device below the tunnel smaller than the tunnel's MTU allows for
     * holds the direction to what it carries less the outer header, as
     * Linux holds the outer packet to it (A340). */
    out_tag.mtu = 1400;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1400 - 40);
    out_tag.mtu = 1500;

    /* And over a bridge, where the device below the tunnel has no tag of its
     * own but does have a bridge hop the walk must still cross. */
    bridge_fixture();
    tcp_flow();
    tunnel_devices();
    route.dst.dev = &ip6tnl;
    cls.nf_mtu = ip6tnl.mtu;
    tnl6_hop(&egress_tunnel, br.ifindex);
    tunnel_ethernet_dest(&ip6tnl);
    outer_neighbour(&br, AF_INET6);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.present && decoded.out_bridge == &br);
    assert(!decoded.out_vlans && decoded.out == &out);

    /* And over a PPPoE session -- DS-Lite or 6rd on a PPPoE WAN -- which is
     * the one shape where the tunnel does not decide the destination: the
     * outer packet is still addressed to the concentrator, so the session's
     * address wins and the hop's own may be the zero one a ppp device's
     * neighbours carry. The Ethernet words are what a real kernel writes:
     * the route names the tunnel, so they carry the tunnel device's address,
     * exactly as for a tunnel over a port. Zero words, which the ppp device's
     * own neighbour would have given, describe a route that never named the
     * tunnel and are refused. */
    ip6tnl_out_fixture();
    egress_tunnel.lower_ifindex = ppp.ifindex;
    memset(egress_tunnel.h_dest, 0, ETH_ALEN);
    egress_session = (struct nf_flow_session){ .lower_ifindex = out.ifindex,
                                               .id = SESSION_ID };
    memcpy(egress_session.h_dest, AC_MAC, ETH_ALEN);
    tunnel_ethernet_dest(&ip6tnl);
    session_push(SESSION_ID);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.present && decoded.out_session.present);
    assert(decoded.out_tunnel.lower_ifindex == ppp.ifindex);
    assert(decoded.out_session.lower_ifindex == out.ifindex);
    assert(!memcmp(decoded.dst_mac, AC_MAC, ETH_ALEN));
    assert(decoded.out == &out && decoded.out_logical == &ip6tnl);
    zero_ethernet_dest();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);

    /* Every way the hop can fail to describe something the hardware could
     * reproduce. */
    TUNNEL_REJECT(egress_tunnel.lower_ifindex = 0);        /* device named none */
    TUNNEL_REJECT(egress_tunnel.lower_ifindex = 9999);     /* named one that is gone */
    TUNNEL_REJECT(egress_tunnel.lower_ifindex = sit.ifindex); /* named itself */
    /* A TTL of zero means the inner packet's, and the insert writes the
     * header it is given. Both sides are zeroed so the guard that names it is
     * the one that declines, not the cross-check against the device. */
    TUNNEL_REJECT(egress_tunnel.ttl = 0; sit_priv.parms.iph.ttl = 0);
    /* An inherited TOS has a flag in the ip6tnl insert and none in the sit
     * one, and DSCP propagation on receive likewise. */
    TUNNEL_REJECT(egress_tunnel.flags |= CDX_FT_TUNNEL_INHERIT_TOS);
    TUNNEL_REJECT(egress_tunnel.flags |= CDX_FT_TUNNEL_DSCP_COPY);
    /* The hop must describe the header the device would build. */
    TUNNEL_REJECT(egress_tunnel.family = AF_INET6);
    TUNNEL_REJECT(egress_tunnel.proto = IPPROTO_IPIP);
    TUNNEL_REJECT(egress_tunnel.ttl = 63);
    TUNNEL_REJECT(sit_priv.parms.iph.ttl = 63);
    TUNNEL_REJECT(sit_priv.parms.iph.tos = 4);
    TUNNEL_REJECT(egress_tunnel.tos = 4);
    /* Endpoints, each way round, and the two "not configured at all" cases a
     * tunnel with no fixed remote or no chosen local produces. */
    TUNNEL_REJECT(egress_tunnel.daddr = v4(htonl(0xcb0071c9)));
    TUNNEL_REJECT(sit_priv.parms.iph.daddr = htonl(0xcb0071c9));
    TUNNEL_REJECT(sit_priv.parms.iph.daddr = 0);
    TUNNEL_REJECT(egress_tunnel.saddr = v4(htonl(0xc0a80a02)));
    TUNNEL_REJECT(egress_tunnel.saddr = v4(0));
    /* A remote that is not a single host is not a tunnel endpoint. */
    TUNNEL_REJECT(egress_tunnel.daddr = v4(htonl(0xe0000001));
                  sit_priv.parms.iph.daddr = htonl(0xe0000001));
    TUNNEL_REJECT(egress_tunnel.daddr = v4(htonl(0xffffffff));
                  sit_priv.parms.iph.daddr = htonl(0xffffffff));
    /* A device that is neither kind, which is every other upper device. */
    TUNNEL_REJECT(sit.type = ARPHRD_ETHER);
    /* The flow's family has to be the one the mode carries inside: an IPv4
     * flow through a sit device is IPv4 in IPv4 and an IPv6 one through an
     * ip6tnl device is IPv6 in IPv6, neither of which the hardware builds. */
    vlan_fixture();
    /* Each flow fits its path otherwise -- TCP, carried into a smaller path --
     * so the family is the only thing wrong with either. */
    tcp_flow();
    tunnel_devices();
    route.dst.dev = &sit;
    cls.nf_mtu = sit.mtu;
    tnl4_hop(&egress_tunnel, out.ifindex);
    tunnel_ethernet_dest(&sit);
    outer_neighbour(&out, AF_INET);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    fixture6();
    tcp_flow();
    tunnel_devices();
    route6.dst.dev = &ip6tnl;
    cls.nf_mtu = ip6tnl.mtu;
    tnl6_hop(&egress_tunnel, out.ifindex);
    tunnel_ethernet_dest(&ip6tnl);
    outer_neighbour(&out, AF_INET6);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* The Ethernet destination must be exactly what the tunnel device's own
     * neighbours carry. Zero is what a ppp device leaves and would mean this
     * tunnel has no local address; anything else means a kernel resolved
     * something here, which must not be silently overridden. */
    TUNNEL_REJECT(zero_ethernet_dest());
    TUNNEL_REJECT(ethernet_dest(neighbour.ha));
    TUNNEL_REJECT(ethernet_dest(OUTER_MAC));
    /* Truncation counts: a sixteen-byte address padded to six is not the same
     * six bytes as a four-byte one. */
    TUNNEL_REJECT(tunnel_ethernet_dest(&ip6tnl));
    /* The device below the tunnel may carry an address of its own; the outer
     * packet leaves through it with that address, and so does the direction. */
    ip6tnl_out_fixture();
    egress_tunnel.lower_ifindex = out_tag.ifindex;
    outer_neighbour(&out_tag, AF_INET6);
    out_tag.dev_addr[5]++;
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(ether_addr_equal(decoded.src_mac, out_tag.dev_addr) &&
           !ether_addr_equal(decoded.src_mac, out.dev_addr));
    ether_addr_copy(out_tag.dev_addr, out.dev_addr);
    /* A tunnel the kernel's walk crossed but this one did not reach: the
     * hardware would be asked to forward with no outer header at all. */
    TUNNEL_REJECT(route6.dst.dev = &out; ethernet_dest(neighbour.ha));
    TUNNEL_IN_REJECT(reverse_route6.dst.dev = &in);
    TUNNEL_REJECT(cls.nf_tunnel = NULL);
    TUNNEL_IN_REJECT(cls.nf_tunnel_reverse = NULL);
    /* A tunnel inside a transform, or a transform inside a tunnel, is a
     * header order nothing in this contract proves. */
    TUNNEL_REJECT(xfrm_policies = true; ipsec_sa = 7);
    TUNNEL_REJECT(xfrm_policies = true; ipsec_in_sa = 8);
    TUNNEL_IN_REJECT(xfrm_policies = true; ipsec_sa = 7);
    /* The outer neighbour is checked exactly as a routed flow's own is. */
    TUNNEL_REJECT(gateway.nud_state = NUD_FAILED);
    TUNNEL_REJECT(gateway.dev = &in);
    TUNNEL_REJECT(neigh_ok = false);
    /* Except that its address is the one the walk recorded when the flow was
     * created, which no later offer of the generation refreshes: a usable
     * neighbour that has moved is stale, like a changed source address. */
    sit_out_fixture(); gateway.ha[5]++;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -ESTALE);
    sit_out_fixture(); gateway.ha[5]++; gateway.nud_state = NUD_FAILED;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* An ip6tnl device carries its own set of cross-checks. */
    TUNNEL6_REJECT(ip6tnl_priv.parms.laddr = addr6(TNL6_PREFIX, 3));
    TUNNEL6_REJECT(ip6tnl_priv.parms.raddr = addr6(TNL6_PREFIX, 4));
    TUNNEL6_REJECT(egress_tunnel.saddr.in6 = addr6(TNL6_PREFIX, 5));
    TUNNEL6_REJECT(egress_tunnel.daddr.in6 = addr6(TNL6_PREFIX, 6));
    TUNNEL6_REJECT(ip6tnl_priv.parms.hop_limit = 64);
    TUNNEL6_REJECT(egress_tunnel.ttl = 64);
    /* A device carrying anything but IPv4 is not in ipip6 mode. */
    TUNNEL6_REJECT(ip6tnl_priv.parms.proto = IPPROTO_IPV6);
    TUNNEL6_REJECT(egress_tunnel.proto = IPPROTO_IPV6);
    /* The inherited traffic class has to agree with the device, both ways. */
    TUNNEL6_REJECT(ip6tnl_priv.parms.flags = IP6_TNL_F_USE_ORIG_TCLASS);
    TUNNEL6_REJECT(egress_tunnel.flags |= CDX_FT_TUNNEL_INHERIT_TOS);
    /* A multicast outer destination is not a tunnel endpoint here either. */
    TUNNEL6_REJECT(ip6tnl_priv.parms.raddr = addr6(0xff020000, 1);
                   egress_tunnel.daddr.in6 = addr6(0xff020000, 1));
    /* And the pair the device does accept: "any" as the payload protocol is
     * ipip6 as far as an IPv4 flow is concerned. */
    ip6tnl_out_fixture();
    ip6tnl_priv.parms.proto = 0;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.mode == CDX_FT_TUNNEL_4O6);
    /* As is an inherited class named on both sides at once. */
    ip6tnl_out_fixture();
    ip6tnl_priv.parms.flags = IP6_TNL_F_USE_ORIG_TCLASS;
    egress_tunnel.flags |= CDX_FT_TUNNEL_INHERIT_TOS;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_tunnel.flags & CDX_FT_TUNNEL_INHERIT_TOS);

    /* Lifecycle. A tunnel egress holds a neighbour, but not one of its own:
     * the outer next hop's, on the device below. */
    sit_out_fixture();
    u64 links = ft_link_invalidations;
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    struct cdx_ft_entry *entry = ft_find(&binding, cls.cookie);
    assert(entry && entry->neigh == &gateway && ft_neighbour_refs == 1);
    assert(gateway.refs == 1 && !neighbour.refs);
    /* The tunnel device is pinned like any other logical device; the ingress
     * port is its own logical device here and so is never held twice. */
    assert(sit.refs == 1 && out.refs == 1 && !in.refs);
    /* `ip tunnel change` rewrites the endpoints in place and raises only
     * NETDEV_CHANGE, on a device that is running with carrier: every flow
     * through it was admitted against the old parameters and has to go. */
    device_event(&sit, NETDEV_CHANGE, false);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !sit.refs && !out.refs && !allocated && !ft_neighbour_refs);

    /* Unregistration retires the flows through the tunnel and nothing else:
     * a tunnel device is never a port and never bound, so the bindings stay
     * up. The binding list is populated for this, because an empty one would
     * make the answer trivially the same either way -- and the same event on
     * the egress port, which the entry uses just as much, shows the
     * difference: the backstop latch, for an UNREGISTER that still finds the
     * port in use, which the kernel's close before it rules out
     * (test_removal_order). */
    sit_out_fixture();
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    list_add_tail(&binding.list, &ft_bindings);
    links = ft_link_invalidations;
    device_event(&sit, NETDEV_UNREGISTER, false);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    device_event(&out, NETDEV_UNREGISTER, true);
    list_del(&binding.list);
    ft_invalid = 0;
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !sit.refs && !out.refs && !allocated && !ft_neighbour_refs);

    /* The outer route is a dependency of its own, in the outer header's
     * family rather than the flow's: nothing borrowed from an IPv6 flow
     * watches an IPv4 route, and the inner destination stays on the tunnel
     * device whatever the outer route does. */
    sit_out_fixture();
    struct netevent_ipv4_route v4route = { .net = &init_net, .prefixlen = 32 };
    u64 routes = ft_route_invalidations;
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    v4route.dst = htonl(0xcb0071c9);
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &v4route);
    ft_retire_workfn(NULL);
    assert(!handle.invalid && ft_route_invalidations == routes && ft_count == 1);
    v4route.dst = TNL4_REMOTE;
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &v4route);
    ft_retire_workfn(NULL);
    assert(handle.invalid && ft_route_invalidations == routes + 1);
    drop_dev_records();
    assert(!ft_count && !allocated && !ft_neighbour_refs);

    /* And the mirror: a 4o6 tunnel's outer route is IPv6 while the flow is
     * IPv4, so the v6 watch has to reach an entry it would otherwise skip. */
    ip6tnl_out_fixture();
    struct netevent_ipv6_route v6route = { .net = &init_net, .prefixlen = 128 };
    routes = ft_route_invalidations;
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    v6route.dst = addr6(TNL6_PREFIX, 9);
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &v6route);
    ft_retire_workfn(NULL);
    assert(!handle.invalid && ft_route_invalidations == routes && ft_count == 1);
    v6route.dst = tnl6_remote();
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &v6route);
    ft_retire_workfn(NULL);
    assert(handle.invalid && ft_route_invalidations == routes + 1);
    drop_dev_records();
    assert(!ft_count && !allocated && !ft_neighbour_refs && !ip6tnl.refs);
}

/* The tunnel device records: one plain record per tunnel device, held for the
 * device's life rather than the flow's, with the strip counting into its
 * receive half and the insert into its transmit half -- the two halves
 * describing the tunnel between them, as a session's do. */
static unsigned tunnel_record_count(void)
{
    struct cdx_ft_dev_stats *record;
    unsigned n = 0;

    list_for_each_entry(record, &ft_dev_stats, list)
        n += record->tunnel.present;
    return n;
}

static void test_tunnel_stats(void)
{
    struct cdx_ft_entry *first, *second;
    struct cdx_ft_dev_stats *record;
    struct cdx_ft_stats_slot *slot;

    cdx_ft_begin();
    assert(!plain_in_use() && !dev_record_count());

    /* First admission claims the tunnel device's record from the plain pool,
     * publishes it to that device, and hands the encoder the transmit half's
     * index -- never zero, which is somebody else's. */
    sit_out_fixture();
    cls.cookie = 70;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 70);
    assert(first && first->out_tunnel_stats && !first->in_tunnel_stats);
    record = first->out_tunnel_stats;
    assert(record == dev_record(sit.ifindex) && record->kind == CDX_FT_STATS_PLAIN);
    assert(record->refs == 1 && record->slot && record->slot->kind == CDX_FT_STATS_PLAIN);
    assert(record->slot->published_ifindex == sit.ifindex);
    /* The identity the flow rows carry, so a record and a flow can be joined,
     * and what tells a tunnel device's record from a VLAN device's. */
    assert(record->tunnel.present && record->tunnel.ifindex == sit.ifindex);
    assert(record->tunnel.mode == CDX_FT_TUNNEL_6O4);
    assert(record->tunnel.lower_ifindex == out.ifindex);
    assert(tunnel_record_count() == 1 && dev_record_count() == 1);
    /* The strip counts the frame as it arrived less the outer header it
     * removed, so the framing to take off is the Ethernet header and whatever
     * tag or session sits under the tunnel -- none here; the insert counts
     * the outer packet with the Ethernet header still in it, so the framing
     * is that header plus the outer one. The device itself counts the inner
     * packet alone on both sides. */
    assert(record->slot->published_rx_overhead == ETH_HLEN);
    assert(record->slot->published_tx_overhead == ETH_HLEN + 20);
    assert(ft_tunnel_under(0, false) == 0 &&
           ft_tunnel_under(1, false) == VLAN_HLEN &&
           ft_tunnel_under(0, true) == PPPOE_SES_HLEN);
    assert(observed_out_tunnel == record->slot->tx_index && !observed_in_tunnel);
    assert(!(record->slot->tx_index & STATS_WITH_TS));
    assert(plain_in_use() == 1 && !stats_in_use());

    /* The other direction of the same connection strips what this one
     * inserts, so it finds the same record and counts into its other half.
     * The harness binds one port, so the reverse direction is offered against
     * that same binding with the tunnel on its ingress side; what is under
     * test is that one device's record serves a strip and an insert. */
    cls.cookie = 71;
    pk.src = htons(10001);
    route6.dst.dev = &out;
    reverse_route6.dst.dev = &sit;
    ethernet_dest(neighbour.ha);
    egress_tunnel = (struct nf_flow_tunnel){};
    tnl4_hop(&ingress_tunnel, in.ifindex);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 2);
    second = ft_find(&binding, 71);
    assert(second && second->in_tunnel_stats == record && !second->out_tunnel_stats);
    assert(record->refs == 2 && plain_in_use() == 1 && tunnel_record_count() == 1);
    assert(observed_in_tunnel == record->slot->rx_index && !observed_out_tunnel);
    assert(record->slot->rx_index != record->slot->tx_index);
    /* The row follows the newest direction admitted, as a session's does. */
    assert(record->tunnel.lower_ifindex == in.ifindex);

    /* The record outlives its flows: retiring them returns the references and
     * nothing else, so the device's totals survive the connections going
     * idle. */
    slot = record->slot;
    assert(ft_remove(first) == 0 && ft_remove(second) == 0 && !ft_count);
    assert(!record->refs && !record->gone && record->slot == slot);
    assert(dev_record(sit.ifindex) == record && plain_in_use() == 1);

    /* Only the device going frees it. */
    cdx_ft_end();
    dev_stats_scheduled = 0;
    device_unregistered(&sit);
    assert(dev_stats_scheduled == 1);
    ft_dev_stats_reap(NULL);
    cdx_ft_begin();
    assert(!dev_record_count() && !plain_in_use());
    cdx_ft_end();

    /* A tag under the tunnel stays in what the strip counts, so the device's
     * receive framing grows by it -- and the tag's own record sits alongside,
     * one plain record each. */
    ip6tnl_in_fixture();
    ingress_tunnel.lower_ifindex = in_tag.ifindex;
    encap_actions(1, NULL, 0);
    encap_keys((const u16[]){ 200 }, 1);
    cdx_ft_begin();
    cls.cookie = 72;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 72);
    record = first->in_tunnel_stats;
    assert(record && record->ifindex == in_ip6tnl.ifindex && record->tunnel.present);
    assert(record->slot->published_rx_overhead == ETH_HLEN + VLAN_HLEN);
    /* The transmit framing this record is published with is deliberately not
     * pinned here: a direction that only strips derives it from a half it
     * does not feed, and the two directions of one connection disagree about
     * it. See the note in the report. */
    assert(observed_in_tunnel == record->slot->rx_index);
    assert(first->in_vlan_stats[0] && first->in_vlan_stats[0]->ifindex == in_tag.ifindex);
    assert(!first->in_vlan_stats[0]->tunnel.present);
    assert(tunnel_record_count() == 1 && dev_record_count() == 2 && plain_in_use() == 2);
    /* And the frame the classifier counted, restated in Netfilter's units:
     * the outer header comes off before the inner packet exists, so it is
     * framing here exactly as the Ethernet header and the tag are. */
    assert(ft_l2_overhead(&first->rule) == ETH_HLEN + VLAN_HLEN + 40);
    first->hw->stats = (struct cdx_ft_counters){ .packets = 10, .bytes = 6000 };
    cls.command = FLOW_CLS_STATS;
    assert(ft_stats(first, &cls) == 0);
    assert(cls.stats.pkts == 10 &&
           cls.stats.bytes == 6000 - 10 * (ETH_HLEN + VLAN_HLEN + 40));
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_remove(first) == 0 && !ft_count);
    cdx_ft_end();
    drop_dev_records();

    /* A session under the tunnel counts the same way, one layer further in:
     * its header is still on the frame the strip counted. */
    ip6tnl_in_fixture();
    ingress_tunnel.lower_ifindex = in_ppp.ifindex;
    memset(ingress_tunnel.h_dest, 0, ETH_ALEN);
    ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                .id = SESSION_ID + 1 };
    memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
    cdx_ft_begin();
    cls.cookie = 73;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 73);
    record = first->in_tunnel_stats;
    assert(record && record->ifindex == in_ip6tnl.ifindex);
    assert(record->slot->published_rx_overhead == ETH_HLEN + PPPOE_SES_HLEN);
    /* The session's own record is the timestamped one, on the ppp device the
     * tunnel named as its lower rather than on the tunnel device. */
    assert(first->in_stats && first->in_stats->ifindex == in_ppp.ifindex);
    assert(first->in_stats->kind == CDX_FT_STATS_TIMESTAMPED);
    assert(!first->in_stats->tunnel.present);
    assert(ft_l2_overhead(&first->rule) == ETH_HLEN + PPPOE_SES_HLEN + 40);
    assert(ft_remove(first) == 0 && !ft_count);
    cdx_ft_end();
    drop_dev_records();

    /* The pool empty: the record exists and says so, the encoder is told
     * there is none, and the flow installs and forwards regardless. */
    sit_out_fixture();
    cdx_ft_begin();
    stats_alloc_fail = -ENOSPC;
    cls.cookie = 74;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    stats_alloc_fail = 0;
    first = ft_find(&binding, 74);
    record = first->out_tunnel_stats;
    assert(record && !record->slot && record->refs == 1 && !observed_out_tunnel);
    assert(tunnel_record_count() == 1 && !plain_in_use());
    assert(ft_remove(first) == 0 && !ft_count);
    cdx_ft_end();
    drop_dev_records();

    /* And a flow with no tunnel claims none of this. */
    fixture();
    cdx_ft_begin();
    cls.cookie = 75;
    assert(ft_replace(&binding, &cls) == 0);
    assert(!tunnel_record_count() && !dev_record_count());
    assert(!observed_in_tunnel && !observed_out_tunnel);
    assert(ft_remove(ft_find(&binding, 75)) == 0 && !ft_count);
    cdx_ft_end();
}

/* The VLAN device records: one per device the tags of a flow belong to, held
 * for the device's life rather than the flow's, published to the device in
 * the units its own counters use. */
static void test_vlan_stats(void)
{
    struct cdx_ft_entry *first, *second;
    struct cdx_ft_dev_stats *record, *outer, *inner;
    struct cdx_ft_stats_slot *slot;

    /* One egress tag, on eth3.100 over the egress port. The direction inserts,
     * so it names the record's transmit half; nothing is stripped, so the
     * ingress side names nothing. The record is published to the VLAN device
     * with the framing a first-position tag implies. */
    egress_tag_fixture();
    cdx_ft_begin();
    cls.cookie = 50;
    cls.stats = (struct flow_stats){0};
    assert(!plain_in_use() && !dev_record_count());
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 50);
    assert(first && first->out_vlan_stats[0] && !first->out_vlan_stats[1]);
    assert(!first->in_vlan_stats[0] && !first->in_stats && !first->out_stats);
    record = first->out_vlan_stats[0];
    assert(record == dev_record(out_tag.ifindex) && record->refs == 1 && !record->gone);
    assert(record->slot && record->slot->kind == CDX_FT_STATS_PLAIN);
    assert(record->slot->published_ifindex == out_tag.ifindex);
    /* The firmware counts a device's record with the device's own tag already
     * handled; the device counts both ways without its own tag, so the
     * framing to take off is the Ethernet header on receive and the tag on
     * transmit -- the adapter's own constants, read off the source. */
    assert(record->slot->published_rx_overhead == FT_VLAN_RX_OVERHEAD);
    assert(record->slot->published_tx_overhead == FT_VLAN_TX_OVERHEAD);
    assert(FT_VLAN_RX_OVERHEAD == ETH_HLEN && FT_VLAN_TX_OVERHEAD == VLAN_HLEN);
    assert(observed_out_vlan[0] == record->slot->tx_index && !observed_out_vlan[1]);
    assert(!observed_in_vlan[0] && !observed_in_stats && !observed_out_stats);
    assert(plain_in_use() == 1 && dev_record_count() == 1 && !stats_in_use());

    /* A second connection through the same device shares the record. */
    cls.cookie = 51;
    pk.src = htons(10001);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 2);
    second = ft_find(&binding, 51);
    assert(second && second->out_vlan_stats[0] == record && record->refs == 2);
    assert(plain_in_use() == 1 && dev_record_count() == 1);
    assert(observed_out_vlan[0] == record->slot->tx_index);

    /* Both retire; the device is still here, so its record and its slot stay,
     * totals intact. The next flow through it finds the same record. */
    slot = record->slot;
    assert(ft_remove(first) == 0 && ft_remove(second) == 0 && !ft_count);
    assert(record->refs == 0 && !record->gone);
    assert(dev_record(out_tag.ifindex) == record && record->slot == slot);
    assert(plain_in_use() == 1 && dev_record_count() == 1);
    cls.cookie = 52;
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 52);
    assert(first->out_vlan_stats[0] == record && record->refs == 1 && record->slot == slot);

    /* The device unregisters while a direction still names the record: it is
     * marked gone, kept until that direction retires, and freed by the
     * retirement. Nothing is queued for the reaper, which has nothing to do. */
    cdx_ft_end();
    dev_stats_scheduled = 0;
    device_unregistered(&out_tag);
    assert(!dev_stats_scheduled);
    cdx_ft_begin();
    assert(record->gone && record->refs == 1 && !dev_record(out_tag.ifindex));
    assert(dev_record_count() == 1 && plain_in_use() == 1);
    /* Its publication went with the device, not with the slot: the index may
     * be handed to a new device while this record waits on its direction. */
    assert(record->slot && !record->slot->published_ifindex);
    /* And a claim for the same index now starts a record of its own rather
     * than finding the gone one -- the index may belong to a new device. The
     * unregistration retired the flow's handle, so this claims directly, as
     * the install of a flow on the new device would. */
    {
        struct cdx_ft_dev_stats *fresh = ft_dev_stats_get(out_tag.ifindex,
                                                          CDX_FT_STATS_PLAIN, NULL, NULL,
                                                          FT_VLAN_RX_OVERHEAD,
                                                          FT_VLAN_TX_OVERHEAD);

        assert(fresh && fresh != record && !fresh->gone && fresh->refs == 1);
        assert(fresh->slot && fresh->slot != record->slot);
        assert(dev_record_count() == 2 && plain_in_use() == 2);
        ft_dev_stats_put(&fresh);
        assert(!fresh && dev_record(out_tag.ifindex) && dev_record_count() == 2);
    }
    /* The gone record goes with its last direction; the fresh one stays with
     * what it takes to be a live device. */
    assert(ft_remove(first) == 0 && !ft_count);
    assert(dev_record_count() == 1 && plain_in_use() == 1 && dev_record(out_tag.ifindex));

    /* The device unregisters with nothing naming its record: the reaper is
     * queued and frees it. */
    cdx_ft_end();
    device_unregistered(&out_tag);
    assert(dev_stats_scheduled == 1);
    ft_dev_stats_reap(NULL);
    cdx_ft_begin();
    assert(!dev_record_count() && !plain_in_use());
    /* An event for a device without a record queues nothing. */
    cdx_ft_end();
    device_unregistered(&out_tag);
    assert(dev_stats_scheduled == 1);

    /* One ingress tag: the direction strips, so it names the receive half,
     * and the record belongs to the ingress VLAN device. */
    ingress_tag_fixture();
    cdx_ft_begin();
    cls.cookie = 54;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 54);
    assert(first->in_vlan_stats[0] && !first->out_vlan_stats[0]);
    record = first->in_vlan_stats[0];
    assert(record == dev_record(in_tag.ifindex) && record->slot);
    assert(record->slot->published_ifindex == in_tag.ifindex);
    assert(record->slot->published_rx_overhead == FT_VLAN_RX_OVERHEAD);
    assert(observed_in_vlan[0] == record->slot->rx_index && !observed_out_vlan[0]);
    assert(record->slot->rx_index != record->slot->tx_index);
    assert(!(record->slot->rx_index & STATS_WITH_TS));
    assert(ft_remove(first) == 0 && !ft_count);
    assert(record->refs == 0 && dev_record_count() == 1);

    /* QinQ egress: two devices, two records, ordered like the rule's tags.
     * The outer tag is eth3.100's and comes first; the inner is
     * eth3.100.300's. Both are published with the same framing, because the
     * firmware hands each record the frame with that record's own tag
     * handled, whatever its depth. */
    cdx_ft_end();
    vlan_fixture();
    route.dst.dev = &out_qinq;
    neighbour.dev = &out_qinq;
    encap_actions(0, (const u16[]){ 100, 300 }, 2);
    cdx_ft_begin();
    cls.cookie = 55;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    first = ft_find(&binding, 55);
    outer = first->out_vlan_stats[0];
    inner = first->out_vlan_stats[1];
    assert(outer && inner && outer != inner);
    assert(outer->ifindex == out_tag.ifindex && inner->ifindex == out_qinq.ifindex);
    assert(outer->slot->published_rx_overhead == FT_VLAN_RX_OVERHEAD);
    assert(outer->slot->published_tx_overhead == FT_VLAN_TX_OVERHEAD);
    assert(inner->slot->published_rx_overhead == FT_VLAN_RX_OVERHEAD);
    assert(inner->slot->published_tx_overhead == FT_VLAN_TX_OVERHEAD);
    assert(observed_out_vlan[0] == outer->slot->tx_index);
    assert(observed_out_vlan[1] == inner->slot->tx_index);
    assert(plain_in_use() == 3 && dev_record_count() == 3);
    assert(ft_remove(first) == 0 && !ft_count);

    /* The pool empty: the record exists and says it has no slot, the encoder
     * is told there is none, and the flow installs regardless. Returning a
     * slot later does not retrofit one. The records the devices above still
     * hold are dropped first, or eth3.100's would simply be found again. */
    cdx_ft_end();
    drop_dev_records();
    egress_tag_fixture();
    cdx_ft_begin();
    stats_alloc_fail = -ENOSPC;
    cls.cookie = 56;
    cls.stats = (struct flow_stats){0};
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    stats_alloc_fail = 0;
    first = ft_find(&binding, 56);
    record = first->out_vlan_stats[0];
    assert(record && !record->slot && record->refs == 1 && !observed_out_vlan[0]);
    assert(!plain_in_use() && dev_record_count() == 1);
    assert(ft_remove(first) == 0);
    cls.cookie = 57;
    assert(ft_replace(&binding, &cls) == 0);
    assert(ft_find(&binding, 57)->out_vlan_stats[0] == record && !record->slot);
    assert(ft_remove(ft_find(&binding, 57)) == 0 && !ft_count);

    /* A hardware installation that fails releases the reference with
     * everything else. */
    cls.cookie = 58;
    hardware_fail = true;
    assert(ft_replace(&binding, &cls) == -EIO && !ft_count);
    hardware_fail = false;
    assert(record->refs == 0);

    /* Unload frees what the devices were holding, referenced by nothing. */
    cdx_ft_end();
    ft_dev_stats_drop_all();
    assert(!dev_record_count() && !plain_in_use());
    /* And a flow with no tags claims none of this. */
    fixture();
    cdx_ft_begin();
    cls.cookie = 59;
    assert(ft_replace(&binding, &cls) == 0);
    assert(!dev_record_count() && !plain_in_use());
    assert(!observed_in_vlan[0] && !observed_out_vlan[0]);
    assert(ft_remove(ft_find(&binding, 59)) == 0 && !ft_count);
    cdx_ft_end();
}

static void snat_fixture(bool forward, bool tcp)
{
    fixture();
    ct.status = IPS_SRC_NAT | IPS_SRC_NAT_DONE;
    if (tcp) {
        ct.protonum = bk.ip_proto = IPPROTO_TCP;
        ct.tcp_state = TCP_CONNTRACK_ESTABLISHED; ct.status |= IPS_ASSURED;
        dissector.used_keys |= BIT(FLOW_DISSECTOR_KEY_TCP);
        tk.flags = 0; tm.flags = htons(5);
        rule.tcp = (struct flow_match_tcp){ &tk, &tm };
    }
    ct.tuplehash[0].tuple = (struct nf_conntrack_tuple){
        .src = { .u3.ip = ik.src, .u.all = pk.src, .l3num = AF_INET },
        .dst = { .u3.ip = ik.dst, .u.all = pk.dst } };
    ct.tuplehash[1].tuple = (struct nf_conntrack_tuple){
        .src = { .u3.ip = ik.dst, .u.all = pk.dst, .l3num = AF_INET },
        .dst = { .u3.ip = htonl(0xcb007104), .u.all = htons(40000) } };
    rule.action.num_entries = 8;
    rule.action.entries[7] = rule.action.entries[4];
    rule.action.entries[4] = (struct flow_action_entry){ .id = FLOW_ACTION_MANGLE,
        .mangle = { .htype = FLOW_ACT_MANGLE_HDR_TYPE_IP4, .offset = forward ? 12 : 16,
                    .val = forward ? htonl(0xcb007104) : htonl(0xc0000202) } };
    /* Independent wire bytes: source 40000 or destination 10000. */
    const u8 values[2][4] = {{0,0,0x27,0x10}, {0x9c,0x40,0,0}};
    const u8 masks[2][4] = {{0xff,0xff,0,0}, {0,0,0xff,0xff}};
    rule.action.entries[5] = (struct flow_action_entry){ .id = FLOW_ACTION_MANGLE,
        .mangle.htype = tcp ? FLOW_ACT_MANGLE_HDR_TYPE_TCP : FLOW_ACT_MANGLE_HDR_TYPE_UDP };
    memcpy(&rule.action.entries[5].mangle.val, values[forward], 4);
    memcpy(&rule.action.entries[5].mangle.mask, masks[forward], 4);
    rule.action.entries[6] = (struct flow_action_entry){ .id = FLOW_ACTION_CSUM, .csum_flags = tcp ? 9 : 17 };
    if (!forward) {
        ik = (struct ipv4_addrs){ htonl(0xc6336402), htonl(0xcb007104) };
        pk = (struct ports){ htons(20000), htons(40000) };
        neighbour.primary_key.ip = htonl(0xc0000202);
    }
}
static void test_snat(void)
{
    struct cdx_ft_rule decoded;
    struct nf_conn_nat nat = { .masq_index = 7 };
    for (unsigned variant = 0; variant < 4; variant++) {
        bool forward = variant & 1, tcp = variant & 2;
        snat_fixture(forward, tcp);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(is4(&decoded.src, ik.src) && is4(&decoded.dst, ik.dst));
        assert(is4(&decoded.new_src, htonl(forward ? 0xcb007104 : 0xc6336402)));
        assert(is4(&decoded.new_dst, htonl(forward ? 0xc6336402 : 0xc0000202)));
        assert(decoded.new_sport == htons(forward ? 40000 : 20000));
        assert(decoded.new_dport == htons(forward ? 20000 : 10000));
        assert(nf_inet_addr_cmp(&next_hop, &decoded.new_dst));
#define NAT_REJECT(change) do { snat_fixture(forward, tcp); change; assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
        NAT_REJECT(ct.status = IPS_NAT_MASK | IPS_SRC_NAT_DONE);
        NAT_REJECT(ct.status = IPS_SRC_NAT);
        NAT_REJECT(ct.status = 0);
        /* MASQUERADE is a Linux-owned source mapping with the same native
         * actions. Its device/address teardown uses native conntrack GC. */
        snat_fixture(forward, tcp); ct.nat = &nat;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        NAT_REJECT(ct.protonum = bk.ip_proto = IPPROTO_ICMP);
        NAT_REJECT(rule.action.entries[5].mangle.htype = tcp ? FLOW_ACT_MANGLE_HDR_TYPE_UDP : FLOW_ACT_MANGLE_HDR_TYPE_TCP);
        NAT_REJECT(rule.action.entries[6].csum_flags = tcp ? 17 : 9);
        if (tcp) {
            NAT_REJECT(ct.status &= ~IPS_ASSURED);
            NAT_REJECT(ct.tcp_state = 0);
            NAT_REJECT(tk.flags = htons(TCPHDR_FIN));
            NAT_REJECT(tm.flags = 0);
        }
        NAT_REJECT(ik.src ^= htonl(1)); NAT_REJECT(pk.dst ^= htons(1));
        NAT_REJECT(ct.tuplehash[0].tuple.dst.u3.ip ^= htonl(1));
        NAT_REJECT(ct.tuplehash[0].tuple.dst.u.all ^= htons(1));
        NAT_REJECT(rule.action.num_entries = 5); NAT_REJECT(rule.action.num_entries = 9);
        NAT_REJECT(rule.action.entries[4].mangle.offset ^= 4);
        NAT_REJECT(rule.action.entries[4].mangle.mask = 1);
        NAT_REJECT(rule.action.entries[4].mangle.val ^= htonl(1));
        NAT_REJECT(rule.action.entries[4].mangle.htype = FLOW_ACT_MANGLE_HDR_TYPE_ETH);
        NAT_REJECT(rule.action.entries[5].mangle.offset = 2);
        NAT_REJECT(rule.action.entries[5].mangle.mask ^= htonl(1));
        NAT_REJECT(rule.action.entries[5].mangle.val ^= htonl(1));
        NAT_REJECT(rule.action.entries[5].mangle.htype = FLOW_ACT_MANGLE_HDR_TYPE_IP4);
        NAT_REJECT(rule.action.entries[6].id = FLOW_ACTION_REDIRECT);
        NAT_REJECT(rule.action.entries[6].csum_flags = 1);
        NAT_REJECT(rule.action.entries[7].id = FLOW_ACTION_CSUM);
        NAT_REJECT(ct.tuplehash[forward ? 1 : 0].tuple.dst.u3.ip = 0);
#undef NAT_REJECT
        /* Native SNAT emits both edits even when address or port is unchanged.
         * Validate those identity edits without inventing another action shape. */
        snat_fixture(forward, tcp);
        ct.tuplehash[1].tuple.dst.u3.ip = ct.tuplehash[0].tuple.src.u3.ip;
        if (!forward) ik.dst = ct.tuplehash[1].tuple.dst.u3.ip;
        rule.action.entries[4].mangle.val = htonl(0xc0000202);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(nf_inet_addr_cmp(&decoded.src, &decoded.new_src) && nf_inet_addr_cmp(&decoded.dst, &decoded.new_dst));
        snat_fixture(forward, tcp);
        ct.tuplehash[1].tuple.dst.u.all = ct.tuplehash[0].tuple.src.u.all;
        if (!forward) pk.dst = htons(10000);
        rule.action.entries[5].mangle.val = forward ? htonl(10000U << 16) : htonl(10000);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(decoded.sport == decoded.new_sport && decoded.dport == decoded.new_dport);
        snat_fixture(forward, tcp);
        for (unsigned stage = 1; stage <= 3; stage++) {
            ft_fail_stage = stage; assert(ft_replace(&binding, &cls) < 0);
            assert(!ft_fail_stage && !ft_count && !allocated && !live_hw && !ft_handle_refs && !ft_neighbour_refs);
        }
        assert(ft_replace(&binding, &cls) == 0);
        /* An unrelated translated-address prefix is not a routed endpoint.
         * The client route must retire even a lone reply direction. */
        struct netevent_ipv4_route event = { &init_net, htonl(0xcb007104), 32 };
        ft_route_event(&event); ft_retire_workfn(NULL);
        assert(!handle.invalid && ft_count == 1);
        event.dst = htonl(0xc0000202);
        ft_route_event(&event); ft_retire_workfn(NULL);
        assert(handle.invalid && !ft_invalid);
        assert(!ft_count && !allocated && !live_hw && !ft_handle_refs && !ft_neighbour_refs);
    }
}
static void dnat_fixture(bool forward, bool tcp)
{
    snat_fixture(forward, tcp);
    ct.status = (ct.status & ~(IPS_SRC_NAT | IPS_SRC_NAT_DONE)) | IPS_DST_NAT | IPS_DST_NAT_DONE;
    for (unsigned i = 0; i < 2; i++) {
        struct nf_conntrack_tuple *t = &ct.tuplehash[i].tuple;
        __be32 address = t->src.u3.ip; t->src.u3.ip = t->dst.u3.ip; t->dst.u3.ip = address;
        __be16 port = t->src.u.all; t->src.u.all = t->dst.u.all; t->dst.u.all = port;
    }
    __be32 address = ik.src; ik.src = ik.dst; ik.dst = address;
    __be16 port = pk.src; pk.src = pk.dst; pk.dst = port;
    rule.action.entries[4].mangle.offset = forward ? 16 : 12;
    const u8 values[2][4] = {{0x27,0x10,0,0}, {0,0,0x9c,0x40}};
    const u8 masks[2][4] = {{0,0,0xff,0xff}, {0xff,0xff,0,0}};
    memcpy(&rule.action.entries[5].mangle.val, values[forward], 4);
    memcpy(&rule.action.entries[5].mangle.mask, masks[forward], 4);
    neighbour.primary_key.ip = htonl(forward ? 0xcb007104 : 0xc6336402);
}
static void test_dnat(void)
{
    struct cdx_ft_rule decoded;
    for (unsigned variant = 0; variant < 4; variant++) {
        bool forward = variant & 1, tcp = variant & 2;
        dnat_fixture(forward, tcp);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(is4(&decoded.src, ik.src) && is4(&decoded.dst, ik.dst));
        assert(is4(&decoded.new_src, htonl(forward ? 0xc6336402 : 0xc0000202)));
        assert(is4(&decoded.new_dst, htonl(forward ? 0xcb007104 : 0xc6336402)));
        assert(decoded.new_sport == htons(forward ? 20000 : 10000));
        assert(decoded.new_dport == htons(forward ? 40000 : 20000));
        assert(nf_inet_addr_cmp(&next_hop, &decoded.new_dst));
#define DNAT_REJECT(change) do { dnat_fixture(forward, tcp); change; assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
        DNAT_REJECT(ct.status &= ~IPS_DST_NAT_DONE);
        DNAT_REJECT(ct.status |= IPS_SRC_NAT | IPS_SRC_NAT_DONE);
        DNAT_REJECT(ct.tuplehash[0].tuple.src.u3.ip ^= htonl(1));
        DNAT_REJECT(ct.tuplehash[0].tuple.src.u.all ^= htons(1));
        DNAT_REJECT(rule.action.entries[4].mangle.offset ^= 4);
        DNAT_REJECT(rule.action.entries[4].mangle.val ^= htonl(1));
        DNAT_REJECT(rule.action.entries[5].mangle.mask ^= htonl(1));
        DNAT_REJECT(rule.action.entries[5].mangle.val ^= htonl(1));
        DNAT_REJECT(rule.action.entries[6].csum_flags = tcp ? 17 : 9);
#undef DNAT_REJECT
        dnat_fixture(forward, tcp);
        for (unsigned stage = 1; stage <= 3; stage++) {
            ft_fail_stage = stage; assert(ft_replace(&binding, &cls) < 0);
            assert(!ft_fail_stage && !ft_count && !allocated && !live_hw && !ft_handle_refs && !ft_neighbour_refs);
        }
        assert(ft_replace(&binding, &cls) == 0);
        struct netevent_ipv4_route event = { &init_net, htonl(0xcb007104), 32 };
        ft_route_event(&event); ft_retire_workfn(NULL);
        assert(handle.invalid);
        assert(!ft_count && !allocated && !live_hw && !ft_handle_refs && !ft_neighbour_refs);
    }
}
static void double_nat_fixture(bool forward, bool tcp, bool hairpin)
{
    snat_fixture(forward, tcp);
    ct.status |= IPS_DST_NAT | IPS_DST_NAT_DONE;
    /* Original 192.0.2.2:10000 -> 198.51.100.2:20000 becomes
     * 203.0.113.4:40000 -> 203.0.113.5:30000. */
    ct.tuplehash[1].tuple.src.u3.ip = htonl(0xcb007105);
    ct.tuplehash[1].tuple.src.u.all = htons(30000);
    if (!forward) { ik.src = htonl(0xcb007105); pk.src = htons(30000); }
    rule.action.num_entries = 10;
    rule.action.entries[9] = rule.action.entries[7];
    rule.action.entries[8] = rule.action.entries[6];
    rule.action.entries[6] = (struct flow_action_entry){ .id = FLOW_ACTION_MANGLE,
        .mangle = { .htype = FLOW_ACT_MANGLE_HDR_TYPE_IP4, .offset = forward ? 16 : 12,
                    .val = forward ? htonl(0xcb007105) : htonl(0xc6336402) } };
    const u8 values[2][4] = {{0x4e,0x20,0,0}, {0,0,0x75,0x30}};
    const u8 masks[2][4] = {{0,0,0xff,0xff}, {0xff,0xff,0,0}};
    rule.action.entries[7] = (struct flow_action_entry){ .id = FLOW_ACTION_MANGLE,
        .mangle.htype = tcp ? FLOW_ACT_MANGLE_HDR_TYPE_TCP : FLOW_ACT_MANGLE_HDR_TYPE_UDP };
    memcpy(&rule.action.entries[7].mangle.val, values[forward], 4);
    memcpy(&rule.action.entries[7].mangle.mask, masks[forward], 4);
    neighbour.primary_key.ip = htonl(forward ? 0xcb007105 : 0xc0000202);
    if (hairpin) {
        rule.action.entries[9].dev = &in;
        route.dst.dev = neighbour.dev = &in;
        memcpy(&rule.action.entries[1].mangle.val, (u8[]){0,0,0,1}, 4);
    }
}
static void test_double_nat(void)
{
    struct cdx_ft_rule decoded;
    for (unsigned variant = 0; variant < 8; variant++) {
        bool forward = variant & 1, tcp = variant & 2, hairpin = variant & 4;
        double_nat_fixture(forward, tcp, hairpin);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(is4(&decoded.src, ik.src) && is4(&decoded.dst, ik.dst));
        assert(is4(&decoded.new_src, htonl(forward ? 0xcb007104 : 0xc6336402)));
        assert(is4(&decoded.new_dst, htonl(forward ? 0xcb007105 : 0xc0000202)));
        assert(decoded.new_sport == htons(forward ? 40000 : 20000));
        assert(decoded.new_dport == htons(forward ? 30000 : 10000));
        assert(nf_inet_addr_cmp(&next_hop, &decoded.new_dst) && decoded.in == &in);
        assert(decoded.out == (hairpin ? &in : &out));
#define DOUBLE_REJECT(change) do { double_nat_fixture(forward, tcp, hairpin); change; assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
        DOUBLE_REJECT(ct.status &= ~IPS_SRC_NAT_DONE);
        DOUBLE_REJECT(ct.status &= ~IPS_DST_NAT_DONE);
        DOUBLE_REJECT(ct.status &= ~IPS_SRC_NAT);
        DOUBLE_REJECT(ct.status &= ~IPS_DST_NAT);
        DOUBLE_REJECT(rule.action.num_entries = 8);
        DOUBLE_REJECT(rule.action.entries[6].mangle.offset ^= 4);
        DOUBLE_REJECT(rule.action.entries[6].mangle.val ^= htonl(1));
        DOUBLE_REJECT(rule.action.entries[7].mangle.mask ^= htonl(1));
        DOUBLE_REJECT(rule.action.entries[7].mangle.val ^= htonl(1));
        DOUBLE_REJECT(rule.action.entries[8].csum_flags = tcp ? 17 : 9);
        DOUBLE_REJECT(rule.action.entries[6] = rule.action.entries[4]);
        DOUBLE_REJECT(ct.tuplehash[1].tuple.src.u3.ip = htonl(0xe0000001));
        DOUBLE_REJECT(ct.tuplehash[1].tuple.src.u.all = 0);
#undef DOUBLE_REJECT
        double_nat_fixture(forward, tcp, hairpin);
        for (unsigned stage = 1; stage <= 3; stage++) {
            ft_fail_stage = stage; assert(ft_replace(&binding, &cls) < 0);
            assert(!ft_fail_stage && !ft_count && !allocated && !live_hw && !ft_handle_refs && !ft_neighbour_refs);
        }
        assert(ft_replace(&binding, &cls) == 0);
        /* Even one installed direction retains both routed dependencies. */
        struct netevent_ipv4_route event = { &init_net, htonl(0xcb007105), 32 };
        ft_route_event(&event); ft_retire_workfn(NULL);
        assert(handle.invalid);
        assert(!ft_count && !allocated && !live_hw && !ft_handle_refs && !ft_neighbour_refs);
    }
    /* Same-port source-only/destination-only NAT is still outside the
     * supported boundary, even with otherwise valid route and MAC context. */
    for (unsigned kind = 0; kind < 2; kind++) {
        if (kind) dnat_fixture(true, true); else snat_fixture(true, true);
        rule.action.entries[7].dev = &in;
        route.dst.dev = neighbour.dev = &in;
        memcpy(&rule.action.entries[1].mangle.val, (u8[]){0,0,0,1}, 4);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    }
}

/* Make whatever flow the fixture built an established TCP one. */
static void tcp_flow(void)
{
    ct.protonum = bk.ip_proto = IPPROTO_TCP;
    ct.tcp_state = TCP_CONNTRACK_ESTABLISHED; ct.status = IPS_ASSURED;
    dissector.used_keys |= BIT(FLOW_DISSECTOR_KEY_TCP);
    tk.flags = 0; tm.flags = htons(5);
    rule.tcp = (struct flow_match_tcp){ &tk, &tm };
}

/* And back to the plain fixture's UDP, for a TCP fixture's UDP case. */
static void udp_flow(void)
{
    ct.protonum = bk.ip_proto = IPPROTO_UDP;
    ct.tcp_state = 0; ct.status = 0;
    dissector.used_keys &= ~BIT(FLOW_DISSECTOR_KEY_TCP);
    rule.tcp = (struct flow_match_tcp){ 0 };
}

static void tcp_fixture(void)
{
    fixture();
    tcp_flow();
}
#define REJECT(change) do { fixture(); change; assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)

/* Model Netfilter's callback-list commit/free after the driver returns. In
 * particular, release must not run while ft_bind holds the control mutex. */
static struct flow_block block;
static struct nf_flowtable table;
static int bind_to(struct net_device *dev, int command, struct nf_flowtable *t,
                   struct flow_block *b)
{
    struct flow_block_offload bo = { .block = b, .net = &init_net,
        .binder_type = FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS, .command = command };
    list_init(&bo.cb_list);
    int rc = ft_bind(dev, NULL, NULL, TC_SETUP_FT, &bo, t, NULL);
    assert(!t->flow_block_lock && !block_write_lock && !cdx_info->ctrl.mutex);
    while (bo.cb_list.next != &bo.cb_list) {
        struct flow_block_cb *cb = list_entry(bo.cb_list.next, struct flow_block_cb, list);
        list_del(&cb->list);
        if (command == FLOW_BLOCK_BIND) list_add_tail(&cb->list, &b->cb_list);
        else { cb->release(cb->cb_priv); kfree(cb); }
    }
    return rc;
}
static int bind_device(struct net_device *dev, int command)
{
    return bind_to(dev, command, &table, &block);
}
/* The direct route, as a netdev that has an ndo_setup_tc takes it: Netfilter
 * passes the flowtable's own embedded block and no table argument, recovers
 * the owner by container_of, and holds flow_block_lock across the call. */
static int bind_device_direct(struct net_device *dev, int command)
{
    struct flow_block_offload bo = { .block = &table.flow_block, .net = &init_net,
        .binder_type = FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS, .command = command };
    list_init(&bo.cb_list);
    down_write(&table.flow_block_lock);
    int rc = cdx_ft_setup_tc(dev, TC_SETUP_FT, &bo);
    up_write(&table.flow_block_lock);
    assert(!block_write_lock && !cdx_info->ctrl.mutex);
    while (bo.cb_list.next != &bo.cb_list) {
        struct flow_block_cb *cb = list_entry(bo.cb_list.next, struct flow_block_cb, list);
        list_del(&cb->list);
        if (command == FLOW_BLOCK_BIND) list_add_tail(&cb->list, &table.flow_block.cb_list);
        else { cb->release(cb->cb_priv); kfree(cb); }
    }
    return rc;
}

static bool can_rearm(void)
{
    mutex_lock(&cdx_info->ctrl.mutex);
    bool ready = ft_can_rearm();
    mutex_unlock(&cdx_info->ctrl.mutex);
    return ready;
}
/* The binding a device holds in a table, or NULL; parked or live alike. */
static struct cdx_ft_binding *bound_to(const struct flow_block *b, struct net_device *dev)
{
    struct flow_block_cb *cb = flow_block_cb_lookup((struct flow_block *)b, ft_rule_callback, dev);
    return cb ? cb->cb_priv : NULL;
}
static void detach_during_cleanup(void)
{
    cleanup_hook = NULL;
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
    assert(bind_device(&out, FLOW_BLOCK_UNBIND) == 0);
    assert(!ft_bound && !ft_parked && !ft_count && !ft_invalid_done);
    assert(!can_rearm());
    /* The worker has not finished, so a bind now is parked behind it rather
     * than refused. Leaving again gives everything back. A bind clears the
     * bridged learner's refusals, which may have rested on its absence. */
    unsigned bind_resets = l2_refusal_resets;
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
    assert(l2_refusal_resets == bind_resets + 1);
    assert(ft_bound == 1 && ft_parked == 1 && bound_to(&block, &in)->parked && ft_invalid);
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0 && !ft_bound && !ft_parked);
}
/* A bind made while something still holds a rearm back: parked, not refused,
 * and left again without having reopened anything. */
static void park_and_leave(struct net_device *dev, u64 rearms)
{
    unsigned held = allocated;

    assert(bind_device(dev, FLOW_BLOCK_BIND) == 0);
    assert(ft_bound == 1 && ft_parked == 1 && bound_to(&block, dev)->parked);
    assert(ft_invalid && ft_invalid_done && ft_rearms == rearms && dev->refs == 1);
    assert(bind_device(dev, FLOW_BLOCK_UNBIND) == 0);
    assert(!ft_bound && !ft_parked && !dev->refs && allocated == held);
}
/* Linux's deletion of a generation this adapter retired first, as its
 * collector sends it once the handle is marked: it finds no entry, and
 * reports nothing -- the retirement reported what the entry had counted. */
static void destroy_finds_retired(void)
{
    unsigned command = cls.command, reports = cls.nf_handle->reports;

    cls.stats = (struct flow_stats){0};
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(!cls.stats.pkts && !cls.stats.bytes && cls.nf_handle->reports == reports);
    cls.command = command;
}

static void test_rearm(void)
{
    list_init(&block.cb_list);
    assert(ft_invalid && ft_fatal && ft_invalid_done);
    u64 rearms = ft_rearms;
    /* A failed deletion latches admission off until CDX has restarted the
     * datapath, which it always does in the end, the ports forwarding in
     * software meanwhile; nothing about it waits for a fresh boot. A bind
     * under the latch is therefore never passive: it is an ordinary one, and
     * declines every flow while the latch holds, even were another path to
     * clear the ordinary invalidation flag by accident. */
    assert(!can_rearm());
    ft_invalid = 0;
    assert(bind_device(&out, FLOW_BLOCK_BIND) == 0 && !ft_passive && ft_bound == 1);
    assert(!bound_to(&block, &out)->parked);
    assert(ft_replace(bound_to(&block, &out), &cls) == -EOPNOTSUPP && !live_hw);
    assert(bind_device(&out, FLOW_BLOCK_UNBIND) == 0 && !ft_bound && !out.refs);
    assert(!ft_passive && !allocated && !ft_invalid && ft_rearms == rearms);
    assert(block.cb_list.next == &block.cb_list && ft_block_list.next == &ft_block_list);
    /* With the invalidation the failed delete raised, a bind is parked
     * behind it; a repeat invalidation pass is not skipped either, since
     * the parked table's flows go live after the restart and must have been
     * flushed first. The restart asks for everything the latch refused:
     * both learners reconsider their groups, every SA its peer, and the
     * parked binding is rearmed at once rather than at the next retry. */
    ft_invalid = 1;
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
    assert(!ft_passive && ft_bound == 1 && ft_parked == 1 && bound_to(&block, &in)->parked);
    assert(ft_replace(bound_to(&block, &in), &cls) == -EOPNOTSUPP && !live_hw);
    unsigned flushes = flushed, recovered = recoveries, l2_retired = l2_retire_alls;
    ft_invalidate_work(NULL);
    assert(flushed == flushes + 1 && recoveries == recovered + 1 && ft_invalid_done);
    /* And the bridged pairs went with the flows. */
    assert(l2_retire_alls > l2_retired);
    ft_rearm_workfn(NULL);
    assert(ft_parked == 1 && ft_rearms == rearms);
    unsigned rechecks = mc_rechecks, kicks = mroute_kicks, marked = ipsec_marked_all;
    unsigned follows = follow_scheduled, rearming = rearm_kicks;
    ft_fatal = false; /* The restart CDX did, which clears its latch. */
    unsigned resets = l2_refusal_resets;
    ft_egress_restarted();
    assert(mc_rechecks == rechecks + 1 && mroute_kicks == kicks + 1);
    assert(ipsec_marked_all == marked + 1 && follow_scheduled == follows + 1);
    assert(rearm_kicks == rearming + 1);
    /* Bridged pairs the stopped backend refused are asked again. */
    assert(l2_refusal_resets == resets + 1);
    ft_rearm_workfn(NULL);
    assert(!ft_parked && !ft_invalid && ft_rearms == rearms + 1 && !bound_to(&block, &in)->parked);
    /* And again by the rearm, which a parked binding's refusals rested on. */
    assert(l2_refusal_resets == resets + 2);
    rearms = ft_rearms;
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0 && !ft_bound && !allocated && !in.refs);
    /* A table of a fresh load, which has never been bound. */
    table.use_neigh = table.use_hw_handles = false;
    ft_fatal = false; /* Simulated fresh module/boot, never a recovery action. */
    ft_invalid_done = false;
    deletion_error = 0;
    table.rhashtable.nelems = 2;
    assert(bind_device(&in, FLOW_BLOCK_BIND) == -EOPNOTSUPP && !table.use_neigh);
    table.rhashtable.nelems = 0;
    u64 errors = ft_errors, installs = ft_installs, deletes = ft_deletes;
    for (unsigned cycle = 0; cycle < 8; cycle++) {
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
        assert(table.use_neigh && table.use_hw_handles);
        invalidate_on_bind = true;
        assert(bind_device(&out, FLOW_BLOCK_BIND) == 0);
        invalidate_on_bind = false;
        /* Raised while the second binding was being allocated, so that one
         * is parked behind it rather than clearing it. */
        assert(ft_invalid && !ft_invalid_done && ft_rearms == rearms + cycle);
        assert(ft_bound == 2 && ft_parked == 1 && allocated == 4 && in.refs == 1 && out.refs == 1);
        assert(!bound_to(&block, &in)->parked && bound_to(&block, &out)->parked);
        ft_invalidate();
        /* A failed retirement barrier cannot be bypassed by detachment. */
        retry_error = -EAGAIN;
        ft_invalidate_work(NULL);
        assert(!ft_invalid_done && !can_rearm());
        if (cycle % 3 == 0) {
            /* The live binding going does not unpark anything while the
             * worker is still retrying. */
            assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
            assert(ft_invalid && ft_bound == 1 && ft_parked == 1);
            assert(bind_device(&out, FLOW_BLOCK_UNBIND) == 0);
            assert(!ft_bound && !ft_parked && !can_rearm());
            assert(bind_device(&in, FLOW_BLOCK_BIND) == 0 && ft_parked == 1);
            assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0 && !ft_parked);
        }
        retry_error = 0;
        if (cycle % 3 == 0) {
            ft_invalidate_work(NULL);
        } else if (cycle & 1) {
            cleanup_hook = detach_during_cleanup;
            ft_invalidate_work(NULL);
        } else {
            ft_invalidate_work(NULL);
            assert(ft_invalid_done && !can_rearm());
            /* The parked binding leaving first changes nothing: the live
             * one is still in the way. */
            assert(bind_device(&out, FLOW_BLOCK_UNBIND) == 0);
            assert(!ft_parked && ft_bound == 1 && !can_rearm());
            /* A second binding of the same table on the same device is
             * refused as ever, parked or not. */
            assert(bind_device(&in, FLOW_BLOCK_BIND) == -EBUSY && in.refs == 1);
            /* With nothing parked, the live one going rearms nothing; the
             * next bind does. */
            assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
            assert(ft_invalid && ft_rearms == rearms + cycle);
        }
        assert(!ft_bound && !ft_parked && !ft_count && !allocated && !in.refs && !out.refs);
        assert(can_rearm());
        table.rhashtable.nelems = 2;
        assert(bind_device(&in, FLOW_BLOCK_BIND) == -EOPNOTSUPP);
        assert(ft_invalid && ft_invalid_done && !allocated && ft_rearms == rearms + cycle);
        table.rhashtable.nelems = 0;
        ft_neighbour_refs = 1;
        assert(!can_rearm());
        park_and_leave(&in, rearms + cycle);
        ft_neighbour_refs = 0;
        /* A deletion the barrier cannot prove yet holds a rearm back, and
         * the parked binding retries that barrier every second. */
        private_pending = 1; barrier_fails = true;
        unsigned tries = recoveries, retries = rearm_retries;
        assert(!can_rearm());
        park_and_leave(&in, rearms + cycle);
        assert(recoveries == tries + 1 && rearm_retries == retries + 1);
        /* CDX's own parked backlog, the same way. */
        private_pending = 0; legacy_pending = 1;
        park_and_leave(&in, rearms + cycle);
        assert(recoveries == tries + 2 && rearm_retries == retries + 2);
        legacy_pending = 0; barrier_fails = false; ft_stopping = true;
        assert(!can_rearm() && bind_device(&in, FLOW_BLOCK_BIND) == -EOPNOTSUPP);
        ft_stopping = false; ft_ready = false;
        assert(!can_rearm() && bind_device(&in, FLOW_BLOCK_BIND) == -EOPNOTSUPP);
        ft_ready = true; allocation_fail = true;
        assert(bind_device(&in, FLOW_BLOCK_BIND) == -ENOMEM);
        allocation_fail = false; callback_allocation_fail = true;
        assert(bind_device(&in, FLOW_BLOCK_BIND) == -ENOMEM);
        callback_allocation_fail = false;
        assert(ft_invalid && ft_invalid_done && can_rearm() && !allocated);
        assert(ft_rearms == rearms + cycle && !ft_bound && !ft_parked);
        /* Nothing left to wait for: the first bind parks and is made live
         * in the same call, as the rearming bind always was. */
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
        assert(!ft_invalid && !ft_invalid_done && !can_rearm() && ft_rearms == rearms + cycle + 1);
        assert(!ft_parked && !bound_to(&block, &in)->parked);
        assert(bind_device(&out, FLOW_BLOCK_BIND) == 0 && ft_rearms == rearms + cycle + 1);
        assert(!ft_parked && !bound_to(&block, &out)->parked);
        fixture();
        struct flow_block_cb *cb = flow_block_cb_lookup(&block, ft_rule_callback, &in);
        assert(cb && ft_replace(cb->cb_priv, &cls) == 0);
        assert(ft_count == 1 && live_hw == 1);
        assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0); /* Real entry retirement. */
        assert(bind_device(&out, FLOW_BLOCK_UNBIND) == 0);
        assert(!ft_count && !ft_bound && !live_hw && !allocated && !in.refs && !out.refs);
        assert(ft_installs == installs + cycle + 1 && ft_deletes == deletes + cycle + 1);
        assert(ft_errors == errors && !ft_invalid && !ft_invalid_done && !ft_fatal);
        assert(ft_bindings.next == &ft_bindings && ft_block_list.next == &ft_block_list);
    }
}

static void test_gateways(void)
{
    struct cdx_ft_rule decoded;
    REJECT(cls.nf_dst = NULL);
    struct dst_ops ipv6_ops = {.family = AF_INET6};
    REJECT(route.dst.ops = &ipv6_ops);
    REJECT(route.dst.dev = &in);
    REJECT(route.dst.valid = false);
    static struct xfrm_state sa;
    REJECT(route.dst.xfrm = &sa);            /* a bundle with no route under it */
    REJECT(xfrm_policies = true; ipsec_ok = false); /* a policy claims it, hardware cannot */
    REJECT(route.dst.lwtstate = &route);
    REJECT(route.rt_type = 2); /* Local route, not forwarded unicast. */
    REJECT(route.rt_gw_family = AF_INET6);
    REJECT(route.rt_gw_family = AF_INET; route.rt_gw4 = 0);
    REJECT(route.rt_gw_family = AF_INET; route.rt_gw4 = htonl(0xe0000001));
    REJECT(route.rt_gw_family = AF_INET; route.rt_gw4 = htonl(0x7f000001));
    REJECT(route.rt_gw_family = AF_INET; route.rt_gw4 = 0xffffffff);
    for (unsigned cycle = 0; cycle < 32; cycle++) {
        if (cycle & 1) tcp_fixture(); else fixture();
        route.rt_gw_family = AF_INET; route.rt_gw4 = gateway.primary_key.ip;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(is4(&decoded.dst, ik.dst) && !nf_inet_addr_cmp(&next_hop, &decoded.dst));
        assert(nf_inet_addr_cmp(&next_hop, &gateway.primary_key) && !gateway.refs && !neighbour.refs);
        assert(ft_replace(&binding, &cls) == 0);
        struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
        assert(nf_inet_addr_cmp(&e->next_hop, &gateway.primary_key) && e->neigh == &gateway);
        assert(gateway.refs == 1 && !neighbour.refs);
        neighbour.nud_state = NUD_FAILED; /* Remote endpoint is not the dependency. */
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
        assert(!ft_invalid && ft_count == 1);
        u64 installs = ft_installs;
        assert(ft_replace(&binding, &cls) == 0 && ft_installs == installs);
        /* Even an identical Ethernet rewrite must move its watch when the
         * selected gateway changes. Never deduplicate by the HW rule alone. */
        route.rt_gw4 = alternate_gateway.primary_key.ip;
        assert(ft_replace(&binding, &cls) == 0 && ft_installs == installs + 1);
        e = ft_find(&binding, cls.cookie);
        assert(e->neigh == &alternate_gateway && !gateway.refs && alternate_gateway.refs == 1);
        gateway.dead = true;
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &gateway);
        assert(!ft_invalid);
        alternate_gateway.ha[5]++;
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &alternate_gateway);
        assert(!ft_invalid && handle.invalid && ft_remove(e) == 0);
        ft_invalid = 0;
    }
    fixture(); route.rt_gw_family = AF_INET; route.rt_gw4 = gateway.primary_key.ip;
    gateway.nud_state = NUD_FAILED;
    assert(ft_replace(&binding, &cls) == -EOPNOTSUPP && !ft_count);
    assert(!gateway.refs && !alternate_gateway.refs && !neighbour.refs && !ft_neighbour_refs);
}

static void test_neighbours(void)
{
    const unsigned valid[] = {NUD_PERMANENT, NUD_REACHABLE, NUD_STALE, NUD_DELAY, NUD_PROBE};
    const unsigned invalid[] = {0, NUD_INCOMPLETE, NUD_FAILED, NUD_NOARP,
                               NUD_NOARP | NUD_REACHABLE, NUD_FAILED | NUD_REACHABLE};
    struct cdx_ft_rule decoded;
    for (unsigned i = 0; i < ARRAY_SIZE(valid); i++) {
        fixture(); neighbour.nud_state = valid[i];
        assert(ft_replace(&binding, &cls) == 0);
        struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
        assert(e && neighbour.refs == 1 && ft_neighbour_refs == 1);
        unsigned uses = neigh_uses;
        assert(ft_stats(e, &cls) == 0 && neigh_uses == uses); /* Idle is not use. */
        e->hw->stats.packets++;
        assert(ft_stats(e, &cls) == 0 && neigh_uses == uses + 1);
        assert(ft_stats(e, &cls) == 0 && neigh_uses == uses + 1); /* No double use. */
        for (unsigned j = 0; j < ARRAY_SIZE(valid); j++) {
            neighbour.nud_state = valid[j];
            ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
            assert(!ft_invalid && ft_count == 1);
        }
        struct neighbour unrelated = neighbour;
        unrelated.nud_state = NUD_FAILED;
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &unrelated);
        assert(!ft_invalid);
        neighbour.ha[5]++;
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
        assert(!ft_invalid && handle.invalid && ft_count == 1); /* Atomic callback only latches. */
        assert(ft_remove(e) == 0 && !neighbour.refs && !ft_neighbour_refs);
        ft_invalid = 0;
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
        assert(!ft_invalid); /* Removed entries cannot be dereferenced. */
    }
    for (unsigned i = 0; i < ARRAY_SIZE(invalid); i++) {
        fixture(); neighbour.nud_state = invalid[i];
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP && !neighbour.refs);
        neighbour.nud_state = NUD_REACHABLE;
        assert(ft_replace(&binding, &cls) == 0);
        struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
        neighbour.nud_state = invalid[i];
        ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
        assert(!ft_invalid && handle.invalid);
        unsigned uses = neigh_uses;
        e->hw->stats.packets++;
        assert(ft_stats(e, &cls) == -EOPNOTSUPP && neigh_uses == uses);
        /* The refused read left the packet unreported; the retirement
         * reports it, and the deletion that follows the marked handle
         * finds nothing more. */
        assert(ft_remove(e) == 0 && handle.packets[0] == 1 && handle.refs == 1); ft_invalid = 0;
        destroy_finds_retired();
    }
    fixture(); neighbour.dead = true;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP && !neighbour.refs);
    fixture(); change_neigh_on_lookup = true; /* Decoder/publication race. */
    assert(ft_replace(&binding, &cls) == -EOPNOTSUPP);
    assert(!gateway.refs && !alternate_gateway.refs && !neighbour.refs && !ft_neighbour_refs && !live_hw && !allocated);
    change_neigh_on_lookup = false;
    fixture(); change_neigh_on_add = true; /* Watch precedes hardware insertion. */
    assert(ft_replace(&binding, &cls) == -EIO && !ft_invalid && handle.invalid);
    assert(!gateway.refs && !alternate_gateway.refs && !neighbour.refs && !ft_neighbour_refs && !live_hw && !allocated);
    change_neigh_on_add = false; ft_invalid = 0;
    fixture(); assert(ft_replace(&binding, &cls) == 0);
    struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
    neigh_send_error = 1; e->hw->stats.packets++;
    assert(ft_stats(e, &cls) == -EOPNOTSUPP && !ft_invalid && handle.invalid);
    assert(ft_remove(e) == 0 && handle.packets[0] == 1 && handle.refs == 1);
    neigh_send_error = 0; ft_invalid = 0;
    destroy_finds_retired();
    fixture(); assert(ft_replace(&binding, &cls) == 0);
    cls.cookie++; pk.src = htons(10001);
    assert(ft_replace(&binding, &cls) == 0 && ft_neighbour_refs == 2 && neighbour.refs == 2);
    neighbour.dead = true;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
    assert(!ft_invalid && handle.invalid && ft_count == 2);
    ft_retire_workfn(NULL);
    assert(!ft_count && !live_hw && !allocated && !ft_neighbour_refs && !neighbour.refs);
    assert(ft_neigh_entries.next == &ft_neigh_entries && !out.refs);
    assert(ft_installs == ft_deletes);
}
/* Same addresses and ports across protocols must remain distinct. Keep the
 * fixture's neighbour alive while changing the borrowed rule for each request.
 */
static void connection_rule(unsigned n)
{
    cls.cookie = 1000 + n;
    cls.stats = (struct flow_stats){0};
    pk.src = htons(10000 + n / 2);
    ct.protonum = bk.ip_proto = n & 1 ? IPPROTO_TCP : IPPROTO_UDP;
    ct.tcp_state = TCP_CONNTRACK_ESTABLISHED;
    ct.status = IPS_ASSURED;
    dissector.used_keys = FT_KEYS4 | (n & 1 ? BIT_ULL(FLOW_DISSECTOR_KEY_TCP) : 0);
    tk.flags = 0; tm.flags = htons(TCPHDR_FIN | TCPHDR_RST);
    rule.tcp = (struct flow_match_tcp){ &tk, &tm };
}

/* The connection a case retires while the counter pass lets others in, and
 * installs again at once: the new entry joins the table behind those the pass
 * has reported, and waits for the next. */
static unsigned retiring;
static struct cdx_ft_entry **retiring_slot;
static void retire_unreached(void)
{
    assert(retiring_slot && (*retiring_slot)->pass != ft_stats_pass);
    assert(ft_remove(*retiring_slot) == 0);
    connection_rule(retiring);
    assert(ft_replace(&binding, &cls) == 0);
    *retiring_slot = ft_find(&binding, cls.cookie);
    assert(*retiring_slot && (*retiring_slot)->pass != ft_stats_pass);
    retiring_slot = NULL;
}

/* Complete and fragmented iteration of /proc/ask_flowtable/flows must
 * enumerate every live owner once, including collisions, empty buckets and a
 * resumed read at the current row; /proc/ask_flowtable/l2 every bridged pair's
 * row once, resuming inside its buckets too. Each file starts at position
 * zero, and each start takes the transaction its stop gives back. */
static void test_iterator(unsigned expected)
{
    bool seen[CDX_FT_MAX_ENTRIES] = {0}, l2_seen[ARRAY_SIZE(l2_rows)] = {0};
    loff_t pos = 0;
    void *row = ft_flows_start(NULL, &pos);
    unsigned count = 0, l2 = 0;

    assert(cdx_info->ctrl.mutex);
    for (; row; row = ft_flows_next(NULL, row, &pos)) {
        struct cdx_ft_entry *entry = row;
        unsigned index = (entry->cookie - 1000) % 100000;

        assert(index < CDX_FT_MAX_ENTRIES && !seen[index]);
        seen[index] = true;
        count++;
        if (!(count % 17)) {
            ft_rows_stop(NULL, row);
            assert(!cdx_info->ctrl.mutex);
            assert(ft_flows_start(NULL, &pos) == row);
        }
    }
    ft_rows_stop(NULL, row);
    assert(count == expected && !cdx_info->ctrl.mutex);
    /* Past the end it stays past the end. */
    assert(!ft_flows_start(NULL, &pos));
    ft_rows_stop(NULL, NULL);

    pos = 0;
    for (row = ft_l2_start(NULL, &pos); row; row = ft_l2_next(NULL, row, &pos)) {
        unsigned i = (struct list_head *)row - l2_rows;

        assert(i < ARRAY_SIZE(l2_rows) && !l2_seen[i]);
        l2_seen[i] = true;
        l2++;
        ft_rows_stop(NULL, row);
        assert(ft_l2_start(NULL, &pos) == row);
    }
    ft_rows_stop(NULL, row);
    assert(l2 == ARRAY_SIZE(l2_rows) && !cdx_info->ctrl.mutex);
}

static void test_connections(void)
{
    struct cdx_ft_entry *entries[CDX_FT_MAX_ENTRIES];
    u64 installs = ft_installs, deletes = ft_deletes, errors = ft_errors;

    fixture();
    for (unsigned i = 0; i < ARRAY_SIZE(entries); i++) {
        connection_rule(i);
        assert(ft_replace(&binding, &cls) == 0);
        entries[i] = ft_find(&binding, cls.cookie);
        assert(entries[i] && entries[i]->neigh == &neighbour);
        entries[i]->hw->stats = (struct cdx_ft_counters){
            .packets = 100 + i, .bytes = 10000 + i * 100, .lastused = 990 };
        assert(ft_stats(entries[i], &cls) == 0);
        assert(cls.stats.pkts == 100 + i &&
               cls.stats.bytes == 10000 + i * 100 - (100 + i) * ETH_HLEN);
    }
    test_iterator(ARRAY_SIZE(entries));
    assert(ft_count == ARRAY_SIZE(entries) && live_hw == ft_count);
    /* The entries, each with its links, and the records of the two ports all
     * of them share. */
    assert(dep_records() == 2 && allocated == 2 * ft_count + dep_records() &&
           neighbour.refs == ft_count);
    assert(ft_neighbour_refs == ft_count && out.refs == (int)ft_count);

    /* Full admission must preserve idempotent updates and reject duplicate
     * keys without disturbing the existing owner or resetting its counters. */
    connection_rule(10);
    assert(ft_replace(&binding, &cls) == 0);
    cls.cookie += 100000;
    assert(ft_replace(&binding, &cls) == -EEXIST);
    connection_rule(ARRAY_SIZE(entries));
    assert(ft_replace(&binding, &cls) == -ENOSPC);
    assert(ft_installs == installs + ARRAY_SIZE(entries) && ft_deletes == deletes);

    /* Retire and reuse a middle key with a new opaque cookie. Other owners,
     * hardware handles and previously reported deltas must survive intact. */
    connection_rule(17);
    assert(ft_remove(entries[17]) == 0 && !ft_find(&binding, cls.cookie));
    cls.cookie += 100000;
    assert(ft_replace(&binding, &cls) == 0);
    entries[17] = ft_find(&binding, cls.cookie);
    assert(!entries[17]->reported.packets && !entries[17]->hw->stats.packets);
    for (unsigned i = 0; i < ARRAY_SIZE(entries); i++) {
        connection_rule(i);
        if (i == 17) cls.cookie += 100000;
        assert(ft_find(&binding, cls.cookie) == entries[i]);
        entries[i]->hw->stats.packets += i + 1;
        entries[i]->hw->stats.bytes += (i + 1) * 100;
        assert(ft_stats(entries[i], &cls) == 0);
        assert(cls.stats.pkts == i + 1 &&
               cls.stats.bytes == (i + 1) * (100 - ETH_HLEN));
    }
    test_iterator(ARRAY_SIZE(entries));
    /* The adapter's own pass: every entry's delta through its handle, and
     * when it was last used, in batches of FT_STATS_BATCH that each let the
     * transaction go to whoever waits for it; each entry once a pass, and the
     * next pass queued stats_ms on while entries are left. A pass with
     * nothing new counts nothing and still says when. Linux's own requests
     * are counted apart, and a pass makes none. One the pass has not reached
     * yet retired while it lets others in reports its own last delta, and the
     * pass every other once. */
    {
        u64 counted = handle.packets[0] + handle.packets[1], added = 0;
        unsigned used = handle.used_reports, waits = let_waiters, queued = stats_queued;
        u64 passes = ft_stats_passes, requests = ft_stats_requests;

        for (unsigned i = 0; i < ARRAY_SIZE(entries); i++) {
            entries[i]->hw->stats.packets += 3;
            entries[i]->hw->stats.bytes += 300;
            entries[i]->hw->stats.lastused = (u32)jiffies - 4;
            added += 3;
        }
        handle.carried = 0;
        retiring = FT_STATS_BATCH + 44;
        retiring_slot = &entries[retiring];
        waiter = retire_unreached;
        ft_stats_workfn(NULL);
        assert(!cdx_info->ctrl.mutex && !waiter && !retiring_slot);
        assert(entries[retiring]->pass != ft_stats_pass && !entries[retiring]->reported.packets);
        assert(handle.packets[0] + handle.packets[1] == counted + added);
        /* Each delta with when its direction was last carried. */
        assert(handle.carried == jiffies - 4);
        assert(handle.used_reports == used + ARRAY_SIZE(entries) - 1);
        assert(let_waiters == waits + (ARRAY_SIZE(entries) - 1) / FT_STATS_BATCH);
        /* Queued by the install while it let others in, and by its own end. */
        assert(stats_queued == queued + 2 && stats_delay == HZ);
        assert(ft_stats_passes == passes + 1 && ft_stats_requests == requests);
        for (unsigned i = 0; i < ARRAY_SIZE(entries); i++)
            assert(entries[i]->reported.packets == entries[i]->hw->stats.packets);
        used = handle.used_reports;
        ft_stats_workfn(NULL);
        assert(handle.packets[0] + handle.packets[1] == counted + added);
        assert(handle.used_reports == used + ARRAY_SIZE(entries));
        assert(ft_stats_passes == passes + 2);
    }
    /* Different removal order exercises list head, middle and tail; sharing
     * a neighbour cannot tie one connection's lifetime to another's. */
    for (unsigned i = 0; i < ARRAY_SIZE(entries); i++) {
        unsigned n = i & 1 ? ARRAY_SIZE(entries) - 1 - i / 2 : i / 2;
        assert(ft_remove(entries[n]) == 0);
        assert(ft_count == ARRAY_SIZE(entries) - 1 - i && neighbour.refs == ft_count);
        assert(ft_neighbour_refs == ft_count && out.refs == (int)ft_count);
    }
    assert(!live_hw && !allocated && ft_installs == ft_deletes);
    /* Two reinstalls: the middle key's new cookie, and the entry retired and
     * installed again while the counter pass let others in. */
    assert(ft_installs == installs + ARRAY_SIZE(entries) + 2 && ft_errors == errors);
    assert(!ft_invalid && !ft_fatal);

    test_iterator(0);
    /* Every entry here shares the changed dependency; all must be drained. */
    for (unsigned i = 0; i < ARRAY_SIZE(entries); i++) {
        connection_rule(i);
        assert(ft_replace(&binding, &cls) == 0);
    }
    neighbour.dead = true;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
    assert(!ft_invalid && handle.invalid && ft_count == ARRAY_SIZE(entries));
    /* A batch a run: each unlinks at most FT_RETIRE_BATCH of them and queues
     * the next run behind whatever waited for the transaction meanwhile -- so
     * a full table takes as many runs as it has batches, not one walk. A
     * barrier is asked for each time FT_SETTLE_BOUND unlinks are owed, and
     * by the run that leaves nothing to the next: a full table takes one
     * per thousand unlinks, not one per batch. */
    {
        unsigned runs = 0, queued = neigh_scheduled, total = ft_count, settled = settles;

        assert(total > FT_SETTLE_BOUND);
        work_queued_retire = true;
        while (work_queued_retire) {
            unsigned left = ft_count, done;

            work_queued_retire = false;
            ft_retire_workfn(NULL);
            runs++;
            done = total - ft_count;
            assert(!cdx_info->ctrl.mutex);
            assert(ft_count == left - (left < FT_RETIRE_BATCH ? left : FT_RETIRE_BATCH));
            assert(work_queued_retire == !!ft_count);
            assert(ft_count ? owed == done % FT_SETTLE_BOUND &&
                              settles == settled + done / FT_SETTLE_BOUND
                            : !owed && settles == settled + (total - 1) / FT_SETTLE_BOUND + 1);
        }
        assert(runs == (ARRAY_SIZE(entries) + FT_RETIRE_BATCH - 1) / FT_RETIRE_BATCH);
        assert(neigh_scheduled == queued + runs - 1);
    }
    assert(!ft_count && !live_hw && !allocated && !ft_neighbour_refs && !neighbour.refs);
    assert(!out.refs && ft_installs == ft_deletes && ft_errors == errors);
    ft_invalid = 0; ft_invalid_done = false;
}

/* Retirement behind one barrier per batch rather than one per entry: Linux's
 * own deletions share theirs, a failed one is one failure however many
 * unlinks it owed, and a binding going with more than a batch lets the
 * transaction go between batches. */
static void test_batched_retirement(void)
{
    struct cdx_ft_entry *entry;
    u64 errors = ft_errors, installs = ft_installs, deletes = ft_deletes;
    unsigned before, scheduled;

    /* A deletion owes its barrier to the work the last of Linux's burst
     * leaves it to, every deletion queued behind it up to FT_SETTLE_BOUND
     * shares the one barrier, and the deletion that reaches the bound
     * settles it there and then. A queued settle that then finds nothing
     * owed asks for nothing. */
    fixture();
    for (unsigned i = 0; i <= FT_SETTLE_BOUND; i++) {
        connection_rule(i);
        assert(ft_replace(&binding, &cls) == 0);
    }
    before = settles; scheduled = settle_scheduled;
    cls.command = FLOW_CLS_DESTROY;
    for (unsigned i = 0; i < FT_SETTLE_BOUND; i++) {
        connection_rule(i);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        assert(!ft_find(&binding, cls.cookie) && ft_count == FT_SETTLE_BOUND - i);
        if (i + 1 == FT_SETTLE_BOUND)
            break;
        assert(owed == i + 1 && cdx_ft_pending() == i + 1 && settles == before);
        assert(work_queued_settle && settle_scheduled == scheduled + i + 1);
    }
    assert(!owed && !cdx_ft_pending() && settles == before + 1);
    assert(settle_scheduled == scheduled + FT_SETTLE_BOUND - 1);
    flush_work(&ft_settle_work);
    assert(!work_queued_settle && settles == before + 1);
    /* The last of a burst is the work's to settle, or the next admission's,
     * which proves the retirement before it admits anything. */
    connection_rule(FT_SETTLE_BOUND);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(!ft_count && !live_hw && owed == 1 && work_queued_settle);
    flush_work(&ft_settle_work);
    assert(!owed && settles == before + 2);
    cls.command = FLOW_CLS_REPLACE;
    connection_rule(0);
    assert(ft_replace(&binding, &cls) == 0);
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && owed == 1);
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_replace(&binding, &cls) == 0 && !owed && settles == before + 3 && ft_count == 1);
    /* An unload may already have cancelled that work for good, so while one
     * is in progress every deletion settles its own. */
    ft_stopping = true; scheduled = settle_scheduled;
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(!ft_count && !owed && settles == before + 4 && settle_scheduled == scheduled);
    ft_stopping = false; work_queued_settle = false;
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_errors == errors && !ft_invalid && !ft_fatal && !live_hw);

    /* A barrier that fails is one failed deletion, however many unlinks it
     * owed: counted once and escalated, its unlinks left as unproven
     * retirements for the recovery to prove. */
    fixture();
    for (unsigned i = 0; i < 3; i++) {
        connection_rule(i);
        assert(ft_replace(&binding, &cls) == 0);
    }
    ft_handle_invalidate(&handle, &ft_neigh_invalidations);
    assert(handle.invalid && work_queued_retire);
    before = settles;
    unsigned unlinked = unlinks;
    deletion_error = -EAGAIN;
    flush_work(&ft_retire_work);
    deletion_error = 0;
    assert(!ft_count && !live_hw && unlinks == unlinked + 3 && settles == before + 1);
    assert(ft_errors == errors + 1 && ft_invalid && !ft_fatal);
    assert(!owed && private_pending == 3 && cdx_ft_pending() == 3);
    ft_invalidate_work(NULL);
    assert(ft_invalid_done && !cdx_ft_pending() && ft_errors == errors + 1);
    ft_invalid = 0; ft_invalid_done = false;

    /* A binding going retires only its own entries, a batch at a time,
     * letting the transaction go between batches, and asks for a barrier
     * once FT_SETTLE_BOUND unlinks are owed and once more with its last
     * batch: a table of ten thousand flows is released behind twenty, not
     * three hundred. */
    fixture();
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
    struct cdx_ft_binding *bound = list_entry(ft_bindings.next, struct cdx_ft_binding, list);
    unsigned mine = 0, others = 0;
    for (unsigned i = 0; i < FT_SETTLE_BOUND + 2 * FT_RETIRE_BATCH + 12; i++) {
        bool other = i % 50 == 7;

        connection_rule(i);
        assert(ft_replace(other ? &binding : bound, &cls) == 0);
        if (other) others++; else mine++;
    }
    unsigned batches = (mine + FT_RETIRE_BATCH - 1) / FT_RETIRE_BATCH, drops = reschedules;
    unsigned barriers = (mine - 1) / FT_SETTLE_BOUND + 1;
    before = settles;
    assert(batches > FT_SETTLE_BOUND / FT_RETIRE_BATCH && barriers == 2 && others);
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
    assert(reschedules == drops + batches - 1 && settles == before + barriers);
    assert(!ft_bound && ft_count == others && live_hw == others && !owed);
    list_for_each_entry(entry, &ft_entries, list)
        assert(entry->binding == &binding);
    while (ft_entries.next != &ft_entries)
        assert(ft_remove(list_entry(ft_entries.next, struct cdx_ft_entry, list)) == 0);
    assert(!ft_count && !live_hw && !allocated && !in.refs && !ft_handle_refs);
    assert(ft_errors == errors + 1 && ft_installs - installs == ft_deletes - deletes);

    /* A deletion that finds the transaction held waits for none of it: it
     * retires the generation instead -- one Linux deletes while it is only
     * closing, which no teardown has invalidated -- and leaves a record naming
     * its entry, holding the handle, counted once for each deletion deferred,
     * a repeat included. The retirement work takes the entry out in its next
     * run by that record, behind one barrier and without walking the table,
     * and drops the record a repeat left once the entry is gone. A new
     * generation offered under the stale entry's cookie meanwhile is never
     * taken for it: the stale one is retired, so it goes first. */
    {
        struct nf_flow_offload_handle gens[3] = { { .refs = 1 }, { .refs = 1 }, { .refs = 1 } };
        struct nf_flow_offload_handle next = { .refs = 1 };
        unsigned tries = transaction_tries, queued, rejected, records = nowait_allocations;
        unsigned checks;
        u64 deferrals = ft_destroy_deferrals;
        struct cdx_ft_entry *stale, *reused;

        fixture();
        assert(!ft_retire_scan && !ft_deferred_destroys.first);
        for (unsigned i = 0; i < 3; i++) {
            connection_rule(i);
            cls.nf_handle = &gens[i];
            assert(ft_replace(&binding, &cls) == 0);
        }
        connection_rule(1);
        cls.nf_handle = &gens[1];
        stale = ft_find(&binding, cls.cookie);
        assert(stale && ft_owner_is_handle(stale->owner, &gens[1]) && gens[1].refs == 2);
        before = settles; unlinked = unlinks; queued = neigh_scheduled;
        work_queued_retire = false;
        transaction_busy = true;
        cls.command = FLOW_CLS_DESTROY;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        assert(transaction_tries == tries + 1 && !cdx_info->ctrl.mutex);
        assert(gens[1].invalid && !gens[0].invalid && !gens[2].invalid);
        assert(ft_destroy_deferrals == deferrals + 1 && work_queued_retire);
        assert(neigh_scheduled == queued + 1);
        assert(ft_find(&binding, cls.cookie) == stale && ft_count == 3 && live_hw == 3);
        assert(unlinks == unlinked && !owed && settles == before);
        assert(nowait_allocations == records + 1 && gens[1].refs == 3 && !ft_retire_scan);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        assert(transaction_tries == tries + 2 && ft_destroy_deferrals == deferrals + 2);
        assert(ft_count == 3 && unlinks == unlinked);
        assert(nowait_allocations == records + 2 && gens[1].refs == 4 && !ft_retire_scan);
        transaction_busy = false;
        /* The next generation of the same direction, under the same cookie:
         * told the deletion was done, Linux freed the flow, and a new one
         * took its address. The entry the cookie finds is another
         * generation's, retired, so it is dead: it goes first, proven out,
         * and the offer is admitted at once rather than after the work's
         * run. A late offer of the retired generation then meets the live
         * successor under that cookie and is refused, the successor kept.
         * The work's run finds the cookie naming a handle neither record
         * holds, and drops both, unlinking nothing more. */
        cls.command = FLOW_CLS_REPLACE;
        cls.nf_handle = &next;
        rejected = ft_rejects;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        reused = ft_find(&binding, cls.cookie);
        assert(reused && ft_owner_is_handle(reused->owner, &next) && next.refs == 2);
        assert(ft_rejects == rejected && ft_count == 3 && live_hw == 3);
        assert(unlinks == unlinked + 1 && settles == before + 1 && !owed);
        assert(gens[1].refs == 3 && !next.invalid && !ft_retire_scan);
        cls.nf_handle = &gens[1];
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ESTALE);
        assert(ft_rejects == rejected + 1 && ft_find(&binding, cls.cookie) == reused);
        assert(ft_count == 3 && unlinks == unlinked + 1 && next.refs == 2 && !next.invalid);
        checks = handle_validity_checks;
        flush_work(&ft_retire_work);
        assert(!work_queued_retire && unlinks == unlinked + 1 && settles == before + 1 && !owed);
        assert(ft_find(&binding, cls.cookie) == reused && ft_count == 3 && gens[1].refs == 1);
        assert(handle_validity_checks == checks && !ft_deferred_destroys.first);
        while (ft_entries.next != &ft_entries)
            assert(ft_remove(list_entry(ft_entries.next, struct cdx_ft_entry, list)) == 0);
        assert(gens[0].refs == 1 && gens[2].refs == 1 && next.refs == 1);
        assert(!ft_count && !live_hw && !allocated && !ft_handle_refs && !ft_invalid);
        assert(ft_errors == errors + 1);
    }

    /* A deletion deferred for a generation Linux tore down first: the
     * teardown invalidated the handle before it sent the deletion (patch
     * 142), so the deferral marks nothing, and is counted all the same. Its
     * successor, offered for the same key under a cookie of its own before the
     * retirement work runs, takes the key at once: the old direction is
     * unlinked and proven out before the new one goes in, reporting its last
     * delta through its own handle as it goes. The work's run then finds no
     * entry by the record, unlinks nothing more and drops it. */
    {
        struct nf_flow_offload_handle torn = { .refs = 1 }, successor = { .refs = 1 };
        unsigned records = nowait_allocations, checks;
        u64 deferrals = ft_destroy_deferrals, rejected = ft_rejects;
        u64 invalidations = ft_admission_invalidations;
        struct cdx_ft_entry *stale, *taken;

        fixture();
        connection_rule(0);
        cls.nf_handle = &torn;
        assert(ft_replace(&binding, &cls) == 0);
        stale = ft_find(&binding, cls.cookie);
        stale->hw->stats = (struct cdx_ft_counters){ .packets = 7, .bytes = 700, .lastused = 990 };
        assert(nf_flow_offload_handle_invalidate(&torn));
        work_queued_retire = false;
        transaction_busy = true;
        cls.command = FLOW_CLS_DESTROY;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        transaction_busy = false;
        assert(ft_destroy_deferrals == deferrals + 1 && work_queued_retire && !ft_retire_scan);
        assert(nowait_allocations == records + 1 && torn.refs == 3);
        assert(ft_find(&binding, cls.cookie) == stale && ft_count == 1 && live_hw == 1);
        cls.command = FLOW_CLS_REPLACE;
        cls.nf_handle = &successor;
        cls.cookie += 500;
        before = settles; unlinked = unlinks;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        taken = ft_find(&binding, cls.cookie);
        assert(taken && ft_owner_is_handle(taken->owner, &successor) && successor.refs == 2);
        assert(ft_count == 1 && live_hw == 1 && unlinks == unlinked + 1);
        assert(settles == before + 1 && !owed && ft_rejects == rejected);
        assert(!successor.invalid && ft_admission_invalidations == invalidations);
        assert(torn.refs == 2 && torn.reports == 1 && torn.packets[0] == 7);
        /* A late offer of the torn-down generation, under its own cookie,
         * carries its invalid handle: refused, the successor untouched. */
        cls.nf_handle = &torn;
        cls.cookie -= 500;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        cls.nf_handle = &successor;
        cls.cookie += 500;
        assert(ft_rejects == rejected + 1 && ft_count == 1 && live_hw == 1 && unlinks == unlinked + 1);
        assert(ft_find(&binding, cls.cookie) == taken && ft_owner_is_handle(taken->owner, &successor));
        assert(!successor.invalid && successor.refs == 2 && torn.refs == 2);
        checks = handle_validity_checks;
        flush_work(&ft_retire_work);
        assert(!work_queued_retire && unlinks == unlinked + 1 && handle_validity_checks == checks);
        assert(!ft_deferred_destroys.first && torn.refs == 1 && ft_find(&binding, cls.cookie) == taken);
        assert(ft_remove(taken) == 0 && successor.refs == 1);
        assert(!ft_count && !live_hw && !allocated && !ft_handle_refs && !ft_invalid);
        assert(ft_errors == errors + 1);
    }

    /* A flow its table cached before its first live binding carries no
     * handle, and no entry can name one. Its deletion, counter read and offer
     * are answered without the transaction, as a visit to a port that owns
     * nothing of the flow is: a deletion that found the transaction held
     * would otherwise have recorded the missing handle. Nothing is retired,
     * recorded or walked. */
    {
        unsigned tries, records = nowait_allocations, checks;
        u64 deferrals = ft_destroy_deferrals, rejected = ft_rejects;

        fixture();
        connection_rule(0);
        cls.nf_handle = NULL;
        tries = transaction_tries;
        checks = handle_validity_checks;
        work_queued_retire = false;
        transaction_busy = true;
        cls.command = FLOW_CLS_DESTROY;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        cls.command = FLOW_CLS_STATS;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOENT);
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        transaction_busy = false;
        assert(transaction_tries == tries && ft_destroy_deferrals == deferrals);
        assert(nowait_allocations == records && !ft_deferred_destroys.first);
        assert(!work_queued_retire && !ft_retire_scan && handle_validity_checks == checks);
        assert(!ft_count && !live_hw && ft_rejects == rejected && !ft_invalid);
        cls.nf_handle = &handle;
    }

    /* A record whose entry left with its binding: the release takes the entry
     * out, and the record, which only compared the binding, is dropped with
     * its hold on the handle, unlinking nothing more. */
    {
        struct nf_flow_offload_handle gens[2] = { { .refs = 1 }, { .refs = 1 } };
        unsigned checks;

        fixture();
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
        struct cdx_ft_binding *gone = list_entry(ft_bindings.next, struct cdx_ft_binding, list);
        for (unsigned i = 0; i < 2; i++) {
            connection_rule(i);
            cls.nf_handle = &gens[i];
            assert(ft_replace(gone, &cls) == 0);
        }
        transaction_busy = true;
        cls.command = FLOW_CLS_DESTROY;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, gone) == 0);
        transaction_busy = false;
        cls.command = FLOW_CLS_REPLACE;
        assert(gens[1].refs == 3 && ft_deferred_destroys.first && work_queued_retire);
        assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
        assert(!ft_count && !ft_bound && gens[0].refs == 1 && gens[1].refs == 2);
        before = settles; unlinked = unlinks; checks = handle_validity_checks;
        flush_work(&ft_retire_work);
        assert(!ft_deferred_destroys.first && gens[1].refs == 1 && !allocated);
        assert(unlinks == unlinked && settles == before && handle_validity_checks == checks);
    }

    /* More records than one run takes: a batch of them a run, none of them
     * a walk, and one barrier for them all, asked for by the run that leaves
     * nothing to the next. */
    {
        enum { DEFERRED = 2 * FT_RETIRE_BATCH + 3 };
        static struct nf_flow_offload_handle gens[DEFERRED];
        unsigned runs = 0, checks = handle_validity_checks, settled;

        fixture();
        for (unsigned i = 0; i < DEFERRED; i++) {
            gens[i] = (struct nf_flow_offload_handle){ .refs = 1 };
            connection_rule(i);
            cls.nf_handle = &gens[i];
            assert(ft_replace(&binding, &cls) == 0);
        }
        checks = handle_validity_checks;
        transaction_busy = true;
        cls.command = FLOW_CLS_DESTROY;
        for (unsigned i = 0; i < DEFERRED; i++) {
            connection_rule(i);
            cls.nf_handle = &gens[i];
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        }
        transaction_busy = false;
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_count == DEFERRED && !ft_retire_scan && work_queued_retire);
        settled = settles;
        while (work_queued_retire) {
            unsigned left = ft_count;

            work_queued_retire = false;
            ft_retire_workfn(NULL);
            runs++;
            assert(ft_count ? settles == settled && owed == DEFERRED - ft_count
                            : settles == settled + 1 && !owed);
            assert(ft_count == left - (left < FT_RETIRE_BATCH ? left : FT_RETIRE_BATCH));
            assert(work_queued_retire == !!ft_count);
        }
        assert(runs == (DEFERRED + FT_RETIRE_BATCH - 1) / FT_RETIRE_BATCH);
        assert(handle_validity_checks == checks && !ft_deferred_destroys.first);
        for (unsigned i = 0; i < DEFERRED; i++)
            assert(gens[i].refs == 1 && gens[i].invalid);
        assert(!live_hw && !allocated && !ft_handle_refs);
    }

    /* Records whose entries something else took out first -- the walk a
     * route change asks for, a binding's release -- each cost a run a lookup,
     * a handle and a free, and unlink nothing. A run visits at most
     * FT_RETIRE_VISIT_BATCH records, and never one twice: after a route
     * change one run went through every deletion Linux had made of the
     * table, 1.3 s in one hold on the KASAN image (A402). Oldest first. */
    {
        enum { DEFERRED = 3 * FT_RETIRE_VISIT_BATCH + 5 };
        static struct nf_flow_offload_handle gens[DEFERRED];
        unsigned runs = 0, adds, unlinked, checks;

        fixture();
        for (unsigned i = 0; i < DEFERRED; i++) {
            gens[i] = (struct nf_flow_offload_handle){ .refs = 1 };
            connection_rule(i);
            cls.nf_handle = &gens[i];
            assert(ft_replace(&binding, &cls) == 0);
        }
        transaction_busy = true;
        cls.command = FLOW_CLS_DESTROY;
        for (unsigned i = 0; i < DEFERRED; i++) {
            connection_rule(i);
            cls.nf_handle = &gens[i];
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        }
        transaction_busy = false;
        cls.command = FLOW_CLS_REPLACE;
        while (ft_entries.next != &ft_entries)
            assert(ft_remove(list_entry(ft_entries.next, struct cdx_ft_entry, list)) == 0);
        assert(!ft_count && allocated == DEFERRED && work_queued_retire);
        adds = llist_adds; unlinked = unlinks; checks = handle_validity_checks;
        while (work_queued_retire) {
            unsigned left = allocated, oldest = 0;

            while (oldest < DEFERRED && gens[oldest].refs == 1)
                oldest++;
            work_queued_retire = false;
            ft_retire_workfn(NULL);
            runs++;
            assert(left - allocated ==
                   (left < FT_RETIRE_VISIT_BATCH ? left : FT_RETIRE_VISIT_BATCH));
            for (unsigned i = oldest; i < oldest + left - allocated; i++)
                assert(gens[i].refs == 1);
            assert(work_queued_retire == !!allocated);
        }
        assert(runs == (DEFERRED + FT_RETIRE_VISIT_BATCH - 1) / FT_RETIRE_VISIT_BATCH);
        assert(llist_adds == adds && unlinks == unlinked && handle_validity_checks == checks);
        assert(!ft_deferred_destroys.first && !allocated && !ft_handle_refs);
        for (unsigned i = 0; i < DEFERRED; i++)
            assert(gens[i].refs == 1);
    }

    /* A record that cannot be had without sleeping: the handle is marked all
     * the same, and the walk finds it, as for any other marked handle. */
    {
        struct nf_flow_offload_handle gen = { .refs = 1 };
        unsigned records = nowait_allocations, checks;

        fixture();
        connection_rule(0);
        cls.nf_handle = &gen;
        assert(ft_replace(&binding, &cls) == 0);
        transaction_busy = true; nowait_fail = true;
        cls.command = FLOW_CLS_DESTROY;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        transaction_busy = false; nowait_fail = false;
        cls.command = FLOW_CLS_REPLACE;
        assert(nowait_allocations == records && gen.refs == 2 && gen.invalid);
        assert(ft_retire_scan && !ft_deferred_destroys.first && work_queued_retire);
        checks = handle_validity_checks;
        flush_work(&ft_retire_work);
        assert(handle_validity_checks > checks && !ft_retire_scan);
        assert(!ft_count && gen.refs == 1 && !live_hw && !allocated);
    }

    /* Unload's drop of whatever records are left: each freed, its hold on
     * the handle given back, its entry untouched. */
    {
        struct nf_flow_offload_handle gens[2] = { { .refs = 1 }, { .refs = 1 } };

        fixture();
        transaction_busy = true;
        for (unsigned i = 0; i < 2; i++) {
            connection_rule(i);
            cls.nf_handle = &gens[i];
            cls.command = FLOW_CLS_REPLACE;
            transaction_busy = false;
            assert(ft_replace(&binding, &cls) == 0);
            transaction_busy = true;
            cls.command = FLOW_CLS_DESTROY;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        }
        transaction_busy = false;
        cls.command = FLOW_CLS_REPLACE;
        /* Two entries with their links, the two ports' records, and two
         * deferred records. */
        assert(gens[0].refs == 3 && gens[1].refs == 3 && allocated == 6 + dep_records());
        unlinked = unlinks;
        ft_deferred_destroys_drop();
        assert(!ft_deferred_destroys.first && gens[0].refs == 2 && gens[1].refs == 2);
        assert(allocated == 4 + dep_records() && ft_count == 2 && unlinks == unlinked);
        while (ft_entries.next != &ft_entries)
            assert(ft_remove(list_entry(ft_entries.next, struct cdx_ft_entry, list)) == 0);
        assert(gens[0].refs == 1 && gens[1].refs == 1 && !allocated && !ft_handle_refs);
        work_queued_retire = false;
    }
}

static void test_selective_neighbours(void)
{
    struct nf_flow_offload_handle contexts[3] = { { .refs = 1 }, { .refs = 1 }, { .refs = 1 } };
    struct cdx_ft_entry *entries[4];
    u64 invalidations = ft_neigh_invalidations, errors = ft_errors;

    fixture();
    for (unsigned i = 0; i < ARRAY_SIZE(entries); i++) {
        cls.nf_handle = &contexts[i / 2];
        cls.cookie = 5000 + i;
        cls.nf_dir = i & 1;
        pk.src = htons(11000 + i);
        route.rt_gw_family = i & 1 ? 0 : AF_INET;
        route.rt_gw4 = i < 2 ? gateway.primary_key.ip : alternate_gateway.primary_key.ip;
        assert(ft_replace(&binding, &cls) == 0);
        entries[i] = ft_find(&binding, cls.cookie);
        entries[i]->hw->stats.packets = 100 + i;
    }
    assert(contexts[0].refs == 3 && contexts[1].refs == 3 && ft_handle_refs == 4);
    gateway.nud_state = NUD_FAILED;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &gateway);
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &gateway);
    assert(contexts[0].invalid && !contexts[1].invalid);
    assert(ft_neigh_invalidations == invalidations + 1 && !ft_invalid && ft_count == 4);
    ft_retire_workfn(NULL);
    assert(ft_count == 2 && ft_handle_refs == 2 && ft_neighbour_refs == 2);
    /* The two retired directions had counted since their last report: each
     * reported that through the generation's handle, into its own direction,
     * and holds the handle no more. */
    assert(contexts[0].refs == 1 && contexts[1].refs == 3 && contexts[0].reports == 2);
    assert(contexts[0].packets[0] == 100 && contexts[0].packets[1] == 101 && !contexts[1].reports);
    assert(!ft_find(&binding, 5000) && !ft_find(&binding, 5001));
    assert(ft_find(&binding, 5002) == entries[2] && ft_find(&binding, 5003) == entries[3]);
    assert(entries[2]->hw->stats.packets == 102 && entries[3]->hw->stats.packets == 103);

    /* Even after resolution, a queued add for the invalid generation fails.
     * A fresh Linux generation can reuse its cookie without inheriting state. */
    gateway.nud_state = NUD_PERMANENT;
    cls.nf_handle = &contexts[0]; cls.cookie = 5000; pk.src = htons(11000);
    route.rt_gw_family = AF_INET; route.rt_gw4 = gateway.primary_key.ip;
    assert(ft_replace(&binding, &cls) == -EOPNOTSUPP && ft_count == 2);
    cls.nf_handle = &contexts[2];
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 3);
    struct cdx_ft_entry *fresh = ft_find(&binding, cls.cookie);
    assert(!fresh->reported.packets && !fresh->hw->stats.packets);
    cls.nf_handle = &contexts[0];
    cls.command = FLOW_CLS_DESTROY;
    cls.stats = (struct flow_stats){0};
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    /* The old generation's deletion finds nothing to report, and leaves the
     * fresh one alone. */
    assert(ft_find(&binding, cls.cookie) == fresh && !cls.stats.pkts);
    assert(contexts[0].reports == 2 && contexts[0].refs == 1 && contexts[2].refs == 2);
    cls.command = FLOW_CLS_STATS;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOENT);
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ESTALE);
    assert(ft_count == 3 && !ft_invalid && ft_errors == errors);

    /* A retirement error must escalate globally, including the unaffected
     * connection, before recovery can be announced. */
    gateway.nud_state = NUD_FAILED;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &gateway);
    deletion_error = -EAGAIN;
    ft_retire_workfn(NULL);
    deletion_error = 0;
    assert(ft_invalid && !ft_fatal && ft_errors == errors + 1 && ft_count == 2);
    ft_invalidate_work(NULL);
    assert(ft_invalid_done && !ft_count && !ft_handle_refs && !ft_neighbour_refs);
    assert(!live_hw && !out.refs && ft_installs == ft_deletes);
    /* The pass reported what each direction had counted since its last
     * report as it took it out, the fresh one's nothing; Linux's deletions
     * after its flush find nothing more. */
    assert(contexts[1].packets[0] == 102 && contexts[1].packets[1] == 103);
    assert(contexts[1].reports == 2 && !contexts[2].reports && !allocated);
    cls.command = FLOW_CLS_DESTROY;
    for (unsigned i = 1; i < 4; i++) {
        cls.nf_handle = &contexts[i / 2]; cls.cookie = 5000 + i;
        cls.stats = (struct flow_stats){0};
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        assert(!cls.stats.pkts && contexts[1].reports == 2);
    }
    cls.nf_dir = 0;
    cls.command = FLOW_CLS_REPLACE;
    assert(!allocated);
    for (unsigned i = 0; i < ARRAY_SIZE(contexts); i++) assert(contexts[i].refs == 1);
    ft_invalid = 0; ft_invalid_done = false;

    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    unsigned queued = neigh_scheduled;
    ft_stopping = true;
    neighbour.dead = true;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &neighbour);
    assert(neigh_scheduled == queued && handle.invalid);
    ft_retire_workfn(NULL);
    assert(ft_count == 1); /* Shutdown's binding release owns this retirement. */
    assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
    ft_stopping = false;
    assert(!ft_handle_refs && handle.refs == 1 && !allocated);
}

/* Take every installed direction out, and the device records a session left
 * behind, which outlive the entries that counted into them. In the cases below
 * both directions of the fixture's flow share one generation: the second is
 * the same connection offered under the next cookie, with a source port of its
 * own so the two never share a hardware key. */
static void remove_all(void)
{
    struct cdx_ft_entry *entry, *next;

    cdx_ft_begin();
    list_for_each_entry_safe(entry, next, &ft_entries, list)
        assert(ft_remove(entry) == 0);
    cdx_ft_end();
    drop_dev_records();
    assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
}

static void test_transient_admission(void)
{
    struct cdx_ft_binding other_binding = { .dev = &out,
                                            .entries = LIST_HEAD_INIT(other_binding.entries) };
    for (unsigned tcp = 0; tcp < 2; tcp++)
        for (unsigned policies = 0; policies < 2; policies++) {
            if (tcp) tcp_fixture(); else fixture();
            /* A policy anywhere closes the software fast path, and with it
             * the only thing that would ever offer this flow again. None
             * of them claims this flow. */
            xfrm_policies = policies;
            cls.command = FLOW_CLS_REPLACE;
            u64 invalidations = ft_admission_invalidations, busy = ft_busy;
            unsigned long first = cls.cookie;
            ft_fail_stage = 4;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            assert(ft_fail_stage == 4 && ft_count == 1 && !handle.invalid);
            /* Visiting a different ingress cannot consume the fault or retire
             * the successfully installed direction, even during real contention. */
            /* Nor is the visit a refusal: a rejects count that moved on
             * visits alone would pass an oracle for a refusal that never
             * happened. Nor does it wait for the transaction: every offer
             * visits each bound port, and at least half of a mass
             * readmission's visits queueing for it behind the installs (A139) put
             * hundreds of workers to spinning and sleeping for nothing. */
            rtnl_busy = transaction_busy = true;
            u64 rejects = ft_rejects;
            unsigned visits = rtnl_trylocks;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &other_binding) == -EOPNOTSUPP);
            assert(ft_fail_stage == 4 && ft_busy == busy && !handle.invalid);
            assert(ft_rejects == rejects && rtnl_trylocks == visits);
            /* Counter reads and deletions visit every bound port as offers
             * do, carrying no rule, and the other port owns nothing of this
             * direction. It answers as it always has, without trying for
             * the transaction, and without marking the shared handle or
             * recording a deletion that names nothing (A351). */
            u64 deferrals = ft_destroy_deferrals;
            unsigned tries = transaction_tries;
            cls.command = FLOW_CLS_STATS;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &other_binding) == -ENOENT);
            cls.command = FLOW_CLS_DESTROY;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &other_binding) == 0);
            assert(transaction_tries == tries && ft_destroy_deferrals == deferrals);
            assert(!handle.invalid && !ft_deferred_destroys.first && ft_count == 1);
            cls.command = FLOW_CLS_REPLACE;
            rtnl_busy = transaction_busy = false;
            /* Nor can the installed direction offered again, which is what
             * Linux does alongside its other one: it never asks for RTNL. */
            unsigned trylocks = rtnl_trylocks;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            assert(ft_fail_stage == 4 && rtnl_trylocks == trylocks && ft_count == 1);
            /* The second direction loses RTNL. */
            cls.cookie++; pk.src++;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EAGAIN);
            assert(!ft_fail_stage && ft_count == 1 && ft_busy == busy + 1);
            if (!policies) {
                /* Software forwards it and offers the flow again within a
                 * second, so the installed direction keeps its hardware and
                 * the next offer admits this one next to it. */
                assert(!handle.invalid && ft_admission_invalidations == invalidations);
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
                assert(ft_count == 2 && !handle.invalid && handle.refs == 3);
            } else {
                /* Nothing would offer it again, and the installed direction
                 * keeps the generation alive from hardware alone: retire it,
                 * so fresh traffic retries both after native GC. */
                assert(handle.invalid && ft_admission_invalidations == invalidations + 1);
                ft_retire_workfn(NULL);
                assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && handle.refs == 1);
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
                /* Fresh generation after native GC; the same table stays eligible. */
                handle = (struct nf_flow_offload_handle){ .refs = 1 };
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
                cls.cookie = first; pk.src--;
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
                assert(ft_count == 2 && !handle.invalid && handle.refs == 3);
            }
            /* Both installed: however busy RTNL is, offering either again
             * takes nothing out of hardware, and asks for nothing. */
            rtnl_busy = true;
            trylocks = rtnl_trylocks;
            busy = ft_busy;
            invalidations = ft_admission_invalidations;
            for (unsigned direction = 0; direction < 2; direction++) {
                cls.cookie = first + direction; pk.src = htons(10000) + direction;
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            }
            rtnl_busy = false;
            assert(!handle.invalid && ft_count == 2 && handle.refs == 3 && live_hw == 2);
            assert(rtnl_trylocks == trylocks && ft_busy == busy &&
                   ft_admission_invalidations == invalidations);
            remove_all();
        }
    /* RTNL really held elsewhere, on the first offer of a flow and on the
     * second direction of one whose first is installed. With software
     * forwarding the flow nothing is retired and the next offer admits the
     * direction; with a policy closing that path, retiring the generation is
     * what lets fresh traffic retry. */
    for (unsigned installed = 0; installed < 2; installed++)
        for (unsigned policies = 0; policies < 2; policies++) {
            fixture(); cls.command = FLOW_CLS_REPLACE;
            xfrm_policies = policies;
            if (installed) {
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
                cls.cookie++; pk.src++;
            }
            u64 invalidations = ft_admission_invalidations, busy = ft_busy;
            rtnl_busy = true;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EAGAIN);
            rtnl_busy = false;
            assert(ft_busy == busy + 1 && ft_count == installed);
            assert(handle.invalid == !!policies &&
                   ft_admission_invalidations == invalidations + policies);
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) ==
                   (policies ? -EOPNOTSUPP : 0));
            assert(ft_count == installed + !policies);
            if (policies) ft_retire_workfn(NULL);
            remove_all();
        }
    /* A latch pending owns the recovery, even where a lost RTNL would
     * otherwise retire the generation. */
    for (unsigned excluded = 0; excluded < 4; excluded++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        xfrm_policies = true;
        u64 invalidations = ft_admission_invalidations;
        ft_observe = excluded == 0; ft_stopping = excluded == 1;
        ft_invalid = excluded == 2; ft_fatal = excluded == 3;
        rtnl_busy = true;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EAGAIN);
        assert(!handle.invalid && ft_admission_invalidations == invalidations);
        rtnl_busy = false; ft_observe = ft_stopping = ft_fatal = false; ft_invalid = 0;
    }
}

static void test_allocation_admission_recovery(void)
{
    for (unsigned tcp = 0; tcp < 2; tcp++)
        for (unsigned peer_installed = 0; peer_installed < 2; peer_installed++)
            for (unsigned hardware = 0; hardware < 2; hardware++) {
                if (tcp) tcp_fixture(); else fixture();
                cls.command = FLOW_CLS_REPLACE;
                u64 invalidations = ft_admission_invalidations;
                if (peer_installed) {
                    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
                    cls.cookie++; pk.src++;
                }
                allocation_fail = !hardware;
                hardware_alloc_error = hardware ? -ENOMEM : 0;
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOMEM);
                allocation_fail = false;
                hardware_alloc_error = 0;
                /* Hardware-only activity in the installed direction can
                 * keep a partial generation alive without software refresh
                 * retrying admission. Retire it on allocation failure. */
                assert(handle.invalid && ft_admission_invalidations == invalidations + 1);
                assert(ft_count == peer_installed && ft_handle_refs == peer_installed &&
                       ft_neighbour_refs == peer_installed);
                ft_retire_workfn(NULL);
                assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs &&
                       !allocated && !live_hw && handle.refs == 1);
                /* Native GC permits the same connection's next generation. */
                handle = (struct nf_flow_offload_handle){ .refs = 1 };
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
                assert(ft_count == 1 && !handle.invalid && !ft_invalid);
                cdx_ft_begin();
                assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
                cdx_ft_end();
            }
}

/* A direction its key's hardware bucket has no room for, offered again about
 * once a second while software forwards it: the bucket's refusal is
 * remembered for the direction and answered without RTNL or the walk, while
 * no key has left that bucket and the hold has not run out, and until Linux
 * tears the flow down. */
static void test_bucket_full_reoffer(void)
{
    fixture(); cls.command = FLOW_CLS_REPLACE;
    unsigned trylocks = rtnl_trylocks;
    u64 validated = ft_validated, rejects = ft_rejects;
    hardware_alloc_error = -ENOSPC;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC);
    assert(rtnl_trylocks == trylocks + 1 && ft_validated == validated + 1);
    assert(!ft_count && !live_hw && !handle.invalid && ft_rejects == rejects + 1);
    /* Offered again with the bucket still full. */
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC);
    assert(rtnl_trylocks == trylocks + 1 && ft_validated == validated + 1);
    assert(!ft_count && !handle.invalid && ft_rejects == rejects + 2);
    /* A key leaving another bucket changes nothing for this one. */
    full_bucket = 8; bucket_frees++;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC);
    assert(rtnl_trylocks == trylocks + 1);
    full_bucket = 7;
    /* The hold is the direction's own: the flow's other direction is asked
     * of the hardware. */
    cls.nf_dir = 1;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC);
    assert(rtnl_trylocks == trylocks + 2 && ft_fulls == 2);
    cls.nf_dir = 0;
    /* Once the hold runs out the hardware is asked again, refuses again,
     * and the refusal is held again. */
    unsigned long start = jiffies;
    jiffies += FT_FULL_HOLD;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC);
    assert(rtnl_trylocks == trylocks + 3 && ft_validated == validated + 3 && ft_fulls == 2);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC);
    assert(rtnl_trylocks == trylocks + 3);
    /* A key leaves the bucket: the next offer is asked of the hardware at
     * once, and admitted into the room. */
    hardware_alloc_error = 0;
    bucket_frees++;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(rtnl_trylocks == trylocks + 4 && ft_count == 1 && live_hw == 1 && ft_fulls == 1);
    /* Linux tears the flow down: the other direction's record goes too. */
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(!ft_fulls);
    cls.command = FLOW_CLS_REPLACE;
    remove_all();
    jiffies = start;
    /* And so does a deletion that found the transaction held, once the
     * retirement work takes its record. */
    fixture(); cls.command = FLOW_CLS_REPLACE;
    hardware_alloc_error = -ENOSPC;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC && ft_fulls == 1);
    hardware_alloc_error = 0;
    transaction_busy = true;
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    transaction_busy = false;
    assert(ft_fulls == 1);
    ft_retire_workfn(NULL);
    assert(!ft_fulls);
    cls.command = FLOW_CLS_REPLACE;
    /* A stale record -- its generation gone without a deletion reaching
     * here -- under a handle a new generation reuses: an offer nothing in
     * software makes again is never held by it, and goes on to admission,
     * whose refusal is never retried. */
    fixture(); cls.command = FLOW_CLS_REPLACE;
    cdx_ft_begin();
    ft_full_note(&handle, cls.nf_dir);
    cdx_ft_end();
    assert(ft_fulls == 1);
    cls.nf_tunnel_reverse = NULL;
    trylocks = rtnl_trylocks;
    (void)ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding);
    assert(rtnl_trylocks == trylocks + 1);
    remove_all();
    fixture(); cls.command = FLOW_CLS_REPLACE;
    /* Bounded: after FT_FULL_HELD further refusals the oldest goes. */
    static struct nf_flow_offload_handle many[FT_FULL_HELD + 1];
    cdx_ft_begin();
    for (unsigned i = 0; i <= FT_FULL_HELD; i++)
        ft_full_note(&many[i], 0);
    cdx_ft_end();
    assert(ft_fulls == FT_FULL_HELD && !ft_full_find(&many[0], 0) &&
           ft_full_find(&many[1], 0) && ft_full_find(&many[FT_FULL_HELD], 0));
    ft_full_forget(&many[1]);
    assert(ft_fulls == FT_FULL_HELD - 1 && !ft_full_find(&many[1], 0));
    remove_all();
    /* A held direction whose borrowed route has moved on is not answered
     * from the hold: its generation is retired, as an installed one's is,
     * and the offer refused there and then -- never taken to admission, so
     * neither RTNL nor the walk, and never busy where RTNL is contended. */
    for (unsigned contended = 0; contended < 2; contended++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        hardware_alloc_error = -ENOSPC;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC && ft_fulls == 1);
        hardware_alloc_error = 0;
        u64 routes = ft_route_invalidations, busy = ft_busy;
        validated = ft_validated;
        trylocks = rtnl_trylocks;
        route.dst.valid = false;
        rtnl_busy = contended;
        int rc = ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding);
        rtnl_busy = false;
        assert(rc == -EOPNOTSUPP);
        assert(rtnl_trylocks == trylocks && ft_busy == busy && ft_validated == validated);
        assert(handle.invalid && ft_route_invalidations == routes + 1 && !ft_count);
        remove_all();
    }
}

/* A direction already in hardware offered again, which Linux does about once
 * a second while software forwards the flow's other direction. */
static void test_installed_reoffer(void)
{
    for (unsigned stale = 0; stale < 3; stale++)
        for (unsigned policies = 0; policies < 2; policies++) {
            fixture(); cls.command = FLOW_CLS_REPLACE;
            xfrm_policies = policies;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            struct cdx_ft_entry *installed = ft_find(&binding, cls.cookie);
            u64 busy = ft_busy, rejects = ft_rejects, validated = ft_validated;
            u64 admission = ft_admission_invalidations, policy = ft_ipsec_policy_invalidations;
            u64 routes = ft_route_invalidations;
            unsigned trylocks = rtnl_trylocks, lookups = police_lookups;
            /* What no lock orders against an offer still counts: a borrowed
             * route that has moved on. A policy generation does not: the offer
             * carries the flow's creation one, and the entry, watched since it
             * was published, is retired by the changes that can select it. */
            if (stale == 1) xfrm_genid++;
            if (stale == 2) route.dst.valid = false;
            rtnl_busy = true;
            int rc = ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding);
            rtnl_busy = false;
            /* Answered without RTNL and without a walk, whatever the answer. */
            assert(rtnl_trylocks == trylocks && ft_busy == busy && ft_validated == validated &&
                   police_lookups == lookups && ft_admission_invalidations == admission);
            assert(ft_find(&binding, cls.cookie) == installed && ft_count == 1 && live_hw == 1);
            if (stale < 2) {
                assert(rc == 0 && !handle.invalid && handle.refs == 2 && ft_rejects == rejects);
                assert(ft_owner_is_handle(installed->owner, &handle) && ft_handle_refs == 1);
                assert(ft_ipsec_policy_invalidations == policy);
                remove_all();
                continue;
            }
            assert(rc == -EOPNOTSUPP && handle.invalid && ft_rejects == rejects + 1);
            assert(ft_ipsec_policy_invalidations == policy);
            assert(ft_route_invalidations == routes + 1);
            ft_retire_workfn(NULL);
            assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
        }
    /* The egress IPv6 MTU is a sysctl no notifier reports. A partially
     * offloaded flow is offered again every second, which is when a lowered
     * one has to take out the installed direction that follows it -- also
     * without RTNL. A path narrower than the device follows it too, retired
     * only once the sysctl is under the path. One over a locked route is
     * answered and stays whatever the sysctl says. */
    for (unsigned kind = 0; kind < 5; kind++) {
        /* Unchanged; lowered under the path; TCP into 1492 lowered to the
         * path, then under it; a locked route lowered under it. */
        static const int lowered_to[] = { 0, 1280, 1492, 1280, 1280 };
        bool retired = kind == 1 || kind == 3;

        fixture6(); cls.command = FLOW_CLS_REPLACE;
        if (kind == 2 || kind == 3) { tcp_flow(); cls.nf_mtu = 1492; }
        if (kind == 4) route6.dst.mtu_locked = true;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        assert(ft_find(&binding, cls.cookie)->rule.mtu_follows_dev == (kind != 4));
        u64 mtu = ft_mtu_invalidations, rejects = ft_rejects;
        unsigned trylocks = rtnl_trylocks;
        out.ip6_mtu = lowered_to[kind];
        rtnl_busy = true;
        int rc = ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding);
        rtnl_busy = false;
        assert(rtnl_trylocks == trylocks && ft_count == 1);
        assert(rc == (retired ? -EOPNOTSUPP : 0) && handle.invalid == retired);
        assert(ft_mtu_invalidations == mtu + retired && ft_rejects == rejects + retired);
        if (retired) ft_retire_workfn(NULL); else remove_all();
        assert(!ft_count && !ft_handle_refs);
        out.ip6_mtu = 0;
    }
    /* A generation already retired -- by an event, a latch or Linux itself --
     * is not an installed direction to answer for. The offer goes through
     * admission: with RTNL it is refused and the entry taken out at once, and
     * with RTNL busy it is declined and the retirement already queued takes it
     * out, retiring nothing more. */
    for (unsigned busy = 0; busy < 2; busy++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        ft_handle_invalidate(&handle, &ft_route_invalidations);
        u64 busy_before = ft_busy, admission = ft_admission_invalidations;
        unsigned trylocks = rtnl_trylocks;
        rtnl_busy = busy;
        int rc = ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding);
        rtnl_busy = false;
        assert(rtnl_trylocks == trylocks + 1 && ft_admission_invalidations == admission);
        assert(rc == (busy ? -EAGAIN : -EOPNOTSUPP) && ft_busy == busy_before + busy);
        assert(ft_count == busy);
        ft_retire_workfn(NULL);
        assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }
    /* A latch pending sends the offer the way it always went, through
     * admission, which takes the entry out. */
    unsigned trylocks;
    for (unsigned latch = 0; latch < 4; latch++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        trylocks = rtnl_trylocks;
        ft_observe = latch == 0; ft_stopping = latch == 1;
        ft_invalid = latch == 2; ft_fatal = latch == 3;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        ft_observe = ft_stopping = ft_fatal = false; ft_invalid = 0;
        assert(rtnl_trylocks == trylocks + 1 && !ft_count && !live_hw && !allocated);
    }
    /* An offer from another generation under the same cookie is not the
     * installed direction, and admission refuses it as before. */
    fixture(); cls.command = FLOW_CLS_REPLACE;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    struct nf_flow_offload_handle other = { .refs = 1 };
    struct cdx_ft_entry *current = ft_find(&binding, cls.cookie);
    assert(ft_offer_installed(current, &cls));
    cls.nf_handle = &other;
    assert(!ft_offer_installed(current, &cls));
    trylocks = rtnl_trylocks;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ESTALE);
    assert(rtnl_trylocks == trylocks + 1 && ft_count == 1 && other.refs == 1 && !other.invalid);
    cls.nf_handle = &handle;
    remove_all();
}

/* Either kind of direction from the same connection: one that arrives through
 * a tunnel -- 4in6, or 6in4 when the flow is IPv6 -- or the same flow arriving
 * on the port directly. */
static void arrival_fixture(bool ipv6, bool tunnel)
{
    if (tunnel) {
        if (ipv6) sit_in_fixture(); else ip6tnl_in_fixture();
    } else {
        if (ipv6) fixture6(); else fixture();
    }
    cls.command = FLOW_CLS_REPLACE;
}

/* A direction that arrives through a tunnel is never offered again by its own
 * traffic: its tuple names the port below the tunnel, where software sees only
 * the outer packet. With its sibling in hardware, a refusal that clears by
 * itself therefore retires the generation, where a direction the fast path
 * forwards simply waits for its next offer. */
static void test_tunnel_arrival_retry(void)
{
    for (unsigned ipv6 = 0; ipv6 < 2; ipv6++)
        for (unsigned tunnel = 0; tunnel < 2; tunnel++) {
            /* RTNL lost on the second direction. */
            arrival_fixture(ipv6, tunnel);
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            cls.cookie++; pk.src++;
            u64 invalidations = ft_admission_invalidations, busy = ft_busy;
            rtnl_busy = true;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EAGAIN);
            rtnl_busy = false;
            assert(ft_busy == busy + 1 && ft_count == 1);
            assert(handle.invalid == !!tunnel &&
                   ft_admission_invalidations == invalidations + tunnel);
            ft_retire_workfn(NULL);
            remove_all();

            /* A hardware key the generation Linux tore down still holds,
             * its removal not yet run: the teardown invalidated it (patch
             * 142), so the key goes to the offer at once, the old direction
             * unlinked and proven out before the new one goes in, and nothing
             * is retired or refused. */
            struct nf_flow_offload_handle old = { .refs = 1 };
            arrival_fixture(ipv6, tunnel);
            cls.nf_handle = &old; cls.cookie = 900;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            cls.nf_handle = &handle; cls.cookie = 901; pk.src++;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            cls.cookie = 902; pk.src--;
            assert(nf_flow_offload_handle_invalidate(&old));
            invalidations = ft_admission_invalidations;
            u64 rejected = ft_rejects;
            unsigned settled = settles;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            assert(!handle.invalid && ft_admission_invalidations == invalidations);
            assert(ft_rejects == rejected && settles == settled + 1 && !owed);
            assert(ft_count == 2 && !ft_find(&binding, 900) && old.refs == 1);
            assert(ft_owner_is_handle(ft_find(&binding, 902)->owner, &handle));
            remove_all();

            /* Nor does a full table refuse it: the slot that key held is the
             * one the offer takes. */
            old = (struct nf_flow_offload_handle){ .refs = 1 };
            arrival_fixture(ipv6, tunnel);
            cls.nf_handle = &old; cls.cookie = 900;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            assert(nf_flow_offload_handle_invalidate(&old));
            cls.nf_handle = &handle; cls.cookie = 902;
            unsigned held = ft_count;
            ft_count = CDX_FT_MAX_ENTRIES;
            assert(ft_replace(&binding, &cls) == 0);
            assert(ft_count == CDX_FT_MAX_ENTRIES && old.refs == 1 && !ft_find(&binding, 900));
            ft_count = held;
            remove_all();

            /* A key a generation still valid holds keeps it: one key, one
             * entry. Linux has not torn that generation down -- another
             * connection's on the tuple, say, whose conntrack the GC has yet
             * to find dying -- and it goes within a GC pass. */
            old = (struct nf_flow_offload_handle){ .refs = 1 };
            arrival_fixture(ipv6, tunnel);
            cls.nf_handle = &old; cls.cookie = 900;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            cls.nf_handle = &handle; cls.cookie = 901; pk.src++;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            cls.cookie = 902; pk.src--;
            invalidations = ft_admission_invalidations;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EEXIST);
            assert(handle.invalid == !!tunnel && !old.invalid &&
                   ft_admission_invalidations == invalidations + tunnel);
            ft_retire_workfn(NULL);
            assert(ft_count == 2 - tunnel);
            remove_all();
            assert(old.refs == 1);

            /* A full table keeps the direction that holds a slot. */
            arrival_fixture(ipv6, tunnel);
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            cls.cookie++; pk.src++;
            unsigned count = ft_count, attempts = rtnl_trylocks;
            u64 rejects = ft_rejects;
            busy = ft_busy;
            ft_count = CDX_FT_MAX_ENTRIES;
            rtnl_busy = !tunnel;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -ENOSPC);
            rtnl_busy = false;
            ft_count = count;
            assert(!handle.invalid && ft_count == 1);
            /* Refused before RTNL where software keeps offering it, since
             * it would be refused again every second until a slot frees;
             * where nothing offers it again, admission decides. */
            assert(rtnl_trylocks == attempts + tunnel && ft_busy == busy);
            assert(ft_rejects == rejects + 1);
            remove_all();

            /* And so does a neighbour this adapter cannot use, which Linux
             * never offers unresolved: what reaches here raced the offer, or
             * is a state that would be refused again after readmission. */
            arrival_fixture(ipv6, tunnel);
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
            cls.cookie++; pk.src++;
            neighbour.ha[5]++;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
            neighbour.ha[5]--;
            assert(!handle.invalid && ft_count == 1);
            remove_all();
        }
    /* A tunnel's egress whose outer next hop has moved since the walk
     * recorded it would be refused on every later offer of the generation,
     * so the first retires it and the next generation walks the path afresh.
     * One still resolving waits for the next offer instead. */
    for (unsigned moved = 0; moved < 2; moved++) {
        sit_out_fixture(); cls.command = FLOW_CLS_REPLACE;
        if (moved)
            gateway.ha[5]++;
        else
            gateway.nud_state = NUD_INCOMPLETE;
        u64 macs = ft_mac_invalidations;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) ==
               (moved ? -ESTALE : -EOPNOTSUPP));
        assert(handle.invalid == !!moved && ft_mac_invalidations == macs + moved);
        assert(!ft_count);
    }
}

/* A tunnel's outer packets are the router's own in software, and cross its
 * output and postrouting hooks, which the insert sends them past (A472).
 * Admission asks of the tunnel, refusing and counting what a rule there
 * could act on; an installed direction is retired on the next offer or
 * counter pass once one could. A direction that inserts no tunnel is never
 * refused for it. */
static void test_tunnel_outer_hooks(void)
{
    struct cdx_ft_rule decoded;
    u64 refused, retired;

    sit_out_fixture();
    tunnel_outer_clear = false;
    refused = ft_outer_refused;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_outer_refused == refused + 1 && !tunnel_outer_installed);
    assert(last_tunnel_outer.present && last_tunnel_outer.ifindex == sit.ifindex &&
           last_tunnel_outer.lower_ifindex == out.ifindex &&
           last_tunnel_outer.family == AF_INET && last_tunnel_outer.proto == IPPROTO_IPV6);
    ip6tnl_out_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_outer_refused == refused + 2 && last_tunnel_outer.family == AF_INET6 &&
           last_tunnel_outer.proto == IPPROTO_IPIP);
    /* A strip, and a direction with no tunnel at all: nothing inserted. */
    sit_in_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !last_tunnel_outer.present);
    fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !last_tunnel_outer.present);
    assert(ft_outer_refused == refused + 2);
    tunnel_outer_clear = true;
    sit_out_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);

    /* Installed, and then a rule comes to act on the outer packets: the
     * offer that finds it in hardware retires the generation, counted, and
     * so does the counter pass. */
    for (unsigned pass = 0; pass < 2; pass++) {
        sit_out_fixture(); cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        retired = ft_outer_invalidations;
        tunnel_outer_clear = false;
        if (pass) {
            cdx_ft_begin();
            ft_stats_report(ft_find(&binding, cls.cookie));
            cdx_ft_end();
        } else {
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        }
        assert(handle.invalid && ft_outer_invalidations == retired + 1);
        assert(tunnel_outer_installed);
        tunnel_outer_clear = true;
        ft_retire_workfn(NULL);
        assert(!ft_count);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }

    /* The outer entry is conntrack's, and the hardware's packets never reach
     * it: a counter pass, or Netfilter's own request, that finds a
     * direction's packets pushes it out, as they would have. One that finds
     * none leaves it to run down; a direction with no tunnel has none. */
    for (unsigned pass = 0; pass < 2; pass++) {
        struct cdx_ft_entry *entry;

        sit_out_fixture(); cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        entry = ft_find(&binding, cls.cookie);
        for (unsigned packets = 0; packets < 2; packets++) {
            unsigned uses = tunnel_outer_uses;

            entry->hw->stats.packets += packets;
            entry->hw->stats.bytes += packets * 100;
            cdx_ft_begin();
            if (pass) {
                ft_stats_report(entry);
            } else {
                cls.command = FLOW_CLS_STATS;
                assert(ft_stats(entry, &cls) == 0);
                cls.command = FLOW_CLS_REPLACE;
            }
            cdx_ft_end();
            assert(tunnel_outer_uses == uses + packets);
        }
        assert(last_tunnel_used.present && last_tunnel_used.ifindex == sit.ifindex &&
               last_tunnel_used.lower_ifindex == out.ifindex &&
               last_tunnel_used.proto == IPPROTO_IPV6);
        cls.command = FLOW_CLS_DESTROY;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && !ft_count);
        cls.command = FLOW_CLS_REPLACE;
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }

    /* The strip's packets are the same entry's, the other way: a one-way
     * download over the tunnel, its insert direction idle, keeps the entry
     * too, or the idle insert's recheck would find it gone ten minutes on
     * and retire the flow, strip and all. */
    for (unsigned pass = 0; pass < 2; pass++) {
        struct cdx_ft_entry *entry;

        sit_in_fixture(); cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        entry = ft_find(&binding, cls.cookie);
        assert(entry->rule.in_tunnel.present && !entry->rule.out_tunnel.present);
        for (unsigned packets = 0; packets < 2; packets++) {
            unsigned uses = tunnel_outer_uses;

            entry->hw->stats.packets += packets;
            entry->hw->stats.bytes += packets * 100;
            cdx_ft_begin();
            if (pass) {
                ft_stats_report(entry);
            } else {
                cls.command = FLOW_CLS_STATS;
                assert(ft_stats(entry, &cls) == 0);
                cls.command = FLOW_CLS_REPLACE;
            }
            cdx_ft_end();
            assert(tunnel_outer_uses == uses + packets);
        }
        assert(last_tunnel_used.present && last_tunnel_used.ifindex == in_sit.ifindex &&
               last_tunnel_used.lower_ifindex == in.ifindex &&
               last_tunnel_used.proto == IPPROTO_IPV6);
        cls.command = FLOW_CLS_DESTROY;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && !ft_count);
        cls.command = FLOW_CLS_REPLACE;
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }
}

/* The strip's outer packets are the remote's to the router, and in software
 * cross its prerouting and input hooks on their way to the tunnel; the
 * hardware forwards what they carry past both (A498). Admission asks of the
 * tunnel a direction strips, refusing and counting what a rule there could
 * act on; an installed one is retired on the next offer or counter pass once
 * one could. The insert of that tunnel goes the same way, its sibling strip
 * being one nothing else offers again; a direction with no tunnel is never
 * refused for it. */
static void test_tunnel_received_hooks(void)
{
    struct cdx_ft_rule decoded;
    u64 refused, retired;

    for (unsigned family = 0; family < 2; family++) {
        if (family) ip6tnl_in_fixture(); else sit_in_fixture();
        tunnel_received_clear = false;
        refused = ft_outer_refused;
        tunnel_received_asks = 0;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_outer_refused == refused + 1 && tunnel_received_asks == 1 &&
               !tunnel_received_installed);
        assert(last_tunnel_received.present &&
               last_tunnel_received.ifindex == (family ? in_ip6tnl.ifindex : in_sit.ifindex) &&
               last_tunnel_received.lower_ifindex == in.ifindex &&
               last_tunnel_received.family == (family ? AF_INET6 : AF_INET) &&
               last_tunnel_received.proto == (family ? IPPROTO_IPIP : IPPROTO_IPV6));
        tunnel_received_clear = true;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    }
    /* A direction with no tunnel at all: nothing stripped, nothing asked. */
    tunnel_received_clear = false;
    refused = ft_outer_refused;
    fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !last_tunnel_received.present);
    assert(ft_outer_refused == refused);
    /* An insert is refused while its tunnel's strip is held -- its sibling
     * direction's, which nothing but the insert's software traffic offers
     * again: admitted alone, it would leave the download in software for
     * the connection's life. Asked of the very tunnel it inserts. */
    for (unsigned family = 0; family < 2; family++) {
        if (family) ip6tnl_out_fixture(); else sit_out_fixture();
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_outer_refused == refused + family + 1 && !tunnel_received_installed);
        assert(last_tunnel_received.present &&
               last_tunnel_received.ifindex == (family ? ip6tnl.ifindex : sit.ifindex) &&
               last_tunnel_received.lower_ifindex == out.ifindex &&
               last_tunnel_received.proto == (family ? IPPROTO_IPIP : IPPROTO_IPV6));
    }
    tunnel_received_clear = true;
    sit_out_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);

    /* Installed, and then a rule comes to act on the outer packets: the
     * offer that finds it in hardware retires the generation, counted, and
     * so does the counter pass. */
    for (unsigned pass = 0; pass < 2; pass++) {
        sit_in_fixture(); cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        retired = ft_outer_invalidations;
        tunnel_received_clear = false;
        if (pass) {
            cdx_ft_begin();
            ft_stats_report(ft_find(&binding, cls.cookie));
            cdx_ft_end();
        } else {
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        }
        assert(handle.invalid && ft_outer_invalidations == retired + 1);
        assert(tunnel_received_installed && last_tunnel_received.ifindex == in_sit.ifindex);
        tunnel_received_clear = true;
        ft_retire_workfn(NULL);
        assert(!ft_count);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }

    /* So is an installed insert, whose strip -- admitted in the same offer
     * just before the rule, or after it -- the rule now holds: retired by the
     * next offer or counter pass, so the flow is offered again, whole, once
     * the rule goes. */
    for (unsigned pass = 0; pass < 2; pass++) {
        sit_out_fixture(); cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        retired = ft_outer_invalidations;
        tunnel_received_clear = false;
        if (pass) {
            cdx_ft_begin();
            ft_stats_report(ft_find(&binding, cls.cookie));
            cdx_ft_end();
        } else {
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        }
        assert(handle.invalid && ft_outer_invalidations == retired + 1);
        assert(tunnel_received_installed && last_tunnel_received.ifindex == sit.ifindex &&
               last_tunnel_received.lower_ifindex == out.ifindex);
        tunnel_received_clear = true;
        ft_retire_workfn(NULL);
        assert(!ft_count);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }
}

/* A VRF in init_net, no tunnel's lower device enslaved to it. A lower device
 * enslaved to one has Linux run the outer packets past the master's
 * prerouting and input, or output and postrouting; and with the tunnel's
 * local address in a VRF a route leaked into, they are forwarded to the
 * master -- forward chain, forward policy, postrouting, then prerouting and
 * input with the master -- before the tunnel takes them. The hardware's
 * insert and strip skip all of it. So while one stands every direction
 * through a tunnel, 6o4 or 4o6, strip or insert, is held: refused at
 * admission and retired when a VRF registers, by the retirement worker's
 * next walk, or by the next offer or counter pass; a direction with no
 * tunnel is not. With the last VRF gone they are admitted again; with
 * none, nothing is held. */
static void test_tunnel_vrf(void)
{
    static void (*const tunnels[])(void) = {
        ip6tnl_in_fixture, ip6tnl_out_fixture, sit_in_fixture, sit_out_fixture,
    };
    struct net_device vrf = { .ifindex = 40, .mtu = 65575 };
    struct cdx_ft_rule decoded;
    u64 links;

    for (unsigned t = 0; t < 4; t++) {
        tunnels[t]();
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    }
    for (int vrfs = 1; vrfs >= 0; vrfs--) {
        l3mdev_masters = vrfs + 1;
        for (unsigned t = 0; t < 4; t++) {
            tunnels[t]();
            assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        }
        fixture();
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    }
    l3mdev_masters = 0;
    for (unsigned t = 0; t < 4; t++) {
        tunnels[t]();
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    }

    /* Installed, then a VRF comes: its registration has the worker's walk
     * retire the direction; or one past that walk is retired by its next
     * offer, or by the counter pass. */
    for (unsigned pass = 0; pass < 3; pass++) {
        for (unsigned t = 0; t < 4; t++) {
            tunnels[t]();
            cls.command = FLOW_CLS_REPLACE;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
            links = ft_link_invalidations;
            l3mdev_masters = 1;
            if (pass == 0) {
                l3mdev_master = &vrf;
                device_event(&vrf, NETDEV_REGISTER, false);
                l3mdev_master = NULL;
                assert(!handle.invalid);
            } else if (pass == 1) {
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
                assert(handle.invalid && ft_link_invalidations == links + 1);
            } else {
                cdx_ft_begin();
                ft_stats_report(ft_find(&binding, cls.cookie));
                cdx_ft_end();
                assert(handle.invalid && ft_link_invalidations == links + 1);
            }
            ft_retire_workfn(NULL);
            assert(handle.invalid && ft_link_invalidations == links + 1 && !ft_count);
            drop_dev_records();
            assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
            l3mdev_masters = 0;
        }
    }

    /* A direction with no tunnel stays installed through a VRF's
     * registration, and through its offers and counter passes. */
    {
        fixture();
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        links = ft_link_invalidations;
        l3mdev_masters = 1;
        l3mdev_master = &vrf;
        device_event(&vrf, NETDEV_REGISTER, false);
        l3mdev_master = NULL;
        ft_retire_workfn(NULL);
        assert(!handle.invalid && ft_count == 1 && ft_link_invalidations == links);
        cdx_ft_begin();
        ft_stats_report(ft_find(&binding, cls.cookie));
        cdx_ft_end();
        assert(!handle.invalid && ft_count == 1);
        l3mdev_masters = 0;
        ft_handle_invalidate(&handle, &ft_link_invalidations);
        ft_retire_workfn(NULL);
        assert(!ft_count);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }
}

/* An upper device's receive handler on a device a tunnel's outer packets
 * cross on their way in: an ipvlan or a macvlan on the port, on a VLAN device
 * below the tunnel or on a bridge below it. Linux offers every frame a device
 * receives to that handler before IP sees it, and the handler may hand the
 * outer packet on as another device's -- an ipvlan slave's that holds the
 * tunnel's local address, a macvlan's whose MAC ARP gave out for it -- which
 * the hardware's strip skips. So both directions of the tunnel are held while
 * one stands: refused at admission, and an installed one retired by its next
 * offer or the counter pass (the upper's linking retires it as any upper
 * change does). A port's handler that is the bridge's the path crosses is the
 * walk's own and holds nothing; nor does a handler on the side of a direction
 * that carries no tunnel. */
static void test_tunnel_rx_handler(void)
{
    static void (*const tunnels[])(void) = {
        ip6tnl_in_fixture, ip6tnl_out_fixture, sit_in_fixture, sit_out_fixture,
    };
    static int ipvlan, bridge_port;
    const u16 push_one[] = { 100 };
    struct cdx_ft_rule decoded;
    u64 links;

    for (unsigned t = 0; t < 4; t++) {
        /* The device below each tunnel is the port its side arrives on. */
        struct net_device *below = t & 1 ? &out : &in, *other = t & 1 ? &in : &out;
        u64 refused = ft_rx_handler_refused;

        tunnels[t]();
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        /* Refused, and counted as such: the log says nothing of it. */
        below->rx_handler = &ipvlan;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_rx_handler_refused == refused + 1);
        below->rx_handler = NULL;
        other->rx_handler = &ipvlan;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(ft_rx_handler_refused == refused + 1);
        other->rx_handler = NULL;
    }

    /* Below the tunnel, a VLAN device: its handler holds. The port's under
     * it does not: the 802.1Q device takes its tagged frames
     * (vlan_do_receive()) before the port's handler is asked. */
    ip6tnl_out_fixture();
    egress_tunnel.lower_ifindex = out_tag.ifindex;
    outer_neighbour(&out_tag, AF_INET6);
    encap_actions(0, push_one, ARRAY_SIZE(push_one));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.out_vlans == 1);
    out_tag.rx_handler = &ipvlan;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    out_tag.rx_handler = NULL;
    out.rx_handler = &ipvlan;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    out.rx_handler = NULL;

    /* Below the tunnel, a bridge: its port's handler is the bridge's own,
     * which the walk crossed, and holds nothing; one on the bridge -- a
     * macvlan on it -- holds. */
    bridge_fixture();
    tcp_flow();
    tunnel_devices();
    route.dst.dev = &ip6tnl;
    cls.nf_mtu = ip6tnl.mtu;
    tnl6_hop(&egress_tunnel, br.ifindex);
    tunnel_ethernet_dest(&ip6tnl);
    outer_neighbour(&br, AF_INET6);
    out.rx_handler = &bridge_port;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.out_bridge == &br);
    br.rx_handler = &ipvlan;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    br.rx_handler = NULL;
    out.rx_handler = NULL;

    /* Installed, then the handler comes: retired by the direction's next
     * offer, or by the counter pass. */
    for (unsigned pass = 0; pass < 2; pass++) {
        for (unsigned t = 0; t < 4; t++) {
            struct net_device *below = t & 1 ? &out : &in;

            tunnels[t]();
            cls.command = FLOW_CLS_REPLACE;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
            links = ft_link_invalidations;
            below->rx_handler = &ipvlan;
            if (pass == 0) {
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
            } else {
                cdx_ft_begin();
                ft_stats_report(ft_find(&binding, cls.cookie));
                cdx_ft_end();
            }
            assert(handle.invalid && ft_link_invalidations == links + 1);
            ft_retire_workfn(NULL);
            assert(!ft_count);
            drop_dev_records();
            assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
            below->rx_handler = NULL;
        }
    }
}

/* Devices a direction crosses without the rule naming them: held while it is
 * installed, and retiring it on a change exactly as a named device does. */
static void test_crossed_devices(void)
{
    /* QinQ egress: eth3.100 lies between the logical eth3.100.300 and the
     * port. */
    const unsigned long events[] = { NETDEV_CHANGEMTU, NETDEV_CHANGEADDR,
                                     NETDEV_UNREGISTER, NETDEV_CHANGEUPPER };
    for (unsigned event = 0; event < ARRAY_SIZE(events); event++) {
        vlan_fixture(); cls.command = FLOW_CLS_REPLACE;
        route.dst.dev = &out_qinq;
        neighbour.dev = &out_qinq;
        encap_actions(0, (const u16[]){ 100, 300 }, 2);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
        assert(e->ncrossed == 1 && e->crossed[0] == &out_tag);
        assert(out_tag.refs == 1 && out_qinq.refs == 1 && !in_tag.refs);
        assert(ft_device_role(&out_tag) == FT_DEV_CROSSED);
        assert(ft_device_role(&out_qinq) == FT_DEV_NAMED);
        assert(ft_device_role(&out) == FT_DEV_PORT && ft_device_role(&in) == FT_DEV_PORT);
        assert(ft_device_role(&in_tag) == FT_DEV_UNUSED);
        u64 *counter = event == 0 ? &ft_mtu_invalidations :
                       event == 1 ? &ft_mac_invalidations : &ft_link_invalidations;
        u64 before = *counter;
        /* Its unregistration, and an upper it gains or loses, retire the
         * flows through it and leave every binding and every other flow
         * up. */
        device_event(&out_tag, events[event], false);
        assert(handle.invalid && *counter == before + 1);
        ft_retire_workfn(NULL);
        assert(!ft_count && !out_tag.refs && !out_qinq.refs);
        drop_dev_records();
    }
    /* The ingress side, crossed the same way: 4in6 arriving over a PPPoE
     * session, where the ppp device under the tunnel is crossed, and over a
     * VLAN device, where the tag's device is. */
    for (unsigned under = 0; under < 2; under++) {
        struct net_device *crossed = under ? &in_tag : &in_ppp;

        ip6tnl_in_fixture(); cls.command = FLOW_CLS_REPLACE;
        ingress_tunnel.lower_ifindex = crossed->ifindex;
        if (under) {
            encap_actions(1, NULL, 0);
            encap_keys((const u16[]){ 200 }, 1);
        } else {
            memset(ingress_tunnel.h_dest, 0, ETH_ALEN);
            ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                        .id = SESSION_ID + 1 };
            memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
        }
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
        assert(e->ncrossed == 1 && e->crossed[0] == crossed);
        assert(crossed->refs == 1 && in_ip6tnl.refs == 1);
        assert(ft_device_role(crossed) == FT_DEV_CROSSED);
        assert(ft_device_role(&in_ip6tnl) == FT_DEV_NAMED);
        u64 links = ft_link_invalidations;
        device_event(crossed, NETDEV_UNREGISTER, false);
        assert(handle.invalid && ft_link_invalidations == links + 1);
        ft_retire_workfn(NULL);
        assert(!ft_count && !crossed->refs && !in_ip6tnl.refs);
        drop_dev_records();
    }
    /* And two tags on ingress with nothing above them, where the device of
     * the outer tag is crossed by the tag walk alone: the frame arrives on
     * `out` as eth3.100.300 and leaves by `in`. */
    struct cdx_ft_binding qinq_binding = { .dev = &out,
                                           .entries = LIST_HEAD_INIT(qinq_binding.entries) };
    vlan_fixture(); cls.command = FLOW_CLS_REPLACE;
    reverse_route.dst.dev = &out_qinq;
    cls.nf_ingress_ifindex = mk.ingress_ifindex = out.ifindex;
    source_mac(&in);
    rule.action.entries[4].dev = &in;
    route.dst.dev = &in;
    neighbour.dev = &in;
    encap_actions(2, NULL, 0);
    encap_keys((const u16[]){ 100, 300 }, 2);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &qinq_binding) == 0);
    struct cdx_ft_entry *qinq = ft_find(&qinq_binding, cls.cookie);
    assert(qinq && qinq->ncrossed == 1 && qinq->crossed[0] == &out_tag);
    assert(out_tag.refs == 1 && out_qinq.refs == 1);
    assert(ft_device_role(&out_tag) == FT_DEV_CROSSED);
    u64 crossings = ft_link_invalidations;
    device_event(&out_tag, NETDEV_UNREGISTER, false);
    assert(handle.invalid && ft_link_invalidations == crossings + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count && !out_tag.refs && !out_qinq.refs && !in.refs);
    drop_dev_records();
    /* A session over a VLAN device: the device the session runs over is the
     * tag's, and a carrier loss there reaches the flow. */
    pppoe_out_fixture(); cls.command = FLOW_CLS_REPLACE;
    egress_session.lower_ifindex = out_tag.ifindex;
    encap_actions(0, (const u16[]){ 100 }, 1);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
    assert(e->ncrossed == 1 && e->crossed[0] == &out_tag && out_tag.refs == 1 && ppp.refs == 1);
    u64 links = ft_link_invalidations;
    out_tag.carrier_lost = true;
    device_event(&out_tag, NETDEV_CHANGE, false);
    out_tag.carrier_lost = false;
    assert(handle.invalid && ft_link_invalidations == links + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count && !out_tag.refs && !ppp.refs);
    drop_dev_records();
    /* A tunnel over a session: the ppp device is what the tunnel runs over,
     * and a session dropping under it retires the flow selectively. */
    ip6tnl_out_fixture(); cls.command = FLOW_CLS_REPLACE;
    egress_tunnel.lower_ifindex = ppp.ifindex;
    memset(egress_tunnel.h_dest, 0, ETH_ALEN);
    egress_session = (struct nf_flow_session){ .lower_ifindex = out.ifindex,
                                               .id = SESSION_ID };
    memcpy(egress_session.h_dest, AC_MAC, ETH_ALEN);
    tunnel_ethernet_dest(&ip6tnl);
    session_push(SESSION_ID);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    e = ft_find(&binding, cls.cookie);
    assert(e->ncrossed == 1 && e->crossed[0] == &ppp && ppp.refs == 1 && ip6tnl.refs == 1);
    links = ft_link_invalidations;
    device_event(&ppp, NETDEV_UNREGISTER, false);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count && !ppp.refs && !ip6tnl.refs);
    drop_dev_records();
    /* A device one flow crosses and another names is named: eth3.100 under
     * one flow's eth3.100.300 and another's own logical device. An upper
     * change on it retires both flows and sweeps it, and the port at the
     * bottom of it, where the forward-path walk ends; its unregistration
     * retires them too and sweeps nothing. Neither stops admission. */
    vlan_fixture(); cls.command = FLOW_CLS_REPLACE;
    route.dst.dev = &out_qinq;
    neighbour.dev = &out_qinq;
    encap_actions(0, (const u16[]){ 100, 300 }, 2);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    cls.cookie++; pk.src++;
    route.dst.dev = &out_tag;
    neighbour.dev = &out_tag;
    rule.action.entries[5] = rule.action.entries[6];
    rule.action.num_entries = 6;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 2);
    assert(out_tag.refs == 2 && ft_device_role(&out_tag) == FT_DEV_NAMED);
    links = ft_link_invalidations;
    upper_event(&out_tag, 2);
    assert(swept[1] == &out && handle.invalid && ft_link_invalidations == links + 1);
    assert(out_tag.refs == 2);
    handle.invalid = false;
    links = ft_link_invalidations;
    device_event(&out_tag, NETDEV_UNREGISTER, false);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count && !out_tag.refs && !out_qinq.refs);
    drop_dev_records();
    /* Every device a flow names without it being a port leaves the same way:
     * a VLAN device, a bridge, a ppp device and a tunnel device, each its
     * flow's own logical device. An UNREGISTER that still finds the port a
     * direction's port -- which the kernel's close before it rules out
     * (test_removal_order) -- falls to the backstop and stops everything. */
    for (unsigned kind = 0; kind < 5; kind++) {
        struct net_device *named;

        switch (kind) {
        case 0: egress_tag_fixture(); named = &out_tag; break;
        case 1: bridge_fixture(); reverse_route.dst.dev = &in_br; named = &in_br; break;
        case 2: pppoe_out_fixture(); named = &ppp; break;
        case 3: ip6tnl_out_fixture(); named = &ip6tnl; break;
        default: vlan_fixture(); named = &out; break;
        }
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        bool port = kind == 4;
        assert(ft_device_role(named) == (port ? FT_DEV_PORT : FT_DEV_NAMED));
        links = ft_link_invalidations;
        device_event(named, NETDEV_UNREGISTER, port);
        assert(handle.invalid == !port && ft_link_invalidations == links + !port);
        if (port) {
            ft_invalid = 0;
            remove_all();
        } else {
            ft_retire_workfn(NULL);
            assert(!ft_count && !named->refs);
            drop_dev_records();
        }
    }
    /* An installation that fails gives back what it took. */
    for (unsigned stage = 1; stage <= 3; stage++) {
        vlan_fixture();
        route.dst.dev = &out_qinq;
        neighbour.dev = &out_qinq;
        encap_actions(0, (const u16[]){ 100, 300 }, 2);
        ft_fail_stage = stage;
        cdx_ft_begin();
        assert(ft_replace(&binding, &cls) < 0);
        cdx_ft_end();
        assert(!ft_fail_stage && !ft_count && !out_tag.refs && !out_qinq.refs);
        drop_dev_records();
    }
}

/* What a case says one device runs in software, the rest saying nothing. */
static void tc_only(const struct net_device *dev, int ifindex, u8 soft)
{
    tc_unknown = false;
    tc_sample[0].dev = dev;
    tc_sample[0].ifindex = ifindex;
    tc_sample[0].soft = soft;
    tc_samples = 1;
}

/* One UDP direction per way of crossing the ingress port: as itself, as the
 * outer packet of a 6in4 tunnel, and as the ESP an SA then decrypts. */
enum tc_arrival { TC_PLAIN, TC_TUNNELLED, TC_DECRYPTED, TC_ARRIVALS };
static void tc_arrival(enum tc_arrival kind)
{
    if (kind == TC_TUNNELLED) {
        sit_in_fixture();
        return;
    }
    fixture();
    if (kind == TC_DECRYPTED) {
        xfrm_policies = true;
        ipsec_in_sa = 8;
    }
}

/* tc running in software on a device Linux's own path for a direction
 * crosses keeps the direction out of hardware, as the sample says
 * (ask_flowtable_tc.c): the way out by every device the walk took, the way in
 * by the port alone while the software fast path carries the direction and by
 * every device below the logical one when it does not, with the police the
 * hardware applies to a direction of its protocol aside -- before RTNL for
 * the devices the offer names, after the walk for all of them, and again for
 * an installed one. */
static void test_software_tc(void)
{
    const u8 every_rx = FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP;
    struct cdx_ft_rule decoded;
    u64 refused, rejects, retired, admission;
    unsigned trylocks;

    /* Nothing sampled yet, the binding a moment old: busy, as a lost RTNL
     * trylock is -- the generation retired where software will not offer the
     * direction again, so native GC brings it back -- and no RTNL taken. */
    for (unsigned policies = 0; policies < 2; policies++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        xfrm_policies = policies;
        tc_unknown = true;
        u64 busy = ft_busy;
        admission = ft_admission_invalidations; trylocks = rtnl_trylocks;
        assert(!ft_tc_offer_refused(&cls, binding.dev));
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EAGAIN);
        assert(ft_busy == busy + 1 && rtnl_trylocks == trylocks && !ft_count);
        assert(handle.invalid == !!policies &&
               ft_admission_invalidations == admission + !!policies);
        xfrm_policies = false;
    }
    /* A device the flow does not cross says nothing about it. */
    fixture();
    tc_only(&decoy, decoy.ifindex, FT_TC_TX | every_rx);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);

    /* cake at the egress port's root: refused before RTNL, counted, as a
     * reject and never busy, retiring nothing. */
    tc_only(&out, out.ifindex, FT_TC_TX);
    cls.command = FLOW_CLS_REPLACE;
    refused = ft_tc_refused; rejects = ft_rejects; trylocks = rtnl_trylocks;
    u64 busy = ft_busy;
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 1 && ft_rejects == rejects + 1 && ft_busy == busy);
    assert(rtnl_trylocks == trylocks && !ft_count && !handle.invalid);
    /* And by the walk alike. */
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 2);
    /* What the egress port receives, and what the ingress port sends, are
     * no part of this direction: the other one's. */
    tc_only(&out, out.ifindex, every_rx);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    tc_only(&in, in.ifindex, FT_TC_TX);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);

    /* A filter on the ingress port, which no police exception covers for a
     * UDP direction: refused. One whose only filters are police the
     * hardware applies to TCP and UDP: carried. One the hardware applies to
     * ESP alone, as the port's limiter is not here, refuses UDP. */
    tc_only(&in, in.ifindex, every_rx);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    tc_only(&in, in.ifindex, FT_TC_RX | FT_TC_RX_ESP);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    tc_only(&in, in.ifindex, FT_TC_RX | FT_TC_RX_L4);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* A protocol the offer cannot name exactly is judged with every filter
     * counted, before RTNL. */
    bm.ip_proto = 0;
    tc_only(&in, in.ifindex, FT_TC_RX);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    bm.ip_proto = 0xff;

    /* The logical devices the destinations name: a tag's on the way out,
     * by what it sends, which software sends through. */
    egress_tag_fixture();
    tc_only(&out_tag, out_tag.ifindex, FT_TC_TX);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* On the way in the fast path takes the frame at the port, before the
     * tag's device receives it: a filter there runs on none of the
     * direction's frames in software either, and keeps nothing out. */
    ingress_tag_fixture();
    tc_only(&in_tag, in_tag.ifindex, every_rx);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    /* While a policy is configured software takes every packet up the
     * stack, through the tag's device: then it does, by the walk (an SA it
     * finds is what admits such a direction at all) and, read afresh, by
     * the recheck of one already installed. */
    ingress_tag_fixture(); xfrm_policies = true; ipsec_sa = 7;
    refused = ft_tc_refused;
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 1);
    tc_samples = 0;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    tc_only(&in_tag, in_tag.ifindex, every_rx);
    assert(ft_rule_tc_soft(&decoded));
    xfrm_policies = false; ipsec_sa = 0;
    assert(!ft_rule_tc_soft(&decoded));
    /* A tunnel's arrivals never meet the fast path: the tunnel's own device
     * and the port's count, through the slow path's whole stack. */
    sit_in_fixture();
    tc_only(&in_sit, in_sit.ifindex, every_rx);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    sit_in_fixture();
    tc_only(NULL, in.ifindex, every_rx);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    /* A session on the way in: the fast path reads it off the frame at the
     * port, and the ppp device's ingress -- SQM's ifb on pppoe-wan -- is
     * never crossed. */
    pppoe_in_fixture();
    tc_only(&in_ppp, in_ppp.ifindex, every_rx);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    tc_only(&in, in.ifindex, every_rx);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* A device only the walk finds: the inner tag's under a QinQ egress,
     * named by index. Not before RTNL; by the walk. */
    vlan_fixture();
    {
        const u16 push_qinq[] = { 100, 300 };

        route.dst.dev = &out_qinq;
        neighbour.dev = &out_qinq;
        encap_actions(0, push_qinq, ARRAY_SIZE(push_qinq));
    }
    tc_only(NULL, out_tag.ifindex, FT_TC_TX);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    refused = ft_tc_refused;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 1);
    /* A session's lower device, by index, before RTNL and after. */
    pppoe_out_fixture();
    tc_only(NULL, out.ifindex, FT_TC_TX);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    tc_only(&ppp, ppp.ifindex, FT_TC_TX);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);

    /* Installed, and then tc runs on its path: the offer that finds it in
     * hardware retires the generation without RTNL, counted as a tc
     * invalidation, and so does the counter pass. */
    for (unsigned pass = 0; pass < 2; pass++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        tc_samples = 0;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        retired = ft_tc_invalidations; trylocks = rtnl_trylocks;
        tc_only(&out, out.ifindex, FT_TC_TX);
        if (pass) {
            cdx_ft_begin();
            ft_stats_report(ft_find(&binding, cls.cookie));
            cdx_ft_end();
        } else {
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        }
        assert(handle.invalid && ft_tc_invalidations == retired + 1 && rtnl_trylocks == trylocks);
        ft_retire_workfn(NULL);
        assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }
    tc_samples = 0;
    tc_unknown = false;
}

/* The police the hardware applies are judged by what crosses the port's
 * ingress, which is not always the direction's own packet: a tunnel's arrives
 * as the outer packet and an SA's as ESP. tc in software meters that packet;
 * the hardware binds a flower profile to the inner tuple and its rate limiter
 * meets TCP, UDP and ESP frames alone. Whatever the sample says, admission and
 * the recheck of the direction it admitted answer alike. */
static void test_software_tc_arrival(void)
{
    static const u8 samples[] = {
        0, FT_TC_RX, FT_TC_RX | FT_TC_RX_ESP, FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP,
    };
    struct cdx_ft_rule decoded, installed;
    u64 refused;

    /* Through a tunnel the port's ingress sees IPv6 in IPv4, which neither
     * a flower profile bound to the inner tuple nor the port's rate limiter
     * meters in hardware: a police filter on the port counts as any filter
     * does, before RTNL and after the walk. */
    tc_arrival(TC_TUNNELLED);
    tc_only(&in, in.ifindex, FT_TC_RX | FT_TC_RX_ESP);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    tc_arrival(TC_TUNNELLED);
    tc_only(&in, in.ifindex, FT_TC_RX);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* An SA's direction arrives as ESP, which the rate limiter meters in
     * hardware: the matchall alone admits it. A flower police filter, which
     * tc runs on the inner packet decapsulation hands back to the port and
     * the hardware binds to no ESP direction, keeps it out -- by the walk,
     * which finds the SA. Before
     * RTNL the offer cannot tell, and judges it as a plain direction, a
     * narrower question. */
    tc_arrival(TC_DECRYPTED);
    tc_only(&in, in.ifindex, FT_TC_RX);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.in_sa_handle);
    tc_arrival(TC_DECRYPTED);
    tc_only(&in, in.ifindex, FT_TC_RX | FT_TC_RX_ESP);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    refused = ft_tc_refused;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 1);
    /* A plain one is the direction's own packet: both police filters are
     * the hardware's. */
    tc_arrival(TC_PLAIN);
    tc_only(&in, in.ifindex, FT_TC_RX | FT_TC_RX_ESP);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);

    /* The recheck asks what admission asked, of the rule admission built:
     * one it would retire is one admission refuses, and one admission keeps
     * it keeps. Otherwise the two would trade the direction every second.
     * The pre-RTNL refusal is never wider than either. */
    for (unsigned kind = 0; kind < TC_ARRIVALS; kind++)
        for (unsigned i = 0; i < ARRAY_SIZE(samples); i++) {
            tc_arrival(kind);
            tc_samples = 0;
            assert(ft_parse(&binding, &cls, &installed, &next_hop) == 0);
            assert(!installed.in_sa_handle == (kind != TC_DECRYPTED));
            assert(installed.in_tunnel.present == (kind == TC_TUNNELLED));
            tc_arrival(kind);
            tc_only(&in, in.ifindex, samples[i]);
            bool retired = ft_rule_tc_soft(&installed);
            assert(retired == (ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP));
            assert(retired || !ft_tc_offer_refused(&cls, binding.dev));
        }
    tc_samples = 0;
    tc_unknown = false;
    xfrm_policies = false;
    ipsec_in_sa = 0;
}

/* The strip of the flow the insert fixture just admitted, offered as Linux
 * offers it: the remote's packets arriving on `out` through the very tunnel
 * the insert leaves by, the tuple turned round, leaving by `in` for the LAN
 * host -- the same conntrack and handle, under the reply's cookie. Built on
 * the insert's state rather than a fixture of its own: the insert is
 * installed, holding the handle and the outer next hop. */
static void strip_of_insert(struct net_device *tunnel)
{
    struct ports turned = { pk.dst, pk.src };

    if (tunnel == &sit) {
        struct in6_addr host = i6k.src;

        i6k.src = i6k.dst;
        i6k.dst = host;
        route6.dst.dev = &in;
        reverse_route6.dst.dev = tunnel;
        neighbour.primary_key.in6 = host;
    } else {
        __be32 host = ik.src;

        ik.src = ik.dst;
        ik.dst = host;
        route.dst.dev = &in;
        reverse_route.dst.dev = tunnel;
        neighbour.primary_key.ip = host;
    }
    pk = turned;
    neighbour.dev = &in;
    ingress_tunnel = egress_tunnel;
    egress_tunnel = (struct nf_flow_tunnel){};
    cls.nf_mtu = in.mtu;
    cls.nf_ingress_ifindex = mk.ingress_ifindex = out.ifindex;
    rule.action.entries[rule.action.num_entries - 1].dev = &in;
    ethernet_dest(neighbour.ha);
    source_mac(&in);
    cls.cookie = 124;
    cls.nf_dir = 1;
}

/* And back: the insert of the flow strip_of_insert() turned round, offered
 * after its strip by the same generation -- the handle untouched, as Linux
 * offers both directions of one flow in one work item. */
static void insert_of_strip(struct net_device *tunnel)
{
    struct ports turned = { pk.dst, pk.src };

    if (tunnel == &sit) {
        struct in6_addr remote = i6k.src;

        i6k.src = i6k.dst;
        i6k.dst = remote;
        route6.dst.dev = tunnel;
        reverse_route6.dst.dev = &in;
        neighbour.primary_key.in6 = remote;
    } else {
        __be32 remote = ik.src;

        ik.src = ik.dst;
        ik.dst = remote;
        route.dst.dev = tunnel;
        reverse_route.dst.dev = &in;
        neighbour.primary_key.ip = remote;
    }
    pk = turned;
    neighbour.dev = &out;
    egress_tunnel = ingress_tunnel;
    ingress_tunnel = (struct nf_flow_tunnel){};
    cls.nf_mtu = tunnel->mtu;
    cls.nf_ingress_ifindex = mk.ingress_ifindex = in.ifindex;
    rule.action.entries[rule.action.num_entries - 1].dev = &out;
    tunnel_ethernet_dest(tunnel);
    source_mac(&out);
    cls.cookie = 123;
    cls.nf_dir = 0;
}

/* What the sample's worker hands the sibling scan when an answer let go
 * of something: the answer before -- here one device's -- and the one it
 * published, which is the case's own. */
static void loosen(const struct net_device *dev, u8 soft)
{
    struct tc_dev was[] = { { dev, dev ? dev->ifindex : 0, soft } };

    ft_tc_loosened(&(struct ft_tc_sample){ was, ARRAY_SIZE(was) }, ft_tc_now());
}

/* A direction nothing but a retirement offers again stays in software for its
 * connection's life once tc refused it and its sibling went into hardware: a
 * tunnel's strip, offered again only by its insert's software traffic, which
 * stops once the insert is in hardware (ft_software_reoffers()); and every
 * direction while a policy is configured. The hardware sibling's counters keep
 * the generation alive, so nothing would ever offer it again. Once the tc that
 * kept it out goes, the sibling scan the sample's worker asks for (ft_tc_loosened())
 * retires the installed direction whose sibling is not installed, and the
 * flow is offered again whole (A501). It leaves alone one whose sibling is in
 * hardware, one whose sibling software offers again on its own, one no answer
 * that went kept its sibling out, and one whose sibling the answer standing
 * still keeps out. */
static void test_software_tc_loosened(void)
{
    const u8 every_rx = FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP;
    struct cdx_ft_binding wan = { .dev = &out, .entries = LIST_HEAD_INIT(wan.entries) };
    struct net_device *tunnels[] = { &sit, &ip6tnl };
    u64 refused, retired;

    for (unsigned t = 0; t < ARRAY_SIZE(tunnels); t++) {
        struct net_device *tunnel = tunnels[t];

        /* SQM's ifb on the WAN port, the port below the tunnel, shaping
         * the download: the insert -- the upload, in from the LAN and out
         * through the tunnel -- is admitted, and its strip refused before
         * RTNL, counted, retiring nothing. */
        if (tunnel == &sit) sit_out_fixture(); else ip6tnl_out_fixture();
        cls.command = FLOW_CLS_REPLACE;
        tc_only(&out, out.ifindex, every_rx);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        assert(ft_find(&binding, cls.cookie)->rule.out_tunnel.present);
        strip_of_insert(tunnel);
        refused = ft_tc_refused;
        assert(ft_tc_offer_refused(&cls, wan.dev));
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP);
        assert(ft_tc_refused == refused + 1 && ft_count == 1 && !handle.invalid);

        /* An answer that tightens, or one on a device the strip does not
         * cross, retires nothing; nor does one whose shaping went while
         * another filter there still keeps the strip out. */
        retired = ft_tc_invalidations;
        loosen(NULL, 0);
        loosen(&decoy, FT_TC_TX | every_rx);
        loosen(&out, FT_TC_TX | every_rx);
        tc_only(&out, out.ifindex, FT_TC_RX);
        loosen(&out, every_rx);
        assert(!handle.invalid && ft_tc_invalidations == retired);

        /* The shaping goes: the insert is retired, counted as tc's, and its
         * entry taken out by the retirement worker, so Netfilter offers the
         * flow again whole. Every filter counts against a tunnelled
         * arrival, so a police the hardware applies, which meters no outer
         * packet, kept it out too. */
        assert(held_live() == 1);
        tc_samples = 0;
        loosen(&out, FT_TC_RX);
        assert(handle.invalid && ft_tc_invalidations == retired + 1);
        /* The strip's record goes with the retirement. */
        assert(!held_live());
        ft_retire_workfn(NULL);
        assert(!ft_count);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);

        /* The same once the tc on the tunnel's own device goes, or what the
         * LAN port sends -- the way the strip leaves. */
        for (unsigned where = 0; where < 2; where++) {
            const struct net_device *dev = where ? &in : tunnel;
            u8 soft = where ? FT_TC_TX : FT_TC_RX;

            if (tunnel == &sit) sit_out_fixture(); else ip6tnl_out_fixture();
            cls.command = FLOW_CLS_REPLACE;
            tc_only(dev, dev->ifindex, soft);
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
            strip_of_insert(tunnel);
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP);
            tc_samples = 0;
            retired = ft_tc_invalidations;
            loosen(dev, soft);
            assert(handle.invalid && ft_tc_invalidations == retired + 1);
            ft_retire_workfn(NULL);
            assert(!ft_count);
            drop_dev_records();
        }

        /* An insert whose strip is in hardware is left alone: nothing about
         * the flow is in software. */
        if (tunnel == &sit) sit_out_fixture(); else ip6tnl_out_fixture();
        cls.command = FLOW_CLS_REPLACE;
        tc_samples = 0;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        strip_of_insert(tunnel);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == 0 && ft_count == 2);
        assert(ft_find(&wan, cls.cookie)->rule.in_tunnel.present);
        retired = ft_tc_invalidations;
        loosen(&out, every_rx);
        assert(!handle.invalid && ft_tc_invalidations == retired && ft_count == 2);
        while (ft_entries.next != &ft_entries)
            assert(ft_remove(list_entry(ft_entries.next, struct cdx_ft_entry, list)) == 0);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    }

    /* A flow through no tunnel: its download meets the software fast path,
     * whose refresh offers the flow again about once a second, so the
     * upload in hardware is left alone when the shaping goes -- the
     * download's next offer comes in on its own. */
    fixture(); cls.command = FLOW_CLS_REPLACE;
    tc_only(&out, out.ifindex, every_rx);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    tc_samples = 0;
    retired = ft_tc_invalidations;
    loosen(&out, every_rx);
    assert(!handle.invalid && ft_tc_invalidations == retired);
    assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
    drop_dev_records();
    /* While a policy is configured, nothing offers the download again
     * either: the same flow's upload is retired. */
    fixture(); cls.command = FLOW_CLS_REPLACE;
    xfrm_policies = true;
    tc_only(&out, out.ifindex, every_rx);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    tc_samples = 0;
    retired = ft_tc_invalidations;
    loosen(&out, every_rx);
    assert(handle.invalid && ft_tc_invalidations == retired + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count);
    drop_dev_records();
    /* Judged as the download would be: the police the hardware applies to a
     * UDP direction aside. A filter that stays keeps it out, and the upload
     * stays; once the police alone are left, it comes in. */
    fixture(); cls.command = FLOW_CLS_REPLACE;
    xfrm_policies = true;
    tc_only(&out, out.ifindex, every_rx);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    retired = ft_tc_invalidations;
    loosen(&out, FT_TC_TX | every_rx);
    assert(!handle.invalid && ft_tc_invalidations == retired);
    tc_only(&out, out.ifindex, FT_TC_RX | FT_TC_RX_ESP);
    loosen(&out, every_rx);
    assert(handle.invalid && ft_tc_invalidations == retired + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count);
    drop_dev_records();
    assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    tc_samples = 0;
    tc_unknown = false;
    xfrm_policies = false;
}

/* A netdev chain -- nftables, or a netfilter BPF program -- on a device
 * Linux's own path for a direction crosses runs on every one of its frames in
 * software and on none the classifier forwards, as tc does: an ingress one at
 * a priority before the flowtable's hook, a rate limit dropping at -10, sees
 * the direction before the fast path takes it, and an egress one sees what
 * the fast path transmits. The sample publishes it beside tc's answer
 * (FT_TC_NF_*), and admission, its pre-RTNL refusal, the recheck and the
 * sibling scan count it whatever the direction is: no police the hardware
 * applies stands in for a chain. One after the flowtable's hook never sees a
 * packet of a direction the fast path carries, and keeps out only the rest. */
static void test_software_nf_chain(void)
{
    const u8 ahead = FT_TC_NF_RX | FT_TC_NF_RX_AHEAD;
    struct cdx_ft_binding wan = { .dev = &out, .entries = LIST_HEAD_INIT(wan.entries) };
    struct cdx_ft_rule decoded, installed;
    u64 refused, retired;

    /* An ingress chain ahead of the flowtable's hook on the port a direction
     * arrives on: refused before RTNL and by the walk, counted, however the
     * direction crosses the port -- as itself, as a tunnel's outer packet,
     * as ESP an SA then decrypts. */
    for (unsigned kind = 0; kind < TC_ARRIVALS; kind++) {
        tc_arrival(kind);
        tc_only(&in, in.ifindex, ahead);
        refused = ft_tc_refused;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_tc_refused == refused + 1);
        assert(ft_tc_offer_refused(&cls, binding.dev));
    }
    xfrm_policies = false;
    ipsec_in_sa = 0;
    /* One after it: the plain direction, which the fast path carries, is
     * admitted before RTNL and by the walk; a tunnel's outer packets, and
     * ESP, pass the flowtable's hook to the stack and meet the chain, so
     * those directions are refused still -- and so is the plain one while
     * an xfrm policy keeps the fast path out of use. */
    for (unsigned kind = 0; kind < TC_ARRIVALS; kind++) {
        tc_arrival(kind);
        tc_only(&in, in.ifindex, FT_TC_NF_RX);
        refused = ft_tc_refused;
        if (kind == TC_PLAIN) {
            assert(!ft_tc_offer_refused(&cls, binding.dev));
            assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
            assert(ft_tc_refused == refused);
            xfrm_policies = true;
        }
        assert(ft_tc_offer_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_tc_refused == refused + 1);
        xfrm_policies = false;
        ipsec_in_sa = 0;
    }
    /* An egress chain on the port it leaves by: refused alike. */
    fixture();
    tc_only(&out, out.ifindex, FT_TC_NF_TX);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* And on a VLAN device it leaves through, which software sends by. */
    egress_tag_fixture();
    tc_only(&out_tag, out_tag.ifindex, FT_TC_NF_TX);
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* What the ingress port sends and what the egress port receives are the
     * other direction's. */
    fixture();
    tc_only(&in, in.ifindex, FT_TC_NF_TX);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    tc_only(&out, out.ifindex, FT_TC_NF_RX);
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);

    /* Admitted with nothing there; a chain added after: the recheck of the
     * installed direction says so, which is what the sample's retire scan
     * asks within the second, and the next offer retires the generation,
     * counted as tc's. */
    for (unsigned way = 0; way < 2; way++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        tc_samples = 0;
        assert(ft_parse(&binding, &cls, &installed, &next_hop) == 0);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        assert(!ft_rule_tc_soft(&installed));
        /* One after the flowtable's hook keeps it in. */
        tc_only(&in, in.ifindex, FT_TC_NF_RX);
        assert(!ft_rule_tc_soft(&installed));
        if (way)
            tc_only(&out, out.ifindex, FT_TC_NF_TX);
        else
            tc_only(&in, in.ifindex, ahead);
        assert(ft_rule_tc_soft(&installed));
        retired = ft_tc_invalidations;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        assert(handle.invalid && ft_tc_invalidations == retired + 1);
        ft_retire_workfn(NULL);
        assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
        /* The chain goes: the next offer is admitted. */
        tc_samples = 0;
        handle.invalid = false;
        assert(!ft_rule_tc_soft(&installed));
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
        drop_dev_records();
    }

    /* A tunnel's strip, which nothing but a retirement offers again, kept
     * out by an ingress chain on the WAN port below the tunnel while its
     * insert went into hardware: once the chain goes, the sibling scan
     * retires the insert, so the flow is offered again whole. */
    sit_out_fixture();
    cls.command = FLOW_CLS_REPLACE;
    tc_only(&out, out.ifindex, FT_TC_NF_RX);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    strip_of_insert(&sit);
    assert(ft_tc_offer_refused(&cls, wan.dev));
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP);
    assert(ft_count == 1 && !handle.invalid);
    retired = ft_tc_invalidations;
    tc_samples = 0;
    loosen(&out, FT_TC_NF_RX);
    assert(handle.invalid && ft_tc_invalidations == retired + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count);
    drop_dev_records();
    assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    tc_samples = 0;
    tc_unknown = false;
}

/* A tunnel direction a netdev chain on its lower port and a VRF in init_net
 * (test_tunnel_vrf()), or a receive handler there, both keep in software:
 * each refusal and each retirement is counted once, by whichever asks first
 * -- the pre-RTNL tc refusal before the walk; in the walk and the recheck,
 * the VRF or the handler ahead of tc -- never by both, and either alone still
 * keeps the direction out. */
static void test_software_nf_chain_vrf(void)
{
    struct net_device vrf = { .ifindex = 40, .mtu = 65575 };
    static int ipvlan;
    struct cdx_ft_rule decoded;
    u64 refused, links, retired;

    /* Refused before RTNL as tc's, once; the walk, asked all the same,
     * refuses it for the VRF and counts no tc refusal. */
    sit_out_fixture();
    cls.command = FLOW_CLS_REPLACE;
    tc_only(&out, out.ifindex, FT_TC_NF_TX);
    l3mdev_masters = 1;
    refused = ft_tc_refused;
    links = ft_link_invalidations;
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP && !ft_count);
    assert(ft_tc_refused == refused + 1);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 1 && ft_link_invalidations == links);
    /* Either gone, the other keeps it out; both gone, it is admitted. */
    l3mdev_masters = 0;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 2);
    tc_only(&out, out.ifindex, 0);
    l3mdev_masters = 1;
    assert(!ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 2);
    l3mdev_masters = 0;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);

    /* Installed, then both come at once: the worker's walk after a VRF
     * registers, the next offer, or the counter pass retires it, counted
     * once between the two causes, and nothing after counts it again. */
    for (unsigned pass = 0; pass < 3; pass++) {
        sit_out_fixture();
        cls.command = FLOW_CLS_REPLACE;
        tc_samples = 0;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        links = ft_link_invalidations;
        retired = ft_tc_invalidations;
        tc_only(&out, out.ifindex, FT_TC_NF_TX);
        l3mdev_masters = 1;
        if (pass == 0) {
            l3mdev_master = &vrf;
            device_event(&vrf, NETDEV_REGISTER, false);
            l3mdev_master = NULL;
        } else if (pass == 1) {
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        } else {
            cdx_ft_begin();
            ft_stats_report(ft_find(&binding, cls.cookie));
            cdx_ft_end();
        }
        ft_retire_workfn(NULL);
        assert(handle.invalid && !ft_count);
        assert(ft_link_invalidations + ft_tc_invalidations == links + retired + 1);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
        l3mdev_masters = 0;
    }

    /* A receive handler on the port below the tunnel (test_tunnel_rx_handler())
     * is asked ahead of tc the same way: refused before RTNL as tc's, or in
     * the walk as the handler's, never both; installed, retired once. */
    sit_out_fixture();
    cls.command = FLOW_CLS_REPLACE;
    tc_only(&out, out.ifindex, FT_TC_NF_TX);
    out.rx_handler = &ipvlan;
    refused = ft_tc_refused;
    links = ft_rx_handler_refused;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP && !ft_count);
    assert(ft_tc_refused == refused + 1 && ft_rx_handler_refused == links);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(ft_tc_refused == refused + 1 && ft_rx_handler_refused == links + 1);
    out.rx_handler = NULL;
    for (unsigned pass = 1; pass < 3; pass++) {
        sit_out_fixture();
        cls.command = FLOW_CLS_REPLACE;
        tc_samples = 0;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        links = ft_link_invalidations;
        retired = ft_tc_invalidations;
        tc_only(&out, out.ifindex, FT_TC_NF_TX);
        out.rx_handler = &ipvlan;
        if (pass == 1) {
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
        } else {
            cdx_ft_begin();
            ft_stats_report(ft_find(&binding, cls.cookie));
            cdx_ft_end();
        }
        ft_retire_workfn(NULL);
        assert(handle.invalid && !ft_count);
        assert(ft_link_invalidations + ft_tc_invalidations == links + retired + 1);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
        out.rx_handler = NULL;
    }
    tc_samples = 0;
    tc_unknown = false;
}

/* A netdev chain registered after the sample was taken: the sample says
 * nothing of it until the worker's next pass, about a second on, nor while
 * that pass cannot allocate its sample, the last one standing. Admission,
 * its refusal before RTNL and the recheck read the device's hooks
 * themselves, so a drop chain at ingress -10, or any egress hook, keeps the
 * direction out at once; a flowtable's own ingress hook does not. */
static void test_software_nf_chain_unsampled(void)
{
    struct cdx_ft_rule decoded;
    u64 refused, retired;
    unsigned notes;

    /* Taken with no chain anywhere: nothing to say, or the last sample
     * standing, which says something of the port but no chain. */
    for (unsigned stale = 0; stale < 2; stale++) {
        fixture();
        cls.command = FLOW_CLS_REPLACE;
        if (stale)
            tc_only(&in, in.ifindex, 0);
        else
            tc_samples = 0;
        tc_unknown = false;

        in.nf_ingress_op = NF_HOOK_OP_FLOWTABLE;
        assert(!ft_tc_offer_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        /* A chain after the flowtable's hook: nothing the fast path takes. */
        in.nf_ingress_op = NF_HOOK_OP_NF_TABLES;
        in.nf_ingress_late = true;
        notes = unseen_notes;
        assert(!ft_tc_offer_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        assert(unseen_notes == notes);
        in.nf_ingress_late = false;
        refused = ft_tc_refused;
        assert(ft_tc_offer_refused(&cls, binding.dev));
        /* The sample's worker is told what it has not seen. */
        assert(unseen_notes == notes + 1 && unseen_dev == &in &&
               unseen_soft == (FT_TC_NF_RX | FT_TC_NF_RX_AHEAD));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_tc_refused == refused + 1);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP && !ft_count);
        assert(ft_tc_refused == refused + 2);
        in.nf_ingress_op = NF_HOOK_OP_UNDEFINED;
        out.nf_egress_op = true;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        assert(ft_tc_refused == refused + 3);
        out.nf_egress_op = false;

        /* Installed with none; one registered after, at either hook: the
         * next offer's recheck retires the generation, counted as tc's. */
        for (unsigned way = 0; way < 2; way++) {
            fixture();
            cls.command = FLOW_CLS_REPLACE;
            handle.invalid = false;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
            if (way)
                out.nf_egress_op = true;
            else
                in.nf_ingress_op = NF_HOOK_OP_NF_TABLES;
            retired = ft_tc_invalidations;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
            assert(handle.invalid && ft_tc_invalidations == retired + 1);
            ft_retire_workfn(NULL);
            assert(!ft_count);
            drop_dev_records();
            assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
            in.nf_ingress_op = NF_HOOK_OP_UNDEFINED;
            out.nf_egress_op = false;
        }
    }
    /* A sample that shows the chain already: refused alike, nothing to tell
     * the worker. */
    fixture();
    tc_only(&in, in.ifindex, FT_TC_NF_RX | FT_TC_NF_RX_AHEAD);
    in.nf_ingress_op = NF_HOOK_OP_NF_TABLES;
    notes = unseen_notes;
    assert(ft_tc_offer_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    assert(unseen_notes == notes);
    in.nf_ingress_op = NF_HOOK_OP_UNDEFINED;

    /* No device has an egress hook: the way out reads none, and no device
     * named only by index is looked up for it; with no netdev hook and no
     * tc answer anywhere, nothing is read at all. An egress hook the key
     * says nobody has is not there to find. */
    egress_tag_fixture();
    tc_samples = 0;
    nf_hooks_live = FT_TC_NF_RX | FT_TC_NF_RX_AHEAD;
    out_tag.nf_egress_op = true;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    nf_hooks_live = 0;
    nf_hook_reads = 0;
    assert(!ft_rule_tc_soft(&decoded) && nf_hook_reads == 1);
    nf_hooks_live = FT_TC_NF_RX | FT_TC_NF_RX_AHEAD | FT_TC_NF_TX;
    assert(ft_rule_tc_soft(&decoded));
    out_tag.nf_egress_op = false;
    handle.invalid = false;
    tc_samples = 0;
    tc_unknown = false;
}

/* A tunnel's strip, which nothing but a retirement offers again, refused for
 * a chain on the WAN port below the tunnel that a direct read found and the
 * sample never showed -- registered and removed inside one interval -- while
 * its insert went into hardware. No pass saw the chain go, so without more
 * the strip would stay in software for the flow's life. The refusal tells the
 * sample's worker (ft_tc_unseen()), whose next pass counts it as the answer it
 * replaces had it (flowtable_tc_sample.c): the chain gone, the sibling scan
 * retires the insert and the flow is offered again whole. A chain still there
 * at that pass is in its sample, and its removal is a let-go as any. */
static void test_software_nf_chain_unseen(void)
{
    struct cdx_ft_binding wan = { .dev = &out, .entries = LIST_HEAD_INIT(wan.entries) };
    unsigned notes;
    u64 retired;

    for (unsigned walk = 0; walk < 2; walk++) {
        sit_out_fixture();
        cls.command = FLOW_CLS_REPLACE;
        tc_samples = 0;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        strip_of_insert(&sit);
        /* After the flowtable's hook too: the outer packets pass it. */
        out.nf_ingress_op = NF_HOOK_OP_NF_TABLES;
        out.nf_ingress_late = true;
        notes = unseen_notes;
        if (walk) {
            /* Refused by the walk, the pre-RTNL refusal missing it. */
            struct cdx_ft_rule decoded;

            assert(ft_parse(&wan, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        } else {
            assert(ft_tc_offer_refused(&cls, wan.dev));
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP);
        }
        assert(unseen_notes > notes && unseen_dev == &out && unseen_soft == FT_TC_NF_RX);
        assert(ft_count == 1 && !handle.invalid);
        out.nf_ingress_op = NF_HOOK_OP_UNDEFINED;
        out.nf_ingress_late = false;
        /* The worker's pass, the chain gone: what a direct read saw is the
         * answer it lets go of. */
        retired = ft_tc_invalidations;
        loosen(unseen_dev, unseen_soft);
        assert(handle.invalid && ft_tc_invalidations == retired + 1);
        ft_retire_workfn(NULL);
        assert(!ft_count);
        drop_dev_records();
        assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
        handle.invalid = false;
    }
    tc_samples = 0;
    tc_unknown = false;
}

/* A filter the sample shows on the sibling's way in before an answer let go
 * of something and after it went nowhere, and retires nothing however often
 * answers come and go: the police the hardware applies to a plain UDP
 * direction -- a flower police offloaded (RX and RX_ESP), a matchall one (RX)
 * -- with a policy configured, where it keeps out only a sibling an SA
 * decrypts, unknown here. Nor does what went where it cannot have kept the
 * sibling out: what the WAN port sends, which the sibling arrives by. */
static void test_software_tc_loosened_unchanged(void)
{
    const u8 police[] = { FT_TC_RX | FT_TC_RX_ESP, FT_TC_RX };
    u64 retired;

    for (unsigned p = 0; p < ARRAY_SIZE(police); p++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        xfrm_policies = true;
        tc_only(&out, out.ifindex, police[p]);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        retired = ft_tc_invalidations;
        for (unsigned again = 0; again < 3; again++) {
            loosen(&out, police[p]);
            loosen(&out, FT_TC_TX | police[p]);
            loosen(&decoy, FT_TC_TX | FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP);
        }
        assert(!handle.invalid && ft_tc_invalidations == retired && ft_count == 1);
        assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
        drop_dev_records();
    }
    assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    tc_samples = 0;
    xfrm_policies = false;
}

/* What the key a sibling would take is built from, and which filters judge
 * it. A strip comes in through the translation its insert made: its key is
 * the insert's translated tuple turned round, so a 4o6 insert behind SNAT
 * whose strip is installed is left alone, and one whose strip is not is
 * retired. And a sibling an SA decrypts arrives as ESP, which the port's
 * police filters keep out where the hardware applies none of them to it: the
 * encrypting direction, installed while they kept its sibling out, is retired
 * once they go. */
static void nat4o6_out_fixture(void)
{
    snat_fixture(true, true);
    tunnel_devices();
    route.dst.dev = &ip6tnl;
    cls.nf_mtu = ip6tnl.mtu;
    tnl6_hop(&egress_tunnel, out.ifindex);
    tunnel_ethernet_dest(&ip6tnl);
    outer_neighbour(&out, AF_INET6);
}

/* The strip of the NAT'd insert above: to the address and port the insert
 * left from, edited back to the LAN host's. */
static void strip_of_nat_insert(void)
{
    strip_of_insert(&ip6tnl);
    ik.dst = htonl(0xcb007104);
    pk.dst = htons(40000);
    rule.action.entries[4].mangle.offset = 16;
    rule.action.entries[4].mangle.val = htonl(0xc0000202);
    memcpy(&rule.action.entries[5].mangle.val, (const u8[]){ 0, 0, 0x27, 0x10 }, 4);
    memcpy(&rule.action.entries[5].mangle.mask, (const u8[]){ 0xff, 0xff, 0, 0 }, 4);
}

static void test_software_tc_loosened_keys(void)
{
    const u8 every_rx = FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP;
    struct cdx_ft_binding wan = { .dev = &out, .entries = LIST_HEAD_INIT(wan.entries) };
    u64 retired;

    /* Behind SNAT, the strip installed: left alone. */
    nat4o6_out_fixture(); cls.command = FLOW_CLS_REPLACE;
    tc_samples = 0;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    struct cdx_ft_entry *insert = ft_find(&binding, cls.cookie);
    assert(insert->rule.out_tunnel.present && is4(&insert->rule.new_src, htonl(0xcb007104)));
    strip_of_nat_insert();
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == 0 && ft_count == 2);
    assert(is4(&ft_find(&wan, cls.cookie)->rule.dst, htonl(0xcb007104)));
    retired = ft_tc_invalidations;
    loosen(&out, every_rx);
    assert(!handle.invalid && ft_tc_invalidations == retired && ft_count == 2);
    while (ft_entries.next != &ft_entries)
        assert(ft_remove(list_entry(ft_entries.next, struct cdx_ft_entry, list)) == 0);
    drop_dev_records();
    /* And not installed, refused for what the WAN port receives: retired
     * once that goes. */
    nat4o6_out_fixture(); cls.command = FLOW_CLS_REPLACE;
    tc_only(&out, out.ifindex, every_rx);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    strip_of_nat_insert();
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP && ft_count == 1);
    tc_samples = 0;
    loosen(&out, every_rx);
    assert(handle.invalid && ft_tc_invalidations == retired + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count);
    drop_dev_records();

    /* An SA's direction, its decrypted sibling kept out by the police on the
     * WAN port, which the hardware applies to no ESP: retired once they go. */
    fixture(); cls.command = FLOW_CLS_REPLACE;
    xfrm_policies = true; ipsec_sa = 7;
    tc_only(&out, out.ifindex, FT_TC_RX | FT_TC_RX_ESP);
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    assert(ft_find(&binding, cls.cookie)->rule.sa_handle == 7);
    retired = ft_tc_invalidations;
    tc_samples = 0;
    loosen(&out, FT_TC_RX | FT_TC_RX_ESP);
    assert(handle.invalid && ft_tc_invalidations == retired + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count);
    drop_dev_records();
    assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    xfrm_policies = false; ipsec_sa = 0;
}

/* A strip is refused before its insert is offered where the connection was
 * opened from beyond the tunnel: Netfilter offers the original direction
 * first. An answer that let it in, published and scanned for between the
 * two, finds no insert to retire -- so the insert's own admission does: it
 * retires the generation if a sibling refused for tc before that scan is
 * still not installed and the answer standing lets it in, and the flow is
 * offered again whole. Once; and never without such a scan between, or when
 * the answer standing still keeps the sibling out. */
static void test_software_tc_refused_before_scan(void)
{
    const u8 every_rx = FT_TC_RX | FT_TC_RX_L4 | FT_TC_RX_ESP;
    struct cdx_ft_binding wan = { .dev = &out, .entries = LIST_HEAD_INIT(wan.entries) };
    u64 retired;

    for (unsigned order = 0; order < 3; order++) {
        for (unsigned tunnel = 0; tunnel < 2; tunnel++) {
            struct net_device *dev = tunnel ? &ip6tnl : &sit;

            if (tunnel) ip6tnl_out_fixture(); else sit_out_fixture();
            tc_only(&out, out.ifindex, every_rx);
            strip_of_insert(dev);
            cls.command = FLOW_CLS_REPLACE;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP && !ft_count);
            assert(held_live() == 1);
            retired = ft_tc_invalidations;
            if (order == 0) {
                /* The answer lets the strip in; the scan finds nothing. */
                tc_samples = 0;
                loosen(&out, every_rx);
            } else if (order == 2) {
                /* An answer let go of something, but not what keeps the
                 * strip out. */
                loosen(&out, FT_TC_TX | every_rx);
            }
            assert(ft_tc_invalidations == retired && !handle.invalid);
            /* The insert, the same generation's other direction. */
            insert_of_strip(dev);
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
            assert(handle.invalid == !order && ft_tc_invalidations == retired + !order);
            /* Spent, whatever the admission decided. */
            assert(!held_live());
            if (!order) {
                ft_retire_workfn(NULL);
                assert(!ft_count);
                drop_dev_records();
                /* Spent: a later insert of a generation under the same
                 * handle -- Linux's next, its handle at the same address --
                 * is admitted and stays. */
                handle = (struct nf_flow_offload_handle){ .refs = 1 };
                assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
                assert(!handle.invalid && ft_tc_invalidations == retired + 1);
            }
            assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
            drop_dev_records();
        }
    }
    /* A generation torn down takes its record with it, its deletion taken
     * at once or deferred while the transaction was held: the next one
     * under the same handle, admitted after a scan, is left alone. */
    for (unsigned deferred = 0; deferred < 2; deferred++) {
        sit_out_fixture();
        tc_only(&out, out.ifindex, every_rx);
        strip_of_insert(&sit);
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP && !ft_count);
        assert(held_live() == 1);
        handle.invalid = true;
        cls.command = FLOW_CLS_DESTROY;
        transaction_busy = deferred;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == 0);
        transaction_busy = false;
        assert(held_live() == (unsigned)deferred);
        if (deferred)
            ft_retire_workfn(NULL);
        assert(!held_live());
        tc_samples = 0;
        retired = ft_tc_invalidations;
        loosen(&out, every_rx);
        handle = (struct nf_flow_offload_handle){ .refs = 1 };
        insert_of_strip(&sit);
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
        assert(!handle.invalid && ft_tc_invalidations == retired);
        assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
        drop_dev_records();
    }
    /* The refused direction itself admitted after a scan -- its sibling's
     * software traffic offering the flow again, say -- has nothing to retire:
     * the record was of its own refusal, and it is in now. */
    for (unsigned tunnel = 0; tunnel < 2; tunnel++) {
        struct net_device *dev = tunnel ? &ip6tnl : &sit;

        if (tunnel) ip6tnl_out_fixture(); else sit_out_fixture();
        tc_only(&out, out.ifindex, every_rx);
        strip_of_insert(dev);
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == -EOPNOTSUPP && !ft_count);
        assert(held_live() == 1);
        tc_samples = 0;
        retired = ft_tc_invalidations;
        loosen(&out, every_rx);
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == 0 && ft_count == 1);
        assert(ft_find(&wan, cls.cookie)->rule.in_tunnel.present);
        assert(!handle.invalid && ft_tc_invalidations == retired && !held_live());
        assert(ft_remove(ft_find(&wan, cls.cookie)) == 0);
        drop_dev_records();
    }
    assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    tc_samples = 0;
}

/* The other direction of the plain fixture's flow, offered by the same
 * generation after it: arriving on `out`, leaving by `in` for the host the
 * first came from, encrypted by an SA, under the reply's cookie. */
static void encrypting_sibling(void)
{
    __be32 host = ik.src;

    ik.src = ik.dst;
    ik.dst = host;
    pk = (struct ports){ pk.dst, pk.src };
    route.dst.dev = &in;
    reverse_route.dst.dev = &out;
    neighbour.dev = &in;
    neighbour.primary_key.ip = host;
    cls.nf_ingress_ifindex = mk.ingress_ifindex = out.ifindex;
    rule.action.entries[rule.action.num_entries - 1].dev = &in;
    ethernet_dest(neighbour.ha);
    source_mac(&in);
    ipsec_in_sa = 0;
    ipsec_sa = 7;
    cls.cookie = 124;
    cls.nf_dir = 1;
}

/* A connection opened from beyond an SA: its first direction is the one the
 * SA decrypts, offered first. With a flower police on the port it arrives by,
 * which the hardware applies to the plain TCP and UDP directions and to no
 * ESP, it is let through before RTNL -- the offer cannot know of the SA -- and
 * refused by the walk, which finds it; and recorded there, a policy being
 * configured, so that nothing offers it again. The encrypting direction is
 * admitted after it. With no scan between, the record says nothing: the
 * refusal was judged by the answer standing, and retiring the generation for
 * it would only see it refused again, every pass of Linux's GC. With a scan
 * between that let the police go, the admission retires the generation. */
static void test_software_tc_decrypted_refused_in_parse(void)
{
    const u8 police = FT_TC_RX | FT_TC_RX_ESP;
    struct cdx_ft_binding wan = { .dev = &out, .entries = LIST_HEAD_INIT(wan.entries) };
    u64 refused, retired;

    for (unsigned scan = 0; scan < 2; scan++) {
        fixture(); cls.command = FLOW_CLS_REPLACE;
        xfrm_policies = true; ipsec_in_sa = 8;
        tc_only(&in, in.ifindex, police);
        assert(!ft_tc_offer_refused(&cls, binding.dev));
        refused = ft_tc_refused; retired = ft_tc_invalidations;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP && !ft_count);
        assert(ft_tc_refused == refused + 1 && held_live() == 1);
        if (scan) {
            tc_samples = 0;
            loosen(&in, police);
        }
        encrypting_sibling();
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &wan) == 0 && ft_count == 1);
        assert(ft_find(&wan, cls.cookie)->rule.sa_handle == 7);
        assert(handle.invalid == !!scan && ft_tc_invalidations == retired + scan);
        assert(!held_live());
        if (scan)
            ft_retire_workfn(NULL);
        else
            assert(ft_remove(ft_find(&wan, cls.cookie)) == 0);
        assert(!ft_count);
        drop_dev_records();
    }
    assert(!ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    tc_samples = 0;
    xfrm_policies = false; ipsec_sa = ipsec_in_sa = 0;
}

/* A direction the MTU bound keeps out, offered again for as long as software
 * forwards it: refused before RTNL, never counted busy, retiring nothing. */
static void test_mtu_before_admission(void)
{
    static struct xfrm_state sa;
    struct cdx_ft_rule decoded;

    /* The PPPoE uplink: the download admitted through its session, the
     * upload from a 1500-byte LAN port refused -- offered in the order
     * Linux offers them, three rounds, RTNL held elsewhere every other one. */
    pppoe_in_fixture(); cls.command = FLOW_CLS_REPLACE;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    unsigned long download = cls.cookie;
    cls.cookie++; pk.src++;
    reverse_route.dst.dev = &in;
    ingress_session = (struct nf_flow_session){};
    route.dst.dev = &ppp;
    cls.nf_mtu = ppp.mtu;
    egress_session = (struct nf_flow_session){ .lower_ifindex = out.ifindex, .id = SESSION_ID };
    memcpy(egress_session.h_dest, AC_MAC, ETH_ALEN);
    zero_ethernet_dest();
    session_push(SESSION_ID);
    u64 busy = ft_busy, rejects = ft_rejects, validated = ft_validated;
    u64 admission = ft_admission_invalidations;
    unsigned trylocks = rtnl_trylocks, lookups = police_lookups;
    assert(ft_mtu_refused(&cls, binding.dev));
    for (unsigned offer = 0; offer < 3; offer++) {
        rtnl_busy = offer & 1;
        cls.cookie = download;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        cls.cookie = download + 1;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
    }
    rtnl_busy = false;
    assert(rtnl_trylocks == trylocks && ft_busy == busy && ft_rejects == rejects + 3);
    assert(ft_validated == validated && police_lookups == lookups);
    assert(!handle.invalid && ft_admission_invalidations == admission);
    assert(ft_count == 1 && ft_find(&binding, download) && !ft_find(&binding, download + 1));
    /* The refusal is the one ft_parse() makes. */
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* With the offline-port detour up the upload is not refused here: it
     * goes through RTNL to admission, which carries it through the detour
     * (cdx_detour.c), the download in its session as before. */
    detour_up = true;
    trylocks = rtnl_trylocks;
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.detour &&
           decoded.mtu == ppp.mtu && decoded.out_session.present);
    cls.cookie = download + 1;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(rtnl_trylocks == trylocks + 1 && ft_count == 2);
    assert(ft_find(&binding, download + 1)->rule.detour && !ft_find(&binding, download)->rule.detour);
    remove_all();
    /* Not a download from the session into a smaller LAN path, though: the
     * offline port does not classify a session frame to its entry
     * (ft_detours()), so it is refused as before, before RTNL and by the
     * walk alike. */
    pppoe_in_fixture(); cls.nf_mtu = 1400;
    assert(ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    detour_up = false;

    /* What is not certain goes to admission, which decides as before. TCP
     * is carried into the smaller path. */
    tcp_fixture(); cls.command = FLOW_CLS_REPLACE; cls.nf_mtu = 1492;
    trylocks = rtnl_trylocks;
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && ft_count == 1);
    assert(rtnl_trylocks == trylocks + 1);
    remove_all();
    /* With a policy configured an SA may exempt the direction, or a policy
     * deny it and retire the generation; the walk finds out which. */
    for (unsigned exempt = 0; exempt < 2; exempt++) {
        fixture(); cls.command = FLOW_CLS_REPLACE; cls.nf_mtu = 1492;
        xfrm_policies = true;
        ipsec_sa = exempt ? 7 : 0;
        trylocks = rtnl_trylocks;
        assert(!ft_mtu_refused(&cls, binding.dev));
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == (exempt ? 0 : -EOPNOTSUPP));
        assert(rtnl_trylocks == trylocks + 1 && ft_count == exempt);
        remove_all();
    }
    /* Nor is a transform on either destination left to this. */
    fixture(); cls.nf_mtu = 1492;
    route.dst.xfrm = &sa;
    assert(!ft_mtu_refused(&cls, binding.dev));
    fixture(); cls.nf_mtu = 1492;
    reverse_route.dst.xfrm = &sa;
    assert(!ft_mtu_refused(&cls, binding.dev));
    /* A request this cannot read is not one it refuses. */
    fixture(); cls.nf_mtu = 1492; bm.ip_proto = 0;
    assert(!ft_mtu_refused(&cls, binding.dev));
    fixture(); cls.nf_mtu = 1492; bm.n_proto = 0;
    assert(!ft_mtu_refused(&cls, binding.dev));
    fixture(); cls.nf_mtu = 1492; dissector.used_keys &= ~BIT_ULL(FLOW_DISSECTOR_KEY_BASIC);
    assert(!ft_mtu_refused(&cls, binding.dev));
    fixture(); cls.nf_mtu = 1492; cls.nf_dst_reverse = NULL;
    assert(!ft_mtu_refused(&cls, binding.dev));
    fixture(); cls.nf_mtu = 1492; cls.nf_dst = NULL;
    assert(!ft_mtu_refused(&cls, binding.dev));
    fixture(); cls.nf_mtu = 1492; cls.rule = NULL;
    assert(!ft_mtu_refused(&cls, binding.dev));
    /* Nor a path the bound admits, the ordinary Ethernet WAN. */
    fixture();
    assert(!ft_mtu_refused(&cls, binding.dev));

    /* IPv6 is refused on the same bound as IPv4: a UDP direction from a
     * 1500-byte LAN port into the 1492-byte path is refused before RTNL and
     * never counted busy, while a TCP one goes through RTNL to admission,
     * which carries it. One through an SA goes to admission too, since an SA
     * could exempt it -- and for IPv6 none does, so admission refuses it.
     * The same with the detour up, which takes no IPv6. */
    detour_up = true;
    for (unsigned kind = 0; kind < 3; kind++) {
        fixture6(); cls.command = FLOW_CLS_REPLACE; cls.nf_mtu = 1492;
        if (kind == 1) tcp_flow();
        if (kind == 2) { xfrm_policies = true; ipsec_sa = 7; }
        trylocks = rtnl_trylocks; busy = ft_busy; rejects = ft_rejects;
        assert(ft_mtu_refused(&cls, binding.dev) == !kind);
        if (!kind) {
            rtnl_busy = true;
            assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == -EOPNOTSUPP);
            rtnl_busy = false;
            assert(rtnl_trylocks == trylocks && ft_busy == busy && ft_rejects == rejects + 1);
            assert(!handle.invalid && !ft_count);
            assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
            continue;
        }
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == (kind == 1 ? 0 : -EOPNOTSUPP));
        assert(rtnl_trylocks == trylocks + 1 && ft_count == (kind == 1));
        remove_all();
    }
    detour_up = false;
}

/* The early refusal never refuses what admission would admit: every ingress
 * shape the walk can find, both families, both protocols, with and without a
 * policy or an SA, across ingress MTUs, a standard and a jumbo port beneath
 * them, and paths either side of each bound. And where only the MTU can
 * decide, it refuses exactly what admission refuses. */
static void mtu_refusal_sound(void)
{
    enum { PLAIN, SESSION, TUNNEL, SESSION_TUNNEL, TAG, BRIDGE,
           PLAIN6, SESSION6, SESSION_TUNNEL6, TUNNEL6, SHAPES };
    static const int ingress[] = { 1280, 1400, 1440, 1452, 1460, 1472, 1480, 1491,
                                   1492, 1493, 1500, 1508, 9000 };
    static const int ports[] = { 1500, 9000 };
    static const u16 paths[] = { 68, 1279, 1280, 1400, 1440, 1451, 1452, 1453, 1459,
                                 1460, 1471, 1472, 1473, 1479, 1480, 1491, 1492, 1493,
                                 1499, 1500, 1508, 8952, 8972, 8992, 9000 };
    unsigned refused = 0, exact = 0, exact_admitted = 0;

    for (unsigned shape = 0; shape < SHAPES; shape++)
    for (unsigned tcp = 0; tcp < 2; tcp++)
    for (unsigned sec = 0; sec < 4; sec++)
    for (unsigned w = 0; w < ARRAY_SIZE(ports); w++)
    for (unsigned i = 0; i < ARRAY_SIZE(ingress); i++)
    for (unsigned p = 0; p < ARRAY_SIZE(paths); p++) {
        struct net_device *logical;
        struct cdx_ft_rule decoded;

        switch (shape) {
        case PLAIN: fixture(); logical = &in; break;
        case SESSION: pppoe_in_fixture(); logical = &in_ppp; break;
        case TUNNEL: ip6tnl_in_fixture(); logical = &in_ip6tnl; break;
        case SESSION_TUNNEL:
            ip6tnl_in_fixture();
            ingress_tunnel.lower_ifindex = in_ppp.ifindex;
            memset(ingress_tunnel.h_dest, 0, ETH_ALEN);
            ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                        .id = SESSION_ID + 1 };
            memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
            logical = &in_ip6tnl;
            break;
        case TAG: ingress_tag_fixture(); logical = &in_tag; break;
        case BRIDGE: bridge_fixture(); reverse_route.dst.dev = &in_br; logical = &in_br; break;
        case PLAIN6: fixture6(); logical = &in; break;
        case SESSION6:
            fixture6();
            reverse_route6.dst.dev = &in_ppp;
            ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                        .id = SESSION_ID + 1 };
            memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
            logical = &in_ppp;
            break;
        case SESSION_TUNNEL6:
            /* 6in4 under a PPPoE session: a sit device's ingress strips
             * its 20-byte outer header and the session's 8 at most. */
            sit_in_fixture();
            ingress_tunnel.lower_ifindex = in_ppp.ifindex;
            memset(ingress_tunnel.h_dest, 0, ETH_ALEN);
            ingress_session = (struct nf_flow_session){ .lower_ifindex = in.ifindex,
                                                        .id = SESSION_ID + 1 };
            memcpy(ingress_session.h_dest, AC_MAC, ETH_ALEN);
            logical = &in_sit;
            break;
        default: sit_in_fixture(); logical = &in_sit; break;
        }
        if (tcp) tcp_flow(); else udp_flow();
        /* None, a policy claiming nothing, an SA sending, an SA receiving. */
        xfrm_policies = sec > 0;
        ipsec_sa = sec == 2 ? 7 : 0;
        ipsec_in_sa = sec == 3 ? 8 : 0;
        /* The port first: where it is the logical device too, the ingress
         * MTU below is the one that stands. */
        in.mtu = ports[w];
        logical->mtu = ingress[i];
        out.mtu = 9000;
        cls.nf_mtu = paths[p];
        bool early = ft_mtu_refused(&cls, binding.dev);
        int rc = ft_parse(&binding, &cls, &decoded, &next_hop);
        assert(!early || rc == -EOPNOTSUPP);
        refused += early;
        /* What arrives is the port's to say, whatever the device above it
         * claims (A346). The early refusal assumes the most the ingress
         * device's kind can strip: nothing through an Ethernet device, a
         * session through a ppp one, a session and 6in4's outer header
         * through a sit one, a session and 4in6's through an ip6tnl one.
         * Where that is what the walk finds, it is exact -- shown for IPv6,
         * whose shapes refuse nothing else on the way, and for a session
         * under either tunnel -- and both ways: some admitted, some not. */
        if (!sec && !tcp && (shape == SESSION_TUNNEL || shape == PLAIN6 || shape == SESSION6 ||
                             shape == SESSION_TUNNEL6)) {
            assert(early == (rc != 0));
            exact++;
            exact_admitted += rc == 0;
        }
        logical->mtu = logical == &in ? 1500 : logical == &in_ppp ? 1492 :
                       logical == &in_ip6tnl ? 1452 : logical == &in_sit ? 1480 : 1500;
        in.mtu = out.mtu = 1500;
    }
    assert(refused && exact && exact_admitted && exact_admitted < exact);
    xfrm_policies = false;
    ipsec_sa = ipsec_in_sa = 0;
}

/* With the offline-port detour down, and up: an IPv4 UDP direction it could
 * take is then left to admission, whose walk decides. */
static void test_mtu_refusal_sound(void)
{
    mtu_refusal_sound();
    detour_up = true;
    mtu_refusal_sound();
    detour_up = false;
}

/* What a direction is handed is what its port's MAC takes, not what the
 * device it is routed from says (A316). A DPAA port's MAXFRM (sdk_dpaa)
 * follows its own MTU, never under a full Ethernet frame, so a 1500-byte VLAN
 * or bridge over a 9000-byte port still receives 9000-byte frames: UDP from it
 * into a 1500-byte path would be fragmented by the microcode with zero
 * payloads, and is refused -- before RTNL and at admission alike -- while a
 * 9000-byte path carries it. */
static void test_mtu_port_bound(void)
{
    struct cdx_ft_rule decoded;

    for (unsigned upper = 0; upper < 2; upper++) {
        struct net_device *logical = upper ? &in_br : &in_tag;

        if (upper) {
            bridge_fixture();
            reverse_route.dst.dev = &in_br;
        } else {
            ingress_tag_fixture();
        }
        /* The standard port first: the upper's own 1500 into 1500 is
         * carried, the four bytes a tag allowance leaves an untagged frame
         * on a port with uppers being deliberately not counted. */
        assert(logical->mtu == 1500 && in.mtu == 1500 && cls.nf_mtu == 1500);
        assert(!ft_mtu_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 &&
               decoded.in == &in && decoded.in_logical == logical);
        in.mtu = 9000;
        assert(ft_mtu_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        /* Short of the port by anything is still too small to admit, and
         * certain before RTNL too: an Ethernet device strips nothing on the
         * way in. */
        out.mtu = cls.nf_mtu = 8999;
        assert(ft_mtu_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        out.mtu = cls.nf_mtu = 8951;
        assert(ft_mtu_refused(&cls, binding.dev));
        out.mtu = cls.nf_mtu = 9000;
        assert(!ft_mtu_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 9000);
        /* TCP sets DF, which the microcode hands to Linux: carried into the
         * smaller path as before. */
        out.mtu = cls.nf_mtu = 1500;
        tcp_flow();
        assert(!ft_mtu_refused(&cls, binding.dev));
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
        in.mtu = 1500;
    }
    /* An upper raised above its port receives no more than the port does
     * for it: a 9000-byte bridge over a 1500-byte port carries UDP into a
     * 1500-byte path, before RTNL and at admission (A346). */
    bridge_fixture();
    reverse_route.dst.dev = &in_br;
    in_br.mtu = 9000;
    assert(in.mtu == 1500 && cls.nf_mtu == 1500);
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.in_logical == &in_br);
    in_br.mtu = 1500;
    /* A port lowered under 1500 still takes full frames, whatever its upper
     * says: the floor is the port's as much as the device's. */
    ingress_tag_fixture();
    in.mtu = in_tag.mtu = cls.nf_mtu = 1400;
    out.mtu = 1500;
    assert(ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    in.mtu = in_tag.mtu = cls.nf_mtu = 1500;
    /* A session strips its header from what the port delivers: a 9000-byte
     * port under a 1492-byte ppp device hands it up to 8992. */
    pppoe_in_fixture();
    in.mtu = 9000;
    out.mtu = cls.nf_mtu = 8991;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    out.mtu = cls.nf_mtu = 8992;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.in_session.present);
    /* IPv6 is bounded by the same port: a 1500-byte VLAN over a 9000-byte
     * port into a 1500-byte path is refused for UDP before RTNL and at
     * admission, carried for TCP, and carried into a 9000-byte path. A
     * device lowered to the PPPoE path's 1492 no longer carries UDP into
     * it from a standard port, which takes a full frame whatever its hosts
     * are told; admission refuses it. */
    fixture6();
    in_tag.vlan_proto = htons(ETH_P_8021Q);
    in_tag.mtu = 1500;
    in_tag.real_dev = &in;
    in_tag.vlan_id = 200;
    ether_addr_copy(in_tag.dev_addr, in.dev_addr);
    reverse_route6.dst.dev = &in_tag;
    encap_actions(1, NULL, 0);
    encap_keys((const u16[]){ 200 }, 1);
    assert(cls.nf_mtu == 1500);
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.in_logical == &in_tag);
    in.mtu = 9000;
    assert(ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    out.mtu = cls.nf_mtu = 9000;
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 9000);
    out.mtu = cls.nf_mtu = 1500;
    tcp_flow();
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    udp_flow();
    in.mtu = 1500;
    out.mtu = cls.nf_mtu = in_tag.mtu = 1492;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* Certain before RTNL as well: a VLAN device strips nothing. */
    assert(ft_mtu_refused(&cls, binding.dev));
    in.mtu = out.mtu = in_tag.mtu = 1500;
}

/* The retirement worker's match of what the route and policy notifiers noted,
 * alone: it marks, and asks for the scan as the worker does, without running
 * the scan that would take the marked out. */
static bool changes_matched(void)
{
    bool marked;

    cdx_ft_begin();
    marked = ft_changes_apply();
    if (marked)
        atomic_set(&ft_retire_scan, 1);
    cdx_ft_end();
    return marked;
}

static void test_ipsec_generation_retirement(void)
{
    fixture();
    xfrm_genid++;
    assert(ft_replace(&binding, &cls) == -EOPNOTSUPP);
    assert(handle.invalid && !ft_count && !live_hw && !allocated);
    for (unsigned sa = 0; sa < 2; sa++) {
        fixture();
        u64 before = sa ? ft_ipsec_invalidations : ft_ipsec_policy_invalidations;
        change_sa_on_add = sa;
        change_policy_on_add = !sa;
        assert(ft_replace(&binding, &cls) == -EIO);
        change_sa_on_add = change_policy_on_add = false;
        assert(handle.invalid && !ft_invalid && !ft_count && !live_hw && !allocated);
        assert(!ft_handle_refs && !ft_neighbour_refs && handle.refs == 1);
        assert((sa ? ft_ipsec_invalidations : ft_ipsec_policy_invalidations) == before + 1);
        /* A fresh generation can be admitted without rearming the backend. */
        handle = (struct nf_flow_offload_handle){ .refs = 1 };
        cls.nf_xfrm_genid = xfrm_genid;
        watched_handle = NULL;
        assert(ft_replace(&binding, &cls) == 0);
        /* Published and still current: Linux leaves this handle's policy
         * invalidation to the walk from here. */
        assert(watched_handle == &handle);
        struct net foreign = {0};
        struct xfrm_flowtable_change change = { .net = &foreign };
        unsigned kicks = mroute_kicks;
        u64 changes = ft_mr_xfrm_changes;
        ft_neigh_event(NULL, NETEVENT_XFRM_POLICY_UPDATE, &change);
        assert(!handle.invalid && mroute_kicks == kicks && ft_mr_xfrm_changes == changes);
        /* A policy of the other family, one whose selector names none of
         * the direction's tuples, or an XFRM interface's, which only a
         * lookup naming that interface selects, cannot change what
         * admission concluded: the direction stays installed, and so does
         * its next offer, which still carries the flow's creation
         * generation. */
        struct xfrm_policy other_family = { .family = AF_INET6 };
        struct xfrm_policy elsewhere = { .family = AF_INET,
            .selector = { .daddr.ip = htonl(0xcb007109), .prefixlen_d = 32 } };
        struct xfrm_policy other_proto = { .family = AF_INET,
            .selector = { .proto = IPPROTO_TCP } };
        struct xfrm_policy interface = { .family = AF_INET, .if_id = 7,
            .selector = { .daddr.ip = htonl(0xc6336402), .prefixlen_d = 32 } };
        const struct xfrm_policy *unrelated[] = { &other_family, &elsewhere, &other_proto,
                                                  &interface };
        change.net = &init_net;
        for (unsigned i = 0; i < ARRAY_SIZE(unrelated); i++) {
            change.pol = unrelated[i];
            xfrm_genid++;
            ft_neigh_event(NULL, NETEVENT_XFRM_POLICY_UPDATE, &change);
            assert(work_queued_retire && !changes_matched());
            assert(!handle.invalid && ft_count == 1);
        }
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
        assert(!handle.invalid && ft_count == 1);
        /* Every routed group is asked again all the same: an output policy
         * can govern a multicast copy, which nothing else would report. */
        assert(mroute_kicks == kicks + ARRAY_SIZE(unrelated) &&
               ft_mr_xfrm_changes == changes + ARRAY_SIZE(unrelated));
        /* What can select the direction retires it: a selector naming its
         * destination, by itself or as the reverse direction's source, one
         * bounded by a mark, which the walk cannot judge, and a change no
         * single policy bounds. Each is noted by the notifier and matched by
         * the retirement worker, here without the scan that would take the
         * direction out. */
        struct xfrm_policy covering[] = {
            { .family = AF_INET, .selector = { .daddr.ip = htonl(0xc6336402), .prefixlen_d = 32 } },
            { .family = AF_INET, .selector = { .saddr.ip = htonl(0xc6336402), .prefixlen_s = 32 } },
            { .family = AF_INET, .selector = { .proto = IPPROTO_UDP } },
            { .family = AF_INET6, .mark = { 0x44, 0xff } },
        };
        for (unsigned i = 0; i <= ARRAY_SIZE(covering); i++) {
            change.pol = i < ARRAY_SIZE(covering) ? &covering[i] : NULL;
            u64 retired = ft_ipsec_policy_invalidations;
            handle.invalid = false;
            ft_neigh_event(NULL, NETEVENT_XFRM_POLICY_UPDATE, &change);
            assert(!handle.invalid && changes_matched());
            assert(handle.invalid && ft_count == 1);
            assert(ft_ipsec_policy_invalidations == retired + 1);
        }
        assert(mroute_kicks == kicks + ARRAY_SIZE(unrelated) + ARRAY_SIZE(covering) + 1);
        ft_retire_workfn(NULL);
        assert(!ft_count && !live_hw && !allocated && !ft_handle_refs && !ft_neighbour_refs);
    }
}

/* Every tuple admission asks policy about, for a direction translated at both
 * ends: a selector naming exactly one of them -- addresses and ports --
 * covers the direction, and the same addresses under other ports do not. What
 * the selector cannot bound covers it whatever the selector says. */
/* What the worker asks of a direction about a policy change noted from @pol. */
static bool policy_covers(const struct xfrm_policy *pol, const struct cdx_ft_rule *r)
{
    struct ft_policy_change change;
    struct flowi fl;

    memset(&fl, 0, sizeof(fl));
    ft_policy_change_of(pol, &change);
    return ft_policy_covers(&change, r, &fl);
}

static void test_policy_covers_tuples(void)
{
    struct cdx_ft_rule r;
    const __be32 a = htonl(0x0a000001), b = htonl(0x0a000002);
    const __be32 c = htonl(0x0a000003), d = htonl(0x0a000004);
    const struct { __be32 s, d; __be16 sp, dp; } tuples[] = {
        { c, d, htons(3000), htons(4000) },    /* what leaves */
        { a, d, htons(1000), htons(4000) },    /* between the translations */
        { b, a, htons(2000), htons(1000) },    /* the reverse direction's */
        { d, c, htons(4000), htons(3000) },    /* received, reverse direction */
        { a, b, htons(1000), htons(2000) },    /* received */
    };

    memset(&r, 0, sizeof(r));
    r.family = AF_INET;
    r.proto = IPPROTO_UDP;
    r.src.ip = a; r.dst.ip = b; r.sport = htons(1000); r.dport = htons(2000);
    r.new_src.ip = c; r.new_dst.ip = d; r.new_sport = htons(3000); r.new_dport = htons(4000);
    for (unsigned i = 0; i < ARRAY_SIZE(tuples); i++) {
        struct xfrm_policy pol = { .family = AF_INET, .selector = {
            .saddr.ip = tuples[i].s, .daddr.ip = tuples[i].d, .prefixlen_s = 32, .prefixlen_d = 32,
            .sport = tuples[i].sp, .dport = tuples[i].dp, .sport_mask = 0xffff, .dport_mask = 0xffff,
            .proto = IPPROTO_UDP } };
        assert(policy_covers(&pol, &r));
        pol.selector.sport = htons(9);
        assert(!policy_covers(&pol, &r));
        pol.selector.sport = tuples[i].sp;
        pol.selector.proto = IPPROTO_TCP;
        assert(!policy_covers(&pol, &r));
    }
    /* Addresses no tuple pairs that way are no selection either. */
    struct xfrm_policy across = { .family = AF_INET, .selector = {
        .saddr.ip = b, .daddr.ip = d, .prefixlen_s = 32, .prefixlen_d = 32 } };
    assert(!policy_covers(&across, &r));
    /* A default (no policy), a mark or an interface in the key, and a
     * tunnelled direction cover it whatever the selector names -- even a
     * policy of the other family. */
    struct xfrm_policy other = { .family = AF_INET6 };
    assert(!policy_covers(&other, &r));
    assert(policy_covers(NULL, &r));
    other.mark.v = 1; assert(policy_covers(&other, &r)); other.mark.v = 0;
    other.mark.m = 0xff; assert(policy_covers(&other, &r)); other.mark.m = 0;
    other.selector.ifindex = 3; assert(policy_covers(&other, &r)); other.selector.ifindex = 0;
    r.out_tunnel.present = true; assert(policy_covers(&other, &r)); r.out_tunnel.present = false;
    r.in_tunnel.present = true; assert(policy_covers(&other, &r)); r.in_tunnel.present = false;
    assert(!policy_covers(&other, &r));
    /* An XFRM interface's policy (an if_id) is selected only by a lookup
     * naming that interface, and no lookup a direction is admitted on names
     * one: it covers nothing, not even a direction its selector names
     * exactly, whatever else it carries -- a mark, an interface, a
     * tunnelled direction (A463). */
    struct xfrm_policy xfrmi = { .family = AF_INET, .if_id = 7, .selector = {
        .saddr.ip = a, .daddr.ip = b, .prefixlen_s = 32, .prefixlen_d = 32 } };
    assert(!policy_covers(&xfrmi, &r));
    xfrmi.mark.v = 1; xfrmi.mark.m = 0xff; assert(!policy_covers(&xfrmi, &r));
    xfrmi.selector.ifindex = 3; assert(!policy_covers(&xfrmi, &r));
    r.out_tunnel.present = true; assert(!policy_covers(&xfrmi, &r)); r.out_tunnel.present = false;
    r.in_tunnel.present = true; assert(!policy_covers(&xfrmi, &r)); r.in_tunnel.present = false;
    xfrmi.if_id = 0; assert(policy_covers(&xfrmi, &r));
}

/* A469: a dependency notifier runs under ft_watch_lock, with bottom halves
 * off, while every neighbour and FDB notifier spins on the same lock; patch
 * 140 raises one route event per alias, so a table flush is as many events as
 * routes. What an event costs under that lock must not grow with the table,
 * and a storm of them must cost a bounded total -- while what they do affect
 * is retired exactly as before.
 *
 * The directions are IPv4, from 10.0.0.1 onwards to the fixture's
 * destination, each a generation of its own: every seventh sent through SA
 * 0x31 and every eleventh received through SA 0x32. */
#define SCALE_SA_OUT 0x31
#define SCALE_SA_IN 0x32
static struct nf_flow_offload_handle scale_handles[CDX_FT_MAX_ENTRIES];
static unsigned scale_count;

static bool scale_sends(unsigned i) { return i % 7 == 3; }
static bool scale_receives(unsigned i) { return i % 11 == 4; }

static void scale_install(unsigned n)
{
    fixture();
    for (unsigned i = 0; i < n; i++) {
        cls.cookie = 1000 + i;
        ik.src = htonl(0x0a000001 + i);
        scale_handles[i] = (struct nf_flow_offload_handle){ .refs = 1 };
        cls.nf_handle = &scale_handles[i];
        xfrm_policies = scale_sends(i) || scale_receives(i);
        ipsec_sa = scale_sends(i) ? SCALE_SA_OUT : 0;
        ipsec_in_sa = scale_receives(i) ? SCALE_SA_IN : 0;
        assert(ft_replace(&binding, &cls) == 0);
    }
    xfrm_policies = false;
    ipsec_sa = ipsec_in_sa = 0;
    scale_count = n;
    assert(ft_count == n);
}

/* The retirement worker, as the workqueue would run it: until it stops
 * asking for itself. */
static void scale_drain(void)
{
    while (work_queued_retire) {
        work_queued_retire = false;
        ft_retire_workfn(NULL);
    }
}

static struct cdx_ft_entry *scale_entry(unsigned i)
{
    struct cdx_ft_entry *e;

    cls.cookie = 1000 + i;
    e = ft_find(&binding, cls.cookie);
    assert(!e || e->owner == &e->nf_owner.owner);
    return e;
}

static void scale_remove(void)
{
    for (unsigned i = 0; i < scale_count; i++) {
        struct cdx_ft_entry *e = scale_entry(i);

        if (e)
            assert(ft_remove(e) == 0);
        assert(scale_handles[i].refs == 1);
    }
    assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated && !live_hw);
    cls.nf_handle = &handle;
    scale_count = 0;
}

enum { SCALE_ROUTE4, SCALE_ROUTE6, SCALE_POLICY, SCALE_SA, SCALE_MTU, SCALE_UPPER,
       SCALE_EVENTS };
static const char *const scale_names[SCALE_EVENTS] = {
    "IPv4 route", "IPv6 route", "policy", "SA delete", "device MTU", "device upper" };

/* What each event costs under ft_watch_lock when it affects none of n
 * directions; and that, run through the worker, it retired none. */
static void scale_idle_costs(unsigned n, unsigned long cost[SCALE_EVENTS])
{
    struct netevent_ipv4_route r4 = { .net = &init_net, .dst = htonl(0xcb007100), .prefixlen = 24 };
    struct netevent_ipv6_route r6 = { .net = &init_net, .dst = addr6(0x20010db8, 0),
                                      .prefixlen = 32 };
    struct xfrm_policy elsewhere = { .family = AF_INET,
        .selector = { .daddr.ip = htonl(0xcb007109), .prefixlen_d = 32 } };
    struct xfrm_flowtable_change change = { .net = &init_net, .pol = &elsewhere };
    struct netdev_notifier_info mtu = { .dev = &decoy };
    struct netdev_notifier_changeupper_info joined = { .info.dev = &decoy, .upper_dev = &br,
                                                       .linking = true };
    unsigned long before;

    scale_install(n);
#define SCALE_COST(i, call) do { before = watch_visits; call; cost[i] = watch_visits - before; } while (0)
    SCALE_COST(SCALE_ROUTE4, ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &r4));
    SCALE_COST(SCALE_ROUTE6, ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &r6));
    SCALE_COST(SCALE_POLICY, ft_neigh_event(NULL, NETEVENT_XFRM_POLICY_UPDATE, &change));
    SCALE_COST(SCALE_SA, ft_ipsec_retire_sa(0x77));
    SCALE_COST(SCALE_MTU, ft_netdev_event(NULL, NETDEV_CHANGEMTU, &mtu));
    SCALE_COST(SCALE_UPPER, ft_netdev_event(NULL, NETDEV_CHANGEUPPER, &joined));
#undef SCALE_COST
    scale_drain();
    assert(ft_count == n);
    for (unsigned i = 0; i < n; i++)
        assert(!scale_handles[i].invalid);
    scale_remove();
}

static void test_dependency_event_scale(void)
{
    unsigned long small[SCALE_EVENTS], full[SCALE_EVENTS];
    bool flat = true;

    /* An event that affects nothing costs the same at a thousand directions
     * as at a full table, and next to nothing at either. */
    scale_idle_costs(1000, small);
    scale_idle_costs(CDX_FT_MAX_ENTRIES, full);
    for (unsigned i = 0; i < SCALE_EVENTS; i++) {
        if (small[i] != full[i] || full[i] > 4) {
            fprintf(stderr, "A469: %s visits %lu nodes under ft_watch_lock at 1000 "
                    "directions, %lu at %u\n", scale_names[i], small[i], full[i],
                    CDX_FT_MAX_ENTRIES);
            flat = false;
        }
    }
    assert(flat);

    /* A flush of sixty-four routes, none of them any direction's, costs
     * nothing under the lock and one look at each direction in all; one of
     * sixty-four that cover half the table retires exactly that half, and
     * costs no walk of the table per route. */
    for (unsigned covering = 0; covering < 2; covering++) {
        unsigned long watch, locked;

        scale_install(CDX_FT_MAX_ENTRIES);
        watch = watch_visits;
        locked = locked_visits;
        for (unsigned r = 0; r < 64; r++) {
            struct netevent_ipv4_route flush = { .net = &init_net, .prefixlen = 24,
                .dst = htonl((covering ? 0x0a000000 : 0xac100000) + (r << 8)) };

            ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &flush);
        }
        if (watch_visits - watch > 64 * 4)
            fprintf(stderr, "A469: a 64-route flush visits %lu nodes under ft_watch_lock\n",
                    watch_visits - watch);
        assert(watch_visits - watch <= 64 * 4);
        scale_drain();
        if (locked_visits - locked > 4 * CDX_FT_MAX_ENTRIES)
            fprintf(stderr, "A469: a 64-route flush visits %lu nodes in all\n",
                    locked_visits - locked);
        assert(locked_visits - locked <= 4 * CDX_FT_MAX_ENTRIES);
        for (unsigned i = 0; i < CDX_FT_MAX_ENTRIES; i++) {
            /* 10.0.0.0/18 holds the first 16383 sources: 10.0.0.1 up to
             * 10.0.63.255. */
            bool dead = covering && 0x0a000001 + i < 0x0a004000;

            assert(scale_handles[i].invalid == dead && !scale_entry(i) == dead);
        }
        assert(ft_count == CDX_FT_MAX_ENTRIES - (covering ? 0x3fff : 0));
        scale_remove();
    }

    /* Each kind of event retires exactly what it did before. An SA going
     * away retires every direction sent or received through it, at once,
     * before its handle can be reused, at a cost of those directions; a
     * route, what leaves for it or arrives from it; a policy, what its
     * selector can choose; a device, what uses it. */
    {
        struct netevent_ipv4_route r4 = { .net = &init_net, .dst = htonl(0x0a000100),
                                          .prefixlen = 24 };
        struct xfrm_policy one = { .family = AF_INET,
            .selector = { .saddr.ip = htonl(0x0a000205), .prefixlen_s = 32 } };
        struct xfrm_flowtable_change change = { .net = &init_net, .pol = &one };
        struct netdev_notifier_info mtu = { .dev = &out };
        u64 retired = ft_route_invalidations + ft_ipsec_invalidations +
                      ft_ipsec_policy_invalidations;
        u64 mtus = ft_mtu_invalidations;
        unsigned sends = 0, receives = 0, dead = 0, before;

        scale_install(1000);
        for (unsigned i = 0; i < 1000; i++) {
            sends += scale_sends(i);
            receives += scale_receives(i);
        }
        before = watch_visits;
        ft_ipsec_retire_sa(SCALE_SA_OUT);
        assert(watch_visits - before <= sends + 4);
        for (unsigned i = 0; i < 1000; i++)
            assert(scale_handles[i].invalid == scale_sends(i));
        before = watch_visits;
        ft_ipsec_retire_sa(SCALE_SA_IN);
        assert(watch_visits - before <= receives + 4);
        for (unsigned i = 0; i < 1000; i++)
            assert(scale_handles[i].invalid == (scale_sends(i) || scale_receives(i)));
        ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &r4);
        ft_neigh_event(NULL, NETEVENT_XFRM_POLICY_UPDATE, &change);
        scale_drain();
        for (unsigned i = 0; i < 1000; i++) {
            u32 src = 0x0a000001 + i;
            bool gone = scale_sends(i) || scale_receives(i) ||
                        (src & 0xffffff00) == 0x0a000100 || src == 0x0a000205;

            assert(scale_handles[i].invalid == gone && !scale_entry(i) == gone);
            dead += gone;
        }
        assert(ft_count == 1000 - dead);
        assert(ft_route_invalidations + ft_ipsec_invalidations +
               ft_ipsec_policy_invalidations == retired + dead);
        /* The device every direction leaves by retires the rest, and only
         * at their cost. */
        before = watch_visits;
        ft_netdev_event(NULL, NETDEV_CHANGEMTU, &mtu);
        assert(watch_visits - before <= 1000 - dead + 4);
        scale_drain();
        assert(!ft_count && ft_mtu_invalidations == mtus + 1000 - dead);
        scale_remove();
    }
}

/* What the route and policy notifiers note between two runs of the worker,
 * and the records an admission makes. The set coalesces, and past its room
 * merges what it holds into prefixes that cover it, which retires more but
 * never less, still in one walk; one run of the worker consumes it. A record
 * lives exactly as long as a published direction depends on it, and an
 * admission refused while making its records gives back those it made. */
static void test_dependency_changes(void)
{
    struct xfrm_policy pol = { .family = AF_INET,
        .selector = { .daddr.ip = htonl(0xcb007109), .prefixlen_d = 32 } };
    union nf_inet_addr a;
    unsigned long watch, locked;

    /* A prefix holding the noted ones replaces them, one inside a noted one
     * adds nothing, and each is kept as its first address; the other
     * family's are its own. */
    fixture();
    assert(!ft_changes.routes[0] && !ft_changes.routes[1]);
    a = v4(htonl(0x0a000180)); ft_route_changed(AF_INET, &a, 25);
    a = v4(htonl(0x0a000100)); ft_route_changed(AF_INET, &a, 24);
    assert(ft_changes.routes[0] == 1 && ft_changes.route[0][0].prefixlen == 24);
    a = v4(htonl(0x0a0001ff)); ft_route_changed(AF_INET, &a, 32);
    assert(ft_changes.routes[0] == 1);
    a = v4(htonl(0x0a020304)); ft_route_changed(AF_INET, &a, 16);
    assert(ft_changes.routes[0] == 2 && is4(&ft_changes.route[0][1].dst, htonl(0x0a020000)));
    memset(&a, 0, sizeof(a));
    a.in6 = addr6(0x20010db8, 7);
    ft_route_changed(AF_INET6, &a, 32);
    assert(ft_changes.routes[1] == 1 && !ft_changes.route[1][0].dst.ip6[3]);
    /* A selector noted already is not noted again; a change no selector
     * bounds stands for every policy. */
    ft_policy_changed(&pol);
    ft_policy_changed(&pol);
    assert(ft_changes.policies == 1 && !ft_changes.any_policy);
    ft_policy_changed(NULL);
    assert(ft_changes.any_policy && work_queued_retire);
    /* One run takes it all over. */
    assert(!changes_matched());
    assert(!ft_changes.routes[0] && !ft_changes.routes[1] && !ft_changes.policies &&
           !ft_changes.any_policy && !ft_changes.every);
    /* A policy with an if_id selects no admissible direction (A463): however
     * many of them change, none is noted, none fills the set into any
     * policy, and none queues a run. */
    {
        struct xfrm_policy xfrmi = pol;

        xfrmi.if_id = 7;
        work_queued_retire = false;
        for (unsigned p = 0; p <= FT_POLICY_CHANGES; p++) {
            xfrmi.selector.daddr.ip = htonl(0xcb007100 + p);
            ft_policy_changed(&xfrmi);
        }
        assert(!ft_changes.policies && !ft_changes.any_policy && !work_queued_retire);
    }

    /* Past its room a family's set merges the two neighbours sharing the
     * longest prefix: one /24 past 256 noted ones of 172.16/16 merges
     * 172.16.0.0/24 and 172.16.1.0/24 into their /23 and keeps every other
     * as it was, the new one included; everything noted stays covered, and
     * nothing past it is. Past their room the policies are any policy. */
    for (unsigned r = 0; r < FT_ROUTE_CHANGES; r++) {
        a = v4(htonl(0xac100000 + (r << 8)));
        ft_route_changed(AF_INET, &a, 24);
    }
    assert(ft_changes.routes[0] == FT_ROUTE_CHANGES);
    a = v4(htonl(0xc0a80500)); ft_route_changed(AF_INET, &a, 24);
    assert(ft_changes.routes[0] == FT_ROUTE_CHANGES);
    assert(is4(&ft_changes.route[0][0].dst, htonl(0xac100000)) &&
           ft_changes.route[0][0].prefixlen == 23);
    assert(is4(&ft_changes.route[0][1].dst, htonl(0xac100200)) &&
           ft_changes.route[0][1].prefixlen == 24);
    assert(is4(&ft_changes.route[0][FT_ROUTE_CHANGES - 1].dst, htonl(0xc0a80500)) &&
           ft_changes.route[0][FT_ROUTE_CHANGES - 1].prefixlen == 24);
    for (unsigned r = 0; r < FT_ROUTE_CHANGES; r++) {
        a = v4(htonl(0xac100001 + (r << 8)));
        assert(ft_route_covered(&ft_changes, AF_INET, &a));
    }
    a = v4(htonl(0xc0a80509)); assert(ft_route_covered(&ft_changes, AF_INET, &a));
    a = v4(htonl(0xc0a80609)); assert(!ft_route_covered(&ft_changes, AF_INET, &a));
    a = v4(htonl(0x0a000001)); assert(!ft_route_covered(&ft_changes, AF_INET, &a));
    /* One the merged prefix holds adds nothing. */
    a = v4(htonl(0xac100180)); ft_route_changed(AF_INET, &a, 25);
    assert(ft_changes.routes[0] == FT_ROUTE_CHANGES && !ft_changes.routes[1]);
    for (unsigned p = 0; p <= FT_POLICY_CHANGES; p++) {
        pol.selector.daddr.ip = htonl(0xcb007100 + p);
        ft_policy_changed(&pol);
    }
    assert(ft_changes.policies == FT_POLICY_CHANGES && ft_changes.any_policy);
    /* The SA watches are asked of the same set, once each: a peer under a
     * merged prefix follows its route, one past them does not. */
    ipsec_route_peer_family = AF_INET;
    ipsec_route_peer = v4(htonl(0xac100109));
    assert(!changes_matched() && ipsec_route_peer_covered);
    a = v4(htonl(0xac100000)); ft_route_changed(AF_INET, &a, 24);
    ipsec_route_peer = v4(htonl(0xac100109));
    assert(!changes_matched() && !ipsec_route_peer_covered);
    ipsec_route_peer_family = 0;

    /* So a flood of /32s past the room -- every other source of the first
     * 600 directions -- retires each direction a noted route covers and the
     * few the merges reach next to them, in one walk with nothing walked
     * under the lock, and none further: 10.0.3.0 onwards stays. */
    scale_install(1000);
    watch = watch_visits;
    locked = locked_visits;
    for (unsigned k = 0; k < 300; k++) {
        struct netevent_ipv4_route flood = { .net = &init_net, .prefixlen = 32,
                                             .dst = htonl(0x0a000001 + 2 * k) };

        ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &flood);
    }
    assert(watch_visits == watch);
    scale_drain();
    assert(locked_visits - locked <= 4 * 1000);
    for (unsigned i = 0; i < 1000; i++) {
        if (i < 600 && !(i & 1))
            assert(scale_handles[i].invalid);
        if (0x0a000001 + i >= 0x0a000300)
            assert(!scale_handles[i].invalid && scale_entry(i));
    }
    scale_remove();
    /* And a flood of either family that holds nothing of an IPv6 direction
     * leaves it alone; its own prefix retires it. */
    fixture6();
    assert(ft_replace(&binding, &cls) == 0);
    for (unsigned r = 0; r <= FT_ROUTE_CHANGES; r++) {
        struct netevent_ipv4_route flood = { .net = &init_net, .prefixlen = 32,
                                             .dst = htonl(0xac100000 + r) };
        struct netevent_ipv6_route flood6 = { .net = &init_net, .prefixlen = 128,
                                              .dst = addr6(0x20010db8, r) };

        ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &flood);
        ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &flood6);
    }
    ft_retire_workfn(NULL);
    assert(!handle.invalid && ft_count == 1);
    {
        struct netevent_ipv6_route own = { .net = &init_net, .prefixlen = 64,
                                           .dst = addr6(0xfc00beef, 0) };

        ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &own);
    }
    ft_retire_workfn(NULL);
    assert(handle.invalid && !ft_count && !allocated);

    /* A direction admitted after a change was noted and before the worker
     * matched it is matched with the rest: retired if it depends on the
     * noted prefix, left alone if it does not. */
    {
        struct nf_flow_offload_handle later = { .refs = 1 };
        struct netevent_ipv4_route noted = { .net = &init_net, .dst = htonl(0x0a090000),
                                             .prefixlen = 16 };

        fixture();
        ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &noted);
        assert(work_queued_retire);
        ik.src = htonl(0x0a090001);
        assert(ft_replace(&binding, &cls) == 0);
        cls.cookie++; ik.src = htonl(0x0a080001); cls.nf_handle = &later;
        assert(ft_replace(&binding, &cls) == 0 && ft_count == 2);
        assert(!handle.invalid && !later.invalid);
        ft_retire_workfn(NULL);
        assert(handle.invalid && !later.invalid && ft_count == 1);
        assert(ft_find(&binding, cls.cookie));
        assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
        assert(!ft_count && !allocated && later.refs == 1);
        cls.nf_handle = &handle;
    }

    /* A record two directions share stays until the second goes, and counts
     * the part its device plays in each. */
    {
        struct nf_flow_offload_handle other = { .refs = 1 };
        struct ft_dep *port;

        fixture();
        assert(ft_replace(&binding, &cls) == 0);
        cls.cookie++; pk.src++; cls.nf_handle = &other;
        assert(ft_replace(&binding, &cls) == 0 && dep_records() == 2);
        port = ft_dep_find(FT_DEP_DEV, (unsigned long)&out);
        assert(port && port->roles[FT_DEV_PORT] == 2 && !port->roles[FT_DEV_NAMED]);
        assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
        assert(ft_dep_find(FT_DEP_DEV, (unsigned long)&out) == port && port->roles[FT_DEV_PORT] == 1);
        cls.cookie--;
        assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
        assert(!dep_records() && !allocated && other.refs == 1);
        cls.nf_handle = &handle;
    }
    /* Refused at its links, at its first record and at its second: nothing
     * is left of any, the record it had made included. */
    for (unsigned nth = 2; nth <= 4; nth++) {
        fixture();
        allocation_fail_nth = nth;
        assert(ft_replace(&binding, &cls) == -ENOMEM);
        assert(!allocation_fail_nth && !ft_count && !dep_records() && !allocated);
        assert(handle.refs == 1 && !ft_handle_refs && !ft_neighbour_refs && !in.refs && !out.refs);
    }
}

static void test_selective_routes(void)
{
    struct nf_flow_offload_handle contexts[2] = { { .refs = 1 }, { .refs = 1 } };
    struct cdx_ft_entry *entries[4];
    struct net other_net;
    struct netevent_ipv4_route event = { .net = &init_net, .dst = htonl(0xc0000202), .prefixlen = 32 };
    struct fib_notifier_info info = { .family = AF_INET };
    u64 invalidations = ft_route_invalidations, errors = ft_errors;

    fixture();
    for (unsigned i = 0; i < 4; i++) {
        __be32 address = htonl(i < 2 ? 0xc0000202 : 0xcb007102);
        ik.src = i & 1 ? htonl(0xc6336402) : address;
        ik.dst = i & 1 ? address : htonl(0xc6336402);
        cls.nf_handle = &contexts[i / 2]; cls.cookie = 6000 + i; cls.nf_dir = i & 1;
        route.rt_gw_family = AF_INET; route.rt_gw4 = gateway.primary_key.ip;
        assert(ft_replace(&binding, &cls) == 0);
        entries[i] = ft_find(&binding, cls.cookie);
        entries[i]->hw->stats.packets = 20 + i;
    }
    for (unsigned e = FIB_EVENT_ENTRY_REPLACE; e <= FIB_EVENT_ENTRY_DEL; e++)
        assert(ft_fib_event(NULL, e, &info) == NOTIFY_DONE && !ft_invalid);
    event.net = &other_net;
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event);
    event.net = &init_net; event.dst = htonl(0xc0000203);
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event);
    ft_retire_workfn(NULL);
    assert(!contexts[0].invalid && !contexts[1].invalid && ft_count == 4);
    /* A more-specific addition has no old-route pointer. It still marks both
     * directions, including the opposite direction's destination: noted by
     * the notifier, the second time as the same change, and matched by the
     * retirement worker, whose run takes out what that marks. */
    event.dst = htonl(0xc0000202);
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event);
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event);
    assert(!contexts[0].invalid && work_queued_retire);
    ft_retire_workfn(NULL);
    assert(contexts[0].invalid && !contexts[1].invalid && !ft_invalid);
    assert(ft_route_invalidations == invalidations + 1);
    /* Each retired direction had counted since its last report, and
     * reported it through the generation's handle on its way out. */
    assert(ft_count == 2 && contexts[0].refs == 1 && contexts[1].refs == 3);
    assert(contexts[0].packets[0] == 20 && contexts[0].packets[1] == 21 && !contexts[1].reports);
    cls.nf_handle = &contexts[0];
    cls.cookie = 6000; destroy_finds_retired();
    cls.cookie = 6001; destroy_finds_retired();
    for (unsigned i = 2; i < 4; i++) {
        assert(ft_find(&binding, 6000 + i) == entries[i]);
        assert(entries[i]->hw->stats.packets == 20 + i);
    }
    /* Partial hardware admission must also match its missing reverse route. */
    assert(ft_remove(entries[3]) == 0);
    event.dst = htonl(0xcb007100); event.prefixlen = 24;
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event);
    ft_retire_workfn(NULL);
    assert(contexts[1].invalid);
    assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && ft_errors == errors);
    assert(ft_route_invalidations == invalidations + 2);
    /* The direction removed by hand reported as it went, the other as the
     * walk took it out. */
    assert(contexts[1].refs == 1 && contexts[1].packets[0] == 22 && contexts[1].packets[1] == 23);
    cls.nf_handle = &contexts[1];
    cls.cookie = 6002; destroy_finds_retired();
    cls.cookie = 6003; destroy_finds_retired();
    assert(!allocated);
    cls.nf_dir = 0;

    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    event.dst = 0; event.prefixlen = 0;
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event);
    ft_retire_workfn(NULL);
    assert(handle.invalid && !ft_count && !ft_invalid);
    event.prefixlen = 33;
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event);
    assert(ft_invalid); ft_invalid = 0;

    /* A routing rule, in either family, can move any flow and any SA's outer
     * path, with no prefix to scope it: every flow is retired and every SA
     * asked again, and admission and the bindings stay up. A family this
     * adapter forwards for neither of is ignored outright. IPv4's nexthop
     * sync has cases of its own (test_nexthop_single_path() onwards). */
    static const struct { unsigned long event; int family; u64 *counter; } policy[] = {
        { FIB_EVENT_RULE_ADD, AF_INET, &ft_route_invalidations },
        { FIB_EVENT_RULE_DEL, AF_INET, &ft_route_invalidations },
        { FIB_EVENT_RULE_ADD, AF_INET6, &ft_route_invalidations },
        { FIB_EVENT_RULE_DEL, AF_INET6, &ft_route_invalidations },
    };
    for (unsigned i = 0; i < ARRAY_SIZE(policy); i++) {
        fixture();
        struct nf_flow_offload_handle other = { .refs = 1 };
        u64 counted = *policy[i].counter, rearms = ft_rearms;
        unsigned marked = ipsec_marked_all, bound = ft_bound;
        assert(ft_replace(&binding, &cls) == 0);
        cls.cookie++; pk.src++; cls.nf_handle = &other;
        assert(ft_replace(&binding, &cls) == 0);
        info.family = AF_BRIDGE;
        ft_fib_event(NULL, policy[i].event, &info);
        assert(!handle.invalid && !other.invalid && !ft_invalid && ipsec_marked_all == marked);
        /* Two of them in a row are one change to the retirement worker:
         * one walk marks both flows, and the SAs are asked again once. */
        info.family = policy[i].family;
        ft_fib_event(NULL, policy[i].event, &info);
        ft_fib_event(NULL, policy[i].event, &info);
        assert(!handle.invalid && !other.invalid && work_queued_retire);
        ft_retire_workfn(NULL);
        assert(handle.invalid && other.invalid && !ft_invalid);
        assert(*policy[i].counter == counted + 2 && ipsec_marked_all == marked + 1);
        assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated);
        assert(handle.refs == 1 && other.refs == 1);
        assert(ft_bound == bound && ft_rearms == rearms);
    }
    info.family = AF_BRIDGE;

    /* Queued admission may carry one current and one stale route. Refuse and
     * invalidate the entire generation before any hardware allocation. */
    for (unsigned which = 0; which < 4; which++) {
        fixture();
        if (which == 0) route.dst.valid = false;
        if (which == 1) reverse_route.dst.valid = false;
        if (which == 2) cls.nf_dst = NULL;
        if (which == 3) cls.nf_dst_reverse = NULL;
        assert(ft_replace(&binding, &cls) == -EOPNOTSUPP);
        assert(handle.invalid && handle.refs == 1 && !ft_handle_refs && !allocated && !live_hw);
    }
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    reverse_route.dst.valid = false;
    assert(ft_replace(&binding, &cls) == -EOPNOTSUPP);
    ft_retire_workfn(NULL);
    assert(handle.invalid && !ft_count && !ft_handle_refs && !ft_neighbour_refs && !out.refs);
    assert(ft_installs == ft_deletes && ft_errors == errors);
}

/* IPv4 synchronizes the nexthops built into its routes as a device or an
 * address comes and goes (fib_sync_down_dev(), fib_sync_up()), one event per
 * nexthop, and only IPv4 lookups read them (A505). A route's only nexthop
 * dead changes only what that route answered, all of which left by its
 * device: the device's own event and the dead route's flush, raised in the
 * same transition, retire those, and the nexthop event retires nothing
 * itself. One gone link-down, one of several dying and one reviving each move
 * lookups nothing names: every direction that looks an IPv4 route up is
 * retired and every SA with an IPv4 peer asked again, and nothing of IPv6,
 * which reports its own routes. */
#define NH_DEAD (RTNH_F_DEAD | RTNH_F_LINKDOWN)

/* One nexthop of a route built with @nhs of them, reported as the sync leaves
 * its flags: dead and link-down for a device down, gone or out of addresses,
 * link-down alone for a carrier lost, neither once revived -- taken again by
 * lookups that passed it over. */
static void nh_sync(unsigned long event, int nhs, unsigned char flags)
{
    struct fib_info fi = { .fib_nhs = nhs };
    struct fib_nh nh = { .nh_parent = &fi, .fib_nh_flags = flags };
    struct fib_nh_notifier_info info = { .info.family = AF_INET, .fib_nh = &nh,
                                         .revived = event == FIB_EVENT_NH_ADD };

    assert(ft_fib_event(NULL, event, &info.info) == NOTIFY_DONE);
}

/* What fib_flush() notes of a route that died with its only nexthop: the
 * subnet the fixture's IPv4 destination is on. */
static void nh_flushed(void)
{
    struct netevent_ipv4_route flushed = { .net = &init_net, .dst = htonl(0xc6336400),
                                           .prefixlen = 24 };

    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &flushed);
}

/* Out of the hardware by its own means: removed while still valid. */
static void nh_kept(void)
{
    assert(!handle.invalid && ft_count == 1 && !ft_invalid);
    assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
    assert(!ft_count && !allocated && handle.refs == 1);
}

/* A route's only nexthop dead, on its own: no flow retired, of either
 * family, and no SA asked. */
static void test_nexthop_single_path(void)
{
    for (unsigned six = 0; six < 2; six++) {
        if (six) fixture6(); else fixture();
        assert(ft_replace(&binding, &cls) == 0);
        u64 links = ft_link_invalidations, routes = ft_route_invalidations;
        unsigned asked = ipsec_marked_route, all = ipsec_marked_all;
        nh_sync(FIB_EVENT_NH_DEL, 1, NH_DEAD);
        nh_sync(FIB_EVENT_NH_DEL, 1, NH_DEAD);
        ft_retire_workfn(NULL);
        assert(ft_link_invalidations == links && ft_route_invalidations == routes);
        assert(ipsec_marked_route == asked && ipsec_marked_all == all);
        nh_kept();
    }
    /* No other family raises these, and one that did would hand the chain
     * something else: unknown, it stops admission, as any unknown event. */
    struct fib_info fi = { .fib_nhs = 1 };
    struct fib_nh nh = { .nh_parent = &fi, .fib_nh_flags = NH_DEAD };
    struct fib_nh_notifier_info stray = { .info.family = AF_INET6, .fib_nh = &nh };
    ft_invalid = 0;
    ft_fib_event(NULL, FIB_EVENT_NH_DEL, &stray.info);
    assert(ft_invalid); ft_invalid = 0;
}

/* What does retire the flows through a dying nexthop's device. */
static void test_nexthop_dying_device(void)
{
    u64 links, routes;

    /* Down, or away: the close's NETDEV_GOING_DOWN takes every flow through
     * the device out of the hardware before NETDEV_DOWN's sync. */
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    links = ft_link_invalidations;
    device_event(&out, NETDEV_GOING_DOWN, false);
    assert(handle.invalid && !ft_count && ft_link_invalidations == links + 1);
    nh_sync(FIB_EVENT_NH_DEL, 1, NH_DEAD);
    nh_flushed();
    ft_retire_workfn(NULL);
    assert(ft_link_invalidations == links + 1 && !allocated && handle.refs == 1);

    /* Its last IPv4 address removed, the device staying up for IPv6: no
     * device event, but every route through it dies with its nexthop and is
     * flushed in the same RTNL hold, its prefix noted (patch 140). An IPv6
     * flow through the device stays; an IPv4 flow under the prefix is
     * retired as a route change. */
    fixture6();
    assert(ft_replace(&binding, &cls) == 0);
    nh_sync(FIB_EVENT_NH_DEL, 1, NH_DEAD);
    nh_flushed();
    ft_retire_workfn(NULL);
    nh_kept();
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    links = ft_link_invalidations; routes = ft_route_invalidations;
    nh_sync(FIB_EVENT_NH_DEL, 1, NH_DEAD);
    nh_flushed();
    ft_retire_workfn(NULL);
    assert(handle.invalid && !ft_count && !allocated && handle.refs == 1);
    assert(ft_route_invalidations == routes + 1 && ft_link_invalidations == links);
}

/* Carrier lost with ignore_routes_with_linkdown set: the routes through the
 * device stay, every lookup passing them over, unflushed, so no prefix is
 * noted. The device's NETDEV_CHANGE retires the flows that name it, of either
 * family. But a lookup such a route answered need not have named its device
 * -- an encrypted flow names its SA's -- so the link-down nexthop retires
 * every IPv4 direction, wherever it leaves, and asks the SAs with an IPv4
 * peer; an IPv6 flow through another device stays. */
static void test_nexthop_carrier_loss(void)
{
    union nf_inet_addr peer4 = v4(htonl(0xcb007101));
    unsigned asked;
    u64 links;

    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    links = ft_link_invalidations; asked = ipsec_marked_route;
    ipsec_route_peer_family = AF_INET; ipsec_route_peer = peer4; ipsec_route_peer_covered = false;
    decoy.carrier_lost = true;
    nh_sync(FIB_EVENT_NH_DEL, 1, RTNH_F_LINKDOWN);
    device_event(&decoy, NETDEV_CHANGE, false);
    decoy.carrier_lost = false;
    ft_retire_workfn(NULL);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    assert(ipsec_marked_route == asked + 1 && ipsec_route_peer_covered);
    assert(!ft_count && !allocated && handle.refs == 1);
    ipsec_route_peer_family = 0;

    fixture6();
    assert(ft_replace(&binding, &cls) == 0);
    links = ft_link_invalidations;
    decoy.carrier_lost = true;
    nh_sync(FIB_EVENT_NH_DEL, 1, RTNH_F_LINKDOWN);
    device_event(&decoy, NETDEV_CHANGE, false);
    decoy.carrier_lost = false;
    ft_retire_workfn(NULL);
    assert(ft_link_invalidations == links);
    nh_kept();

    /* Through the device itself, its own event retires either family,
     * counted once whatever else covers it. */
    for (unsigned six = 0; six < 2; six++) {
        if (six) fixture6(); else fixture();
        assert(ft_replace(&binding, &cls) == 0);
        links = ft_link_invalidations;
        out.carrier_lost = true;
        nh_sync(FIB_EVENT_NH_DEL, 1, RTNH_F_LINKDOWN);
        device_event(&out, NETDEV_CHANGE, false);
        out.carrier_lost = false;
        assert(handle.invalid && ft_link_invalidations == links + 1);
        ft_retire_workfn(NULL);
        assert(!ft_count && !allocated && handle.refs == 1 && ft_link_invalidations == links + 1);
    }
}

/* Every IPv4 direction retired, and every SA with an IPv4 peer asked again;
 * nothing of IPv6 but what looks an IPv4 route up. */
static void nexthop_broad(unsigned long event, int nhs, unsigned char flags)
{
    union nf_inet_addr peer4 = v4(htonl(0xcb007101)), peer6 = { .in6 = addr6(0x20010db8, 1) };
    struct nf_flow_offload_handle other = { .refs = 1 };
    u64 links, rearms = ft_rearms;
    unsigned asked, all, bound = ft_bound;

    /* An IPv6 flow and an SA with an IPv6 peer: neither. */
    fixture6();
    assert(ft_replace(&binding, &cls) == 0);
    links = ft_link_invalidations; asked = ipsec_marked_route; all = ipsec_marked_all;
    ipsec_route_peer_family = AF_INET6; ipsec_route_peer = peer6; ipsec_route_peer_covered = false;
    nh_sync(event, nhs, flags);
    ft_retire_workfn(NULL);
    assert(!handle.invalid && ft_link_invalidations == links);
    assert(ipsec_marked_route == asked + 1 && !ipsec_route_peer_covered && ipsec_marked_all == all);
    nh_kept();

    /* Two of them in a row are one change to the retirement worker: one
     * walk retires both IPv4 flows, each counted once, and asks the SA with
     * an IPv4 peer once. */
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    cls.cookie++; pk.src++; cls.nf_handle = &other;
    assert(ft_replace(&binding, &cls) == 0);
    links = ft_link_invalidations; asked = ipsec_marked_route;
    ipsec_route_peer_family = AF_INET; ipsec_route_peer = peer4; ipsec_route_peer_covered = false;
    nh_sync(event, nhs, flags);
    nh_sync(event, nhs, flags);
    assert(!handle.invalid && !other.invalid && work_queued_retire);
    ft_retire_workfn(NULL);
    assert(handle.invalid && other.invalid && !ft_invalid && ft_link_invalidations == links + 2);
    assert(ipsec_marked_route == asked + 1 && ipsec_route_peer_covered && ipsec_marked_all == all);
    assert(!ft_count && !ft_handle_refs && !ft_neighbour_refs && !allocated);
    assert(handle.refs == 1 && other.refs == 1 && ft_bound == bound && ft_rearms == rearms);
    ipsec_route_peer_family = 0;

    /* A 6o4 flow looks its outer route up in IPv4. */
    sit_out_fixture();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    links = ft_link_invalidations;
    nh_sync(event, nhs, flags);
    ft_retire_workfn(NULL);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    drop_dev_records();
    assert(!ft_count && !allocated && !ft_neighbour_refs);

    /* And an IPv6 flow an IPv4 SA encrypts resolves its next hop in IPv4. */
    cross_fixture(AF_INET);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    links = ft_link_invalidations;
    nh_sync(event, nhs, flags);
    ft_retire_workfn(NULL);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    assert(!ft_count && !gateway.refs && !ft_neighbour_refs && !allocated);
    peer_neigh = NULL;
    neighbour.tbl = &arp_tbl;

    /* A 4o6 flow is IPv4 inside. */
    ip6tnl_out_fixture();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    links = ft_link_invalidations;
    nh_sync(event, nhs, flags);
    ft_retire_workfn(NULL);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    drop_dev_records();
    assert(!ft_count && !allocated && !ft_neighbour_refs && !ip6tnl.refs);
}

/* One of a multipath route's nexthops dying rebalances the others. */
static void test_nexthop_multipath(void)
{
    nexthop_broad(FIB_EVENT_NH_DEL, 2, NH_DEAD);
}

/* A nexthop reviving, its route's only one or not, can capture any lookup. */
static void test_nexthop_revived(void)
{
    nexthop_broad(FIB_EVENT_NH_ADD, 1, 0);
    nexthop_broad(FIB_EVENT_NH_ADD, 2, 0);
}

/* A carrier back on a device that does not ignore routes with their link
 * down (OpenWrt's default): fib_sync_up() clears the link-down flag on every
 * nexthop through the device and reports each one (A511), but no lookup ever
 * passed them over, so none moves. Nothing is retired, of either family,
 * through the device or elsewhere, and no SA is asked: the device's own flows
 * went at the carrier loss already (NETDEV_CHANGE). */
static void test_nexthop_relinked(void)
{
    union nf_inet_addr peer4 = v4(htonl(0xcb007101));

    for (unsigned six = 0; six < 2; six++) {
        for (int nhs = 1; nhs <= 2; nhs++) {
            struct fib_info fi = { .fib_nhs = nhs };
            struct fib_nh nh = { .nh_parent = &fi };
            struct fib_nh_notifier_info info = { .info.family = AF_INET, .fib_nh = &nh,
                                                 .revived = false };

            if (six) fixture6(); else fixture();
            assert(ft_replace(&binding, &cls) == 0);
            u64 links = ft_link_invalidations, routes = ft_route_invalidations;
            unsigned asked = ipsec_marked_route, all = ipsec_marked_all;
            ipsec_route_peer_family = AF_INET; ipsec_route_peer = peer4;
            ipsec_route_peer_covered = false;
            flush_work(&ft_retire_work);
            assert(!work_queued_retire && !handle.invalid);
            assert(ft_fib_event(NULL, FIB_EVENT_NH_ADD, &info.info) == NOTIFY_DONE);
            assert(!work_queued_retire);
            ft_retire_workfn(NULL);
            assert(!handle.invalid && !ft_invalid);
            assert(ft_link_invalidations == links && ft_route_invalidations == routes);
            assert(ipsec_marked_route == asked && ipsec_marked_all == all &&
                   !ipsec_route_peer_covered);
            ipsec_route_peer_family = 0;
            nh_kept();
        }
    }

    /* The same nexthop taken again by lookups that did pass it over -- its
     * device back up, or its carrier back where the device ignores routes
     * with their link down -- still retires every IPv4 direction. */
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    u64 links = ft_link_invalidations;
    nh_sync(FIB_EVENT_NH_ADD, 1, 0);
    ft_retire_workfn(NULL);
    assert(handle.invalid && !ft_count && ft_link_invalidations == links + 1);
    assert(!allocated && handle.refs == 1);
}

/* Which family's whole change retires a direction: its outer route's, if it
 * leaves by a tunnel; the one its next hop is resolved in; its own, which its
 * reverse is routed in. Each counts as that family's cause. */
static void test_nexthop_family_cover(void)
{
    static struct ft_changes v4, v6;
    struct cdx_ft_entry *entry;

    v4.family[0] = &ft_link_invalidations;
    v6.family[1] = &ft_route_invalidations;
    /* A plain flow, by its own family alone. */
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    entry = ft_find(&binding, cls.cookie);
    assert(ft_family_cover(&v4, &entry->rule) == &ft_link_invalidations);
    assert(!ft_family_cover(&v6, &entry->rule));
    assert(ft_remove(entry) == 0 && !allocated);
    fixture6();
    assert(ft_replace(&binding, &cls) == 0);
    entry = ft_find(&binding, cls.cookie);
    assert(!ft_family_cover(&v4, &entry->rule));
    assert(ft_family_cover(&v6, &entry->rule) == &ft_route_invalidations);
    assert(ft_remove(entry) == 0 && !allocated);
    /* A tunnel, by its outer route's as well. */
    sit_out_fixture();
    assert(ft_replace(&binding, &cls) == 0);
    entry = ft_find(&binding, cls.cookie);
    assert(ft_family_cover(&v4, &entry->rule) == &ft_link_invalidations);
    assert(ft_family_cover(&v6, &entry->rule) == &ft_route_invalidations);
    assert(ft_remove(entry) == 0);
    drop_dev_records();
    assert(!allocated);
    ip6tnl_out_fixture();
    assert(ft_replace(&binding, &cls) == 0);
    entry = ft_find(&binding, cls.cookie);
    assert(ft_family_cover(&v4, &entry->rule) == &ft_link_invalidations);
    assert(ft_family_cover(&v6, &entry->rule) == &ft_route_invalidations);
    assert(ft_remove(entry) == 0);
    drop_dev_records();
    assert(!allocated && !ip6tnl.refs);
}

/* A routing rule's change and IPv4 nexthop syncs noted before one run of the
 * worker: one walk retires each direction once, counted as the rule's
 * change, which covers everything; every SA is asked, and those with an IPv4
 * peer by the family's change as well; and nothing stays noted for the next
 * run. */
static void test_nexthop_coalesced(void)
{
    union nf_inet_addr peer4 = v4(htonl(0xcb007101));
    struct nf_flow_offload_handle other = { .refs = 1 };
    struct fib_notifier_info rule6 = { .family = AF_INET6 };
    unsigned asked = ipsec_marked_route, all = ipsec_marked_all;
    u64 links, routes;

    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    cls.cookie++; pk.src++; cls.nf_handle = &other;
    assert(ft_replace(&binding, &cls) == 0);
    links = ft_link_invalidations; routes = ft_route_invalidations;
    ipsec_route_peer_family = AF_INET; ipsec_route_peer = peer4; ipsec_route_peer_covered = false;
    nh_sync(FIB_EVENT_NH_ADD, 1, 0);
    ft_fib_event(NULL, FIB_EVENT_RULE_ADD, &rule6);
    nh_sync(FIB_EVENT_NH_DEL, 2, NH_DEAD);
    ft_retire_workfn(NULL);
    assert(handle.invalid && other.invalid && !ft_count && !allocated);
    assert(ft_route_invalidations == routes + 2 && ft_link_invalidations == links);
    assert(ipsec_marked_all == all + 1 && ipsec_marked_route == asked + 1 && ipsec_route_peer_covered);
    assert(handle.refs == 1 && other.refs == 1);
    ipsec_route_peer_family = 0;
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    ft_retire_workfn(NULL);
    nh_kept();
}

/* A VLAN device's counter record outlives its flows by design, so a scenario
 * that ends with every flow retired still holds one per VLAN device the flows
 * crossed. Before a case asserts that nothing is left allocated, drop them the
 * way unload does -- after checking that no retired flow still references
 * one, which is the leak this would otherwise hide. */
static void drop_dev_records(void)
{
    struct cdx_ft_dev_stats *record;

    assert(!cdx_info->ctrl.mutex);
    list_for_each_entry(record, &ft_dev_stats, list)
        assert(!record->refs);
    ft_dev_stats_drop_all();
}

static void device_event(struct net_device *dev, unsigned long event, bool invalid)
{
    /* The largest info any event here carries; the common one leads it. */
    struct netdev_notifier_changeupper_info info = { .info.dev = dev };
    ft_invalid = 0; /* Isolate selection of each event without running work. */
    assert(ft_netdev_event(NULL, event, &info) == NOTIFY_DONE);
    assert(ft_invalid == invalid && !cdx_info->ctrl.mutex && !ft_watch_lock);
}

/* Admits the fixture's offer, published and in hardware. */
static void admitted(void)
{
    cdx_ft_begin();
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    cdx_ft_end();
    assert(!handle.invalid);
}

/* The flowtable's GC taking out what the adapter retired. */
static void retired(struct net_device *unit)
{
    ft_retire_workfn(NULL);
    drop_dev_records();
    assert(!ft_count && !unit->refs && !out.refs && !allocated);
}

/* A ppp unit whose session ended under it -- pppd dialling on demand keeps
 * the unit, its addresses and routes across a redial; only the channel leaves
 * -- raises NETDEV_CHANGEINFODATA, and nothing else: the device stays up with
 * carrier. Every flow through it is retired, so that its next packet walks the
 * session that is up, or caches nothing while none is, rather than have the
 * hardware go on inserting a session the concentrator has ended -- which would
 * also keep every packet from the unit, and so from a pppd that dials when it
 * sees one. An offer made from a walk before the session ended can reach
 * admission after the event, which retired only what was published: admission
 * asks the unit and retires an offer for a session it no longer runs. */
static void test_pppoe_session_ended(void)
{
    static struct nf_flow_session other;
    struct cdx_ft_rule decoded;
    u64 links;

    /* Published before the event: retired by it, whichever direction's
     * device the unit is. */
    for (int inbound = 0; inbound < 2; inbound++) {
        struct net_device *dev = inbound ? &in_ppp : &ppp;

        if (inbound)
            pppoe_in_fixture();
        else
            pppoe_out_fixture();
        admitted();
        (inbound ? &in_ppp_unit : &ppp_unit)->down = true;
        links = ft_link_invalidations;
        device_event(dev, NETDEV_CHANGEINFODATA, false);
        assert(handle.invalid && ft_link_invalidations == links + 1);
        retired(dev);
    }

    /* The event on anything but a ppp unit -- a bond whose options changed,
     * the port the session runs over -- retires nothing. */
    pppoe_out_fixture();
    admitted();
    links = ft_link_invalidations;
    device_event(&out, NETDEV_CHANGEINFODATA, false);
    device_event(&in, NETDEV_CHANGEINFODATA, false);
    assert(!handle.invalid && ft_link_invalidations == links);
    /* One with the session still up, as a channel joining raises, costs the
     * flow a walk and an offer: the next one is admitted again. */
    device_event(&ppp, NETDEV_CHANGEINFODATA, false);
    assert(handle.invalid && ft_link_invalidations == links + 1);
    retired(&ppp);
    pppoe_out_fixture();
    admitted();
    device_event(&ppp, NETDEV_CHANGEINFODATA, false);
    retired(&ppp);

    /* Offered after the event, from a walk before it: the unit has no
     * session, or runs another -- another id, another concentrator, over
     * another device. Retired at admission, publishing nothing. */
    for (int how = 0; how < 5; how++) {
        bool inbound = how == 4;
        struct ppp_unit *unit = inbound ? &in_ppp_unit : &ppp_unit;

        if (inbound)
            pppoe_in_fixture();
        else
            pppoe_out_fixture();
        other = inbound ? ingress_session : egress_session;
        switch (how) {
        case 0: case 4: unit->down = true; break;
        case 1: other.id++; break;
        case 2: other.h_dest[5]++; break;
        case 3: other.lower_ifindex = out_tag.ifindex; break;
        }
        if (!unit->down)
            unit->running = &other;
        device_event(inbound ? &in_ppp : &ppp, NETDEV_CHANGEINFODATA, false);
        links = ft_link_invalidations;
        cdx_ft_begin();
        assert(ft_replace(&binding, &cls) == -ENOTCONN);
        cdx_ft_end();
        assert(unit->asked == 1);
        assert(handle.invalid && ft_link_invalidations == links + 1);
        assert(!ft_count && ft_neigh_entries.next == &ft_neigh_entries);
        retired(inbound ? &in_ppp : &ppp);
    }

    /* A redial that got the same id from the same concentrator over the
     * same device: the offer describes what the unit sends, and is
     * admitted. */
    pppoe_out_fixture();
    other = egress_session;
    ppp_unit.running = &other;
    admitted();
    assert(ppp_unit.asked == 1);
    device_event(&ppp, NETDEV_CHANGEINFODATA, false);
    retired(&ppp);

    /* Asked of the hop under a tunnel too, where the unit is the device the
     * outer packet leaves by: DS-Lite on a PPPoE WAN. */
    ip6tnl_out_fixture();
    egress_tunnel.lower_ifindex = ppp.ifindex;
    memset(egress_tunnel.h_dest, 0, ETH_ALEN);
    egress_session = (struct nf_flow_session){ .lower_ifindex = out.ifindex,
                                               .id = SESSION_ID };
    memcpy(egress_session.h_dest, AC_MAC, ETH_ALEN);
    tunnel_ethernet_dest(&ip6tnl);
    session_push(SESSION_ID);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(decoded.out_session.present && ppp_unit.asked == 1);
    ppp_unit.down = true;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -ENOTCONN);
}

/* An upper change on a device a binding or a flow uses retires the flows
 * using it and queues a sweep of its software flows, which then cleans
 * `devices` devices under RTNL, this one first; it never stops admission.
 * One nothing here uses changes nothing. */
static void upper_event(struct net_device *dev, unsigned devices)
{
    struct netdev_notifier_changeupper_info info = { .info.dev = dev };
    unsigned sweeps = stopped_scheduled;
    ft_invalid = 0;
    assert(ft_netdev_event(NULL, NETDEV_CHANGEUPPER, &info) == NOTIFY_DONE);
    assert(!ft_invalid && !cdx_info->ctrl.mutex && !ft_watch_lock);
    assert(stopped_scheduled == sweeps + !!devices);
    nswept = swept_under_rtnl = 0;
    ft_stopped_workfn(NULL);
    assert(nswept == devices && swept_under_rtnl == devices);
    assert(!devices || swept[0] == dev);
}

/* A flow routed into a WireGuard device (cdx_wg.c), which has no link layer:
 * Netfilter describes it with zero Ethernet words -- the device is NOARP with
 * an address of no length, which arp_constructor() and ndisc_constructor()
 * copy into its neighbour, leaving zero -- and the direction writes a made-up, locally
 * administered address as its source and destination (cdx_ft_wg_mac()), which
 * the seal overwrites. No neighbour is consulted, at admission or after it;
 * the entry is published on the watch list all the same, so the device's own
 * events retire it. The fixture's egress port stands in for the device, an
 * egress only as the VAP is (vap_dev). TCP, because the device's MTU is below
 * the LAN's. */
static const struct rtnl_link_ops wireguard_link = { .kind = "wireguard" };
static void wg_fixture(void)
{
    tcp_fixture();
    vap_dev = &out;
    out.type = ARPHRD_NONE;
    out.rtnl_link_ops = &wireguard_link;
    memset(out.dev_addr, 0, ETH_ALEN);
    out.mtu = cls.nf_mtu = 1420;
    source_mac(&out);
    zero_ethernet_dest();
}

static void wg_unfixture(void)
{
    vap_dev = NULL;
    out.type = ARPHRD_ETHER;
    out.rtnl_link_ops = NULL;
    memcpy(out.dev_addr, (u8[]){2, 0, 0, 0, 0, 2}, ETH_ALEN);
    out.mtu = 1500;
    neigh_ok = true;
}

static void test_wireguard_egress(void)
{
    static const struct rtnl_link_ops dummy = { .kind = "dummy" };
    struct cdx_ft_rule decoded;
    u8 made_up[ETH_ALEN];

    wg_fixture();
    cdx_ft_wg_mac(&out, made_up);
    assert(is_valid_ether_addr(made_up));
    /* Admitted with every neighbour lookup failing, and none attempted. */
    neigh_ok = false;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !neigh_lookups);
    assert(decoded.out == &out && decoded.out_logical == &out && !decoded.out_vlans &&
           !decoded.out_session.present && !decoded.out_tunnel.present);
    assert(ether_addr_equal(decoded.src_mac, made_up) &&
           ether_addr_equal(decoded.dst_mac, made_up));
    assert(decoded.mtu == 1420);
    /* The made-up address is what admits it: the same device by another kind
     * has only its own, zero, address to write. */
    wg_fixture(); out.rtnl_link_ops = &dummy;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* Source words naming an address the device does not have are an offer
     * built before an address change, as for any egress. */
    wg_fixture(); source_mac(&in);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -ESTALE);
    /* Destination words are required as Netfilter writes them, zero, as a ppp
     * device's are, not ignored: a kernel that resolved something there is
     * not silently overridden by the made-up address (A435). */
    wg_fixture(); ethernet_dest(made_up);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* Installed with no neighbour held, and on the watch list: the device's
     * retirement reaches the entry. */
    wg_fixture(); neigh_ok = false;
    admitted();
    assert(!ft_neighbour_refs && !neighbour.refs && !gateway.refs && out.refs == 1);
    ft_device_retire(&out, &ft_link_invalidations);
    assert(handle.invalid);
    retired(&out);
    wg_unfixture();
}

/* Which egress the offline-port detour (cdx_detour.c) takes, and which a
 * decrypted direction may leave by: a DPAA port only. Both put the direction's
 * entry on an offline port, which cannot hand a CPU egress -- a WireGuard seal
 * queue or a Wi-Fi VAP's -- its frame safely (create_enque_hm()): through the
 * ingress port's storage profile it copies the frame and loses the buffer it
 * arrived in, one per frame; without one the frame would wait in the CPU
 * egress's queues outside its own pool's budget. */
static void test_detour_egress(void)
{
    static const int ports[] = { 1500, 9000 };
    static const u16 paths[] = { 68, 1280, 1419, 1420, 1421, 1499, 1500, 1501, 8999, 9000 };
    struct cdx_ft_rule decoded;

    detour_up = true;
    /* UDP from the 1500-byte LAN port into a WireGuard device at 1420 takes
     * no detour and stays in software, whether or not an unrelated policy is
     * configured: refused before RTNL without one, and by the walk either
     * way. With one the early refusal steps aside, as for every direction an
     * SA could exempt, and the walk's answer is the same. */
    for (unsigned policies = 0; policies < 2; policies++) {
        wg_fixture(); udp_flow();
        xfrm_policies = policies;
        assert(ft_mtu_refused(&cls, binding.dev) == !policies);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    }
    /* Nor with the detour down. */
    detour_up = false;
    wg_fixture(); udp_flow();
    assert(ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* The early refusal is sound for a WireGuard egress, the detour up or
     * down, with no policy, a policy claiming nothing, an SA sending or one
     * receiving; with nothing but the MTU to decide, exact; and nothing into
     * WireGuard ever detours. */
    for (unsigned up = 0; up < 2; up++)
    for (unsigned tcp = 0; tcp < 2; tcp++)
    for (unsigned sec = 0; sec < 4; sec++)
    for (unsigned w = 0; w < ARRAY_SIZE(ports); w++)
    for (unsigned p = 0; p < ARRAY_SIZE(paths); p++) {
        wg_fixture();
        if (!tcp) udp_flow();
        detour_up = up;
        xfrm_policies = sec > 0;
        ipsec_sa = sec == 2 ? 7 : 0;
        ipsec_in_sa = sec == 3 ? 8 : 0;
        in.mtu = ports[w];
        out.mtu = cls.nf_mtu = paths[p];
        bool early = ft_mtu_refused(&cls, binding.dev);
        int rc = ft_parse(&binding, &cls, &decoded, &next_hop);
        assert(!early || rc == -EOPNOTSUPP);
        if (!sec && !tcp)
            assert(early == (rc != 0));
        assert(rc || !decoded.detour);
    }
    detour_up = true;
    in.mtu = 1500;
    wg_unfixture();

    /* A VAP never: UDP into it from the LAN port, on a path smaller than what
     * arrives, stays in software. Into a path it fits, it is carried as
     * before, with no detour. */
    fixture(); vap_dev = &out; cls.nf_mtu = 1492;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    fixture(); vap_dev = &out;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && !decoded.detour);
    /* A DPAA port still does. */
    vap_dev = NULL;
    fixture(); cls.nf_mtu = 1492;
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.detour);

    /* A decrypted direction leaves only by a DPAA port: by a VAP or a
     * WireGuard device the walk refuses it, so the backend, which would
     * refuse it, is not asked at every offer. */
    for (unsigned tcp = 0; tcp < 2; tcp++) {
        fixture(); vap_dev = &out;
        if (tcp) tcp_flow();
        xfrm_policies = true; ipsec_in_sa = 8;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        vap_dev = NULL;
        wg_fixture();
        if (!tcp) udp_flow();
        xfrm_policies = true; ipsec_in_sa = 8;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        wg_unfixture();
        fixture();
        if (tcp) tcp_flow();
        xfrm_policies = true; ipsec_in_sa = 8;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.in_sa_handle &&
               !decoded.detour);
    }
    detour_up = false;
    xfrm_policies = false;
    ipsec_sa = ipsec_in_sa = 0;
}

/* The WireGuard fixture over IPv6. */
static void wg6_fixture(void)
{
    fixture6();
    tcp_flow();
    vap_dev = &out;
    out.type = ARPHRD_NONE;
    out.rtnl_link_ops = &wireguard_link;
    memset(out.dev_addr, 0, ETH_ALEN);
    out.mtu = cls.nf_mtu = 1420;
    source_mac(&out);
    zero_ethernet_dest();
}

/* A TCP direction into a CPU egress -- a WireGuard device, a Wi-Fi VAP --
 * smaller than what may arrive. Its entry fragments nothing (create_enque_hm(),
 * A455), so what is larger than its MTU reaches the CPU whole unless the
 * entry hands it to Linux first. IPv4 with DF it does (PREEMPT_DFBIT_HONOR);
 * IPv4 without DF the CPU fragments as Linux forwards it, at the device's MTU
 * (cdx_cpu_egress_xmit()), knowing nothing of the route's, so the exemption
 * holds only while the direction's MTU is the device's own; a narrower route
 * keeps it in software, where Linux fragments to the route. IPv6 nothing hands
 * to Linux on size, and only Linux may answer it, with Packet Too Big: an IPv6
 * direction is held to the bound, carried only while nothing larger than its
 * MTU can arrive. A DPAA port's entry fragments IPv4 to the route's MTU
 * itself, and keeps the exemption. */
static void test_cpu_egress_tcp_mtu(void)
{
    struct cdx_ft_rule decoded;

    /* WireGuard at 1420 from the 1500-byte LAN port, and from a jumbo one. */
    wg_fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1420);
    wg_fixture(); in.mtu = 9000;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1420);
    in.mtu = 1500;
    /* A route narrower than the device: software. */
    wg_fixture(); cls.nf_mtu = 1400;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    /* Unless what arrives fits it, which needs no exemption. */
    wg_fixture(); out.mtu = 1600; cls.nf_mtu = 1500;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1500);
    /* IPv6 into the 1420-byte device from a 1500-byte port: software, for
     * Linux's Packet Too Big, and certain before RTNL, a WireGuard device
     * being its route's own. Into one that carries what arrives: carried. */
    wg6_fixture();
    assert(ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    wg6_fixture(); out.mtu = cls.nf_mtu = 1500;
    assert(!ft_mtu_refused(&cls, binding.dev));
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1500);
    /* IPv4 TCP is never refused before RTNL. */
    wg_fixture();
    assert(!ft_mtu_refused(&cls, binding.dev));
    wg_unfixture();

    /* A VAP the same. IPv4: at its MTU from a jumbo port, not through a
     * narrower route. IPv6: not from a jumbo port, from a standard one into
     * its 1500 bytes. */
    fixture(); tcp_flow(); vap_dev = &out; in.mtu = 9000;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1500);
    fixture(); tcp_flow(); vap_dev = &out; cls.nf_mtu = 1400;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    fixture6(); tcp_flow(); vap_dev = &out; in.mtu = 9000;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    fixture6(); tcp_flow(); vap_dev = &out;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1500);
    vap_dev = NULL;

    /* A DPAA port keeps the exemption through a narrower route, and from a
     * jumbo port for IPv6 as before. */
    tcp_fixture(); cls.nf_mtu = 1400;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1400);
    fixture6(); tcp_flow(); in.mtu = 9000;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1500);
    in.mtu = out.mtu = 1500;
}

static void test_device_dependencies(void)
{
    struct net other_net;
    /* The same ifindex on another object must not match the bound port. */
    struct net_device unrelated = { .ifindex = in.ifindex };
    unsigned long events[] = { NETDEV_UNREGISTER, NETDEV_CHANGEUPPER };
    fixture();
    assert(!ft_bound && !ft_count && !ft_invalid);
    unsigned moved = mc_ports_moved;
    for (unsigned i = 0; i < ARRAY_SIZE(events); i++) device_event(&in, events[i], false);
    /* A device changing its master is the bridged multicast learner's news
     * as well: a flow's ingress may have left its bridge, which nothing else
     * reports. Unregistration reaches it by its own way. */
    assert(mc_ports_moved == moved + 1);
    /* Leaving names the bridge left, whose memberships of the port go with
     * it; joining names none. */
    {
        struct net_device bridge = { .ifindex = 90 };
        struct netdev_notifier_changeupper_info up = {
            .info.dev = &in, .upper_dev = &bridge, .master = true,
        };

        assert(ft_netdev_event(NULL, NETDEV_CHANGEUPPER, &up) == NOTIFY_DONE);
        assert(mc_ports_moved == moved + 2 && mc_port_left == &bridge);
        up.linking = true;
        assert(ft_netdev_event(NULL, NETDEV_CHANGEUPPER, &up) == NOTIFY_DONE);
        assert(mc_ports_moved == moved + 3 && !mc_port_left);
        assert(!ft_invalid);
    }
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
    /* The backstop, each event alone: an UNREGISTER that still finds the
     * port bound, an empty binding's too, or a direction's port stops
     * admission. The kernel never delivers one -- its close takes the
     * directions out first and nf_tables unbinds the port first
     * (test_removal_order) -- and an order that did would latch rather than
     * leave an entry naming a device that is going. An upper change on a
     * port -- joining a bridge, a VLAN device made on it -- sweeps its
     * software flows instead and stops nothing. */
    device_event(&in, NETDEV_UNREGISTER, true);
    device_event(&out, NETDEV_UNREGISTER, false);
    device_event(&unrelated, NETDEV_UNREGISTER, false);
    upper_event(&in, 1);
    upper_event(&out, 0);
    upper_event(&unrelated, 0);
    in.net = &other_net;
    upper_event(&in, 0);
    in.net = NULL;
    device_event(&in, NETDEV_REGISTER, false);
    struct flow_block_cb *cb = flow_block_cb_lookup(&block, ft_rule_callback, &in);
    assert(cb && ft_replace(cb->cb_priv, &cls) == 0);
    assert(ft_bound == 1 && in.refs == 1 && out.refs == 1);
    /* The backstop again, with no close first: an egress with no binding,
     * still the direction's port. */
    device_event(&out, NETDEV_UNREGISTER, true);
    device_event(&in, NETDEV_UNREGISTER, true);
    device_event(&unrelated, NETDEV_UNREGISTER, false);
    /* An upper change on either port retires the flow through it, counted as
     * a link change, with the binding and admission left up. */
    u64 upper_links = ft_link_invalidations;
    upper_event(&unrelated, 0);
    assert(!handle.invalid && ft_link_invalidations == upper_links);
    upper_event(&out, 1);
    assert(handle.invalid && ft_link_invalidations == upper_links + 1 && ft_bound == 1);
    handle.invalid = false;
    upper_event(&in, 1);
    assert(handle.invalid && ft_link_invalidations == upper_links + 2 && ft_bound == 1);
    device_event(&out, NETDEV_UNREGISTER, true);
    ft_invalidate_work(NULL);
    assert(ft_invalid_done && !ft_count && !ft_handle_refs && !ft_neighbour_refs && !out.refs);
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
    assert(!ft_bound && !in.refs && !allocated && !live_hw);
    /* No stale watch can follow the released binding into its replacement. */
    assert(bind_device(&unrelated, FLOW_BLOCK_BIND) == 0);
    upper_event(&in, 0);
    upper_event(&out, 0);
    upper_event(&unrelated, 1);
    device_event(&unrelated, NETDEV_UNREGISTER, true);
    ft_invalid = 0;
    assert(bind_device(&unrelated, FLOW_BLOCK_UNBIND) == 0);
    assert(!unrelated.refs && !ft_bound && !allocated);
    /* Installation rollback must also remove the egress watch. */
    fixture();
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
    cb = flow_block_cb_lookup(&block, ft_rule_callback, &in);
    for (unsigned stage = 2; stage <= 3; stage++) {
        ft_fail_stage = stage;
        assert(ft_replace(cb->cb_priv, &cls) < 0 && !ft_count && !out.refs);
        device_event(&out, NETDEV_CHANGEMTU, false);
    }
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
    assert(!ft_bound && !in.refs && !allocated && ft_installs == ft_deletes);
}

/* A real gateway binds one flowtable to every port that forwards: a WAN and
 * three bridged LANs is four, and nothing pairs two bindings -- a direction's
 * egress needs no binding of its own. Fill the table to its stated bound and
 * check the paths that walk bindings rather than count them: admission is
 * still one per device, and invalidation still flushes Netfilter's cache for
 * every bound device, not for the first two it snapshots. */
static void test_binding_capacity(void)
{
    struct net_device ports[CDX_FT_MAX_TABLE_DEVICES + 1];
    unsigned i, before;

    fixture();
    assert(!ft_bound && !ft_count && !ft_invalid && !allocated);
    for (i = 0; i < ARRAY_SIZE(ports); i++)
        ports[i] = (struct net_device){ .ifindex = 1000 + (int)i, .mtu = 1500,
            .type = ARPHRD_ETHER, .dev_addr = {2, 0, 0, 0, 1, (u8)i} };
    for (i = 0; i < CDX_FT_MAX_TABLE_DEVICES; i++) {
        assert(bind_device(&ports[i], FLOW_BLOCK_BIND) == 0);
        assert(ft_bound == i + 1 && ports[i].refs == 1);
        /* One binding per device, whatever the count is -- while there is
         * room, since a full table refuses everything before it looks at
         * which device is asking. */
        if (ft_bound < CDX_FT_MAX_TABLE_DEVICES)
            assert(bind_device(&ports[i], FLOW_BLOCK_BIND) == -EBUSY);
        assert(ft_bound == i + 1 && ports[i].refs == 1);
    }
    /* Past the last port the backend could ever describe. */
    assert(bind_device(&ports[i], FLOW_BLOCK_BIND) == -EOPNOTSUPP && !ports[i].refs);
    assert(bind_device(&ports[0], FLOW_BLOCK_BIND) == -EOPNOTSUPP && ports[0].refs == 1);
    before = flushed;
    ft_invalidate();
    ft_invalidate_work(NULL);
    assert(flushed - before == CDX_FT_MAX_TABLE_DEVICES && ft_invalid_done);
    for (i = 0; i < CDX_FT_MAX_TABLE_DEVICES; i++) {
        assert(bind_device(&ports[i], FLOW_BLOCK_UNBIND) == 0);
        assert(!ports[i].refs);
    }
    assert(!ft_bound && !allocated && ft_installs == ft_deletes);
    ft_invalid = 0;
    ft_invalid_done = false;
}

/* A consumer replaces its table in one transaction: Netfilter binds the new
 * flowtable while preparing it and unbinds the old one only at commit. OpenWrt's
 * firewall also probes offload with a second table while its own is bound. Both
 * have to bind beside the live table without disturbing it; a refusal aborts
 * the whole firewall transaction, or turns the probe into a silent fallback to
 * software. The same table twice on one device, or a third table at once, is
 * still refused. */
static void test_table_handover(void)
{
    static struct nf_flowtable next_table, probe_table;
    static struct flow_block next_block, probe_block;
    struct net_device wan = { .ifindex = 71, .mtu = 1500, .type = ARPHRD_ETHER,
                              .dev_addr = {2, 0, 0, 0, 2, 1} };
    struct net_device lan = { .ifindex = 72, .mtu = 1500, .type = ARPHRD_ETHER,
                              .dev_addr = {2, 0, 0, 0, 2, 2} };
    struct cdx_ft_binding *binding;

    fixture();
    list_init(&next_block.cb_list);
    list_init(&probe_block.cb_list);
    assert(bind_device(&wan, FLOW_BLOCK_BIND) == 0);
    assert(bind_device(&lan, FLOW_BLOCK_BIND) == 0);
    assert(bind_device(&wan, FLOW_BLOCK_BIND) == -EBUSY && wan.refs == 1);

    /* The replacement binds the same devices beside the live table. */
    assert(bind_to(&wan, FLOW_BLOCK_BIND, &next_table, &next_block) == 0);
    assert(bind_to(&lan, FLOW_BLOCK_BIND, &next_table, &next_block) == 0);
    assert(ft_bound == 4 && wan.refs == 2 && lan.refs == 2);
    /* A third table at once is not a handover. */
    assert(bind_to(&wan, FLOW_BLOCK_BIND, &probe_table, &probe_block) == -EBUSY);
    assert(ft_bound == 4 && wan.refs == 2);

    /* Commit unbinds the old table and leaves the new one bound. */
    assert(bind_device(&wan, FLOW_BLOCK_UNBIND) == 0);
    assert(bind_device(&lan, FLOW_BLOCK_UNBIND) == 0);
    assert(ft_bound == 2 && wan.refs == 1 && lan.refs == 1);
    list_for_each_entry(binding, &ft_bindings, list)
        assert(binding->table == &next_table);

    /* A probe binds and unbinds a second table while the live one stays. */
    assert(bind_to(&wan, FLOW_BLOCK_BIND, &probe_table, &probe_block) == 0);
    assert(bind_to(&wan, FLOW_BLOCK_UNBIND, &probe_table, &probe_block) == 0);
    assert(ft_bound == 2 && wan.refs == 1);
    list_for_each_entry(binding, &ft_bindings, list)
        assert(binding->table == &next_table);

    assert(bind_to(&wan, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
    assert(bind_to(&lan, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
    assert(!ft_bound && !wan.refs && !lan.refs && !allocated);
}

/* The same handover after an invalidation. Netfilter binds the replacement
 * while the invalidated table is still bound, so the bind that used to rearm
 * admission always finds a live binding in the way, and refusing it failed the
 * consumer's whole reload. The replacement is parked instead -- bound, counted,
 * declining every flow -- and made live, with the invalidation cleared and one
 * rearm counted, as soon as the old bindings are gone and the hardware has
 * drained. Three events can complete that: the release of the last old
 * binding, the worker's completion, and the retry of a barrier still owed. */
static void test_parked_rearm(void)
{
    static struct nf_flowtable next_table;
    static struct flow_block next_block;
    struct cdx_ft_binding *parked_in, *parked_out;
    u64 rearms = ft_rearms, errors = ft_errors, rejects, admissions;
    unsigned tries, retries;

    fixture();
    list_init(&block.cb_list);
    list_init(&next_block.cb_list);
    assert(!ft_bound && !ft_parked && !ft_passive && !ft_invalid && !allocated);

    /* The live table, with a direction in hardware. */
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
    assert(bind_device(&out, FLOW_BLOCK_BIND) == 0);
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, bound_to(&block, &in)) == 0);
    assert(ft_count == 1 && live_hw == 1 && handle.refs == 2);
    /* Invalidated and drained: the entry is retired, the table stays bound. */
    ft_invalidate();
    ft_invalidate_work(NULL);
    assert(ft_invalid && ft_invalid_done && !ft_count && !live_hw && ft_bound == 2);
    assert(handle.refs == 1 && !ft_handle_refs && !ft_neighbour_refs && !can_rearm());

    /* Prepare binds the replacement beside it: accepted, and parked. */
    assert(bind_to(&in, FLOW_BLOCK_BIND, &next_table, &next_block) == 0);
    assert(bind_to(&out, FLOW_BLOCK_BIND, &next_table, &next_block) == 0);
    parked_in = bound_to(&next_block, &in);
    parked_out = bound_to(&next_block, &out);
    assert(parked_in && parked_in->parked && parked_out && parked_out->parked);
    assert(ft_bound == 4 && ft_parked == 2 && in.refs == 2 && out.refs == 2);
    assert(next_table.use_neigh && next_table.use_hw_handles);
    assert(ft_invalid && ft_rearms == rearms && !can_rearm());
    /* A third table is still one too many, parked or not. */
    {
        static struct nf_flowtable third_table;
        static struct flow_block third_block;

        list_init(&third_block.cb_list);
        assert(bind_to(&in, FLOW_BLOCK_BIND, &third_table, &third_block) == -EBUSY);
        assert(ft_bound == 4 && ft_parked == 2 && in.refs == 2);
    }

    /* A flow offered to the parked table stays in software without taking
     * RTNL, and nothing about it changes: its handle is still valid, so the
     * next refresh can offer it again. */
    fixture();
    cls.command = FLOW_CLS_REPLACE;
    rejects = ft_rejects;
    admissions = ft_admission_invalidations;
    rtnl_busy = true;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, parked_in) == -EOPNOTSUPP);
    rtnl_busy = false;
    assert(!ft_count && !live_hw && !handle.invalid && handle.refs == 1);
    assert(ft_rejects == rejects + 1 && ft_admission_invalidations == admissions);
    cls.command = FLOW_CLS_STATS;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, parked_in) == -ENOENT);
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, parked_in) == 0);
    cls.command = FLOW_CLS_REPLACE;

    /* Commit releases the old table. The first release leaves a live one. */
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
    assert(ft_invalid && ft_parked == 2 && ft_rearms == rearms);
    /* The last is what the parked table waited for. */
    assert(bind_device(&out, FLOW_BLOCK_UNBIND) == 0);
    assert(!ft_invalid && !ft_invalid_done && !ft_parked && ft_rearms == rearms + 1);
    assert(!parked_in->parked && !parked_out->parked && ft_bound == 2);
    assert(in.refs == 1 && out.refs == 1 && block.cb_list.next == &block.cb_list);
    /* The same flow's next refresh is admitted, with no reload. */
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, parked_in) == 0);
    assert(ft_count == 1 && live_hw == 1 && handle.refs == 2);

    /* The worker's completion finishes the drain when the old bindings left
     * first, here while it was still retrying a barrier. */
    ft_invalidate();
    retry_error = -EAGAIN;
    ft_invalidate_work(NULL);
    assert(ft_invalid && !ft_invalid_done && !ft_count && !live_hw);
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0 && bind_device(&out, FLOW_BLOCK_BIND) == 0);
    assert(ft_parked == 2 && bound_to(&block, &in)->parked && bound_to(&block, &out)->parked);
    assert(bind_to(&in, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
    assert(bind_to(&out, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
    assert(ft_invalid && ft_parked == 2 && ft_bound == 2 && ft_rearms == rearms + 1);
    retry_error = 0;
    ft_invalidate_work(NULL);
    assert(!ft_invalid && !ft_invalid_done && !ft_parked && ft_rearms == rearms + 2);
    assert(!bound_to(&block, &in)->parked && !bound_to(&block, &out)->parked);

    /* A deletion CDX parked for a path of its own. Nothing the adapter does
     * completes it, so the parked binding retries the barrier every second,
     * and the retry that completes one releases the backlog and rearms. */
    ft_invalidate();
    ft_invalidate_work(NULL);
    assert(ft_invalid && ft_invalid_done);
    legacy_pending = 1; barrier_fails = true;
    tries = recoveries; retries = rearm_retries;
    assert(bind_to(&in, FLOW_BLOCK_BIND, &next_table, &next_block) == 0);
    /* Not while a live binding is still in the way. */
    assert(ft_parked == 1 && recoveries == tries && rearm_retries == retries);
    assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
    assert(ft_parked == 1 && recoveries == tries && rearm_retries == retries);
    assert(bind_device(&out, FLOW_BLOCK_UNBIND) == 0);
    assert(ft_parked == 1 && ft_invalid && recoveries == tries + 1 && rearm_retries == retries + 1);
    ft_rearm_workfn(NULL);
    assert(ft_parked == 1 && ft_invalid && recoveries == tries + 2 && rearm_retries == retries + 2);
    assert(legacy_pending == 1);
    barrier_fails = false;
    ft_rearm_workfn(NULL);
    assert(!ft_parked && !ft_invalid && ft_rearms == rearms + 3 && !legacy_pending);
    assert(recoveries == tries + 3 && rearm_retries == retries + 2);
    /* A retry that was already queued finds nothing left to do. */
    ft_rearm_workfn(NULL);
    assert(ft_rearms == rearms + 3 && rearm_retries == retries + 2);
    /* And a deletion of the backend's own that the retry proves at once. */
    ft_invalidate();
    ft_invalidate_work(NULL);
    private_pending = 1;
    tries = recoveries;
    assert(bind_to(&out, FLOW_BLOCK_BIND, &next_table, &next_block) == 0);
    assert(ft_parked == 1 && bound_to(&next_block, &out)->parked);
    assert(bind_to(&in, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
    assert(!private_pending && !ft_parked && !ft_invalid && ft_rearms == rearms + 4);
    assert(recoveries == tries + 1 && rearm_retries == retries + 2);

    /* Past the binding bound a bind is passive: ft_invalidate_work()'s device
     * snapshot is sized by it. */
    {
        unsigned bound = ft_bound;

        ft_bound = CDX_FT_MAX_BINDINGS;
        assert(bind_to(&in, FLOW_BLOCK_BIND, &next_table, &next_block) == 0);
        assert(ft_passive == 1 && ft_bound == CDX_FT_MAX_BINDINGS && !ft_parked);
        assert(!bound_to(&next_block, &in) && !in.refs);
        /* A bind the table checks refuse is still refused there. */
        assert(bind_to(&out, FLOW_BLOCK_BIND, &next_table, &next_block) == -EBUSY);
        assert(ft_passive == 1 && out.refs == 1);
        ft_bound = bound;
        assert(bind_to(&in, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0 && !ft_passive);
    }

    /* An event raised while a table is parked. That table keeps making
     * software flows the event may have made stale, so the event is counted
     * and the rearm waits for a pass that flushes them; folded into the latch,
     * it would let those flows into hardware afterwards. */
    {
        unsigned flushes;
        int seq;

        list_init(&block.cb_list);
        ft_invalidate();
        ft_invalidate_work(NULL);
        assert(ft_invalid && ft_invalid_done && ft_bound == 1 && can_rearm() == false);
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0 && ft_parked == 1);
        seq = ft_invalid_seq;
        ft_invalidate();
        assert(ft_invalid_seq == seq + 1);
        assert(bind_to(&out, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
        assert(ft_invalid && ft_parked == 1 && ft_rearms == rearms + 4 && !can_rearm());
        flushes = flushed;
        ft_invalidate_work(NULL);
        assert(flushed == flushes + 1 && ft_done_seq == ft_invalid_seq);
        assert(!ft_invalid && !ft_parked && ft_rearms == rearms + 5);
        /* A pass left queued behind that rearm finds the latch clear and does
         * nothing at all. */
        flushes = flushed;
        ft_invalidate_work(NULL);
        assert(flushed == flushes && !ft_invalid && !ft_invalid_done);

        /* The same event counted by a notifier on another CPU between the
         * rearm clearing the latch and reading the count: the latch is put
         * back and the table stays parked for the event's own pass. */
        ft_invalidate();
        ft_invalidate_work(NULL);
        assert(bind_to(&out, FLOW_BLOCK_BIND, &next_table, &next_block) == 0 && ft_parked == 1);
        barrier_hook = ft_invalidate;
        assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
        assert(!barrier_hook && ft_invalid && ft_parked == 1 && ft_rearms == rearms + 5);
        assert(bound_to(&next_block, &out)->parked);
        ft_invalidate_work(NULL);
        assert(!ft_invalid && !ft_parked && ft_rearms == rearms + 6);

        /* A table that already holds flows gaining a device: those flows may
         * predate the latch and ride a device no pass flushed, so the bind
         * itself asks for a pass before the table can go live. */
        ft_invalidate();
        ft_invalidate_work(NULL);
        table.rhashtable.nelems = 3;
        unsigned queued = scheduled;
        seq = ft_invalid_seq;
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0 && ft_parked == 1);
        assert(scheduled == queued + 1 && ft_invalid_seq == seq + 1);
        assert(bind_to(&out, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
        assert(ft_invalid && ft_parked == 1 && ft_rearms == rearms + 6);
        flushes = flushed;
        ft_invalidate_work(NULL);
        assert(flushed == flushes + 1 && !ft_invalid && !ft_parked && ft_rearms == rearms + 7);
        table.rhashtable.nelems = 0;
        assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
        assert(bind_to(&out, FLOW_BLOCK_BIND, &next_table, &next_block) == 0 && !ft_parked);
    }

    assert(bind_to(&out, FLOW_BLOCK_UNBIND, &next_table, &next_block) == 0);
    assert(!ft_bound && !ft_parked && !ft_passive && !ft_count && !live_hw && !allocated);
    assert(!in.refs && !out.refs && handle.refs == 1 && !ft_handle_refs && !ft_neighbour_refs);
    assert(!ft_invalid && !ft_invalid_done && ft_errors == errors && !rtnl);
    assert(ft_bindings.next == &ft_bindings && ft_block_list.next == &ft_block_list);
}

/* OpenWrt's firewall declares `counter` on every flowtable it renders, with no
 * option to turn it off, so refusing a counter-enabled table refuses the only
 * configuration the consumer actually ships. The two counters disagree about
 * framing rather than about packets: hardware counts the frame as it arrived,
 * Netfilter counts what it forwards, after the encapsulation has been popped. */
static void test_counter_accounting(void)
{
    struct cdx_ft_rule framing = {};
    struct cdx_ft_entry *e;

    /* Every ingress shape the subtraction has to describe. */
    assert(ft_l2_overhead(&framing) == ETH_HLEN);
    framing.in_vlans = 1;
    assert(ft_l2_overhead(&framing) == ETH_HLEN + VLAN_HLEN);
    framing.in_vlans = 2;
    assert(ft_l2_overhead(&framing) == ETH_HLEN + 2 * VLAN_HLEN);
    framing.in_session.present = true;
    assert(ft_l2_overhead(&framing) == ETH_HLEN + 2 * VLAN_HLEN + PPPOE_SES_HLEN);
    framing.in_vlans = 0;
    assert(ft_l2_overhead(&framing) == ETH_HLEN + PPPOE_SES_HLEN);
    /* SEC removed the ingress stack and inserted one private identity tag. */
    framing.in_vlans = 2;
    framing.in_sa_handle = 1;
    assert(ft_l2_overhead(&framing) == ETH_HLEN + VLAN_HLEN);
    /* An egress tag is pushed after the hit was counted and changes nothing. */
    framing = (struct cdx_ft_rule){ .out_vlans = 2, .out_session = { .present = true } };
    assert(ft_l2_overhead(&framing) == ETH_HLEN);

    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    e = ft_find(&binding, cls.cookie);
    assert(e && !e->rule.in_vlans && !e->rule.in_session.present);
    /* Ten 256-byte UDP payloads: 14 + 20 + 8 + 256 on the wire, and the 284
     * Netfilter would have counted for each after popping the Ethernet header. */
    e->hw->stats.packets = 10;
    e->hw->stats.bytes = 10 * 298;
    cls.stats = (struct flow_stats){0};
    assert(ft_stats(e, &cls) == 0 && !ft_invalid);
    assert(cls.stats.pkts == 10 && cls.stats.bytes == 10 * 284);
    /* A later sample reports its own delta, corrected the same way. */
    e->hw->stats.packets = 15;
    e->hw->stats.bytes = 15 * 298;
    cls.stats = (struct flow_stats){0};
    assert(ft_stats(e, &cls) == 0 && cls.stats.pkts == 5 && cls.stats.bytes == 5 * 284);
    /* A delta too small to carry its own framing reports nothing, rather than
     * underflowing into an enormous unsigned byte count. */
    e->hw->stats.packets = 16;
    e->hw->stats.bytes += 4;
    cls.stats = (struct flow_stats){0};
    assert(ft_stats(e, &cls) == 0 && cls.stats.pkts == 1 && cls.stats.bytes == 0);
    /* The hardware counts the internal shim; conntrack counts only IP. */
    e->rule.in_sa_handle = 1;
    e->hw->stats.packets += 32;
    e->hw->stats.bytes += 32 * (256 + ETH_HLEN + VLAN_HLEN);
    cls.stats = (struct flow_stats){0};
    assert(ft_stats(e, &cls) == 0 && cls.stats.pkts == 32 && cls.stats.bytes == 32 * 256);
    e->rule.in_sa_handle = 0;
    assert(ft_remove(e) == 0 && !ft_count && !allocated && !live_hw);
    cls.nf_counter = false;
}

/* What a direction counted since its last report reaches the conntrack once,
 * through the flow's handle and into the direction Netfilter named, whichever
 * way the direction leaves the hardware: Linux's deletion, one deferred for
 * the transaction, or a retirement of this adapter's. Nothing goes back in a
 * reply, nothing waits in the adapter for a deletion that may never come, and
 * nothing is allocated to deliver it. */
static void test_teardown_delta(void)
{
    struct cdx_ft_entry *e;

    /* The delta since the last read, restated as a read restates it, and
     * nothing where nothing moved. */
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    e = ft_find(&binding, cls.cookie);
    assert(e);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 10, .bytes = 10 * 298, .lastused = 990 };
    cls.stats = (struct flow_stats){0};
    cls.command = FLOW_CLS_STATS;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(cls.stats.pkts == 10 && cls.stats.bytes == 10 * 284 && !handle.reports);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 15, .bytes = 15 * 298, .lastused = 995 };
    cls.stats = (struct flow_stats){0};
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(!ft_find(&binding, cls.cookie) && !ft_count && !live_hw);
    assert(!cls.stats.pkts && !cls.stats.bytes);
    assert(handle.packets[0] == 5 && handle.bytes[0] == 5 * 284 && !handle.packets[1]);
    assert(handle.reports == 1 && handle.refs == 1);
    /* With when the hardware last carried it, as a read gives it. */
    assert(handle.carried == 995);
    flush_work(&ft_settle_work);
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_replace(&binding, &cls) == 0);
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(!ft_count && handle.packets[0] == 5 && handle.reports == 1);
    flush_work(&ft_settle_work);

    /* The reply direction, offered as such, reports into its own counters. */
    fixture();
    cls.nf_counter = true;
    cls.nf_dir = 1;
    cls.command = FLOW_CLS_REPLACE;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 4, .bytes = 4 * 298 };
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && !ft_count);
    assert(!handle.packets[0] && handle.packets[1] == 4 && handle.bytes[1] == 4 * 284);
    flush_work(&ft_settle_work);
    cls.nf_dir = 0;
    cls.command = FLOW_CLS_REPLACE;

    /* A retirement of this adapter's -- a neighbour change here -- reports
     * what the entry counted as it takes it out, and holds the handle no
     * longer; Linux's deletion of the generation then finds nothing. */
    u64 errors = ft_errors;
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 7, .bytes = 7 * 298, .lastused = 990 };
    ft_neigh_invalidate(e);
    assert(handle.invalid);
    ft_retire_workfn(NULL);
    assert(!ft_find(&binding, cls.cookie) && !ft_count && !live_hw);
    assert(handle.packets[0] == 7 && handle.bytes[0] == 7 * 284 && handle.refs == 1 && !allocated);
    destroy_finds_retired();
    destroy_finds_retired();

    /* A sample that went backwards delivers nothing and escalates, as a
     * read of it would have. */
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->reported.packets = 1;
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && !ft_count);
    assert(!handle.reports && ft_errors == errors + 1 && ft_invalid);
    ft_invalid = 0;
    flush_work(&ft_settle_work);
    cls.command = FLOW_CLS_REPLACE;

    /* The other ports' visits of a deletion report nothing and touch
     * nothing, as they find nothing. */
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 3, .bytes = 3 * 298 };
    cls.stats = (struct flow_stats){ .pkts = 1, .bytes = 1 };
    cls.command = FLOW_CLS_DESTROY;
    cls.nf_ingress_ifindex = 6;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    assert(cls.stats.pkts == 1 && cls.stats.bytes == 1 && ft_find(&binding, cls.cookie) == e);
    assert(!handle.reports);
    cls.nf_ingress_ifindex = 5;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0 && !ft_count);
    assert(handle.packets[0] == 3 && handle.reports == 1);
    flush_work(&ft_settle_work);
    cls.command = FLOW_CLS_REPLACE;

    /* A generation retired by this adapter and offered again before Linux
     * tore it down -- an offer that found its rule changed, here -- reported
     * its first entry's count on the way out; the entry that readmits it
     * reports only its own. */
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 3, .bytes = 3 * 298, .lastused = 980 };
    assert(ft_remove(e) == 0 && !ft_count && handle.packets[0] == 3 && handle.refs == 1);
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 4, .bytes = 4 * 298, .lastused = 990 };
    cls.stats = (struct flow_stats){0};
    assert(ft_stats(e, &cls) == 0);
    assert(cls.stats.pkts == 4 && cls.stats.bytes == 4 * 284 && cls.stats.lastused == 990);
    /* Retired again with nothing new to its name, it reports nothing. */
    assert(ft_remove(e) == 0 && handle.reports == 1 && handle.refs == 1 && !allocated);

    /* Delivery allocates nothing, so memory pressure loses nothing. */
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 2, .bytes = 2 * 298 };
    nowait_fail = true;
    assert(ft_remove(e) == 0 && !ft_count);
    nowait_fail = false;
    assert(handle.packets[0] == 2 && handle.refs == 1 && !allocated);

    /* A deletion deferred for the transaction was answered at once; the
     * worker that takes the entry out reports what it counted, with the
     * handle the deferral held. So does the walk, where the deferral's own
     * record could not be allocated. */
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 5, .bytes = 5 * 298 };
    cls.stats = (struct flow_stats){0};
    cls.command = FLOW_CLS_DESTROY;
    transaction_busy = true;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    transaction_busy = false;
    assert(!cls.stats.pkts && ft_find(&binding, cls.cookie) == e && !handle.reports);
    ft_retire_workfn(NULL);
    assert(!ft_count && !live_hw && handle.packets[0] == 5 && handle.bytes[0] == 5 * 284);
    assert(handle.reports == 1 && handle.refs == 1 && !allocated);
    cls.command = FLOW_CLS_REPLACE;
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 6, .bytes = 6 * 298 };
    cls.command = FLOW_CLS_DESTROY;
    transaction_busy = true; nowait_fail = true;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    transaction_busy = false; nowait_fail = false;
    assert(ft_find(&binding, cls.cookie) == e && handle.invalid);
    ft_retire_workfn(NULL);
    assert(!ft_count && handle.packets[0] == 6 && handle.refs == 1 && !allocated);
    cls.command = FLOW_CLS_REPLACE;

    /* And a deferred deletion of a generation this adapter had retired
     * already finds nothing more to report. */
    fixture();
    cls.nf_counter = true;
    assert(ft_replace(&binding, &cls) == 0);
    e = ft_find(&binding, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 5, .bytes = 5 * 298 };
    ft_neigh_invalidate(e);
    ft_retire_workfn(NULL);
    assert(!ft_count && handle.packets[0] == 5 && handle.refs == 1);
    cls.command = FLOW_CLS_DESTROY;
    transaction_busy = true;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    transaction_busy = false;
    ft_retire_workfn(NULL);
    assert(handle.packets[0] == 5 && handle.reports == 1 && handle.refs == 1 && !allocated);
    cls.command = FLOW_CLS_REPLACE;
    cls.nf_counter = false;
    assert(!allocated && !live_hw && ft_errors == errors + 1);
}

/* A binding released with directions still in the hardware -- its table
 * deleted, its device taken out of the table, the unload drain -- reports
 * what each had counted since its last report as it takes them out: no
 * deletion can reach the binding any more, and nothing was waiting for one. */
static void test_teardown_delta_unbind(void)
{
    struct cdx_ft_binding *bound;
    struct cdx_ft_entry *e;

    list_init(&table.flow_block.cb_list);
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    cls.nf_counter = true;
    assert(ask_flowtable_init() == 0);
    assert(bind_device_direct(&in, FLOW_BLOCK_BIND) == 0 && ft_bound == 1);
    bound = list_entry(ft_bindings.next, struct cdx_ft_binding, list);
    assert(bound->dev == &in);
    assert(ft_replace(bound, &cls) == 0 && ft_count == 1);
    e = ft_find(bound, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 8, .bytes = 8 * 298 };
    assert(bind_device_direct(&in, FLOW_BLOCK_UNBIND) == 0 && !ft_bound && !ft_count);
    assert(handle.packets[0] == 8 && handle.bytes[0] == 8 * 284 && handle.refs == 1);
    assert(bind_device_direct(&in, FLOW_BLOCK_BIND) == 0 && ft_bound == 1);
    bound = list_entry(ft_bindings.next, struct cdx_ft_binding, list);
    assert(ft_replace(bound, &cls) == 0 && ft_count == 1);
    e = ft_find(bound, cls.cookie);
    e->hw->stats = (struct cdx_ft_counters){ .packets = 9, .bytes = 9 * 298 };
    ask_flowtable_exit();
    assert(!ft_bound && handle.packets[0] == 17 && handle.reports == 2);
    assert(handle.refs == 1 && !allocated && !in.refs && !ft_count);
    assert(table.flow_block.cb_list.next == &table.flow_block.cb_list);
    cls.nf_counter = false;
}

static void test_device_recovery(void)
{
    struct net other_net;
    struct net_device unrelated = { .ifindex = in.ifindex };
    struct netdev_notifier_info info = { .dev = &unrelated };
    u64 rearms = ft_rearms;

    unsigned long events[] = {NETDEV_CHANGEMTU, NETDEV_GOING_DOWN, NETDEV_CHANGEADDR};
    for (unsigned e = 0; e < ARRAY_SIZE(events); e++) {
        unsigned long event = events[e];
        u64 *counter = event == NETDEV_CHANGEMTU ? &ft_mtu_invalidations :
                       event == NETDEV_CHANGEADDR ? &ft_mac_invalidations : &ft_link_invalidations;
        for (unsigned tcp = 0; tcp < 2; tcp++) {
            for (unsigned egress = 0; egress < 2; egress++) {
                struct nf_flow_offload_handle queued = { .refs = 1 }, fresh = { .refs = 1 };
                u64 invalidations = *counter;
                if (tcp) tcp_fixture(); else fixture();
                assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
                struct cdx_ft_binding *b = list_entry(ft_bindings.next, struct cdx_ft_binding, list);
                info.dev = &in;
                ft_netdev_event(NULL, event, &info);
                assert(!ft_invalid && *counter == invalidations); /* Empty binding. */
                assert(ft_replace(b, &cls) == 0);
                cls.cookie++; pk.src++;
                assert(ft_replace(b, &cls) == 0); /* Two entries share one flow generation. */
                info.dev = &out;
                ft_netdev_event(NULL, NETDEV_CHANGENAME, &info);
                ft_netdev_event(NULL, NETDEV_CHANGE, &info);
                assert(!handle.invalid && !ft_invalid); /* Same object, healthy carrier. */
                info.dev = &unrelated;
                ft_netdev_event(NULL, event, &info);
                info.dev = &in; in.net = &other_net;
                ft_netdev_event(NULL, event, &info);
                in.net = NULL;
                assert(!handle.invalid && *counter == invalidations);
                info.dev = egress ? &out : &in; /* Egress has no binding of its own. */
                unsigned marked = ipsec_marked_device;
                ft_netdev_event(NULL, event, &info);
                ft_netdev_event(NULL, event, &info);
                assert(handle.invalid && *counter == invalidations + 1);
                /* An SA riding the port carries both its address and, in the
                 * MTU it fragments SEC's output to, its MTU: each asks the
                 * SA to follow. Going down retires flows and leaves SAs. */
                assert(ipsec_marked_device == marked + (event == NETDEV_GOING_DOWN ? 0 : 2));
                /* A port going down has its entries out of the hardware by
                 * the time the event returns; the others wait for the worker. */
                unsigned left = event == NETDEV_GOING_DOWN ? 0 : 2;
                assert(!ft_invalid && !ft_invalid_done && ft_count == left && handle.refs == 1 + left);
                ft_retire_workfn(NULL);
                assert(ft_bound == 1 && !ft_count && !ft_handle_refs && !ft_neighbour_refs);
                assert(handle.refs == 1 && in.refs == 1 && !out.refs && !live_hw);

                /* IPv4 invalidates both cached dsts on MTU change. Even a queued
                 * request whose own egress is unchanged must reject the old
                 * reverse route, before allocation, and invalidate its handle. */
                cls.nf_handle = &queued; reverse_route.dst.valid = false;
                assert(ft_replace(b, &cls) == -EOPNOTSUPP && queued.invalid && queued.refs == 1);
                assert(!ft_count && !ft_invalid);
                reverse_route.dst.valid = true; cls.nf_handle = &fresh;
                physical_ok = false;
                assert(ft_replace(b, &cls) == -EOPNOTSUPP && !ft_count && !ft_invalid);
                physical_ok = true;
                out.mtu = cls.nf_mtu = 1400;
                /* Now smaller than what the ingress receives, which only a
                 * TCP direction is carried into: a UDP one stays in software. */
                if (!tcp) {
                    assert(ft_replace(b, &cls) == -EOPNOTSUPP && !ft_count && !ft_invalid);
                    tcp_flow();
                }
                assert(ft_replace(b, &cls) == 0);
                assert(ft_find(b, cls.cookie)->rule.mtu == 1400 && ft_bound == 1);
                assert(ft_rearms == rearms); /* No table recreation or global rearm. */

                /* MTU recovery must not reopen admission after a policy event. */
                ft_nexthop_event(NULL, NEXTHOP_EVENT_REPLACE, NULL);
                ft_netdev_event(NULL, event, &info);
                ft_retire_workfn(NULL);
                /* The latch holds the worker off, not a port that is stopping. */
                assert(ft_invalid && !ft_invalid_done && fresh.invalid &&
                       ft_count == (event == NETDEV_GOING_DOWN ? 0 : 1));
                ft_invalidate_work(NULL);
                assert(ft_invalid_done && ft_invalid && !ft_count);
                ft_netdev_event(NULL, event, &info);
                assert(ft_invalid_done && ft_invalid && ft_rearms == rearms);
                assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
                assert(!allocated && !in.refs && !out.refs && fresh.refs == 1);
                ft_invalid = 0; ft_invalid_done = false; out.mtu = 1500;
            }
        }
    }
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    info.dev = &out; out.carrier_lost = true;
    ft_netdev_event(NULL, NETDEV_CHANGE, &info);
    assert(handle.invalid && !ft_invalid);
    ft_retire_workfn(NULL);
    assert(!ft_count && !ft_handle_refs && !allocated);
    out.carrier_lost = false;
    fixture();
    out.dev_addr[5] ^= 1;
    u64 macs = ft_mac_invalidations;
    assert(ft_replace(&binding, &cls) == -ESTALE && handle.invalid);
    assert(!ft_count && !ft_invalid && ft_mac_invalidations == macs + 1);
    out.dev_addr[5] ^= 1;
    for (unsigned fatal = 0; fatal < 2; fatal++) {
        fixture();
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
        struct cdx_ft_binding *b = list_entry(ft_bindings.next, struct cdx_ft_binding, list);
        assert(ft_replace(b, &cls) == 0);
        info.dev = &out;
        unsigned rechecks = mc_rechecks, kicks = mroute_kicks;
        ft_netdev_event(NULL, NETDEV_CHANGEMTU, &info);
        /* Both multicast learners hear it too: a group is carried only while
         * no copy can outgrow a listener, installed groups included. */
        assert(mc_rechecks == rechecks + 1 && mroute_kicks == kicks + 1);
        deletion_error = fatal ? -EIO : -EAGAIN;
        ft_retire_workfn(NULL);
        deletion_error = 0;
        assert(ft_invalid && ft_fatal == !!fatal && !ft_count);
        ft_invalidate_work(NULL);
        ft_netdev_event(NULL, NETDEV_CHANGEMTU, &info);
        assert(ft_invalid && ft_invalid_done && ft_fatal == !!fatal);
        assert(ft_rearms == rearms && handle.refs == 1);
        assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
        assert(!allocated && !live_hw && !ft_handle_refs && !ft_neighbour_refs);
        ft_invalid = 0; ft_invalid_done = ft_fatal = false;
    }
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    unsigned scheduled_before = neigh_scheduled;
    ft_stopping = true; info.dev = &out;
    ft_netdev_event(NULL, NETDEV_CHANGEMTU, &info);
    assert(handle.invalid && neigh_scheduled == scheduled_before);
    ft_retire_workfn(NULL);
    assert(ft_count == 1); /* Unload owns this entry now. */
    assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
    ft_stopping = false;
    assert(ft_installs == ft_deletes && !allocated);
}

/* A port about to stop has every direction through it out of the hardware,
 * proven and accounted for, by the time the notifier returns: the stop marks
 * the port's transmit side down for the microcode, which then counts what a
 * linked entry sending to it matches and hands the frame to Linux, to be
 * counted again. Under the RTNL the notifier arrives with, the transaction let
 * go between batches. A lost carrier stops nothing in the hardware, nor does a
 * device that is not a port, and an unload retires everything itself: those
 * go to the worker, or to the unload, as before. */
static void test_stopping_port(void)
{
    struct netdev_notifier_info info;
    struct cdx_ft_entry *e;
    unsigned settled, yields, drains;

    for (unsigned egress = 0; egress < 2; egress++) {
        fixture();
        cls.nf_counter = true;
        assert(ft_replace(&binding, &cls) == 0);
        e = ft_find(&binding, cls.cookie);
        e->hw->stats = (struct cdx_ft_counters){ .packets = 6, .bytes = 6 * 298 };
        settled = settles; drains = l2_egress_drains;
        info.dev = egress ? &out : &in;
        rtnl = true;
        assert(ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info) == NOTIFY_DONE);
        assert(rtnl && !cdx_info->ctrl.mutex && !ft_watch_lock);
        rtnl = false;
        assert(handle.invalid && !ft_count && !live_hw && !owed && settles == settled + 1);
        assert(handle.packets[0] == 6 && handle.bytes[0] == 6 * 284 && handle.refs == 1);
        /* And the bridged pairs through the port, which no flow is. */
        assert(l2_egress_drains == drains + 1);
        ft_retire_workfn(NULL);
        assert(!ft_count && settles == settled + 1 && !allocated && !ft_invalid);
    }

    /* Batches behind one barrier, the transaction let go between them. */
    fixture();
    for (unsigned i = 0; i < 2 * FT_RETIRE_BATCH + 1; i++) {
        connection_rule(i);
        assert(ft_replace(&binding, &cls) == 0);
    }
    settled = settles; yields = reschedules;
    info.dev = &out;
    rtnl = true;
    ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info);
    rtnl = false;
    assert(!ft_count && !live_hw && !owed && settles == settled + 1);
    assert(reschedules == yields + 2 && handle.refs == 1 && !allocated);

    /* An unload beginning between two batches leaves it the rest, and what
     * the first batch unlinked is proven all the same. */
    fixture();
    for (unsigned i = 0; i < 2 * FT_RETIRE_BATCH + 1; i++) {
        connection_rule(i);
        assert(ft_replace(&binding, &cls) == 0);
    }
    settled = settles; drains = l2_egress_drains;
    stop_on_reschedule = true;
    rtnl = true;
    ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info);
    rtnl = false;
    assert(ft_stopping && !stop_on_reschedule && !cdx_info->ctrl.mutex);
    assert(ft_count == FT_RETIRE_BATCH + 1 && !owed && settles == settled + 1);
    assert(l2_egress_drains == drains);
    ft_stopping = false;
    ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info);
    assert(!ft_count && !live_hw && !owed && handle.refs == 1 && !allocated);

    /* A failure CDX is recovering from changes nothing: the ports walk the
     * tables until its restart sends them past the classifier, which needs
     * the RTNL the stop holds. */
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    ft_fatal = true; drains = l2_egress_drains;
    info.dev = &out;
    rtnl = true;
    ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info);
    rtnl = false;
    ft_fatal = false;
    assert(!ft_count && !live_hw && !owed && l2_egress_drains == drains + 1 && handle.refs == 1);

    /* What stops nothing the hardware sends to, or is an unload, whose
     * notifier removal replays the event for every port that is up. */
    for (unsigned which = 0; which < 3; which++) {
        struct net_device unrelated = { .ifindex = 77 };

        fixture();
        assert(ft_replace(&binding, &cls) == 0);
        info.dev = which == 1 ? &unrelated : &out;
        if (which == 0) out.carrier_lost = true;
        if (which == 2) ft_stopping = true;
        drains = l2_egress_drains;
        rtnl = true;
        ft_netdev_event(NULL, which == 0 ? NETDEV_CHANGE : NETDEV_GOING_DOWN, &info);
        rtnl = false;
        assert(ft_count == 1 && live_hw == 1 && l2_egress_drains == drains);
        assert(handle.invalid == (which != 1) && !cdx_info->ctrl.mutex);
        out.carrier_lost = false;
        if (which == 2) {
            assert(ft_remove(ft_find(&binding, cls.cookie)) == 0);
            ft_stopping = false;
            continue;
        }
        if (which == 1)
            ft_neigh_invalidate(ft_find(&binding, cls.cookie));
        ft_retire_workfn(NULL);
        assert(!ft_count && !live_hw && handle.refs == 1 && !allocated);
    }
}

/* A device leaves in the order the kernel removes it: the close raises
 * GOING_DOWN and DOWN, and the same RTNL hold then raises UNREGISTER, with no
 * admission between -- admission holds RTNL and refuses a port that is not
 * running. A bound device's table is unbound before this adapter hears
 * UNREGISTER: nf_tables' notifier, registered first since the adapter depends
 * on nf_tables, does it. So a flow's egress that is no binding -- a port no
 * table lists, an open VAP, a WireGuard device -- takes its flows out of the
 * hardware at its close, and its unregistration finds none left: bindings and
 * admission stay up, no other flow is retired by the device's own events,
 * nothing latches. (A device IPv4 routes lead through also takes their
 * nexthops along, and that sync retires every generation, the table up:
 * ft_fib_event().) A bound port removed the same way latches nothing either.
 * The global latch at UNREGISTER stays a backstop for an order the kernel
 * does not deliver (test_device_dependencies). */
static void test_removal_order(void)
{
    for (unsigned kind = 0; kind < 3; kind++) {
        struct netdev_notifier_info info = { .dev = &out };
        struct nf_flow_offload_handle other = { .refs = 1 };
        u64 links = ft_link_invalidations, rearms = ft_rearms;
        unsigned stopped_count;
        bool stopped_invalid;

        switch (kind) {
        case 0: fixture(); break;
        case 1: tcp_fixture(); vap_dev = &out; break;
        default: wg_fixture(); break;
        }
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0);
        struct cdx_ft_binding *b = bound_to(&block, &in);
        assert(b && ft_replace(b, &cls) == 0 && ft_count == 1 && out.refs == 1);
        assert(ft_device_role(&out) == FT_DEV_PORT);
        rtnl = true;
        assert(ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info) == NOTIFY_DONE);
        rtnl = false;
        /* Read here, asserted below: what the close left is what
         * UNREGISTER finds. */
        stopped_count = ft_count;
        stopped_invalid = ft_invalid;
        assert(ft_netdev_event(NULL, NETDEV_DOWN, &info) == NOTIFY_DONE);
        assert(ft_netdev_event(NULL, NETDEV_UNREGISTER, &info) == NOTIFY_DONE);
        assert(!ft_invalid && ft_bound == 1 && ft_rearms == rearms);
        assert(!stopped_count && !stopped_invalid && handle.invalid && !out.refs);
        assert(ft_link_invalidations > links && ft_device_role(&out) == FT_DEV_UNUSED);
        /* Admission is up: a fresh generation installs. */
        if (kind == 1) vap_dev = NULL;
        if (kind == 2) wg_unfixture();
        if (kind) fixture();
        cls.nf_handle = &other; cls.cookie++;
        assert(ft_replace(b, &cls) == 0 && ft_count == 1 && !ft_invalid);
        /* The bound port the same way: closed, unbound as nf_tables unbinds
         * it, unregistered. */
        info.dev = &in;
        rtnl = true;
        ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info);
        rtnl = false;
        stopped_count = ft_count;
        stopped_invalid = ft_invalid;
        ft_netdev_event(NULL, NETDEV_DOWN, &info);
        assert(bind_device(&in, FLOW_BLOCK_UNBIND) == 0);
        ft_netdev_event(NULL, NETDEV_UNREGISTER, &info);
        assert(!stopped_count && !stopped_invalid && other.invalid);
        assert(!ft_invalid && !ft_bound && !in.refs && !allocated && other.refs == 1);
    }
}

static void test_nexthop_objects(void)
{
    unsigned long events[] = {NEXTHOP_EVENT_DEL, NEXTHOP_EVENT_REPLACE,
        NEXTHOP_EVENT_RES_TABLE_PRE_REPLACE, NEXTHOP_EVENT_BUCKET_REPLACE, 999};
    ft_invalid = 0;
    assert(ft_nexthop_event(NULL, NEXTHOP_EVENT_HW_STATS_REPORT_DELTA, NULL) == NOTIFY_DONE);
    assert(!ft_invalid);
    for (unsigned i = 0; i < ARRAY_SIZE(events); i++) {
        assert(ft_nexthop_event(NULL, events[i], NULL) == NOTIFY_DONE);
        assert(ft_invalid); ft_invalid = 0;
    }
}

/* The conntrack mark is the only classification key, and one decode serves both
 * the hardware rule and the software Tx path, so what it produces is a contract
 * rather than an implementation detail. Three nibbles, each with a sentinel
 * meaning "unspecified": class queue, channel, ingress policer profile. */
/* A DSCP filter turning a port's map on or off marks what is installed there
 * and then waits for it to leave the hardware before the map may go to another
 * port: the map is one table with no port in it. Neither op relies on the
 * caller's RTNL, so both are driven here without it. */
static void test_egress_drain(void)
{
    u64 before;

    /* Nothing marked, nothing to wait for. */
    fixture();
    assert(!rtnl);
    assert(!ft_egress_drain(&out));

    /* An entry on the port is marked, and the drain is what takes it out of
     * the hardware. */
    assert(ft_replace(&binding, &cls) == 0 && ft_count == 1 && live_hw == 1);
    before = ft_qos_invalidations;
    ft_egress_changed(&out);
    assert(!rtnl && ft_qos_invalidations == before + 1 && handle.invalid && ft_count == 1);
    assert(!ft_egress_drain(&out));
    assert(!ft_count && !live_hw && !allocated && !out.refs);

    /* More of them than one retirement batch: the work requeues itself after
     * each, so the drain flushes it until it stays idle, the last run
     * settling what the others left owed. And a deletion of Linux's own whose
     * barrier is still owed to the settle work is waited for too. */
    fixture();
    for (unsigned i = 0; i < 2 * FT_RETIRE_BATCH + 1; i++) {
        connection_rule(i);
        assert(ft_replace(&binding, &cls) == 0);
    }
    ft_egress_changed(&out);
    assert(handle.invalid && work_queued_retire);
    {
        unsigned flushes = retire_flushes, before = settles;

        assert(!ft_egress_drain(&out));
        assert(retire_flushes == flushes + 3 && settles == before + 1 && !work_queued_retire);
    }
    assert(!ft_count && !live_hw && !allocated && !out.refs && !owed);
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    cls.command = FLOW_CLS_DESTROY;
    assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, &binding) == 0);
    cls.command = FLOW_CLS_REPLACE;
    assert(owed == 1 && work_queued_settle);
    assert(!ft_egress_drain(&out) && !owed && !work_queued_settle && !cdx_ft_pending());
    /* Retirements that keep the work queued as fast as it runs are not
     * waited out: the drain waits for as many runs as a full table takes,
     * and then goes on to what else it has to wait for. */
    {
        unsigned flushes = retire_flushes;

        work_queued_retire = retire_requeued_meanwhile = true;
        assert(!ft_egress_drain(&out));
        assert(retire_flushes == flushes + 1 + CDX_FT_MAX_ENTRIES / FT_RETIRE_BATCH);
        retire_requeued_meanwhile = work_queued_retire = false;
    }

    /* An admission the change races. The entry is on the watch list before
     * its hardware entry is built, so the change marks it mid-install and
     * the admission takes back what it built rather than leaving an entry
     * decided from the state before the change. */
    fixture();
    egress_change_on_add = &out;
    before = ft_qos_invalidations;
    assert(ft_replace(&binding, &cls) == -EIO);
    egress_change_on_add = NULL;
    assert(ft_qos_invalidations == before + 1 && !ft_count && !live_hw && !allocated);

    /* A global invalidation retires everything itself, and while its
     * recovery cannot prove the hardware stopped, nothing can be promised. */
    fixture();
    assert(ft_replace(&binding, &cls) == 0);
    list_add_tail(&binding.list, &ft_bindings);
    ft_invalid = 1; ft_invalid_done = false; ft_fatal = true; rtnl_busy = true;
    assert(ft_egress_drain(&out) == -EAGAIN);
    assert(!ft_count && !live_hw && !ft_invalid_done);
    rtnl_busy = false;
    assert(!ft_egress_drain(&out) && ft_invalid_done);
    list_del(&binding.list);
    ft_invalid = 0; ft_invalid_done = false; ft_fatal = false; latch_stopped = false;

    /* A rearm landing while the drain waits clears the latch and resets the
     * done flag with it; it only rearms a finished invalidation, so the
     * drain is done too rather than asked to come back. */
    ft_invalid = 1; ft_invalid_done = false; rearm_in_flush = true;
    assert(!ft_egress_drain(&out));
    rearm_in_flush = false;
    assert(!ft_invalid && !ft_invalid_done);

    /* An unload in progress retires everything on its own schedule. */
    ft_stopping = true;
    assert(ft_egress_drain(&out) == -EAGAIN);
    ft_stopping = false;

    /* An SA on the port whose rebuild is outstanding -- being rebuilt by a
     * pass now, or failed and waiting: a pass is asked for and waited on,
     * outside the control transaction every pass takes, and only a rebuild
     * that happened lets the drain say so. */
    ipsec_rebuild_pending_on = &out;
    ipsec_rebuild_succeeds = false;
    follow_scheduled = follow_flushes = 0;
    assert(ft_egress_drain(&out) == -EAGAIN);
    assert(follow_scheduled == 1 && follow_flushes == 1);
    assert(!ft_egress_drain(&decoy));
    ipsec_rebuild_succeeds = true;
    assert(!ft_egress_drain(&out) && !ipsec_rebuild_pending_on);
    assert(follow_scheduled == 2 && follow_flushes == 2);

    /* A multicast group either learner cannot vouch for holds the drain
     * too, each learner is asked outside the control transaction, and one
     * that fails does not keep the other from rebuilding what it can. */
    mc_drains = mr_drains = 0;
    mc_drain_rc = -EAGAIN;
    assert(ft_egress_drain(&out) == -EAGAIN && mc_drains == 1 && mr_drains == 1);
    mc_drain_rc = 0;
    mr_drain_rc = -EAGAIN;
    assert(ft_egress_drain(&out) == -EAGAIN && mc_drains == 2 && mr_drains == 2);
    mr_drain_rc = 0;
    assert(!ft_egress_drain(&out) && mc_drains == 3 && mr_drains == 3);

    /* A group rebuilt or deleted, or an SA's entry, whose barrier failed:
     * its old chain is out of the root's reach and parked, but a walk begun
     * before the splice may still be inside it, sending to the port's
     * queues. The drain issues a barrier for it, under the transaction, and
     * holds while that fails. So does a deletion that could not be proven
     * unlinked at all -- a group's root, latched with no invalidation of the
     * adapter's own -- until the ports that walk the tables are stopped
     * behind a barrier, as they stay until the restart settles it. A learner
     * that cannot vouch for a group is answered first: nothing is proven for
     * a chain not yet rebuilt. */
    proofs = 0;
    legacy_pending = 1; barrier_fails = true;
    assert(ft_egress_drain(&out) == -EAGAIN && proofs == 1 && legacy_pending == 1);
    assert(!cdx_info->ctrl.mutex);
    barrier_fails = false;
    assert(!ft_egress_drain(&out) && proofs == 2 && !legacy_pending);
    ft_fatal = true;
    assert(ft_egress_drain(&out) == -EAGAIN && proofs == 3);
    latch_stopped = true;
    assert(!ft_egress_drain(&out) && proofs == 4);
    ft_fatal = latch_stopped = false;
    mc_drain_rc = -EAGAIN; legacy_pending = 1;
    assert(ft_egress_drain(&out) == -EAGAIN && proofs == 4 && legacy_pending == 1);
    mc_drain_rc = 0;
    assert(!ft_egress_drain(&out) && proofs == 5 && !legacy_pending);

    /* An SA being deleted has left the watch list, and its entries -- an
     * outbound one reads the port's DSCP map -- leave the hardware only when
     * its retire work runs. The drain says so rather than wait for that
     * work, which can itself be waiting on RTNL. */
    ipsec_retiring = true;
    assert(ft_egress_drain(&out) == -EAGAIN && !cdx_info->ctrl.mutex);
    ipsec_retiring = false;
    assert(!ft_egress_drain(&out));
}

static void test_qos_decode(void)
{
    unsigned int saved_mask = ft_qos_mark_mask, saved_default = ft_qos_default_class;

    /* No mask configured is not "class zero" — it is classification switched
     * off, and admission refuses marked flows outright elsewhere. */
    ft_qos_mark_mask = 0; ft_qos_default_class = 0x123;
    assert(ft_qos_class(0xabc) == 0);

    /* The field is shifted down to its own base, so an operator may place it
     * anywhere in the word and keep the rest for policy routing or a VPN. */
    ft_qos_mark_mask = 0xfff00; ft_qos_default_class = 0;
    assert(ft_qos_class(0x12300) == 0x123);
    assert(ft_qos_class(0x12345) == 0x123);   /* bits outside the mask ignored */
    assert(ft_qos_class(0xfff12300) == 0x123);

    /* A masked mark of zero takes the named default rather than landing on
     * whatever zero happens to mean. */
    ft_qos_default_class = 0x207;
    assert(ft_qos_class(0x00000) == 0x207);
    assert(ft_qos_class(0x00045) == 0x207);

    /* A mask narrower than the encoding is not an error: the nibbles it does
     * not reach read zero, which every position spells "unspecified". */
    ft_qos_mark_mask = 0xf; ft_qos_default_class = 0;
    assert(ft_qos_class(0x7) == 0x007);

    /* Whether any class can carry a remark, which is what a port with no
     * tree asks the classifier about frames for at all: never with no mask,
     * not with a mask whose bits stop short of the remark flag unless the
     * default class carries one, and always with one that reaches it. */
    ft_qos_mark_mask = 0; ft_qos_default_class = CDX_FT_QOS_REMARK_MASK;
    assert(!ft_qos_remarks());
    ft_qos_mark_mask = 0xf0; ft_qos_default_class = 0;
    assert(!ft_qos_remarks());
    ft_qos_default_class = CDX_FT_QOS_REMARK_MASK | 46u << CDX_FT_QOS_DSCP_SHIFT;
    assert(ft_qos_remarks());
    /* A mask exactly as wide as the fields up to the flag reaches it; one
     * bit narrower stops at the policer. */
    ft_qos_mark_mask = (CDX_FT_QOS_QUEUE_MASK | CDX_FT_QOS_CHANNEL_MASK |
                        CDX_FT_QOS_POLICER_MASK | CDX_FT_QOS_REMARK_MASK) << 4;
    ft_qos_default_class = 0;
    assert(ft_qos_remarks());
    ft_qos_mark_mask = (CDX_FT_QOS_QUEUE_MASK | CDX_FT_QOS_CHANNEL_MASK |
                        CDX_FT_QOS_POLICER_MASK) << 4;
    assert(!ft_qos_remarks());

    ft_qos_mark_mask = saved_mask; ft_qos_default_class = saved_default;

    /* The layout, field by field from the mask's lowest bit: four bits of
     * class queue, six of channel, six of ingress policer -- sixteen, which a
     * mask beside mwan3's or pbr's alone has room for -- then the remark's
     * flag and six bits of codepoint. Each field's width is stated once and
     * its mask follows from it. */
    assert(CDX_FT_QOS_QUEUE_SHIFT == 0 && CDX_FT_QOS_QUEUE_BITS == 4);
    assert(CDX_FT_QOS_CHANNEL_SHIFT == 4 && CDX_FT_QOS_CHANNEL_BITS == 6);
    assert(CDX_FT_QOS_POLICER_SHIFT == 10 && CDX_FT_QOS_POLICER_BITS == 6);
    assert(CDX_FT_QOS_REMARK_SHIFT == 16 && CDX_FT_QOS_REMARK_BITS == 1);
    assert(CDX_FT_QOS_DSCP_SHIFT == 17 && CDX_FT_QOS_DSCP_BITS == 6);
    assert(CDX_FT_QOS_QUEUE_MASK == 0x00000fu && CDX_FT_QOS_CHANNEL_MASK == 0x0003f0u &&
           CDX_FT_QOS_POLICER_MASK == 0x00fc00u && CDX_FT_QOS_REMARK_MASK == 0x010000u &&
           CDX_FT_QOS_DSCP_MASK == 0x7e0000u);
    assert(CDX_FT_QOS_MAX_CHANNEL == 32 && CDX_FT_QOS_MAX_POLICER == 63);

    /* Validity. Each field is bounded at its own maximum, inclusive. The
     * channel field admits 32 because value n names channel n-1 and zero is a
     * sentinel; the policer field admits 63 because it is a plain profile
     * number with no sentinel to make room for. */
    assert(ft_qos_class_valid(0x000));
    assert(ft_qos_class_valid(0x00f));                       /* class queue 15 */
    assert(ft_qos_class_valid(CDX_FT_QOS_MAX_CHANNEL << CDX_FT_QOS_CHANNEL_SHIFT));
    assert(ft_qos_class_valid(CDX_FT_QOS_MAX_POLICER << CDX_FT_QOS_POLICER_SHIFT));
    assert(ft_qos_class_valid(0xfe0fu));                     /* all three, full */
    /* One past the channel bound names a channel the hardware does not have.
     * A flow asking for it is declined to software, never truncated onto a
     * queue nobody asked for -- every value up to what six bits hold. */
    for (unsigned channel = CDX_FT_QOS_MAX_CHANNEL + 1;
         channel <= CDX_FT_QOS_CHANNEL_MASK >> CDX_FT_QOS_CHANNEL_SHIFT; channel++)
        assert(!ft_qos_class_valid(channel << CDX_FT_QOS_CHANNEL_SHIFT));
    /* The policer field is exactly as wide as the pool: every value it can
     * hold is a profile, and a 64th cannot be named at all -- shifted into
     * place it is the remark's flag, not a profile. */
    assert(CDX_FT_QOS_POLICER_MASK >> CDX_FT_QOS_POLICER_SHIFT == CDX_FT_QOS_MAX_POLICER);
    assert(!(((CDX_FT_QOS_MAX_POLICER + 1u) << CDX_FT_QOS_POLICER_SHIFT) &
             CDX_FT_QOS_POLICER_MASK));

    /* The remark: a flag and six bits of codepoint. Every codepoint is valid --
     * six bits is exactly the field -- so the only thing out of range above the
     * policer field is a bit the encoding does not define at all. */
    assert(ft_qos_class_valid(CDX_FT_QOS_REMARK_MASK));            /* remark to CS0 */
    assert(ft_qos_class_valid(CDX_FT_QOS_REMARK_MASK |
                              (CDX_FT_QOS_MAX_DSCP << CDX_FT_QOS_DSCP_SHIFT)));
    /* Every field at its own maximum. Not CDX_FT_QOS_MASK itself: that has all
     * six channel bits set, and channel 63 is thirty-one past the thirty-two
     * CEETM has. */
    assert(ft_qos_class_valid(CDX_FT_QOS_QUEUE_MASK |
                              (CDX_FT_QOS_MAX_CHANNEL << CDX_FT_QOS_CHANNEL_SHIFT) |
                              (CDX_FT_QOS_MAX_POLICER << CDX_FT_QOS_POLICER_SHIFT) |
                              CDX_FT_QOS_REMARK_MASK |
                              (CDX_FT_QOS_MAX_DSCP << CDX_FT_QOS_DSCP_SHIFT)));
    assert(!ft_qos_class_valid(CDX_FT_QOS_MASK));
    assert(!ft_qos_class_valid(CDX_FT_QOS_MASK + 1));
    assert(!ft_qos_class_valid(~CDX_FT_QOS_MASK));

    /* The flag is why the codepoint needs one. Every other field spells
     * "unspecified" as zero, but DSCP zero is CS0 -- a real codepoint, and the
     * one an operator remarks *to* for best effort -- so "remark to zero" and
     * "do not remark" have to be different values, and they are. */
    assert(CDX_FT_QOS_REMARK_MASK != 0);
    assert((0u & CDX_FT_QOS_REMARK_MASK) == 0);                    /* says nothing */
    assert((CDX_FT_QOS_REMARK_MASK & CDX_FT_QOS_REMARK_MASK) != 0);/* says CS0 */

    /* The six bits sit above the flag and below nothing else. */
    assert(CDX_FT_QOS_DSCP_MASK >> CDX_FT_QOS_DSCP_SHIFT == CDX_FT_QOS_MAX_DSCP);
    assert(!(CDX_FT_QOS_DSCP_MASK & CDX_FT_QOS_REMARK_MASK));

    /* Twenty-three bits spoken for, nine left to the operator. */
    assert(CDX_FT_QOS_MASK == 0x7fffffu);        /* 23 contiguous bits from zero */
    assert((CDX_FT_QOS_MASK & (CDX_FT_QOS_MASK + 1)) == 0);
    assert(CDX_FT_QOS_QUEUE_BITS + CDX_FT_QOS_CHANNEL_BITS + CDX_FT_QOS_POLICER_BITS +
           CDX_FT_QOS_REMARK_BITS + CDX_FT_QOS_DSCP_BITS == 23);

    /* The egress mask is what the Tx path may index its class table with, so it
     * has to exclude the policer field and the remark -- neither says anything
     * about where a frame leaves -- and stay inside a table sized for the
     * class queue and the channel alone. Unmasked, a remark of CS7 would index
     * far past it. */
    assert(CDX_FT_QOS_EGRESS_MASK == 0x3ff);
    assert(!(CDX_FT_QOS_EGRESS_MASK & CDX_FT_QOS_POLICER_MASK));
    assert(!(CDX_FT_QOS_EGRESS_MASK & CDX_FT_QOS_REMARK_MASK));
    assert(!(CDX_FT_QOS_EGRESS_MASK & CDX_FT_QOS_DSCP_MASK));
    assert((CDX_FT_QOS_MASK & CDX_FT_QOS_EGRESS_MASK) == CDX_FT_QOS_EGRESS_MASK);

    /* Init refuses a mask wider than a class rather than narrowing it silently,
     * and that bound has to track the encoding. It did not when the policer
     * nibble was added: the check still said eight bits, so a mask covering all
     * three nibbles was refused and the adapter never came up. Both edges are
     * pinned here because only the rig caught it the first time. */
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    ft_qos_mark_mask = CDX_FT_QOS_MASK; ft_qos_default_class = 0;
    sec_refusal_folds = 0;
    ft_mr_xt_seen = 0;
    assert(ask_flowtable_init() == 0);
    /* Counting what SEC refused starts at load and ends at unload. */
    assert(sec_refusal_folds == 1);
    assert(ft_mr_xt_seen == xt_changes);
    ask_flowtable_exit();
    assert(sec_refusal_folds == 2);
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    ft_qos_mark_mask = (CDX_FT_QOS_MASK << 1) | 1;   /* one bit too wide */
    assert(ask_flowtable_init() == -EINVAL);
    /* The same width placed anywhere in the word is still a class: the field is
     * shifted down to its own base before it is measured. Twenty-three bits
     * fit at the top of the word, and no higher. */
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    ft_qos_mark_mask = CDX_FT_QOS_MASK << 9;
    assert(ft_qos_mark_mask == 0xfffffe00u && (ft_qos_mark_mask >> 9) == CDX_FT_QOS_MASK);
    assert(ask_flowtable_init() == 0);
    ask_flowtable_exit();
    /* Sixteen bits beside mwan3's (the low half of the word taken) or pbr's
     * (the high half): the queue, channel and policer fields whole, with the
     * route-only bits disjoint. */
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    ft_qos_mark_mask = 0xffff0000u; ft_route_mark_mask = 0x0000ffffu;
    assert(ask_flowtable_init() == 0);
    ask_flowtable_exit();
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    ft_qos_mark_mask = 0x0000ffffu; ft_route_mark_mask = 0xffff0000u;
    assert(ask_flowtable_init() == 0);
    ask_flowtable_exit();
    ft_route_mark_mask = 0;
    /* A mask with a hole in it is refused. The decode shifts the masked bits
     * down by the lowest one and reads the hole as a field's bits, so a mark
     * would be read as a class the operator never wrote -- whatever bits of
     * someone else's mark sit in the hole. Refused even narrow enough to fit,
     * and even when the hole is a single bit. */
    unsigned int holed[] = { 0x0f0fu, 0xf0f0u, 0x101u, 0xff00ffu, 0x80000001u,
                             0xffff0000u ^ (1u << 20) };
    for (unsigned i = 0; i < sizeof(holed) / sizeof(holed[0]); i++) {
        ft_ready=ft_stopping=false; registration_step=canceled=0;
        fixture();
        ft_qos_mark_mask = holed[i];
        assert(ask_flowtable_init() == -EINVAL);
    }
    /* And the check names the parameters, not a load: the same verdicts,
     * asked directly, for the in-tree masks and both edges. */
    ft_route_mark_mask = 0;
    ft_qos_default_class = 0;
    ft_qos_mark_mask = 0;                          assert(ft_qos_params_check() == 0);
    ft_qos_mark_mask = 0xf0;                       assert(ft_qos_params_check() == 0);
    ft_qos_mark_mask = CDX_FT_QOS_MASK;            assert(ft_qos_params_check() == 0);
    ft_qos_mark_mask = CDX_FT_QOS_MASK << 1;       assert(ft_qos_params_check() == 0);
    ft_qos_mark_mask = (CDX_FT_QOS_MASK << 1) | 1; assert(ft_qos_params_check() == -EINVAL);
    ft_qos_mark_mask = 0xf0f0u;                    assert(ft_qos_params_check() == -EINVAL);
    ft_qos_mark_mask = 0xffffffffu;                assert(ft_qos_params_check() == -EINVAL);
    ft_qos_mark_mask = 0xffff0000u;                assert(ft_qos_params_check() == 0);
    ft_route_mark_mask = 0x00010000u;              assert(ft_qos_params_check() == -EINVAL);
    ft_route_mark_mask = 0;
    ft_qos_default_class = (CDX_FT_QOS_MAX_CHANNEL + 1) << CDX_FT_QOS_CHANNEL_SHIFT;
    assert(ft_qos_params_check() == -EINVAL);
    ft_qos_default_class = CDX_FT_QOS_MAX_CHANNEL << CDX_FT_QOS_CHANNEL_SHIFT;
    assert(ft_qos_params_check() == 0);
    ft_qos_default_class = 0;
    /* Route-only bits inside the class's would decode as a class: refused at
     * load, and a disjoint pair loads. */
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    ft_qos_mark_mask = 0xf0; ft_route_mark_mask = 0x3ff0;
    assert(ask_flowtable_init() == -EINVAL);
    ft_route_mark_mask = 0x3f00;
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    assert(ask_flowtable_init() == 0);
    ask_flowtable_exit();
    ft_route_mark_mask = 0;
    ft_qos_mark_mask = saved_mask; ft_qos_default_class = saved_default;
    ft_ready=ft_stopping=false; registration_step=canceled=0;
}

/* Unload after a direct bind.
 *
 * Netfilter unwinds the binds it brokered indirectly when the adapter
 * unregisters, and it has no idea about a direct one -- that callback is the
 * flowtable's, and the flowtable is still alive. If the adapter does not hand
 * it back itself, it survives the unload still pointing at this module's text,
 * and the next queued offload calls it. On hardware that is
 * flow_offload_work_handler faulting on freed text with the table perfectly
 * healthy, which is exactly what the rig showed.
 *
 * Every bind takes this route now that the driver has an ndo_setup_tc, so
 * this is the ordinary case rather than a corner of one.
 */
static void test_direct_bind_unload(void)
{
    list_init(&table.flow_block.cb_list);
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    assert(ask_flowtable_init() == 0);
    assert(bind_device_direct(&in, FLOW_BLOCK_BIND) == 0);
    assert(ft_bound == 1 && in.refs == 1);
    /* The callback is live in the table, which is where it has to be for the
     * fault to be reachable at all. */
    assert(table.flow_block.cb_list.next != &table.flow_block.cb_list);
    /* A port that stopped forwarding just before unload still has its
     * software flows swept, while the module whose text the work runs is
     * here to run it. */
    unsigned flushes = stopped_flushes;
    ft_port_stopped(&out);
    assert(out.refs == 1);
    nswept = swept_under_rtnl = 0;

    ask_flowtable_exit();
    assert(stopped_flushes == flushes + 1 && !out.refs);
    assert(nswept == 1 && swept_under_rtnl == 1 && swept[0] == &out);

    /* Nothing may still name this module: not in the table Netfilter walks,
     * not on the adapter's own list. */
    assert(table.flow_block.cb_list.next == &table.flow_block.cb_list);
    assert(ft_block_list.next == &ft_block_list);
    /* And the release really ran, rather than the callback being dropped on
     * the floor: the binding is gone and its device reference with it. */
    assert(!ft_bound && !in.refs && !allocated && !ft_count);
}

/* Unload after a passive bind through the indirect route -- the route a Wi-Fi
 * VAP takes, having no ndo_setup_tc.
 *
 * Netfilter unwinds the indirect callbacks it brokered by their release
 * function alone. A passive binding that carried a release of its own was left
 * on Netfilter's indirect list, and the adapter's drain then freed it there:
 * the next driver to walk or extend that list touched freed memory. */
static void test_passive_indirect_unload(void)
{
    struct flow_block_cb *cb;
    unsigned linked = 0;

    list_init(&block.cb_list);
    ft_ready=ft_stopping=false; registration_step=canceled=0;
    fixture();
    assert(ask_flowtable_init() == 0);
    physical_ok = false;
    assert(bind_device(&in, FLOW_BLOCK_BIND) == 0 && ft_passive == 1 && !ft_bound && !in.refs);
    physical_ok = true;
    assert(bind_device(&out, FLOW_BLOCK_BIND) == 0 && ft_passive == 1 && ft_bound == 1);
    list_for_each_entry(cb, &flow_block_indr_list, indr_list)
        linked++;
    assert(linked == 2);

    ask_flowtable_exit();

    /* What the next driver on that list would do: walk it. A callback freed
     * while still linked is a use-after-free here, under ASan. */
    linked = 0;
    list_for_each_entry(cb, &flow_block_indr_list, indr_list)
        linked++;
    assert(!linked);
    assert(block.cb_list.next == &block.cb_list && ft_block_list.next == &ft_block_list);
    assert(!ft_passive && !ft_bound && !allocated && !in.refs && !out.refs);
}

/* A consumer binding the moment a route opens, while the load goes on: through
 * the indirect route a passive and a real bind, a flow admitted and all three
 * of the adapter's own work items queued; through the direct route a real
 * bind. A load failing after that owes every one of them back. */
static void bind_while_loading(void)
{
    if (!registered_setup_tc) {
        physical_ok = false;
        assert(bind_device(&decoy, FLOW_BLOCK_BIND) == 0 && ft_passive == 1);
        physical_ok = true;
        assert(bind_device(&in, FLOW_BLOCK_BIND) == 0 && ft_bound == 1);
        cls.command = FLOW_CLS_REPLACE;
        assert(ft_rule_callback(TC_SETUP_CLSFLOWER, &cls, bound_to(&block, &in)) == 0);
        assert(ft_count == 1 && live_hw == 1);
        queue_work(cdx_ctl_wq, &ft_retire_work);
        queue_delayed_work(cdx_ctl_wq, &ft_work, 0);
        queue_delayed_work(cdx_ctl_wq, &ft_rearm_work, HZ);
    } else if (!registered_qos_class) {
        assert(bind_device_direct(&out, FLOW_BLOCK_BIND) == 0 && ft_bound == 2);
    }
}
static void unwound(void)
{
    assert(!work_queued_invalidate && !work_queued_retire && !work_queued_rearm);
    assert(!work_queued_dev_stats);
    assert(!ft_bound && !ft_parked && !ft_passive && !ft_count && !live_hw && !allocated);
    assert(ft_bindings.next == &ft_bindings && ft_block_list.next == &ft_block_list);
    assert(block.cb_list.next == &block.cb_list);
    assert(table.flow_block.cb_list.next == &table.flow_block.cb_list);
    assert(flow_block_indr_list.next == &flow_block_indr_list);
    assert(!in.refs && !out.refs && !decoy.refs && handle.refs == 1);
    assert(!registered_setup_tc && !registered_qos_class && !registered_egress_changed);
}
static void test_registration(void)
{
    list_init(&block.cb_list);
    list_init(&table.flow_block.cb_list);
    /* The claim, the proc directory and its nine files, then the egress
     * hook and the six notifier chains: eighteen acquisitions. */
    for (registration_failure = 0; registration_failure <= 18; registration_failure++) {
        /* A fresh adapter instance, backed by an independently owned CDX. */
        ft_ready=ft_stopping=false; registration_step=canceled=0;
        work_queued_invalidate = work_queued_retire = work_queued_rearm = false;
        route_open_hook = registration_failure ? bind_while_loading : NULL;
        fixture();
        unsigned replays = mc_replays, switches = mc_switches;
        int rc=ask_flowtable_init();
        if (registration_failure) {
            assert(rc < 0 && !ft_ready && !ft_proc && !backend_claimed);
            unwound();
        } else {
            assert(!rc && ft_ready && backend_claimed);
            assert(mc_replays == replays + 1 && mc_switches == switches + 1);
            assert(bind_device(&in,FLOW_BLOCK_BIND) == 0);
            assert(bind_device(&out,FLOW_BLOCK_BIND) == 0);
            struct cdx_ft_binding *b=list_entry(ft_bindings.next,struct cdx_ft_binding,list);
            assert(b->dev == &in);
            assert(ft_replace(b,&cls) == 0 && live_hw == 1);
            unload_failures=2; retry_error=-EAGAIN;
            ask_flowtable_exit();
            assert(handle.invalid && unload_sleeps == 2);
        }
        assert(!ft_proc && !proc_dir_made && !ft_ready && !backend_claimed && !live_hw && !allocated);
        assert(!registered_egress_changed);
        assert(!netdev_registered && !neigh_registered && !fib_registered && !nexthop_registered && !indirect_registered);
        assert(!fdb_registered && !swdev_obj_registered && !outer_judging);
        assert(!ft_count && !ft_bound && !ft_neighbour_refs && !ft_handle_refs);
        assert(!in.refs && !out.refs && !cdx_info->ctrl.mutex);
    }
    registration_failure=0;
    route_open_hook = bind_while_loading;
    for (ft_init_fail_stage=1; ft_init_fail_stage<=8; ft_init_fail_stage++) {
        ft_ready=ft_stopping=false; registration_step=canceled=0;
        work_queued_invalidate = work_queued_retire = work_queued_rearm = false;
        fixture();
        assert(ask_flowtable_init() == -ENOMEM);
        assert(!ft_ready && !ft_proc && !backend_claimed && !cdx_info->ctrl.mutex);
        assert(!registered_egress_changed);
        assert(!netdev_registered && !neigh_registered && !fib_registered && !nexthop_registered && !indirect_registered);
        assert(!fdb_registered && !swdev_obj_registered && !outer_judging);
        unwound();
    }
    /* The three registrations CDX holds fail with -EBUSY rather than -ENOMEM,
     * and a later one failing has to give the earlier ones back: a module
     * that left the driver's ndo or the egress hook pointing into it would be
     * unloadable text on a path CDX still calls. The egress hook is claimed
     * first, before anything could bind; each of the other two fails with a
     * route already open and bound through, and the direct binds of the last
     * one are Netfilter's to keep unless the unwind drains them. */
    for (ft_init_fail_stage=9; ft_init_fail_stage<=11; ft_init_fail_stage++) {
        ft_ready=ft_stopping=false; registration_step=canceled=0;
        work_queued_invalidate = work_queued_retire = work_queued_rearm = false;
        fixture();
        unsigned deletes = ft_deletes;
        assert(ask_flowtable_init() == -EBUSY);
        assert(!ft_ready && !ft_proc && !backend_claimed && !indirect_registered);
        /* The admitted flow's generation is retired for Linux too, as at
         * unload, and its hardware entry went with its binding. The egress
         * hook's failure comes before any route opened, with nothing bound. */
        if (ft_init_fail_stage != 11)
            assert(handle.invalid && ft_deletes == deletes + 1);
        else
            assert(!handle.invalid && ft_deletes == deletes);
        unwound();
    }
    route_open_hook = NULL;
    ft_init_fail_stage=0;
    /* Fatal deletion on exit still waits for quiescence. Reload is refused. */
    ft_ready=ft_stopping=false; registration_step=canceled=0; fixture();
    assert(ask_flowtable_init() == 0);
    assert(bind_device(&in,FLOW_BLOCK_BIND) == 0);
    struct cdx_ft_binding *b=list_entry(ft_bindings.next,struct cdx_ft_binding,list);
    assert(ft_replace(b,&cls) == 0);
    deletion_error=-EIO; quiesce_fail=true; unload_failures=1;
    ask_flowtable_exit();
    assert(ft_fatal && !backend_claimed && !live_hw && !allocated && handle.invalid);
    assert(unload_sleeps == 3 && !ft_proc);
    assert(ask_flowtable_init() == -EOPNOTSUPP && !backend_claimed && !ft_proc);
    /* The refused claim comes before anything registers. */
    registration_failure=registration_step=0;
    assert(ask_flowtable_init() == -EOPNOTSUPP && !backend_claimed && !registration_step);
    assert(!ft_proc && !cdx_info->ctrl.mutex);
    ft_fatal=false;
    /* A load unwinding its own failure owes the same: a drain whose delete
     * fails fatally is proven by stopping the datapath, and the unwind waits
     * for that before it lets the claim go. With the adapter stopping, the
     * production ft_invalidate() queues no worker, so nothing else would;
     * this harness's latches regardless, and is cleared on either side. */
    {
        unsigned sleeps = unload_sleeps, tries = recoveries;

        route_open_hook = bind_while_loading;
        ft_init_fail_stage=9; ft_invalid=0;
        ft_ready=ft_stopping=false; registration_step=canceled=0;
        work_queued_invalidate = work_queued_retire = work_queued_rearm = false;
        fixture();
        deletion_error=-EIO; quiesce_fail=true; unload_failures=1;
        assert(ask_flowtable_init() == -EBUSY);
        assert(ft_fatal && !quiesce_fail && unload_sleeps == sleeps + 1);
        assert(recoveries == tries + 2);
        assert(!ft_ready && !ft_proc && !backend_claimed && !indirect_registered);
        unwound();
        route_open_hook = NULL;
        ft_init_fail_stage=0; deletion_error=0; ft_fatal=false; ft_invalid=0;
    }
}

/* ---- translated sessions (ask_flowtable_xlat.c) -------------------------
 *
 * NAT64 between the LAN client fd00::2 behind `in' and the server
 * 198.51.100.10 behind `out', mapped into 64:ff9b::/96 and translated through
 * the pool address 203.0.113.1. Direction 0 is the client's upload, IPv6 in on
 * `in' and IPv4 out on `out'; direction 1 the download, the other way. The
 * client registered below counts what it is told, inside the transaction. */
#define XLAT_POOL	0xcb007101
#define XLAT_SERVER	0xc633640a
#define XLAT_COOKIE	0x5e55ULL
static struct ask_xlat_flow xlat_flow;
static struct rtable xlat_rt4;
static struct rt6_info xlat_rt6;
static unsigned xlat_expired_calls, xlat_used_calls;
static u64 xlat_expired_cookie, xlat_used_cookie;
static unsigned long xlat_used_lastused;
/* What the client does from inside an expired, once: withdraw the session or
 * offer it again, standing in for another CPU doing so while the call is under
 * way, with what the adapter answered. */
static bool xlat_withdraw_in_expired, xlat_offer_in_expired;
static int xlat_in_expired_answer = -1;
/* Each session's expired calls, by its cookie's distance from XLAT_COOKIE;
 * and the translated directions still in the hardware at the last call. */
static unsigned xlat_expired_by[80], xlat_expired_entries;
static void xlat_expired_cb(u64 cookie)
{
    assert(cdx_info->ctrl.mutex && !ft_xlat_lock);
    xlat_expired_calls++;
    xlat_expired_cookie = cookie;
    xlat_expired_entries = ft_xlat_count;
    if (cookie - XLAT_COOKIE < ARRAY_SIZE(xlat_expired_by))
        xlat_expired_by[cookie - XLAT_COOKIE]++;
    if (xlat_withdraw_in_expired) {
        xlat_withdraw_in_expired = false;
        xlat_in_expired_answer = ask_xlat_withdraw(cookie);
    } else if (xlat_offer_in_expired) {
        xlat_offer_in_expired = false;
        xlat_in_expired_answer = ask_xlat_offer(&xlat_flow);
    }
}
static void xlat_used_cb(u64 cookie, unsigned long lastused)
{
    assert(cdx_info->ctrl.mutex);
    xlat_used_calls++;
    xlat_used_cookie = cookie;
    xlat_used_lastused = lastused;
}
static const struct ask_xlat_ops xlat_ops = { .expired = xlat_expired_cb, .used = xlat_used_cb };

static union nf_inet_addr xlat_client(void) { return (union nf_inet_addr){ .in6 = addr6(0xfd000000, 2) }; }
static union nf_inet_addr xlat_mapped(void) { return (union nf_inet_addr){ .in6 = addr6(0x0064ff9b, XLAT_SERVER) }; }

static void xlat_flow_fill(u8 proto)
{
    union nf_inet_addr client = xlat_client(), mapped = xlat_mapped();
    union nf_inet_addr pool = v4(htonl(XLAT_POOL)), server = v4(htonl(XLAT_SERVER));

    xlat_flow = (struct ask_xlat_flow){ .net = &init_net, .cookie = XLAT_COOKIE, .proto = proto,
                                        .tos = ASK_XLAT_TOS_COPY };
    xlat_flow.dir[0] = (struct ask_xlat_dir){
        .match = { .src = client, .dst = mapped, .sport = htons(40001), .dport = htons(5000),
                   .family = AF_INET6 },
        .xlat = { .src = pool, .dst = server, .sport = htons(61001), .dport = htons(5000),
                  .family = AF_INET },
        .ifindex = in.ifindex };
    xlat_flow.dir[1] = (struct ask_xlat_dir){
        .match = { .src = server, .dst = pool, .sport = htons(5000), .dport = htons(61001),
                   .family = AF_INET },
        .xlat = { .src = mapped, .dst = client, .sport = htons(5000), .dport = htons(40001),
                  .family = AF_INET6 },
        .ifindex = out.ifindex };
}

/* After fixture(): the server's neighbour on `out' and the client's on `in',
 * the routes each family's lookup finds, the latches clear and nothing told
 * yet. The fixture's own neighbour stays for a Netfilter offer beside. */
static void xlat_setup(u8 proto)
{
    alternate_gateway = (struct neighbour){ .tbl = &arp_tbl, .nud_state = NUD_REACHABLE,
        .ha = {2, 0x44, 0x44, 0x44, 0x44, 0x01}, .dev = &out,
        .primary_key = v4(htonl(XLAT_SERVER)) };
    gateway = (struct neighbour){ .tbl = &nd_tbl, .nud_state = NUD_REACHABLE,
        .ha = {2, 0x66, 0x66, 0x66, 0x66, 0x02}, .dev = &in, .primary_key = xlat_client() };
    xlat_rt4 = (struct rtable){ .dst = { .ops = &ipv4_ops, .dev = &out, .valid = true },
                                .rt_type = RTN_UNICAST };
    xlat_rt6 = (struct rt6_info){ .dst = { .ops = &ipv6_ops6, .dev = &in, .valid = true,
                                           .cookie = 0x7a7 } };
    xlat_route4 = &xlat_rt4;
    xlat_route6 = &xlat_rt6;
    xlat_fdb_port = NULL;
    xlat_fdb_mac = NULL;
    /* The adapter loaded and running, whatever an unload case before left:
     * a load starts with the queue open, as a module's statics are. */
    ft_ready = true;
    ft_xlat_closing = false;
    ft_invalid = 0;
    ft_fatal = ft_stopping = false;
    tc_unknown = rtnl_busy = false;
    tc_samples = 0;
    retry_error = deletion_error = 0;
    xlat_expired_calls = xlat_used_calls = 0;
    memset(xlat_expired_by, 0, sizeof(xlat_expired_by));
    xlat_withdraw_in_expired = xlat_offer_in_expired = false;
    xlat_in_expired_answer = -1;
    tc_known_hook = tc_kick_hook = add_hook = NULL;
    xlat_flow_fill(proto);
}

static struct cdx_ft_entry *xlat_entry(unsigned d)
{
    struct cdx_ft_entry *e;

    list_for_each_entry(e, &ft_xlat_list, binding_node)
        if (e->dir == d)
            return e;
    return NULL;
}

/* A session offered and decided: true when both directions went in. */
static bool xlat_admitted(void)
{
    assert(ask_xlat_offer(&xlat_flow));
    ft_xlat_workfn(NULL);
    /* Whatever the run unlinked -- a pair taken back, a retired holder --
     * proven before it let the transaction go. */
    assert(!xlat_rt4.dst.refs && !xlat_rt6.dst.refs && !rtnl && !owed);
    assert(ft_xlat_count == (unsigned)(xlat_entry(0) != NULL) + (xlat_entry(1) != NULL));
    return xlat_entry(0) && xlat_entry(1);
}

/* Withdrawn, and out of the hardware by the worker's direct retirement, with
 * no walk of the table: no callback for it. */
static void xlat_withdrawn(void)
{
    unsigned expired = xlat_expired_calls;

    atomic_set(&ft_retire_scan, 0);
    assert(ask_xlat_withdraw(XLAT_COOKIE));
    assert(!atomic_read(&ft_retire_scan));
    ft_xlat_workfn(NULL);
    assert(!ft_xlat_count && xlat_expired_calls == expired && list_empty(&ft_xlat_retiring));
}

/* An offer refused after it was queued: said expired once, nothing left. */
static void xlat_refused(void)
{
    unsigned expired = xlat_expired_calls, before = allocated, count = ft_count;

    assert(!xlat_admitted());
    assert(xlat_expired_calls == expired + 1 && xlat_expired_cookie == XLAT_COOKIE);
    assert(ft_count == count && !ft_xlat_count && !ft_xlat_sessions && allocated == before);
}

/* An offer turned away at the door, before anything was queued: nothing owed
 * and nothing said. */
static void xlat_turned_away(void)
{
    unsigned expired = xlat_expired_calls, head = ft_xlat_head;

    assert(!ask_xlat_offer(&xlat_flow));
    ft_xlat_workfn(NULL);
    assert(ft_xlat_head == head && xlat_expired_calls == expired && !ft_xlat_count);
}

static void test_xlat_admission(void)
{
    union nf_inet_addr client = xlat_client();
    struct cdx_ft_entry *e0, *e1;
    unsigned before, kicks = xlat_work_kicks, tc = tc_kicks;
    u64 installs = ft_xlat_installs;
    int in_refs, out_refs;

    fixture();
    xlat_setup(IPPROTO_TCP);
    before = allocated;
    in_refs = in.refs;
    out_refs = out.refs;
    /* With no client nothing is queued, and nothing is owed. */
    assert(!ask_xlat_offer(&xlat_flow) && xlat_work_kicks == kicks);
    assert(ask_xlat_register(&xlat_ops) == 0 && ft_xlat_active && tc_kicks == tc + 1);
    assert(ask_xlat_register(&xlat_ops) == -EBUSY);
    assert(ask_xlat_offer(&xlat_flow) && xlat_work_kicks == kicks + 1 && !xlat_work_delay);
    ft_xlat_workfn(NULL);
    assert(ft_count == 2 && ft_xlat_count == 2 && ft_xlat_sessions == 1 && live_hw == 2);
    assert(ft_handle_refs == 2 && ft_neighbour_refs == 2 && !xlat_expired_calls && !rtnl);
    e0 = xlat_entry(0);
    e1 = xlat_entry(1);
    assert(e0 && e1 && !e0->binding && !e1->binding && e0->owner == e1->owner);
    assert(e0->cookie == XLAT_COOKIE && e1->cookie == XLAT_COOKIE);
    /* The upload: keyed on the client's IPv6 tuple at `in', translated to the
     * pool's IPv4 tuple out of `out', to the server's neighbour, from the
     * port Linux sends from, at the IPv4 route's MTU. */
    assert(e0->rule.family == AF_INET6 && e0->rule.xlat_family == AF_INET);
    assert(e0->rule.xlat_tos == ASK_XLAT_TOS_COPY && e0->rule.proto == IPPROTO_TCP);
    assert(nf_inet_addr_cmp(&e0->rule.src, &client));
    assert(nf_inet_addr_cmp(&e0->rule.dst, &xlat_flow.dir[0].match.dst));
    assert(is4(&e0->rule.new_src, htonl(XLAT_POOL)) && is4(&e0->rule.new_dst, htonl(XLAT_SERVER)));
    assert(e0->rule.sport == htons(40001) && e0->rule.dport == htons(5000));
    assert(e0->rule.new_sport == htons(61001) && e0->rule.new_dport == htons(5000));
    assert(e0->rule.in == &in && e0->rule.in_logical == &in);
    assert(e0->rule.out == &out && e0->rule.out_logical == &out);
    assert(e0->rule.mtu == 1500 && !e0->rule.mtu_follows_dev && !e0->rule.detour);
    assert(e0->rule.next_hop_family == AF_INET && is4(&e0->next_hop, htonl(XLAT_SERVER)));
    assert(ether_addr_equal(e0->rule.dst_mac, alternate_gateway.ha));
    assert(ether_addr_equal(e0->rule.src_mac, out.dev_addr));
    assert(!e0->rule.qos && !e0->rule.sa_handle && !e0->rule.in_sa_handle);
    assert(!e0->rule.out_tunnel.present && !e0->rule.in_tunnel.present);
    /* The download the other way round, its IPv6 MTU its device's. */
    assert(e1->rule.family == AF_INET && e1->rule.xlat_family == AF_INET6);
    assert(is4(&e1->rule.src, htonl(XLAT_SERVER)) && is4(&e1->rule.dst, htonl(XLAT_POOL)));
    assert(nf_inet_addr_cmp(&e1->rule.new_dst, &client));
    assert(e1->rule.in == &out && e1->rule.out == &in && e1->rule.mtu == 1500);
    assert(e1->rule.mtu_follows_dev && e1->rule.next_hop_family == AF_INET6);
    assert(nf_inet_addr_cmp(&e1->next_hop, &client));
    assert(ether_addr_equal(e1->rule.dst_mac, gateway.ha));
    assert(ether_addr_equal(e1->rule.src_mac, in.dev_addr));
    /* Each holds its ingress port as well as its egress, with no binding to
     * pin either, and gave back every route it looked up. */
    assert(in.refs == in_refs + 2 && out.refs == out_refs + 2);
    /* Looked up as the translator routes its own packets. */
    assert(xlat_last_fl4.saddr == htonl(XLAT_POOL) && xlat_last_fl4.daddr == htonl(XLAT_SERVER));
    assert(xlat_last_fl4.flowi4_proto == IPPROTO_TCP && xlat_last_fl4.fl4_sport == htons(61001));
    assert(!memcmp(&xlat_last_fl6.daddr, &client.in6, sizeof(client.in6)));
    /* An offer of the session it holds is folded into it. */
    assert(xlat_admitted() && ft_count == 2 && !xlat_expired_calls);
    assert(ft_xlat_head == ft_xlat_tail && ft_xlat_installs == installs + 1);
    /* The download's neighbour moving retires both directions, said once. */
    gateway.ha[5]++;
    ft_neigh_event(NULL, NETEVENT_NEIGH_UPDATE, &gateway);
    ft_retire_workfn(NULL);
    assert(!ft_count && !ft_xlat_count && !ft_xlat_sessions && !live_hw);
    assert(!ft_handle_refs && !ft_neighbour_refs);
    assert(xlat_expired_calls == 1 && xlat_expired_cookie == XLAT_COOKIE);
    assert(in.refs == in_refs && out.refs == out_refs && allocated == before);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!ft_xlat_active && !ask_xlat_offer(&xlat_flow) && xlat_expired_calls == 1);
}

static void test_xlat_refusals(void)
{
    static struct xfrm_state transform;
    u64 busy;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    /* Refused at the door, with nothing owed: another namespace, a protocol
     * other than TCP or UDP, two directions in one family, a malformed one. */
#define XLAT_DOOR(...) do { xlat_flow_fill(IPPROTO_TCP); __VA_ARGS__; \
    assert(!ask_xlat_offer(&xlat_flow)); } while (0)
    XLAT_DOOR(xlat_flow.net = NULL);
    XLAT_DOOR(xlat_flow.proto = IPPROTO_ICMP);
    XLAT_DOOR(xlat_flow.proto = IPPROTO_ICMPV6);
    XLAT_DOOR(xlat_flow.dir[0].xlat.family = AF_INET6;
              xlat_flow.dir[0].xlat.src = xlat_client(); xlat_flow.dir[0].xlat.dst = xlat_mapped());
    XLAT_DOOR(xlat_flow.dir[1].match.family = AF_INET6);
    XLAT_DOOR(xlat_flow.dir[0].ifindex = 0);
    XLAT_DOOR(xlat_flow.dir[0].match.sport = 0);
    XLAT_DOOR(xlat_flow.dir[1].xlat.dport = 0);
    XLAT_DOOR(xlat_flow.dir[0].xlat.dst = v4(htonl(0xe0000001)));
    XLAT_DOOR(xlat_flow.dir[1].xlat.dst.in6 = addr6(0xfe800000, 2));
    assert(!xlat_expired_calls && ft_xlat_head == ft_xlat_tail);
    /* Refused once queued, each said expired: no route, a tunnel or an
     * encapsulation on the way out, a route that does not forward or whose
     * MTU is set above its device's, no neighbour, a port the classifier
     * cannot program, and a translator that received a direction where its
     * sibling does not leave. */
#define XLAT_REFUSED(...) do { fixture(); xlat_setup(IPPROTO_TCP); __VA_ARGS__; \
    xlat_refused(); } while (0)
    XLAT_REFUSED(xlat_route4 = NULL);
    XLAT_REFUSED(xlat_route6 = NULL);
    XLAT_REFUSED(xlat_rt4.dst.dev = &sit);
    XLAT_REFUSED(xlat_rt6.dst.lwtstate = &transform);
    XLAT_REFUSED(xlat_rt6.dst.mtu = 1501; xlat_rt6.dst.mtu_locked = true);
    XLAT_REFUSED(xlat_rt4.rt_type = RTN_UNICAST + 1);
    XLAT_REFUSED(xlat_rt6.rt6i_flags = RTF_LOCAL);
    XLAT_REFUSED(alternate_gateway.nud_state = NUD_FAILED);
    XLAT_REFUSED(gateway.dead = true);
    XLAT_REFUSED(physical_ok = false);
    XLAT_REFUSED(xlat_flow.dir[0].ifindex = upper.ifindex);
    XLAT_REFUSED(xlat_flow.dir[1].ifindex = in.ifindex);
    /* tc in software where a direction leaves, as the sample says. */
    XLAT_REFUSED(tc_samples = 1;
                 tc_sample[0] = (typeof(tc_sample[0])){ .dev = &out, .soft = FT_TC_TX });
    /* And on the way in: a translated direction never meets the fast path,
     * so its whole receive stack counts, the logical device included. */
    XLAT_REFUSED(xlat_rt6.dst.dev = &br; xlat_fdb_port = &in; xlat_fdb_mac = gateway.ha;
                 gateway.dev = &br; in.master = &br; xlat_flow.dir[0].ifindex = br.ifindex;
                 tc_samples = 1;
                 tc_sample[0] = (typeof(tc_sample[0])){ .dev = &br, .soft = FT_TC_RX_L4 });
    tc_samples = 0;
    in.master = NULL;
    /* The budget the flowtable shares, and the translated half of it. */
    XLAT_REFUSED(ft_count = CDX_FT_MAX_ENTRIES - 1);
    ft_count = 0;
    fixture();
    xlat_setup(IPPROTO_TCP);
    ft_xlat_count = FT_XLAT_MAX_ENTRIES - 1;
    assert(ask_xlat_offer(&xlat_flow));
    ft_xlat_workfn(NULL);
    assert(!ft_count && !live_hw && xlat_expired_calls == 1);
    assert(ft_xlat_count == FT_XLAT_MAX_ENTRIES - 1);
    ft_xlat_count = 0;
    /* A latch refuses without asking for RTNL. */
    {
        unsigned tries = rtnl_trylocks;

        XLAT_REFUSED(ft_invalid = 1);
        assert(rtnl_trylocks == tries);
        XLAT_REFUSED(ft_fatal = true);
        XLAT_REFUSED(ft_observe = true);
        ft_observe = false;
    }
    /* What can clear by itself waits in the queue, owing nothing yet: RTNL
     * taken, or no tc sample. Both are tried again later, and admitted. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    busy = ft_xlat_busy;
    rtnl_busy = true;
    assert(ask_xlat_offer(&xlat_flow));
    ft_xlat_workfn(NULL);
    assert(!ft_count && !xlat_expired_calls && ft_xlat_busy == busy + 1);
    assert(ft_xlat_head - ft_xlat_tail == 1 && xlat_work_delay == FT_XLAT_RETRY);
    rtnl_busy = false;
    tc_unknown = true;
    {
        unsigned tc = tc_kicks;

        ft_xlat_workfn(NULL);
        assert(!ft_count && !xlat_expired_calls && tc_kicks == tc + 1);
        assert(ft_xlat_head - ft_xlat_tail == 1);
    }
    tc_unknown = false;
    ft_xlat_workfn(NULL);
    assert(ft_count == 2 && !xlat_expired_calls && ft_xlat_head == ft_xlat_tail);
    xlat_withdrawn();
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated && !ft_count && !in.refs && !out.refs);
}

/* An IPv4 packet the ingress port takes whole is twenty bytes longer as IPv6,
 * an IPv6 one twenty shorter as IPv4. UDP is carried only where the
 * translation of the largest frame fits (A452), and so is TCP into IPv4,
 * which no MSS clamp reaches; TCP into IPv6 is carried into a path it does
 * not fit. What the route's MTU alone is certain to refuse is turned away at
 * the door, with nothing queued. */
static void test_xlat_mtu(void)
{
    struct cdx_ft_entry *e;
    unsigned tries;
    u64 door;

    fixture();
    xlat_setup(IPPROTO_UDP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    /* 1500 everywhere: the download grows to 1520 into a 1500-byte LAN, which
     * the IPv6 route's MTU already says -- without RTNL or the transaction,
     * however often the translator offers it. */
    door = ft_xlat_mtu_refusals;
    tries = rtnl_trylocks;
    xlat_turned_away();
    xlat_turned_away();
    assert(ft_xlat_mtu_refusals == door + 2 && rtnl_trylocks == tries);
    /* Nothing of it is kept to go stale: with the LAN port taking 1520 the
     * next offer is admitted, the download fitting and the upload of a
     * 1520-byte IPv6 packet leaving as 1500 bytes of IPv4. */
    in.mtu = 1520;
    assert(xlat_admitted());
    assert(xlat_entry(0)->rule.mtu == 1500 && xlat_entry(1)->rule.mtu == 1520);
    xlat_withdrawn();
    /* And a route locked below that turns it away again, until it goes. */
    xlat_rt6.dst.mtu = 1500;
    xlat_rt6.dst.mtu_locked = true;
    xlat_turned_away();
    xlat_rt6.dst.mtu = 0;
    xlat_rt6.dst.mtu_locked = false;
    assert(xlat_admitted());
    xlat_withdrawn();
    /* One byte less on the IPv4 route and the upload no longer fits: a
     * refusal only the port's own MTU decides, so it is the worker's. */
    fixture();
    xlat_setup(IPPROTO_UDP);
    in.mtu = 1520;
    xlat_rt4.dst.mtu = 1499;
    xlat_refused();
    /* TCP into IPv4 likewise: 1480 bytes of IPv4 from a 1500-byte LAN fit
     * 1480 and not 1479, the worker's to say; far below, the route says it. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    xlat_rt4.dst.mtu = 1480;
    assert(xlat_admitted() && xlat_entry(0)->rule.mtu == 1480);
    xlat_withdrawn();
    fixture();
    xlat_setup(IPPROTO_TCP);
    xlat_rt4.dst.mtu = 1479;
    xlat_refused();
    fixture();
    xlat_setup(IPPROTO_TCP);
    xlat_rt4.dst.mtu = 1400;
    xlat_turned_away();
    /* TCP into IPv6 is carried into a smaller path, at the route's MTU. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    xlat_rt6.dst.mtu = 1400;
    assert(xlat_admitted() && xlat_entry(1)->rule.mtu == 1400);
    xlat_withdrawn();
    /* And never below the egress family's floor. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    xlat_rt6.dst.mtu = IPV6_MIN_MTU - 1;
    xlat_refused();
    fixture();
    xlat_setup(IPPROTO_TCP);
    xlat_rt6.dst.mtu = IPV6_MIN_MTU;
    assert(xlat_admitted());
    e = xlat_entry(1);
    assert(e->rule.mtu == IPV6_MIN_MTU && e->rule.mtu_follows_dev);
    /* The IPv6 egress follows its device's IPv6 MTU, as an IPv6 flow's does:
     * lowered under it, the counter pass retires the session. */
    in.ip6_mtu = IPV6_MIN_MTU - 8;
    ft_stats_workfn(NULL);
    ft_retire_workfn(NULL);
    assert(!ft_xlat_count && xlat_expired_calls == 1);
    in.ip6_mtu = 0;
    in.mtu = 1500;
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated && !in.refs && !out.refs);
}

/* Both directions or neither: a failure installing the second takes the
 * first out, and so does anything the recheck after publication finds. */
static void test_xlat_pairs(void)
{
    u64 routes = ft_route_invalidations;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    hardware_fail_nth = 2;
    xlat_refused();
    assert(!live_hw && !hardware_fail_nth && !in.refs && !out.refs && !ft_handle_refs);
    /* The first, alone, failing installs nothing either. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    hardware_fail_nth = 1;
    xlat_refused();
    /* A route that moved between its lookup and the publication. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    xlat_rt6.dst.valid = false;
    xlat_refused();
    assert(ft_route_invalidations == routes + 1 && !live_hw);
    /* An invalidation latched while the entries were being added. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    invalidate_on_add = true;
    xlat_refused();
    invalidate_on_add = false;
    ft_invalid = 0;
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated && !live_hw);
}

/* One hardware key, one entry: a Netfilter flow and a translated direction
 * on the same port and tuple refuse each other in either order, and a key an
 * entry whose owner is retired still holds goes to the newcomer, in either
 * order too. */
static void test_xlat_collision(void)
{
    struct cdx_ft_entry *nf;

    fixture6();
    tcp_flow();
    assert(ft_replace(&binding, &cls) == 0);
    nf = ft_find(&binding, cls.cookie);
    assert(nf && ft_count == 1);
    xlat_setup(IPPROTO_TCP);
    /* The upload arrives as that flow does, on `in' with its tuple, and
     * the download goes back to its source. */
    xlat_flow.dir[0].match.src.in6 = i6k.src;
    xlat_flow.dir[0].match.dst.in6 = i6k.dst;
    xlat_flow.dir[0].match.sport = pk.src;
    xlat_flow.dir[0].match.dport = pk.dst;
    xlat_flow.dir[1].xlat.src.in6 = i6k.dst;
    xlat_flow.dir[1].xlat.dst.in6 = i6k.src;
    xlat_flow.dir[1].xlat.sport = pk.dst;
    xlat_flow.dir[1].xlat.dport = pk.src;
    gateway.primary_key.in6 = i6k.src;
    assert(ask_xlat_register(&xlat_ops) == 0);
    xlat_refused();
    assert(ft_find(&binding, cls.cookie) == nf && ft_owner_valid(nf->owner));
    /* The translated session in first, the Netfilter offer refused. */
    assert(ft_remove(nf) == 0);
    assert(xlat_admitted());
    assert(ft_replace(&binding, &cls) == -EEXIST && ft_count == 2);
    /* A retired translated entry's key goes to a Netfilter offer before its
     * retirement has run, unlinked and proven out first; the session's other
     * direction leaves with the walk, and the session is said expired once
     * both have. */
    {
        unsigned settled = settles;

        ft_owner_invalidate(xlat_entry(1)->owner, &ft_link_invalidations);
        assert(ft_replace(&binding, &cls) == 0 && ft_count == 2 && settles == settled + 1);
        assert(!xlat_entry(0) && xlat_entry(1) && ft_xlat_count == 1 && xlat_expired_calls == 1);
        nf = ft_find(&binding, cls.cookie);
        assert(nf && ft_owner_valid(nf->owner));
        ft_retire_workfn(NULL);
        assert(ft_count == 1 && !ft_xlat_count && xlat_expired_calls == 2);
        assert(ft_find(&binding, cls.cookie) == nf);
    }
    /* A retired Netfilter entry's key goes to a translated offer. */
    handle.invalid = true;
    assert(xlat_admitted() && ft_count == 2 && !ft_find(&binding, cls.cookie));
    /* Said expired: the collision refused first, and the session retired. */
    assert(handle.refs == 1 && xlat_expired_calls == 2);
    xlat_withdrawn();
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated && !ft_count);
}

/* One owner for both directions, a reference each: the session is said
 * expired once, when its last direction leaves, and not before. */
static void test_xlat_owner(void)
{
    struct cdx_ft_entry *e0, *e1;
    struct ft_xlat_owner *o;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    e0 = xlat_entry(0);
    e1 = xlat_entry(1);
    o = container_of(e0->owner, struct ft_xlat_owner, owner);
    assert(e1->owner == &o->owner && o->refs == 2 && o->answers && o->cookie == XLAT_COOKIE);
    assert(ft_owner_valid(e0->owner) && ft_handle_refs == 2);
    assert(ft_remove(e1) == 0);
    assert(o->refs == 1 && ft_xlat_count == 1 && ft_handle_refs == 1 && !xlat_expired_calls);
    assert(ft_remove(e0) == 0);
    assert(!ft_xlat_count && !ft_xlat_sessions && !ft_handle_refs && xlat_expired_calls == 1);
    /* Offered again after it left, a fresh owner. */
    assert(xlat_admitted());
    assert(container_of(xlat_entry(0)->owner, struct ft_xlat_owner, owner)->refs == 2);
    /* Retired through either direction, the other answers the same, and the
     * retirement is counted by the call that made it alone. */
    {
        u64 links = ft_link_invalidations;

        ft_owner_invalidate(xlat_entry(1)->owner, &ft_link_invalidations);
        assert(!ft_owner_valid(xlat_entry(0)->owner) && ft_link_invalidations == links + 1);
        ft_owner_invalidate(xlat_entry(0)->owner, &ft_link_invalidations);
        assert(ft_link_invalidations == links + 1);
    }
    ft_retire_workfn(NULL);
    assert(!ft_xlat_count && xlat_expired_calls == 2);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated);
}

/* The keepalive: said from the counter pass, only when packets moved, once a
 * pass per session whichever directions moved. */
static void test_xlat_keepalive(void)
{
    unsigned queued;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    ft_stats_workfn(NULL);
    assert(!xlat_used_calls);
    xlat_entry(0)->hw->stats.packets = 10;
    xlat_entry(0)->hw->stats.bytes = 10 * 80;
    xlat_entry(0)->hw->stats.lastused = (u32)(jiffies - 5);
    ft_stats_workfn(NULL);
    assert(xlat_used_calls == 1 && xlat_used_cookie == XLAT_COOKIE);
    assert(xlat_used_lastused == jiffies - 5);
    ft_stats_workfn(NULL);
    assert(xlat_used_calls == 1);
    /* Both moving in one pass are said once in it; the later movement waits
     * for the next pass, which says it though nothing moved meanwhile. The
     * pass visits the upload first, as it was installed. */
    xlat_entry(0)->hw->stats.packets = 20;
    xlat_entry(1)->hw->stats.packets = 7;
    xlat_entry(1)->hw->stats.lastused = (u32)(jiffies - 2);
    ft_stats_workfn(NULL);
    assert(xlat_used_calls == 2 && xlat_used_lastused == jiffies - 5);
    ft_stats_workfn(NULL);
    assert(xlat_used_calls == 3 && xlat_used_lastused == jiffies - 2);
    ft_stats_workfn(NULL);
    assert(xlat_used_calls == 3);
    /* Netfilter asks for none of their counters, so with stats_ms zero the
     * passes still run while a translated direction is installed. */
    ft_stats_ms = 0;
    queued = stats_queued;
    ft_stats_kick();
    assert(stats_queued == queued + 1 && stats_delay == msecs_to_jiffies(FT_STATS_XLAT_MS));
    xlat_withdrawn();
    ft_stats_kick();
    assert(stats_queued == queued + 1);
    ft_stats_ms = 1000;
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated);
}

/* A withdrawal says nothing: before the worker decides the offer, while the
 * session is installed, and for every owner of it, each retired directly by
 * the translation worker with no walk of the table. One landing while the
 * session's expired is being said cannot stop that call, and is told so; an
 * offer landing then is turned away, the call answering what came before. */
static void test_xlat_withdraw(void)
{
    u64 withdrawals = ft_xlat_withdrawals;
    unsigned kicks;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    /* Queued and not yet decided: nothing to retire, nothing counted. */
    assert(ask_xlat_offer(&xlat_flow));
    assert(ask_xlat_withdraw(XLAT_COOKIE));
    ft_xlat_workfn(NULL);
    assert(!ft_count && !xlat_expired_calls && ft_xlat_withdrawals == withdrawals);
    /* Installed: marked at once, out of the hardware by the worker it
     * queued. */
    assert(xlat_admitted());
    atomic_set(&ft_retire_scan, 0);
    kicks = xlat_work_kicks;
    assert(ask_xlat_withdraw(XLAT_COOKIE));
    assert(ft_xlat_withdrawals == withdrawals + 1 && !ft_owner_valid(xlat_entry(0)->owner));
    assert(!atomic_read(&ft_retire_scan) && xlat_work_kicks == kicks + 1);
    assert(ft_count == 2 && !list_empty(&ft_xlat_retiring));
    ft_xlat_workfn(NULL);
    assert(!ft_count && !xlat_expired_calls && list_empty(&ft_xlat_retiring));
    /* A retired owner still leaving, and an offer queued since: both go, the
     * owner directly, and neither says anything. */
    assert(xlat_admitted());
    ft_owner_invalidate(xlat_entry(0)->owner, &ft_link_invalidations);
    assert(ask_xlat_offer(&xlat_flow));
    assert(ask_xlat_withdraw(XLAT_COOKIE));
    ft_xlat_workfn(NULL);
    ft_retire_workfn(NULL);
    assert(!ft_count && !xlat_expired_calls && ft_xlat_head == ft_xlat_tail);
    /* Another session's withdrawal touches nothing of this one. */
    assert(xlat_admitted());
    assert(ask_xlat_withdraw(XLAT_COOKIE + 1));
    assert(ft_owner_valid(xlat_entry(0)->owner));
    /* Withdrawn while the installed session's expired is being said: late,
     * and an offer then is turned away. Afterwards nothing stands for it. */
    xlat_withdraw_in_expired = true;
    ft_owner_invalidate(xlat_entry(0)->owner, &ft_link_invalidations);
    ft_retire_workfn(NULL);
    assert(xlat_expired_calls == 1 && xlat_in_expired_answer == 0 && !ft_xlat_sessions);
    assert(ask_xlat_withdraw(XLAT_COOKIE));
    assert(xlat_admitted());
    xlat_offer_in_expired = true;
    ft_owner_invalidate(xlat_entry(0)->owner, &ft_link_invalidations);
    ft_retire_workfn(NULL);
    assert(xlat_expired_calls == 2 && xlat_in_expired_answer == 0);
    assert(ft_xlat_head == ft_xlat_tail);
    /* The same while a refusal's is: the offer in the worker's hands
     * answering. */
    xlat_route4 = NULL;
    xlat_withdraw_in_expired = true;
    xlat_refused();
    assert(xlat_in_expired_answer == 0 && ask_xlat_withdraw(XLAT_COOKIE));
    xlat_offer_in_expired = true;
    xlat_refused();
    assert(xlat_in_expired_answer == 0 && ft_xlat_head == ft_xlat_tail);
    xlat_route4 = &xlat_rt4;
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated && xlat_expired_calls == 4);
}

/* Offered again while its retired owner is on its way out of the hardware:
 * the offer stands for the session from the moment it is queued, whichever of
 * the old entries' retirement and its own decision comes first, so the
 * session is said expired once -- and never while entries of it still forward,
 * nor before a session the offer installs. */
static void test_xlat_supersede(void)
{
    u64 refused = ft_xlat_refused;
    struct ft_owner *old;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    /* Admission first: the retired directions' keys go to the offer. */
    assert(xlat_admitted());
    old = xlat_entry(0)->owner;
    assert(ft_owner_mark(old));
    assert(xlat_admitted() && xlat_entry(0)->owner != old && ft_count == 2);
    assert(!xlat_expired_calls && ft_xlat_sessions == 1);
    ft_retire_workfn(NULL);
    assert(ft_count == 2 && !xlat_expired_calls);
    /* Retirement first: the old owner leaves without a word, the queued
     * offer having taken the answer, and installs the session that owes it. */
    ft_owner_invalidate(xlat_entry(1)->owner, &ft_link_invalidations);
    assert(ask_xlat_offer(&xlat_flow));
    ft_retire_workfn(NULL);
    assert(!ft_count && !xlat_expired_calls && ft_xlat_head - ft_xlat_tail == 1);
    ft_xlat_workfn(NULL);
    assert(ft_count == 2 && !xlat_expired_calls && ft_xlat_sessions == 1);
    /* RTNL lost in between: the offer waits in the queue, still owing it. */
    ft_owner_invalidate(xlat_entry(1)->owner, &ft_link_invalidations);
    assert(ask_xlat_offer(&xlat_flow));
    rtnl_busy = true;
    ft_xlat_workfn(NULL);
    assert(ft_count == 2 && ft_xlat_head - ft_xlat_tail == 1);
    ft_retire_workfn(NULL);
    assert(!ft_count && !xlat_expired_calls);
    rtnl_busy = false;
    ft_xlat_workfn(NULL);
    assert(ft_count == 2 && !xlat_expired_calls);
    /* Refused while the old entries still forward: the answer goes back to
     * the old owner, and is said once they have left. */
    ft_owner_invalidate(xlat_entry(1)->owner, &ft_link_invalidations);
    xlat_route4 = NULL;
    assert(ask_xlat_offer(&xlat_flow));
    ft_xlat_workfn(NULL);
    assert(ft_count == 2 && !xlat_expired_calls && ft_xlat_refused == refused + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count && !ft_xlat_sessions && xlat_expired_calls == 1);
    assert(!xlat_expired_entries);
    /* Unregistering with an offer queued behind a retired owner: refused,
     * the answer goes to the owner, which says it as it leaves -- once. */
    xlat_route4 = &xlat_rt4;
    assert(xlat_admitted());
    ft_owner_invalidate(xlat_entry(0)->owner, &ft_link_invalidations);
    assert(ask_xlat_offer(&xlat_flow));
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!ft_count && xlat_expired_calls == 2 && !xlat_expired_entries);
    assert(xlat_expired_by[0] == 2 && !allocated);
}

static void xlat_offer_again(void) { assert(ask_xlat_offer(&xlat_flow)); }
static void xlat_offer_unrouted(void) { assert(ask_xlat_offer(&xlat_flow)); xlat_route4 = NULL; }
static void xlat_withdraw_now(void) { assert(ask_xlat_withdraw(XLAT_COOKIE)); }

/* While the worker decides an offer: another offer of the session is folded
 * into it, or into the owner it has published, and answered with it; and a
 * withdrawal between the owner's publication and the end of the install
 * takes back what went in and says nothing. */
static void test_xlat_inflight(void)
{
    u64 installs = ft_xlat_installs, refused = ft_xlat_refused, withdrawals;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    tc_known_hook = xlat_offer_again;
    assert(xlat_admitted() && !tc_known_hook);
    assert(ft_xlat_head == ft_xlat_tail && ft_xlat_installs == installs + 1);
    xlat_withdrawn();
    add_hook = xlat_offer_again;
    assert(xlat_admitted() && !add_hook);
    assert(ft_xlat_head == ft_xlat_tail && ft_xlat_installs == installs + 2);
    xlat_withdrawn();
    /* Refused, one expired answers both. */
    tc_known_hook = xlat_offer_unrouted;
    xlat_refused();
    assert(ft_xlat_head == ft_xlat_tail && ft_xlat_refused == refused + 1);
    xlat_route4 = &xlat_rt4;
    /* Withdrawn as the first direction goes in. */
    withdrawals = ft_xlat_withdrawals;
    add_hook = xlat_withdraw_now;
    assert(ask_xlat_offer(&xlat_flow));
    ft_xlat_workfn(NULL);
    assert(!add_hook && !ft_count && !ft_xlat_count && !ft_xlat_sessions && !live_hw);
    assert(xlat_expired_calls == 1 && ft_xlat_refused == refused + 1);
    assert(ft_xlat_withdrawals == withdrawals + 1 && list_empty(&ft_xlat_retiring));
    ft_xlat_workfn(NULL);
    assert(!ft_count && xlat_expired_calls == 1);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated && !in.refs && !out.refs && xlat_expired_calls == 1);
}

/* What fills the ring again behind the batch the worker holds. */
static void xlat_fill(void)
{
    unsigned i;

    for (i = 0; i < FT_XLAT_BATCH; i++) {
        xlat_flow.cookie = XLAT_COOKIE + FT_XLAT_RING + i;
        assert(ask_xlat_offer(&xlat_flow));
    }
    xlat_flow.cookie = XLAT_COOKIE + FT_XLAT_RING + FT_XLAT_BATCH;
    assert(!ask_xlat_offer(&xlat_flow));
}

/* The ring: an offer of a session queued replaces it, a new one finds no room
 * once it is full and is turned away owing nothing, and one that has to wait
 * and finds the ring filled behind it is refused -- each session said once. */
static void test_xlat_ring(void)
{
    u64 dropped = ft_xlat_dropped;
    unsigned i;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    for (i = 0; i < FT_XLAT_RING; i++) {
        xlat_flow.cookie = XLAT_COOKIE + i;
        assert(ask_xlat_offer(&xlat_flow));
    }
    xlat_flow.cookie = XLAT_COOKIE;
    assert(ask_xlat_offer(&xlat_flow) && ft_xlat_head - ft_xlat_tail == FT_XLAT_RING);
    xlat_flow.cookie = XLAT_COOKIE + FT_XLAT_RING + FT_XLAT_BATCH;
    assert(!ask_xlat_offer(&xlat_flow) && ft_xlat_dropped == dropped + 1);
    /* No tc sample yet: each offer the worker took waits, and finds the
     * ring full again. */
    tc_unknown = true;
    tc_known_hook = xlat_fill;
    ft_xlat_workfn(NULL);
    assert(!ft_count && xlat_expired_calls == FT_XLAT_BATCH && ft_xlat_dropped == dropped + 2);
    assert(ft_xlat_head - ft_xlat_tail == FT_XLAT_RING);
    for (i = 0; i < FT_XLAT_BATCH; i++)
        assert(xlat_expired_by[i] == 1);
    tc_unknown = false;
    /* Unregistering answers every one still queued, once each. */
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(xlat_expired_calls == FT_XLAT_RING + FT_XLAT_BATCH);
    for (i = 0; i < FT_XLAT_RING + FT_XLAT_BATCH; i++)
        assert(xlat_expired_by[i] == 1);
    assert(!xlat_expired_by[FT_XLAT_RING + FT_XLAT_BATCH] && ft_xlat_head == ft_xlat_tail);
    assert(!allocated && !ft_count);
}

/* One client, for as long as the adapter runs; only its own ops unregister
 * it, and not twice at once. */
static void test_xlat_register(void)
{
    static const struct ask_xlat_ops other = { .expired = xlat_expired_cb, .used = xlat_used_cb };
    static const struct ask_xlat_ops half = { .expired = xlat_expired_cb };

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(NULL) == -EINVAL && ask_xlat_register(&half) == -EINVAL);
    ft_ready = false;
    assert(ask_xlat_register(&xlat_ops) == -ENODEV && !ft_xlat_active && !ft_xlat_client);
    ft_ready = true;
    ft_stopping = true;
    assert(ask_xlat_register(&xlat_ops) == -ENODEV && !ft_xlat_active && !ft_xlat_client);
    ft_stopping = false;
    assert(ask_xlat_unregister(&xlat_ops) == -EINVAL);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(ask_xlat_unregister(&other) == -EINVAL && ask_xlat_unregister(NULL) == -EINVAL);
    assert(ft_xlat_active && xlat_admitted());
    /* An unregistration under way: a second is refused, and so is any
     * offer. */
    ft_xlat_closing = true;
    assert(ask_xlat_unregister(&xlat_ops) == -EBUSY && !ask_xlat_offer(&xlat_flow));
    assert(ask_xlat_register(&other) == -EBUSY);
    ft_xlat_closing = false;
    xlat_withdrawn();
    assert(ask_xlat_unregister(&xlat_ops) == 0 && !ft_xlat_active && !ft_xlat_client);
    assert(!allocated && !xlat_expired_calls);
}

/* The ports a translated pair holds with nothing bound: a port stopping takes
 * the session out before the notifier returns. One unregistering while a
 * session still uses it -- here a session admitted again after the close,
 * which the kernel rules out, admission refusing a port that is not running
 * under the RTNL the close and the unregistration share -- falls to the
 * backstop latch, which retires it with nothing bound and gives back the
 * references that would otherwise hold the unregistration open. */
static void test_xlat_ports(void)
{
    struct netdev_notifier_changeupper_info info = { .info.dev = &in };
    int in_refs, out_refs;

    fixture();
    xlat_setup(IPPROTO_TCP);
    in_refs = in.refs;
    out_refs = out.refs;
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted() && !ft_bound);
    assert(ft_netdev_event(NULL, NETDEV_GOING_DOWN, &info) == NOTIFY_DONE);
    assert(!ft_count && !live_hw && xlat_expired_calls == 1 && !owed);
    assert(in.refs == in_refs && out.refs == out_refs);
    assert(xlat_admitted());
    ft_invalid = 0;
    assert(ft_netdev_event(NULL, NETDEV_UNREGISTER, &info) == NOTIFY_DONE);
    assert(ft_invalid);
    ft_invalid_done = false;
    ft_invalidate_work(NULL);
    assert(!ft_count && !live_hw && xlat_expired_calls == 2);
    assert(in.refs == in_refs && out.refs == out_refs);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated);
}

/* A route event retires what was found through the route it names, each
 * address in its own family: a translated direction's new_dst is in the other
 * family from its src, and an address of one family read as the other names
 * nothing. */
static void test_xlat_routes(void)
{
    struct netevent_ipv4_route event4 = { .net = &init_net, .prefixlen = 32 };
    struct netevent_ipv6_route event6 = { .net = &init_net, .prefixlen = 32 };
    u64 routes = ft_route_invalidations;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    /* The IPv6 client's first word, read as an IPv4 prefix: the download's
     * new_dst, which is IPv6. */
    event4.dst = htonl(0xfd000000);
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event4);
    /* The IPv4 server's address, read as the first word of an IPv6 prefix:
     * the upload's new_dst, which is IPv4. */
    event6.dst = addr6(XLAT_SERVER, 0);
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &event6);
    assert(!changes_matched());
    assert(ft_owner_valid(xlat_entry(0)->owner) && ft_route_invalidations == routes);
    /* The server's IPv4 route: the upload's egress. */
    event4.dst = htonl(XLAT_SERVER);
    ft_neigh_event(NULL, NETEVENT_IPV4_ROUTE_UPDATE, &event4);
    assert(changes_matched());
    assert(!ft_owner_valid(xlat_entry(0)->owner) && ft_route_invalidations == routes + 1);
    ft_retire_workfn(NULL);
    assert(!ft_count && xlat_expired_calls == 1);
    /* The client's IPv6 route: the download's egress, and the upload's
     * ingress. */
    assert(xlat_admitted());
    event6.dst = addr6(0xfd000000, 0);
    event6.prefixlen = 64;
    ft_neigh_event(NULL, NETEVENT_IPV6_ROUTE_UPDATE, &event6);
    assert(changes_matched());
    assert(!ft_owner_valid(xlat_entry(0)->owner) && ft_route_invalidations == routes + 2);
    ft_retire_workfn(NULL);
    assert(!ft_count && xlat_expired_calls == 2);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated);
}

/* An IPv4 nexthop sync's change to the whole family, on a NAT64 session: the
 * upload arrives in IPv6 and leaves, next hop and all, in IPv4, the download
 * the other way round. Each direction is covered by either family's, and the
 * session goes on an IPv4 nexthop sync as one generation (A505). */
static void test_xlat_nexthop_sync(void)
{
    static struct ft_changes v4, v6;
    unsigned expired;
    u64 links;

    v4.family[0] = &ft_link_invalidations;
    v6.family[1] = &ft_route_invalidations;
    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    for (unsigned d = 0; d < 2; d++) {
        assert(ft_family_cover(&v4, &xlat_entry(d)->rule) == &ft_link_invalidations);
        assert(ft_family_cover(&v6, &xlat_entry(d)->rule) == &ft_route_invalidations);
    }
    expired = xlat_expired_calls;
    links = ft_link_invalidations;
    nh_sync(FIB_EVENT_NH_ADD, 1, 0);
    ft_retire_workfn(NULL);
    assert(!ft_count && xlat_expired_calls == expired + 1 && ft_link_invalidations == links + 1);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated);
}

/* A policy is asked about a translated direction's tuples in their own
 * families: what arrives and its reverse in one, what leaves and its reverse
 * in the other, and nothing between the two. */
static void test_xlat_policy(void)
{
    struct cdx_ft_rule r;
    union nf_inet_addr client = xlat_client(), mapped = xlat_mapped();
    struct xfrm_policy pol;

    memset(&r, 0, sizeof(r));
    r.family = AF_INET6;
    r.xlat_family = AF_INET;
    r.proto = IPPROTO_UDP;
    r.src = client; r.dst = mapped; r.sport = htons(40001); r.dport = htons(5000);
    r.new_src = v4(htonl(XLAT_POOL)); r.new_dst = v4(htonl(XLAT_SERVER));
    r.new_sport = htons(61001); r.new_dport = htons(5000);
#define XLAT_POLICY(fam, s, d) (pol = (struct xfrm_policy){ .family = (fam), .selector = { \
    .saddr = (s), .daddr = (d), .prefixlen_s = (fam) == AF_INET ? 32 : 128, \
    .prefixlen_d = (fam) == AF_INET ? 32 : 128 } }, policy_covers(&pol, &r))
    assert(XLAT_POLICY(AF_INET6, client, mapped));
    assert(XLAT_POLICY(AF_INET6, mapped, client));
    assert(XLAT_POLICY(AF_INET, r.new_src, r.new_dst));
    assert(XLAT_POLICY(AF_INET, r.new_dst, r.new_src));
    /* Between the translations means nothing: the arriving source with the
     * translated destination, in either family. */
    assert(!XLAT_POLICY(AF_INET, r.src, r.new_dst));
    assert(!XLAT_POLICY(AF_INET6, r.src, r.new_dst));
    /* And a family's policy is not asked about the other family's tuple. */
    assert(!XLAT_POLICY(AF_INET, client, mapped));
    assert(!XLAT_POLICY(AF_INET6, r.new_src, r.new_dst));
    /* What covers every direction covers a translated one too. */
    assert(policy_covers(NULL, &r));
}

/* The paths the walk derives for a translated direction as for any: a bridge
 * the download leaves through and the upload arrives by, and a PPPoE session
 * the upload leaves into and the download arrives from. */
static void test_xlat_paths(void)
{
    static const u8 concentrator[ETH_ALEN] = {2, 0xcc, 0, 0, 0, 1};
    struct cdx_ft_entry *e0, *e1;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    xlat_rt6.dst.dev = &br;
    gateway.dev = &br;
    in.master = &br;
    xlat_fdb_port = &in;
    xlat_fdb_mac = gateway.ha;
    xlat_flow.dir[0].ifindex = br.ifindex;
    assert(xlat_admitted());
    e0 = xlat_entry(0);
    e1 = xlat_entry(1);
    assert(e0->rule.in == &in && e0->rule.in_logical == &br && e0->rule.in_bridge == &br);
    assert(e1->rule.out == &in && e1->rule.out_logical == &br && e1->rule.out_bridge == &br);
    assert(ether_addr_equal(e1->rule.src_mac, br.dev_addr));
    assert(ether_addr_equal(e1->rule.dst_mac, gateway.ha));
    /* The FDB pins the download's port: a station moving retires the
     * session. */
    {
        struct switchdev_notifier_fdb_info info = { .info.dev = &decoy, .addr = gateway.ha };

        ft_fdb_event(NULL, SWITCHDEV_FDB_ADD_TO_DEVICE, &info);
        assert(!ft_owner_valid(e0->owner));
    }
    ft_retire_workfn(NULL);
    assert(!ft_count && xlat_expired_calls == 1);
    in.master = NULL;
    /* Into a PPPoE session over `out': the concentrator is the upload's
     * destination, and the download strips the session it arrives in. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    egress_session = (struct nf_flow_session){ .lower_ifindex = out.ifindex, .id = 0x1234 };
    memcpy(egress_session.h_dest, concentrator, ETH_ALEN);
    xlat_rt4.dst.dev = &ppp;
    xlat_flow.dir[1].ifindex = ppp.ifindex;
    assert(xlat_admitted());
    e0 = xlat_entry(0);
    e1 = xlat_entry(1);
    assert(e0->rule.out == &out && e0->rule.out_logical == &ppp && e0->rule.out_session.present);
    assert(e0->rule.out_session.id == 0x1234 && ether_addr_equal(e0->rule.dst_mac, concentrator));
    assert(ether_addr_equal(e0->rule.src_mac, out.dev_addr) && e0->rule.mtu == 1492);
    assert(e1->rule.in == &out && e1->rule.in_logical == &ppp && e1->rule.in_session.present);
    assert(e1->rule.in_session.id == 0x1234 && e0->neigh == NULL);
    /* The session strip counts on the way in: a download of what the port
     * takes is 1492 bytes of IPv4 and 1512 as IPv6, which only TCP carries
     * into the 1500-byte LAN -- as the LAN route's MTU already says. */
    xlat_withdrawn();
    xlat_flow.proto = IPPROTO_UDP;
    xlat_turned_away();
    /* With the LAN at 1512 it is carried, on the size less the session --
     * 1520 without it would not fit -- and one byte less is the door's: no
     * ingress delivers less than that. */
    in.mtu = 1512;
    assert(xlat_admitted() && xlat_entry(1)->rule.in_session.present);
    xlat_withdrawn();
    in.mtu = 1511;
    xlat_turned_away();
    in.mtu = 1500;
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    drop_dev_records();
    assert(!allocated && !in.refs && !out.refs && !ppp.refs);
}

/* Unregistering says expired for every offer still queued and every session
 * installed, and returns once they are out of the hardware; unload retires
 * what a client left with no binding to do it, and CDX's restart hands every
 * session back to its translator. */
static void test_xlat_lifetime(void)
{
    u64 restarts = ft_xlat_restart_invalidations;
    unsigned proofs_before;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    /* A second session queued and not yet decided. */
    xlat_flow.cookie = XLAT_COOKIE + 1;
    assert(ask_xlat_offer(&xlat_flow));
    proofs_before = recoveries;
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!ft_count && !ft_xlat_count && !ft_xlat_sessions && !ft_xlat_active && !live_hw);
    assert(xlat_expired_calls == 2 && ft_xlat_head == ft_xlat_tail);
    assert(recoveries > proofs_before && !owed);
    assert(!allocated && !in.refs && !out.refs);
    /* Unload: nothing but the list the translated directions are on reaches
     * them, the client gone without unregistering or not. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    ft_xlat_client = NULL;
    ft_stopping = true;
    xlat_entry(0)->owner->ops->invalidate(xlat_entry(0)->owner);
    ft_xlat_exit();
    assert(!ft_count && !ft_xlat_count && !live_hw && !xlat_expired_calls);
    assert(!allocated && !in.refs && !out.refs);
    ft_stopping = ft_xlat_closing = false;
    ft_xlat_active = false;
    /* CDX restarted the datapath: every session retired and said expired. */
    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    atomic_set(&ft_retire_scan, 0);
    ft_egress_restarted();
    /* Retired directly, as a withdrawal is: no walk of the table. */
    assert(ft_xlat_restart_invalidations == restarts + 1 && !atomic_read(&ft_retire_scan));
    ft_xlat_workfn(NULL);
    assert(!ft_count && xlat_expired_calls == 1);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    assert(!allocated);
}

/* A global invalidation with no flowtable bound retires translated
 * directions like any, and the drain that ends it rearms admission for the
 * client: with no binding there is none to park, and without a client the
 * latch stays lazy as it always was. */
static void test_xlat_rearm(void)
{
    u64 rearms = ft_rearms;

    fixture();
    xlat_setup(IPPROTO_TCP);
    assert(!ft_bound && !ft_parked);
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(xlat_admitted());
    ft_invalid = 1;
    ft_invalid_done = false;
    ft_invalidate_work(NULL);
    assert(!ft_count && xlat_expired_calls == 1);
    assert(!ft_invalid && ft_rearms == rearms + 1);
    assert(xlat_admitted());
    xlat_withdrawn();
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    /* No client: the latch waits for the next bind. */
    ft_invalid = 1;
    ft_invalid_done = false;
    ft_invalidate_work(NULL);
    assert(ft_invalid && ft_invalid_done && ft_rearms == rearms + 1);
    /* A client registering then finds it drained, and clears it. */
    assert(ask_xlat_register(&xlat_ops) == 0);
    assert(!ft_invalid && ft_rearms == rearms + 2);
    assert(ask_xlat_unregister(&xlat_ops) == 0);
    ft_invalid_done = false;
    assert(!allocated);
}

int main(void)
{
    struct cdx_ft_rule decoded;
    fixture();
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    assert(is4(&decoded.src, ik.src) && is4(&decoded.dst, ik.dst) && decoded.sport == htons(10000));
    /* Untagged and unbridged, the device Linux sends from is the port. */
    assert(ether_addr_equal(decoded.src_mac, out.dev_addr));
    assert(decoded.mtu == 1500 && decoded.in == &in && decoded.out == &out);
    /* IPv4 has no IPv6 MTU to follow, though the egress device's equals the
     * path here. */
    assert(!decoded.mtu_follows_dev);
    assert(!memcmp(decoded.dst_mac, (u8[]){2,0x11,0x22,0x33,0x44,0x55}, 6));
    assert(!memcmp(decoded.src_mac, out.dev_addr, 6));
    /* The MTU is the path's, not the egress device's. */
    tcp_fixture(); cls.nf_mtu = 1400;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 1400 && out.mtu == 1500);
    REJECT(cls.nf_ct = NULL); REJECT(ct.net = NULL); REJECT(ct.zone[0] = 1); REJECT(ct.zone[1] = 1);
    REJECT(cls.nf_handle = NULL);
    REJECT(handle.invalid = true);
    REJECT(ct.mark = 1); REJECT(ct.status = IPS_NAT_MASK); REJECT(cls.nf_mtu = 0);
    /* Bits the operator names as selecting a route only (mwan3's, pbr's) are
     * admitted and decode no class; a bit outside them still refuses, and
     * they compose with the class's own. */
    ft_route_mark_mask = 0x3f00;
    fixture(); ct.mark = 0x3f00;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.qos == 0);
    REJECT(ct.mark = 0x4000);
    REJECT(ct.mark = 0x3f01);
    {
        unsigned int saved = ft_qos_mark_mask;

        ft_qos_mark_mask = 0xf0;
        fixture(); ct.mark = 0x3f20;
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.qos == 2);
        REJECT(ct.mark = 0x4020);
        ft_qos_mark_mask = saved;
    }
    ft_route_mark_mask = 0;
    /* The floor on a TCP flow, which no ingress bound refuses first. */
    REJECT(tcp_flow(); cls.nf_mtu = 67);
    tcp_fixture(); cls.nf_mtu = 68;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.mtu == 68);
    REJECT(cls.nf_mtu = 1501); REJECT(cls.common.chain_index = 1);
    REJECT(cls.common.protocol = 0); REJECT(dissector.used_keys |= BIT(10));
    REJECT(mm.ingress_ifindex = 0); REJECT(mk.ingress_ifindex++); REJECT(mm.ingress_iftype = 1);
    REJECT(mm.l2_miss = 1); REJECT(cm.flags = 1); REJECT(cm.thoff = 1); REJECT(cm.addr_type = 0);
    REJECT(bk.ip_proto = IPPROTO_TCP); REJECT(bm.ip_proto = 0); REJECT(im.src = 0);
    REJECT(pm.dst = 0); REJECT(pk.src = 0); REJECT(ik.dst = htonl(0xe0000001));
    REJECT(ik.src = htonl(0x7f000001)); REJECT(ik.dst = 0xffffffff);
    REJECT(rule.action.num_entries = 4); REJECT(rule.action.entries[0].mangle.offset = 0);
    REJECT(rule.action.entries[0].mangle.val |= 1); REJECT(rule.action.entries[0].mangle.mask = 0);
    REJECT(rule.action.entries[4].dev = &in); REJECT(neigh_ok = false); REJECT(physical_ok = false);
    REJECT(dissector.used_keys |= BIT(FLOW_DISSECTOR_KEY_TCP));
    REJECT(bk.ip_proto = ct.protonum = IPPROTO_ICMP);
    /* Transit protocols with no ports, described without the key and
     * offered untranslated (patch 174): ESP over either family, GRE and IP
     * in IP over IPv4 alone, the classifier keying the first IPv4 header. */
#define PORTLESS(setup, proto) do { setup(); bk.ip_proto = ct.protonum = (proto); \
        dissector.used_keys &= ~BIT_ULL(FLOW_DISSECTOR_KEY_PORTS); } while (0)
    {
        static const u8 portless[] = { IPPROTO_ESP, IPPROTO_GRE, IPPROTO_IPIP, IPPROTO_IPV6 };

        for (unsigned i = 0; i < ARRAY_SIZE(portless); i++) {
            PORTLESS(fixture, portless[i]);
            assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
            assert(decoded.proto == portless[i] && !decoded.sport && !decoded.dport);
        }
        PORTLESS(fixture6, IPPROTO_ESP);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 &&
               decoded.family == AF_INET6 && decoded.proto == IPPROTO_ESP);
        PORTLESS(fixture6, IPPROTO_GRE);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
        PORTLESS(fixture6, IPPROTO_IPIP);
        assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    }
    /* With cdx's `transit` parameter off, none of them is admitted. */
    cdx_ft_transit = false;
    REJECT(PORTLESS(fixture, IPPROTO_ESP)); REJECT(PORTLESS(fixture, IPPROTO_GRE));
    REJECT(PORTLESS(fixture6, IPPROTO_ESP));
    cdx_ft_transit = true;
    /* No other protocol without the key, and none of them with it. */
    REJECT(PORTLESS(fixture, IPPROTO_UDP)); REJECT(PORTLESS(fixture, IPPROTO_ICMP));
    REJECT(bk.ip_proto = ct.protonum = IPPROTO_ESP);
    /* Translated, which Netfilter does not offer them: none is admitted. */
    REJECT(PORTLESS(fixture, IPPROTO_GRE); ct.status |= IPS_SRC_NAT | IPS_SRC_NAT_DONE);
    /* Nor through one of the router's SAs, whose descriptors fill the TCP
     * and UDP tables alone, where UDP is carried. */
    fixture(); xfrm_policies = true; ipsec_sa = 7;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.sa_handle);
    REJECT(PORTLESS(fixture, IPPROTO_ESP); xfrm_policies = true; ipsec_sa = 7);
    REJECT(PORTLESS(fixture, IPPROTO_GRE); xfrm_policies = true; ipsec_in_sa = 8);
    /* From a PPPoE session, keyed on its ID in the three-tuple tables, as
     * UDP is carried from one where it fits; but not into one, a push not
     * proven there, even at 1500 over a 1508-byte port (RFC 4638), where the
     * MTU (A385) lets UDP. */
    pppoe_in_fixture(); cls.nf_mtu = 1492;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.in_session.present);
    pppoe_in_fixture(); cls.nf_mtu = 1492;
    bk.ip_proto = ct.protonum = IPPROTO_ESP;
    dissector.used_keys &= ~BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.in_session.present &&
           decoded.proto == IPPROTO_ESP && !decoded.sport && !decoded.dport);
    pppoe_out_fixture(); udp_flow(); out.mtu = 1508; ppp.mtu = cls.nf_mtu = 1500;
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.out_session.present);
    pppoe_out_fixture(); udp_flow(); out.mtu = 1508; ppp.mtu = cls.nf_mtu = 1500;
    bk.ip_proto = ct.protonum = IPPROTO_GRE;
    dissector.used_keys &= ~BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
    assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP);
    out.mtu = 1500; ppp.mtu = 1492;
    fixture(); assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0);
    struct cdx_ft_rule udp = decoded;
    tcp_fixture(); assert(ft_parse(&binding, &cls, &decoded, &next_hop) == 0 && decoded.proto == IPPROTO_TCP);
    assert(!ft_same_key(&udp, &decoded));
#define TCP_REJECT(change) do { tcp_fixture(); change; assert(ft_parse(&binding, &cls, &decoded, &next_hop) == -EOPNOTSUPP); } while (0)
    TCP_REJECT(ct.protonum = IPPROTO_UDP);
    TCP_REJECT(ct.tcp_state = 2); TCP_REJECT(ct.tcp_state = 4); TCP_REJECT(ct.status = 0);
    TCP_REJECT(dissector.used_keys &= ~BIT(FLOW_DISSECTOR_KEY_TCP));
    TCP_REJECT(tk.flags = htons(1)); TCP_REJECT(tm.flags = 0);
    TCP_REJECT(tm.flags = htons(1)); TCP_REJECT(tm.flags = htons(4));
    TCP_REJECT(tm.flags = htons(7)); TCP_REJECT(tm.flags = htons(0x15));
    for (unsigned cycle = 0; cycle < 128; cycle++) {
        if (cycle & 1) tcp_fixture(); else fixture();
        assert(ft_replace(&binding, &cls) == 0);
        /* The entry and its links to the records of the two ports it
         * depends on, sized to exactly those, and the records. */
        assert(ft_count == 1 && dep_records() == 2 && allocated == 2 + dep_records() &&
               ft_find(&binding, cls.cookie)->ndeps == 2 && live_hw == 1 && out.refs == 1);
        assert(ft_replace(&binding, &cls) == 0); /* exact duplicate is idempotent */
        cls.cookie++; assert(ft_replace(&binding, &cls) == -EEXIST); cls.cookie--;
        struct cdx_ft_entry *e = ft_find(&binding, cls.cookie); assert(e);
        e->hw->stats = (struct cdx_ft_counters){ .packets = 100, .bytes = 12300, .lastused = 990 };
        /* Reported in Netfilter's units whether or not this table counts:
         * the number means one thing, and which reader wants it is not the
         * adapter's business. */
        assert(ft_stats(e, &cls) == 0 && cls.stats.pkts == 100 &&
               cls.stats.bytes == 12300 - 100 * ETH_HLEN);
        cls.stats = (struct flow_stats){0};
        assert(ft_stats(e, &cls) == 0 && cls.stats.pkts == 0 && cls.stats.bytes == 0);
        assert(cls.stats.lastused == 990);
        jiffies = (1UL << 32) + 7; e->hw->stats.lastused = 0xfffffffe;
        assert(ft_stats(e, &cls) == 0 && cls.stats.lastused == (1UL << 32) - 2); jiffies = 1000;
        assert(ft_remove(e) == 0 && !ft_count && !allocated && !live_hw && !out.refs);
    }
    fixture();
    for (unsigned stage = 1; stage <= 3; stage++) {
        ft_fail_stage = stage; assert(ft_replace(&binding, &cls) < 0);
        assert(!ft_fail_stage && !ft_count && !allocated && !live_hw && !out.refs);
    }
    allocation_fail = true; assert(ft_replace(&binding, &cls) == -ENOMEM); allocation_fail = false;
    hardware_fail = true; assert(ft_replace(&binding, &cls) == -EIO); hardware_fail = false;
    invalidate_on_add = true; assert(ft_replace(&binding, &cls) == -EIO); invalidate_on_add = false;
    assert(ft_invalid && !ft_count && !allocated && !live_hw && !out.refs);
    assert(ft_replace(&binding, &cls) == -EOPNOTSUPP); ft_invalid = 0;
    ft_observe = true; assert(ft_replace(&binding, &cls) == -EOPNOTSUPP); ft_observe = false;
    assert(ft_replace(&binding, &cls) == 0);
    struct cdx_ft_entry *e = ft_find(&binding, cls.cookie);
    e->reported.packets = 1; assert(ft_stats(e, &cls) == -EIO && ft_invalid);
    deletion_error = -EAGAIN; assert(ft_remove(e) == -EAGAIN && !ft_fatal);
    ft_invalid = 0; deletion_error = 0; assert(ft_replace(&binding, &cls) == 0);
    deletion_error = -EIO; assert(ft_remove(ft_find(&binding, cls.cookie)) == -EIO && ft_fatal);
    assert(ft_invalid && !ft_invalid_done && !allocated && !live_hw && !out.refs);
    list_add_tail(&binding.list, &ft_bindings);
    rtnl_busy = true; ft_invalidate_work(NULL); assert(scheduled == 1 && !flushed && !ft_invalid_done);
    rtnl_busy = false; quiesce_fail = true; ft_invalidate_work(NULL);
    assert(scheduled == 2 && !flushed && !ft_invalid_done);
    quiesce_fail = false; ft_invalidate_work(NULL);
    assert(flushed == 1 && ft_invalid_done && !in.refs && !out.refs);
    list_del(&binding.list);
    assert(ft_installs == ft_deletes);
    test_rearm();
    test_gateways();
    test_connections();
    test_batched_retirement();
    test_neighbours();
    test_selective_neighbours();
    test_selective_routes();
    test_nexthop_single_path();
    test_nexthop_dying_device();
    test_nexthop_carrier_loss();
    test_nexthop_multipath();
    test_nexthop_revived();
    test_nexthop_relinked();
    test_nexthop_family_cover();
    test_nexthop_coalesced();
    test_ipv6();
    test_cross_family_sa();
    test_vlan();
    test_bridge();
    test_bridge_fdb();
    test_pppoe();
    test_pppoe_stats();
    test_pppoe_session_ended();
    test_wireguard_egress();
    test_detour_egress();
    test_cpu_egress_tcp_mtu();
    test_tunnel();
    test_tunnel_stats();
    test_snat();
    test_dnat();
    test_double_nat();
    test_device_dependencies();
    test_binding_capacity();
    test_table_handover();
    test_parked_rearm();
    test_counter_accounting();
    test_teardown_delta();
    test_device_recovery();
    test_stopping_port();
    test_removal_order();
    test_transient_admission();
    test_allocation_admission_recovery();
    test_bucket_full_reoffer();
    test_installed_reoffer();
    test_tunnel_arrival_retry();
    test_crossed_devices();
    test_tunnel_outer_hooks();
    test_tunnel_received_hooks();
    test_tunnel_vrf();
    test_tunnel_rx_handler();
    test_software_tc();
    test_software_tc_arrival();
    test_software_tc_loosened();
    test_software_tc_loosened_keys();
    test_software_nf_chain();
    test_software_nf_chain_vrf();
    test_software_nf_chain_unsampled();
    test_software_nf_chain_unseen();
    test_software_tc_refused_before_scan();
    test_software_tc_decrypted_refused_in_parse();
    test_software_tc_loosened_unchanged();
    test_mtu_before_admission();
    test_mtu_refusal_sound();
    test_mtu_port_bound();
    test_ipsec_generation_retirement();
    test_policy_covers_tuples();
    test_dependency_event_scale();
    test_dependency_changes();
    test_nexthop_objects();
    test_qos_decode();
    test_egress_drain();
    test_vlan_stats();
    test_direct_bind_unload();
    test_teardown_delta_unbind();
    test_passive_indirect_unload();
    test_xlat_admission();
    test_xlat_refusals();
    test_xlat_mtu();
    test_xlat_pairs();
    test_xlat_collision();
    test_xlat_owner();
    test_xlat_keepalive();
    test_xlat_withdraw();
    test_xlat_supersede();
    test_xlat_inflight();
    test_xlat_ring();
    test_xlat_register();
    test_xlat_ports();
    test_xlat_routes();
    test_xlat_nexthop_sync();
    test_xlat_policy();
    test_xlat_paths();
    test_xlat_lifetime();
    test_xlat_rearm();
    test_registration();
    puts("Flowtable: decoder, references, deltas, wrap, rollback, connections, neighbours, invalidation, rearm, class decode, VLAN records and fatal retry passed");
}
