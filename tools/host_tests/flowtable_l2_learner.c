/* The bridged unicast learner (cdx/ask_flowtable_l2.c), compiled whole from
 * the production source over a stub bridge of four bound ports that does not
 * filter by VLAN. A LAN station chooses the addresses it sends from, so what
 * the learner indexes by them is the station's to aim:
 *
 * - an FDB event, which arrives atomic, with the bridge's hash lock held,
 *   costs a few node visits however many pairs name its station: every pair
 *   the table holds toward one destination, or none;
 * - addresses chosen offline to crowd one bucket of the learner's hashes as
 *   they were, unkeyed, spread under the per-boot seed;
 * - one ingress port holds at most half the table, and another port's
 *   stations still go in while it is full;
 * - the worker retires, for an event, the pairs the event's own walk of them
 *   used to mark: those naming the station, either way, unless the event is
 *   an add restating the port the pair knows the station by, and never one
 *   made after the event;
 * - no pair is carried while an nftables bridge chain is registered, however
 *   its frames leave, and one carried before goes at the next pass;
 * - under br_netfilter a pair is carried once a frame of it leaves untouched
 *   by br_netfilter, never on one br_netfilter handed to the IP hooks, and
 *   goes when br_netfilter's settings change; a form of the pair br_netfilter
 *   hands over is never observed, whatever another form confirms, and an
 *   observation made before the settings changed is forgotten.
 *
 * Node visits are counted by the list and hash-table iterators below, so a
 * walk the event path gains anywhere is counted with it. */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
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
typedef int64_t s64;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef struct { int counter; } atomic_t;
typedef struct { s64 counter; } atomic64_t;

#define BIT(n) (1UL << (n))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) (*(p) = (v))
/* The bridge's netfilter hooks and br_netfilter on, every other optional
 * subsystem off: the learner's #if branches for nftables and the netdev
 * egress hook take their stand-ins. */
#define IS_ENABLED(option) ENABLED_##option
#define ENABLED_CONFIG_NETFILTER_FAMILY_BRIDGE 1
#define ENABLED_CONFIG_BRIDGE_NETFILTER 1
#define __percpu
#define __rcu
#define fallthrough __attribute__((__fallthrough__))
#define GFP_KERNEL 0
#define HZ 100
#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define VLAN_HLEN 4
#define VLAN_VID_MASK 0x0fff
#define IFF_PROMISC 0x100
#define AF_INET 2
#define AF_INET6 10
#define PACKET_BROADCAST 1
#define PACKET_MULTICAST 2
#define module_param_named(name, value, type, perm) _Static_assert(1, #name)
#define MODULE_PARM_DESC(name, text) _Static_assert(1, text)
#define pr_warn(...) fprintf(stderr, __VA_ARGS__)
#define pr_info(...) fprintf(stderr, __VA_ARGS__)

static inline u16 htons(u16 v) { return __builtin_bswap16(v); }
static inline u16 ntohs(u16 v) { return __builtin_bswap16(v); }
static inline u32 rol32(u32 word, unsigned int shift)
{
    return (word << (shift & 31)) | (word >> ((-shift) & 31));
}
/* How jhash() reads a word: 6.18's through get_unaligned(), 6.12's through
 * the packed-struct helper. */
#define get_unaligned(p) ({ __typeof__(*(p)) v_; memcpy(&v_, (p), sizeof(v_)); v_; })
static inline u32 __get_unaligned_cpu32(const void *p)
{
    u32 v;

    memcpy(&v, p, sizeof(v));
    return v;
}

/* The clock stands still: no pair idles out and no recheck falls due but
 * the first, unless a case moves it. */
static unsigned long jiffies = 1000000;
#define time_before(a, b) ((long)((a) - (b)) < 0)
#define time_after_eq(a, b) ((long)((a) - (b)) >= 0)
#define msecs_to_jiffies(ms) ((unsigned long)(ms) * HZ / 1000)

/* ---- locks, the transaction and RTNL --------------------------------------
 *
 * One thread: a lock taken twice, or let go unheld, is a bug the real one
 * would deadlock or corrupt on. `locks_held` is what the bridge's own
 * functions check: the bridge takes its hash lock in them, and the FDB event
 * is called with that lock held, so neither may run under the learner's. */
typedef struct { bool held; } spinlock_t;
#define DEFINE_SPINLOCK(x) spinlock_t x
static int locks_held;
static inline void spin_lock_bh(spinlock_t *l) { assert(!l->held); l->held = true; locks_held++; }
static inline void spin_unlock_bh(spinlock_t *l) { assert(l->held); l->held = false; locks_held--; }
static inline void rcu_read_lock(void) { }
static inline void rcu_read_unlock(void) { }
#define rcu_dereference(p) (p)
static inline void synchronize_rcu(void) { }
static inline void synchronize_net(void) { }
static inline void cond_resched(void) { }

/* `rtnl_busy`: someone else holds RTNL, which admission takes without
 * waiting. */
static bool transaction, rtnl, rtnl_busy;
static inline void cdx_ft_begin(void) { assert(!transaction && !locks_held); transaction = true; }
static inline void cdx_ft_end(void) { assert(transaction && !rtnl && !locks_held); transaction = false; }
static inline void cdx_ft_assert_held(void) { assert(transaction); }
static inline int cdx_ft_admission_begin(void)
{
    assert(transaction && !rtnl);
    if (rtnl_busy)
        return -EBUSY;
    rtnl = true;
    return 0;
}
static inline void cdx_ft_admission_end(void) { assert(rtnl); rtnl = false; }

/* ---- memory ----------------------------------------------------------------
 *
 * What the learner allocates and frees, counted, and the allocation a case
 * makes fail. */
static long kz_live;
static unsigned long kz_calls, kz_fail_at;
static bool kz_failed;
static inline void *kzalloc(size_t size, int gfp)
{
    void *p;

    if (kz_fail_at && ++kz_calls == kz_fail_at) {
        kz_failed = true;
        return NULL;
    }
    p = calloc(1, size);
    assert(p);
    kz_live++;
    return p;
}
static inline void kfree(const void *p)
{
    if (!p)
        return;
    kz_live--;
    free((void *)p);
}
static inline void *__alloc_percpu(size_t size, size_t align) { return calloc(1, size); }
static inline void free_percpu(void *p) { free(p); }
#define get_cpu_ptr(p) (p)
#define put_cpu_ptr(p) ((void)(p))

/* ---- lists and hash tables, each node a visit ----------------------------- */

static unsigned long visits;

struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD_INIT(n) { &(n), &(n) }
#define LIST_HEAD(n) struct list_head n = LIST_HEAD_INIT(n)
#define INIT_LIST_HEAD(h) ((h)->next = (h)->prev = (h))
#define list_entry(p, t, m) container_of(p, t, m)
static inline bool list_empty(const struct list_head *h) { return h->next == h; }
static inline void list_add_tail(struct list_head *e, struct list_head *h)
{
    e->next = h;
    e->prev = h->prev;
    h->prev->next = e;
    h->prev = e;
}
static inline void list_del(struct list_head *e)
{
    e->prev->next = e->next;
    e->next->prev = e->prev;
    e->next = e->prev = NULL;
}
static inline void list_del_init(struct list_head *e)
{
    e->prev->next = e->next;
    e->next->prev = e->prev;
    INIT_LIST_HEAD(e);
}
static inline void list_splice_init(struct list_head *from, struct list_head *to)
{
    if (list_empty(from))
        return;
    from->next->prev = to->prev;
    to->prev->next = from->next;
    from->prev->next = to;
    to->prev = from->prev;
    INIT_LIST_HEAD(from);
}
#define list_first_entry_or_null(h, t, m) (list_empty(h) ? NULL : list_entry((h)->next, t, m))
#define list_for_each_entry(pos, head, member) \
    for (pos = list_entry((head)->next, __typeof__(*pos), member); \
         &pos->member != (head) && (visits++, 1); \
         pos = list_entry(pos->member.next, __typeof__(*pos), member))
#define list_for_each_entry_safe(pos, n, head, member) \
    for (pos = list_entry((head)->next, __typeof__(*pos), member), \
         n = list_entry(pos->member.next, __typeof__(*pos), member); \
         &pos->member != (head) && (visits++, 1); \
         pos = n, n = list_entry(n->member.next, __typeof__(*n), member))

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };
#define hlist_entry(p, t, m) container_of(p, t, m)
static inline void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
    n->next = h->first;
    if (n->next)
        n->next->pprev = &n->next;
    h->first = n;
    n->pprev = &h->first;
}
static inline void hlist_del_init(struct hlist_node *n)
{
    if (!n->pprev)
        return;
    *n->pprev = n->next;
    if (n->next)
        n->next->pprev = n->pprev;
    n->next = NULL;
    n->pprev = NULL;
}
#define hlist_for_each_entry(pos, head, member) \
    for (struct hlist_node *hn_ = (head)->first; \
         hn_ && ((pos) = hlist_entry(hn_, __typeof__(*(pos)), member), visits++, 1); \
         hn_ = hn_->next)
/* include/linux/hashtable.h over include/linux/hash.h's generic hash_32, which
 * arm64 uses: a u32 key's bucket is its top bits times the golden ratio. */
#define DEFINE_HASHTABLE(name, bits) struct hlist_head name[1 << (bits)]
#define HASH_SIZE(name) ARRAY_SIZE(name)
#define HASH_BITS(name) ((unsigned int)__builtin_ctz(HASH_SIZE(name)))
static inline u32 hash_32(u32 val, unsigned int bits) { return (val * 0x61C88647u) >> (32 - bits); }
#define hash_add(name, node, key) hlist_add_head(node, &(name)[hash_32((key), HASH_BITS(name))])
#define hash_del(node) hlist_del_init(node)
#define hash_for_each_possible(name, obj, member, key) \
    hlist_for_each_entry(obj, &(name)[hash_32((key), HASH_BITS(name))], member)

static inline bool test_bit(int nr, const unsigned long *addr) { return *addr & (1UL << nr); }
static inline bool test_and_set_bit(int nr, unsigned long *addr)
{
    bool was = test_bit(nr, addr);

    *addr |= 1UL << nr;
    return was;
}
static inline void clear_bit(int nr, unsigned long *addr) { *addr &= ~(1UL << nr); }

/* ---- the worker's queue ---------------------------------------------------- */

struct work_struct { int unused; };
struct delayed_work {
    struct work_struct work;
    void (*fn)(struct work_struct *);
    bool queued;
    unsigned long delay;
};
#define DECLARE_DELAYED_WORK(n, f) struct delayed_work n = { .fn = f }
/* cdx's control queue, the only one the learner's worker may go on. */
static int cdx_ctl_wq_;
#define cdx_ctl_wq (&cdx_ctl_wq_)
static unsigned long kicks;
static inline bool mod_delayed_work(int *wq, struct delayed_work *w, unsigned long delay)
{
    assert(wq == cdx_ctl_wq);
    w->queued = true;
    w->delay = delay;
    kicks++;
    return true;
}
static inline bool cancel_delayed_work_sync(struct delayed_work *w)
{
    bool was = w->queued;

    w->queued = false;
    return was;
}

/* ---- devices and the bridge --------------------------------------------------
 *
 * One bridge, br-lan, over eth1..eth4, each bound. The bridge does not filter
 * by VLAN, so every pair is in VLAN 0 and leaves untagged. */
struct nf_flowtable;
struct net_device {
    char name[16];
    int ifindex;
    unsigned int flags, mtu;
    u8 dev_addr[ETH_ALEN];
    struct net_device *master;
    bool bridge;
    int refs;
};
struct nf_hook_entries;
struct net {
    struct {
        struct nf_hook_entries __rcu *hooks_ipv4[5];
        struct nf_hook_entries __rcu *hooks_ipv6[5];
        struct nf_hook_entries __rcu *hooks_bridge[5];
    } nf;
};
static struct net init_net;
#define PORTS 4
static struct net_device br = { .name = "br-lan", .ifindex = 10, .mtu = 1500, .bridge = true };
static struct net_device ports[PORTS] = {
    { .name = "eth1", .ifindex = 1, .mtu = 1500, .master = &br },
    { .name = "eth2", .ifindex = 2, .mtu = 1500, .master = &br },
    { .name = "eth3", .ifindex = 3, .mtu = 1500, .master = &br },
    { .name = "eth4", .ifindex = 4, .mtu = 1500, .master = &br },
};
static inline struct net_device *__dev_get_by_index(struct net *net, int ifindex)
{
    if (ifindex == br.ifindex)
        return &br;
    for (unsigned int i = 0; i < PORTS; i++)
        if (ports[i].ifindex == ifindex)
            return &ports[i];
    return NULL;
}
static inline const char *netdev_name(const struct net_device *dev) { return dev->name; }
static inline void dev_hold(struct net_device *dev) { dev->refs++; }
static inline void dev_put(struct net_device *dev) { assert(dev->refs > 0); dev->refs--; }
static inline bool netif_is_bridge_master(const struct net_device *dev) { return dev->bridge; }
static inline bool netif_is_bridge_port(const struct net_device *dev) { return dev->master; }
static inline struct net_device *netdev_master_upper_dev_get(struct net_device *dev) { return dev->master; }
#define netdev_master_upper_dev_get_rcu netdev_master_upper_dev_get
static inline bool is_vlan_dev(const struct net_device *dev) { return false; }
static inline __be16 vlan_dev_vlan_proto(const struct net_device *dev) { abort(); }
static inline u16 vlan_dev_vlan_id(const struct net_device *dev) { abort(); }
struct vlan_dev_priv { struct net_device *real_dev; };
static inline struct vlan_dev_priv *vlan_dev_priv(const struct net_device *dev) { abort(); }

static inline void ether_addr_copy(u8 *dst, const u8 *src) { memcpy(dst, src, ETH_ALEN); }
static inline bool ether_addr_equal(const u8 *a, const u8 *b) { return !memcmp(a, b, ETH_ALEN); }
static inline bool is_unicast_ether_addr(const u8 *a) { return !(a[0] & 1); }
static inline bool is_valid_ether_addr(const u8 *a)
{
    static const u8 zero[ETH_ALEN];

    return !(a[0] & 1) && memcmp(a, zero, ETH_ALEN);
}

/* Where the bridge's FDB puts an address: a station a case moved, or else
 * one numbered for a case, 02:<port>:..., on the port its second octet names
 * (station()). */
#define VID 0
static struct { u8 addr[ETH_ALEN]; struct net_device *port; } moved[8];
static unsigned int moves;
static inline struct net_device *fdb_port(const u8 *addr, u16 vid)
{
    for (unsigned int i = 0; i < moves; i++)
        if (ether_addr_equal(moved[i].addr, addr))
            return moved[i].port;
    if (vid != VID || addr[0] != 0x02 || addr[1] < 1 || addr[1] > PORTS)
        return NULL;
    return &ports[addr[1] - 1];
}
static unsigned long refreshes;
static inline struct net_device *br_fdb_forward_port(const struct net_device *br_dev,
                                                     const unsigned char *addr, u16 vid)
{
    assert(!locks_held);
    return br_dev == &br ? fdb_port(addr, vid) : NULL;
}
static inline void br_fdb_refresh(const struct net_device *br_dev, const unsigned char *addr,
                                  u16 vid, const struct net_device *port)
{
    assert(!locks_held);
    refreshes++;
}
struct bridge_vlan_info { u16 flags; u16 vid; };
#define BRIDGE_VLAN_INFO_UNTAGGED BIT(2)
#define BR_ISOLATED BIT(16)
#define BR_PORT_LOCKED BIT(21)
#define BR_PORT_MAB BIT(22)
#define BR_VLAN_TUNNEL BIT(13)
static inline bool br_vlan_enabled(const struct net_device *dev) { return false; }
static inline int br_vlan_get_pvid(const struct net_device *dev, u16 *pvid) { return -EINVAL; }
static inline int br_vlan_get_pvid_rcu(const struct net_device *dev, u16 *pvid) { return -EINVAL; }
static inline int br_vlan_get_proto(const struct net_device *dev, u16 *proto) { return -EINVAL; }
static inline int br_vlan_get_info(const struct net_device *dev, u16 vid, struct bridge_vlan_info *info)
{
    return -EINVAL;
}
static inline bool br_mst_enabled(const struct net_device *dev) { return false; }
static inline bool br_port_bridging(const struct net_device *dev, u16 vid) { return true; }
static inline bool br_port_flag_is_set(const struct net_device *dev, unsigned long flag) { return false; }

enum switchdev_notifier_type {
    SWITCHDEV_FDB_ADD_TO_BRIDGE = 1,
    SWITCHDEV_FDB_DEL_TO_BRIDGE,
    SWITCHDEV_FDB_ADD_TO_DEVICE,
    SWITCHDEV_FDB_DEL_TO_DEVICE,
};

/* ---- frames and hooks ---------------------------------------------------------
 *
 * Untagged IPv4 frames, run through the learner's own hooks: the observation
 * hook as a frame arrives (arrive()), the confirmation hook as it leaves
 * (leave()). Most cases hand the worker what the observation hook records
 * instead (observe()). */

struct ethhdr { u8 h_dest[ETH_ALEN]; u8 h_source[ETH_ALEN]; __be16 h_proto; };
struct vlan_hdr { __be16 h_vlan_TCI; __be16 h_vlan_encapsulated_proto; };
struct in6_addr { u8 s6_addr[16]; };
struct iphdr { u8 ttl; __be32 daddr; };
struct ipv6hdr { u8 hop_limit; struct in6_addr daddr; };
/* br_netfilter's state on a frame it took to the IP hooks: what the learner
 * reads of it is that it is there. */
struct nf_bridge_info { int unused; };
struct sk_buff {
    __be16 protocol, vlan_proto;
    u16 vlan_tci;
    bool vlan_present;
    u8 pkt_type;
    int skb_iif;
    u8 *data;
    struct ethhdr *mac;
    struct nf_bridge_info *nf_bridge;
};
static inline struct ethhdr *eth_hdr(const struct sk_buff *skb) { return skb->mac; }
static inline bool skb_vlan_tag_present(const struct sk_buff *skb) { return skb->vlan_present; }
static inline u16 skb_vlan_tag_get_id(const struct sk_buff *skb) { return skb->vlan_tci & VLAN_VID_MASK; }
static inline bool pskb_may_pull(struct sk_buff *skb, unsigned int len) { return skb->data; }
static inline bool skb_mac_header_was_set(const struct sk_buff *skb) { return skb->mac; }
static inline int skb_network_offset(const struct sk_buff *skb) { return 0; }
static inline void *skb_header_pointer(const struct sk_buff *skb, int offset, int len, void *buffer)
{
    return skb->data ? skb->data + offset : NULL;
}
static inline struct nf_bridge_info *nf_bridge_info_get(const struct sk_buff *skb)
{
    return skb->nf_bridge;
}
/* br_netfilter's count of changes to its settings (patch 172). */
static unsigned int brnf_seq;
static inline unsigned int br_nf_seq(const struct net *net) { return brnf_seq; }
static inline bool ipv4_is_multicast(__be32 addr) { return false; }
static inline bool ipv4_is_lbcast(__be32 addr) { return false; }
static inline bool ipv6_addr_is_multicast(const struct in6_addr *addr) { return false; }
enum ip_conntrack_info { IP_CT_ESTABLISHED };
struct nf_conn { unsigned long status; u32 mark; };
#define IPS_SEQ_ADJUST BIT(6)
#define IPS_NAT_MASK (BIT(7) | BIT(8))
#define NF_CT_EXT_HELPER 0
static inline struct nf_conn *nf_ct_get(const struct sk_buff *skb, enum ip_conntrack_info *ctinfo)
{
    return NULL;
}
static inline bool nf_ct_ext_exist(const struct nf_conn *ct, int id) { return false; }

struct nf_hook_state { struct net_device *in, *out; };
typedef unsigned int nf_hookfn(void *priv, struct sk_buff *skb, const struct nf_hook_state *state);
enum nf_hook_ops_type {
    NF_HOOK_OP_UNDEFINED,
    NF_HOOK_OP_NF_TABLES,
    NF_HOOK_OP_BPF,
    NF_HOOK_OP_BR_NETFILTER,
};
struct nf_hook_ops {
    nf_hookfn *hook;
    u8 pf;
    enum nf_hook_ops_type hook_ops_type;
    unsigned int hooknum;
    int priority;
};
struct nf_hook_entries { u16 num_hook_entries; struct nf_hook_ops *ops[4]; };
static inline struct nf_hook_ops **nf_hook_entries_get_hook_ops(const struct nf_hook_entries *e)
{
    return (struct nf_hook_ops **)e->ops;
}
#define NF_ACCEPT 1
#define NFPROTO_IPV4 2
#define NFPROTO_BRIDGE 7
#define NFPROTO_IPV6 10
#define NF_BR_PRE_ROUTING 0
#define NF_BR_FORWARD 2
#define NF_BR_POST_ROUTING 4
#define NF_INET_POST_ROUTING 4
#define NF_BR_PRI_LAST INT_MAX
#define NF_IP_PRI_LAST INT_MAX
#define NF_IP6_PRI_LAST INT_MAX
static unsigned int hooks_registered;
static inline int nf_register_net_hooks(struct net *net, const struct nf_hook_ops *reg, unsigned int n)
{
    hooks_registered += n;
    return 0;
}
static inline void nf_unregister_net_hooks(struct net *net, const struct nf_hook_ops *reg, unsigned int n)
{
    assert(hooks_registered >= n);
    hooks_registered -= n;
}
static inline unsigned int nf_xt_seq(struct net *net) { return 0; }

/* ---- the adapter and the backend, as the learner reaches them -------------- */

struct seq_file { int unused; };
static struct { char key[40]; u64 value; } kv[32];
static unsigned int kv_count;
static inline void ft_kv(struct seq_file *seq, const char *key, u64 value)
{
    assert(kv_count < ARRAY_SIZE(kv));
    snprintf(kv[kv_count].key, sizeof(kv[kv_count].key), "%s", key);
    kv[kv_count++].value = value;
}
static inline void seq_printf(struct seq_file *seq, const char *fmt, ...) { }
static inline int scnprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list args;
    int n;

    va_start(args, fmt);
    n = vsnprintf(buf, size, fmt, args);
    va_end(args);
    return n < 0 ? 0 : (size_t)n < size ? n : (int)size - 1;
}
static inline void strscpy(char *dst, const char *src, size_t size) { snprintf(dst, size, "%s", src); }

#include "l2_types.inc"
#include "l2_jhash.inc"

/* The adapter's per-boot seed, as the module's load sets it. */
static u32 ft_hash_seed;
static LIST_HEAD(ft_bindings);
static struct cdx_ft_binding bindings[PORTS];
static atomic_t ft_invalid;
static atomic64_t ft_egress_changes;
static inline int atomic_read(const atomic_t *a) { return a->counter; }
static inline s64 atomic64_read(const atomic64_t *a) { return a->counter; }
static inline s64 atomic64_read_acquire(const atomic64_t *a) { return a->counter; }
static inline bool cdx_ft_port_supported(struct net_device *dev) { return true; }
static inline u8 ft_tc_dev_bits(const struct net_device *dev) { return 0; }
static inline u8 ft_tc_index_bits(int ifindex) { return 0; }
static inline bool ft_tc_known(void) { return true; }
static inline bool ft_dev_nf_ingress_hooked(const struct net_device *dev) { return false; }
static inline bool ft_dev_nf_egress_hooked(const struct net_device *dev) { return false; }
static inline u32 ft_port_arriving(const struct net_device *port) { return port->mtu; }
static inline u32 ft_qos_class(u32 mark) { return mark; }
static inline bool ft_qos_class_valid(unsigned int class) { return true; }
/* The other bridge hooks registered (FT_BRIDGE_HOOK_*), as a case sets them. */
static unsigned int bridge_kinds;
static inline unsigned int ft_bridge_hook_kinds(unsigned int hooks) { return bridge_kinds; }
static inline bool ft_mr_bpf_hooked(u8 family) { return false; }
static inline void ft_invalidate(void) { abort(); }
static inline int ft_settle(void) { assert(transaction && !locks_held); return 0; }

/* An installed pair's entry: allocated, so one never unlinked is a leak. */
struct cdx_ft_hw { struct cdx_ft_l2_rule rule; };
static long hw_live;
static inline int cdx_ft_l2_add(const struct cdx_ft_l2_rule *rule, struct cdx_ft_hw **result)
{
    struct cdx_ft_hw *hw = calloc(1, sizeof(*hw));

    assert(transaction && rtnl && !locks_held && hw);
    hw->rule = *rule;
    *result = hw;
    hw_live++;
    return 0;
}
static inline int cdx_ft_unlink(struct cdx_ft_hw **hw, struct cdx_ft_counters *final)
{
    assert(transaction && !locks_held);
    if (*hw) {
        free(*hw);
        *hw = NULL;
        hw_live--;
    }
    return 0;
}
static inline void cdx_ft_stats(struct cdx_ft_hw *hw, struct cdx_ft_counters *c)
{
    assert(hw);
    c->packets = c->bytes = 0;
}

/* What the learner exports, as ask_flowtable_internal.h declares it. */
void ft_l2_refusals_reset(void);
bool ft_l2_hook_is(const struct nf_hook_ops *ops);
void ft_l2_fdb_event(unsigned long event, const u8 *addr, u16 vid, const struct net_device *port);
void ft_l2_dev_changed(const struct net_device *dev);
int ft_l2_egress_drain(const struct net_device *dev);
bool ft_l2_paired(void);
bool ft_l2_retire_batch(void);
void ft_l2_status(struct seq_file *seq);
void ft_l2_stats(struct seq_file *seq);
unsigned int ft_l2_row_buckets(void);
struct list_head *ft_l2_row(unsigned int bucket, unsigned int *skip);
struct list_head *ft_l2_row_next(struct list_head *row);
void ft_l2_show_row(struct seq_file *seq, struct list_head *row);
int ft_l2_init(void);
void ft_l2_exit(void);

#include "l2.inc"

/* ---- cases ------------------------------------------------------------------ */

static unsigned int failures;
#define expect(cond, ...) do { \
    if (!(cond)) { \
        failures++; \
        printf("l2 learner: FAILED: "); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* What an FDB event may cost in the atomic path, in nodes visited: the
 * stations sharing one bucket of a keyed index, never the pairs naming one. */
#define EVENT_VISITS 32
/* Addresses aimed at one bucket, and how many of them one bucket of the keyed
 * hash may take before they count as crowded. */
#define AIM 64
#define CROWD 4

/* A station numbered `n` on port `port` (1-based), where the FDB finds it. */
static void station(u8 *addr, unsigned int port, u32 n)
{
    addr[0] = 0x02;
    addr[1] = port;
    addr[2] = n >> 24;
    addr[3] = n >> 16;
    addr[4] = n >> 8;
    addr[5] = n;
}

/* An address on no port, the `n`th an attacker tries offline. */
static void candidate(u8 *addr, u32 n)
{
    station(addr, 0xaa, n);
}

static u8 A[ETH_ALEN], B[ETH_ALEN], C[ETH_ALEN], D[ETH_ALEN], E[ETH_ALEN], F[ETH_ALEN];

static void fdb_move(const u8 *addr, struct net_device *port)
{
    for (unsigned int i = 0; i < moves; i++)
        if (ether_addr_equal(moved[i].addr, addr)) {
            moved[i].port = port;
            return;
        }
    assert(moves < ARRAY_SIZE(moved));
    ether_addr_copy(moved[moves].addr, addr);
    moved[moves++].port = port;
}

static void fdb_reset(void)
{
    moves = 0;
}

/* One observation of a frame from `src` to `dst`, arriving where the FDB
 * puts `src`, admitted as the worker admits it: under the transaction and
 * RTNL, with no bridge hook to confirm against. */
static int admit(const u8 *dst, const u8 *src)
{
    struct ft_l2_seen s = { .bridge_ifindex = br.ifindex, .ethertype = ETH_P_IP, .vid = VID };
    struct net_device *in = fdb_port(src, VID);
    int rc;

    assert(in);
    s.in_ifindex = in->ifindex;
    ether_addr_copy(s.dst, dst);
    ether_addr_copy(s.src, src);
    cdx_ft_begin();
    rc = cdx_ft_admission_begin();
    assert(!rc);
    rc = ft_l2_admit(&s, 0);
    cdx_ft_admission_end();
    cdx_ft_end();
    return rc;
}

static bool installed(const u8 *dst, const u8 *src)
{
    struct ft_l2_pair *p;

    list_for_each_entry(p, &ft_l2_list, list)
        if (ether_addr_equal(p->key.dst, dst) && ether_addr_equal(p->key.src, src))
            return true;
    return false;
}

/* What one FDB event visits in the atomic path, as the switchdev chain
 * delivers it: no lock of the learner's held. */
static unsigned long worst_event;
static unsigned long event(unsigned long type, const u8 *addr, u16 vid, struct net_device *port)
{
    assert(!locks_held && !transaction);
    visits = 0;
    ft_l2_fdb_event(type, addr, vid, port);
    assert(!locks_held && !transaction);
    if (visits > worst_event)
        worst_event = visits;
    return visits;
}

/* One pass of the worker, as the workqueue runs it once queued. */
static void pass(void)
{
    ft_l2_work.queued = false;
    ft_l2_work.fn(&ft_l2_work.work);
    assert(!transaction && !rtnl && !locks_held);
}

static bool table_empty(const struct hlist_head *table, size_t buckets)
{
    for (size_t i = 0; i < buckets; i++)
        if (table[i].first)
            return false;
    return true;
}

/* Everything retired, as a global invalidation retires it, and nothing a pair
 * was found or counted by left allocated. */
static void retire_all(void)
{
    cdx_ft_begin();
    while (ft_l2_retire_batch()) {
        cdx_ft_end();
        cdx_ft_begin();
    }
    cdx_ft_end();
    assert(!ft_l2_count && list_empty(&ft_l2_list) && !hw_live);
    assert(table_empty(ft_l2_pairs, HASH_SIZE(ft_l2_pairs)));
    expect(table_empty(ft_l2_stations, HASH_SIZE(ft_l2_stations)),
           "a station outlived the last pair naming it");
    expect(!kz_live, "%ld allocations outlived every pair", kz_live);
    fdb_reset();
}

static u64 stat_of(const char *key)
{
    kv_count = 0;
    ft_l2_stats(NULL);
    for (unsigned int i = 0; i < kv_count; i++)
        if (!strcmp(kv[i].key, key))
            return kv[i].value;
    return 0;
}

/* How many of `n` buckets the fullest of them holds. */
static unsigned int fullest(const u32 *bucket, unsigned int n)
{
    unsigned int most = 0, same;

    for (unsigned int i = 0; i < n; i++) {
        same = 0;
        for (unsigned int j = 0; j < n; j++)
            same += bucket[j] == bucket[i];
        if (same > most)
            most = same;
    }
    return most;
}

/* The learner's hashes as they were, unkeyed: what an attacker computes
 * offline to aim addresses at one bucket. */
static u32 unkeyed_station(const u8 *addr, u16 vid)
{
    return jhash(addr, ETH_ALEN, vid);
}

static u32 unkeyed_pair(const u8 *dst, const u8 *src, u16 ethertype)
{
    u8 key[2 * ETH_ALEN];

    memcpy(key, dst, ETH_ALEN);
    memcpy(key + ETH_ALEN, src, ETH_ALEN);
    return jhash(key, sizeof(key), ethertype);
}

static u32 unkeyed_confirm(int in_ifindex, const u8 *dst, const u8 *src, u16 ethertype)
{
    u8 key[2 * ETH_ALEN];

    memcpy(key, dst, ETH_ALEN);
    memcpy(key + ETH_ALEN, src, ETH_ALEN);
    return jhash(key, sizeof(key), (u32)in_ifindex ^ ((u32)ethertype << 16));
}

/* Addresses aimed at B's bucket of the station index, unkeyed. */
static u8 aimed[AIM][ETH_ALEN];

/* Addresses chosen offline to share one bucket of each of the learner's
 * hashes as they were do not share one under the seed: the station index an
 * FDB event is matched through, the pair index (and the refusal and per-CPU
 * slots it numbers), and the confirmation slots. */
static void case_seeded(void)
{
    struct ft_l2_seen s = { .ethertype = ETH_P_IP };
    unsigned int found;
    u32 bucket[AIM], target, n;
    u8 addr[ETH_ALEN];

    target = hash_32(unkeyed_station(B, VID), HASH_BITS(ft_l2_stations));
    for (n = 0, found = 0; found < AIM; n++) {
        candidate(addr, n);
        if (hash_32(unkeyed_station(addr, VID), HASH_BITS(ft_l2_stations)) == target)
            memcpy(aimed[found++], addr, ETH_ALEN);
    }
    for (unsigned int i = 0; i < AIM; i++)
        bucket[i] = hash_32(ft_l2_station_hash(aimed[i], VID), HASH_BITS(ft_l2_stations));
    expect(fullest(bucket, AIM) <= CROWD,
           "%u of %u addresses aimed offline at B's station bucket share one under the seed",
           fullest(bucket, AIM), AIM);

    /* Sources of pairs toward B, aimed at one bucket of the pair index. */
    memcpy(s.dst, B, ETH_ALEN);
    candidate(addr, 0);
    target = hash_32(unkeyed_pair(B, addr, ETH_P_IP), HASH_BITS(ft_l2_pairs));
    for (n = 1, found = 0; found < AIM; n++) {
        candidate(addr, n);
        if (hash_32(unkeyed_pair(B, addr, ETH_P_IP), HASH_BITS(ft_l2_pairs)) != target)
            continue;
        memcpy(s.src, addr, ETH_ALEN);
        bucket[found++] = hash_32(ft_l2_hash(&s), HASH_BITS(ft_l2_pairs));
    }
    expect(fullest(bucket, AIM) <= CROWD,
           "%u of %u pairs aimed offline at one pair bucket share one under the seed",
           fullest(bucket, AIM), AIM);

    /* And at one confirmation slot, which a later confirmation takes over. */
    candidate(addr, 0);
    target = unkeyed_confirm(ports[0].ifindex, B, addr, ETH_P_IP) % FT_L2_CONFIRMS;
    for (n = 1, found = 0; found < AIM; n++) {
        candidate(addr, n);
        if (unkeyed_confirm(ports[0].ifindex, B, addr, ETH_P_IP) % FT_L2_CONFIRMS != target)
            continue;
        bucket[found++] = ft_l2_confirm_hash(ports[0].ifindex, B, addr, ETH_P_IP) % FT_L2_CONFIRMS;
    }
    expect(fullest(bucket, AIM) <= CROWD,
           "%u of %u pairs aimed offline at one confirmation slot share one under the seed",
           fullest(bucket, AIM), AIM);
}

/* An FDB event costs a few visits in the atomic path with the whole table
 * naming one destination: for an address no pair names, aimed at its bucket,
 * and for the destination itself, restated or moved. */
static void case_event_cost(void)
{
    unsigned long most = 0, cost;
    u8 src[ETH_ALEN], addr[ETH_ALEN];

    /* Every pair the table holds, toward B, from as many sources: half
     * behind eth1 and half behind eth3, each port's share. */
    for (u32 i = 0; i < FT_L2_MAX; i++) {
        station(src, i % 2 ? 3 : 1, 0x10000 + i);
        admit(B, src);
    }
    assert(ft_l2_count == FT_L2_MAX);
    pass();
    assert(ft_l2_count == FT_L2_MAX);

    for (unsigned int i = 0; i < AIM; i++) {
        cost = event(SWITCHDEV_FDB_ADD_TO_DEVICE, aimed[i], VID, &ports[0]);
        if (cost > most)
            most = cost;
    }
    expect(most <= EVENT_VISITS,
           "an FDB event for an address aimed offline at B's bucket visited %lu nodes", most);
    most = 0;
    for (u32 i = 0; i < 1000; i++) {
        candidate(addr, 0x40000000u + i * 7919u);
        cost = event(SWITCHDEV_FDB_DEL_TO_DEVICE, addr, VID, &ports[0]);
        if (cost > most)
            most = cost;
    }
    expect(most <= EVENT_VISITS, "an FDB event for an unrelated address visited %lu nodes", most);
    cost = event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[1]);
    expect(cost <= EVENT_VISITS,
           "an FDB event restating the port of B, which %u pairs name, visited %lu nodes",
           FT_L2_MAX, cost);
    pass();
    expect(ft_l2_count == FT_L2_MAX, "restating B's port retired %u pairs",
           FT_L2_MAX - ft_l2_count);

    /* B moves: one event, as cheap, and the worker retires every pair. */
    cost = event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[3]);
    expect(cost <= EVENT_VISITS, "an FDB event moving B visited %lu nodes", cost);
    pass();
    expect(!ft_l2_count, "B moved and %u pairs toward it stayed", ft_l2_count);
    retire_all();
}

/* One ingress port takes half the table at most: its next pair is refused
 * and counted, another port's goes in, and the refused one goes in once one
 * of the port's pairs retires. */
static void case_port_share(void)
{
    u8 src[ETH_ALEN], late[ETH_ALEN], first[ETH_ALEN];
    u64 before = stat_of("l2_port_full");

    for (u32 i = 0; i < FT_L2_MAX; i++) {
        station(src, 1, 0x20000 + i);
        admit(B, src);
    }
    expect(ft_l2_count == FT_L2_MAX / 2, "one ingress port took %u of the table's %u pairs",
           ft_l2_count, FT_L2_MAX);
    expect(stat_of("l2_port_full") > before,"the port's refusals were not counted in l2_port_full");
    station(src, 3, 0x20000);
    admit(B, src);
    expect(installed(B, src), "a station behind another port was refused while one port was full");

    station(late, 1, 0x20000 + FT_L2_MAX - 1);
    expect(!installed(B, late), "the last of the port's pairs went in past its share");
    station(first, 1, 0x20000);
    event(SWITCHDEV_FDB_DEL_TO_DEVICE, first, VID, &ports[0]);
    pass();
    assert(!installed(B, first));
    admit(B, late);
    expect(installed(B, late), "a pair refused for its port's share stayed out once there was room");
    retire_all();
}

static bool are(bool ba, bool bc, bool ab, bool ed)
{
    return installed(B, A) == ba && installed(B, C) == bc && installed(A, B) == ab &&
           installed(E, D) == ed;
}

/* Which pairs the worker retires for an event, as the event's walk of the
 * pairs decided it: A on eth1, B on eth2, C and D on eth3, E and F on eth1. */
static void case_verdicts(void)
{
    admit(B, A);
    admit(B, C);
    admit(A, B);
    admit(E, D);
    pass();
    assert(are(true, true, true, true));

    /* An add restating B's port, which two pairs leave by and one arrives
     * by: none goes. The same for A, the source of one and the destination
     * of another; and A in another VLAN, moved or deleted, is no station of
     * these. */
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[1]);
    pass();
    expect(are(true, true, true, true), "an add restating B's port retired a pair");
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, A, VID, &ports[0]);
    pass();
    expect(are(true, true, true, true), "an add restating A's port retired a pair");
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, A, 7, &ports[2]);
    event(SWITCHDEV_FDB_DEL_TO_DEVICE, A, 7, &ports[2]);
    pass();
    expect(are(true, true, true, true), "an event for A in another VLAN retired a pair");

    /* B moves: every pair naming it, either way, goes, and only those. */
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[2]);
    pass();
    expect(are(false, false, false, true), "B moved: B<-A %d B<-C %d A<-B %d E<-D %d",
           installed(B, A), installed(B, C), installed(A, B), installed(E, D));

    /* A deleted: its two pairs go. */
    admit(B, A);
    admit(B, C);
    admit(A, B);
    event(SWITCHDEV_FDB_DEL_TO_DEVICE, A, VID, &ports[0]);
    pass();
    expect(are(false, true, false, true), "A deleted: B<-A %d B<-C %d A<-B %d E<-D %d",
           installed(B, A), installed(B, C), installed(A, B), installed(E, D));

    /* B moving and moving back before the worker runs: the first move
     * marked them, so they go. */
    admit(B, A);
    admit(A, B);
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[2]);
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[1]);
    pass();
    expect(are(false, false, false, true), "B moved and back: B<-A %d B<-C %d A<-B %d E<-D %d",
           installed(B, A), installed(B, C), installed(A, B), installed(E, D));

    /* An event older than a pair is none of its: B deleted with one pair
     * toward it, a second pair made after, then an add restating eth2. The
     * first goes, for the deletion; the second stays. */
    admit(B, A);
    event(SWITCHDEV_FDB_DEL_TO_DEVICE, B, VID, &ports[1]);
    admit(B, C);
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[1]);
    pass();
    expect(are(false, true, false, true), "B deleted, then restated: B<-A %d B<-C %d",
           installed(B, A), installed(B, C));

    /* B moved to eth3, and F's pair toward it made there before the worker
     * runs: the pairs made before the move go, F's stays. */
    admit(B, A);
    fdb_move(B, &ports[2]);
    event(SWITCHDEV_FDB_ADD_TO_DEVICE, B, VID, &ports[2]);
    admit(B, F);
    pass();
    expect(are(false, false, false, true) && installed(B, F),
           "B moved under a new pair: B<-A %d B<-C %d B<-F %d", installed(B, A),
           installed(B, C), installed(B, F));
    retire_all();
}

/* Whichever allocation an admission makes fails, the pair is refused and
 * nothing it allocated stays. */
static void case_no_memory(void)
{
    for (unsigned long k = 1;; k++) {
        kz_calls = 0;
        kz_failed = false;
        kz_fail_at = k;
        admit(B, A);
        kz_fail_at = 0;
        if (!kz_failed) {
            assert(installed(B, A));
            break;
        }
        expect(!installed(B, A) && !ft_l2_count, "allocation %lu failed and the pair went in", k);
        expect(!kz_live && table_empty(ft_l2_stations, HASH_SIZE(ft_l2_stations)),
               "allocation %lu failed and %ld allocations stayed", k, kz_live);
    }
    retire_all();
}

/* ---- the bridge's netfilter hooks ------------------------------------------- */

static u64 status_of(const char *key)
{
    kv_count = 0;
    ft_l2_status(NULL);
    for (unsigned int i = 0; i < kv_count; i++)
        if (!strcmp(kv[i].key, key))
            return kv[i].value;
    return 0;
}

/* The worker caught up with the hooks and br_netfilter's settings as they
 * are now, and with them standing still past the settle time and every
 * per-CPU memory of a frame: confirming, if it ever will. */
static void settle(void)
{
    pass();
    jiffies += FT_L2_RULESET_SETTLE + FT_L2_PASS;
    pass();
}

/* What the observation hook records of a frame from `src` to `dst`, arriving
 * where the FDB puts `src`, handed to the worker, which runs. */
static void observe(const u8 *dst, const u8 *src)
{
    struct ft_l2_seen s = { .bridge_ifindex = br.ifindex, .ethertype = ETH_P_IP, .vid = VID };

    s.in_ifindex = fdb_port(src, VID)->ifindex;
    ether_addr_copy(s.dst, dst);
    ether_addr_copy(s.src, src);
    spin_lock_bh(&ft_l2_lock);
    assert(ft_l2_head - ft_l2_tail < FT_L2_RING);
    ft_l2_ring[ft_l2_head++ % FT_L2_RING] = s;
    spin_unlock_bh(&ft_l2_lock);
    pass();
}

/* A frame from `src` to `dst`, at the learner's bridge hook `hooknum`:
 * arriving where the FDB puts `src`, or leaving by the port it puts `dst` on.
 * `took`: br_netfilter took it to the IP hooks at its own PRE_ROUTING hook,
 * which runs before either of the learner's, and its state is on the frame. */
static void frame_at(unsigned int hooknum, const u8 *dst, const u8 *src, bool took)
{
    struct iphdr iph = { .ttl = 64 };
    struct ethhdr eth = { .h_proto = htons(ETH_P_IP) };
    struct nf_bridge_info nf_bridge = { 0 };
    struct sk_buff skb = {
        .protocol = htons(ETH_P_IP),
        .skb_iif = fdb_port(src, VID)->ifindex,
        .data = (u8 *)&iph,
        .mac = &eth,
        .nf_bridge = took ? &nf_bridge : NULL,
    };
    struct nf_hook_state state = { .in = fdb_port(src, VID), .out = fdb_port(dst, VID) };
    unsigned int i;

    ether_addr_copy(eth.h_dest, dst);
    ether_addr_copy(eth.h_source, src);
    for (i = 0; i < ARRAY_SIZE(ft_l2_hook_ops); i++)
        if (ft_l2_hook_ops[i].pf == NFPROTO_BRIDGE && ft_l2_hook_ops[i].hooknum == hooknum)
            break;
    assert(i < ARRAY_SIZE(ft_l2_hook_ops));
    if (hooknum == NF_BR_PRE_ROUTING)
        state.out = NULL;
    ft_l2_hook_ops[i].hook(NULL, &skb, &state);
}

/* Through the observation hook. */
static void arrive(const u8 *dst, const u8 *src, bool took)
{
    frame_at(NF_BR_PRE_ROUTING, dst, src, took);
}

/* Through the confirmation hook. */
static void leave(const u8 *dst, const u8 *src, bool took)
{
    frame_at(NF_BR_POST_ROUTING, dst, src, took);
}

/* Out of hardware, and past every confirmation's freshness, so a sub-case
 * stands on its own frames alone. */
static void forget(void)
{
    retire_all();
    jiffies += FT_L2_CONFIRM_FRESH + FT_L2_PASS;
}

/* An nftables bridge chain can read anything a frame carries, and an entry
 * carries every frame of a pair: while one is registered no pair is carried,
 * however its frames leave, and one carried before goes at the next pass. */
static void case_bridge_chain(void)
{
    bridge_kinds = 0;
    settle();
    observe(B, A);
    assert(installed(B, A));

    bridge_kinds = FT_BRIDGE_HOOK_NFT;
    settle();
    expect(!installed(B, A), "a pair stayed in hardware once an nftables bridge chain came");
    expect(status_of("l2_hook_kinds") == FT_BRIDGE_HOOK_NFT,
           "l2_hook_kinds %llu under an nftables bridge chain",
           (unsigned long long)status_of("l2_hook_kinds"));
    expect(!status_of("l2_confirming"), "frames confirm pairs under an nftables bridge chain");
    leave(B, A, false);
    observe(B, A);
    expect(!installed(B, A), "a pair whose frame left after an nftables bridge chain went in");
    forget();

    /* And with br_netfilter beside it, leaving its frames alone. */
    bridge_kinds = FT_BRIDGE_HOOK_NFT | FT_BRIDGE_HOOK_BRNF;
    settle();
    leave(B, A, false);
    observe(B, A);
    expect(!installed(B, A), "a pair went in under an nftables bridge chain and br_netfilter");
    forget();

    /* The chain gone, a pair goes in on sight again. */
    bridge_kinds = 0;
    settle();
    observe(B, A);
    expect(installed(B, A), "a pair stayed out once the last bridge chain went");
    retire_all();
}

/* br_netfilter loaded: a pair is carried once a frame of it leaves the bridge
 * untouched by br_netfilter, as OpenWrt's settings leave every one; never on
 * a frame br_netfilter took to the IP hooks, whose rules would judge every
 * frame of the pair; and a change to its settings -- bridge-nf-call-iptables
 * set to 1, a bridge's nf_call_iptables -- takes it back at the next pass. */
static void case_br_netfilter(void)
{
    u64 unconfirmed;

    bridge_kinds = FT_BRIDGE_HOOK_BRNF;
    settle();
    expect(status_of("l2_confirming") == 1, "nothing confirms pairs under br_netfilter");
    leave(B, A, false);
    observe(B, A);
    expect(installed(B, A), "a pair br_netfilter leaves alone stayed in software");

    brnf_seq++;
    pass();
    expect(!installed(B, A), "a pair stayed in hardware once br_netfilter's settings changed");
    forget();

    settle();
    unconfirmed = stat_of("l2_unconfirmed");
    leave(B, A, true);
    observe(B, A);
    expect(!installed(B, A), "a frame br_netfilter took to the IP hooks confirmed its pair");
    expect(stat_of("l2_unconfirmed") > unconfirmed,
           "an observation with no confirmation but a taken frame's was not counted unconfirmed");
    forget();

    bridge_kinds = 0;
    settle();
}

/* br_netfilter hands frames over by how they arrive, and both forms of a pair
 * leave the bridge alike: with bridge-nf-filter-vlan-tagged off, a station's
 * priority-tagged frames pass it untouched and confirm the pair, while its
 * untagged ones are handed to the IP hooks. The observation hook sees the
 * form the entry would carry: one br_netfilter took is never asked about,
 * whatever confirms the pair, and the form it leaves alone goes in. */
static void case_br_netfilter_form(void)
{
    u64 handed = stat_of("l2_handed");

    bridge_kinds = FT_BRIDGE_HOOK_BRNF;
    settle();
    leave(B, A, false);
    arrive(B, A, true);
    pass();
    expect(!installed(B, A), "a form br_netfilter hands over went in on another form's confirmation");
    expect(stat_of("l2_handed") > handed,
           "an observation of a frame br_netfilter took was not counted in l2_handed");
    jiffies += FT_L2_PASS;
    arrive(B, A, false);
    pass();
    expect(installed(B, A), "a form br_netfilter leaves alone stayed in software");
    forget();

    bridge_kinds = 0;
    settle();
}

/* An observation made before br_netfilter's settings changed says nothing of
 * the frames after: one held over for RTNL across the change is forgotten,
 * not admitted on a confirmation made since -- which another form of the
 * pair's frames, still left alone under the new settings, can give. */
static void case_br_netfilter_change_forgets(void)
{
    bridge_kinds = FT_BRIDGE_HOOK_BRNF;
    settle();
    rtnl_busy = true;
    arrive(B, A, false);
    pass();
    brnf_seq++;
    pass();
    jiffies += FT_L2_RULESET_SETTLE + FT_L2_PASS;
    pass();
    leave(B, A, false);
    rtnl_busy = false;
    pass();
    expect(!installed(B, A), "an observation made before br_netfilter's settings changed went in after");
    forget();

    bridge_kinds = 0;
    settle();
}

int main(void)
{
    station(A, 1, 0xA);
    station(B, 2, 0xB);
    station(C, 3, 0xC);
    station(D, 3, 0xD);
    station(E, 1, 0xE);
    station(F, 1, 0xF);
    for (unsigned int i = 0; i < PORTS; i++) {
        bindings[i].dev = &ports[i];
        list_add_tail(&bindings[i].list, &ft_bindings);
    }
    ft_hash_seed = 0x2545f491;
    if (ft_l2_init())
        abort();
    assert(ft_l2_hooked && hooks_registered);

    case_seeded();
    case_event_cost();
    case_port_share();
    case_verdicts();
    case_no_memory();
    case_bridge_chain();
    case_br_netfilter();
    case_br_netfilter_form();
    case_br_netfilter_change_forgets();

    ft_l2_exit();
    assert(!hooks_registered && !kz_live && !hw_live && !locks_held);
    assert(!br.refs);
    for (unsigned int i = 0; i < PORTS; i++)
        assert(!ports[i].refs);
    if (failures) {
        printf("l2 learner: %u failed\n", failures);
        return 1;
    }
    printf("l2 learner: ok; the costliest FDB event visited %lu nodes\n", worst_event);
    return 0;
}
