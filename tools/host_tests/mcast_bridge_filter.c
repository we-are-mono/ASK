/* Whether a bridge hook other than the multicast learner's own would see a
 * forwarded frame, compiled from the adapter against the shape of the
 * kernel's per-netns hook lists.
 *
 * A hardware entry replicates at the classifier, before any of them runs, so
 * while one is registered at PRE_ROUTING, FORWARD or POST_ROUTING no bridged
 * flow may be carried. The learner's own hook, at PRE_ROUTING, never counts:
 * it only observes. LOCAL_IN and LOCAL_OUT see only what the host
 * receives or sends, which a plain bridged flow never is. A route's copies
 * are: the routed learner asks about LOCAL_OUT and POST_ROUTING for a copy
 * routed into a bridge, and a copy handed up through LOCAL_IN is confirmed
 * only once ipmr has forwarded it.
 *
 * The bridge device's own netdev ingress hook sees what the bridge hands up
 * to the host: an nftables netdev chain there, an inet one at ingress, or a
 * netfilter BPF program keeps a flow the bridge hands up in software. A
 * flowtable's hook sits there as well and does not count. A port's chains are
 * judged by nft_port_dependent() instead, for what they do to the stream.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint16_t u16;

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BIT(n) (1UL << (n))
#define IS_ENABLED(x) (x)
#define CONFIG_NETFILTER_FAMILY_BRIDGE 1
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(p) (p)

/* As include/uapi/linux/netfilter_bridge.h numbers them. */
enum {
    NF_BR_PRE_ROUTING,
    NF_BR_LOCAL_IN,
    NF_BR_FORWARD,
    NF_BR_LOCAL_OUT,
    NF_BR_POST_ROUTING,
    NF_BR_BROUTING,
    NF_BR_NUMHOOKS,
};

/* As include/linux/netfilter.h has them in 6.12 with patches 148 and 172:
 * an nftables base chain is NF_TABLES, a netfilter BPF link BPF, an x_tables
 * table XTABLES, br_netfilter's bridge hooks BR_NETFILTER, and a flowtable's
 * hook is left UNDEFINED -- the label for it came later. */
enum nf_hook_ops_type {
    NF_HOOK_OP_UNDEFINED,
    NF_HOOK_OP_NF_TABLES,
    NF_HOOK_OP_BPF,
    NF_HOOK_OP_XTABLES,
    NF_HOOK_OP_NAT,
    NF_HOOK_OP_BR_NETFILTER,
    /* The flowtable's label, from 6.17 on. */
    NF_HOOK_OP_NFT_FT,
};
/* The kernel line's release, as the test passes it (LINUX_VERSION_CODE). */
#define KERNEL_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define FLOWTABLE_LABELLED (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0))
/* As ask_flowtable_internal.h has them. */
#define FT_BRIDGE_HOOK_NFT BIT(0)
#define FT_BRIDGE_HOOK_BRNF BIT(1)
#define FT_BRIDGE_HOOK_OTHER BIT(2)
struct nf_hook_ops { int priority; enum nf_hook_ops_type hook_ops_type; };
struct nf_hook_entry { void *hook; void *priv; };
/* The entries, then the trailer of each one's registering ops, as
 * net/netfilter/core.c allocates them. */
struct nf_hook_entries {
    u16 num_hook_entries;
    struct nf_hook_entry hooks[];
};
static struct nf_hook_ops **nf_hook_entries_get_hook_ops(const struct nf_hook_entries *e)
{
    return (struct nf_hook_ops **)&e->hooks[e->num_hook_entries];
}

/* As include/net/netns/netfilter.h sizes it: NF_INET_NUMHOOKS slots, one
 * fewer than NF_BR_NUMHOOKS counts. */
static struct {
    struct { struct nf_hook_entries *hooks_bridge[NF_BR_NUMHOOKS - 1]; } nf;
} init_net;

static struct nf_hook_ops ft_mc_hook_ops, ft_l2_hook_ops, ebtables;
static struct nf_hook_ops nft_chain = { .hook_ops_type = NF_HOOK_OP_NF_TABLES };
static struct nf_hook_ops br_netfilter = { .hook_ops_type = NF_HOOK_OP_BR_NETFILTER };
/* The bridged unicast learner's observer, as ask_flowtable_l2.c answers. */
static bool ft_l2_hook_is(const struct nf_hook_ops *ops) { return ops == &ft_l2_hook_ops; }
/* At a device's own netdev hooks: an nftables netdev chain, or an inet one at
 * ingress; a netfilter BPF program; a flowtable. */
static struct nf_hook_ops netdev_chain = { .hook_ops_type = NF_HOOK_OP_NF_TABLES };
static struct nf_hook_ops bpf_prog = { .hook_ops_type = NF_HOOK_OP_BPF };
/* A flowtable's hook, labelled as the line labels it; and an entry no
 * chain type names -- untyped, or of a type a later kernel adds. */
static struct nf_hook_ops flowtable = {
    .hook_ops_type = FLOWTABLE_LABELLED ? NF_HOOK_OP_NFT_FT : NF_HOOK_OP_UNDEFINED };
static struct nf_hook_ops untyped = {
    .hook_ops_type = FLOWTABLE_LABELLED ? NF_HOOK_OP_UNDEFINED : NF_HOOK_OP_NAT };

/* A device's netdev hooks, as include/linux/netdevice.h has them. */
#define CONFIG_NETFILTER_INGRESS 1
#define CONFIG_NETFILTER_EGRESS 1
struct net_device {
    struct nf_hook_entries *nf_hooks_ingress;
    struct nf_hook_entries *nf_hooks_egress;
};

/* The core's keys, one per netdev hook, on while anything is registered at it
 * on some device (net/netfilter/core.c, nf_static_key_inc()). */
#define CONFIG_JUMP_LABEL 1
enum { NFPROTO_NETDEV = 5, NFPROTO_NUMPROTO = 13 };
enum { NF_NETDEV_INGRESS, NF_NETDEV_EGRESS, NF_MAX_HOOKS = 8 };
struct static_key { int enabled; };
static struct static_key nf_hooks_needed[NFPROTO_NUMPROTO][NF_MAX_HOOKS];
#define static_key_enabled(k) ((k)->enabled > 0)
typedef uint8_t u8;

#include "mcast_bridge_filter.inc"

/* Entries for `n` ops, as net/netfilter/core.c lays them out, or none. */
static struct nf_hook_entries *entries(unsigned int n, __builtin_va_list ap)
{
    struct nf_hook_entries *e;

    if (!n)
        return NULL;
    e = calloc(1, sizeof(*e) + n * (sizeof(e->hooks[0]) + sizeof(void *)));
    assert(e);
    e->num_hook_entries = n;
    for (unsigned int i = 0; i < n; i++)
        nf_hook_entries_get_hook_ops(e)[i] = __builtin_va_arg(ap, struct nf_hook_ops *);
    return e;
}

/* Register `n` ops at `hook`, replacing what was there. */
static void registered(unsigned int hook, unsigned int n, ...)
{
    __builtin_va_list ap;

    free(init_net.nf.hooks_bridge[hook]);
    __builtin_va_start(ap, n);
    init_net.nf.hooks_bridge[hook] = entries(n, ap);
    __builtin_va_end(ap);
}

/* Register `n` ops at `dev`'s netdev ingress hook, replacing what was there. */
static void on_device(struct net_device *dev, unsigned int n, ...)
{
    __builtin_va_list ap;

    free(dev->nf_hooks_ingress);
    __builtin_va_start(ap, n);
    dev->nf_hooks_ingress = entries(n, ap);
    __builtin_va_end(ap);
}

static void netdev_hooks(void)
{
    struct net_device bridge = { 0 };

    /* Nothing there, and a flowtable's hook: it acts only on the conntrack
     * flows a rule offered it, and this kernel gives it no type. */
    assert(!ft_dev_nf_ingress_hooked(&bridge));
    on_device(&bridge, 1, &flowtable);
    assert(!ft_dev_nf_ingress_hooked(&bridge));

    assert(!ft_dev_nf_ingress_ahead(&bridge));

    /* A chain beside it, either side of it. Only one ahead of it, the hook
     * running its entries in priority order, sees a packet of a flow the
     * flowtable forwards: one after it, never. */
    on_device(&bridge, 2, &flowtable, &netdev_chain);
    assert(ft_dev_nf_ingress_hooked(&bridge) && !ft_dev_nf_ingress_ahead(&bridge));
    on_device(&bridge, 2, &netdev_chain, &flowtable);
    assert(ft_dev_nf_ingress_hooked(&bridge) && ft_dev_nf_ingress_ahead(&bridge));
    /* Two flowtables' hooks: a chain between them is ahead of the later
     * one, whose flows the earlier one passes on; one after both is not. */
    on_device(&bridge, 3, &flowtable, &bpf_prog, &flowtable);
    assert(ft_dev_nf_ingress_hooked(&bridge) && ft_dev_nf_ingress_ahead(&bridge));
    on_device(&bridge, 3, &flowtable, &flowtable, &netdev_chain);
    assert(ft_dev_nf_ingress_hooked(&bridge) && !ft_dev_nf_ingress_ahead(&bridge));
    on_device(&bridge, 3, &bpf_prog, &flowtable, &netdev_chain);
    assert(ft_dev_nf_ingress_ahead(&bridge));

    /* An entry no chain type names. Where the flowtable's hook has its own
     * label (6.17 on), it is a chain, and hides nothing after it; where it
     * has none, it is taken for a flowtable's, as the flowtable's own is. */
    on_device(&bridge, 1, &untyped);
    assert(ft_dev_nf_ingress_hooked(&bridge) == FLOWTABLE_LABELLED);
    on_device(&bridge, 2, &untyped, &netdev_chain);
    assert(ft_dev_nf_ingress_hooked(&bridge));
    assert(ft_dev_nf_ingress_ahead(&bridge) == FLOWTABLE_LABELLED);
    on_device(&bridge, 3, &untyped, &flowtable, &netdev_chain);
    assert(ft_dev_nf_ingress_ahead(&bridge) == FLOWTABLE_LABELLED);

    /* A netfilter BPF program reads what it likes. With no flowtable's hook
     * at all, every chain is ahead of one. */
    on_device(&bridge, 1, &bpf_prog);
    assert(ft_dev_nf_ingress_hooked(&bridge) && ft_dev_nf_ingress_ahead(&bridge));
    on_device(&bridge, 0);
    assert(!ft_dev_nf_ingress_hooked(&bridge) && !ft_dev_nf_ingress_ahead(&bridge));

    /* Which hooks are worth reading: those the core's keys say anything is
     * registered at, on some device. */
    const u8 every = FT_TC_NF_RX | FT_TC_NF_RX_AHEAD | FT_TC_NF_TX;
    assert(!ft_nf_hooks_live(every));
    nf_hooks_needed[NFPROTO_NETDEV][NF_NETDEV_INGRESS].enabled = 1;
    assert(ft_nf_hooks_live(every) == (FT_TC_NF_RX | FT_TC_NF_RX_AHEAD));
    assert(ft_nf_hooks_live(FT_TC_NF_RX_AHEAD | FT_TC_TX) == FT_TC_NF_RX_AHEAD);
    nf_hooks_needed[NFPROTO_NETDEV][NF_NETDEV_EGRESS].enabled = 2;
    assert(ft_nf_hooks_live(every) == every && ft_nf_hooks_live(FT_TC_NF_TX) == FT_TC_NF_TX);
    nf_hooks_needed[NFPROTO_NETDEV][NF_NETDEV_INGRESS].enabled = 0;
    assert(ft_nf_hooks_live(every) == FT_TC_NF_TX);
    nf_hooks_needed[NFPROTO_NETDEV][NF_NETDEV_EGRESS].enabled = 0;

    /* At egress, where no flowtable hooks, any entry counts -- a chain, a
     * program, and one registered with no type at all -- and nothing the
     * ingress hook has says anything of it. */
    assert(!ft_dev_nf_egress_hooked(&bridge));
    on_device(&bridge, 1, &netdev_chain);
    assert(!ft_dev_nf_egress_hooked(&bridge));
    on_device(&bridge, 0);
    bridge.nf_hooks_egress = calloc(1, sizeof(*bridge.nf_hooks_egress) +
                                       sizeof(bridge.nf_hooks_egress->hooks[0]) + sizeof(void *));
    assert(bridge.nf_hooks_egress);
    bridge.nf_hooks_egress->num_hook_entries = 1;
    nf_hook_entries_get_hook_ops(bridge.nf_hooks_egress)[0] = &netdev_chain;
    assert(ft_dev_nf_egress_hooked(&bridge) && !ft_dev_nf_ingress_hooked(&bridge));
    nf_hook_entries_get_hook_ops(bridge.nf_hooks_egress)[0] = &bpf_prog;
    assert(ft_dev_nf_egress_hooked(&bridge));
    nf_hook_entries_get_hook_ops(bridge.nf_hooks_egress)[0] = &flowtable;
    assert(ft_dev_nf_egress_hooked(&bridge));
    bridge.nf_hooks_egress->num_hook_entries = 0;
    assert(!ft_dev_nf_egress_hooked(&bridge));
    free(bridge.nf_hooks_egress);
}

int main(void)
{
    /* Nothing registered, or only the learner's own hook, which observes. */
    assert(!ft_mc_bridge_filtered());
    registered(NF_BR_PRE_ROUTING, 1, &ft_mc_hook_ops);
    assert(!ft_mc_bridge_filtered());
    /* Nor does the unicast learner's, which observes too. */
    registered(NF_BR_PRE_ROUTING, 2, &ft_l2_hook_ops, &ft_mc_hook_ops);
    assert(!ft_mc_bridge_filtered());
    registered(NF_BR_PRE_ROUTING, 3, &ft_l2_hook_ops, &ebtables, &ft_mc_hook_ops);
    assert(ft_mc_bridge_filtered());
    registered(NF_BR_PRE_ROUTING, 1, &ft_mc_hook_ops);

    /* Another hook beside it at PRE_ROUTING, before or after it. */
    registered(NF_BR_PRE_ROUTING, 2, &ebtables, &ft_mc_hook_ops);
    assert(ft_mc_bridge_filtered());
    registered(NF_BR_PRE_ROUTING, 2, &ft_mc_hook_ops, &ebtables);
    assert(ft_mc_bridge_filtered());
    registered(NF_BR_PRE_ROUTING, 1, &ft_mc_hook_ops);

    /* An nftables bridge chain at FORWARD, or an ebtables table, refuses
     * every flow; br_netfilter at POST_ROUTING refuses none, its flows being
     * asked about the IP hooks it hands their frames to instead. */
    registered(NF_BR_FORWARD, 1, &nft_chain);
    assert(ft_mc_bridge_filtered() && !ft_mc_brnf_hooked());
    registered(NF_BR_FORWARD, 0);
    assert(!ft_mc_bridge_filtered());
    registered(NF_BR_POST_ROUTING, 1, &br_netfilter);
    assert(!ft_mc_bridge_filtered() && ft_mc_brnf_hooked());
    registered(NF_BR_POST_ROUTING, 2, &br_netfilter, &ebtables);
    assert(ft_mc_bridge_filtered() && ft_mc_brnf_hooked());
    registered(NF_BR_POST_ROUTING, 0);
    assert(!ft_mc_brnf_hooked());

    /* The host's own traffic is none of a forwarded frame's business. */
    registered(NF_BR_LOCAL_IN, 1, &nft_chain);
    registered(NF_BR_LOCAL_OUT, 1, &ebtables);
    assert(!ft_mc_bridge_filtered());

    /* It is a routed copy's, though: one routed into a bridge leaves by the
     * bridge's LOCAL_OUT and POST_ROUTING, which the routed learner asks
     * about. */
    assert(ft_bridge_hooked(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING)));
    registered(NF_BR_LOCAL_OUT, 0);
    assert(!ft_bridge_hooked(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING)));
    registered(NF_BR_POST_ROUTING, 1, &br_netfilter);
    assert(ft_bridge_hooked(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING)));
    /* Which br_netfilter's are not, for a routed copy: it has no physoutdev,
     * and br_nf_post_routing() passes it untouched. Anything else is. */
    assert(!ft_bridge_hooked_routed(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING)));
    registered(NF_BR_LOCAL_OUT, 1, &ebtables);
    assert(ft_bridge_hooked_routed(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING)));
    registered(NF_BR_LOCAL_OUT, 1, &nft_chain);
    assert(ft_bridge_hooked_routed(BIT(NF_BR_LOCAL_OUT) | BIT(NF_BR_POST_ROUTING)));
    registered(NF_BR_LOCAL_OUT, 0);

    /* Each kind told apart, the learners' own hooks none. */
    registered(NF_BR_FORWARD, 3, &ft_mc_hook_ops, &ft_l2_hook_ops, &br_netfilter);
    assert(ft_bridge_hook_kinds(BIT(NF_BR_FORWARD)) == FT_BRIDGE_HOOK_BRNF);
    registered(NF_BR_FORWARD, 2, &nft_chain, &br_netfilter);
    assert(ft_bridge_hook_kinds(BIT(NF_BR_FORWARD)) ==
           (FT_BRIDGE_HOOK_NFT | FT_BRIDGE_HOOK_BRNF));
    registered(NF_BR_FORWARD, 1, &ebtables);
    assert(ft_bridge_hook_kinds(BIT(NF_BR_FORWARD)) == FT_BRIDGE_HOOK_OTHER);

    for (unsigned int i = 0; i < ARRAY_SIZE(init_net.nf.hooks_bridge); i++)
        registered(i, 0);

    netdev_hooks();
    return 0;
}
