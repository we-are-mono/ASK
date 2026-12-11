/* Host harness for nf_tables' answer about a local stream (nft_local_probe.py):
 * nft_port_dependent() from the kernel tree, asked about the outer packets
 * the flowtable adapter judges (ask_flowtable_outer.c) -- a WireGuard
 * tunnel's IPv4/UDP and a 6o4 tunnel's IPv4-carrying-IPv6 -- over tables,
 * base chains and rule blobs laid out as nf_tables lays them out. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_conntrack_tuple_common.h>
/* The kernel tree's uapi nf_tables.h. */
#include "nft_local_probe_uapi.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define __force
#define __rcu
#define noinline		__attribute__((noinline))
#define IFNAMSIZ		16
#define BIT(n)			(1UL << (n))
#define ARRAY_SIZE(a)		(sizeof(a) / sizeof((a)[0]))
#define BUILD_BUG_ON(c)		_Static_assert(!(c), #c)
#define min_t(t, a, b)		((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define DIV_ROUND_UP(n, d)	(((n) + (d) - 1) / (d))
#define BITS_PER_TYPE(t)	(sizeof(t) * 8)
#define round_up(x, y)		((((x) - 1) | ((__typeof__(x))(y) - 1)) + 1)
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define container_of(p, t, m)	((t *)((char *)(p) - offsetof(t, m)))
#define htons(x)		((u16)__builtin_bswap16(x))
#define htonl(x)		((u32)__builtin_bswap32(x))
#define EXPORT_SYMBOL_GPL(sym)	extern int nft_local_probe_exported
#define KMALLOC_MAX_CACHE_SIZE	8192
#define GFP_NOWAIT		0
#define __GFP_NOWARN		0
#define NFT_JUMP_STACK_SIZE	16

static void *kzalloc(size_t size, int flags) { return calloc(1, size); }
static void kfree(void *p) { free(p); }

static void *memchr_inv(const void *p, int c, size_t n)
{
	const u8 *b = p;
	size_t i;

	for (i = 0; i < n; i++)
		if (b[i] != (u8)c)
			return (void *)&b[i];
	return NULL;
}

static long strscpy_pad(char *dst, const char *src, size_t n)
{
	size_t len = strnlen(src, n - 1);

	memcpy(dst, src, len);
	memset(dst + len, 0, n - len);
	return (long)len;
}

/* Signatures only have to tell effects apart within one probe. */
typedef struct { u64 key[2]; } siphash_key_t;
static u64 siphash(const void *data, size_t len, const siphash_key_t *key)
{
	const u8 *b = data;
	u64 h = 0xcbf29ce484222325ULL;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ b[i]) * 0x100000001b3ULL;
	return h;
}

static bool ipv4_is_multicast(u32 addr) { return (addr & htonl(0xf0000000)) == htonl(0xe0000000); }
static bool ipv6_addr_is_multicast(const struct in6_addr *a) { return a->s6_addr[0] == 0xff; }

/* RCU, which the walk asserts its caller holds. */
static int rcu_depth;
static bool rcu_read_lock_held(void) { return rcu_depth > 0; }
#define RCU_LOCKDEP_WARN(c, s)	assert(!(c))
#define rcu_dereference(p)	(assert(rcu_depth), (p))

struct list_head { struct list_head *next, *prev; };
static void list_init(struct list_head *h) { h->next = h->prev = h; }
static void list_add_tail(struct list_head *n, struct list_head *h)
{
	n->prev = h->prev;
	n->next = h;
	h->prev->next = n;
	h->prev = n;
}
#define list_for_each_entry_rcu(pos, head, member)					\
	for (pos = container_of((head)->next, __typeof__(*pos), member);		\
	     &pos->member != (head);							\
	     pos = container_of(pos->member.next, __typeof__(*pos), member))

struct rtnl_link_ops { const char *kind; };
struct net_device {
	int ifindex;
	char name[IFNAMSIZ];
	unsigned short type;
	u32 group;
	const struct rtnl_link_ops *rtnl_link_ops;
};

/* The expression ops, as far as the walk reads them. */
struct nft_regs;
struct nft_pktinfo;
struct nft_expr;
struct nft_expr_type { const char *name; };
struct nft_expr_ops {
	void (*eval)(const struct nft_expr *expr, struct nft_regs *regs,
		     const struct nft_pktinfo *pkt);
	unsigned int size;
	const struct nft_expr_type *type;
};
struct nft_chain;
struct net;

/* struct nft_verdict, nft_data, nft_expr, the register stores, the rule
 * blob and the expressions' private data from the kernel's headers; the
 * probe's API from nf_port_probe.h; the walk's own declarations. */
#include "nft_local_probe_types.inc"

/* ---- tables, chains, hooks, as far as the walk reads them ------------------ */

struct nf_hook_ops { unsigned int hooknum; int priority; };
struct nft_chain_type { enum nft_chain_types type; };
struct nft_hook { struct list_head list; };
struct nft_chain {
	struct nft_rule_blob __rcu *blob_gen_0;
	struct nft_rule_blob __rcu *blob_gen_1;
	struct list_head list;
	u8 genmask;
	u8 flags;
};
struct nft_base_chain {
	struct nf_hook_ops ops;
	struct list_head hook_list;
	const struct nft_chain_type *type;
	u8 policy;
	struct nft_chain chain;
};
struct nft_table {
	struct list_head list;
	struct list_head chains;
	int family;
	u32 flags;
	u8 genmask;
};
struct nftables_pernet { struct list_head tables; };
static struct net {
	struct { unsigned int base_seq; u8 gencursor; } nft;
	struct nftables_pernet nft_pernet;
} init_net;

#define nft_active_genmask(obj, mask)	!((obj)->genmask & (mask))
static const struct nftables_pernet *nft_pernet(const struct net *net) { return &net->nft_pernet; }
static bool commit_running;
static bool nft_commit_in_progress(const struct net *net) { return commit_running; }
static bool nft_is_base_chain(const struct nft_chain *chain) { return chain->flags & NFT_CHAIN_BASE; }
static struct nft_base_chain *nft_base_chain(const struct nft_chain *chain)
{
	return container_of(chain, struct nft_base_chain, chain);
}

/* ---- the expressions -------------------------------------------------------- */

#define NFT_EXPR_SIZE(size)	(sizeof(struct nft_expr) + (((size) + 7) & ~(size_t)7))

static void nft_payload_eval(const struct nft_expr *e, struct nft_regs *r, const struct nft_pktinfo *p) { }
static void nft_payload_set_eval(const struct nft_expr *e, struct nft_regs *r, const struct nft_pktinfo *p) { }
static void nft_meta_get_eval(const struct nft_expr *e, struct nft_regs *r, const struct nft_pktinfo *p) { }
static void nft_meta_set_eval(const struct nft_expr *e, struct nft_regs *r, const struct nft_pktinfo *p) { }

/* Built into nf_tables, told apart by their type. */
static const struct nft_expr_type nft_payload_type = { "payload" }, nft_cmp_type = { "cmp" },
	nft_imm_type = { "immediate" }, nft_bitwise_type = { "bitwise" },
	nft_byteorder_type = { "byteorder" }, nft_range_type = { "range" },
	nft_lookup_type = { "lookup" }, nft_meta_type = { "meta" },
	nft_objref_type = { "objref" }, nft_counter_type = { "counter" },
	nft_last_type = { "last" }, nft_dynset_type = { "dynset" }, nft_rt_type = { "rt" },
	nft_exthdr_type = { "exthdr" }, nft_inner_type = { "inner" };
/* In modules of their own, told apart by their name. */
static const struct nft_expr_type ct_type = { "ct" }, limit_type = { "limit" },
	quota_type = { "quota" }, log_type = { "log" }, reject_type = { "reject" },
	nat_type = { "nat" }, masq_type = { "masq" }, connlimit_type = { "connlimit" };

static const struct nft_expr_ops nft_cmp_fast_ops = {
	NULL, NFT_EXPR_SIZE(sizeof(struct nft_cmp_fast_expr)), &nft_cmp_type };
static const struct nft_expr_ops nft_cmp16_fast_ops = {
	NULL, NFT_EXPR_SIZE(sizeof(struct nft_cmp16_fast_expr)), &nft_cmp_type };
static const struct nft_expr_ops nft_bitwise_fast_ops = {
	NULL, NFT_EXPR_SIZE(sizeof(struct nft_bitwise_fast_expr)), &nft_bitwise_type };
static const struct nft_expr_ops payload_ops = {
	nft_payload_eval, NFT_EXPR_SIZE(sizeof(struct nft_payload)), &nft_payload_type };
static const struct nft_expr_ops payload_set_ops = {
	nft_payload_set_eval, NFT_EXPR_SIZE(sizeof(struct nft_payload) + 8), &nft_payload_type };
static const struct nft_expr_ops cmp_ops = {
	NULL, NFT_EXPR_SIZE(sizeof(struct nft_cmp_expr)), &nft_cmp_type };
static const struct nft_expr_ops imm_ops = {
	NULL, NFT_EXPR_SIZE(sizeof(struct nft_immediate_expr)), &nft_imm_type };
static const struct nft_expr_ops meta_get_ops = {
	nft_meta_get_eval, NFT_EXPR_SIZE(sizeof(struct nft_meta)), &nft_meta_type };
static const struct nft_expr_ops meta_set_ops = {
	nft_meta_set_eval, NFT_EXPR_SIZE(sizeof(struct nft_meta)), &nft_meta_type };
static const struct nft_expr_ops ct_ops = { NULL, NFT_EXPR_SIZE(sizeof(struct nft_ct)), &ct_type };
static const struct nft_expr_ops counter_ops = { NULL, NFT_EXPR_SIZE(16), &nft_counter_type };
static const struct nft_expr_ops lookup_ops = { NULL, NFT_EXPR_SIZE(16), &nft_lookup_type };
static const struct nft_expr_ops limit_ops = { NULL, NFT_EXPR_SIZE(24), &limit_type };
static const struct nft_expr_ops quota_ops = { NULL, NFT_EXPR_SIZE(16), &quota_type };
static const struct nft_expr_ops log_ops = { NULL, NFT_EXPR_SIZE(16), &log_type };
static const struct nft_expr_ops reject_ops = { NULL, NFT_EXPR_SIZE(8), &reject_type };
static const struct nft_expr_ops nat_ops = { NULL, NFT_EXPR_SIZE(16), &nat_type };
static const struct nft_expr_ops masq_ops = { NULL, NFT_EXPR_SIZE(16), &masq_type };
static const struct nft_expr_ops connlimit_ops = { NULL, NFT_EXPR_SIZE(16), &connlimit_type };

/* What the harness stands in for: never reached by a local stream but
 * through an expression the walk then cannot model. */
struct nft_probe_ctx;
static unsigned int stubbed;
static enum nft_probe_res nft_probe_range(struct nft_probe_ctx *ctx, const struct nft_expr *expr);
static enum nft_probe_res nft_probe_byteorder(struct nft_probe_ctx *ctx, const struct nft_expr *expr);
static enum nft_probe_res nft_probe_lookup(struct nft_probe_ctx *ctx, const struct nft_expr *expr,
					   struct nft_verdict *v);
static enum nft_probe_res nft_probe_objref(struct nft_probe_ctx *ctx, const struct nft_expr *expr,
					   struct nft_probe_state *st);
static enum nft_probe_res nft_probe_nat(struct nft_probe_ctx *ctx, const struct nft_expr *expr,
					const char *name, struct nft_probe_state *st);
static bool nft_probe_on_dev(const struct nft_base_chain *basechain, const struct net_device *dev);
static void nft_probe_stream(struct nft_probe_ctx *ctx);

#include "nft_local_probe_production.inc"

static enum nft_probe_res nft_probe_range(struct nft_probe_ctx *ctx, const struct nft_expr *expr)
{
	stubbed++;
	return nft_probe_opaque(ctx);
}
static enum nft_probe_res nft_probe_byteorder(struct nft_probe_ctx *ctx, const struct nft_expr *expr)
{
	stubbed++;
	return nft_probe_opaque(ctx);
}
static enum nft_probe_res nft_probe_lookup(struct nft_probe_ctx *ctx, const struct nft_expr *expr,
					   struct nft_verdict *v)
{
	stubbed++;
	return nft_probe_opaque(ctx);
}
static enum nft_probe_res nft_probe_objref(struct nft_probe_ctx *ctx, const struct nft_expr *expr,
					   struct nft_probe_state *st)
{
	stubbed++;
	return nft_probe_opaque(ctx);
}
static enum nft_probe_res nft_probe_nat(struct nft_probe_ctx *ctx, const struct nft_expr *expr,
					const char *name, struct nft_probe_state *st)
{
	/* A NAT statement sits in a NAT chain, which a later packet skips. */
	assert(0);
	return nft_probe_opaque(ctx);
}
static bool nft_probe_on_dev(const struct nft_base_chain *basechain, const struct net_device *dev)
{
	/* Netdev ingress and egress are not a local stream's hooks. */
	assert(0);
	return false;
}
static void nft_probe_stream(struct nft_probe_ctx *ctx)
{
	assert(0);
}

/* ---- building rulesets -------------------------------------------------------- */

static _Alignas(8) unsigned char arena[1 << 16];
static size_t arena_used;
static struct nft_rule_dp *cur_rule;

static void *arena_take(size_t len)
{
	void *p;

	arena_used = (arena_used + 7) & ~(size_t)7;
	assert(arena_used + len <= sizeof(arena));
	p = &arena[arena_used];
	memset(p, 0, len);
	arena_used += len;
	return p;
}

static struct nft_rule_blob *blob(void)
{
	return arena_take(sizeof(struct nft_rule_blob));
}

static void rule(void)
{
	cur_rule = arena_take(sizeof(struct nft_rule_dp));
}

static void *expr(const struct nft_expr_ops *ops)
{
	struct nft_expr *e = arena_take(ops->size);

	assert(cur_rule);
	e->ops = ops;
	cur_rule->dlen += ops->size;
	return nft_expr_priv(e);
}

/* The rules taken since blob(), and the end marker. */
static struct nft_rule_blob *done(struct nft_rule_blob *b)
{
	struct nft_rule_dp *last = arena_take(sizeof(*last));

	last->is_last = 1;
	b->size = (unsigned long)((unsigned char *)last - b->data);
	cur_rule = NULL;
	return b;
}

/* Registers as nft_parse_register() stores them: 32-bit words, the verdict
 * register's four first. */
enum { R1 = 4, R2 = 8, R3 = 12 };

static void payload(enum nft_payload_bases base, unsigned int off, unsigned int len, u8 dreg)
{
	struct nft_payload *p = expr(&payload_ops);

	p->base = base;
	p->offset = off;
	p->len = len;
	p->dreg = dreg;
}

static void cmp(enum nft_cmp_ops op, u8 sreg, const void *data, unsigned int len)
{
	struct nft_cmp_expr *c = expr(&cmp_ops);

	c->op = op;
	c->sreg = sreg;
	c->len = len;
	memcpy(c->data.data, data, len);
}

static void cmp_fast(u8 sreg, u32 data, unsigned int len, bool inv)
{
	struct nft_cmp_fast_expr *c = expr(&nft_cmp_fast_ops);

	c->sreg = sreg;
	c->len = len * 8;
	c->mask = len == 4 ? ~0U : (1U << (len * 8)) - 1;
	c->data = data & c->mask;
	c->inv = inv;
}

/* What nft makes of a 32-bit flag test: the masked bits, compared with 0. */
static void bits(u8 reg, u32 mask)
{
	struct nft_bitwise_fast_expr *b = expr(&nft_bitwise_fast_ops);

	b->sreg = reg;
	b->dreg = reg;
	b->mask = mask;
	b->xor = 0;
	cmp_fast(reg, 0, 4, true);
}

static void meta_get(enum nft_meta_keys key, u8 dreg, unsigned int len)
{
	struct nft_meta *m = expr(&meta_get_ops);

	m->key = key;
	m->dreg = dreg;
	m->len = len;
}

static void meta_set(enum nft_meta_keys key, u8 sreg)
{
	struct nft_meta *m = expr(&meta_set_ops);

	m->key = key;
	m->sreg = sreg;
	m->len = 4;
}

static void imm(u8 dreg, u32 val)
{
	struct nft_immediate_expr *i = expr(&imm_ops);

	i->dreg = dreg;
	i->dlen = 4;
	i->data.data[0] = val;
}

static void verdict(int code, struct nft_chain *chain)
{
	struct nft_immediate_expr *i = expr(&imm_ops);

	i->dreg = NFT_REG_VERDICT;
	i->data.verdict.code = code;
	i->data.verdict.chain = chain;
}

static void ct_get(enum nft_ct_keys key, u8 dreg, unsigned int len)
{
	struct nft_ct *c = expr(&ct_ops);

	c->key = key;
	c->dreg = dreg;
	c->len = len;
}

static void ct_set(enum nft_ct_keys key, u8 sreg)
{
	struct nft_ct *c = expr(&ct_ops);

	c->key = key;
	c->sreg = sreg;
	c->len = 4;
	c->store = true;
}

/* ip daddr, udp dport, meta l4proto, oifname and iifname matches. */
static void ip_daddr(u32 addr)
{
	payload(NFT_PAYLOAD_NETWORK_HEADER, offsetof(struct iphdr, daddr), 4, R1);
	cmp(NFT_CMP_EQ, R1, &addr, 4);
}

static void th_dport(u16 port)
{
	payload(NFT_PAYLOAD_TRANSPORT_HEADER, offsetof(struct udphdr, dest), 2, R1);
	cmp(NFT_CMP_EQ, R1, &port, 2);
}

static void ip_saddr(u32 addr)
{
	payload(NFT_PAYLOAD_NETWORK_HEADER, offsetof(struct iphdr, saddr), 4, R1);
	cmp(NFT_CMP_EQ, R1, &addr, 4);
}

static void th_sport(u16 port)
{
	payload(NFT_PAYLOAD_TRANSPORT_HEADER, offsetof(struct udphdr, source), 2, R1);
	cmp(NFT_CMP_EQ, R1, &port, 2);
}

static void l4proto(u8 proto)
{
	meta_get(NFT_META_L4PROTO, R1, 1);
	cmp_fast(R1, proto, 1, false);
}

static void ifname(enum nft_meta_keys key, const char *name)
{
	char padded[IFNAMSIZ] = { 0 };

	strcpy(padded, name);
	meta_get(key, R1, IFNAMSIZ);
	cmp(NFT_CMP_EQ, R1, padded, IFNAMSIZ);
}

static struct nft_table tables_pool[8];
static struct nft_base_chain base_pool[16];
static struct nft_chain chain_pool[8];
static const struct nft_chain_type chain_types[] = {
	[NFT_CHAIN_T_DEFAULT] = { NFT_CHAIN_T_DEFAULT },
	[NFT_CHAIN_T_ROUTE] = { NFT_CHAIN_T_ROUTE },
	[NFT_CHAIN_T_NAT] = { NFT_CHAIN_T_NAT },
};
static unsigned int ntables, nbase, nchains;

static void reset(void)
{
	list_init(&init_net.nft_pernet.tables);
	ntables = nbase = nchains = 0;
	arena_used = 0;
	commit_running = false;
	init_net.nft.gencursor = 0;
}

static struct nft_table *table(int family)
{
	struct nft_table *t = &tables_pool[ntables++];

	assert(ntables <= ARRAY_SIZE(tables_pool));
	*t = (struct nft_table){ .family = family };
	list_init(&t->chains);
	list_add_tail(&t->list, &init_net.nft_pernet.tables);
	return t;
}

static struct nft_chain *base_chain(struct nft_table *t, unsigned int hooknum, int prio,
				    enum nft_chain_types type, u8 policy, struct nft_rule_blob *b)
{
	struct nft_base_chain *c = &base_pool[nbase++];

	assert(nbase <= ARRAY_SIZE(base_pool));
	*c = (struct nft_base_chain){
		.ops = { hooknum, prio }, .type = &chain_types[type], .policy = policy,
		.chain = { .blob_gen_0 = b, .blob_gen_1 = b, .flags = NFT_CHAIN_BASE },
	};
	list_init(&c->hook_list);
	list_add_tail(&c->chain.list, &t->chains);
	return &c->chain;
}

static struct nft_chain *user_chain(struct nft_table *t, struct nft_rule_blob *b)
{
	struct nft_chain *c = &chain_pool[nchains++];

	assert(nchains <= ARRAY_SIZE(chain_pool));
	*c = (struct nft_chain){ .blob_gen_0 = b, .blob_gen_1 = b };
	list_add_tail(&c->list, &t->chains);
	return c;
}

/* A chain of `rules` built by the caller between blob() and here, at a hook. */
static struct nft_chain *filter(int family, unsigned int hooknum, struct nft_rule_blob *b)
{
	return base_chain(table(family), hooknum, NF_IP_PRI_FILTER, NFT_CHAIN_T_DEFAULT,
			  NF_ACCEPT, done(b));
}

/* ---- the stream ------------------------------------------------------------------ */

static const struct rtnl_link_ops wireguard_kind = { "wireguard" }, sit_kind = { "sit" };
static const struct net_device wg0 = { 7, "wg0", ARPHRD_NONE, 0, &wireguard_kind },
	sit0 = { 9, "sit0", ARPHRD_SIT, 0, &sit_kind }, wan = { 2, "eth4", ARPHRD_ETHER, 0, NULL };
static const struct net_device *const outs[] = { &wan };

#define LOCAL	0x0100a8c0u	/* 192.168.0.1, as it sits in the header */
#define PEER	0x09006433u	/* 51.100.0.9 */
#define WG_PORT	0xca6f		/* 51818 */
#define PEER_PORT 0x6cca	/* 51820 */

static struct nft_probe_conntrack entry;
static struct nft_port_probe stream;

/* A WireGuard tunnel's outer packets, later ones of an entry the peer has
 * answered, sent from wg0 out of the WAN port with mark 0x42. */
static void wireguard(void)
{
	entry = (struct nft_probe_conntrack){
		.state = NF_CT_STATE_BIT(IP_CT_ESTABLISHED),
		.status = IPS_SEEN_REPLY | IPS_ASSURED | IPS_CONFIRMED,
		.mark = 0, .dir = IP_CT_DIR_ORIGINAL,
	};
	stream = (struct nft_port_probe){
		.family = NFPROTO_IPV4, .in = &wg0, .out = outs, .nout = 1,
		.local = true, .l4proto = IPPROTO_UDP,
		.sport = WG_PORT, .dport = PEER_PORT, .mark = 0x42, .ct = &entry,
	};
	stream.saddr.ip = LOCAL;
	stream.daddr.ip = PEER;
}

/* A 6o4 tunnel's: IPv4 carrying IPv6, from sit0, no ports, no mark. */
static void sit(void)
{
	wireguard();
	stream.in = &sit0;
	stream.l4proto = IPPROTO_IPV6;
	stream.sport = stream.dport = 0;
	stream.mark = 0;
}

/* The WireGuard peer's outer packets, as cdx steers them: arriving on the WAN
 * port for wg0's listen port, unmarked, later ones of the entry the router
 * opened -- the reply direction, established. */
static void peer(void)
{
	wireguard();
	entry.state = NF_CT_STATE_BIT(IP_CT_ESTABLISHED_REPLY);
	entry.dir = IP_CT_DIR_REPLY;
	stream.in = &wan;
	stream.out = NULL;
	stream.nout = 0;
	stream.input = true;
	stream.saddr.ip = PEER;
	stream.daddr.ip = LOCAL;
	stream.sport = PEER_PORT;
	stream.dport = WG_PORT;
	stream.mark = 0;
}

/* A 6o4 tunnel's outer packets from its remote, as the strip takes them. */
static void sit_in(void)
{
	peer();
	stream.l4proto = IPPROTO_IPV6;
	stream.sport = stream.dport = 0;
}

static int judge(void)
{
	int rc;

	stubbed = 0;
	rcu_depth++;
	rc = nft_port_dependent(&init_net, &stream);
	rcu_depth--;
	return rc;
}

/* ---- cases ------------------------------------------------------------------------ */

static void hooks_walked(void)
{
	struct nft_rule_blob *b;

	/* No table at all, and an output chain of counters: nothing that acts
	 * on the packets, which go uncounted there once offloaded. */
	reset();
	wireguard();
	assert(judge() == 0);
	b = blob();
	rule(); expr(&counter_ops);
	rule(); ip_daddr(PEER); expr(&counter_ops);
	filter(NFPROTO_INET, NF_INET_LOCAL_OUT, b);
	assert(judge() == 0);
	/* A log rule or nftrace reports every packet it sees, and the offload
	 * would send them unreported: either could act (A551). */
	reset();
	b = blob();
	rule(); ip_daddr(PEER); expr(&counter_ops); expr(&log_ops);
	filter(NFPROTO_INET, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); imm(R1, 1); meta_set(NFT_META_NFTRACE, R1);
	filter(NFPROTO_INET, NF_INET_POST_ROUTING, b);
	assert(judge() == 1);
	/* Only on the stream's path: a log rule for another address is not. */
	reset();
	b = blob();
	rule(); ip_daddr(PEER + 1); expr(&log_ops);
	filter(NFPROTO_INET, NF_INET_LOCAL_OUT, b);
	assert(judge() == 0);

	/* A drop for the peer's address and port at output: the very rule
	 * A472 found sealed frames skipping. */
	reset();
	b = blob();
	rule(); ip_daddr(PEER); l4proto(IPPROTO_UDP); th_dport(PEER_PORT); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	/* Its ports are known: a rule for another port, or another address,
	 * is not this stream's. */
	reset();
	b = blob();
	rule(); ip_daddr(PEER); th_dport(PEER_PORT + 1); verdict(NF_DROP, NULL);
	rule(); ip_daddr(PEER + 1); verdict(NF_DROP, NULL);
	rule(); l4proto(IPPROTO_TCP); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 0);
	/* And at postrouting, by the port it leaves through and the device it
	 * is sent from. */
	reset();
	b = blob();
	rule(); ifname(NFT_META_OIFNAME, "eth4"); th_dport(PEER_PORT); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_POST_ROUTING, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); ifname(NFT_META_OIFNAME, "eth5"); verdict(NF_DROP, NULL);
	rule(); ifname(NFT_META_IIFNAME, "wg1"); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_POST_ROUTING, b);
	assert(judge() == 0);
	reset();
	b = blob();
	rule(); ifname(NFT_META_IIFNAME, "wg0"); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_POST_ROUTING, b);
	assert(judge() == 1);
	/* A policy of drop with nothing accepting first. */
	reset();
	base_chain(table(NFPROTO_IPV4), NF_INET_LOCAL_OUT, 0, NFT_CHAIN_T_DEFAULT, NF_DROP,
		   done(blob()));
	assert(judge() == 1);

	/* Only output and postrouting: prerouting, input and forward are not
	 * on a local packet's way, netdev egress is the seal's own concern,
	 * and an IPv6 table not this family's. */
	reset();
	b = blob();
	rule(); verdict(NF_DROP, NULL);
	b = done(b);
	base_chain(table(NFPROTO_INET), NF_INET_PRE_ROUTING, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_INET), NF_INET_LOCAL_IN, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_INET), NF_INET_FORWARD, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_NETDEV), NF_NETDEV_EGRESS, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_IPV6), NF_INET_LOCAL_OUT, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	assert(judge() == 0);
	/* A dormant table hooks nothing. */
	reset();
	b = blob();
	rule(); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	tables_pool[0].flags = NFT_TABLE_F_DORMANT;
	assert(judge() == 0);
}

static void chain_types_walked(void)
{
	struct nft_rule_blob *b;

	/* A route chain at output is walked like a filter one: its mark
	 * reroutes the packets. */
	reset();
	wireguard();
	b = blob();
	rule(); imm(R1, 0x7); meta_set(NFT_META_MARK, R1);
	base_chain(table(NFPROTO_IPV4), NF_INET_LOCAL_OUT, NF_IP_PRI_MANGLE, NFT_CHAIN_T_ROUTE,
		   NF_ACCEPT, done(b));
	assert(judge() == 1);
	/* NAT chains, at output and at postrouting, see a connection's first
	 * packet only; these are later ones of an entry the caller found
	 * untranslated. A masquerade there, a DNAT, even a drop: skipped. */
	reset();
	b = blob();
	rule(); expr(&masq_ops);
	base_chain(table(NFPROTO_INET), NF_INET_POST_ROUTING, NF_IP_PRI_NAT_SRC, NFT_CHAIN_T_NAT,
		   NF_ACCEPT, done(b));
	b = blob();
	rule(); expr(&nat_ops);
	rule(); verdict(NF_DROP, NULL);
	base_chain(table(NFPROTO_IPV4), NF_INET_LOCAL_OUT, NF_IP_PRI_NAT_DST, NFT_CHAIN_T_NAT,
		   NF_DROP, done(b));
	assert(judge() == 0);
}

static void effects(void)
{
	struct nft_rule_blob *b;

	/* A mark set on the packets, the value they carry included, and a
	 * conntrack mark written: each would leave them unlike what the
	 * offload sends. */
	reset();
	wireguard();
	b = blob();
	rule(); imm(R1, 0x42); meta_set(NFT_META_MARK, R1);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); imm(R1, 0x5); ct_set(NFT_CT_MARK, R1);
	filter(NFPROTO_INET, NF_INET_POST_ROUTING, b);
	assert(judge() == 1);
	/* Not by a rule the packets do not match. */
	reset();
	b = blob();
	rule(); th_dport(PEER_PORT + 1); imm(R1, 0x42); meta_set(NFT_META_MARK, R1);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 0);
	/* The packet mark as sent is what rules read. */
	reset();
	b = blob();
	rule(); meta_get(NFT_META_MARK, R1, 4); cmp_fast(R1, 0x42, 4, false); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	stream.mark = 0x43;
	assert(judge() == 0);

	/* A limit or a quota over a drop drops once its budget is spent, and
	 * the packets past it fare otherwise: either way not untouched. So
	 * does a connection limit, and a reject. */
	reset();
	wireguard();
	b = blob();
	rule(); ip_daddr(PEER); expr(&limit_ops); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); expr(&quota_ops); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_POST_ROUTING, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); expr(&connlimit_ops); verdict(NF_ACCEPT, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); ip_daddr(PEER); expr(&reject_ops);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	/* A limit that only accepts early lets every packet on either way. */
	reset();
	b = blob();
	rule(); expr(&limit_ops); verdict(NF_ACCEPT, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 0);
	/* A lookup in a set: not modelled here, so the walk refuses. */
	reset();
	b = blob();
	rule(); ip_daddr(PEER); expr(&lookup_ops); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1 && stubbed == 1);
	/* Mangling the packets the walk does not follow. */
	reset();
	b = blob();
	rule(); expr(&payload_set_ops);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
}

static void conntrack(void)
{
	struct nft_rule_blob *b;
	struct nft_chain *drop;

	/* The usual output policy: `ct state established,related accept`,
	 * the rest dropped. Later packets of an answered entry pass; of one
	 * the peer opened, as replies, too; of one never answered they are
	 * new, and dropped. */
	reset();
	wireguard();
	b = blob();
	rule(); ct_get(NFT_CT_STATE, R1, 4);
	bits(R1, NF_CT_STATE_BIT(IP_CT_ESTABLISHED) | NF_CT_STATE_BIT(IP_CT_RELATED));
	verdict(NF_ACCEPT, NULL);
	base_chain(table(NFPROTO_INET), NF_INET_LOCAL_OUT, NF_IP_PRI_FILTER, NFT_CHAIN_T_DEFAULT,
		   NF_DROP, done(b));
	assert(judge() == 0);
	entry.state = NF_CT_STATE_BIT(IP_CT_ESTABLISHED_REPLY);
	entry.dir = IP_CT_DIR_REPLY;
	assert(judge() == 0);
	entry.dir = IP_CT_DIR_ORIGINAL;
	entry.state = NF_CT_STATE_BIT(IP_CT_NEW);
	assert(judge() == 1);
	entry.state = NF_CT_STATE_BIT(IP_CT_ESTABLISHED);
	/* `ct status assured` reads the entry's status, every bit. */
	reset();
	b = blob();
	rule(); ct_get(NFT_CT_STATUS, R1, 4); bits(R1, IPS_ASSURED); verdict(NF_ACCEPT, NULL);
	base_chain(table(NFPROTO_INET), NF_INET_LOCAL_OUT, NF_IP_PRI_FILTER, NFT_CHAIN_T_DEFAULT,
		   NF_DROP, done(b));
	assert(judge() == 0);
	entry.status &= ~IPS_ASSURED;
	assert(judge() == 1);
	entry.status |= IPS_ASSURED;
	/* The entry's mark and direction are the caller's, every bit. */
	reset();
	b = blob();
	rule(); ct_get(NFT_CT_MARK, R1, 4); cmp_fast(R1, 0x9, 4, false); verdict(NF_DROP, NULL);
	rule(); ct_get(NFT_CT_DIRECTION, R1, 1); cmp_fast(R1, IP_CT_DIR_REPLY, 1, false);
	verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 0);
	entry.mark = 0x9;
	assert(judge() == 1);
	entry.mark = 0;
	entry.dir = IP_CT_DIR_REPLY;
	assert(judge() == 1);
	entry.dir = IP_CT_DIR_ORIGINAL;
	/* A raw chain at output runs before conntrack has the packet: the
	 * state reads as unknown there, and a drop on it may hit. */
	reset();
	b = blob();
	rule(); ct_get(NFT_CT_STATE, R1, 4); cmp_fast(R1, NF_CT_STATE_BIT(IP_CT_NEW), 4, false);
	verdict(NF_DROP, NULL);
	base_chain(table(NFPROTO_IPV4), NF_INET_LOCAL_OUT, NF_IP_PRI_RAW, NFT_CHAIN_T_DEFAULT,
		   NF_ACCEPT, done(b));
	assert(judge() == 1);

	/* A jump to a chain that drops the peer's port, and one that only
	 * counts. */
	reset();
	{
		struct nft_table *t = table(NFPROTO_INET);
		struct nft_rule_blob *u = blob();

		rule(); th_dport(PEER_PORT); verdict(NF_DROP, NULL);
		drop = user_chain(t, done(u));
		b = blob();
		rule(); ip_daddr(PEER); verdict(NFT_JUMP, drop);
		base_chain(t, NF_INET_LOCAL_OUT, 0, NFT_CHAIN_T_DEFAULT, NF_ACCEPT, done(b));
	}
	assert(judge() == 1);
	reset();
	{
		struct nft_table *t = table(NFPROTO_INET);
		struct nft_rule_blob *u = blob();

		rule(); expr(&counter_ops);
		drop = user_chain(t, done(u));
		b = blob();
		rule(); verdict(NFT_JUMP, drop);
		base_chain(t, NF_INET_LOCAL_OUT, 0, NFT_CHAIN_T_DEFAULT, NF_ACCEPT, done(b));
	}
	assert(judge() == 0);
}

static void tunnels(void)
{
	struct nft_rule_blob *b;

	/* A 6o4 tunnel's packets: protocol 41, from sit0. A rule for UDP is not
	 * theirs; one for their protocol, or for the remote, is; a load of
	 * what follows the IPv4 header is the carried IPv6 header, which the
	 * walk does not know, so a match on it could go either way. */
	reset();
	sit();
	b = blob();
	rule(); l4proto(IPPROTO_UDP); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 0);
	reset();
	b = blob();
	rule(); l4proto(IPPROTO_IPV6); ip_daddr(PEER); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_POST_ROUTING, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); th_dport(PEER_PORT); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_OUT, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); ifname(NFT_META_IIFNAME, "sit0"); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_POST_ROUTING, b);
	assert(judge() == 1);
}

/* Input streams: the outer packets a WireGuard steer and a tunnel's strip take
 * in past prerouting and input (A498). */
static void input_streams(void)
{
	struct nft_rule_blob *b;

	/* No table, and counters only: through untouched. */
	reset();
	peer();
	assert(judge() == 0);
	b = blob();
	rule(); expr(&counter_ops);
	rule(); ip_saddr(PEER); expr(&counter_ops);
	filter(NFPROTO_INET, NF_INET_PRE_ROUTING, b);
	assert(judge() == 0);
	/* A log rule or nftrace could act, as at output. */
	reset();
	b = blob();
	rule(); ip_saddr(PEER); expr(&counter_ops); expr(&log_ops);
	filter(NFPROTO_INET, NF_INET_PRE_ROUTING, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); imm(R1, 1); meta_set(NFT_META_NFTRACE, R1);
	filter(NFPROTO_INET, NF_INET_LOCAL_IN, b);
	assert(judge() == 1);

	/* A drop at input for the peer's address and port: what the rig adds,
	 * and what the steer took the peer's packets past. At prerouting too. */
	reset();
	b = blob();
	rule(); ip_saddr(PEER); l4proto(IPPROTO_UDP); th_sport(PEER_PORT); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_LOCAL_IN, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); ip_saddr(PEER); th_sport(PEER_PORT); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_PRE_ROUTING, b);
	assert(judge() == 1);
	/* The listen port is the destination, known as well. */
	reset();
	b = blob();
	rule(); th_dport(WG_PORT); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_IN, b);
	assert(judge() == 1);
	/* Another peer, port or protocol is not this stream's. */
	reset();
	b = blob();
	rule(); ip_saddr(PEER + 1); verdict(NF_DROP, NULL);
	rule(); th_sport(PEER_PORT + 1); verdict(NF_DROP, NULL);
	rule(); th_dport(WG_PORT + 1); verdict(NF_DROP, NULL);
	rule(); l4proto(IPPROTO_TCP); verdict(NF_DROP, NULL);
	rule(); ip_daddr(PEER); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_LOCAL_IN, b);
	assert(judge() == 0);

	/* The port it arrives on is the input at both hooks, and input has no
	 * output device. */
	reset();
	b = blob();
	rule(); ifname(NFT_META_IIFNAME, "eth4"); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_PRE_ROUTING, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); ifname(NFT_META_IIFNAME, "eth3"); verdict(NF_DROP, NULL);
	rule(); ifname(NFT_META_OIFNAME, "eth4"); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_LOCAL_IN, b);
	assert(judge() == 0);

	/* Only prerouting and input: output, forward and postrouting are not on
	 * a received packet's way, netdev ingress is the steer's own concern,
	 * and an IPv6 table is not this family's. */
	reset();
	b = blob();
	rule(); verdict(NF_DROP, NULL);
	b = done(b);
	base_chain(table(NFPROTO_INET), NF_INET_LOCAL_OUT, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_INET), NF_INET_FORWARD, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_INET), NF_INET_POST_ROUTING, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_NETDEV), NF_NETDEV_INGRESS, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_IPV6), NF_INET_LOCAL_IN, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	assert(judge() == 0);
	/* And an output stream does not walk prerouting or input. */
	reset();
	wireguard();
	b = blob();
	rule(); verdict(NF_DROP, NULL);
	b = done(b);
	base_chain(table(NFPROTO_INET), NF_INET_LOCAL_IN, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	base_chain(table(NFPROTO_INET), NF_INET_PRE_ROUTING, 0, NFT_CHAIN_T_DEFAULT, NF_DROP, b);
	assert(judge() == 0);
	peer();

	/* A firewall that drops what it did not open: `ct state
	 * established,related accept` under a policy of drop. The peer's
	 * packets are replies to the router's, established: through. Of an
	 * entry the peer opened and the router answered, established too. Of
	 * one the router never answered they are new, and dropped. */
	reset();
	peer();
	b = blob();
	rule(); ifname(NFT_META_IIFNAME, "lo"); verdict(NF_ACCEPT, NULL);
	rule(); ct_get(NFT_CT_STATE, R1, 4);
	bits(R1, NF_CT_STATE_BIT(IP_CT_ESTABLISHED) | NF_CT_STATE_BIT(IP_CT_RELATED));
	verdict(NF_ACCEPT, NULL);
	base_chain(table(NFPROTO_INET), NF_INET_LOCAL_IN, NF_IP_PRI_FILTER, NFT_CHAIN_T_DEFAULT,
		   NF_DROP, done(b));
	assert(judge() == 0);
	entry.dir = IP_CT_DIR_ORIGINAL;
	entry.state = NF_CT_STATE_BIT(IP_CT_ESTABLISHED);
	assert(judge() == 0);
	entry.state = NF_CT_STATE_BIT(IP_CT_NEW);
	entry.status = IPS_CONFIRMED;
	assert(judge() == 1);
	peer();
	/* `ct direction reply` reads the packets' own direction. */
	reset();
	b = blob();
	rule(); ct_get(NFT_CT_DIRECTION, R1, 1); cmp_fast(R1, IP_CT_DIR_REPLY, 1, false);
	verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_IN, b);
	assert(judge() == 1);
	entry.dir = IP_CT_DIR_ORIGINAL;
	assert(judge() == 0);
	peer();
	/* A raw chain at prerouting runs before conntrack has the packet: the
	 * state reads as unknown there, and a drop on it may hit. */
	reset();
	b = blob();
	rule(); ct_get(NFT_CT_STATE, R1, 4); cmp_fast(R1, NF_CT_STATE_BIT(IP_CT_NEW), 4, false);
	verdict(NF_DROP, NULL);
	base_chain(table(NFPROTO_IPV4), NF_INET_PRE_ROUTING, NF_IP_PRI_RAW, NFT_CHAIN_T_DEFAULT,
		   NF_ACCEPT, done(b));
	assert(judge() == 1);

	/* NAT chains, at prerouting and at input, see a connection's first
	 * packet only: skipped, a drop in them included. */
	reset();
	b = blob();
	rule(); expr(&nat_ops);
	rule(); verdict(NF_DROP, NULL);
	base_chain(table(NFPROTO_INET), NF_INET_PRE_ROUTING, NF_IP_PRI_NAT_DST, NFT_CHAIN_T_NAT,
		   NF_DROP, done(b));
	b = blob();
	rule(); expr(&masq_ops);
	base_chain(table(NFPROTO_IPV4), NF_INET_LOCAL_IN, NF_IP_PRI_NAT_SRC, NFT_CHAIN_T_NAT,
		   NF_ACCEPT, done(b));
	assert(judge() == 0);

	/* Effects: a mark set on the packets at prerouting, a conntrack mark
	 * written at input, a limit over a drop; not a mark the packets do not
	 * carry. */
	reset();
	b = blob();
	rule(); imm(R1, 0x7); meta_set(NFT_META_MARK, R1);
	base_chain(table(NFPROTO_IPV4), NF_INET_PRE_ROUTING, NF_IP_PRI_MANGLE, NFT_CHAIN_T_DEFAULT,
		   NF_ACCEPT, done(b));
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); imm(R1, 0x5); ct_set(NFT_CT_MARK, R1);
	filter(NFPROTO_INET, NF_INET_LOCAL_IN, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); ip_saddr(PEER); expr(&limit_ops); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_LOCAL_IN, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); meta_get(NFT_META_MARK, R1, 4); cmp_fast(R1, 0x42, 4, false); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_PRE_ROUTING, b);
	assert(judge() == 0);
	/* A dormant table hooks nothing. */
	reset();
	b = blob();
	rule(); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_IN, b);
	tables_pool[0].flags = NFT_TABLE_F_DORMANT;
	assert(judge() == 0);

	/* A 6o4 tunnel's outer packets from its remote: protocol 41, no ports.
	 * A drop for UDP is not theirs; one for their protocol and remote is;
	 * a load past the IPv4 header reads the carried one, unknown. */
	reset();
	sit_in();
	b = blob();
	rule(); l4proto(IPPROTO_UDP); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_LOCAL_IN, b);
	assert(judge() == 0);
	reset();
	b = blob();
	rule(); l4proto(IPPROTO_IPV6); ip_saddr(PEER); verdict(NF_DROP, NULL);
	filter(NFPROTO_INET, NF_INET_LOCAL_IN, b);
	assert(judge() == 1);
	reset();
	b = blob();
	rule(); th_dport(WG_PORT); verdict(NF_DROP, NULL);
	filter(NFPROTO_IPV4, NF_INET_PRE_ROUTING, b);
	assert(judge() == 1);

	/* An input stream has to arrive somewhere, and needs no output. */
	reset();
	peer();
	stream.in = NULL;
	assert(judge() == -EINVAL);
	peer();
	stream.out = outs;
	stream.nout = 1;
	assert(judge() == 0);
	commit_running = true;
	assert(judge() == -EAGAIN);
	commit_running = false;
	assert(!rcu_depth);
}

static void answers(void)
{
	/* A commit in flight is no answer; nor is a local stream with no way
	 * out, or one of another family. */
	reset();
	wireguard();
	commit_running = true;
	assert(judge() == -EAGAIN);
	commit_running = false;
	stream.nout = 0;
	assert(judge() == -EINVAL);
	wireguard();
	stream.family = NFPROTO_ARP;
	assert(judge() == -EINVAL);
	/* A local stream needs no input device: postrouting reads it as
	 * unknown then. */
	wireguard();
	stream.in = NULL;
	assert(judge() == 0);
	assert(!rcu_depth);
}

/* A log statement or nftrace on a forwarded stream's path -- routed
 * multicast's -- could act as well: once the group is in hardware its later
 * copies go unreported (A551). The forwarded passes are stubbed here; the
 * statements' judgement is nft_probe_report()'s alone, whatever the walk. */
static void forwarded_reports(void)
{
	static const struct nft_port_probe forwarded = { .family = NFPROTO_IPV4 };
	static struct nft_probe_ctx ctx;

	ctx = (struct nft_probe_ctx){ .probe = &forwarded };
	assert(nft_probe_report(&ctx) == NFT_PROBE_STOP && ctx.stop == 1);
}

int main(void)
{
	forwarded_reports();
	hooks_walked();
	chain_types_walked();
	effects();
	conntrack();
	tunnels();
	input_streams();
	answers();
	puts("nf_tables: local streams judged at output and postrouting, input ones at "
	     "prerouting and input");
	return 0;
}
