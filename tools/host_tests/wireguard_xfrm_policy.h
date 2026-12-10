/* xfrm policy in the namespace, as far as the WireGuard fast path asks it
 * (wireguard_outer_hooks.c, wireguard_rx_hooks.c): a few policies, each for
 * one direction and selecting by address, port and device, that either let
 * their packets by untransformed or ask a transform of them; a default per
 * direction; and the generation every change moves. The lookups stand in for
 * the kernel's xfrm_flowtable_out_plain() and xfrm_flowtable_in_plain()
 * (patch 140): the first policy selecting the flow answers, and with none the
 * default does. Each lookup is counted and its flow kept, per direction. The
 * includer has defined u8, u16, u32, u64, __be16, __be32, struct net,
 * init_net and <assert.h>. */
#ifndef AF_INET
#define AF_INET			2
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP		17
#endif
#define LOOPBACK_IFINDEX	1

struct flowi4 {
	int flowi4_oif;
	int flowi4_iif;
	u32 flowi4_mark;
	u8 flowi4_proto;
	__be32 saddr, daddr;
	__be16 fl4_sport, fl4_dport;
};
struct flowi {
	union {
		struct flowi4 ip4;
	} u;
};

enum { XFRM_POLICY_IN, XFRM_POLICY_OUT, XFRM_POLICY_DIRS };

/* A selector field 0 selects any. */
struct xfrm_model_policy {
	bool set;
	int dir;
	__be32 saddr, daddr;
	__be16 sport, dport;
	int ifindex;
	bool transform;
};

#define XFRM_MODEL_POLICIES	4
static struct {
	u64 genid;
	struct xfrm_model_policy pol[XFRM_MODEL_POLICIES];
	bool block[XFRM_POLICY_DIRS];
	unsigned int lookups[XFRM_POLICY_DIRS];
	struct flowi4 last[XFRM_POLICY_DIRS];
} xfrm_model;

/* Policy `p` added: its index, for xfrm_model_del(). */
static int xfrm_model_add(struct xfrm_model_policy p)
{
	int i;

	for (i = 0; i < XFRM_MODEL_POLICIES; i++)
		if (!xfrm_model.pol[i].set)
			break;
	assert(i < XFRM_MODEL_POLICIES);
	p.set = true;
	xfrm_model.pol[i] = p;
	xfrm_model.genid++;
	return i;
}

static void xfrm_model_del(int i)
{
	assert(xfrm_model.pol[i].set);
	xfrm_model.pol[i].set = false;
	xfrm_model.genid++;
}

static void xfrm_model_block(int dir, bool block)
{
	xfrm_model.block[dir] = block;
	xfrm_model.genid++;
}

static inline u64 xfrm_flowtable_genid(struct net *net)
{
	assert(net == &init_net);
	return xfrm_model.genid;
}

/* The namespace-wide test: no policy and accepting defaults. */
static inline bool xfrm_flowtable_enabled(struct net *net)
{
	int i;

	assert(net == &init_net);
	for (i = 0; i < XFRM_MODEL_POLICIES; i++)
		if (xfrm_model.pol[i].set)
			return false;
	return !xfrm_model.block[XFRM_POLICY_IN] && !xfrm_model.block[XFRM_POLICY_OUT];
}

static bool xfrm_model_plain(struct net *net, const struct flowi *fl, u16 family, int dir)
{
	const struct flowi4 *f = &fl->u.ip4;
	int i;

	assert(net == &init_net && family == AF_INET && f->flowi4_proto == IPPROTO_UDP);
	xfrm_model.lookups[dir]++;
	xfrm_model.last[dir] = *f;
	for (i = 0; i < XFRM_MODEL_POLICIES; i++) {
		const struct xfrm_model_policy *p = &xfrm_model.pol[i];

		if (p->set && p->dir == dir &&
		    (!p->saddr || p->saddr == f->saddr) &&
		    (!p->daddr || p->daddr == f->daddr) &&
		    (!p->sport || p->sport == f->fl4_sport) &&
		    (!p->dport || p->dport == f->fl4_dport) &&
		    (!p->ifindex || p->ifindex == f->flowi4_oif))
			return !p->transform;
	}
	return !xfrm_model.block[dir];
}

static bool xfrm_flowtable_out_plain(struct net *net, const struct flowi *fl, u16 family)
{
	return xfrm_model_plain(net, fl, family, XFRM_POLICY_OUT);
}

static bool xfrm_flowtable_in_plain(struct net *net, const struct flowi *fl, u16 family)
{
	return xfrm_model_plain(net, fl, family, XFRM_POLICY_IN);
}

/* The l3mdev (VRF) masters in the namespace, as cdx's notifier counts them
 * for cdx_net_l3mdev(), which cdx_wg_vrf() asks: a case makes or removes
 * VRFs by setting this, whichever device, if any, it enslaves. */
static int l3mdev_masters;

static bool cdx_net_l3mdev(const struct net *net)
{
	assert(net == &init_net);
	return l3mdev_masters != 0;
}

/* The device, by index, an ipvlan in l3s mode rides, which carries
 * IFF_L3MDEV_RX_HANDLER, as cdx_wg_l3s() asks it; 0 for none. The includer
 * has defined struct net_device, with its ifindex. */
static int l3s_lower_ifindex;

static bool netif_has_l3_rx_handler(const struct net_device *dev)
{
	return l3s_lower_ifindex && dev->ifindex == l3s_lower_ifindex;
}
