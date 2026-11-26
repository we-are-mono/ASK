/* Host harness for the WireGuard fast path's port choice
 * (wireguard_port_choice.py): the production port table and its slot
 * rewrite, cdx_wg_port(), cdx_wg_can_tx(), cdx_wg_rx_tc() and the tc answer
 * the flowtable adapter notes (cdx_wg_tc_note(), cdx_wg_tc_publish(),
 * cdx_wg_tc_forget()), over a stub net_device whose private area is the DPAA
 * driver's, reduced to the field the choice reads, with the netdev egress hook
 * list the core runs on what it sends, and the flowtable module's answer for
 * the netdev chains on its ingress. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef uint64_t u64;
#define __rcu
#define rcu_access_pointer(p)	(p)
#define rcu_dereference(p)	(p)
/* As the image's kernels are configured. */
#define CONFIG_NETFILTER_EGRESS	1
#define READ_ONCE(x)		(*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v)	(*(volatile __typeof__(x) *)&(x) = (v))
#define smp_load_acquire(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define smp_store_release(p, v)	__atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define smp_rmb()		__atomic_thread_fence(__ATOMIC_ACQUIRE)
#define smp_wmb()		__atomic_thread_fence(__ATOMIC_RELEASE)
#define likely(x)		__builtin_expect(!!(x), 1)
#define unlikely(x)		__builtin_expect(!!(x), 0)
#define BIT(n)			(1UL << (n))
#define EXPORT_SYMBOL_NS_GPL(sym, ns)

/* What notes and publishes runs under RTNL, as the sampling worker holds it. */
static bool rtnl;
#define ASSERT_RTNL()		assert(rtnl)

/* CDX_WG_TC_*, as cdx_wg.h defines them. */
#include "wireguard_port_choice_bits.inc"

struct eth_iface_info { int unused; };
struct dpa_priv_s { bool ceetm_en; };
struct nf_hook_entries { int unused; };
struct net_device {
	struct dpa_priv_s priv;
	struct nf_hook_entries __rcu *nf_hooks_egress;
	/* What nf_flow_table_ingress_chains() answers of it. */
	bool chains;
};

static void *netdev_priv(const struct net_device *dev)
{
	return (void *)&dev->priv;
}

/* The flowtable functions cdx binds while a WireGuard device is registered,
 * as far as the choice reads them. */
static bool ingress_chains(const struct net_device *dev)
{
	return dev->chains;
}

struct cdx_wg_ops {
	bool (*ft_ingress_chains)(const struct net_device *dev);
};
static const struct cdx_wg_ops bound = { .ft_ingress_chains = ingress_chains };
static const struct cdx_wg_ops __rcu *cdx_wg_ops = &bound;

#include "wireguard_port_choice_production.inc"

/* One pass of the tc sample, as the adapter's worker makes it: each port's
 * answer noted, then all of them published. */
static void pass(const struct net_device *a, unsigned int a_tc,
		 const struct net_device *b, unsigned int b_tc)
{
	rtnl = true;
	if (a)
		cdx_wg_tc_note(a, a_tc);
	if (b)
		cdx_wg_tc_note(b, b_tc);
	cdx_wg_tc_publish();
	rtnl = false;
}

int main(void)
{
	const unsigned int tx = CDX_WG_TC_TX, rx = CDX_WG_TC_RX;
	struct net_device wan = {0}, lan = {0}, other = {0};
	struct eth_iface_info wan_eth, lan_eth;
	struct nf_hook_entries egress_chain;

	rtnl = true;
	cdx_wg_port_set(0, &wan, &wan_eth);
	cdx_wg_port_set(1, &lan, &lan_eth);
	smp_store_release(&cdx_wg_nports, 2);
	rtnl = false;

	/* A device the fast path has no forwarding queues on. */
	assert(!cdx_wg_can_tx(&other));
	assert(cdx_wg_rx_tc(&other));

	/* No pass of the tc sample yet: nothing says what tc runs on a port,
	 * so neither is sent on, and a steered datagram takes the port's own
	 * receive. */
	assert(!cdx_wg_can_tx(&wan) && !cdx_wg_can_tx(&lan));
	assert(cdx_wg_rx_tc(&wan) && cdx_wg_rx_tc(&lan));
	/* Nor while the first pass is noted: none stands until it is
	 * published. */
	rtnl = true;
	cdx_wg_tc_note(&wan, 0);
	assert(!cdx_wg_can_tx(&wan));
	cdx_wg_tc_note(&lan, 0);
	cdx_wg_tc_publish();
	rtnl = false;

	/* tc runs nothing on either port. */
	assert(cdx_wg_can_tx(&wan) && cdx_wg_can_tx(&lan));
	assert(!cdx_wg_rx_tc(&wan) && !cdx_wg_rx_tc(&lan));
	assert(cdx_wg_port(&wan, NULL) == &wan_eth && cdx_wg_port(&lan, NULL) == &lan_eth);

	/* SQM on the WAN: cake at its root and its ifb on its ingress. The seal
	 * keeps off the WAN port, and the peer's datagrams take its receive,
	 * through the ifb; the LAN is untouched. */
	pass(&wan, tx | rx, &lan, 0);
	assert(!cdx_wg_can_tx(&wan) && cdx_wg_rx_tc(&wan));
	assert(cdx_wg_can_tx(&lan) && !cdx_wg_rx_tc(&lan));
	/* A pass in progress is the fresher answer: a port it noted is judged
	 * by it already, before the pass is published. */
	rtnl = true;
	cdx_wg_tc_note(&wan, 0);
	assert(cdx_wg_can_tx(&wan) && !cdx_wg_rx_tc(&wan));
	cdx_wg_tc_note(&lan, tx);
	assert(!cdx_wg_can_tx(&lan));
	cdx_wg_tc_publish();
	rtnl = false;
	/* A drop filter on the LAN's egress: the decrypted-inner forward keeps
	 * off the LAN port, the seal still sends on the WAN. */
	assert(cdx_wg_can_tx(&wan) && !cdx_wg_can_tx(&lan));
	/* A police on the WAN's ingress alone: the seal sends, the peer's
	 * datagrams take the port's receive. */
	pass(&wan, rx, &lan, 0);
	assert(cdx_wg_can_tx(&wan) && cdx_wg_rx_tc(&wan));
	assert(cdx_wg_can_tx(&lan) && !cdx_wg_rx_tc(&lan));

	/* A port the last pass did not note -- it left init_net, say -- has no
	 * answer standing, whatever an earlier pass said. */
	pass(&wan, 0, NULL, 0);
	assert(cdx_wg_can_tx(&wan) && !cdx_wg_rx_tc(&wan));
	assert(!cdx_wg_can_tx(&lan) && cdx_wg_rx_tc(&lan));
	pass(&wan, 0, &lan, 0);
	assert(cdx_wg_can_tx(&lan));

	/* A tree takes the port: its frames have to go through the class
	 * queues, so the fast path yields it to the slow path, tc or none. */
	wan.priv.ceetm_en = true;
	assert(!cdx_wg_can_tx(&wan));
	/* The tree goes: the port is the fast path's again. */
	wan.priv.ceetm_en = false;
	assert(cdx_wg_can_tx(&wan));

	/* A netdev chain on the WAN's egress runs on all Linux sends there, as
	 * tc does: the seal keeps off the port while the chain is there, and
	 * the port's receive is not its business. */
	wan.nf_hooks_egress = &egress_chain;
	assert(!cdx_wg_can_tx(&wan) && !cdx_wg_rx_tc(&wan));
	wan.nf_hooks_egress = NULL;
	assert(cdx_wg_can_tx(&wan));
	/* A netdev chain on the WAN's ingress, other than the flowtable's own
	 * hook: the peer's datagrams take the port's receive, which runs it,
	 * and the seal still sends. */
	wan.chains = true;
	assert(cdx_wg_rx_tc(&wan) && cdx_wg_can_tx(&wan));
	wan.chains = false;
	assert(!cdx_wg_rx_tc(&wan));
	/* Without the flowtable's functions bound nothing can say there is no
	 * chain: the port's receive. */
	cdx_wg_ops = NULL;
	assert(cdx_wg_rx_tc(&wan));
	cdx_wg_ops = &bound;
	assert(!cdx_wg_rx_tc(&wan));

	/* The sample is dropped -- its worker went idle, or the adapter
	 * unloads: no answer stands, so neither port is used either way, the
	 * last clean answer notwithstanding, until a pass is published again. */
	cdx_wg_tc_forget();
	assert(!cdx_wg_can_tx(&wan) && !cdx_wg_can_tx(&lan));
	assert(cdx_wg_rx_tc(&wan) && cdx_wg_rx_tc(&lan));
	rtnl = true;
	cdx_wg_tc_note(&wan, 0);
	assert(!cdx_wg_can_tx(&wan));
	cdx_wg_tc_publish();
	rtnl = false;
	assert(cdx_wg_can_tx(&wan) && !cdx_wg_can_tx(&lan));
	pass(&wan, 0, &lan, 0);
	assert(cdx_wg_can_tx(&wan) && cdx_wg_can_tx(&lan));

	/* A slot rewritten for another device -- a port before it left the
	 * table -- names the new one with no answer, not the old one's. */
	rtnl = true;
	cdx_wg_port_set(1, &other, &lan_eth);
	rtnl = false;
	assert(!cdx_wg_port(&lan, NULL));
	assert(cdx_wg_port(&other, NULL) == &lan_eth);
	assert(!cdx_wg_can_tx(&other) && cdx_wg_rx_tc(&other));
	pass(&wan, 0, &other, 0);
	assert(cdx_wg_can_tx(&other) && !cdx_wg_rx_tc(&other));

	puts("WireGuard fast path: sends from table ports, yields an owned port, "
	     "keeps off a port tc or a netdev chain runs on");
	return 0;
}
