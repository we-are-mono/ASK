/* The SDK DPAA driver's device-tree lookups against counted nodes and
 * devices, compiled from dpaa_ethtool.c's dpaa_get_ts_info(),
 * dpaa_eth_common.c's dpa_mac_probe() and dpaa_eth_base.c's dpa_bp_probe()
 * (dpaa_of_refs.inc).
 *
 * of_get_parent(), of_parse_phandle(), of_find_node_by_path() and
 * of_find_node_by_phandle() return a node reference, of_find_device_by_node()
 * a device reference. `ethtool -T' needs no privilege, so a reference
 * get_ts_info keeps grows without limit, and every dpaa-ethernet or proxy
 * probe reads its buffer pools; each call has to give back everything it
 * took, on every path, and use no node after putting it.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EFAULT 14
#define ENOMEM 12
#define EINVAL 22
#define GFP_KERNEL 0
#define unlikely(x) (x)
#define __cold
#define __must_check
#define CONFIG_FSL_DPAA_1588 1
#define dev_err(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_info(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))

typedef uint32_t phandle;
typedef uint32_t u32;
typedef uint32_t __be32;
typedef uint64_t dma_addr_t;

static inline void *ERR_PTR(long error) { return (void *)error; }
static inline bool IS_ERR(const void *ptr) { return (uintptr_t)ptr >= (uintptr_t)-4095; }

/* A buffer pool node: its compatible, its BPID and its Ethernet
 * configuration, each of which a case can leave out. */
struct device_node {
	const char *full_name;
	int refs;
	bool has_timer;
	bool bpool, has_bpid, has_cfg;
	u32 bpid;
	__be32 cfg[6];
};
struct device { struct device_node *of_node; void *drvdata; int refs; };
struct platform_device { struct device dev; };
struct ptp_qoriq { int phc_index; };
struct net_device { void *priv; };

enum { PHY_INTERFACE_MODE_RGMII, PHY_INTERFACE_MODE_SGMII };
#define SPEED_1000 1000

struct mac_device {
	struct device *dev;
	int phy_if;
	int speed;
};

struct dpa_priv_s { struct mac_device *mac_dev; int ptp_inits; };

struct dpa_bp {
	uint8_t bpid;
	int config_count;
	size_t size;
	bool seed_pool;
	dma_addr_t paddr;
};

struct kernel_ethtool_ts_info {
	u32 so_timestamping;
	int phc_index;
	u32 tx_types;
	u32 rx_filters;
};
#define SOF_TIMESTAMPING_RX_SOFTWARE (1 << 3)
#define SOF_TIMESTAMPING_SOFTWARE (1 << 4)

/* The board: a FMan node holding the MAC, a PTP timer it points at, the MAC's
 * platform device and the dpaa-ethernet node naming the MAC. */
static struct device_node fman_node = { .full_name = "/soc/fman@1a00000" };
static struct device_node mac_node = { .full_name = "/soc/fman@1a00000/ethernet@e8000" };
static struct device_node ptp_node = { .full_name = "/soc/fman@1a00000/ptp-timer@fe000" };
static struct device_node eth_node = { .full_name = "/fsl,dpaa/ethernet@4" };
static struct ptp_qoriq ptp = { .phc_index = 3 };
static struct platform_device ptp_pdev;
static struct platform_device mac_pdev;
static struct platform_device eth_pdev;
static struct mac_device mac;
static struct dpa_priv_s priv;
static struct net_device netdev = { &priv };
static bool ptp_has_device, mac_has_device, fman_has_ptimer;
static const phandle timer_phandle = 7;
/* The root node, whose cell counts size a pool's configuration, and the
 * pools the dpaa-ethernet node's fsl,bman-buffer-pools names: pool_count of
 * them, the one at pool_missing (if any) a phandle that resolves to
 * nothing. */
#define POOLS 3
#define ROOT_ADDR_CELLS 2
#define ROOT_SIZE_CELLS 2
static struct device_node root_node = { .full_name = "/" };
static struct device_node pool_nodes[POOLS];
static int pool_count, pool_missing = -1;

static void use(const struct device_node *np) { assert(np->refs > 0); }
static struct device_node *of_node_get(struct device_node *np) { if (np) np->refs++; return np; }
static void of_node_put(struct device_node *np) { if (np) { assert(np->refs > 0); np->refs--; } }
static struct device_node *of_get_parent(const struct device_node *np)
{
	assert(np == &mac_node);
	return of_node_get(&fman_node);
}
static struct device_node *of_parse_phandle(const struct device_node *np, const char *name, int i)
{
	if (np == &fman_node) {
		use(np);
		assert(!strcmp(name, "ptimer-handle"));
		return fman_has_ptimer ? of_node_get(&ptp_node) : NULL;
	}
	assert(np == &eth_node);
	if (!strcmp(name, "fsl,bman-buffer-pools")) {
		assert(i >= 0 && i < pool_count);
		return i == pool_missing ? NULL : of_node_get(&pool_nodes[i]);
	}
	assert(!strcmp(name, "fsl,fman-mac"));
	return of_node_get(&mac_node);
}
static int of_count_phandle_with_args(const struct device_node *np, const char *name, const char *cells)
{
	assert(np == &eth_node && !strcmp(name, "fsl,bman-buffer-pools") && !cells);
	return pool_count;
}
static struct device_node *of_find_node_by_path(const char *path)
{
	assert(!strcmp(path, "/"));
	return of_node_get(&root_node);
}
static int of_n_addr_cells(struct device_node *np) { use(np); return ROOT_ADDR_CELLS; }
static int of_n_size_cells(struct device_node *np) { use(np); return ROOT_SIZE_CELLS; }
static bool of_device_is_compatible(const struct device_node *np, const char *compat)
{
	use(np);
	assert(!strcmp(compat, "fsl,bpool"));
	return np->bpool;
}
static int of_property_read_u32(const struct device_node *np, const char *name, u32 *value)
{
	use(np);
	assert(!strcmp(name, "fsl,bpid"));
	if (!np->has_bpid)
		return -EINVAL;
	*value = np->bpid;
	return 0;
}
static uint64_t of_read_number(const __be32 *cell, int size)
{
	uint64_t value = 0;

	while (size--)
		value = (value << 32) | *cell++;
	return value;
}
static struct device_node *of_find_node_by_phandle(phandle handle)
{
	assert(handle == timer_phandle);
	return of_node_get(&ptp_node);
}
static const void *of_get_property(const struct device_node *np, const char *name, int *lenp)
{
	use(np);
	if (!strcmp(name, "fsl,bpool-ethernet-cfg")) {
		*lenp = sizeof(np->cfg);
		return np->has_cfg ? np->cfg : NULL;
	}
	if (!strcmp(name, "fsl,bpool-ethernet-seeds"))
		return NULL;
	assert(np == &mac_node && !strcmp(name, "ptp-timer"));
	*lenp = sizeof(timer_phandle);
	return np->has_timer ? &timer_phandle : NULL;
}
/* What probe allocates against the device, freed as devres would once the
 * case is over. */
static void *devm_allocations[8];
static int devm_count;
static void *devm_kzalloc(struct device *dev, size_t size, int flags)
{
	(void)dev; (void)flags;
	assert(devm_count < 8);
	return devm_allocations[devm_count++] = calloc(1, size);
}
static void devres_release_all(void)
{
	while (devm_count)
		free(devm_allocations[--devm_count]);
}
static void sort(void *base, size_t num, size_t size, int (*cmp)(const void *, const void *),
		 void (*swap)(void *, void *, int))
{
	assert(!swap);
	qsort(base, num, size, cmp);
}
static struct platform_device *of_find_device_by_node(struct device_node *np)
{
	struct platform_device *pdev = NULL;

	use(np);
	if (np == &ptp_node && ptp_has_device)
		pdev = &ptp_pdev;
	if (np == &mac_node && mac_has_device)
		pdev = &mac_pdev;
	if (pdev)
		pdev->dev.refs++;
	return pdev;
}
static void put_device(struct device *dev) { assert(dev->refs > 0); dev->refs--; }
static void *dev_get_drvdata(const struct device *dev) { return dev->drvdata; }
static const char *dev_name(const struct device *dev) { return dev->of_node->full_name; }
static void *platform_get_drvdata(const struct platform_device *pdev) { return pdev->dev.drvdata; }
static void *netdev_priv(const struct net_device *dev) { return dev->priv; }
static int dpa_ptp_init(struct dpa_priv_s *p) { p->ptp_inits++; return 0; }

#include "dpaa_of_refs.inc"

static void assert_balanced(void)
{
	int i;

	assert(fman_node.refs == 0 && mac_node.refs == 0 && ptp_node.refs == 0);
	assert(ptp_pdev.dev.refs == 0 && mac_pdev.dev.refs == 0);
	assert(root_node.refs == 0);
	for (i = 0; i < POOLS; i++)
		assert(pool_nodes[i].refs == 0);
}

/* The pools, sized in reverse order so the probe's sort has work to do. */
static void pools_reset(int count)
{
	int i;

	pool_count = count;
	pool_missing = -1;
	for (i = 0; i < POOLS; i++) {
		pool_nodes[i] = (struct device_node){ .full_name = "/bpool", .bpool = true,
			.has_bpid = true, .bpid = 7 + i, .has_cfg = true,
			.cfg = { 0, 128, 0, 2048 * (POOLS - i), 0, 0x80000000u + i } };
	}
}

/* dpa_bp_probe() as a probe calls it: the pools it read, or its error, with
 * every reference given back either way. */
static struct dpa_bp *bp_probe(size_t *count)
{
	struct dpa_bp *got = dpa_bp_probe(&eth_pdev, count);

	assert_balanced();
	return got;
}

static int ts_info(bool ptimer, bool device)
{
	struct kernel_ethtool_ts_info info;

	fman_has_ptimer = ptimer;
	ptp_has_device = device;
	memset(&info, 0, sizeof(info));
	assert(dpaa_get_ts_info(&netdev, &info) == 0);
	assert_balanced();
	return info.phc_index;
}

static struct mac_device *mac_probe(bool device, bool bound, bool timer)
{
	struct mac_device *got;

	mac_has_device = device;
	mac_pdev.dev.drvdata = bound ? &mac : NULL;
	mac_node.has_timer = timer;
	priv.ptp_inits = 0;
	got = dpa_mac_probe(&eth_pdev);
	assert_balanced();
	return got;
}

int main(void)
{
	int i;

	mac = (struct mac_device){ .dev = &mac_pdev.dev, .phy_if = PHY_INTERFACE_MODE_RGMII };
	mac_pdev.dev.of_node = &mac_node;
	ptp_pdev.dev.drvdata = &ptp;
	eth_pdev.dev = (struct device){ .of_node = &eth_node, .drvdata = &netdev };
	priv.mac_dev = &mac;

	/* Every outcome of the lookup chain, each repeated as `ethtool -T'
	 * would be. */
	for (i = 0; i < 3; i++) {
		assert(ts_info(true, true) == 3);
		assert(ts_info(true, false) == -1);
		assert(ts_info(false, false) == -1);
	}

	assert(mac_probe(false, false, false) == ERR_PTR(-EINVAL));
	assert(mac_probe(true, false, false) == ERR_PTR(-EINVAL));
	assert(mac_probe(true, true, false) == &mac && priv.ptp_inits == 0);
	/* The 1588 timer is read from the MAC node after the device lookup. */
	assert(mac_probe(true, true, true) == &mac && priv.ptp_inits == 1);

	/* The buffer pools, one to three of them, as each dpaa-ethernet or
	 * proxy probe and every re-bind reads them. */
	for (i = 1; i <= POOLS; i++) {
		struct dpa_bp *bp;
		size_t count;
		int j;

		pools_reset(i);
		bp = bp_probe(&count);
		assert(!IS_ERR(bp) && count == (size_t)i);
		for (j = 0; j < i; j++) {
			assert(bp[j].size == 2048u * (POOLS - (i - 1 - j)));
			assert(bp[j].bpid == 7 + i - 1 - j && bp[j].config_count == 128);
		}
		devres_release_all();
	}
	/* Each of a pool's failures, at each position. */
	for (i = 0; i < POOLS; i++) {
		size_t count;
		int fault;

		for (fault = 0; fault < 4; fault++) {
			pools_reset(POOLS);
			if (fault == 0)
				pool_missing = i;
			else if (fault == 1)
				pool_nodes[i].bpool = false;
			else if (fault == 2)
				pool_nodes[i].has_bpid = false;
			else
				pool_nodes[i].has_cfg = false;
			assert(bp_probe(&count) == ERR_PTR(fault ? -EINVAL : -EFAULT));
			devres_release_all();
		}
	}
	pool_count = 0;
	assert(bp_probe(&(size_t){ 0 }) == ERR_PTR(-EINVAL));
	puts("DPAA OF references");
	return 0;
}
