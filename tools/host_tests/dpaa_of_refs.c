/* The SDK DPAA driver's device-tree lookups against counted nodes and
 * devices, compiled from dpaa_ethtool.c's dpaa_get_ts_info() and
 * dpaa_eth_common.c's dpa_mac_probe() (dpaa_of_refs.inc).
 *
 * of_get_parent(), of_parse_phandle() and of_find_node_by_phandle() return a
 * node reference, of_find_device_by_node() a device reference. `ethtool -T'
 * needs no privilege, so a reference get_ts_info keeps grows without limit;
 * each call has to give back everything it took, on every path, and use no
 * node after putting it.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define EFAULT 14
#define EINVAL 22
#define unlikely(x) (x)
#define __cold
#define __must_check
#define CONFIG_FSL_DPAA_1588 1
#define dev_err(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_info(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))

typedef uint32_t phandle;
typedef uint32_t u32;

static inline void *ERR_PTR(long error) { return (void *)error; }

struct device_node { const char *full_name; int refs; bool has_timer; };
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
	(void)i;
	if (np == &fman_node) {
		use(np);
		assert(!strcmp(name, "ptimer-handle"));
		return fman_has_ptimer ? of_node_get(&ptp_node) : NULL;
	}
	assert(np == &eth_node && !strcmp(name, "fsl,fman-mac"));
	return of_node_get(&mac_node);
}
static struct device_node *of_find_node_by_phandle(phandle handle)
{
	assert(handle == timer_phandle);
	return of_node_get(&ptp_node);
}
static const void *of_get_property(const struct device_node *np, const char *name, int *lenp)
{
	use(np);
	assert(np == &mac_node && !strcmp(name, "ptp-timer"));
	*lenp = sizeof(timer_phandle);
	return np->has_timer ? &timer_phandle : NULL;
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
	assert(fman_node.refs == 0 && mac_node.refs == 0 && ptp_node.refs == 0);
	assert(ptp_pdev.dev.refs == 0 && mac_pdev.dev.refs == 0);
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
	puts("DPAA OF references");
	return 0;
}
