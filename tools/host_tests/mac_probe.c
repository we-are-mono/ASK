/* The SDK MAC driver's probe and remove against counted nodes, devices,
 * bindings and fixed links, compiled from mac.c's mac_probe(), mac_remove()
 * and free_macdev() (mac_probe.inc).
 *
 * mac_probe() looks up the FMan and binds it, binds each of the MAC's two
 * ports, reads a TBI node, and takes a PHY node -- the phy-handle's, or the
 * MAC's own for a fixed link it registers. Whatever it returns it has to
 * have given back everything it took but what a bound MAC keeps, and a
 * success has to leave the driver data mac_remove() reads; mac_remove() then
 * gives back the rest.
 *
 * Every fallible step is failed in turn (fail_at), for a MAC with a
 * phy-handle and one with a fixed link, each with and without a TBI node,
 * until a probe reaches none; a fixed link whose PHY device cannot be found
 * is one of the steps.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EIO 5
#define ENOMEM 12
#define EBUSY 16
#define ENODEV 19
#define EINVAL 22
#define ENOENT 2
#define GFP_KERNEL 0
#define ETH_ALEN 6
#define unlikely(x) (x)
#define __cold
#define __iomem
#define BUG_ON(x) assert(!(x))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define dev_err(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_warn(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_info(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))

typedef uint32_t u32;
typedef uint32_t __be32;
typedef int phy_interface_t;

static inline void *ERR_PTR(long error) { return (void *)error; }
static inline long PTR_ERR(const void *ptr) { return (long)ptr; }
static inline bool IS_ERR(const void *ptr) { return (uintptr_t)ptr >= (uintptr_t)-4095; }

enum {
	SUPPORTED_10baseT_Half = 1 << 0, SUPPORTED_10baseT_Full = 1 << 1,
	SUPPORTED_100baseT_Half = 1 << 2, SUPPORTED_100baseT_Full = 1 << 3,
	SUPPORTED_1000baseT_Full = 1 << 5, SUPPORTED_Autoneg = 1 << 6, SUPPORTED_MII = 1 << 9,
	SUPPORTED_FIBRE = 1 << 10, SUPPORTED_Pause = 1 << 13, SUPPORTED_Asym_Pause = 1 << 14,
	SUPPORTED_10000baseT_Full = 1 << 12, SUPPORTED_Backplane = 1 << 16,
	SUPPORTED_1000baseKX_Full = 1 << 17, SUPPORTED_10000baseKR_Full = 1 << 19,
};
enum {
	PHY_INTERFACE_MODE_MII, PHY_INTERFACE_MODE_SGMII, PHY_INTERFACE_MODE_QSGMII,
	PHY_INTERFACE_MODE_2500BASEX, PHY_INTERFACE_MODE_XGMII, PHY_INTERFACE_MODE_10GKR,
	PHY_INTERFACE_MODE_1000BASEKX, PHY_INTERFACE_MODE_RGMII,
};
#define SPEED_1000 1000
#define SPEED_2500 2500

struct list_head { struct list_head *next, *prev; };
#define INIT_LIST_HEAD(l) ((l)->next = (l)->prev = (l))

struct device_node { const char *full_name; int refs; };
struct device { struct device_node *of_node; void *drvdata; int refs; };
struct platform_device { struct device dev; };
struct resource { uint64_t start, end; };
struct of_device_id { const char *compatible; };
struct fm { int unused; };
struct fm_port { struct platform_device *pdev; };
struct fm_mac_dev;
struct mdio_device { struct device dev; };
struct phy_device { struct mdio_device mdio; int link, speed, duplex, pause, asym_pause; };
struct fixed_phy_status { int link, speed, duplex, pause, asym_pause; };

struct mac_device {
	struct device *dev;
	uint8_t cell_index;
	bool mac_10g;
	struct resource *res;
	void __iomem *vaddr;
	uint8_t addr[ETH_ALEN];
	struct fm *fm_dev;
	struct fm_port *port_dev[2];
	phy_interface_t phy_if;
	u32 if_support;
	bool link;
	bool half_duplex;
	uint16_t speed;
	uint16_t max_speed;
	struct device_node *phy_node;
	struct device_node *tbi_node;
	void *fm;
	struct list_head mc_addr_list;
	struct fixed_phy_status *fixed_link;
	bool autoneg_pause, rx_pause_req, tx_pause_req, rx_pause_active, tx_pause_active;
	struct fm_mac_dev *(*get_mac_handle)(struct mac_device *mac_dev);
	int (*init)(struct mac_device *mac_dev);
	int (*uninit)(struct fm_mac_dev *fm_mac_dev);
};

#define for_each_port_device(i, port_dev) \
	for (i = 0; i < ARRAY_SIZE(port_dev); i++)

/* The board. Each node starts with the one reference the tree holds; each
 * device with none but its own. */
static struct device_node mac_node = { "/soc/fman@1a00000/ethernet@e8000", 1 };
static struct device_node fman_node = { "/soc/fman@1a00000", 1 };
static struct device_node port_nodes[2] = { { "/soc/fman@1a00000/port@88000", 1 },
					    { "/soc/fman@1a00000/port@a8000", 1 } };
static struct device_node tbi_node = { "/soc/fman@1a00000/mdio@e9000/tbi-phy@8", 1 };
static struct device_node phy_node = { "/soc/fman@1a00000/mdio@fd000/ethernet-phy@1", 1 };
static struct fm fman;
static struct fm_port ports[2];
static struct platform_device mac_pdev = { { .of_node = &mac_node } };
static struct platform_device fman_pdev = { { .of_node = &fman_node, .drvdata = &fman } };
static struct platform_device port_pdevs[2] = { { { .of_node = &port_nodes[0], .drvdata = &ports[0] } },
						{ { .of_node = &port_nodes[1], .drvdata = &ports[1] } } };
static struct resource fman_region = { 0x1a00000, 0x1afffff };
static struct phy_device fixed_phy = { .link = 1, .speed = 1000, .duplex = 1 };
/* The MAC node's shape: a TBI node, and a phy-handle or a fixed link. */
static bool has_tbi, has_phy_handle;
static int fixed_links, uninits;
/* MACs initialised and not uninitialised since: an initialised one names
 * its mac_device as h_App, which devres frees with a failed probe. */
static int macs_live;
static const __be32 tbi_reg = 8;

static int step, fail_at = -1;
/* Whether this fallible step is the one the probe fails. */
static bool fault(void) { return step++ == fail_at; }

/* What the probe allocates and maps against the device, released as devres
 * would once the probe failed or the device was removed. */
enum { DEVRES_MEM, DEVRES_IOMEM, DEVRES_REGION };
static struct { int kind; void *ptr; uint64_t start; } devres[8];
static int devres_count;
static void *devres_add(int kind, size_t size, uint64_t start)
{
	assert(devres_count < 8);
	devres[devres_count] = (typeof(devres[0])){ kind, calloc(1, size), start };
	return devres[devres_count++].ptr;
}
static void devres_remove(int kind, void *ptr, uint64_t start)
{
	int i;

	for (i = 0; i < devres_count; i++)
		if (devres[i].kind == kind && (kind == DEVRES_REGION ? devres[i].start == start
							      : devres[i].ptr == ptr)) {
			free(devres[i].ptr);
			devres[i] = devres[--devres_count];
			return;
		}
	assert(!"a devres the device does not hold");
}
static void devres_release_all(void)
{
	while (devres_count)
		free(devres[--devres_count].ptr);
}

static void use(const struct device_node *np) { assert(np->refs > 0); }
static struct device_node *of_node_get(struct device_node *np) { if (np) np->refs++; return np; }
static void of_node_put(struct device_node *np) { if (np) { assert(np->refs > 0); np->refs--; } }
static void put_device(struct device *dev) { assert(dev->refs > 0); dev->refs--; }
static void dev_set_drvdata(struct device *dev, void *data) { dev->drvdata = data; }
static void *dev_get_drvdata(const struct device *dev) { return dev->drvdata; }

static const struct of_device_id *of_match_device(const struct of_device_id *ids, const struct device *dev)
{
	return fault() ? NULL : ids;
}
static struct fm_mac_dev *get_mac_handle(struct mac_device *mac_dev) { return NULL; }
static int mac_init(struct mac_device *mac_dev)
{
	if (fault())
		return -EINVAL;
	macs_live++;
	return 0;
}
static int mac_uninit(struct fm_mac_dev *fm_mac_dev)
{
	assert(macs_live > 0);
	macs_live--;
	uninits++;
	return 0;
}
static struct mac_device *memac_alloc(struct device *dev)
{
	struct mac_device *mac_dev;

	if (fault())
		return ERR_PTR(-ENOMEM);
	mac_dev = devres_add(DEVRES_MEM, sizeof(*mac_dev), 0);
	mac_dev->dev = dev;
	dev_set_drvdata(dev, mac_dev);
	mac_dev->get_mac_handle = get_mac_handle;
	mac_dev->init = mac_init;
	mac_dev->uninit = mac_uninit;
	return mac_dev;
}
static struct device_node *of_get_parent(const struct device_node *np)
{
	assert(np == &mac_node);
	return fault() ? NULL : of_node_get(&fman_node);
}
static struct platform_device *of_find_device_by_node(struct device_node *np)
{
	struct platform_device *pdev = np == &fman_node ? &fman_pdev :
				       np == &port_nodes[0] ? &port_pdevs[0] : &port_pdevs[1];

	use(np);
	assert(np == &fman_node || np == &port_nodes[0] || np == &port_nodes[1]);
	if (fault())
		return NULL;
	pdev->dev.refs++;
	return pdev;
}
/* As lnxwrp_fm.c's: the bind holds a device reference, and none when the
 * device has no driver data. */
static void *bind(struct device *dev)
{
	dev->refs++;
	if (fault() || !dev->drvdata) {
		dev->refs--;
		return NULL;
	}
	return dev->drvdata;
}
static struct fm *fm_bind(struct device *dev) { return bind(dev); }
static void fm_unbind(struct fm *fm) { assert(fm == &fman); put_device(&fman_pdev.dev); }
static struct fm_port *fm_port_bind(struct device *dev) { return bind(dev); }
static void fm_port_unbind(struct fm_port *port) { put_device(&port->pdev->dev); }
static void *fm_get_handle(struct fm *fm) { return fm; }
static struct resource *fm_get_mem_region(struct fm *fm) { return &fman_region; }
static int of_address_to_resource(struct device_node *np, int index, struct resource *res)
{
	use(np);
	*res = (struct resource){ 0x1ae8000, 0x1ae8fff };
	return fault() ? -EINVAL : 0;
}
static struct resource *__devm_request_region(struct device *dev, struct resource *parent,
					      uint64_t start, uint64_t n, const char *name)
{
	struct resource *res;

	if (fault())
		return NULL;
	res = devres_add(DEVRES_REGION, sizeof(*res), start);
	*res = (struct resource){ start, start + n - 1 };
	return res;
}
static void __devm_release_region(struct device *dev, struct resource *parent, uint64_t start, uint64_t n)
{
	devres_remove(DEVRES_REGION, NULL, start);
}
static void __iomem *devm_ioremap(struct device *dev, uint64_t start, uint64_t size)
{
	return fault() ? NULL : devres_add(DEVRES_IOMEM, size, 0);
}
static void devm_iounmap(struct device *dev, void __iomem *addr) { devres_remove(DEVRES_IOMEM, addr, 0); }
static void *devm_kzalloc(struct device *dev, size_t size, int flags)
{
	return fault() ? NULL : devres_add(DEVRES_MEM, size, 0);
}
static void devm_kfree(struct device *dev, void *ptr) { devres_remove(DEVRES_MEM, ptr, 0); }
static struct device_node *of_parse_phandle(const struct device_node *np, const char *name, int index)
{
	use(np);
	assert(np == &mac_node);
	if (!strcmp(name, "tbi-handle"))
		return has_tbi ? of_node_get(&tbi_node) : NULL;
	if (!strcmp(name, "phy-handle"))
		return has_phy_handle ? of_node_get(&phy_node) : NULL;
	assert(!strcmp(name, "fsl,fman-ports") && index >= 0 && index < 2);
	return fault() ? NULL : of_node_get(&port_nodes[index]);
}
static const void *of_get_property(const struct device_node *np, const char *name, int *lenp)
{
	use(np);
	assert(np == &tbi_node && !strcmp(name, "reg") && !lenp);
	return &tbi_reg;
}
static u32 be32_to_cpup(const __be32 *p) { return *p; }
static void out_be32(void __iomem *addr, u32 value) { memcpy(addr, &value, sizeof(value)); }
static bool of_device_is_available(const struct device_node *np) { use(np); return !fault(); }
static int of_property_read_u32(const struct device_node *np, const char *name, u32 *value)
{
	use(np);
	assert(!strcmp(name, "cell-index"));
	*value = 9;
	return fault() ? -EINVAL : 0;
}
static int of_get_mac_address(struct device_node *np, uint8_t *addr)
{
	use(np);
	memcpy(addr, "\x00\x04\x9f\x05\x06\x07", ETH_ALEN);
	return fault() ? -ENOENT : 0;
}
/* Fails two ways: no fsl,fman-ports, or a count other than the MAC's two. */
static int of_count_phandle_with_args(const struct device_node *np, const char *name, const char *cells)
{
	use(np);
	assert(!strcmp(name, "fsl,fman-ports") && !cells);
	if (fault())
		return -ENOENT;
	return fault() ? 3 : 2;
}
static int of_get_phy_mode(struct device_node *np, phy_interface_t *mode)
{
	use(np);
	*mode = PHY_INTERFACE_MODE_RGMII;
	return 0;
}
static int phylink_interface_max_speed(phy_interface_t mode) { return SPEED_1000; }
static bool of_phy_is_fixed_link(struct device_node *np)
{
	use(np);
	assert(np == &mac_node);
	return !has_phy_handle && !fault();
}
/* A registered fixed link is a PHY device the registration holds one
 * reference on; of_phy_find_device() takes another. */
static int of_phy_register_fixed_link(struct device_node *np)
{
	assert(np == &mac_node);
	if (fault())
		return -ENOMEM;
	fixed_links++;
	fixed_phy.mdio.dev.refs++;
	return 0;
}
static struct phy_device *find_phy(struct device_node *np)
{
	use(np);
	assert(np == &mac_node);
	if (!fixed_links)
		return NULL;
	fixed_phy.mdio.dev.refs++;
	return &fixed_phy;
}
static struct phy_device *of_phy_find_device(struct device_node *np)
{
	return fault() ? NULL : find_phy(np);
}
static void of_phy_deregister_fixed_link(struct device_node *np)
{
	struct phy_device *phy = find_phy(np);

	if (!phy)
		return;
	fixed_links--;
	put_device(&phy->mdio.dev);	/* the registration's */
	put_device(&phy->mdio.dev);	/* find_phy()'s */
}
static int set_mac_active_pause(struct mac_device *mac_dev, bool rx, bool tx)
{
	assert(macs_live > 0);
	return fault() ? -EINVAL : 0;
}

#include "mac_probe.inc"

static void assert_balanced(void)
{
	int i;

	assert(mac_node.refs == 1 && fman_node.refs == 1 && tbi_node.refs == 1 && phy_node.refs == 1);
	for (i = 0; i < 2; i++)
		assert(port_nodes[i].refs == 1 && port_pdevs[i].dev.refs == 0);
	assert(fman_pdev.dev.refs == 0 && mac_pdev.dev.refs == 0);
	assert(!fixed_links && fixed_phy.mdio.dev.refs == 0 && !macs_live);
}

/* Probes failing each step in turn; a probe that failed none is removed.
 * Returns how many steps there were. */
static int sweep(bool tbi, bool phy_handle)
{
	int steps;

	has_tbi = tbi;
	has_phy_handle = phy_handle;
	for (fail_at = 0;; fail_at++) {
		struct mac_device *mac_dev;
		int rc;

		step = 0;
		uninits = 0;
		rc = mac_probe(&mac_pdev);
		mac_dev = dev_get_drvdata(&mac_pdev.dev);
		if (step <= fail_at) {
			assert(rc == 0 && mac_dev);
			break;
		}
		/* A failed probe: an error, no driver data, nothing held. */
		assert(rc < 0 && !mac_dev);
		devres_release_all();
		assert_balanced();
	}
	/* The probe that failed nothing: it holds FMan, both ports and its
	 * PHY node, and remove gives them back. */
	mac_remove(&mac_pdev);
	assert(!dev_get_drvdata(&mac_pdev.dev) && uninits == 1);
	devres_release_all();
	assert_balanced();
	steps = fail_at;
	fail_at = -1;
	return steps;
}

int main(void)
{
	ports[0].pdev = &port_pdevs[0];
	ports[1].pdev = &port_pdevs[1];
	/* match, alloc, FMan node, its device, bind, address, region, map,
	 * available, cell-index, MAC address, two port counts, each port's
	 * node, device and bind, the MAC's init and its pause frames: 21
	 * steps. A fixed link adds four: is it one, registering it, its status
	 * and its PHY device. */
	assert(sweep(false, true) == 21);
	assert(sweep(true, true) == 21);
	assert(sweep(false, false) == 25);
	assert(sweep(true, false) == 25);
	puts("MAC probe");
	return 0;
}
