/* The SDK FMan wrapper's device-tree readers against counted nodes, devices
 * and clocks, compiled from lnxwrp_fm.c's ReadFmDevTreeNode() and
 * HasFmPcdOfNode() and lnxwrp_fm_port.c's ReadFmPortDevTreeNode()
 * (fman_of_refs.inc).
 *
 * Each reader runs once per FMan or port probe; whatever it returns, it has
 * to give back every node, device and clock reference it took, and a port
 * whose FMan node has no platform device has to be refused, not crash.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define unlikely(x) (x)
#define likely(x) (x)
#define WARN_ON(x) (x)
#define TRUE true
#define NO_IRQ 0
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define be32_to_cpu(x) (x)
#define REPORT_ERROR(level, err, msg) ((void)0)
#define XX_Print(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_err(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define ERR_PTR(e) ((void *)(intptr_t)(e))

typedef uint32_t u32;
typedef void *t_Handle;

#define INTG_MAX_NUM_OF_FM 2
#define OF_DEV_ID_NUM 2
#define FM_MAX_NUM_OF_OH_PORTS 7
#define FM_MAX_NUM_OF_1G_RX_PORTS 6
#define FM_MAX_NUM_OF_10G_RX_PORTS 2
#define FM_MAX_NUM_OF_1G_TX_PORTS 6
#define FM_MAX_NUM_OF_10G_TX_PORTS 2

enum { e_FM_PORT_TYPE_OH_OFFLINE_PARSING, e_FM_PORT_TYPE_OH_HOST_COMMAND,
       e_FM_PORT_TYPE_RX, e_FM_PORT_TYPE_RX_10G, e_FM_PORT_TYPE_TX,
       e_FM_PORT_TYPE_TX_10G };
enum { e_NO_PCD, e_FM_PCD_3_TUPLE };

struct device_node {
	const char *full_name;
	const char *compatible;
	int refs;
	struct device_node *parent;
	bool has_cell_index;
	uint32_t cell_index;
	uint32_t channel;
};
struct device { struct device_node *of_node; void *drvdata; int refs; };
struct platform_device { struct device dev; };
struct resource { uint64_t start, end; };
struct of_device_id { char name[32]; char type[32]; char compatible[128]; };
struct clk { int refs; unsigned long rate; };

typedef struct {
	int id;
	struct {
		struct {
			int portType;
			uint32_t portId;
			t_Handle h_Fm;
			struct { struct { uint32_t qmChannel; } nonRxParams; } specificParams;
		} param;
	} settings;
	uint32_t txCh;
	int defPcd;
	struct device *dev;
	uint64_t baseAddr, phys_baseAddr, memSize;
	t_Handle h_LnxWrpFmDev;
	bool active;
} t_LnxWrpFmPortDev;

typedef struct {
	struct device *dev;
	int id;
	int irq, err_irq;
	uint64_t fmBaseAddr, fmPhysBaseAddr, fmMemSize;
	uint64_t fmMuramBaseAddr, fmMuramPhysBaseAddr, fmMuramMemSize;
	uint64_t fmVspBaseAddr, fmVspPhysBaseAddr, fmVspMemSize;
	struct { struct { unsigned int fmClkFreq; } param; } fmDevSettings;
	bool prsActive, kgActive, ccActive, plcrActive, pcdActive;
	int defPcd;
	int hcCh;
	bool active;
	t_Handle h_Dev;
	t_LnxWrpFmPortDev hcPort;
	t_LnxWrpFmPortDev opPorts[FM_MAX_NUM_OF_OH_PORTS - 1];
	t_LnxWrpFmPortDev rxPorts[FM_MAX_NUM_OF_1G_RX_PORTS + FM_MAX_NUM_OF_10G_RX_PORTS];
	t_LnxWrpFmPortDev txPorts[FM_MAX_NUM_OF_1G_TX_PORTS + FM_MAX_NUM_OF_10G_TX_PORTS];
} t_LnxWrpFmDev;

static bool fm_has_err_a050385;
static int fm_devs;

/* The board: an FMan node with its platform device and clock, and one port
 * node under it. Each node starts with the one reference its device holds. */
static struct device_node fm_node = { .full_name = "/soc/fman@1a00000",
				       .compatible = "fsl,fman", .refs = 1 };
static struct device_node port_node = { .full_name = "/soc/fman@1a00000/port@88000",
					.compatible = "fsl,fman-port-1g-rx", .refs = 1,
					.parent = &fm_node, .cell_index = 0x08 };
static struct platform_device fm_pdev = { { .of_node = &fm_node } };
static struct platform_device port_pdev = { { .of_node = &port_node } };
static t_LnxWrpFmDev fm_wrapper;
static struct clk fm_clk;
static bool fm_has_device, fm_has_clock;

static void use(const struct device_node *np) { assert(np->refs > 0); }
static struct device_node *of_node_get(struct device_node *np) { if (np) np->refs++; return np; }
static void of_node_put(struct device_node *np) { if (np) { assert(np->refs > 0); np->refs--; } }
static struct device_node *of_get_parent(const struct device_node *np) { return of_node_get(np->parent); }
static struct device_node *of_get_next_child(const struct device_node *np, struct device_node *prev)
{
	(void)np;
	of_node_put(prev);
	return NULL;
}
#define for_each_child_of_node(parent, child) \
	for (child = of_get_next_child(parent, NULL); child; child = of_get_next_child(parent, child))
static const void *of_get_property(const struct device_node *np, const char *name, int *lenp)
{
	use(np);
	*lenp = sizeof(uint32_t);
	if (!strcmp(name, "cell-index"))
		return np->has_cell_index ? &np->cell_index : NULL;
	if (!strcmp(name, "fsl,qman-channel-id"))
		return &np->channel;
	return NULL;
}
static bool of_property_read_bool(const struct device_node *np, const char *name)
{
	(void)name;
	use(np);
	return false;
}
static bool of_device_is_compatible(const struct device_node *np, const char *compat)
{
	use(np);
	return !strcmp(np->compatible, compat);
}
static const struct of_device_id *of_match_node(const struct of_device_id *ids, const struct device_node *np)
{
	(void)ids; (void)np;
	return NULL;
}
static int of_address_to_resource(struct device_node *np, int i, struct resource *res)
{
	(void)i;
	use(np);
	*res = (struct resource){ 0x1a00000, 0x1afffff };
	return 0;
}
static int of_irq_to_resource(struct device_node *np, int i, struct resource *res)
{
	(void)res;
	use(np);
	return 40 + i;
}
static struct platform_device *of_find_device_by_node(struct device_node *np)
{
	use(np);
	assert(np == &fm_node);
	if (!fm_has_device)
		return NULL;
	fm_pdev.dev.refs++;
	return &fm_pdev;
}
static void put_device(struct device *dev) { assert(dev->refs > 0); dev->refs--; }
static void *dev_get_drvdata(const struct device *dev) { return dev->drvdata; }
static struct clk *of_clk_get(struct device_node *np, int i)
{
	(void)i;
	use(np);
	if (!fm_has_clock)
		return ERR_PTR(-2);
	fm_clk.refs++;
	return &fm_clk;
}
static unsigned long clk_get_rate(struct clk *clk) { assert(clk->refs > 0); return clk->rate; }
static void clk_put(struct clk *clk) { assert(clk->refs > 0); clk->refs--; }
static t_LnxWrpFmDev *CreateFmDev(uint8_t id)
{
	(void)id;
	fm_devs++;
	return calloc(1, sizeof(t_LnxWrpFmDev));
}
static void DestroyFmDev(t_LnxWrpFmDev *p) { fm_devs--; free(p); }
static int qman_affine_cpus(void) { return 0; }
static int cpumask_first(int mask) { return mask; }
static int qman_affine_channel(int cpu) { return cpu + 1; }

#include "fman_of_refs.inc"

static void assert_balanced(void)
{
	assert(fm_node.refs == 1 && port_node.refs == 1);
	assert(fm_pdev.dev.refs == 0 && fm_clk.refs == 0);
}

static t_LnxWrpFmDev *read_fm(bool cell_index, bool clock, unsigned long rate)
{
	t_LnxWrpFmDev *got;

	fm_node.has_cell_index = cell_index;
	fm_has_clock = clock;
	fm_clk.rate = rate;
	got = ReadFmDevTreeNode(&fm_pdev);
	assert_balanced();
	assert(fm_devs == (got != NULL));
	return got;
}

static t_LnxWrpFmPortDev *read_port(bool device, bool bound, bool cell_index)
{
	t_LnxWrpFmPortDev *got;

	fm_has_device = device;
	fm_pdev.dev.drvdata = bound ? &fm_wrapper : NULL;
	port_node.has_cell_index = cell_index;
	got = ReadFmPortDevTreeNode(&port_pdev);
	assert_balanced();
	return got;
}

int main(void)
{
	t_LnxWrpFmDev *fm;

	assert(!read_fm(false, true, 600000000));
	assert(!read_fm(true, false, 0));
	/* A clock whose rate reads as zero, and the normal probe. */
	assert(!read_fm(true, true, 0));
	fm = read_fm(true, true, 600000000);
	assert(fm && fm->fmDevSettings.param.fmClkFreq == 600 && fm->active);
	DestroyFmDev(fm);

	/* An FMan node without a platform device refuses the port. */
	assert(!read_port(false, false, true));
	/* FMan's probe failed: no driver data. */
	assert(!read_port(true, false, true));
	/* A port node that fails its own checks. */
	assert(!read_port(true, true, false));
	assert(read_port(true, true, true) == &fm_wrapper.rxPorts[0]);
	assert(fm_wrapper.rxPorts[0].active);
	puts("FMan OF references");
	return 0;
}
