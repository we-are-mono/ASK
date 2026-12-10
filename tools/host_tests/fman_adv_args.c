/* The SDK FMan wrapper's extended-args readers against counted nodes,
 * compiled from lnxwrp_fm.c's GetFmAdvArgsDevTreeNode() and
 * CheckNConfigFmAdvArgs() and lnxwrp_fm_port.c's
 * GetFmPortAdvArgsDevTreeNode(), CheckNConfigFmPortAdvArgs() and
 * CheckNSetFmPortAdvArgs() (fman_adv_args.inc).
 *
 * The board's DTS carries fman0-extended-args with a child per port, so the
 * readers run at every FMan and port probe. Each holds the FMan's
 * extended-args node, and the port readers the port's too, while they read
 * its properties; whatever a property or a configuration call does, each
 * reader has to give back every node it holds, and say whether it failed.
 *
 * Every fallible step -- a property of the wrong length, a dma-aid-mode it
 * does not know, a configuration call refusing -- is failed in turn
 * (fail_at), until a run reaches none.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define unlikely(x) (x)
#define WARN_ON(x) (x)
#define be32_to_cpu(x) (x)
#define UNUSED(x) ((void)(x))

typedef void *t_Handle;
typedef uint32_t t_Error;

/* error_ext.h's: an error code carries the module it was raised in. */
#define MODULE_FM 0x00010000
#define __ERR_MODULE__ MODULE_FM
#define E_OK 0
#define E_INVALID_STATE 0x0003
#define E_INVALID_HANDLE 0x0004
#define E_INVALID_VALUE 0x0006
#define ERROR_CODE(_err) ((((uint32_t)_err) & 0x0000FFFF) | __ERR_MODULE__)
#define GET_ERROR_TYPE(_errcode) ((_errcode) & 0x0000FFFF)
#define NO_MSG ("")
static int reports;
#define REPORT_ERROR(_level, _err, _vmsg) \
	do { reports++; (void)GET_ERROR_TYPE(_err); } while (0)
#define RETURN_ERROR(_level, _err, _vmsg) \
	do { REPORT_ERROR(_level, (_err), _vmsg); return ERROR_CODE(_err); } while (0)

#define INTG_MAX_NUM_OF_FM 2
#define FM_MAX_NUM_OF_1G_RX_PORTS 6
#define FM_MAX_NUM_OF_10G_RX_PORTS 2
#define FM_MAX_NUM_OF_1G_TX_PORTS 6
#define FM_MAX_NUM_OF_10G_TX_PORTS 2

typedef enum e_FmPortType {
	e_FM_PORT_TYPE_OH_OFFLINE_PARSING, e_FM_PORT_TYPE_RX, e_FM_PORT_TYPE_RX_10G,
	e_FM_PORT_TYPE_TX, e_FM_PORT_TYPE_TX_10G, e_FM_PORT_TYPE_OH_HOST_COMMAND
} e_FmPortType;
enum { E_FMAN_DMA_AID_OUT_PORT_ID, E_FMAN_DMA_AID_OUT_TNUM };

typedef struct t_FmPortRsrc { uint32_t num; uint32_t extra; } t_FmPortRsrc;
typedef struct t_FmExtPools { uint8_t numOfPoolsUsed; uint32_t pools[8]; } t_FmExtPools;
typedef struct t_FmBufferPrefixContent { uint16_t privDataSize; } t_FmBufferPrefixContent;
typedef struct t_FmPortVSPAllocParams {
	uint8_t numOfProfiles;
	uint8_t dfltRelativeId;
	t_Handle h_FmTxPort;
} t_FmPortVSPAllocParams;
typedef struct t_FmVspParams {
	t_Handle h_Fm;
	t_FmExtPools extBufPools;
	struct { e_FmPortType portType; uint8_t portId; } portParams;
	uint8_t relativeProfileId;
	uint8_t liodnOffset;
} t_FmVspParams;

typedef struct {
	t_Handle h_Dev;
	t_Handle h_LnxWrpFmDev;
	t_Handle h_DfltVsp;
	uint16_t rxBufEndMargin;
	t_FmExtPools opExtPools;
	t_FmBufferPrefixContent buffPrefixContent;
	struct {
		struct {
			e_FmPortType portType;
			uint8_t portId;
			union {
				struct { uint8_t liodnOffset; t_FmExtPools extBufPools; } rxParams;
			} specificParams;
		} param;
		bool frag_enabled;
	} settings;
} t_LnxWrpFmPortDev;

typedef struct {
	uint8_t id;
	t_Handle h_Dev;
	t_LnxWrpFmPortDev rxPorts[FM_MAX_NUM_OF_1G_RX_PORTS + FM_MAX_NUM_OF_10G_RX_PORTS];
	t_LnxWrpFmPortDev txPorts[FM_MAX_NUM_OF_1G_TX_PORTS + FM_MAX_NUM_OF_10G_TX_PORTS];
} t_LnxWrpFmDev;

/* The tree: fman0-extended-args, cell-index 0, with three port children.
 * Each node starts with the one reference the tree holds. */
struct device_node {
	const char *full_name;
	const char *compatible;
	int refs;
	uint32_t cell_index;
	struct device_node *children[3];
};
static struct device_node port_rx = { .full_name = "/fman0-extended-args/port@1",
	.compatible = "fsl,fman-port-1g-rx-extended-args", .refs = 1, .cell_index = 1 };
static struct device_node port_op = { .full_name = "/fman0-extended-args/port@2",
	.compatible = "fsl,fman-port-op-extended-args", .refs = 1, .cell_index = 2 };
static struct device_node port_tx = { .full_name = "/fman0-extended-args/port@3",
	.compatible = "fsl,fman-port-1g-tx-extended-args", .refs = 1, .cell_index = 1 };
static struct device_node fm_adv = { .full_name = "/fman0-extended-args",
	.compatible = "fsl,fman-extended-args", .refs = 1, .cell_index = 0,
	.children = { &port_rx, &port_op, &port_tx } };
static bool fm_adv_present = true;

static int step, fail_at = -1;
/* Whether this fallible step is the one the run fails. */
static bool fault(void) { return step++ == fail_at; }

static void use(const struct device_node *np) { assert(np->refs > 0); }
static struct device_node *of_node_get(struct device_node *np) { if (np) np->refs++; return np; }
static void of_node_put(struct device_node *np) { if (np) { assert(np->refs > 0); np->refs--; } }
static struct device_node *of_find_compatible_node(struct device_node *from, const char *type,
						    const char *compat)
{
	assert(!type && !strcmp(compat, "fsl,fman-extended-args"));
	of_node_put(from);
	return !from && fm_adv_present ? of_node_get(&fm_adv) : NULL;
}
#define for_each_compatible_node(dn, type, compatible) \
	for (dn = of_find_compatible_node(NULL, type, compatible); dn; \
	     dn = of_find_compatible_node(dn, type, compatible))
static struct device_node *of_get_next_child(const struct device_node *np, struct device_node *prev)
{
	size_t i = 0;

	use(np);
	if (prev)
		while (np->children[i++] != prev)
			;
	of_node_put(prev);
	return i < 3 ? of_node_get(np->children[i]) : NULL;
}
#define for_each_child_of_node(parent, child) \
	for (child = of_get_next_child(parent, NULL); child; child = of_get_next_child(parent, child))
static bool of_device_is_compatible(const struct device_node *np, const char *compat)
{
	use(np);
	return !strcmp(np->compatible, compat);
}

/* Every extended-args property, well formed unless its read is the step
 * that fails. */
static const char *dma_aid_mode = "port";
static const uint32_t pair[2] = { 4, 2 };
static const void *of_get_property(const struct device_node *np, const char *name, int *lenp)
{
	static const char *const pairs[] = { "num-tnums", "num-dmas", "fifo-size", "vsp-window" };
	static const char *const singles[] = { "total-fifo-size", "tnum-aging-period",
					       "errors-to-discard", "cell-index" };
	size_t i;

	use(np);
	if (!strcmp(name, "dma-aid-mode")) {
		*lenp = 5;
		return fault() ? "bogus" : dma_aid_mode;
	}
	for (i = 0; i < 4; i++)
		if (!strcmp(name, pairs[i])) {
			*lenp = fault() ? 4 : 8;
			return pair;
		}
	for (i = 0; i < 4; i++)
		if (!strcmp(name, singles[i])) {
			if (i == 3) {
				*lenp = 4;
				return &np->cell_index;
			}
			*lenp = fault() ? 8 : 4;
			return pair;
		}
	assert(!"an extended-args property this harness does not know");
	return NULL;
}

/* The configuration calls, each refusing when it is the step that fails. */
static t_Error configured(void) { return fault() ? ERROR_CODE(E_INVALID_STATE) : E_OK; }
static t_Error FM_ConfigDmaAidMode(t_Handle h, int mode) { return configured(); }
static t_Error FM_ConfigTotalFifoSize(t_Handle h, uint32_t size) { return configured(); }
static t_Error FM_ConfigTnumAgingPeriod(t_Handle h, uint16_t period) { return configured(); }
static t_Error FM_PORT_ConfigNumOfTasks(t_Handle h, t_FmPortRsrc *r) { return configured(); }
static t_Error FM_PORT_ConfigNumOfOpenDmas(t_Handle h, t_FmPortRsrc *r) { return configured(); }
static t_Error FM_PORT_ConfigSizeOfFifo(t_Handle h, t_FmPortRsrc *r) { return configured(); }
static t_Error FM_PORT_ConfigErrorsToDiscard(t_Handle h, uint32_t e) { return configured(); }
static t_Error FM_PORT_VSPAlloc(t_Handle h, t_FmPortVSPAllocParams *p) { return configured(); }
static int vsp;
static t_Handle FM_VSP_Config(t_FmVspParams *p) { return fault() ? NULL : &vsp; }
static t_Error FM_VSP_ConfigBufferPrefixContent(t_Handle h, t_FmBufferPrefixContent *c) { return configured(); }
static t_Error FM_VSP_ConfigBufEndMargin(t_Handle h, uint16_t margin) { return configured(); }
static t_Error FM_VSP_Init(t_Handle h) { return configured(); }

#include "fman_adv_args.inc"

static t_LnxWrpFmDev fm = { .id = 0 };
static t_LnxWrpFmPortDev port;

static void assert_balanced(void)
{
	assert(fm_adv.refs == 1 && port_rx.refs == 1 && port_op.refs == 1 && port_tx.refs == 1);
}

/* Runs `reader` failing each fallible step in turn: every run that failed a
 * step reports an error, every run gives back every node, and the run that
 * failed none succeeds. Returns how many steps there were. */
static int sweep(t_Error (*reader)(void))
{
	int steps;

	for (fail_at = 0;; fail_at++) {
		t_Error err;

		step = 0;
		reports = 0;
		err = reader();
		assert_balanced();
		if (step <= fail_at) {
			assert(err == E_OK && !reports);
			break;
		}
		assert(err != E_OK && GET_ERROR_TYPE(err) != E_OK && reports);
	}
	steps = fail_at;
	fail_at = -1;
	return steps;
}

static t_Error fm_reader(void) { return CheckNConfigFmAdvArgs(&fm); }
static t_Error port_config(void) { return CheckNConfigFmPortAdvArgs(&port); }
static t_Error port_set(void) { return CheckNSetFmPortAdvArgs(&port); }

static void port_reset(e_FmPortType type, uint8_t id, bool pools)
{
	port = (t_LnxWrpFmPortDev){ .h_LnxWrpFmDev = &fm, .rxBufEndMargin = 64 };
	port.settings.param.portType = type;
	port.settings.param.portId = id;
	port.opExtPools.numOfPoolsUsed = pools;
}

int main(void)
{
	/* The FMan's: dma-aid-mode, either value, then total-fifo-size and
	 * tnum-aging-period, each property read and each call failed. */
	assert(sweep(fm_reader) == 6);
	dma_aid_mode = "tnum";
	assert(sweep(fm_reader) == 6);

	/* A port's resources: four properties, each read and its call. */
	port_reset(e_FM_PORT_TYPE_RX, 1, false);
	assert(sweep(port_config) == 8);
	/* Its storage profiles: the window, the allocation, the default
	 * profile and its three configuration calls. */
	assert(sweep(port_set) == 6);
	assert(port.h_DfltVsp == &vsp);
	/* An offline port without pools allocates profiles and stops there; a
	 * TX port reads the window and stops. */
	port_reset(e_FM_PORT_TYPE_OH_OFFLINE_PARSING, 2, false);
	assert(sweep(port_config) == 8);
	assert(sweep(port_set) == 2);
	port_reset(e_FM_PORT_TYPE_OH_OFFLINE_PARSING, 2, true);
	assert(sweep(port_set) == 5);
	port_reset(e_FM_PORT_TYPE_TX, 1, false);
	assert(sweep(port_set) == 1);

	/* A port the extended args do not name, and an FMan without them. */
	port_reset(e_FM_PORT_TYPE_RX, 5, false);
	assert(sweep(port_config) == 0 && sweep(port_set) == 0);
	fm_adv_present = false;
	assert(sweep(fm_reader) == 0);
	port_reset(e_FM_PORT_TYPE_RX, 1, false);
	assert(sweep(port_config) == 0 && sweep(port_set) == 0);
	puts("FMan extended args");
	return 0;
}
