/* When tc first reaches CDX, compiled from cdx_main.c's module init and
 * cdx_htb.c's own (cdx_init_order.inc).
 *
 * The netdev's ndo_setup_tc is tc's way into the module: a clsact qdisc added
 * once it is registered binds a filter callback on a block, which stays on
 * the block's list until tc unbinds it. A module whose init fails is freed
 * whatever references it holds (do_init_module()), so a callback bound before
 * a later step failed would be called in freed text. The ndo therefore has to
 * be registered after every step that can fail. Every step is a stub that can
 * be made to fail; the test fails each in turn and asks whether any failable
 * step ran with the ndo registered.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define __init
#define ENOMEM 12
#define EIO 5
#define EBUSY 16
#define KERN_INFO ""
#define KERN_ERR ""
#define KERN_WARNING ""
#define printk(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define pr_warn(...) printk(__VA_ARGS__)
#define GFP_KERNEL 0
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define CFG_WIFI_OFFLOAD
#define DPA_IPSEC_OFFLOAD

/* One failure at a time, counted over the failable steps in the order they
 * run; -1 fails none. */
static int fail_at = -1, failable;
static unsigned failable_registered;

struct net_device;
enum tc_setup_type { TC_SETUP_BLOCK };
typedef int (*dpa_setup_tc_handler)(struct net_device *, enum tc_setup_type, void *);
static dpa_setup_tc_handler registered_ndo;

static bool fails(void)
{
	/* The invariant: nothing that can still fail runs once tc can bind. */
	failable_registered += !!registered_ndo;
	return failable++ == fail_at;
}
static int step(void) { return fails() ? -EIO : 0; }

/* The driver's registrations. */
static int cdx_setup_tc(struct net_device *dev, enum tc_setup_type type, void *data)
{
	(void)dev; (void)type; (void)data;
	return 0;
}
static int dpa_register_setup_tc(dpa_setup_tc_handler handler)
{
	if (fails())
		return -EBUSY;
	assert(!registered_ndo);
	registered_ndo = handler;
	return 0;
}
struct dpa_qdisc_ops { int unused; };
static const struct dpa_qdisc_ops cdx_htb_qdisc_ops;
static const struct dpa_qdisc_ops *qdisc_ops;
static int dpa_register_qdisc_ops(const struct dpa_qdisc_ops *ops)
{
	if (fails())
		return -EBUSY;
	qdisc_ops = ops;
	return 0;
}
static inline void dpa_unregister_qdisc_ops(void) { qdisc_ops = NULL; }

/* What cdx_htb_init() publishes, the ports' trees, as stubs. */
struct list_head { struct list_head *next, *prev; };
#define INIT_LIST_HEAD(h) ((h)->next = (h)->prev = (h))
struct mutex { int held; };
static struct mutex cdx_htb_mutex;
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held = 1; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held = 0; }
struct cdx_htb_port { struct list_head classes; };
static struct cdx_htb_port cdx_htb_ports[4];
static void cdx_htb_publish(struct cdx_htb_port *port) { (void)port; }
static void cdx_htb_levels_update(void) { }

/* The module's own state and steps. */
#define MAX_CDX_INIT_FUNCTIONS 64
typedef void (*cdx_deinit_func)(void);
static unsigned init_level;
static cdx_deinit_func deinit_fn[MAX_CDX_INIT_FUNCTIONS];
static void register_cdx_deinit_func(cdx_deinit_func func) { deinit_fn[init_level++] = func; }
struct _cdx_info { int unused; };
static struct _cdx_info *cdx_info;
static void *kzalloc(size_t size, int flags)
{
	(void)flags;
	return fails() ? NULL : calloc(1, size);
}
static unsigned deinits;
/* What a failed init runs: its first act gives the ndo up (cdx_htb_exit()). */
static void cdx_module_deinit(void)
{
	registered_ndo = NULL;
	qdisc_ops = NULL;
	free(cdx_info);
	cdx_info = NULL;
	deinits++;
}
static int cdx_check_fman_firmware(void) { return step(); }
static int cdx_ctl_init(void) { return step(); }
static void cdx_ctl_exit(void) { }
static int cdx_init_device(void) { return step(); }
static int cdx_flowtable_guard_init(void) { return step(); }
static void cdx_flowtable_guard_exit(void) { }
static void dpa_cfg_deinit(void) { }
static int cdx_ctrl_init(struct _cdx_info *info) { assert(info); return step(); }
static int devman_init_linux_stats(void) { return step(); }
static int cdx_driver_init(void) { return step(); }
static int dpa_cfg_install(void) { return step(); }
static int cdx_init_frag_module(void) { return step(); }
/* Not fatal when they fail, so not counted among the failable steps. */
static int cdx_init_fqid_procfs(void) { return 0; }
static void cdx_deinit_fqid_procfs(void) { }
static int dpaa_vwd_init(void) { return -ENOMEM; }
static int cdx_wg_init(void) { return -ENOMEM; }
static int cdx_dpa_ipsec_init(void) { return -ENOMEM; }
static int cdx_detour_init(void) { return 0; }
static void cdx_portal_faults_init(void) { }
static void cdx_pool_faults_init(void) { }

/* Where cdx_htb.c registers the ndo, if not in cdx_htb_init(). */
int cdx_htb_start(void);

#include "cdx_init_order.inc"

static int run(int fault)
{
	int rc;

	fail_at = fault;
	failable = 0;
	registered_ndo = NULL;
	qdisc_ops = NULL;
	deinits = 0;
	rc = cdx_module_init();
	return rc;
}

int main(void)
{
	int steps, k, rc;

	/* A clean start serves tc, and nothing that could fail ran after the
	 * ndo was registered. */
	rc = run(-1);
	assert(!rc && registered_ndo == cdx_setup_tc && qdisc_ops && !deinits);
	assert(!failable_registered);
	steps = failable;
	free(cdx_info);
	cdx_info = NULL;
	for (k = 0; k < steps; k++) {
		rc = run(k);
		/* Each failure fails the module, the ndo given up if it had been
		 * taken -- and it never had, for no failable step ran with it. */
		assert(rc < 0 && !registered_ndo && !cdx_info);
	}
	assert(!failable_registered);
	printf("CDX init order: %d failure points passed\n", steps);
	return 0;
}
