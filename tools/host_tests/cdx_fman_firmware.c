/* cdx's FMan firmware check against an FMan device in each state it can be
 * found in at module load, compiled from cdx_main.c's cdx_check_fman_firmware()
 * and the SDK wrapper's fm_bind(), fm_unbind() and fm_get_fw_rev()
 * (cdx_fman_firmware.inc).
 *
 * An fsl,fman node can have a platform device whose driver never bound it
 * (its probe failed or has not run): fm_bind() then finds no driver data.
 * The check has to refuse the load cleanly there, and every case has to give
 * back each device reference it took.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define ENODEV 19
#define EIO 5
#define pr_err(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define pr_info(...) ((void)snprintf(NULL, 0, __VA_ARGS__))

typedef uint8_t u8;
typedef uint16_t u16;
typedef void *t_Handle;
typedef int t_Error;
#define E_OK 0

struct device { void *drvdata; int refs; };
struct device_node { int refs; };
struct platform_device { struct device dev; };
struct fm;
struct fm_port;

typedef struct {
	struct device *dev;
	bool active;
	t_Handle h_Dev;
} t_LnxWrpFmDev;

typedef struct { u16 packageRev; u8 majorRev; u8 minorRev; } t_FmCtrlCodeRevisionInfo;

static struct device_node fman_node;
static struct platform_device fman_pdev;
static t_LnxWrpFmDev fman_wrapper;
static bool node_present, pdev_present;
static u16 fw_package;

static struct device_node *of_find_compatible_node(struct device_node *from,
						   const char *type, const char *compat)
{
	(void)from; (void)type; (void)compat;
	if (!node_present)
		return NULL;
	fman_node.refs++;
	return &fman_node;
}
static void of_node_put(struct device_node *np) { if (np) np->refs--; }
static struct platform_device *of_find_device_by_node(struct device_node *np)
{
	assert(np == &fman_node && np->refs > 0);
	if (!pdev_present)
		return NULL;
	fman_pdev.dev.refs++;
	return &fman_pdev;
}
static struct device *get_device(struct device *dev) { if (dev) dev->refs++; return dev; }
static void put_device(struct device *dev) { if (dev) dev->refs--; }
static void *dev_get_drvdata(const struct device *dev) { return dev->drvdata; }
static t_Error FM_GetFmanCtrlCodeRevision(t_Handle h, t_FmCtrlCodeRevisionInfo *rv)
{
	assert(h);
	rv->packageRev = fw_package;
	rv->majorRev = 10;
	rv->minorRev = 1;
	return E_OK;
}

#include "cdx_fman_firmware.inc"

static int check(bool node, bool pdev, bool bound, bool active, u16 pkg)
{
	int rc;

	node_present = node;
	pdev_present = pdev;
	fw_package = pkg;
	fman_wrapper = (t_LnxWrpFmDev){ .dev = &fman_pdev.dev, .active = active,
					.h_Dev = active ? &fman_wrapper : NULL };
	fman_pdev.dev.drvdata = bound ? &fman_wrapper : NULL;
	rc = cdx_check_fman_firmware();
	/* Whatever the outcome, every reference taken is given back. */
	assert(fman_node.refs == 0);
	assert(fman_pdev.dev.refs == 0);
	return rc;
}

int main(void)
{
	assert(check(false, false, false, false, 0) == -ENODEV);
	/* Module init is never retried, so neither refusal may defer: an
	 * EPROBE_DEFER would reach modprobe as errno 517. */
	assert(check(true, false, false, false, 0) == -ENODEV);
	/* The device exists but FMan's driver has not bound it. */
	assert(check(true, true, false, false, 0) == -ENODEV);
	/* Bound, but its initialisation did not complete. */
	assert(check(true, true, true, false, 0) == -ENODEV);
	assert(check(true, true, true, true, CDX_MIN_FW_PACKAGE - 1) == -ENODEV);
	assert(check(true, true, true, true, CDX_MIN_FW_PACKAGE) == 0);
	/* A port device its driver has not bound: fm_port_bind() keeps no
	 * reference either. */
	fman_pdev.dev.drvdata = NULL;
	assert(!fm_port_bind(&fman_pdev.dev) && fman_pdev.dev.refs == 0);
	puts("CDX FMan firmware check");
	return 0;
}
