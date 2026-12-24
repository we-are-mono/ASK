/* A DPAA netdev's open, compiled from the kernel source: the SDK's port
 * enable through dpa_start() to the ndo_open.
 *
 * An open can fail: a port its owner holds fenced (FM_PORT_SetFenced())
 * refuses to enable, a MAC may not start, a PHY may be taken. Such an open has
 * to leave the netdev as it found it -- NAPI off, the PHY let go, every port
 * disabled -- and say so with an errno, so that the next open, once the port
 * may start, works. Here enabling a NAPI already enabled fails an assertion,
 * as the kernel's BUG_ON in napi_enable() does, and connecting a PHY already
 * attached fails with -EBUSY, as phy_attach_direct() does.
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ARRAY_SIZE(a)		(sizeof(a) / sizeof((a)[0]))
#ifndef __cold
#define __cold
#endif
#define EXPORT_SYMBOL(sym)	extern int __unused_##sym
#define netif_msg_ifup(priv)	0
#define netif_msg_ifdown(priv)	0
#define netdev_err(...)		((void)0)
#define netdev_warn(...)	((void)0)
#define netdev_dbg(...)		((void)0)
#define dev_warn_ratelimited(...) ((void)0)
#define msleep(ms)		((void)0)
#define unlikely(x)		(x)
#define of_node_put(np)		((void)(np))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))

/* The SDK's error codes: a module in the upper half, the type -- an errno's
 * value, E_BUSY being EBUSY -- in the lower. Any module will do. */
typedef uint32_t t_Error;
#define __ERR_MODULE__		0x00110000u

/* A port as the SDK keeps it: enabled, fenced against enables, and
 * verifying L4 checksums -- or refusing to change that. */
struct port { bool enabled, fenced, l4csum, fixed_l4csum; };
struct fm_port;
typedef struct { void *h_Dev; } t_LnxWrpFmPortDev;

struct net_device { bool tx_started; struct phy_device *phydev; };
struct device_node { bool sfp, in_band; };
struct fixed_phy_status { bool link; };
struct phy_device { struct net_device *attached_dev; bool locked; };
typedef uint32_t u32;
#define __iomem
struct memac_regs { u32 ievent; };
struct device { int *driver; struct mac_device *data; };
static struct { int driver; } mac_driver;
struct mac_device {
	struct device *dev;
	struct memac_regs *vaddr;
	struct fm_port *port_dev[2];
	struct device_node *phy_node;
	struct fixed_phy_status *fixed_link;
	struct phy_device *phy_dev;
	int (*init_phy)(struct net_device *net_dev, struct mac_device *mac_dev);
	int (*start)(struct mac_device *mac_dev);
	int (*stop)(struct mac_device *mac_dev);
};
/* The port's delayed work, run one poll at a time. */
struct work_struct { void (*func)(struct work_struct *); };
struct delayed_work { struct work_struct work; bool queued; };
#define INIT_DELAYED_WORK(dw, fn) ((dw)->work.func = (fn))
#define queue_delayed_work(wq, dw, delay) ((dw)->queued = true)
#define cancel_delayed_work_sync(dw) ((dw)->queued = false)
#define to_delayed_work(w) container_of(w, struct delayed_work, work)
struct dpa_priv_s {
	struct net_device *net_dev;
	struct mac_device *mac_dev;
	bool napi;
	struct delayed_work sfp_work;
	struct device_node *sfp_socket, *sfp_mdio;
	struct device *sfp_mac;
	int sfp_read_error, sfp_carrier_error;
	uint64_t sfp_binding;
	bool sfp_c45, sfp_up, sfp_down_pending;
};

static struct dpa_priv_s priv;
static void *netdev_priv(const struct net_device *dev) { (void)dev; return &priv; }
/* Every NAPI context of the netdev, as one: the kernel's BUG_ON. */
static void dpaa_eth_napi_enable(struct dpa_priv_s *p) { assert(!p->napi); p->napi = true; }
static void dpaa_eth_napi_disable(struct dpa_priv_s *p) { assert(p->napi); p->napi = false; }
static void netif_tx_start_all_queues(struct net_device *dev) { dev->tx_started = true; }
static void netif_tx_stop_all_queues(struct net_device *dev) { dev->tx_started = false; }
static bool netif_running(struct net_device *dev) { return dev->tx_started; }
static void dpa_update_eth_if(struct dpa_priv_s *p) { (void)p; }

static struct phy_device phy;
static bool fixed_carrier = true, carrier_at_disconnect, fail_down;
/* memac_init_phy(): of_phy_connect() turns phy_attach_direct()'s -EBUSY
 * ("PHY already attached") into NULL, answered as -ENODEV. */
static int init_phy(struct net_device *dev, struct mac_device *mac)
{
	if (phy.attached_dev)
		return -ENODEV;
	phy.attached_dev = dev;
	dev->phydev = mac->phy_dev = &phy;
	return 0;
}
static void phy_disconnect(struct phy_device *p)
{
	assert(p->attached_dev && !priv.sfp_work.queued && !p->locked);
	carrier_at_disconnect = fixed_carrier;
	p->attached_dev->phydev = NULL;
	p->attached_dev = NULL;
}
static int mac_start_result;
#define fm_mac_enable(handle) mac_start_result
#define fm_mac_disable(handle) 0
static bool phy_is_pseudo_fixed_link(struct phy_device *p)
{
	return p == &phy && priv.mac_dev->fixed_link;
}
static void phy_lock_mdio_bus(struct phy_device *p) { assert(!p->locked); p->locked = true; }
static void phy_unlock_mdio_bus(struct phy_device *p) { assert(p->locked); p->locked = false; }
static void phy_trigger_machine(struct phy_device *p) { assert(!p->locked && p->attached_dev); }
static void phy_stop(struct phy_device *p) { assert(p->attached_dev && !priv.sfp_work.queued); }

bool of_property_present(const struct device_node *np, const char *name)
{
	assert(!strcmp(name, "sfp"));
	return np->sfp;
}

int of_property_match_string(const struct device_node *np, const char *name,
			     const char *value)
{
	assert(!strcmp(name, "managed") && !strcmp(value, "in-band-status"));
	return np->in_band ? 0 : -EINVAL;
}

/* OF registers an explicit fixed link up. For in-band status, model a
 * link already up on reopen. The MAC holds a separate copy of the status. */
int fixed_phy_change_carrier(struct net_device *dev, bool up)
{
	assert(phy.attached_dev == dev && phy.locked && priv.mac_dev->fixed_link);
	if (!up && fail_down) {
		fail_down = false;
		return -EIO;
	}
	fixed_carrier = up;
	return 0;
}
static void phy_start(struct phy_device *p)
{
	assert(p == &phy && p->attached_dev);
	if (priv.mac_dev->fixed_link)
		puts(fixed_carrier ? "up" : "down");
}

/* An empty cage need not have cleared the last PCS link indication.
 * The driver must leave the PCS alone until a module is present. */
static int module_present, pcs_link;
static struct memac_regs regs;
#define get_device(dev) (dev)
#define put_device(dev) ((void)(dev))
#define device_trylock(dev) true
#define device_unlock(dev) ((void)(dev))
#define device_is_bound(dev) ((dev)->driver != NULL)
#define dev_get_drvdata(dev) ((dev)->data)
static u32 ioread32be(u32 *event)
{
	assert(priv.sfp_c45 && event == &regs.ievent);
	return *event;
}
static void iowrite32be(u32 mask, u32 *event) { *event &= ~mask; }
static uint64_t socket_binding = 1;
static bool rebind_during_read;
static int dpa_sfp_get_nodes(struct dpa_priv_s *p)
{
	p->sfp_socket = p->mac_dev->phy_node;
	return 0;
}
typedef uint64_t u64;
static int sfp_read_presence(struct device_node *np, u64 *binding)
{
	assert(np->sfp);
	*binding = socket_binding;
	return module_present;
}
static int dpa_sfp_pcs_link(struct dpa_priv_s *p)
{
	assert(p->sfp_socket && module_present > 0);
	if (rebind_during_read) {
		socket_binding++;
		rebind_during_read = false;
	}
	return pcs_link;
}

static void poll_sfp(int present, int link)
{
	struct delayed_work *dw = &priv.sfp_work;

	module_present = present;
	pcs_link = link;
	if (dw->queued) {
		dw->queued = false;
		dw->work.func(&dw->work);
	}
	puts(fixed_carrier ? "up" : "down");
}

/* Defined after the error macros below are lifted. */
static t_Error FM_PORT_Enable(void *h);
static t_Error FM_PORT_Disable(void *h);
static t_Error FM_PORT_SetRxL4ChecksumVerify(void *h, bool enable);

#include "dpaa_open_production.inc"

static t_Error FM_PORT_Enable(void *h)
{
	struct port *p = h;

	if (p->fenced)
		return ERROR_CODE(EBUSY);
	p->enabled = true;
	return 0;
}
static t_Error FM_PORT_Disable(void *h) { ((struct port *)h)->enabled = false; return 0; }
static t_Error FM_PORT_SetRxL4ChecksumVerify(void *h, bool enable)
{
	struct port *p = h;

	if (p->fixed_l4csum)
		return ERROR_CODE(EIO);
	p->l4csum = enable;
	return 0;
}

/* Rx first, then Tx, as the SDK lists a MAC's ports. */
static struct port ports[2];
static t_LnxWrpFmPortDev wrappers[2] = { { &ports[0] }, { &ports[1] } };
static struct mac_device mac = {
	.vaddr = &regs,
	.port_dev = { (struct fm_port *)&wrappers[0], (struct fm_port *)&wrappers[1] },
	.init_phy = init_phy,
	.start = start,
	.stop = stop,
};
static struct net_device netdev, other;

static bool closed(void)
{
	return !priv.napi && !phy.attached_dev && !mac.phy_dev && !priv.sfp_socket &&
	       !ports[0].enabled && !ports[1].enabled && !netdev.tx_started;
}
static bool opened(void)
{
	return priv.napi && phy.attached_dev == &netdev && mac.phy_dev == &phy &&
	       ports[0].enabled && ports[1].enabled && netdev.tx_started;
}
static void close_port(void)
{
	assert(dpa_stop(&netdev) == 0);
	dpaa_eth_napi_disable(&priv);
	assert(closed());
}

int main(int argc, char **argv)
{
	struct device dev = { .driver = &mac_driver.driver, .data = &mac };

	mac.dev = &dev;
	priv.mac_dev = &mac;
	priv.net_dev = &netdev;
	if (argc == 2) {
		bool close_up = !strcmp(argv[1], "sfp-close");
		bool in_band = !strcmp(argv[1], "in-band");
		struct device_node node = {
			.sfp = in_band || !strncmp(argv[1], "sfp", 3),
			.in_band = in_band,
		};
		struct fixed_phy_status fixed = { .link = true };

		assert(node.sfp || !strcmp(argv[1], "fixed"));
		mac.phy_node = &node;
		mac.fixed_link = &fixed;
		priv.sfp_c45 = true;
		assert(dpa_eth_priv_start(&netdev) == 0 && opened());
		if (!strcmp(argv[1], "sfp-link")) {
			poll_sfp(true, false);	/* Seated, far end down. */
			poll_sfp(true, true);	/* Far end up. */
			poll_sfp(false, true);	/* Removed, stale PCS link. */
		} else if (!strcmp(argv[1], "sfp-fault")) {
			regs.ievent = MEMAC_IEVNT_MGI | MEMAC_IEVNT_REM_FAULT;
			poll_sfp(true, true);
			regs.ievent |= MEMAC_IEVNT_REM_FAULT;
			poll_sfp(true, true);
			poll_sfp(true, true);
			regs.ievent |= MEMAC_IEVNT_LOC_FAULT;
			poll_sfp(true, true);
			poll_sfp(true, true);
			assert(regs.ievent & MEMAC_IEVNT_MGI);
			close_port();
			priv.sfp_c45 = false;
			regs.ievent |= MEMAC_IEVNT_REM_FAULT;
			assert(dpa_eth_priv_start(&netdev) == 0 && opened());
			poll_sfp(true, true);
			assert(regs.ievent & MEMAC_IEVNT_REM_FAULT);
		} else if (!strcmp(argv[1], "sfp-rebind")) {
			rebind_during_read = true;
			poll_sfp(true, true);
			poll_sfp(true, true);
		} else if (!strcmp(argv[1], "sfp-retry")) {
			poll_sfp(true, true);
			fail_down = true;
			poll_sfp(true, -EIO);
			poll_sfp(true, true);
			poll_sfp(true, true);
		} else if (close_up) {
			poll_sfp(true, true);
		}
		close_port();
		if (close_up)
			puts(carrier_at_disconnect ? "up" : "down");
		return 0;
	}

	/* The port API answers in errnos, not in the SDK's own codes. */
	assert(fm_port_enable(mac.port_dev[0]) == 0 && ports[0].enabled);
	assert(fm_port_disable(mac.port_dev[0]) == 0 && !ports[0].enabled);
	ports[1].fenced = true;
	assert(fm_port_enable(mac.port_dev[1]) == -EBUSY && !ports[1].enabled);
	/* And so do the PM callbacks' and ndo_set_features' calls, whose
	 * callers read only a negative value as a failure. */
	assert(fm_port_resume(mac.port_dev[1]) == -EBUSY && !ports[1].enabled);
	ports[1].fenced = false;
	assert(fm_port_resume(mac.port_dev[1]) == 0 && ports[1].enabled);
	assert(fm_port_suspend(mac.port_dev[1]) == 0 && !ports[1].enabled);
	assert(fm_port_enable_rx_l4csum(mac.port_dev[0], true) == 0 && ports[0].l4csum);
	ports[0].fixed_l4csum = true;
	assert(fm_port_enable_rx_l4csum(mac.port_dev[0], false) == -EIO && ports[0].l4csum);
	ports[0].fixed_l4csum = false;

	/* A fenced Rx port: the open fails with -EBUSY and leaves nothing
	 * behind; asked again while fenced, the same; once the fence is down,
	 * the next open works. */
	ports[0].fenced = true;
	assert(dpa_eth_priv_start(&netdev) == -EBUSY && closed());
	assert(dpa_eth_priv_start(&netdev) == -EBUSY && closed());
	ports[0].fenced = false;
	assert(dpa_eth_priv_start(&netdev) == 0 && opened());
	close_port();
	/* A fenced Tx port: the Rx port it had started is disabled again. */
	ports[1].fenced = true;
	assert(dpa_eth_priv_start(&netdev) == -EBUSY && closed());
	ports[1].fenced = false;
	assert(dpa_eth_priv_start(&netdev) == 0 && opened());
	close_port();
	/* A MAC that will not start: the same. */
	mac_start_result = -EIO;
	assert(dpa_eth_priv_start(&netdev) == -EIO && closed());
	mac_start_result = 0;
	assert(dpa_eth_priv_start(&netdev) == 0 && opened());
	close_port();
	/* A PHY another device holds: nothing else is touched. */
	phy.attached_dev = &other;
	assert(dpa_eth_priv_start(&netdev) == -ENODEV && !priv.napi && !mac.phy_dev &&
	       !ports[0].enabled && !ports[1].enabled);
	phy.attached_dev = NULL;
	assert(dpa_eth_priv_start(&netdev) == 0 && opened());
	close_port();
	puts("DPAA failed opens unwind: passed");
	return 0;
}
