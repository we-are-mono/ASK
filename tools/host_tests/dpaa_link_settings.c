#include <assert.h>
#include <errno.h>
#include <linux/ethtool.h>
#include <stdbool.h>
#include <stdio.h>

#define __cold
#define unlikely(x) (x)
#define netdev_info(...) ((void)0)
#define netdev_dbg(...) ((void)0)
#define netdev_priv(dev) (&(dev)->priv)
#define netif_carrier_ok(dev) ((dev)->carrier)

struct fixed_phy_status { int speed, duplex; };
struct ethtool_link_ksettings { struct ethtool_link_settings base; };
struct mac_device {
	struct fixed_phy_status *fixed_link;
	struct ethtool_link_settings *phy_dev;
};
struct dpa_priv_s { struct mac_device *mac_dev; };
struct net_device { struct dpa_priv_s priv; bool carrier; };

static void phy_ethtool_ksettings_get(struct ethtool_link_settings *phy,
				      struct ethtool_link_ksettings *cmd)
{
	cmd->base = *phy;
}

#include "dpaa_link_settings.inc"

int main(void)
{
	struct fixed_phy_status fixed = { SPEED_10000, DUPLEX_FULL };
	struct ethtool_link_settings phy = { .speed = SPEED_UNKNOWN,
					     .duplex = DUPLEX_UNKNOWN };
	struct mac_device mac = { .fixed_link = &fixed, .phy_dev = &phy };
	struct net_device dev = { .priv.mac_dev = &mac };
	struct ethtool_link_ksettings cmd = {};

	assert(!dpa_get_ksettings(&dev, &cmd));
	assert(cmd.base.speed == (__u32)SPEED_UNKNOWN && cmd.base.duplex == DUPLEX_UNKNOWN);

	dev.carrier = true;
	assert(!dpa_get_ksettings(&dev, &cmd));
	assert(cmd.base.speed == SPEED_10000 && cmd.base.duplex == DUPLEX_FULL);

	fixed.speed = SPEED_1000;
	assert(!dpa_get_ksettings(&dev, &cmd));
	assert(cmd.base.speed == (__u32)SPEED_UNKNOWN && cmd.base.duplex == DUPLEX_UNKNOWN);

	mac.fixed_link = NULL;
	phy.speed = SPEED_1000;
	phy.duplex = DUPLEX_HALF;
	assert(!dpa_get_ksettings(&dev, &cmd));
	assert(cmd.base.speed == SPEED_1000 && cmd.base.duplex == DUPLEX_HALF);
	puts("DPAA link settings");
}
