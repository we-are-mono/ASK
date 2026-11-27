/*
 *  Copyright 2021 NXP
 *
 * SPDX-License-Identifier:    GPL-2.0+
 * The GPL-2.0+ license for this file can be found in the COPYING.GPL file
 * included with this distribution or at http://www.gnu.org/licenses/gpl-2.0.html
 *
 */
#include <linux/netdevice.h>

#include "fm_vsp_ext.h"
#include "lnxwrp_fm.h"
#include "dpaa_eth.h"
#include "dpaa_eth_common.h"
#include "mac.h"
#include "portdefs.h"
#include "misc.h"
#include "cdx_defs.h"

int dpa_remove_virt_storage_profile(struct eth_iface_info *eth_info)
{
	if (eth_info->vsp_h) {
		FM_VSP_Free(eth_info->vsp_h);
		eth_info->vsp_h = NULL;
	}
	return 0;
}

int dpa_add_virt_storage_profile(struct net_device *net_dev,
				struct eth_iface_info *eth_info)
{
	struct dpa_priv_s *priv = netdev_priv(net_dev);
	t_LnxWrpFmPortDev *port =
		(t_LnxWrpFmPortDev *)priv->mac_dev->port_dev[RX];
	t_LnxWrpFmDev *fman = port->h_LnxWrpFmDev;
	t_FmVspParams params = { 0 };
	t_Handle profile;
	size_t i;
	int err;

	if (!port->h_DfltVsp || !priv->dpa_bp || !priv->bp_count ||
	    priv->bp_count > FM_PORT_MAX_NUM_OF_EXT_POOLS)
		return -EINVAL;
	for (i = 0; i < priv->bp_count; i++)
		if (!dpa_bpid2pool(priv->dpa_bp[i].bpid))
			return -ENODEV;

	/* Wi-Fi egress selects this profile when FMan copies a frame back
	 * to the CPU. Use the Ethernet RX pools: they already contain
	 * skb-backed buffers and VWD refills each through its own per-CPU
	 * accounting, as the port's receive does. A separate unseeded pool
	 * drops every accelerated downlink packet; seeding it alone still
	 * leaves refill accounting shared across pools. FMan takes the copy
	 * into the smallest buffer it fits whole, the end margin left free,
	 * as for a frame the port receives (dpaa_eth_init_rx_port()). The
	 * Ethernet driver owns the pools throughout this port's lifetime.
	 */
	params.h_Fm = fman->h_Dev;
	params.portParams.portType = port->settings.param.portType;
	params.portParams.portId = port->settings.param.portId;
	params.relativeProfileId = 1;
	/* Frames this profile stores carry its LIODN offset as their ICID.
	 * Keep the port's firmware value, which every other DPAA producer
	 * shares; SEC orders an SA's jobs only among frames with one ICID. */
	params.liodnOffset = port->settings.param.specificParams.rxParams.liodnOffset;
	params.extBufPools.numOfPoolsUsed = (uint8_t)priv->bp_count;
	for (i = 0; i < priv->bp_count; i++) {
		params.extBufPools.extBufPool[i].id = priv->dpa_bp[i].bpid;
		params.extBufPools.extBufPool[i].size = (uint16_t)priv->dpa_bp[i].size;
	}

	profile = FM_VSP_Config(&params);
	if (!profile) {
		netdev_err(net_dev, "FM_VSP_Config failed\n");
		return -EINVAL;
	}
	err = FM_VSP_ConfigBufferPrefixContent(profile, &port->buffPrefixContent);
	if (err) {
		netdev_err(net_dev, "FM_VSP_ConfigBufferPrefixContent failed\n");
		goto free_profile;
	}
	err = FM_VSP_ConfigBufEndMargin(profile, DPA_BP_END_MARGIN);
	if (err) {
		netdev_err(net_dev, "FM_VSP_ConfigBufEndMargin failed\n");
		goto free_profile;
	}
	err = FM_VSP_Init(profile);
	if (err) {
		netdev_err(net_dev, "FM_VSP_Init failed\n");
		goto free_profile;
	}

	eth_info->vsp_h = profile;
	return 0;

free_profile:
	FM_VSP_Free(profile);
	return -EINVAL;
}
