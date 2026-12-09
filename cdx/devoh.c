/*
 *  Copyright 2014-2016 Freescale Semiconductor, Inc.
 *  Copyright 2017,2021 NXP
 *
 * SPDX-License-Identifier:    GPL-2.0+
 * The GPL-2.0+ license for this file can be found in the COPYING.GPL file
 * included with this distribution or at http://www.gnu.org/licenses/gpl-2.0.html
 *
 */
 
/**     
 * @file                devoh.c     
 * @description         device management routines offline ports.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/gfp.h>
#include <linux/slab.h>
#include <linux/fsl_qman.h>
#include <linux/fsl_bman.h>
#include <linux/netdevice.h>
#include <linux/spinlock.h>
#include <linux/fsl_oh_port.h>
#include "dpaa_eth_common.h"
#include "dpaa_eth.h"
#include "portdefs.h"
#include "layer2.h"
#include "cdx_ioctl.h"
#include "misc.h"
#include "mac.h"
#include "cdx.h"
#include "cdx_common.h"
#include "fe.h"
#include "control_tunnel.h"
#include "control_ipv6.h"
#include "procfs.h"

//#define DEVOH_DEBUG	1

//fq and table desc infor for all oh ports described
struct oh_port_info {
	char name[64];
	uint32_t fm_idx;
	uint32_t flags; //OF_FQID_VALID, IN_USE, PORT_VALID and the PORT_TYPE_*
	uint32_t channel;
	struct oh_iface_info *ohinfo; //iface info from config
	struct dpa_fq *rx_dpa_fq;
	struct dpa_fq *err_dpa_fq;
	qman_cb_dqrr defa_rx; // app callback func for default rx
	qman_cb_dqrr err_rx; // app callback func for rx err
};

struct oh_port_type {
	char *name;
	uint32_t type;
};

static struct oh_port_type ohport_assign[] = 
{
	{"dpa-fman0-oh@3", PORT_TYPE_WIFI},
	{"dpa-fman0-oh@2", PORT_TYPE_IPSEC},
	{"dpa-fman0-oh@4", PORT_TYPE_DETOUR},
};
#define MAX_OH_PORT_ASSIGN	(sizeof(ohport_assign) / sizeof(struct oh_port_type))

static struct oh_port_info offline_port_info[MAX_FRAME_MANAGERS][MAX_OF_PORTS];

void cdx_reset_offline_ports(void)
{
	memset(offline_port_info, 0, sizeof(offline_port_info));
}

static enum qman_cb_dqrr_result ofport_rx_defa(struct qman_portal *portal, struct qman_fq *fq,
		const struct qm_dqrr_entry *dq, bool sched_napi,
		struct qman_poll_ctx *ctx);

static enum qman_cb_dqrr_result ofport_rx_err(struct qman_portal *portal, struct qman_fq *fq,
		const struct qm_dqrr_entry *dq, bool sched_napi,
		struct qman_poll_ctx *ctx);

int get_ofport_fman_and_portindex(uint32_t fm_index, uint32_t handle, uint32_t* fm_idx, uint32_t* port_idx,
		uint32_t *portid)
{
	struct oh_port_info *info;
	info = &offline_port_info[fm_index][handle];

	*fm_idx = info->ohinfo->fman_idx;	
	*port_idx = info->ohinfo->port_idx;
	*portid = info->ohinfo->portid;

	return 0;
}

int get_ofport_portid(uint32_t fm_idx, uint32_t handle, uint32_t *portid)
{
	struct oh_port_info *info;

	if (fm_idx >= MAX_FRAME_MANAGERS) {
		DPA_ERROR("%s::invalid fman index\n", __func__);
		return -1;	
	}
	if (handle >= MAX_OF_PORTS) {
		DPA_ERROR("%s::invalid ofport handle %d\n",
				__func__, handle);
		return -1;	
	}
	info = &offline_port_info[fm_idx][handle];
	*portid = info->ohinfo->portid;
	return 0;
}

int get_ofport_info(uint32_t fm_idx, uint32_t handle, uint32_t *channel, void **td )
{
	struct oh_port_info *info;

	if (fm_idx >= MAX_FRAME_MANAGERS) {
		DPA_ERROR("%s::invalid fman index\n", __func__);
		return -1;	
	}
	if (handle >= MAX_OF_PORTS) {
		DPA_ERROR("%s::invalid ofport handle %d\n",
				__func__, handle);
		return -1;	
	}
	info = &offline_port_info[fm_idx][handle];
	if (info->flags & IN_USE) {
		void *tables[MAX_MATCH_TABLES] = { NULL };
		int present = 0;
		uint32_t ii;

		*channel = info->channel;
		/* The tables attached to this port now, by type, gathered into a
		 * mask of their own. Types run up to MAX_MATCH_TABLES, and as bits
		 * of info->flags they would land on OF_FQID_VALID, IN_USE and the
		 * port type -- a type 12 table on the IPsec port made it a Wi-Fi
		 * port as well -- and would outlive the tables they stood for. */
		get_tableInfo_by_portid(fm_idx, info->ohinfo->portid, tables, &present);
		for (ii = 0; ii < MAX_MATCH_TABLES; ii++)
			td[ii] = (present & (1 << ii)) ? tables[ii] : NULL;
		return 0;
	}
	DPA_ERROR("%s::ofport handle %d not in use\n",
			__func__, handle);
	return -1;
}
/* This function returns max distributions configured for an OH port */ 
int get_ofport_max_dist(uint32_t fm_idx, uint32_t handle, uint32_t* max_dist)
{
	struct oh_port_info *info;

	if (handle >= MAX_OF_PORTS)
		return -1;

	info = &offline_port_info[fm_idx][handle];


	*max_dist = info->ohinfo->max_dist;
	return 0;
}

int alloc_offline_port(uint32_t fm_idx, uint32_t type, qman_cb_dqrr defa_rx, qman_cb_dqrr err_rx)
{
	uint32_t ii;
	struct oh_port_info *info;

	if (fm_idx >= MAX_FRAME_MANAGERS) {
		DPA_ERROR("%s::invalid fman index\n", __func__);
		return -1;	
	}
	type &= PORT_TYPE_MASK;
	for (ii = 0; ii < MAX_OF_PORTS; ii++) {
		info = &offline_port_info[fm_idx][ii];
		if (info->flags & PORT_VALID) {
			if ((info->flags & PORT_TYPE_MASK) == type) {
				info->flags |= IN_USE;
				info->defa_rx = defa_rx;
				info->err_rx = err_rx;

				if (defa_rx)
				{
					info->rx_dpa_fq->fq_base.cb.dqrr = defa_rx;
				}
				if (err_rx)
				{
					info->err_dpa_fq->fq_base.cb.dqrr = err_rx;
				}
				return ii;
			}
		}
	}
	DPA_ERROR("%s::no free of ports\n", __func__);
	return -1;
}

int release_offline_port(uint32_t fm_idx, int handle)
{
	struct oh_port_info *info;

	if (fm_idx >= MAX_FRAME_MANAGERS) {
		DPA_ERROR("%s::invalid fman index\n", __func__);
		return -1;
	}
	if (handle >= MAX_OF_PORTS) {
		DPA_ERROR("%s::invalid port index\n", __func__);
		return -1;
	}
	info = &offline_port_info[fm_idx][handle];
	if (info->flags & IN_USE) {
		info->flags &= ~IN_USE;
		info->defa_rx = NULL;
		info->err_rx = NULL;
		info->rx_dpa_fq->fq_base.cb.dqrr = ofport_rx_defa;
		info->err_dpa_fq->fq_base.cb.dqrr = ofport_rx_err;
		return 0;
	}	
	DPA_ERROR("%s::port was not in use\n", __func__);
	return -1;
}


int dpa_add_oh_if(char *name)
{
	struct dpa_iface_info *iface_info;
	struct fman_offline_port_info info;
	uint32_t fman_idx;
	uint32_t port_idx;
	char oh_iface_name[8];


	if (sscanf(name, "dpa-fman%u-oh@%u", &fman_idx,
				&port_idx) != 2) {
		DPA_ERROR("%s::invalid name %s\n", __func__, name);
		return FAILURE;
	}
	/* Ports count from 1; the records are offline_port_info[fman][port - 1]. */
	if (fman_idx >= MAX_FRAME_MANAGERS || port_idx < 1 || port_idx > MAX_OF_PORTS) {
		DPA_ERROR("%s::no offline port slot for %s\n", __func__, name);
		return FAILURE;
	}
	strncpy(&info.port_name[0], name, IF_NAME_SIZE);
	info.port_name[IF_NAME_SIZE - 1] = '\0';

	snprintf(oh_iface_name, sizeof(oh_iface_name), "oh%u", port_idx - 1);

	if (oh_port_driver_get_port_info(&info)) {
		DPA_ERROR("%s::oh_port_driver_get_port_info failed\n", __func__);
		return FAILURE;
	}
	//ethernet/physical iface type
	iface_info = (struct dpa_iface_info *)
		kzalloc(sizeof(struct dpa_iface_info), GFP_KERNEL);
	if (!iface_info) {
		DPA_ERROR("%s::no mem for eth dev info size %d\n",
				__func__,
				(uint32_t)sizeof(struct dpa_iface_info));
		return FAILURE;
	}
	memset(iface_info, 0, sizeof(struct dpa_iface_info));
	strncpy(&iface_info->name[0], name, IF_NAME_SIZE);
	iface_info->name[IF_NAME_SIZE - 1] = '\0';

	iface_info->if_flags = IF_TYPE_OFPORT;
	/* OFPORT fixtures have no onif id; use a sentinel that no
	 * logical interface id can equal so by-id lookups can never
	 * alias them */
	iface_info->itf_id = ~0U;
	iface_info->oh_info.channel_id = info.channel_id;
	iface_info->oh_info.fman_idx = fman_idx;
	iface_info->oh_info.port_idx = (port_idx - 1);
	iface_info->oh_info.fqinfo[RX_ERR_FQ].fq_base = info.err_fqid;
	iface_info->oh_info.fqinfo[RX_ERR_FQ].num_fqs = 1;
	iface_info->oh_info.fqinfo[RX_DEFA_FQ].fq_base = info.default_fqid;
	iface_info->oh_info.fqinfo[RX_DEFA_FQ].num_fqs = 1;
	//get info from config
	if (get_dpa_oh_iface_info(&iface_info->oh_info, name)) {
		DPA_ERROR("%s::get_dpa_oh_iface_info failed %s\n",
				__func__, name);
		goto err_ret;
	}
	if (cdx_create_dir_in_procfs(&iface_info->pcd_proc_entry, oh_iface_name, PCD_DIR)) {
		DPA_ERROR("%s:: create pcd proc entry failed %s\n", 
				__func__, name);
		goto err_ret;
	}

	if (cdx_create_dir_in_procfs(&iface_info->rx_proc_entry, oh_iface_name, RX_DIR)) {
		DPA_ERROR("%s:: create pcd proc entry failed %s\n", 
				__func__, name);
		goto err_ret;
	}

	if (cdx_create_dir_in_procfs(&iface_info->tx_proc_entry, oh_iface_name, TX_DIR)) {
		DPA_ERROR("%s:: create pcd proc entry failed %s\n", 
				__func__, name);
		goto err_ret;
	}

	//add to list
	if (dpa_add_port_to_list(iface_info)) {
		DPA_ERROR("%s::dpa_add_port_to_list failed\n", 
				__func__); 
		goto err_ret;
	}
	return SUCCESS;
err_ret:
	cdx_remove_dir_in_procfs(&iface_info->tx_proc_entry);
	cdx_remove_dir_in_procfs(&iface_info->rx_proc_entry);
	cdx_remove_dir_in_procfs(&iface_info->pcd_proc_entry);
	kfree(iface_info);
	return FAILURE;
}

/* The FQ range the port's distribution at `index` (0 up to
 * get_ofport_max_dist()) enqueues to. By position, not by type: a port's
 * distributions are whatever its policy lists, and a type it lacks used to
 * leave the caller's range unwritten. */
int get_oh_port_pcd_fqinfo(uint32_t fm_idx, uint32_t handle, uint32_t index,
		uint32_t *pfqid, uint32_t *count) 
{
	struct oh_iface_info *iface_info;
	struct oh_port_info *info;

	if (fm_idx >= MAX_FRAME_MANAGERS) {
		DPA_ERROR("%s::invalid fman index\n", __func__);
		return -1;
	}
	if (handle >= MAX_OF_PORTS) {
		DPA_ERROR("%s::invalid ofport handle %d\n",
				__func__, handle);
		return -1;
	}
	info = &offline_port_info[fm_idx][handle];
	if (!(info->flags & IN_USE)) {
		DPA_ERROR("%s::ofport handle %d not in use\n",
				__func__, handle);
		return -1;
	}
	iface_info = info->ohinfo;	
	if (index >= iface_info->max_dist) {
		DPA_ERROR("%s::ofport handle %d has no distribution %u\n",
				__func__, handle, index);
		return -1;
	}
	*pfqid = iface_info->dist_info[index].base_fqid;
	*count = iface_info->dist_info[index].count;
	return 0;
}

/* A frame on an offline port's own default or error queue is one no owner
 * took; on a port nothing feeds, the Wi-Fi one, it should not happen at all.
 * Each is reported by its descriptor and what the parser made of it, never by
 * its bytes: they are users' traffic, decrypted on the IPsec port. No more
 * often than the network rate limit allows, either: a port that does start
 * receiving must not turn every frame into a console line. The buffer goes
 * back to its pool either way, a scatter-gather frame's table and segments
 * included. */
static void ofport_rx_report(const char *handler, const struct qm_fd *fd,
			     uint32_t fqid)
{
	const fm_prs_result_t *pr;
	uint32_t len = fd->length20;

	if (!net_ratelimit())
		return;
	pr_err("%s::fqid %x(%d), bpid %d, status %08x, len %d, offset %d, format %s\n",
	       handler, fqid, fqid, fd->bpid, fd->status, len, fd->offset,
	       (fd->format == qm_fd_sg) ? "SGlist" : "simple");
	if (!len)
		return;
	/* The parse result follows the port's private data at the start of
	 * the first buffer (oh_set_buffer_layout()); only its summary fields,
	 * not the checksum or fragment field it copies from the frame. A frame
	 * that starts before its end has no parse result: what lies there is
	 * the frame. */
	if (fd->offset < DPA_TX_PRIV_DATA_SIZE + sizeof(fm_prs_result_t)) {
		pr_err("%s::no parse result before offset %d\n", handler, fd->offset);
		return;
	}
	pr = (const fm_prs_result_t *)((uint8_t *)phys_to_virt(qm_fd_addr(fd)) +
				       DPA_TX_PRIV_DATA_SIZE);
	pr_err("%s::parse result: lpid %u, shim %02x, l2 %04x, l3 %04x, l4 %02x, cplan %u, next %04x, eth %u, ip %u, l4 at %u, end %u\n",
	       handler, pr->lpid, pr->shimr, be16_to_cpu((__force __be16)pr->l2r),
	       be16_to_cpu((__force __be16)pr->l3r), pr->l4r, pr->cplan,
	       be16_to_cpu((__force __be16)pr->nxthdr), pr->eth_off, pr->ip_off[0],
	       pr->l4_off, pr->nxthdr_off);
}

static enum qman_cb_dqrr_result ofport_rx_defa(struct qman_portal *portal, struct qman_fq *fq,
		const struct qm_dqrr_entry *dq, bool sched_napi,
		struct qman_poll_ctx *ctx)
{
	ofport_rx_report(__func__, &dq->fd, dq->fqid);
	if (dq->fd.bpid)
		dpa_fd_release(NULL, &dq->fd);
	return qman_cb_dqrr_consume;
}

static enum qman_cb_dqrr_result ofport_rx_err(struct qman_portal *portal, struct qman_fq *fq,
		const struct qm_dqrr_entry *dq, bool sched_napi,
		struct qman_poll_ctx *ctx)
{
	ofport_rx_report(__func__, &dq->fd, fq->fqid);
	if (dq->fd.bpid)
		dpa_fd_release(NULL, &dq->fd);
	return qman_cb_dqrr_consume;
}

//routine to create all FQs required by distribution in xml file
int cdxdrv_create_of_fqs(struct dpa_iface_info *dpa_oh_iface_info)
{
	uint32_t ii;
	struct dpa_fq *dpa_fq;
	struct oh_port_info *port_info;
	struct oh_iface_info *iface_info = &(dpa_oh_iface_info->oh_info);

	port_info = &offline_port_info[iface_info->fman_idx][iface_info->port_idx];
	//create default FQ, err FQ
	for (ii = 0; ii < 2; ii++) {
		struct qman_fq *fq;

		dpa_fq = kzalloc(sizeof(struct dpa_fq), GFP_KERNEL);
		if (!dpa_fq) {
			DPA_ERROR("%s::unable to alloc mem for defa or err fqid\n",
					__func__);
			port_info->rx_dpa_fq = NULL;
			port_info->err_dpa_fq = NULL;
			return -1;
		}
		memset(dpa_fq, 0, sizeof(struct dpa_fq));
		//use channel and wq the same as any other ethernet port
		if (cdx_copy_eth_rx_channel_info(iface_info->fman_idx, dpa_fq)) {
			DPA_ERROR("%s::cdx_copy_eth_rx_channel_info failed\n",
					__func__);
			port_info->rx_dpa_fq = NULL;
			port_info->err_dpa_fq = NULL;
			kfree(dpa_fq);
			return -1;
		}
		//get the fqid from dts copied value
		//set callback functions and que type
		fq = &dpa_fq->fq_base;
		if (!ii) {
			dpa_fq->fqid = iface_info->fqinfo[RX_DEFA_FQ].fq_base;
			dpa_fq->fq_type = FQ_TYPE_RX_DEFAULT;
			fq->cb.dqrr = ofport_rx_defa;
			port_info->rx_dpa_fq = dpa_fq;
		} else {
			dpa_fq->fqid = iface_info->fqinfo[RX_ERR_FQ].fq_base;
			dpa_fq->fq_type = FQ_TYPE_RX_ERROR;
			port_info->err_dpa_fq = dpa_fq;
			fq->cb.dqrr = ofport_rx_err;
		}
		/* And the work queue the driver gives a port's own queues of
		 * that type: the channel's WQ0 and WQ1 are served strictly ahead
		 * of the rest, and a queue left at 0 would outrank every CPU's
		 * transmit confirmations and receive queues (A401). */
		_dpa_assign_wq(dpa_fq);
		/* No group: what reaches these is reported and dropped
		 * (ofport_rx_defa(), ofport_rx_err()), never a stream. */
		if (cdx_create_fq(dpa_fq, 0, dpa_oh_iface_info->pcd_proc_entry, NULL)) {
			DPA_ERROR("%s::cdx_create_fq failed for fqid %d\n",
					__func__, dpa_fq->fqid);
			port_info->rx_dpa_fq = NULL;
			port_info->err_dpa_fq = NULL;
			kfree(dpa_fq);
			return -1;
		}
		add_pcd_fq_info(dpa_fq);
		if (cdx_dpa_init_fault())
			return -EIO;
#ifdef DEVOH_DEBUG
		DPA_INFO("%s::%d, fqid 0x%x created chnl 0x%x\n",
				__func__, ii, dpa_fq->fqid, dpa_fq->channel);
#endif
	}
	//add fqid information into of port list
	port_info->fm_idx = iface_info->fman_idx; 		
	port_info->ohinfo = iface_info; 		
	port_info->channel = iface_info->channel_id;
	//save name
	sprintf(&port_info->name[0], 
			"dpa-fman%d-oh@%d", iface_info->fman_idx, (iface_info->port_idx + 1));
	//assign port to Wifi/ipsec etc based on user config
	for (ii = 0; ii < MAX_OH_PORT_ASSIGN; ii++) {
		if (strcmp(ohport_assign[ii].name, &port_info->name[0]) == 0) {
			port_info->flags |= ohport_assign[ii].type;
#ifdef DEVOH_DEBUG
			DPA_INFO("%s::port %s, type %x\n", __func__,
					port_info->name, ohport_assign[ii].type);
#endif
			break;
		}
	} 		
	offline_port_info[iface_info->fman_idx][iface_info->port_idx].flags |=
		(OF_FQID_VALID | PORT_VALID);
	return 0;
}

int dpaa_is_oh_port(uint32_t portid)
{
	uint32_t fm_idx = 0,ii;
	struct oh_port_info *info;

	for (ii = 0; ii < MAX_OF_PORTS; ii++) {
		info = &offline_port_info[fm_idx][ii];
		if ((info->flags & PORT_VALID) && (info->flags & IN_USE)) {
			if(info->ohinfo->portid == portid)
				return 1;
		}
	}
	return 0;
}
