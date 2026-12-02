/*
 *  Copyright 2014-2016 Freescale Semiconductor, Inc.
 *  Copyright 2017,2021 NXP
 *
 * SPDX-License-Identifier:    GPL-2.0+
 * The GPL-2.0+ license for this file can be found in the COPYING.GPL file
 * included with this distribution or at http://www.gnu.org/licenses/gpl-2.0.html
 *
 */
#ifndef _CDX_H_
#define _CDX_H_

#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/module.h>
#include <linux/list.h>
#include <linux/kthread.h>
#include <linux/slab.h>
#include <linux/device.h>
#include <linux/elf.h>
#include <linux/dmapool.h>
#include <linux/platform_device.h>
#include <asm/byteorder.h>
#include <asm/io.h>
#include "fm_eh_types.h"


#define DPRINT(fmt, args...) do { } while(0)

#define DPRINT_ERROR(fmt, args...) printk(KERN_CRIT "%s: " fmt, __func__, ##args)

#include "types.h"
#include "list.h"
#include "fe.h"
#include "cdx_hal.h"
#include "cdx_common.h"
#include "cdx_ctrl.h"
#include "cdx_ioctl.h"
#include "cdx_timer.h"
#include "layer2.h"
#include "globals.h"
#include "devman.h"

/* ls104x hardware has a single fman */
#define FMAN_INDEX 0 

/* The test image registers sixteen; a seventeenth would have been dropped. */
#define MAX_CDX_INIT_FUNCTIONS  32
typedef void (*cdx_deinit_func)(void);
void register_cdx_deinit_func(cdx_deinit_func func);
/* Test-only portal loads (cdx_portal_faults.c); nothing in production. */
void cdx_portal_faults_init(void);
#ifdef CDX_DEBUG_FLOWTABLE
/* A WireGuard steer's unlink begins (cdx_wg_steer_unlink()), where
 * wg_steer_mute masks a portal; and is over, its entry out and its queue torn
 * down or kept (cdx_wg_steer_unlinked()). */
void cdx_portal_faults_steer_unlink(void);
void cdx_portal_faults_steer_unlinked(void);
/* A steer queue made, or released with its FQID (cdx_wg.c). */
void cdx_portal_faults_steer_queue(u32 fqid, bool made);
#endif
/* Test-only receive pool leak (cdx_pool_faults.c); nothing in production. */
void cdx_pool_faults_init(void);
/* Enter/leave a configuration or terminal teardown transaction; entry must
 * hold neither RTNL nor ctrl.mutex. Runtime callbacks use the backend API. */
void cdx_ctrl_lock_with_rtnl(void);
void cdx_ctrl_unlock_with_rtnl(void);
extern struct cdx_fman_info *fman_info;

#endif /* _CDX_H_ */
