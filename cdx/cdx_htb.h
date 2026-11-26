/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CDX_HTB_H
#define CDX_HTB_H

#include <linux/types.h>
#include <net/flow_offload.h>

struct tQM_context_ctl;
struct net_device;
struct netlink_ext_ack;

/* Set up the ports' trees and the data path's queue selection; then, as the
 * last step of module init, after everything that can fail, claim the
 * netdev's ndo_setup_tc and start serving HTB, RED and filter blocks
 * (cdx_htb_start()). cdx owns the registration because CEETM is cdx's, and
 * because cdx stays loaded while the flowtable adapter can come and go. The
 * exit gives the ndo up first, then waits for the works that regrow the trees'
 * queues and release a torn-down tree's channels to finish, and leaves
 * neither pending. */
int cdx_htb_init(void);
int cdx_htb_start(void);
void cdx_htb_exit(void);

/* Bind or unbind a filter callback of this module's on a tc block, for the
 * TC_SETUP_BLOCK halves (cdx_police.c, cdx_dscp.c): each bound callback holds
 * a reference on the module until tc frees it. */
int cdx_tc_block_setup(struct flow_block_offload *f, struct list_head *driver_list,
		       flow_setup_cb_t *cb, struct net_device *dev);

/* A port's CEETM context is whole, its netdev pointing at it: the port is one
 * of cdx's to the hardware QoS report (cdx_qos_port_next()) until the next
 * call. Takes this file's mutex, under the control mutex the context is made
 * under. */
void cdx_htb_port_added(struct tQM_context_ctl *qm_ctx);

/* Drop a port's qdisc state without touching hardware, for a caller that is
 * already tearing the interface's CEETM context down. Its class queues stay
 * charged at their depth to the other ports' trees until the next call. May
 * sleep: it cancels, and waits out, the work that regrows the trees' queues,
 * which takes this file's mutex and nothing else. A release of an earlier
 * tree's channels still due is forgotten rather than waited for, since it
 * waits on work that takes the control mutex this is called under; the
 * context's release ends their quarantine. The port stops being one of cdx's
 * to the report here, before the caller lets its netdev go. */
void cdx_htb_port_gone(struct tQM_context_ctl *qm_ctx);
/* That caller has released the context, its queues drained, and the other
 * ports' trees take the share of SEC's pool the departed one had. */
void cdx_htb_port_released(void);

/* A DPAA port's MTU changed: a hardware qdisc's tree on it resizes its class
 * queues, whose RED curves are counted in frames of the size it admits. RTNL
 * held; takes this file's mutex, so never under a spinlock. */
void cdx_htb_mtu_changed(struct net_device *dev);

/* The CEETM channel and class queue a leaf class names, for a filter that
 * wants to send something to it. `classid' is a whole tc handle, as an
 * operator writes it; an inner class or an unknown one is an error rather than
 * a queue. Takes this file's lock, so a caller holding its own must be
 * prepared for that order and not the reverse. */
int cdx_htb_class_queue(struct net_device *dev, u32 classid, u8 *channel, u8 *cq,
			struct netlink_ext_ack *extack);

/* What an egress class means on a port a hardware qdisc owns, for the
 * hardware path: the class's leaf, or where unclassified traffic goes for a
 * class no leaf holds, so that a flow's rule agrees with its software frames.
 * `channel' and `cq' are in a conntrack mark's numbering, in and out. Returns
 * false, leaving them alone, on a port with no live tree. Lock-free. */
bool cdx_htb_resolve_class(struct tQM_context_ctl *qm_ctx, u32 *channel, u32 *cq);

/* The flowtable adapter's egress hook, for CDX's own callers; see struct
 * cdx_ft_egress_ops. Both may sleep. The first needs no lock of the caller's;
 * the second must not be called holding a lock the adapter's retirement work
 * takes -- the control mutex above all. Neither waits for RTNL, so either may
 * be called holding it, and the tc commands that call both do; the release of
 * a torn-down tree's channels calls the second from a work without it. */
void cdx_ft_egress_changed(struct net_device *dev);
int cdx_ft_egress_drain(struct net_device *dev);
/* The datapath restarted after a latch: whatever was refused or left undone
 * while it was stopped is asked for again. May sleep; called with neither the
 * control mutex nor RTNL held. */
void cdx_ft_egress_restarted(void);

#endif /* CDX_HTB_H */
