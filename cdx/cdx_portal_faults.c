/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Test-only loads on the QMan portal of the first CPU, the one the FMan
 * host-command confirmation is delivered on (lnxwrp_fm.c, hcCh).
 *
 * portal_backlog keeps a queue on that portal's channel from emptying for a
 * time, as an exception stream the CPU cannot keep up with would: by default
 * at the work queue of the detour's exception queue, the cdx queue pinned to
 * that CPU, or at the one given. QMan serves a channel's WQ0 and WQ1 ahead of
 * everything else on it, so a queue there that never empties holds every
 * queue below it on that CPU for as long as it does (A401).
 *
 * portal_stall holds the CPU itself with bottom halves off, so that nothing
 * services its portal for a time, however its queues are placed: a
 * confirmation queued meanwhile arrives when the stall ends, after its
 * waiter's deadline if the stall outlasts it.
 *
 * Each load also issues one host-command barrier, from another CPU, once the
 * load is in place, and says how it went: that a barrier meets the load is
 * what a test needs, and what it cannot arrange from outside, its own
 * commands being held up by the very load.
 *
 * wg_steer_mute masks another CPU's portal interrupt, at the next WireGuard
 * steer unlink, for a time a timer ends whatever the teardown is doing then:
 * what QMan put in that portal's rings stays there across the teardown, as it
 * would behind a CPU whose softirq lags (A442).
 *
 * All three are absent from a production build.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/workqueue.h>
#include <linux/mutex.h>
#include <linux/nmi.h>
#include <linux/interrupt.h>
#include <linux/timer.h>
#include <linux/spinlock.h>
#include <linux/fsl_qman.h>
#include "dpaa_eth_common.h"
#include "dpaa_eth.h"
#include "portdefs.h"
#include "cdx.h"
#include "fm_ehash.h"
#include "cdx_flowtable_backend.h"
#include "cdx_detour.h"

#ifdef CDX_DEBUG_FLOWTABLE

/* Frames kept circulating; each dequeue puts its own back. */
#define PF_BACKLOG_FRAMES	64
#define PF_BACKLOG_MAX_MS	10000
/* Well short of the soft-lockup and RCU stall detectors' 20 s. */
#define PF_STALL_MAX_MS		3000
/* How long a mute may outlast the steer unlink it waits for: past a teardown's
 * whole bound (CDX_FQ_TEARDOWN_NS, 3 s), so the queue can be left; and how
 * long it waits for that unlink. Both together well short of the RCU stall
 * detector's 21 s. */
#define PF_MUTE_MAX_MS		8000
#define PF_MUTE_WAIT_MS		5000

/* One backlog and one stall at a time. */
static DEFINE_MUTEX(pf_lock);
/* Set by cdx_portal_faults_init(), under pf_lock: a knob given on the kernel
 * command line is set before CDX has a control mutex for the barrier, or the
 * work items here are initialized, and is refused. */
static bool pf_ready;

/* A load's barrier: issued once the load is in place, from a CPU other than
 * the loaded one. */
struct pf_probe {
	struct work_struct work;
	const char *load;
	bool (*loaded)(void);
	unsigned int cpu;
	int rc;
	unsigned int ms;
	/* The load was still in place when the barrier returned. */
	bool overlapped;
	bool done;
};

static struct {
	struct qman_fq fq;
	struct delayed_work end;
	struct pf_probe probe;
	void *buf;
	/* Under pf_lock: a hold is set up or being taken down. */
	bool active;
	/* Read by the dequeue callback: frames go back while it is set. */
	bool holding;
	u16 channel;
	u8 wq;
	unsigned int holds;
	atomic_t circulating;
	atomic64_t dequeues;
	atomic_t lost;
} pf_backlog;

static struct {
	struct work_struct work;
	struct pf_probe probe;
	/* Under pf_lock: queued or running. */
	bool active;
	/* Bottom halves are off on the stalled CPU. */
	bool running;
	unsigned int ms, stalls;
} pf_stall;

static void pf_probe_fn(struct work_struct *work)
{
	struct pf_probe *probe = container_of(work, struct pf_probe, work);
	unsigned long deadline = jiffies + HZ;
	ktime_t start;
	void *td;

	while (!probe->loaded() && time_before(jiffies, deadline))
		usleep_range(500, 1000);
	cdx_ft_begin();
	td = dpa_get_ehash_td();
	start = ktime_get();
	probe->rc = td ? ExternalHashTableFmPcdHcSync(td) : -ENODEV;
	probe->ms = ktime_ms_delta(ktime_get(), start);
	probe->overlapped = probe->loaded();
	cdx_ft_end();
	WRITE_ONCE(probe->done, true);
	pr_info("cdx: barrier under the portal %s: %d after %u ms%s\n", probe->load,
		probe->rc, probe->ms, probe->overlapped ? "" : ", the load already over");
}

/* From any online CPU but the loaded one. */
static void pf_probe_start(struct pf_probe *probe, unsigned int loaded_cpu)
{
	probe->rc = 0;
	probe->ms = 0;
	probe->overlapped = probe->done = false;
	probe->cpu = cpumask_any_but(cpu_online_mask, loaded_cpu);
	if (probe->cpu >= nr_cpu_ids)
		probe->cpu = loaded_cpu;
	queue_work_on(probe->cpu, system_highpri_wq, &probe->work);
}

static int pf_probe_emit(char *buf, int at, const struct pf_probe *probe)
{
	return at + sysfs_emit_at(buf, at, " barrier_done %u barrier_rc %d barrier_ms %u barrier_overlapped %u barrier_cpu %u\n",
				  READ_ONCE(probe->done), probe->rc, probe->ms,
				  probe->overlapped, probe->cpu);
}

static enum qman_cb_dqrr_result pf_backlog_dqrr(struct qman_portal *portal,
						 struct qman_fq *fq,
						 const struct qm_dqrr_entry *dq,
						 bool sched_napi,
						 struct qman_poll_ctx *ctx)
{
	int tries;

	if (!(dq->stat & QM_DQRR_STAT_FD_VALID))
		return qman_cb_dqrr_consume;
	atomic64_inc(&pf_backlog.dequeues);
	/* The enqueue ring can be full for a moment under the portal's own
	 * traffic; a frame that cannot go back leaves the hold one short. */
	if (READ_ONCE(pf_backlog.holding)) {
		for (tries = 0; tries < 1000; tries++) {
			if (!qman_enqueue(fq, &dq->fd, 0))
				return qman_cb_dqrr_consume;
			cpu_relax();
		}
		atomic_inc(&pf_backlog.lost);
	}
	atomic_dec(&pf_backlog.circulating);
	return qman_cb_dqrr_consume;
}

/* Nothing bounds the queue, so QMan has no reason to reject a frame; one it
 * did would simply leave the hold short. */
static void pf_backlog_ern(struct qman_portal *portal, struct qman_fq *fq,
			   const struct qm_mr_entry *msg)
{
	atomic_inc(&pf_backlog.lost);
	atomic_dec(&pf_backlog.circulating);
}

/* In place once its frames are circulating: the portal has dequeued from it
 * since the hold began. */
static bool pf_backlog_loaded(void)
{
	return READ_ONCE(pf_backlog.holding) && atomic64_read(&pf_backlog.dequeues) > 0;
}

/* The frames reference a scratch buffer nothing reads: QMan carries the
 * descriptor, never the data, and no one releases it to a pool. */
static void pf_backlog_fd(struct qm_fd *fd, u32 tag)
{
	memset(fd, 0, sizeof(*fd));
	qm_fd_addr_set64(fd, virt_to_phys(pf_backlog.buf));
	fd->format = qm_fd_contig;
	fd->length20 = 64;
	fd->cmd = tag;
}

/* Under pf_lock. Every frame is let go before the queue is drained, so the
 * drain finds no producer. */
static void pf_backlog_teardown(bool made)
{
	int i;

	WRITE_ONCE(pf_backlog.holding, false);
	for (i = 0; i < 500 && atomic_read(&pf_backlog.circulating) > 0; i++)
		msleep(10);
	/* A queue QMan did not let go keeps its frames, which name the
	 * buffer: both stay, and so does the hold, refusing another. */
	if (made && cdx_destroy_fq(&pf_backlog.fq))
		return;
	kfree(pf_backlog.buf);
	pf_backlog.buf = NULL;
	pf_backlog.active = false;
}

static void pf_backlog_end(struct work_struct *work)
{
	/* The barrier is the hold's: it finishes first, whatever it waits on. */
	flush_work(&pf_backlog.probe.work);
	mutex_lock(&pf_lock);
	if (pf_backlog.active) {
		pf_backlog_teardown(true);
		pr_info("cdx: portal backlog on channel 0x%x wq%u ended: %lld dequeues, %d frames lost\n",
			pf_backlog.channel, pf_backlog.wq,
			(long long)atomic64_read(&pf_backlog.dequeues),
			atomic_read(&pf_backlog.lost));
	}
	mutex_unlock(&pf_lock);
}

static int pf_backlog_start(unsigned int ms, int wq)
{
	struct qm_mcc_initfq opts = {};
	struct qman_fq *fq = &pf_backlog.fq;
	struct qm_fd fd;
	u16 channel;
	u8 detour_wq;
	int i, rc;

	if (!ms || ms > PF_BACKLOG_MAX_MS || wq > 7)
		return -EINVAL;
	rc = cdx_detour_exception_placement(&channel, &detour_wq);
	if (rc)
		return rc;
	mutex_lock(&pf_lock);
	if (!pf_ready || pf_backlog.active) {
		mutex_unlock(&pf_lock);
		return pf_ready ? -EBUSY : -EAGAIN;
	}
	pf_backlog.active = true;
	pf_backlog.channel = channel;
	pf_backlog.wq = wq < 0 ? detour_wq : wq;
	atomic_set(&pf_backlog.circulating, 0);
	atomic64_set(&pf_backlog.dequeues, 0);
	atomic_set(&pf_backlog.lost, 0);
	rc = -ENOMEM;
	pf_backlog.buf = kzalloc(64, GFP_KERNEL | GFP_DMA);
	if (!pf_backlog.buf)
		goto fail;
	memset(fq, 0, sizeof(*fq));
	fq->cb.dqrr = pf_backlog_dqrr;
	fq->cb.ern = pf_backlog_ern;
	rc = qman_create_fq(0, QMAN_FQ_FLAG_DYNAMIC_FQID, fq);
	if (rc)
		goto fail;
	/* Placed and held as the exception queues are. */
	opts.fqid = fq->fqid;
	opts.count = 1;
	opts.we_mask = QM_INITFQ_WE_DESTWQ | QM_INITFQ_WE_FQCTRL;
	opts.fqd.dest.channel = channel;
	opts.fqd.dest.wq = pf_backlog.wq;
	opts.fqd.fq_ctrl = QM_FQCTRL_PREFERINCACHE | QM_FQCTRL_HOLDACTIVE;
	rc = qman_init_fq(fq, QMAN_INITFQ_FLAG_SCHED, &opts);
	if (rc) {
		qman_destroy_fq(fq, 0);
		goto fail;
	}
	WRITE_ONCE(pf_backlog.holding, true);
	for (i = 0; i < PF_BACKLOG_FRAMES; i++) {
		int tries;

		pf_backlog_fd(&fd, i);
		atomic_inc(&pf_backlog.circulating);
		for (tries = 0; tries < 100000; tries++) {
			rc = qman_enqueue(fq, &fd, 0);
			if (!rc)
				break;
			cpu_relax();
		}
		if (rc) {
			atomic_dec(&pf_backlog.circulating);
			pf_backlog_teardown(true);
			mutex_unlock(&pf_lock);
			return rc;
		}
	}
	pf_backlog.holds++;
	pf_probe_start(&pf_backlog.probe, cpumask_first(qman_affine_cpus()));
	schedule_delayed_work(&pf_backlog.end, msecs_to_jiffies(ms));
	pr_info("cdx: portal backlog on channel 0x%x wq%u for %u ms\n",
		channel, pf_backlog.wq, ms);
	mutex_unlock(&pf_lock);
	return 0;
fail:
	pf_backlog_teardown(false);
	mutex_unlock(&pf_lock);
	return rc;
}

/* "MS" or "MS WQ": a hold of MS milliseconds, at the detour exception
 * queue's work queue or at WQ. Returns at once; the hold ends by itself. */
static int pf_backlog_set(const char *val, const struct kernel_param *kp)
{
	unsigned int ms;
	int wq = -1, n;

	n = sscanf(val, "%u %d", &ms, &wq);
	if (n < 1)
		return -EINVAL;
	return pf_backlog_start(ms, n == 2 ? wq : -1);
}

static int pf_backlog_get(char *buf, const struct kernel_param *kp)
{
	int n = sysfs_emit(buf, "holds %u active %u channel 0x%x wq %u dequeues %lld lost %d",
			   pf_backlog.holds, READ_ONCE(pf_backlog.active), pf_backlog.channel,
			   pf_backlog.wq, (long long)atomic64_read(&pf_backlog.dequeues),
			   atomic_read(&pf_backlog.lost));

	return pf_probe_emit(buf, n, &pf_backlog.probe);
}

static const struct kernel_param_ops pf_backlog_ops = {
	.set = pf_backlog_set,
	.get = pf_backlog_get,
};
module_param_cb(portal_backlog, &pf_backlog_ops, NULL, 0600);
MODULE_PARM_DESC(portal_backlog, "\"MS [WQ]\": keep a queue on the first CPU's portal channel busy for MS ms, at the detour exception queue's work queue or WQ, and issue a barrier under it (test)");

static bool pf_stall_loaded(void)
{
	return READ_ONCE(pf_stall.running);
}

/* Run on the CPU itself, which runs nothing else meanwhile; the soft-lockup
 * watchdog is told so. */
static void pf_stall_fn(struct work_struct *work)
{
	unsigned long end = jiffies + msecs_to_jiffies(pf_stall.ms);

	local_bh_disable();
	WRITE_ONCE(pf_stall.running, true);
	while (time_before(jiffies, end)) {
		mdelay(10);
		touch_softlockup_watchdog();
	}
	WRITE_ONCE(pf_stall.running, false);
	local_bh_enable();
	pr_info("cdx: portal stall on CPU %d ended after %u ms\n",
		raw_smp_processor_id(), pf_stall.ms);
	/* The barrier is the stall's: the stall is over once it has finished. */
	flush_work(&pf_stall.probe.work);
	mutex_lock(&pf_lock);
	pf_stall.active = false;
	mutex_unlock(&pf_lock);
}

static int pf_stall_set(const char *val, const struct kernel_param *kp)
{
	unsigned int ms, cpu;
	int rc;

	rc = kstrtouint(val, 0, &ms);
	if (rc)
		return rc;
	if (!ms || ms > PF_STALL_MAX_MS || cpumask_empty(qman_affine_cpus()))
		return -EINVAL;
	cpu = cpumask_first(qman_affine_cpus());
	mutex_lock(&pf_lock);
	if (!pf_ready || pf_stall.active) {
		mutex_unlock(&pf_lock);
		return pf_ready ? -EBUSY : -EAGAIN;
	}
	pf_stall.ms = ms;
	pf_stall.active = true;
	pf_stall.stalls++;
	queue_work_on(cpu, system_highpri_wq, &pf_stall.work);
	pf_probe_start(&pf_stall.probe, cpu);
	mutex_unlock(&pf_lock);
	pr_info("cdx: portal stall on CPU %u for %u ms\n", cpu, ms);
	return 0;
}

static int pf_stall_get(char *buf, const struct kernel_param *kp)
{
	int n = sysfs_emit(buf, "stalls %u active %u", pf_stall.stalls,
			   READ_ONCE(pf_stall.active));

	return pf_probe_emit(buf, n, &pf_stall.probe);
}

static const struct kernel_param_ops pf_stall_ops = {
	.set = pf_stall_set,
	.get = pf_stall_get,
};
module_param_cb(portal_stall, &pf_stall_ops, NULL, 0600);
MODULE_PARM_DESC(portal_stall, "\"MS\": hold the first CPU with bottom halves off for MS ms, so nothing services its portal, and issue a barrier meanwhile (test)");

/* A CPU's portal interrupt masked at once, under the traffic of a WireGuard
 * steer queue, until a time after that steer's next unlink: its handler and
 * NAPI stop, so the entries QMan has put in its dequeue ring -- that queue's
 * among them -- stay there, and the messages in its message ring, across the
 * teardown that follows, until a timer -- not a phase of the teardown, which
 * may itself be waiting on that portal -- enables it again. Never the first
 * CPU's, whose portal takes the host commands' answers the steer's delete
 * waits for. */
static struct {
	struct timer_list end;
	/* Taken by the timer too. */
	spinlock_t lock;
	/* How long the mask outlasts the unlink; the mutes begun. */
	unsigned int ms, mutes;
	bool active;
	int cpu, irq;
	/* The steer queue the mute is for. */
	u32 fqid;
	/* When the mask began, and when it is to end: a timer that fires
	 * before then, the end having moved, leaves it. */
	unsigned long since, end_at;
	/* The steer's unlink: begun within the mask, and over -- still within
	 * it or not, on which CPU, how far into the mask it began. */
	bool unlinking, unlinked, unlinked_muted;
	int unlink_cpu, unlink_ms;
	/* As the unlink began, the muted ring's entries of the queue and all
	 * of them; all of them as the mask ended. */
	int queued, held, left;
	/* The queue's state as QMan had it (QUERYFQ_NP's, the retirement
	 * pending bit with it) as the unlink began and as the mask ended, and
	 * how far into the mask its FQID was released: what holds a teardown
	 * up, QMan or cdx. */
	int fq_unlink, fq_end, released_ms;
	/* Steer queue FQIDs released while masked, and the steer queues made
	 * on one of them before the mask ended: frames of the old queue the
	 * muted ring holds would be dispatched to the new one, which no log
	 * line shows. Every allocator here hands out the lowest free first. */
	u32 released[4];
	unsigned int nreleased, reused;
	/* Steer queues made and released since cdx loaded. */
	unsigned int made, freed;
} pf_mute;

/* How long a state query may wait on QMan. */
#define PF_MUTE_QUERY_US	1000

/* Steer queue @fqid's state as QMan has it (QM_MCR_NP_STATE_*, with the
 * retirement-pending bit), or a negative errno: whether its retirement waits
 * on the masked portal, or is done. Bounded; nothing but the FQID is read. */
static int pf_mute_fq_state(u32 fqid)
{
	struct qman_fq fq = { .fqid = fqid };
	struct qm_mcr_queryfq_np np;
	int rc;

	rc = qman_query_fq_np_timeout(&fq, &np, PF_MUTE_QUERY_US);
	return rc ? rc : np.state;
}

static void pf_mute_end(struct timer_list *timer)
{
	unsigned long flags;
	int irq = -1, cpu = -1, left = 0, state = 0;
	unsigned int ms = 0;
	u32 fqid = 0;

	spin_lock_irqsave(&pf_mute.lock, flags);
	if (pf_mute.active && !time_before(jiffies, pf_mute.end_at)) {
		cpu = pf_mute.cpu;
		left = qman_affine_portal_dqrr_pending(cpu);
		pf_mute.left = left;
		pf_mute.active = false;
		irq = pf_mute.irq;
		fqid = pf_mute.fqid;
		ms = jiffies_to_msecs(jiffies - pf_mute.since);
	}
	spin_unlock_irqrestore(&pf_mute.lock, flags);
	if (irq < 0)
		return;
	/* Before the portal polls again: still retiring, waiting on it? */
	state = pf_mute_fq_state(fqid);
	WRITE_ONCE(pf_mute.fq_end, state);
	enable_irq(irq);
	pr_info("cdx: portal of CPU %d unmuted after %u ms, %d entries in its dequeue ring; steer queue fqid 0x%x in state %d\n",
		cpu, ms, left, fqid, state);
}

/* cdx_wg_steer_unlink(), control mutex held, before the entry goes: the first
 * within a mask moves its end to `ms` from now, and notes what the muted ring
 * holds, of the steer queue and in all. */
void cdx_portal_faults_steer_unlink(void)
{
	unsigned long flags;
	int cpu = -1, queued, held, state;
	unsigned int ms = 0;
	u32 fqid = 0;

	spin_lock_irqsave(&pf_mute.lock, flags);
	if (pf_mute.active && !pf_mute.unlinking && !pf_mute.unlinked) {
		pf_mute.unlinking = true;
		pf_mute.unlink_ms = jiffies_to_msecs(jiffies - pf_mute.since);
		pf_mute.end_at = jiffies + msecs_to_jiffies(pf_mute.ms);
		mod_timer(&pf_mute.end, pf_mute.end_at);
		cpu = pf_mute.cpu;
		fqid = pf_mute.fqid;
		ms = pf_mute.unlink_ms;
	}
	spin_unlock_irqrestore(&pf_mute.lock, flags);
	if (cpu < 0)
		return;
	queued = qman_affine_portal_dqrr_held(cpu, fqid);
	held = qman_affine_portal_dqrr_pending(cpu);
	state = pf_mute_fq_state(fqid);
	WRITE_ONCE(pf_mute.queued, queued);
	WRITE_ONCE(pf_mute.held, held);
	WRITE_ONCE(pf_mute.fq_unlink, state);
	pr_info("cdx: WireGuard steer unlink on CPU %u, %u ms into the mute of CPU %d's portal: %d entries in its dequeue ring, %d of fqid 0x%x, in state %d\n",
		raw_smp_processor_id(), ms, cpu, held, queued, fqid, state);
}

/* After cdx_wg_steer_unlink(): its entry gone, its queue torn down -- in the
 * same drain as the device's other queues at an unregistration -- or kept. */
void cdx_portal_faults_steer_unlinked(void)
{
	unsigned long flags;

	spin_lock_irqsave(&pf_mute.lock, flags);
	if (pf_mute.unlinking) {
		pf_mute.unlinking = false;
		pf_mute.unlinked = true;
		pf_mute.unlinked_muted = pf_mute.active;
		pf_mute.unlink_cpu = raw_smp_processor_id();
	}
	spin_unlock_irqrestore(&pf_mute.lock, flags);
}

/* A steer queue made (cdx_wg_rxq_create()) or released (cdx_wg_rxq_destroy(),
 * its FQID given back). */
void cdx_portal_faults_steer_queue(u32 fqid, bool made)
{
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&pf_mute.lock, flags);
	if (made)
		pf_mute.made++;
	else
		pf_mute.freed++;
	if (pf_mute.active) {
		if (!made && fqid == pf_mute.fqid)
			pf_mute.released_ms = jiffies_to_msecs(jiffies - pf_mute.since);
		if (!made && pf_mute.nreleased < ARRAY_SIZE(pf_mute.released))
			pf_mute.released[pf_mute.nreleased++] = fqid;
		for (i = 0; made && i < pf_mute.nreleased; i++)
			if (pf_mute.released[i] == fqid) {
				pf_mute.reused++;
				pr_warn("cdx: steer queue fqid 0x%x made again while the portal of CPU %d, muted, may hold frames of its last one\n",
					fqid, pf_mute.cpu);
				break;
			}
	}
	spin_unlock_irqrestore(&pf_mute.lock, flags);
}

/* "MS CPU FQID": mask CPU's portal interrupt now -- an affine CPU with a portal
 * of its own, not the first -- for steer queue FQID, until MS milliseconds
 * after the next steer unlink, or PF_MUTE_WAIT_MS without one. "0" ends a
 * running mask now. */
static int pf_mute_set(const char *val, const struct kernel_param *kp)
{
	const struct cpumask *cpus = qman_affine_cpus();
	int rc, cpu = -1, fqid = 0, n;
	unsigned int ms = 0;
	unsigned long flags;

	n = sscanf(val, "%u %d %i", &ms, &cpu, &fqid);
	if (n == 1 && !ms) {
		spin_lock_irqsave(&pf_mute.lock, flags);
		if (pf_mute.active) {
			pf_mute.end_at = jiffies;
			mod_timer(&pf_mute.end, jiffies);
		}
		spin_unlock_irqrestore(&pf_mute.lock, flags);
		return 0;
	}
	if (n != 3 || !ms || ms > PF_MUTE_MAX_MS || fqid <= 0 || cpu < 0 || cpu >= nr_cpu_ids ||
	    !cpumask_test_cpu(cpu, cpus) || cpu == cpumask_first(cpus) ||
	    !qman_get_affine_portal(cpu))
		return -EINVAL;
	mutex_lock(&pf_lock);
	if (!pf_ready) {
		mutex_unlock(&pf_lock);
		return -EAGAIN;
	}
	rc = 0;
	/* Masked and timed under the lock: unload then finds either no mute or
	 * one whose timer it can cancel. */
	spin_lock_irqsave(&pf_mute.lock, flags);
	if (pf_mute.active) {
		rc = -EBUSY;
	} else {
		pf_mute.active = true;
		pf_mute.ms = ms;
		pf_mute.cpu = cpu;
		pf_mute.irq = qman_p_get_portal_config(qman_get_affine_portal(cpu))->irq;
		pf_mute.fqid = fqid;
		pf_mute.unlinking = pf_mute.unlinked = pf_mute.unlinked_muted = false;
		pf_mute.unlink_cpu = pf_mute.unlink_ms = -1;
		pf_mute.queued = pf_mute.held = pf_mute.left = -1;
		pf_mute.fq_unlink = pf_mute.fq_end = pf_mute.released_ms = -1;
		pf_mute.nreleased = 0;
		pf_mute.mutes++;
		pf_mute.since = jiffies;
		pf_mute.end_at = jiffies + msecs_to_jiffies(PF_MUTE_WAIT_MS);
		disable_irq_nosync(pf_mute.irq);
		mod_timer(&pf_mute.end, pf_mute.end_at);
	}
	spin_unlock_irqrestore(&pf_mute.lock, flags);
	mutex_unlock(&pf_lock);
	if (!rc)
		pr_info("cdx: portal of CPU %d muted for steer queue fqid 0x%x, until %u ms after its unlink\n",
			cpu, (u32)fqid, ms);
	return rc;
}

/* What the knob did, and while a mask stands, what the muted ring holds of
 * the steer queue now (`queued_now`, -1 otherwise). */
static int pf_mute_get(char *buf, const struct kernel_param *kp)
{
	unsigned long flags;
	int cpu = -1, now = -1, n;
	u32 fqid;

	spin_lock_irqsave(&pf_mute.lock, flags);
	if (pf_mute.active)
		cpu = pf_mute.cpu;
	fqid = pf_mute.fqid;
	spin_unlock_irqrestore(&pf_mute.lock, flags);
	if (cpu >= 0)
		now = qman_affine_portal_dqrr_held(cpu, fqid);
	spin_lock_irqsave(&pf_mute.lock, flags);
	n = sysfs_emit(buf, "mutes %u active %u cpu %d ms %u fqid 0x%x queued_now %d unlinked %u unlink_ms %d queued %d held %d left %d unlinked_muted %u unlink_cpu %d reused %u made %u released %u fq_unlink %d fq_end %d released_ms %d\n",
		       pf_mute.mutes, pf_mute.active, pf_mute.cpu, pf_mute.ms, pf_mute.fqid,
		       pf_mute.active ? now : -1, pf_mute.unlinked, pf_mute.unlink_ms,
		       pf_mute.queued, pf_mute.held, pf_mute.left, pf_mute.unlinked_muted,
		       pf_mute.unlink_cpu, pf_mute.reused, pf_mute.made, pf_mute.freed,
		       pf_mute.fq_unlink, pf_mute.fq_end, pf_mute.released_ms);
	spin_unlock_irqrestore(&pf_mute.lock, flags);
	return n;
}

static const struct kernel_param_ops pf_mute_ops = {
	.set = pf_mute_set,
	.get = pf_mute_get,
};
module_param_cb(wg_steer_mute, &pf_mute_ops, NULL, 0600);
MODULE_PARM_DESC(wg_steer_mute, "\"MS CPU FQID\": mask CPU's portal interrupt now, under steer queue FQID's traffic, until MS ms after the next WireGuard steer unlink; \"0\" ends it (test)");

/* Unload ends a hold early and waits out a stall, whose work is the module's
 * code, and gives a muted portal its interrupt back. */
static void cdx_portal_faults_exit(void)
{
	unsigned long flags;
	int irq = -1;

	mutex_lock(&pf_lock);
	pf_ready = false;
	mutex_unlock(&pf_lock);
	/* No longer active, so no unlink moves the timer again; then the timer
	 * is gone before the interrupt comes back. */
	spin_lock_irqsave(&pf_mute.lock, flags);
	if (pf_mute.active) {
		pf_mute.active = false;
		irq = pf_mute.irq;
	}
	spin_unlock_irqrestore(&pf_mute.lock, flags);
	timer_delete_sync(&pf_mute.end);
	if (irq >= 0)
		enable_irq(irq);
	cancel_delayed_work_sync(&pf_backlog.end);
	flush_work(&pf_backlog.probe.work);
	mutex_lock(&pf_lock);
	if (pf_backlog.active)
		pf_backlog_teardown(true);
	mutex_unlock(&pf_lock);
	flush_work(&pf_stall.work);
	flush_work(&pf_stall.probe.work);
}

void cdx_portal_faults_init(void)
{
	INIT_DELAYED_WORK(&pf_backlog.end, pf_backlog_end);
	INIT_WORK(&pf_backlog.probe.work, pf_probe_fn);
	pf_backlog.probe.load = "backlog";
	pf_backlog.probe.loaded = pf_backlog_loaded;
	INIT_WORK(&pf_stall.work, pf_stall_fn);
	INIT_WORK(&pf_stall.probe.work, pf_probe_fn);
	pf_stall.probe.load = "stall";
	pf_stall.probe.loaded = pf_stall_loaded;
	spin_lock_init(&pf_mute.lock);
	timer_setup(&pf_mute.end, pf_mute_end, 0);
	pf_mute.cpu = pf_mute.unlink_cpu = pf_mute.unlink_ms = -1;
	pf_mute.queued = pf_mute.held = pf_mute.left = -1;
	pf_mute.fq_unlink = pf_mute.fq_end = pf_mute.released_ms = -1;
	register_cdx_deinit_func(cdx_portal_faults_exit);
	mutex_lock(&pf_lock);
	pf_ready = true;
	mutex_unlock(&pf_lock);
}

#else

void cdx_portal_faults_init(void)
{
}

#endif
