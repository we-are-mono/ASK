/* Health probe for the platform watchdog. It changes nothing but its record of
 * the RTNL request it leaves outstanding. SPDX-License-Identifier: GPL-2.0+ */
#define _GNU_SOURCE
#include "runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

void ft_failure_reason(char *reason, size_t n)
{
	/* What CDX's datapath restart waits for, if one does: context for a
	 * failure, never one itself -- the datapath forwards in software
	 * meanwhile. Read without RTNL, which a failed probe may not get. */
	char degraded[96] = "";
	FILE *f = fopen(FT_CDX_MODULE "/parameters/flowtable_degraded_reason", "r");
	/* A failed read leaves the buffer indeterminate, not empty. */
	if (f) { if (!fgets(degraded, sizeof(degraded), f)) degraded[0] = 0; fclose(f); }
	degraded[strcspn(degraded, "\r\n")] = 0;
	snprintf(reason, n, "datapath health check failed or timed out%s%s",
		 degraded[0] ? "; classifier bypassed: " : "", degraded);
}

static int rtnl_probe(struct ft_ctx *ctx)
{
	/* A single RTM_GETLINK takes RTNL in the pinned kernel, including when
	 * no hardware flow is installed. Taking it blocks inside sendto() for
	 * as long as the RTNL queue ahead of the request takes, which the probe
	 * bounds by the request's age rather than by this process. The answer
	 * is queued before sendto() returns; the receive timeout covers only
	 * an answer lost on the way. */
	struct { struct nlmsghdr h; struct ifinfomsg i; } request = {
		.h = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
		      .nlmsg_type = RTM_GETLINK, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1},
		.i = {.ifi_family = AF_UNSPEC, .ifi_index = 1},
	};
	struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
	char buf[8192];
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE), rc = -1;
	if (fd < 0) goto error;
	struct timeval timeout = {.tv_sec = 5};
	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) goto out;
	if (sendto(fd, &request, request.h.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) != request.h.nlmsg_len) goto out;
	ssize_t n = recv(fd, buf, sizeof(buf), 0);
	struct nlmsghdr *reply = (void *)buf;
	if (n >= (ssize_t)sizeof(*reply) && NLMSG_OK(reply, n) &&
	    reply->nlmsg_type == RTM_NEWLINK && reply->nlmsg_seq == 1) rc = 0;
	else if (n >= 0) errno = EPROTO;
out:
	{ int saved = errno; close(fd); errno = saved; }
error:
	if (rc) snprintf(ctx->err, sizeof(ctx->err), "RTNL health check failed: %s", strerror(errno));
	return rc;
}

#ifndef FT_HEALTH_TIMEOUT_MS
#define FT_HEALTH_TIMEOUT_MS 5000
#endif

/* The longest one holder may keep RTNL while one of the probe's requests waits
 * for it.
 *
 * A probe that gives up on its request cannot take it back: rtnl_lock() sleeps
 * uninterruptibly, so a killed requester stays queued until its turn. Asking
 * again queued the new request behind the old one and everything since, and
 * RTNL that answered every request 7 s late failed every probe -- three, and
 * the board was reset (A466).
 *
 * So the probe keeps at most one request outstanding, across probes and
 * processes, and never kills it: the process making it, the waiter, holds
 * RTNL_LOCK from before its request until its answer is recorded. A probe that
 * finds the lock held waits for that answer instead of asking again, and one
 * whose window closes first is still waiting (FT_HEALTH_WAITING): no miss.
 *
 * Nor does the request's age fail it. RTNL is a mutex whose waiters queue in
 * arrival order, and a waiter passed over once at the head has the next
 * release handed to it (MUTEX_FLAG_HANDOFF): a request waits for the sum of
 * the holds queued ahead of it, short ones included, and an unprivileged user
 * can queue thousands of cheap link changes from their own user and network
 * namespaces. Failed at 30 s of age, that cost a reset and a recovery attempt
 * (A496). What nothing queued behind it gets past is a holder that keeps RTNL,
 * so, as for CDX's transaction (A411), the probe reads how long the current
 * holder has held it (RTNL_HOLD, which ASK's kernel series exports) and fails
 * once one has held it FT_HEALTH_RTNL_MS, however young its request; RTNL
 * changing hands keeps it waiting, however old. Where the kernel does not say,
 * the request's own age is the rule instead.
 *
 * One hold that long still fails, by design: it is what a wedge looks like,
 * and an unprivileged user can still cause one -- a dying namespace's devices
 * are unregistered under a single RTNL hold (cleanup_net()). Where nothing
 * needs them, consumers disable unprivileged user namespaces. The longest
 * benign holds known are seconds (A397). A request RTNL leaves unanswered while
 * no holder keeps it -- its waiter stopped, or stalled outside RTNL -- keeps
 * the probe waiting: no miss, and no proof to clear the budget on either. A
 * wedge fails the probe once its holder has kept RTNL 30 s; a probe sees that
 * within 5 s, and the monitor's third consecutive miss comes 10 s later: it
 * gives up within 45 s. */
#ifndef FT_HEALTH_RTNL_MS
#define FT_HEALTH_RTNL_MS 30000
#endif
#define RTNL_HOLD "/proc/sys/net/core/rtnl_hold_ms"

/* The waiter's lock, held for its life; and the record, whose own lock every
 * reader and writer holds for the read or write alone. Holding the record's,
 * a probe that finds the waiter's held knows a waiter holds it. */
#define RTNL_LOCK   FT_RUNTIME "/health-rtnl.lock"
#define RTNL_RECORD FT_RUNTIME "/health-rtnl"
#define RTNL_MAGIC  0x524e4c31u   /* this layout */
/* Longer than any holder of the record's lock holds it; within the window. */
#define RTNL_RECORD_LOCK_MS (FT_HEALTH_TIMEOUT_MS / 5)
/* What rtnl_look() returns when the record's lock was not free by the time
 * it was given (ctx->err set). */
#define RTNL_RECORD_HELD (-2)

struct rtnl_record {
	uint32_t magic;
	uint32_t asked;       /* requests made; the last one is numbered so */
	uint32_t answered;    /* the request last answered, 0 for none */
	uint32_t reported;    /* the answer a probe last gave as its verdict */
	int64_t asked_ms;     /* when the last request was made (CLOCK_MONOTONIC) */
	int64_t answered_ms;  /* when the last answer came */
	int32_t rc;           /* the last answer: 0, or -1 with err */
	char err[sizeof(((struct ft_ctx *)0)->err)];
};

/* What a probe waits for: the answer to request `want` or a later one. */
struct rtnl_wait {
	uint32_t want;        /* 0 until it asks or finds a request outstanding */
	pid_t waiter;         /* the waiter it started, 0 for none */
	int64_t age_ms;       /* how long the request outstanding has waited */
	bool kept;            /* or how long since its answer, the lock still held */
	long held_ms;         /* how long RTNL's holder had held it, -1 unsaid */
};

/* One step of the probe as its child reports it: what it concluded and why,
 * in one write, so a step arrives whole or not at all. */
struct ft_probe_step { int rc; char err[sizeof(((struct ft_ctx *)0)->err)]; };

static void report(int fd, struct ft_ctx *ctx, int rc)
{
	struct ft_probe_step step = {.rc = rc};
	if (!rc) ctx->err[0] = 0;
	memcpy(step.err, ctx->err, sizeof(step.err));
	ssize_t n;
	do n = write(fd, &step, sizeof(step)); while (n < 0 && errno == EINTR);
	/* The parent takes a step that did not arrive as a failed probe; what
	 * is left here is to say why. */
	if (n != (ssize_t)sizeof(step))
		ft_log(LOG_WARNING, "health probe cannot report a step: %s",
		       n < 0 ? strerror(errno) : "short write");
}

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void pause_ms(int64_t ms)
{
	struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000};
	nanosleep(&ts, NULL);
}

/* How long CDX's transaction has been held by its current holder, 0 while it
 * is free; -1 where CDX does not say. Read without the transaction. */
static long transaction_held_ms(void)
{
	long held = -1;
	FILE *f = fopen(FT_CDX_MODULE "/parameters/flowtable_hold_ms", "r");
	if (f) { if (fscanf(f, "%ld", &held) != 1) held = -1; fclose(f); }
	return held;
}

/* How long RTNL's current holder has held it, 0 while it is free; -1 where
 * the kernel does not say. Read without RTNL. */
static long rtnl_held_ms(void)
{
	long held = -1;
	FILE *f = fopen(RTNL_HOLD, "r");
	if (f) { if (fscanf(f, "%ld", &held) != 1 || held < 0) held = -1; fclose(f); }
	return held;
}

/* The record, open and locked by `deadline`, or -1 with errno (EWOULDBLOCK
 * when it was not free by then); a negative deadline waits however long it
 * takes. */
static int record_lock(int64_t deadline)
{
	bool wait = deadline < 0;
	int fd = ft_runtime_open(RTNL_RECORD, O_RDWR | O_CREAT);
	while (fd >= 0 && flock(fd, wait ? LOCK_EX : LOCK_EX | LOCK_NB)) {
		int saved = errno;
		if (saved != EINTR && (saved != EWOULDBLOCK || now_ms() >= deadline)) {
			close(fd);
			errno = saved;
			return -1;
		}
		pause_ms(1);
	}
	return fd;
}

/* Whether the record holds one written here; one that does not reads as
 * none ever made. Read under its lock, so never half written. */
static bool record_read(int fd, struct rtnl_record *r)
{
	ssize_t n;
	do n = pread(fd, r, sizeof(*r), 0); while (n < 0 && errno == EINTR);
	if (n == (ssize_t)sizeof(*r) && r->magic == RTNL_MAGIC) {
		r->err[sizeof(r->err) - 1] = 0;
		return true;
	}
	memset(r, 0, sizeof(*r));
	r->magic = RTNL_MAGIC;
	return false;
}

static int record_write(int fd, const struct rtnl_record *r)
{
	ssize_t n;
	do n = pwrite(fd, r, sizeof(*r), 0); while (n < 0 && errno == EINTR);
	if (n == (ssize_t)sizeof(*r)) return 0;
	if (n >= 0) errno = EIO;
	return -1;
}

/* The waiter: holds RTNL_LOCK, through `lock`, until its answer to request
 * `asked` is recorded, however long RTNL takes, and keeps nothing else of the
 * probe's -- a caller reading the probe's output to its end must not wait for
 * RTNL, and what signals the caller's process group cannot end a process
 * waiting for RTNL anyway. Unrecorded, its answer is lost, and the probe
 * waiting for it fails. */
static void __attribute__((noreturn)) rtnl_waiter(int lock, uint32_t asked)
{
	struct ft_ctx ctx;
	struct rtnl_record r;
	int keep = fcntl(lock, F_DUPFD_CLOEXEC, 3), null = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (keep < 0 || null < 0 || dup2(null, 0) < 0 || dup2(null, 1) < 0 || dup2(null, 2) < 0 ||
	    (keep > 3 && close_range(3, (unsigned)keep - 1, 0)) || close_range((unsigned)keep + 1, ~0U, 0))
		_exit(1);
	if (setsid() < 0)
		_exit(1);
	memset(&ctx, 0, sizeof(ctx));
	int rc = rtnl_probe(&ctx);
	int fd = record_lock(-1);
	if (fd < 0)
		_exit(1);
	if (!record_read(fd, &r))
		r.asked = asked;
	r.answered = asked;
	r.answered_ms = now_ms();
	r.rc = rc;
	memcpy(r.err, ctx.err, sizeof(r.err));
	_exit(record_write(fd, &r) ? 1 : 0);
}

/* One look at RTNL's verdict, the record's lock taken by `lock_by`: 0
 * answered, -1 failed (ctx->err), 1 while a request within the bound is
 * outstanding, or RTNL_RECORD_HELD. */
static int rtnl_look(struct ft_ctx *ctx, struct rtnl_wait *w, int64_t lock_by)
{
	struct rtnl_record r;
	int fd = record_lock(lock_by), lock;
	if (fd < 0) {
		int held = errno == EWOULDBLOCK;
		snprintf(ctx->err, sizeof(ctx->err), "cannot lock the RTNL health record: %s",
			 held ? "held past its bound" : strerror(errno));
		return held ? RTNL_RECORD_HELD : -1;
	}
	bool valid = record_read(fd, &r);
	int64_t now = now_ms(), since = now - r.answered_ms;
	/* The answer this probe waits for; or, waiting for none yet, an answer
	 * no probe has given as its verdict, as recent as a request may take:
	 * one that came after an earlier probe's window closed. */
	if (w->want ? r.answered >= w->want :
	    r.answered > r.reported && since >= 0 && since <= FT_HEALTH_RTNL_MS) {
		if (r.reported < r.answered) {
			r.reported = r.answered;
			/* Unrecorded, a later probe gives the answer again; but one
			 * that cannot write the record cannot ask either, and
			 * fails then. */
			(void)record_write(fd, &r);
		}
		close(fd);
		if (!r.rc) return 0;
		memcpy(ctx->err, r.err, sizeof(ctx->err));
		return -1;
	}
	lock = ft_runtime_open(RTNL_LOCK, O_RDWR | O_CREAT);
	if (lock >= 0 && !flock(lock, LOCK_EX | LOCK_NB)) {
		/* No waiter. */
		if (w->waiter) {
			snprintf(ctx->err, sizeof(ctx->err), "RTNL health request ended without an answer");
			goto fail;
		}
		r.asked++;
		r.asked_ms = now;
		if (record_write(fd, &r)) {
			snprintf(ctx->err, sizeof(ctx->err), "cannot record the RTNL health request: %s", strerror(errno));
			goto fail;
		}
		close(fd);
		pid_t pid = fork();
		if (!pid) rtnl_waiter(lock, r.asked);
		int saved = errno;
		close(lock);
		if (pid < 0) {
			snprintf(ctx->err, sizeof(ctx->err), "cannot start health probe: %s", strerror(saved));
			return -1;
		}
		w->waiter = pid;
		w->want = r.asked;
		w->age_ms = 0;
		w->kept = false;
		w->held_ms = -1;
		return 1;
	}
	if (lock < 0 || errno != EWOULDBLOCK) {
		snprintf(ctx->err, sizeof(ctx->err), "cannot lock the RTNL health request: %s", strerror(errno));
		goto fail;
	}
	close(lock);
	close(fd);
	/* A waiter holds it: never a second request behind its. */
	if (!valid) {
		snprintf(ctx->err, sizeof(ctx->err), "unreadable RTNL health record");
		return -1;
	}
	w->kept = r.answered == r.asked;
	if (w->kept) {
		/* Its answer is in and given, and the waiter leaving -- unless
		 * something keeps the lock: a waiter stopped before it exits, a
		 * probe stopped before it closed the lock it forked the waiter
		 * with. Aged from the answer, so that holds no probe for ever. */
		w->age_ms = since;
		if (since >= FT_HEALTH_RTNL_MS) {
			snprintf(ctx->err, sizeof(ctx->err),
				 "RTNL health request answered %lld ms ago, its lock still held",
				 (long long)since);
			return -1;
		}
		return 1;
	}
	if (!w->want) w->want = r.asked;
	w->age_ms = now - r.asked_ms;
	/* One holder keeping RTNL fails it, however young the request; a queue
	 * changing hands does not, however old. Unsaid, the request's age. */
	w->held_ms = rtnl_held_ms();
	if (w->held_ms >= FT_HEALTH_RTNL_MS) {
		snprintf(ctx->err, sizeof(ctx->err),
			 "RTNL held for %ld ms by its current holder; its health request waited %lld ms",
			 w->held_ms, (long long)w->age_ms);
		return -1;
	}
	if (w->held_ms < 0 && w->age_ms >= FT_HEALTH_RTNL_MS) {
		snprintf(ctx->err, sizeof(ctx->err), "RTNL has not answered a health request for %lld ms",
			 (long long)w->age_ms);
		return -1;
	}
	return 1;
fail:
	if (lock >= 0) close(lock);
	close(fd);
	return -1;
}

/* Look until RTNL's verdict or the deadline, at which a request within the
 * bound still outstanding is FT_HEALTH_WAITING. A look waits for the record's
 * lock no later than the deadline: one cut short there leaves the last look's
 * verdict standing, and a lock that stays held fails the next probe's first
 * look, which is given its whole bound. */
static int rtnl_wait(struct ft_ctx *ctx, struct rtnl_wait *w, int64_t deadline)
{
	for (int64_t nap = 1;; nap = nap < 50 ? nap * 2 : 50) {
		int64_t lock_by = now_ms() + RTNL_RECORD_LOCK_MS;
		bool last = lock_by >= deadline;
		int rc = rtnl_look(ctx, w, last ? deadline : lock_by);
		if (rc == RTNL_RECORD_HELD) {
			if (!last) return -1;
		} else if (rc <= 0) {
			return rc;
		}
		int64_t left = deadline - now_ms();
		if (left <= 0) {
			if (w->kept)
				snprintf(ctx->err, sizeof(ctx->err),
					 "RTNL health request answered %lld ms ago, its lock still held, of the %d ms allowed",
					 (long long)w->age_ms, FT_HEALTH_RTNL_MS);
			else if (w->held_ms >= 0)
				snprintf(ctx->err, sizeof(ctx->err),
					 "RTNL busy: its health request has waited %lld ms, its holder held it %ld of the %d ms one may",
					 (long long)w->age_ms, w->held_ms, FT_HEALTH_RTNL_MS);
			else
				snprintf(ctx->err, sizeof(ctx->err),
					 "RTNL busy: its health request has waited %lld ms of the %d ms it may",
					 (long long)w->age_ms, FT_HEALTH_RTNL_MS);
			return FT_HEALTH_WAITING;
		}
		pause_ms(nap < left ? nap : left);
	}
}

int ft_health(struct ft_ctx *ctx)
{
	struct ft_probe_step step;
	struct rtnl_wait rtnl = {.held_ms = -1};
	int64_t deadline = now_ms() + FT_HEALTH_TIMEOUT_MS;
	int p[2], verdict, rc = -1;
	pid_t child = -1;
	if (ft_runtime_dir()) {
		snprintf(ctx->err, sizeof(ctx->err), "unsafe runtime directory: %s", strerror(errno));
		return -1;
	}
	/* RTNL first: that it answers is a verdict of its own, which must not
	 * wait for CDX's transaction. A request made here is made before the
	 * backend's reader exists, so that holds nothing of the waiter's. */
	verdict = rtnl_look(ctx, &rtnl, now_ms() + RTNL_RECORD_LOCK_MS);
	if (verdict < 0) goto out;
	/* Then the backend, read meanwhile: one that cannot say is unhealthy.
	 * A latch CDX is restarting after is not, however long the restart
	 * waits: the classifier is bypassed and the ports forward in software. */
	if (pipe2(p, O_CLOEXEC)) goto error;
	child = fork();
	if (child < 0) { close(p[0]); close(p[1]); goto error; }
	if (!child) {
		struct ft_backend b;
		close(p[0]);
		report(p[1], ctx, ft_backend_read(ctx, &b));
		_exit(0);
	}
	close(p[1]);
	if (verdict > 0)
		verdict = rtnl_wait(ctx, &rtnl, deadline);
	if (verdict < 0) goto done;
	struct pollfd event = {.fd = p[0], .events = POLLIN};
	int64_t left = deadline - now_ms();
	int ready = poll(&event, 1, left > 0 ? (int)left : 0);
	if (ready > 0 && read(p[0], &step, sizeof(step)) == sizeof(step)) {
		if (step.rc) memcpy(ctx->err, step.err, sizeof(ctx->err));
		else rc = verdict;
		goto done;
	}
	/* The backend's read waits for CDX's transaction, behind every
	 * caller queued for it: under a route-flap storm with traffic in
	 * software, past the deadline while each holder let it go in
	 * turn, and three such probes rebooted a board that was
	 * forwarding (A411). What nothing behind it gets past is a
	 * holder that keeps it past the deadline. A child that ended
	 * without saying is no such wait. */
	long held = !ready ? transaction_held_ms() : -1;
	if (held >= FT_HEALTH_TIMEOUT_MS)
		snprintf(ctx->err, sizeof(ctx->err), "CDX transaction held for %ld ms", held);
	else if (held >= 0)
		rc = verdict;
	else
		snprintf(ctx->err, sizeof(ctx->err), "datapath health probe failed or exceeded its deadline");
done:
	/* The unreaped child pins its PID. Never wait for an unkillable
	 * transaction waiter: return failure so the platform can reset the
	 * hardware, or success while the transaction changes hands. */
	kill(child, SIGKILL);
	(void)waitpid(child, NULL, WNOHANG);
	close(p[0]);
out:
	/* The waiter outlives a probe whose window closes first; whoever
	 * inherits it reaps it. */
	if (rtnl.waiter) (void)waitpid(rtnl.waiter, NULL, WNOHANG);
	return rc;
error:
	snprintf(ctx->err, sizeof(ctx->err), "cannot start health probe: %s", strerror(errno));
	goto out;
}
