/* The DPAA port's NAPI poll, compiled from the kernel source, called as
 * netpoll calls it.
 *
 * netpoll (netconsole) polls every NAPI of the device with a budget of 0,
 * scheduled or not, from whatever CPU it runs on, to clean transmit only
 * (poll_napi()). A port's per-CPU NAPI drains its CPU's QMan portal, which
 * only that CPU's poll may touch, and which is not even set until that CPU's
 * first frame: qman_p_poll_dqrr() dereferences it and BUG()s on a portal
 * whose dequeue interrupt is on. So a budget of 0 must not reach the portal;
 * any other budget polls it as before.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>

#define unlikely(x)		__builtin_expect(!!(x), 0)
#define container_of(p, t, m)	((t *)((char *)(p) - offsetof(t, m)))
#define DPA_BUG_ON(cond)	((void)(cond))
#define QM_PIRQ_DQRI		0x00020000

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		fprintf(stderr, "FAIL (line %d): ", __LINE__);		\
		fprintf(stderr, __VA_ARGS__);				\
		fputc('\n', stderr);					\
		_exit(1);						\
	}								\
} while (0)

struct napi_struct { int weight; };
struct qman_portal { bool dqri; };
struct dpa_napi_portal { struct napi_struct napi; struct qman_portal *p; };

static unsigned int polled, frames;

static int qman_p_poll_dqrr(struct qman_portal *p, unsigned int limit,
			    const struct napi_struct *napi)
{
	CHECK(p, "DQRR polled through a NAPI whose portal is not set");
	CHECK(!p->dqri, "DQRR polled with its interrupt on (the SDK's BUG_ON)");
	polled++;
	return frames < limit ? frames : limit;
}
static bool napi_complete_done(struct napi_struct *napi, int done) { return true; }
static int qman_p_irqsource_add(struct qman_portal *p, unsigned int bits)
{
	p->dqri = true;
	return 0;
}

#include "dpaa_netpoll_production.inc"

int main(void)
{
	struct qman_portal portal = { .dqri = true };
	struct dpa_napi_portal np = { .napi = { .weight = 64 } };

	/* netpoll, before this CPU took a frame, and after. */
	CHECK(dpaa_eth_poll(&np.napi, 0) == 0 && !polled,
	      "netpoll's budget-0 poll reached an unset portal");
	np.p = &portal;
	CHECK(dpaa_eth_poll(&np.napi, 0) == 0 && !polled,
	      "netpoll's budget-0 poll reached a portal its CPU drains");

	/* The port's own poll, scheduled with DQRI masked: drains and unmasks. */
	portal.dqri = false;
	frames = 3;
	CHECK(dpaa_eth_poll(&np.napi, 64) == 3 && polled == 1 && portal.dqri,
	      "the port's own poll did not drain its portal");
	puts("DPAA netpoll: every case holds");
	return 0;
}
