/* A channel's rates, programmed by cdx's ceetm_set_channel_rates() through the
 * SDK's conversion into a CEETM token rate, both compiled from production over
 * a QMan clock and prescaler set as qman_ceetm_set_prescaler() sets them. The
 * token rate's whole part is eleven bits: a rate past what they hold has to be
 * refused, never narrowed into the field, which shaped at what the narrowing
 * left. */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define EXPORT_SYMBOL(sym)
static u64 div64_u64(u64 n, u64 d) { return n / d; }

#include "ceetm_token_rate_defs.inc"

static u64 qman_clk;
static u16 pres;
static int qman_ceetm_get_prescaler(u16 *p) { *p = pres; return 0; }
static int qm_get_clock(u64 *clock_hz) { *clock_hz = qman_clk; return 0; }

#include "ceetm_token_rate_sdk.inc"

/* One channel, and what its shaper was last programmed with. */
struct shaper_info {
	uint64_t rate;
	uint32_t enable, bsize;
	struct qm_ceetm_rate token_cr, token_er;
};
struct ceetm_chnl_info { struct shaper_info shaper_info; };
static struct ceetm_chnl_info qm_chnl_info[1];
static uint32_t ceetm_channel_count(void) { return 1; }
static unsigned programmed;
static struct qm_ceetm_rate programmed_cr, programmed_er;
static int ceetm_program_channel_shaper(struct ceetm_chnl_info *chnl_ctx,
					struct qm_ceetm_rate *rate,
					struct qm_ceetm_rate *limit, uint32_t bsize)
{
	(void)chnl_ctx; (void)bsize;
	programmed++;
	programmed_cr = *rate;
	programmed_er = *limit;
	return 0;
}
#define ceetm_err(...) do {} while (0)

#include "ceetm_token_rate_cdx.inc"

/* What qman_ceetm_set_prescaler() writes for a clock and update period. */
static u16 prescaler(u64 clk, u64 period_ns)
{
	u64 temp = 0x400000ULL * 100;

	temp /= period_ns;
	temp *= 10000000;
	temp /= clk;
	return (u16)temp;
}

static u64 bps_of(struct qm_ceetm_rate r)
{
	u64 bps;

	assert(!qman_ceetm_tokenrate2bps(&r, &bps, 0));
	return bps;
}

int main(void)
{
	static const u64 clocks[] = { 300000000, 500000000, 700000000 };

	for (unsigned i = 0; i < sizeof(clocks) / sizeof(clocks[0]); i++) {
		struct qm_ceetm_rate top = { .whole = 0x7ff, .fraction = 0x1fff };
		u64 most, bps;

		qman_clk = clocks[i];
		pres = prescaler(qman_clk, 1000);
		assert(!qman_ceetm_tokenrate2bps(&top, &most, -1));
		/* Some 16 Gbit/s at the default 1 us update period. */
		assert(most > 16000000000ULL && most < 17000000000ULL);
		/* A port's line rate and below are programmed as asked, within
		 * a percent, committed and excess alike. */
		for (bps = 1000000; bps <= 10000000000ULL; bps *= 10) {
			programmed = 0;
			assert(!ceetm_set_channel_rates(0, bps, bps / 2));
			assert(programmed == 1);
			assert(bps_of(programmed_cr) <= bps + bps / 100 &&
			       bps_of(programmed_cr) + bps / 100 >= bps);
			assert(bps_of(programmed_er) <= bps / 2 + bps / 100 &&
			       bps_of(programmed_er) + bps / 100 >= bps / 2);
		}
		/* Up to the top of the token rate, a step short of it, still
		 * programs as asked: the eleven bits full, nothing carried. */
		programmed = 0;
		assert(!ceetm_set_channel_rates(0, most - most / 100000, 0));
		assert(programmed == 1 && programmed_cr.whole == 0x7ff);
		/* Past it is refused with nothing programmed, committed or
		 * excess: 16.5 Gbit/s narrowed into eleven bits shaped at about
		 * 117 Mbit/s, 20 Gbit/s at about 3.6. So is a rate that would
		 * wrap the conversion's own shifts. */
		const u64 past[] = { most + 1, most + most / 100, 20000000000ULL,
				     (u64)1 << 48, (u64)1 << 62, UINT64_MAX };
		for (unsigned j = 0; j < sizeof(past) / sizeof(past[0]); j++) {
			programmed = 0;
			if (ceetm_set_channel_rates(0, past[j], 0) != -EINVAL ||
			    ceetm_set_channel_rates(0, 1000000000ULL, past[j]) != -EINVAL ||
			    programmed) {
				fprintf(stderr, "clock %llu: %llu bps programmed as %u + %u/8192\n",
					(unsigned long long)qman_clk,
					(unsigned long long)past[j],
					programmed_cr.whole, programmed_cr.fraction);
				return 1;
			}
		}
	}
	puts("ceetm token rate: passed");
	return 0;
}
