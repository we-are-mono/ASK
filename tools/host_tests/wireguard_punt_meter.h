/* The exception policer's punt profile (dpa_cfg.c) as cdx_wg.c reads it for
 * a tripped steer queue's meter (cdx_wg_punt_meter()): its rate and burst, a
 * case's, under the policer lock, which no reader may take twice or keep. */
#ifndef WIREGUARD_PUNT_METER_H
#define WIREGUARD_PUNT_METER_H

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#ifndef SUCCESS
#define SUCCESS			0
#endif
#ifndef FAILURE
#define FAILURE			1
#endif
#ifndef U32_MAX
#define U32_MAX			UINT32_MAX
#endif
#define FMAN_INDEX		0
#define CDX_EXPT_ETH_RATELIMIT	0

static unsigned int punt_reads;
static bool punt_locked, punt_none, punt_bytes;
static uint32_t punt_rate = 195312, punt_burst = 64;

static void cdx_plcr_lock(void) { assert(!punt_locked); punt_locked = true; }
static void cdx_plcr_unlock(void) { assert(punt_locked); punt_locked = false; }
static int cdx_expt_rate_config(uint32_t fm_index, uint32_t type, uint32_t *limit, uint32_t *burst)
{
	assert(punt_locked && fm_index == FMAN_INDEX && type == CDX_EXPT_ETH_RATELIMIT);
	punt_reads++;
	if (punt_none)
		return FAILURE;
	*limit = punt_rate;
	*burst = punt_burst;
	return SUCCESS;
}
static bool cdx_expt_rate_is_packet_mode(uint32_t fm_index)
{
	assert(punt_locked && fm_index == FMAN_INDEX);
	return !punt_bytes;
}

#endif
