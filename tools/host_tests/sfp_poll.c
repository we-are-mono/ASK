#include <stdbool.h>
#include <stdio.h>
#include <string.h>

enum {
	SFP_ENHOPTS_SOFT_TX_DISABLE = 1 << 6,
	SFP_ENHOPTS_SOFT_TX_FAULT = 1 << 5,
	SFP_ENHOPTS_SOFT_RX_LOS = 1 << 4,
	SFP_ENHOPTS_SOFT_RATE_SELECT = 1 << 3,
	SFP_F_TX_DISABLE = 1,
	SFP_F_TX_FAULT = 2,
	SFP_F_LOS = 4,
};

struct sfp_eeprom_id { struct { unsigned char enhopts; } ext; };
struct sfp {
	struct sfp_eeprom_id id;
	unsigned int state_hw_mask, state_ignore_mask, state_soft_mask, rs_state_mask;
	bool need_poll;
};

static const char *board;
static bool scheduled;
#define of_machine_is_compatible(name) (!strcmp(board, name))
#define mutex_lock(lock) ((void)0)
#define mutex_unlock(lock) ((void)0)
#define sfp_schedule_poll(socket) (scheduled = true)
#define mod_delayed_work(queue, work, delay) (scheduled = true)

#include "sfp_poll.inc"

int main(void)
{
	const struct {
		const char *name, *compatible;
		unsigned int wired, expected;
	} cases[] = {
		{ "Gateway with wired loss of signal", "mono,gateway-dk", SFP_F_LOS, 0 },
		{ "Other board", "other,board", SFP_F_LOS, SFP_F_TX_FAULT },
		{ "Gateway with software loss of signal", "mono,gateway-dk", 0, SFP_F_LOS },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct sfp socket = {
			.id.ext.enhopts = 0xf0,
			.state_hw_mask = SFP_F_TX_DISABLE | cases[i].wired,
		};

		board = cases[i].compatible;
		scheduled = false;
		sfp_soft_start_poll(&socket);
		if (socket.state_soft_mask != cases[i].expected ||
		    scheduled != !!cases[i].expected) {
			fprintf(stderr, "%s: mask %u, scheduled %d\n", cases[i].name,
				socket.state_soft_mask, scheduled);
			return 1;
		}
	}
	puts("SFP status polling: passed");
	return 0;
}
