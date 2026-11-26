/* The multicast root's insert, compiled from production over a classifier
 * that fails at any one step on request. Every way out before the table has
 * the entry must say FAILURE and leave nothing behind; only the table's own
 * full bucket says -EXFULL, which the caller reads as "stays in software,
 * unlogged". */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

/* The result codes and the entry's layout macros, as production defines
 * them. */
#include "mcast_insert_defines.inc"
#define DPA_INFO(...) do {} while (0)
#define DPA_ERROR(...) do {} while (0)
#define GFP_KERNEL 0
#define ALIGN(x, a) (((x) + (a) - 1) & ~((a) - 1))
#define cpu_to_be16 htons
#define cpu_to_be32 htonl
#define wmb() __sync_synchronize()
/* As cdx_common.h builds it: both on. */
#define ENABLE_FLOW_TIME_STAMPS 1
#define ENABLE_FLOW_STATISTICS 1
#define EXTERNAL_TIMESTAMP_TIMERID 0
#define JIFFIES32 1234u
#define IPV4_ROUTED_TABLE 1
#define IPV4_BRIDGED_MULTICAST_TABLE 2
#define IPV6_BRIDGED_MULTICAST_TABLE 3

struct _itf { unsigned index; };
struct route { struct _itf *underlying_input_itf; };
struct hw_ct { void *fm_ctx, *td, *handle; uint16_t index; uint32_t timestamp; };
struct _tCtEntry {
	struct hw_ct *ct;
	struct route *pRtEntry;
	unsigned inPhyPortNum, hash, qosmark;
	bool v6;
};
#define IS_IPV6_FLOW(e) ((e)->v6)
struct vlan_header { uint16_t tpid, tci; };
struct cdx_l2_encap { uint32_t num_ingress; struct vlan_header ingress[6]; };
struct ins_entry_info {
	void *entry, *fm_pcd, *td, *first_listener_entry;
	uint32_t fm_idx, port_idx, port_id, param_size;
	uint16_t num_mcast_members, first_member_flow_addr_hi;
	uint32_t first_member_flow_addr_lo;
	struct { int unused; } l2_info, l3_info;
	uint8_t *opcptr, *paramptr, *replicate_params, *enqueue_params;
};
struct en_exthash_tbl_entry {
	struct {
		uint16_t flags;
		uint32_t timestamp_counter, timestamp;
		uint8_t key[MAX_EN_EHASH_ENTRY_SIZE];
	} hashentry;
	uint8_t *replicate_params, *enqueue_params;
};

/* Which step fails this run, counted from 1; 0 fails none. */
static unsigned step, fail_at;
static bool fails(void) { return ++step == fail_at; }
static int add_result;
static unsigned allocations;

static void *kzalloc(size_t size, int gfp)
{
	(void)gfp;
	if (fails())
		return NULL;
	allocations++;
	return calloc(1, size);
}
static void kfree(void *p)
{
	if (p)
		allocations--;
	free(p);
}
static int add_incoming_iface_info(struct _tCtEntry *e) { (void)e; return fails(); }
static int dpa_get_fm_port_index(unsigned itf, unsigned under, uint32_t *fm, uint32_t *idx,
				 uint32_t *id)
{
	(void)itf; (void)under;
	*fm = 0; *idx = 1; *id = 9;
	return fails();
}
static int pcd;
static void *dpa_get_pcdhandle(uint32_t fm) { (void)fm; return fails() ? NULL : &pcd; }
static int get_table_type(struct _tCtEntry *e, uint32_t *type)
{
	(void)e;
	*type = IPV4_ROUTED_TABLE;
	return fails();
}
static int td;
static void *dpa_get_tdinfo(uint32_t fm, uint32_t port, uint32_t type)
{
	(void)fm; (void)port; (void)type;
	return fails() ? NULL : &td;
}
static int ctx;
static void *dpa_get_fm_ctx(uint32_t fm) { (void)fm; return fails() ? NULL : &ctx; }
static int dpa_get_tx_info_by_itf(struct route *r, void *l2, void *l3, unsigned *mark,
				  uint32_t hash)
{
	(void)r; (void)l2; (void)l3; (void)mark; (void)hash;
	return fails();
}
static int apply_l2_encap(struct ins_entry_info *info, const struct cdx_l2_encap *encap)
{
	(void)info; (void)encap;
	return fails() ? FAILURE : SUCCESS;
}
static uint32_t dpa_get_timestamp_addr(int timer) { (void)timer; return 0; }
static struct en_exthash_tbl_entry *ExternalHashTableAllocEntry(void *t)
{
	(void)t;
	if (fails())
		return NULL;
	allocations++;
	return calloc(1, sizeof(struct en_exthash_tbl_entry));
}
static void ExternalHashTableEntryFree(struct en_exthash_tbl_entry *e)
{
	allocations--;
	free(e);
}
static uint32_t fill_key_info(struct _tCtEntry *e, uint8_t *key, uint32_t port)
{
	(void)e; (void)key; (void)port;
	return fails() ? 0 : 13;
}
static uint32_t fill_mcast_mac_key(struct _tCtEntry *e, const uint8_t *pair, uint8_t *key,
				   uint32_t port)
{
	(void)e; (void)pair; (void)key; (void)port;
	return fails() ? 0 : 14;
}
static bool routed_tuple_table(uint32_t type) { return type == IPV4_ROUTED_TABLE; }
static uint32_t fill_session_key(const struct cdx_l2_encap *encap, uint8_t *key)
{
	(void)encap; (void)key;
	return 2;
}
static int fill_actions(struct _tCtEntry *e, struct ins_entry_info *info, bool routed)
{
	(void)e; (void)info; (void)routed;
	return fails() ? FAILURE : SUCCESS;
}
static int ExternalHashTableAddKey(void *t, uint32_t size, struct en_exthash_tbl_entry *e)
{
	(void)t; (void)size; (void)e;
	return fails() ? add_result : 7;
}

#include "mcast_insert.inc"

/* The steps the insert takes, in order, as the stubs above count them. An
 * untagged group has no ENCAP step, so every later one comes a call sooner. */
enum { INFO_ALLOC = 1, IFACE, PORT, PCD, TABLE_TYPE, TD, CT_ALLOC, FM_CTX, TX_INFO, ENCAP,
       ENTRY_ALLOC, KEY, ACTIONS, ADD };

static int run(bool no_input, unsigned failure, bool tagged, int add, struct _tCtEntry *entry)
{
	static struct _itf port = { .index = 3 };
	static struct route route;
	struct cdx_l2_encap encap = { .num_ingress = tagged };

	route.underlying_input_itf = no_input ? NULL : &port;
	memset(entry, 0, sizeof(*entry));
	entry->pRtEntry = &route;
	/* A pointer left over from before, which every failure must clear. */
	entry->ct = (struct hw_ct *)entry;
	step = 0;
	fail_at = !tagged && failure > ENCAP ? failure - 1 : failure;
	add_result = add;
	return insert_mcast_entry_in_classif_table(entry, 2, 0x123456789aULL, NULL, false, NULL,
						   &encap);
}

static void expect_failure(bool no_input, unsigned failure, bool tagged)
{
	struct _tCtEntry entry;
	int rc = run(no_input, failure, tagged, FAILURE, &entry);

	if (rc != FAILURE || allocations || entry.ct) {
		fprintf(stderr, "no_input %d step %u tagged %d: rc %d ct %p allocations %u\n",
			no_input, failure, tagged, rc, (void *)entry.ct, allocations);
		exit(1);
	}
}

int main(void)
{
	struct _tCtEntry entry;

	for (int tagged = 0; tagged < 2; tagged++) {
		/* The route lost its ingress interface: the first way out
		 * after the description is allocated. */
		expect_failure(true, 0, tagged);
		for (unsigned failure = INFO_ALLOC; failure <= ADD; failure++)
			if (tagged || failure != ENCAP)
				expect_failure(false, failure, tagged);
	}
	/* The table's full bucket is the one capacity answer. */
	assert(run(false, ADD, true, EHASH_ADD_BUCKET_FULL, &entry) == -EXFULL);
	assert(!entry.ct && !allocations);
	/* And with nothing failing, the entry is in and its record kept. */
	assert(run(false, 0, true, FAILURE, &entry) == SUCCESS);
	assert(entry.ct && entry.ct->index == 7 && entry.ct->td == &td && entry.ct->handle);
	ExternalHashTableEntryFree(entry.ct->handle);
	kfree(entry.ct);
	assert(!allocations);
	puts("mcast insert: passed");
	return 0;
}
