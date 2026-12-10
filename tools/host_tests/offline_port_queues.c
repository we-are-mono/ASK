/* The SDK offline port driver's probe and remove against a model of QMan's
 * frame queue table, counted nodes and devices, compiled from the whole of
 * offline_port.c (offline_port_queues.inc).
 *
 * oh_port_probe() creates and schedules frame queues in three sets -- the
 * ingress duples, the egress duples and the TX queues -- each in a struct
 * qman_fq it allocates against the device. With CONFIG_FSL_QMAN_FQ_LOOKUP
 * QMan's FQ table points at every created queue's struct until the queue is
 * destroyed, and a later message for the queue is written through it; so no
 * struct may be freed, by the driver or by devres, while it is in the table.
 * Every fallible step of the probe is failed in turn (fail_at): a failure
 * has to destroy every queue it created and give back every reference;
 * a probe that failed nothing is removed, which has to do the same.
 */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EIO 5
#define ENOMEM 12
#define ENOENT 2
#define EINVAL 22
#define GFP_KERNEL 0
#define KBUILD_MODNAME "offline_port"
#define KBUILD_BASENAME "offline_port"
#define unlikely(x) (x)
#define __cold
#define __init
#define __exit
#define BUG() abort()
#define BUG_ON(x) assert(!(x))
#define be32_to_cpu(x) (x)
#define MODULE_LICENSE(x)
#define MODULE_AUTHOR(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_DEVICE_TABLE(type, table)
#define EXPORT_SYMBOL(sym)
#define module_init(fn)
#define module_exit(fn)
#define THIS_MODULE NULL
#define pr_err(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define pr_info(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define pr_debug(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_err(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_warn(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_info(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_dbg(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))
#define dev_crit(dev, ...) ((void)(dev), (void)snprintf(NULL, 0, __VA_ARGS__))

typedef uint32_t u32;
typedef uint32_t __be32;

/* include/linux/list.h, as much as the driver uses. */
struct list_head { struct list_head *next, *prev; };
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define list_entry(ptr, type, member) container_of(ptr, type, member)
static inline void INIT_LIST_HEAD(struct list_head *list) { list->next = list->prev = list; }
static inline void __list_add(struct list_head *entry, struct list_head *prev, struct list_head *next)
{
	next->prev = entry;
	entry->next = next;
	entry->prev = prev;
	prev->next = entry;
}
static inline void list_add(struct list_head *entry, struct list_head *head) { __list_add(entry, head, head->next); }
static inline void list_add_tail(struct list_head *entry, struct list_head *head) { __list_add(entry, head->prev, head); }
static inline void list_del(struct list_head *entry)
{
	entry->next->prev = entry->prev;
	entry->prev->next = entry->next;
	entry->next = entry->prev = NULL;
}
#define list_for_each(pos, head) for (pos = (head)->next; pos != (head); pos = pos->next)
#define list_for_each_safe(pos, n, head) \
	for (pos = (head)->next, n = pos->next; pos != (head); pos = n, n = pos->next)
#define list_for_each_entry(pos, head, member) \
	for (pos = list_entry((head)->next, typeof(*pos), member); &pos->member != (head); \
	     pos = list_entry(pos->member.next, typeof(*pos), member))
#define list_for_each_entry_reverse(pos, head, member) \
	for (pos = list_entry((head)->prev, typeof(*pos), member); &pos->member != (head); \
	     pos = list_entry(pos->member.prev, typeof(*pos), member))

struct device_node { const char *full_name; int refs; };
struct device { struct device_node *of_node; const char *name; void *drvdata; int refs; };
struct platform_device { struct device dev; };
struct of_device_id { const char *compatible; };
struct platform_driver {
	struct {
		const char *name;
		const struct of_device_id *of_match_table;
		void *owner;
		const void *pm;
	} driver;
	int (*probe)(struct platform_device *);
	void (*remove)(struct platform_device *);
};

#define MAX_FMANS 1
#define MAX_OFFLINE_PORTS 4
struct fman_offline_port_info {
	char port_name[32];
	uint32_t channel_id;
	uint32_t err_fqid;
	uint32_t default_fqid;
};

/* QMan: a queue is in the FQ table from its creation until it is destroyed
 * out of service; destroying one in any other state is a debug assertion the
 * production driver does not compile, which leaves the entry. */
enum qman_fq_state { qman_fq_state_oos, qman_fq_state_parked, qman_fq_state_sched,
		     qman_fq_state_retired };
struct qman_fq { u32 fqid; enum qman_fq_state state; u32 flags; bool fqrn_half; };
#define QMAN_FQ_STATE_CHANGING 0x80000000
#define QMAN_FQ_STATE_BLOCKOOS 0xe0000000
#define EBUSY 16
struct qm_mcc_initfq {
	uint16_t we_mask;
	struct { struct { uint16_t channel; uint8_t wq; } dest; } fqd;
};
#define QMAN_FQ_FLAG_LOCKED 0x2
#define QMAN_FQ_FLAG_TO_DCPORTAL 0x10
#define QMAN_INITFQ_FLAG_SCHED 0x1
#define QM_INITFQ_WE_DESTWQ 0x4

struct fm_port { int enabled; };
struct fm_port_pool_param { uint8_t id; uint16_t size; };
struct fm_port_params {
	uint32_t errq, defq;
	uint8_t num_pools;
	struct fm_port_pool_param pool_param[8];
	uint16_t priv_data_size;
	bool parse_results, hash_results, time_stamp, frag_enable;
	uint16_t data_align;
	uint8_t manip_extra_space;
};
typedef int (*alloc_pcd_fqids)(struct device *, uint32_t, uint8_t, uint32_t *);
typedef int (*free_pcd_fqids)(struct device *, uint32_t);
struct fm_port_pcd_param { alloc_pcd_fqids cba; free_pcd_fqids cbf; struct device *dev; };
struct dpa_buffer_layout_s {
	uint16_t priv_data_size;
	bool parse_results, time_stamp, hash_results;
	uint8_t manip_extra_space;
	uint16_t data_align;
};
#define DPA_TX_PRIV_DATA_SIZE 16

#include "offline_port_queues_types.inc"

/* The board: a dpa-oh node naming an OH port node, a buffer pool and the
 * root; two ingress duples, two egress duples with their channels, two TX
 * queues and one pool, so every set the probe creates is exercised. */
static struct device_node dpa_oh_node = { "/fsl,dpaa/dpa-fman0-oh@2", 1 };
static struct device_node oh_node = { "/soc/fman@1a00000/port@83000", 1 };
static struct device_node bpool_node = { "/fsl,dpaa/bp9", 1 };
static struct device_node root_node = { "/", 1 };
static struct platform_device dpa_oh_pdev = { { .of_node = &dpa_oh_node,
						.name = "soc:fsl,dpaa:dpa-fman0-oh@2" } };
static struct platform_device oh_pdev = { { .of_node = &oh_node, .name = "1a83000.port" } };
static struct fm_port oh_port;
static const __be32 ingress[] = { 0x100, 2, 0x110, 2 };
static const __be32 egress[] = { 0x200, 2, 0x210, 2 };
static const __be32 egress_channels[] = { 0x801, 0x802 };
static const __be32 oh_queues[] = { 0x60, 1, 0x61, 1 };
static const __be32 tx_queues[] = { 0x300, 2 };
static const __be32 bpool_cfg[] = { 0, 128, 0, 2048 };

static int step, fail_at = -1;
/* Whether this fallible step is the one the probe fails. */
static bool fault(void) { return step++ == fail_at; }

#define QUEUES 32
static struct qman_fq *fq_table[QUEUES];
static int fqs_live;
static int fq_find(const struct qman_fq *fq)
{
	int i;

	for (i = 0; i < QUEUES; i++)
		if (fq_table[i] == fq)
			return i;
	return -1;
}
static int qman_create_fq(u32 fqid, u32 flags, struct qman_fq *fq)
{
	if (fault())
		return -EIO;
	assert(fq_find(fq) < 0 && fqs_live < QUEUES);
	fq_table[fq_find(NULL)] = fq;
	fqs_live++;
	fq->fqid = fqid;
	fq->state = qman_fq_state_oos;
	return 0;
}
static int qman_init_fq(struct qman_fq *fq, u32 flags, struct qm_mcc_initfq *opts)
{
	assert(fq_find(fq) >= 0 && fq->state == qman_fq_state_oos);
	if (fault())
		return -EIO;
	assert(flags & QMAN_INITFQ_FLAG_SCHED);
	fq->state = qman_fq_state_sched;
	return 0;
}
/* A queue another consumer holds active retires pending: QMan answers its
 * FQRN later, and the queue is changing until then. pending_fqid's does,
 * the FQRN coming at the pending_polls'th look at its state after the
 * retirement, or never (-1). fq_state_change() clears CHANGING before it
 * marks the queue retired, under the queue's lock a look without it does not
 * take, so a look can fall between the two: modelled as the FQRN's look
 * finding CHANGING clear and the queue not yet retired, the next one
 * retired. */
static u32 pending_fqid;
static int pending_polls;
static unsigned int slept_ms;
static int qman_retire_fq(struct qman_fq *fq, u32 *flags)
{
	if (fq->state != qman_fq_state_parked && fq->state != qman_fq_state_sched)
		return -EINVAL;
	if (fq->flags & QMAN_FQ_STATE_CHANGING)
		return -EBUSY;
	if (fq->fqid == pending_fqid) {
		fq->flags |= QMAN_FQ_STATE_CHANGING;
		return 1;
	}
	fq->state = qman_fq_state_retired;
	return 0;
}
static void qman_fq_state(struct qman_fq *fq, enum qman_fq_state *state, u32 *flags)
{
	if (fq->fqrn_half) {
		fq->fqrn_half = false;
		fq->state = qman_fq_state_retired;
	} else if ((fq->flags & QMAN_FQ_STATE_CHANGING) && pending_polls >= 0 && !pending_polls--) {
		fq->flags &= ~QMAN_FQ_STATE_CHANGING;
		fq->fqrn_half = true;
	}
	if (state)
		*state = fq->state;
	if (flags)
		*flags = fq->flags;
}
static void msleep(unsigned int ms) { slept_ms += ms; }
static int qman_oos_fq(struct qman_fq *fq)
{
	if (fq->state != qman_fq_state_retired)
		return -EINVAL;
	if (fq->flags & QMAN_FQ_STATE_BLOCKOOS)
		return -EBUSY;
	fq->state = qman_fq_state_oos;
	return 0;
}
static void qman_destroy_fq(struct qman_fq *fq, u32 flags)
{
	int i = fq_find(fq);

	assert(i >= 0);
	if (fq->state != qman_fq_state_oos && fq->state != qman_fq_state_parked)
		return;
	fq_table[i] = NULL;
	fqs_live--;
}
static u32 qman_fq_fqid(struct qman_fq *fq) { return fq->fqid; }

/* devres: a block may go back only once no live queue lies in it. */
static struct { void *ptr; size_t size; } devres[64];
static int devres_count;
static void assert_no_queue_in(const void *ptr, size_t size)
{
	int i;

	for (i = 0; i < QUEUES; i++)
		assert(!fq_table[i] || (const char *)fq_table[i] < (const char *)ptr ||
		       (const char *)fq_table[i] >= (const char *)ptr + size);
}
static void *devm_kzalloc(struct device *dev, size_t size, int flags)
{
	if (fault())
		return NULL;
	assert(devres_count < 64);
	devres[devres_count].size = size;
	return devres[devres_count++].ptr = calloc(1, size ? size : 1);
}
static void devm_kfree(struct device *dev, const void *ptr)
{
	int i;

	for (i = 0; i < devres_count; i++)
		if (devres[i].ptr == ptr) {
			assert_no_queue_in(ptr, devres[i].size);
			free(devres[i].ptr);
			devres[i] = devres[--devres_count];
			return;
		}
	assert(!"a devres the device does not hold");
}
static void devres_release_all(void)
{
	while (devres_count) {
		devres_count--;
		assert_no_queue_in(devres[devres_count].ptr, devres[devres_count].size);
		free(devres[devres_count].ptr);
	}
}

/* The heap outside devres, held to the same rule. */
static struct { void *ptr; size_t size; } heap[64];
static int heap_count;
static void *kcalloc(size_t n, size_t size, int flags)
{
	if (fault())
		return NULL;
	assert(heap_count < 64);
	heap[heap_count].size = n * size;
	return heap[heap_count++].ptr = calloc(n ? n : 1, size);
}
static void kfree(const void *ptr)
{
	int i;

	if (!ptr)
		return;
	for (i = 0; i < heap_count; i++)
		if (heap[i].ptr == ptr) {
			assert_no_queue_in(ptr, heap[i].size);
			free(heap[i].ptr);
			heap[i] = heap[--heap_count];
			return;
		}
	assert(!"a block nothing allocated");
}

static void use(const struct device_node *np) { assert(np->refs > 0); }
static struct device_node *of_node_get(struct device_node *np) { if (np) np->refs++; return np; }
static void of_node_put(struct device_node *np) { if (np) { assert(np->refs > 0); np->refs--; } }
static void put_device(struct device *dev) { assert(dev->refs > 0); dev->refs--; }
static void dev_set_drvdata(struct device *dev, void *data) { dev->drvdata = data; }
static void *dev_get_drvdata(const struct device *dev) { return dev->drvdata; }
static const char *dev_name(const struct device *dev) { return dev->name; }
static size_t strscpy(char *dst, const char *src, size_t size)
{
	size_t len = strnlen(src, size - 1);

	memcpy(dst, src, len);
	dst[len] = 0;
	return len;
}
static const struct of_device_id *of_match_device(const struct of_device_id *ids, const struct device *dev)
{
	assert(dev == &dpa_oh_pdev.dev);
	return fault() ? NULL : ids;
}
static struct device_node *of_parse_phandle(const struct device_node *np, const char *name, int index)
{
	assert(np == &dpa_oh_node);
	use(np);
	if (!strcmp(name, "fsl,fman-oh-port"))
		return fault() ? NULL : of_node_get(&oh_node);
	assert(!strcmp(name, "fsl,bman-buffer-pools") && index == 0);
	return fault() ? NULL : of_node_get(&bpool_node);
}
static int of_property_read_u32(const struct device_node *np, const char *name, u32 *value)
{
	use(np);
	*value = !strcmp(name, "cell-index") ? 3 : !strcmp(name, "fsl,qman-channel-id") ? 0x803 : 9;
	return fault() ? -EINVAL : 0;
}
static struct platform_device *of_find_device_by_node(struct device_node *np)
{
	assert(np == &oh_node);
	use(np);
	oh_pdev.dev.refs++;
	return &oh_pdev;
}
#define PROPERTY(array) (*lenp = sizeof(array), (const void *)(array))
static const void *of_get_property(const struct device_node *np, const char *name, int *lenp)
{
	use(np);
	if (np == &bpool_node) {
		assert(!strcmp(name, "fsl,bpool-ethernet-cfg"));
		return fault() ? NULL : PROPERTY(bpool_cfg);
	}
	if (!strcmp(name, "fsl,qman-frame-queues-ingress"))
		return PROPERTY(ingress);
	if (!strcmp(name, "fsl,qman-frame-queues-egress"))
		return PROPERTY(egress);
	if (!strcmp(name, "fsl,qman-channel-ids-egress"))
		return PROPERTY(egress_channels);
	if (!strcmp(name, "fsl,qman-frame-queues-oh"))
		return fault() ? NULL : PROPERTY(oh_queues);
	assert(!strcmp(name, "fsl,qman-frame-queues-tx"));
	return PROPERTY(tx_queues);
}
static int of_count_phandle_with_args(const struct device_node *np, const char *name, const char *cells)
{
	use(np);
	return 1;
}
static struct device_node *of_find_node_by_path(const char *path)
{
	return fault() ? NULL : of_node_get(&root_node);
}
static int of_n_size_cells(struct device_node *np) { use(np); return 2; }
static uint64_t of_read_number(const __be32 *cell, int size)
{
	uint64_t value = 0;

	while (size--)
		value = (value << 32) | *cell++;
	return value;
}
/* As lnxwrp_fm.c's: the bind holds a device reference. */
static struct fm_port *fm_port_bind(struct device *dev)
{
	assert(dev == &oh_pdev.dev);
	if (fault())
		return NULL;
	dev->refs++;
	return &oh_port;
}
static void fm_port_unbind(struct fm_port *port) { assert(port == &oh_port); put_device(&oh_pdev.dev); }
static void fm_port_get_buff_layout_ext_params(struct fm_port *port, struct fm_port_params *params)
{
	params->manip_extra_space = 128;
	params->data_align = 64;
}
static void fm_set_tx_port_params(struct fm_port *port, struct fm_port_params *params) {}
static void fm_port_pcd_bind(struct fm_port *port, struct fm_port_pcd_param *params) {}
static int fm_port_enable(struct fm_port *port)
{
	if (fault())
		return -EIO;
	port->enabled = 1;
	return 0;
}
static int fm_port_disable(struct fm_port *port) { port->enabled = 0; return 0; }
static int fm_port_suspend(struct fm_port *port) { return 0; }
static int fm_port_resume(struct fm_port *port) { return 0; }
static int platform_driver_register(struct platform_driver *driver) { return 0; }
static void platform_driver_unregister(struct platform_driver *driver) {}

#include "offline_port_queues.inc"

static void assert_balanced(void)
{
	assert(!fqs_live && !heap_count && !oh_port.enabled && !oh_pdev.dev.refs);
	assert(dpa_oh_node.refs == 1 && oh_node.refs == 1 && bpool_node.refs == 1 && root_node.refs == 1);
}

/* A probe that fails nothing, then a remove during which the queue
 * `fqid`, an egress duple's whose consumer the port's disable does not
 * stop, retires pending; its FQRN comes at the `polls`'th look, or never
 * (-1). */
static void remove_pending(u32 fqid, int polls)
{
	step = 0;
	assert(oh_port_probe(&dpa_oh_pdev) == 0 && fqs_live == 10);
	pending_fqid = fqid;
	pending_polls = polls;
	slept_ms = 0;
	oh_port_remove(&dpa_oh_pdev);
	pending_fqid = 0;
	assert(!dev_get_drvdata(&dpa_oh_pdev.dev));
	devres_release_all();
	/* The retirement was waited for, not taken as done. */
	assert(slept_ms);
}

int main(void)
{
	int created = 0, i;

	for (fail_at = 0;; fail_at++) {
		int rc;

		step = 0;
		rc = oh_port_probe(&dpa_oh_pdev);
		if (step <= fail_at) {
			/* Nothing failed: every set's queues are live, and remove
			 * destroys them all. */
			assert(rc == 0 && dev_get_drvdata(&dpa_oh_pdev.dev) && oh_port.enabled);
			created = fqs_live;
			oh_port_remove(&dpa_oh_pdev);
			assert(!dev_get_drvdata(&dpa_oh_pdev.dev));
			devres_release_all();
			assert_balanced();
			break;
		}
		assert(rc < 0);
		dev_set_drvdata(&dpa_oh_pdev.dev, NULL);
		devres_release_all();
		assert_balanced();
	}
	/* Two queues in each of four duples, two TX queues. */
	assert(created == 10);

	/* The FQRN comes within remove's wait: the queue goes out of service
	 * and is destroyed, and its set freed, like every other. */
	remove_pending(0x211, 3);
	assert_balanced();
	/* It never comes: the queue stays in QMan's FQ table, so its set is
	 * kept, never freed; everything else goes. */
	remove_pending(0x211, -1);
	assert(fqs_live == 1 && heap_count == 1);
	for (i = 0; i < QUEUES && !fq_table[i]; i++)
		;
	assert(i < QUEUES && fq_table[i]->fqid == 0x211 &&
	       (char *)fq_table[i] >= (char *)heap[0].ptr &&
	       (char *)fq_table[i] < (char *)heap[0].ptr + heap[0].size);
	/* QMan lets it go at last; the harness gives the set back. */
	fq_table[i] = NULL;
	fqs_live--;
	kfree(heap[0].ptr);
	assert_balanced();
	printf("offline port queues: %d steps\n", fail_at);
	return 0;
}
