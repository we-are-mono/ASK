/* cdx's offline port interface from its device name, compiled from devoh.c's
 * dpa_add_oh_if() (devoh_add_oh_if.inc).
 *
 * The name's port number becomes the interface's "oh<n>" procfs name in an
 * 8-byte buffer and its port_idx, which later indexes offline_port_info
 * [fman][port_idx]. A name outside that table must be refused before either:
 * a long number used to overrun the buffer, and port 0 made port_idx ~0U.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SUCCESS 0
#define FAILURE (-1)
#define GFP_KERNEL 0
#define DPA_ERROR(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define kzalloc(size, gfp) calloc(1, size)
#define kfree free
#define IF_TYPE_OFPORT 4
enum { RX_ERR_FQ, RX_DEFA_FQ, MAX_FQ_TYPES };
enum { PCD_DIR, RX_DIR, TX_DIR };

#include "devoh_limits.inc"

struct fman_offline_port_info {
	char port_name[32];
	uint32_t channel_id, err_fqid, default_fqid;
};
struct port_fq_info { uint32_t fq_base, num_fqs; };
struct oh_iface_info {
	uint32_t fman_idx, port_idx, channel_id;
	struct port_fq_info fqinfo[MAX_FQ_TYPES];
};
struct dpa_iface_info {
	char name[IF_NAME_SIZE];
	uint32_t if_flags, itf_id;
	struct oh_iface_info oh_info;
	void *pcd_proc_entry, *rx_proc_entry, *tx_proc_entry;
};

static struct dpa_iface_info *added;
static char proc_name[16];

static int oh_port_driver_get_port_info(struct fman_offline_port_info *info)
{
	info->channel_id = 0x801;
	info->err_fqid = 0x40;
	info->default_fqid = 0x41;
	return 0;
}
static int get_dpa_oh_iface_info(struct oh_iface_info *info, char *name) { return 0; }
static int cdx_create_dir_in_procfs(void **entry, char *name, uint32_t type)
{
	snprintf(proc_name, sizeof(proc_name), "%s", name);
	return 0;
}
static void cdx_remove_dir_in_procfs(void **entry) { }
static int dpa_add_port_to_list(struct dpa_iface_info *info) { added = info; return 0; }

#include "devoh_add_oh_if.inc"

static int add(const char *name)
{
	char buf[IF_NAME_SIZE * 2];

	snprintf(buf, sizeof(buf), "%s", name);
	free(added);
	added = NULL;
	proc_name[0] = 0;
	return dpa_add_oh_if(buf);
}

int main(void)
{
	assert(add("dpa-fman0-oh@2") == SUCCESS);
	assert(added && added->oh_info.fman_idx == 0 && added->oh_info.port_idx == 1);
	assert(!strcmp(proc_name, "oh1"));
	assert(add("dpa-fman0-oh@4") == SUCCESS && added->oh_info.port_idx == 3);

	/* Outside offline_port_info[MAX_FRAME_MANAGERS][MAX_OF_PORTS]. */
	assert(add("dpa-fman0-oh@123456789") == FAILURE && !added && !proc_name[0]);
	assert(add("dpa-fman0-oh@0") == FAILURE && !added && !proc_name[0]);
	assert(add("dpa-fman0-oh@5") == FAILURE && !added);
	assert(add("dpa-fman2-oh@1") == FAILURE && !added);
	assert(add("eth0") == FAILURE && !added);
	free(added);
	puts("offline port interface");
	return 0;
}
