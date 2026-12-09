/* The files /proc/ucode_frag holds, compiled from cdx_ehash.c's fragmentation
 * procfs section (frag_procfs.inc), with and without the test image's
 * CDX_DEBUG_FLOWTABLE.
 *
 * test_alloc_buf_n_free holds up to 128 of the fragmentation pool's buffers
 * on every read, starving the microcode's fragmentation meanwhile: a test
 * hook, which only the test image may carry. The counters file is everyone's.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ENOMEM 12
#define DPA_INFO(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define DPA_ERROR(...) ((void)snprintf(NULL, 0, __VA_ARGS__))
#define be32_to_cpu(x) (x)
#define kfree free

struct inode;
struct file;
struct seq_file;
struct proc_dir_entry { char name[64]; };
typedef long loff_t;
struct proc_ops {
	int (*proc_open)(struct inode *, struct file *);
	long (*proc_read)(struct file *, char *, unsigned long, loff_t *);
	loff_t (*proc_lseek)(struct file *, loff_t, int);
	int (*proc_release)(struct inode *, struct file *);
};
static long seq_read(struct file *f, char *b, unsigned long n, loff_t *p) { return 0; }
static loff_t seq_lseek(struct file *f, loff_t o, int w) { return 0; }
static int single_release(struct inode *i, struct file *f) { return 0; }
static int single_open(struct file *f, int (*show)(struct seq_file *, void *), void *d) { return 0; }
static void seq_puts(struct seq_file *m, const char *s) { }
#define seq_printf(m, ...) ((void)(m), (void)snprintf(NULL, 0, __VA_ARGS__))

typedef struct {
	uint32_t v4_frames_counter, v6_frames_counter, v4_frags_counter,
		 v6_frags_counter, alloc_buff_failures;
} cdx_ucode_frag_info_t;
struct bm_buffer { uint64_t addr, opaque; };
struct bman_pool;
static struct {
	cdx_ucode_frag_info_t *muram_frag_params;
	struct { struct bman_pool *pool; } *frag_bufpool;
} frag_info_g;
static int create_ddr_and_copy_from_muram(void *m, void **d, size_t n) { return 0; }
static int bman_acquire(struct bman_pool *p, struct bm_buffer *b, int n, int f) { return 0; }
static int bman_release(struct bman_pool *p, struct bm_buffer *b, int n, int f) { return 0; }

static char created[8][64];
static int ncreated;
static struct proc_dir_entry *proc_mkdir(const char *name, struct proc_dir_entry *parent)
{
	static struct proc_dir_entry dir;
	return &dir;
}
static struct proc_dir_entry *proc_create(const char *name, int mode, struct proc_dir_entry *dir,
					  const struct proc_ops *ops)
{
	static struct proc_dir_entry entries[8];

	assert(ncreated < 8);
	snprintf(created[ncreated], sizeof(created[0]), "%s", name);
	return &entries[ncreated++];
}
static void proc_remove(struct proc_dir_entry *e) { }

#include "frag_procfs.inc"

static int has(const char *name)
{
	for (int i = 0; i < ncreated; i++)
		if (!strcmp(created[i], name))
			return 1;
	return 0;
}

int main(void)
{
	assert(cdx_init_frag_procfs() == 0);
	assert(has("stats"));
#ifdef CDX_DEBUG_FLOWTABLE
	assert(has("test_alloc_buf_n_free"));
	puts("ucode_frag test image");
#else
	assert(!has("test_alloc_buf_n_free"));
	puts("ucode_frag production");
#endif
	return 0;
}
