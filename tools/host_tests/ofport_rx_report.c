/* The offline ports' default and error queue callbacks and what they call
 * are production code; the dequeued entry, the buffer, its release and the
 * kernel log are the simulated boundary. Every byte of a buffer is the marker
 * 0xc3 -- what an earlier frame left there, its parse result included, or
 * this frame's own bytes -- none of which may reach the log, and the buffer
 * is read only by its release. */
#include <arpa/inet.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum qm_fd_format { qm_fd_contig = 0, qm_fd_sg = 4 };
struct qm_fd {
	uint8_t bpid;
	uint32_t status;
	uint32_t length20;
	uint16_t offset;
	enum qm_fd_format format;
	uintptr_t addr;
};
#define qm_fd_addr(fd) ((fd)->addr)

struct qman_portal;
struct qman_poll_ctx;
struct qman_fq { uint32_t fqid; };
struct qm_dqrr_entry { uint32_t fqid; struct qm_fd fd; };
enum qman_cb_dqrr_result { qman_cb_dqrr_consume, qman_cb_dqrr_park };

static char log_buf[1 << 16];
static size_t log_len;

static int log_line(const char *fmt, ...)
{
	va_list ap;
	int k;

	va_start(ap, fmt);
	k = vsnprintf(log_buf + log_len, sizeof(log_buf) - log_len, fmt, ap);
	va_end(ap);
	if (k > 0)
		log_len += (size_t)k < sizeof(log_buf) - log_len ? (size_t)k : 0;
	return k;
}
#define pr_err(...) log_line(__VA_ARGS__)
#define printk(...) log_line(__VA_ARGS__)
static int net_ratelimit(void) { return 1; }

/* The release: what it was handed. It reads a scatter-gather frame's table
 * from the buffer, and puts the buffer's address back in its pool. */
static unsigned int released;
static const struct qm_fd *released_fd;
static void dpa_fd_release(const void *dev, const struct qm_fd *fd)
{
	(void)dev;
	released++;
	released_fd = fd;
}

#include "ofport_rx_report_production.inc"

#define MARK 0xc3

static unsigned int failures;

static void expect(const char *name, int ok, const char *what)
{
	if (!ok) {
		printf("FAIL %s: %s\n--- log ---\n%s\n", name, what, log_buf);
		failures++;
	}
}

/* A frame on the default queue (FQID 42, named by the entry) or the error
 * queue (FQID 43, the queue's own). */
static void drop(const char *name, bool error_queue, enum qm_fd_format format, uint8_t bpid,
		 bool addr, uint32_t len, uint16_t offset)
{
	static uint8_t buf[512];
	struct qman_fq fq = { .fqid = 43 };
	struct qm_dqrr_entry dq = {
		.fqid = error_queue ? 43 : 42,
		.fd = {
			.bpid = bpid, .status = 0x10, .length20 = len, .offset = offset,
			.format = format, .addr = addr ? (uintptr_t)buf : 0,
		},
	};
	char line[160];

	memset(buf, MARK, sizeof(buf));
	log_len = 0;
	log_buf[0] = '\0';
	released = 0;
	released_fd = NULL;
	if (error_queue)
		expect(name, ofport_rx_err(NULL, &fq, &dq, false, NULL) == qman_cb_dqrr_consume,
		       "the entry is consumed");
	else
		expect(name, ofport_rx_defa(NULL, &fq, &dq, false, NULL) == qman_cb_dqrr_consume,
		       "the entry is consumed");

	snprintf(line, sizeof(line), "%s::fqid %x(%u), bpid %u, status 00000010, len %u, offset %u",
		 error_queue ? "ofport_rx_err" : "ofport_rx_defa", dq.fqid, dq.fqid, bpid, len,
		 offset);
	expect(name, strstr(log_buf, line) != NULL, "the descriptor is reported");
	expect(name, !strstr(log_buf, "c3") && !strstr(log_buf, "C3") &&
	       !memchr(log_buf, MARK, log_len) && !strstr(log_buf, "195") &&
	       !strstr(log_buf, "50115") && !strstr(log_buf, "-15421"),
	       "no byte of the buffer is logged");
	expect(name, !strstr(log_buf, "parse result") && !strstr(log_buf, "lpid"),
	       "no parse result is reported: the buffer need not hold this frame's");
	if (bpid && addr)
		expect(name, released == 1 && released_fd == &dq.fd,
		       "the buffer goes back to its pool");
	else
		expect(name, !released, "no buffer is read or released: the frame names none");
}

int main(void)
{
	drop("contiguous frame", false, qm_fd_contig, 7, true, 100, 64);
	drop("frame right after the prefix", false, qm_fd_contig, 7, true, 60, 48);
	drop("scatter-gather frame", false, qm_fd_sg, 7, true, 1500, 64);
	drop("empty frame", false, qm_fd_contig, 7, true, 0, 64);
	drop("frame inside the prefix", false, qm_fd_contig, 7, true, 100, 16);
	drop("error frame", true, qm_fd_contig, 7, true, 100, 64);
	drop("no pool", false, qm_fd_contig, 0, true, 100, 64);
	drop("no address", false, qm_fd_contig, 7, false, 100, 64);
	drop("error frame with no address", true, qm_fd_sg, 7, false, 1500, 64);

	if (failures)
		return 1;
	printf("offline port report: every case holds\n");
	return 0;
}
