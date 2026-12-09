/* ofport_rx_report() is production code; the frame descriptor, the buffer
 * and the kernel log are the simulated boundary. Every byte of a buffer past
 * its parse result -- the hash result, the gap before the frame, the frame
 * itself -- is the marker 0xc3, which must never reach the log. */
#include <arpa/inet.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t __be16;
#define __force
#define be16_to_cpu(x) ntohs(x)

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
#define phys_to_virt(a) ((void *)(uintptr_t)(a))

/* The SDK's t_FmPrsResult. */
typedef struct __attribute__((packed)) {
	volatile uint8_t lpid, shimr;
	volatile uint16_t l2r, l3r;
	volatile uint8_t l4r, cplan;
	volatile uint16_t nxthdr, cksum, flags_frag_off;
	volatile uint8_t route_type, rhp_ip_valid, shim_off[2], ip_pid_off, eth_off,
		llc_snap_off, vlan_off[2], etype_off, pppoe_off, mpls_off[2], ip_off[2],
		gre_off, l4_off, nxthdr_off;
} fm_prs_result_t;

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

static void report(const char *name, enum qm_fd_format format, uint32_t len, uint16_t offset)
{
	static uint8_t buf[512];
	fm_prs_result_t *pr = (fm_prs_result_t *)(buf + DPA_TX_PRIV_DATA_SIZE);
	struct qm_fd fd = {
		.bpid = 7, .status = 0x10, .length20 = len, .offset = offset,
		.format = format, .addr = (uintptr_t)buf,
	};

	/* A frame that starts inside the prefix: its bytes lie where a parse
	 * result would, and none is there. */
	const bool frame_in_prefix = offset < DPA_TX_PRIV_DATA_SIZE + sizeof(*pr);

	memset(buf, 0, DPA_TX_PRIV_DATA_SIZE);
	memset(buf + DPA_TX_PRIV_DATA_SIZE, MARK, sizeof(buf) - DPA_TX_PRIV_DATA_SIZE);
	if (frame_in_prefix)
		goto run;
	memset(pr, 0, sizeof(*pr));
	pr->lpid = 9;
	pr->l2r = htons(0x8000);
	pr->l3r = htons(0x4000);
	pr->l4r = 0x40;
	pr->nxthdr = htons(0x0011);
	pr->eth_off = 0;
	pr->ip_off[0] = 14;
	pr->l4_off = 34;
	pr->nxthdr_off = 42;
	/* Fields the parser copies from the frame. */
	pr->cksum = (MARK << 8) | MARK;
	pr->flags_frag_off = (MARK << 8) | MARK;

run:
	log_len = 0;
	log_buf[0] = '\0';
	ofport_rx_report("ofport_rx_defa", &fd, 42);

	expect(name, strstr(log_buf, "fqid 2a(42), bpid 7, status 00000010") != NULL,
	       "the descriptor is reported");
	expect(name, !strstr(log_buf, "c3") && !strstr(log_buf, "C3") &&
	       !memchr(log_buf, MARK, log_len) && !strstr(log_buf, "50115") &&
	       !strstr(log_buf, "-15421") && !strstr(log_buf, "195"), "no frame byte is logged");
	if (len && frame_in_prefix)
		expect(name, strstr(log_buf, "no parse result") && !strstr(log_buf, "lpid"),
		       "only the descriptor is reported");
	else if (len)
		expect(name, strstr(log_buf, "lpid 9") && strstr(log_buf, "l3 4000") &&
		       strstr(log_buf, "l4 40") && strstr(log_buf, "ip 14"),
		       "the parse result's summary is reported");
}

int main(void)
{
	report("contiguous frame", qm_fd_contig, 100, 64);
	report("frame right after the prefix", qm_fd_contig, 60, 48);
	report("scatter-gather frame", qm_fd_sg, 1500, 64);
	report("empty frame", qm_fd_contig, 0, 64);
	report("frame inside the prefix", qm_fd_contig, 100, 16);

	if (failures)
		return 1;
	printf("offline port report: every case holds\n");
	return 0;
}
