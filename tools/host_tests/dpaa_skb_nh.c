/* dpa_get_skb_nh() is production code; the skb is the simulated boundary,
 * its linear data allocated to exactly skb_headlen() bytes so that a read
 * past it is an AddressSanitizer report.
 *
 * Each case is a frame's bytes, how many of them are linear, and where the
 * walk must find the IP header: its offset and EtherType, or nothing. */
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint16_t __be16;

/* The kernel's htons() is a constant expression, which case labels need. */
#undef htons
#define htons(x) ((uint16_t)__builtin_bswap16(x))

#define __force

#define PPP_IP		0x21
#define PPP_IPV6	0x57

#define get_unaligned(p) ({ __typeof__(*(p)) __v; memcpy(&__v, (p), sizeof(__v)); __v; })

struct sk_buff {
	unsigned char *data;
	unsigned int len, data_len;
};

static inline unsigned int skb_headlen(const struct sk_buff *skb)
{
	return skb->len - skb->data_len;
}

#include "dpaa_skb_nh_production.inc"

static unsigned int failures;

/* A frame of `n` bytes: the MAC addresses, then the EtherType/tag words of
 * `words` in order, then zeroes up to n. `linear` of them are linear. */
static void check(const char *name, const uint16_t *words, unsigned int nwords,
		  unsigned int n, unsigned int linear, int want_offset, uint16_t want_proto)
{
	unsigned char *bytes = calloc(1, n), *head;
	unsigned short proto = 0, offset = 0;
	struct sk_buff skb;
	unsigned char *nh;
	unsigned int i, at = 12;

	for (i = 0; i < nwords && at + 2 <= n; i++, at += 2) {
		uint16_t w = htons(words[i]);
		memcpy(bytes + at, &w, 2);
	}
	head = malloc(linear);
	memcpy(head, bytes, linear);
	skb.data = head;
	skb.len = n;
	skb.data_len = n - linear;

	nh = dpa_get_skb_nh(&skb, &proto, &offset);
	if (want_offset < 0) {
		if (nh) {
			printf("FAIL %s: found a header at %u, want none\n", name, offset);
			failures++;
		}
	} else if (nh != head + want_offset || offset != want_offset ||
		   proto != htons(want_proto)) {
		printf("FAIL %s: header %td offset %u proto %04x, want %d %04x\n", name,
		       nh ? nh - head : -1, offset, ntohs(proto), want_offset, want_proto);
		failures++;
	}
	free(head);
	free(bytes);
}

#define CHECK(name, n, linear, off, proto, ...) do { \
	static const uint16_t w[] = { __VA_ARGS__ }; \
	check(name, w, sizeof(w) / sizeof(w[0]), n, linear, off, proto); \
} while (0)

/* A VLAN tag's word pair: TPID then TCI. A PPPoE session header is the
 * EtherType, then version/type/code, session id, length, PPP protocol. */
#define VLAN ETH_P_8021Q, 0x0005
#define PPPOE ETH_P_PPP_SES, 0x1100, 0x0001, 0x0000

int main(void)
{
	const unsigned int v4 = sizeof(struct iphdr), v6 = sizeof(struct ipv6hdr);

	CHECK("ipv4", 14 + v4, 14 + v4, 14, ETH_P_IP, ETH_P_IP);
	CHECK("ipv6 behind a vlan tag", 18 + v6, 18 + v6, 18, ETH_P_IPV6, VLAN, ETH_P_IPV6);
	CHECK("ipv4 in pppoe behind a vlan tag", 26 + v4, 26 + v4, 26, ETH_P_IP,
	      VLAN, PPPOE, PPP_IP);
	CHECK("ipv6 in pppoe", 22 + v6, 22 + v6, 22, ETH_P_IPV6, PPPOE, PPP_IPV6);
	CHECK("four vlan tags", 30 + v4, 30 + v4, 30, ETH_P_IP, VLAN, VLAN, VLAN, VLAN, ETH_P_IP);
	CHECK("arp", 14 + 28, 14 + 28, -1, 0, ETH_P_ARP);
	CHECK("lcp in pppoe", 22 + 8, 22 + 8, -1, 0, PPPOE, 0xc021);

	/* Nests deeper than the walk goes, with the IP header in the frame. */
	CHECK("five vlan tags", 34 + v4, 34 + v4, -1, 0, VLAN, VLAN, VLAN, VLAN, VLAN, ETH_P_IP);
	/* Tags to the end of the frame: the old walk read on past it. */
	CHECK("a frame of vlan tags", 64, 64, -1, 0,
	      ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q,
	      ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q,
	      ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q,
	      ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q, ETH_P_8021Q,
	      ETH_P_8021Q, ETH_P_8021Q);
	CHECK("a tag cut short", 16, 16, -1, 0, ETH_P_8021Q);
	CHECK("a pppoe header cut short", 20, 20, -1, 0, PPPOE);
	CHECK("no ethertype", 12, 12, -1, 0, 0);
	/* The IP header must be whole, for the DSCP read and the IPsec rewrite. */
	CHECK("ipv4 cut short", 14 + v4 - 1, 14 + v4 - 1, -1, 0, ETH_P_IP);
	CHECK("ipv6 cut short", 18 + v6 - 1, 18 + v6 - 1, -1, 0, VLAN, ETH_P_IPV6);
	/* In the frame, but not in its linear data. */
	CHECK("ipv4 past the linear data", 14 + v4 + 100, 14 + 4, -1, 0, ETH_P_IP);
	CHECK("a tag past the linear data", 18 + v4, 14, -1, 0, VLAN, ETH_P_IP);

	if (failures)
		return 1;
	printf("DPAA network header walk: every case holds\n");
	return 0;
}
