/*
 * Host harness for what a CPU egress is handed of a packet its entry enqueued
 * whole (cpu_egress_xmit.py): cdx_cpu_egress_xmit() from cdx/cdx_ehash.c, the
 * WireGuard slow path (cdx_wg_seal_slow(), cdx/cdx_wg.c) and the VAP's
 * (vwd_send_to_vap(), cdx/dpa_wifi.c) that hand it their frames, over the
 * kernel's own ip_frag_init() and ip_frag_next() (net/ipv4/ip_output.c) and a
 * linear sk_buff modelled here.
 *
 * Linux forwards a packet above its egress's MTU by fragmenting it
 * (ip_finish_output() -> ip_fragment()) unless it carries DF, which it
 * answers instead; a router never fragments IPv6. The CPU egress must do the
 * same with what reaches it whole: fragments of the device's MTU at most,
 * each with the header the entry wrote in front. What Linux would answer is
 * kept from it upstream; the rest it drops, a fallback, never cutting it.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __u16;
typedef uint16_t __be16;
typedef uint32_t __be32;

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define READ_ONCE(x) (x)
#define IS_ENABLED(option) 0
#define BUG() abort()
#define GFP_ATOMIC 0
#define this_cpu_inc(v) ((v)++)
#define phys_to_virt(a) ((void *)(uintptr_t)(a))
#define ETH_HLEN 14
#define ETH_ALEN 6
#define VLAN_HLEN 4
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
#define IP_OFFSET 0x1FFF
#define CHECKSUM_NONE 0
#define CHECKSUM_PARTIAL 3
#define HH_DATA_MOD 16
#define ALIGN(x, a) (((x) + (a) - 1) & ~((a) - 1))
#define NET_SKB_PAD 64
#define LL_RESERVED_SPACE(dev) \
	((((dev)->hard_header_len + (dev)->needed_headroom) & ~(HH_DATA_MOD - 1)) + HH_DATA_MOD)
#define MAX_ERRNO 4095
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-MAX_ERRNO)
#define ERR_PTR(e) ((void *)(intptr_t)(e))

enum { IPSTATS_MIB_FRAGOKS, IPSTATS_MIB_FRAGFAILS, IPSTATS_MIB_FRAGCREATES, IPSTATS_MIB_MAX };
struct net { unsigned long ip_stats[IPSTATS_MIB_MAX]; };
static struct net init_net;
#define IP_INC_STATS(net, field) ((net)->ip_stats[field]++)

struct net_device {
	const char *name;
	unsigned int mtu;
	unsigned short hard_header_len, needed_headroom;
};
#define dev_net(dev) (&init_net)

struct sock;
struct sk_buff {
	unsigned char *head, *data;
	unsigned int len, tail, end;
	__u16 mac_header, network_header, transport_header;
	struct net_device *dev;
	struct sock *sk;
	__be16 protocol;
	u8 pkt_type, ip_summed;
	u32 priority, mark;
	int skb_iif;
};

/* Allocations, for leaks and for a failure on demand. */
static int skbs_live, allocs, fail_alloc_at;

static struct sk_buff *alloc_skb(unsigned int size, int gfp)
{
	struct sk_buff *skb;

	if (fail_alloc_at && ++allocs == fail_alloc_at)
		return NULL;
	skb = calloc(1, sizeof(*skb));
	if (!skb || !(skb->head = calloc(1, size)))
		abort();
	skb->data = skb->head;
	skb->end = size;
	skbs_live++;
	return skb;
}

static void free_skb(struct sk_buff *skb)
{
	skbs_live--;
	free(skb->head);
	free(skb);
}

static void kfree_skb(struct sk_buff *skb) { free_skb(skb); }
static void consume_skb(struct sk_buff *skb) { free_skb(skb); }

static void skb_reserve(struct sk_buff *skb, unsigned int len)
{
	skb->data += len;
	skb->tail += len;
	if (skb->tail > skb->end)
		abort();
}

static void *skb_put(struct sk_buff *skb, unsigned int len)
{
	void *tail = skb->head + skb->tail;

	skb->tail += len;
	skb->len += len;
	if (skb->tail > skb->end)
		abort();
	return tail;
}

static void skb_put_data(struct sk_buff *skb, const void *data, unsigned int len)
{
	memcpy(skb_put(skb, len), data, len);
}

static void *skb_push(struct sk_buff *skb, unsigned int len)
{
	skb->data -= len;
	skb->len += len;
	if (skb->data < skb->head)
		abort();
	return skb->data;
}

static void *__skb_pull(struct sk_buff *skb, unsigned int len)
{
	if (len > skb->len)
		abort();
	skb->len -= len;
	return skb->data += len;
}

static struct sk_buff *netdev_alloc_skb(struct net_device *dev, unsigned int len)
{
	struct sk_buff *skb = alloc_skb(len + NET_SKB_PAD, GFP_ATOMIC);

	if (skb) {
		skb_reserve(skb, NET_SKB_PAD);
		skb->dev = dev;
	}
	return skb;
}

static void skb_reset_mac_header(struct sk_buff *skb) { skb->mac_header = skb->data - skb->head; }
static void skb_reset_network_header(struct sk_buff *skb) { skb->network_header = skb->data - skb->head; }
static void skb_set_network_header(struct sk_buff *skb, int offset)
{
	skb->network_header = skb->data - skb->head + offset;
}
static unsigned char *skb_network_header(const struct sk_buff *skb) { return skb->head + skb->network_header; }
static unsigned char *skb_transport_header(const struct sk_buff *skb) { return skb->head + skb->transport_header; }
static struct iphdr *ip_hdr(const struct sk_buff *skb) { return (struct iphdr *)skb_network_header(skb); }

static void skb_copy_from_linear_data(const struct sk_buff *skb, void *to, unsigned int len)
{
	memcpy(to, skb->data, len);
}

static int skb_copy_bits(const struct sk_buff *skb, int offset, void *to, int len)
{
	if (offset < 0 || (unsigned int)(offset + len) > skb->len)
		return -EFAULT;
	memcpy(to, skb->data + offset, len);
	return 0;
}

static int skb_checksum_help(struct sk_buff *skb) { abort(); }
static void skb_set_owner_w(struct sk_buff *skb, struct sock *sk) {}
static void skb_dst_drop(struct sk_buff *skb) {}
static void skb_dst_copy(struct sk_buff *to, const struct sk_buff *from) {}
static void skb_copy_hash(struct sk_buff *to, const struct sk_buff *from) {}
static void nf_copy(struct sk_buff *to, const struct sk_buff *from) {}
static void skb_ext_copy(struct sk_buff *to, const struct sk_buff *from) {}
static void skb_copy_secmark(struct sk_buff *to, const struct sk_buff *from) {}

static u16 csum(const void *data, unsigned int len)
{
	const u8 *p = data;
	u32 sum = 0;

	for (unsigned int i = 0; i + 1 < len; i += 2)
		sum += (u32)p[i] << 8 | p[i + 1];
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (u16)~sum;
}

static void ip_send_check(struct iphdr *iph)
{
	iph->check = 0;
	iph->check = htons(csum(iph, iph->ihl * 4));
}

/* What each device was handed. */
#define MAX_SENT 16
static struct sent {
	struct net_device *dev;
	__be16 protocol;
	unsigned int len, mac, network;
	u8 frame[10000];
} sent[MAX_SENT];
static unsigned int nsent, refuse_xmit_at;

/* Takes the skb whatever it answers, as the kernel's does; the one it is
 * told to refuse it drops (NET_XMIT_DROP). */
static int dev_queue_xmit(struct sk_buff *skb)
{
	struct sent *s = &sent[nsent++];

	if (nsent > MAX_SENT || skb->len > sizeof(s->frame))
		abort();
	s->dev = skb->dev;
	s->protocol = skb->protocol;
	s->len = skb->len;
	s->mac = skb->data - skb->head - skb->mac_header;
	s->network = skb->network_header - (skb->data - skb->head);
	memcpy(s->frame, skb->data, skb->len);
	free_skb(skb);
	return nsent == refuse_xmit_at;
}

#include "cpu_egress_kernel.inc"

/* The rest of what the slow paths name. */
enum qm_fd_format { qm_fd_contig = 0, qm_fd_sg = 4 };
struct qm_fd {
	enum qm_fd_format format;
	u16 offset;
	u32 length20;
	u64 addr;
};
static u64 qm_fd_addr(const struct qm_fd *fd) { return fd->addr; }
static unsigned int dpa_fd_offset(const struct qm_fd *fd) { return fd->offset; }
static unsigned int dpa_fd_length(const struct qm_fd *fd) { return fd->length20; }
static unsigned int released;
static void dpa_fd_release(const struct net_device *dev, const struct qm_fd *fd) { released++; }

struct ethhdr { u8 h_dest[ETH_ALEN], h_source[ETH_ALEN]; __be16 h_proto; } __attribute__((packed));
struct vlan_hdr { __be16 h_vlan_TCI, h_vlan_encapsulated_proto; };
static bool eth_type_vlan(__be16 type)
{
	return type == htons(ETH_P_8021Q) || type == htons(ETH_P_8021AD);
}

bool cdx_cpu_egress_xmit(struct sk_buff *skb, unsigned int l2_len);

#include "cpu_egress_types.inc"

/* The seal queue the slow path counts to: its registration's counters. */
struct cdx_wg_sealq { struct cdx_wg_dev_pc *pc; };

#include "cpu_egress_production.inc"

static int failed;

static void expect(bool ok, const char *what)
{
	if (!ok) {
		printf("FAIL: %s\n", what);
		failed = 1;
	}
}

static const u8 ether[ETH_HLEN] = { 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00 };
static const u8 tagged[ETH_HLEN + VLAN_HLEN] = { 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x81, 0x00,
						 0x00, 0x64, 0x08, 0x00 };

/* An IPv4 TCP segment of `len` bytes, its payload a counting pattern. */
static unsigned int ipv4(u8 *p, unsigned int len, bool df, unsigned int ihl)
{
	struct iphdr *iph = (struct iphdr *)p;

	memset(p, 0, ihl * 4);
	iph->version = 4;
	iph->ihl = ihl;
	iph->tot_len = htons(len);
	iph->id = htons(0x4242);
	iph->frag_off = df ? htons(IP_DF) : 0;
	iph->ttl = 63;
	iph->protocol = IPPROTO_TCP;
	iph->saddr = htonl(0x0a000114);
	iph->daddr = htonl(0x0a610002);
	ip_send_check(iph);
	for (unsigned int i = ihl * 4; i < len; i++)
		p[i] = (u8)(i * 7);
	return len;
}

static unsigned int ipv6(u8 *p, unsigned int len)
{
	memset(p, 0, len);
	p[0] = 0x60;
	p[4] = (len - 40) >> 8;
	p[5] = (len - 40) & 0xff;
	p[6] = IPPROTO_TCP;
	p[7] = 63;
	return len;
}

/* The packet's IP header four-byte aligned, which the host's UBSan asks of
 * struct iphdr; arm64 asks nothing of it, nor does the kernel's UBSan as the
 * image configures it (no UBSAN_ALIGNMENT). */
static struct sk_buff *frame(struct net_device *dev, const u8 *l2, unsigned int l2_len,
			     const u8 *ip, unsigned int len)
{
	struct sk_buff *skb = alloc_skb(NET_SKB_PAD + 4 + l2_len + len, GFP_ATOMIC);

	skb_reserve(skb, NET_SKB_PAD + (-l2_len & 3));
	skb->dev = dev;
	if (l2_len)
		skb_put_data(skb, l2, l2_len);
	skb_put_data(skb, ip, len);
	skb->protocol = htons(ETH_P_IP);
	return skb;
}

static void reset(void)
{
	nsent = released = 0;
	allocs = fail_alloc_at = 0;
	refuse_xmit_at = 0;
	memset(&init_net, 0, sizeof(init_net));
}

/* What the device was handed is the packet `ip` of `len` bytes, as
 * ip_do_fragment() cuts one for an MTU of `mtu`: every fragment within it,
 * each with `l2` in front, the original header in each but for its length,
 * offset, MF and checksum, the payload in eight-byte multiples in order. */
static void fragments(struct net_device *dev, const u8 *l2, unsigned int l2_len, const u8 *ip,
		      unsigned int len, unsigned int mtu, const char *what)
{
	const struct iphdr *orig = (const struct iphdr *)ip;
	unsigned int data = (mtu - 20) & ~7u, offset = 20, want = (len - 20 + data - 1) / data;
	char why[160];

	snprintf(why, sizeof(why), "%s: %u fragments, not %u", what, nsent, want);
	expect(nsent == want, why);
	for (unsigned int i = 0; i < nsent && i < want; i++) {
		const struct sent *s = &sent[i];
		struct iphdr h, *iph = &h;
		unsigned int size, frag;

		memcpy(&h, s->frame + l2_len, sizeof(h));
		size = ntohs(iph->tot_len);
		frag = ntohs(iph->frag_off);

		snprintf(why, sizeof(why), "%s: fragment %u", what, i);
		expect(s->dev == dev && s->len == l2_len + size && size <= mtu, why);
		expect(!memcmp(s->frame, l2, l2_len) && s->mac == 0 && s->network == l2_len, why);
		expect(iph->version == 4 && iph->ihl == 5 && iph->id == orig->id && iph->ttl == orig->ttl &&
		       iph->protocol == orig->protocol && iph->saddr == orig->saddr &&
		       iph->daddr == orig->daddr && !csum(iph, 20), why);
		expect((frag & IP_OFFSET) * 8 == offset - 20 && !(frag & IP_DF) &&
		       !!(frag & IP_MF) == (i + 1 < want), why);
		expect(i + 1 == want || (size - 20) % 8 == 0, why);
		expect(!memcmp(s->frame + l2_len + 20, ip + offset, size - 20), why);
		offset += size - 20;
	}
	snprintf(why, sizeof(why), "%s: the payload is not all there", what);
	expect(offset == len, why);
	expect(init_net.ip_stats[IPSTATS_MIB_FRAGOKS] == 1 &&
	       init_net.ip_stats[IPSTATS_MIB_FRAGCREATES] == want &&
	       !init_net.ip_stats[IPSTATS_MIB_FRAGFAILS], what);
}

int main(void)
{
	static u8 ip[9000], buffer[10240];
	struct net_device wg = { "wg0", 1420, 0, 80 }, vap = { "wlan0", 1500, ETH_HLEN, 0 };
	struct cdx_wg_dev_pc pc;
	struct cdx_wg_sealq w = { &pc };
	struct qm_fd fd = { .format = qm_fd_contig, .offset = 256, .addr = (uintptr_t)buffer };
	unsigned int len;

	/* Within the device's MTU: handed on whole, as ever. */
	reset();
	len = ipv4(ip, 1420, false, 5);
	expect(cdx_cpu_egress_xmit(frame(&wg, NULL, 0, ip, len), 0), "a packet within the MTU was dropped");
	expect(nsent == 1 && sent[0].len == 1420 && !memcmp(sent[0].frame, ip, 1420),
	       "a packet within the MTU was not handed on whole");

	/* A 1500-byte segment without DF into WireGuard's 1420: two fragments,
	 * 1420 and 100 bytes. */
	reset();
	len = ipv4(ip, 1500, false, 5);
	expect(cdx_cpu_egress_xmit(frame(&wg, NULL, 0, ip, len), 0), "a segment without DF was dropped");
	fragments(&wg, ether, 0, ip, len, 1420, "1500 into WireGuard");
	expect(sent[0].len == 1420 && sent[1].len == 100, "1500 into WireGuard: not 1420 and 100");

	/* A full-size one into a VAP through its transmit, untagged and tagged:
	 * the header in front is no part of what the MTU bounds, so it goes
	 * whole. */
	len = ipv4(ip, 1500, false, 5);
	for (unsigned int t = 0; t < 2; t++) {
		const u8 *l2 = t ? tagged : ether;
		unsigned int l2_len = t ? sizeof(tagged) : ETH_HLEN;

		reset();
		expect(vwd_send_to_vap(frame(&vap, l2, l2_len, ip, len)) && nsent == 1 &&
		       sent[0].len == l2_len + len && !memcmp(sent[0].frame, l2, l2_len) &&
		       !memcmp(sent[0].frame + l2_len, ip, len) && sent[0].network == l2_len &&
		       !init_net.ip_stats[IPSTATS_MIB_FRAGCREATES],
		       t ? "a full-size tagged frame into a VAP was not handed on whole"
			 : "a full-size frame into a VAP was not handed on whole");
	}

	/* A jumbo one into a VAP, the Ethernet header the entry wrote in front
	 * of every fragment, and a tagged one. */
	reset();
	len = ipv4(ip, 9000, false, 5);
	expect(cdx_cpu_egress_xmit(frame(&vap, ether, ETH_HLEN, ip, len), ETH_HLEN),
	       "a jumbo segment into a VAP was dropped");
	fragments(&vap, ether, ETH_HLEN, ip, len, 1500, "9000 into a VAP");
	reset();
	expect(vwd_send_to_vap(frame(&vap, tagged, sizeof(tagged), ip, len)),
	       "a tagged jumbo segment into a VAP was dropped");
	fragments(&vap, tagged, sizeof(tagged), ip, len, 1500, "9000 into a VAP, tagged");
	expect(sent[0].protocol == htons(ETH_P_8021Q), "the tagged fragments lost their protocol");

	/* What Linux would answer instead is never cut: DF, which the entry's
	 * DF check sends to Linux first; IP options, which the parser does;
	 * IPv6, whose direction admission keeps in software. One that slips
	 * past an MTU change is dropped, the fallback. */
	reset();
	len = ipv4(ip, 1500, true, 5);
	expect(!cdx_cpu_egress_xmit(frame(&wg, NULL, 0, ip, len), 0) && !nsent &&
	       init_net.ip_stats[IPSTATS_MIB_FRAGFAILS] == 1, "a segment with DF was fragmented");
	reset();
	len = ipv4(ip, 1500, false, 6);
	expect(!cdx_cpu_egress_xmit(frame(&wg, NULL, 0, ip, len), 0) && !nsent,
	       "a packet with options was fragmented");
	reset();
	len = ipv6(ip, 1500);
	expect(!cdx_cpu_egress_xmit(frame(&wg, NULL, 0, ip, len), 0) && !nsent,
	       "an IPv6 packet was fragmented");
	/* One whose header claims another length is no packet to cut. */
	reset();
	len = ipv4(ip, 1500, false, 5);
	((struct iphdr *)ip)->tot_len = htons(1400);
	expect(!cdx_cpu_egress_xmit(frame(&wg, NULL, 0, ip, len), 0) && !nsent,
	       "a packet longer than its header says was fragmented");

	/* No buffer for the second fragment: what was cut is sent, the rest
	 * dropped and counted, as ip_do_fragment() does. */
	reset();
	len = ipv4(ip, 1500, false, 5);
	{
		struct sk_buff *skb = frame(&wg, NULL, 0, ip, len);

		allocs = 0;
		fail_alloc_at = 2;
		expect(!cdx_cpu_egress_xmit(skb, 0) && nsent == 1 &&
		       init_net.ip_stats[IPSTATS_MIB_FRAGFAILS] == 1,
		       "a failed fragment was not counted");
	}
	/* The device refuses the second fragment: none after it is cut, as
	 * ip_do_fragment() stops at its output's error, and the packet is
	 * counted a failure. */
	reset();
	refuse_xmit_at = 2;
	len = ipv4(ip, 9000, false, 5);
	expect(!cdx_cpu_egress_xmit(frame(&vap, ether, ETH_HLEN, ip, len), ETH_HLEN) && nsent == 2 &&
	       init_net.ip_stats[IPSTATS_MIB_FRAGCREATES] == 1 &&
	       init_net.ip_stats[IPSTATS_MIB_FRAGFAILS] == 1 && !init_net.ip_stats[IPSTATS_MIB_FRAGOKS],
	       "fragments were cut after the device refused one");

	/* WireGuard's slow path, which takes every frame the seal declines --
	 * one above the device's MTU among them (-EMSGSIZE) -- hands the device
	 * the fragments, counted as one frame handed on. */
	reset();
	memset(&pc, 0, sizeof(pc));
	memcpy(buffer + 256, ether, ETH_HLEN);
	len = ipv4(ip, 1500, false, 5);
	memcpy(buffer + 256 + ETH_HLEN, ip, len);
	fd.length20 = ETH_HLEN + len;
	cdx_wg_seal_slow(&w, &wg, &fd);
	expect(released == 1 && pc.slow == 1 && !pc.tx_fail, "the slow path did not hand the frame on");
	fragments(&wg, ether, 0, ip, 1500, 1420, "the WireGuard slow path");
	/* And drops, counted, what it may not send. */
	reset();
	memset(&pc, 0, sizeof(pc));
	memcpy(buffer + 256, ether, ETH_HLEN);
	buffer[256 + 12] = 0x86;
	buffer[256 + 13] = 0xdd;
	fd.length20 = ETH_HLEN + ipv6(buffer + 256 + ETH_HLEN, 1500);
	cdx_wg_seal_slow(&w, &wg, &fd);
	expect(released == 1 && pc.slow == 1 && pc.tx_fail == 1 && !nsent,
	       "the slow path sent an IPv6 packet above the MTU");

	expect(!skbs_live, "an skb leaked");
	if (!failed)
		puts("a CPU egress is handed what Linux's forwarding hands it");
	return failed;
}
