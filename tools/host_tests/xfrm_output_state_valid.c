/* xfrm_output() itself, compiled from the patched tree, around a
 * packet-offloaded state SEC encrypts with and states it does not. Every
 * function xfrm_output() calls is a stub recording where the frame went: on
 * to SEC (xfrm_dev_sec_xmit(), or xfrm_dev_sec_gso() for a GSO packet), into
 * the software transform (xfrm_output2(), xfrm_output_gso()), or freed, and
 * what was counted.
 *
 * Neither way to SEC checks the state again -- transport mode goes through
 * xfrm_output_one(), which skips a packet-offloaded state's checks, and
 * tunnel mode straight to the device -- so a frame on a bundle cached before
 * its state was deleted has to be refused here, as the software transform
 * refuses it: dropped and counted as XfrmOutStateInvalid. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __be16;

#define CONFIG_INET_IPSEC_OFFLOAD 1
#define likely(x) (x)
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define htons(x) ((__be16)__builtin_bswap16(x))

#define AF_INET 2
#define AF_INET6 10
#define EINVAL 22
#define ENOMEM 12
#define EHOSTUNREACH 113
#define ETH_P_IP 0x0800
#define CHECKSUM_NONE 0
#define CHECKSUM_PARTIAL 3
#define SKB_GSO_ESP (1 << 15)
#define NETIF_F_HW_ESP_TX_CSUM (1ul << 40)
#define IPSKB_XFRM_TRANSFORMED 4
#define IP6SKB_XFRM_TRANSFORMED 2
#define XFRM_MAX_DEPTH 6
#define XFRM_MODE_TRANSPORT 0
#define XFRM_MODE_TUNNEL 1

/* xfrm's own MIB numbering, from the tree. */
#include "xfrm_output_mib.inc"

enum { XFRM_STATE_VOID, XFRM_STATE_ACQ, XFRM_STATE_VALID, XFRM_STATE_ERROR,
       XFRM_STATE_EXPIRED, XFRM_STATE_DEAD };
enum xfrm_dev_offload_type { XFRM_DEV_OFFLOAD_UNSPECIFIED, XFRM_DEV_OFFLOAD_CRYPTO,
			     XFRM_DEV_OFFLOAD_PACKET };

struct net { unsigned long mib[__LINUX_MIB_XFRMMAX]; };
#define XFRM_INC_STATS(net, field) ((net)->mib[field]++)
struct net_device { struct net *net; unsigned long features; };
struct sock { int unused; };
struct xfrm_state {
	struct { u8 state; } km;
	struct { struct net_device *dev; enum xfrm_dev_offload_type type; } xso;
	struct { u8 mode; } props;
	struct { unsigned int family; } outer_mode;
	int refs;
};
struct dst_ops { unsigned short family; };
struct dst_entry {
	struct net_device *dev;
	struct xfrm_state *xfrm;
	const struct dst_ops *ops;
	struct dst_entry *child, *path;
};
struct sec_path { int len, olen; struct xfrm_state *xvec[XFRM_MAX_DEPTH]; };
struct skb_shared_info { unsigned int gso_type; };
struct inet_skb_parm { int iif; u16 flags; };
struct inet6_skb_parm { int iif; u16 flags; };
struct sk_buff {
	struct sock *sk;
	struct dst_entry *dst;
	_Alignas(8) char cb[48];
	struct sec_path *sp, sp_storage;
	struct skb_shared_info shinfo;
	bool gso;
	u8 ip_summed;
	u8 encapsulation;
	__be16 protocol;
	__be16 inner_protocol;
};
#define IPCB(skb) ((struct inet_skb_parm *)((skb)->cb))
#define IP6CB(skb) ((struct inet6_skb_parm *)((skb)->cb))
#define skb_shinfo(skb) (&(skb)->shinfo)

/* Where the frame went. */
static struct {
	unsigned sec_xmit, sec_gso, next_hop, direct, resume, software, software_gso, frees;
} bench;
static bool offload_ok = true;

static struct net *dev_net(const struct net_device *dev) { return dev->net; }
static struct dst_entry *skb_dst(const struct sk_buff *skb) { return skb->dst; }
static struct dst_entry *xfrm_dst_child(const struct dst_entry *dst) { return dst->child; }
static struct dst_entry *xfrm_dst_path(const struct dst_entry *dst) { return dst->path; }
static bool skb_is_gso(const struct sk_buff *skb) { return skb->gso; }
static bool xfrm_dev_offload_ok(struct sk_buff *skb, struct xfrm_state *x)
{ (void)skb; (void)x; return offload_ok; }
static void secpath_reset(struct sk_buff *skb) { skb->sp = NULL; }
static struct sec_path *secpath_set(struct sk_buff *skb)
{
	if (!skb->sp)
		skb->sp = &skb->sp_storage;
	return skb->sp;
}
static void xfrm_state_hold(struct xfrm_state *x) { x->refs++; }
static void xfrm_get_inner_ipproto(struct sk_buff *skb, struct xfrm_state *x)
{ (void)skb; (void)x; }
static int ip_check_csum_start(struct sk_buff *skb) { (void)skb; return 0; }
static int skb_checksum_help(struct sk_buff *skb) { skb->ip_summed = CHECKSUM_NONE; return 0; }
static void kfree_skb(struct sk_buff *skb) { (void)skb; bench.frees++; }

/* patch 040's: the SA's next hop is used, the frame goes on to SEC. */
static bool xfrm_dev_sec_next_hop(struct xfrm_state *x, struct dst_entry *path)
{ (void)x; (void)path; bench.next_hop++; return true; }
static int xfrm_dev_sec_xmit(struct sock *sk, struct xfrm_state *x, struct sk_buff *skb)
{ (void)sk; (void)x; (void)skb; bench.sec_xmit++; return 0; }
static int xfrm_dev_sec_gso(struct sock *sk, struct xfrm_state *x, struct sk_buff *skb)
{ (void)sk; (void)x; (void)skb; bench.sec_gso++; return 0; }
/* Upstream's, past patch 040's block. */
static int xfrm_dev_direct_output(struct sock *sk, struct xfrm_state *x, struct sk_buff *skb)
{ (void)sk; (void)x; (void)skb; bench.direct++; return 0; }
static int xfrm_output_resume(struct sock *sk, struct sk_buff *skb, int err)
{ (void)sk; (void)skb; (void)err; bench.resume++; return 0; }
/* The software transform, whose xfrm_output_one() checks the state itself. */
static int xfrm_output2(struct net *net, struct sock *sk, struct sk_buff *skb)
{ (void)net; (void)sk; (void)skb; bench.software++; return 0; }
static int xfrm_output_gso(struct net *net, struct sock *sk, struct sk_buff *skb)
{ (void)net; (void)sk; (void)skb; bench.software_gso++; return 0; }

#include "xfrm_output_state_valid.inc"

static struct net net;
static struct net_device port = { .net = &net }, other_port = { .net = &net };
static const struct dst_ops ipv4 = { .family = AF_INET };
static struct sock sock;
static struct dst_entry path, other_path, child, nested, bundle;
static struct sk_buff skb;
static unsigned long before[__LINUX_MIB_XFRMMAX];

/* A packet for `x` on its bundle: the bundle's route leaves by `out`, through
 * `inner` (a further transform, or none). */
static void frame(struct xfrm_state *x, struct dst_entry *out, struct dst_entry *inner, bool gso)
{
	memset(&bench, 0, sizeof(bench));
	memcpy(before, net.mib, sizeof(before));
	bundle = (struct dst_entry){ .dev = &port, .xfrm = x, .ops = &ipv4, .child = inner,
				     .path = out };
	skb = (struct sk_buff){ .sk = &sock, .dst = &bundle, .gso = gso,
				.ip_summed = CHECKSUM_NONE, .protocol = htons(ETH_P_IP) };
}

/* The counters that moved since the frame came in, one each. */
static bool counted(int field)
{
	for (int i = 0; i < __LINUX_MIB_XFRMMAX; i++)
		if (net.mib[i] - before[i] != (unsigned long)(i == field))
			return false;
	return true;
}

static bool went(unsigned *exit)
{
	unsigned *exits[] = { &bench.sec_xmit, &bench.sec_gso, &bench.direct, &bench.resume,
			      &bench.software, &bench.software_gso };

	for (size_t i = 0; i < sizeof(exits) / sizeof(exits[0]); i++)
		if (*exits[i] != (unsigned)(exits[i] == exit))
			return false;
	return !bench.frees && counted(-1);
}

/* Dropped where it stood, nowhere else, and counted once as `field`. */
static bool dropped(int field)
{
	return !bench.sec_xmit && !bench.sec_gso && !bench.direct && !bench.resume &&
	       !bench.software && !bench.software_gso && bench.frees == 1 && counted(field);
}

static struct xfrm_state offloaded(u8 mode)
{
	return (struct xfrm_state){ .km.state = XFRM_STATE_VALID,
				    .xso = { .dev = &port, .type = XFRM_DEV_OFFLOAD_PACKET },
				    .props.mode = mode, .outer_mode.family = AF_INET };
}

int main(void)
{
	static const u8 modes[] = { XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL };
	static const u8 gone[] = { XFRM_STATE_VOID, XFRM_STATE_ACQ, XFRM_STATE_ERROR,
				   XFRM_STATE_EXPIRED, XFRM_STATE_DEAD };

	path.dev = &port;
	other_path.dev = &other_port;
	nested.xfrm = &(struct xfrm_state){ .km.state = XFRM_STATE_VALID };

	for (size_t m = 0; m < sizeof(modes); m++) {
		struct xfrm_state x = offloaded(modes[m]);
		bool tunnel = modes[m] == XFRM_MODE_TUNNEL;

		/* A live state goes on to SEC, a GSO packet to be segmented
		 * first; a tunnel's next hop is used on the way. */
		frame(&x, &path, &child, false);
		assert(xfrm_output(&sock, &skb) == 0 && went(&bench.sec_xmit));
		assert(bench.next_hop == (unsigned)tunnel);
		frame(&x, &path, &child, true);
		assert(xfrm_output(&sock, &skb) == 0 && went(&bench.sec_gso));

		/* A bundle that leaves by another port, or holds a second
		 * transform, is refused as before. */
		frame(&x, &other_path, &child, false);
		assert(xfrm_output(&sock, &skb) == -EHOSTUNREACH);
		assert(dropped(LINUX_MIB_XFRMOUTBUNDLECHECKERROR));
		frame(&x, &path, &nested, false);
		assert(xfrm_output(&sock, &skb) == -EHOSTUNREACH);
		assert(dropped(LINUX_MIB_XFRMOUTBUNDLECHECKERROR));

		/* A state that is no longer valid -- deleted, expired, never
		 * finished -- is refused before anything else, GSO or not and
		 * wherever its bundle leaves: never handed to SEC, its next hop
		 * left alone. */
		for (size_t s = 0; s < sizeof(gone); s++) {
			x.km.state = gone[s];
			for (int gso = 0; gso < 2; gso++) {
				frame(&x, &path, &child, gso);
				assert(xfrm_output(&sock, &skb) == -EINVAL);
				assert(dropped(LINUX_MIB_XFRMOUTSTATEINVALID) && !bench.next_hop);
			}
			frame(&x, &other_path, &child, false);
			assert(xfrm_output(&sock, &skb) == -EINVAL);
			assert(dropped(LINUX_MIB_XFRMOUTSTATEINVALID) && !bench.next_hop);
		}
	}

	/* A state that is not packet-offloaded is the software transform's,
	 * whose own check refuses it once it is dead: passed on here, live or
	 * not, as upstream passes it. */
	for (size_t s = 0; s < 2; s++) {
		struct xfrm_state x = { .km.state = s ? XFRM_STATE_DEAD : XFRM_STATE_VALID,
					.props.mode = XFRM_MODE_TUNNEL,
					.outer_mode.family = AF_INET };

		offload_ok = false;
		frame(&x, &path, &child, false);
		assert(xfrm_output(&sock, &skb) == 0 && went(&bench.software));
		frame(&x, &path, &child, true);
		assert(xfrm_output(&sock, &skb) == 0 && went(&bench.software_gso));
		offload_ok = true;
	}
	return 0;
}
