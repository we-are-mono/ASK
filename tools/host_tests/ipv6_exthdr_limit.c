/* ipv6_skip_exthdr(), compiled from the line's kernel tree over a modelled
 * linear skb: a chain of IP6_MAX_EXT_HDRS_CNT extension headers is walked to
 * the transport header, one more is refused (-1) rather than walked to the
 * end of the packet, whose length alone bounded the loop before 3744b0964d52
 * (A549). */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

typedef uint8_t u8;
typedef uint16_t __be16;
typedef uint32_t __be32;
#define unlikely(x) (x)
#define likely(x) (x)

#include "exthdr_types.inc"

#define NEXTHDR_HOP 0
#define NEXTHDR_TCP 6
#define NEXTHDR_ROUTING 43
#define NEXTHDR_FRAGMENT 44
#define NEXTHDR_ESP 50
#define NEXTHDR_AUTH 51
#define NEXTHDR_NONE 59
#define NEXTHDR_DEST 60
#define NEXTHDR_MOBILITY 135

struct ipv6_opt_hdr { u8 nexthdr; u8 hdrlen; };
struct frag_hdr { u8 nexthdr; u8 reserved; __be16 frag_off; __be32 identification; };
#define ipv6_optlen(p) (((p)->hdrlen + 1) << 3)
#define ipv6_authlen(p) (((p)->hdrlen + 2) << 2)

struct sk_buff { const u8 *data; unsigned int len; };

static void *skb_header_pointer(const struct sk_buff *skb, int offset, int len, void *buffer)
{
    if (offset < 0 || (unsigned int)offset + len > skb->len)
        return NULL;
    memcpy(buffer, skb->data + offset, len);
    return buffer;
}

#include "exthdr_production.inc"

/* A packet of n Destination Options headers, eight bytes each, then TCP. */
static int walk(int n, u8 *nexthdr)
{
    static u8 packet[64 * 8 + 20];
    struct sk_buff skb = { packet, (unsigned int)(n * 8 + 20) };
    __be16 frag_off = 0xffff;

    memset(packet, 0, sizeof(packet));
    for (int i = 0; i < n; i++)
        packet[i * 8] = i + 1 < n ? NEXTHDR_DEST : NEXTHDR_TCP;
    *nexthdr = n ? NEXTHDR_DEST : NEXTHDR_TCP;
    int start = ipv6_skip_exthdr(&skb, 0, nexthdr, &frag_off);
    assert(frag_off == 0);
    return start;
}

int main(void)
{
    u8 nexthdr;

    assert(walk(0, &nexthdr) == 0 && nexthdr == NEXTHDR_TCP);
    assert(walk(IP6_MAX_EXT_HDRS_CNT, &nexthdr) == IP6_MAX_EXT_HDRS_CNT * 8);
    assert(nexthdr == NEXTHDR_TCP);
    for (int n = IP6_MAX_EXT_HDRS_CNT + 1; n <= 64; n++) {
        int start = walk(n, &nexthdr);
        if (start != -1) {
            fprintf(stderr, "a chain of %d extension headers walked to %d, not refused\n", n, start);
            return 1;
        }
    }
    return 0;
}
