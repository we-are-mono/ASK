/*
 * Host harness for WireGuard's fast-path AEAD (wg_fp_aead() and its boot
 * self-test, wg_fastpath_init(), kernel patch 180), compiled from the patched
 * kernel tree's drivers/net/wireguard/fastpath.c.
 *
 * The arm64 primitives it calls are stood in for by C: ChaCha20's block
 * function, the NEON four-block routine (asserted to run inside a NEON
 * section), Poly1305's block function on either "unit", init and final, and
 * the library's chacha20poly1305_encrypt(), which is checked against known
 * answers first. A primitive can be broken on purpose, so that a self-test
 * which never runs a branch is seen passing a branch that is wrong.
 */
#include <stdarg.h>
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
typedef uint64_t __le64;

#define __init
#define __initconst
#define __read_mostly
#define asmlinkage
#define __aligned(x) __attribute__((aligned(x)))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define round_down(x, y) ((x) & ~((y) - 1))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define cpu_to_le64(x) ((__le64)(x))
#define GFP_KERNEL 0
#define kmalloc(n, gfp) malloc(n)
#define kfree(p) free(p)
#define pr_err(...) fprintf(stderr, __VA_ARGS__)

static int warned;
#define WARN(cond, ...) ({ int __c = !!(cond); if (__c) { warned++; fprintf(stderr, __VA_ARGS__); } __c; })

#define CHACHA_BLOCK_SIZE 64
#define CHACHA_KEY_SIZE 32
#define CHACHA_KEY_WORDS 8
#define CHACHA_STATE_WORDS 16
#define CHACHA20POLY1305_KEY_SIZE 32
#define POLY1305_BLOCK_SIZE 16
#define POLY1305_DIGEST_SIZE 16
#define POLY1305_KEY_SIZE 32

#include "wireguard_fastpath_aead_api.inc"

static void __attribute__((format(printf, 1, 2), noreturn)) fail(const char *fmt, ...);

/* Where the AEAD under test is: its message buffer, and while it runs, every
 * keystream block the general-register block function wrote outside it --
 * into the AEAD's own buffers or a helper's -- with the block, by address,
 * and whether memzero_explicit() cleared it since. */
static const u8 *msg_lo, *msg_hi;
static bool recording;
static struct {
	const u8 *at;
	u8 ks[64];
	bool zeroed;
} streams[64];
static unsigned int stream_count;

static void memzero_explicit(void *s, size_t n)
{
	unsigned int i;

	memset(s, 0, n);
	__asm__ __volatile__("" : : "r"(s) : "memory");
	for (i = 0; recording && i < stream_count; i++)
		if (streams[i].at >= (u8 *)s && streams[i].at + 64 <= (u8 *)s + n)
			streams[i].zeroed = true;
}

static u32 get_unaligned_le32(const void *p)
{
	const u8 *b = p;

	return b[0] | (u32)b[1] << 8 | (u32)b[2] << 16 | (u32)b[3] << 24;
}

static void put_le32(u8 *p, u32 v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

static int crypto_memneq(const void *a, const void *b, size_t n)
{
	const u8 *x = a, *y = b;
	u8 d = 0;

	while (n--)
		d |= *x++ ^ *y++;
	return d != 0;
}

static void crypto_xor(u8 *dst, const u8 *src, unsigned int n)
{
	while (n--)
		*dst++ ^= *src++;
}

static u64 rng = 0x9e3779b97f4a7c15ull;

static u64 get_random_u64(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

static void get_random_bytes(void *p, size_t n)
{
	u8 *b = p;

	while (n--)
		*b++ = get_random_u64() >> 32;
}

static u8 zero_page[4096];
#define ZERO_PAGE(x) zero_page
#define page_address(p) ((void *)(p))

/* The CPU the self-test and the fast path run on. */
static bool simd_usable = true, have_asimd = true;
#define crypto_simd_usable() (simd_usable)
#define cpu_have_named_feature(f) (have_asimd)

/* What the primitives saw, and how they are broken. */
static bool in_neon, break_generic, break_neon;
static unsigned long neon_calls;

static void __attribute__((format(printf, 1, 2), noreturn)) fail(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	exit(1);
}

static void kernel_neon_begin(void)
{
	if (in_neon)
		fail("kernel_neon_begin() nested");
	in_neon = true;
}

static void kernel_neon_end(void)
{
	if (!in_neon)
		fail("kernel_neon_end() without kernel_neon_begin()");
	in_neon = false;
}

/* ChaCha20 (RFC 8439), on its sixteen words. */
#define ROTL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d) (a += b, d ^= a, d = ROTL(d, 16), c += d, b ^= c, b = ROTL(b, 12), \
			a += b, d ^= a, d = ROTL(d, 8), c += d, b ^= c, b = ROTL(b, 7))

static void core_block(const u32 in[16], u8 out[64])
{
	u32 x[16];
	int i;

	memcpy(x, in, sizeof(x));
	for (i = 0; i < 10; i++) {
		QR(x[0], x[4], x[8], x[12]);
		QR(x[1], x[5], x[9], x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[8], x[13]);
		QR(x[3], x[4], x[9], x[14]);
	}
	for (i = 0; i < 16; i++)
		put_le32(out + 4 * i, x[i] + in[i]);
	memzero_explicit(x, sizeof(x));
}

static void core_init(u32 s[16], const u32 key[8], const u8 iv[16])
{
	s[0] = 0x61707865;
	s[1] = 0x3320646e;
	s[2] = 0x79622d32;
	s[3] = 0x6b206574;
	memcpy(s + 4, key, 8 * sizeof(u32));
	s[12] = get_unaligned_le32(iv);
	s[13] = get_unaligned_le32(iv + 4);
	s[14] = get_unaligned_le32(iv + 8);
	s[15] = get_unaligned_le32(iv + 12);
}

static void note_stream(const u8 *out)
{
	unsigned int i;

	if (!recording || (out >= msg_lo && out < msg_hi))
		return;
	for (i = 0; i < stream_count && streams[i].at != out; i++)
		;
	if (i == ARRAY_SIZE(streams))
		fail("more than %zu keystream buffers", ARRAY_SIZE(streams));
	streams[i].at = out;
	memcpy(streams[i].ks, out, 64);
	streams[i].zeroed = false;
	if (i == stream_count)
		stream_count++;
}

/* The general-register block function. Broken, it gets every block wrong
 * from the fourth on -- a message's bytes past 128 -- when no NEON section
 * is open: the generic branch's only, as the NEON branch's tail runs inside
 * its section. */
static void generic_block(u32 s[16], u8 out[64])
{
	core_block(s, out);
	if (break_generic && !in_neon && s[12] >= 3)
		out[5] ^= 0x10;
	s[12]++;
	note_stream(out);
}

/* The NEON routine: @bytes of keystream from @s's counter on, which it
 * leaves for the caller to advance. */
static void neon_xor(const u32 s[16], u8 *dst, const u8 *src, int bytes)
{
	u32 t[16];
	u8 ks[64];
	int i, n;

	if (!in_neon)
		fail("the NEON ChaCha routine ran outside a NEON section");
	neon_calls++;
	memcpy(t, s, sizeof(t));
	while (bytes > 0) {
		n = bytes < 64 ? bytes : 64;
		core_block(t, ks);
		t[12]++;
		for (i = 0; i < n; i++)
			dst[i] = src[i] ^ ks[i];
		if (break_neon)
			dst[0] ^= 0x01;
		dst += n;
		src += n;
		bytes -= n;
	}
	memzero_explicit(t, sizeof(t));
	memzero_explicit(ks, sizeof(ks));
}

/* Poly1305, 26-bit limbs. */
struct poly1305_block_state {
	u32 r[5], h[5];
};

static void poly_init(struct poly1305_block_state *st, const u8 key[16])
{
	st->r[0] = get_unaligned_le32(key + 0) & 0x3ffffff;
	st->r[1] = (get_unaligned_le32(key + 3) >> 2) & 0x3ffff03;
	st->r[2] = (get_unaligned_le32(key + 6) >> 4) & 0x3ffc0ff;
	st->r[3] = (get_unaligned_le32(key + 9) >> 6) & 0x3f03fff;
	st->r[4] = (get_unaligned_le32(key + 12) >> 8) & 0x00fffff;
	memset(st->h, 0, sizeof(st->h));
}

static void poly_blocks(struct poly1305_block_state *st, const u8 *m, size_t len)
{
	const u32 r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
	const u32 s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
	u32 h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	u64 d0, d1, d2, d3, d4;
	u32 c;

	while (len >= 16) {
		h0 += get_unaligned_le32(m + 0) & 0x3ffffff;
		h1 += (get_unaligned_le32(m + 3) >> 2) & 0x3ffffff;
		h2 += (get_unaligned_le32(m + 6) >> 4) & 0x3ffffff;
		h3 += (get_unaligned_le32(m + 9) >> 6) & 0x3ffffff;
		h4 += (get_unaligned_le32(m + 12) >> 8) | (1 << 24);
		d0 = (u64)h0 * r0 + (u64)h1 * s4 + (u64)h2 * s3 + (u64)h3 * s2 + (u64)h4 * s1;
		d1 = (u64)h0 * r1 + (u64)h1 * r0 + (u64)h2 * s4 + (u64)h3 * s3 + (u64)h4 * s2;
		d2 = (u64)h0 * r2 + (u64)h1 * r1 + (u64)h2 * r0 + (u64)h3 * s4 + (u64)h4 * s3;
		d3 = (u64)h0 * r3 + (u64)h1 * r2 + (u64)h2 * r1 + (u64)h3 * r0 + (u64)h4 * s4;
		d4 = (u64)h0 * r4 + (u64)h1 * r3 + (u64)h2 * r2 + (u64)h3 * r1 + (u64)h4 * r0;
		c = d0 >> 26; h0 = d0 & 0x3ffffff;
		d1 += c; c = d1 >> 26; h1 = d1 & 0x3ffffff;
		d2 += c; c = d2 >> 26; h2 = d2 & 0x3ffffff;
		d3 += c; c = d3 >> 26; h3 = d3 & 0x3ffffff;
		d4 += c; c = d4 >> 26; h4 = d4 & 0x3ffffff;
		h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
		h1 += c;
		m += 16;
		len -= 16;
	}
	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

/* The tag, written straight to @mac; nothing of it is left here. */
static void poly_emit(struct poly1305_block_state *st, u8 mac[16], const u32 s[4])
{
	u32 h[5], g[5], out[4], c, mask;
	u64 f;
	int i;

	memcpy(h, st->h, sizeof(h));
	c = h[1] >> 26; h[1] &= 0x3ffffff;
	h[2] += c; c = h[2] >> 26; h[2] &= 0x3ffffff;
	h[3] += c; c = h[3] >> 26; h[3] &= 0x3ffffff;
	h[4] += c; c = h[4] >> 26; h[4] &= 0x3ffffff;
	h[0] += c * 5; c = h[0] >> 26; h[0] &= 0x3ffffff;
	h[1] += c;
	g[0] = h[0] + 5; c = g[0] >> 26; g[0] &= 0x3ffffff;
	g[1] = h[1] + c; c = g[1] >> 26; g[1] &= 0x3ffffff;
	g[2] = h[2] + c; c = g[2] >> 26; g[2] &= 0x3ffffff;
	g[3] = h[3] + c; c = g[3] >> 26; g[3] &= 0x3ffffff;
	g[4] = h[4] + c - (1u << 26);
	mask = (g[4] >> 31) - 1;
	for (i = 0; i < 5; i++)
		h[i] = (h[i] & ~mask) | (g[i] & mask);
	out[0] = h[0] | (h[1] << 26);
	out[1] = (h[1] >> 6) | (h[2] << 20);
	out[2] = (h[2] >> 12) | (h[3] << 14);
	out[3] = (h[3] >> 18) | (h[4] << 8);
	f = 0;
	for (i = 0; i < 4; i++) {
		f = (u64)out[i] + s[i] + (f >> 32);
		put_le32(mac + 4 * i, (u32)f);
	}
	memzero_explicit(h, sizeof(h));
	memzero_explicit(g, sizeof(g));
	memzero_explicit(out, sizeof(out));
}

/* Where the AEAD under test keeps its tail block and the tag it computes:
 * every 16-byte block fed to Poly1305 from outside the message buffer, and
 * the final call's destination. */
static const u8 *stack_blocks[4];
static unsigned int stack_block_count;
static u8 *final_dst;

static void note_block(const u8 *src, u32 len)
{
	if (len == POLY1305_BLOCK_SIZE && (src < msg_lo || src >= msg_hi) &&
	    stack_block_count < ARRAY_SIZE(stack_blocks))
		stack_blocks[stack_block_count++] = src;
}

static void poly_unit(struct poly1305_block_state *st, const u8 *src, u32 len, bool neon)
{
	if (neon) {
		if (!in_neon)
			fail("Poly1305 on NEON ran outside a NEON section");
		neon_calls++;
	}
	if (len % POLY1305_BLOCK_SIZE)
		fail("Poly1305 fed %u bytes, not whole blocks", len);
	note_block(src, len);
	poly_blocks(st, src, len);
}

#ifdef WG_FP_CHACHA_STATE
struct chacha_state {
	u32 x[16];
};

static void chacha_init(struct chacha_state *state, const u32 key[8], const u8 iv[16])
{
	core_init(state->x, key, iv);
}

void chacha_block_generic(struct chacha_state *state, u8 *out, int nrounds)
{
	generic_block(state->x, out);
}

static void chacha_zeroize_state(struct chacha_state *state)
{
	memzero_explicit(state, sizeof(*state));
}

struct poly1305_desc_ctx {
	struct poly1305_block_state state;
	u32 s[4];
};

static void poly1305_init(struct poly1305_desc_ctx *desc, const u8 key[32])
{
	poly_init(&desc->state, key);
	desc->s[0] = get_unaligned_le32(key + 16);
	desc->s[1] = get_unaligned_le32(key + 20);
	desc->s[2] = get_unaligned_le32(key + 24);
	desc->s[3] = get_unaligned_le32(key + 28);
}

void poly1305_blocks_wg(struct poly1305_block_state *state, const u8 *src, u32 len, bool neon)
{
	poly_unit(state, src, len, neon);
}

static void poly1305_final(struct poly1305_desc_ctx *desc, u8 *dst)
{
	final_dst = dst;
	poly_emit(&desc->state, dst, desc->s);
	memzero_explicit(desc, sizeof(*desc));
}
#else
static void chacha_init_generic(u32 *state, const u32 *key, const u8 *iv)
{
	core_init(state, key, iv);
}

void chacha_block_generic(u32 *state, u8 *out, int nrounds)
{
	generic_block(state, out);
}

/* As lib/crypto's: the last block's keystream is left in its frame. */
void chacha_crypt_generic(u32 *state, u8 *dst, const u8 *src, unsigned int bytes, int nrounds)
{
	u8 stream[64] __aligned(sizeof(long));
	unsigned int i, n;

	while (bytes) {
		n = bytes < 64 ? bytes : 64;
		generic_block(state, stream);
		for (i = 0; i < n; i++)
			dst[i] = src[i] ^ stream[i];
		dst += n;
		src += n;
		bytes -= n;
	}
}

struct poly1305_desc_ctx {
	struct poly1305_block_state h;
	u32 s[4];
};

static void poly1305_init_arch(struct poly1305_desc_ctx *desc, const u8 key[32])
{
	poly_init(&desc->h, key);
	desc->s[0] = get_unaligned_le32(key + 16);
	desc->s[1] = get_unaligned_le32(key + 20);
	desc->s[2] = get_unaligned_le32(key + 24);
	desc->s[3] = get_unaligned_le32(key + 28);
}

void poly1305_blocks_arm64(struct poly1305_desc_ctx *desc, const u8 *src, u32 len, bool neon)
{
	poly_unit(&desc->h, src, len, neon);
}

static void poly1305_final_arch(struct poly1305_desc_ctx *desc, u8 *dst)
{
	final_dst = dst;
	poly_emit(&desc->h, dst, desc->s);
	memzero_explicit(desc, sizeof(*desc));
}
#endif

/* The library's AEAD, as WireGuard calls it: no associated data, a 64-bit
 * nonce after a zero word, the tag after the ciphertext. */
static void chacha20poly1305_encrypt(u8 *dst, const u8 *src, size_t len, const u8 *ad,
				     size_t ad_len, u64 nonce, const u8 key[32])
{
	struct poly1305_block_state st;
	u32 s[16], k[8], ps[4];
	u8 block[64], iv[16] = { 0 }, pad[16];
	size_t i, n;

	for (i = 0; i < 8; i++)
		k[i] = get_unaligned_le32(key + 4 * i);
	for (i = 0; i < 8; i++)
		iv[8 + i] = nonce >> (8 * i);
	core_init(s, k, iv);
	core_block(s, block);
	s[12]++;
	poly_init(&st, block);
	for (i = 0; i < 4; i++)
		ps[i] = get_unaligned_le32(block + 16 + 4 * i);
	for (i = 0; i < len; i += 64) {
		core_block(s, block);
		s[12]++;
		for (n = 0; n < 64 && i + n < len; n++)
			dst[i + n] = src[i + n] ^ block[n];
	}
	poly_blocks(&st, dst, round_down(len, 16));
	if (len % 16) {
		memset(pad, 0, sizeof(pad));
		memcpy(pad, dst + round_down(len, 16), len % 16);
		poly_blocks(&st, pad, 16);
	}
	memset(pad, 0, sizeof(pad));
	for (i = 0; i < 8; i++)
		pad[8 + i] = (u64)len >> (8 * i);
	poly_blocks(&st, pad, 16);
	poly_emit(&st, dst + len, ps);
	memzero_explicit(block, sizeof(block));
	memzero_explicit(s, sizeof(s));
	memzero_explicit(&st, sizeof(st));
}

#include "wireguard_fastpath_aead_production.inc"

#ifdef WG_FP_CHACHA_STATE
asmlinkage void chacha_4block_xor_neon(const struct chacha_state *state, u8 *dst, const u8 *src,
				       int nrounds, int bytes)
{
	neon_xor(state->x, dst, src, bytes);
}
#else
asmlinkage void chacha_4block_xor_neon(u32 *state, u8 *dst, const u8 *src, int nrounds, int bytes)
{
	neon_xor(state, dst, src, bytes);
}
#endif

/* Known answers for the library stand-in (RFC 8439's AEAD, computed with an
 * independent implementation): key 0..31, nonce 0x0706050403020100, byte i
 * of the plaintext (7i + 3) mod 256; the tag. */
static const struct {
	unsigned int len;
	const char *tag;
} kat[] = {
	{ 1, "4239ddc64b70ee85a3046570027248b6" },
	{ 64, "0b0240ad515c1b87c59265d73def3bad" },
	{ 129, "e72c42f91cde5214878b9cad7f7bc902" },
	{ 300, "06bbaf6a6f8a0a1ad836d195012d7d7f" },
	{ 1500, "fc9aad130d4efd43e31e4bc2e29e09eb" },
};

static void hex(const u8 *b, unsigned int n, char *out)
{
	while (n--)
		out += sprintf(out, "%02x", *b++);
}

static void check_library(void)
{
	u8 key[32], buf[1500 + 16];
	char tag[33];
	unsigned int i, j;

	for (i = 0; i < 32; i++)
		key[i] = i;
	for (i = 0; i < ARRAY_SIZE(kat); i++) {
		for (j = 0; j < kat[i].len; j++)
			buf[j] = (j * 7 + 3) & 0xff;
		chacha20poly1305_encrypt(buf, buf, kat[i].len, NULL, 0, 0x0706050403020100ull, key);
		hex(buf + kat[i].len, 16, tag);
		if (strcmp(tag, kat[i].tag))
			fail("the library stand-in's tag for %u bytes is %s, not %s", kat[i].len,
			     tag, kat[i].tag);
	}
}

#define MAX_LEN 9000

/* wg_fp_aead() against the library, both ways, and a forged tag refused
 * with the buffer left as it was; whether it opened a NEON section. */
static void round_trip(unsigned int len, bool simd, bool expect_neon)
{
	static u8 a[MAX_LEN + 16], b[MAX_LEN + 16], c[MAX_LEN + 16];
	u8 key[32];
	u64 nonce = get_random_u64();
	unsigned long calls;

	get_random_bytes(key, sizeof(key));
	get_random_bytes(a, len);
	memcpy(b, a, len);
	memcpy(c, a, len);
	chacha20poly1305_encrypt(a, a, len, NULL, 0, nonce, key);
	simd_usable = simd;
	calls = neon_calls;
	if (!wg_fp_aead(b, len, nonce, key, true) || memcmp(a, b, len + 16))
		fail("sealing %u bytes (simd %d) does not give the library's message", len, simd);
	if (!wg_fp_aead(b, len, nonce, key, false) || memcmp(b, c, len))
		fail("opening %u bytes (simd %d) does not give the plaintext back", len, simd);
	a[len + len % 16] ^= 0x80;
	memcpy(b, a, len + 16);
	if (wg_fp_aead(b, len, nonce, key, false) || memcmp(a, b, len + 16))
		fail("a forged tag on %u bytes (simd %d) was not refused untouched", len, simd);
	if ((neon_calls != calls) != expect_neon)
		fail("%u bytes (simd %d) %s NEON", len, simd,
		     neon_calls != calls ? "ran on" : "did not run on");
	simd_usable = true;
}

static void init(bool simd)
{
	simd_usable = simd;
	wg_fastpath_init();
	simd_usable = true;
	if (in_neon)
		fail("the self-test left a NEON section open");
}

/* What the AEAD left on the stack once it returned, read at once, before
 * anything else runs at that depth: the tail block and the tag it computed
 * to compare with a forged one, in its frame, and a keystream block where
 * the block function wrote one, in its frame or a helper's below it. */
static __attribute__((noinline)) unsigned int left_behind(u8 *buf, unsigned int len, u64 nonce,
							  const u8 *key, bool seal)
{
	volatile const u8 *slot;
	unsigned int i, j, q, left = 0;

	msg_lo = buf;
	msg_hi = buf + len + 16;
	stack_block_count = 0;
	stream_count = 0;
	final_dst = NULL;
	recording = true;
	wg_fp_aead(buf, len, nonce, key, seal);
	recording = false;
	/* A buffer no memzero_explicit() cleared after its last block, or a
	 * quarter of a block still as written, is keystream left there: the
	 * first holds however the stack is reused after, the second whatever
	 * clears it. */
	for (i = 0; i < stream_count; i++) {
		if (!streams[i].zeroed)
			left |= 4;
		slot = streams[i].at;
		for (q = 0; q < 64; q += 16) {
			for (j = 0; j < 16 && slot[q + j] == streams[i].ks[q + j]; j++)
				;
			if (j == 16)
				left |= 4;
		}
	}
	if (!seal) {
		if (!final_dst || (final_dst >= msg_lo && final_dst < msg_hi))
			fail("opening did not compute its tag outside the message");
		slot = final_dst;
		for (i = 0; i < 16; i++)
			left |= slot[i] ? 1 : 0;
	}
	/* The first block from outside the message is the tail; the next, the
	 * lengths, which are no secret. */
	if (!stack_block_count)
		fail("no tail block was fed to Poly1305 for %u bytes", len);
	slot = stack_blocks[0];
	for (j = 0; j < 16; j++)
		left |= slot[j] ? 2 : 0;
	return left;
}

static void residue(bool simd)
{
	static u8 a[1419 + 16], b[1419 + 16];
	const unsigned int len = 1419;
	unsigned int left;
	u8 key[32];
	u64 nonce = get_random_u64();

	get_random_bytes(key, sizeof(key));
	get_random_bytes(a, len);
	chacha20poly1305_encrypt(a, a, len, NULL, 0, nonce, key);
	simd_usable = simd;
	/* Opened, the keystream is the last thing it computes. */
	memcpy(b, a, len + 16);
	left = left_behind(b, len, nonce, key, false);
	if (left & 4)
		fail("opening %u bytes (simd %d) left keystream on the stack", len, simd);
	a[len] ^= 0x01;
	memcpy(b, a, len + 16);
	left = left_behind(b, len, nonce, key, false);
	if (left & 1)
		fail("opening a forged message (simd %d) left the tag it computed on the stack", simd);
	if (left & 2)
		fail("opening %u bytes (simd %d) left its tail block on the stack", len, simd);
	if (left & 4)
		fail("opening a forged message (simd %d) left keystream on the stack", simd);
	memcpy(b, a, len);
	left = left_behind(b, len, nonce, key, true);
	if (left & 2)
		fail("sealing %u bytes (simd %d) left its tail block on the stack", len, simd);
	if (left & 4)
		fail("sealing %u bytes (simd %d) left keystream on the stack", len, simd);
	simd_usable = true;
}

int main(int argc, char **argv)
{
	static const unsigned int lens[] = { 1, 16, 100, 128, 129, 300, 1419, 1500, 9000 };
	const char *what = argc > 1 ? argv[1] : "";
	unsigned int i;

	check_library();
	if (!strcmp(what, "match")) {
		init(true);
		if (!wg_fp_aead_ready || warned)
			fail("the self-test refused a fast path that matches the library");
		for (i = 0; i < ARRAY_SIZE(lens); i++) {
			round_trip(lens[i], true, lens[i] > WG_FP_NEON_MIN);
			round_trip(lens[i], false, false);
		}
		printf("both branches match the library\n");
	} else if (!strcmp(what, "generic")) {
		break_generic = true;
		init(true);
		if (wg_fp_aead_ready)
			fail("the self-test passed a generic branch that is wrong past 128 bytes");
		if (!warned)
			fail("the self-test failed without a warning");
		printf("a wrong generic branch is refused\n");
	} else if (!strcmp(what, "neon")) {
		break_neon = true;
		init(true);
		if (wg_fp_aead_ready || !warned)
			fail("the self-test passed a NEON branch that is wrong");
		printf("a wrong NEON branch is refused\n");
	} else if (!strcmp(what, "untested")) {
		/* NEON unusable while the self-test runs: its branch is
		 * never tried, so it is never taken. */
		init(false);
		if (!wg_fp_aead_ready)
			fail("the self-test refused a generic branch that matches");
		for (i = 0; i < ARRAY_SIZE(lens); i++)
			round_trip(lens[i], true, false);
		printf("an untested NEON branch is never taken\n");
	} else if (!strcmp(what, "residue")) {
		init(true);
		if (!wg_fp_aead_ready)
			fail("the self-test refused a fast path that matches the library");
		residue(false);
		residue(true);
		printf("no tag, tail or keystream is left on the stack\n");
	} else {
		fail("usage: %s match|generic|neon|untested|residue", argv[0]);
	}
	return 0;
}
