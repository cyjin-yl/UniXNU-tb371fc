/*
 * Host-side unit test for sosetta_page_patch_cache.c linked against the real
 * compiled cyjin-yl/sosetta libsosetta_rt.a static library.
 *
 * Tests:
 *   1. Valid bundle attaches, verifies HMAC, and patches target page word.
 *   2. Wrong CDHash fails closed (SOSETTA_PP_ERR_CDHASH_MISMATCH).
 *   3. Wrong slice offset fails closed (SOSETTA_PP_ERR_CDHASH_MISMATCH).
 *   4. Tampered HMAC fails closed (SOSETTA_PP_ERR_HMAC_INVALID).
 *   5. Missing HMAC key fails closed (SOSETTA_PP_ERR_HMAC_INVALID).
 *   6. Stale original word fails closed (SOSETTA_PP_ERR_ORIG_WORD_MISMATCH).
 */
#include "sosetta_page_patch_cache.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_compress(uint32_t s[8], const uint8_t block[64]) {
	static const uint32_t K[64] = {
		0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
		0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
		0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
		0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
		0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
		0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
		0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
		0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
	};
	uint32_t w[64], a, b, c, d, e, f, g, h;
	for (int i = 0; i < 16; i++) {
		w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
		       ((uint32_t)block[4 * i + 2] << 8) | (uint32_t)block[4 * i + 3];
	}
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = s[0]; b = s[1]; c = s[2]; d = s[3];
	e = s[4]; f = s[5]; g = s[6]; h = s[7];
	for (int i = 0; i < 64; i++) {
		uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + K[i] + w[i];
		uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
	}
	s[0] += a; s[1] += b; s[2] += c; s[3] += d;
	s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

static void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
	uint32_t s[8] = {
		0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
		0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
	};
	size_t off = 0;
	while (len - off >= 64) { sha256_compress(s, data + off); off += 64; }
	uint8_t tail[128];
	memset(tail, 0, sizeof(tail));
	size_t rem = len - off;
	memcpy(tail, data + off, rem);
	tail[rem] = 0x80u;
	size_t blocks = (rem + 9 <= 64) ? 1u : 2u;
	uint64_t bits = (uint64_t)len * 8u;
	size_t bit_off = blocks * 64u - 8u;
	for (int i = 0; i < 8; i++) { tail[bit_off + i] = (uint8_t)(bits >> (56 - 8 * i)); }
	sha256_compress(s, tail);
	if (blocks == 2u) { sha256_compress(s, tail + 64); }
	for (int i = 0; i < 8; i++) {
		out[4 * i] = (uint8_t)(s[i] >> 24);
		out[4 * i + 1] = (uint8_t)(s[i] >> 16);
		out[4 * i + 2] = (uint8_t)(s[i] >> 8);
		out[4 * i + 3] = (uint8_t)s[i];
	}
}

static void hmac_sosp(
    const uint8_t *key, size_t key_len,
    const uint8_t *hdr, size_t hdr_len,
    const uint8_t *ent, size_t ent_len,
    uint8_t out[32])
{
	uint8_t kblk[64], inner_in[256], inner_hash[32], outer_in[96];
	memset(kblk, 0, sizeof(kblk));
	if (key_len > 64) { sha256(key, key_len, kblk); } else { memcpy(kblk, key, key_len); }
	for (size_t i = 0; i < 64; i++) {
		inner_in[i] = kblk[i] ^ 0x36u;
		outer_in[i] = kblk[i] ^ 0x5cu;
	}
	memcpy(inner_in + 64, hdr, hdr_len);
	memcpy(inner_in + 64 + hdr_len, ent, ent_len);
	sha256(inner_in, 64 + hdr_len + ent_len, inner_hash);
	memcpy(outer_in + 64, inner_hash, 32);
	sha256(outer_in, 96, out);
}

static void put_le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put_le64(uint8_t *p, uint64_t v) {
	put_le32(p, (uint32_t)v); put_le32(p + 4, (uint32_t)(v >> 32));
}

int main(void) {
	const uint8_t key[] = "unixnu-kernel-hmac-slot-key";
	const size_t key_len = sizeof(key) - 1;
	uint8_t cdhash[20], wrong_cdhash[20];
	for (size_t i = 0; i < 20; i++) {
		cdhash[i] = (uint8_t)(0x21u + i);
		wrong_cdhash[i] = (uint8_t)(0xdau - i);
	}

	uint8_t bundle[SOSETTA_PAGE_PATCH_HEADER_SIZE + SOSETTA_PAGE_PATCH_ENTRY_SIZE];
	memset(bundle, 0, sizeof(bundle));
	bundle[0] = 'S'; bundle[1] = 'O'; bundle[2] = 'S'; bundle[3] = 'P';
	put_le32(bundle + 4, 1u);
	put_le32(bundle + 8, 16384u);
	put_le64(bundle + 12, 32768ull);
	put_le32(bundle + 20, 0x585u);
	put_le32(bundle + 24, 1u);
	memcpy(bundle + 28, cdhash, 20);
	put_le64(bundle + 48, 0x4000ull);
	put_le32(bundle + 56, 1u);
	put_le64(bundle + 60, 0ull);
	put_le32(bundle + 100, 0u);
	put_le32(bundle + 104, 0x40u);
	put_le32(bundle + 108, 0xd503201fu);
	put_le32(bundle + 112, 0xd503237fu);
	hmac_sosp(key, key_len, bundle, 68, bundle + 100, 16, bundle + 68);

	struct sosetta_page_patch_cache_entry entries[1] = {
		{
			.slice_offset = 0x4000ull,
			.target_cpu_id = 0x585u,
			.translator_abi_rev = 1u,
			.bundle = bundle,
			.bundle_len = sizeof(bundle),
		}
	};
	memcpy(entries[0].original_cdhash, cdhash, 20);

	struct sosetta_page_patch_cache_ctx ctx;
	if (sosetta_page_patch_cache_init(&ctx, key, key_len, entries, 1) != SOSETTA_PP_OK) {
		fprintf(stderr, "FAIL: cache_init failed\n");
		return 1;
	}

	uint8_t page[16384];
	memset(page, 0, sizeof(page));
	put_le32(page + 0x40, 0xd503201fu);
	size_t patched = 0;

	/* 1. Valid bundle attaches & patches page */
	int32_t rc = sosetta_page_patch_cache_apply_page(
	    &ctx, cdhash, 0x4000ull, 0x585u, 1u, 0u, page, sizeof(page), &patched);
	uint32_t got = (uint32_t)page[0x40] | ((uint32_t)page[0x41] << 8) |
	               ((uint32_t)page[0x42] << 16) | ((uint32_t)page[0x43] << 24);
	if (rc != SOSETTA_PP_OK || patched != 1u || got != 0xd503237fu) {
		fprintf(stderr, "FAIL: valid apply returned %d patched=%zu got=0x%08x\n", rc, patched, got);
		return 1;
	}

	/* 2. Wrong CDHash fails closed */
	rc = sosetta_page_patch_cache_apply_page(
	    &ctx, wrong_cdhash, 0x4000ull, 0x585u, 1u, 0u, page, sizeof(page), &patched);
	if (rc != SOSETTA_PP_ERR_CDHASH_MISMATCH) {
		fprintf(stderr, "FAIL: wrong CDHash returned %d\n", rc);
		return 1;
	}

	/* 3. Wrong slice offset fails closed */
	rc = sosetta_page_patch_cache_apply_page(
	    &ctx, cdhash, 0ull, 0x585u, 1u, 0u, page, sizeof(page), &patched);
	if (rc != SOSETTA_PP_ERR_CDHASH_MISMATCH) {
		fprintf(stderr, "FAIL: wrong slice returned %d\n", rc);
		return 1;
	}

	/* 4. Stale original word fails closed */
	rc = sosetta_page_patch_cache_apply_page(
	    &ctx, cdhash, 0x4000ull, 0x585u, 1u, 0u, page, sizeof(page), &patched);
	if (rc != SOSETTA_PP_ERR_ORIG_WORD_MISMATCH) {
		fprintf(stderr, "FAIL: stale word returned %d\n", rc);
		return 1;
	}

	/* 5. Tampered HMAC fails closed */
	uint8_t tampered[sizeof(bundle)];
	memcpy(tampered, bundle, sizeof(bundle));
	tampered[75] ^= 0x5au;
	entries[0].bundle = tampered;
	put_le32(page + 0x40, 0xd503201fu);
	rc = sosetta_page_patch_cache_apply_page(
	    &ctx, cdhash, 0x4000ull, 0x585u, 1u, 0u, page, sizeof(page), &patched);
	if (rc != SOSETTA_PP_ERR_HMAC_INVALID) {
		fprintf(stderr, "FAIL: tampered HMAC returned %d\n", rc);
		return 1;
	}

	/* 6. Missing key fails closed */
	struct sosetta_page_patch_cache_ctx keyless;
	entries[0].bundle = bundle;
	if (sosetta_page_patch_cache_init(&keyless, NULL, 0, entries, 1) != SOSETTA_PP_ERR_HMAC_INVALID) {
		fprintf(stderr, "FAIL: keyless init did not return SOSETTA_PP_ERR_HMAC_INVALID\n");
		return 1;
	}
	rc = sosetta_page_patch_cache_apply_page(
	    &keyless, cdhash, 0x4000ull, 0x585u, 1u, 0u, page, sizeof(page), &patched);
	if (rc != SOSETTA_PP_ERR_HMAC_INVALID) {
		fprintf(stderr, "FAIL: missing key apply returned %d\n", rc);
		return 1;
	}

	printf("PASS: cache glue round-trip & fail-closed checks (valid, wrong CDHash, wrong slice, stale word, tampered HMAC, missing key)\n");
	return 0;
}
