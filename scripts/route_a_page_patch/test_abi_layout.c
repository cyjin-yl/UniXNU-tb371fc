/*
 * Host-side C11 layout verification test for sosetta_page_patch.h.
 * Confirms byte-for-byte wire compatibility with crates/sosetta-core/src/page_patch.rs.
 */
#include "sosetta_page_patch.h"

#include <stdio.h>
#include <string.h>

static void write_le32(uint8_t *dst, uint32_t v)
{
	dst[0] = (uint8_t)(v & 0xffu);
	dst[1] = (uint8_t)((v >> 8) & 0xffu);
	dst[2] = (uint8_t)((v >> 16) & 0xffu);
	dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_le64(uint8_t *dst, uint64_t v)
{
	write_le32(dst, (uint32_t)(v & 0xffffffffu));
	write_le32(dst + 4, (uint32_t)(v >> 32));
}

int main(void)
{
	uint8_t buf[SOSETTA_PAGE_PATCH_HEADER_SIZE + SOSETTA_PAGE_PATCH_ENTRY_SIZE];
	struct sosetta_page_patch_header hdr;
	struct sosetta_page_patch_entry ent;

	memset(buf, 0, sizeof(buf));
	buf[0] = SOSETTA_PAGE_PATCH_MAGIC_0;
	buf[1] = SOSETTA_PAGE_PATCH_MAGIC_1;
	buf[2] = SOSETTA_PAGE_PATCH_MAGIC_2;
	buf[3] = SOSETTA_PAGE_PATCH_MAGIC_3;
	write_le32(buf + 4, SOSETTA_PAGE_PATCH_VERSION);
	write_le32(buf + 8, 16384u);
	write_le64(buf + 12, 0x10000ull);
	write_le32(buf + 20, 0x585u);
	write_le32(buf + 24, 1u);
	for (size_t i = 0; i < SOSETTA_PAGE_PATCH_CDHASH_LEN; i++) {
		buf[28 + i] = (uint8_t)(0xa0u + i);
	}
	write_le64(buf + 48, 0x4000ull);
	write_le32(buf + 56, 1u);
	write_le64(buf + 60, 0ull);
	for (size_t i = 0; i < SOSETTA_PAGE_PATCH_HMAC_LEN; i++) {
		buf[68 + i] = (uint8_t)(0x10u + i);
	}

	write_le32(buf + 100, 3u);
	write_le32(buf + 104, 0x14u);
	write_le32(buf + 108, 0xd503201fu);
	write_le32(buf + 112, 0xd503237fu);

	memcpy(&hdr, buf, sizeof(hdr));
	memcpy(&ent, buf + SOSETTA_PAGE_PATCH_HEADER_SIZE, sizeof(ent));

	if (sizeof(hdr) != 100u || sizeof(ent) != 16u) {
		fprintf(stderr, "FAIL: unexpected struct sizes\n");
		return 1;
	}
	if (hdr.version != 1u || hdr.page_size != 16384u ||
	    hdr.code_limit != 0x10000ull || hdr.target_cpu_id != 0x585u ||
	    hdr.translator_abi_rev != 1u || hdr.original_cdhash[0] != 0xa0u ||
	    hdr.original_cdhash[19] != 0xb3u || hdr.slice_offset != 0x4000ull ||
	    hdr.edit_count != 1u || hdr.reserved != 0ull ||
	    hdr.hmac_sha256[0] != 0x10u || hdr.hmac_sha256[31] != 0x2fu) {
		fprintf(stderr, "FAIL: header field mismatch\n");
		return 1;
	}
	if (ent.page_index != 3u || ent.offset != 0x14u ||
	    ent.original_word != 0xd503201fu || ent.new_word != 0xd503237fu) {
		fprintf(stderr, "FAIL: entry field mismatch\n");
		return 1;
	}

	printf("PASS: SOSP v1 header=%zu bytes, entry=%zu bytes, all offsets match\n",
	    sizeof(hdr), sizeof(ent));
	return 0;
}
