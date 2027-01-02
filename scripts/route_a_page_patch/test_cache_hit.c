/* Paired with tests/test_route_a_sosetta_page_patch.py. Only authored data. */
#define _DEFAULT_SOURCE
#include "sosetta_page_patch_cache.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define PAGE_SIZE (1u << TEST_SHIFT)
#define LIMIT (3 * PAGE_SIZE)
#define SLICE 0x8000u
#define CPU SOSETTA_PAGE_PATCH_TARGET_CPU
#define ABI SOSETTA_PAGE_PATCH_TRANSLATOR_ABI

static uint8_t original[LIMIT + 512], translated[LIMIT + 512];
static uint8_t bundle[512], key[64];
static struct sosetta_page_patch_cache_ctx ctx;
static struct sosetta_page_patch_cache_entry entry = {
	.slice_offset = SLICE, .target_cpu_id = CPU, .translator_abi_rev = ABI,
	.bundle = bundle,
};

static size_t read_vector(const char *name, uint8_t *bytes, size_t capacity)
{
	FILE *file = fopen(name, "rb");
	assert(file != NULL);
	size_t len = fread(bytes, 1, capacity, file);
	assert(len > 0 && fgetc(file) == EOF && !ferror(file));
	assert(fclose(file) == 0);
	return len;
}

static void expect_hit(uint64_t slice, uint64_t limit, uint64_t offset,
    const uint8_t *source, size_t length, int32_t expected)
{
	const uint8_t *result = original;
	assert(sosetta_page_patch_cache_validate_hit(entry.original_cdhash, slice, limit,
	    offset, source, length, &result) == expected);
	if (expected == SOSETTA_PP_OK) {
		assert(result == translated + (offset - slice));
	} else {
		assert(result == NULL);
	}
}

static void check_registration(void)
{
	static const struct sosetta_page_patch_range ranges[] = {
		{PAGE_SIZE + 0x400, PAGE_SIZE + 0x40c},
		{PAGE_SIZE + 0x520, PAGE_SIZE + 0x538},
	};
	static struct sosetta_page_patch_text text = {
		.pages_offset = PAGE_SIZE, .pages = translated + PAGE_SIZE,
		.pages_len = 2 * PAGE_SIZE, .ranges = ranges, .range_count = 2,
	};
	entry.text = &text;
	size_t key_len = read_vector("key", key, sizeof(key));
	assert(read_vector("cdhash", entry.original_cdhash, sizeof(entry.original_cdhash)) == 20);
	assert(sosetta_page_patch_cache_init(&ctx, key, key_len, &entry, 1) == SOSETTA_PP_OK);
	const char *bad[] = {"cpu", "abi", "slice", "gap", "header", "duplicate", "outside"};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		entry.bundle_len = read_vector(bad[i], bundle, sizeof(bundle));
		assert(sosetta_page_patch_cache_register(&ctx) < 0);
	}
	entry.bundle_len = read_vector("valid", bundle, sizeof(bundle));
	static struct sosetta_page_patch_cache_entry table[2];
	static struct sosetta_page_patch_cache_ctx sorted;
	static uint8_t other_slice[sizeof(bundle)];
	static const struct sosetta_page_patch_text with_header = {
		.pages_offset = 0, .pages = translated, .pages_len = LIMIT,
		.ranges = ranges, .range_count = 2,
	};
	struct sosetta_page_patch_cache_entry thin = entry;
	thin.slice_offset = 0;
	thin.bundle = other_slice;
	thin.text = &with_header;
	thin.bundle_len = read_vector("slice", other_slice, sizeof(other_slice));
	assert(sosetta_page_patch_cache_init(&sorted, key, key_len, table, 2) == SOSETTA_PP_OK);
	table[0] = table[1] = entry;
	assert(sosetta_page_patch_cache_register(&sorted) == SOSETTA_PP_ERR_BAD_ENTRY);
	table[1] = thin;
	assert(sosetta_page_patch_cache_register(&sorted) == SOSETTA_PP_ERR_BAD_ENTRY);
	text.pages_len--;
	assert(sosetta_page_patch_cache_register(&ctx) == SOSETTA_PP_ERR_BAD_ENTRY);
	text.pages_len++;
	entry.bundle_len--;
	assert(sosetta_page_patch_cache_register(&ctx) == SOSETTA_PP_ERR_TRUNCATED);
	entry.bundle_len++;
	bundle[68] ^= 1;
	assert(sosetta_page_patch_cache_register(&ctx) == SOSETTA_PP_ERR_HMAC_INVALID);
	bundle[68] ^= 1;
	expect_hit(SLICE, LIMIT, SLICE + PAGE_SIZE, original + PAGE_SIZE, PAGE_SIZE, SOSETTA_PP_DISABLED);
	table[0] = thin;
	table[1] = entry;
	assert(sosetta_page_patch_cache_register(&sorted) == SOSETTA_PP_OK);
	assert(sosetta_page_patch_cache_register(&ctx) == SOSETTA_PP_ERR_ALREADY_REGISTERED);
}

static void check_replay(void)
{
	uint8_t page[PAGE_SIZE], before[PAGE_SIZE];
	memcpy(page, original + PAGE_SIZE, sizeof(page));
	page[0x537] ^= 1; /* last byte of the eighth edit */
	memcpy(before, page, sizeof(page));
	size_t count = 100;
	assert(sosetta_page_patch_cache_apply_page(&ctx, entry.original_cdhash, SLICE, CPU, ABI,
	    1, page, PAGE_SIZE, &count) == SOSETTA_PP_ERR_ORIG_WORD_MISMATCH);
	assert(count == 0 && memcmp(page, before, PAGE_SIZE) == 0);
	page[0x537] ^= 1;
	assert(sosetta_page_patch_cache_apply_page(&ctx, entry.original_cdhash, SLICE, CPU, ABI,
	    1, page, PAGE_SIZE, &count) == SOSETTA_PP_OK);
	assert(count == 8 && memcmp(page, translated + PAGE_SIZE, PAGE_SIZE) == 0);
	assert(sosetta_page_patch_cache_apply_page(&ctx, entry.original_cdhash, SLICE, CPU, ABI,
	    3, page, PAGE_SIZE, &count) == SOSETTA_PP_ERR_BAD_ENTRY);
	assert(count == 0);
}

static void check_hits(void)
{
	const uint64_t pos = SLICE + PAGE_SIZE;
	const uint8_t *source = original + PAGE_SIZE;
	expect_hit(SLICE, LIMIT, pos, source, PAGE_SIZE, SOSETTA_PP_OK);
	expect_hit(SLICE, LIMIT, pos, source, PAGE_SIZE, SOSETTA_PP_OK);
	expect_hit(SLICE, LIMIT, pos + PAGE_SIZE, source + PAGE_SIZE, PAGE_SIZE, SOSETTA_PP_OK);
	expect_hit(0, LIMIT, PAGE_SIZE, source, PAGE_SIZE, SOSETTA_PP_OK);
	/* The standalone translator changes the file header's CPU subtype. */
	expect_hit(0, LIMIT, 0, original, PAGE_SIZE, SOSETTA_PP_ERR_PAGE_MISMATCH);
	expect_hit(2 * SLICE, LIMIT, pos, source, PAGE_SIZE, SOSETTA_PP_ERR_CDHASH_MISMATCH);
	expect_hit(SLICE, LIMIT - 1, pos, source, PAGE_SIZE, SOSETTA_PP_ERR_SLICE_MISMATCH);
	expect_hit(SLICE, LIMIT, SLICE - 1, source, PAGE_SIZE, SOSETTA_PP_ERR_SLICE_MISMATCH);
	expect_hit(SLICE, LIMIT, pos + 1, source, PAGE_SIZE, SOSETTA_PP_ERR_BAD_ENTRY);
	expect_hit(SLICE, LIMIT, SLICE, original, PAGE_SIZE, SOSETTA_PP_ERR_BAD_ENTRY);
	expect_hit(SLICE, LIMIT, SLICE + LIMIT, source, PAGE_SIZE, SOSETTA_PP_ERR_BAD_ENTRY);
	expect_hit(SLICE, LIMIT, UINT64_MAX, source, PAGE_SIZE, SOSETTA_PP_ERR_BAD_ENTRY);
	expect_hit(SLICE, LIMIT, pos, source, PAGE_SIZE - 1, SOSETTA_PP_ERR_BAD_PAGE_SIZE);
	expect_hit(SLICE, LIMIT, pos, NULL, PAGE_SIZE, SOSETTA_PP_ERR_BAD_PAGE_SIZE);
	/* Simulate a damaged reference page, including boundaries and an edit-free page. */
	const size_t bytes[] = {0, 0x3ff, 0x400, 0x407, 0x500, 0x51f, 0x520, 0x537, 0x538,
	    PAGE_SIZE - 1, 2 * PAGE_SIZE - 1};
	for (size_t i = 0; i < sizeof(bytes) / sizeof(bytes[0]); i++) {
		size_t base = bytes[i] / PAGE_SIZE * PAGE_SIZE;
		translated[PAGE_SIZE + bytes[i]] ^= 1;
		expect_hit(SLICE, LIMIT, pos + base, source + base, PAGE_SIZE, SOSETTA_PP_ERR_PAGE_MISMATCH);
		translated[PAGE_SIZE + bytes[i]] ^= 1;
	}
}

#if TEST_XNU
#include "test_vnode.h"
#endif

int main(void)
{
	size_t length = read_vector("sample.macho", original, sizeof(original));
	assert(length > LIMIT + 20);
	assert(read_vector("sample.out", translated, sizeof(translated)) == length);
	check_registration();
	check_replay();
	check_hits();
#if TEST_XNU
	check_vnode(length);
#endif
	uint8_t before[sizeof(original)];
	assert(read_vector("sample.macho", before, sizeof(before)) == length);
	assert(memcmp(original, before, length) == 0);
	printf("PASS: %u-byte SOSP pages, 8 edits, repeated hits, unchanged source\n", PAGE_SIZE);
	return 0;
}
