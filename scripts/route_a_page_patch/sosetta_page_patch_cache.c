/* Freestanding SOSP v1 replay and read-only, signed-vnode cache checks. */
#include "sosetta_page_patch_cache.h"

#if !defined(KERNEL) || CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error SOSP v1 requires a little-endian consumer
#endif

/* A single immutable publication. Never take a lock or allocate on a fault. */
static const struct sosetta_page_patch_cache_ctx *registered_cache;

static int valid_span(const void *ptr, size_t len)
{
	/* Rust slice::from_raw_parts requires an addressable span <= isize::MAX. */
	return ptr != NULL && len <= PTRDIFF_MAX && (uintptr_t)ptr <= UINTPTR_MAX - len;
}

static int valid_table(const struct sosetta_page_patch_cache_ctx *ctx)
{
	return ctx != NULL && ctx->entry_count <= PTRDIFF_MAX / sizeof(*ctx->entries) &&
	    valid_span(ctx->entries, ctx->entry_count * sizeof(*ctx->entries));
}

static int valid_key(const uint8_t *key, size_t len)
{
	return len != 0 && valid_span(key, len);
}

static int valid_bundle(const struct sosetta_page_patch_cache_entry *entry)
{
	return entry->bundle_len >= SOSETTA_PAGE_PATCH_HEADER_SIZE &&
	    valid_span(entry->bundle, entry->bundle_len);
}

static int ct_eq_cdhash(
	const uint8_t a[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	const uint8_t b[SOSETTA_PAGE_PATCH_CDHASH_LEN])
{
	uint8_t diff = 0;
	for (size_t i = 0; i < SOSETTA_PAGE_PATCH_CDHASH_LEN; i++) {
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return diff == 0;
}

int32_t sosetta_page_patch_cache_init(
	struct sosetta_page_patch_cache_ctx *ctx,
	const uint8_t *hmac_key,
	size_t hmac_key_len,
	const struct sosetta_page_patch_cache_entry *entries,
	size_t entry_count)
{
	if (ctx == NULL) {
		return SOSETTA_PP_ERR_BAD_ENTRY;
	}
	*ctx = (struct sosetta_page_patch_cache_ctx){0};
	if (!valid_key(hmac_key, hmac_key_len)) {
		return SOSETTA_PP_ERR_HMAC_INVALID;
	}
	const struct sosetta_page_patch_cache_ctx candidate = {
		.hmac_key = hmac_key, .hmac_key_len = hmac_key_len,
		.entries = entries, .entry_count = entry_count,
	};
	if (entry_count != 0 && !valid_table(&candidate)) {
		return SOSETTA_PP_ERR_BAD_ENTRY;
	}
	*ctx = candidate;
	return SOSETTA_PP_OK;
}

const struct sosetta_page_patch_cache_entry *sosetta_page_patch_cache_lookup(
	const struct sosetta_page_patch_cache_ctx *ctx,
	const uint8_t cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	uint64_t slice_offset,
	uint32_t target_cpu_id,
	uint32_t translator_abi_rev)
{
	if (!valid_table(ctx) || cdhash == NULL) {
		return NULL;
	}
	const struct sosetta_page_patch_cache_entry *match = NULL;
	for (size_t i = 0; i < ctx->entry_count; i++) {
		const struct sosetta_page_patch_cache_entry *e = &ctx->entries[i];
		if (e->slice_offset == slice_offset && e->target_cpu_id == target_cpu_id &&
		    e->translator_abi_rev == translator_abi_rev && ct_eq_cdhash(e->original_cdhash, cdhash)) {
			if (match != NULL || !valid_bundle(e)) {
				return NULL;
			}
			match = e;
		}
	}
	return match;
}

/* Only the new, published table requires sorted public identities. Legacy
 * callers can continue to replay from unsorted descriptor arrays. */
static int compare_identity(const struct sosetta_page_patch_cache_entry *entry,
    const uint8_t *cdhash, uint64_t slice_offset)
{
	int order = __builtin_memcmp(entry->original_cdhash, cdhash, SOSETTA_PAGE_PATCH_CDHASH_LEN);
	if (order != 0) {
		return order;
	}
	return (entry->slice_offset > slice_offset) - (entry->slice_offset < slice_offset);
}

static const struct sosetta_page_patch_cache_entry *find_registered_entry(
    const struct sosetta_page_patch_cache_ctx *ctx, const uint8_t *cdhash, uint64_t slice_offset)
{
	size_t first = 0, end = ctx->entry_count;
	while (first < end) {
		size_t mid = first + (end - first) / 2;
		const struct sosetta_page_patch_cache_entry *entry = &ctx->entries[mid];
		int order = compare_identity(entry, cdhash, slice_offset);
		if (order == 0) {
			return entry;
		}
		if (order < 0) {
			first = mid + 1;
		} else {
			end = mid;
		}
	}
	return NULL;
}

static int32_t verify_entry(const struct sosetta_page_patch_cache_ctx *ctx,
    const struct sosetta_page_patch_cache_entry *entry, struct sosetta_page_patch_header *header)
{
	return sosetta_page_patch_verify_bundle_rs(entry->bundle, entry->bundle_len,
	           ctx->hmac_key, ctx->hmac_key_len, entry->original_cdhash, entry->target_cpu_id,
	           entry->translator_abi_rev, entry->slice_offset, header);
}

/* Only read entries after the Rust verifier checked the length, coordinates,
 * order, code limit, bindings and MAC. The wire buffer may be unaligned. */
static struct sosetta_page_patch_entry read_edit(const uint8_t *bundle, size_t index)
{
	struct sosetta_page_patch_entry edit;
	__builtin_memcpy(&edit, bundle + SOSETTA_PAGE_PATCH_HEADER_SIZE + index * sizeof(edit), sizeof(edit));
	return edit;
}

static int32_t check_page(const uint8_t *bundle, const struct sosetta_page_patch_header *header,
    uint32_t page_index, const uint8_t *original, size_t page_len, const uint8_t *translated)
{
	if (page_len != header->page_size || !valid_span(original, page_len)) {
		return SOSETTA_PP_ERR_BAD_PAGE_SIZE;
	}
	if ((uint64_t)page_index * header->page_size >= header->code_limit) {
		return SOSETTA_PP_ERR_BAD_ENTRY;
	}

	size_t first = 0, end = header->edit_count;
	while (first < end) {
		size_t mid = first + (end - first) / 2;
		if (read_edit(bundle, mid).page_index < page_index) {
			first = mid + 1;
		} else {
			end = mid;
		}
	}

	size_t cursor = 0;
	for (size_t i = first; i < header->edit_count; i++) {
		struct sosetta_page_patch_entry edit = read_edit(bundle, i);
		if (edit.page_index != page_index) {
			break;
		}
		uint32_t word;
		__builtin_memcpy(&word, original + edit.offset, sizeof(word));
		if (word != edit.original_word) {
			return SOSETTA_PP_ERR_ORIG_WORD_MISMATCH;
		}
		if (translated != NULL) {
			__builtin_memcpy(&word, translated + edit.offset, sizeof(word));
			if (word != edit.new_word || __builtin_memcmp(original + cursor,
			    translated + cursor, edit.offset - cursor) != 0) {
				return SOSETTA_PP_ERR_PAGE_MISMATCH;
			}
		}
		cursor = edit.offset + sizeof(word);
	}
	if (translated != NULL && __builtin_memcmp(original + cursor, translated + cursor, page_len - cursor) != 0) {
		return SOSETTA_PP_ERR_PAGE_MISMATCH;
	}
	return SOSETTA_PP_OK;
}

int32_t sosetta_page_patch_cache_apply_page(
	const struct sosetta_page_patch_cache_ctx *ctx,
	const uint8_t cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	uint64_t slice_offset,
	uint32_t target_cpu_id,
	uint32_t translator_abi_rev,
	uint32_t page_index,
	uint8_t *page_buf,
	size_t page_len,
	size_t *out_patched_count)
{
	if (out_patched_count != NULL) {
		*out_patched_count = 0;
	}
	if (ctx == NULL || !valid_key(ctx->hmac_key, ctx->hmac_key_len)) {
		return SOSETTA_PP_ERR_HMAC_INVALID;
	}
	const struct sosetta_page_patch_cache_entry *entry = sosetta_page_patch_cache_lookup(
	    ctx, cdhash, slice_offset, target_cpu_id, translator_abi_rev);
	if (entry == NULL) {
		return SOSETTA_PP_ERR_CDHASH_MISMATCH;
	}
	struct sosetta_page_patch_header header;
	int32_t rc = verify_entry(ctx, entry, &header);
	if (rc != SOSETTA_PP_OK) {
		return rc;
	}
	/* The pinned applier checks and writes one word at a time. A stale late
	 * word must be found before the first store to this private copy. */
	rc = check_page(entry->bundle, &header, page_index, page_buf, page_len, NULL);
	if (rc != SOSETTA_PP_OK) {
		return rc;
	}
	return sosetta_page_patch_apply_page_rs(entry->bundle, entry->bundle_len,
	           ctx->hmac_key, ctx->hmac_key_len, cdhash, target_cpu_id, translator_abi_rev,
	           slice_offset, page_index, page_buf, page_len, out_patched_count);
}

static int valid_text(const struct sosetta_page_patch_cache_entry *entry,
    const struct sosetta_page_patch_header *header)
{
	const struct sosetta_page_patch_text *text = entry->text;
	uint64_t mask = header->page_size - 1;
	if (text == NULL || text->pages_len == 0 || !valid_span(text->pages, text->pages_len) ||
	    ((entry->slice_offset | text->pages_offset | text->pages_len) & mask) != 0 ||
	    header->code_limit > UINT64_MAX - entry->slice_offset ||
	    text->pages_offset > header->code_limit || text->pages_len > header->code_limit - text->pages_offset ||
	    text->range_count == 0 || text->range_count > PTRDIFF_MAX / sizeof(*text->ranges) ||
	    !valid_span(text->ranges, text->range_count * sizeof(*text->ranges))) {
		return 0;
	}
	uint64_t previous_end = text->pages_offset;
	for (size_t i = 0; i < text->range_count; i++) {
		const struct sosetta_page_patch_range *range = &text->ranges[i];
		if (range->start < previous_end || range->start >= range->end ||
		    range->end > text->pages_offset + text->pages_len || ((range->start | range->end) & 3) != 0) {
			return 0;
		}
		previous_end = range->end;
	}

	/* Both lists are sorted. No edit may touch a data gap or the header. */
	size_t range_index = 0;
	for (size_t i = 0; i < header->edit_count; i++) {
		struct sosetta_page_patch_entry edit = read_edit(entry->bundle, i);
		uint64_t offset = (uint64_t)edit.page_index * header->page_size + edit.offset;
		while (range_index < text->range_count && offset >= text->ranges[range_index].end) {
			range_index++;
		}
		if (range_index == text->range_count || offset < text->ranges[range_index].start) {
			return 0;
		}
	}
	return 1;
}

int32_t sosetta_page_patch_cache_register(const struct sosetta_page_patch_cache_ctx *ctx)
{
	if (!valid_table(ctx) || ctx->entry_count == 0) {
		return SOSETTA_PP_ERR_BAD_ENTRY;
	}
	if (!valid_key(ctx->hmac_key, ctx->hmac_key_len)) {
		return SOSETTA_PP_ERR_HMAC_INVALID;
	}
	for (size_t i = 0; i < ctx->entry_count; i++) {
		const struct sosetta_page_patch_cache_entry *entry = &ctx->entries[i];
		if (!valid_bundle(entry) || entry->target_cpu_id != SOSETTA_PAGE_PATCH_TARGET_CPU ||
		    entry->translator_abi_rev != SOSETTA_PAGE_PATCH_TRANSLATOR_ABI ||
		    (i > 0 && compare_identity(&ctx->entries[i - 1], entry->original_cdhash, entry->slice_offset) >= 0)) {
			return SOSETTA_PP_ERR_BAD_ENTRY;
		}
		struct sosetta_page_patch_header header;
		int32_t rc = verify_entry(ctx, entry, &header);
		if (rc != SOSETTA_PP_OK) {
			return rc;
		}
		if (header.page_size != 4096 && header.page_size != 16384) {
			return SOSETTA_PP_ERR_BAD_PAGE_SIZE;
		}
		if (!valid_text(entry, &header)) {
			return SOSETTA_PP_ERR_BAD_ENTRY;
		}
	}
	const struct sosetta_page_patch_cache_ctx *empty = NULL;
	if (!__atomic_compare_exchange_n(&registered_cache, &empty, ctx, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
		return SOSETTA_PP_ERR_ALREADY_REGISTERED;
	}
	return SOSETTA_PP_OK;
}

int32_t sosetta_page_patch_cache_validate_hit(
	const uint8_t cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	uint64_t slice_offset,
	uint64_t code_limit,
	uint64_t file_offset,
	const uint8_t *original,
	size_t page_len,
	const uint8_t **out_page)
{
	if (out_page == NULL) {
		return SOSETTA_PP_ERR_BAD_ENTRY;
	}
	*out_page = NULL;
	const struct sosetta_page_patch_cache_ctx *ctx = __atomic_load_n(&registered_cache, __ATOMIC_ACQUIRE);
	if (ctx == NULL) {
		return SOSETTA_PP_DISABLED;
	}
	if (cdhash == NULL) {
		return SOSETTA_PP_ERR_CDHASH_MISMATCH;
	}
	const struct sosetta_page_patch_cache_entry *entry = find_registered_entry(ctx, cdhash, slice_offset);
	if (entry == NULL) {
		return SOSETTA_PP_ERR_CDHASH_MISMATCH;
	}
	struct sosetta_page_patch_header header;
	__builtin_memcpy(&header, entry->bundle, sizeof(header));
	if (page_len != header.page_size) {
		return SOSETTA_PP_ERR_BAD_PAGE_SIZE;
	}
	if (header.code_limit != code_limit || file_offset < slice_offset) {
		return SOSETTA_PP_ERR_SLICE_MISMATCH;
	}
	uint64_t offset = file_offset - slice_offset;
	const struct sosetta_page_patch_text *text = entry->text;
	if (offset % page_len != 0 || offset / page_len > UINT32_MAX ||
	    offset < text->pages_offset || offset - text->pages_offset >= text->pages_len) {
		return SOSETTA_PP_ERR_BAD_ENTRY;
	}
	const uint8_t *candidate = text->pages + (offset - text->pages_offset);
	int32_t rc = check_page(entry->bundle, &header, (uint32_t)(offset / page_len), original, page_len, candidate);
	if (rc == SOSETTA_PP_OK) {
		*out_page = candidate;
	}
	return rc;
}
#endif /* !KERNEL || CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH */
