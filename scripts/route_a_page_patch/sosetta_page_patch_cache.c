/*
 * Minimal freestanding-safe, zero-allocation cache-lookup and fail-closed
 * attach glue for SOSP v1 page-patch bundles.
 *
 * No heap allocation, no stdio, safe for XNU EL1 integration once
 * libsosetta_rt.a is linked and CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH=1 is set.
 */
#include "sosetta_page_patch_cache.h"

#include <string.h>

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
	ctx->hmac_key = hmac_key;
	ctx->hmac_key_len = hmac_key_len;
	ctx->entries = entries;
	ctx->entry_count = entry_count;
	if (hmac_key == NULL || hmac_key_len == 0) {
		return SOSETTA_PP_ERR_HMAC_INVALID;
	}
	if (entry_count > 0 && entries == NULL) {
		return SOSETTA_PP_ERR_BAD_ENTRY;
	}
	return SOSETTA_PP_OK;
}

const struct sosetta_page_patch_cache_entry *sosetta_page_patch_cache_lookup(
	const struct sosetta_page_patch_cache_ctx *ctx,
	const uint8_t cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	uint64_t slice_offset,
	uint32_t target_cpu_id,
	uint32_t translator_abi_rev)
{
	if (ctx == NULL || cdhash == NULL || ctx->entries == NULL) {
		return NULL;
	}
	for (size_t i = 0; i < ctx->entry_count; i++) {
		const struct sosetta_page_patch_cache_entry *e = &ctx->entries[i];
		if (e->bundle == NULL || e->bundle_len < SOSETTA_PAGE_PATCH_HEADER_SIZE) {
			continue;
		}
		if (e->slice_offset == slice_offset &&
		    e->target_cpu_id == target_cpu_id &&
		    e->translator_abi_rev == translator_abi_rev &&
		    ct_eq_cdhash(e->original_cdhash, cdhash)) {
			return e;
		}
	}
	return NULL;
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
	if (ctx == NULL || ctx->hmac_key == NULL || ctx->hmac_key_len == 0) {
		return SOSETTA_PP_ERR_HMAC_INVALID;
	}
	if (cdhash == NULL) {
		return SOSETTA_PP_ERR_CDHASH_MISMATCH;
	}
	const struct sosetta_page_patch_cache_entry *entry =
	    sosetta_page_patch_cache_lookup(
	        ctx, cdhash, slice_offset, target_cpu_id, translator_abi_rev);
	if (entry == NULL) {
		return SOSETTA_PP_ERR_CDHASH_MISMATCH;
	}

	struct sosetta_page_patch_header hdr;
	int32_t rc = sosetta_page_patch_verify_bundle_rs(
	    entry->bundle,
	    entry->bundle_len,
	    ctx->hmac_key,
	    ctx->hmac_key_len,
	    cdhash,
	    target_cpu_id,
	    translator_abi_rev,
	    slice_offset,
	    &hdr);
	if (rc != SOSETTA_PP_OK) {
		return rc;
	}

	return sosetta_page_patch_apply_page_rs(
	    entry->bundle,
	    entry->bundle_len,
	    ctx->hmac_key,
	    ctx->hmac_key_len,
	    cdhash,
	    target_cpu_id,
	    translator_abi_rev,
	    slice_offset,
	    page_index,
	    page_buf,
	    page_len,
	    out_patched_count);
}
