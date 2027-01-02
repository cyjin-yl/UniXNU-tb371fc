/*
 * Minimal fail-closed authenticated cache-lookup and page-patch attach glue
 * for CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH (default 0, boot-arg
 * "sosetta-page-patch=1").
 *
 * Calls the merged #![no_std], zero-alloc Rust C ABI symbols exported by
 * cyjin-yl/sosetta (libsosetta_rt.a):
 *   - sosetta_page_patch_verify_bundle_rs
 *   - sosetta_page_patch_apply_page_rs
 */
#ifndef ROUTE_A_SOSETTA_PAGE_PATCH_CACHE_H
#define ROUTE_A_SOSETTA_PAGE_PATCH_CACHE_H

#include "sosetta_page_patch.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Rust #![no_std] C ABI exported by libsosetta_rt.a (cyjin-yl/sosetta#39). */
int32_t sosetta_page_patch_verify_bundle_rs(
	const uint8_t *buf,
	size_t buf_len,
	const uint8_t *key,
	size_t key_len,
	const uint8_t *expected_cdhash,
	uint32_t expected_target_cpu,
	uint32_t expected_abi_rev,
	uint64_t expected_slice_offset,
	struct sosetta_page_patch_header *out_header);

int32_t sosetta_page_patch_apply_page_rs(
	const uint8_t *buf,
	size_t buf_len,
	const uint8_t *key,
	size_t key_len,
	const uint8_t *expected_cdhash,
	uint32_t expected_target_cpu,
	uint32_t expected_abi_rev,
	uint64_t expected_slice_offset,
	uint32_t page_index,
	uint8_t *page_buf,
	size_t page_len,
	size_t *out_patched_count);

/*
 * Immutable root/kernel-only registered bundle descriptor.
 * All bindings must match before verify/apply is invoked.
 */
struct sosetta_page_patch_cache_entry {
	uint8_t        original_cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN];
	uint64_t       slice_offset;
	uint32_t       target_cpu_id;
	uint32_t       translator_abi_rev;
	const uint8_t *bundle;
	size_t         bundle_len;
};

struct sosetta_page_patch_cache_ctx {
	const uint8_t *hmac_key;
	size_t         hmac_key_len;
	const struct sosetta_page_patch_cache_entry *entries;
	size_t         entry_count;
};

int32_t sosetta_page_patch_cache_init(
	struct sosetta_page_patch_cache_ctx *ctx,
	const uint8_t *hmac_key,
	size_t hmac_key_len,
	const struct sosetta_page_patch_cache_entry *entries,
	size_t entry_count);

const struct sosetta_page_patch_cache_entry *sosetta_page_patch_cache_lookup(
	const struct sosetta_page_patch_cache_ctx *ctx,
	const uint8_t cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	uint64_t slice_offset,
	uint32_t target_cpu_id,
	uint32_t translator_abi_rev);

/*
 * Fail-closed lookup + verify + page patch.
 * Returns SOSETTA_PP_OK only when the key slot is populated, a matching
 * immutable entry exists, HMAC-SHA256 verification succeeds, and all target
 * page instruction words match their expected original values.
 */
int32_t sosetta_page_patch_cache_apply_page(
	const struct sosetta_page_patch_cache_ctx *ctx,
	const uint8_t cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	uint64_t slice_offset,
	uint32_t target_cpu_id,
	uint32_t translator_abi_rev,
	uint32_t page_index,
	uint8_t *page_buf,
	size_t page_len,
	size_t *out_patched_count);

#ifdef __cplusplus
}
#endif

#endif /* ROUTE_A_SOSETTA_PAGE_PATCH_CACHE_H */
