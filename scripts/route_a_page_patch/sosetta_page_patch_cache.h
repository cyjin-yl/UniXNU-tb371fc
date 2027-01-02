/*
 * Authenticated cache lookup, private replay and signed-vnode hit checks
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

/* TB371FC configuration for the existing Kryo 585 / plain-pointer ABI. */
#define SOSETTA_PAGE_PATCH_TARGET_CPU 0x585u
#define SOSETTA_PAGE_PATCH_TRANSLATOR_ABI 1u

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
 * Trusted in-memory metadata, outside the SOSP wire format. The provider
 * supplies whole pages from a verified translation of unencrypted text
 * and independently approved instruction and island ranges [start, end).
 * Offsets are relative to the Mach-O slice. Data between ranges must match.
 */
struct sosetta_page_patch_range {
	uint64_t start;
	uint64_t end;
};

struct sosetta_page_patch_text {
	uint64_t pages_offset;
	const uint8_t *pages;
	size_t pages_len;
	const struct sosetta_page_patch_range *ranges;
	size_t range_count;
};

struct sosetta_page_patch_cache_entry {
	uint8_t        original_cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN];
	uint64_t       slice_offset;
	uint32_t       target_cpu_id;
	uint32_t       translator_abi_rev;
	const uint8_t *bundle;
	size_t         bundle_len;
	const struct sosetta_page_patch_text *text; /* required for registration */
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
 * Replay into a private, caller-validated copy of the original page.
 * Inputs must remain immutable and disjoint from the output buffers.
 * Check every old word before writing. The count is zero on failure.
 * This low-level operation alone cannot authenticate unedited bytes.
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

/*
 * Kernel-only boot registration. Sort by CDHash bytes, then slice offset,
 * with no duplicate identity. Publish once after authenticating every bundle.
 * The provider retains the context, descriptors, ranges, bundles and pages
 * in immutable, wired kernel memory for the boot lifetime. Registration
 * consumes the key synchronously. Hits never dereference the key.
 */
int32_t sosetta_page_patch_cache_register(
	const struct sosetta_page_patch_cache_ctx *ctx);

/*
 * Called only after XNU validated the entire original page. The signed
 * identity, exact CodeDirectory limit and absolute file offset come from
 * the vnode, never the cache. A hit returns a borrowed, read-only data page.
 */
int32_t sosetta_page_patch_cache_validate_hit(
	const uint8_t cdhash[SOSETTA_PAGE_PATCH_CDHASH_LEN],
	uint64_t slice_offset,
	uint64_t code_limit,
	uint64_t file_offset,
	const uint8_t *original,
	size_t page_len,
	const uint8_t **out_page);

#ifdef __cplusplus
}
#endif

#endif /* ROUTE_A_SOSETTA_PAGE_PATCH_CACHE_H */
