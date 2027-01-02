# SOSP v1 cache checks for signed vnode pages

The optional [XNU 12377.121.6 patch](../../patches/route-a-sosetta-transparent-hooks-12377.patch) adds a read-only cache check to `bsd/kern/ubc_subr.c` and lists the cache unit in `bsd/conf/files`. It runs at the end of `cs_validate_page()` on the slow vnode validation path. Both executable images and file-backed mappings can reach that path. A VM validation fast path, a resident page or an early return can skip it. The counters measure page comparisons.

The hook requires `CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH=1`, `sosetta-page-patch=1` and a published table. A hit increments `sosetta_page_patch_hits`. An unexpected original word or translated byte increments `sosetta_page_patch_mismatches`. Both counters are internal to the kernel. XNU owns the original mapping and all signing and protection decisions. The hook reads the validation results and the source page. It has no executable mapping or write interface.

## Consumer contract

Use the [locked Sosetta runtime](../../upstream/sources.lock.json) at `f15eb335e81e7047bbc3b45e0e66f5df3627b71b`. The [packed ABI](sosetta_page_patch.h) uses the 100-byte little-endian SOSP v1 header and sorted 16-byte edits. HMAC-SHA256 covers bytes `[0,68)` followed by all entries. Page indices count from the start of the selected slice. The TB371FC consumer expects CPU ID `0x585`, translator ABI `1` and 4096- or 16384-byte pages. The exact signed `codeLimit` can differ from the rounded end of the vnode blob.

A trusted kernel provider must prepare the following inputs for authorized, unencrypted application code.

1. Verify the source identity and translation through the normal translator and verifier. Retain independently approved, sorted, non-overlapping instruction and island ranges. Exclude headers, data, signatures and undeclared padding. The provider is responsible for proving these boundaries because SOSP v1 carries only the edits and identity metadata.
2. Supply a contiguous span of complete reference pages and its slice-relative byte offset. Each edit must fit inside an approved range. The span and ranges are in-memory descriptors in [the cache header](sosetta_page_patch_cache.h). They are outside the serialized bundle. Filesystem names alone have no authority.
3. Sort entries by the original 20-byte CDHash and then numeric slice offset. Initialize a context with the protected key and call `sosetta_page_patch_cache_register()` once. The Rust verifier checks each entire bundle before atomic publication. A failed registration publishes nothing and can be retried. Keep all referenced descriptors, ranges, bundles and pages immutable and wired for the boot lifetime. The comparison path does no allocation, key access or I/O.

The hook requires full validation with zero taint and NX bits. It checks the primary vnode blob, pager, generation, CPU type and subtype, valid non-platform identity, contiguous coverage and a zero-based executable segment in a CodeDirectory with executable segment metadata. It uses the original CDHash, slice base, exact code limit and absolute file offset from XNU. Partial pages, mixed slices, scatter, pre-encryption metadata and mismatched page sizes are ineligible. Host and kernel builds use little-endian targets.

A lookup binary-searches both the registered table and the selected bundle. It checks each original word, each replacement and every gap including the prefix and suffix. A page with zero edits must match in full. Only a successful comparison returns a borrowed read-only reference. The separate `sosetta_page_patch_cache_apply_page()` helper preflights every old word before replay into a caller-owned private copy. Its caller must already have validated the complete source page.

This slice provides the one-time registration API and read-only consumer. Production key provisioning, a provider, persistent cache management, miss handling and an independently authorized execution path remain open. A default build has no registered table. No end-to-end `exec`, `mmap`, QEMU, device or launch-time result is claimed.

## Build and test

Use a disposable XNU build tree at [the project pin](../../upstream/route-a-kernel-sources.json) `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`. Stage the patch and three files before generating XNU's file list. Run these commands from the UniXNU root with `XNU_BUILD_TREE` pointing to that private copy.

```sh
set -eu
patch_file="$PWD/patches/route-a-sosetta-transparent-hooks-12377.patch"
git -C "$XNU_BUILD_TREE" apply --check "$patch_file"
git -C "$XNU_BUILD_TREE" apply "$patch_file"
cp scripts/route_a_page_patch/sosetta_page_patch.h \
   scripts/route_a_page_patch/sosetta_page_patch_cache.h \
   scripts/route_a_page_patch/sosetta_page_patch_cache.c "$XNU_BUILD_TREE/bsd/kern/"
```

For the opt-in configuration, define `CONFIG_ROUTE_A_SOSETTA_PAGE_PATCH=1` for both BSD units and link the audited `libsosetta_rt.a` from `sosetta build-macho-rt`. Rust 1.100.0 with the `aarch64-apple-ios` target passed the pinned archive audit. Rust 1.90.0 emitted disallowed external references in this build.

For host tests set `SOSETTA_ROOT` and `SOSETTA_BIN` as in [DEVELOPMENT](../../DEVELOPMENT.md). Install Clang and OpenSSL development headers. Point `ROUTE_A_PAGE_PATCH_XNU` to a pristine source tree, separate from the staged tree.

```sh
PYTHONPATH=tests python3 -B -m unittest -v test_route_a_sosetta_page_patch \
  test_route_a_sosetta_transparent test_route_a_sosetta_macho_archive
```

The optional vnode test checks pinned source digests and applies, reverses and reapplies the patch in a temporary directory. It compiles the actual slot lookup, SHA validation and page decision functions with host vnode types and OpenSSL callbacks. Without `ROUTE_A_PAGE_PATCH_XNU` this test is skipped. The remaining tests exercise the Rust ABI, build gates and synthetic translation. `SB` and `CNTVCTSS` produce two site edits and six island words on the second page. The expected bytes come from normal `translate` and `verify` output. The header page with a changed CPU subtype is rejected. The fixtures use authored ad-hoc CodeDirectories. Full kernel compilation and validation of a platform trust chain require separate evidence.
