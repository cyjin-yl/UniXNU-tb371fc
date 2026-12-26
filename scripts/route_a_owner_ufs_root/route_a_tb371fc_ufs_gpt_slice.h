/* SPDX-License-Identifier: MIT
 * Strictly read-only, fail-closed, bounds-clamped 4 KiB-sector GPT
 * partition-slice reader for TB371FC UFS LUN 0.
 *
 * Design invariants:
 *  - Zero write paths: only accepts a read callback and never mutates media.
 *  - Raw LUN 0 fallback ONLY when no partition selector (GUID or LBA range)
 *    is configured, preserving existing Stage 6A / QEMU raw APFS tests.
 *  - When a GPT slice is selected (by unique partition GUID and/or explicit
 *    start:count LBA range), validates protective MBR (LBA 0), primary GPT
 *    header signature/revision/size/CRC32 (LBA 1), full partition-entry array
 *    CRC32, usable LBA bounds of every active entry, uniqueness of the match,
 *    and strict non-overlap against every other active partition before
 *    exposing logical LBA 0..N-1.
 *  - Every read is overflow-checked and clamped strictly to
 *    [slice.byte_offset, slice.byte_offset + slice.byte_length).
 */
#ifndef ROUTE_A_TB371FC_UFS_GPT_SLICE_H
#define ROUTE_A_TB371FC_UFS_GPT_SLICE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ROUTE_A_UFS_GPT_SECTOR_BYTES      4096U
#define ROUTE_A_UFS_GPT_FRONTEND_SECTOR   512U
#define ROUTE_A_UFS_GPT_MIN_HEADER_BYTES  92U
#define ROUTE_A_UFS_GPT_MIN_ENTRY_BYTES   128U
#define ROUTE_A_UFS_GPT_MAX_ENTRY_BYTES   1024U
#define ROUTE_A_UFS_GPT_MAX_ENTRIES       1024U
#define ROUTE_A_UFS_GPT_UUID_STR_LEN      36U

enum route_a_ufs_slice_mode {
    ROUTE_A_UFS_SLICE_MODE_RAW_LUN0 = 0,
    ROUTE_A_UFS_SLICE_MODE_GPT_GUID = 1,
    ROUTE_A_UFS_SLICE_MODE_GPT_LBA = 2,
    ROUTE_A_UFS_SLICE_MODE_GPT_GUID_AND_LBA = 3,
};

struct route_a_ufs_slice_selector {
    uint8_t has_part_guid;
    uint8_t part_guid_raw[16]; /* UEFI mixed-endian 16-byte partition GUID */
    uint8_t has_lba_range;
    uint64_t expected_start_lba;
    uint64_t expected_block_count;
};

struct route_a_ufs_slice {
    uint32_t valid;           /* 1 iff open succeeded; 0 otherwise (fail-closed) */
    uint32_t mode;            /* enum route_a_ufs_slice_mode */
    uint32_t block_size;      /* Always 4096 when valid */
    uint32_t partition_index; /* 0-based GPT entry index; 0 in RAW_LUN0 mode */
    uint64_t lun_block_count; /* Total 4 KiB blocks on backing LUN 0 */
    uint64_t start_lba;       /* First 4 KiB LBA on LUN 0 (0 in RAW_LUN0 mode) */
    uint64_t block_count;     /* Length of exposed slice in 4 KiB blocks */
    uint64_t byte_offset;     /* start_lba * 4096 */
    uint64_t byte_length;     /* block_count * 4096 */
    uint8_t partition_guid[16]; /* Matched GPT unique GUID (UEFI layout) */
    uint8_t type_guid[16];      /* Matched GPT type GUID (UEFI layout) */
};

/* Strictly read-only backing read callback (returns 0 or positive errno). */
typedef int (*route_a_ufs_raw_read_fn)(void *ctx, uint64_t byte_offset,
                                       void *dst, size_t bytes);

/* IEEE 802.3 CRC32 (polynomial 0xEDB88320), matching UEFI GPT specification. */
uint32_t route_a_ufs_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len);
uint32_t route_a_ufs_crc32(const uint8_t *data, size_t len);

/* Parse canonical 36-char RFC 4122 UUID ("XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX")
 * into UEFI mixed-endian 16-byte GUID. Rejects malformed strings and all-zero UUID.
 * Returns 0 on success or EINVAL on error. */
int route_a_ufs_parse_uuid_to_gpt_guid(const char *uuid_str, uint8_t guid_out[16]);

/* Format UEFI mixed-endian 16-byte GUID into uppercase canonical UUID string. */
void route_a_ufs_format_gpt_guid_to_uuid(const uint8_t guid[16], char out[37]);

/* Resolve optional boot-arg and ADT /chosen partition GUID selectors by parsing
 * each present source into a 16-byte UEFI GPT GUID (case-insensitive RFC 4122
 * hex parsing, plus "boot-uuid" indirection via boot_uuid_str) and comparing the
 * parsed 16-byte values when both are present.
 * Fails closed (returns EINVAL, zeros guid_out, sets *has_guid_out = 0) if any
 * present source is empty/malformed/all-zero or if both sources disagree.
 * Returns 0 on success (with *has_guid_out = 1 if resolved, 0 if neither set). */
int route_a_ufs_resolve_part_guid_selector(const char *arg_guid,
                                           const char *dt_guid,
                                           const char *boot_uuid_str,
                                           uint8_t guid_out[16],
                                           uint8_t *has_guid_out);

/* Parse "<start_lba>:<block_count>" in strict base-10. Rejects start < 2,
 * count == 0, leading sign/whitespace, trailing garbage, or overflow.
 * Returns 0 on success or EINVAL on error. */
int route_a_ufs_parse_lba_range(const char *spec, uint64_t *start_lba,
                                uint64_t *block_count);

/* Open and validate a UFS LUN 0 slice.
 * `sector_buf` must point to a caller-provided 4096-byte scratch buffer so the
 * parser never allocates heap memory or places a 4 KiB frame on a kernel stack.
 * Always clears `out` before validation; on any error `out->valid == 0`.
 * Returns 0 on success or a positive POSIX errno on failure. */
int route_a_ufs_slice_open(route_a_ufs_raw_read_fn read_raw, void *ctx,
                           uint32_t block_size, uint64_t lun_block_count,
                           const struct route_a_ufs_slice_selector *selector,
                           uint8_t sector_buf[ROUTE_A_UFS_GPT_SECTOR_BYTES],
                           struct route_a_ufs_slice *out);

/* Read strictly within [0, slice->byte_length), translating to
 * [slice->byte_offset, slice->byte_offset + slice->byte_length) on LUN 0.
 * Enforces 512-byte offset/length alignment, overflow checks, and fail-closed
 * bounds clamping. Never writes. Returns 0 or positive POSIX errno. */
int route_a_ufs_slice_read(const struct route_a_ufs_slice *slice,
                           route_a_ufs_raw_read_fn read_raw, void *ctx,
                           uint64_t logical_byte_offset, void *dst,
                           size_t bytes);

#ifdef __cplusplus
}
#endif

#endif /* ROUTE_A_TB371FC_UFS_GPT_SLICE_H */
