/* SPDX-License-Identifier: MIT
 * Standalone C11 host unit tests for the strictly read-only, fail-closed,
 * bounds-clamped 4 KiB-sector GPT partition-slice reader, plus end-to-end
 * synthetic VROOT01 block-hash verification over a GPT-sliced raw disk image.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "route_a_tb371fc_ufs_gpt_slice.h"

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

struct mem_disk {
    uint8_t *data;
    size_t size;
    uint64_t read_calls;
    uint64_t min_read_offset;
    uint64_t max_read_end;
    int track_bounds;
    int fail_after_calls; /* -1 = disabled */
    int mutate_on_call;   /* -1 = disabled; flips a byte in LBA 2 to test TOCTOU */
};

static int
mem_disk_read(void *ctx, uint64_t byte_offset, void *dst, size_t bytes)
{
    struct mem_disk *disk = (struct mem_disk *)ctx;
    disk->read_calls++;
    if (disk->fail_after_calls >= 0 && (int)disk->read_calls > disk->fail_after_calls) {
        return EIO;
    }
    if (byte_offset > disk->size || bytes > disk->size - (size_t)byte_offset) {
        return ERANGE;
    }
    if (disk->track_bounds) {
        if (byte_offset < disk->min_read_offset) {
            disk->min_read_offset = byte_offset;
        }
        if (byte_offset + bytes > disk->max_read_end) {
            disk->max_read_end = byte_offset + bytes;
        }
    }
    memcpy(dst, disk->data + byte_offset, bytes);
    if (disk->mutate_on_call >= 0 && (int)disk->read_calls == disk->mutate_on_call) {
        /* Flip one byte in the first partition entry sector between Pass 1 and Pass 2. */
        disk->data[2 * ROUTE_A_UFS_GPT_SECTOR_BYTES + 60] ^= 0x01U;
    }
    return 0;
}

static void
put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void
put_le64(uint8_t *p, uint64_t v)
{
    put_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(p + 4, (uint32_t)(v >> 32));
}

/* Minimal self-contained FIPS 180-4 SHA-256 for VROOT01 block verification. */
static const uint32_t k_sha256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

static uint32_t
rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32U - n));
}

static void
sha256_transform(uint32_t h[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               (uint32_t)block[i * 4 + 3];
    }
    for (unsigned i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
    for (unsigned i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + k_sha256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void
sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    size_t pos = 0;
    while (len - pos >= 64) {
        sha256_transform(h, data + pos);
        pos += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0) {
        memcpy(tail, data + pos, rem);
    }
    tail[rem] = 0x80U;
    size_t pad_len = (rem < 56) ? 64 : 128;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (unsigned i = 0; i < 8; ++i) {
        tail[pad_len - 1 - i] = (uint8_t)((bit_len >> (i * 8U)) & 0xFFU);
    }
    for (size_t off = 0; off < pad_len; off += 64) {
        sha256_transform(h, tail + off);
    }
    for (unsigned i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(h[i] & 0xFFU);
    }
}

static const char *kSuperGuid = "11111111-2222-3333-4444-555555555555";
static const char *kUserdataGuid = "66666666-7777-8888-9999-AAAAAAAAAAAA";
static const char *kMacosGuid = "5CD1555B-A220-45AD-B220-EF2D4E99CCD1";
static const char *kMissingGuid = "DEADBEEF-CAFE-4000-8000-0123456789AB";

struct synth_gpt {
    uint8_t *buf;
    uint64_t total_blocks;
};

static void
recompute_gpt_crcs(struct synth_gpt *g)
{
    uint8_t *hdr = g->buf + ROUTE_A_UFS_GPT_SECTOR_BYTES;
    uint32_t num_entries =
        (uint32_t)hdr[80] | ((uint32_t)hdr[81] << 8) | ((uint32_t)hdr[82] << 16) | ((uint32_t)hdr[83] << 24);
    uint32_t entry_size =
        (uint32_t)hdr[84] | ((uint32_t)hdr[85] << 8) | ((uint32_t)hdr[86] << 16) | ((uint32_t)hdr[87] << 24);
    uint32_t hdr_size =
        (uint32_t)hdr[12] | ((uint32_t)hdr[13] << 8) | ((uint32_t)hdr[14] << 16) | ((uint32_t)hdr[15] << 24);
    uint32_t arr_crc = route_a_ufs_crc32(
        g->buf + 2 * ROUTE_A_UFS_GPT_SECTOR_BYTES, (size_t)num_entries * (size_t)entry_size);
    put_le32(hdr + 88, arr_crc);
    put_le32(hdr + 16, 0);
    uint32_t hdr_crc = route_a_ufs_crc32(hdr, hdr_size);
    put_le32(hdr + 16, hdr_crc);
}

static struct synth_gpt
make_valid_gpt(void)
{
    const uint64_t total_blocks = 64;
    const uint32_t num_entries = 128;
    const uint32_t entry_size = 128;
    const uint64_t entry_sectors = ((uint64_t)num_entries * entry_size + 4095ULL) / 4096ULL; /* 4 */
    const uint64_t first_usable = 2 + entry_sectors; /* 6 */
    const uint64_t alt_lba = total_blocks - 1;       /* 63 */
    const uint64_t last_usable = alt_lba - entry_sectors - 1; /* 58 */

    uint8_t *buf = (uint8_t *)calloc(total_blocks, ROUTE_A_UFS_GPT_SECTOR_BYTES);
    CHECK(buf != NULL);

    /* LBA 0: Protective MBR */
    buf[446 + 4] = 0xEEU;
    put_le32(buf + 446 + 8, 1U);
    put_le32(buf + 446 + 12, (uint32_t)(total_blocks - 1));
    buf[510] = 0x55U;
    buf[511] = 0xAAU;

    /* LBA 1: Primary GPT header */
    uint8_t *hdr = buf + ROUTE_A_UFS_GPT_SECTOR_BYTES;
    memcpy(hdr, "EFI PART", 8);
    put_le32(hdr + 8, 0x00010000U);
    put_le32(hdr + 12, 92U);
    put_le32(hdr + 20, 0U);
    put_le64(hdr + 24, 1ULL);
    put_le64(hdr + 32, alt_lba);
    put_le64(hdr + 40, first_usable);
    put_le64(hdr + 48, last_usable);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("A1B2C3D4-E5F6-4708-9A0B-1C2D3E4F5061", hdr + 56) == 0);
    put_le64(hdr + 72, 2ULL);
    put_le32(hdr + 80, num_entries);
    put_le32(hdr + 84, entry_size);

    /* Partition entries at LBA 2..5:
     * #0: Android super    LBA  6..17 (12 blocks)
     * #1: Android userdata LBA 18..29 (12 blocks)
     * #2: macOS root       LBA 32..47 (16 blocks)
     */
    uint8_t *entries = buf + 2 * ROUTE_A_UFS_GPT_SECTOR_BYTES;
    uint8_t linux_type[16], apfs_type[16];
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("0FC63DAF-8483-4772-8E79-3D69D8477DE4", linux_type) == 0);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("7C3457EF-0000-11AA-AA11-00306543ECAC", apfs_type) == 0);

    /* #0 super */
    memcpy(entries + 0 * 128, linux_type, 16);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(kSuperGuid, entries + 0 * 128 + 16) == 0);
    put_le64(entries + 0 * 128 + 32, 6ULL);
    put_le64(entries + 0 * 128 + 40, 17ULL);

    /* #1 userdata */
    memcpy(entries + 1 * 128, linux_type, 16);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(kUserdataGuid, entries + 1 * 128 + 16) == 0);
    put_le64(entries + 1 * 128 + 32, 18ULL);
    put_le64(entries + 1 * 128 + 40, 29ULL);

    /* #2 macOS root */
    memcpy(entries + 2 * 128, apfs_type, 16);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(kMacosGuid, entries + 2 * 128 + 16) == 0);
    put_le64(entries + 2 * 128 + 32, 32ULL);
    put_le64(entries + 2 * 128 + 40, 47ULL);

    /* Fill distinct recognizable patterns in each partition */
    for (uint64_t lba = 6; lba <= 17; ++lba) {
        memset(buf + lba * 4096, 0xAA, 4096);
    }
    for (uint64_t lba = 18; lba <= 29; ++lba) {
        memset(buf + lba * 4096, 0xBB, 4096);
    }
    for (uint64_t i = 0; i < 16; ++i) {
        uint8_t *blk = buf + (32 + i) * 4096;
        for (size_t j = 0; j < 4096; ++j) {
            blk[j] = (uint8_t)((i * 37U + j * 13U + 0x5AU) & 0xFFU);
        }
    }

    struct synth_gpt g = { buf, total_blocks };
    recompute_gpt_crcs(&g);
    return g;
}

static void
test_helpers(void)
{
    /* Standard IEEE 802.3 CRC32 check vector */
    const uint8_t vec[] = "123456789";
    CHECK(route_a_ufs_crc32(vec, 9) == 0xCBF43926U);
    uint32_t c = route_a_ufs_crc32_update(0U, vec, 4);
    c = route_a_ufs_crc32_update(c, vec + 4, 5);
    CHECK(c == 0xCBF43926U);

    /* UUID <-> UEFI mixed-endian GUID round-trip */
    uint8_t guid[16];
    char formatted[37];
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("01234567-89ab-cdef-0123-456789abcdef", guid) == 0);
    const uint8_t expected_le[16] = {
        0x67, 0x45, 0x23, 0x01, 0xAB, 0x89, 0xEF, 0xCD,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    };
    CHECK(memcmp(guid, expected_le, 16) == 0);
    route_a_ufs_format_gpt_guid_to_uuid(guid, formatted);
    CHECK(strcmp(formatted, "01234567-89AB-CDEF-0123-456789ABCDEF") == 0);

    /* Reject malformed & all-zero UUIDs */
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("00000000-0000-0000-0000-000000000000", guid) == EINVAL);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("5CD1555B-A220-45AD-B220-EF2D4E99CCD", guid) == EINVAL);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("5CD1555B-A220-45AD-B220-EF2D4E99CCD1X", guid) == EINVAL);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("5CD1555B_A220-45AD-B220-EF2D4E99CCD1", guid) == EINVAL);
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid("5CD1555G-A220-45AD-B220-EF2D4E99CCD1", guid) == EINVAL);

    /* LBA range parser */
    uint64_t start = 0, count = 0;
    CHECK(route_a_ufs_parse_lba_range("32:16", &start, &count) == 0);
    CHECK(start == 32 && count == 16);
    CHECK(route_a_ufs_parse_lba_range("0:16", &start, &count) == EINVAL);
    CHECK(route_a_ufs_parse_lba_range("1:16", &start, &count) == EINVAL);
    CHECK(route_a_ufs_parse_lba_range("32:0", &start, &count) == EINVAL);
    CHECK(route_a_ufs_parse_lba_range("32:16:1", &start, &count) == EINVAL);
    CHECK(route_a_ufs_parse_lba_range("+32:16", &start, &count) == EINVAL);
    CHECK(route_a_ufs_parse_lba_range("0x20:16", &start, &count) == EINVAL);
    CHECK(route_a_ufs_parse_lba_range("18446744073709551615:1", &start, &count) == EINVAL);
    CHECK(route_a_ufs_parse_lba_range("999999999999999999999:1", &start, &count) == EINVAL);
}

static void
test_part_guid_selector_resolution(void)
{
    const char *upper = "5CD1555B-A220-45AD-B220-EF2D4E99CCD1";
    const char *lower = "5cd1555b-a220-45ad-b220-ef2d4e99ccd1";
    const char *mixed = "5Cd1555b-A220-45aD-b220-Ef2d4E99cCd1";
    const char *other = "66666666-7777-8888-9999-AAAAAAAAAAAA";
    uint8_t expected[16];
    uint8_t out[16];
    uint8_t has_guid = 99;
    static const uint8_t zero16[16] = {0};

    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(upper, expected) == 0);

    /* Neither source set -> raw mode allowed (has_guid == 0) */
    memset(out, 0xAA, sizeof(out));
    CHECK(route_a_ufs_resolve_part_guid_selector(NULL, NULL, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 0);
    CHECK(memcmp(out, zero16, 16) == 0);

    /* Boot-arg only (lowercase / mixed-case) */
    CHECK(route_a_ufs_resolve_part_guid_selector(lower, NULL, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(mixed, NULL, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);

    /* ADT only (lowercase / uppercase) */
    CHECK(route_a_ufs_resolve_part_guid_selector(NULL, lower, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(NULL, upper, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);

    /* Boot-arg and ADT agree across different letter cases (parsed 16-byte comparison) */
    CHECK(route_a_ufs_resolve_part_guid_selector(lower, upper, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(mixed, upper, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(upper, mixed, NULL, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);

    /* boot-uuid indirection matches explicit GUID regardless of case */
    CHECK(route_a_ufs_resolve_part_guid_selector("boot-uuid", upper, lower, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(mixed, "boot-uuid", lower, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector("boot-uuid", NULL, mixed, out, &has_guid) == 0);
    CHECK(has_guid == 1 && memcmp(out, expected, 16) == 0);

    /* Distinct GUIDs between boot-arg and ADT MUST fail closed */
    memset(out, 0xCC, sizeof(out));
    CHECK(route_a_ufs_resolve_part_guid_selector(lower, other, NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0 && memcmp(out, zero16, 16) == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector("boot-uuid", other, lower, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0 && memcmp(out, zero16, 16) == 0);

    /* Malformed, empty, all-zero, or missing boot-uuid MUST fail closed */
    CHECK(route_a_ufs_resolve_part_guid_selector("", upper, NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(upper, "", NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector("not-a-valid-guid", upper, NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(upper, "not-a-valid-guid", NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector("5cd1555ba22045adb220ef2d4e99ccd1", NULL, NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector("00000000-0000-0000-0000-000000000000", NULL, NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector("boot-uuid", NULL, NULL, out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector("boot-uuid", NULL, "bad-uuid", out, &has_guid) == EINVAL);
    CHECK(has_guid == 0);
    CHECK(route_a_ufs_resolve_part_guid_selector(lower, upper, NULL, NULL, &has_guid) == EINVAL);
    CHECK(route_a_ufs_resolve_part_guid_selector(lower, upper, NULL, out, NULL) == EINVAL);
}

static void
test_valid_modes_and_bounds(void)
{
    struct synth_gpt g = make_valid_gpt();
    struct mem_disk disk = { g.buf, (size_t)(g.total_blocks * 4096), 0, UINT64_MAX, 0, 0, -1, -1 };
    uint8_t scratch[ROUTE_A_UFS_GPT_SECTOR_BYTES];
    struct route_a_ufs_slice slice;

    /* 1. Raw LUN 0 fallback when selector is NULL or empty */
    CHECK(route_a_ufs_slice_open(mem_disk_read, &disk, 4096, g.total_blocks, NULL, scratch, &slice) == 0);
    CHECK(slice.valid == 1 && slice.mode == ROUTE_A_UFS_SLICE_MODE_RAW_LUN0);
    CHECK(slice.start_lba == 0 && slice.block_count == g.total_blocks);
    CHECK(slice.byte_offset == 0 && slice.byte_length == g.total_blocks * 4096);

    /* 2. GPT by unique partition GUID */
    struct route_a_ufs_slice_selector sel;
    memset(&sel, 0, sizeof(sel));
    sel.has_part_guid = 1;
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(kMacosGuid, sel.part_guid_raw) == 0);
    CHECK(route_a_ufs_slice_open(mem_disk_read, &disk, 4096, g.total_blocks, &sel, scratch, &slice) == 0);
    CHECK(slice.valid == 1 && slice.mode == ROUTE_A_UFS_SLICE_MODE_GPT_GUID);
    CHECK(slice.partition_index == 2);
    CHECK(slice.start_lba == 32 && slice.block_count == 16);
    CHECK(slice.byte_offset == 32ULL * 4096ULL && slice.byte_length == 16ULL * 4096ULL);

    /* Read every logical block 0..15 and prove strict confinement to [32*4096, 48*4096) */
    disk.track_bounds = 1;
    disk.min_read_offset = UINT64_MAX;
    disk.max_read_end = 0;
    uint8_t blk[4096];
    for (uint64_t i = 0; i < 16; ++i) {
        CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, i * 4096ULL, blk, 4096) == 0);
        CHECK(memcmp(blk, g.buf + (32 + i) * 4096, 4096) == 0);
    }
    /* Also verify 512-byte aligned sub-sector read at end of slice */
    uint8_t tail512[512];
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 16ULL * 4096ULL - 512ULL, tail512, 512) == 0);
    CHECK(memcmp(tail512, g.buf + 48ULL * 4096ULL - 512ULL, 512) == 0);
    CHECK(disk.min_read_offset == 32ULL * 4096ULL);
    CHECK(disk.max_read_end == 48ULL * 4096ULL);

    /* Out-of-bounds, unaligned, and integer overflow reads MUST fail closed */
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 16ULL * 4096ULL, tail512, 512) == ERANGE);
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 16ULL * 4096ULL - 512ULL, blk, 4096) == ERANGE);
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, UINT64_MAX - 511ULL, tail512, 512) == ERANGE);
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 1ULL, tail512, 512) == EINVAL);
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 0ULL, tail512, 511) == EINVAL);
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 0ULL, tail512, 0) == EINVAL);
    CHECK(disk.min_read_offset == 32ULL * 4096ULL && disk.max_read_end == 48ULL * 4096ULL);

    /* Tampered slice descriptor MUST be rejected */
    struct route_a_ufs_slice bad_slice = slice;
    bad_slice.byte_offset = 0; /* mismatches start_lba=32 */
    CHECK(route_a_ufs_slice_read(&bad_slice, mem_disk_read, &disk, 0, blk, 4096) == EINVAL);
    bad_slice = slice;
    bad_slice.valid = 0;
    CHECK(route_a_ufs_slice_read(&bad_slice, mem_disk_read, &disk, 0, blk, 4096) == EINVAL);

    /* 3. GPT by explicit LBA range */
    memset(&sel, 0, sizeof(sel));
    sel.has_lba_range = 1;
    sel.expected_start_lba = 32;
    sel.expected_block_count = 16;
    disk.track_bounds = 0;
    CHECK(route_a_ufs_slice_open(mem_disk_read, &disk, 4096, g.total_blocks, &sel, scratch, &slice) == 0);
    CHECK(slice.valid == 1 && slice.mode == ROUTE_A_UFS_SLICE_MODE_GPT_LBA && slice.start_lba == 32);

    /* Explicit LBA range that does NOT match an exact GPT partition MUST fail */
    sel.expected_start_lba = 33;
    sel.expected_block_count = 15;
    CHECK(route_a_ufs_slice_open(mem_disk_read, &disk, 4096, g.total_blocks, &sel, scratch, &slice) == ENOENT);
    CHECK(slice.valid == 0);

    /* 4. Both GUID + LBA agreeing succeeds; disagreeing fails */
    sel.has_part_guid = 1;
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(kMacosGuid, sel.part_guid_raw) == 0);
    sel.expected_start_lba = 32;
    sel.expected_block_count = 16;
    CHECK(route_a_ufs_slice_open(mem_disk_read, &disk, 4096, g.total_blocks, &sel, scratch, &slice) == 0);
    CHECK(slice.valid == 1 && slice.mode == ROUTE_A_UFS_SLICE_MODE_GPT_GUID_AND_LBA);

    sel.expected_start_lba = 18;
    sel.expected_block_count = 12; /* userdata's range, NOT macOS GUID's */
    CHECK(route_a_ufs_slice_open(mem_disk_read, &disk, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
    CHECK(slice.valid == 0);

    free(g.buf);
}

static void
test_fail_closed_rejections(void)
{
    uint8_t scratch[ROUTE_A_UFS_GPT_SECTOR_BYTES];
    struct route_a_ufs_slice slice;
    struct route_a_ufs_slice_selector sel;
    memset(&sel, 0, sizeof(sel));
    sel.has_part_guid = 1;
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(kMacosGuid, sel.part_guid_raw) == 0);

    /* Missing GUID */
    {
        struct synth_gpt g = make_valid_gpt();
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        struct route_a_ufs_slice_selector missing = sel;
        CHECK(route_a_ufs_parse_uuid_to_gpt_guid(kMissingGuid, missing.part_guid_raw) == 0);
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &missing, scratch, &slice) == ENOENT);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Non-4096 sector size rejected */
    {
        struct synth_gpt g = make_valid_gpt();
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 512, g.total_blocks * 8, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Corrupt PMBR signature */
    {
        struct synth_gpt g = make_valid_gpt();
        g.buf[511] = 0x00U;
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Hybrid MBR (extra non-protective partition in slot 1) rejected */
    {
        struct synth_gpt g = make_valid_gpt();
        g.buf[446 + 16 + 4] = 0x83U;
        put_le32(g.buf + 446 + 16 + 8, 6U);
        put_le32(g.buf + 446 + 16 + 12, 10U);
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Invalid GPT signature */
    {
        struct synth_gpt g = make_valid_gpt();
        g.buf[4096 + 0] = 'X';
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Corrupted GPT header CRC32 */
    {
        struct synth_gpt g = make_valid_gpt();
        g.buf[4096 + 16] ^= 0xFFU;
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Corrupted partition entry array CRC32 (flip a byte in unused name area without updating CRC) */
    {
        struct synth_gpt g = make_valid_gpt();
        g.buf[2 * 4096 + 60] ^= 0x01U;
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Inverted partition (first_lba > last_lba) with recomputed valid CRCs MUST still fail */
    {
        struct synth_gpt g = make_valid_gpt();
        uint8_t *e2 = g.buf + 2 * 4096 + 2 * 128;
        put_le64(e2 + 32, 47ULL);
        put_le64(e2 + 40, 32ULL);
        recompute_gpt_crcs(&g);
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Overlapping partition (Android userdata overlaps macOS LBA 32) with valid CRCs MUST fail */
    {
        struct synth_gpt g = make_valid_gpt();
        uint8_t *e1 = g.buf + 2 * 4096 + 1 * 128;
        put_le64(e1 + 40, 32ULL); /* userdata extends into macOS LBA 32! */
        recompute_gpt_crcs(&g);
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EINVAL);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* Duplicate target partition GUID with valid CRCs MUST fail */
    {
        struct synth_gpt g = make_valid_gpt();
        uint8_t *e3 = g.buf + 2 * 4096 + 3 * 128;
        memcpy(e3, g.buf + 2 * 4096 + 2 * 128, 32); /* same type + unique GUID */
        put_le64(e3 + 32, 48ULL);
        put_le64(e3 + 40, 50ULL);
        recompute_gpt_crcs(&g);
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, -1 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EEXIST);
        CHECK(slice.valid == 0);
        free(g.buf);
    }

    /* TOCTOU mutation of entry array between Pass 1 and Pass 2 MUST fail */
    {
        struct synth_gpt g = make_valid_gpt();
        /* Calls: 1=PMBR, 2=GPT hdr, 3..6=Pass1 sectors -> mutate on call 6 so Pass 2 sees mismatch */
        struct mem_disk d = { g.buf, (size_t)(g.total_blocks * 4096), 0, 0, 0, 0, -1, 6 };
        CHECK(route_a_ufs_slice_open(mem_disk_read, &d, 4096, g.total_blocks, &sel, scratch, &slice) == EIO);
        CHECK(slice.valid == 0);
        free(g.buf);
    }
}

static uint8_t *
slurp_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    CHECK(fseek(f, 0, SEEK_END) == 0);
    long sz = ftell(f);
    CHECK(sz > 0);
    CHECK(fseek(f, 0, SEEK_SET) == 0);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    CHECK(buf != NULL);
    CHECK(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static uint64_t
le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) {
        v |= (uint64_t)p[i] << (i * 8U);
    }
    return v;
}

static void
verify_vroot01_over_gpt_file(const char *disk_path, const char *vroot_path, const char *guid_str)
{
    size_t disk_len = 0, vroot_len = 0;
    uint8_t *disk_buf = slurp_file(disk_path, &disk_len);
    uint8_t *vroot_buf = slurp_file(vroot_path, &vroot_len);

    CHECK(disk_len % ROUTE_A_UFS_GPT_SECTOR_BYTES == 0);
    CHECK(vroot_len >= 544 && memcmp(vroot_buf, "VROOT01\0", 8) == 0);
    uint64_t image_bytes = le64(vroot_buf + 24);
    uint64_t block_count = le64(vroot_buf + 32);
    CHECK(block_count * 4096ULL == image_bytes);
    CHECK(vroot_len == 544U + block_count * 32U);

    struct mem_disk disk = { disk_buf, disk_len, 0, UINT64_MAX, 0, 0, -1, -1 };
    uint8_t scratch[ROUTE_A_UFS_GPT_SECTOR_BYTES];
    struct route_a_ufs_slice_selector sel;
    memset(&sel, 0, sizeof(sel));
    sel.has_part_guid = 1;
    CHECK(route_a_ufs_parse_uuid_to_gpt_guid(guid_str, sel.part_guid_raw) == 0);

    struct route_a_ufs_slice slice;
    CHECK(route_a_ufs_slice_open(mem_disk_read, &disk, 4096,
                                 disk_len / ROUTE_A_UFS_GPT_SECTOR_BYTES,
                                 &sel, scratch, &slice) == 0);
    CHECK(slice.valid == 1);
    CHECK(slice.start_lba > 0);
    CHECK(slice.byte_length == image_bytes);
    CHECK(slice.block_count == block_count);

    /* Confirm raw LBA 0 does NOT match VROOT01 block 0 hash */
    uint8_t lba0_hash[32];
    sha256_bytes(disk_buf, 4096, lba0_hash);
    CHECK(memcmp(lba0_hash, vroot_buf + 544, 32) != 0);

    /* Verify EVERY logical block 0..block_count-1 through route_a_ufs_slice_read */
    disk.track_bounds = 1;
    disk.min_read_offset = UINT64_MAX;
    disk.max_read_end = 0;
    uint8_t blk[4096], digest[32];
    for (uint64_t b = 0; b < block_count; ++b) {
        CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, b * 4096ULL, blk, 4096) == 0);
        sha256_bytes(blk, 4096, digest);
        CHECK(memcmp(digest, vroot_buf + 544 + b * 32, 32) == 0);
    }
    /* Strict confinement: zero reads outside [slice.byte_offset, slice.byte_offset + slice.byte_length) */
    CHECK(disk.min_read_offset == slice.byte_offset);
    CHECK(disk.max_read_end == slice.byte_offset + slice.byte_length);

    /* Tampering 1 byte inside Android decoy partition (LBA 6) does NOT affect the macOS slice */
    disk_buf[6 * 4096] ^= 0xFFU;
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 0, blk, 4096) == 0);
    sha256_bytes(blk, 4096, digest);
    CHECK(memcmp(digest, vroot_buf + 544, 32) == 0);

    /* Tampering 1 byte inside the macOS partition slice MUST break VROOT01 verification */
    disk_buf[slice.byte_offset + 123] ^= 0x01U;
    CHECK(route_a_ufs_slice_read(&slice, mem_disk_read, &disk, 0, blk, 4096) == 0);
    sha256_bytes(blk, 4096, digest);
    CHECK(memcmp(digest, vroot_buf + 544, 32) != 0);

    free(disk_buf);
    free(vroot_buf);
}

int
main(int argc, char **argv)
{
    test_helpers();
    test_part_guid_selector_resolution();
    test_valid_modes_and_bounds();
    test_fail_closed_rejections();
    if (argc == 4) {
        verify_vroot01_over_gpt_file(argv[1], argv[2], argv[3]);
    }
    printf("PASS: tb371fc_ufs_gpt_slice_test (all unit%s checks succeeded)\n",
           argc == 4 ? " + VROOT01 GPT-slice" : "");
    return 0;
}
