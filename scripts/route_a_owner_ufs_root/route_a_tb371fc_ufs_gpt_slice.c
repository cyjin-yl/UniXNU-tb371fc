/* SPDX-License-Identifier: MIT
 * Strictly read-only, fail-closed, bounds-clamped 4 KiB-sector GPT
 * partition-slice reader for TB371FC UFS LUN 0.
 */
#include "route_a_tb371fc_ufs_gpt_slice.h"

#ifdef KERNEL
#include <sys/errno.h>
#else
#include <errno.h>
#endif

static uint32_t
read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t
read_le64(const uint8_t *p)
{
    return (uint64_t)read_le32(p) |
           ((uint64_t)read_le32(p + 4) << 32);
}

static void
mem_zero(void *dst, size_t n)
{
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) {
        p[i] = 0;
    }
}

static void
mem_copy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
}

static int
mem_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int
is_all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) {
        acc |= p[i];
    }
    return acc == 0;
}

static int
cstr_equal(const char *a, const char *b)
{
    if (!a || !b) {
        return 0;
    }
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) {
            return 0;
        }
        ++i;
    }
    return a[i] == b[i];
}

static int
hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int
hex_byte(const char *s, uint8_t *out)
{
    int hi = hex_nibble(s[0]);
    int lo = hex_nibble(s[1]);
    if (hi < 0 || lo < 0) {
        return EINVAL;
    }
    *out = (uint8_t)((hi << 4) | lo);
    return 0;
}

uint32_t
route_a_ufs_crc32_update(uint32_t crc_state, const uint8_t *data, size_t len)
{
    uint32_t crc = ~crc_state;
    if (!data && len != 0) {
        return 0;
    }
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned bit = 0; bit < 8; ++bit) {
            uint32_t mask = (uint32_t)-(int32_t)(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

uint32_t
route_a_ufs_crc32(const uint8_t *data, size_t len)
{
    return route_a_ufs_crc32_update(0U, data, len);
}

int
route_a_ufs_parse_uuid_to_gpt_guid(const char *uuid_str, uint8_t guid_out[16])
{
    /* Canonical RFC 4122 positions for each byte of the UEFI mixed-endian GUID:
     * data1 (LE): bytes 3,2,1,0 at offsets 6,4,2,0
     * data2 (LE): bytes 5,4 at offsets 11,9
     * data3 (LE): bytes 7,6 at offsets 16,14
     * data4 (BE): bytes 8..9 at offsets 19,21; bytes 10..15 at offsets 24..34
     */
    static const uint8_t pos[16] = {
        6, 4, 2, 0,
        11, 9,
        16, 14,
        19, 21,
        24, 26, 28, 30, 32, 34,
    };
    uint8_t parsed[16];

    if (!uuid_str || !guid_out) {
        return EINVAL;
    }
    for (size_t i = 0; i < ROUTE_A_UFS_GPT_UUID_STR_LEN; ++i) {
        if (uuid_str[i] == '\0') {
            return EINVAL;
        }
    }
    if (uuid_str[ROUTE_A_UFS_GPT_UUID_STR_LEN] != '\0') {
        return EINVAL;
    }
    if (uuid_str[8] != '-' || uuid_str[13] != '-' ||
        uuid_str[18] != '-' || uuid_str[23] != '-') {
        return EINVAL;
    }
    for (size_t i = 0; i < 16; ++i) {
        if (hex_byte(uuid_str + pos[i], &parsed[i]) != 0) {
            return EINVAL;
        }
    }
    if (is_all_zero(parsed, sizeof(parsed))) {
        return EINVAL;
    }
    mem_copy(guid_out, parsed, sizeof(parsed));
    return 0;
}

void
route_a_ufs_format_gpt_guid_to_uuid(const uint8_t guid[16], char out[37])
{
    static const char hex[] = "0123456789ABCDEF";
    static const uint8_t order[16] = {
        3, 2, 1, 0,
        5, 4,
        7, 6,
        8, 9,
        10, 11, 12, 13, 14, 15,
    };
    size_t at = 0;

    if (!guid || !out) {
        return;
    }
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out[at++] = '-';
        }
        uint8_t b = guid[order[i]];
        out[at++] = hex[b >> 4];
        out[at++] = hex[b & 0x0FU];
    }
    out[at] = '\0';
}

static int
parse_u64_dec(const char *s, size_t len, uint64_t *out)
{
    uint64_t value = 0;
    if (!s || len == 0 || !out) {
        return EINVAL;
    }
    for (size_t i = 0; i < len; ++i) {
        char c = s[i];
        if (c < '0' || c > '9') {
            return EINVAL;
        }
        uint64_t digit = (uint64_t)(c - '0');
        if (value > (UINT64_MAX - digit) / 10ULL) {
            return EINVAL;
        }
        value = value * 10ULL + digit;
    }
    *out = value;
    return 0;
}

static int
parse_selector_guid_source(const char *src, const char *boot_uuid_str, uint8_t out[16])
{
    if (!src || src[0] == '\0') {
        return EINVAL;
    }
    if (cstr_equal(src, "boot-uuid")) {
        return route_a_ufs_parse_uuid_to_gpt_guid(boot_uuid_str, out);
    }
    return route_a_ufs_parse_uuid_to_gpt_guid(src, out);
}

int
route_a_ufs_resolve_part_guid_selector(const char *arg_guid,
                                       const char *dt_guid,
                                       const char *boot_uuid_str,
                                       uint8_t guid_out[16],
                                       uint8_t *has_guid_out)
{
    uint8_t arg_parsed[16];
    uint8_t dt_parsed[16];

    if (!guid_out || !has_guid_out) {
        return EINVAL;
    }
    mem_zero(guid_out, 16);
    *has_guid_out = 0;

    if (!arg_guid && !dt_guid) {
        return 0;
    }
    if (arg_guid) {
        int err = parse_selector_guid_source(arg_guid, boot_uuid_str, arg_parsed);
        if (err != 0) {
            return err;
        }
    }
    if (dt_guid) {
        int err = parse_selector_guid_source(dt_guid, boot_uuid_str, dt_parsed);
        if (err != 0) {
            return err;
        }
    }
    if (arg_guid && dt_guid && !mem_equal(arg_parsed, dt_parsed, sizeof(arg_parsed))) {
        return EINVAL;
    }
    mem_copy(guid_out, arg_guid ? arg_parsed : dt_parsed, 16);
    *has_guid_out = 1;
    return 0;
}

int
route_a_ufs_parse_lba_range(const char *spec, uint64_t *start_lba,
                            uint64_t *block_count)
{
    const char *colon = NULL;
    size_t len = 0;
    uint64_t start = 0;
    uint64_t count = 0;

    if (!spec || !start_lba || !block_count) {
        return EINVAL;
    }
    for (const char *p = spec; *p != '\0'; ++p) {
        if (*p == ':') {
            if (colon != NULL) {
                return EINVAL; /* Multiple colons */
            }
            colon = p;
        }
        ++len;
        if (len > 48) {
            return EINVAL;
        }
    }
    if (colon == NULL || colon == spec || colon[1] == '\0') {
        return EINVAL;
    }
    size_t left_len = (size_t)(colon - spec);
    size_t right_len = len - left_len - 1U;
    if (parse_u64_dec(spec, left_len, &start) != 0 ||
        parse_u64_dec(colon + 1, right_len, &count) != 0) {
        return EINVAL;
    }
    if (start < 2ULL || count == 0ULL || start > UINT64_MAX - count) {
        return EINVAL;
    }
    *start_lba = start;
    *block_count = count;
    return 0;
}

static int
validate_protective_mbr(const uint8_t sector[ROUTE_A_UFS_GPT_SECTOR_BYTES],
                        uint64_t lun_block_count)
{
    unsigned ee_count = 0;

    if (sector[510] != 0x55U || sector[511] != 0xAAU) {
        return EINVAL;
    }
    for (unsigned i = 0; i < 4U; ++i) {
        const uint8_t *rec = sector + 446U + i * 16U;
        uint8_t os_type = rec[4];
        uint32_t starting_lba = read_le32(rec + 8);
        uint32_t size_in_lba = read_le32(rec + 12);

        if (os_type == 0xEEU) {
            if (ee_count != 0U || starting_lba != 1U || size_in_lba == 0U) {
                return EINVAL;
            }
            if (size_in_lba != 0xFFFFFFFFU &&
                (uint64_t)size_in_lba > lun_block_count - 1ULL) {
                return EINVAL;
            }
            ++ee_count;
        } else if (os_type == 0x00U) {
            if (starting_lba != 0U || size_in_lba != 0U) {
                return EINVAL;
            }
        } else {
            /* Fail-closed: reject non-protective / hybrid MBR entries. */
            return EINVAL;
        }
    }
    return ee_count == 1U ? 0 : EINVAL;
}

int
route_a_ufs_slice_open(route_a_ufs_raw_read_fn read_raw, void *ctx,
                       uint32_t block_size, uint64_t lun_block_count,
                       const struct route_a_ufs_slice_selector *selector,
                       uint8_t sector_buf[ROUTE_A_UFS_GPT_SECTOR_BYTES],
                       struct route_a_ufs_slice *out)
{
    static const uint8_t gpt_sig[8] = { 'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T' };

    if (!out) {
        return EINVAL;
    }
    mem_zero(out, sizeof(*out));

    if (!read_raw || !sector_buf || block_size != ROUTE_A_UFS_GPT_SECTOR_BYTES ||
        lun_block_count == 0ULL ||
        lun_block_count > UINT64_MAX / (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES) {
        return EINVAL;
    }
    const uint64_t lun_bytes = lun_block_count * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES;
    if (lun_bytes > (uint64_t)INT64_MAX) {
        return EINVAL;
    }

    const int use_guid = selector != NULL && selector->has_part_guid != 0;
    const int use_lba = selector != NULL && selector->has_lba_range != 0;

    if (!use_guid && !use_lba) {
        out->mode = ROUTE_A_UFS_SLICE_MODE_RAW_LUN0;
        out->block_size = block_size;
        out->partition_index = 0U;
        out->lun_block_count = lun_block_count;
        out->start_lba = 0ULL;
        out->block_count = lun_block_count;
        out->byte_offset = 0ULL;
        out->byte_length = lun_bytes;
        out->valid = 1U;
        return 0;
    }

    /* Minimum 4 KiB GPT layout: LBA 0 PMBR + LBA 1 hdr + >=1 entry + >=1 data
     * + >=1 backup entry + backup hdr = 6 blocks. */
    if (lun_block_count < 6ULL) {
        return EINVAL;
    }
    if (use_guid && is_all_zero(selector->part_guid_raw, 16)) {
        return EINVAL;
    }
    if (use_lba) {
        if (selector->expected_start_lba < 2ULL ||
            selector->expected_block_count == 0ULL ||
            selector->expected_start_lba >= lun_block_count ||
            selector->expected_block_count > lun_block_count - selector->expected_start_lba) {
            return EINVAL;
        }
    }

    /* Step 1: Read and validate protective MBR at LBA 0. */
    int err = read_raw(ctx, 0ULL, sector_buf, ROUTE_A_UFS_GPT_SECTOR_BYTES);
    if (err != 0) {
        return err < 0 ? EIO : err;
    }
    err = validate_protective_mbr(sector_buf, lun_block_count);
    if (err != 0) {
        return err;
    }

    /* Step 2: Read and validate Primary GPT Header at LBA 1. */
    err = read_raw(ctx, (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES, sector_buf,
                   ROUTE_A_UFS_GPT_SECTOR_BYTES);
    if (err != 0) {
        return err < 0 ? EIO : err;
    }
    if (!mem_equal(sector_buf, gpt_sig, sizeof(gpt_sig))) {
        return EINVAL;
    }
    const uint32_t revision = read_le32(sector_buf + 8);
    const uint32_t header_size = read_le32(sector_buf + 12);
    const uint32_t stored_hdr_crc = read_le32(sector_buf + 16);
    const uint32_t reserved = read_le32(sector_buf + 20);
    if (revision != 0x00010000U ||
        header_size < ROUTE_A_UFS_GPT_MIN_HEADER_BYTES ||
        header_size > ROUTE_A_UFS_GPT_SECTOR_BYTES ||
        reserved != 0U) {
        return EINVAL;
    }

    /* Zero header_crc32 field [16..20) in scratch buffer and verify CRC32. */
    sector_buf[16] = 0;
    sector_buf[17] = 0;
    sector_buf[18] = 0;
    sector_buf[19] = 0;
    if (route_a_ufs_crc32(sector_buf, (size_t)header_size) != stored_hdr_crc) {
        return EINVAL;
    }

    const uint64_t my_lba = read_le64(sector_buf + 24);
    const uint64_t alternate_lba = read_le64(sector_buf + 32);
    const uint64_t first_usable_lba = read_le64(sector_buf + 40);
    const uint64_t last_usable_lba = read_le64(sector_buf + 48);
    const uint64_t part_entry_lba = read_le64(sector_buf + 72);
    const uint32_t num_entries = read_le32(sector_buf + 80);
    const uint32_t entry_size = read_le32(sector_buf + 84);
    const uint32_t stored_array_crc = read_le32(sector_buf + 88);

    if (my_lba != 1ULL ||
        alternate_lba <= 1ULL || alternate_lba >= lun_block_count ||
        first_usable_lba < 2ULL || first_usable_lba > last_usable_lba ||
        last_usable_lba >= alternate_lba ||
        part_entry_lba < 2ULL || part_entry_lba >= first_usable_lba ||
        num_entries == 0U || num_entries > ROUTE_A_UFS_GPT_MAX_ENTRIES ||
        entry_size < ROUTE_A_UFS_GPT_MIN_ENTRY_BYTES ||
        entry_size > ROUTE_A_UFS_GPT_MAX_ENTRY_BYTES ||
        (entry_size & (entry_size - 1U)) != 0U) {
        return EINVAL;
    }

    const uint64_t array_bytes = (uint64_t)num_entries * (uint64_t)entry_size;
    const uint64_t array_sectors =
        (array_bytes + (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES - 1ULL) /
        (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES;
    if (array_sectors == 0ULL ||
        array_sectors > first_usable_lba - part_entry_lba ||
        part_entry_lba > lun_block_count - array_sectors) {
        return EINVAL;
    }

    /* Step 3 (Pass 1): Stream partition entry array, verify array CRC32,
     * validate every active entry's usable bounds, and locate unique match. */
    uint32_t array_crc = 0U;
    uint32_t matches = 0U;
    uint32_t matched_index = 0U;
    uint64_t matched_first = 0ULL;
    uint64_t matched_last = 0ULL;
    uint64_t matched_blocks = 0ULL;
    uint8_t matched_part_guid[16];
    uint8_t matched_type_guid[16];
    mem_zero(matched_part_guid, sizeof(matched_part_guid));
    mem_zero(matched_type_guid, sizeof(matched_type_guid));

    uint64_t remaining_bytes = array_bytes;
    uint32_t entry_index = 0U;
    const uint32_t entries_per_sector = ROUTE_A_UFS_GPT_SECTOR_BYTES / entry_size;

    for (uint64_t s = 0ULL; s < array_sectors; ++s) {
        const uint64_t sec_lba = part_entry_lba + s;
        err = read_raw(ctx, sec_lba * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES,
                       sector_buf, ROUTE_A_UFS_GPT_SECTOR_BYTES);
        if (err != 0) {
            return err < 0 ? EIO : err;
        }
        const size_t crc_chunk =
            remaining_bytes < (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES
                ? (size_t)remaining_bytes
                : (size_t)ROUTE_A_UFS_GPT_SECTOR_BYTES;
        array_crc = route_a_ufs_crc32_update(array_crc, sector_buf, crc_chunk);
        remaining_bytes -= (uint64_t)crc_chunk;

        for (uint32_t slot = 0U; slot < entries_per_sector && entry_index < num_entries;
             ++slot, ++entry_index) {
            const uint8_t *e = sector_buf + (size_t)slot * (size_t)entry_size;
            const uint8_t *type_guid = e;
            const uint8_t *unique_guid = e + 16;

            if (is_all_zero(type_guid, 16)) {
                continue;
            }
            if (is_all_zero(unique_guid, 16)) {
                return EINVAL;
            }
            const uint64_t first_lba = read_le64(e + 32);
            const uint64_t last_lba = read_le64(e + 40);
            if (first_lba < first_usable_lba || last_lba > last_usable_lba ||
                first_lba > last_lba) {
                return EINVAL;
            }
            const uint64_t blocks = (last_lba - first_lba) + 1ULL;

            int hit = 0;
            if (use_guid) {
                if (mem_equal(unique_guid, selector->part_guid_raw, 16)) {
                    if (use_lba && (first_lba != selector->expected_start_lba ||
                                    blocks != selector->expected_block_count)) {
                        return EINVAL;
                    }
                    hit = 1;
                }
            } else if (use_lba) {
                if (first_lba == selector->expected_start_lba &&
                    blocks == selector->expected_block_count) {
                    hit = 1;
                }
            }

            if (hit) {
                if (matches != 0U) {
                    return EEXIST;
                }
                matches = 1U;
                matched_index = entry_index;
                matched_first = first_lba;
                matched_last = last_lba;
                matched_blocks = blocks;
                mem_copy(matched_part_guid, unique_guid, 16);
                mem_copy(matched_type_guid, type_guid, 16);
            }
        }
    }

    if (array_crc != stored_array_crc) {
        return EINVAL;
    }
    if (matches != 1U) {
        return ENOENT;
    }

    /* Step 4 (Pass 2): Verify matched partition does not overlap ANY other
     * active partition on LUN 0 and re-verify entry-array CRC32 against TOCTOU. */
    uint32_t pass2_crc = 0U;
    remaining_bytes = array_bytes;
    entry_index = 0U;

    for (uint64_t s = 0ULL; s < array_sectors; ++s) {
        const uint64_t sec_lba = part_entry_lba + s;
        err = read_raw(ctx, sec_lba * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES,
                       sector_buf, ROUTE_A_UFS_GPT_SECTOR_BYTES);
        if (err != 0) {
            return err < 0 ? EIO : err;
        }
        const size_t crc_chunk =
            remaining_bytes < (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES
                ? (size_t)remaining_bytes
                : (size_t)ROUTE_A_UFS_GPT_SECTOR_BYTES;
        pass2_crc = route_a_ufs_crc32_update(pass2_crc, sector_buf, crc_chunk);
        remaining_bytes -= (uint64_t)crc_chunk;

        for (uint32_t slot = 0U; slot < entries_per_sector && entry_index < num_entries;
             ++slot, ++entry_index) {
            const uint8_t *e = sector_buf + (size_t)slot * (size_t)entry_size;
            if (is_all_zero(e, 16)) {
                continue;
            }
            if (entry_index == matched_index) {
                continue;
            }
            const uint8_t *other_guid = e + 16;
            const uint64_t other_first = read_le64(e + 32);
            const uint64_t other_last = read_le64(e + 40);
            if (!(other_last < matched_first || other_first > matched_last)) {
                return EINVAL; /* Overlapping partition: fail-closed! */
            }
            if (mem_equal(other_guid, matched_part_guid, 16)) {
                return EEXIST;
            }
        }
    }

    if (pass2_crc != stored_array_crc) {
        return EIO;
    }

    /* Step 5: Final overflow-safe byte range verification. */
    if (matched_blocks == 0ULL ||
        matched_first > lun_block_count ||
        matched_blocks > lun_block_count - matched_first ||
        matched_first > UINT64_MAX / (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES ||
        matched_blocks > UINT64_MAX / (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES) {
        return EINVAL;
    }
    const uint64_t byte_offset = matched_first * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES;
    const uint64_t byte_length = matched_blocks * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES;
    if (byte_length > (uint64_t)INT64_MAX ||
        byte_offset > UINT64_MAX - byte_length ||
        byte_offset + byte_length > lun_bytes) {
        return EINVAL;
    }

    out->mode = (use_guid && use_lba)
                    ? ROUTE_A_UFS_SLICE_MODE_GPT_GUID_AND_LBA
                    : (use_guid ? ROUTE_A_UFS_SLICE_MODE_GPT_GUID
                                : ROUTE_A_UFS_SLICE_MODE_GPT_LBA);
    out->block_size = block_size;
    out->partition_index = matched_index;
    out->lun_block_count = lun_block_count;
    out->start_lba = matched_first;
    out->block_count = matched_blocks;
    out->byte_offset = byte_offset;
    out->byte_length = byte_length;
    mem_copy(out->partition_guid, matched_part_guid, 16);
    mem_copy(out->type_guid, matched_type_guid, 16);
    out->valid = 1U;
    return 0;
}

int
route_a_ufs_slice_read(const struct route_a_ufs_slice *slice,
                       route_a_ufs_raw_read_fn read_raw, void *ctx,
                       uint64_t logical_byte_offset, void *dst,
                       size_t bytes)
{
    if (!slice || slice->valid != 1U ||
        slice->block_size != ROUTE_A_UFS_GPT_SECTOR_BYTES ||
        !read_raw || !dst || bytes == 0U) {
        return EINVAL;
    }
    if ((logical_byte_offset % (uint64_t)ROUTE_A_UFS_GPT_FRONTEND_SECTOR) != 0ULL ||
        (bytes % ROUTE_A_UFS_GPT_FRONTEND_SECTOR) != 0U) {
        return EINVAL;
    }
    /* Defensive invariant check against corrupted/forged slice descriptors. */
    if (slice->lun_block_count == 0ULL ||
        slice->lun_block_count > UINT64_MAX / (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES ||
        slice->block_count == 0ULL ||
        slice->start_lba > slice->lun_block_count ||
        slice->block_count > slice->lun_block_count - slice->start_lba ||
        slice->byte_offset != slice->start_lba * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES ||
        slice->byte_length != slice->block_count * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES) {
        return EINVAL;
    }
    if (logical_byte_offset >= slice->byte_length ||
        (uint64_t)bytes > slice->byte_length - logical_byte_offset) {
        return ERANGE;
    }
    if (logical_byte_offset > UINT64_MAX - slice->byte_offset) {
        return ERANGE;
    }
    const uint64_t raw_offset = slice->byte_offset + logical_byte_offset;
    const uint64_t lun_bytes =
        slice->lun_block_count * (uint64_t)ROUTE_A_UFS_GPT_SECTOR_BYTES;
    if (raw_offset < slice->byte_offset ||
        raw_offset >= lun_bytes ||
        (uint64_t)bytes > lun_bytes - raw_offset) {
        return ERANGE;
    }
    const int err = read_raw(ctx, raw_offset, dst, bytes);
    return err < 0 ? EIO : err;
}
