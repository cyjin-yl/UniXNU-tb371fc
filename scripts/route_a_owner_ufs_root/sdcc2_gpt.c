/* SPDX-License-Identifier: MIT
 * Strict Route A card profile. Validate both GPT copies in one streaming pass.
 * Only the signed APFS extent can become a block provider, never the raw card.
 *
 * The extent is either partition 3 of a dedicated card, or, with an LBA range,
 * a contiguous file inside the basic-data partition that the GUID names. The
 * file system is not parsed: the owner manifest signs every block of the range,
 * so a file that moved or changed fails authentication.
 */
#include "sdcc2.h"
#ifdef KERNEL
#include <libkern/libkern.h>
#include <sys/errno.h>
#else
#include <errno.h>
#include <string.h>
#endif

#define SECTOR 512U
#define ALIGN_LBA 8192U
#define TABLE_SECTORS 32U
#define FILE_ALIGN_LBA 8U /* VerifiedRoot hashes 4 KiB blocks */

static uint32_t le32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
    return le32(p) | (uint64_t)le32(p + 4) << 32;
}

static int header(uint8_t *p, uint64_t n, int backup)
{
    uint32_t crc = le32(p + 16);
    memset(p + 16, 0, 4);
    return !memcmp(p, "EFI PART", 8) && le32(p + 8) == 0x10000 && le32(p + 12) == 92 &&
        !le32(p + 20) && le64(p + 24) == (backup ? n - 1 : 1) &&
        le64(p + 32) == (backup ? 1 : n - 1) &&
        /* 34 is the least. Partitioning tools often write 2048 (sfdisk). */
        le64(p + 40) >= 34 && le64(p + 40) <= ALIGN_LBA &&
        le64(p + 48) >= le64(p + 40) && le64(p + 48) <= n - 34 && (le64(p + 56) || le64(p + 64)) &&
        le64(p + 72) == (backup ? n - 33 : 2) && le32(p + 80) == 128 &&
        le32(p + 84) == 128 && route_a_ufs_crc32(p, 92) == crc;
}

int sdcc2_slice_open(route_a_ufs_raw_read_fn read, void *ctx, uint64_t n,
                     const struct route_a_ufs_slice_selector *selector, uint8_t scratch[1024],
                     struct route_a_ufs_slice *out)
{
    static const uint8_t types[3][16] = {
        {0xa2,0xa0,0xd0,0xeb,0xe5,0xb9,0x33,0x44,0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7},
        {0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b},
        {0xef,0x57,0x34,0x7c,0x00,0x00,0xaa,0x11,0xaa,0x11,0x00,0x30,0x65,0x43,0xec,0xac},
    };
    static const uint8_t zero[128] = {0};
    if (!out) return EINVAL;
    memset(out, 0, sizeof(*out));
    if (!read || !selector || !selector->has_part_guid || !scratch ||
        n < 4 * ALIGN_LBA || n > (1ULL << 32)) return EINVAL;
    const uint8_t *guid = selector->part_guid_raw;
    const int file = selector->has_lba_range != 0;
    const uint64_t first = selector->expected_start_lba, count = selector->expected_block_count;
    if (file && (!count || first % FILE_ALIGN_LBA || count % FILE_ALIGN_LBA ||
                 first >= n || count > n - first)) return EINVAL;
    unsigned holder = 0, holders = 0;
    uint8_t *a = scratch, *b = scratch + SECTOR;
    if (read(ctx, 0, a, SECTOR)) return EIO;
    if (a[510] != 0x55 || a[511] != 0xaa || a[450] != 0xee || le32(a + 454) != 1 ||
        le32(a + 458) != n - 1 || memcmp(a + 462, zero, 48)) return EINVAL;
    if (read(ctx, SECTOR, a, SECTOR) || read(ctx, (n - 1) * SECTOR, b, SECTOR)) return EIO;
    if (!header(a, n, 0) || !header(b, n, 1) || memcmp(a + 40, b + 40, 32) ||
        le32(a + 88) != le32(b + 88)) return EINVAL;
    const uint32_t expected = le32(a + 88);
    uint32_t crc = 0;
    uint64_t start = 0, next = ALIGN_LBA;
    for (unsigned i = 0; i < TABLE_SECTORS; i++) {
        if (read(ctx, (2 + i) * SECTOR, a, SECTOR) ||
            read(ctx, (n - 33 + i) * SECTOR, b, SECTOR)) return EIO;
        if (memcmp(a, b, SECTOR)) return EINVAL;
        crc = route_a_ufs_crc32_update(crc, a, SECTOR);
        for (unsigned j = 0; j < 4; j++) {
            const uint8_t *p = a + 128 * j;
            if (file) {
                if (!memcmp(p, zero, 16)) continue;
                const uint64_t from = le64(p + 32), to = le64(p + 40);
                if (from < 34 || from > to || to > n - 34) return EINVAL;
                if (!memcmp(guid, p + 16, 16)) {
                    if (memcmp(p, types[0], 16) || first < from || first + count - 1 > to) return EINVAL;
                    holder = i * 4 + j;
                    holders++;
                } else if (first <= to && from < first + count) {
                    return EINVAL;
                }
                continue;
            }
            if (i || j == 3) {
                if (memcmp(p, zero, 128)) return EINVAL;
                continue;
            }
            if (memcmp(p, types[j], 16) || !memcmp(p + 16, zero, 16)) return EINVAL;
            for (unsigned k = 0; k < j; k++) {
                if (!memcmp(p + 16, a + 128 * k + 16, 16)) return EINVAL;
            }
            start = le64(p + 32);
            const uint64_t end = le64(p + 40);
            if (start < next || start > end || end > n - 34 ||
                start % ALIGN_LBA || (end + 1) % ALIGN_LBA) return EINVAL;
            next = end + 1;
            if (j == 2 && memcmp(guid, p + 16, 16)) return ENOENT;
        }
    }
    if (crc != expected) return EINVAL;
    if (file) {
        if (holders != 1) return holders ? EINVAL : ENOENT;
        start = first;
        next = first + count;
    }
    out->mode = file ? ROUTE_A_UFS_SLICE_MODE_GPT_GUID_AND_LBA : ROUTE_A_UFS_SLICE_MODE_GPT_GUID;
    out->block_size = SECTOR;
    out->partition_index = file ? holder : 2;
    out->lun_block_count = n;
    out->start_lba = start;
    out->block_count = next - start;
    out->byte_offset = start * SECTOR;
    out->byte_length = (next - start) * SECTOR;
    memcpy(out->partition_guid, guid, 16);
    memcpy(out->type_guid, types[file ? 0 : 2], 16);
    out->valid = 1;
    return 0;
}

int sdcc2_data_partition(route_a_ufs_raw_read_fn read, void *ctx, const struct route_a_ufs_slice *root, uint8_t scratch[512],
                         uint64_t *first, uint64_t *count)
{
    static const uint8_t apfs[16] = {0xef,0x57,0x34,0x7c,0x00,0x00,0xaa,0x11,0xaa,0x11,0x00,0x30,0x65,0x43,0xec,0xac};
    if (!read || !root || root->valid != 1 || !scratch || !first || !count) return EINVAL;
    const uint64_t n = root->lun_block_count, used = root->start_lba;
    unsigned found = 0;
    uint64_t start = 0, blocks = 0;
    for (unsigned i = 0; i < TABLE_SECTORS; i++) {
        if (read(ctx, (2 + i) * SECTOR, scratch, SECTOR)) return EIO;
        for (unsigned j = 0; j < 4; j++) {
            const uint8_t *p = scratch + 128 * j;
            unsigned k = 0;
            while (k < sizeof(SDCC2_DATA_NAME) && p[56 + 2 * k] == (uint8_t)SDCC2_DATA_NAME[k] && !p[57 + 2 * k]) k++;
            if (k != sizeof(SDCC2_DATA_NAME) || memcmp(p, apfs, 16)) continue;
            const uint64_t from = le64(p + 32), to = le64(p + 40);
            if (from < 34 || from > to || to > n - 34 || from % FILE_ALIGN_LBA || (to + 1) % FILE_ALIGN_LBA) return EINVAL;
            if (from < used + root->block_count && used <= to) return EINVAL;
            start = from;
            blocks = to - from + 1;
            found++;
        }
    }
    if (found != 1) return found ? EINVAL : ENOENT;
    *first = start;
    *count = blocks;
    return 0;
}

int sdcc2_slice_read(const struct route_a_ufs_slice *s, route_a_ufs_raw_read_fn read,
                     void *ctx, uint64_t offset, void *dst, size_t bytes)
{
    const uint64_t align = s && s->mode == ROUTE_A_UFS_SLICE_MODE_GPT_GUID_AND_LBA ?
        FILE_ALIGN_LBA : ALIGN_LBA;
    if (!s || s->valid != 1 || !read || !dst || !bytes || bytes % SECTOR || offset % SECTOR ||
        (s->mode != ROUTE_A_UFS_SLICE_MODE_GPT_GUID &&
         s->mode != ROUTE_A_UFS_SLICE_MODE_GPT_GUID_AND_LBA) || s->block_size != SECTOR ||
        s->lun_block_count > (1ULL << 32) || s->start_lba < 34 ||
        s->start_lba % align || s->block_count % align ||
        s->start_lba >= s->lun_block_count || s->lun_block_count - s->start_lba <= 33 ||
        s->block_count > s->lun_block_count - s->start_lba - 33 ||
        s->byte_offset != s->start_lba * SECTOR || s->byte_length != s->block_count * SECTOR)
        return EINVAL;
    if (offset >= s->byte_length || bytes > s->byte_length - offset) return ERANGE;
    return read(ctx, s->byte_offset + offset, dst, bytes) ? EIO : 0;
}
