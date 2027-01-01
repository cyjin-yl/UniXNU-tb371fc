/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef TB371FC_HASH_TABLE_H
#define TB371FC_HASH_TABLE_H
/* A large root's block hashes on the card instead of in memory (scripts/route_a_owner_ram_root/hash_table.py writes them).
 *
 *     [root image][gap][first block: TbTableHead][SHA-256 of every 4 KiB block of the root]
 *
 * The table ends where the root's range on the card ends. The owner's signed VROOT01 manifest names the blocks of the table, not of the root,
 * so it is 1/128 of the size. A table block is checked against the manifest when it is read, and a block of the root against its table block. */
#include <stdint.h>
#include <string.h>

struct TbTableHead {
    char magic[8];
    uint64_t image_bytes;   /* of the root, little endian */
    uint8_t volume_uuid[16];
};

enum : uint64_t { kTbBlock = 4096, kTbHashes = kTbBlock / 32, kTbGroup = 4 };   /* a group is what is read at once: 2 MiB of the root */

/* 0 when `bytes` is no possible size. */
static inline uint64_t tb_table_bytes(uint64_t bytes)
{
    const uint64_t blocks = bytes / kTbBlock;
    return !bytes || bytes % kTbBlock || bytes > INT64_MAX ? 0 : (1 + (blocks + kTbHashes - 1) / kTbHashes) * kTbBlock;
}

/* The size of the root that the (already verified) first table block describes, or 0. */
static inline uint64_t tb_table_root_bytes(const uint8_t block[kTbBlock], uint64_t table, uint64_t range, const uint8_t uuid[16])
{
    struct TbTableHead head;
    memcpy(&head, block, sizeof(head));
    if (memcmp(head.magic, "TBHASH01", 8) || memcmp(head.volume_uuid, uuid, 16) || table >= range ||
        head.image_bytes > range - table || tb_table_bytes(head.image_bytes) != table) {
        return 0;
    }
    return head.image_bytes;
}

/* Where the hash of a root block is: its group of table blocks, and the offset in the group. */
static inline void tb_table_place(uint64_t block, uint64_t *group, uint64_t *offset)
{
    *group = block / (kTbHashes * kTbGroup);
    *offset = block % (kTbHashes * kTbGroup) * 32;
}
#endif
