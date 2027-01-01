# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The kernel's reader of a hash table on the card, against what hash_table.py writes."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
UFS = ROOT / "scripts/route_a_owner_ufs_root"
sys.path.insert(0, str(ROOT / "scripts/route_a_owner_ram_root"))
import hash_table  # noqa: E402

SHIM = r"""
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <vector>
#include "hash_table.h"
#ifndef EAUTH
#define EAUTH 1001
#endif
constexpr size_t VR_BLOCK_BYTES = 4096;
enum { VR_OK, VR_BLOCK };
struct vr_view { const uint8_t *hashes; uint64_t image_bytes, block_count; uint8_t volume_uuid[16]; } gVerifiedView;
static int vr_xnu_crypto;
static std::vector<uint8_t> card, good;
static uint64_t tableAt;
struct IOLock { int held; };
static IOLock *IOLockAlloc() { return new IOLock{0}; }
static void IOLockLock(IOLock *l) { assert(!l->held++); }
static void IOLockUnlock(IOLock *l) { assert(!--l->held); }
#define IOMalloc malloc
#define IOFree(p, n) free(p)
#define IOMallocZeroData(n) calloc(1, n)
#define IOLog(...) ((void)0)
static unsigned reads;
static int failRead;
static int sliceRead(uint64_t at, void *bytes, size_t n) {
    assert(at + n <= card.size());
    ++reads;
    if (failRead) return EIO;
    memcpy(bytes, card.data() + at, n);
    return 0;
}
/* A block of the table is what the manifest signed; a block of the root starts with its number, and its real hash is in `good`. */
static int vr_verify_block(const vr_view *view, uint64_t index, const uint8_t *data, size_t n, int *) {
    assert(n == VR_BLOCK_BYTES && index < view->block_count);
    if (view == &gVerifiedView) return memcmp(data, good.data() + tableAt + index * n, n) ? VR_BLOCK : VR_OK;
    uint64_t block;
    memcpy(&block, data, 8);
    return memcmp(view->hashes, good.data() + tableAt + n + block * 32, 32) ? VR_BLOCK : VR_OK;
}
struct Slice {} gActiveSlice;
static uint64_t gRootBytes;
/* STATE */
/* CODE */
static std::vector<uint8_t> load(const char *name) {
    FILE *f = fopen(name, "rb");
    assert(f);
    fseek(f, 0, SEEK_END);
    std::vector<uint8_t> v(ftell(f));
    rewind(f);
    assert(fread(v.data(), 1, v.size(), f) == v.size());
    fclose(f);
    return v;
}
int main(int, char **argv) {
    good = card = load(argv[1]);
    const uint64_t root = strtoull(argv[2], nullptr, 10), table = tb_table_bytes(root), blocks = root / 4096;
    tableAt = card.size() - table;
    gVerifiedView.hashes = card.data();
    gVerifiedView.image_bytes = table;
    gVerifiedView.block_count = table / 4096;
    for (int i = 0; i < 16; ++i) gVerifiedView.volume_uuid[i] = i + 1;
    gVerifiedView.volume_uuid[3] ^= 1;      // another volume's table
    assert(openHashTable(card.size()) == EAUTH && !gTableAt);
    gVerifiedView.volume_uuid[3] ^= 1;
    card[tableAt + 8] ^= 1;                 // another size
    assert(openHashTable(card.size()) == EAUTH && !gTableAt);
    card = good;
    assert(openHashTable(card.size()) == 0 && gRootBytes == root && gTableAt == tableAt);
    reads = 0;
    for (uint64_t i = 0; i < blocks; ++i) assert(verifyRootBlock(i, card.data() + i * 4096) == 0);
    assert(reads == (blocks + 511) / 512);  // each group once
    assert(verifyRootBlock(1, card.data()) == -1);
    memset(gHashGroups, 0, kHashGroups * sizeof(HashGroup));
    card[tableAt + 4096 + 32 * 600] ^= 1;   // the second group is no longer the owner's
    assert(verifyRootBlock(600, card.data() + 600 * 4096) == -1 && verifyRootBlock(0, card.data()) == 0);
    card = good;
    assert(verifyRootBlock(600, card.data() + 600 * 4096) == 0);
    gHashGroups[0].number = 0;
    failRead = 1;
    assert(verifyRootBlock(0, card.data()) == EIO);
    failRead = 0;
    assert(verifyRootBlock(0, card.data()) == 0);
    const uint8_t uuid[16] = {};
    assert(!tb_table_root_bytes(card.data(), table, card.size(), uuid) && !tb_table_bytes(4097) && !tb_table_bytes(0));
}
"""


class HashTable(unittest.TestCase):
    def test_reader_and_writer(self):
        source = (UFS / "ufs_normal_root.cpp").read_text()
        state = source[source.index("struct HashGroup {"):source.index("// Route even incomplete")]
        code = source[source.index("static int openHashTable"):source.index("static int openVerifiedManifest")]
        volume = uuid.UUID(bytes=bytes(range(1, 17)))
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "t.cpp").write_text(SHIM.replace("/* STATE */", state).replace("/* CODE */", code))
            subprocess.run(["c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-missing-field-initializers", "-fsanitize=undefined",
                            "-fno-sanitize-recover=all", "-I", UFS, work / "t.cpp", "-o", work / "t"], check=True)
            for blocks in (1023, 1024, 1025, 3000):
                image = work / "root.raw"
                image.write_bytes(b"".join(struct.pack("<Q", i) * 512 for i in range(blocks)))
                table = hash_table.table(image, volume, 2)
                self.assertEqual(table[4096 + 32 * 5:][:32], hashlib.sha256(struct.pack("<Q", 5) * 512).digest())
                size = hash_table.append(image, table)
                self.assertEqual((size % (4 << 20), image.stat().st_size), (0, size))
                subprocess.run([work / "t", image, str(blocks * 4096)], check=True)


if __name__ == "__main__":
    unittest.main()
