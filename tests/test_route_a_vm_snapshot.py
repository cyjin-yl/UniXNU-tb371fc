"""Authored page tables test the bounded decoder, without a guest or Apple data."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import route_a_vm_snapshot as M


class PageTableReadback(unittest.TestCase):
    def fixture(self):
        base, physical = 0xfffffff007004000, 0x50004000
        global_base, table_base, table_physical = 0xfffffff007e00000, 0xfffffff033000000, 0x51000000
        symbols = {name: global_base + i * 8 for i, name in enumerate(M.GLOBALS)}
        symbols["_ptov_table"] = global_base + 0x100
        globals_data = bytearray(4096)
        values = {"_cpu_tte": table_base, "_cpu_ttep": table_physical,
                  "_gPhysBase": physical, "_gVirtBase": base, "_real_phys_size": 0x10000000}
        for name, value in values.items():
            struct.pack_into("<Q", globals_data, symbols[name] - global_base, value)
        struct.pack_into("<3Q", globals_data, 0x100, table_physical, table_base, 0x10000)
        tables = [bytearray(4096) for _ in range(3)]
        struct.pack_into("<Q", tables[0], ((base >> 30) & 255) * 8, table_physical + 4096 | 3)
        l2_slot = ((base >> 21) & 511) * 8
        struct.pack_into("<Q", tables[1], l2_slot, table_physical + 8192 | 3)
        geometry = dict(start=base, end=base + 32 * 4096,
                        native_start=base + 12 * 4096, native_end=base + 28 * 4096)
        for i in range(32):
            flags = M.PXN | M.UXN | 0x683 | (M.HINT if 12 <= i < 28 else 0)
            struct.pack_into("<Q", tables[2], (((base >> 12) & 511) + i) * 8, physical + i * 4096 | flags)
        buffers = {global_base: globals_data, **{table_base + i * 4096: b for i, b in enumerate(tables)}}
        def read(address, size, _):
            for start, data in buffers.items():
                if start <= address and address + size <= start + len(data):
                    return bytes(data[address - start:address - start + size])
            self.fail("read escaped authored table/global buffers")
        return read, symbols, geometry, tables, l2_slot

    def test_exact_rnx_and_preserved_contiguous_group(self):
        read, symbols, geometry, _, _ = self.fixture()
        before = M.snapshot(read, symbols, geometry)
        after = M.snapshot(read, symbols, geometry)
        result = M.verify_final(before, after)
        self.assertEqual(result["checked_pages"], 32)
        self.assertEqual(result["preserved_hinted_pages"], 16)
        after["pages"][0]["ap"] = 0
        with self.assertRaisesRegex(ValueError, "not RNX"):
            M.verify_final(before, after)

    def test_valid_l2_block_does_not_assume_an_l3_table(self):
        read, symbols, geometry, tables, slot = self.fixture()
        struct.pack_into("<Q", tables[1], slot, 0x50000000 | M.PXN | M.UXN | 0x681)
        result = M.snapshot(read, symbols, geometry)
        self.assertEqual(result["table_count"], 2)
        self.assertTrue(all(p["level"] == 2 for p in result["pages"]))

    def test_absent_or_unowned_next_table_is_rejected(self):
        for descriptor, message in ((0, "not a present"), (0x70000003, "outside observed")):
            read, symbols, geometry, tables, slot = self.fixture()
            struct.pack_into("<Q", tables[1], slot, descriptor)
            with self.subTest(descriptor=descriptor), self.assertRaisesRegex(ValueError, message):
                M.snapshot(read, symbols, geometry)


if __name__ == "__main__":
    unittest.main()
