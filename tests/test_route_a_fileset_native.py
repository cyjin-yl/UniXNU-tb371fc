"""Relocation semantics for the ordinary ARM64 fileset input path."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_fileset_native import MASK64, metadata, offset_fixups
from relink_route_a_fileset import FLAGS, relink_command

BASE = 0xfffffff007004000
CHAIN = 0x2000
SEG_STARTS = CHAIN + 28 + 16


def fixture(value=0x1080, start=0x100, page_size=4096, data_pages=1):
    """Two mapped pages plus linkedit; no proprietary input or host toolchain."""
    data = bytearray((data_pages + 2) * page_size)
    chain = (data_pages + 1) * page_size
    seg_starts = chain + 44
    commands = []
    for name, at, protection in ((b"__TEXT", 0, 5), (b"__DATA", page_size, 3),
                                 (b"__LINKEDIT", chain, 1)):
        segment_size = page_size * data_pages if name == b"__DATA" else page_size
        commands.append(struct.pack("<II16s4Q4I", 0x19, 72, name, BASE + at,
                                    segment_size, at, segment_size, protection, protection, 0, 0))
    blob_size = 66 + 2 * data_pages
    commands += [struct.pack("<4I", 0x80000034, 16, chain, blob_size),
                 struct.pack("<4I", 0x1e, 16, chain + 0x100, 8)]
    header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 2,
                         len(commands), sum(map(len, commands)), 0x200001, 0)
    data[:32 + sum(map(len, commands))] = header + b"".join(commands)
    struct.pack_into("<7I", data, chain, 0, 28, blob_size, blob_size, 0, 0, 0)
    struct.pack_into("<4I", data, chain + 28, 3, 0, 16, 0)
    struct.pack_into("<IHHQIH", data, seg_starts, 22 + 2 * data_pages, page_size, 6, page_size, 0, data_pages)
    struct.pack_into("<" + str(data_pages) + "H", data, seg_starts + 22, start, *([0xffff] * (data_pages - 1)))
    if 0 <= start and start + 8 <= page_size * data_pages:
        struct.pack_into("<Q", data, page_size + start, value)
    data[chain + 0x100] = 0x7f
    return data


class FixupTests(unittest.TestCase):
    def test_native_metadata_and_target(self):
        data = fixture()
        self.assertEqual(offset_fixups(data), {BASE + 0x1100: (BASE + 0x1080, 0, None, None, None)})
        result = metadata(data)
        self.assertEqual((result["pointer_format"], result["rebase_sites"],
                          result["authenticated_sites"]), (6, 1, 0))
        self.assertFalse(result["boot_verified"])

    def test_high8_added_before_slide_and_64_bit_wrap(self):
        data = fixture(0x1080 | (0xab << 36))
        target = (BASE + 0x1080 + (0xab << 56)) & MASK64
        self.assertEqual(offset_fixups(data)[BASE + 0x1100], (target, 0, None, None, None))

    def test_next_has_twelve_bits_and_four_byte_stride(self):
        data = fixture(0x4080 | (0x802 << 51), page_size=16384)
        struct.pack_into("<Q", data, 0x6108, 0x4090)
        self.assertEqual(set(offset_fixups(data)), {BASE + 0x4100, BASE + 0x6108})

    def test_binds_reserved_bits_and_non_native_formats_rejected(self):
        for value in (1 << 63, 1 << 44, 1 << 50):
            with self.subTest(value=value), self.assertRaises(ValueError):
                offset_fixups(fixture(value))
        for fmt in (2, 7, 8):
            data = fixture()
            struct.pack_into("<H", data, SEG_STARTS + 6, fmt)
            with self.subTest(fmt=fmt), self.assertRaises(ValueError):
                offset_fixups(data)

    def test_page_start_and_chain_must_stay_inside_page(self):
        for start, value in ((4092, 0), (0x101, 0), (0x8000, 0), (0x100, 0x400 << 51)):
            with self.subTest(start=start, value=value), self.assertRaises(ValueError):
                offset_fixups(fixture(value, start))

    def test_kernel_pointer_may_straddle_within_its_segment(self):
        data = fixture(start=4092, data_pages=2)
        self.assertEqual(offset_fixups(data), {BASE + 0x1ffc: (BASE + 0x1080, 0, None, None, None)})
        # A following chain site must start on the original page, even when
        # enough file-backed segment bytes exist on the next page.
        struct.pack_into("<Q", data, 0x1ffc, 0x1080 | (1 << 51))
        with self.assertRaises(ValueError):
            offset_fixups(data)

    def test_segment_starts_bounds_and_mapping(self):
        for offset, fmt, value in ((CHAIN + 28 + 8, "<I", 4),
                                    (SEG_STARTS, "<I", 22),
                                    (SEG_STARTS + 8, "<Q", 0x2000),
                                    (SEG_STARTS + 20, "<H", 2),
                                    (CHAIN + 16, "<I", 1)):
            data = fixture()
            struct.pack_into(fmt, data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                offset_fixups(data)

    def test_missing_relocations_and_arm64e_are_rejected(self):
        data = fixture(start=0xffff)
        self.assertEqual(offset_fixups(data), {})
        with self.assertRaises(ValueError):
            metadata(data)
        struct.pack_into("<I", data, 8, 2)
        with self.assertRaises(ValueError):
            offset_fixups(data)


class LinkCommandTests(unittest.TestCase):
    def setUp(self):
        self.argv = ["clang++", "-arch", "arm64", "-Wl,-pie", "-Wl,-static",
                     "-filelist", "/verified/objects", "/verified/corecrypto.a",
                     "-Wl,-map,/old/map", "-o", "/old/kernel"]

    def test_preserves_input_order_and_architecture(self):
        actual = relink_command(self.argv, Path("/new"))
        expected = self.argv[:-3] + ["-Wl,-map,/new/kernel.map", "-o", "/new/kernel.fileset-input.macho"]
        self.assertEqual(actual, expected + list(FLAGS))
        self.assertEqual(self.argv[-1], "/old/kernel")

    def test_ambiguous_or_conflicting_recipe_rejected(self):
        invalid = [self.argv + ["-arch", "arm64e"], self.argv + ["-o", "other"],
                   self.argv + ["-Wl,-no_fixup_chains"], self.argv + [FLAGS[0]],
                   self.argv + ["-Wl,-threaded_starts"], self.argv + ["-Wl,-map,other"]]
        for argv in invalid:
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                relink_command(argv, Path("/new"))


if __name__ == "__main__":
    unittest.main()
