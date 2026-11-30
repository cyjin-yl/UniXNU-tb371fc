"""Metadata-backed selector pools use exact records, never an RX-gap sweep."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'tests'))
from arm64_lowering.proof import expected_inventory
from route_a_zeta import zeta_dyld_cache as dc
from test_route_a_proof import BASE, cache_bytes, module

NAME = '/usr/lib/test0.dylib'
TEXT, STUB = BASE + 0x400, BASE + 0x1000


def fixture():
    data = cache_bytes()
    # RX image/stubs and an independent read-only LINKEDIT mapping.
    struct.pack_into('<II', data, 0x10, 0x200, 2)
    struct.pack_into('<QQQII', data, 0x200, BASE, 0x2000, 0x1000, 5, 5)
    struct.pack_into('<QQQII', data, 0x220, BASE + 0x8000, 0x1000, 0x3000, 1, 1)
    text = struct.pack('<2I16s4Q4I', 0x19, 152, b'__TEXT', BASE, 0x1000,
                       0x1000, 0x1000, 5, 5, 1, 0)
    text += struct.pack('<16s16s2Q8I', b'__text', b'__TEXT', TEXT, 4,
                        0x1400, 2, 0, 0, 0x80000400, 0, 0, 0)
    linkedit = struct.pack('<2I16s4Q4I', 0x19, 72, b'__LINKEDIT', BASE + 0x8000,
                           0x1000, 0x3000, 0x1000, 1, 1, 0, 0)
    name = NAME.encode() + b'\0'
    id_size = (24 + len(name) + 7) & ~7
    identity = struct.pack('<6I', 0xd, id_size, 24, 0, 1, 1) + name
    identity = identity.ljust(id_size, b'\0')
    commands = text + linkedit + struct.pack('<4I', 0x26, 16, 0x3000, 3) + identity
    data[0x1000:0x2000] = b'\0' * 0x1000
    struct.pack_into('<8I', data, 0x1000, 0xfeedfacf, 0x0100000c, 2, 6,
                     4, len(commands), 0x80000000, 0)
    data[0x1020:0x1020 + len(commands)] = commands
    struct.pack_into('<I', data, 0x1400, 0xd65f0fff)
    data[0x3000:0x3003] = b'\x80\x08\0'
    # ObjC v4 header -> (count, cache-relative array offset) -> image offset.
    struct.pack_into('<QQ', data, 0x1d0, 0x200, 136)
    struct.pack_into('<II', data, 0x1200, 4, 7)
    struct.pack_into('<Q', data, 0x1280, 0x300)
    struct.pack_into('<QQQ', data, 0x1300, 1, 0x310, 0)
    for i in range(2):
        pc = STUB + 16 * i
        branch = 0x14000000 | (((TEXT - (pc + 8)) // 4) & 0x03ffffff)
        # ADRP x1,#BASE; ADD x1,x1,#0x500+i; B TEXT; BRK #1.
        struct.pack_into('<4I', data, 0x2000 + 16 * i,
                         0xf0ffffe1, 0x91000021 | ((0x500 + i) << 10), branch, 0xd4200020)
    return data


class ObjCSelectorPoolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'dyld_shared_cache_arm64e'

    def cache(self, data):
        self.path.write_bytes(data)
        cache = dc.Cache(self.path)
        for member in cache.files:
            self.addCleanup(member.close)
        return cache

    def image(self, data):
        return dc.Image(self.cache(data), BASE, NAME)

    def reject_image(self, data, message):
        with self.assertRaisesRegex(ValueError, message):
            self.image(data)

    def test_exact_records_extend_existing_owner_and_exclude_zero_padding(self):
        image = self.image(fixture())
        sections = image.instruction_sections()
        self.assertEqual([(s['addr'], s['size']) for s in sections], [(TEXT, 4), (STUB, 32)])
        self.assertEqual(image.cache.objc_msgsend_images, {BASE})
        self.assertEqual(image.stub_entries(), {STUB, STUB + 16})
        regions = expected_inventory(image.cache)['images'][NAME]['regions']
        self.assertEqual(regions[-1], dict(address=STUB, offset=0x2000, size=32))

    def test_cache_proof_follows_stub_to_original_declared_function(self):
        image = self.image(fixture())
        prover = module('prove-zeta-dyld-cache')
        sections = image.instruction_sections()
        empty = np.empty(0, dtype=np.uint64)
        prover.init(image.cache, [(s['addr'], s['addr'] + s['size']) for s in sections],
                    empty, Path(self.temp.name), guard_targets=empty)
        result = prover.prove_code(image.cache, sections, *image.roots(),
                                   [('stub', image.stub_entries())], NAME)
        self.assertEqual(result['unproven'], [])
        self.assertEqual(result['unlowerable'], [])
        self.assertEqual(result['reached'], [])
        self.assertEqual([edit[:4] for edit in result['edits']],
                         [(TEXT, 0x1400, 0xd65f0fff, 0xd65f03c0)])

    def test_no_metadata_never_turns_same_rx_bytes_into_code(self):
        data = fixture()
        struct.pack_into('<QQ', data, 0x1d0, 0, 0)
        image = self.image(data)
        self.assertEqual(image.selector_sections, [])
        self.assertEqual(image.stub_entries(), set())
        self.assertEqual(len(image.instruction_sections()), 1)

    def test_only_known_legacy_or_v4_layouts_are_admitted(self):
        for version, size in ((1, 56), (2, 72)):
            data = fixture()
            struct.pack_into('<I', data, 0x1200, version)
            struct.pack_into('<Q', data, 0x1d8, size)
            self.assertFalse(self.cache(data).objc_msgsend_images)
        for version, size in ((3, 136), (5, 136), (4, 128), (2, 136)):
            data = fixture()
            struct.pack_into('<I', data, 0x1200, version)
            struct.pack_into('<Q', data, 0x1d8, size)
            with self.subTest(version=version, size=size), self.assertRaisesRegex(ValueError, 'layout'):
                self.cache(data)

    def test_count_is_bounded_and_nonzero(self):
        for count in (0, 4097, 0xffffffffffffffff):
            data = fixture()
            struct.pack_into('<Q', data, 0x1300, count)
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, 'image count'):
                self.cache(data)

    def test_array_must_stay_in_its_mapping(self):
        data = fixture()
        struct.pack_into('<Q', data, 0x1308, 0x1ffc)
        with self.assertRaisesRegex(ValueError, 'crosses a mapping'):
            self.cache(data)

    def test_duplicate_or_undeclared_images_are_not_allowed(self):
        data = fixture()
        struct.pack_into('<QQQQ', data, 0x1300, 2, 0x310, 0, 0)
        with self.assertRaisesRegex(ValueError, 'duplicate or undeclared'):
            self.cache(data)
        data = fixture()
        struct.pack_into('<Q', data, 0x1310, 4)
        with self.assertRaisesRegex(ValueError, 'duplicate or undeclared'):
            self.cache(data)

    def test_pool_requires_matching_dylib_identity(self):
        data = fixture()
        data[0x1000 + 32 + 152 + 72 + 16 + 24] = ord('X')
        self.reject_image(data, 'identity differs')

    def test_writable_pool_is_not_admitted(self):
        data = fixture()
        struct.pack_into('<II', data, 0x200 + 24, 7, 7)
        self.reject_image(data, 'read/execute only')

    def test_extent_must_be_record_aligned(self):
        data = fixture()
        struct.pack_into('<Q', data, 0x1000 + 32 + 32, 0x1004)
        self.reject_image(data, 'extent')

    def test_bad_record_operands_opcodes_or_padding_fail_closed(self):
        mutations = [(0, 0xf0ffffe0), (4, 0x91140000), (4, 0x91540021),
                     (8, 0x94000000), (12, 0xd503201f), (12, 0xdac147f1)]
        for at, word in mutations:
            data = fixture()
            struct.pack_into('<I', data, 0x2000 + at, word)
            with self.subTest(at=at, word=hex(word)):
                self.reject_image(data, 'unsupported selector-stub record')

    def test_zero_gap_or_nonzero_tail_is_not_swept_as_code(self):
        data = fixture()
        data[0x2000:0x2010] = b'\0' * 16
        self.reject_image(data, 'interrupted')
        data = fixture()
        struct.pack_into('<I', data, 0x2040, 0xd65f0fff)
        self.reject_image(data, 'interrupted')

    def test_branch_targets_must_agree_and_be_actual_function_starts(self):
        data = fixture()
        word = struct.unpack_from('<I', data, 0x2018)[0]
        struct.pack_into('<I', data, 0x2018, word + 1)
        self.reject_image(data, 'different branch targets')
        data = fixture()
        for at in (0x2008, 0x2018):
            struct.pack_into('<I', data, at, struct.unpack_from('<I', data, at)[0] + 1)
        self.reject_image(data, 'lacks a declared function')

    def test_following_image_cannot_be_absorbed(self):
        data = fixture()
        struct.pack_into('<I', data, 0x1c4, 2)
        struct.pack_into('<QQQI', data, 0x320, BASE + 0x1800, 0, 0, 0x440)
        data[0x440:0x44b] = b'/lib/next\0\0'
        self.reject_image(data, 'overlaps another image')


if __name__ == '__main__':
    unittest.main()
