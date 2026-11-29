"""Copy elision preserves CFG transactions and complete slide-v5 targets.

Only authored A64 instructions and cache metadata are used. These tests do not
partition an owner, add proof roots, or execute a guest.
"""
from contextlib import contextmanager
from pathlib import Path
import struct
import sys
import tempfile
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'tests'))
from route_a_zeta import zeta_dyld_cache as dc
from route_a_zeta import zeta_userland_code as code
from test_route_a_proof import BASE, cache_bytes

NOP, RETAB = 0xD503201F, 0xD65F0FFF
EXTERNAL = BASE + 0x100000


def branch(pc, target, *, link=False):
    displacement = target - pc
    if displacement % 4 or not -(1 << 27) <= displacement < 1 << 27:
        raise ValueError('authored branch displacement out of range')
    return (0x94000000 if link else 0x14000000) | ((displacement // 4) & 0x03FFFFFF)


def cfg_fixture():
    data = bytearray(0xB0)
    values = {0: NOP, 4: RETAB,
              0x10: branch(BASE + 0x10, BASE + 0x30, link=True), 0x14: RETAB,
              0x30: NOP, 0x34: RETAB,
              0x50: branch(BASE + 0x50, BASE), 0x60: RETAB,
              0x70: NOP, 0x74: 0,
              # The external edge is visited first; the queued UDF branch then
              # invalidates this entire tentative root and must roll it back.
              0x80: 0xB4000080,  # cbz x0, +16
              0x84: branch(BASE + 0x84, EXTERNAL), 0x90: 0,
              0xA0: branch(BASE + 0xA0, EXTERNAL)}
    for at, word in values.items():
        struct.pack_into('<I', data, at, word)
    sections = [dict(addr=BASE, offset=0, size=len(data))]
    return data, sections


def cfg_observation(module, *, roots='grades', cover_external=True):
    data, sections = cfg_fixture()
    insns = module.decode(data, sections)
    coverage = dc.Coverage([(EXTERNAL, EXTERNAL + 4)] if cover_external else [])

    def offset(address, length):
        at = address - BASE
        if at < 0 or length < 0 or at + length > len(data):
            raise ValueError('authored access outside owner')
        return at

    if roots == 'grades':
        strong = {BASE}
        weak = {BASE + n for n in (0x10, 0x30, 0x50, 0x60, 0x70)}
        pointers, ordered = {BASE + 0x10}, [('landing', {BASE + 0x50})]
    elif roots in ('rollback', 'external'):
        strong = set()
        weak = {BASE + (0x80 if roots == 'rollback' else 0xA0)}
        pointers, ordered = set(), []
    else:
        raise ValueError('unknown authored root case')
    result = module.prove_roots(insns, data, offset, strong, weak, strong | weak,
                                pointers, ordered, coverage, gaps=True,
                                section_ends={BASE + len(data)})
    return dict(proven=list(result[1].items()), data_words=sorted(result[2]),
                tables=result[3], anomalies=result[4], roots=result[5],
                reached=sorted(coverage.reached))


def slide_fixture(page_size=4096):
    data = cache_bytes()
    first_offset, first_size = 0x1000, page_size * 3
    second_offset = first_offset + first_size + page_size
    signature = second_offset + page_size
    data.extend(b'\0' * (signature + page_size - len(data)))
    struct.pack_into('<QQ', data, 0x28, signature, page_size)
    struct.pack_into('<II', data, 0x10, 0x200, 2)
    mappings = [(BASE, first_size, first_offset, 5, 5),
                (BASE + 0x80000, page_size, second_offset, 1, 1)]
    for i, mapping in enumerate(mappings):
        struct.pack_into('<QQQII', data, 0x200 + 32 * i, *mapping)
    struct.pack_into('<II', data, 0x138, 0x240, 2)
    for i, (mapping, info, count, addition) in enumerate(
            ((mappings[0], 0x800, 3, BASE), (mappings[1], 0x840, 1, BASE + 0x1000))):
        address, size, fileoff, maxprot, initprot = mapping
        struct.pack_into('<QQQQQQII', data, 0x240 + 56 * i,
                         address, size, fileoff, info, 24 + 2 * count, 0, maxprot, initprot)
        struct.pack_into('<III4xQ', data, info, 5, page_size, count, addition)
    struct.pack_into('<3H', data, 0x818, 0x800, 0xFFFF, 0x800)
    struct.pack_into('<H', data, 0x858, 0x100)
    first = first_offset + 0x800
    struct.pack_into('<Q', data, first, (2 << 52) | 0x44)
    struct.pack_into('<Q', data, first + 16, 0x20)
    # Auth/chain metadata is not part of the raw 34-bit target. The duplicate
    # and the second mapping's different value_add must both survive parsing.
    struct.pack_into('<Q', data, first_offset + 2 * page_size + 0x800, (1 << 63) | 0x44)
    struct.pack_into('<Q', data, second_offset + 0x100, 0x20)
    return data


class CopyElisionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.serial = 0

    @contextmanager
    def cache(self, data):
        path = self.work / f'cache-{self.serial}'
        self.serial += 1
        path.write_bytes(data)
        cache = dc.Cache(path)
        try:
            yield cache
        finally:
            for member in cache.files:
                member.close()

    def test_committed_code_keeps_root_priority_and_callee_grade(self):
        result = cfg_observation(code)
        expected = {BASE: 'unwind', BASE + 4: 'unwind',
                    BASE + 0x10: 'pointer', BASE + 0x14: 'pointer',
                    BASE + 0x30: 'pointer', BASE + 0x34: 'pointer',
                    BASE + 0x50: 'landing', BASE + 0x60: 'start'}
        self.assertEqual(dict(result['proven']), expected)
        self.assertEqual(result['data_words'], [])
        self.assertEqual(result['tables'], [])
        self.assertEqual(result['anomalies'], [])
        self.assertEqual(result['reached'], [])
        self.assertNotIn(BASE + 0x70, dict(result['proven']))

    def test_failed_tentative_walk_discards_visited_external_edge_and_code(self):
        result = cfg_observation(code, roots='rollback')
        self.assertEqual(result['proven'], [])
        self.assertEqual(result['reached'], [])
        self.assertEqual(result['roots']['rejected'],
                         [dict(address=hex(BASE + 0x80), grade='start')])

    def test_valid_external_edge_commits_with_exact_grade(self):
        result = cfg_observation(code, roots='external')
        self.assertEqual(result['proven'], [(BASE + 0xA0, 'start')])
        self.assertEqual(result['reached'], [EXTERNAL])

    def test_missing_external_coverage_remains_a_rejected_weak_root(self):
        result = cfg_observation(code, roots='external', cover_external=False)
        self.assertEqual(result['proven'], [])
        self.assertEqual(result['reached'], [])
        self.assertEqual(result['roots']['rejected'],
                         [dict(address=hex(BASE + 0xA0), grade='start')])

    def test_slide_targets_keep_all_chains_duplicates_and_mapping_additions(self):
        for page_size in (4096, 16384):
            with self.subTest(page_size=page_size), self.cache(slide_fixture(page_size)) as cache:
                targets = cache.slide_targets()
                self.assertEqual(targets.dtype, np.dtype('uint64'))
                self.assertEqual(targets.tolist(), [BASE + 0x20, BASE + 0x44, BASE + 0x1020])

    def test_empty_slide_inventory_keeps_typed_empty_result(self):
        with self.cache(cache_bytes()) as cache:
            targets = cache.slide_targets()
            self.assertEqual(targets.dtype, np.dtype('uint64'))
            self.assertEqual(targets.shape, (0,))

    def test_bad_slide_header_or_page_geometry_still_rejects(self):
        mutations = [(0x800, '<I', 4, 'slide info version'),
                     (0x804, '<I', 8192, 'unsupported slide page geometry'),
                     (0x808, '<I', 2, 'unsupported slide page geometry'),
                     (0x810, '<Q', (1 << 64) - 0x3FFFFFFFF, 'slide target overflows address')]
        for at, fmt, value, message in mutations:
            data = slide_fixture()
            struct.pack_into(fmt, data, at, value)
            with self.subTest(at=hex(at), value=value), self.cache(data) as cache:
                with self.assertRaisesRegex(ValueError, message):
                    cache.slide_targets()

    def test_bad_slide_delta_or_chain_cannot_cross_its_page(self):
        for at, fmt, value in ((0x818, '<H', 0x802), (0x818, '<H', 0xFFC),
                               (0x1800, '<Q', (0x7FF << 52) | 0x44)):
            data = slide_fixture()
            struct.pack_into(fmt, data, at, value)
            with self.subTest(at=hex(at), value=value), self.cache(data) as cache:
                with self.assertRaisesRegex(ValueError, 'slide chain leaves its page'):
                    cache.slide_targets()


if __name__ == '__main__':
    unittest.main()
