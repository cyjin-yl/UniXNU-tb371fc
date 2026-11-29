"""The production cache inventory covers validated selector pools across owners.

These authored Mach-O/cache bytes exercise parsing, CFG proof, and closure.
No Apple inputs or manually enlarged proof ranges are used.
"""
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
from route_a_zeta.zeta_closure import close
from test_route_a_objc_selector_pools import fixture, TEXT, STUB
from test_route_a_proof import BASE, cache_bytes, module

CALLER_BASE, CALLER = BASE + 0x4000, BASE + 0x4400
CALLER_NAME = '/usr/lib/test1.dylib'


def cross_owner_fixture(target=STUB):
    data = fixture()
    data.extend(b'\0' * 0x1000)
    struct.pack_into('<QQ', data, 0x28, 0x5000, 0x1000)
    # Keep the target's exact v4 ObjC selector metadata and RX mapping. The
    # caller is a second image in a disjoint RX mapping, with its own declared
    # function start and a shared read-only LINKEDIT mapping.
    struct.pack_into('<I', data, 0x14, 3)
    struct.pack_into('<QQQII', data, 0x240, CALLER_BASE, 0x1000, 0x4000, 5, 5)
    struct.pack_into('<I', data, 0x1c4, 2)
    struct.pack_into('<QQQI', data, 0x320, CALLER_BASE, 0, 0, 0x440)
    name = CALLER_NAME.encode() + b'\0'
    data[0x440:0x440 + len(name)] = name
    text = struct.pack('<2I16s4Q4I', 0x19, 152, b'__TEXT', CALLER_BASE,
                       0x1000, 0x4000, 0x1000, 5, 5, 1, 0)
    text += struct.pack('<16s16s2Q8I', b'__text', b'__TEXT', CALLER, 8,
                        0x4400, 2, 0, 0, 0x80000400, 0, 0, 0)
    linkedit = struct.pack('<2I16s4Q4I', 0x19, 72, b'__LINKEDIT', BASE + 0x8000,
                           0x1000, 0x3000, 0x1000, 1, 1, 0, 0)
    identity_size = (24 + len(name) + 7) & ~7
    identity = (struct.pack('<6I', 0xd, identity_size, 24, 0, 1, 1) + name).ljust(
        identity_size, b'\0')
    commands = text + linkedit + struct.pack('<4I', 0x26, 16, 0x3100, 3) + identity
    struct.pack_into('<8I', data, 0x4000, 0xfeedfacf, 0x0100000c, 2, 6,
                     4, len(commands), 0x80000000, 0)
    data[0x4020:0x4020 + len(commands)] = commands
    data[0x3100:0x3103] = b'\x80\x08\0'
    branch = 0x14000000 | (((target - (CALLER + 4)) // 4) & 0x03ffffff)
    struct.pack_into('<2I', data, 0x4400, 0xd503201f, branch)
    return data


class SelectorGeometryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.prover = module('prove-zeta-dyld-cache')
        self.addCleanup(self.prover.STATE.clear)

    def open_images(self, data):
        path = self.work / 'dyld_shared_cache_arm64e'
        path.write_bytes(data)
        cache = dc.Cache(path)
        for member in cache.files:
            self.addCleanup(member.close)
        return cache, [dc.Image(cache, address, name) for address, name in cache.images]

    def initialize(self, cache, images, islands=()):
        ranges, order, ownership = self.prover.instruction_geometry(images, islands)
        self.prover.init(cache, ranges, np.empty(0, dtype=np.uint64), self.work)
        return ranges, order, ownership

    def prove(self, cache, image, inbound=()):
        ordered = [('stub', image.stub_entries()), ('call', set(inbound))]
        return self.prover.prove_code(cache, image.instruction_sections(),
                                      *image.roots(), ordered, image.path)

    def test_inventory_uses_pool_bytes_for_all_three_views(self):
        cache, images = self.open_images(cross_owner_fixture())
        ranges, order, ownership = self.initialize(cache, images)
        self.assertEqual(ranges, [(TEXT, TEXT + 4), (STUB, STUB + 32),
                                  (CALLER, CALLER + 8)])
        # Target size is 4 + 32 bytes; the 8-byte caller must not sort first.
        self.assertEqual(order, [0, 1])
        self.assertEqual(ownership, [(TEXT, TEXT + 4, 0), (STUB, STUB + 32, 0),
                                     (CALLER, CALLER + 8, 1)])
        self.assertNotIn(STUB + 32, self.prover.STATE['coverage'])

    def test_cross_owner_branch_reaches_pool_and_closes_on_real_target_owner(self):
        cache, images = self.open_images(cross_owner_fixture())
        _, order, ownership = self.initialize(cache, images)
        results = {i: self.prove(cache, images[i]) for i in order}
        self.assertEqual(results[1]['proven_instructions'], 2)
        self.assertEqual(results[1]['reached'], [STUB])
        self.assertEqual(results[1]['anomalies'], {})
        jobs_seen = []

        def batch(jobs):
            jobs_seen.append(jobs)
            edges = {}
            for owner, roots in jobs:
                result = self.prove(cache, images[owner], roots)
                self.assertEqual(result['unproven'], [])
                self.assertEqual(result['unlowerable'], [])
                results[owner] = result
                edges[owner] = result['reached']
            return edges

        closure = close(ownership, {i: result['reached'] for i, result in results.items()}, batch)
        self.assertEqual(jobs_seen, [[(0, (STUB,))]])
        self.assertEqual(closure['roots'], {0: {STUB}})
        self.assertEqual(closure['edges'], {0: set(), 1: {STUB}})
        self.assertEqual([edit[:4] for edit in results[0]['edits']],
                         [(TEXT, 0x1400, 0xd65f0fff, 0xd65f03c0)])

    def test_missing_metadata_does_not_cover_same_rx_pool_bytes(self):
        data = cross_owner_fixture()
        struct.pack_into('<QQ', data, 0x1d0, 0, 0)
        cache, images = self.open_images(data)
        ranges, order, ownership = self.initialize(cache, images)
        self.assertNotIn((STUB, STUB + 32), ranges)
        self.assertNotIn((STUB, STUB + 32, 0), ownership)
        self.assertEqual(order, [1, 0])
        result = self.prove(cache, images[1])
        self.assertEqual(result['reached'], [])
        self.assertEqual(result['proven_instructions'], 0)

    def test_branch_to_zero_padding_does_not_commit_external_edge(self):
        cache, images = self.open_images(cross_owner_fixture(STUB + 32))
        self.initialize(cache, images)
        result = self.prove(cache, images[1])
        self.assertEqual(result['reached'], [])
        self.assertEqual(result['proven_instructions'], 0)

    def test_bad_selector_record_still_rejects_before_global_geometry(self):
        data = cross_owner_fixture()
        struct.pack_into('<I', data, 0x200c, 0xd503201f)
        with self.assertRaisesRegex(ValueError, 'unsupported selector-stub record'):
            self.open_images(data)

    def test_island_ids_follow_images_without_changing_their_ownership(self):
        cache, images = self.open_images(cache_bytes(images=2, island=True))
        islands = [(start, start + size, index, offset)
                   for index, member in enumerate(cache.files)
                   for start, size, offset, _, _, flags, _, _ in member.slid if flags & 8]
        ranges, order, ownership = self.initialize(cache, images, islands)
        self.assertEqual(order, [0, 1])
        self.assertEqual(ownership[-1], (BASE + 0x2000, BASE + 0x3000, 2))
        self.assertEqual(ranges[-1], (BASE + 0x2000, BASE + 0x3000))


if __name__ == '__main__':
    unittest.main()
