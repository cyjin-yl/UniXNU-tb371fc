"""Whole-root PACGA selection uses the real rewriter and signed synthetic images.

These are parser/rewriter fixtures, not an Apple trust source or a boot claim.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

from test_route_a_pacga import synthetic_kernel
from test_route_a_pipeline import signed_fixture
from test_route_a_proof import module


class UserlandTreePacgaTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.driver = module('rewrite-zeta-userland-tree')
        self.registration = mock.patch.dict(sys.modules, {self.driver.__name__: self.driver})
        self.registration.start()
        self.kernel = self.base / 'synthetic-kernel'
        self.kernel.write_bytes(synthetic_kernel())
        self.root = self.base / 'root'
        self.source = self.root / 'sbin/launchd'
        self.source.parent.mkdir(parents=True)
        self.output = self.base / 'output'
        self.report = self.base / 'report.json'
        self.listing = self.base / 'file-list.json'
        self.tc = self.base / 'synthetic.trustcache.im4p'

    def tearDown(self):
        self.registration.stop()
        self.temporary.cleanup()

    def input(self, words=(0x9AC23020, 0xD65F0FFF), *, trusted=True):
        original = signed_fixture(words)
        self.source.write_bytes(original)
        self.source.chmod(0o750)
        rewrite = self.driver.rewriter
        cdhash = rewrite.cdhash(original, rewrite.code_directory(original, rewrite.parse(original)))
        raw = struct.pack('<I16sI', 2, bytes(range(16)), 1)
        raw += (cdhash if trusted else b'\xff' * 20) + bytes([2, 0, 0, 0])

        def der(tag, payload):
            self.assertLess(len(payload), 128)
            return bytes([tag, len(payload)]) + payload

        payload = der(0x16, b'IM4P') + der(0x16, b'trst') + der(0x16, b'fixture') + der(4, raw)
        self.tc.write_bytes(der(0x30, payload))
        return original

    def arguments(self, *, policy=True, kernel=True):
        args = ['--root', str(self.root), '--output', str(self.output),
                '--report', str(self.report), '--file-list', str(self.listing),
                '--apple-trust-cache', str(self.tc), '--jobs', '1']
        if policy:
            args += ['--pacga-policy', self.driver.pacga.ABI]
        if kernel:
            args += ['--pacga-kernel', str(self.kernel)]
        return args

    def test_explicit_runtime_reaches_real_workers_and_preserves_paths(self):
        original = self.input()
        alias = self.root / 'usr/libexec/fixture'
        alias.parent.mkdir(parents=True)
        os.link(self.source, alias)
        self.assertEqual(self.driver.main(self.arguments()), 0)
        report = json.loads(self.report.read_text())
        self.assertEqual(report['totals']['images'], 1)
        self.assertEqual(report['totals']['paths'], 2)
        self.assertEqual(report['pacga_policy'], self.driver.pacga.ABI)
        self.assertEqual(report['pacga_runtime']['kernel']['sha256'],
                         hashlib.sha256(self.kernel.read_bytes()).hexdigest())
        image, = report['images']
        self.assertEqual(image['pacga_runtime'], report['pacga_runtime'])
        self.assertEqual(image['pacga_policy'], report['pacga_policy'])
        self.assertEqual(image['instruction_counts']['pacga'], 1)
        self.assertEqual(image['mode'], '750')
        lowered = (self.output / image['output'].lstrip('/')).read_bytes()
        self.assertEqual(len(lowered), len(original))
        self.assertEqual(struct.unpack_from('<2I', lowered, 0x400), (0xD4110401, 0xD65F03C0))
        self.assertEqual(lowered[0x500:0x510], original[0x500:0x510])
        signature = self.driver.rewriter.verify_code_pages(
            lowered, self.driver.rewriter.parse_macho(lowered).code_signature)
        self.assertEqual(signature['cdhash'], image['cdhash'])
        self.assertFalse(report['hardware_tested'])
        self.assertFalse(report['pacga_runtime']['runtime_boot_verified'])
        self.assertEqual({row['path'] for row in json.loads(self.listing.read_text())},
                         {'/sbin/launchd', '/usr/libexec/fixture'})

    def test_default_remains_reject(self):
        self.input()
        self.assertEqual(self.driver.main(self.arguments(policy=False, kernel=False)), 1)
        report = json.loads(self.report.read_text())
        self.assertEqual(report['pacga_policy'], 'reject')
        self.assertIsNone(report['pacga_runtime'])
        self.assertFalse(report['images'])
        self.assertIn('generic_signature_requires_a_separate_abi', report['failures'][0]['error'])
        self.assertFalse((self.output / 'sbin/launchd').exists())

    def test_missing_kernel_rejects_before_creating_output(self):
        self.input()
        with self.assertRaisesRegex(ValueError, 'matching runtime kernel'):
            self.driver.main(self.arguments(kernel=False))
        self.assertFalse(self.output.exists())
        self.assertFalse(self.report.exists())

    def test_kernel_does_not_implicitly_select_abi(self):
        self.input()
        with self.assertRaisesRegex(ValueError, 'explicit PACGA ABI'):
            self.driver.main(self.arguments(policy=False))
        self.assertFalse(self.output.exists())

    def test_bad_runtime_descriptor_rejects_before_output(self):
        self.input()
        raw = bytearray(self.kernel.read_bytes())
        raw[0x2000] ^= 1
        self.kernel.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, 'identity differs'):
            self.driver.main(self.arguments())
        self.assertFalse(self.output.exists())

    def test_live_exclusive_reservation_remains_rejected(self):
        self.input((0xC85FFC20, 0x9AC23020, 0xC802FC20, 0xD65F03C0))
        self.assertEqual(self.driver.main(self.arguments()), 1)
        report = json.loads(self.report.read_text())
        self.assertFalse(report['images'])
        self.assertIn('reservation', report['failures'][0]['error'])
        self.assertFalse((self.output / 'sbin/launchd').exists())

    def test_original_trust_membership_is_still_required(self):
        self.input(trusted=False)
        self.assertEqual(self.driver.main(self.arguments()), 1)
        report = json.loads(self.report.read_text())
        self.assertIn('not in the supplied Apple trust caches', report['failures'][0]['error'])
        self.assertFalse(report['images'])

    def test_worker_rejects_valid_but_different_kernel_before_writing_image(self):
        original = self.input()
        rw = self.driver.rewriter
        cdhash = rw.cdhash(original, rw.code_directory(original, rw.parse(original)))
        expected = self.driver.pacga.runtime_binding(self.driver.pacga.ABI, self.kernel)
        self.driver.initialize(dict(root=self.root, output=self.output, entries={cdhash: bytes([2,0,0,0])},
                                    pacga_policy=self.driver.pacga.ABI, pacga_kernel=self.kernel,
                                    pacga_runtime=expected))
        changed = bytearray(self.kernel.read_bytes())
        struct.pack_into('<I', changed, 0x1000, 0xD503201F)
        self.kernel.write_bytes(changed)
        result = self.driver.rewrite_one(['/sbin/launchd'])
        self.assertIn('changed after tree admission', result['error'])
        self.assertFalse(self.output.exists())

    def test_batch_rechecks_runtime_after_workers(self):
        self.input()
        kernel = self.kernel

        class InlinePool:
            """Only scheduling is replaced; discovery and image rewriting remain real."""
            def __init__(self, count, initializer, arguments):
                initializer(*arguments)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def imap_unordered(self, function, groups, chunksize):
                for group in groups:
                    yield function(group)
                changed = bytearray(kernel.read_bytes())
                struct.pack_into('<I', changed, 0x1000, 0xD503201F)
                kernel.write_bytes(changed)

        with mock.patch.object(self.driver.multiprocessing, 'Pool', InlinePool):
            with self.assertRaisesRegex(ValueError, 'changed during tree rewrite'):
                self.driver.main(self.arguments())
        self.assertFalse(self.report.exists())
        self.assertFalse(self.listing.exists())

    def test_tree_never_publishes_a_file_list_for_live_caller_and_new_callee_svc(self):
        # A's existing indirect call can invoke B; no AAPCS or target allowlist
        # assumption is used to close the inherited monitor.
        a = self.input((0xC85FFC20, 0xD63F00A0, 0xC802FC20, 0xD65F0FFF))
        b = signed_fixture((0x9AC23020, 0xD65F0FFF))
        target = self.root / 'usr/lib/callee.dylib'
        target.parent.mkdir(parents=True)
        target.write_bytes(b)
        rewrite = self.driver.rewriter
        hashes = [rewrite.cdhash(raw, rewrite.code_directory(raw, rewrite.parse(raw))) for raw in (a, b)]
        raw = struct.pack('<I16sI', 2, bytes(range(16)), 2)
        raw += b''.join(h + bytes([2, 0, 0, 0]) for h in hashes)
        def der(tag, value):
            self.assertLess(len(value), 128)
            return bytes([tag, len(value)]) + value
        payload = der(0x16, b'IM4P') + der(0x16, b'trst') + der(0x16, b'fixture') + der(4, raw)
        self.tc.write_bytes(der(0x30, payload))
        self.assertEqual(self.driver.main(self.arguments()), 1)
        report = json.loads(self.report.read_text())
        self.assertFalse(report['complete'])
        self.assertEqual(len(report['images']), 2)
        self.assertTrue(all(image['exclusive_edit_admission']['admitted'] for image in report['images']))
        self.assertFalse(report['exclusive_domain_admission']['admitted'])
        self.assertEqual(report['failures'][-1]['paths'], ['<conversion-domain>'])
        self.assertFalse(self.listing.exists())

    def test_candidate_read_failure_cannot_hide_an_owner(self):
        self.input((0xD65F0FFF,))
        real_open = open

        def unreadable(path, *args, **kwargs):
            if str(path) == str(self.source):
                raise PermissionError('authored unreadable candidate')
            return real_open(path, *args, **kwargs)

        with mock.patch('builtins.open', side_effect=unreadable):
            with self.assertRaisesRegex(PermissionError, 'unreadable candidate'):
                self.driver.main(self.arguments())
        self.assertFalse(self.output.exists())
        self.assertFalse(self.report.exists())
        self.assertFalse(self.listing.exists())

    def test_walk_failure_cannot_certify_an_empty_domain(self):
        self.input((0xD65F0FFF,))

        def failed_walk(root, *, onerror):
            onerror(PermissionError('authored unreadable directory'))
            return iter(())

        with mock.patch.object(self.driver.os, 'walk', side_effect=failed_walk):
            with self.assertRaisesRegex(PermissionError, 'unreadable directory'):
                self.driver.main(self.arguments())
        self.assertFalse(self.output.exists())
        self.assertFalse(self.listing.exists())

    def test_a_failed_owner_prevents_a_partial_composition_file_list(self):
        self.input((0xD65F0FFF,))
        target = self.root / 'usr/lib/untrusted-callee.dylib'
        target.parent.mkdir(parents=True)
        target.write_bytes(signed_fixture((0x9AC23020, 0xD65F0FFF)))
        # Only the neutral original was included in the real fixture trust
        # cache. Keep the callee's actual rejection and all successful output
        # diagnostics; do not publish a list that silently omits that owner.
        self.assertEqual(self.driver.main(self.arguments()), 1)
        report = json.loads(self.report.read_text())
        self.assertEqual(len(report['images']), 1)
        self.assertEqual(len(report['failures']), 1)
        self.assertIn('not in the supplied Apple trust caches', report['failures'][0]['error'])
        self.assertTrue(report['exclusive_domain_admission']['admitted'])
        self.assertFalse(report['complete'])
        self.assertFalse(self.listing.exists())


if __name__ == '__main__':
    unittest.main()
