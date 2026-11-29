"""Pure input/assembly planning only: no keys, signatures, compiler or guest."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('owner_root_manifest_build', ROOT / 'scripts/build_route_a_tb371fc_owner_root.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def arguments():
    result = []
    for name in ('baseline-stage', 'prepared-build-root', 'verified-root-source',
                 'owner-policy', 'trusted-public-key', 'verification-receipt', 'output'):
        result += ['--' + name, 'authored-' + name]
    return result


class ManifestBuildPlanningTests(unittest.TestCase):
    def test_default_remains_embedded_and_audit(self):
        args = M.parse_args(arguments())
        self.assertEqual((args.manifest_source, args.mode), ('embedded', 'audit'))
        profile = M.manifest_profile(args.manifest_source)
        self.assertEqual(profile['source_pins'], M.SOURCE_PINS)
        self.assertEqual(profile['verified_filename'], 'route_a_tb371fc_ufs_verified.cpp')
        self.assertEqual(M.manifest_compile_flags(profile, ['clang', '-c']), [])

    def test_firmware_does_not_enable_trust_and_keeps_independent_key_required(self):
        args = M.parse_args(arguments() + ['--manifest-source', 'firmware'])
        self.assertEqual(args.mode, 'audit')
        self.assertEqual(args.trusted_public_key, Path('authored-trusted-public-key'))
        argv = arguments()
        index = argv.index('--trusted-public-key')
        del argv[index:index + 2]
        with patch('sys.stderr', new_callable=io.StringIO), self.assertRaises(SystemExit):
            M.parse_args(argv + ['--manifest-source', 'firmware'])

    def test_trust_and_manifest_source_are_independent_explicit_selections(self):
        for source in ('embedded', 'firmware'):
            args = M.parse_args(arguments() + ['--mode', 'trust', '--manifest-source', source])
            self.assertEqual((args.mode, args.manifest_source), ('trust', source))
        for invalid in ('auto', 'disk', 'fallback'):
            with self.subTest(source=invalid), patch('sys.stderr', new_callable=io.StringIO), self.assertRaises(SystemExit):
                M.parse_args(arguments() + ['--manifest-source', invalid])

    def test_only_selected_exact_source_is_an_input(self):
        profile = M.manifest_profile('firmware')
        self.assertNotIn('source/route_a_tb371fc_ufs_verified.cpp', profile['source_pins'])
        self.assertEqual(profile['verified_filename'], 'firmware/route_a_tb371fc_ufs_verified.cpp')
        self.assertEqual(profile['source_pins'][M.FIRMWARE_SOURCE],
                         'e4bdc7c7efe0131487e63bf5ea8011bee433ff2b893af4bfc4583a535ed7efa2')
        package = ROOT / 'scripts/route_a_tb371fc_owner_root'
        for name, expected in profile['source_pins'].items():
            self.assertEqual(hashlib.sha256((package / name).read_bytes()).hexdigest(), expected)
        # The original embedded source remains independently pinned and unmodified.
        for name, expected in M.SOURCE_PINS.items():
            self.assertEqual(hashlib.sha256((package / name).read_bytes()).hexdigest(), expected)

    def test_feature_is_added_once_without_conflicting_recipe_definition(self):
        profile = M.manifest_profile('firmware')
        flag = '-DXNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD=1'
        self.assertEqual(M.manifest_compile_flags(profile, ['clang', '-c']), [flag])
        for prior in ([flag], ['-DXNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD=0'],
                      ['-D', 'XNU_NATIVE_TB371FC_UFS_MANIFEST_PAYLOAD=0']):
            for source in ('embedded', 'firmware'):
                with self.subTest(prior=prior, source=source), self.assertRaisesRegex(ValueError, 'conflict'):
                    M.manifest_compile_flags(M.manifest_profile(source), ['clang'] + prior)

    def test_firmware_assembly_has_only_independent_key_and_no_manifest_symbols(self):
        text = M.policy_assembly('firmware', Path('/unread/manifest.bin'), Path('/independent/key.bin'))
        self.assertEqual(text.count('.incbin '), 1)
        self.assertIn('.incbin "/independent/key.bin"', text)
        self.assertNotIn('/unread/manifest.bin', text)
        self.assertNotIn('_route_a_ufs_owner_manifest', text)
        self.assertEqual(text.splitlines()[0], '.section __TEXT,__const')
        self.assertIn('.private_extern _route_a_ufs_owner_public_key', text)

    def test_embedded_assembly_keeps_manifest_end_and_key_order(self):
        text = M.policy_assembly('embedded', Path('/unread/manifest.bin'), Path('/independent/key.bin'))
        self.assertEqual(text.count('.incbin '), 2)
        self.assertLess(text.index('.incbin "/unread/manifest.bin"'), text.index('_route_a_ufs_owner_manifest_end:'))
        self.assertLess(text.index('_route_a_ufs_owner_manifest_end:'), text.index('.incbin "/independent/key.bin"'))
        self.assertTrue(text.startswith('.section __TEXT,__const\n.p2align 12\n'))

    def test_invalid_source_rejects_before_any_preflight_input_read(self):
        args = M.parse_args(arguments())
        args.manifest_source = 'auto'
        with patch.object(M, 'identity', side_effect=AssertionError('read before selection check')), \
                self.assertRaisesRegex(ValueError, 'unknown manifest source'):
            M.preflight(args)

    def test_fixed_transport_geometry_and_receipt_pins_are_unchanged(self):
        self.assertEqual((M.IMAGE_BYTES, M.POLICY_BYTES, M.PUBLIC_KEY_BYTES), (67108864, 524832, 395))
        self.assertEqual(M.POLICY_BYTES, 544 + M.IMAGE_BYTES // 4096 * 32)
        self.assertEqual(M.POLICY_SHA, '8f640e6fef5ebea2d82ec35c208eb28f63e7a8588c7286cfdb4dc9388e173077')
        self.assertEqual(M.PUBLIC_KEY_SHA, '969ab5a99d58140194bd7ff7861c38d4d0eee9cd1024038b7638f9de9e435398')
        self.assertEqual(M.VERIFICATION_RECEIPT_SHA, 'fc850ec6a8acd8743840b717ee82dfbb8c547d092355221c7d83e0eb59f08309')

    def test_fresh_output_keeps_resolved_input_trees_protected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root / 'frozen-inputs'
            scratch = root / 'scratch'
            inputs.mkdir()
            scratch.mkdir()
            alias = root / 'alias'
            alias.symlink_to(inputs, target_is_directory=True)
            for out in (inputs / 'new', alias / 'new'):
                with self.subTest(out=out), self.assertRaisesRegex(ValueError, 'protected'):
                    M.fresh_output(out, [inputs])
                self.assertFalse(out.exists())
            out = scratch / 'fresh'
            self.assertEqual(M.fresh_output(out, [inputs]), out)
            self.assertFalse(out.exists())

    def test_existing_dangling_git_and_assembly_unsafe_outputs_reject(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            existing = root / 'existing'
            existing.mkdir()
            dangling = root / 'dangling'
            dangling.symlink_to(root / 'missing')
            repo = root / 'repository'
            repo.mkdir()
            (repo / '.git').mkdir()
            for out in (existing, dangling, repo / 'new', root / 'bad"path', root / 'bad\npath'):
                with self.subTest(out=out), self.assertRaises(ValueError):
                    M.fresh_output(out, [])


if __name__ == '__main__':
    unittest.main()
