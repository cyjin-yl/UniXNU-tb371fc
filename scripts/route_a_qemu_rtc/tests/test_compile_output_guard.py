#!/usr/bin/env python3
"""Narrow output-denial and argv checks; never invokes a compiler or guest."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock


class OutputGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source_bytes = (ARGS.package / 'source/route_a_qemu_rtc.cpp').read_bytes()
        cls.recipe_bytes = ARGS.recipe.read_bytes()
        cls.reference = json.loads(ARGS.reference.read_text())
        cls.expected_recipe = '00d2c3037d2737d086a19f34199f50d1fc8425beb70e2ad5b69833180f03ed3f'
        cls.expected_source = '47993b6dfc03847d46f4b23cf8b919cc885cb21153ea14040e88473928ab12e5'
        if hashlib.sha256(cls.recipe_bytes).hexdigest() != cls.expected_recipe:
            raise ValueError('test must use unchanged actual recipe bytes')
        if hashlib.sha256(cls.source_bytes).hexdigest() != cls.expected_source:
            raise ValueError('test must use unchanged target04 source bytes')
        if hashlib.sha256(ARGS.reference.read_bytes()).hexdigest() != '322a2018da7e47a599ee00b298b6f7258102b982804c950546778738701a5f6c':
            raise ValueError('test must use the actual target04 report')
        spec = importlib.util.spec_from_file_location('rtc_compile_output_guard', ARGS.package / 'compile_target.py')
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rtc-output-guard-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / 'source-checkout'
        self.package = self.repo / 'scripts' / 'route_a_qemu_rtc'
        (self.package / 'source').mkdir(parents=True)
        (self.repo / '.git').mkdir()
        (self.package / 'source/route_a_qemu_rtc.cpp').write_bytes(self.source_bytes)
        self.recipe = self.base / 'baseline' / 'IORTC.cpo.json'
        self.recipe.parent.mkdir()
        self.recipe.write_bytes(self.recipe_bytes)
        self.fresh = self.base / 'scratch' / 'fresh-output'

    def plan(self, output=None, recipe=None):
        return self.mod.prepare_compile(self.package,
                                        self.fresh if output is None else output,
                                        self.recipe if recipe is None else recipe)

    def reject(self, output):
        with self.assertRaises((ValueError, OSError, RuntimeError)):
            self.plan(output)

    def test_fresh_plan_preserves_target04_argv_and_creates_nothing(self):
        plan = self.plan()
        expected = self.reference['argv'][:]
        expected[expected.index(self.reference['source']['path'])] = str(
            (self.package / 'source/route_a_qemu_rtc.cpp').resolve())
        expected[expected.index('-o') + 1] = str(self.fresh / 'route_a_qemu_rtc.o')
        self.assertEqual(plan['argv'], expected)
        self.assertEqual(plan['cwd'], self.reference['cwd'])
        self.assertEqual(plan['recipe']['sha256'], self.expected_recipe)
        self.assertEqual(plan['source']['sha256'], self.expected_source)
        self.assertEqual(plan['original'], Path(self.reference['original_object_before']['path']))
        self.assertEqual(plan['prepared_root'],
                         '/work/route-a-continue-20261123/kernel-build/.cache/xnu-work')
        self.assertFalse(self.fresh.parent.exists())

    def test_direct_protected_roots_and_descendants(self):
        plan = self.plan()
        for root in plan['protected_output_roots']:
            with self.subTest(root=root):
                self.reject(Path(root))
                self.reject(Path(root) / 'new-output-parent' / 'fresh')
        self.assertFalse(self.fresh.parent.exists())

    def test_existing_directory_file_and_final_symlinks(self):
        existing_dir = self.base / 'existing-dir'
        existing_dir.mkdir()
        existing_file = self.base / 'existing-file'
        existing_file.write_text('preserve me')
        paths = [existing_dir, existing_file]
        for name, target in [('link-dir', existing_dir), ('link-file', existing_file),
                             ('dangling-final', self.base / 'does-not-exist')]:
            p = self.base / name
            p.symlink_to(target, target_is_directory=True)
            paths.append(p)
        for p in paths:
            with self.subTest(path=str(p)):
                self.reject(p)
        self.assertEqual(existing_file.read_text(), 'preserve me')

    def test_symlink_parent_into_protected_checkout(self):
        alias = self.base / 'checkout-alias'
        alias.symlink_to(self.repo, target_is_directory=True)
        self.reject(alias / 'fresh')
        self.assertFalse((self.repo / 'fresh').exists())

    def test_symlink_parent_into_prepared_source(self):
        alias = self.base / 'prepared-alias'
        alias.symlink_to(self.plan()['prepared_root'], target_is_directory=True)
        self.reject(alias / 'fresh')

    def test_lexical_package_path_cannot_escape_through_symlink(self):
        external = self.base / 'external'
        external.mkdir()
        alias = self.package / 'outward-alias'
        alias.symlink_to(external, target_is_directory=True)
        self.reject(alias / 'fresh')
        self.assertFalse((external / 'fresh').exists())

    def test_dangling_parent_rejected(self):
        alias = self.base / 'dangling-parent'
        target = self.base / 'missing-parent'
        alias.symlink_to(target, target_is_directory=True)
        self.reject(alias / 'fresh')
        self.assertFalse(target.exists())

    def test_live_scratch_alias_resolves_to_fresh_external_output(self):
        target = self.base / 'external-scratch'
        target.mkdir()
        alias = self.base / 'scratch-alias'
        alias.symlink_to(target, target_is_directory=True)
        plan = self.plan(alias / 'fresh')
        self.assertEqual(plan['output'], target / 'fresh')
        self.assertFalse(plan['output'].exists())

    def test_worktree_git_file_and_outer_repository_protected(self):
        (self.repo / '.git').rmdir()
        (self.repo / '.git').write_text('gitdir: /unused/reviewer-placeholder\n')
        outer = self.base / '.git'
        outer.mkdir()
        self.reject(self.repo / 'outside-package' / 'fresh')
        self.reject(self.base / 'outside-nested-repo' / 'fresh')

    def run_main_without_writes(self, output):
        with mock.patch.object(self.mod, '__file__', str(self.package / 'compile_target.py')), \
             mock.patch.object(self.mod, 'RECIPE_PATH', self.recipe), \
             mock.patch.object(sys, 'argv', ['compile_target.py', '--output', str(output)]), \
             mock.patch.object(Path, 'mkdir', side_effect=AssertionError('mkdir reached')) as mkdir, \
             mock.patch.object(self.mod.subprocess, 'run', side_effect=AssertionError('compiler reached')) as run:
            with self.assertRaises(ValueError):
                self.mod.main()
            mkdir.assert_not_called()
            run.assert_not_called()

    def test_bad_recipe_pin_fails_main_before_mkdir(self):
        self.recipe.write_bytes(self.recipe_bytes + b' ')
        self.run_main_without_writes(self.fresh)
        self.assertFalse(self.fresh.parent.exists())

    def test_bad_source_pin_fails_main_before_mkdir(self):
        (self.package / 'source/route_a_qemu_rtc.cpp').write_bytes(self.source_bytes + b' ')
        self.run_main_without_writes(self.fresh)
        self.assertFalse(self.fresh.parent.exists())

    def test_protected_output_fails_main_before_mkdir(self):
        self.run_main_without_writes(self.package / 'fresh')
        self.assertFalse((self.package / 'fresh').exists())


def file_pin(path):
    data = path.read_bytes()
    return {'path': str(path), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--package', required=True, type=Path)
    parser.add_argument('--recipe', required=True, type=Path)
    parser.add_argument('--reference', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    ARGS = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(OutputGuardTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = {'schema': 'rtc-output-guard-narrow-tests-v1',
              'passed': result.wasSuccessful(), 'tests_run': result.testsRun,
              'failures': len(result.failures), 'errors': len(result.errors),
              'python_optimize': sys.flags.optimize,
              'target_compiler_invoked': False, 'guest_started': False,
              'recipe_pin_relaxed': False, 'source_pin_relaxed': False,
              'script': file_pin(ARGS.package / 'compile_target.py'),
              'source': file_pin(ARGS.package / 'source/route_a_qemu_rtc.cpp'),
              'recipe': file_pin(ARGS.recipe), 'reference': file_pin(ARGS.reference),
              'test': file_pin(Path(__file__).resolve())}
    with ARGS.report.open('x') as stream:
        stream.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if result.wasSuccessful() else 1)
