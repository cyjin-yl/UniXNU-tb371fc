"""Output isolation for the real-source native VM recipe; no native build here."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('vm_native_recipe', ROOT / 'scripts/build_route_a_vm_finalize.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class RecipeOutputIsolation(unittest.TestCase):
    def fixture(self, root):
        source = root / 'prepared/osfmk/arm64/arm_vm_init.c'
        source.parent.mkdir(parents=True)
        source.write_text('authored path-boundary fixture, never compiled\n')
        baseline = root / 'baseline/kernel.macho'
        baseline.parent.mkdir()
        baseline.write_bytes(b'authored path-boundary fixture')
        repository = root / 'repository'
        repository.mkdir()
        return source, baseline, repository

    def test_rejects_prepared_repository_and_baseline_descendants_before_creation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, baseline, repository = self.fixture(root)
            for parent in (root / 'prepared', source.parent, repository, baseline.parent):
                output = parent / 'must-not-be-created'
                with self.subTest(parent=parent), self.assertRaisesRegex(ValueError, 'outside'):
                    M.output_directory(output, source, [baseline], repository)
                self.assertFalse(output.exists())

    def test_resolves_symlink_parent_before_the_write_boundary(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, baseline, repository = self.fixture(root)
            alias = root / 'input-alias'
            alias.symlink_to(root / 'prepared', target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'outside'):
                M.output_directory(alias / 'must-not-be-created', source, [baseline], repository)
            self.assertFalse((root / 'prepared/must-not-be-created').exists())

    def test_separate_output_is_resolved_without_creating_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, baseline, repository = self.fixture(root)
            output = root / 'new-build'
            self.assertEqual(M.output_directory(output, source, [baseline], repository), output)
            self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
