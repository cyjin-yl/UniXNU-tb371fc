"""Reject platform-build output inside any source or baseline input tree."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import build_route_a_qemu_platform as M


class PlatformRecipeIsolation(unittest.TestCase):
    def test_rejects_all_protected_trees_and_their_symlink_aliases(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            prepared, repository, objects = (root / name for name in ('prepared', 'repo', 'objects'))
            for directory in (prepared, repository, objects):
                directory.mkdir()
            source = prepared / 'iokit/Kernel/IORTC.cpp'
            source.parent.mkdir(parents=True)
            source.write_text('authored path fixture, never compiled\n')
            baseline = objects / 'input.o'
            baseline.write_bytes(b'authored path fixture')
            self.assertEqual(M.prepared_root(source, 'iokit/Kernel/IORTC.cpp'), prepared)
            with self.assertRaisesRegex(ValueError, 'wrong prepared-tree path'):
                M.prepared_root(source, 'pexpert/arm/pe_serial.c')
            for index, directory in enumerate((prepared, repository, objects)):
                alias = root / ('alias' + str(index))
                alias.symlink_to(directory, target_is_directory=True)
                for parent in (directory, alias):
                    output = parent / 'forbidden-output'
                    with self.subTest(output=output), self.assertRaisesRegex(ValueError, 'outside'):
                        M.output_directory(output, prepared, repository, [baseline])
                    self.assertFalse(output.exists())
            existing = root / 'existing'
            existing.mkdir()
            with self.assertRaisesRegex(ValueError, 'reuse'):
                M.output_directory(existing, prepared, repository, [baseline])
            dangling = root / 'dangling-output'
            dangling.symlink_to(root / 'missing', target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'reuse'):
                M.output_directory(dangling, prepared, repository, [baseline])
            with self.assertRaisesRegex(ValueError, 'dangling'):
                M.output_directory(dangling / 'nested', prepared, repository, [baseline])
            fresh = root / 'new-output'
            self.assertEqual(M.output_directory(fresh, prepared, repository, [baseline]), fresh)
            self.assertFalse(fresh.exists())


if __name__ == '__main__':
    unittest.main()
