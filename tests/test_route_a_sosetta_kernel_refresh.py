"""Regress the clang genassym spelling observed during the real XNU refresh."""
import importlib.util
from pathlib import Path
import unittest


PATH = Path(__file__).resolve().parents[1] / "scripts/refresh_route_a_sosetta_kernel.py"
SPEC = importlib.util.spec_from_file_location("sosetta_kernel_refresh", PATH)
REFRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFRESH)


class GenassymTests(unittest.TestCase):
    def test_clang_inline_and_split_ascii_labels_agree(self):
        inline = 'DEFINITION__define__AST_URGENT:    .ascii "4"\nDEFINITION__define__TH_RECOVER:\t.ascii "1209"\n'
        split = 'DEFINITION__define__AST_URGENT:\n\t.ascii "4"\nDEFINITION__define__TH_RECOVER:\n\t.ascii "1209"\n'
        expected = '#define AST_URGENT 4\n#define AST_URGENT_NUM 4\n#define TH_RECOVER 1209\n#define TH_RECOVER_NUM 1209\n'
        self.assertEqual(REFRESH.assym_definitions(inline), (expected, {"AST_URGENT": "4", "TH_RECOVER": "1209"}))
        self.assertEqual(REFRESH.assym_definitions(inline), REFRESH.assym_definitions(split))

    def test_missing_assembly_definitions_fail(self):
        with self.assertRaisesRegex(ValueError, "missing or duplicate"):
            REFRESH.assym_definitions('.text\nret\n')

    def test_duplicate_definitions_fail_instead_of_overwriting(self):
        with self.assertRaisesRegex(ValueError, "missing or duplicate"):
            REFRESH.assym_definitions('DEFINITION__define__TH_RECOVER: .ascii "1209"\n'
                                       'DEFINITION__define__TH_RECOVER: .ascii "1217"\n')


if __name__ == "__main__":
    unittest.main()
