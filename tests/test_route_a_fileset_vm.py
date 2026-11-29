"""Run the actual prepared XNU helper; host range checks are not guest proof."""
import importlib.util
import os
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fileset_vm", ROOT / "scripts/route_a_fileset_vm.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class PreparedFilesetProtection(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("ROUTE_A_FILESET_VM_SOURCE"),
                         "requires the separately prepared pinned XNU source tree")
    def test_actual_protection_helper_with_all_three_assertion_policies(self):
        compiler = os.environ.get("ROUTE_A_FILESET_VM_CC", "cc")
        self.assertIsNotNone(shutil.which(compiler), "real-source test requires its host compiler")
        with tempfile.TemporaryDirectory() as temporary:
            report = M.run(Path(os.environ["ROUTE_A_FILESET_VM_SOURCE"]),
                           Path(temporary) / "run", compiler,
                           os.environ.get("ROUTE_A_FILESET_VM_SANITIZE") == "1")
            self.assertTrue(report["protected_inputs_unchanged"])
            self.assertTrue(report["actual_production_helper_extracted"])
            self.assertTrue(report["actual_assertion_macros_extracted"])
            self.assertFalse(report["native_executed"])
            self.assertEqual([mode["mode"] for mode in report["ordinary_assertion_modes"]],
                             ["compile_time_disabled", "runtime_disabled", "enabled"])
            for mode in report["ordinary_assertion_modes"]:
                with self.subTest(mode=mode["mode"]):
                    self.assertTrue(mode["checks"]["passed"])
                    self.assertEqual(mode["checks"]["named_case_count"], 19)


if __name__ == "__main__":
    unittest.main()
