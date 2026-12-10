"""macOS provider ABI and immutable compile-to-link handoff regressions."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("macos_platform", ROOT / "scripts/build_route_a_macos_platform.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class MacosPlatformTests(unittest.TestCase):
    def test_owner_repair_format_uses_environment_without_compiler_field(self):
        with tempfile.TemporaryDirectory() as td:
            prefix = Path(td)
            compiler = prefix / "clang-24"
            compiler.write_bytes(b"synthetic fixed macOS compiler")
            alias = prefix / "clang"
            alias.symlink_to(compiler.name)
            bootstrap = {"artifacts": [], "build": {}, "working_directory": "/retained/build",
                         "environment": {"CROSS_CLANG": str(alias), "UNIXNU_TOOLCHAIN": str(prefix)}}
            self.assertNotIn("compiler", bootstrap)
            recipe = {"arguments": [str(compiler), "-D", "XNU_TARGET_OS_OSX"]}
            historical = MODULE.identity(compiler)
            actual = MODULE.verify_macos_compiler(recipe, bootstrap["environment"], {}, historical)
            self.assertEqual(actual["runtime_inventory_entries_verified"], 0)
            self.assertEqual(actual["sha256"], historical["sha256"])
            inventory = {str(compiler): MODULE.identity(compiler)}
            actual = MODULE.verify_macos_compiler(recipe, bootstrap["environment"], inventory, historical)
            self.assertEqual(actual["runtime_inventory_entries_verified"], 1)
            inventory[str(compiler)]["sha256"] = "0" * 64
            with self.assertRaisesRegex(MODULE.platform.PlatformError, "retained input changed"):
                MODULE.verify_macos_compiler(recipe, bootstrap["environment"], inventory, historical)
            compiler.write_bytes(b"changed compiler")
            with self.assertRaisesRegex(MODULE.platform.PlatformError, "compiler that built this macOS kernel"):
                MODULE.verify_macos_compiler(recipe, bootstrap["environment"], {}, historical)

    def test_macos_macro_is_independent_of_shared_ios_triple(self):
        for definitions in (["-D", "XNU_TARGET_OS_OSX"], ["-DXNU_TARGET_OS_OSX=1"]):
            recipe = {"arguments": ["/compiler/clang", "--target=arm64-apple-ios27.0", *definitions]}
            self.assertEqual(MODULE.require_macos_recipe(recipe)["kernel_os"], "XNU_TARGET_OS_OSX")
        with self.assertRaisesRegex(MODULE.platform.PlatformError, "macOS kernel OS"):
            MODULE.require_macos_recipe({"arguments": ["/compiler/clang", "--target=arm64-apple-ios27.0", "-D", "XNU_TARGET_OS_IOS"]})

    def test_conflicting_or_undefined_os_macro_cannot_qualify_mac_provider(self):
        for extra in (["-D", "XNU_TARGET_OS_IOS=0"], ["-DXNU_TARGET_OS_IOS=1"],
                      ["-U", "XNU_TARGET_OS_OSX"], ["-UXNU_TARGET_OS_OSX"],
                      ["-DXNU_TARGET_OS_OSX=0"]):
            with self.subTest(extra=extra), self.assertRaisesRegex(MODULE.platform.PlatformError, "macOS kernel OS"):
                MODULE.require_macos_recipe({"arguments": ["/compiler/clang", "-D", "XNU_TARGET_OS_OSX", *extra]})

    def test_macro_probe_never_retains_compilation_or_dependency_outputs(self):
        original = ["/compiler/clang", "-xc++", "provider.cpp", "-c", "-o", "/new/ArmCpu.o",
                    "--target=arm64-apple-ios27.0", "-D", "XNU_TARGET_OS_OSX", "-Werror",
                    "-MD", "-MF", "/new/dependencies.d", "-MTobject", "-MJ", "/new/record.json"]
        saved = list(original)
        argv = MODULE.macro_command(original, Path("/new/macros.txt"))
        self.assertEqual(original, saved)
        self.assertEqual(argv[argv.index("-o") + 1], "/new/macros.txt")
        self.assertNotIn("-c", argv)
        self.assertFalse(any(x.startswith(("-MF", "-MT", "-MJ", "-MD")) for x in argv))
        self.assertIn("--target=arm64-apple-ios27.0", argv)
        self.assertIn("XNU_TARGET_OS_OSX", argv)
        self.assertIn("-Werror", argv)
        self.assertEqual(argv[-2:], ["-E", "-dM"])

    def test_preprocessor_must_confirm_actual_os_and_pointer_abi(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "macros"
            valid = "#define XNU_TARGET_OS_OSX 1\n#define __ARM_KERNEL_PROTECT__ 0\n#define XNU_NATIVE_GICV3 1\n"
            path.write_text(valid)
            self.assertEqual(MODULE.check_macros(path)["native_gicv3"], "1")
            for suffix in ("#define XNU_TARGET_OS_IOS 0\n", "#define __arm64e__ 1\n",
                           "#define __ARM_KERNEL_PROTECT__ 1\n"):
                path.write_text(valid + suffix)
                with self.assertRaises(MODULE.platform.PlatformError):
                    MODULE.check_macros(path)

    def test_handoff_rejects_different_runtime_and_changed_dependency(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kernel = root / "kernel"
            kernel.write_bytes(b"synthetic kernel identity only")
            dep = root / "header.h"
            dep.write_bytes(b"verified header")
            ledger = root / "frozen.json"
            ledger.write_text(json.dumps({str(dep): MODULE.identity(dep)}))
            report = dict(schema=MODULE.SCHEMA, status="archives-built", retained_inputs_unchanged=True,
                          kernel=MODULE.identity(kernel), frozen_inputs=MODULE.identity(ledger), components=[])
            receipt = root / "report.json"
            receipt.write_text(json.dumps(report))
            with self.assertRaisesRegex(MODULE.platform.PlatformError, "another runtime kernel"):
                MODULE.link_payload(receipt, root / "other-kernel")
            dep.write_bytes(b"modified header")
            with self.assertRaisesRegex(MODULE.platform.PlatformError, "retained input changed"):
                MODULE.link_payload(receipt, kernel)

    def test_incomplete_or_partial_provider_build_cannot_be_linked(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kernel = root / "kernel"
            kernel.write_bytes(b"synthetic")
            ledger = root / "frozen.json"
            ledger.write_text("{}")
            base = dict(schema=MODULE.SCHEMA, status="archives-built", retained_inputs_unchanged=True,
                        kernel=MODULE.identity(kernel), frozen_inputs=MODULE.identity(ledger), components=[])
            receipt = root / "report.json"
            for change in ({"status": "failed"}, {"retained_inputs_unchanged": False},
                           {"schema": "old-generic-platform"}, {"components": [{"name": "ArmCpu"}]}):
                report = copy.deepcopy(base)
                report.update(change)
                receipt.write_text(json.dumps(report))
                with self.assertRaises(MODULE.platform.PlatformError):
                    MODULE.link_payload(receipt, kernel)


if __name__ == "__main__":
    unittest.main()
