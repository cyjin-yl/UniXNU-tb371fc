"""Stack increment recipe and receipt boundaries, without executing XNU.

The owned receipt tool below emits a marked synthetic object. It exercises
the real Journal and dependency recorder, not a kernel compiler. The actual
allocator C semantics have separate tests in test_route_a_macos_stack.py.
"""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("macos_stack_increment_test", ROOT / "scripts/build_route_a_macos_startup.py")
B = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B)


def recipe(root, compiler="/fixed/clang"):
    source = root / ".cache/xnu-work" / B.STACK_SOURCE
    directory = root / Path(B.STACK_RECIPE).parent
    return dict(file=str(source), directory=str(directory), output="stack.o",
                arguments=[str(compiler), "-xc", "-D", "XNU_TARGET_OS_OSX", "-mcpu=generic",
                           "-I", ".", "-include", "meta_features.h", "-c", str(source), "-o", "stack.o"])


class StackRecipe(unittest.TestCase):
    def setUp(self):
        self.root = Path("/owned/macos")
        self.record = recipe(self.root)
        self.derived = Path("/new/output/amfi-stack/stack.c")
        self.output = self.derived.parent

    def call(self, record):
        return B.stack_recipe(record, self.root, self.derived, self.output)

    def test_replaces_only_owned_source_output_and_preserves_relative_header_context(self):
        original = copy.deepcopy(self.record)
        argv = self.call(self.record)
        self.assertEqual(self.record, original)
        self.assertEqual(argv[1:4], ["--no-default-config", "-iquote", str(Path(self.record["file"]).parent)])
        self.assertEqual(argv[argv.index("-c") + 1], str(self.derived))
        self.assertEqual(argv[argv.index("-o") + 1], str(self.output / "stack.o"))
        self.assertEqual(argv[argv.index("-I") + 1], ".")
        self.assertEqual(argv[argv.index("-include") + 1], "meta_features.h")
        self.assertNotIn("XNU_SOURCE_CORECRYPTO14", " ".join(argv))
        for flags in (["-DXNU_TARGET_OS_OSX"], ["-DXNU_TARGET_OS_OSX=1"], ["-D", "XNU_TARGET_OS_OSX=1"]):
            changed = copy.deepcopy(self.record)
            changed["arguments"][2:4] = flags
            with self.subTest(flags=flags):
                self.call(changed)

    def test_foreign_or_ambiguous_recipe_is_rejected(self):
        for field, value in (("file", "/other/stack.c"), ("directory", "/other/build"), ("output", "other.o")):
            changed = copy.deepcopy(self.record)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(B.crypto.BuildError):
                self.call(changed)
        for extra in ([self.record["file"]], ["-c"], ["-o", "other.o"], ["-D"]):
            changed = copy.deepcopy(self.record)
            changed["arguments"] += extra
            with self.subTest(extra=extra), self.assertRaises(B.crypto.BuildError):
                self.call(changed)
        changed = copy.deepcopy(self.record)
        changed["arguments"][-1] = "other.o"
        with self.assertRaisesRegex(B.crypto.BuildError, "output differs"):
            self.call(changed)

    def test_missing_contradictory_or_foreign_macros_are_rejected(self):
        for flags in ([], ["-U", "XNU_TARGET_OS_OSX"], ["-UXNU_TARGET_OS_OSX"],
                      ["-DXNU_TARGET_OS_OSX=0"], ["-D", "XNU_TARGET_OS_OSX=2"],
                      ["-DXNU_TARGET_OS_OSX", "-UXNU_TARGET_OS_OSX"],
                      ["-UXNU_TARGET_OS_OSX", "-DXNU_TARGET_OS_OSX"]):
            changed = copy.deepcopy(self.record)
            changed["arguments"][2:4] = flags
            with self.subTest(flags=flags), self.assertRaises(B.crypto.BuildError):
                self.call(changed)
        for extra in (["-D", "XNU_TARGET_OS_IOS"], ["-D__arm64e__"], ["-UXNU_SOURCE_CORECRYPTO14"],
                      ["-DXNU_SOURCE_CORECRYPTO14=1"]):
            changed = copy.deepcopy(self.record)
            changed["arguments"] += extra
            with self.subTest(extra=extra), self.assertRaises(B.crypto.BuildError):
                self.call(changed)

    def test_prior_dependency_and_other_side_outputs_are_rejected(self):
        for extra in (["@response"], ["-MD"], ["-MMD"], ["-MF", "/old/dependencies.d"],
                      ["-MTstack.o"], ["-MQstack.o"], ["-MJ", "/old/recipe.json"],
                      ["-save-temps=obj"], ["-ftime-trace"], ["-S"], ["-E"]):
            changed = copy.deepcopy(self.record)
            changed["arguments"] += extra
            with self.subTest(extra=extra), self.assertRaises(B.crypto.BuildError):
                self.call(changed)


RECEIPT_TOOL = r'''
import hashlib
from pathlib import Path
import shlex
import sys
argv = sys.argv[1:]
if "-dM" in argv:
    print(Path("meta_features.h").read_text(), end="")
else:
    source = Path(argv[argv.index("-c") + 1])
    output = Path(argv[argv.index("-o") + 1])
    output.write_bytes(b"synthetic receipt object: " + hashlib.sha256(source.read_bytes()).digest())
    dependency = Path(argv[argv.index("-MF") + 1])
    dependency.write_text(str(output) + ": " + shlex.quote(str(source)) + " meta_features.h\n")
'''


class StackReceipt(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="route-a-stack-receipt-")
        self.addCleanup(self.temporary.cleanup)
        work = Path(self.temporary.name)
        self.root, self.output = work / "build-root", work / "increment"
        self.output.mkdir()
        (self.output / "inputs").mkdir()
        compiler = work / "receipt-tool"
        compiler.write_text("#!" + sys.executable + "\n" + RECEIPT_TOOL)
        compiler.chmod(0o755)
        record = recipe(self.root, compiler)
        source = Path(record["file"])
        source.parent.mkdir(parents=True)
        source.write_bytes((ROOT / "tests/fixtures/route_a_macos_stack_source.c").read_bytes())
        directory = Path(record["directory"])
        directory.mkdir(parents=True)
        header = directory / "meta_features.h"
        header.write_text("#define XNU_TARGET_OS_OSX 1\n#define __aarch64__ 1\n")
        recipe_path = self.root / B.STACK_RECIPE
        recipe_path.write_text(json.dumps(record) + ",\n")
        toolchain = work / "toolchain"
        patcher = mock.patch.dict(B.STACK_RECIPE_DIGESTS, clear=True,
                                  fixture=B.macos.recipe_digest(recipe_path.read_bytes(), self.root, toolchain))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.journal = B.crypto.Journal(self.output)
        self.journal.protect(header)
        self.environment = dict(TMPDIR=str(self.output), UNIXNU_XNU_TARGET="macosx", UNIXNU_TOOLCHAIN=str(toolchain))
        self.compiler_sha256 = B.crypto.sha(compiler.read_bytes())
        stack = B.compile_stack(self.journal, self.root, self.environment, self.compiler_sha256)
        original_object = directory / "stack.o"
        original_object.write_bytes(b"synthetic original allocator object")
        stack["original_object"] = self.journal.protect(original_object)
        self.listing = self.output / "inputs/link.filelist"
        self.listing.write_text(str(directory / "unchanged.o") + "\n" + stack["object"]["path"] + "\n")
        kernel = self.output / "kernel.fixture"
        kernel.write_bytes(b"synthetic kernel; parsed contract supplied separately")
        self.contract = dict(variable={"symbol": "_unixnu_kernel_stack_shift", "size": 4},
                             runtime_initialized_verified=False)
        self.report = dict(build_kind="retained-startup-and-amfi-stack-increment", compiled_translation_units=2,
                           build_root=str(self.root), environment=self.environment,
                           commands=copy.deepcopy(self.journal.commands), amfi_stack=stack,
                           link=dict(filelist=self.journal.protect(self.listing),
                                     unsealed_kernel=self.journal.protect(kernel)),
                           kernel=self.journal.protect(kernel), amfi_stack_kernel=self.contract,
                           kernel_compiler=dict(sha256=self.compiler_sha256))
        self.compile_index, = [i for i, item in enumerate(self.report["commands"]) if "-MD" in item["argv"]]

    def checked(self, record):
        protected = self.journal.records.get(record["path"], {})
        B.require(all(protected.get(key) == record.get(key) for key in ("size", "sha256")),
                  "test receipt input was not protected")
        actual = B.crypto.loader.identity(Path(record["path"]))
        B.require(all(actual[key] == record[key] for key in ("size", "sha256")), "test receipt input changed")
        return actual

    def verify(self, report=None):
        with mock.patch.object(B, "stack_kernel_contract", return_value=self.contract):
            return B.verify_stack_increment(self.report if report is None else report, self.checked)

    def test_actual_journal_shape_and_dependency_path_are_admitted(self):
        command = self.report["commands"][self.compile_index]
        self.assertNotIn("label", command)
        self.assertEqual(command["argv"][-3:], ["-MD", "-MF", str(self.output / "amfi-stack.d")])
        self.assertEqual(self.report["amfi_stack"]["dependencies"]["input_count"], 2)
        self.assertEqual(self.report["amfi_stack"]["dependencies"]["compilation_directory"],
                         str(self.root / Path(B.STACK_RECIPE).parent))
        self.assertEqual(self.verify(), self.contract)
        self.assertTrue(self.journal.recheck()["unchanged"])

    def test_compile_success_cwd_environment_and_cleanup_are_required(self):
        mutations = (("exit", 1), ("reaped", False), ("group_absent_after_wait", False),
                     ("cwd", "/other/cwd"), ("environment", dict(self.environment, CPATH="/other/headers")),
                     ("cleanup", {"group_absent": False, "direct_child_reaped": True}),
                     ("cleanup", {"group_absent": True, "direct_child_reaped": False}))
        for key, value in mutations:
            changed = copy.deepcopy(self.report)
            changed["commands"][self.compile_index][key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(B.crypto.BuildError, "compile receipt"):
                self.verify(changed)

    def test_full_compile_argv_must_match_exactly_once(self):
        for kind in ("missing", "duplicate", "different-source", "different-depfile", "different-output"):
            changed = copy.deepcopy(self.report)
            command = changed["commands"][self.compile_index]
            if kind == "missing":
                del changed["commands"][self.compile_index]
            elif kind == "duplicate":
                changed["commands"].append(copy.deepcopy(command))
            else:
                flag = {"different-source": "-c", "different-depfile": "-MF", "different-output": "-o"}[kind]
                command["argv"][command["argv"].index(flag) + 1] = "/other/input"
            with self.subTest(kind=kind), self.assertRaisesRegex(B.crypto.BuildError, "compile receipt"):
                self.verify(changed)

    def test_compile_logs_and_protected_source_or_object_bytes_cannot_change(self):
        command = self.report["commands"][self.compile_index]
        records = [command[name] for name in ("stdout", "stderr")]
        records += [self.report["amfi_stack"][name]
                    for name in ("original_source", "derived_source", "recipe", "object", "original_object", "compiler")]
        for record in records:
            path = Path(record["path"])
            original = path.read_bytes()
            try:
                path.write_bytes(original + b"changed")
                with self.subTest(path=path.name), self.assertRaises(B.crypto.BuildError):
                    self.verify()
            finally:
                path.write_bytes(original)

    def test_unprotected_or_wrong_compiler_receipt_is_rejected(self):
        changed = copy.deepcopy(self.report)
        changed["amfi_stack"]["compiler"]["sha256"] = "0" * 64
        with self.assertRaises(B.crypto.BuildError):
            self.verify(changed)
        other = self.output / "different-compiler"
        other.write_bytes(Path(self.report["amfi_stack"]["compiler"]["path"]).read_bytes())
        changed = copy.deepcopy(self.report)
        changed["amfi_stack"]["compiler"] = self.journal.protect(other, tool=True)
        with self.assertRaisesRegex(B.crypto.BuildError, "compiler receipt"):
            self.verify(changed)

    def test_replaced_allocator_must_be_unique_in_final_filelist(self):
        original = self.listing.read_text()
        obj = self.report["amfi_stack"]["object"]["path"]
        for rows in ([], ["/old/stack.o"], [obj, "/old/stack.o"], [obj, obj]):
            self.listing.write_text("\n".join(rows) + "\n")
            with self.subTest(rows=rows), self.assertRaisesRegex(B.crypto.BuildError, "unique allocator"):
                self.verify()
        self.listing.write_text(original)

    def test_stage_macros_and_kernel_contract_must_match_receipt(self):
        for field, value in (("compiled_translation_units", 1), ("build_kind", "retained-startup-increment"),
                             ("amfi_stack_kernel", {"runtime_initialized_verified": True})):
            changed = copy.deepcopy(self.report)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(B.crypto.BuildError):
                self.verify(changed)
        changed = copy.deepcopy(self.report)
        changed["amfi_stack"]["configuration"]["ordinary_arm64"] = False
        with self.assertRaisesRegex(B.crypto.BuildError, "preprocessing ABI"):
            self.verify(changed)
        self.assertIsNone(B.verify_stack_increment({}, self.checked))


if __name__ == "__main__":
    unittest.main()
