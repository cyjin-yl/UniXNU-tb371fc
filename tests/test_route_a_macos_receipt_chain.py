"""Receipt-chain gates that let the macOS kernel steps run on any build host.

The compiler and the compile recipes are bound to the build's own receipts
and to root-independent recipe digests, not to one host's bytes. The receipt
tool below emits a marked synthetic object; it is not a kernel compiler.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location("macos_receipt_chain_test", ROOT / "scripts/build_route_a_macos_startup.py")
B = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B)
import build_route_a_macos_runtime as runtime  # noqa: E402

LLVM = "58c46bae21181fb4240cf964461bea738d96d50e"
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


class RecipeDigest(unittest.TestCase):
    def test_build_and_toolchain_roots_are_replaced_but_flags_are_kept(self):
        def recipe(build, toolchain, extra=()):
            return json.dumps(dict(directory=build + "/build/obj", file=build + "/.cache/xnu-work/a.c",
                                   arguments=[toolchain + "/llvm/bin/clang-24", "-D", "XNU_TARGET_OS_OSX",
                                              *extra, "-I" + build + "/inc"])).encode() + b",\n"
        here = B.macos.recipe_digest(recipe("/run-work/macos-build", "/work/t/toolchain"),
                                     "/run-work/macos-build", "/work/t/toolchain")
        there = B.macos.recipe_digest(recipe("/home/u/b", "/home/u/b-toolchain"), "/home/u/b", "/home/u/b-toolchain")
        self.assertEqual(here, there)
        changed = B.macos.recipe_digest(recipe("/home/u/b", "/home/u/b-toolchain", ["-DEXTRA=1"]),
                                        "/home/u/b", "/home/u/b-toolchain")
        self.assertNotEqual(here, changed)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "a.o.json"
            path.write_bytes(recipe("/home/u/b", "/home/u/b-toolchain", ["-DEXTRA=1"]))
            with self.assertRaisesRegex(B.crypto.BuildError, "unreviewed compile recipe"):
                B.macos.pin_recipe(path, "/home/u/b", "/home/u/b-toolchain", {"reviewed": here})


class KernelCompiler(unittest.TestCase):
    def test_compiler_comes_from_the_bootstrap_report_the_runtime_consumed(self):
        version = f"clang version 24.0.0git (/x/llvm-project/clang {LLVM})\nTarget: unknown\nBuild config: +assertions"
        with tempfile.TemporaryDirectory() as work:
            report = Path(work) / "build-report.json"

            def runtime_report(bootstrap):
                report.write_text(json.dumps(bootstrap))
                raw = report.read_bytes()
                return dict(bootstrap_report=dict(path=str(report), bytes=len(raw),
                                                  sha256=hashlib.sha256(raw).hexdigest()))
            linked = runtime_report(dict(compiler=dict(sha256="a" * 64, version=version)))
            self.assertEqual(runtime.kernel_compiler(linked)["sha256"], "a" * 64)
            report.write_text(json.dumps(dict(compiler=dict(sha256="b" * 64, version=version))))
            with self.assertRaisesRegex(ValueError, "changed after the runtime link"):
                runtime.kernel_compiler(linked)
            foreign = runtime_report(dict(compiler=dict(sha256="a" * 64, version=version.replace(LLVM, "0" * 40))))
            with self.assertRaisesRegex(ValueError, "pinned LLVM commit"):
                runtime.kernel_compiler(foreign)
            older = runtime.kernel_compiler(runtime_report(dict(environment={})))
            historical = json.loads(runtime.HISTORICAL_COMPILER_EVIDENCE.read_text())["compiler"]
            self.assertEqual((older["sha256"], older["basis"]),
                             (historical["sha256"], "2026-12-04 bootstrap evidence"))


class VmHintReceipt(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="route-a-vm-hint-receipt-")
        self.addCleanup(temporary.cleanup)
        work = Path(temporary.name)
        self.root, self.output = work / "build-root", work / "increment"
        self.output.mkdir()
        (self.output / "inputs").mkdir()
        compiler = work / "receipt-tool"
        compiler.write_text("#!" + sys.executable + "\n" + RECEIPT_TOOL)
        compiler.chmod(0o755)
        source = self.root / ".cache/xnu-work" / B.VM_SOURCE
        source.parent.mkdir(parents=True)
        source.write_bytes(b"/* synthetic arm_vm_init.c */\n")
        directory = self.root / Path(B.VM_RECIPE).parent
        directory.mkdir(parents=True)
        header = directory / "meta_features.h"
        header.write_text("#define XNU_TARGET_OS_OSX 1\n#define __aarch64__ 1\n")
        record = dict(file=str(source), directory=str(directory), output="arm_vm_init.o",
                      arguments=[str(compiler), "-xc", "-D", "XNU_TARGET_OS_OSX", "-mcpu=generic", "-I", ".",
                                 "-include", "meta_features.h", "-c", str(source), "-o", "arm_vm_init.o"])
        recipe_path = self.root / B.VM_RECIPE
        recipe_path.write_text(json.dumps(record) + ",\n")
        toolchain = work / "toolchain"
        derived = source.read_bytes() + b"/* reviewed hunk */\n"
        patch = (ROOT / B.vm_hint.EXPECTED_PATCH_NAME).read_bytes()
        for patcher in (mock.patch.dict(B.VM_RECIPE_DIGESTS, clear=True,
                                        fixture=B.macos.recipe_digest(recipe_path.read_bytes(), self.root, toolchain)),
                        mock.patch.multiple(B.vm_hint, SOURCE_SHA=B.crypto.sha(source.read_bytes()),
                                            DERIVED_SHA=B.crypto.sha(derived),
                                            replay_patch=lambda original, data: original + b"/* reviewed hunk */\n"
                                            if data == patch else b"")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.journal = B.crypto.Journal(self.output)
        self.journal.protect(header)
        environment = dict(TMPDIR=str(self.output), UNIXNU_XNU_TARGET="macosx", UNIXNU_TOOLCHAIN=str(toolchain))
        compiler_sha256 = B.crypto.sha(compiler.read_bytes())
        vm = B.compile_vm_hint(self.journal, self.root, environment, compiler_sha256)
        original_object = directory / "arm_vm_init.o"
        original_object.write_bytes(b"synthetic original VM object")
        vm["original_object"] = self.journal.protect(original_object)
        self.listing = self.output / "inputs/link.filelist"
        self.listing.write_text(str(directory / "unchanged.o") + "\n" + vm["object"]["path"] + "\n")
        kernel = self.output / "kernel.fixture"
        kernel.write_bytes(b"synthetic kernel")
        self.report = dict(build_kind=B.VM_HINT_BUILD_KIND, compiled_translation_units=3, amfi_stack={},
                           build_root=str(self.root), environment=environment,
                           commands=copy.deepcopy(self.journal.commands), vm_hint=vm,
                           link=dict(filelist=self.journal.protect(self.listing),
                                     unsealed_kernel=self.journal.protect(kernel)),
                           kernel_compiler=dict(sha256=compiler_sha256))

    def checked(self, record):
        protected = self.journal.records.get(record["path"], {})
        B.require(all(protected.get(key) == record.get(key) for key in ("size", "sha256")),
                  "test receipt input was not protected")
        actual = B.crypto.loader.identity(Path(record["path"]))
        B.require(all(actual[key] == record[key] for key in ("size", "sha256")), "test receipt input changed")
        return actual

    def test_built_object_is_admitted_only_with_its_compile_and_unique_link_row(self):
        self.assertTrue(B.verify_vm_hint(self.report, self.checked)["verified"])
        changed = copy.deepcopy(self.report)
        index, = [i for i, item in enumerate(changed["commands"]) if "-MD" in item["argv"]]
        changed["commands"][index]["exit"] = 1
        with self.assertRaisesRegex(B.crypto.BuildError, "compile receipt"):
            B.verify_vm_hint(changed, self.checked)
        changed = copy.deepcopy(self.report)
        changed["kernel_compiler"] = dict(sha256="0" * 64)
        with self.assertRaisesRegex(B.crypto.BuildError, "compiler receipt"):
            B.verify_vm_hint(changed, self.checked)
        obj = self.report["vm_hint"]["object"]["path"]
        for rows in ([], ["/old/arm_vm_init.o"], [obj, obj]):
            self.listing.write_text("\n".join(rows) + "\n")
            with self.subTest(rows=rows), self.assertRaisesRegex(B.crypto.BuildError, "unique VM hint"):
                B.verify_vm_hint(self.report, self.checked)


if __name__ == "__main__":
    unittest.main()
