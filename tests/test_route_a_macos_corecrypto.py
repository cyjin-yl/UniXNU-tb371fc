"""Semantic boundaries for the independent macOS provider increment."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("macos_corecrypto", ROOT / "scripts/build_route_a_macos_corecrypto.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


class MacOSCoreCryptoRecipeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path("/owned/macos")
        self.directory = self.root / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT"
        self.source = self.root / ".cache/xnu-work/osfmk/prng/prng_random.c"
        self.record = dict(directory=str(self.directory), file=str(self.source), output="prng_random.o",
                           arguments=["/compiler/clang", "-mcpu=generic", "-DXNU_TARGET_OS_OSX",
                                      "-I", "headers", "-c", str(self.source), "-o", "prng_random.o"])

    def test_uses_macos_recipe_and_existing_provider_bootstrap(self):
        argv = build.prng_recipe(self.record, self.root, Path("/new/glue/prng_random.c"), Path("/new/bootstrap"))
        self.assertIn("-DXNU_SOURCE_CORECRYPTO14=1", argv)
        self.assertIn("-DXNU_TARGET_OS_OSX", argv)
        self.assertIn(str(self.directory / "headers"), argv)
        self.assertEqual(argv[argv.index("-o") + 1], "/new/bootstrap/prng_random.o")
        self.assertNotIn(str(self.source), argv)
        self.assertEqual(self.record["arguments"][-1], "prng_random.o")

    def test_macos_definition_accepts_compact_and_separate_implicit_or_explicit_one(self):
        for flags in (("-DXNU_TARGET_OS_OSX",), ("-DXNU_TARGET_OS_OSX=1",),
                      ("-D", "XNU_TARGET_OS_OSX"), ("-D", "XNU_TARGET_OS_OSX=1")):
            with self.subTest(flags=flags):
                record = deepcopy(self.record)
                record["arguments"][2:3] = flags
                argv = build.prng_recipe(record, self.root, Path("/new/glue/prng_random.c"), Path("/new/bootstrap"))
                for flag in flags:
                    self.assertIn(flag, argv)
                self.assertIn("-DXNU_SOURCE_CORECRYPTO14=1", argv)
                self.assertEqual(record["arguments"][2:2 + len(flags)], list(flags))

    def test_macos_recipe_rejects_undefinition_and_conflicting_or_empty_values(self):
        for flags in (("-UXNU_TARGET_OS_OSX",), ("-U", "XNU_TARGET_OS_OSX"),
                      ("-DXNU_TARGET_OS_OSX=0",), ("-D", "XNU_TARGET_OS_OSX=0"),
                      ("-DXNU_TARGET_OS_OSX=",), ("-D", "XNU_TARGET_OS_OSX="),
                      ("-DXNU_TARGET_OS_OSX=2",),
                      ("-UXNU_TARGET_OS_OSX", "-DXNU_TARGET_OS_OSX=1"),
                      ("-DXNU_TARGET_OS_OSX=0", "-DXNU_TARGET_OS_OSX=1")):
            record = deepcopy(self.record)
            record["arguments"].extend(flags)
            with self.subTest(flags=flags), self.assertRaisesRegex(build.crypto.BuildError, "undefines or overrides"):
                build.prng_recipe(record, self.root, Path("/new/glue/prng_random.c"), Path("/new/bootstrap"))

    def test_macos_recipe_requires_a_definition_argument(self):
        for flags in ((), ("XNU_TARGET_OS_OSX",), ("-UXNU_TARGET_OS_OSX",)):
            record = deepcopy(self.record)
            record["arguments"][2:3] = flags
            with self.subTest(flags=flags), self.assertRaises(build.crypto.BuildError):
                build.prng_recipe(record, self.root, Path("/new/glue/prng_random.c"), Path("/new/bootstrap"))

    def test_rejects_foreign_target_or_build_even_with_valid_source_name(self):
        variants = []
        record = deepcopy(self.record)
        record["directory"] = "/owned/ios/build"
        variants.append(record)
        record = deepcopy(self.record)
        record["arguments"][2] = "-DXNU_TARGET_OS_IOS"
        variants.append(record)
        for flag in ("-DXNU_TARGET_OS_IOS=1", "-D__arm64e__", "-DXNU_SOURCE_CORECRYPTO14=1"):
            record = deepcopy(self.record)
            record["arguments"].append(flag)
            variants.append(record)
        for record in variants:
            with self.subTest(record=record), self.assertRaises(build.crypto.BuildError):
                build.prng_recipe(record, self.root, Path("/new/glue/prng_random.c"), Path("/new/bootstrap"))

    def test_side_output_or_duplicate_source_cannot_overwrite_retained_files(self):
        for flags in (("-MFretained.d",), ("-MJ", "retained.json"), ("@options",), (str(self.source),), ("-E",)):
            record = deepcopy(self.record)
            record["arguments"].extend(flags)
            with self.subTest(flags=flags), self.assertRaises(build.crypto.BuildError):
                build.prng_recipe(record, self.root, Path("/new/glue/prng_random.c"), Path("/new/bootstrap"))

    def test_actual_macros_require_provider_and_correct_os(self):
        raw = "#define __aarch64__ 1\n#define __arm64__ 1\n#define XNU_TARGET_OS_OSX 1\n#define XNU_SOURCE_CORECRYPTO14 1\n"
        self.assertEqual(build.macos_macros(raw, source_crypto=True)["source_crypto_provider"], 1)
        for changed in (raw.replace("XNU_SOURCE_CORECRYPTO14 1", "XNU_SOURCE_CORECRYPTO14 0"),
                        raw.replace("XNU_TARGET_OS_OSX", "XNU_TARGET_OS_IOS"),
                        raw.replace("XNU_TARGET_OS_OSX 1", "XNU_TARGET_OS_OSX 0"),
                        raw.replace("XNU_TARGET_OS_OSX 1", "XNU_TARGET_OS_OSX 2"),
                        raw.replace("XNU_TARGET_OS_OSX 1", "XNU_TARGET_OS_OSX"),
                        raw + "#define __arm64e__ 1\n", raw + "#define XNU_TARGET_OS_IOS 0\n"):
            with self.subTest(raw=changed), self.assertRaises(build.crypto.BuildError):
                build.macos_macros(changed, source_crypto=True)

    def test_macro_probe_has_no_compile_output(self):
        argv = build.macro_command(self.record["arguments"])
        self.assertNotIn("-c", argv)
        self.assertNotIn("-o", argv)
        self.assertEqual(argv[-2:], ["-E", "-dM"])
        self.assertIn(str(self.source), argv)

    def test_link_redirect_preserves_semantic_inputs_and_basename(self):
        plan = dict(argv=["/ld", "-filelist", "/retained/list", "-o", "/retained/kernel.macho",
                          "/retained/libsosetta_rt.a", "-Wl,-map,/retained/kernel.map"])
        result = build.redirected_link(plan, Path("/new/kernel.macho"), Path("/retained/list"), Path("/new/kernel.map"))
        self.assertEqual(result, ["/ld", "-filelist", "/retained/list", "-o", "/new/kernel.macho",
                                  "/retained/libsosetta_rt.a", "-Wl,-map,/new/kernel.map"])
        self.assertEqual(plan["argv"][4], "/retained/kernel.macho")
        for extra in ("-Wl,-map,/another", "-dependency_info", "-o"):
            with self.subTest(extra=extra), self.assertRaises(build.crypto.BuildError):
                build.redirected_link(dict(argv=plan["argv"] + [extra]), Path("/new/kernel"), Path("/new/list"), Path("/new/map"))

    def test_replacement_preserves_order_and_checks_owner(self):
        rows = ["/base/a.o", "/base/prng_random.o", "/base/z.o"]
        self.assertEqual(build.replace_object(rows, "prng_random.o", "/new/prng_random.o"),
                         ["/base/a.o", "/new/prng_random.o", "/base/z.o"])
        self.assertEqual(rows[1], "/base/prng_random.o")
        with self.assertRaises(build.crypto.BuildError):
            build.replace_object(rows, "prng_random.o", "/new/prng_random.o", expected="/foreign/prng_random.o")
        with self.assertRaises(build.crypto.BuildError):
            build.replace_object(rows + ["/other/prng_random.o"], "prng_random.o", "/new/prng_random.o")
        with self.assertRaises(build.crypto.BuildError):
            build.replace_object(rows, "missing.o", "/new/prng_random.o")

    def test_identity_spellings_do_not_permit_size_or_digest_drift(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "runtime"
            path.write_bytes(b"actual runtime")
            journal = build.crypto.Journal(root)
            identity = build.crypto.loader.identity(path)
            declared = dict(path=identity["path"], bytes=identity["size"], sha256=identity["sha256"])
            self.assertEqual(build.protect_record(journal, declared), identity)
            for changed in ({**declared, "bytes": declared["bytes"] + 1}, {**declared, "sha256": "0" * 64}):
                with self.subTest(changed=changed), self.assertRaises(build.crypto.BuildError):
                    build.protect_record(journal, changed)

    def test_regular_compiler_wrapper_keeps_tool_role_when_byte_inventory_is_reused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wrapper = root / "clang++"
            wrapper.write_text("#!/bin/sh\nprintf 'wrapper-ran\\n'\n")
            wrapper.chmod(0o755)
            self.assertFalse(wrapper.is_symlink())
            byte_identity = dict(path=str(wrapper), bytes=wrapper.stat().st_size,
                                 sha256=build.crypto.sha(wrapper.read_bytes()))
            report = dict(commands=[dict(argv=[str(wrapper), "-o", "/unused/kernel"])],
                          linker_wrapper=byte_identity)
            journal = build.crypto.Journal(root)
            build.register_runtime_tools(journal, report)
            recorded = build.protect_record(journal, byte_identity)
            self.assertEqual(recorded["kind"], "tool")
            self.assertEqual(recorded["realpath"], str(wrapper))
            self.assertIsNone(recorded["symlink_target"])
            self.assertEqual(journal.execute([str(wrapper)], "regular-wrapper"), b"wrapper-ran\n")
            self.assertEqual(build.protect_record(journal, byte_identity), recorded)
            self.assertTrue(journal.recheck()["unchanged"])
            wrapper.write_text("#!/bin/sh\nexit 1\n")
            with self.assertRaises(build.crypto.BuildError):
                build.protect_record(journal, byte_identity)

    @unittest.skipUnless(shutil.which("cc"), "host C compiler is unavailable")
    def test_relative_forced_include_is_bound_to_actual_compiler_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            compilation = root / "actual-cwd"
            compilation.mkdir()
            out = root / "output"
            out.mkdir()
            source, header = compilation / "source.c", compilation / "meta_features.h"
            source.write_text("int answer(void) { return FEATURE_VALUE; }\n")
            header.write_text("#define FEATURE_VALUE 37\n")
            journal = build.crypto.Journal(out)
            journal.protect(source)
            journal.protect(header)
            # Neither the controller's cwd nor journal.out contains this header.
            argv = [shutil.which("cc"), "-ffreestanding", "-nostdinc", "-include", "meta_features.h",
                    "-c", "source.c", "-o", str(out / "source.o")]
            result = build.compile_command(journal, argv, "relative-header", cwd=compilation)
            self.assertTrue((out / "source.o").is_file())
            self.assertEqual(result["compilation_directory"], str(compilation))
            self.assertEqual(result["input_count"], 2)
            self.assertTrue(journal.recheck()["unchanged"])

    @unittest.skipUnless(shutil.which("cc"), "host C compiler is unavailable")
    def test_relative_dependency_must_be_declared_and_unchanged_before_compilation(self):
        for declared in (False, True):
            with self.subTest(declared=declared), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                compilation = root / "actual-cwd"
                compilation.mkdir()
                out = root / "output"
                out.mkdir()
                source, header = compilation / "source.c", compilation / "meta_features.h"
                source.write_text("int answer(void) { return FEATURE_VALUE; }\n")
                header.write_text("#define FEATURE_VALUE 37\n")
                journal = build.crypto.Journal(out)
                journal.protect(source)
                if declared:
                    journal.protect(header)
                    header.write_text("#define FEATURE_VALUE 38\n")
                argv = [shutil.which("cc"), "-ffreestanding", "-nostdinc", "-include", "meta_features.h",
                        "-c", "source.c", "-o", str(out / "source.o")]
                with self.assertRaisesRegex(build.crypto.BuildError, "changed before reuse" if declared else "undeclared input"):
                    build.compile_command(journal, argv, "relative-header", cwd=compilation)

    def test_runtime_qualification_cannot_be_obtained_by_renaming_schema(self):
        with tempfile.TemporaryDirectory() as temporary:
            journal = build.crypto.Journal(Path(temporary))
            for report in ({"schema": "route-a-corecrypto-build-v1", "status": "linked-and-validated"},
                           {"schema": "route-a-macos-runtime-link-v1", "status": "failed"},
                           {"schema": "route-a-macos-runtime-link-v1", "status": "linked-and-validated",
                            "bootstrap_relink_byte_identical": False, "retained_inputs_unchanged": True,
                            "undefined_symbol_count": 0}):
                with self.subTest(report=report), self.assertRaises(build.crypto.BuildError):
                    build.runtime_link_plan(report, self.root, journal)


if __name__ == "__main__":
    unittest.main()
