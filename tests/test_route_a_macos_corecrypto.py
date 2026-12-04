"""Semantic boundaries for the independent macOS provider increment."""
from copy import deepcopy
import importlib.util
from pathlib import Path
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
