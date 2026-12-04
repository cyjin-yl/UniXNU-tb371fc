"""Receipt admission only; these fixtures do not execute a kernel or provider."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "macos_corecrypto_probe_test", ROOT / "scripts/probe_route_a_corecrypto.py")
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)


class MacOSBuildAdmission(unittest.TestCase):
    MACROS = ("#define XNU_TARGET_OS_OSX 1\n"
              "#define __arm64__ 1\n"
              "#define XNU_SOURCE_CORECRYPTO14 1\n")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="macos-crypto-probe-")
        self.addCleanup(self.temporary.cleanup)
        self.out = Path(self.temporary.name)
        self.candidate = self.out / "runtime.macho"
        self.candidate.write_bytes(b"synthetic runtime candidate for receipt admission only")
        self.relinked = self.out / "relinked.macho"
        self.relinked.write_bytes(self.candidate.read_bytes())
        self.macros = self.out / "prng.macros"
        self.macros.write_text(self.MACROS)
        self.runtime_path = self.out / "runtime-report.json"
        candidate = P.entry.identity(self.candidate)
        self.runtime = {
            "schema": "route-a-macos-runtime-link-v1", "status": "linked-and-validated",
            "retained_inputs_unchanged": True, "undefined_symbol_count": 0,
            "kernel": {"path": candidate["path"], "bytes": candidate["size"], "sha256": candidate["sha256"]},
            "configurations": {unit: {
                "kernel_os": "XNU_TARGET_OS_OSX", "ordinary_arm64": True,
                "pacga_svc": 1, "sosetta_rust_ffi": 1,
            } for unit in ("status", "sleh", "locore")},
        }
        self.built = {
            "schema": "route-a-macos-corecrypto-build-v1", "build_verified": True,
            "input_recheck": {"unchanged": True},
            "baseline_relink": {"candidate": P.entry.identity(self.relinked), "matches_runtime_candidate": True},
            "macos_configuration": {"kernel_os": "XNU_TARGET_OS_OSX", "ordinary_arm64": True,
                                    "source_crypto_provider": 1, "macros": P.entry.identity(self.macros)},
        }
        self.save_runtime()

    def save_runtime(self):
        self.runtime_path.write_text(json.dumps(self.runtime))
        self.built["runtime_link_report"] = P.entry.identity(self.runtime_path)

    def admit(self):
        return P.admit_build_report(self.built, P.build.Journal(self.out))

    def test_independent_macos_inputs_are_bound_without_boot_qualification(self):
        journal = P.build.Journal(self.out)
        result = P.admit_build_report(self.built, journal)
        self.assertEqual(result["kernel_os"], "XNU_TARGET_OS_OSX")
        self.assertEqual(result["source_crypto_provider"], 1)
        self.assertEqual(set(journal.records),
                         {str(self.runtime_path), str(self.candidate), str(self.relinked), str(self.macros)})
        self.assertFalse(any("boot" in name or "verified" in name for name in result))

    def test_legacy_schema_retains_its_existing_admission(self):
        old = {"schema": "route-a-corecrypto-build-v1", "build_verified": True,
               "input_recheck": {"unchanged": True}}
        self.assertIsNone(P.admit_build_report(old, P.build.Journal(self.out)))
        for field, value in (("schema", "unknown"), ("build_verified", False),
                             ("input_recheck", {"unchanged": False})):
            with self.subTest(field=field), self.assertRaises(P.build.BuildError):
                P.admit_build_report(dict(old, **{field: value}), P.build.Journal(self.out))

    def test_changed_macro_bytes_are_rejected(self):
        self.macros.write_text(self.MACROS + "#define EXTRA 1\n")
        with self.assertRaisesRegex(P.build.BuildError, "compiler macros changed"):
            self.admit()

    def test_wrong_target_provider_and_pointer_abi_are_rejected_after_rehash(self):
        values = [
            self.MACROS.replace("XNU_TARGET_OS_OSX", "XNU_TARGET_OS_IOS"),
            self.MACROS.replace("XNU_TARGET_OS_OSX 1", "XNU_TARGET_OS_OSX 0"),
            self.MACROS.replace("XNU_TARGET_OS_OSX 1", "XNU_TARGET_OS_OSX 2"),
            self.MACROS.replace("XNU_TARGET_OS_OSX 1", "XNU_TARGET_OS_OSX"),
            self.MACROS + "#define XNU_TARGET_OS_IOS 1\n",
            self.MACROS.replace("XNU_SOURCE_CORECRYPTO14 1", "XNU_SOURCE_CORECRYPTO14 0"),
            self.MACROS.replace("__arm64__", "__arm64e__"),
            self.MACROS + "#define __arm64e__ 1\n",
            self.MACROS + "#define __ARM_KERNEL_PROTECT__ 1\n",
        ]
        for macros in values:
            with self.subTest(macros=macros):
                self.macros.write_text(macros)
                self.built["macos_configuration"]["macros"] = P.entry.identity(self.macros)
                with self.assertRaisesRegex(P.build.BuildError, "actual PRNG compiler macros"):
                    self.admit()

    def test_duplicate_macro_definitions_are_not_silently_overwritten(self):
        self.macros.write_text(self.MACROS + "#define XNU_SOURCE_CORECRYPTO14 1\n")
        self.built["macos_configuration"]["macros"] = P.entry.identity(self.macros)
        with self.assertRaisesRegex(P.build.BuildError, "duplicate definitions"):
            self.admit()

    def test_foreign_or_failed_runtime_receipt_is_rejected(self):
        original = copy.deepcopy(self.runtime)
        for field, value in (("schema", "route-a-corecrypto-build-v1"),
                             ("status", "failed"), ("undefined_symbol_count", 1),
                             ("retained_inputs_unchanged", False)):
            with self.subTest(field=field):
                self.runtime = dict(original, **{field: value})
                self.save_runtime()
                with self.assertRaisesRegex(P.build.BuildError, "independently linked and validated"):
                    self.admit()
        for unit in ("status", "sleh", "locore"):
            with self.subTest(unit=unit):
                self.runtime = copy.deepcopy(original)
                self.runtime["configurations"][unit]["kernel_os"] = "XNU_TARGET_OS_IOS"
                self.save_runtime()
                with self.assertRaisesRegex(P.build.BuildError, "not the macOS PACGA/Sosetta"):
                    self.admit()

    def test_baseline_from_another_candidate_is_rejected_even_with_fresh_hash(self):
        self.relinked.write_bytes(b"another kernel")
        self.built["baseline_relink"]["candidate"] = P.entry.identity(self.relinked)
        with self.assertRaisesRegex(P.build.BuildError, "differs from its own runtime candidate"):
            self.admit()

    def test_changed_original_runtime_kernel_is_rejected(self):
        self.candidate.write_bytes(b"replacement runtime kernel")
        with self.assertRaisesRegex(P.build.BuildError, "runtime candidate changed"):
            self.admit()


if __name__ == "__main__":
    unittest.main()
