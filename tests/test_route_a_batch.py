"""Resumable standalone batches use the real converter and authored Mach-O data."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import route_a_batch as batch
from arm64_lowering import dependency_identity
from arm64_lowering.macho import parse_macho
from arm64_lowering.pipeline import verify_code_pages
from test_route_a_dyld_roots import synthetic_dyld
from test_route_a_pacga import synthetic_kernel
from test_route_a_pipeline import signed_fixture

needs_llvm = unittest.skipUnless(shutil.which("llvm-mc"), "llvm-mc is required for Sosetta batch decoding")


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.source = self.base / "input with spaces"
        self.source.write_bytes(signed_fixture())
        self.manifest = self.base / "batch.json"
        self.work = self.base / "work"
        self.spec = dict(schema=batch.SCHEMA, profile="ipados27",
                         inputs=[dict(name="first", path=self.source.name)])
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps(self.spec), encoding="utf-8")

    def run_batch(self, **options):
        return batch.run_batch(self.manifest, self.work, plain_pointer_abi=True, **options)[0]

    def artifact(self, name, entry="first", attempt=1):
        return self.work / entry / f"attempt-{attempt:06d}" / name

    def test_two_real_conversions_keep_runtime_limits_and_retained_poe2(self):
        dyld = self.base / "dyld"
        dyld.write_bytes(synthetic_dyld((0xD503237F, 0xD5900040, 0xD5940000, 0xD65F0FFF)))
        self.spec["inputs"].append(dict(name="dyld", path=dyld.name))
        self.save()
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"], result["reused"]), (2, 0, 0))
        self.assertFalse(result["os_boot_verified"] or result["native_execution_verified"])
        for row in result["items"]:
            data = self.artifact("output.arm64", row["name"]).read_bytes()
            signature = verify_code_pages(data, parse_macho(data).code_signature)
            self.assertEqual(row["cdhash"], signature["cdhash"])
        retained = result["items"][1]["retained_isa_requirements"]
        self.assertEqual(retained[0]["instruction_count"], 2)
        self.assertFalse(retained[0]["native_on_a77"])
        self.assertFalse(retained[0]["runtime_dispatch_verified"])

    def test_resume_reuses_unchanged_output_without_rewriting(self):
        self.run_batch()
        saved = self.artifact("rewrite.json").read_bytes()
        with mock.patch.object(batch, "rewrite_userland", side_effect=AssertionError("must reuse")):
            result = self.run_batch(resume=True)
        self.assertEqual(result["reused"], 1)
        self.assertEqual(saved, self.artifact("rewrite.json").read_bytes())
        self.assertEqual(len(list(self.work.glob("summary-*.json"))), 2)

    def test_bad_item_does_not_hide_later_success(self):
        bad = self.base / "pacga"
        bad.write_bytes(signed_fixture((0x9AC23020, 0xD65F0FFF)))
        self.spec["inputs"].insert(0, dict(name="bad", path=bad.name))
        self.save()
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"]), (1, 1))
        self.assertIn("generic_signature", result["items"][0]["error"])
        self.assertTrue(self.artifact("failure.json", "bad").is_file())
        self.assertFalse(self.artifact("output.arm64", "bad").exists())
        self.assertFalse((self.work / "bad/success.json").exists())
        self.assertFalse(result["supplied_inputs_complete"] or result["supplied_domain_qualified"])

    def test_explicit_kernel_bound_pacga_uses_existing_rewriter_admission(self):
        kernel = self.base / "kernel"
        kernel.write_bytes(synthetic_kernel())
        self.source.write_bytes(signed_fixture((0x9AC23020, 0xD65F0FFF)))
        self.spec["options"] = dict(pacga_policy="qarma5-svc-v1", pacga_kernel=kernel.name)
        self.save()
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"]), (1, 0))
        audit = json.loads(self.artifact("audit.json").read_text())
        report = json.loads(self.artifact("rewrite.json").read_text())
        self.assertEqual(audit["preflight_status"], "blocked")
        self.assertEqual(report["pacga_policy"], "qarma5-svc-v1")
        self.assertFalse(report["pacga_runtime"]["runtime_boot_verified"])

    def test_failed_attempt_can_retry_without_erasing_failure(self):
        with mock.patch.object(batch, "rewrite_userland", side_effect=ValueError("transient test failure")):
            self.assertEqual(self.run_batch()["failed"], 1)
        failure = self.artifact("failure.json").read_bytes()
        result = self.run_batch(resume=True)
        self.assertEqual((result["staged"], result["reused"]), (1, 0))
        self.assertEqual(failure, self.artifact("failure.json").read_bytes())
        self.assertTrue(self.artifact("output.arm64", attempt=2).is_file())

    def test_changed_output_or_report_is_rejected_without_overwrite(self):
        self.run_batch()
        for name in ("output.arm64", "rewrite.json", "audit.json"):
            with self.subTest(name=name):
                path = self.artifact(name)
                original = path.read_bytes()
                path.write_bytes(original + b"changed")
                with self.assertRaisesRegex(ValueError, "artifact changed"):
                    self.run_batch(resume=True)
                self.assertEqual(path.read_bytes(), original + b"changed")
                path.write_bytes(original)

    def test_whole_success_directories_cannot_be_swapped_between_inputs(self):
        second = self.base / "second"
        second.write_bytes(signed_fixture((0xD2800560, 0xD65F0FFF)))
        self.spec["inputs"].append(dict(name="second", path=second.name))
        self.save()
        self.assertTrue(self.run_batch()["complete"])
        first_dir, second_dir, temporary = self.work / "first", self.work / "second", self.work / "swap"
        first_dir.rename(temporary)
        second_dir.rename(first_dir)
        temporary.rename(second_dir)
        with self.assertRaisesRegex(ValueError, "different input item"):
            self.run_batch(resume=True)

    def test_pacga_domain_failure_is_recomputed_even_when_all_items_resume(self):
        kernel = self.base / "kernel"
        kernel.write_bytes(synthetic_kernel())
        self.spec["options"] = dict(pacga_policy="qarma5-svc-v1", pacga_kernel=kernel.name)
        self.source.write_bytes(signed_fixture((0xC85FFC20, 0xD63F00A0, 0xC802FC20, 0xD65F0FFF)))
        callee = self.base / "callee"
        callee.write_bytes(signed_fixture((0x9AC23020, 0xD65F0FFF)))
        self.spec["inputs"].append(dict(name="callee", path=callee.name))
        self.save()
        for resume in (False, True):
            with self.subTest(resume=resume):
                result = self.run_batch(resume=resume)
                self.assertEqual((result["staged"], result["failed"]), (2, 0))
                self.assertTrue(all(row["exclusive_edit_admission"]["admitted"] for row in result["items"]))
                self.assertFalse(result["exclusive_domain_admission"]["admitted"])
                self.assertFalse(result["complete"] or result["supplied_domain_qualified"])
                self.assertFalse(result["whole_process_qualified"] or result["omitted_external_owners_qualified"])
                self.assertEqual(result["reused"], 2 if resume else 0)

    def test_json_publication_is_complete_and_never_overwrites(self):
        output = self.base / "marker.json"
        original_link = batch.os.link
        def check_link(source, target, **options):
            self.assertFalse(output.exists())
            self.assertEqual(json.loads(Path(source).read_text()), {"complete": True})
            return original_link(source, target, **options)
        with mock.patch.object(batch.os, "link", side_effect=check_link):
            batch.write_json(output, dict(complete=True))
        with self.assertRaises(FileExistsError):
            batch.write_json(output, dict(complete=False))
        self.assertEqual(json.loads(output.read_text()), {"complete": True})

    def test_changed_input_or_manifest_cannot_reuse_success(self):
        self.run_batch()
        for path in (self.source, self.manifest):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "job inputs.*differ"):
                    self.run_batch(resume=True)
                path.write_bytes(original)
        self.assertEqual(len(list(self.work.glob("summary-*.json"))), 1)

    def test_changed_source_or_dependency_identity_cannot_reuse_success(self):
        self.run_batch()
        original = batch.execution_identity
        def changed(options):
            result = original(options)
            result["packages"]["capstone"]["files_sha256"] = "0" * 64
            return result
        with mock.patch.object(batch, "execution_identity", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "dependencies differ"):
                self.run_batch(resume=True)

    def test_system_package_without_record_binds_imported_code_and_libraries(self):
        root = self.base / "system-numpy"
        root.mkdir()
        init, library, implementation = root / "__init__.py", root / "_core.so", root / "impl.py"
        init.write_text("__version__ = '1.2.3'\n")
        library.write_bytes(b"authored native library placeholder")
        implementation.write_text("VALUE = 1\n")
        (root / "README.txt").write_text("Non-executable packaging text")
        module = SimpleNamespace(__file__=str(init), __path__=[str(root)], __version__="1.2.3")
        distribution = SimpleNamespace(files=None, version="1.2.3")
        with mock.patch.object(dependency_identity.importlib, "import_module", return_value=module), \
             mock.patch.object(dependency_identity.importlib.metadata, "distribution", return_value=distribution):
            before = batch.package_identity("numpy")
            self.assertEqual(before["inventory_source"], "imported-roots")
            self.assertEqual(before["file_count"], 3)
            self.assertEqual(before["imported_file"], str(init))
            self.assertEqual(before["package_roots"], [str(root)])
            for path, changed in ((implementation, b"VALUE = 2\n"), (library, b"changed native library")):
                with self.subTest(path=path.name):
                    original = path.read_bytes()
                    path.write_bytes(changed)
                    self.assertNotEqual(before["files_sha256"], batch.package_identity("numpy")["files_sha256"])
                    path.write_bytes(original)
            with mock.patch.object(dependency_identity, "MAX_PACKAGE_ENTRIES", 1):
                with self.assertRaisesRegex(ValueError, "entry budget"):
                    batch.package_identity("numpy")

    def test_wheel_libraries_outside_imported_root_stay_bound(self):
        root = self.base / "numpy"
        root.mkdir()
        init = root / "__init__.py"
        init.write_text("__version__ = '1.2.3'\n")
        libraries = self.base / "numpy.libs"
        libraries.mkdir()
        native = libraries / "libmath.so.1"
        native.write_bytes(b"authored external library placeholder")
        module = SimpleNamespace(__file__=str(init), __path__=[str(root)], __version__="1.2.3")
        distribution = SimpleNamespace(files=[Path("numpy/__init__.py"), Path("numpy.libs/libmath.so.1")],
                                       version="1.2.3", locate_file=lambda path: self.base / path)
        with mock.patch.object(dependency_identity.importlib, "import_module", return_value=module), \
             mock.patch.object(dependency_identity.importlib.metadata, "distribution", return_value=distribution):
            before = batch.package_identity("numpy")
            self.assertEqual(before["file_count"], 2)
            native.write_bytes(b"changed outside library")
            self.assertNotEqual(before["files_sha256"], batch.package_identity("numpy")["files_sha256"])

    def test_system_package_directory_links_bind_targets_and_their_code(self):
        root, external, replacement = (self.base / part for part in ("numpy", "multiarch", "replacement"))
        for folder in (root, external, replacement):
            folder.mkdir()
        init = root / "__init__.py"
        init.write_text("__version__ = '1.2.3'\n")
        for folder in (external, replacement):
            (folder / "impl.py").write_text("VALUE = 1\n")
            (folder / "native.so").write_bytes(b"authored native library placeholder")
        link = root / "lib"
        link.symlink_to("../multiarch", target_is_directory=True)
        module = SimpleNamespace(__file__=str(init), __path__=[str(root)], __version__="1.2.3")
        distribution = SimpleNamespace(files=None, version="1.2.3")
        with mock.patch.object(dependency_identity.importlib, "import_module", return_value=module), \
             mock.patch.object(dependency_identity.importlib.metadata, "distribution", return_value=distribution):
            before = batch.package_identity("numpy")
            self.assertEqual(before["file_count"], 3)
            self.assertEqual(before["symlinks"][str(link)], dict(target="../multiarch", resolved=str(external)))
            for filename in ("impl.py", "native.so"):
                with self.subTest(filename=filename):
                    source = external / filename
                    original = source.read_bytes()
                    source.write_bytes(original + b" changed")
                    self.assertNotEqual(before["files_sha256"], batch.package_identity("numpy")["files_sha256"])
                    source.write_bytes(original)
            link.unlink()
            link.symlink_to("../replacement", target_is_directory=True)
            after = batch.package_identity("numpy")
            self.assertNotEqual(before["symlinks"], after["symlinks"])
            self.assertNotEqual(batch.digest(batch.canonical(before)), batch.digest(batch.canonical(after)))

    def test_system_package_directory_aliases_scan_once_and_cycles_reject(self):
        root, external = self.base / "numpy", self.base / "multiarch"
        root.mkdir()
        external.mkdir()
        init = root / "__init__.py"
        init.write_text("__version__ = '1.2.3'\n")
        (external / "impl.py").write_text("VALUE = 1\n")
        for label in ("lib", "lib-alias"):
            (root / label).symlink_to("../multiarch", target_is_directory=True)
        module = SimpleNamespace(__file__=str(init), __path__=[str(root)], __version__="1.2.3")
        distribution = SimpleNamespace(files=None, version="1.2.3")
        with mock.patch.object(dependency_identity.importlib, "import_module", return_value=module), \
             mock.patch.object(dependency_identity.importlib.metadata, "distribution", return_value=distribution):
            identity = batch.package_identity("numpy")
            self.assertEqual(identity["file_count"], 2)
            self.assertEqual(len(identity["symlinks"]), 2)
            with mock.patch.object(dependency_identity, "MAX_PACKAGE_ENTRIES", 4):
                self.assertEqual(batch.package_identity("numpy")["file_count"], 2)
            (external / "back").symlink_to(root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "cyclic package directory"):
                batch.package_identity("numpy")

    def test_system_package_pure_symlink_cycle_rejects(self):
        root = self.base / "numpy"
        root.mkdir()
        init = root / "__init__.py"
        init.write_text("__version__ = '1.2.3'\n")
        (root / "cycle-a").symlink_to("cycle-b")
        (root / "cycle-b").symlink_to("cycle-a")
        module = SimpleNamespace(__file__=str(init), __path__=[str(root)], __version__="1.2.3")
        distribution = SimpleNamespace(files=None, version="1.2.3")
        with mock.patch.object(dependency_identity.importlib, "import_module", return_value=module), \
             mock.patch.object(dependency_identity.importlib.metadata, "distribution", return_value=distribution):
            with self.assertRaisesRegex(ValueError, "cyclic package symlink"):
                batch.package_identity("numpy")

    def test_duplicate_names_paths_and_hardlinks_reject_before_work(self):
        alias = self.base / "hardlink"
        os.link(self.source, alias)
        for entry in (dict(name="first", path=alias.name), dict(name="second", path=self.source.name),
                      dict(name="second", path=alias.name), dict(name="../escape", path=self.source.name),
                      dict(name="job.json", path=alias.name)):
            with self.subTest(entry=entry):
                self.spec["inputs"] = [dict(name="first", path=self.source.name), entry]
                self.save()
                with self.assertRaises(ValueError):
                    self.run_batch()
                self.assertFalse(self.work.exists())

    def test_shared_cache_is_a_recorded_failure_not_a_standalone_success(self):
        self.source.write_bytes(b"dyld_v1  arm64e\0\0" + bytes(128))
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"]), (0, 1))
        self.assertFalse(result["shared_cache_processed"])
        self.assertFalse(self.artifact("output.arm64").exists())

    def test_explicit_abi_and_no_overwrite(self):
        with self.assertRaisesRegex(ValueError, "explicitly"):
            batch.run_batch(self.manifest, self.work)
        self.assertFalse(self.work.exists())
        self.run_batch()
        with self.assertRaises(FileExistsError):
            self.run_batch()

    def test_symlinked_result_cannot_be_resumed(self):
        self.run_batch()
        path = self.artifact("output.arm64")
        copy = self.base / "copy"
        path.rename(copy)
        path.symlink_to(copy)
        with self.assertRaisesRegex(ValueError, "symlinked batch artifact"):
            self.run_batch(resume=True)

    def test_sosetta_options_require_a_known_target_and_policy(self):
        for options in (dict(sosetta_retained="reject"), dict(sosetta_target="missing"),
                        dict(sosetta_target=None),
                        dict(sosetta_target="sm8250-kryo585", sosetta_retained="skip")):
            with self.subTest(options=options):
                self.spec["options"] = options
                self.save()
                with self.assertRaises(ValueError):
                    self.run_batch()
                self.assertFalse(self.work.exists())

    @needs_llvm
    def test_sosetta_opt_in_lowers_signed_fixture_and_resumes_with_recomputed_proof(self):
        self.source.write_bytes(signed_fixture((0xD503233F, 0xD9408041, 0x1E7E00A3, 0xD65F0BFF)))
        self.spec["options"] = dict(sosetta_target="sm8250-kryo585")
        self.save()
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"]), (1, 0))
        self.assertTrue(result["complete"])
        row = result["items"][0]
        self.assertTrue(row["target_isa_audited"] and row["sosetta"]["native_on_target"])
        self.assertEqual(len(row["sosetta"]["island_addresses"]), 2)
        self.assertFalse(row["native_execution_verified"] or row["os_boot_verified"])
        report = json.loads(self.artifact("rewrite.json").read_text())
        output = self.artifact("output.arm64").read_bytes()
        self.assertEqual(report["independent_signature"],
                         verify_code_pages(output, parse_macho(output).code_signature))
        original_report = self.artifact("rewrite.json").read_bytes()
        with mock.patch.object(batch, "rewrite_selected", wraps=batch.rewrite_selected) as rewrite:
            resumed = self.run_batch(resume=True)
        self.assertEqual(resumed["reused"], 1)
        self.assertGreaterEqual(rewrite.call_count, 1)
        self.assertEqual(self.artifact("rewrite.json").read_bytes(), original_report)
        self.assertEqual(len(list((self.work / "first").glob("attempt-*"))), 1)

    @needs_llvm
    def test_sosetta_retained_policy_reports_or_rejects_without_losing_later_items(self):
        self.source.write_bytes(synthetic_dyld((0xD503237F, 0xD5900040, 0xD5940000, 0xD65F0FFF)))
        second = self.base / "second"
        second.write_bytes(signed_fixture())
        self.spec["inputs"].append(dict(name="second", path=second.name))
        self.spec["options"] = dict(sosetta_target="sm8250-kryo585")
        self.save()
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"]), (2, 0))
        row = result["items"][0]
        self.assertTrue(row["target_isa_audited"])
        self.assertFalse(row["sosetta"]["native_on_target"])
        retained = row["sosetta"]["retained"]
        self.assertEqual([(group["feature"], group["sites"]) for group in retained], [("FEAT_S1POE2", 2)])
        self.spec["options"]["sosetta_retained"] = "reject"
        self.save()
        with self.assertRaisesRegex(ValueError, "job inputs.*differ"):
            self.run_batch(resume=True)
        self.work = self.base / "strict-work"
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"]), (1, 1))
        self.assertIn("image retains instructions", result["items"][0]["error"])
        self.assertFalse(self.artifact("output.arm64").exists())
        self.assertFalse(result["complete"] or result["supplied_domain_qualified"])

    @needs_llvm
    def test_sosetta_source_and_target_catalog_identity_prevent_stale_resume(self):
        self.spec["options"] = dict(sosetta_target="sm8250-kryo585")
        self.save()
        self.assertTrue(self.run_batch()["complete"])
        bound = json.loads((self.work / "job.json").read_text())
        self.assertEqual(bound["options"]["sosetta_retained"], "report")
        sources = bound["execution"]["sosetta_cli"]["sources_sha256"]
        self.assertIn("sosetta/crates/sosetta-core/src/rules.rs", sources)
        self.assertIn("sosetta/configs/sosetta-targets.json", sources)
        self.assertEqual(bound["execution"]["sosetta_target"]["name"], "sm8250-kryo585")
        import sosetta_cli
        self.assertIn("upstream/sources.lock.json", sources)
        self.assertEqual(bound["execution"]["sosetta_cli"]["pinned_source"]["commit"],
                         sosetta_cli.pinned_source()["commit"])
        digest = sosetta_cli.sha256
        for name, target_path in (
            ("sosetta/crates/sosetta-core/src/rules.rs", sosetta_cli.sosetta_root() / "crates/sosetta-core/src/rules.rs"),
            ("sosetta/configs/sosetta-targets.json", sosetta_cli.catalog_path()),
        ):
            def changed(path, target=target_path):
                return "0" * 64 if Path(path).resolve() == target.resolve() else digest(path)
            with self.subTest(name=name), mock.patch.object(sosetta_cli, "sha256", side_effect=changed):
                with self.assertRaisesRegex(ValueError, "dependencies differ"):
                    self.run_batch(resume=True)

    @needs_llvm
    def test_sosetta_report_cannot_be_resealed_to_skip_recomputation(self):
        self.spec["options"] = dict(sosetta_target="sm8250-kryo585")
        self.save()
        self.assertTrue(self.run_batch()["complete"])
        report_path = self.artifact("rewrite.json")
        report = json.loads(report_path.read_text())
        report["sosetta"]["proof"]["proven_instructions"] += 1
        report_path.write_text(json.dumps(report))
        success_path = self.work / "first/success.json"
        receipt = json.loads(success_path.read_text())
        receipt["artifacts"]["rewrite.json"] = batch.file_identity(report_path)
        success_path.write_text(json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "recomputed Sosetta proof"):
            self.run_batch(resume=True)

    @needs_llvm
    def test_sosetta_cross_image_exclusive_escape_blocks_islands_on_resume_too(self):
        # The first image can call a second image with a live monitor. Under
        # PACGA reject the old admission report does not analyze this state.
        self.source.write_bytes(signed_fixture((0xC85FFC20, 0xD63F00A0, 0xC802FC20, 0xD65F0FFF)))
        callee = self.base / "callee"
        callee.write_bytes(signed_fixture((0x1E7E00A3, 0xD65F0FFF)))
        self.spec["inputs"].append(dict(name="callee", path=callee.name))
        self.spec["options"] = dict(sosetta_target="sm8250-kryo585")
        self.save()
        for resume in (False, True):
            with self.subTest(resume=resume):
                result = self.run_batch(resume=resume)
                self.assertEqual((result["staged"], result["failed"]), (2, 0))
                self.assertTrue(result["exclusive_domain_admission"]["admitted"])
                domain = result["sosetta_exclusive_domain_admission"]
                self.assertFalse(domain["admitted"])
                self.assertEqual(domain["introduced_islands"][0]["owner"], "callee")
                self.assertEqual(domain["live_state_escapes"][0]["owner"], "first")
                self.assertFalse(result["complete"] or result["supplied_domain_qualified"])
                self.assertEqual(result["reused"], 2 if resume else 0)

    @needs_llvm
    def test_sosetta_opt_in_preserves_kernel_bound_pacga_admission(self):
        kernel = self.base / "kernel"
        kernel.write_bytes(synthetic_kernel())
        self.source.write_bytes(signed_fixture((0x9AC23020, 0xD65F0FFF)))
        self.spec["options"] = dict(pacga_policy="qarma5-svc-v1", pacga_kernel=kernel.name,
                                    sosetta_target="sm8250-kryo585")
        self.save()
        result = self.run_batch()
        self.assertEqual((result["staged"], result["failed"]), (1, 0))
        report = json.loads(self.artifact("rewrite.json").read_text())
        self.assertEqual(report["pacga_policy"], "qarma5-svc-v1")
        self.assertTrue(report["target_isa_audited"])
        self.assertFalse(report["pacga_runtime"]["runtime_boot_verified"])
        self.assertTrue(result["exclusive_domain_admission"]["introduced_exceptions"])


if __name__ == "__main__":
    unittest.main()
