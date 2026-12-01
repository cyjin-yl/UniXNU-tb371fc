"""Restart integration tests with the real CFG rewriter and signed authored input."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from test_route_a_pipeline import signed_fixture
from test_route_a_pacga import synthetic_kernel
from test_route_a_proof import module
from arm64_lowering import dependency_identity
from arm64_lowering import tree_checkpoint as checkpoint


class InlinePool:
    """Only scheduling is replaced; discovery, rewriting and signatures stay real."""
    stop_after = None

    def __init__(self, count, initializer, arguments):
        initializer(*arguments)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def imap_unordered(self, function, groups, chunksize):
        for index, group in enumerate(groups):
            if self.stop_after is not None and index == self.stop_after:
                raise KeyboardInterrupt("authored interruption between completed images")
            yield function(group)


class TreeRestartTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.root = self.base / "root"
        self.root.mkdir()
        self.driver = module("rewrite-zeta-userland-tree")
        self.registration = mock.patch.dict(sys.modules, {self.driver.__name__: self.driver})
        self.registration.start()
        self.trust = self.base / "original-trust.im4p"
        self.a = signed_fixture((0xD2800540, 0xD65F0FFF))
        self.b = signed_fixture((0xD2800560, 0xD65F0FFF))
        self.c = signed_fixture((0xD2800580, 0xD65F0FFF))
        self.put("/sbin/a", self.a)
        self.put("/sbin/b", self.b)
        self.write_trust(self.a, self.b, self.c)

    def tearDown(self):
        self.registration.stop()
        self.temporary.cleanup()

    def put(self, name, raw):
        path = self.root / name.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o750)
        return path

    def write_trust(self, *images):
        engine = self.driver.rewriter
        hashes = sorted({engine.cdhash(raw, engine.code_directory(raw, engine.parse(raw))) for raw in images})
        raw = struct.pack("<I16sI", 2, bytes(range(16)), len(hashes))
        raw += b"".join(value + bytes([2, 0, 0, 0]) for value in hashes)

        def der(tag, value):
            size = len(value)
            length = bytes([size]) if size < 128 else bytes([0x82]) + size.to_bytes(2, "big")
            return bytes([tag]) + length + value

        payload = der(0x16, b"IM4P") + der(0x16, b"trst") + der(0x16, b"fixture") + der(4, raw)
        self.trust.write_bytes(der(0x30, payload))

    def arguments(self, number, *, previous=None, extra=()):
        output = self.base / f"output-{number}"
        report = self.base / f"report-{number}.json"
        listing = self.base / f"files-{number}.json"
        args = ["--root", str(self.root), "--output", str(output),
                "--report", str(report), "--file-list", str(listing),
                "--apple-trust-cache", str(self.trust), "--jobs", "1", *extra]
        if previous is not None:
            args += ["--resume-from", str(self.base / f"output-{previous}")]
        return args

    def run_batch(self, number, *, previous=None, pool=InlinePool, extra=()):
        with mock.patch.object(self.driver.multiprocessing, "Pool", pool):
            code = self.driver.main(self.arguments(number, previous=previous, extra=extra))
        report = json.loads((self.base / f"report-{number}.json").read_text())
        return code, report

    def checkpoint_path(self, number, paths):
        return self.base / f"output-{number}" / checkpoint.DIRECTORY / checkpoint.entry_name(paths)

    def test_interrupted_batch_reuses_completed_image_and_finishes_missing_image(self):
        class Interrupted(InlinePool):
            stop_after = 1

        with self.assertRaises(KeyboardInterrupt):
            self.run_batch(1, pool=Interrupted)
        self.assertFalse((self.base / "report-1.json").exists())
        self.assertTrue(self.checkpoint_path(1, ["/sbin/a"]).exists())
        self.assertFalse(self.checkpoint_path(1, ["/sbin/b"]).exists())
        with mock.patch.object(self.driver.rewriter, "rewrite", wraps=self.driver.rewriter.rewrite) as rewrite:
            code, result = self.run_batch(2, previous=1)
        self.assertEqual(code, 0)
        self.assertEqual(rewrite.call_count, 1)
        self.assertEqual(result["checkpoints"]["reused_images"], 1)
        self.assertEqual(result["checkpoints"]["analyzed_images"], 1)
        self.assertEqual(len(result["images"]), 2)
        self.assertTrue(result["complete"])
        self.assertFalse(result["os_boot_verified"])

    def test_real_pool_restart_preserves_hard_links_without_running_cfg_again(self):
        alias = self.root / "usr/libexec/a"
        alias.parent.mkdir(parents=True)
        os.link(self.root / "sbin/a", alias)
        self.assertEqual(self.driver.main(self.arguments(1)), 0)
        with mock.patch.object(self.driver.rewriter, "rewrite", side_effect=AssertionError("CFG should be reused")):
            code, result = self.run_batch(2, previous=1)
        self.assertEqual(code, 0)
        self.assertEqual(result["checkpoints"]["reused_images"], 2)
        self.assertEqual(result["totals"]["paths"], 3)
        for image in result["images"]:
            relative = image["output"].lstrip("/")
            self.assertEqual((self.base / "output-1" / relative).read_bytes(),
                             (self.base / "output-2" / relative).read_bytes())
            self.assertFalse(image["target_isa_audited"])
            self.assertIn("retained_isa_requirements", image)

    def test_changed_input_is_reanalyzed_while_unchanged_input_is_reused(self):
        self.run_batch(1)
        self.put("/sbin/a", self.c)
        with mock.patch.object(self.driver.rewriter, "rewrite", wraps=self.driver.rewriter.rewrite) as rewrite:
            code, result = self.run_batch(2, previous=1)
        self.assertEqual((code, rewrite.call_count), (0, 1))
        self.assertEqual(result["checkpoints"]["reused_images"], 1)
        image = next(row for row in result["images"] if row["paths"] == ["/sbin/a"])
        self.assertEqual(image["input_sha256"], hashlib.sha256(self.c).hexdigest())

    def test_corrupt_output_is_reported_and_no_partial_file_list_is_published(self):
        self.run_batch(1)
        path = self.base / "output-1/sbin/a"
        data = bytearray(path.read_bytes())
        data[0x400] ^= 1
        path.write_bytes(data)
        code, result = self.run_batch(2, previous=1)
        self.assertEqual(code, 1)
        self.assertFalse(result["complete"])
        self.assertIn("output bytes differ", result["failures"][0]["error"])
        self.assertFalse((self.base / "files-2.json").exists())

    def test_corrupt_checkpoint_checksum_is_not_silently_adopted(self):
        self.run_batch(1)
        path = self.checkpoint_path(1, ["/sbin/a"])
        value = json.loads(path.read_text())
        value["payload"]["image"]["instruction_edits"] += 1
        path.write_text(json.dumps(value))
        code, result = self.run_batch(2, previous=1)
        self.assertEqual(code, 1)
        self.assertIn("checkpoint checksum differs", result["failures"][0]["error"])
        self.assertFalse((self.base / "files-2.json").exists())

    def test_changed_rules_reject_resume_before_output_creation(self):
        self.run_batch(1)
        original = checkpoint.make_binding

        def changed(**kwargs):
            value = original(**kwargs)
            value["standalone_sources"]["authored-rule-change.py"] = "0" * 64
            return value

        with mock.patch.object(checkpoint, "make_binding", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "resume rules"):
                self.run_batch(2, previous=1)
        self.assertFalse((self.base / "output-2").exists())

    def test_same_version_package_content_changes_reject_resume_before_output_creation(self):
        # Only package locations/metadata are supplied by fixtures. The shared
        # inventory reads real files and the initial conversion uses the real CFG.
        real_import = dependency_identity.importlib.import_module
        real_distribution = dependency_identity.importlib.metadata.distribution
        modules, distributions, files = {}, {}, []
        for name in ("capstone", "numpy"):
            package = self.base / "dependency-fixtures" / name
            package.mkdir(parents=True)
            version = real_import(name).__version__
            init, library = package / "__init__.py", package / "native.so"
            init.write_text(f"__version__ = {version!r}\nVALUE = 1\n")
            library.write_bytes(b"original native library fixture\n")
            modules[name] = SimpleNamespace(__file__=str(init), __path__=[str(package)], __version__=version)
            distributions[name] = SimpleNamespace(files=None, version=real_distribution(name).version)
            files.extend(((name, init), (name, library)))

        def imported(name, *args, **kwargs):
            return modules[name] if name in modules else real_import(name, *args, **kwargs)

        def distribution(name):
            return distributions[name] if name in distributions else real_distribution(name)

        with mock.patch.object(dependency_identity.importlib, "import_module", side_effect=imported), \
             mock.patch.object(dependency_identity.importlib.metadata, "distribution", side_effect=distribution):
            self.assertEqual(self.run_batch(1)[0], 0)
            before = {name: dependency_identity.package_identity(name) for name in modules}
            for number, (name, path) in enumerate(files, 2):
                with self.subTest(package=name, file=path.name):
                    original = path.read_bytes()
                    changed = original.replace(b"VALUE = 1", b"VALUE = 2").replace(b"original", b"modified")
                    self.assertEqual(len(original), len(changed))
                    path.write_bytes(changed)
                    after = dependency_identity.package_identity(name)
                    self.assertEqual(before[name]["version"], after["version"])
                    self.assertEqual(before[name]["imported_version"], after["imported_version"])
                    self.assertNotEqual(before[name]["files_sha256"], after["files_sha256"])
                    with self.assertRaisesRegex(ValueError, "resume rules, decoder"):
                        self.run_batch(number, previous=1)
                    self.assertFalse((self.base / f"output-{number}").exists())
                    path.write_bytes(original)

    def test_same_version_python_bytes_reject_resume_before_output_creation(self):
        executable = self.base / "interpreter-identity-fixture"
        executable.write_bytes(b"original interpreter fixture\n")
        # InlinePool does not launch this authored file. The production identity
        # helper must still bind its bytes rather than only sys.version_info.
        with mock.patch.object(dependency_identity.sys, "executable", str(executable)):
            self.assertEqual(self.run_batch(1)[0], 0)
            before = dependency_identity.python_identity()
            executable.write_bytes(b"modified interpreter fixture\n")
            after = dependency_identity.python_identity()
            self.assertEqual(before["version"], after["version"])
            self.assertEqual(before["executable"]["bytes"], after["executable"]["bytes"])
            self.assertNotEqual(before["executable"]["sha256"], after["executable"]["sha256"])
            with self.assertRaisesRegex(ValueError, "resume rules, decoder"):
                self.run_batch(2, previous=1)
        self.assertFalse((self.base / "output-2").exists())

    def test_changed_trust_inputs_reject_resume_before_output_creation(self):
        self.run_batch(1)
        self.write_trust(self.a, self.b)
        with self.assertRaisesRegex(ValueError, "trust inputs differ"):
            self.run_batch(2, previous=1)
        self.assertFalse((self.base / "output-2").exists())

    def test_changed_signing_policy_rejects_resume_before_output_creation(self):
        self.run_batch(1)
        with self.assertRaisesRegex(ValueError, "signing policy"):
            self.run_batch(2, previous=1, extra=("--hardened-runtime",))
        self.assertFalse((self.base / "output-2").exists())

    def test_old_output_without_a_committed_checkpoint_is_rebuilt(self):
        self.run_batch(1)
        self.checkpoint_path(1, ["/sbin/a"]).unlink()
        with mock.patch.object(self.driver.rewriter, "rewrite", wraps=self.driver.rewriter.rewrite) as rewrite:
            code, result = self.run_batch(2, previous=1)
        self.assertEqual((code, rewrite.call_count), (0, 1))
        self.assertEqual(result["checkpoints"]["reused_images"], 1)

    def test_symlinked_cached_output_is_rejected(self):
        self.run_batch(1)
        source = self.base / "output-1/sbin/a"
        outside = self.base / "separate-output"
        source.rename(outside)
        source.symlink_to(outside)
        code, result = self.run_batch(2, previous=1)
        self.assertEqual(code, 1)
        self.assertRegex(result["failures"][0]["error"], "escapes|symlink")
        self.assertFalse((self.base / "files-2.json").exists())

    def test_resumed_callee_and_new_live_monitor_caller_repeat_domain_admission(self):
        # The first batch contains only B. The second discovers A and reuses B;
        # the new A->B composition must still reject the inherited reservation.
        self.root.joinpath("sbin/a").unlink()
        self.root.joinpath("sbin/b").unlink()
        caller = signed_fixture((0xC85FFC20, 0xD63F00A0, 0xC802FC20, 0xD65F0FFF))
        callee = signed_fixture((0x9AC23020, 0xD65F0FFF))
        self.put("/usr/lib/b", callee)
        self.write_trust(caller, callee)
        kernel = self.base / "kernel"
        kernel.write_bytes(synthetic_kernel())
        extra = ("--pacga-policy", self.driver.pacga.ABI, "--pacga-kernel", str(kernel))
        self.assertEqual(self.run_batch(1, extra=extra)[0], 0)
        self.put("/sbin/a", caller)
        code, result = self.run_batch(2, previous=1, extra=extra)
        self.assertEqual(code, 1)
        self.assertEqual(result["checkpoints"]["reused_images"], 1)
        self.assertEqual(len(result["images"]), 2)
        self.assertFalse(result["exclusive_domain_admission"]["admitted"])
        self.assertEqual(result["failures"][-1]["paths"], ["<conversion-domain>"])
        self.assertFalse((self.base / "files-2.json").exists())

    def test_existing_file_list_is_preserved_before_any_output_is_created(self):
        path = self.base / "files-1.json"
        path.write_bytes(b"existing")
        with self.assertRaisesRegex(ValueError, "refusing to overwrite"):
            self.run_batch(1)
        self.assertEqual(path.read_bytes(), b"existing")
        self.assertFalse((self.base / "output-1").exists())


if __name__ == "__main__":
    unittest.main()
