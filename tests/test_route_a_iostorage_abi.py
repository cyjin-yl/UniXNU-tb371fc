"""Small boundary tests; the real kernelcache reconstruction is a separate gate."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "scripts/route_a_iostorage_abi/extract.py"
SPEC = importlib.util.spec_from_file_location("iostorage_abi_extract", MODULE)
abi = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(abi)


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.inputs = self.base / "inputs"
        self.inputs.mkdir()
        self.scratch = self.base / "scratch"
        self.scratch.mkdir()
        self.file = self.inputs / "input"
        self.file.write_bytes(b"authored test input\n")

    def tearDown(self):
        self.temp.cleanup()

    def plan(self, output, package=None):
        return abi.checked_output(output, [self.file], package or ROOT)

    def test_projection_is_metadata_only_and_not_a_binding_approval(self):
        data = (ROOT / "scripts/route_a_iostorage_abi/metadata-only.json").read_bytes()
        value = abi.read_metadata(data)
        self.assertFalse(value["binding_approval"])
        self.assertNotEqual(abi.digest(data), abi.CONTRACT_SHA256)
        self.assertEqual(len(value["instruction_restorations"]), 14)
        self.assertEqual(sum(r["instruction_count"] for r in value["instruction_restorations"]), 155)
        for _, node in abi.walk(value["contract_projection"]):
            self.assertFalse(set(node) & {"instructions", "word", "mnemonic", "operands"})

    def test_changed_metadata_cannot_create_a_new_approval(self):
        data = (ROOT / "scripts/route_a_iostorage_abi/metadata-only.json").read_bytes()
        value = json.loads(data)
        value["contract_projection"]["bindings"]["__ZTV20IOBlockStorageDevice"]["target"] = "0x0"
        with self.assertRaisesRegex(ValueError, "projection changed"):
            abi.read_metadata(abi.encoded(value))

    def test_regular_read_is_pinned_and_does_not_write(self):
        before = self.file.read_bytes()
        actual, record = abi.read_pinned(self.file, abi.digest(before), 4096)
        self.assertEqual(actual, before)
        self.assertEqual(record["bytes"], len(before))
        self.assertEqual(self.file.read_bytes(), before)

    def test_hash_and_size_failures_leave_scratch_empty(self):
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            abi.read_pinned(self.file, "0" * 64, 4096)
        with self.assertRaisesRegex(ValueError, "outside its bound"):
            abi.read_pinned(self.file, "0" * 64, 1)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_fifo_and_directory_are_rejected_without_blocking(self):
        fifo = self.inputs / "fifo"
        os.mkfifo(fifo)
        for path in (fifo, self.inputs):
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                abi.read_pinned(path, "0" * 64, 4096)

    def test_explicit_fresh_scratch_is_only_planned(self):
        wanted = self.scratch / "fresh"
        output, _ = self.plan(wanted)
        self.assertEqual(output, wanted)
        self.assertFalse(wanted.exists())

    def test_existing_directory_file_and_dangling_output_are_rejected(self):
        paths = [self.scratch / "directory", self.scratch / "file", self.scratch / "link"]
        paths[0].mkdir()
        paths[1].write_text("keep")
        paths[2].symlink_to(self.scratch / "absent")
        for path in paths:
            with self.assertRaisesRegex(ValueError, "already exists"):
                self.plan(path)
        self.assertEqual(paths[1].read_text(), "keep")

    def test_input_and_entire_source_package_are_protected(self):
        package = self.base / "package"
        package.mkdir()
        docs = package / "docs"
        docs.mkdir()
        for wanted in (self.inputs / "new", docs / "new"):
            with self.assertRaisesRegex(ValueError, "protected"):
                self.plan(wanted, package)
            self.assertFalse(wanted.exists())

    def test_resolved_symlink_cannot_enter_input_tree(self):
        link = self.scratch / "alias"
        link.symlink_to(self.inputs, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "protected"):
            self.plan(link / "new")
        self.assertFalse((self.inputs / "new").exists())

    def test_git_worktree_file_protects_entire_checkout(self):
        checkout = self.base / "checkout"
        package = checkout / "nested"
        package.mkdir(parents=True)
        (checkout / ".git").write_text("gitdir: /unused/authored-test\n")
        with self.assertRaisesRegex(ValueError, "protected"):
            self.plan(checkout / "new", package)

    def test_missing_or_dangling_parent_is_not_created(self):
        with self.assertRaisesRegex(ValueError, "scratch parent"):
            self.plan(self.scratch / "absent" / "new")
        link = self.scratch / "link"
        link.symlink_to(self.scratch / "absent", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "dangling"):
            self.plan(link / "new")

    def test_exclusive_output_does_not_replace_an_existing_result(self):
        output, _ = self.plan(self.scratch / "fresh")
        abi.write_result(output, b"authored contract\n", {"authored": True})
        self.assertEqual((output / "provider-imports.json").read_bytes(), b"authored contract\n")
        self.assertEqual((output / "provider-imports.json").stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            abi.write_result(output, b"replacement\n", {})
        self.assertEqual((output / "provider-imports.json").read_bytes(), b"authored contract\n")


if __name__ == "__main__":
    unittest.main()
