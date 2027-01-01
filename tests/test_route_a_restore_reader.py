"""Private scratch input for the launchd root builder, with authored bytes."""
import hashlib
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/route_a_tb371fc_hw_loader"))
import make_launchd_root as root


def wrap(data):
    item = b"\x16\x04IM4P\x16\x04rdsk\x16\x010\x04\x84" + len(data).to_bytes(4, "big") + data
    return b"\x30\x84" + len(item).to_bytes(4, "big") + item


class RestoreReader(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.path = self.directory / "input"
        self.payload = bytes(32) + b"NXSB" + bytes(4096 - 36) + bytes(range(256)) * 4096
        self.wrapped = wrap(self.payload)

    def open(self, data, expected=None):
        self.path.write_bytes(data)
        return root.source_image("tool", self.path, expected or root.sha(data), self.directory)

    def test_exact_bytes_and_lifetime(self):
        with self.assertRaisesRegex(RuntimeError, "abort build"):
            with self.open(self.wrapped) as image:
                self.assertNotEqual(image.path, self.path)
                self.assertEqual(image.path.read_bytes(), self.payload)
                self.assertEqual(image.path.stat().st_mode & 0o077, 0)
                self.assertEqual(root.digest_and_size(image.path),
                                 (hashlib.sha256(self.payload).hexdigest(), len(self.payload)))
                raise RuntimeError("abort build")
        self.assertFalse(image.path.exists())
        self.assertEqual(self.path.read_bytes(), self.wrapped)

    def test_changed_source_or_payload_only_digest_fails_before_use(self):
        for data in (self.wrapped, self.wrapped[:-1] + b"!", b"raw"):
            with self.assertRaisesRegex(SystemExit, "differs"):
                with self.open(data, root.sha(self.payload)):
                    self.fail("unverified source accepted")
            self.assertEqual(list(self.directory.iterdir()), [self.path])

    def test_other_encodings_and_tight_space_keep_the_original_reader(self):
        for data in (self.payload, b"", self.wrapped[:-1], self.wrapped + b"!",
                     self.wrapped.replace(b"rdsk", b"other", 1),
                     wrap(self.payload + b"x"), wrap(bytes(4096)),
                     self.wrapped[:23] + bytes(4) + self.wrapped[27:]):
            with self.open(data) as image:
                self.assertEqual(image.path, self.path)
        with patch.object(root.shutil, "disk_usage") as usage:
            usage.return_value.free = 0
            with self.open(self.wrapped) as image:
                self.assertEqual(image.path, self.path)

    def test_scratch_released_before_first_output_and_optional(self):
        self.path.write_bytes(self.wrapped)
        for direct in (False, True):
            output = self.directory / f"output-{direct}"
            argv = ["make_launchd_root", "--image", str(self.path), "--image-sha256", root.sha(self.wrapped),
                    "--apfs-tool", str(self.path), "--sosetta", str(self.path),
                    "--pacga-kernel", str(self.path), "--output", str(output), "--normal-boot"]
            if direct:
                argv.append("--no-restore-scratch")

            def collect(image, *args):
                self.assertEqual(image.path == self.path, direct)
                self.assertTrue(image.path.exists())
                return {}, {}, [], []

            def before_tar(*args):
                self.assertFalse(list(self.directory.glob("*.raw")))
                raise RuntimeError("before tar")

            with patch.object(sys, "argv", argv), patch.object(root, "closure", collect), \
                    patch.object(root.Image, "links", return_value=None), \
                    patch.object(root.Image, "read", return_value=b"test") as read, \
                    patch.object(root, "root_tar", before_tar):
                with self.assertRaisesRegex(RuntimeError, "before tar"):
                    root.main()
                read.assert_called_once_with(root.PROTECTED_PATHS)

    def test_empty_file_is_read_and_a_missing_one_is_not(self):
        image = root.Image("unused", "unused")
        for code, good in ((0, True), (1, False)):
            image.run = lambda *_, code=code: subprocess.CompletedProcess([], code, b"", b"")
            if good:
                self.assertEqual(image.read("/empty"), b"")
            else:
                self.assertRaises(SystemExit, image.read, "/missing")

    def test_own_jobs(self):
        (path, data), = root.own_jobs(["sensors=/usr/local/bin/tablet-sensors -x 'a b'"]).items()
        value = plistlib.loads(data)
        self.assertEqual((path, value["Label"], value["ProgramArguments"], value["KeepAlive"]),
                         ("/System/Library/LaunchDaemons/org.route-a.sensors.plist", "org.route-a.sensors",
                          ["/usr/local/bin/tablet-sensors", "-x", "a b"], True))
        for wrong in ("sensors", "../x=/a", "sensors=a"):
            with self.assertRaises(SystemExit):
                root.own_jobs([wrong])

    def test_job_argument_is_the_last(self):
        apple = [("/a.plist", plistlib.dumps({"Label": "a", "ProgramArguments": ["/a", "-x"]}), "/a")]
        changed = root.job_arguments(apple, root.job_environment(apple, ["a:Y=1"]), ["a:-z"])
        self.assertEqual(changed, {"/a.plist": {"Label": "a", "ProgramArguments": ["/a", "-x", "-z"], "EnvironmentVariables": {"Y": "1"}}})
        for wrong in ("b:-z", "a:"):
            with self.assertRaises(SystemExit):
                root.job_arguments(apple, {}, [wrong])

    def test_job_environment_only_adds(self):
        job = {"Label": "a", "EnvironmentVariables": {"X": "1"}}
        apple = [("/a.plist", plistlib.dumps(job), "/a"), ("/b.plist", plistlib.dumps({"Label": "b"}), "/b")]
        self.assertEqual(root.job_environment(apple, ["a:Y=H4:/dev/x,3=1"]),
                         {"/a.plist": {"Label": "a", "EnvironmentVariables": {"X": "1", "Y": "H4:/dev/x,3=1"}}})
        for wrong in ("a:X=2", "c:Y=1", "a:Y", "a"):
            with self.subTest(wrong=wrong), self.assertRaises(SystemExit):
                root.job_environment(apple, [wrong])
