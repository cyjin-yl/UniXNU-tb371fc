"""Host-only cache and CLI contracts with authored bytes, no guest inputs."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

LAB = Path(__file__).resolve().parents[1] / "scripts/route_a_guest_lab"
SPEC = importlib.util.spec_from_file_location("guest_lab_mlr", LAB / "mlr.py")
mlr = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mlr)


class LowerCache(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.cache = self.work / "lowered"
        self.cli, self.kernel, self.recipe = [self.work / name for name in ("cli", "kernel", "recipe")]
        for path in self.cli, self.kernel, self.recipe:
            path.write_text(path.name)
        self.data = b"authored input"
        self.result = b"data\n\x00\xff", "new", "original"
        self.lower = Mock(return_value=self.result)

    def build(self):
        return mlr.cached_lower(self.cache, self.lower, (self.recipe,))

    def call(self, run, data=None):
        return run(self.cli, self.kernel, self.data if data is None else data, self.work)

    def test_hits_across_builds_and_hashes_large_inputs_only_once_per_build(self):
        with patch.object(mlr, "file_hash", wraps=mlr.file_hash) as digest:
            run = self.build()
            self.assertEqual(self.call(run), self.result)
            self.assertEqual(self.call(run), self.result)
            self.assertEqual(digest.call_count, 3)
        self.assertEqual(self.call(self.build()), self.result)
        self.lower.assert_called_once_with(self.cli, self.kernel, self.data, self.work)
        entry, = self.cache.iterdir()
        self.assertEqual(entry.stat().st_mode & 0o077, 0)

    def test_changed_bytes_at_same_paths_force_fresh_lowering(self):
        self.call(self.build())
        for count, path in enumerate((self.cli, self.kernel, self.recipe), 2):
            before = path.stat()
            path.write_text(path.name.upper())
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.call(self.build())
            self.assertEqual(self.lower.call_count, count)
        self.call(self.build(), self.data + b"other slice")
        self.assertEqual(self.lower.call_count, 5)

    def test_incomplete_damaged_or_swapped_record_is_rebuilt(self):
        run = self.build()
        self.call(run)
        path, = self.cache.iterdir()
        record = path.read_bytes()
        for damaged in (b"", record[:-1], record[:33] + b"?" + record[34:]):
            path.write_bytes(damaged)
            self.assertEqual(self.call(run), self.result)
            self.assertEqual(path.read_bytes(), record)
        self.call(run, b"other")
        other, = set(self.cache.iterdir()) - {path}
        path.write_bytes(other.read_bytes())
        self.call(run)
        self.assertEqual(self.lower.call_count, 6)

    def test_old_unversioned_entry_cannot_mask_a_lowering_error(self):
        run = self.build()
        old = self.cache / hashlib.sha256(self.data).hexdigest()
        old.write_bytes(b"stale")
        old.with_suffix(".json").write_text('["old", "old"]')
        self.lower.side_effect = ValueError("lowering failed")
        with self.assertRaisesRegex(ValueError, "lowering failed"):
            self.call(run)
        self.assertEqual(len(list(self.cache.iterdir())), 2)

    def test_changed_tool_during_lowering_aborts_without_publishing(self):
        def change(*args):
            self.kernel.write_text("new kernel")
            return self.result

        self.lower.side_effect = change
        with self.assertRaisesRegex(SystemExit, "changed during lowering"):
            self.call(self.build())
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_interrupted_publish_leaves_no_partial_entry(self):
        with patch.object(Path, "replace", side_effect=OSError("write failure")):
            with self.assertRaisesRegex(OSError, "write failure"):
                self.call(self.build())
        self.assertEqual(list(self.cache.iterdir()), [])


class RootWrappers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="lab work ")
        self.addCleanup(tmp.cleanup)
        self.lab = Path(tmp.name)
        self.hw = self.lab / "hardware"
        self.work = self.lab / "work"
        self.default = self.work / "st/release/sosetta"
        self.legacy = self.hw / "sosetta-target/release/sosetta"
        self.explicit = self.lab / "selected cli"
        for tool in self.default, self.legacy, self.explicit:
            tool.parent.mkdir(exist_ok=True, parents=True)
            tool.touch(mode=0o700)
        # Capture argv and stop before the builder can open any input.
        capture = self.lab / "taskset"
        capture.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\"\nexit 23\n")
        capture.chmod(0o700)

    def invoke(self, script, selection=""):
        env = {"LAB": str(self.lab), "HWWORK": str(self.hw), "SOSETTA_BIN": str(selection),
               "PATH": str(self.lab) + os.pathsep + os.defpath}
        return subprocess.run(["sh", LAB / script, "out", "1000", "script path", "--program", "/usr/bin/sqlite3"],
                              env=env, cwd=self.lab, capture_output=True, text=True)

    def test_cached_and_direct_wrappers_choose_same_cli(self):
        for selected, expected in ((self.explicit, self.explicit), ("", self.default), ("", self.legacy)):
            for script in "root.sh", "rootc.sh":
                proc = self.invoke(script, selected)
                self.assertEqual(proc.returncode, 23, proc.stderr)
                argv = (self.work / "out.log").read_text().splitlines()
                self.assertEqual(argv[argv.index("--sosetta") + 1], str(expected))
                self.assertEqual(argv[argv.index("--script") + 1], "script path")
                self.assertEqual(argv[-2:], ["--program", "/usr/bin/sqlite3"])
                driver = "mlr.py" if script == "rootc.sh" else "make_launchd_root.py"
                self.assertEqual(Path(argv[argv.index("python3") + 1]).name, driver)
            if expected == self.default:
                self.default.unlink()

    def test_bad_override_never_selects_a_fallback(self):
        self.explicit.chmod(0o600)
        for tool in ("relative", self.lab / "missing", self.explicit):
            self.assertEqual(self.invoke("rootc.sh", tool).returncode, 1)
        self.assertFalse((self.work / "out.log").exists())


if __name__ == "__main__":
    unittest.main()
