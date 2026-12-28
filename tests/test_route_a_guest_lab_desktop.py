"""Check optional desktop packaging with authored metadata and argument capture only."""
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest

LAB = Path(__file__).resolve().parents[1] / "scripts/route_a_guest_lab"
SPEC = importlib.util.spec_from_file_location("guest_lab_desktop", LAB / "desktop.py")
desktop = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(desktop)


class DesktopInputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="guest lab ")
        self.addCleanup(tmp.cleanup)
        self.lab = Path(tmp.name).resolve()
        self.overlay = self.lab / "ext/overlay"
        self.services = self.overlay / desktop.SERVICES
        self.services.mkdir(parents=True)
        self.version = self.services / "SystemVersion.plist"
        self.version.write_bytes(plistlib.dumps({"ProductBuildVersion": "26C5035r"}))
        self.finder = self.bundle("Files [test]", "com.apple.finder", "Files $(no)")
        self.dock = self.bundle("Dock", "com.apple.dock", "Dock")
        self.extra = self.finder.with_name("other helper")
        self.extra.write_bytes(b"\xca\xfe\xba\xbe" + b"authored")
        self.bundle("Other", "org.example.other", "Other")
        self.plan = self.lab / "plan.json"
        self.report = self.lab / "seal.json"
        self.root = ["--overlay", str(self.overlay), "--shared-cache", "cache",
                     "--shared-cache-report", str(self.report), "--apple-job", "existing"]

    def bundle(self, name, identifier, exe):
        contents = self.services / f"{name}.app/Contents"
        (contents / "MacOS").mkdir(parents=True)
        (contents / "Info.plist").write_bytes(plistlib.dumps(
            {"CFBundleIdentifier": identifier, "CFBundleExecutable": exe}, fmt=plistlib.FMT_BINARY))
        main = contents / "MacOS" / exe
        main.write_bytes(b"\xcf\xfa\xed\xfe" + b"authored")
        return main

    def reports(self, programs):
        report = {"images": ["lib"], "delayed_images": ["optional"]}
        self.plan.write_text(json.dumps(dict(report, schema="route-a-trimmed-dyld-cache-plan-v1", programs=programs)))
        self.report.write_text(json.dumps(dict(report, schema="route-a-trimmed-dyld-cache-v1")))

    def test_real_argument_handoff_preserves_paths_and_reuses_one_dock(self):
        capture = self.lab / "capture.py"
        capture.write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(23)\n")

        def invoke(mode, *argv):
            result = subprocess.run([sys.executable, "-B", LAB / "desktop.py", mode, *argv],
                                    cwd=self.lab, env=dict(os.environ, LAB=str(self.lab)),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 23, result.stderr)
            return json.loads(result.stdout)

        listed = (LAB / "dsc/progs2.txt").read_text().splitlines()
        old, = [p for p in listed if p.endswith("/" + str(self.dock.relative_to(self.overlay)))]
        args = invoke("cache", sys.executable, capture, "cache-cut", "--program", old,
                      "--program", "/keep me", "--image", "library", "--program", str(self.dock))
        programs = [args[i+1] for i, key in enumerate(args) if key == "--program"]
        self.assertCountEqual(programs, ["/keep me", str(self.finder), str(self.dock), str(self.extra)])
        self.assertIn("library", args)
        self.reports(programs)
        before = set(self.lab.rglob("*"))
        dock = "/System/Library/CoreServices/Dock.app"
        args = invoke("root", capture, *self.root, "--tree", dock)
        self.assertEqual(args, [*self.root, "--tree", dock, "--tree", "/System/Library/CoreServices/Files [test].app"])
        self.assertEqual(set(self.lab.rglob("*")), before)

    def test_cached_root_wrapper_reaches_the_selected_builder(self):
        _, programs = desktop.desktop_inputs(self.overlay)
        self.reports(list(programs.values()))
        work = self.lab / "work"
        work.mkdir()
        (work / "desktop.py").write_bytes((LAB / "desktop.py").read_bytes())
        (work / "mlr.py").write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(23)\n")
        # Only remove the host CPU affinity from this argument-capture run.
        taskset = self.lab / "taskset"
        taskset.write_text("#!/bin/sh\nshift 2\nexec \"$@\"\n")
        taskset.chmod(0o700)
        env = dict(os.environ, LAB=str(self.lab), HWWORK=str(self.lab), ROUTE_A_DESKTOP="1",
                   PATH=str(self.lab) + os.pathsep + os.environ["PATH"], SOSETTA_BIN=sys.executable)
        proc = subprocess.run(["sh", LAB / "rootc.sh", "output", "1000", "script", *self.root], env=env)
        self.assertEqual(proc.returncode, 23)
        args = json.loads((work / "output.log").read_text())
        self.assertEqual(args.count("--tree"), 2)
        self.assertEqual(args[args.index("--sosetta") + 1], sys.executable)
        self.assertEqual(args[args.index("--apple-job") + 1], "existing")

    def test_missing_and_duplicate_bundle_id(self):
        self.bundle("Second", "com.apple.dock", "Another")
        with self.assertRaisesRegex(SystemExit, "duplicate bundle"):
            desktop.desktop_inputs(self.overlay)
        self.dock.parents[1].joinpath("Info.plist").unlink()
        self.finder.parents[1].joinpath("Info.plist").unlink()
        with self.assertRaisesRegex(SystemExit, "missing bundle"):
            desktop.desktop_inputs(self.overlay)

    def test_escaping_name_missing_or_linked_main_and_wrong_build(self):
        info = self.dock.parents[1] / "Info.plist"
        original = info.read_bytes()
        info.write_bytes(plistlib.dumps(dict(plistlib.loads(original), CFBundleExecutable="../outside")))
        with self.assertRaisesRegex(SystemExit, "CFBundleExecutable"):
            desktop.desktop_inputs(self.overlay)
        info.write_bytes(original)
        self.dock.unlink()
        with self.assertRaisesRegex(SystemExit, "regular Mach-O"):
            desktop.desktop_inputs(self.overlay)
        self.dock.symlink_to(self.finder)
        with self.assertRaisesRegex(SystemExit, "regular Mach-O"):
            desktop.desktop_inputs(self.overlay)
        self.version.write_bytes(plistlib.dumps({"ProductBuildVersion": "other"}))
        with self.assertRaisesRegex(SystemExit, "lab build"):
            desktop.desktop_inputs(self.overlay)

    def test_no_old_plan_mismatched_seal_or_plain_copy(self):
        trees, programs = desktop.desktop_inputs(self.overlay)
        self.reports([str(self.dock)])
        with self.assertRaisesRegex(SystemExit, "rebuild"):
            desktop.root_args(self.root, self.overlay, trees, programs)
        self.reports(list(programs.values()))
        with self.assertRaisesRegex(SystemExit, "lowering"):
            desktop.root_args([*self.root, "--copy", next(iter(programs))], self.overlay, trees, programs)
        self.report.write_text(json.dumps(dict(json.loads(self.report.read_text()), delayed_images=[])))
        with self.assertRaisesRegex(SystemExit, "rebuild"):
            desktop.root_args(self.root, self.overlay, trees, programs)


if __name__ == "__main__":
    unittest.main()
