"""Native GIC source/firmware boundaries; no compiler, linker or guest is run."""
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_route_a_kernel_build as build
import probe_route_a_qemu_entry as entry
import probe_route_a_corecrypto as corecrypto
import route_a_qemu_platform as platforms
import route_a_tb371fc_boot as board
from test_route_a_tb371fc_boot import decode_adt


class NativeGICBuildFixes(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source, self.tree, self.metadata = (self.root / name for name in ("source", "tree", "metadata"))
        for path in (self.source / "patches", self.source / "upstream", self.tree, self.metadata):
            path.mkdir(parents=True)
        subprocess.run(["git", "init", "--quiet", str(self.tree)], check=True)
        (self.tree / "old.c").write_text("int old;\n")
        base_patch = ("diff --git a/old.c b/old.c\n--- a/old.c\n+++ b/old.c\n"
                      "@@ -1 +1 @@\n-int old;\n+int repaired;\n")
        new_patch = ("diff --git a/include/gic_v3.h b/include/gic_v3.h\nnew file mode 100644\n"
                     "--- /dev/null\n+++ b/include/gic_v3.h\n@@ -0,0 +1 @@\n+#define TEST_GIC 1\n")
        self.spec = {"schema_version": 2, "xnu_commit": build.XNU_COMMIT,
                     "base_source_inventory_sha256": build.SOURCE_INVENTORY_SHA256, "fixes": [
            {"id": "existing", "patch": "patches/base.patch", "patch_sha256": self.sha(base_patch),
             "files": [{"path": "old.c", "before_sha256": self.sha("int old;\n"),
                        "after_sha256": self.sha("int repaired;\n")}]},
            {"id": "native-gicv3-timer", "feature": "native-gicv3", "patch": "patches/gic.patch",
             "patch_sha256": self.sha(new_patch), "files": [{"path": "include/gic_v3.h",
                 "before_sha256": None, "after_sha256": self.sha("#define TEST_GIC 1\n"), "mode": 0o644}]}]}
        (self.source / "patches/base.patch").write_text(base_patch)
        (self.source / "patches/gic.patch").write_text(new_patch)
        self.save()

    @staticmethod
    def sha(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def save(self):
        (self.source / "upstream/route-a-build-fixes.json").write_text(json.dumps(self.spec))

    def apply(self, native=False):
        return build.apply_build_fixes(self.tree, self.metadata, self.source, native_gicv3=native)

    def test_default_applies_only_the_existing_fix(self):
        receipt = self.apply()
        self.assertEqual([item["id"] for item in receipt["applied"]], ["existing"])
        self.assertEqual((self.tree / "old.c").read_text(), "int repaired;\n")
        self.assertFalse((self.tree / "include/gic_v3.h").exists())
        build.verify_build_fixes(self.tree, self.metadata, receipt, self.source)

    def test_schema_one_existing_file_manifests_remain_supported(self):
        self.spec["schema_version"] = 1
        self.spec["fixes"] = self.spec["fixes"][:1]
        self.save()
        receipt = self.apply()
        build.verify_build_fixes(self.tree, self.metadata, receipt, self.source)

    def test_opt_in_creates_exact_declared_header_and_binds_selection(self):
        receipt = self.apply(True)
        header = self.tree / "include/gic_v3.h"
        self.assertEqual(header.read_text(), "#define TEST_GIC 1\n")
        self.assertEqual(header.stat().st_mode & 0o777, 0o644)
        build.verify_build_fixes(self.tree, self.metadata, receipt, self.source, native_gicv3=True)
        with self.assertRaisesRegex(build.BuildError, "receipt differs"):
            build.verify_build_fixes(self.tree, self.metadata, receipt, self.source, native_gicv3=False)
        for mode in (0o755, 0o4644):
            with self.subTest(mode=oct(mode)):
                header.chmod(mode)
                with self.assertRaisesRegex(build.BuildError, "source changed"):
                    build.verify_build_fixes(self.tree, self.metadata, receipt, self.source, native_gicv3=True)

    def test_existing_path_cannot_satisfy_an_absent_input(self):
        header = self.tree / "include/gic_v3.h"
        header.parent.mkdir()
        for kind in ("file", "directory", "dangling-symlink"):
            with self.subTest(kind=kind):
                if kind == "file": header.write_text("#define TEST_GIC 1\n")
                elif kind == "directory": header.mkdir()
                else: header.symlink_to("missing.h")
                metadata = self.root / ("metadata-" + kind); metadata.mkdir()
                # Only the new-file patch is needed for this negative boundary.
                self.spec["fixes"] = self.spec["fixes"][-1:]; self.save()
                with self.assertRaisesRegex(build.BuildError, "already exists"):
                    build.apply_build_fixes(self.tree, metadata, self.source, native_gicv3=True)
                if header.is_dir(): header.rmdir()
                else: header.unlink()

    def test_missing_mode_non_regular_mode_and_schema_one_are_rejected(self):
        original = copy.deepcopy(self.spec)
        for mode in (None, 0o755, "0644", True):
            with self.subTest(mode=mode):
                self.spec = copy.deepcopy(original)
                item = self.spec["fixes"][-1]["files"][0]
                if mode is None: del item["mode"]
                else: item["mode"] = mode
                self.save()
                with self.assertRaisesRegex(build.BuildError, "explicit mode 0644"):
                    build.build_fix_plan(self.source, native_gicv3=True)
        self.spec = copy.deepcopy(original); self.spec["schema_version"] = 1
        del self.spec["fixes"][-1]["feature"]; self.save()
        with self.assertRaisesRegex(build.BuildError, "schema 2"):
            build.build_fix_plan(self.source)
        self.spec = copy.deepcopy(original)
        self.spec["fixes"][-1]["files"][0]["allow_overwrite"] = True; self.save()
        with self.assertRaisesRegex(build.BuildError, "unrecognized new"):
            build.build_fix_plan(self.source, native_gicv3=True)

    def test_new_header_digest_and_patch_digest_are_both_enforced(self):
        self.spec["fixes"][-1]["files"][0]["after_sha256"] = "0" * 64
        self.save()
        with self.assertRaisesRegex(build.BuildError, "output does not match"):
            self.apply(True)
        path = self.source / "patches/gic.patch"
        path.write_text(path.read_text() + "\n")
        with self.assertRaisesRegex(build.BuildError, "patch digest changed"):
            build.build_fix_plan(self.source, native_gicv3=True)

    def test_undeclared_new_file_and_mode_change_cannot_be_hidden_in_patch(self):
        path = self.source / "patches/gic.patch"
        original = path.read_text()
        extra = ("diff --git a/extra.h b/extra.h\nnew file mode 100644\n--- /dev/null\n"
                 "+++ b/extra.h\n@@ -0,0 +1 @@\n+extra\n")
        path.write_text(original + extra)
        self.spec["fixes"][-1]["patch_sha256"] = self.sha(path.read_text()); self.save()
        with self.assertRaisesRegex(build.BuildError, "outside its build-fix declaration"):
            self.apply(True)
        path.write_text(original.replace("100644", "100755"))
        self.spec["fixes"] = self.spec["fixes"][-1:]
        self.spec["fixes"][-1]["patch_sha256"] = self.sha(path.read_text()); self.save()
        metadata = self.root / "mode-metadata"; metadata.mkdir()
        with self.assertRaisesRegex(build.BuildError, "output does not match"):
            build.apply_build_fixes(self.tree, metadata, self.source, native_gicv3=True)

    def test_feature_names_and_boolean_options_are_closed(self):
        for value in (0, 1, "1", None):
            with self.subTest(value=value), self.assertRaises(build.BuildError):
                build.build_fix_plan(self.source, native_gicv3=value)
        self.spec["fixes"][-1]["feature"] = "other-board"; self.save()
        with self.assertRaisesRegex(build.BuildError, "unrecognized"):
            build.build_fix_plan(self.source)
        self.spec["fixes"] = self.spec["fixes"][:1]; self.save()
        with self.assertRaisesRegex(build.BuildError, "without its declared source fix"):
            build.build_fix_plan(self.source, native_gicv3=True)

    def test_public_manifest_uses_pre_pacga_sleh_identity(self):
        _, default, _ = build.build_fix_plan(ROOT)
        _, native, _ = build.build_fix_plan(ROOT, native_gicv3=True)
        self.assertEqual([item["id"] for item in default], ["fileset-unmapped-ptrauth"])
        gic = next(item for item in native if item["id"] == "native-gicv3-timer")
        files = {item["path"]: item for item in gic["files"]}
        self.assertEqual(files["osfmk/arm64/sleh.c"]["before_sha256"],
                         "4eeb208fb2510bfdc0338d1a1d7d2d702fe9eb65d332eea388720ef6574375d1")
        self.assertIsNone(files["pexpert/pexpert/arm64/gic_v3.h"]["before_sha256"])


class NativeGICSelection(unittest.TestCase):
    def test_compiler_option_keeps_all_pinned_warning_defaults(self):
        expected = ("-Wno-reserved-identifier -Wno-pre-c11-compat -Wno-missing-designated-field-initializers "
                    "-Wno-suggest-override -Wno-unnecessary-virtual-specifier "
                    "-Wno-suggest-destructor-override -Wno-ms-bitfield-padding -DXNU_NATIVE_GICV3=1")
        with patch.dict(os.environ, {"XNU_NATIVE_GICV3": "1", "XNU_EXTRA_CFLAGS": "-DFOREIGN=1",
                                    "CFLAGS": "-march=armv9-a", "MAKEFLAGS": "-DFOREIGN=1"}):
            default = build.build_environment(Path("/owned/build"), Path("/owned/tools"), 2)
            native = build.build_environment(Path("/owned/build"), Path("/owned/tools"), 2, native_gicv3=True)
        self.assertNotIn("XNU_EXTRA_CFLAGS", default)
        for env in (default, native):
            for key in ("XNU_NATIVE_GICV3", "CFLAGS", "MAKEFLAGS"):
                self.assertNotIn(key, env)
        self.assertEqual(native["XNU_EXTRA_CFLAGS"], expected)

    def test_stage_cli_is_the_only_build_selection_point(self):
        base = ["stage", "--unixnu-repository", "/input/unixnu", "--prepared-kernel", "/input/prepared",
                "--work-dir", "/output/stage"]
        for extra, expected in (([], False), (["--native-gicv3"], True)):
            with self.subTest(expected=expected), patch.object(build, "stage_inputs") as stage:
                self.assertEqual(build.main(base + extra), 0)
                self.assertIs(stage.call_args.args[0].native_gicv3, expected)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            build.main(["run", "--work-dir", "/stage", "--toolchain-work", "/tools", "--native-gicv3"])
        self.assertEqual(exc.exception.code, 2)

    def test_native_adt_only_changes_the_explicit_controller_contract(self):
        seed = bytes(range(256))
        legacy, _ = decode_adt(board.make_adt(seed))
        native, _ = decode_adt(board.make_adt(seed, native_gicv3=True))
        armio = native["children"]["arm-io"]["children"]
        self.assertNotIn("intc", armio)
        controller = armio.pop("gic")
        self.assertEqual(controller["properties"].pop("interrupt-controller"), b"master\0")
        controller["properties"]["name"] = b"intc\0"
        armio["intc"] = controller
        self.assertEqual(native, legacy)
        self.assertNotIn("interrupt-controller", legacy["children"]["arm-io"]["children"]["intc"]["properties"])
        profile = platforms.select("tb371fc", native_gicv3=True)
        self.assertEqual(platforms.make_adt(profile, seed), board.make_adt(seed, native_gicv3=True))
        self.assertEqual(profile["qemu_args"], ["-M", "tb371fc,kernel-load-base=0x80000000", "-smp", "8"])
        self.assertEqual((profile["modeled_cpus"], profile["boot_cpus"]), (8, 1))

    def test_native_mode_is_board_specific_and_rejects_non_boolean_values(self):
        with self.assertRaisesRegex(ValueError, "requires --machine tb371fc"):
            platforms.select("virt", native_gicv3=True)
        for value in (0, 1, "true", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError): platforms.select("tb371fc", native_gicv3=value)
                with self.assertRaises(entry.EntryError): board.make_adt(bytes(256), native_gicv3=value)

    def test_native_boot_argument_selects_one_gic_owner(self):
        native = platforms.select("tb371fc", native_gicv3=True)
        legacy = platforms.select("tb371fc")
        old = "-v serial=3 debug=0x14e rd=md0"
        required = old + " armcpu-skip-gic=1"
        self.assertEqual(platforms.boot_command_line(native, old), required)
        self.assertEqual(platforms.boot_command_line(native, required), required)
        self.assertEqual(platforms.boot_command_line(legacy, old), old)
        for argument in ("armcpu-skip-gic=0", "armcpu-skip-gic", "-armcpu-skip-gic=1",
                         "armcpu-skip-gic=1 armcpu-skip-gic=1", "armcpu-skip-gic=1 armcpu-skip-gic=0"):
            with self.subTest(argument=argument), self.assertRaisesRegex(ValueError, "exactly one"):
                platforms.boot_command_line(native, old + " " + argument)

    def test_entry_and_corecrypto_cli_forward_explicit_native_mode(self):
        calls = ((entry, ["--kernel", "/k", "--loaded-image", "/i", "--loader-report", "/r",
                          "--output", "/out"], {"status": "qemu_entry_observed"},
                  "-v serial=3 debug=0x14e"),
                 (corecrypto, ["--build-report", "/b", "--seed-file", "/s", "--output", "/out"],
                  {"status": "failed", **dict.fromkeys(corecrypto.FLAGS, False)},
                  "-v serial=3 debug=0x14e -noprogress"))
        for module, arguments, report, default in calls:
            for extra, expected in (([], default),
                                    (["--command-line=-v serial=1 -noprogressonce"],
                                     "-v serial=1 -noprogressonce")):
                with self.subTest(module=module.__name__, explicit=bool(extra)), \
                        patch.object(module, "run", return_value=report) as run, \
                        patch.object(sys, "argv", [module.__name__, *arguments, "--machine", "tb371fc",
                                                   "--native-gicv3", *extra]), \
                        patch.object(corecrypto.signal, "signal"), redirect_stdout(io.StringIO()):
                    module.main()
                    args = run.call_args.args[0]
                    self.assertEqual(args.machine, "tb371fc")
                    self.assertIs(args.native_gicv3, True)
                    self.assertEqual(args.command_line, expected)
                    profile = platforms.select(args.machine, native_gicv3=args.native_gicv3)
                    self.assertEqual(platforms.boot_command_line(profile, args.command_line),
                                     expected + " armcpu-skip-gic=1")


if __name__ == "__main__":
    unittest.main()
