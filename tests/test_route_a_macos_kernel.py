"""Independent macOS source selection and target isolation, without boot claims.

Set ROUTE_A_UNIXNU_REPOSITORY and ROUTE_A_XNU_REPOSITORY to run the real pinned
130-patch application as well. It uses a fresh temporary tree, never the inputs.
"""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prepare = load("macos_prepare", "prepare_route_a_kernel.py")
build = load("macos_build", "run_route_a_kernel_build.py")


class MacOSRecipeTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(prepare.MACOS_CONFIG.read_text())

    def test_target_keeps_kernel_platform_but_selects_macos_kpi(self):
        prepare.validate_config(self.config)
        with patch.dict(os.environ, {"UNIXNU_XNU_TARGET": "ios", "XNU_EXTRA_CFLAGS": "-DXNU_TARGET_OS_IOS=1",
                                    "DARWIN_TRIPLE": "arm64e-apple-macos27.0"}):
            env = build.build_environment(Path("/owned/macos"), Path("/owned/toolchain"), 2,
                                          native_gicv3=True, kernel_profile="macos27")
        self.assertEqual(env["UNIXNU_XNU_TARGET"], "macosx")
        self.assertEqual(env["DARWIN_TRIPLE"], "arm64-apple-ios27.0")
        self.assertEqual(env["XNU_BOOTSTRAP"], "1")
        self.assertEqual(env["XNU_BOOT_PROGRESS"], "0")
        self.assertIn("-DXNU_NATIVE_GICV3=1", env["XNU_EXTRA_CFLAGS"].split())
        self.assertNotIn("XNU_TARGET_OS_IOS", env["XNU_EXTRA_CFLAGS"])
        self.assertEqual(build.source_environment(Path("/owned/ios"))["UNIXNU_XNU_TARGET"], "ios")

    def test_cross_target_environment_and_foreign_profiles_are_rejected(self):
        for key, value in (("UNIXNU_XNU_TARGET", "ios"), ("UNIXNU_XNU_ARCH", "arm64e"),
                           ("XNU_BOOT_PROGRESS", "1")):
            with self.subTest(key=key):
                config = deepcopy(self.config)
                config["build_environment"][key] = value
                with self.assertRaises(prepare.PreparationError):
                    prepare.validate_config(config)
        for name in ("macos", "macos28", "../macos27", None):
            with self.subTest(profile=name), self.assertRaises(build.BuildError):
                build.profile_settings(name)

    def test_profile_local_series_cannot_escape_or_enter_the_ipados_recipe(self):
        line = "../xnu-12377/macos-target-kernel.patch"
        profile = self.config["upstream"]["os_profile"]
        self.assertEqual(prepare.series_paths(line, "os", profile),
                         [prepare.MACOS_PROFILE + "/patches/xnu-12377/macos-target-kernel.patch"])
        for item in ("../xnu-12377/../../outside.patch", "../xnu-12377/sub/a.patch",
                     "../xnu-12377/.patch", "../../other.patch", "/absolute.patch"):
            with self.subTest(line=item), self.assertRaises(prepare.PreparationError):
                prepare.series_paths(item, "os", profile)
        with self.assertRaises(prepare.PreparationError):
            prepare.series_paths(line, "os", "profiles/os/ipados-27.0.1-24A446/profile.toml")

    def test_required_macos_root_and_address_space_patches_cannot_be_dropped(self):
        arch = "\n".join("../../../../../patches/xnu-12377/" + name
                         for name in sorted(prepare.REQUIRED_PATCHES | prepare.FORBIDDEN_PATCHES))
        os_series = "\n".join("../xnu-12377/" + name for name in sorted(prepare.MACOS_REQUIRED_PATCHES))
        for removed in prepare.MACOS_REQUIRED_PATCHES:
            with self.subTest(removed=removed), self.assertRaises(prepare.PreparationError):
                prepare.selected_paths(arch, os_series.replace("../xnu-12377/" + removed, ""),
                                       self.config["exclude_patches"], self.config["upstream"]["os_profile"])

    def test_runtime_source_and_header_closure_cannot_be_partially_staged(self):
        for field in ("local_patches", "source_overlays"):
            config = deepcopy(self.config)
            config[field].pop()
            with self.subTest(field=field), self.assertRaises(prepare.PreparationError):
                prepare.validate_config(config)
        config = deepcopy(self.config)
        config["local_patches"].reverse()
        with self.assertRaises(prepare.PreparationError):
            prepare.validate_config(config)
        config = deepcopy(self.config)
        config["local_patches"][1]["after"] = config["local_patches"][-1]["path"]
        with self.assertRaisesRegex(prepare.PreparationError, "prerequisites"):
            prepare.validate_config(config)
        with tempfile.TemporaryDirectory() as name:
            tree = Path(name)
            records = prepare.install_source_overlays(tree, self.config)
            self.assertEqual(len(records), 3)
            for entry in records:
                self.assertEqual(prepare.digest((tree / entry["destination"]).read_bytes()), entry["sha256"])
            with self.assertRaisesRegex(prepare.PreparationError, "new destination"):
                prepare.install_source_overlays(tree, self.config)
        with tempfile.TemporaryDirectory() as name:
            config = deepcopy(self.config)
            config["source_overlays"][0]["sha256"] = "0" * 64
            with self.assertRaisesRegex(prepare.PreparationError, "digest differs"):
                prepare.install_source_overlays(Path(name), config)

    def test_disabled_progress_adaptation_cannot_change_additional_code(self):
        original = (b"diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n"
                    b"@@ -1,1 +1,2 @@\n first\n+progress_header();\n"
                    b"@@ -778,7 +780,9 @@\n sheng_pmgr_run();\n+progress_board();\n"
                    b"@@ -900,1 +902,2 @@\n last\n+progress_end();\n")
        start = original.index(b"@@ -778")
        end = original.index(b"\n@@ ", start) + 1
        replacement = original[:start] + original[end:]
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "progress.patch").write_bytes(replacement)
            spec = {"upstream_path": prepare.DEFERRED_BOOT_PROGRESS,
                    "upstream_sha256": prepare.digest(original), "path": "progress.patch",
                    "sha256": prepare.digest(replacement),
                    "omitted_hunk_sha256": prepare.digest(original[start:end]), "reason": "fixture"}
            self.assertEqual(prepare.macos_progress_replacement(original, spec, root)["data"], replacement)
            # Even recomputing a digest cannot conceal a second semantic change.
            changed = replacement.replace(b"progress_end();", b"different_function();")
            (root / "progress.patch").write_bytes(changed)
            spec["sha256"] = prepare.digest(changed)
            with self.assertRaisesRegex(prepare.PreparationError, "more than"):
                prepare.macos_progress_replacement(original, spec, root)

    def test_native_gic_fix_uses_current_ffi_sources_not_old_sleh(self):
        _, default, _ = build.build_fix_plan(ROOT, kernel_profile="macos27")
        _, native, _ = build.build_fix_plan(ROOT, kernel_profile="macos27", native_gicv3=True)
        _, old_native, _ = build.build_fix_plan(ROOT, native_gicv3=True)
        self.assertEqual([entry["id"] for entry in default], ["macos-pfz-armv8-trylock"])
        self.assertEqual([entry["id"] for entry in native],
                         ["macos-pfz-armv8-trylock", "native-gicv3-timer"])
        new_sleh = next(item for item in native[-1]["files"] if item["path"] == "osfmk/arm64/sleh.c")
        old_sleh = next(item for item in old_native[-1]["files"] if item["path"] == new_sleh["path"])
        self.assertNotEqual(new_sleh["before_sha256"], old_sleh["before_sha256"])
        self.assertNotEqual(new_sleh["after_sha256"], old_sleh["after_sha256"])

    def test_ipados_inventory_cannot_be_relabelled_as_macos(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            metadata = work / ".route-a"
            metadata.mkdir()
            (metadata / "source-inventory.json").write_bytes(b"historical iPadOS inventory\n")
            report = {"kernel_profile": "macos27", "prepared_source_inventory_sha256":
                      build.digest((metadata / "source-inventory.json").read_bytes())}
            with self.assertRaisesRegex(build.BuildError, "macos27 baseline"):
                build.verify_staged_sources(work, report)


@unittest.skipUnless(os.environ.get("ROUTE_A_UNIXNU_REPOSITORY") and os.environ.get("ROUTE_A_XNU_REPOSITORY"),
                     "fixed upstream object stores not selected; source integration not exercised")
class ActualPinnedSourceTests(unittest.TestCase):
    def test_actual_complete_preparation_and_native_gic_application(self):
        config = json.loads(prepare.MACOS_CONFIG.read_text())
        unixnu = Path(os.environ["ROUTE_A_UNIXNU_REPOSITORY"])
        xnu = Path(os.environ["ROUTE_A_XNU_REPOSITORY"])
        patches, provenance = prepare.make_plan(config, unixnu)
        self.assertEqual(len(patches), 130)
        self.assertEqual(provenance["deferred_patches"], [])
        with tempfile.TemporaryDirectory() as name:
            output = Path(name)
            tree = output / "tree"
            prepare.snapshot(xnu, config["sources"]["xnu"]["commit"], tree)
            report = {"applied_patches": []}
            prepare.apply_series(tree, patches, output / "patches", report)
            prepare.install_source_overlays(tree, config)
            raw = (json.dumps(build.inventory(tree), sort_keys=True, indent=2) + "\n").encode()
            self.assertEqual(build.digest(raw), build.MACOS_SOURCE_INVENTORY_SHA256)
            self.assertEqual(len(report["applied_patches"]), 130)
            metadata = output / "metadata"
            metadata.mkdir()
            receipt = build.apply_build_fixes(tree, metadata, kernel_profile="macos27", native_gicv3=True)
            build.verify_build_fixes(tree, metadata, receipt, kernel_profile="macos27", native_gicv3=True)
            # The real selected series supplies macOS memory and machine semantics.
            machine = (tree / "config/MASTER.arm64.bcm2837").read_text()
            for option in ("sysv_sem", "config_firmlinks", "config_arm_pfz", "second_static_trust_cache"):
                self.assertIn(option, machine)
            self.assertIn("0x00007FFFFE000000ULL", (tree / "osfmk/mach/arm/vm_param.h").read_text())
            self.assertIn("0x200000000ULL", (tree / "osfmk/mach/shared_region.h").read_text())
            self.assertIn("sosetta_virt_pstate", (tree / "osfmk/arm/thread.h").read_text())
            commpage = (tree / "osfmk/arm/commpage/commpage_asm.s").read_text()
            original = prepare.git_blob(xnu, config["sources"]["xnu"]["commit"],
                                        "osfmk/arm/commpage/commpage_asm.s").decode()
            # Keep the public jump slots and all retry/preemption code unchanged.
            self.assertEqual(commpage.split("_jump_table:", 1)[1].split("/*", 1)[0],
                             original.split("_jump_table:", 1)[1].split("/*", 1)[0])
            marker = "_commpage_text_preemptible_functions:"
            self.assertEqual(commpage.split(marker, 1)[1], original.split(marker, 1)[1])
            for operation, address in (("enqueue", "x3"), ("dequeue", "x2")):
                body = commpage.split("_pfz_trylock_and_" + operation + ":", 1)[1]
                body = body.split("ARM64_STACK_EPILOG", 1)[0]
                lines = [line.split("//", 1)[0].strip() for line in body.splitlines()]
                labels = {line[:-1]: index for index, line in enumerate(lines) if line.endswith(":")}
                for index, line in enumerate(lines):
                    # A PFZ helper must stay bounded under exclusive-store failure.
                    if re.match(r"(?:b|cbnz|cbz)\s", line):
                        destination = re.split(r"[\s,]+", line)[-1]
                        self.assertIn(destination, labels)
                        self.assertGreater(labels[destination], index)
                    self.assertNotRegex(line, r"^(?:casa|cas|cmp|cmn|tst|ccmp|adds|subs|ands)\b")
                    self.assertNotRegex(line, r"^\w+\s+[wx]15\b")
                self.assertRegex(body, rf"ldaxr\s+w10, \[{address}\]")
                self.assertRegex(body, rf"stxr\s+w10, w11, \[{address}\]")
                self.assertRegex(body, rf"stlr\s+wzr, \[{address}\]")
                self.assertIn("clrex", body)


if __name__ == "__main__":
    unittest.main()
