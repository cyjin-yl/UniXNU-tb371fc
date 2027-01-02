"""Independent macOS source selection and target isolation, without boot claims.

Set ROUTE_A_UNIXNU_REPOSITORY and ROUTE_A_XNU_REPOSITORY to run the real pinned
133-patch application as well. It uses a fresh temporary tree, never the inputs.
"""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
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
runtime = load("macos_runtime", "build_route_a_macos_runtime.py")


class MacOSBoardProviderTests(unittest.TestCase):
    def test_provider_compilers_receive_clean_build_environment_and_private_sidecars(self):
        with tempfile.TemporaryDirectory() as name, patch.dict(os.environ, {
                "CC": "/foreign/cc", "CXX": "/foreign/cxx", "CFLAGS": "-foreign",
                "CROSS_CC": "/foreign/cross-cc", "CROSS_EXTRA_FLAGS": "-foreign-cross",
                "DARWIN_TRIPLE": "arm64e-apple-macos27.0", "XNU_EXTRA_CFLAGS": "-foreign-xnu"}):
            root = Path(name)
            work, prefix, metadata = root / "work", root / "toolchain", root / "metadata"
            metadata.mkdir()
            env = build.build_environment(work, prefix, 8, native_gicv3=True, kernel_profile="macos27")
            self.assertNotIn("CC", env)
            self.assertNotIn("CXX", env)
            self.assertNotIn("CFLAGS", env)
            self.assertEqual(env["CROSS_CLANG"], str(prefix / "llvm/bin/clang"))
            self.assertEqual(env["CROSS_EXTRA_FLAGS"],
                             "-mcpu=generic -mllvm -disable-atexit-based-global-dtor-lowering")
            self.assertEqual(env["DARWIN_TRIPLE"], "arm64-apple-ios27.0")
            self.assertEqual(env["UNIXNU_XNU_TARGET"], "macosx")
            self.assertNotIn("-foreign", env["XNU_EXTRA_CFLAGS"])
            xnu = work / ".cache/xnu-work"
            for relative, _, _ in build.MACOS_BOARD_SOURCES:
                path = xnu / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("/* provider fixture */\n")
            objroot = work / "build/xnu/ios-obj"
            recipes = {}
            for language, filename, flag in (("cxx", "IOPlatformExpert.cpo.json", "-xc++"),
                                             ("c", "kern_sysctl.o.json", "-xc")):
                recipe_path = objroot / filename
                recipe_path.parent.mkdir(parents=True, exist_ok=True)
                dependency = recipe_path.with_suffix(".d")
                dependency.write_text("original dependency sidecar\n")
                recipe = {"directory": str(recipe_path.parent), "arguments": [
                    "/verified/clang", flag, str(xnu / build.MACOS_BOARD_SOURCES[0][0]),
                    "-o", "original.o", "-MF", str(dependency), "-MJ", str(recipe_path),
                    "--target=arm64-apple-ios27.0", "-c"]}
                recipe_path.write_text(json.dumps(recipe) + ",\n")
                recipes[language] = (recipe_path, dependency, recipe_path.read_bytes())
            calls = []

            def fake_logged(argv, log, *, cwd=None, env=None):
                calls.append((list(argv), env))
                if "-c" in argv:
                    output = Path(argv[argv.index("-o") + 1])
                    output.write_bytes(b"object")
                    Path(argv[argv.index("-MF") + 1]).write_text("provider dependency\n")
                    Path(argv[argv.index("-MJ") + 1]).write_text(json.dumps({"arguments": argv}) + "\n")
                elif "rcs" in argv:
                    Path(argv[2]).write_bytes(b"!<arch>\n")
                return 0

            with patch.object(build, "logged", side_effect=fake_logged), \
                    patch.object(build, "llvm_tool", side_effect=lambda prefix, tool: tool), \
                    patch.object(build, "defined_symbols", return_value=set(build.MACOS_BOARD_ARCHIVE_SYMBOLS)):
                result = build.build_board_provider_archive(work, prefix, metadata, env=env)
            compiles = [call for call in calls if "-c" in call[0]]
            self.assertEqual(len(compiles), 7)
            self.assertTrue(all(call[1] is env for call in compiles))
            self.assertTrue(all(call[1] is env for call in calls if "rcs" in call[0]))
            self.assertEqual(len(result["components"]), 7)
            for component in result["components"]:
                recipe_path = Path(component["recipe"])
                self.assertEqual(recipe_path.read_bytes(), recipes[component["language"]][2])
                self.assertEqual(component["recipe_sha256"], build.digest(recipes[component["language"]][2]))
                self.assertNotEqual(Path(component["dependency_file"]), recipes[component["language"]][1])
                self.assertNotEqual(Path(component["compile_database_file"]), recipe_path)
                self.assertEqual(recipes[component["language"]][1].read_text(), "original dependency sidecar\n")
                self.assertIn(str(Path(component["dependency_file"])), component["argv"])
                self.assertIn(str(Path(component["compile_database_file"])), component["argv"])

    def test_linked_candidate_qualification_requires_empty_nm_undefined_output(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            work, metadata = root / "work", root / "metadata"
            work.mkdir()
            metadata.mkdir()
            kernel = work / "kernel"
            kernel.write_bytes(b"kernel")
            empty = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with patch.object(build, "llvm_tool", return_value="nm"), \
                    patch.object(build.subprocess, "run", return_value=empty):
                result = build.verify_kernel_undefined_symbols(work, root / "toolchain", metadata, [kernel])
            self.assertEqual(result["status"], "verified")
            self.assertEqual(result["kernels"][0]["undefined_symbol_count"], 0)
            undefined = subprocess.CompletedProcess([], 0, stdout="_missing_symbol\n", stderr="")
            with patch.object(build, "llvm_tool", return_value="nm"), \
                    patch.object(build.subprocess, "run", return_value=undefined), \
                    self.assertRaisesRegex(build.BuildError, "undefined symbols"):
                build.verify_kernel_undefined_symbols(work, root / "toolchain", metadata, [kernel])

    def test_force_load_rejects_comma_paths_for_both_archive_and_stub(self):
        path = Path("/owned/work,with-comma/libRouteATb371fcBoardHw.a")
        with self.assertRaisesRegex(build.BuildError, "separator"):
            build.force_load_argument(path)
        with self.assertRaisesRegex(build.BuildError, "separator"):
            build.source_environment(path.parents[0], kernel_profile="macos27")

    def test_force_load_quotes_spaces_and_shell_metacharacters(self):
        expected = "-Wl,-force_load,/owned/work/libRouteATb371fcBoardHw.a"
        self.assertEqual(build.force_load_argument(Path("/owned/work/libRouteATb371fcBoardHw.a")), expected)
        for name in ("work one", "work'one", 'work"one', "work;echo", "work$(id)",
                     "work`id`", "work&one"):
            with self.subTest(path=name):
                path = Path("/owned") / name / "libRouteATb371fcBoardHw.a"
                self.assertEqual(shlex.split(build.force_load_argument(path)),
                                 [f"-Wl,-force_load,{path}"])
        work = Path("/owned/work one;echo")
        self.assertEqual(build.source_environment(work, kernel_profile="macos27")[
            "XNU_EXTRA_KERNEL_LINK_INPUTS"],
            build.force_load_argument(build.board_archive_path(work)))


class MacOSRuntimeBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.old = "fa3f24f108bc42dc8c9195942ee03d001524c2597c2e5973ab914baa62cb6a51"
        self.current_inventory = runtime.STAGE6F_INVENTORY
        self.candidate = {"path": "build/kernel.unstripped.noctf", "sha256": "c" * 64}

    def historical(self):
        return {"status": "builder_completed", "exit_code": 0,
                "repository_base_commit": runtime.SUPPORTED_PREPARED_INVENTORIES[self.old],
                "linked_candidates_have_no_undefined_symbols": True, "environment": {}, "artifacts": [self.candidate]}

    def current(self):
        return {"status": "builder_completed", "exit_code": 0, "kernel_profile": "macos27",
                "unixnu_commit": runtime.STAGE6F_UNIXNU_COMMIT,
                "environment": {}, "artifacts": [self.candidate],
                "board_provider": {"status": "archive_built", "kernel_linked": True,
                                   "kernel_symbols": {"status": "verified", "kernels": [deepcopy(self.candidate)]}}}

    def test_native_console_symbol_definitions(self):
        names = ("_geni_uart_init", "_geni_uart_transmit_data", "_geni_uart_serial_functions",
                 "__unsafe_kernel_text_initialized", "__unsafe_kernel_text")
        rows = [f"{i:016x} {kind} {name}" for i, (kind, name) in enumerate(zip("ttsBD", names), 1)]
        self.assertEqual(runtime.native_console_symbols(rows + ["00000000 T _other"]), dict(zip(names, rows)))
        for i, name in enumerate(names):
            rest = rows[:i] + rows[i + 1:]
            for bad in (rest, rows + [rows[i]], rest + ["                 U " + name]):
                with self.assertRaisesRegex(ValueError, "console definition"):
                    runtime.native_console_symbols(bad)

    def test_display_preparation_needs_native_gic_and_the_current_build_fixes(self):
        raw, records, _ = build.build_fix_plan(ROOT, kernel_profile="macos27", native_gicv3=True)
        inventory = build.MACOS_SOURCE_INVENTORY_SHA256
        self.assertEqual(inventory, runtime.DISPLAY_INVENTORY)
        previous = runtime.PRE_FCMA_INVENTORY
        self.assertEqual(runtime.SLEH_LINE_DELTAS[previous], 115)
        self.assertEqual(runtime.source_hashes(previous)["osfmk/arm64/sleh.c"],
                         "f8344bab61352777c0d38cff87ae2c9d5a9c7ca106c5eb7b2279f5b460bbeb4d")
        self.assertTrue(set(runtime.DISPLAY_PLANS[previous]).isdisjoint(runtime.DISPLAY_PLANS[inventory]))
        self.assertIn(inventory, runtime.BOARD_INVENTORIES)
        self.assertEqual(runtime.required_board_symbols(inventory),
                         {"_" + name for name in build.MACOS_BOARD_ARCHIVE_SYMBOLS | build.MACOS_BOARD_SYSCTL_SYMBOLS})
        self.assertEqual(runtime.required_board_symbols(runtime.PREPARED_INVENTORY), runtime.BOARD_KERNEL_SYMBOLS)
        self.assertEqual(runtime.required_board_symbols(runtime.TOPOLOGY_V3_INVENTORY),
                         runtime.BOARD_KERNEL_SYMBOLS_BEFORE_GIC_SPI)
        with self.assertRaisesRegex(ValueError, "unsupported"):
            runtime.required_board_symbols("e" * 64)
        report = dict(self.current(), native_gicv3=True, xnu_commit=build.XNU_COMMIT,
                      repository_base_commit="b" * 40, linked_candidates_have_no_undefined_symbols=True,
                      build_fixes={"manifest_sha256": build.digest(raw), "applied": records})
        self.assertEqual(runtime.bootstrap_contract(report, inventory), ("b" * 40, True))
        runtime.check_display_fixes(report, raw)
        self.assertEqual(build.digest(raw), runtime.GENI_FIXES)
        original = json.loads(raw)
        original["fixes"] = original["fixes"][:-2]
        old_raw = (json.dumps(original, indent=2) + "\n").encode()
        self.assertEqual(build.digest(old_raw), runtime.DISPLAY_FIXES)
        old = dict(report, build_fixes={"manifest_sha256": runtime.DISPLAY_FIXES, "applied": records[:-2]})
        self.assertEqual(runtime.bootstrap_contract(old, inventory), ("b" * 40, True))
        runtime.check_display_fixes(old, old_raw)
        for contract, source in ((old, raw), (report, old_raw)):
            with self.assertRaisesRegex(ValueError, "manifest changed"):
                runtime.check_display_fixes(contract, source)
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            runtime.check_display_fixes(report, raw + b" ")
        altered = deepcopy(records)
        altered[-1]["patch_sha256"] = "d" * 64
        for bad_plan in (records[:-1], list(reversed(records)), altered):
            with self.assertRaisesRegex(ValueError, "native GIC build fixes"):
                runtime.check_display_fixes(dict(report, build_fixes=dict(
                    report["build_fixes"], applied=bad_plan)), raw)
        for key, bad in (("kernel_profile", "ipados27"), ("native_gicv3", False), ("native_gicv3", 1),
                         ("xnu_commit", "f" * 40), ("linked_candidates_have_no_undefined_symbols", False),
                         ("repository_base_commit", None),
                         ("build_fixes", dict(report["build_fixes"], manifest_sha256="0" * 64)),
                         ("build_fixes", None)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                runtime.bootstrap_contract({**report, key: bad}, inventory)
        with self.assertRaisesRegex(ValueError, "historical"):
            runtime.check_native_board({"prepared_inventory_sha256": runtime.PREPARED_INVENTORY,
                                        "board_preparation": {}}, ROOT, {})

    def test_historical_and_current_report_contracts_are_distinct_but_supported(self):
        self.assertEqual({symbol.removeprefix("_") for symbol in runtime.BOARD_KERNEL_SYMBOLS},
                         build.MACOS_BOARD_KERNEL_SYMBOLS)
        commit, recorded = runtime.bootstrap_contract(self.historical(), self.old)
        self.assertEqual(commit, runtime.SUPPORTED_PREPARED_INVENTORIES[self.old])
        self.assertTrue(recorded)
        commit, recorded = runtime.bootstrap_contract(self.current(), self.current_inventory)
        self.assertEqual(commit, runtime.SUPPORTED_PREPARED_INVENTORIES[self.current_inventory])
        self.assertFalse(recorded)
        report = self.current()
        report["repository_base_commit"] = "f" * 40
        commit, recorded = runtime.bootstrap_contract(report, self.current_inventory)
        self.assertEqual(commit, "f" * 40)
        self.assertFalse(recorded)
        # The topology-v3 preparation has no published report without the
        # driver's recorded fields, so those shapes stay Stage 6F only.
        with self.assertRaisesRegex(ValueError, "qualification"):
            runtime.bootstrap_contract(report, runtime.PREPARED_INVENTORY)
        with self.assertRaisesRegex(ValueError, "fixed repository contract"):
            runtime.bootstrap_contract(self.current(), runtime.PREPARED_INVENTORY)

    def test_missing_or_false_qualification_cannot_weaken_historical_contract(self):
        report = self.historical()
        del report["linked_candidates_have_no_undefined_symbols"]
        with self.assertRaisesRegex(ValueError, "qualification"):
            runtime.bootstrap_contract(report, self.old)
        report = self.current()
        report["linked_candidates_have_no_undefined_symbols"] = False
        with self.assertRaisesRegex(ValueError, "qualified"):
            runtime.bootstrap_contract(report, self.current_inventory)

    def test_board_force_load_is_digest_and_candidate_bound(self):
        with tempfile.TemporaryDirectory() as name:
            build_root = Path(name)
            archive = build_root / "build/libRouteATb371fcBoardHw.a"
            archive.parent.mkdir()
            archive.write_bytes(b"board archive")
            report = self.current()
            report["environment"]["XNU_EXTRA_KERNEL_LINK_INPUTS"] = f"-Wl,-force_load,{archive}"
            report["board_provider"].update(archive=str(archive), archive_sha256=runtime.digest(archive))
            argv, record = runtime.board_provider_link_inputs(
                build_root, report, self.candidate, require_board=True)
            self.assertEqual(argv, [f"-Wl,-force_load,{archive}"])
            self.assertEqual(record["sha256"], runtime.digest(archive))
            report["board_provider"]["archive_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "digest"):
                runtime.board_provider_link_inputs(build_root, report, self.candidate)
            report["board_provider"]["archive_sha256"] = runtime.digest(archive)
            report["board_provider"]["kernel_symbols"]["kernels"][0]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "symbols"):
                runtime.board_provider_link_inputs(build_root, report, self.candidate)

    def test_historical_link_inputs_remain_empty_and_foreign_archive_is_rejected(self):
        self.assertEqual(runtime.board_provider_link_inputs(Path("/build"), self.historical(), self.candidate),
                         ([], None))
        report = self.current()
        with self.assertRaisesRegex(ValueError, "lacks"):
            runtime.board_provider_link_inputs(Path("/build"), report, self.candidate, require_board=True)
        report["environment"]["XNU_EXTRA_KERNEL_LINK_INPUTS"] = "-Wl,-force_load,/outside/board.a"
        with self.assertRaisesRegex(ValueError, "outside"):
            runtime.board_provider_link_inputs(Path("/build"), report, self.candidate)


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
        self.assertIn("-DXNU_ROUTE_A_TB371FC_I2C=1", env["XNU_EXTRA_CFLAGS"].split())
        self.assertIn("-DXNU_ROUTE_A_TB371FC_TLMM_PERIPH=1", env["XNU_EXTRA_CFLAGS"].split())
        self.assertIn("-DXNU_ROUTE_A_TB371FC_BOARD_HW=1", env["XNU_EXTRA_CFLAGS"].split())
        self.assertNotIn("XNU_TARGET_OS_IOS", env["XNU_EXTRA_CFLAGS"])
        self.assertEqual(env["XNU_EXTRA_KERNEL_LINK_INPUTS"],
                         f"-Wl,-force_load,{build.board_archive_path(Path('/owned/macos'))}")
        self.assertEqual(build.source_environment(Path("/owned/ios"))["UNIXNU_XNU_TARGET"], "ios")
        self.assertNotIn("XNU_EXTRA_KERNEL_LINK_INPUTS", build.source_environment(Path("/owned/ios")))
        self.assertEqual(build.MACOS_BOARD_KERNEL_SYMBOLS,
                         build.MACOS_BOARD_EXPORTS | build.MACOS_BOARD_SYSCTL_SYMBOLS)
        self.assertIn("RouteATb371fcBoardHwReadDisplay", build.MACOS_BOARD_ARCHIVE_SYMBOLS)
        self.assertNotIn("RouteATb371fcBoardHwReadDisplay", build.MACOS_BOARD_KERNEL_SYMBOLS)
        self.assertIn("sysctl__hw_tb371fc", build.MACOS_BOARD_SYSCTL_SYMBOLS)
        self.assertIn("__startup_SYSCTL_entry_sysctl__hw__tb371fc", build.MACOS_BOARD_SYSCTL_SYMBOLS)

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
            self.assertEqual(len(records), len(prepare.MACOS_SOURCE_OVERLAYS))
            self.assertEqual({entry["destination"] for entry in records},
                             set(prepare.MACOS_SOURCE_OVERLAYS.values()))
            board_prefixes = ("scripts/route_a_tb371fc_", "scripts/route_a_gic_spi/", "package/")
            board_sources = {entry["path"] for entry in records if entry["path"].startswith(board_prefixes)}
            self.assertEqual(len(board_sources), 12)
            self.assertEqual(len([path for path in board_sources if path.endswith((".c", ".cpp"))]), 7)
            self.assertEqual({relative for relative, _, _ in build.MACOS_BOARD_SOURCES},
                             {entry["destination"] for entry in records
                              if entry["path"].startswith(board_prefixes)
                              and entry["path"].endswith((".c", ".cpp"))})
            self.assertEqual(build.upstream_extra_cflags(kernel_profile="ipados27"),
                             build.UPSTREAM_EXTRA_CFLAGS)
            self.assertIn("-DXNU_ROUTE_A_TB371FC_BOARD_HW=1",
                          build.upstream_extra_cflags(kernel_profile="macos27").split())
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
        self.assertEqual([entry["id"] for entry in default],
                         ["macos-extra-kernel-link-inputs", "macos-pfz-armv8-trylock", "macos-optional-owner-hooks"])
        self.assertEqual([entry["id"] for entry in native],
                         ["macos-extra-kernel-link-inputs", "macos-pfz-armv8-trylock",
                          "macos-optional-owner-hooks", "native-gicv3-timer", "native-gicv3-fiq-spi",
                          "native-geni-uart", "macos-geni-console"])
        timer, fiq_spi = native[3:5]
        new_sleh = next(item for item in timer["files"] if item["path"] == "osfmk/arm64/sleh.c")
        # The FIQ SPI fix applies on top of the timer fix's sleh.c.
        spi_sleh = next(item for item in fiq_spi["files"] if item["path"] == new_sleh["path"])
        self.assertEqual(spi_sleh["before_sha256"], new_sleh["after_sha256"])
        # The runtime step checks the last native sleh.c, not the timer fix's.
        self.assertEqual(runtime.SOURCE_HASHES[new_sleh["path"]], spi_sleh["after_sha256"])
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
    def check_board_inventory(self, output, raw):
        # Use the actual freshly prepared tree. Only the report envelope and
        # symbol rows here are synthetic. No XNU kernel is linked by this test.
        meta = output / ".route-a"
        meta.mkdir()
        inventory = meta / "source-inventory.json"
        inventory.write_bytes(raw)
        prep = meta / "preparation-report.json"
        prep.write_text(json.dumps({"source_inventory_sha256": build.digest(raw)}))
        rows = {name: ["fixture " + name] for name in runtime.DISPLAY_BOARD_SYMBOLS}
        report = dict(prepared_inventory_sha256=build.digest(raw), board_provider_archive_linked=True,
                      linked_board_symbols=rows, board_preparation={
                          "inventory": runtime.identity(inventory), "preparation": runtime.identity(prep)})
        frozen = {row["path"]: row for row in report["board_preparation"].values()}
        runtime.check_native_board(report, output, frozen)
        for path in frozen:
            with self.assertRaisesRegex(ValueError, "missing from frozen inputs"):
                runtime.check_native_board(report, output, {k: v for k, v in frozen.items() if k != path})
        with self.assertRaisesRegex(ValueError, "missing display provider inventory"):
            runtime.check_native_board(dict(report, board_preparation={"inventory": None}), output, frozen)
        for name in ("_RouteAGicSpiControllerPublish", "_RouteATb371fcBoardHwReadDisplay"):
            for wrong in ([], [name], rows[name] * 2):
                with self.subTest(name=name, rows=wrong), self.assertRaisesRegex(ValueError, "linked board"):
                    runtime.check_native_board(dict(report, linked_board_symbols={**rows, name: wrong}), output, frozen)
        with self.assertRaisesRegex(ValueError, "linked board"):
            runtime.check_native_board(dict(report, board_provider_archive_linked=False), output, frozen)
        inventory.write_bytes(raw + b" ")
        with self.assertRaisesRegex(ValueError, "preparation changed"):
            runtime.check_native_board(report, output, frozen)
        inventory.write_bytes(raw)
        prep.write_text("{}")
        with self.assertRaisesRegex(ValueError, "preparation changed"):
            runtime.check_native_board(report, output, frozen)

    def check_optional_owner_hooks(self, original_init, tree, output):
        init = (tree / "bsd/kern/bsd_init.c").read_text()
        # All actual mount/authentication logic and its configuration guards
        # remain byte-identical; only the following state definitions move.
        end = original_init.index('bsd_init_kprintf("done\\n");')
        self.assertEqual(init[:end], original_init[:end])
        assignments = r"(?m)^\s*native_owner_root_(?:accepted|mount_device)\s*=.*;"
        self.assertEqual(re.findall(assignments, init), re.findall(assignments, original_init))
        self.assertEqual(len(re.findall(assignments, init)), 2)
        start = init.index("volatile int native_owner_root_accepted = 0;")
        state = init[start:init.index("\nvoid\n", start)]
        self.assertIn("volatile dev_t native_owner_root_mount_device = NODEV;", state)
        vfs = (tree / "bsd/vfs/vfs_syscalls.c").read_text()
        start = vfs.index("volatile int native_owner_root_authenticated_opens = 0;")
        end = vfs.index("\nint\nopen_dprotected_np", start)
        # Include both the original complete fallback and the public wrapper.
        functions = vfs[start:end]
        functions = "#if XNU_TARGET_OS_OSX\n" + functions
        cc = shutil.which("cc")
        self.assertIsNotNone(cc, "real source integration requires a host C compiler for authorization checks")
        harness = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef int dev_t;
typedef void *proc_t;
#define NODEV (-1)
#define XNU_TARGET_OS_OSX 1
#define __unused __attribute__((unused))
#define EAUTH 80
#define EINVAL 22
#define O_DP_AUTHENTICATE 4
#define O_CREAT 8
#define MNT_RDONLY 1
#define UIO_USERSPACE 1
struct node { int device; };
struct mount { int flags; struct node *device; };
typedef struct node *vnode_t;
typedef struct mount *mount_t;
#define NULLVP ((vnode_t)0)
struct openat_dprotected_np_args { const char *path; int flags, mode, class, dpflags, fd, authfd; };
static struct node opened = {0}, device = {7};
static struct mount mounted = {MNT_RDONLY, &device};
static int opens, closes;
static void *vfs_context_current(void) { return NULL; }
static int openat_dprotected_internal(void *c, const char *p, int f, int m, int cl, int dp, int fd, int af, int s, int *out) {
    (void)c;(void)p;(void)f;(void)m;(void)cl;(void)fd;(void)af;(void)s;
    opens++;
    if (dp & O_DP_AUTHENTICATE) return EAUTH;
    *out = 42;
    return 0;
}
static int file_vnode(int fd, vnode_t *p) { (void)fd; *p=&opened; return 0; }
static mount_t vnode_mount(vnode_t p) { (void)p; return &mounted; }
static vnode_t vfs_devvp(mount_t p) { return p->device; }
static int vfs_flags(mount_t p) { return p->flags; }
static int vnode_specrdev(vnode_t p) { return p->device; }
static void vnode_put(vnode_t p) { (void)p; }
static void file_drop(int fd) { (void)fd; }
static proc_t current_proc(void) { return NULL; }
static void *kauth_cred_get(void) { return NULL; }
static void close_nocancel(proc_t p, void *c, int fd) { (void)p;(void)c;(void)fd; closes++; }
'''
        checks = r'''
int main(void) {
    struct openat_dprotected_np_args a = {"/owner-file",0,0,0,O_DP_AUTHENTICATE,0,0};
    int32_t fd = 1234;
    if (native_owner_root_accepted != 0 || native_owner_root_mount_device != NODEV) return 1;
    if (openat_dprotected_np(NULL,&a,&fd) != EAUTH || fd != 1234 || opens != 1 || closes) return 2;
    native_owner_root_accepted = 1;
    if (openat_dprotected_np(NULL,&a,&fd) != EAUTH || opens != 2) return 3;
    native_owner_root_accepted = 0; native_owner_root_mount_device = 7;
    if (openat_dprotected_np(NULL,&a,&fd) != EAUTH || opens != 3) return 4;
    native_owner_root_accepted = 1;
    if (openat_dprotected_np(NULL,&a,&fd) != 0 || fd != 42 || opens != 5 || native_owner_root_authenticated_opens != 1) return 5;
    mounted.flags = 0; fd = 1234;
    if (openat_dprotected_np(NULL,&a,&fd) != EAUTH || fd != 1234 || closes != 1) return 6;
    mounted.flags = MNT_RDONLY; device.device = 8;
    if (openat_dprotected_np(NULL,&a,&fd) != EAUTH || closes != 2) return 7;
    a.flags = O_CREAT;
    if (openat_dprotected_np(NULL,&a,&fd) != EINVAL) return 8;
    return 0;
}
'''
        source = output / "owner-authentication.c"
        source.write_text(harness + state + functions + checks)
        for audit, trust in ((0, 0), (0, 1), (1, 0), (1, 1)):
            executable = output / f"owner-authentication-{audit}-{trust}"
            result = subprocess.run([cc, "-std=gnu11", "-Werror", f"-DXNU_OWNER_ROOT_AUDIT={audit}",
                                     f"-DXNU_OWNER_ROOT_TRUST={trust}", str(source), "-o", str(executable)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(executable)]).returncode, 0)
        exit_source = (tree / "bsd/kern/kern_exit.c").read_text()
        start = exit_source.index("#if defined(XNU_NATIVE_EXIT_TRACE)")
        block = exit_source[start:exit_source.index("#endif", start) + len("#endif")]
        self.assertNotIn("weak_import", block)
        trace = output / "exit-trace.c"
        base = ("struct proc {char *p_comm;}; struct args {int rval;};\n"
                "static int seen; static int proc_getpid(struct proc *p) {(void)p; return 37;}\n")
        provider = "void native_exit_trace(int p, const char *n, int s) { if(p==37 && n[0]=='x' && s==9) seen++; }\n"
        tail = ("void trace(struct proc *p, struct args *uap) {\n" + block + "\n}\n"
                "int main(void) {struct proc p={\"x\"}; struct args a={9}; trace(&p,&a); return seen != EXPECTED;}\n")
        for enabled, present, expected_success in ((0, False, True), (1, False, False), (1, True, True)):
            trace.write_text(base + (provider if present else "") + tail)
            executable = output / f"exit-trace-{enabled}-{int(present)}"
            result = subprocess.run([cc, "-std=gnu11", f"-DXNU_NATIVE_EXIT_TRACE={enabled}",
                                     f"-DEXPECTED={enabled}", str(trace), "-o", str(executable)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, expected_success, result.stderr)
            if expected_success:
                self.assertEqual(subprocess.run([str(executable)]).returncode, 0)
            else:
                self.assertIn("native_exit_trace", result.stderr)

    def check_geni_uart(self, tree, output):
        pe = (tree / "pexpert/arm/pe_serial.c").read_text()
        hdr = (tree / "pexpert/pexpert/arm/protos.h").read_text()
        inc = (tree / "pexpert/arm/pe_serial_geni.inc").read_text()
        self.assertIn('#include "pe_serial_geni.inc"', pe)
        self.assertIn('"qcom,geni-debug-uart", .setup = geni_uart_setup', pe)
        marker = "#if defined(XNU_NATIVE_GICV3) && XNU_NATIVE_GICV3 && !defined(GENI_UART)"
        select = pe[pe.index(marker):pe.index('#include "pe_serial_geni.inc"')]

        def through(text, start, end):
            i = text.index(start)
            return text[i:text.index(end, i) + len(end)]

        types = through(hdr, "typedef enum serial_device {", "} serial_device_t;") + "\n"
        types += through(pe, "struct pe_serial_functions {", "\n};")
        putc = through(pe, "static inline void\nuart_putc_device(", "\n}")
        preamble = """
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
typedef uintptr_t vm_offset_t;
#define SECURITY_READ_ONLY_LATE(x) x
"""
        mmio = """
static unsigned busy, before, after, fifo, reads, polls, writes;
static uint32_t geni_read32(unsigned int reg) {
    (void)geni_uart_base;
    assert(++reads <= 3u * GENI_POLL_LIMIT + 16u);
    if (reg == GENI_M_IRQ_STATUS) return fifo ? after : before;
    assert(reg == GENI_STATUS);
    if (busy) { --busy; return GENI_M_ACTIVE; }
    return 0;
}
static void geni_write32(unsigned int reg, uint32_t value) {
    switch (writes++) {
    case 0: assert(reg == GENI_M_IRQ_CLEAR && value == GENI_DONE); break;
    case 1: assert(reg == GENI_TX_LENGTH && value == 1); break;
    case 2: assert(reg == GENI_M_COMMAND && value == GENI_COMMAND_START); break;
    case 3: assert(reg == GENI_TX_FIFO && value == 'X'); ++fifo; break;
    default: assert(0);
    }
}
"""
        # Use the staged callbacks and function table. Replace the ARM register
        # primitives and omit the device-tree mapper for this host-only test.
        body = inc[:inc.index("static uint32_t\ngeni_read32(")] + mmio
        body += inc[inc.index("static unsigned int\ngeni_uart_transmit_ready("):
                    inc.index("static void\ngeni_uart_setup(")] + "\n#endif\n"
        shim = """
static bool serial_do_transmit = true;
static bool irq_available_and_ready(struct pe_serial_functions *p) { return p->has_irq; }
static void serial_wait_for_interrupt(struct pe_serial_functions *p) { (void)p; assert(0); }
static void serial_poll(void) { assert(++polls == 1); }
"""
        checks = """
static void send_byte(void) {
    uart_putc_device('X', true, false, &geni_uart_serial_functions);
    assert(polls == 0);
}
static void reset_tx(void) {
    busy = before = fifo = reads = polls = writes = 0;
    after = GENI_DONE;
    route_a_geni_tx_error = route_a_geni_tx_completed = 0;
}
static void failed(uint32_t error, unsigned sent) {
    assert(route_a_geni_tx_error == error && !route_a_geni_tx_completed);
    assert(fifo == sent && writes == 4 * sent);
    unsigned prior = reads;
    send_byte();
    assert(reads == prior && fifo == sent && writes == 4 * sent);
    assert(route_a_geni_tx_error == error && !route_a_geni_tx_completed);
}
static unsigned checks, bytes;
static unsigned other_ready(void) { return ++checks > 1; }
static void other_data(uint8_t c) { assert(c == 'X'); ++bytes; }
int main(void) {
    reset_tx(); busy = 2; send_byte();
    assert(fifo == 1 && route_a_geni_tx_completed == 1 && !route_a_geni_tx_error);
    reset_tx(); busy = GENI_POLL_LIMIT; send_byte();
    assert(!busy); failed(1u << 30, 0);
    reset_tx(); before = 2; send_byte(); failed(2, 0);
    reset_tx(); after = 0; send_byte(); failed(1u << 30, 1);
    reset_tx(); after = 2; send_byte(); failed(2, 1);
    struct pe_serial_functions other = { .device = SERIAL_PL011_UART,
        .transmit_ready = other_ready, .transmit_data = other_data };
    uart_putc_device('X', true, false, &other);
    assert(polls == 1 && checks == 2 && bytes == 1);
    return 0;
}
"""
        src, exe = output / "geni-tx.c", output / "geni-tx"
        src.write_text("\n".join((preamble, types, select, body, shim, putc, checks)))
        cc = shutil.which("cc")
        self.assertIsNotNone(cc, "GENI integration requires a host C compiler")
        result = subprocess.run([cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                                 "-DXNU_NATIVE_GICV3=1", str(src), "-o", str(exe)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([str(exe)], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_actual_complete_preparation_and_native_gic_application(self):
        config = json.loads(prepare.MACOS_CONFIG.read_text())
        unixnu = Path(os.environ["ROUTE_A_UNIXNU_REPOSITORY"])
        xnu = Path(os.environ["ROUTE_A_XNU_REPOSITORY"])
        patches, provenance = prepare.make_plan(config, unixnu)
        self.assertEqual(len(patches), 133)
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
            self.check_board_inventory(output, raw)
            self.assertEqual(len(report["applied_patches"]), 133)
            original_init = (tree / "bsd/kern/bsd_init.c").read_text()
            metadata = output / "metadata"
            metadata.mkdir()
            receipt = build.apply_build_fixes(tree, metadata, kernel_profile="macos27", native_gicv3=True)
            build.verify_build_fixes(tree, metadata, receipt, kernel_profile="macos27", native_gicv3=True)
            from build_route_a_first_light import PATCH
            from build_route_a_macos_startup import replay_patch
            sleh = "osfmk/arm64/sleh.c"
            original = (tree / sleh).read_bytes()
            self.assertEqual(build.digest(original), runtime.SOURCE_HASHES[sleh])
            first_light = replay_patch(original, PATCH.read_bytes(), sleh, line_delta=runtime.SLEH_LINE_DELTAS[build.MACOS_SOURCE_INVENTORY_SHA256],
                                       delta_from=runtime.SLEH_DELTA_FROM)
            self.assertIn(b"ml_get_timer_pending() ? DBG_INTR_TYPE_TIMER", first_light)
            self.check_optional_owner_hooks(original_init, tree, output)
            self.check_geni_uart(tree, output)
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



class ExternalSosettaVerifierProvenanceTests(unittest.TestCase):
    def _make_fake_contract(self, base: Path):
        (base / "upstream").mkdir(parents=True)
        lock = base / "upstream/sources.lock.json"
        lock.write_text(json.dumps({
            "schema_version": 1,
            "sources": [{
                "name": "sosetta",
                "repository": "https://github.com/cyjin-yl/sosetta",
                "commit": "f15eb335e81e7047bbc3b45e0e66f5df3627b71b",
                "role": "standalone pure-Rust Sosetta workspace",
            }],
        }, indent=2) + "\n")
        fake_bin = base / "sosetta"
        fake_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
        fake_bin.chmod(0o755)

        header = base / "sosetta_rt_ffi.h"
        header.write_bytes(b"fixture ABI")

        class FakeCli:
            @staticmethod
            def include_dir():
                return base

            SOURCES_LOCK = lock
            _bin = fake_bin

            @classmethod
            def binary(cls):
                return cls._bin

            @classmethod
            def pinned_source(cls):
                data = json.loads(cls.SOURCES_LOCK.read_text())
                return dict(data["sources"][0])

        return FakeCli, lock, fake_bin

    def test_capture_and_verify_external_sosetta_verifier_rejects_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_cli, lock, fake_bin = self._make_fake_contract(base)
            frozen = {}

            def freeze(path):
                rec = runtime.identity(path)
                prev = frozen.setdefault(rec["path"], rec)
                runtime.require(prev == rec, "input changed during capture: " + str(path))
                return rec

            bound = runtime.capture_external_sosetta_verifier(fake_cli, base, freeze)
            self.assertEqual(bound["kind"], "sosetta-cli-binary")
            self.assertEqual(bound["binary"]["path"], str(fake_bin.resolve()))
            self.assertEqual(bound["sources_lock"]["path"], str(lock.resolve()))
            self.assertEqual(bound["pinned_source"]["commit"], "f15eb335e81e7047bbc3b45e0e66f5df3627b71b")
            self.assertIn(str(fake_bin.resolve()), frozen)
            self.assertIn(str(lock.resolve()), frozen)

            # Unchanged binary + lockfile passes re-verification.
            runtime.verify_external_sosetta_verifier(bound, fake_cli, base)
            header = base / "sosetta_rt_ffi.h"
            header.write_bytes(b"different ABI")
            with self.assertRaisesRegex(ValueError, "FFI header changed"):
                runtime.verify_external_sosetta_verifier(bound, fake_cli, base)
            header.write_bytes(b"fixture ABI")

            # Mutating SOSETTA_BIN bytes must fail provenance check.
            fake_bin.write_bytes(b"#!/bin/sh\n# tampered\nexit 0\n")
            with self.assertRaisesRegex(ValueError, "verifier binary changed"):
                runtime.verify_external_sosetta_verifier(bound, fake_cli, base)

            # Restoring bytes, then retargeting SOSETTA_BIN to another file must fail.
            fake_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
            other_bin = base / "sosetta-other"
            other_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
            other_bin.chmod(0o755)
            fake_cli._bin = other_bin
            with self.assertRaisesRegex(ValueError, "verifier binary changed"):
                runtime.verify_external_sosetta_verifier(bound, fake_cli, base)

            # Restoring binary, then mutating sources.lock.json must fail.
            fake_cli._bin = fake_bin
            lock.write_text(json.dumps({
                "schema_version": 1,
                "sources": [{
                    "name": "sosetta",
                    "repository": "https://github.com/cyjin-yl/sosetta",
                    "commit": "0" * 40,
                    "role": "tampered",
                }],
            }, indent=2) + "\n")
            with self.assertRaisesRegex(ValueError, r"sources\.lock\.json changed"):
                runtime.verify_external_sosetta_verifier(bound, fake_cli, base)


if __name__ == "__main__":
    unittest.main()
