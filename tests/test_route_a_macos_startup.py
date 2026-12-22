"""macOS startup increment boundaries; fixtures do not execute a kernel."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("macos_startup_test", ROOT / "scripts/build_route_a_macos_startup.py")
B = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B)


class MacOSStartup(unittest.TestCase):
    def setUp(self):
        self.root = Path("/owned/macos")
        self.directory = self.root / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/libkern/DEVELOPMENT"
        self.source = self.root / ".cache/xnu-work/libkern/c++/OSKext.cpp"
        self.recipe = dict(directory=str(self.directory), file=str(self.source), output="OSKext.cpo",
                           arguments=["/fixed/clang", "-xc++", "-DXNU_TARGET_OS_OSX", "-mcpu=generic",
                                      "-I", ".", "-include", "meta_features.h", "-c", str(self.source), "-o", "OSKext.cpo"])

    def test_uses_macos_recipe_and_actual_compile_directory(self):
        argv = B.startup_recipe(self.recipe, self.root, Path("/new/startup"))
        self.assertEqual(argv.count("-DXNU_SOURCE_CORECRYPTO14=1"), 1)
        self.assertIn("-DXNU_TARGET_OS_OSX", argv)
        self.assertEqual(argv[argv.index("-o") + 1], "/new/startup/OSKext.cpo")
        self.assertEqual(argv[argv.index("-I") + 1], str(self.directory))
        self.assertEqual(argv[argv.index("-include") + 1], "meta_features.h")
        self.assertEqual(self.recipe["arguments"][-1], "OSKext.cpo")

    def test_launchd_patches_replay_only_on_the_reviewed_text(self):
        patch = b"--- a/x.h\n+++ b/x.h\n@@ -2,2 +2,2 @@\n two\n-three\n+3\n--- a/y.h\n+++ b/y.h\n@@ -1,1 +1,1 @@\n-a\n+b\n"
        self.assertEqual(B.replay_patch(b"one\ntwo\nthree\nfour\n", patch, "x.h"), b"one\ntwo\n3\nfour\n")
        self.assertEqual(B.replay_patch(b"a\n", patch, "y.h"), b"b\n")
        for text, name in ((b"zero\none\ntwo\nthree\n", "x.h"), (b"one\ntwo\nTHREE\n", "x.h"), (b"a\n", "z.h")):
            with self.subTest(text=text, name=name), self.assertRaises(B.crypto.BuildError):
                B.replay_patch(text, patch, name)

    def test_foreign_recipe_and_prior_provider_are_rejected(self):
        for field, value in (("file", "/ios/OSKext.cpp"), ("directory", "/ios/libkern"), ("output", "other.o")):
            recipe = copy.deepcopy(self.recipe)
            recipe[field] = value
            with self.subTest(field=field), self.assertRaises(B.crypto.BuildError):
                B.startup_recipe(recipe, self.root, Path("/new/startup"))
        for flag in ("-DXNU_TARGET_OS_IOS", "-D__arm64e__", "-DXNU_SOURCE_CORECRYPTO14=0",
                     "-UXNU_SOURCE_CORECRYPTO14", "@retained", "-MJretained.json", "-MFretained.d",
                     "-save-temps=obj", "-ftime-trace", "-MMD", "-E", "-c"):
            recipe = copy.deepcopy(self.recipe)
            recipe["arguments"].append(flag)
            with self.subTest(flag=flag), self.assertRaises(B.crypto.BuildError):
                B.startup_recipe(recipe, self.root, Path("/new/startup"))
        recipe = copy.deepcopy(self.recipe)
        recipe["arguments"][2] = "-DXNU_TARGET_OS_IOS"
        with self.assertRaises(B.crypto.BuildError):
            B.startup_recipe(recipe, self.root, Path("/new/startup"))

    def test_final_link_selection_allows_a_distinct_baseline_but_rejects_ambiguity(self):
        argv = ["/clang", "-filelist", "/owned/list", "-o", "/owned/unsealed", "-Wl,-map,/owned/map"]
        command = dict(argv=argv, cwd="/owned/cwd", exit=0, reaped=True, group_absent_after_wait=True,
                       cleanup=dict(group_absent=True, direct_child_reaped=True))
        baseline = copy.deepcopy(command)
        baseline["argv"] = ["/clang", "-filelist", "/original/list", "-o", "/baseline/kernel"]
        report = dict(link=dict(argv=argv, cwd="/owned/cwd"), commands=[baseline, command])
        self.assertEqual(B.completed_link(report), command)
        for changed in (dict(report, commands=[command, command]), dict(report, commands=[baseline])):
            with self.subTest(changed=changed), self.assertRaises(B.crypto.BuildError):
                B.completed_link(changed)
        for field, value in (("exit", 1), ("reaped", False), ("group_absent_after_wait", False),
                             ("cwd", "/other/cwd"), ("cleanup", {"group_absent": True, "direct_child_reaped": False})):
            changed = copy.deepcopy(report)
            changed["commands"][1][field] = value
            with self.subTest(field=field), self.assertRaises(B.crypto.BuildError):
                B.completed_link(changed)

    def test_reused_provider_inventory_binds_all_objects_and_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            entries = []
            for index in range(529):
                path = root / (str(index) + ".o")
                path.write_bytes(("synthetic object %d" % index).encode())
                entries.append(dict(source="source/%d.c" % index, object=B.crypto.loader.identity(path)))
            manifest = root / "objects.jsonl"
            manifest.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
            archive = root / "provider.a"
            archive.write_bytes(b"synthetic archive identity")
            source = dict(object_manifest=B.crypto.loader.identity(manifest), archive=B.crypto.loader.identity(archive))
            journal = B.crypto.Journal(root)
            result = B.reuse_provider_objects(journal, source)
            self.assertEqual(result["count"], 529)
            self.assertEqual(len(journal.records), 531)
            # Mutating a provider object must fail even if the archive itself
            # still matches its recorded identity.
            Path(entries[127]["object"]["path"]).write_bytes(b"replaced object")
            with self.assertRaises(B.crypto.BuildError):
                B.reuse_provider_objects(B.crypto.Journal(root), source)

    def test_duplicate_or_incomplete_provider_manifest_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            obj = root / "object.o"
            obj.write_bytes(b"synthetic object")
            record = dict(source="same.c", object=B.crypto.loader.identity(obj))
            manifest = root / "objects.jsonl"
            for entries in ([record] * 529, [record]):
                manifest.write_text("".join(json.dumps(row) + "\n" for row in entries))
                source = dict(object_manifest=B.crypto.loader.identity(manifest))
                with self.subTest(count=len(entries)), self.assertRaises(B.crypto.BuildError):
                    B.reuse_provider_objects(B.crypto.Journal(root), source)

    def test_failed_or_already_incremental_parent_is_rejected_before_commands(self):
        with tempfile.TemporaryDirectory() as temporary:
            journal = B.crypto.Journal(Path(temporary))
            good = dict(schema=B.macos.SCHEMA, status="provider_built_linked_loaded", build_verified=True,
                        input_recheck={"unchanged": True}, undefined_symbol_count=0, compiled_c_sources=529,
                        build_root=str(self.root))
            for fields in ({"schema": "route-a-corecrypto-build-v1"}, {"build_verified": False},
                           {"input_recheck": {"unchanged": False}}, {"undefined_symbol_count": 1},
                           {"compiled_c_sources": 528}, {"build_root": "/foreign/macos"},
                           {"retained_startup": {"present": True}}, {"incremental_source_report": {"present": True}}):
                with self.subTest(fields=fields), self.assertRaises(B.crypto.BuildError):
                    B.source_link_plan(dict(good, **fields), self.root, journal)
            self.assertEqual(journal.commands, [])


if __name__ == "__main__":
    unittest.main()
