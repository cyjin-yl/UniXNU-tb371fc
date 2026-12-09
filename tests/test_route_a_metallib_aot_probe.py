"""Regression tests for the metallib AOT probe's evidence boundary and runtime counters."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "summarize_route_a_metallib_aot_probe",
    ROOT / "scripts/summarize_route_a_metallib_aot_probe.py",
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SplitPathTests(unittest.TestCase):
    def test_absolute_path_uses_exact_label_without_double_slash(self):
        self.assertEqual(
            MODULE.split_path(
                "/tmp/extract/26C5035r__Mac17,11/System/Library/Test.metallib",
                {"/tmp/extract": "fs"},
            ),
            ("fs", "System/Library/Test.metallib"),
        )

    def test_unmatched_absolute_path_fails_closed_without_leaking_directory(self):
        host = "/private/owner/extract"
        with self.assertRaises(SystemExit) as caught:
            MODULE.split_path(
                f"{host}/26C5035r__Mac17,11/System/Library/Test.metallib",
                {"/some/other/extract": "fs"},
            )
        self.assertNotIn(host, str(caught.exception))
        self.assertNotIn("Test.metallib", str(caught.exception))

    def test_missing_build_component_error_does_not_leak_path(self):
        host = "/private/owner/extract/Test.metallib"
        with self.assertRaises(SystemExit) as caught:
            MODULE.split_path(host, {})
        self.assertNotIn(host, str(caught.exception))

    def test_cli_unmatched_label_does_not_leak_host_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            host = root / "owner-only-extract"
            lib = host / "26C5035r__Mac17,11/System/Library/Test.metallib"
            lib.parent.mkdir(parents=True)
            lib.write_bytes(b"metallib")
            profile = root / "profile.json"
            profile.write_text("{}")
            meta = root / "meta.json"
            meta.write_text("{}")
            jsonl = root / "outcomes.jsonl"
            jsonl.write_text(json.dumps({"lib": str(lib), "parse_error": "bad"}) + "\n")
            output = root / "evidence.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/summarize_route_a_metallib_aot_probe.py"),
                    "--jsonl", str(jsonl),
                    "--base-dir", str(root),
                    "--profile", str(profile),
                    "--label", "/different/extract=fs",
                    "--meta", str(meta),
                    "--output", str(output),
                ],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(str(host), result.stderr)
            self.assertFalse(output.exists())


class VulkanEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write_run(self, rows):
        path = self.root / "run.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return path

    def test_runtime_totals_preserve_new_and_loaded_lowerings(self):
        path = self.write_run([
            {"runtime": {"translations": 4, "translations_loaded": 0}},
        ])
        self.assertEqual(
            MODULE.vulkan_run(path)["runtime_totals"],
            {"translations": 4, "translations_loaded": 0},
        )
        path = self.write_run([
            {"runtime": {"translations": 0, "translations_loaded": 4}},
        ])
        self.assertEqual(
            MODULE.vulkan_run(path)["runtime_totals"],
            {"translations": 0, "translations_loaded": 4},
        )

    def test_missing_translation_counter_is_rejected(self):
        path = self.write_run([
            {"runtime": {"translations_loaded": 4}},
        ])
        with self.assertRaisesRegex(SystemExit, "translations"):
            MODULE.vulkan_run(path)

    def test_runtime_success_without_pipeline_is_rejected(self):
        path = self.write_run([
            {
                "lib": "lib.metallib",
                "fn": "kernel",
                "stage": "Kernel",
                "class": "ok",
                "note": "",
                "ms": 1,
            },
            {"runtime": {"translations": 0, "translations_loaded": 1}},
        ])
        with self.assertRaisesRegex(SystemExit, "runtime pipeline timing"):
            MODULE.vulkan_run(path)

    def test_tile_success_without_runtime_pipeline_is_rejected(self):
        path = self.write_run([
            {
                "lib": "lib.metallib",
                "fn": "tile",
                "stage": "Kernel",
                "class": "ok",
                "note": "tile pipeline, attachment 0 BGRA8Unorm",
                "ms": 1,
            },
            {"runtime": {"translations": 0, "translations_loaded": 0}},
        ])
        with self.assertRaisesRegex(SystemExit, "tile pipeline"):
            MODULE.vulkan_run(path)

    def test_tile_runtime_success_is_counted(self):
        path = self.write_run([
            {
                "lib": "lib.metallib",
                "fn": "tile",
                "stage": "Kernel",
                "class": "ok",
                "note": "tile pipeline, attachment 0 BGRA8Unorm",
                "ms": 1,
                "vk_ms": 2,
            },
            {"runtime": {"translations": 0, "translations_loaded": 1}},
        ])
        run = MODULE.vulkan_run(path)
        self.assertEqual(run["by_stage"]["Kernel"]["made"], 1)
        self.assertEqual(run["by_stage"]["Kernel"]["ms_sum"], 2)


if __name__ == "__main__":
    unittest.main()
