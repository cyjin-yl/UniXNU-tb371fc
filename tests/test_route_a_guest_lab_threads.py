# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the pipeline wrappers against a temporary extraction and an argument recorder."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/route_a_guest_lab/dsc"


class Workers(unittest.TestCase):
    def test_workers_reach_both_stages_before_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lab = root / "lab space"
            work = lab / "work/dsc"
            work.mkdir(parents=True)
            # No real cache, translator or shared-memory directory.
            (root / "o/26C5035r__Mac17,7/System/Library/dyld").mkdir(parents=True)
            for script in ("cut.sh", "tr.sh", "seal.sh"):
                code = (SOURCE / script).read_text().replace("/dev/shm/dsc/", tmp + "/")
                (work / script).write_text(code)
            (work / "images.txt").write_text("--image /test\n")
            (work / "progs2.txt").write_text("")
            (work / "syms.py").write_text("")
            (work / "plan.json").write_text('{"images":["/one library"]}')
            for name, body in {
                "envsubst": "cat",
                "nproc": 'echo "$CORES"',
                "recorder": r'printf "%s|%s|%s\n" "$1" "$2" "$3" >> calls',
            }.items():
                path = root / name
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o755)
            calls = work / "calls"
            for n, override, expected in [(2, "", 2), (16, "", 4), (8, "1", 1), (8, "6", 6),
                                          (8, "0", None), (8, "invalid", None), (8, "9" * 64, None)]:
                calls.unlink(missing_ok=True)
                marker = root / "final/keep"
                marker.parent.mkdir(exist_ok=True)
                marker.touch()
                result = subprocess.run(["sh", "cut.sh"], cwd=work, capture_output=True, text=True,
                                        env=dict(LAB=str(lab), HWWORK=str(lab), SOSETTA_BIN=str(root / "recorder"),
                                                 PATH=f"{root}:/usr/bin:/bin", CORES=str(n), SOSETTA_THREADS=override))
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(calls.exists())
                    self.assertTrue(marker.exists())
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls.read_text().splitlines(), [
                    "cache-cut|--cache|" + str(root / "o/26C5035r__Mac17,7/System/Library/dyld"),
                    f"cache-translate|--threads|{expected}", f"cache-seal|--threads|{expected}",
                ])
