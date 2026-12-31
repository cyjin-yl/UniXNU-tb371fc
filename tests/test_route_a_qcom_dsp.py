# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The channel code for the tablet's DSPs, against a made-up DSP in ordinary memory."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class QcomDsp(unittest.TestCase):
    def test_against_a_made_up_dsp(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "dsp"
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                            "-I", ROOT / "package/QcomDsp", ROOT / "tests/qcom_dsp_test.c", ROOT / "package/QcomDsp/Dsp.c", "-o", binary], check=True)
            done = subprocess.run([binary], capture_output=True, text=True, timeout=60)
            self.assertEqual((done.returncode, done.stdout.splitlines()[-1:]), (0, ["OK"]), done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
