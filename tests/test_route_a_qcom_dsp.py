# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The channel code for the tablet's DSPs, against a made-up DSP in ordinary memory."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class QcomDsp(unittest.TestCase):
    def run_against(self, test, *sources, package="QcomDsp"):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "dsp"
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                            "-I", ROOT / "package" / package, ROOT / "tests" / test,
                            *(ROOT / "package" / package / name for name in sources), "-o", binary], check=True)
            done = subprocess.run([binary], capture_output=True, text=True, timeout=60)
            self.assertEqual((done.returncode, done.stdout.splitlines()[-1:]), (0, ["OK"]), done.stdout + done.stderr)

    def test_channels(self):
        self.run_against("qcom_dsp_test.c", "Dsp.c")

    def test_playback(self):
        self.run_against("qcom_sound_test.c", "Sound.c")

    def test_microphones(self):
        self.run_against("qcom_microphone_test.c", "Microphone.c")

    def test_calls_for_the_sensors(self):
        self.run_against("qcom_fastrpc_test.c", "Fastrpc.c")

    def test_sensors(self):
        self.run_against("mac_sensors_test.c", "Hub.c", package="MacSensors")

    def test_amplifier(self):
        self.run_against("qcom_amplifier_test.c", "Amplifier.c")

    def test_clock_for_macos(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "clock"
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", ROOT / "package/MacSound",
                            ROOT / "tests/mac_sound_clock_test.c", "-lm", "-o", binary], check=True)
            self.assertEqual(subprocess.run([binary], capture_output=True, text=True, timeout=60).stdout, "OK\n")


if __name__ == "__main__":
    unittest.main()
