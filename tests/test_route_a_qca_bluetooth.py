# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The Bluetooth chip's bring-up (package/QcaBluetooth) against a model of it."""
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class QcaBluetoothTest(unittest.TestCase):
    def test_bring_up(self):
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "test"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-g",
                            str(ROOT / "tests/qca_bluetooth_test.c"), str(ROOT / "package/QcaBluetooth/Controller.c"), "-o", str(program)],
                           check=True)
            subprocess.run([str(program)], check=True)


if __name__ == "__main__":
    unittest.main()
