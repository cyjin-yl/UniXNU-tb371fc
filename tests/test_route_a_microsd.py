# SPDX-License-Identifier: MIT
"""Test the native SDCC2 card profile on synthetic data only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from route_a_rootfs import prepare_microsd as sd

GUID = uuid.UUID("fee10243-520c-4982-9810-bd83ed7d4114")
SIZE = 4 << 30


class MicroSD(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.path = Path(cls.tmp.name)
        cls.reader = cls.path / "reader"
        src = ROOT / "scripts/route_a_owner_ufs_root"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined",
                        "-fno-sanitize-recover=all", "-I", src, src / "sdcc2.c", src / "sdcc2_gpt.c",
                        src / "route_a_tb371fc_ufs_gpt_slice.c", ROOT / "tests/tb371fc_sdcc2_test.c",
                        "-o", cls.reader], check=True)

    def setUp(self):
        self.image = self.path / self._testMethodName
        self.parts = sd.layout(SIZE, sd.ALIGN, GUID)
        self.cli = [sys.executable, sd.__file__, "--image", self.image, "--size-bytes", str(SIZE),
                    "--part-guid", str(GUID), "--fixture"]

    def read(self, mode, guid=GUID):
        subprocess.run([self.reader, mode, self.image, str(guid)], check=True, timeout=10)

    def test_plan_and_safety(self):
        plan = json.loads(subprocess.check_output(self.cli + ["--dry-run"]))
        self.assertTrue(plan["dry_run"])
        self.assertFalse(self.image.exists())
        self.assertEqual([p["start"] for p in plan["partitions"]], [8192, 2105344, 2629632])
        self.image.write_bytes(b"keep")
        self.assertNotEqual(subprocess.run(self.cli + ["--apply"], capture_output=True).returncode, 0)
        self.assertEqual(self.image.read_bytes(), b"keep")
        for size in (1, sd.ALIGN + 512, SIZE):
            with self.assertRaises(ValueError):
                sd.layout(SIZE, size, GUID)
        with self.image.open("rb") as stream, self.assertRaisesRegex(ValueError, "whole-disk"):
            sd.check_device(self.image, stream.fileno())

    def test_corruption_and_wrong_partition(self):
        with self.image.open("w+b", buffering=0) as disk:
            disk.truncate(SIZE)
            root = self.parts[2]["start"] * 512
            os.pwrite(disk.fileno(), b"SDCC2-BEGIN", root)
            os.pwrite(disk.fileno(), b"SDCC2-END", root + sd.ALIGN - 512)

            def install(parts):
                for offset, data in sd.gpt(SIZE, parts):
                    sd.write_at(disk.fileno(), offset, data)

            install(self.parts)
            self.read("valid")
            self.read("reject", uuid.uuid4())
            for at in (510, 512 + 16, 1024 + 80, SIZE - 1024, SIZE - 512 + 16):
                original = os.pread(disk.fileno(), 1, at)
                os.pwrite(disk.fileno(), bytes([original[0] ^ 1]), at)
                self.read("reject")
                os.pwrite(disk.fileno(), original, at)
            for changes in (dict(start=8192), dict(start=self.parts[2]["start"] + 1),
                            dict(type=sd.TYPES[0]), dict(sectors=SIZE // 512), dict(sectors=8191)):
                install([*self.parts[:2], dict(self.parts[2], **changes)])
                self.read("reject")
            install([dict(self.parts[0], guid=str(GUID)), *self.parts[1:]])
            self.read("reject")

    @unittest.skipUnless(shutil.which("mkfs.exfat") and shutil.which("mkfs.fat"), "needs exfatprogs and dosfstools")
    def test_formatted_card(self):
        subprocess.run(self.cli + ["--apply"], check=True, stdout=subprocess.PIPE)
        self.read("valid")
        if shutil.which("sgdisk"):
            result = subprocess.check_output(["sgdisk", "-v", self.image], text=True)
            self.assertIn("No problems found", result)

    @unittest.skipUnless(os.environ.get("TB371FC_SD_QEMU"), "set TB371FC_SD_QEMU to a tb371fc QEMU binary")
    def test_board(self):
        subprocess.run(self.cli + ["--apply"], check=True, stdout=subprocess.PIPE)
        command = [os.environ["TB371FC_SD_QEMU"], "-M",
                   "tb371fc,ufs-enabled=off,gcc-boot-configured=off,sdcc2-reference=on",
                   "-accel", "qtest", "-display", "none", "-serial", "null", "-monitor", "none",
                   "-m", "128M", "-S", "-qtest", "stdio", "-qtest-log", "/dev/null",
                   "-drive", f"if=none,id=card,file={self.image},format=raw,snapshot=on",
                   "-device", "sd-card,drive=card,bus=sd-bus"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as qemu:
            try:
                subprocess.run([self.reader, "qtest", self.image, str(GUID)], stdin=qemu.stdout,
                               stdout=qemu.stdin, check=True, timeout=45)
            finally:
                qemu.terminate()
                qemu.wait(timeout=10)
