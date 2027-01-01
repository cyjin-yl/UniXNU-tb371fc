# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Exercise the real bundle script with stub toolchain commands and authored NMAC envelopes.

Set NATIVEMETAL_ROOT to the pinned NativeMetal checkout for packer integration.
The synthetic payloads are not executable shaders.
"""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

BUILD = Path(__file__).resolve().parents[1] / "scripts/route_a_native_metal/build_metal_bundle.sh"
NM = os.getenv("NATIVEMETAL_ROOT")
PACKER = "cpp/air-to-nir/tools/pack_air_cache.py"


def blob(key, payload=b"synthetic", chip=0x06050002):
    header = struct.pack("<4s4I", b"NMAC", 11, 5, chip, len(payload)).ljust(64, b"\0") + bytes([key]) * 32
    return header + hashlib.sha256(header + payload).digest() + payload


class AirPack(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.stage = root / "AIR entries"
        self.stage.mkdir()
        self.out = root / "out"
        ext = self.out / "tree/System/Library/Extensions"
        self.pack = ext / "NativeAdrenoMetal.bundle/Contents/Resources/air-cache.nmpack"
        self.publish = ext / "NativeAdrenoMetal.publish"
        self.stamp = self.out / "air-cache.sha256"
        self.nm = root / "nm"
        test = self.nm / "cpp/air-to-nir/tests"
        test.mkdir(parents=True)
        (test / "a650_compute.bc").write_bytes(b"synthetic")
        if NM:
            packer = Path(NM).resolve() / PACKER
            self.assertEqual(hashlib.sha256(packer.read_bytes()).hexdigest(),
                             "cbe43058cdabee205f357ab48ac7953cd1b1da3011d0e807efdaa914974d0953")
            (self.nm / PACKER).parent.mkdir()
            (self.nm / PACKER).symlink_to(packer)
        (root / "lib/clang/test").mkdir(parents=True)
        self.bin = root / "bin"
        self.bin.mkdir()
        for name, command in [("cargo", "exit 0"), ("clang", "exit 0"), ("llvm-as", 'echo test > "$3"')]:
            tool = self.bin / name
            tool.write_text("#!/bin/sh\n" + command + "\n")
            tool.chmod(0o700)

    def build(self, *, stage=True, mesa=True, success=True):
        env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", LD="true", LLVM_AS="llvm-as",
                   MESA=str(self.nm) if mesa else "", AIR_CACHE_DIR=str(self.stage) if stage else "")
        run = subprocess.run(["sh", BUILD, self.nm, self.nm, self.bin / "clang", self.out],
                             capture_output=True, text=True, env=env)
        self.assertEqual(run.returncode == 0, success, run.stderr)
        self.assertEqual(self.publish.is_file(), success)
        return run.stderr

    def test_default_and_unmanaged_output(self):
        self.build(stage=False, mesa=False)
        self.assertFalse(self.pack.exists())
        self.assertIn("requires MESA", self.build(mesa=False, success=False))
        self.pack.parent.mkdir(parents=True)
        self.pack.write_bytes(b"manual")
        for stage in (True, False):
            self.assertIn("unmanaged", self.build(stage=stage, success=False))
            self.assertEqual(self.pack.read_bytes(), b"manual")

    def test_wrong_chip_damage_and_missing_directory(self):
        entry = self.stage / "test.nmir3"
        entry.write_bytes(blob(3, chip=0x07040001))
        self.assertIn("A650", self.build(success=False))
        entry.write_bytes(blob(3)[:-1] + b"!")
        self.assertIn("Damaged", self.build(success=False))
        entry.unlink()
        self.stage.rmdir()
        self.assertIn("Missing AIR_CACHE_DIR", self.build(success=False))
        self.assertFalse(self.pack.exists())

    @unittest.skipUnless(NM, "set NATIVEMETAL_ROOT for NativeMetal 232a723")
    def test_real_packer_and_incremental_rebuild(self):
        self.assertIn("entry count 0", self.build(success=False))
        nested = self.stage / "nested"
        nested.mkdir()
        (self.stage / "a.nmir3").write_bytes(blob(8))
        (self.stage / "b.nmir3").write_bytes(blob(2))
        duplicate = nested / "c.nmir3"
        duplicate.write_bytes(blob(2))
        self.build()
        pack = self.pack.read_bytes()
        self.assertEqual(struct.unpack_from("<8sII", pack), (b"NMAIRPK1", 2, 0))
        self.assertEqual(pack[112:], blob(2) + blob(8))
        self.assertEqual(self.stamp.read_text().strip(), hashlib.sha256(pack).hexdigest())
        duplicate.write_bytes(blob(2, b"conflict"))
        self.assertIn("Conflicting duplicate", self.build(success=False))
        self.assertEqual(self.pack.read_bytes(), pack)
        duplicate.write_bytes(blob(1))
        self.build()
        self.assertEqual(self.pack.read_bytes()[160:], blob(1) + blob(2) + blob(8))
        self.build(stage=False)
        self.assertFalse(self.pack.exists())
        self.assertFalse(self.stamp.exists())
        self.build()
        self.pack.write_bytes(b"replaced by hand")
        self.assertIn("unmanaged", self.build(stage=False, success=False))
        self.assertEqual(self.pack.read_bytes(), b"replaced by hand")


if __name__ == "__main__":
    unittest.main()
