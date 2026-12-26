"""Standalone C11/C++17 + Python verification for the read-only TB371FC UFS GPT
partition-slice reader and macOS 27 rootdev=ufs0 normal-boot kernel bridge.

All fixtures are synthetic GPT/VROOT01 images; zero Apple inputs and zero
physical tablet operations.
"""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/route_a_tb371fc_hw_loader"))

import build_route_a_macos_startup as startup
import pack
import route_a_owner_ufs_root as ufs_owner
from route_a_owner_ufs_root import gpt_image
from route_a_owner_ram_root import sign_root
from test_route_a_tb371fc_boot import decode_adt
from test_route_a_tb371fc_hw_loader import FIXTURE, SEED

SUPER_GUID = uuid.UUID("11111111-2222-3333-4444-555555555555")
USERDATA_GUID = uuid.UUID("66666666-7777-8888-9999-AAAAAAAAAAAA")
MACOS_PART_GUID = uuid.UUID("5CD1555B-A220-45AD-B220-EF2D4E99CCD1")
ROOT_VOL_UUID = uuid.UUID("9F5DDD70-145D-4276-B7F7-ED76F43FE582")


def pick_c_compiler():
    for candidate in ("clang", "cc", "gcc"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def pick_cxx_compiler():
    for candidate in ("clang++", "c++", "g++"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


class UfsGptSliceCTests(unittest.TestCase):
    def _compile_c_harness(self, out_bin: Path):
        cc = pick_c_compiler()
        if not cc:
            self.skipTest("no C compiler available")
        src_lib = ROOT / "scripts/route_a_owner_ufs_root/route_a_tb371fc_ufs_gpt_slice.c"
        src_test = ROOT / "tests/tb371fc_ufs_gpt_slice_test.c"
        inc_dir = ROOT / "scripts/route_a_owner_ufs_root"

        base_cmd = [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(inc_dir),
                    str(src_lib), str(src_test), "-o", str(out_bin)]
        # Prefer UBSan when runtime is installed; fall back cleanly if libubsan is absent.
        ubsan = subprocess.run(base_cmd + ["-fsanitize=undefined"], capture_output=True, text=True)
        if ubsan.returncode != 0:
            res = subprocess.run(base_cmd, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"C11 compile failed:\n{res.stderr}")

    def test_c11_unit_suite_and_cxx17_header_cleanliness(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "gpt_slice_test"
            self._compile_c_harness(binary)
            run = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f"C test failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("PASS: tb371fc_ufs_gpt_slice_test", run.stdout)

        cxx = pick_cxx_compiler()
        if cxx:
            hdr = ROOT / "scripts/route_a_owner_ufs_root/route_a_tb371fc_ufs_gpt_slice.h"
            res = subprocess.run(
                [cxx, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-x", "c++", "-fsyntax-only", str(hdr)],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, f"C++17 header check failed:\n{res.stderr}")

    def test_end_to_end_vroot01_verification_over_gpt_partition_slice(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            binary = work / "gpt_slice_test"
            self._compile_c_harness(binary)

            # Synthetic 64 KiB (16 x 4 KiB) macOS root payload placed at LBA 40..55,
            # surrounded by decoy Android super (LBA 6..21) and userdata (LBA 22..37).
            macos_payload = bytes((i * 53 + 17) & 0xFF for i in range(16 * 4096))
            disk_bytes = gpt_image.build_gpt_disk_image([
                gpt_image.GptPartitionSpec("super", SUPER_GUID, 6, b"\xAA" * (16 * 4096),
                                           type_guid=gpt_image.LINUX_DATA_TYPE_GUID),
                gpt_image.GptPartitionSpec("userdata", USERDATA_GUID, 22, b"\xBB" * (16 * 4096),
                                           type_guid=gpt_image.LINUX_DATA_TYPE_GUID),
                gpt_image.GptPartitionSpec("macos_root", MACOS_PART_GUID, 40, macos_payload,
                                           type_guid=gpt_image.APFS_TYPE_GUID),
            ])
            disk_path = work / "lun0-gpt.raw"
            disk_path.write_bytes(disk_bytes)

            # Build real RSA-3072 VROOT01 manifest when openssl is present, or deterministic
            # structural VROOT01 with real per-block SHA-256 hashes otherwise.
            vroot_path = work / "root.vroot"
            if shutil.which("openssl"):
                priv = work / "owner.pem"
                subprocess.run(["openssl", "genrsa", "-out", str(priv), "3072"],
                               check=True, capture_output=True)
                manifest = sign_root.sign(macos_payload, ROOT_VOL_UUID, 1, priv)
            else:
                hashes = b"".join(
                    hashlib.sha256(macos_payload[at:at + 4096]).digest()
                    for at in range(0, len(macos_payload), 4096)
                )
                header = struct.pack(
                    "<8s4I2Q16s32s32s32sQ",
                    b"VROOT01\0", 1, 160, 4096, 0, len(macos_payload), 16,
                    ROOT_VOL_UUID.bytes, hashlib.sha256(macos_payload).digest(),
                    hashlib.sha256(hashes).digest(), b"\x00" * 32, 1,
                )
                manifest = header + bytes(384) + hashes
            vroot_path.write_bytes(manifest)

            # Verify host-side Python inspector agrees with C reader.
            info = gpt_image.inspect_gpt_partition(disk_path, str(MACOS_PART_GUID))
            self.assertEqual(info["start_lba"], 40)
            self.assertEqual(info["block_count"], 16)
            self.assertEqual(info["byte_offset"], 40 * 4096)
            self.assertEqual(info["byte_length"], 16 * 4096)

            # Run C harness: verifies VROOT01 hashes match GPT slice [40..55], NOT raw LBA 0,
            # and confirms zero reads escape [40*4096, 56*4096).
            run = subprocess.run(
                [str(binary), str(disk_path), str(vroot_path), str(MACOS_PART_GUID)],
                capture_output=True, text=True,
            )
            self.assertEqual(run.returncode, 0, f"VROOT01 GPT test failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("VROOT01 GPT-slice", run.stdout)


class UfsGptPythonAndKernelBridgeTests(unittest.TestCase):
    def test_python_gpt_inspector_rejects_corruption_and_overlaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            valid = gpt_image.build_gpt_disk_image([
                gpt_image.GptPartitionSpec("userdata", USERDATA_GUID, 6, b"\xBB" * (8 * 4096),
                                           type_guid=gpt_image.LINUX_DATA_TYPE_GUID),
                gpt_image.GptPartitionSpec("macos", MACOS_PART_GUID, 16, b"\xCC" * (8 * 4096)),
            ])
            path = work / "disk.raw"

            # Corrupt header CRC32
            bad_hdr = bytearray(valid)
            bad_hdr[4096 + 16] ^= 0xFF
            path.write_bytes(bad_hdr)
            with self.assertRaisesRegex(ValueError, "header CRC32"):
                gpt_image.inspect_gpt_partition(path, str(MACOS_PART_GUID))

            # Corrupt entry array CRC32
            bad_arr = bytearray(valid)
            bad_arr[2 * 4096 + 64] ^= 0x01
            path.write_bytes(bad_arr)
            with self.assertRaisesRegex(ValueError, "array CRC32"):
                gpt_image.inspect_gpt_partition(path, str(MACOS_PART_GUID))

            # Overlapping partitions with recomputed valid CRCs
            overlap = bytearray(valid)
            struct.pack_into("<Q", overlap, 2 * 4096 + 40, 16)  # userdata last_lba=16 overlaps macos first_lba=16
            arr_crc = gpt_image.crc32(bytes(overlap[2 * 4096 : 2 * 4096 + 128 * 128]))
            struct.pack_into("<I", overlap, 4096 + 88, arr_crc)
            struct.pack_into("<I", overlap, 4096 + 16, 0)
            hdr_crc = gpt_image.crc32(bytes(overlap[4096 : 4096 + 92]))
            struct.pack_into("<I", overlap, 4096 + 16, hdr_crc)
            path.write_bytes(overlap)
            with self.assertRaisesRegex(ValueError, "overlaps"):
                gpt_image.inspect_gpt_partition(path, str(MACOS_PART_GUID))

    def test_owner_ufs_root_compile_recipe_and_patch_structure(self):
        source = Path("/tree/bsd/kern/bsd_init.c")
        arguments = ["clang", "-D", "XNU_OWNER_ROOT_AUDIT=0", "-D", "XNU_OWNER_ROOT_TRUST=0",
                     "-c", str(source), "-o", "old.o"]
        cmd = ufs_owner.unit_command(
            {"arguments": arguments}, source, "/new.c", "/new.o", ("/inc",), True,
            extra_flags=ufs_owner.UFS_DEFINES,
        )
        self.assertIn("-DXNU_NATIVE_TB371FC_UFS=1", cmd)
        self.assertIn("-DXNU_OWNER_UFS_NORMAL_BOOT=1", cmd)
        self.assertIn("-DXNU_ROUTE_A_MACOS_IOSTORAGE_ABI=1", cmd)
        self.assertIn("XNU_OWNER_ROOT_TRUST=1", cmd)

        patch_text = ufs_owner.PATCH.read_text()
        for rel in (
            "bsd/dev/memdev.c",
            "bsd/kern/bsd_init.c",
            "iokit/bsddev/IOKitBSDInit.cpp",
            "pexpert/gen/bootargs.c",
            "security/mac_base.c",
        ):
            self.assertIn(f"--- a/{rel}\n+++ b/{rel}\n", patch_text)
        self.assertIn("route_a_ufs_normal_root_requested", patch_text)
        self.assertIn("RouteATb371fcUfsNormalIokitRoot", patch_text)
        self.assertIn("route_a_owner_root_post_mount", patch_text)

        # If a staged XNU 12377 work tree is available (e.g. CI or devbox), verify 0-fuzz replay.
        xnu_dir = os.environ.get("ROUTE_A_MACOS_XNU_WORK_DIR")
        if xnu_dir and Path(xnu_dir).is_dir():
            patch_bytes = ufs_owner.PATCH.read_bytes()
            for _, (rel, expected_sha) in ufs_owner.UNITS.items():
                orig = (Path(xnu_dir) / rel).read_bytes()
                self.assertEqual(hashlib.sha256(orig).hexdigest(), expected_sha)
                patched = startup.replay_patch(orig, patch_bytes, rel)
                self.assertNotEqual(patched, orig)

    def test_pack_ufs_normal_boot_and_gpt_selectors_in_adt_and_cmdline(self):
        kernel = bytes(FIXTURE.fixture())
        manifest = bytearray(544 + 64 * 32)
        manifest[:8] = b"VROOT01\0"
        struct.pack_into("<4I2Q", manifest, 8, 1, 160, 4096, 0, 64 * 4096, 64)
        struct.pack_into("<Q", manifest, 152, 1)

        payload, layout = pack.build_payload(
            kernel, SEED, owner_manifest=bytes(manifest), ufs_root=True,
            ufs_normal_boot=True, ufs_part_guid=str(MACOS_PART_GUID).lower(),
            ufs_lba_range="40:64", boot_uuid=str(ROOT_VOL_UUID).upper(),
        )
        self.assertEqual(layout["root_medium"], "ufs")
        self.assertTrue(layout["ufs_normal_boot"])
        self.assertEqual(layout["ufs_part_guid"], str(MACOS_PART_GUID).upper())
        self.assertEqual(layout["ufs_lba_range"], "40:64")
        self.assertIn("native-ufs-apfs-root=1", layout["command_line"])
        self.assertIn("rootdev=ufs0", layout["command_line"])
        self.assertNotIn("rd=", layout["command_line"])
        self.assertIn(f"ufs-root-part-guid={str(MACOS_PART_GUID).upper()}", layout["command_line"])
        self.assertIn("ufs-root-lba=40:64", layout["command_line"])

        at = layout["boot_args_pa"] - layout["physical_base"]
        root, _ = decode_adt(payload[at + 0x1000 : at + 0x1000 + layout["adt_bytes"]])
        chosen_props = root["children"]["chosen"]["properties"]
        self.assertEqual(chosen_props["ufs-root-part-guid"], str(MACOS_PART_GUID).upper().encode() + b"\0")
        self.assertEqual(chosen_props["ufs-root-lba"], b"40:64\0")

        # Reject rd= when --ufs-normal-boot is requested
        with self.assertRaisesRegex(Exception, "forbids rd="):
            pack.build_payload(kernel, SEED, owner_manifest=bytes(manifest), ufs_root=True,
                               ufs_normal_boot=True, command_line="-v rd=ufs0")
        # Reject conflicting ufs-root-part-guid
        with self.assertRaisesRegex(Exception, "conflicts"):
            pack.build_payload(kernel, SEED, owner_manifest=bytes(manifest), ufs_root=True,
                               ufs_part_guid=str(MACOS_PART_GUID),
                               command_line=f"-v ufs-root-part-guid={USERDATA_GUID}")
        # Reject all-zero partition GUID
        with self.assertRaisesRegex(Exception, "all-zero"):
            pack.build_payload(kernel, SEED, owner_manifest=bytes(manifest), ufs_root=True,
                               ufs_part_guid="00000000-0000-0000-0000-000000000000")
        # Reject LBA start < 2
        with self.assertRaisesRegex(Exception, "start_lba >= 2"):
            pack.build_payload(kernel, SEED, owner_manifest=bytes(manifest), ufs_root=True,
                               ufs_lba_range="1:64")


    def test_qemu_check_ufs_part_guid_prevalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            disk = work / "gpt.raw"
            disk.write_bytes(gpt_image.build_gpt_disk_image([
                gpt_image.GptPartitionSpec("super", SUPER_GUID, 6, b"\xAA" * (4 * 4096),
                                           type_guid=gpt_image.LINUX_DATA_TYPE_GUID),
                gpt_image.GptPartitionSpec("macos", MACOS_PART_GUID, 12, b"\xCC" * (8 * 4096)),
            ]))
            # Missing --ufs-lun0 with --ufs-part-guid is rejected cleanly before launching QEMU
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts/route_a_tb371fc_hw_loader/qemu_check.py"),
                 "--qemu", "/nonexistent", "--image", str(disk), "--output", str(work / "out1"),
                 "--ufs-part-guid", str(MACOS_PART_GUID)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--ufs-part-guid requires --ufs-lun0", res.stderr)

            # Wrong GUID on valid GPT disk is rejected cleanly before launching QEMU
            res2 = subprocess.run(
                [sys.executable, str(ROOT / "scripts/route_a_tb371fc_hw_loader/qemu_check.py"),
                 "--qemu", "/nonexistent", "--image", str(disk), "--output", str(work / "out2"),
                 "--ufs-lun0", str(disk), "--ufs-part-guid", "DEADBEEF-CAFE-4000-8000-0123456789AB"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("--ufs-part-guid validation failed", res2.stderr)


if __name__ == "__main__":
    unittest.main()
