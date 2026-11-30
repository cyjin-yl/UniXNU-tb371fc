"""OwnerRootManifest transport contracts; no crypto, compiler or guest runs.

All disk/header/signature bytes are authored structural fixtures. Acceptance by
this planner is deliberately not evidence that the kernel will authenticate it.
"""
import io
import os
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_route_a_qemu_entry as T

M = T.M
F = T.module("fileset_manifest_args", T.ROOT / "scripts/probe_route_a_fileset_entry.py")


def envelope(image_bytes=16384, image_sha256="ab" * 32):
    """An unsigned envelope: signature and digest table are intentionally zero."""
    count = image_bytes // 4096
    data = bytearray(544 + count * 32)
    data[:8] = b"VROOT01\0"
    struct.pack_into("<4I2Q", data, 8, 1, 160, 4096, 0, image_bytes, count)
    data[56:88] = bytes.fromhex(image_sha256)
    struct.pack_into("<Q", data, 152, 1)
    return data


def selection(root):
    path = root / "owner.manifest"
    path.write_bytes(envelope())
    args = SimpleNamespace(owner_root_manifest=path, ufs_lun0=root / "root.raw", ramdisk=None)
    disk = dict(path=str(args.ufs_lun0), size=16384, sha256="ab" * 32,
                lun=0, bus="ufs0", read_only=True, logical_block_size=4096)
    return args, M.platforms.select("tb371fc"), [disk]


class ManifestPlanTests(unittest.TestCase):
    def test_absent_option_has_no_effect_or_input_read(self):
        with patch.object(M.os, "open", side_effect=AssertionError("unexpected read")):
            self.assertIsNone(M.plan_owner_root_manifest(SimpleNamespace(), {}, "none", False, []))

    def test_exact_unsigned_structure_is_identity_not_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            args, platform, storage = selection(Path(directory))
            result = M.plan_owner_root_manifest(args, platform, "tb371fc", True, storage)
            self.assertEqual(result["input"], M.identity(args.owner_root_manifest))
            self.assertEqual(result["input"]["size"], 672)
            self.assertEqual(result["geometry"], dict(format="VROOT01", header_bytes=160,
                signature_bytes=384, block_bytes=4096, image_bytes=16384, block_count=4,
                generation=1, authentication_performed=False, public_key_from_firmware=False))

    def test_selection_conflicts_reject_before_open(self):
        changes = (dict(machine="virt"), dict(adt="none"), dict(native=False),
                   dict(ufs=None), dict(ramdisk="root.raw"), dict(storage=[]),
                   dict(two=True), dict(lun=1), dict(bus="ufs1"),
                   dict(read_only=False), dict(logical_block_size=512),
                   dict(size=0), dict(size=16385), dict(size=1 << 64), dict(sha256="bad"))
        with tempfile.TemporaryDirectory() as directory:
            for change in changes:
                args, platform, storage = selection(Path(directory))
                adt, native = "tb371fc", True
                if "machine" in change:
                    platform["machine"] = change["machine"]
                adt, native = change.get("adt", adt), change.get("native", native)
                if "ufs" in change:
                    args.ufs_lun0 = change["ufs"]
                if "ramdisk" in change:
                    args.ramdisk = change["ramdisk"]
                storage[0].update({k: v for k, v in change.items() if k in storage[0]})
                storage = change.get("storage", storage)
                if change.get("two"):
                    storage *= 2
                with self.subTest(change=change), \
                        patch.object(M.os, "open", side_effect=AssertionError("opened rejected input")), \
                        self.assertRaises(M.EntryError):
                    M.plan_owner_root_manifest(args, platform, adt, native, storage)

    def test_header_fields_are_strict(self):
        mutations = ((0, b"NOTROOT\0"), (8, struct.pack("<I", 2)),
                     (12, struct.pack("<I", 159)), (16, struct.pack("<I", 512)),
                     (20, struct.pack("<I", 1)), (152, bytes(8)))
        with tempfile.TemporaryDirectory() as directory:
            args, platform, storage = selection(Path(directory))
            for offset, value in mutations:
                data = envelope()
                data[offset:offset + len(value)] = value
                args.owner_root_manifest.write_bytes(data)
                with self.subTest(offset=offset), self.assertRaises(M.EntryError):
                    M.plan_owner_root_manifest(args, platform, "tb371fc", True, storage)

    def test_geometry_rejects_zero_mismatch_overflow_truncation_and_trailer(self):
        changes = []
        for offset, value in ((24, 0), (24, 32768), (32, 0), (32, 5), (32, (1 << 64) - 1)):
            data = envelope()
            struct.pack_into("<Q", data, offset, value)
            changes.append(data)
        changes += [envelope()[:100], envelope()[:-1], envelope() + b"x"]
        with tempfile.TemporaryDirectory() as directory:
            args, platform, storage = selection(Path(directory))
            for index, data in enumerate(changes):
                args.owner_root_manifest.write_bytes(data)
                with self.subTest(case=index), self.assertRaises(M.EntryError):
                    M.plan_owner_root_manifest(args, platform, "tb371fc", True, storage)

    def test_header_image_sha_must_match_selected_whole_disk(self):
        with tempfile.TemporaryDirectory() as directory:
            args, platform, storage = selection(Path(directory))
            args.owner_root_manifest.write_bytes(envelope(image_sha256="cd" * 32))
            with self.assertRaisesRegex(M.EntryError, "image identity"):
                M.plan_owner_root_manifest(args, platform, "tb371fc", True, storage)

    def test_nonregular_and_symlink_inputs_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args, platform, storage = selection(root)
            link, fifo = root / "link", root / "fifo"
            link.symlink_to(args.owner_root_manifest)
            os.mkfifo(fifo)
            for path in (root, link, fifo):
                args.owner_root_manifest = path
                with self.subTest(path=path), self.assertRaisesRegex(M.EntryError, "regular input"):
                    M.plan_owner_root_manifest(args, platform, "tb371fc", True, storage)

    def test_size_is_bounded_by_boot_memory_not_total_machine_ram(self):
        with tempfile.TemporaryDirectory() as directory:
            args, platform, storage = selection(Path(directory))
            platform["ram_size"] = platform["physical_base"] - platform["ram_base"] + 1344
            self.assertEqual(M.plan_owner_root_manifest(args, platform, "tb371fc", True, storage)
                             ["input"]["size"], 672)
            platform["ram_size"] -= 1
            with self.assertRaisesRegex(M.EntryError, "half of boot memory"):
                M.plan_owner_root_manifest(args, platform, "tb371fc", True, storage)


class ManifestLayoutTests(unittest.TestCase):
    def setUp(self):
        self.contract = T.inputs()[2]["load_contract"]
        self.profile = M.platforms.select("tb371fc", native_devices=True)
        self.physical, self.arguments = M.platforms.boot_addresses(self.profile, self.contract["memory_span"])

    def boot(self, payloads, adt=b""):
        p = self.profile
        return M.make_boot_args(self.contract, self.physical, self.arguments, adt,
            "rd=ufs0 native-ufs-apfs-root=1", ram_base=p["ram_base"], ram_size=p["ram_size"],
            stub_limit=p["stub_limit"], payloads=payloads)

    def test_actual_tb_adt_range_and_rounded_reservation(self):
        start = self.arguments + M.BOOT_SIZE
        payloads = [dict(name="TrustCache", physical_address=start, size=0x4001),
                    dict(name="OwnerRootManifest", physical_address=start + 0x8000, size=524832)]
        memory_map = [(p["name"], struct.pack("<QQ", p["physical_address"], p["size"])) for p in payloads]
        adt = M.platforms.make_adt(self.profile, bytes(range(256)), memory_map=memory_map)
        tree, consumed = T.parse_adt(adt)
        chosen = next(n for n in tree["children"] if n["properties"]["name"] == b"chosen\0")
        entries = next(n for n in chosen["children"] if n["properties"]["name"] == b"memory-map\0")
        self.assertEqual(entries["properties"]["OwnerRootManifest"], memory_map[1][1])
        self.assertEqual(len(entries["properties"]["OwnerRootManifest"]), 16)
        self.assertEqual(consumed, len(adt))
        boot, layout = self.boot(payloads, adt)
        expected_top = (payloads[-1]["physical_address"] + 524832 + 0x3fff) & -0x4000
        self.assertEqual(struct.unpack_from("<Q", boot, 0x20)[0], expected_top)
        self.assertEqual(layout["top_of_kernel_data"], expected_top)
        self.assertLessEqual(expected_top, layout["conservative_bootstrap_mapped_end"])
        self.assertGreaterEqual(payloads[1]["physical_address"], self.physical)

    def test_duplicate_unknown_key_and_ramdisk_coexistence_are_rejected(self):
        start = self.arguments + M.BOOT_SIZE
        owner = dict(name="OwnerRootManifest", physical_address=start, size=672)
        cases = [[owner, dict(owner, physical_address=start + 0x4000)],
                 [dict(owner, name="OwnerRootPublicKey")],
                 [owner, dict(name="RAMDisk", physical_address=start + 0x4000, size=4096)],
                 [dict(name="RAMDisk", physical_address=start, size=4096),
                  dict(owner, physical_address=start + 0x4000)]]
        for payloads in cases:
            with self.subTest(payloads=payloads), self.assertRaises(M.EntryError):
                self.boot(payloads)

    def test_alignment_overlap_mapping_limit_and_uint64_overflow_reject(self):
        start = self.arguments + M.BOOT_SIZE
        _, normal = self.boot([])
        end = normal["conservative_bootstrap_mapped_end"]
        owner = dict(name="OwnerRootManifest", physical_address=start, size=672)
        cases = [[dict(owner, physical_address=start + 1)],
                 [dict(owner, physical_address=self.arguments)],
                 [dict(owner, physical_address=self.physical)],
                 [dict(name="TrustCache", physical_address=start, size=0x4001),
                  dict(owner, physical_address=start + 0x4000)],
                 [dict(owner, physical_address=end - 0x4000, size=0x4001)],
                 [dict(owner, physical_address=(1 << 64) - 0x4000, size=0x4000)],
                 [dict(owner, size=normal["memory_size"] // 2 + 1)]]
        for payloads in cases:
            with self.subTest(payloads=payloads), self.assertRaises(M.EntryError):
                self.boot(payloads)


class ManifestReportTests(unittest.TestCase):
    run_report_fixture = T.SeedAndReportTests.run_report_fixture

    def test_transport_records_and_end_recheck_detect_manifest_mutation(self):
        for changed in (False, True):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                report, observed = self.run_report_fixture(root, machine="tb371fc", native_devices=True,
                    storage="valid", owner_manifest=True, mutate_owner_manifest=changed,
                    command_line="rd=ufs0 native-ufs-apfs-root=1")
                self.assertEqual(observed, [True])  # Fake tools only, as stated by the fixture.
                payload, = report["layout"]["firmware_payloads"]
                self.assertEqual(payload["name"], "OwnerRootManifest")
                self.assertEqual(payload["size"], 672)
                self.assertEqual(payload["physical_address"] % 0x4000, 0)
                self.assertTrue(any(record["path"] == payload["path"] for record in report["inputs"]))
                self.assertFalse(report["owner_root_manifest"]["authentication_performed"])
                self.assertFalse(report["owner_root_manifest"]["public_key_from_firmware"])
                self.assertEqual(report["input_recheck"]["unchanged"], not changed)
                self.assertEqual(report["qemu_kernel_entry_executed"], not changed)
                if changed:
                    self.assertIn("owned-root.manifest", str(report["input_recheck"]))

    def test_existing_ufs_no_manifest_report_has_no_new_payload_or_geometry(self):
        with tempfile.TemporaryDirectory() as directory:
            report, observed = self.run_report_fixture(Path(directory), machine="tb371fc", native_devices=True,
                storage="valid", command_line="rd=ufs0 native-ufs-apfs-root=1")
            self.assertEqual(observed, [True])
            self.assertNotIn("owner_root_manifest", report)
            self.assertEqual(report["layout"]["firmware_payloads"], [])


class ManifestArgumentTests(unittest.TestCase):
    def test_raw_entry_forwards_explicit_manifest_to_planner(self):
        argv = ["probe", "--kernel", "kernel", "--loaded-image", "image", "--loader-report", "loader",
                "--output", "output", "--owner-root-manifest", "owner.manifest"]
        with patch.object(sys, "argv", argv), patch.object(M, "run", return_value={"status": "qemu_entry_observed"}) as run, \
                patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(M.main(), 0)
        self.assertEqual(run.call_args.args[0].owner_root_manifest, Path("owner.manifest"))

    def test_fileset_adapter_has_explicit_path_default_none_and_no_key_option(self):
        argv = ["--kernel", "kernel", "--loaded-image", "image", "--loader-report", "loader",
                "--seed-file", "seed", "--output", "output"]
        self.assertIsNone(F.parse_args(argv).owner_root_manifest)
        self.assertEqual(F.parse_args(argv + ["--owner-root-manifest", "owner.manifest"])
                         .owner_root_manifest, Path("owner.manifest"))
        with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
            F.parse_args(argv + ["--owner-root-key", "key"])


if __name__ == "__main__":
    unittest.main()
