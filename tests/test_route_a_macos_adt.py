"""Host binary encoding and validation tests for the opt-in macOS 27.3 TB371FC ADT.

These tests check ADT binary layout, SIP policy encoding, UUID validation,
TB371FC MMIO bounds, and staged kext closures. They do not claim guest boot.
"""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import probe_route_a_qemu_entry as entry
import route_a_macos_adt as macos_adt
import route_a_tb371fc_boot as board


class MacOSTb371fcAdtTests(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(256))

    def test_build_parse_and_validate_default_macos27_tb371fc_adt(self):
        blob = macos_adt.make_macos_tb371fc_adt(self.seed)
        summary = macos_adt.validate_macos_tb371fc_adt(blob)
        self.assertEqual(summary["target_profile"], "macos-27.3-26C5035r")
        self.assertEqual(summary["dram_base"], hex(board.RAM_BASE))
        self.assertEqual(summary["dram_size"], hex(board.RAM_PROFILES["896m"]))
        self.assertEqual(summary["boot_uuid"], macos_adt.OS_VOLUME_UUID)
        self.assertEqual(summary["apfs_preboot_uuid"], macos_adt.OS_VOLUME_UUID)
        self.assertEqual((summary["lp_sip0"], summary["lp_sip1"]), (0, 1))
        self.assertTrue(summary["root_matching_present"])
        self.assertFalse(summary["ufs_present"])
        self.assertFalse(summary["pm8150_rtc_present"])

    def test_opt_in_ufs_and_pm8150_spmi_rtc_nodes_validate_exact_mmio(self):
        blob = macos_adt.make_macos_tb371fc_adt(
            self.seed, include_ufs=True, include_pm8150_rtc=True
        )
        summary = macos_adt.validate_macos_tb371fc_adt(
            blob, expect_ufs=True, expect_pm8150_rtc=True
        )
        self.assertTrue(summary["ufs_present"])
        self.assertTrue(summary["pm8150_rtc_present"])

        # Missing expected opt-in nodes must fail closed.
        plain = macos_adt.make_macos_tb371fc_adt(self.seed)
        with self.assertRaisesRegex(entry.EntryError, "pm8150-rtc@6000"):
            macos_adt.validate_macos_tb371fc_adt(plain, expect_pm8150_rtc=True)
        with self.assertRaisesRegex(entry.EntryError, "ufshc@1d84000"):
            macos_adt.validate_macos_tb371fc_adt(plain, expect_ufs=True)

    def test_rejects_lowercase_uuid_trailing_bytes_and_nonzero_padding(self):
        with self.assertRaisesRegex(entry.EntryError, "uppercase canonical UUID"):
            macos_adt.make_macos_tb371fc_adt(self.seed, boot_uuid=macos_adt.OS_VOLUME_UUID.lower())

        blob = macos_adt.make_macos_tb371fc_adt(self.seed)
        with self.assertRaisesRegex(entry.EntryError, "trailing bytes"):
            macos_adt.validate_macos_tb371fc_adt(blob + b"\x00\x00\x00\x00")

        # Mutate a 4-byte alignment padding byte after model ("Mac17,11\0" -> len 9, pad 3 bytes)
        idx = blob.index(b"Mac17,11\0")
        tampered = bytearray(blob)
        tampered[idx + 9] = 0xff
        with self.assertRaisesRegex(entry.EntryError, "alignment padding"):
            macos_adt.validate_macos_tb371fc_adt(bytes(tampered))

    def test_primary_tb371fc_default_adt_is_rejected_as_macos_adt(self):
        legacy = board.make_adt(self.seed, native_gicv3=True, native_devices=True)
        with self.assertRaisesRegex(entry.EntryError, "Mac17,11"):
            macos_adt.validate_macos_tb371fc_adt(legacy)

    def test_staged_closures_are_monotonic_and_preserve_upstream_exclusions(self):
        s1 = set(macos_adt.MACOS_CLOSURES["stage1_security"])
        s2 = set(macos_adt.MACOS_CLOSURES["stage2_bsd_pthread"])
        s3 = set(macos_adt.MACOS_CLOSURES["stage3_storage_apfs"])
        s4 = set(macos_adt.MACOS_CLOSURES["stage4_full_startup"])
        self.assertTrue(s1 < s2 < s3 < s4)
        self.assertIn("com.apple.kec.pthread", s2)
        self.assertIn("com.apple.filesystems.apfs", s3)
        self.assertIn("!com.apple.driver.AppleOnboardSerial", s4)
        self.assertIn("!com.apple.driver.AppleSMC", s4)

    def test_cli_build_validate_and_closure_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            seed_file = Path(tmp) / "seed.bin"
            adt_file = Path(tmp) / "macos.adt"
            seed_file.write_bytes(self.seed)
            self.assertEqual(macos_adt.main([
                "build-adt", "--seed-file", str(seed_file), "--output", str(adt_file),
                "--include-ufs", "--include-pm8150-rtc",
            ]), 0)
            self.assertEqual(macos_adt.main([
                "validate-adt", "--adt", str(adt_file),
                "--expect-ufs", "--expect-pm8150-rtc",
            ]), 0)
            self.assertEqual(macos_adt.main(["closure", "--stage", "stage3_storage_apfs"]), 0)

    def test_optional_boot_manifest_hash_sha384(self):
        digest = bytes(range(48))
        adt = macos_adt.make_macos_tb371fc_adt(self.seed, boot_manifest_hash=digest)
        parsed = macos_adt.parse_adt(adt)
        chosen = parsed["children"]["chosen"]
        self.assertEqual(chosen["properties"]["boot-manifest-hash"], digest)
        macos_adt.validate_macos_tb371fc_adt(adt)
        with self.assertRaises(Exception):
            macos_adt.make_macos_tb371fc_adt(self.seed, boot_manifest_hash=b"\x00" * 32)

    def test_paravirt_pcie_lane_matches_the_virtualmac_driver_contract(self):
        blob = macos_adt.make_macos_tb371fc_adt(self.seed, paravirt_pcie=True)
        summary = macos_adt.validate_macos_tb371fc_adt(blob, expect_paravirt_pcie=True)
        self.assertEqual(summary["paravirt_pcie"]["windows"],
                         [("0x70000000", "0x10000000"), ("0xc0000000", "0x40000000")])
        pv = macos_adt.parse_adt(blob)["children"]["pv-io"]
        gic, pcie = pv["children"]["gic"], pv["children"]["pcie"]
        self.assertEqual(pcie["properties"]["device-interrupt-parent"], gic["properties"]["AAPL,phandle"])
        frame = struct.unpack("<6Q", gic["properties"]["reg"])[4:]
        self.assertEqual(frame, (0x6FFF0000, 0x1000))
        self.assertEqual(macos_adt.parse_adt(blob)["children"]["arm-io"],
                         macos_adt.parse_adt(macos_adt.make_macos_tb371fc_adt(self.seed))["children"]["arm-io"])
        with self.assertRaises(Exception):
            macos_adt.validate_macos_tb371fc_adt(blob)

    def test_paravirt_pcie_refuses_ram_reaching_the_bar_window_and_non_identity_ranges(self):
        self.assertTrue(all(size <= macos_adt.PV_PCIE_RAM_LIMIT for size in board.RAM_PROFILES.values()))
        with self.assertRaises(Exception):
            macos_adt.make_macos_tb371fc_adt(self.seed, paravirt_pcie=True, native_gicv3=False,
                                             native_devices=False)
        blob = bytearray(macos_adt.make_macos_tb371fc_adt(self.seed, paravirt_pcie=True))
        window = struct.pack("<IQQQ", macos_adt.PCI_SPACE_MEM32, 0x70000000, 0x70000000, 0x10000000)
        at = blob.index(window)
        struct.pack_into("<Q", blob, at + 12, 0x60000000)  # CPU address no longer equals PCI address
        with self.assertRaises(Exception):
            macos_adt.validate_macos_tb371fc_adt(bytes(blob), expect_paravirt_pcie=True)


if __name__ == "__main__":
    unittest.main()
