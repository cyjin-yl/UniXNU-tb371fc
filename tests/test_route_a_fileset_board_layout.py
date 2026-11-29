#!/usr/bin/env python3
"""Regress the real 95,010,816-byte fileset's board firmware placement."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import route_a_qemu_platform as platform
import probe_route_a_qemu_entry as entry

class FilesetBoardLayoutTests(unittest.TestCase):
    def test_real_collection_fits_without_boot_argument_overlap(self):
        selected = platform.select("tb371fc")
        span = 95010816
        physical, arguments = platform.boot_addresses(selected, span)
        self.assertEqual((physical, arguments), (0x90004000, 0x95c00000))
        contract = dict(virtual_base=0xfffffff007004000,
                        memory_span=span, entry_offset=65954952)
        boot, layout = entry.make_boot_args(
            contract, physical, arguments, b"", "-v",
            ram_base=selected["ram_base"], ram_size=selected["ram_size"],
            stub_limit=selected["stub_limit"])
        self.assertEqual(layout["entry_pa"], 0x93eea488)
        self.assertLessEqual(physical + span, arguments)
        self.assertLessEqual(arguments + len(boot),
                             layout["conservative_bootstrap_mapped_end"])
        self.assertEqual(selected["counter_frequency"], 19200000)
        self.assertEqual((selected["modeled_cpus"], selected["boot_cpus"]), (8, 1))

    def test_old_large_collection_placement_is_rejected(self):
        selected = platform.select("tb371fc")
        with self.assertRaisesRegex(entry.EntryError, "follow the complete kernel image"):
            entry.make_boot_args(
                dict(virtual_base=0xfffffff007004000,
                     memory_span=95010816, entry_offset=65954952),
                0x90004000, 0x92000000, b"", "-v",
                ram_base=selected["ram_base"], ram_size=selected["ram_size"],
                stub_limit=selected["stub_limit"])

    def test_small_kernel_keeps_published_board_addresses(self):
        self.assertEqual(platform.boot_addresses(platform.select("tb371fc"), 0x1800000),
                         (0x90004000, 0x92000000))

    def test_invalid_or_out_of_ram_span_is_rejected(self):
        for span in (0, -1, True, 1.5, 0x20000000):
            with self.subTest(span=span), self.assertRaises(ValueError):
                platform.boot_addresses(platform.select("tb371fc"), span)

if __name__ == "__main__":
    unittest.main()
