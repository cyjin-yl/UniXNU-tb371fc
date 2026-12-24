"""First-light image contracts; none of this starts XNU or touches a tablet."""
from pathlib import Path
import re
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "scripts/route_a_tb371fc_hw_loader"),
                str(ROOT / "scripts/route_a_first_light")]
import build_route_a_first_light
import first_light_check
import pack
import recovery_image
import route_a_qemu_platform as platforms

SOURCE = (ROOT / "scripts/route_a_first_light/boot_progress.c").read_text()


def constant(name):
    return int(re.search(rf"#define {name}\s+(\w+?)[uUL]*\s", SOURCE).group(1), 0)


class FirstLight(unittest.TestCase):
    def test_loader_and_kernel_agree_and_no_boot_can_outlive_the_watchdog(self):
        self.assertEqual((constant("WDT_PHYS"), constant("WDT_HZ"), constant("LOG_PHYS"), constant("LOG_BYTES")),
                         (pack.WATCHDOG, pack.WATCHDOG_HZ, pack.RAM_LOG, pack.RAM_LOG_BYTES))
        self.assertEqual((constant("FB_PHYS"), constant("FB_STRIDE")), (platforms.HW_FB_BASE, 11776))
        seconds = [int(value) for value in re.findall(r'\{ "[^"]+", 0x\w+, (\d+) \}', SOURCE)]
        self.assertEqual(len(seconds), constant("LEVELS"))
        for value in (*seconds, constant("PANIC_SECONDS"), pack.WATCHDOG_SECONDS):
            self.assertTrue(0 < value * pack.WATCHDOG_HZ <= 0xFFFFF)
        # The log lies in a range that Android reserves, so no XNU window contains it.
        self.assertEqual(pack.reserved_overlap(pack.RAM_LOG, pack.RAM_LOG + pack.RAM_LOG_BYTES),
                         (0x1F8C00000, 0x200000000))

    def test_recovery_image_reads_back_and_refuses_the_end_of_the_partition(self):
        image = bytearray(b"\x1f\x20\x03\xd5" * 0x4000)
        struct.pack_into("<QQ", image, 8, 0, len(image))
        image[56:60] = b"ARM\x64"
        dtb = struct.pack(">2I", 0xD00DFEED, 64) + bytes(56)
        boot = recovery_image.wrap(bytes(image), dtb)
        facts = recovery_image.check(boot)
        self.assertEqual((facts["kernel_bytes"], facts["bytes"] % 4096), (len(image), 0))
        with self.assertRaisesRegex(ValueError, "AVB footer"):
            recovery_image.check(boot + bytes(recovery_image.LIMIT))
        with self.assertRaisesRegex(ValueError, "own size"):
            recovery_image.wrap(bytes(image) + bytes(8), dtb)

    def test_build_refuses_an_mmu_probe_whose_answer_is_not_read(self):
        # at s1e1w, x8; isb; mrs x8, par_el1
        good = struct.pack("<4I", 0xD5087828, 0xD5033FDF, 0xD5387408, 0xD65F03C0)
        self.assertEqual(build_route_a_first_light.check_mmu_probe(good), 1)
        # what Darwin's assembler made of "at ...; isb; mrs ...": the tbnz follows at once
        with self.assertRaises(Exception):
            build_route_a_first_light.check_mmu_probe(struct.pack("<4I", 0xD5087828, 0x370001E8, 0, 0))

    def test_ram_log_is_read_in_order_after_it_wrapped(self):
        zone = struct.pack("<3I", 0x43474244, 3, 8) + b"fghabcde"
        self.assertEqual(first_light_check.ram_log(zone), "abcdefgh")
        self.assertIsNone(first_light_check.ram_log(bytes(20)))


if __name__ == "__main__":
    unittest.main()
