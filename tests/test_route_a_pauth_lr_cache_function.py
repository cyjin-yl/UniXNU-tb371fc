"""Metadata and input bounds of the one-function original-cache probe."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import probe_route_a_pauth_lr_cache_function as probe


class MetadataImage:
    def __init__(self, *, strong=None, starts=None, section_end=probe.END, name="__text"):
        self.strong = {probe.START} if strong is None else strong
        self.starts = {probe.START, probe.END} if starts is None else starts
        self.section = dict(segment="__TEXT", name=name, addr=probe.START - 16,
                            size=section_end - probe.START + 16, file=73)

    def roots(self):
        return self.strong, self.starts - self.strong, self.starts

    def instruction_sections(self):
        return [self.section]


class CacheFunctionBoundsTests(unittest.TestCase):
    def test_actual_declared_unwind_entry_and_next_start_are_required(self):
        section, starts, evidence = probe.declared_interval(MetadataImage())
        self.assertEqual(section["file"], 73)
        self.assertIn(probe.START, starts)
        self.assertTrue(evidence["nonzero_unwind_coverage"])
        self.assertEqual(evidence["next_declared_entry"], hex(probe.END))

    def test_fixed_va_does_not_create_a_missing_metadata_root(self):
        with self.assertRaisesRegex(ValueError, "not an LC_FUNCTION_STARTS entry"):
            probe.declared_interval(MetadataImage(starts={probe.END}))

    def test_bare_function_start_cannot_substitute_for_unwind_coverage(self):
        with self.assertRaisesRegex(ValueError, "lacks nonzero compact-unwind"):
            probe.declared_interval(MetadataImage(strong=set()))

    def test_interior_or_changed_next_start_refuses_recorded_extent(self):
        for starts in ({probe.START, probe.END + 4},
                       {probe.START, probe.START + 4, probe.END}, {probe.START}):
            with self.subTest(starts=starts):
                with self.assertRaisesRegex(ValueError, "next declared function start differs"):
                    probe.declared_interval(MetadataImage(starts=starts))

    def test_declared_end_must_fit_one_expected_instruction_section(self):
        with self.assertRaisesRegex(ValueError, "one instruction section"):
            probe.declared_interval(MetadataImage(section_end=probe.END - 4))
        with self.assertRaisesRegex(ValueError, "expected __TEXT,__text"):
            probe.declared_interval(MetadataImage(name="__data"))

    def test_exact_slice_length_and_hash_are_separate_requirements(self):
        words = (0xAA0103F1, 0xAA0203EF, 0xF9407C10, 0x91040009, 0xDAC1BFFE,
                 0xAA1103E8, 0xDAC10528, 0xF9008008, 0xD65F03C0)
        raw = struct.pack("<9I", *words)
        probe.verify_slice(raw)
        with self.assertRaisesRegex(ValueError, "not 36 bytes"):
            probe.verify_slice(raw[:-4])
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            probe.verify_slice(raw[:16] + struct.pack("<I", 0xDAC1BFFF) + raw[20:])

    def test_changed_count_is_rejected_before_subcache_parser(self):
        raw = bytearray(786432)
        raw[:16] = b"dyld_v1  arm64e\0"
        raw[0x58:0x68] = bytes.fromhex(probe.MAIN_UUID)
        struct.pack_into("<I", raw, probe.dc.HEADER_SUBCACHES + 4, 77)
        struct.pack_into("<I", raw, probe.dc.HEADER_IMAGES + 4, 4654)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dyld_shared_cache_arm64e"
            path.write_bytes(raw)
            self.assertEqual(probe.preflight_main(path)["size"], len(raw))
            struct.pack_into("<I", raw, probe.dc.HEADER_SUBCACHES + 4, 1000)
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "unexpected subcache count"):
                probe.preflight_main(path)


if __name__ == "__main__":
    unittest.main()
