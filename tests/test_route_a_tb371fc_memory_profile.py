"""Fixed low-RAM profile planning; fake tools only, never a larger-RAM boot."""
import io
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_route_a_qemu_entry as T
import route_a_tb371fc_boot as board

M = T.M
F = T.module("fileset_ram_profile_args", T.ROOT / "scripts/probe_route_a_fileset_entry.py")


def chosen_props(adt):
    tree, consumed = T.parse_adt(adt)
    if consumed != len(adt):
        raise AssertionError("ADT decoder did not consume the actual bytes")
    return next(n["properties"] for n in tree["children"] if n["properties"]["name"] == b"chosen\0")


class FixedMemoryProfileTests(unittest.TestCase):
    CONTRACT = {"virtual_base": 0xFFFFFFF007004000, "memory_span": 0x06000000, "entry_offset": 0x2000}

    def boot(self, selected=None, payloads=()):
        profile = M.platforms.select("tb371fc", memory_profile=selected, native_devices=True)
        physical, arguments = M.platforms.boot_addresses(profile, self.CONTRACT["memory_span"])
        adt = M.platforms.make_adt(profile, bytes(range(256)),
            memory_map=[(p["name"], struct.pack("<QQ", p["physical_address"], p["size"])) for p in payloads])
        boot, layout = M.make_boot_args(self.CONTRACT, physical, arguments, adt,
            "rd=ufs0 native-ufs-apfs-root=1", payloads=payloads, ram_base=profile["ram_base"],
            ram_size=profile["ram_size"], stub_limit=profile["stub_limit"])
        return profile, adt, boot, layout

    def test_omitted_and_explicit_512_profiles_are_identical(self):
        self.assertEqual(self.boot(), self.boot("512m"))
        self.assertEqual(M.platforms.select("tb371fc")["ram_size"], 0x20000000)
        self.assertEqual(M.platforms.select("virt")["ram_size"], 0x20000000)

    def test_896_window_memory_fields_and_fixed_addresses_agree(self):
        p, adt, boot, layout = self.boot("896m")
        self.assertEqual(p["ram_size"], 896 * 1024 * 1024)
        self.assertEqual(p["ram_base"] + p["ram_size"], 0xB8000000)
        self.assertLess(p["ram_base"] + p["ram_size"], 0xBBB00000)
        self.assertEqual((p["physical_base"], p["stub_base"], p["stub_limit"]),
                         (0x90004000, 0x80080000, 0x80090000))
        self.assertEqual(p["qemu_args"], ["-M", "tb371fc,kernel-load-base=0x80000000", "-smp", "8"])
        self.assertEqual(struct.unpack("<Q", chosen_props(adt)["dram-size"]), (0x38000000,))
        self.assertEqual(struct.unpack_from("<Q", boot, 0x18), (0x27FFC000,))
        self.assertEqual(struct.unpack_from("<Q", boot, 0x478), (0x27FFC000,))
        self.assertEqual(layout["memory_size"], 0x27FFC000)
        self.assertEqual(layout["conservative_bootstrap_mapped_end"], 0xB7E00000)

    def test_only_dram_size_changes_in_the_same_adt(self):
        _, old, _, _ = self.boot()
        _, new, _, _ = self.boot("896m")
        before, _ = T.parse_adt(old)
        after, _ = T.parse_adt(new)
        chosen = next(n for n in after["children"] if n["properties"]["name"] == b"chosen\0")
        chosen["properties"]["dram-size"] = struct.pack("<Q", 0x20000000)
        self.assertEqual(before, after)
        self.assertEqual(len(old), len(new))

    def test_unreviewed_sizes_cross_hole_and_foreign_machine_reject(self):
        for selected in ("1024m", "768m", "8g", 896, False, [], {}):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                M.platforms.select("tb371fc", memory_profile=selected)
        for selected in ("512m", "896m"):
            with self.assertRaisesRegex(ValueError, "requires --machine tb371fc"):
                M.platforms.select("virt", memory_profile=selected)
        for ram_size in (0x40000000, 0x3BB00000, 0x30000000, 0, True):
            with self.subTest(ram_size=ram_size), self.assertRaises(RuntimeError):
                board.make_adt(bytes(256), ram_size=ram_size)
        with patch.dict(board.RAM_PROFILES, {"896m": 0x40000000}), self.assertRaisesRegex(ValueError, "firmware hole"):
            board.memory_size("896m")

    def test_raw_trampoline_fdt_formula_remains_below_kernel(self):
        # Exact full19 boot.c formula for this bounded raw image and no initrd.
        for selected in (None, "512m", "896m"):
            p = M.platforms.select("tb371fc", memory_profile=selected)
            load_base = 0x80000000
            initrd_start = max(load_base + min(p["ram_size"] // 2, 128 * 1024 * 1024), p["stub_limit"])
            dtb_start = (initrd_start + 0x1FFFFF) & -0x200000
            self.assertEqual(dtb_start, 0x88000000)
            self.assertLessEqual(p["stub_limit"], dtb_start)
            self.assertLess(dtb_start, p["physical_base"])

    def test_large_manifest_reservations_fit_without_allocating_large_inputs(self):
        p, _, _, first = self.boot("896m")
        for image_bytes in (16 << 30, 24 << 30):
            manifest_bytes = 544 + image_bytes // 4096 * 32
            payload = dict(name="OwnerRootManifest", physical_address=first["top_of_kernel_data"], size=manifest_bytes)
            _, _, _, layout = self.boot("896m", [payload])
            self.assertLessEqual(layout["top_of_kernel_data"], layout["conservative_bootstrap_mapped_end"])
            self.assertEqual(layout["top_of_kernel_data"] % 0x4000, 0)
            # Geometry budget only, not proof that real kernel allocations succeed.
            free_after_private_copy = layout["memory_size"] - (layout["top_of_kernel_data"] - p["physical_base"]) - manifest_bytes
            self.assertGreater(free_after_private_copy, 0)
            with self.assertRaisesRegex(M.EntryError, "boot memory"):
                self.boot(None, [payload])

    def test_896_keeps_alignment_overlap_mapping_end_and_integer_bounds(self):
        p, _, _, layout = self.boot("896m")
        for address, size in ((layout["boot_args_pa"], 672), (layout["top_of_kernel_data"] + 1, 672),
                              (0xB7DFC000, 0x4001), (0xB8000000, 672),
                              (0xBBB00000, 672), ((1 << 64) - 0x4000, 0x4000),
                              (layout["top_of_kernel_data"], layout["memory_size"] // 2 + 1)):
            with self.subTest(address=hex(address), size=size), self.assertRaises(M.EntryError):
                self.boot("896m", [dict(name="OwnerRootManifest", physical_address=address, size=size)])
        with self.assertRaisesRegex(M.EntryError, "low 21 bits"):
            M.make_boot_args(self.CONTRACT, 0x90000000, layout["boot_args_pa"], b"", "",
                ram_base=p["ram_base"], ram_size=p["ram_size"], stub_limit=p["stub_limit"])


class FixedMemoryExecutionPlanTests(unittest.TestCase):
    CONTRACT = FixedMemoryProfileTests.CONTRACT
    boot = FixedMemoryProfileTests.boot

    def capture_launch(self, directory, selected, layout):
        root = Path(directory)
        args = SimpleNamespace(machine="tb371fc", cpu=None, clock_mode="instruction-4ns", qemu="authored-tool",
                               loaded_image=root / "kernel.raw", timeout=1, tb371fc_memory_profile=selected)
        process = SimpleNamespace(pid=1234, returncode=1, poll=lambda: 1)
        connection = SimpleNamespace(close=lambda: None)
        with patch.object(M.subprocess, "Popen", return_value=process) as launch, \
                patch.object(M.socket, "socket", return_value=connection):
            with self.assertRaisesRegex(M.EntryError, "exited before debugger attachment"):
                M.run_qemu(args, root, layout, {}, b"", {}, {})
        return launch.call_args.args[0]

    def test_qemu_m_matches_the_actual_boot_layout(self):
        for selected, expected in ((None, "512"), ("512m", "512"), ("896m", "896")):
            _, _, _, layout = self.boot(selected)
            with tempfile.TemporaryDirectory() as directory:
                argv = self.capture_launch(directory, selected, layout)
            self.assertEqual(argv[argv.index("-m") + 1], expected)
            self.assertEqual(argv[argv.index("-M") + 1], "tb371fc,kernel-load-base=0x80000000")

    def test_mismatched_explicit_profile_cannot_launch(self):
        _, _, _, layout = self.boot("512m")
        args = SimpleNamespace(machine="tb371fc", cpu=None, tb371fc_memory_profile="896m")
        with patch.object(M.subprocess, "Popen", side_effect=AssertionError("launched inconsistent plan")), \
                self.assertRaisesRegex(M.EntryError, "differs from the boot layout"):
            M.run_qemu(args, Path("/unused"), layout, {}, b"", {}, {})


class FixedMemoryReportAndArgumentTests(unittest.TestCase):
    run_report_fixture = T.SeedAndReportTests.run_report_fixture

    def test_existing_manifest_input_contract_survives_896_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            report, observed = self.run_report_fixture(Path(directory), machine="tb371fc", native_devices=True,
                storage="valid", owner_manifest=True, memory_profile="896m",
                command_line="rd=ufs0 native-ufs-apfs-root=1")
            self.assertEqual(observed, [True])
            self.assertEqual(report["layout"]["ram_size"], 0x38000000)
            self.assertEqual(report["layout"]["memory_size"], 0x27FFC000)
            self.assertTrue(report["input_recheck"]["unchanged"])
            self.assertFalse(report["owner_root_manifest"]["authentication_performed"])
            self.assertEqual(report["layout"]["firmware_payloads"][0]["name"], "OwnerRootManifest")

    def test_invalid_machine_selection_fails_before_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            report, observed = self.run_report_fixture(Path(directory), machine="virt", memory_profile="896m")
            self.assertEqual(observed, [])
            self.assertEqual(report["status"], "failed")
            self.assertNotIn("compile", report)

    def test_both_clis_select_only_the_named_fixed_profiles(self):
        common = ["--kernel", "kernel", "--loaded-image", "image", "--loader-report", "loader", "--output", "out"]
        for selected in (None, "512m", "896m"):
            extra = [] if selected is None else ["--tb371fc-memory-profile", selected]
            with patch.object(sys, "argv", ["probe", *common, *extra]), \
                    patch.object(M, "run", return_value={"status": "qemu_entry_observed"}) as run, \
                    patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(M.main(), 0)
            self.assertEqual(run.call_args.args[0].tb371fc_memory_profile, selected)
            self.assertEqual(F.parse_args(common + ["--seed-file", "seed"] + extra).tb371fc_memory_profile, selected)
        with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
            F.parse_args(common + ["--seed-file", "seed", "--tb371fc-memory-profile", "1024m"])


if __name__ == "__main__":
    unittest.main()
