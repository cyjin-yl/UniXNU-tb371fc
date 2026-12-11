"""Independent PR #137 boundary review, using authored Mach-O/archive bytes.

No Apple/OEM inputs, target execution, or implementation changes. Runtime
identities are refreshed only when testing a different valid input set, so
semantic rejection cannot be confused with the already-fixed stale SHA check.
"""
import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_route_a_macos_fileset as cases

platform, relink = cases.platform, cases.relink


class RetainedBackendReview(unittest.TestCase):
    def setUp(self):
        self.f = cases.MacOSPlatformArtifactBinding()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.sleh = self.f.root / "objects" / "sleh.o"
        self.macros = self.f._file("review-sleh.macros", (self.f.root / "provider.macros").read_bytes())
        self.retain_runtime()

    def retain_runtime(self):
        f = self.f
        path = Path(f.report["runtime_report"]["path"])
        runtime = json.loads(path.read_text())
        runtime.update(kernel=relink.identity(f.candidate), board_provider_archive_linked=True)
        runtime["objects"]["sleh"] = relink.identity(self.sleh)
        runtime["link_inputs"]["extra_kernel_link_inputs"] = {
            "argv": ["-Wl,-force_load," + str(f.controller)],
            "board_provider_archive": relink.identity(f.controller)}
        runtime["configurations"] = {"sleh": {"macros_sha256": relink.identity(self.macros)["sha256"]}}
        runtime["commands"] = [{"label": "config-sleh", "exit_code": 0,
                                "argv": ["/tools/clang", "sleh.c", "-o", str(self.macros), "-E", "-dM"]}]
        self.write_runtime(runtime)

    def write_runtime(self, runtime):
        f = self.f
        path = Path(f.report["runtime_report"]["path"])
        path.write_text(json.dumps(runtime))
        f.report["runtime_report"] = relink.identity(path)
        f._write_report()
        f.record["platform_report"] = relink.identity(f.report_path)

    def native(self):
        self.f._use_native_gicv3_controller()
        self.retain_runtime()

    def retained_hook(self, *, data_size, value=0x60):
        self.native()
        self.sleh.write_bytes(self.f.image(
            [(platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0xF, 0, value, 3)],
            data_section=True, data_size=data_size))
        self.retain_runtime()

    def controller(self, symbols):
        f = self.f
        raw = bytearray(f.image([("_RouteAGicSpiControllerPublish", 0xF, 0, 0x10)] + symbols, data_section=True))
        struct.pack_into("<I", raw, 0x1000, 0xD65F03C0)  # A publication stub that returns without publishing.
        f.controller.write_bytes(b"!<arch>\n" + f.ar_member(platform.SPI_CONTROLLER_MEMBER, raw, bsd=True))
        self.retain_runtime()

    def verify(self):
        f = self.f
        return platform.verify_linked_platform(f.kernel_path, f.map_path, f.report_path, f.candidate)

    def test_honest_native_artifacts_still_pass(self):
        self.native()
        proof = self.verify()
        self.assertEqual(proof["spi_backend"]["backend"], "native-gicv3-fiq")
        self.assertEqual(proof["spi_backend"]["definitions"],
                         {platform.NATIVE_GICV3_SPI_SYMBOLS[0]: str(self.sleh)})
        self.f.record["platform_link_verification"] = proof
        self.assertIs(relink.macos_link_command(self.f.record), self.f.record["commands"][1])
        self.assertEqual(self.f.record["link"]["argv"].count("-Wl,-force_load," + str(self.f.controller)), 1)

    def test_retained_sleh_hook_must_itself_define_the_native_hook(self):
        self.native()
        self.sleh.write_bytes(self.f.image())
        self.retain_runtime()
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            self.verify()

    def test_retained_sleh_hook_must_be_data_not_code(self):
        self.native()
        self.sleh.write_bytes(self.f.image([(platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0xF, 0, 0x60)]))
        self.retain_runtime()
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            self.verify()

    def test_retained_sleh_hook_requires_its_complete_pointer_span(self):
        for remaining in range(1, 8):
            with self.subTest(remaining=remaining):
                self.retained_hook(data_size=remaining)
                with self.assertRaisesRegex((ValueError, platform.platform.PlatformError), "data body"):
                    self.verify()

    def test_retained_sleh_hook_must_be_pointer_aligned(self):
        self.retained_hook(data_size=0x1F, value=0x61)
        with self.assertRaisesRegex((ValueError, platform.platform.PlatformError), "aligned"):
            self.verify()

    def test_empty_member_does_not_prove_an_actual_disabled_controller(self):
        self.native()
        f = self.f
        f.controller.write_bytes(b"!<arch>\n" + f.ar_member(platform.SPI_CONTROLLER_MEMBER, f.image(), bsd=True))
        self.retain_runtime()
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            self.verify()

    def test_bound_disabled_controller_can_leave_an_unused_native_kernel_hook(self):
        self.native()
        self.controller([])
        self.assertIn("#define XNU_NATIVE_GICV3 1", self.macros.read_text())
        proof = self.verify()
        self.assertEqual((proof["spi_backend"]["backend"], proof["spi_backend"]["definitions"]), ("none", {}))

    def test_native_common_allocation_is_not_a_disabled_backend(self):
        self.native()
        # N_UNDF + nonzero n_value is a common allocation, not an import.
        self.controller([(platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0x1, 0, 8, 0)])
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            self.verify()

    def test_native_controller_weak_hook_definition_is_not_an_import(self):
        self.native()
        self.controller([(platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0xF, 0x80, 0x60, 3)])
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            self.verify()

    def test_weak_import_resolves_to_the_retained_strong_native_hook(self):
        self.native()
        self.controller([(platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0x1, 0x40, 0, 0)])
        proof = self.verify()
        self.assertEqual(proof["spi_backend"]["backend"], "native-gicv3-fiq")
        self.assertEqual(proof["spi_backend"]["definitions"],
                         {platform.NATIVE_GICV3_SPI_SYMBOLS[0]: str(self.sleh)})

    def test_runtime_receipt_must_name_the_platform_kernel(self):
        self.native()
        f = self.f
        path = Path(f.report["runtime_report"]["path"])
        runtime = json.loads(path.read_text())
        runtime["kernel"] = relink.identity(f._file("foreign-runtime.macho", f.candidate.read_bytes()))
        self.write_runtime(runtime)
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            self.verify()

    def test_final_link_must_consume_its_recorded_controller_archive(self):
        self.native()
        f = self.f
        f.record["platform_link_verification"] = self.verify()
        f.record["link"]["argv"].remove("-Wl,-force_load," + str(f.controller))
        f.record["commands"][1]["argv"] = list(f.record["link"]["argv"])
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            relink.macos_link_command(f.record)

    def test_legacy_weak_standins_resolve_to_strong_armcpu_providers(self):
        # #134's documented older controller used weak stand-ins. Its real
        # ArmCpu provider and final kernel definitions remain strong here.
        self.controller([(name, 0xF, 0x80, 0x20 + index * 4)
                         for index, name in enumerate(platform.ARMCPU_SPI_SYMBOLS)])
        proof = self.verify()
        self.assertEqual(proof["spi_backend"]["backend"], "armcpu")
        self.assertEqual(set(proof["spi_backend"]["definitions"]), set(platform.ARMCPU_SPI_SYMBOLS))


if __name__ == "__main__":
    unittest.main()
