"""macOS collection input boundaries; no Apple payload or kernel execution."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import plistlib
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_route_a_macos_fileset as build
import build_route_a_macos_platform as platform
import build_route_a_fileset as fileset
import build_route_a_macos_runtime as runtime
import relink_route_a_fileset as relink


def source_receipt():
    env = dict(relink.corecrypto.Journal(Path("/build/tmp")).environment,
               UNIXNU_XNU_TARGET="macosx", DARWIN_TRIPLE="arm64-apple-ios27.0")
    argv = ["/tools/clang++", "-arch", "arm64", "-filelist", "/build/inputs/link.filelist",
            "/build/corecrypto.a", "-Wl,-force_load,/build/board/libRouteATb371fcBoardHw.a",
            "-Wl,-map,/build/kernel.map", "-o", "/build/kernel.unsealed.macho",
            "-Wl,-force_load,/build/platform/libArmCpu.a", "-Wl,-force_load,/build/platform/libArmDTPlatform.a"]
    command = dict(argv=argv, cwd="/original/objects", environment=env,
                   exit=0, reaped=True, group_absent_after_wait=True)
    baseline = deepcopy(command)
    baseline["argv"][-3] = "/build/baseline/kernel.macho"
    armcpu_member = "/build/platform/libArmCpu.a(ArmCpu.o)"
    verification = dict(
        components=[dict(component="ArmCpu", map_member=armcpu_member),
                    dict(component="ArmDTPlatform", map_member="/build/platform/libArmDTPlatform.a(ArmDTPlatform.o)")],
        spi_backend=dict(controller="/build/board/libRouteATb371fcBoardHw.a(route_a_gic_spi.cpp.o)",
                         backend="armcpu",
                         definitions={name: armcpu_member for name in platform.ARMCPU_SPI_SYMBOLS}))
    return dict(schema=relink.MACOS_SCHEMA, status="provider_built_linked_loaded", build_verified=True,
                input_recheck={"unchanged": True}, undefined_symbol_count=0,
                macos_prepared_inventory_sha256=runtime.PREPARED_INVENTORY,
                platform_report={"path": "/build/platform/report.json"}, platform_archives_linked=True,
                platform_link_verification=verification,
                kernel={"path": "/build/kernel.macho"},
                runtime_candidate={"path": "/build/runtime/kernel.macho"},
                macos_configuration=dict(kernel_os="XNU_TARGET_OS_OSX", ordinary_arm64=True,
                                         source_crypto_provider=1),
                archive={"path": "/build/corecrypto.a"},
                link=dict(argv=argv, cwd=command["cwd"], environment=env,
                          filelist={"path": "/build/inputs/link.filelist"},
                          unsealed_kernel={"path": "/build/kernel.unsealed.macho"},
                          link_map={"path": "/build/kernel.map"}),
                commands=[baseline, command])


class MacOSFinalLinkSelection(unittest.TestCase):
    def setUp(self):
        verifier = patch.object(platform, "verify_linked_platform", side_effect=lambda *args, **_:
                                deepcopy(source_receipt()["platform_link_verification"]))
        self.reverify = verifier.start()
        self.addCleanup(verifier.stop)
        identity = patch.object(relink, "verify", side_effect=lambda record: dict(record))
        identity.start()
        self.addCleanup(identity.stop)

    def test_spi_contract_is_the_exact_literal_pair(self):
        self.assertEqual(platform.ARMCPU_SPI_SYMBOLS, ("_armcpu_spi_attach", "_armcpu_spi_mask"))
        self.assertEqual(platform.NATIVE_GICV3_SPI_SYMBOLS, ("_gic_v3_fiq_spi_handler",))
        self.assertEqual((platform.SPI_CONTROLLER_MEMBER, platform.NATIVE_GICV3_SPI_OWNER),
                         ("route_a_gic_spi.cpp.o", "sleh.o"))

    def test_final_link_is_selected_among_successful_baseline_links(self):
        record = source_receipt()
        self.assertIs(relink.macos_link_command(record), record["commands"][1])
        redirected = relink.relink_command(record["link"]["argv"], Path("/new"))
        self.assertEqual(redirected[-3:], list(relink.FLAGS))
        self.assertIn("/build/inputs/link.filelist", redirected)
        self.assertIn("/build/corecrypto.a", redirected)
        self.assertNotIn("/build/baseline/kernel.macho", redirected)

    def test_strong_armcpu_spi_definitions_admit_the_final_fileset_link(self):
        record = source_receipt()
        self.assertIs(relink.macos_link_command(record), record["commands"][1])
        self.reverify.assert_called_once_with(
            Path("/build/kernel.macho"), Path("/build/kernel.map"),
            Path("/build/platform/report.json"), Path("/build/runtime/kernel.macho"), runtime.PREPARED_INVENTORY,
            recompiled_sleh=None)

    def test_missing_or_unlinked_platform_evidence_is_rejected(self):
        record = source_receipt()
        record["platform_archives_linked"] = False
        with self.assertRaisesRegex(ValueError, "requires linked ArmCpu and ArmDTPlatform archives"):
            relink.macos_link_command(record)
        record = source_receipt()
        del record["platform_link_verification"]
        with self.assertRaisesRegex(ValueError, "requires platform link verification"):
            relink.macos_link_command(record)
        record = source_receipt()
        del record["link"]["link_map"]
        with self.assertRaisesRegex(ValueError, "absolute final link map"):
            relink.macos_link_command(record)

    def test_spi_definitions_must_belong_to_the_armcpu_archive_member(self):
        for owner in ("/build/platform/libArmCpu.a(board_stub.o)",
                      "/build/platform/libArmCpu.a(ArmDTPlatform.o)",
                      "/build/platform/libOther.a(ArmCpu.o)"):
            record = source_receipt()
            for name in platform.ARMCPU_SPI_SYMBOLS:
                record["platform_link_verification"]["spi_backend"]["definitions"][name] = owner
            with self.subTest(owner=owner), \
                    self.assertRaisesRegex(ValueError, "SPI symbols are not the verified ArmCpu archive member"):
                relink.macos_link_command(record)

    def test_armcpu_component_cannot_name_another_archive_member(self):
        record = source_receipt()
        component = next(item for item in record["platform_link_verification"]["components"]
                         if item["component"] == "ArmCpu")
        component["map_member"] = "/build/platform/libArmCpu.a(board_stub.o)"
        with self.assertRaisesRegex(ValueError, "ArmCpu platform link names the wrong archive member"):
            relink.macos_link_command(record)

    def test_verified_platform_archives_must_be_force_loaded(self):
        record = source_receipt()
        argv = record["link"]["argv"]
        argv.remove("-Wl,-force_load,/build/platform/libArmCpu.a")
        record["commands"][1]["argv"] = list(argv)
        with self.assertRaisesRegex(ValueError, "ArmCpu platform archive was not force-loaded"):
            relink.macos_link_command(record)

    def test_report_cannot_substitute_the_other_os_or_unprepared_build(self):
        for field, value in (("schema", "route-a-corecrypto-build-v1"),
                             ("macos_prepared_inventory_sha256", "0" * 64),
                             ("undefined_symbol_count", 1), ("build_verified", False)):
            record = source_receipt()
            record[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "own prepared inputs"):
                relink.macos_link_command(record)
        record = source_receipt()
        record["macos_configuration"]["kernel_os"] = "XNU_TARGET_OS_IOS"
        with self.assertRaisesRegex(ValueError, "ordinary macOS provider ABI"):
            relink.macos_link_command(record)

    def test_only_the_completed_recorded_final_link_is_accepted(self):
        for key, value in (("exit", 1), ("reaped", False), ("group_absent_after_wait", False)):
            record = source_receipt()
            record["commands"][1][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "finish cleanly"):
                relink.macos_link_command(record)
        record = source_receipt()
        record["commands"].append(deepcopy(record["commands"][1]))
        with self.assertRaisesRegex(ValueError, "unique recorded final link"):
            relink.macos_link_command(record)

    def test_changed_filelist_output_or_archive_cannot_reuse_the_receipt(self):
        for key in ("filelist", "unsealed_kernel"):
            record = source_receipt()
            record["link"][key]["path"] = "/other/input"
            with self.subTest(key=key), self.assertRaises(ValueError):
                relink.macos_link_command(record)
        record = source_receipt()
        record["archive"]["path"] = "/other/corecrypto.a"
        with self.assertRaisesRegex(ValueError, "recorded objects and provider archive"):
            relink.macos_link_command(record)

    def test_journal_defaults_are_reconstructed_for_older_link_receipts(self):
        record = source_receipt()
        record["link"]["environment"] = {key: value for key, value in record["link"]["environment"].items()
                                           if key not in {"PATH", "LANG", "LC_ALL", "ZERO_AR_DATE", "TZ"}}
        self.assertIs(relink.macos_link_command(record), record["commands"][1])
        record["link"]["environment"]["DARWIN_TRIPLE"] = "arm64e-apple-macos27.0"
        with self.assertRaisesRegex(ValueError, "invocation differs"):
            relink.macos_link_command(record)


class MacOSPlatformArtifactBinding(unittest.TestCase):
    """Exercise admission against synthetic Mach-O, archive and ld64 map bytes."""

    def setUp(self):
        try:
            from tests.test_route_a_platform_link import ar_member, image
        except ModuleNotFoundError:
            from test_route_a_platform_link import ar_member, image
        self.ar_member, self.image = ar_member, image
        temporary = tempfile.TemporaryDirectory(prefix="macos-platform-artifacts-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.base = 0xFFFFFFF007004000
        self.candidate = self.root / "runtime.macho"
        self.candidate.write_bytes(image(filetype=2))
        macros = self.root / "provider.macros"
        macros.write_text("#define XNU_TARGET_OS_OSX 1\n#define __ARM_KERNEL_PROTECT__ 0\n"
                          "#define XNU_NATIVE_GICV3 1\n")
        self.report_path = self.root / "platform-report.json"
        report = dict(schema=platform.SCHEMA, status="archives-built", retained_inputs_unchanged=True,
                      kernel=relink.identity(self.candidate), frozen_inputs=relink.identity(self._file("frozen.json", b"{}")),
                      components=[], callback={"already_in_runtime": True})
        self.objects = {}
        for name in ("ArmCpu", "ArmDTPlatform"):
            marker = "_armcpu_registered" if name == "ArmCpu" else "_armdt_platform_configured"
            symbols = [(f"__GLOBAL__sub_I_{name}.cpp", 0xF, 0, 0x10),
                       (f"__ZN{name}gMetaClassE", 0xF, 0, 0x20), (marker, 0xF, 0, 0x30)]
            if name == "ArmCpu":
                symbols += [(symbol, 0xF, 0, 0x38 + index * 4)
                            for index, symbol in enumerate(platform.ARMCPU_SPI_SYMBOLS)]
            obj = self.root / (name + ".o")
            obj.write_bytes(image(symbols))
            archive = self.root / ("lib" + name + ".a")
            archive.write_bytes(b"!<arch>\n" + ar_member(obj.name, obj.read_bytes(), bsd=True))
            self.objects[name] = obj
            report["components"].append(dict(
                name=name, status="archive_built", object=relink.identity(obj), archive=relink.identity(archive),
                configuration={**platform.check_macros(macros)}))
        self.report = report
        self._write_report()
        self._write_controller(platform.ARMCPU_SPI_SYMBOLS)
        self.native_spi = False
        self.kernel_path = self.root / "kernel.macho"
        self.map_path = self.root / "kernel.map"
        self._write_kernel_and_map()
        record = source_receipt()
        for name in ("ArmCpu", "ArmDTPlatform"):
            archive = str(self.root / ("lib" + name + ".a"))
            argv = record["link"]["argv"]
            argv[argv.index("-Wl,-force_load,/build/platform/lib" + name + ".a")] = \
                "-Wl,-force_load," + archive
        argv = record["link"]["argv"]
        argv[argv.index("-Wl,-force_load,/build/board/libRouteATb371fcBoardHw.a")] = \
            "-Wl,-force_load," + str(self.controller)
        argv[argv.index("-Wl,-map,/build/kernel.map")] = "-Wl,-map," + str(self.map_path)
        argv[argv.index("-o") + 1] = str(self.kernel_path)
        record["commands"][1]["argv"] = list(argv)
        record["link"].update(filelist={"path": "/build/inputs/link.filelist"},
                              unsealed_kernel=relink.identity(self.kernel_path),
                              link_map=relink.identity(self.map_path))
        record.update(kernel=relink.identity(self.kernel_path), runtime_candidate=relink.identity(self.candidate),
                      platform_report=relink.identity(self.report_path))
        record["platform_link_verification"] = platform.verify_linked_platform(
            self.kernel_path, self.map_path, self.report_path, self.candidate)
        self.record = record

    def _file(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def _write_report(self):
        self.report_path.write_text(json.dumps(self.report))

    def _write_controller(self, imports):
        """The board archive's GIC SPI controller; its imports name the backend."""
        obj = self.root / "route_a_gic_spi.cpp.o"
        obj.write_bytes(self.image([(platform.SPI_CONTROLLER_PUBLISH_SYMBOL, 0xF, 0, 0x10),
                                   ("__ZN22RouteAGicSpiController9metaClassE", 0xF, 0, 0x20)] +
                                   [(name, 0x1, 0, 0) for name in imports]))
        self.controller = self.root / "libRouteATb371fcBoardHw.a"
        self.controller.write_bytes(b"!<arch>\n" + self.ar_member(obj.name, obj.read_bytes(), bsd=True))
        self._write_runtime()

    def _write_runtime(self, board=True):
        """The runtime link report: the board archive it force-loaded and its own sleh.o."""
        sleh = self.root / "objects" / "sleh.o"
        sleh.parent.mkdir(exist_ok=True)
        if not sleh.exists():
            sleh.write_bytes(self.image([(platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0xF, 0, 0x60, 3)],
                                        data_section=True))
        runtime_path = self._file("runtime-report.json", json.dumps({
            "schema": "route-a-macos-runtime-link-v1", "status": "linked-and-validated",
            "retained_inputs_unchanged": True, "kernel": relink.identity(self.candidate),
            "prepared_inventory_sha256": runtime.PREPARED_INVENTORY,
            "objects": {"sleh": relink.identity(sleh)},
            "link_inputs": {"extra_kernel_link_inputs": {
                "board_provider_archive": relink.identity(self.controller) if board else None}}}).encode())
        self.report["runtime_report"] = relink.identity(runtime_path)
        self._write_report()

    def _use_native_gicv3_controller(self, hook_owner=None, hook_section=3):
        """Switch the fixture to the #130 controller: it imports sleh.c's FIQ hook,
        and ArmCpu's archive no longer needs to define its SPI pair."""
        self._write_controller(platform.NATIVE_GICV3_SPI_SYMBOLS)
        component = next(item for item in self.report["components"] if item["name"] == "ArmCpu")
        obj = self.objects["ArmCpu"]
        obj.write_bytes(self.image([("__GLOBAL__sub_I_ArmCpu.cpp", 0xF, 0, 0x10),
                                    ("__ZNArmCpugMetaClassE", 0xF, 0, 0x20), ("_armcpu_registered", 0xF, 0, 0x30)]))
        archive = self.root / "libArmCpu.a"
        archive.write_bytes(b"!<arch>\n" + self.ar_member(obj.name, obj.read_bytes(), bsd=True))
        component.update(object=relink.identity(obj), archive=relink.identity(archive))
        self._write_report()
        self.native_spi = True
        self.hook_owner, self.hook_section = hook_owner, hook_section
        self._write_kernel_and_map()
        self.record.update(kernel=relink.identity(self.kernel_path), platform_report=relink.identity(self.report_path))
        self.record["link"].update(unsealed_kernel=relink.identity(self.kernel_path),
                                   link_map=relink.identity(self.map_path))

    def _use_armcpu_spi_segment(self, segment):
        """Move both archive and final-kernel SPI bodies to one explicit segment."""
        component = next(item for item in self.report["components"] if item["name"] == "ArmCpu")
        symbols = [(f"__GLOBAL__sub_I_ArmCpu.cpp", 0xF, 0, 0x10),
                   ("__ZNArmCpugMetaClassE", 0xF, 0, 0x20), ("_armcpu_registered", 0xF, 0, 0x30)]
        symbols += [(name, 0xF, 0, 0x80 + index * 4, 3)
                    for index, name in enumerate(platform.ARMCPU_SPI_SYMBOLS)]
        obj = self.objects["ArmCpu"]
        obj.write_bytes(self.image(symbols, extra_segment=segment))
        archive = self.root / "libArmCpu.a"
        archive.write_bytes(b"!<arch>\n" + self.ar_member(obj.name, obj.read_bytes(), bsd=True))
        component.update(object=relink.identity(obj), archive=relink.identity(archive))
        self._write_report()
        self._write_kernel_and_map(spi_segment=segment)
        self.record.update(kernel=relink.identity(self.kernel_path),
                           platform_report=relink.identity(self.report_path))
        self.record["link"].update(unsealed_kernel=relink.identity(self.kernel_path),
                                   link_map=relink.identity(self.map_path))

    def _write_kernel_and_map(self, weak_spi=False, absolute_spi=False, data_spi=False,
                              spi_segment=None, kernel_path=None, map_path=None):
        kernel_path = kernel_path or self.kernel_path
        map_path = map_path or self.map_path
        symbols = [(platform.linker.CALLBACK_SYMBOL, 0xF, 0, self.base + 0x60, 3)]
        rows = ["# Object files:", f"[  4] {self.controller}(route_a_gic_spi.cpp.o)"]
        if self.native_spi:
            sleh = self.root / "objects" / "sleh.o"
            rows.append(f"[  5] {sleh}")
            owner = {None: 5, "ArmCpu": 1, "board": 4}[self.hook_owner]
            hook = platform.NATIVE_GICV3_SPI_SYMBOLS[0]
            rows.append(f"0x{self.base + 0x78:X} 0x8 [{owner:3}] {hook}")
            symbols.append((hook, 0xF, 0, self.base + 0x78, self.hook_section))
        for index, name in enumerate(("ArmCpu", "ArmDTPlatform"), 1):
            archive = self.root / ("lib" + name + ".a")
            rows.append(f"[{index:3}] {archive}({name}.o)")
            marker = "_armcpu_registered" if name == "ArmCpu" else "_armdt_platform_configured"
            members = [(self.base + 0x10 * index, f"__GLOBAL__sub_I_{name}.cpp", 1),
                       (self.base + 0x50 + index * 8, f"__ZN{name}gMetaClassE", 1),
                       (self.base + 0x60 + index * 4, marker, 1)]
            if name == "ArmCpu" and not self.native_spi:
                spi_section = 0 if absolute_spi else 3 if data_spi else 4 if spi_segment else 1
                spi_base = self.base + (0x80 if spi_segment else 0x70 if data_spi else 0x30)
                members += [(spi_base + spi_index * 4, symbol, spi_section)
                            for spi_index, symbol in enumerate(platform.ARMCPU_SPI_SYMBOLS)]
            for address, symbol, section in members:
                size = 4 if symbol in platform.ARMCPU_SPI_SYMBOLS else 8
                rows.append(f"0x{address:X} 0x{size:X} [{index:3}] {symbol}")
                weak = 0x80 if weak_spi and symbol in platform.ARMCPU_SPI_SYMBOLS else 0
                symbols.append((symbol, 0xF, weak, address, section))
        rows.append("# Symbols:")
        kernel_path.write_bytes(self.image(
            symbols, filetype=2, constructors=(self.base + 0x10, self.base + 0x20),
            data_section=True, extra_segment=spi_segment,
            data_initprot=3 if self.native_spi else None))
        map_path.write_text("\n".join(rows) + "\n")

    def _mutate_kernel_symbol(self, name, **changes):
        raw = bytearray(self.kernel_path.read_bytes())
        parsed = platform.linker.macho(bytes(raw), 2)
        index = next(index for index, symbol in enumerate(parsed["symbols"]["records"])
                     if symbol["name"] == name)
        symbol = parsed["symbols"]["records"][index]
        at = 0x1100 + index * 16
        strx = struct.unpack_from("<I", raw, at)[0]
        values = {key: symbol[key] for key in ("n_type", "n_sect", "n_desc", "value")}
        values.update(changes)
        struct.pack_into("<IBBHQ", raw, at, strx, values["n_type"], values["n_sect"],
                         values["n_desc"], values["value"])
        self.kernel_path.write_bytes(raw)
        self.record.update(kernel=relink.identity(self.kernel_path))
        self.record["link"]["unsealed_kernel"] = relink.identity(self.kernel_path)

    def _native_record(self):
        source_path = self.root / "source-report.json"
        source_path.write_text(json.dumps(self.record))
        self.native_kernel_path = self.root / "native-kernel.macho"
        self.native_map_path = self.root / "native.map"
        self.native_kernel_path.write_bytes(self.kernel_path.read_bytes())
        self.native_map_path.write_bytes(self.map_path.read_bytes())
        verification = platform.verify_linked_platform(
            self.native_kernel_path, self.native_map_path, self.report_path, self.candidate)
        record = dict(schema="route-a-fileset-native-link-v1", status="relinked_with_fileset_metadata",
                      kernel_profile="macos27", input_recheck={"unchanged": True},
                      source_report=relink.identity(source_path), source_kernel=self.record["kernel"],
                      kernel=relink.identity(self.native_kernel_path), link_map=relink.identity(self.native_map_path),
                      platform_link_verification=verification, metadata={"synthetic": True},
                      retained_startup={"required": True})
        path = self.root / "native-report.json"
        path.write_text(json.dumps(record))
        return path, record

    def _admit_native(self, path, record):
        with patch.object(build, "metadata", return_value=record["metadata"]), \
                patch.object(build.crypto, "retained_startup_native_contract",
                             return_value=record["retained_startup"]):
            return build.admit_native(path)

    def test_display_inventory_rejects_armcpu_and_unrelated_runtime_even_with_valid_map(self):
        self.record["macos_prepared_inventory_sha256"] = runtime.DISPLAY_INVENTORY
        with self.assertRaisesRegex(platform.platform.PlatformError, "native GIC FIQ"):
            relink.macos_link_command(self.record)
        self._use_native_gicv3_controller()
        self.record["platform_link_verification"] = platform.verify_linked_platform(
            self.kernel_path, self.map_path, self.report_path, self.candidate)
        self.record["runtime_link_report"] = self.report["runtime_report"]
        with self.assertRaisesRegex(platform.platform.PlatformError, "fileset and runtime preparation differ"):
            relink.macos_link_command(self.record)

    def test_platform_runtime_cannot_be_relabelled_by_omitting_the_outer_report(self):
        self._use_native_gicv3_controller()
        self.record["platform_link_verification"] = platform.verify_linked_platform(
            self.kernel_path, self.map_path, self.report_path, self.candidate)
        self.record.pop("runtime_link_report", None)
        path = Path(self.report["runtime_report"]["path"])
        baseline = json.loads(path.read_text())
        baseline["prepared_inventory_sha256"] = runtime.DISPLAY_INVENTORY
        path.write_text(json.dumps(baseline))
        self.report["runtime_report"] = relink.identity(path)
        self._write_report()
        self.record["platform_report"] = relink.identity(self.report_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "fileset and runtime preparation differ"):
            relink.macos_link_command(self.record)

    def test_actual_strong_armcpu_artifacts_are_admitted(self):
        self.assertIs(relink.macos_link_command(self.record), self.record["commands"][1])

    def test_native_admission_rechecks_the_final_kernel_and_map(self):
        path, record = self._native_record()
        admitted, raw = self._admit_native(path, record)
        self.assertEqual(admitted["kernel"], record["kernel"])
        self.assertEqual(raw, self.native_kernel_path.read_bytes())

    def test_native_admission_rejects_weak_final_kernel_spi_definitions(self):
        path, record = self._native_record()
        map_bytes = self.native_map_path.read_bytes()
        self._write_kernel_and_map(weak_spi=True, kernel_path=self.native_kernel_path,
                                   map_path=self.native_map_path)
        self.native_map_path.write_bytes(map_bytes)
        record["kernel"] = relink.identity(self.native_kernel_path)
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(platform.platform.PlatformError, "strong section-backed SPI definition"):
            self._admit_native(path, record)

    def test_native_admission_rejects_deleted_final_kernel_spi_definition(self):
        path, record = self._native_record()
        raw = self.native_kernel_path.read_bytes().replace(b"_armcpu_spi_mask\0", b"_armcpu_spi_ma_k\0")
        self.native_kernel_path.write_bytes(raw)
        record["kernel"] = relink.identity(self.native_kernel_path)
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(platform.platform.PlatformError, "strong section-backed SPI definition"):
            self._admit_native(path, record)

    def test_native_admission_rejects_tampered_final_map(self):
        path, record = self._native_record()
        self.native_map_path.write_text(self.native_map_path.read_text() +
                                        "[ 3] /board/board_stub.o\n"
                                        f"0x{self.base + 0x30:X} 0x4 [ 3] _armcpu_spi_attach\n")
        record["link_map"] = relink.identity(self.native_map_path)
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(platform.platform.PlatformError, "not ArmCpu's definition"):
            self._admit_native(path, record)

    def test_weak_kernel_spi_definitions_cannot_reuse_a_forged_strong_receipt(self):
        map_bytes = self.map_path.read_bytes()
        self._write_kernel_and_map(weak_spi=True)
        self.map_path.write_bytes(map_bytes)
        self.record.update(kernel=relink.identity(self.kernel_path))
        self.record["link"]["unsealed_kernel"] = relink.identity(self.kernel_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "strong section-backed SPI definition"):
            relink.macos_link_command(self.record)

    def test_mask_only_weak_definition_is_rejected(self):
        self._mutate_kernel_symbol("_armcpu_spi_mask", n_desc=0x80)
        with self.assertRaisesRegex(platform.platform.PlatformError, "strong section-backed SPI definition"):
            relink.macos_link_command(self.record)

    def test_mask_only_nonexecutable_section_is_rejected(self):
        self._mutate_kernel_symbol("_armcpu_spi_mask", n_sect=3, value=self.base + 0x74)
        with self.assertRaisesRegex(platform.platform.PlatformError, "executable section"):
            relink.macos_link_command(self.record)

    def test_mask_only_wrong_address_is_rejected(self):
        self._mutate_kernel_symbol("_armcpu_spi_mask", value=self.base + 0x38)
        with self.assertRaisesRegex(platform.platform.PlatformError, "mapped kernel address"):
            relink.macos_link_command(self.record)

    def test_mask_only_zero_size_map_entry_is_rejected(self):
        self.map_path.write_text(self.map_path.read_text().replace(
            f"0x{self.base + 0x34:X} 0x4 [  1] _armcpu_spi_mask",
            f"0x{self.base + 0x34:X} 0x0 [  1] _armcpu_spi_mask"))
        self.record["link"]["link_map"] = relink.identity(self.map_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "function body"):
            relink.macos_link_command(self.record)

    def test_n_abs_with_forged_section_is_rejected_by_the_explicit_type_check(self):
        parsed = platform.linker.macho(self.kernel_path.read_bytes(), 2)
        definition = next(symbol for symbol in parsed["symbols"]["defined_external"]
                          if symbol["name"] == "_armcpu_spi_mask")
        definition["n_type"] = 0x01
        with self.assertRaisesRegex(platform.platform.PlatformError, "strong section-backed SPI definition"):
            platform.strong_spi_definition(parsed, "_armcpu_spi_mask")

    def test_n_abs_mask_in_the_actual_kernel_is_rejected(self):
        self._mutate_kernel_symbol("_armcpu_spi_mask", n_type=0x01, n_sect=1)
        with self.assertRaisesRegex(platform.platform.PlatformError, "strong section-backed SPI definition"):
            relink.macos_link_command(self.record)

    def test_absolute_spi_symbols_are_rejected(self):
        map_bytes = self.map_path.read_bytes()
        self._write_kernel_and_map(absolute_spi=True)
        self.map_path.write_bytes(map_bytes)
        self.record.update(kernel=relink.identity(self.kernel_path))
        self.record["link"]["unsealed_kernel"] = relink.identity(self.kernel_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "section-backed SPI definition"):
            relink.macos_link_command(self.record)

    def test_nonexecutable_spi_sections_are_rejected(self):
        map_bytes = self.map_path.read_bytes()
        self._write_kernel_and_map(data_spi=True)
        self.map_path.write_bytes(map_bytes)
        self.record.update(kernel=relink.identity(self.kernel_path))
        self.record["link"]["unsealed_kernel"] = relink.identity(self.kernel_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "executable section"):
            relink.macos_link_command(self.record)

    def test_armcpu_spi_in_executable_segment_is_admitted(self):
        self._use_armcpu_spi_segment((b"__TEXT", 5, 0x80000400))
        self.record["platform_link_verification"] = platform.verify_linked_platform(
            self.kernel_path, self.map_path, self.report_path, self.candidate)
        self.assertIs(relink.macos_link_command(self.record), self.record["commands"][1])

    def test_armcpu_spi_in_nx_segment_is_rejected_despite_executable_section_flags(self):
        self._use_armcpu_spi_segment((b"__DATA_CONST", 1, 0x80000400))
        with self.assertRaisesRegex(platform.platform.PlatformError, "executable segment"):
            relink.macos_link_command(self.record)

    def test_native_data_hook_does_not_require_an_executable_segment(self):
        # Relocatable object protection is not the final kernel mapping.
        hook = platform.NATIVE_GICV3_SPI_SYMBOLS[0]
        parsed = platform.linker.macho(self.image(
            [(hook, 0xF, 0, 0x80, 3)], extra_segment=(b"__DATA_CONST", 1, 0)), 1)
        definition = platform.strong_spi_definition(
            parsed, hook, executable=False, owner=platform.NATIVE_GICV3_SPI_OWNER)
        self.assertEqual(parsed["sections"][definition["n_sect"] - 1]["segment_initprot"], 1)

    def test_final_native_hook_requires_writable_nx_compatible_storage(self):
        hook = platform.NATIVE_GICV3_SPI_SYMBOLS[0]
        for protection, flags in ((3, 0), (1, 0), (3, platform.linker.SG_READ_ONLY)):
            with self.subTest(protection=protection, flags=flags):
                parsed = platform.linker.macho(self.image(
                    [(hook, 0xF, 0, self.base + 0x80, 3)], filetype=2,
                    extra_segment=(b"__DATA", protection, 0)), 2)
                parsed["segments"][1]["flags"] = flags
                row = {"address": self.base + 0x80, "size": 8}
                if protection == 3 and flags == 0:
                    definition = platform.strong_spi_definition(
                        parsed, hook, row, executable=False, owner=platform.NATIVE_GICV3_SPI_OWNER)
                    self.assertEqual(definition["value"], row["address"])
                else:
                    with self.assertRaisesRegex(platform.platform.PlatformError, "writable mapped storage"):
                        platform.strong_spi_definition(
                            parsed, hook, row, executable=False, owner=platform.NATIVE_GICV3_SPI_OWNER)

    def test_final_native_hook_allows_mapped_zero_fill_data(self):
        hook = platform.NATIVE_GICV3_SPI_SYMBOLS[0]
        parsed = platform.linker.macho(self.image(
            [(hook, 0xF, 0, self.base + 0x80, 3)], filetype=2,
            extra_segment=(b"__DATA", 3, 0)), 2)
        section = parsed["sections"][2]
        section.update(flags=1, offset=0)
        parsed["segments"][section["segment_index"]]["filesize"] = 0
        definition = platform.strong_spi_definition(
            parsed, hook, {"address": self.base + 0x80, "size": 8},
            executable=False, owner=platform.NATIVE_GICV3_SPI_OWNER)
        self.assertEqual(definition["value"], self.base + 0x80)

    def test_final_spi_metadata_requires_its_parent_mapping(self):
        original = platform.linker.macho(self.kernel_path.read_bytes(), 2)
        cases = (("vmsize", 0x20, "parent memory mapping"),
                 ("filesize", 0x20, "parent file mapping"),
                 ("offset", 0x1004, "parent file mapping"),
                 ("flags", platform.linker.SG_HIGHVM, "high-VM segment"),
                 ("maxprot", 1, "initial protection exceeds"))
        for field, value, error in cases:
            with self.subTest(field=field):
                parsed = deepcopy(original)
                section = parsed["sections"][0]
                target = section if field == "offset" else parsed["segments"][section["segment_index"]]
                target[field] = value
                with self.assertRaisesRegex(platform.platform.PlatformError, error):
                    platform.strong_spi_definition(
                        parsed, "_armcpu_spi_mask", {"address": self.base + 0x34, "size": 4})

    def test_native_admission_rejects_final_spi_in_nx_segment(self):
        path, record = self._native_record()
        self._write_kernel_and_map(spi_segment=(b"__DATA_CONST", 1, 0x80000400),
                                   kernel_path=self.native_kernel_path, map_path=self.native_map_path)
        record["kernel"] = relink.identity(self.native_kernel_path)
        record["link_map"] = relink.identity(self.native_map_path)
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(platform.platform.PlatformError, "executable segment"):
            self._admit_native(path, record)

    def test_zero_size_spi_map_entries_are_rejected(self):
        self.map_path.write_text(self.map_path.read_text().replace(
            f"0x{self.base + 0x30:X} 0x4 [  1] _armcpu_spi_attach",
            f"0x{self.base + 0x30:X} 0x0 [  1] _armcpu_spi_attach"))
        self.record["link"]["link_map"] = relink.identity(self.map_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "function body"):
            relink.macos_link_command(self.record)

    def test_weak_armcpu_archive_cannot_reuse_a_forged_strong_receipt(self):
        component = next(item for item in self.report["components"] if item["name"] == "ArmCpu")
        symbols = [(f"__GLOBAL__sub_I_ArmCpu.cpp", 0xF, 0, 0x10),
                   ("__ZNArmCpugMetaClassE", 0xF, 0, 0x20), ("_armcpu_registered", 0xF, 0, 0x30)]
        symbols += [(symbol, 0xF, 0x80, 0x38 + index * 4)
                    for index, symbol in enumerate(platform.ARMCPU_SPI_SYMBOLS)]
        obj = self.objects["ArmCpu"]
        obj.write_bytes(self.image(symbols))
        archive = self.root / "libArmCpu.a"
        archive.write_bytes(b"!<arch>\n" + self.ar_member(obj.name, obj.read_bytes(), bsd=True))
        component.update(object=relink.identity(obj), archive=relink.identity(archive))
        self._write_report()
        self.record["platform_report"] = relink.identity(self.report_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "strong section-backed SPI definition"):
            relink.macos_link_command(self.record)

    def test_board_stub_in_actual_map_cannot_reuse_a_forged_armcpu_receipt(self):
        self.map_path.write_text(self.map_path.read_text() +
                                 "[ 3] /board/board_stub.o\n"
                                 f"0x{self.base + 0x30:X} 0x4 [ 3] _armcpu_spi_attach\n"
                                 f"0x{self.base + 0x34:X} 0x4 [ 3] _armcpu_spi_mask\n")
        self.record["link"]["link_map"] = relink.identity(self.map_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "not ArmCpu's definition"):
            relink.macos_link_command(self.record)

    def test_map_address_must_match_the_actual_kernel_definition(self):
        self.map_path.write_text(self.map_path.read_text().replace(
            f"0x{self.base + 0x30:X} 0x4 [  1] _armcpu_spi_attach",
            f"0x{self.base + 0x38:X} 0x4 [  1] _armcpu_spi_attach"))
        self.record["link"]["link_map"] = relink.identity(self.map_path)
        with self.assertRaisesRegex(platform.platform.PlatformError, "mapped kernel address"):
            relink.macos_link_command(self.record)

    def test_changed_link_map_bytes_cannot_reuse_the_recorded_identity(self):
        self.map_path.write_text(self.map_path.read_text() + "# changed\n")
        with self.assertRaisesRegex(ValueError, "input changed"):
            relink.macos_link_command(self.record)

    def test_changed_archive_bytes_cannot_reuse_the_platform_receipt(self):
        archive = self.root / "libArmCpu.a"
        archive.write_bytes(archive.read_bytes() + b"changed")
        with self.assertRaisesRegex(platform.platform.PlatformError, "retained input changed"):
            relink.macos_link_command(self.record)

    def test_native_gicv3_controller_needs_only_the_sleh_hook(self):
        self._use_native_gicv3_controller()
        actual = platform.verify_linked_platform(self.kernel_path, self.map_path, self.report_path, self.candidate)
        self.assertEqual(actual["spi_backend"], {
            "controller": f"{self.controller}(route_a_gic_spi.cpp.o)", "backend": "native-gicv3-fiq",
            "definitions": {"_gic_v3_fiq_spi_handler": str(self.root / "objects" / "sleh.o")}})
        self.record["platform_link_verification"] = actual
        self.assertIs(relink.macos_link_command(self.record), self.record["commands"][1])
        forged = deepcopy(actual)
        forged["spi_backend"]["definitions"] = {name: "x" for name in platform.ARMCPU_SPI_SYMBOLS}
        self.record["platform_link_verification"] = forged
        with self.assertRaisesRegex(ValueError, "every SPI definition its controller's backend names"):
            relink.macos_link_command(self.record)

    def test_native_gicv3_hook_must_be_slehs_own_data_definition(self):
        for owner, section, message in (("ArmCpu", 3, "runtime link's own sleh.o definition"),
                                        ("board", 3, "runtime link's own sleh.o definition"),
                                        (None, 1, "not in a data section")):
            with self.subTest(owner=owner, section=section):
                self._use_native_gicv3_controller(hook_owner=owner, hook_section=section)
                with self.assertRaisesRegex(platform.platform.PlatformError, message):
                    platform.verify_linked_platform(self.kernel_path, self.map_path, self.report_path,
                                                    self.candidate)

    def test_controller_naming_both_backends_is_rejected(self):
        self._write_controller(platform.ARMCPU_SPI_SYMBOLS + platform.NATIVE_GICV3_SPI_SYMBOLS)
        with self.assertRaisesRegex(platform.platform.PlatformError, "more than one interrupt backend"):
            platform.verify_linked_platform(self.kernel_path, self.map_path, self.report_path, self.candidate)

    def test_nonexistent_platform_report_cannot_satisfy_the_contract(self):
        self.record["platform_report"] = {"path": str(self.root / "missing.json"),
                                           "size": 1, "sha256": "0" * 64}
        with self.assertRaises(OSError):
            relink.macos_link_command(self.record)


class MacOSTargetBinding(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="macos-fileset-input-")
        self.addCleanup(temporary.cleanup)
        self.out = Path(temporary.name)
        self.kernel = self.out / "authored-provider-input"
        self.kernel.write_bytes(b"authored bytes for input identity tests only")
        self.manifest = self.out / "BuildManifest.plist"
        self.manifest_data = dict(ProductVersion="27.3", ProductBuildVersion="26C5035r",
                                  SupportedProductTypes=["Mac17,11"],
                                  BuildIdentities=[{"Info": {"DeviceClass": "k114cap"}}])
        self.save_manifest()

    def save_manifest(self):
        self.manifest.write_bytes(plistlib.dumps(self.manifest_data))

    def test_manifest_alone_cannot_admit_a_foreign_collection(self):
        with self.assertRaisesRegex(ValueError, "fixed 26C5035r mac17j or vma2"):
            build.target_input(self.kernel, self.manifest)

    def test_target_manifest_and_source_digest_are_independent_requirements(self):
        digest = relink.identity(self.kernel)["sha256"]
        for name in ("mac17j", "vma2"):
            with self.subTest(collection=name), \
                    patch.dict(build.KERNELCACHES, {name: digest}):
                target, source = build.target_input(self.kernel, self.manifest)
                self.assertTrue(target["manifest_verified"])
                self.assertFalse(target["binary_membership_verified"])
                self.assertEqual((source["sha256"], source["collection"]), (digest, name))
        with patch.object(build, "KERNELCACHES", {"mac17j": digest}):
            self.manifest_data["ProductBuildVersion"] = "24A446"
            self.save_manifest()
            with self.assertRaisesRegex(ValueError, "selected target"):
                build.target_input(self.kernel, self.manifest)


class MacOSEarlySecurity(unittest.TestCase):
    def test_default_image4_selection_does_not_inject_amfi_initialization(self):
        self.assertIsNone(build.early_security(build.DEFAULT_ROOTS, False, "mac17j"))
        with self.assertRaisesRegex(ValueError, "explicit root"):
            build.early_security(build.DEFAULT_ROOTS, True, "mac17j")
        roots = [*build.DEFAULT_ROOTS, fileset.AMFI_PROVIDER]
        self.assertEqual(build.early_security(roots, True, "mac17j"),
                         {fileset.AMFI_PROVIDER: fileset.MACOS_AMFI_INITIALIZER})
        self.assertEqual(build.early_security(roots, True, "vma2"),
                         {fileset.AMFI_PROVIDER: fileset.VMA2_AMFI_INITIALIZER})

    def test_original_wrapper_and_complete_source_pins_remain_profile_specific(self):
        old = fileset.early_security_identity({fileset.AMFI_PROVIDER: fileset.AMFI_INITIALIZER})
        new = fileset.early_security_identity({fileset.AMFI_PROVIDER: fileset.MACOS_AMFI_INITIALIZER})
        lane = fileset.early_security_identity({fileset.AMFI_PROVIDER: fileset.VMA2_AMFI_INITIALIZER})
        self.assertEqual(old, (fileset.AMFI_SOURCE_SHA256, fileset.AMFI_FUNCTIONS))
        self.assertEqual(new, (fileset.MACOS_AMFI_SOURCE_SHA256, fileset.MACOS_AMFI_FUNCTIONS))
        self.assertEqual(lane, (fileset.VMA2_AMFI_SOURCE_SHA256, fileset.VMA2_AMFI_FUNCTIONS))
        self.assertEqual(len({old[0], new[0], lane[0]}), 3)
        self.assertEqual(len({old[1][0][0], new[1][0][0], lane[1][0][0]}), 3)
        # vma2's copy is mac17j's moved by one __TEXT_EXEC shift: same sizes,
        # and the wrapper, which encodes no address, keeps its digest.
        shifts = {b[0] - a[0] for a, b in zip(new[1], lane[1])}
        self.assertEqual(len(shifts), 1)
        self.assertEqual([f[1] for f in new[1]], [f[1] for f in lane[1]])
        self.assertEqual(new[1][0][2], lane[1][0][2])
        paths = [fileset.MACOS_AMFI_PROFILES[digest]["registration_path"] for digest in (new[0], lane[0])]
        self.assertEqual({paths[1][key] - paths[0][key] for key in paths[0]}, shifts)
        for functions in (old[1], new[1], lane[1]):
            # A void implementation is not interchangeable with its int kmod
            # wrapper, even when the source image itself is known.
            for address, _, _ in functions[1:]:
                with self.subTest(address=address), self.assertRaisesRegex(ValueError, "ABI identity"):
                    fileset.early_security_identity({fileset.AMFI_PROVIDER: address})

    def test_named_macos_wrapper_still_requires_the_exact_complete_collection(self):
        request = {fileset.AMFI_PROVIDER: fileset.MACOS_AMFI_INITIALIZER}
        with self.assertRaisesRegex(ValueError, "source identity"):
            fileset.review_early_security(b"authored foreign collection", None, set(request), request)


class MacOSNamedPairing(unittest.TestCase):
    def setUp(self):
        self.names = SimpleNamespace(symbol_bearing=Mock(return_value=True),
                                     match_by_names=Mock(return_value={"method": "symbol-names"}))
        self.stripped_matcher = SimpleNamespace(match_images=Mock(side_effect=AssertionError("stripped matcher used")))
        self.modules = {"fileset_names": self.names, "fileset_match": self.stripped_matcher}

    def test_named_target_uses_original_kernel_view_and_the_name_mapping_api(self):
        value = build.named_mapping(b"named original", b"ordinary native", self.modules)
        self.assertEqual(value["method"], "symbol-names")
        self.names.symbol_bearing.assert_called_once_with(b"named original", entry_name="com.apple.kernel", minimum=4000)
        self.names.match_by_names.assert_called_once_with(b"named original", b"ordinary native", entry_name="com.apple.kernel")
        self.stripped_matcher.match_images.assert_not_called()

    def test_missing_symbols_do_not_fall_back_to_an_unrelated_fixture(self):
        self.names.symbol_bearing.return_value = False
        with self.assertRaisesRegex(ValueError, "required original symbols"):
            build.named_mapping(b"stripped original", b"ordinary native", self.modules)
        self.names.match_by_names.assert_not_called()
        self.stripped_matcher.match_images.assert_not_called()

    def test_other_pairing_methods_cannot_be_reported_as_named_target_mapping(self):
        self.names.match_by_names.return_value = {"method": "code-matching"}
        with self.assertRaisesRegex(ValueError, "named target's symbols"):
            build.named_mapping(b"named original", b"ordinary native", self.modules)


class MacOSSavedPairing(unittest.TestCase):
    def setUp(self):
        self.raw, self.native = b"authored original", b"authored ordinary kernel"
        self.modules = {
            "fileset_names": SimpleNamespace(names_signature=lambda: "current-names-signature"),
            "fileset_match": SimpleNamespace(MATCHER_VERSION=7),
        }
        self.mapping = dict(method="symbol-names", matcher_version=7,
                            matcher_signature="current-names-signature",
                            inputs=dict(kernelcache_sha256=hashlib.sha256(self.raw).hexdigest(),
                                        native_sha256=hashlib.sha256(self.native).hexdigest(),
                                        entry="com.apple.kernel"),
                            functions={}, data={})

    def test_reuse_preserves_the_original_pairing(self):
        original = deepcopy(self.mapping)
        self.assertIs(build.check_named_mapping(self.mapping, self.raw, self.native, self.modules), self.mapping)
        self.assertEqual(self.mapping, original)

    def test_matching_names_do_not_admit_different_input_bytes_or_entry(self):
        for raw, native in ((b"another original", self.native), (self.raw, b"another native")):
            with self.subTest(raw=raw, native=native), self.assertRaisesRegex(ValueError, "another collection"):
                build.check_named_mapping(self.mapping, raw, native, self.modules)
        self.mapping["inputs"]["entry"] = "com.apple.other"
        with self.assertRaisesRegex(ValueError, "another collection"):
            build.check_named_mapping(self.mapping, self.raw, self.native, self.modules)

    def test_foreign_method_or_changed_matcher_is_rejected(self):
        for field, value, message in (("method", "code-matching", "not a symbol-names"),
                                      ("matcher_version", 6, "fixed named matcher"),
                                      ("matcher_signature", "old", "fixed named matcher")):
            mapping = dict(self.mapping, **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, message):
                build.check_named_mapping(mapping, self.raw, self.native, self.modules)


if __name__ == "__main__":
    unittest.main()
