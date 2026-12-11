"""Independent PR #134 review cases; synthetic inputs, no target execution.

The backend rejection cases intentionally fail on 60d2afb. They describe
artifact binding that should remain fail-closed when backend selection changes.
"""
import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_route_a_macos_fileset as cases
import test_route_a_fileset_native as chains

platform, relink = cases.platform, cases.relink


class BackendBindingReview(unittest.TestCase):
    def setUp(self):
        self.fixture = cases.MacOSPlatformArtifactBinding()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_changed_controller_bytes_cannot_reuse_the_recorded_source_identity(self):
        f = self.fixture
        f._use_native_gicv3_controller()
        f.record["platform_link_verification"] = platform.verify_linked_platform(
            f.kernel_path, f.map_path, f.report_path, f.candidate)
        f.record["inputs"] = [relink.identity(f.controller)]
        member = platform.linker.archive_members(f.controller.read_bytes())[0]
        altered = bytearray(member["data"])
        altered[0x1010] ^= 1
        f.controller.write_bytes(b"!<arch>\n" + f.ar_member(member["name"], altered, bsd=True))
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            relink.macos_link_command(f.record)

    def test_native_map_owner_must_be_the_retained_sleh_object(self):
        f = self.fixture
        f._use_native_gicv3_controller()
        retained = f._file("retained-sleh.o", f.image([
            (platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0xF, 0, 0x60, 3)], data_section=True))
        runtime = f._file("runtime-report.json", json.dumps({
            "schema": "route-a-macos-runtime-link-v1", "status": "linked-and-validated",
            "retained_inputs_unchanged": True, "kernel": relink.identity(f.candidate),
            "objects": {"sleh": relink.identity(retained)}}).encode())
        f.report["runtime_report"] = relink.identity(runtime)
        f._write_report()
        foreign = f.root / "not-retained" / "sleh.o"
        self.assertFalse(foreign.exists())
        f.map_path.write_text(f.map_path.read_text().replace(str(f.root / "objects" / "sleh.o"), str(foreign)))
        with self.assertRaises((ValueError, platform.platform.PlatformError, OSError)):
            platform.verify_linked_platform(f.kernel_path, f.map_path, f.report_path, f.candidate)

    def test_native_kernel_cannot_silently_downgrade_a_missing_controller_to_none(self):
        f = self.fixture
        f._use_native_gicv3_controller()
        f.map_path.write_text("\n".join(row for row in f.map_path.read_text().splitlines()
                                         if "(route_a_gic_spi.cpp.o)" not in row) + "\n")
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            platform.verify_linked_platform(f.kernel_path, f.map_path, f.report_path, f.candidate)

    def test_native_controller_must_import_the_hook_not_just_name_a_local_symbol(self):
        f = self.fixture
        f._use_native_gicv3_controller()
        raw = f.image([(platform.SPI_CONTROLLER_PUBLISH_SYMBOL, 0xF, 0, 0x10),
                       (platform.NATIVE_GICV3_SPI_SYMBOLS[0], 0xE, 0, 0x60, 3)], data_section=True)
        f.controller.write_bytes(b"!<arch>\n" + f.ar_member(platform.SPI_CONTROLLER_MEMBER, raw, bsd=True))
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            platform.verify_linked_platform(f.kernel_path, f.map_path, f.report_path, f.candidate)

    def test_native_hook_must_have_pointer_alignment(self):
        f = self.fixture
        f._use_native_gicv3_controller()
        hook = platform.NATIVE_GICV3_SPI_SYMBOLS[0]
        f._mutate_kernel_symbol(hook, value=f.base + 0x71)
        f.map_path.write_text(f.map_path.read_text().replace(
            f"0x{f.base + 0x78:X} 0x8 [  5] {hook}", f"0x{f.base + 0x71:X} 0x8 [  5] {hook}"))
        with self.assertRaises((ValueError, platform.platform.PlatformError)):
            platform.verify_linked_platform(f.kernel_path, f.map_path, f.report_path, f.candidate)


def constructor_kernel(fixture, *, first=0x500 | (2 << 51), second=0x600):
    """A real format-6 Mach-O with constructor sections, symbols and link map."""
    base = chains.BASE
    raw = chains.fixture(first)
    struct.pack_into("<Q", raw, 0x1108, second)
    text = struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", base + 0x400, 0x400,
                       0x400, 2, 0, 0, 0x80000400, 0, 0, 0)
    init = struct.pack("<16s16sQQ8I", b"__mod_init_func", b"__DATA", base + 0x1100, 16,
                       0x1100, 3, 0, 0, 9, 0, 0, 0)
    data = struct.pack("<16s16sQQ8I", b"__data", b"__DATA", base + 0x1120, 0x80,
                       0x1120, 3, 0, 0, 0, 0, 0, 0)
    commands = []
    for name, offset, protection, sections in ((b"__TEXT", 0, 5, text),
                                               (b"__DATA", 0x1000, 3, init + data),
                                               (b"__LINKEDIT", 0x2000, 1, b"")):
        commands.append(struct.pack("<II16s4Q4I", 0x19, 72 + len(sections), name,
                                    base + offset, 0x1000, offset, 0x1000, protection, protection,
                                    len(sections) // 80, 0) + sections)
    symbols = [(platform.linker.CALLBACK_SYMBOL, 0xF, 0, base + 0x1120, 3)]
    rows = [f"[  4] {fixture.controller}({platform.SPI_CONTROLLER_MEMBER})"]
    for index, name, constructor in ((1, "ArmCpu", 0x500), (2, "ArmDTPlatform", 0x600)):
        rows.append(f"[{index:3}] {fixture.root / ('lib' + name + '.a')}({name}.o)")
        marker = "_armcpu_registered" if name == "ArmCpu" else "_armdt_platform_configured"
        entries = [(base + constructor, 8, f"__GLOBAL__sub_I_{name}.cpp", 1),
                   (base + 0x1140 + index * 8, 8, f"__ZN{name}gMetaClassE", 3),
                   (base + 0x1160 + index * 8, 8, marker, 3)]
        if name == "ArmCpu":
            entries += [(base + 0x700 + n * 4, 4, symbol, 1)
                        for n, symbol in enumerate(platform.ARMCPU_SPI_SYMBOLS)]
        for address, size, symbol, section in entries:
            rows.append(f"0x{address:X} 0x{size:X} [{index:3}] {symbol}")
            symbols.append((symbol, 0xF, 0, address, section))
    strings, nlists = bytearray(b"\0"), bytearray()
    for name, n_type, desc, value, section in symbols:
        at = len(strings)
        strings += name.encode() + b"\0"
        nlists += struct.pack("<IBBHQ", at, n_type, section, desc, value)
    symoff, stroff = 0x2200, 0x2200 + len(nlists)
    thread = bytearray(288)
    struct.pack_into("<4I", thread, 0, 5, 288, 6, 68)
    struct.pack_into("<Q", thread, 272, base + 0x400)
    commands += [struct.pack("<4I", 0x80000034, 16, 0x2000, 68),
                 struct.pack("<4I", 0x1E, 16, 0x2100, 8),
                 struct.pack("<6I", 2, 24, symoff, len(symbols), stroff, len(strings)),
                 struct.pack("<6I", 0x32, 24, 2, 27 << 16, 27 << 16, 0), bytes(thread)]
    header = struct.pack("<8I", 0xFEEDFACF, 0x100000C, 0, 2, len(commands),
                         sum(map(len, commands)), 0x200001, 0)
    raw[:32 + sum(map(len, commands))] = header + b"".join(commands)
    raw[symoff:stroff] = nlists
    raw[stroff:stroff + len(strings)] = strings
    fixture.kernel_path.write_bytes(raw)
    fixture.map_path.write_text("\n".join(rows) + "\n")
    return bytes(raw)


class ConstructorRebaseReview(unittest.TestCase):
    def setUp(self):
        self.fixture = cases.MacOSPlatformArtifactBinding()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def verify(self):
        f = self.fixture
        return platform.verify_linked_platform(f.kernel_path, f.map_path, f.report_path, f.candidate)

    def test_actual_chained_constructor_sections_match_link_map_without_mutating_input(self):
        raw = constructor_kernel(self.fixture)
        self.assertEqual(chains.metadata(raw)["rebase_sites"], 2)
        self.assertEqual(self.verify()["constructor_pointer_count"], 2)
        self.assertEqual(self.fixture.kernel_path.read_bytes(), raw)

    def test_every_constructor_slot_must_be_in_the_chain(self):
        constructor_kernel(self.fixture, first=0x500)
        with self.assertRaisesRegex(platform.platform.PlatformError, "constructor slot is not a chained rebase"):
            self.verify()

    def test_unsupported_rebases_and_wrong_constructor_targets_are_rejected(self):
        constructor_kernel(self.fixture, first=0x500 | (2 << 51) | (1 << 44))
        with self.assertRaisesRegex(ValueError, "reserved bits"):
            self.verify()
        constructor_kernel(self.fixture, first=0x504 | (2 << 51))
        with self.assertRaisesRegex(platform.linker.LinkError, "no retained constructor"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
