"""Bounded QEMU input/observation contracts; no fixture counts as a kernel boot."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


M = module("qemu_entry", ROOT / "scripts/probe_route_a_qemu_entry.py")
FIXTURE = module("loader_fixture", ROOT / "tests/test_route_a_loader.py")


def inputs(kernel=None):
    kernel = bytes(FIXTURE.fixture() if kernel is None else kernel)
    config = copy.deepcopy(FIXTURE.CONFIG)
    config["candidate"].update(size=len(kernel), sha256=M.digest(kernel))
    strict = M.loader.strict_kernel(kernel)
    contract = strict["metadata"]["load_contract"]
    image = bytearray(contract["memory_span"])
    for s in strict["segments"]:
        at = s["vmaddr"] - contract["virtual_base"]
        image[at:at + s["filesize"]] = kernel[s["fileoff"]:s["fileoff"] + s["filesize"]]
    symbols = M.loader.check_entry_symbols(strict, config, kernel)
    report = {
        "status": "host_loader_contract_verified", "host_loader_probe_verified": True,
        "kernel_segment_bytes_verified": True, "boot_args_abi_verified": True,
        "protected_inputs_recheck": {"unchanged": True},
        "kernel": {"sha256": M.digest(kernel)},
        "byte_load": {"image": {"size": len(image), "sha256": M.digest(image)}},
        "load_contract": {**contract, "virtual_slide": 0}, "entry_symbols": symbols,
    }
    return kernel, bytes(image), report, config


def debugger_fixture(*, native_devices=False):
    """Extend authored Mach-O symbols without bypassing candidate validation."""
    data = FIXTURE.fixture()
    names = ["__start", "_start_first_cpu", "_DebuggerTrapWithState"]
    if native_devices:
        names += ["_geni_uart_init", "_geni_uart_transmit_data",
                  "_geni_uart_serial_functions", "__unsafe_kernel_text_initialized",
                  "__unsafe_kernel_text"]
    strings = b"\0" + b"".join(name.encode() + b"\0" for name in names)
    cursor = 32
    while struct.unpack_from("<I", data, cursor)[0] != 2:
        cursor += struct.unpack_from("<I", data, cursor + 4)[0]
    string_offset = 0x3000 + 16 * len(names)
    struct.pack_into("<6I", data, cursor, 2, 24, 0x3000, len(names), string_offset, len(strings))
    for index, name in enumerate(names[2:], 2):
        struct.pack_into("<IBBHQ", data, 0x3000 + 16 * index,
                         strings.index(name.encode() + b"\0"), 15, 1, 0,
                         FIXTURE.BASE + 0x2040 + 4 * (index - 2))
    data[string_offset:string_offset + len(strings)] = strings
    return bytes(data)


def core_packet(registers):
    return struct.pack("<33QI", *(registers[name] for name in M.CORE_NAMES)).hex()


class SnapshotRemote(M.Remote):
    """In-memory RSP peer only; never launches an emulator or subprocess."""
    def __init__(self):
        super().__init__(None, time.monotonic() + 10)
        self.kernel, self.image, self.loader_report, config = inputs(debugger_fixture())
        self.strict, _ = M.validate_inputs(self.kernel, self.image, self.loader_report, config)
        _, self.layout = M.make_boot_args(self.loader_report["load_contract"], 0x50004000, 0x52000000, b"", "")
        self.target = M.debugger_target(self.strict, self.kernel)
        self.window = M.debugger_read_window(self.strict, self.layout)
        self.values = {name: index for index, name in enumerate(M.CORE_NAMES)}
        self.values.update(x0=3, x1=FIXTURE.BASE + 0x2800, x2=FIXTURE.BASE + 0x2880,
                           x3=FIXTURE.BASE + 0x4000, x7=FIXTURE.BASE + 0x2050,
                           x29=FIXTURE.BASE + 0x4110, x30=FIXTURE.BASE + 0x2060,
                           sp=FIXTURE.BASE + 0x4100, pc=int(self.target["va"], 16), cpsr=0x600003C4)
        self.memory, self.commands, self.responses = {}, [], {}
        self.store(int(self.target["va"], 16), bytes.fromhex(self.target["instruction_bytes"]))
        self.store(self.values["x1"], b"panic message\0".ljust(64, b"\0"))
        self.store(self.values["x2"], b"bad %lld\0".ljust(64, b"\0"))
        self.store(self.values["x3"], struct.pack("<Q", FIXTURE.BASE + 0x4200))
        self.store(self.values["sp"], bytes(256))
        self.store(FIXTURE.BASE + 0x4200, bytes(range(256)))

    def store(self, address, data):
        self.memory.update({address + i: byte for i, byte in enumerate(data)})

    def request(self, command):
        self.commands.append(command)
        if command in self.responses:
            response = self.responses[command]
            if isinstance(response, Exception):
                raise response
            return response
        if command.startswith(("Z1,", "z1,")):
            return "OK"
        if command == "c":
            return "T05thread:01;"
        if command == "g":
            return core_packet(self.values)
        if command.startswith("m"):
            address, length = (int(value, 16) for value in command[1:].split(","))
            try:
                return bytes(self.memory[address + i] for i in range(length)).hex()
            except KeyError:
                return "E14"
        raise AssertionError(f"unexpected or mutating command: {command}")


def parse_adt(data, cursor=0):
    props, children = struct.unpack_from("<II", data, cursor)
    cursor += 8
    values = {}
    for _ in range(props):
        name, size = struct.unpack_from("<32sI", data, cursor)
        cursor += 36
        values[name.rstrip(b"\0").decode()] = data[cursor:cursor + size]
        cursor += (size + 3) & ~3
    nested = []
    for _ in range(children):
        child, cursor = parse_adt(data, cursor)
        nested.append(child)
    return {"properties": values, "children": nested}, cursor


class InputTests(unittest.TestCase):
    def test_synthetic_exact_image_and_report_validate(self):
        data = inputs()
        strict, symbols = M.validate_inputs(*data)
        self.assertEqual(symbols["entry"]["value"], strict["metadata"]["entry"])

    def test_fixed_candidate_digest_is_not_optional(self):
        kernel, image, report, config = inputs()
        changed = kernel[:-1] + bytes([kernel[-1] ^ 1])
        report["kernel"]["sha256"] = M.digest(changed)
        with self.assertRaisesRegex(M.loader.ProbeError, "pinned bytes differ"):
            M.validate_inputs(changed, image, report, config)

    def test_self_consistent_changed_image_still_fails_reconstruction(self):
        kernel, image, report, config = inputs()
        changed = bytearray(image)
        changed[0x5000] = 1  # BSS must actually remain zero.
        report["byte_load"]["image"]["sha256"] = M.digest(changed)
        with self.assertRaisesRegex(M.EntryError, "segments or zero fill"):
            M.validate_inputs(kernel, bytes(changed), report, config)

    def test_report_missing_production_gate_is_rejected(self):
        for flag in ("host_loader_probe_verified", "kernel_segment_bytes_verified", "boot_args_abi_verified"):
            kernel, image, report, config = inputs()
            report[flag] = False
            with self.subTest(flag=flag), self.assertRaisesRegex(M.EntryError, flag):
                M.validate_inputs(kernel, image, report, config)

    def test_report_changed_inputs_are_rejected(self):
        kernel, image, report, config = inputs()
        report["protected_inputs_recheck"]["unchanged"] = False
        with self.assertRaisesRegex(M.EntryError, "declared inputs changed"):
            M.validate_inputs(kernel, image, report, config)

    def test_entry_evidence_is_recomputed(self):
        kernel, image, report, config = inputs()
        report["entry_symbols"]["early_cpu"]["value"] += 4
        with self.assertRaisesRegex(M.EntryError, "entry evidence"):
            M.validate_inputs(kernel, image, report, config)

    def test_nonzero_virtual_slide_fails(self):
        kernel, image, report, config = inputs()
        report["load_contract"]["virtual_slide"] = 0x200000
        with self.assertRaisesRegex(M.EntryError, "zero-slide"):
            M.validate_inputs(kernel, image, report, config)


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.contract = inputs()[2]["load_contract"]

    def test_boot_args_fields_and_virtual_tree_pointer(self):
        boot, layout = M.make_boot_args(self.contract, 0x50004000, 0x52000000, b"test-adt", "-v")
        self.assertEqual(len(boot), M.BOOT_SIZE)
        self.assertEqual(struct.unpack_from("<HH", boot), (2, 2))
        self.assertEqual(struct.unpack_from("<Q", boot, 8)[0], self.contract["virtual_base"])
        self.assertEqual(struct.unpack_from("<Q", boot, 0x20)[0], 0x52000000 + M.BOOT_SIZE)
        self.assertEqual(struct.unpack_from("<QI", boot, 0x60), (layout["device_tree_va"], 8))
        self.assertEqual(boot[0x1000:0x1008], b"test-adt")
        self.assertEqual(boot[0x6C:0x6F], b"-v\0")
        self.assertGreaterEqual(layout["bootstrap_prefix_start"], M.RAM_BASE)

    def test_wrong_two_megabyte_congruence_fails(self):
        with self.assertRaisesRegex(M.EntryError, "low 21 bits"):
            M.make_boot_args(self.contract, 0x50000000, 0x52000000, b"", "")

    def test_boot_args_near_ram_end_fails_even_when_payload_fits_ram(self):
        with self.assertRaisesRegex(M.EntryError, "conservative initial block mapping"):
            M.make_boot_args(self.contract, 0x50004000, 0x5FF00000, b"", "")

    def test_boot_args_kernel_overlap_fails(self):
        contract = {**self.contract, "memory_span": 0x4000000}
        with self.assertRaisesRegex(M.EntryError, "follow the complete kernel"):
            M.make_boot_args(contract, 0x50004000, 0x52000000, b"", "")

    def test_kernel_cannot_overwrite_the_trampoline(self):
        with self.assertRaisesRegex(M.EntryError, "trampoline"):
            M.make_boot_args(self.contract, 0x40004000, 0x52000000, b"", "")

    def test_commandline_and_adt_bounds(self):
        with self.assertRaisesRegex(M.EntryError, "command line"):
            M.make_boot_args(self.contract, 0x50004000, 0x52000000, b"", "a" * 1024)
        with self.assertRaisesRegex(M.EntryError, "command line"):
            M.make_boot_args(self.contract, 0x50004000, 0x52000000, b"", "a\0b")
        with self.assertRaisesRegex(M.EntryError, "ADT"):
            M.make_boot_args(self.contract, 0x50004000, 0x52000000, bytes(M.BOOT_SIZE - 0xfff), "")

    def test_no_adt_leaves_both_fields_zero(self):
        boot, layout = M.make_boot_args(self.contract, 0x50004000, 0x52000000, b"", "")
        self.assertEqual(struct.unpack_from("<QI", boot, 0x60), (0, 0))
        self.assertIsNone(layout["device_tree_pa"])

    def test_firmware_payload_reservations_cover_exact_adt_descriptors(self):
        payloads = [dict(name="TrustCache", physical_address=0x52008000, size=85214),
                    dict(name="RAMDisk", physical_address=0x52020000, size=0x4000000)]
        memory_map = [(p["name"], struct.pack("<QQ", p["physical_address"], p["size"])) for p in payloads]
        adt = M.make_adt("cortex-a76", bytes(range(256)), memory_map=memory_map)
        tree, consumed = parse_adt(adt)
        chosen = next(n for n in tree["children"] if n["properties"]["name"] == b"chosen\0")
        actual = next(n for n in chosen["children"] if n["properties"]["name"] == b"memory-map\0")
        for name, data in memory_map:
            self.assertEqual(actual["properties"][name], data)
        boot, layout = M.make_boot_args(self.contract, 0x50004000, 0x52000000, adt,
                                       "rd=md0", payloads=payloads)
        self.assertEqual(consumed, len(adt))
        self.assertEqual(struct.unpack_from("<Q", boot, 0x20)[0], 0x56020000)
        self.assertEqual(layout["top_of_kernel_data"], 0x56020000)
        self.assertEqual(layout["firmware_payloads"], payloads)

    def test_invalid_firmware_reservations_are_rejected(self):
        valid = dict(name="RAMDisk", physical_address=0x52004000, size=4096)
        cases = [[dict(valid, physical_address=0x52000000)],
                 [dict(valid, physical_address=0x52004001)],
                 [dict(valid, size=4095)], [dict(valid, size=0)],
                 [dict(valid, physical_address=0x5fe00000)],
                 [valid, dict(valid, physical_address=0x52008000)]]
        for payloads in cases:
            with self.subTest(payloads=payloads), self.assertRaises(M.EntryError):
                M.make_boot_args(self.contract, 0x50004000, 0x52000000, b"", "", payloads=payloads)

    def test_adt_describes_cpu_and_gic_that_the_fixture_uses(self):
        data = M.make_adt("cortex-a76", bytes(range(256)))
        tree, consumed = parse_adt(data)
        self.assertEqual(consumed, len(data))
        nodes = {}
        def visit(node):
            p = node["properties"]
            nodes[p["name"].rstrip(b"\0").decode()] = p
            for child in node["children"]:
                visit(child)
        visit(tree)
        self.assertEqual(nodes["cpu0"]["compatible"], b"arm,cortex-a76\0")
        self.assertEqual(nodes["intc"]["compatible"], b"arm,gic-v3\0")
        self.assertEqual(struct.unpack("<4Q", nodes["intc"]["reg"]), (0, 0x10000, 0xA0000, 0xF60000))
        self.assertEqual(nodes["defaults"]["serial-device"], nodes["uart"]["AAPL,phandle"])
        selected = nodes["defaults"]["serial-device"]
        self.assertEqual(len(selected), 4)
        self.assertNotEqual(struct.unpack("<I", selected)[0], 0)
        self.assertEqual(sum(p.get("AAPL,phandle") == selected for p in nodes.values()), 1)
        self.assertEqual(nodes["uart"]["compatible"], b"arm,pl011\0")
        self.assertEqual(nodes["rtc@1010000"]["compatible"], b"arm,pl031\0arm,primecell\0")
        child, parent, window = struct.unpack("<QQQ", nodes["arm-io"]["ranges"])
        self.assertEqual((child, parent, window), (0, 0x08000000, 0x04000000))
        for name, physical in (("uart", 0x09000000), ("rtc@1010000", 0x09010000)):
            offset, size = struct.unpack("<QQ", nodes[name]["reg"])
            self.assertEqual(size, 0x1000)
            self.assertGreaterEqual(offset, child)
            self.assertLessEqual(offset + size, child + window)
            self.assertEqual(parent + offset - child, physical)
        self.assertNotIn("ufshc", nodes)
        self.assertNotIn(b"qcom,", data)
        self.assertEqual(nodes["chosen"]["random-seed"], bytes(range(256)))
        options = [node for node in tree["children"] if node["properties"]["name"] == b"options\0"]
        self.assertEqual(len(options), 1)
        self.assertEqual(options[0]["properties"], {"name": b"options\0"})
        self.assertEqual(options[0]["children"], [])
        chosen = nodes["chosen"]
        self.assertEqual(chosen["crypto-hash-method"], b"sha2-384\0")
        self.assertEqual(chosen["amfi-only-platform-code"], struct.pack("<I", 1))
        self.assertEqual(chosen["kernel-ctrr-to-be-enabled"], struct.pack("<I", 0))
        self.assertEqual(struct.unpack("<I", chosen["nvram-bank-size"]), (8192,))
        self.assertEqual(struct.unpack("<I", chosen["nvram-bank-count"]), (1,))
        self.assertEqual(struct.unpack("<I", chosen["nvram-current-bank"]), (0,))
        bank = chosen["nvram-proxy-data"]
        self.assertEqual(len(bank), 8192)
        self.assertEqual(M.digest(bank), "84e4c4ebdda4365ec97142d0301dc9c140b0ee3925ce4e77a9da1f8c2d4c6810")
        self.assertEqual(bank[48:], bytes(8192 - 48))
        self.assertLessEqual(len(data), 0x3000)


class FakeSocket:
    def __init__(self, payload):
        self.data = bytearray(payload)
        self.sent = []

    def settimeout(self, _):
        pass

    def recv(self, size):
        result = bytes(self.data[:size])
        del self.data[:size]
        return result

    def sendall(self, payload):
        self.sent.append(payload)


class RemoteTests(unittest.TestCase):
    @staticmethod
    def qemu_xml():
        # The shape emitted by QEMU v10.0.0 get_feature_xml(), also observed
        # from the Debian 10.0.13 binary. The xi prefix is intentionally absent.
        target = ('<?xml version="1.0"?><!DOCTYPE target SYSTEM "gdb-target.dtd">'
                  '<target><architecture>aarch64</architecture>'
                  '<xi:include href="aarch64-core.xml"/>'
                  '<xi:include href="aarch64-fpu.xml"/></target>')
        regs = [(f"x{i}", 64) for i in range(31)] + [("sp", 64), ("pc", 64), ("cpsr", 32)]
        core = ('<?xml version="1.0"?><!DOCTYPE feature SYSTEM "gdb-target.dtd">'
                '<feature name="org.gnu.gdb.aarch64.core">' +
                ''.join(f'<reg name="{name}" bitsize="{size}"/>' for name, size in regs) + '</feature>')
        return {"target.xml": target, "aarch64-core.xml": core}

    @classmethod
    def qemu_xml_with_cpsr_flags(cls):
        # Newer QEMU advertises display-only CPSR bitfields without adding or
        # moving any registers in the remote protocol's core register packet.
        xml = cls.qemu_xml()
        fields = [("SP", 0, 0), ("EL", 2, 3), ("nRW", 4, 4),
                  ("F", 6, 6), ("I", 7, 7), ("A", 8, 8), ("D", 9, 9),
                  ("V", 28, 28), ("C", 29, 29), ("Z", 30, 30), ("N", 31, 31)]
        flags = ('<flags id="cpsr_flags" size="4">' +
                 ''.join(f'<field name="{name}" start="{start}" end="{end}"/>'
                         for name, start, end in fields) + '</flags>')
        core = xml["aarch64-core.xml"].replace(
            '<feature name="org.gnu.gdb.aarch64.core">',
            '<feature name="org.gnu.gdb.aarch64.core">' + flags)
        xml["aarch64-core.xml"] = core.replace(
            '<reg name="cpsr" bitsize="32"/>',
            '<reg name="cpsr" bitsize="32" type="cpsr_flags"/>')
        return xml

    def test_qemu_cpsr_flags_metadata_preserves_core_register_validation(self):
        xml = self.qemu_xml_with_cpsr_flags()
        remote = M.Remote(None, time.monotonic() + 2)
        remote.request = lambda command: "l" + xml[command.split(":")[3]]
        with patch("builtins.open", side_effect=AssertionError("unexpected external resource read")):
            remote.validate_architecture()
        tree = M.parse_gdb_xml(xml["aarch64-core.xml"], "aarch64-core.xml")
        self.assertEqual(len(tree.findall("reg")), 34)
        self.assertEqual(tree.find("flags").attrib, {"id": "cpsr_flags", "size": "4"})
        self.assertEqual(tree.findall("reg")[-1].get("type"), "cpsr_flags")
        self.assertEqual(remote.xml_records[1]["raw_xml_text"], xml["aarch64-core.xml"])
        for before, after in [('name="x1" bitsize="64"', 'name="x1" bitsize="32"'),
                              ('name="pc" bitsize="64"', 'name="pc" bitsize="64" regnum="33"'),
                              ('name="cpsr" bitsize="32"', 'name="cpsr" bitsize="64"')]:
            changed = dict(xml)
            changed["aarch64-core.xml"] = changed["aarch64-core.xml"].replace(before, after)
            remote.request = lambda command: "l" + changed[command.split(":")[3]]
            with self.subTest(change=after), self.assertRaisesRegex(M.EntryError, "core register layout"):
                remote.validate_architecture()

    def test_cpsr_flags_type_identity_and_byte_size_are_required(self):
        valid = self.qemu_xml_with_cpsr_flags()["aarch64-core.xml"]
        variants = [valid.replace('id="cpsr_flags"', 'id="other_flags"'),
                    valid.replace('id="cpsr_flags"', 'id="https://invalid.example/flags"'),
                    valid.replace('id="cpsr_flags" ', ''),
                    valid.replace('size="4"', 'size="8"'),
                    valid.replace('size="4"', 'size="0"'),
                    valid.replace('size="4"', 'size="four"'),
                    valid.replace(' size="4"', '')]
        for text in variants:
            with self.subTest(xml=text), self.assertRaises(M.EntryError):
                M.parse_gdb_xml(text, "aarch64-core.xml")

    def test_cpsr_flags_cannot_hide_nested_registers_or_types(self):
        valid = self.qemu_xml_with_cpsr_flags()["aarch64-core.xml"]
        field = '<field name="SP" start="0" end="0"/>'
        variants = [valid.replace(field, '<reg name="x0" bitsize="64"/>'),
                    valid.replace(field, '<field name="SP" start="0" end="0">'
                                        '<reg name="x0" bitsize="64"/></field>'),
                    valid.replace(field, '<flags id="nested" size="4"/>'),
                    valid.replace('</flags>', '</flags><flags id="cpsr_flags" size="4">'
                                              '<field name="SP" start="0" end="0"/></flags>', 1)]
        for text in variants:
            with self.subTest(xml=text), self.assertRaises(M.EntryError):
                M.parse_gdb_xml(text, "aarch64-core.xml")

    def test_cpsr_bitfields_must_be_disjoint_within_32_bits(self):
        valid = self.qemu_xml_with_cpsr_flags()["aarch64-core.xml"]
        field = '<field name="EL" start="2" end="3"/>'
        for start, end in ((-1, 3), (2, 32), (32, 32), (3, 2), (0, 3), (3, 4), ("x", 3)):
            changed = valid.replace(field, f'<field name="EL" start="{start}" end="{end}"/>')
            with self.subTest(start=start, end=end), self.assertRaises(M.EntryError):
                M.parse_gdb_xml(changed, "aarch64-core.xml")

    def test_cpsr_flags_do_not_enable_entities_or_external_dtds(self):
        valid = self.qemu_xml_with_cpsr_flags()["aarch64-core.xml"]
        variants = [valid.replace('name="SP"', 'name="S&#80;"'),
                    valid.replace('id="cpsr_flags"', 'id="cpsr&undefined;_flags"'),
                    valid.replace('SYSTEM "gdb-target.dtd"', 'SYSTEM "https://invalid.example/core.dtd"'),
                    valid.replace('SYSTEM "gdb-target.dtd">', '[<!ENTITY a "SP">]>')]
        for text in variants:
            with self.subTest(xml=text), self.assertRaises(M.EntryError):
                M.parse_gdb_xml(text, "aarch64-core.xml")

    def test_qemu_unbound_xi_include_preserves_architecture_checks(self):
        xml = self.qemu_xml()
        remote = M.Remote(None, time.monotonic() + 2)
        remote.request = lambda command: "l" + xml[command.split(":")[3]]
        # No DTD loader or network resolver is used by the finite XML parser.
        with patch("builtins.open", side_effect=AssertionError("unexpected external resource read")):
            remote.validate_architecture()
        self.assertEqual(remote.xml_records[0]["raw_xml_text"], xml["target.xml"])
        self.assertTrue(remote.xml_records[0]["complete"])
        xml["target.xml"] = xml["target.xml"].replace("<architecture>aarch64", "<architecture>arm")
        with self.assertRaisesRegex(M.EntryError, "architecture"):
            remote.validate_architecture()

    def test_qemu_xml_checks_entire_core_register_layout(self):
        for original, changed in [('name="x1" bitsize="64"', 'name="x1" bitsize="32"'),
                                  ('name="sp" bitsize="64"', 'name="x0" bitsize="64"'),
                                  ('name="pc" bitsize="64"', 'name="pc" bitsize="64" regnum="33"')]:
            xml = self.qemu_xml()
            xml["aarch64-core.xml"] = xml["aarch64-core.xml"].replace(original, changed)
            remote = M.Remote(None, time.monotonic() + 2)
            remote.request = lambda command: "l" + xml[command.split(":")[3]]
            with self.subTest(changed=changed), self.assertRaisesRegex(M.EntryError, "core register layout"):
                remote.validate_architecture()

    def test_only_the_known_xi_include_form_is_accepted(self):
        valid = self.qemu_xml()["target.xml"]
        declared = valid.replace("<target>", '<target xmlns:xi="http://www.w3.org/2001/XInclude">')
        self.assertEqual(M.parse_gdb_xml(declared, "target.xml").tag, "target")
        for bad in (valid.replace("xi:include", "other:include"),
                    valid.replace('href="aarch64-core.xml"', 'href="https://invalid.example/core.xml"'),
                    valid.replace('href="aarch64-core.xml"', 'href="../aarch64-core.xml"'),
                    declared.replace("http://www.w3.org/2001/XInclude", "urn:other")):
            with self.subTest(xml=bad), self.assertRaises(M.EntryError):
                M.parse_gdb_xml(bad, "target.xml")

    def test_dtd_internal_subset_and_entities_are_rejected(self):
        valid = self.qemu_xml()["target.xml"]
        for bad in (valid.replace('SYSTEM "gdb-target.dtd"', 'SYSTEM "file:///tmp/external.dtd"'),
                    valid.replace('SYSTEM "gdb-target.dtd">', '[<!ENTITY a "aarch64">]>'),
                    valid.replace('SYSTEM "gdb-target.dtd">', '[<!ENTITY a SYSTEM "https://invalid.example/e">]>')):
            with self.subTest(xml=bad), self.assertRaisesRegex(M.EntryError, "DTD or internal subset"):
                M.parse_gdb_xml(bad, "target.xml")

    def test_undeclared_entities_cannot_silently_change_identifiers(self):
        xml = self.qemu_xml()
        variants = [
            ("target.xml", xml["target.xml"].replace("aarch64</architecture>", "aarch64&undefined;</architecture>")),
            ("target.xml", xml["target.xml"].replace('href="aarch64-core.xml"', 'href="aarch64&undefined;-core.xml"')),
            ("aarch64-core.xml", xml["aarch64-core.xml"].replace('name="x0"', 'name="x&undefined;0"')),
            ("target.xml", xml["target.xml"].replace("aarch64</architecture>", "aarch&#54;4</architecture>")),
        ]
        for annex, text in variants:
            with self.subTest(annex=annex, xml=text), self.assertRaisesRegex(M.EntryError, "entity/reference"):
                M.parse_gdb_xml(text, annex)

    def test_raw_xml_and_responses_survive_parse_failure(self):
        text = '<target><architecture>aarch64</architecture><xi:include href="aarch64-core.xml"/>'
        with tempfile.TemporaryDirectory() as folder:
            records = []
            remote = M.Remote(None, time.monotonic() + 2, Path(folder), records)
            remote.request = lambda command: "l" + text
            with self.assertRaisesRegex(M.EntryError, "invalid target.xml"):
                remote.xml("target.xml")
            self.assertEqual((Path(folder) / "gdb-target.xml").read_text(), text)
            packets = json.loads((Path(folder) / "gdb-target.xml.responses.json").read_text())
            self.assertEqual(packets, [{"command": "qXfer:features:read:target.xml:0,800", "response": "l" + text}])
            self.assertEqual(records[0]["raw_xml"]["sha256"], M.digest(text.encode()))
            self.assertEqual(records[0]["packet_count"], 1)

    def test_core_must_be_the_first_include(self):
        xml = self.qemu_xml()
        xml["target.xml"] = xml["target.xml"].replace('<xi:include href="aarch64-core.xml"/>', '')
        remote = M.Remote(None, time.monotonic() + 2)
        remote.request = lambda command: "l" + xml[command.split(":")[3]]
        with self.assertRaisesRegex(M.EntryError, "first and exactly once"):
            remote.validate_architecture()

    def test_empty_continuation_xml_response_is_rejected(self):
        remote = M.Remote(None, time.monotonic() + 2)
        remote.request = lambda command: "m"
        with self.assertRaisesRegex(M.EntryError, "empty continuation"):
            remote.xml("target.xml")
        self.assertFalse(remote.xml_records[0]["complete"])

    def test_fragmented_packet_ack_checksum_and_rle(self):
        data = b"0* "  # Four zeros: initial zero plus three repeats.
        socket = FakeSocket(b"+" + b"$" + data + b"#" + f"{sum(data) % 256:02x}".encode())
        remote = M.Remote(socket, time.monotonic() + 2)
        self.assertEqual(remote.request("g"), "0000")
        self.assertEqual(socket.sent, [b"$g#67", b"+"])

    def test_checksum_mismatch_is_not_acknowledged(self):
        socket = FakeSocket(b"$OK#00")
        with self.assertRaisesRegex(M.EntryError, "checksum"):
            M.Remote(socket, time.monotonic() + 2).receive()
        self.assertEqual(socket.sent, [])

    def test_escaped_repeat_character_stays_literal(self):
        self.assertEqual(M.decode_rsp(b"}\x0a"), b"*")
        for data in (b"}", b"* ", b"a*\x01"):
            with self.subTest(data=data), self.assertRaises(M.EntryError):
                M.decode_rsp(data)

    def test_deadline_is_checked_before_read(self):
        with self.assertRaisesRegex(M.EntryError, "timed out"):
            M.Remote(FakeSocket(b""), time.monotonic() - 1).receive()

    def test_register_read_uses_verified_aarch64_offsets(self):
        raw = bytearray(268)
        struct.pack_into("<Q", raw, 0, 0x52000000)
        struct.pack_into("<Q", raw, 256, 0x50511488)
        struct.pack_into("<I", raw, 264, 0x3C5)
        remote = M.Remote(None, 0)
        remote.request = lambda command: raw.hex()
        self.assertEqual(remote.registers(), {"x0": 0x52000000, "pc": 0x50511488, "cpsr": 0x3C5})

    def test_unexpected_pc_after_step_cannot_verify_entry(self):
        kernel, image, report, config = inputs()
        _, symbols = M.validate_inputs(kernel, image, report, config)
        _, layout = M.make_boot_args(report["load_contract"], 0x50004000, 0x52000000, b"", "")
        class FakeRemote:
            def __init__(self):
                self.stepped = False
            def validate_architecture(self):
                pass
            def request(self, command):
                if command.startswith("m"):
                    return struct.pack("<I", symbols["trampoline"]["instruction_word"]).hex()
                if command == "s":
                    self.stepped = True
                return "T05" if command in ("c", "s") else "OK"
            def registers(self):
                return {"x0": layout["boot_args_pa"], "pc": layout["entry_pa"] + (4 if self.stepped else 0), "cpsr": 5}
        with self.assertRaisesRegex(M.EntryError, "did not reach"):
            M.observe_entry(FakeRemote(), layout, symbols)


class DebuggerTargetTests(unittest.TestCase):
    def test_actual_nlist_section_and_file_bytes_define_target(self):
        remote = SnapshotRemote()
        target = remote.target
        self.assertEqual(target["symbol"], "_DebuggerTrapWithState")
        self.assertEqual(target["va"], hex(FIXTURE.BASE + 0x2040))
        self.assertEqual(target["file_offset"], "0x1040")
        self.assertEqual(target["segment"], "__TEXT_EXEC")
        self.assertEqual(target["instruction_bytes"], remote.kernel[0x1040:0x1044].hex())

    def test_missing_duplicate_weak_or_nonsection_symbol_fails(self):
        remote = SnapshotRemote()
        for variant in ("missing", "duplicate", "weak", "type", "ordinal"):
            strict = copy.deepcopy(remote.strict)
            records = strict["metadata"]["symbols"]["records"]
            symbol = next(s for s in records if s["name"] == M.DEBUGGER_SYMBOL)
            if variant == "missing":
                records.remove(symbol)
            elif variant == "duplicate":
                records.append(dict(symbol))
            elif variant == "weak":
                symbol["n_desc"] |= 0x80
            elif variant == "type":
                symbol["n_type"] = 0xE
            else:
                symbol["n_sect"] = 255
            with self.subTest(variant=variant), self.assertRaises(M.EntryError):
                M.debugger_target(strict, remote.kernel)

    def test_unaligned_noncode_or_non_file_backed_targets_fail(self):
        remote = SnapshotRemote()
        for variant in ("unaligned", "section-end", "not-pure", "not-executable", "file-end", "wrong-segment"):
            strict = copy.deepcopy(remote.strict)
            symbol = next(s for s in strict["metadata"]["symbols"]["records"] if s["name"] == M.DEBUGGER_SYMBOL)
            section = strict["metadata"]["sections"][symbol["n_sect"] - 1]
            segment = next(s for s in strict["segments"] if s["name"] == "__TEXT_EXEC")
            if variant == "unaligned":
                symbol["value"] += 2
            elif variant == "section-end":
                section["size"] = 0x40
            elif variant == "not-pure":
                section["flags"] = 0
            elif variant == "not-executable":
                segment["initprot"] = 1
            elif variant == "file-end":
                segment["filesize"] = 0x40
            else:
                section["segment"] = "__DATA"
            with self.subTest(variant=variant), self.assertRaises(M.EntryError):
                M.debugger_target(strict, remote.kernel)

    def test_read_window_intersects_ram_and_rejects_uint64_overflow(self):
        remote = SnapshotRemote()
        start, end = remote.window
        self.assertEqual(start, FIXTURE.BASE)
        self.assertEqual(end, FIXTURE.BASE + 0x5FE00000 - 0x50004000)
        changed = {**remote.layout, "ram_size": 0x11000000}
        self.assertEqual(M.debugger_read_window(remote.strict, changed)[1], FIXTURE.BASE + 0x51000000 - 0x50004000)
        strict = copy.deepcopy(remote.strict)
        strict["metadata"]["load_contract"]["virtual_base"] = M.UINT64_END - 16
        with self.assertRaisesRegex(M.EntryError, "read window"):
            M.debugger_read_window(strict, remote.layout)


class BoundedReadTests(unittest.TestCase):
    def reader(self, response):
        remote = SimpleNamespace(deadline=time.monotonic() + 10, commands=[])
        def request(command):
            remote.commands.append(command)
            return response(command)
        remote.request = request
        return remote

    def test_null_and_invalid_pointer_paths_never_request_memory(self):
        remote = self.reader(lambda _: self.fail("unexpected memory request"))
        window = (FIXTURE.BASE, FIXTURE.BASE + 0x1000)
        self.assertEqual(M.bounded_memory_read(remote, 0, 8, window, nullable=True)["status"], "null")
        for address in (0, -1, 0x52000000, FIXTURE.BASE - 1, window[1], M.UINT64_END):
            with self.subTest(address=address):
                result = M.bounded_memory_read(remote, address, 8, window)
                self.assertEqual(result["status"], "invalid-pointer")
        result = M.bounded_memory_read(remote, M.UINT64_END - 8, 16, (M.UINT64_END - 0x1000, M.UINT64_END))
        self.assertEqual(result["status"], "invalid-pointer")
        self.assertEqual(remote.commands, [])

    def test_string_stops_at_nul_without_reading_the_next_page(self):
        remote = self.reader(lambda _: "4100")
        result = M.bounded_memory_read(remote, FIXTURE.BASE + 0xFFE, 512,
                                       (FIXTURE.BASE, FIXTURE.BASE + 0x2000), c_string=True)
        self.assertEqual(remote.commands, [f"m{FIXTURE.BASE + 0xFFE:x},2"])
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["text_utf8"], "A")
        self.assertEqual(result["data_hex"], "4100")
        self.assertTrue(result["nul_terminated"])

    def test_nonterminated_string_has_fixed_limit_and_is_truncated(self):
        remote = self.reader(lambda command: "41" * int(command.split(",")[1], 16))
        result = M.bounded_memory_read(remote, FIXTURE.BASE, 512,
                                       (FIXTURE.BASE, FIXTURE.BASE + 0x1000), c_string=True)
        self.assertEqual(result["status"], "truncated")
        self.assertEqual(result["truncation_reason"], "byte-limit")
        self.assertEqual(result["bytes_read"], 512)
        self.assertEqual(len(remote.commands), 8)
        self.assertFalse(result["nul_terminated"])

    def test_fixed_window_boundary_preserves_only_in_range_bytes(self):
        remote = self.reader(lambda command: "a5" * int(command.split(",")[1], 16))
        result = M.bounded_memory_read(remote, FIXTURE.BASE + 0xFF8, 256,
                                       (FIXTURE.BASE, FIXTURE.BASE + 0x1000), alignment=8)
        self.assertEqual(remote.commands, [f"m{FIXTURE.BASE + 0xFF8:x},8"])
        self.assertEqual(result["status"], "truncated")
        self.assertEqual(result["truncation_reason"], "read-window-end")
        self.assertEqual(result["data_hex"], "a5" * 8)

    def test_bad_reply_fails_and_retains_partial_or_error_response(self):
        for reply, count in (("E14", 0), ("abc", 0), ("00" * 65, 0), ("ff", 1)):
            remote = self.reader(lambda _, reply=reply: reply)
            with self.subTest(reply=reply):
                result = M.bounded_memory_read(remote, FIXTURE.BASE, 64, (FIXTURE.BASE, FIXTURE.BASE + 0x1000))
                self.assertEqual(result["status"], "read-error")
                self.assertEqual(result["bytes_read"], count)
                self.assertEqual(result["chunks"][0]["response"], reply)

    def test_later_error_and_deadline_keep_previous_bytes(self):
        remote = self.reader(lambda _: "41" * 64 if len(remote.commands) == 1 else "E14")
        result = M.bounded_memory_read(remote, FIXTURE.BASE, 512,
                                       (FIXTURE.BASE, FIXTURE.BASE + 0x1000), c_string=True)
        self.assertEqual(result["status"], "read-error")
        self.assertEqual(result["data_hex"], "41" * 64)
        self.assertEqual(result["chunks"][1]["response"], "E14")
        remote = self.reader(lambda _: self.fail("request after deadline"))
        remote.deadline = time.monotonic() - 1
        result = M.bounded_memory_read(remote, FIXTURE.BASE, 8, (FIXTURE.BASE, FIXTURE.BASE + 0x1000))
        self.assertEqual(result["status"], "read-error")
        self.assertIn("timed out", result["error"])
        self.assertEqual(remote.commands, [])


class DebuggerSnapshotTests(unittest.TestCase):
    def observe(self, remote):
        record = {"target": remote.target}
        M.observe_debugger(remote, remote.target, remote.window, record)
        return record

    def test_snapshot_captures_all_core_and_one_raw_varargs_indirection(self):
        remote = SnapshotRemote()
        record = self.observe(remote)
        self.assertTrue(record["verified"])
        self.assertEqual(record["registers"], {k: hex(v) for k, v in remote.values.items()})
        self.assertEqual(len(record["registers"]), 34)
        self.assertEqual(record["raw_core_reply"], core_packet(remote.values))
        self.assertEqual(record["memory"]["panic_format"]["text_utf8"], "bad %lld")
        self.assertEqual(record["va_list_cursor"], hex(FIXTURE.BASE + 0x4200))
        self.assertEqual(record["memory"]["va_list_slots"]["data_hex"], bytes(range(256)).hex())
        self.assertEqual(record["callers"]["panic_caller_x7"], hex(remote.values["x7"]))
        self.assertEqual(remote.commands.count("c"), 1)
        self.assertEqual(remote.commands[-1], f"z1,{remote.target['va'][2:]},4")
        self.assertTrue(all(command == "c" or command == "g" or command.startswith(("Z1,", "z1,", "m"))
                            for command in remote.commands))

    def test_null_debugger_arguments_are_valid_but_null_sp_is_not(self):
        remote = SnapshotRemote()
        remote.values.update(x0=4, x1=0, x2=0, x3=0)
        record = self.observe(remote)
        self.assertTrue(record["verified"])
        self.assertTrue(all(record["memory"][name]["status"] == "null"
                            for name in ("message", "panic_format", "va_list_cell", "va_list_slots")))
        remote = SnapshotRemote()
        remote.values["sp"] = 0
        record = self.observe(remote)
        self.assertFalse(record["verified"])
        self.assertTrue(record["registers_captured"])
        self.assertEqual(record["memory"]["stack"]["status"], "invalid-pointer")

    def test_unreadable_cell_invalid_cursor_and_short_slot_range_are_distinct(self):
        for mode in ("cell", "cursor", "short", "null-cursor"):
            remote = SnapshotRemote()
            if mode == "cell":
                del remote.memory[remote.values["x3"]]
            elif mode == "cursor":
                remote.store(remote.values["x3"], struct.pack("<Q", 0x52000000))
            elif mode == "short":
                remote.store(remote.values["x3"], struct.pack("<Q", remote.window[1] - 8))
                remote.store(remote.window[1] - 8, b"lastdata")
            else:
                remote.store(remote.values["x3"], bytes(8))
            record = self.observe(remote)
            with self.subTest(mode=mode):
                self.assertTrue(record["registers_captured"])
                self.assertEqual(record["memory"]["message"]["text_utf8"], "panic message")
                self.assertEqual(record["memory"]["va_list_slots"]["status"],
                                 {"cell": "not-read", "cursor": "invalid-pointer", "short": "truncated", "null-cursor": "null"}[mode])
                self.assertEqual(record["verified"], mode == "null-cursor")

    def test_truncated_message_preserves_registers_and_other_fields_but_fails_gate(self):
        remote = SnapshotRemote()
        remote.values["x1"] = FIXTURE.BASE + 0x2400
        remote.store(remote.values["x1"], b"A" * 512)
        record = self.observe(remote)
        self.assertFalse(record["verified"])
        self.assertTrue(record["debugger_entry_observed"])
        self.assertEqual(record["status"], "partial")
        self.assertEqual(record["memory"]["message"]["status"], "truncated")
        self.assertEqual(record["memory"]["stack"]["bytes_read"], 256)

    def test_wrong_pc_non_aarch64_el1_or_changed_instruction_cannot_pass(self):
        for mode in ("pc", "el0", "aarch32-mode", "instruction"):
            remote = SnapshotRemote()
            if mode == "pc":
                remote.values["pc"] += 4
            elif mode == "el0":
                remote.values["cpsr"] = 0
            elif mode == "aarch32-mode":
                remote.values["cpsr"] = 0x14
            else:
                remote.store(int(remote.target["va"], 16), bytes(4))
            record = self.observe(remote)
            with self.subTest(mode=mode):
                self.assertFalse(record["verified"])
                self.assertTrue(record["registers_captured"])
                self.assertFalse(record["debugger_entry_observed"])
                self.assertTrue(record["breakpoint_removed"])
                self.assertNotIn("memory", record)

    def test_malformed_register_packet_is_preserved_without_claiming_capture(self):
        for mode in ("short", "odd", "unavailable"):
            remote = SnapshotRemote()
            packet = core_packet(remote.values)
            remote.responses["g"] = {"short": packet[:-2], "odd": packet + "0", "unavailable": "xx" + packet[2:]}[mode]
            record = self.observe(remote)
            with self.subTest(mode=mode):
                self.assertFalse(record["verified"])
                self.assertFalse(record["registers_captured"])
                self.assertEqual(record["raw_core_reply"], remote.responses["g"][:536])
                self.assertTrue(record["breakpoint_removed"])

    def test_rejected_breakpoint_unexpected_stop_and_cleanup_failure_do_not_resume(self):
        for mode in ("install", "stop", "cleanup"):
            remote = SnapshotRemote()
            command = {"install": f"Z1,{remote.target['va'][2:]},4", "stop": "c", "cleanup": f"z1,{remote.target['va'][2:]},4"}[mode]
            remote.responses[command] = "S0b" if mode == "stop" else "E22"
            record = self.observe(remote)
            with self.subTest(mode=mode):
                self.assertFalse(record["verified"])
                self.assertEqual(remote.commands.count("c"), 0 if mode == "install" else 1)
                if mode == "cleanup":
                    self.assertTrue(record["debugger_entry_observed"])
                    self.assertIn("cleanup_error", record)

    def test_deadline_after_breakpoint_ack_prevents_continue(self):
        remote = SnapshotRemote()
        original = remote.request
        def request(command):
            reply = original(command)
            if command.startswith("Z1,"):
                remote.deadline = time.monotonic() - 1
            return reply
        remote.request = request
        record = self.observe(remote)
        self.assertFalse(record["verified"])
        self.assertIn("timed out", record["error"])
        self.assertEqual(remote.commands, [f"Z1,{remote.target['va'][2:]},4"])


class ScanoutPeer:
    """Authored QMP responses only. No live display or guest."""
    def __init__(self, calls, *, same=False):
        self.calls = calls
        self.data = b'{"QMP":{}}\r\n'
        self.same = same

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def settimeout(self, _):
        pass

    def connect(self, path):
        assert Path(path).name == "qmp.sock"

    def recv(self, limit):
        n = min(limit, 13)
        data, self.data = self.data[:n], self.data[n:]
        return data

    def sendall(self, raw):
        packet = json.loads(raw)
        name, arguments = packet["execute"], packet["arguments"]
        self.calls.append(name)
        reply = {}
        if name == "query-status":
            state = "paused" if "stop" in self.calls else "running" if "c" in self.calls else "debug"
            reply = dict(status=state, running=state == "running")
        elif name == "screendump":
            filename = arguments.pop("filename")
            assert arguments == dict(device="firmware-framebuffer", head=0, format="ppm")
            with Path(filename).open("xb") as stream:
                stream.write(b"P6\n2944 1840\n255\n")
                value = b"\x20\xff\n" if "stop" in self.calls and not self.same else bytes(3)
                stream.write(value)
                stream.write(bytes(2944 * 1840 * 3 - 6))
                stream.write(value)
        elif name == "stop":
            self.data += b'{"event":"STOP"}\r\n'
        else:
            assert name == "qmp_capabilities"
        self.data += json.dumps({"return": reply, "id": packet["id"]}).encode() + b"\r\n"


class FirmwareScanoutTests(unittest.TestCase):
    def test_static_frame_is_preserved(self):
        from route_a_session_scanout import Capture
        with tempfile.TemporaryDirectory() as folder:
            calls = []
            capture = Capture(ScanoutPeer(calls, same=True), time.monotonic() + 5)
            capture.frame(Path(folder), final=False)
            calls.append("c")
            capture.frame(Path(folder), final=True)
            self.assertEqual(capture.compare()["changed_pixels"], 0)

    def test_qmp_rejects_errors_wrong_id_events_eof_and_timeout(self):
        from route_a_session_scanout import Capture
        for wire in (b"", b"[]\n", b'{"QMP":{}}\n{"id":1,"error":{}}\n',
                     b'{"QMP":{}}\n{"id":2,"return":{}}\n',
                     b'{"QMP":{}}\n{"id":true,"return":{}}\n',
                     b'{"QMP":{}}\n{"event":"STOP","id":1,"return":{}}\n',
                     b'{"QMP":{}}\n' + b'{"event":"STOP"}\n' * 64):
            peer = ScanoutPeer([])
            peer.data = wire
            peer.sendall = lambda _: None
            with self.subTest(size=len(wire)), self.assertRaises(ValueError):
                Capture(peer, time.monotonic() + 5)
        with self.assertRaisesRegex(ValueError, "timed out"):
            Capture(ScanoutPeer([]), time.monotonic() - 1)

    def test_qmp_requires_a_paused_console_and_exact_ppm_geometry(self):
        from route_a_session_scanout import Capture, HEADER, RAW_BYTES, pixels
        with tempfile.TemporaryDirectory() as folder:
            capture = Capture(ScanoutPeer(["c"]), time.monotonic() + 5)
            with self.assertRaisesRegex(ValueError, "paused"):
                capture.frame(Path(folder), final=False)
            path = Path(folder) / "wrong.ppm"
            with path.open("wb") as file:
                file.write(HEADER.replace(b"2944", b"2943"))
                file.truncate(len(HEADER) + RAW_BYTES)
            with self.assertRaisesRegex(ValueError, "geometry"):
                pixels(path)


class SeedAndReportTests(unittest.TestCase):
    def test_exact_seed_rebuilds_identical_adt_and_boot_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "seed.bin"
            original = bytes(range(256))
            path.write_bytes(original)
            seed, identity = M.read_seed(path)
            self.assertEqual(seed, original)
            self.assertEqual(identity, M.identity(path))
            contract = inputs()[2]["load_contract"]
            replay_adt = M.make_adt("cortex-a76", seed)
            original_adt = M.make_adt("cortex-a76", original)
            replay, _ = M.make_boot_args(contract, 0x50004000, 0x52000000, replay_adt, "-v")
            original_boot, _ = M.make_boot_args(contract, 0x50004000, 0x52000000, original_adt, "-v")
            self.assertEqual(replay_adt, original_adt)
            self.assertEqual(replay, original_boot)

    def test_wrong_size_symlink_directory_and_fifo_seeds_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            seed = root / "seed.bin"
            for size in (0, 255, 257):
                seed.write_bytes(bytes(size))
                with self.subTest(size=size), self.assertRaisesRegex(M.EntryError, "exactly 256"):
                    M.read_seed(seed)
            seed.write_bytes(bytes(256))
            link = root / "link.bin"
            link.symlink_to(seed)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            for path in (link, root, fifo):
                with self.subTest(path=path), self.assertRaisesRegex(M.EntryError, "regular input"):
                    M.read_seed(path)

    def run_report_fixture(self, root, *, snapshot=True, seed_file=True, adt=None,
                           mutate_seed=False, current_el=4, counter=None, partial=False,
                           clock_mode="host-virtual", qemu_driver=None, machine="virt", cpu=None,
                           physical_base=None, boot_args_pa=None, boot_el=8, changed_source=None,
                           payloads=False, mutate_payload=False, storage=None, mutate_storage=False,
                           native_devices=False, command_line="-v", owner_manifest=False,
                           mutate_owner_manifest=False, memory_profile=None, native_gicv3=False,
                           host_tool_timeout=None, timeout_calls=None, session=False, budget=60, scanout=False,
                           require_reply=False):
        """Exercise report/input invalidation with authored bytes and fake tools.

        Neither the compiler nor QEMU is executed. Real entry execution remains
        a separate external experiment, regardless of any fixture report flags.
        """
        folder = root / "inputs"
        folder.mkdir()
        kernel, image, loader_report, config = inputs(debugger_fixture(native_devices=native_devices))
        for name, data in (("kernel", kernel), ("image", image),
                           ("loader.json", json.dumps(loader_report).encode()),
                           ("config.json", json.dumps(config).encode()),
                           ("seed.bin", bytes(range(256))), ("tool", b"authored-tool-fixture")):
            (folder / name).write_bytes(data)
        args = SimpleNamespace(output=root / "out", kernel=folder / "kernel", loaded_image=folder / "image",
                               loader_report=folder / "loader.json", seed_file=folder / "seed.bin" if seed_file else None,
                               machine=machine, native_gicv3=native_gicv3, adt=adt, cpu=cpu, physical_base=physical_base, boot_args_pa=boot_args_pa,
                               command_line=command_line, timeout=10, debugger_snapshot=snapshot,
                               launchd_session=session, session_scanout=scanout, defer_report=scanout,
                               require_syslog_reply=require_reply,
                               tb371fc_native_devices=native_devices,
                               tb371fc_memory_profile=memory_profile,
                               clock_mode=clock_mode,
                               clang="fake-clang", linker="fake-linker", objcopy="fake-objcopy", qemu="fake-qemu")
        if host_tool_timeout is not None:
            args.host_tool_timeout = host_tool_timeout
        if payloads:
            args.ramdisk, args.trust_cache = folder / "owned-root.raw", folder / "owned-cache.bin"
            args.ramdisk.write_bytes(bytes(4096))
            args.trust_cache.write_bytes(b"opaque kernel-validated input")
        if storage is not None:
            args.ufs_lun0 = folder / "ufs-root.raw"
            data = bytearray(16384)
            data[32:36] = b"NXSB" if storage == "valid" else b"BAD!"
            struct.pack_into("<IQ", data, 36, 4096, 4)
            args.ufs_lun0.write_bytes(data)
        if owner_manifest:
            # Structural fixture only: no key, signing or authentication.
            args.owner_root_manifest = folder / "owned-root.manifest"
            envelope = bytearray(544 + 4 * 32)
            envelope[:8] = b"VROOT01\0"
            struct.pack_into("<4I2Q", envelope, 8, 1, 160, 4096, 0, 16384, 4)
            envelope[56:88] = bytes.fromhex(M.digest(args.ufs_lun0.read_bytes()))
            struct.pack_into("<Q", envelope, 152, 1)
            args.owner_root_manifest.write_bytes(envelope)
        observed = []
        actual_identity = M.identity
        def file_identity(path):
            result = actual_identity(path)
            if observed and changed_source == Path(path).name:
                result["sha256"] = "00" * 32
            return result
        def fake_tool(_, *, timeout=30):
            if timeout_calls is not None:
                timeout_calls.append(("version", timeout))
            path = folder / "tool"
            return str(path), {"invocation_path": str(path), "resolved_binary": M.identity(path), "version": "fixture"}
        def fake_compile(argv, **options):
            if timeout_calls is not None:
                timeout_calls.append(("entry-build", options["timeout"]))
            Path(argv[-1]).write_bytes(b"authored-trampoline-fixture")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        def fake_qemu(args, output, layout, symbols, image, strict, report):
            if timeout_calls is not None:
                timeout_calls.append(("guest", args.timeout))
            observed.append(True)
            report.update(qemu_kernel_entry_executed=True, qemu_early_cpu_entry_observed=True,
                          exception={"CurrentEL": current_el,
                                     "CNTFRQ": counter if counter is not None else
                                     (19200000 if machine == "tb371fc" else 62500000)})
            if machine == "tb371fc" and boot_el is not None:
                report["exception"]["BootEL"] = boot_el
            report["entry_observation"] = {
                "before_branch": {"pc": layout["entry_pa"], "x0": layout["boot_args_pa"], "cpsr": 5},
                "after_branch": {"pc": layout["entry_pa"] + 16, "x0": layout["boot_args_pa"], "cpsr": 5}}
            report["qemu"] = {"stop_reason": "first-exception"}
            if args.debugger_snapshot:
                peer = SnapshotRemote()
                if partial:
                    peer.values["sp"] = 0
                M.observe_debugger(peer, report["debugger_snapshot"]["target"], M.debugger_read_window(strict, layout), report["debugger_snapshot"])
                report["qemu_debugger_snapshot_verified"] = report["debugger_snapshot"]["verified"]
                report["qemu"]["stop_reason"] = "debugger-snapshot" if report["qemu_debugger_snapshot_verified"] else "debugger-snapshot-incomplete"
            if mutate_seed:
                (folder / "seed.bin").write_bytes(b"x" * 256)
            if mutate_payload:
                args.ramdisk.write_bytes(b"x" * 4096)
            if mutate_storage:
                with args.ufs_lun0.open("r+b") as disk:
                    disk.seek(4096)
                    disk.write(b"changed")
            if mutate_owner_manifest:
                with args.owner_root_manifest.open("r+b") as envelope:
                    envelope.seek(160)
                    envelope.write(b"x")
        with patch.object(M.loader, "CONFIG", folder / "config.json"), \
                patch.object(M, "identity", side_effect=file_identity), \
                patch.object(M, "select_tool", side_effect=fake_tool), \
                patch.object(M.subprocess, "run", side_effect=fake_compile), \
                patch.object(M, "run_qemu", side_effect=qemu_driver or fake_qemu):
            report = M.run(args, timeout_limit=budget)
        if scanout:
            self.assertFalse((args.output / "report.json").exists())
            self.assertEqual(args.output.stat().st_mode & 0o077, 0)
        else:
            self.assertEqual(report, json.loads((args.output / "report.json").read_text()))
        return report, observed

    SESSION_DATA = (
        b"ROUTE_A_SESSION_V1 probe=observed pid=28 syslogd=observed WindowServer=proxy\r\n"
        b"ROUTE_A_SESSION_V1 class=IOFramebuffer query=observed\n"
        b"ROUTE_A_SESSION_V1 class=IOMobileFramebuffer query=unavailable\n"
        b"ROUTE_A_SESSION_V1 class=IOSurfaceRoot query=absent\n"
        b"ROUTE_A_SESSION_V1 class=IOHIDSystem query=unrecognized\n"
        b"ROUTE_A_SESSION_V1 class=IOGPU query=absent\r\r\n")
    SESSION_OPTIONS = dict(machine="tb371fc", native_devices=True, storage="valid",
                           command_line="rd=ufs0 native-ufs-apfs-root=1", snapshot=False,
                           owner_manifest=True, session=True, budget=300)

    def test_session_parser_across_every_console_boundary(self):
        raw = b"boot log\n" + self.SESSION_DATA
        for i in range(len(raw)):
            sample = M.SessionSample()
            self.assertFalse(sample.feed(raw[:i]))
            self.assertTrue(sample.feed(raw[i:]))
            result = sample.finish()
            self.assertEqual(result["probe_pid"], 28)
            self.assertEqual(result["services"], {"syslogd": "observed", "WindowServer": "proxy"})
            self.assertEqual(result["registry"]["IOGPU"], "absent")

    def test_session_rejects_inconsistent_syslogd_samples(self):
        raw = self.SESSION_DATA.replace(b"proxy", b"proxy syslogd_config=reply pid_syslogd=3")
        for bad in (raw.replace(b"syslogd=observed", b"syslogd=proxy"),
                    raw.replace(b"=reply ", b"=ok "), raw.replace(b" pid_syslogd=3", b""),
                    *(raw.replace(b"pid_syslogd=3", b"pid_syslogd=" + p)
                      for p in (b"1", b"28", b"03", b"2147483648", b"3 pid_syslogd=3"))):
            with self.subTest(header=bad.splitlines()[0]), self.assertRaises(M.EntryError):
                M.SessionSample().feed(bad)

    def test_windowserver_pid_requires_distinct_process_and_syslog_query(self):
        legacy = self.SESSION_DATA.replace(b"proxy", b"observed syslogd_config=reply pid_syslogd=3")
        sample = M.SessionSample()
        self.assertTrue(sample.feed(legacy))
        self.assertNotIn("windowserver", sample.finish())
        raw = legacy.replace(b"pid_syslogd=3", b"pid_syslogd=3 pid_windowserver=22")
        for bad in (raw.replace(b"WindowServer=observed", b"WindowServer=proxy"),
                    raw.replace(b" syslogd_config=reply pid_syslogd=3", b""),
                    *(raw.replace(b"pid_windowserver=22", b"pid_windowserver=" + p)
                      for p in (b"1", b"28", b"3", b"022", b"2147483648", b"22 pid_windowserver=22"))):
            with self.subTest(header=bad.splitlines()[0]), self.assertRaises(M.EntryError):
                M.SessionSample().feed(bad)

    def test_session_handles_partial_unrelated_console_lines(self):
        sample = M.SessionSample()
        self.assertTrue(sample.feed(self.SESSION_DATA + b"ROUTE_A_DISP"))
        observed = sample.result()
        sample.feed(b"LAY_READY\n")
        self.assertEqual(observed, sample.finish())
        for i in (1, 65536, 65537):
            sample = M.SessionSample()
            data = b"x" * 65537 + b"\n"
            with self.assertRaisesRegex(M.EntryError, "excessive"):
                sample.feed(data[:i])
                sample.feed(data[i:])

    def test_session_rejects_ambiguous_missing_and_late_records(self):
        raw = self.SESSION_DATA
        for bad in (raw[:-1], raw + raw, raw + b"ROUTE_A_SESSION_V1 class=IO",
                    raw.replace(b"pid=28", b"pid=1"), raw.replace(b"pid=28", b"pid=2147483648"),
                    raw.replace(b"proxy", b"ok"), raw.replace(b"query=absent", b"query=running"),
                    raw.replace(b"IOFramebuffer", b"IOHIDSystem"), b"noise" + raw,
                    b"ROUTE_A_SESSION_V1 probe=error step=pid1\n", raw + b"ENTRY-PROBE: exception captured\n"):
            with self.subTest(length=len(bad)), self.assertRaises(M.EntryError):
                sample = M.SessionSample()
                sample.feed(bad)
                sample.finish()
        with patch.object(M, "MAX_LOG", len(raw)), self.assertRaisesRegex(M.EntryError, "limit"):
            M.SessionSample().feed(raw)

    PANIC = b"panic(cpu 0 caller 0xfffffff000ABC123): private panic detail"

    def test_session_panic_banner_across_chunk_boundaries(self):
        for banner in (self.PANIC, b"prefix panic(cpu 7 caller 0x0):\r\n"):
            for i in range(len(banner) + 1):
                sample = M.SessionSample()
                with self.subTest(i=i), self.assertRaisesRegex(M.EntryError, "panic banner"):
                    sample.feed(self.SESSION_DATA + banner[:i])
                    sample.feed(banner[i:])
                    sample.finish()
        for line in (b"panic log unavailable", b"panic(cpu count unknown)",
                     b"panic(cpu 1 caller 0xZZ):", b"panic(cpu 2 caller 0x0)"):
            sample = M.SessionSample()
            self.assertTrue(sample.feed(line + b"\n" + self.SESSION_DATA))
            self.assertEqual(sample.finish()["probe_pid"], 28)

    def test_session_admission_and_deadline(self):
        for change in (dict(budget=60), dict(owner_manifest=False), dict(snapshot=True)):
            with tempfile.TemporaryDirectory() as folder:
                report, started = self.run_report_fixture(Path(folder), **dict(self.SESSION_OPTIONS, **change))
                self.assertFalse(started)
                self.assertIn("launchd session requires", report["error"])
                self.assertNotIn("compile", report)
        with tempfile.TemporaryDirectory() as folder:
            serial = Path(folder) / "console"
            serial.write_bytes(self.SESSION_DATA)
            with self.assertRaisesRegex(M.EntryError, "timed out"):
                M.wait_session(SimpleNamespace(poll=lambda: None), serial, time.monotonic() - 1)
            with self.assertRaisesRegex(M.EntryError, "exited"):
                M.wait_session(SimpleNamespace(poll=lambda: 0), serial, time.monotonic() + 1)

    def test_session_observes_serial_and_rechecks_after_reaping(self):
        driver = M.run_qemu
        for fault in ("none", "late", "input", "error", "exit", "video", "damaged", "query", "old",
                      "panic", "panic-late", "panic-exit", "panic-exit-after-sample"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                calls = []
                serial = root / "out/serial.log"
                data = self.SESSION_DATA
                if fault in ("query", "input", "late"):
                    data = data.replace(b"proxy", b"proxy syslogd_config=reply pid_syslogd=3")
                video = fault in ("video", "damaged")
                panic = self.PANIC
                class Process:
                    pid, returncode = 123, None
                    def poll(self):
                        if fault == "panic-exit-after-sample" and sample_read and self.returncode is None:
                            with serial.open("ab") as stream:
                                stream.write(panic)
                            self.returncode = 1
                        return self.returncode
                    def terminate(self):
                        if fault == "damaged":
                            (serial.parent / "entry.ppm").write_bytes(b"changed")
                        if fault in ("late", "panic-late"):
                            with serial.open("ab") as stream:
                                stream.write(panic if fault == "panic-late" else data)
                        self.returncode = 0
                    def wait(self, timeout):
                        return self.returncode

                proc = Process()
                def resume(command):
                    self.assertEqual(command, "c")
                    calls.append(command)
                    serial.write_bytes(b"ENTRY-PROBE: CurrentEL=0x4\nENTRY-PROBE: BootEL=0x8\n"
                                       b"ENTRY-PROBE: CNTFRQ=0x124f800\n" +
                                       (b"ROUTE_A_SESSION_V1 probe=error step=child\n" if fault == "error" else data))
                    if fault == "input":
                        (root / "inputs/seed.bin").write_bytes(b"changed")
                    if fault in ("panic", "panic-exit"):
                        with serial.open("ab") as stream:
                            stream.write(panic)
                    if fault in ("exit", "panic-exit"):
                        proc.returncode = 1

                sample_read = False
                wait = M.wait_session
                def read_sample(*args):
                    nonlocal sample_read
                    observed = wait(*args)
                    sample_read = True
                    return observed

                connection = SimpleNamespace(connect=lambda _: None, close=lambda: None)
                options = dict(self.SESSION_OPTIONS, require_reply=fault in ("query", "old", "input", "late"),
                               scanout=video, memory_profile="896m-fb" if video else None)
                connections = [connection, ScanoutPeer(calls)] if video else [connection]
                with patch.object(M, "wait_session", side_effect=read_sample), \
                     patch.object(M.subprocess, "Popen", return_value=proc) as launch, \
                        patch.object(M.socket, "socket", side_effect=connections), \
                        patch.object(M, "Remote", return_value=SimpleNamespace(send=resume)), \
                        patch.object(M, "observe_entry", return_value={}):
                    report, _ = self.run_report_fixture(root, qemu_driver=driver, **options)
                expected = ["qmp_capabilities", "query-status", "screendump", "c",
                            "query-status", "stop", "query-status", "screendump"] if video else ["c"]
                self.assertEqual(calls, expected, report.get("error"))
                self.assertTrue(report["qemu"]["reaped"])
                self.assertEqual(report["qemu"]["panic_banner_observed"], fault.startswith("panic"))
                if fault.startswith("panic"):
                    expected_error = "exited" if fault == "panic-exit" else "panic banner"
                    if fault == "panic-exit-after-sample":
                        expected_error = "session QEMU did not stop cleanly"
                        self.assertEqual(report["qemu"]["stop_reason"], "qemu-exit")
                        self.assertEqual(report["qemu"]["exit_code"], 1)
                    self.assertIn(expected_error, report["error"])
                    self.assertNotIn("private panic detail", json.dumps(report))
                self.assertFalse(report["os_boot_verified"])
                argv = launch.call_args.args[0]
                self.assertNotIn("-d", argv)
                self.assertNotIn("-D", argv)
                self.assertEqual(argv.count("-blockdev"), 2)
                self.assertEqual("-qmp" in argv, video)
                if video:
                    self.assertEqual(argv[argv.index("-qmp") + 1],
                                     f"unix:{root / 'out' / 'qmp.sock'},server=on,wait=off")
                if fault == "old":
                    self.assertIn("missing syslogd config reply", report["error"])
                if fault in ("none", "video", "query"):
                    if fault == "query":
                        self.assertEqual(report["launchd_session"]["syslogd_config"],
                                         {"pid": 3, "reply_observed": True})
                    self.assertEqual(report["status"], "launchd_session_sample_observed", report.get("error"))
                    if video:
                        frames = report["launchd_session"]["firmware_scanout"]
                        self.assertEqual(frames["changed_pixels"], 2)
                        self.assertNotEqual(frames["entry_rgb_sha256"], frames["session_rgb_sha256"])
                    self.assertEqual(report["launchd_session"]["services"]["WindowServer"], "proxy")
                else:
                    self.assertEqual(report["status"], "failed")
                    self.assertNotIn("launchd_session", report)

    def test_host_tool_budget_reaches_all_setup_commands_without_changing_guest_budget(self):
        for selected in (None, 0.5, 600):
            expected = 30 if selected is None else selected
            with self.subTest(selected=selected), tempfile.TemporaryDirectory() as folder:
                calls = []
                report, observed = self.run_report_fixture(Path(folder), host_tool_timeout=selected,
                                                            timeout_calls=calls)
                self.assertEqual(observed, [True])
                self.assertEqual(calls, [("version", expected)] * 4 + [("entry-build", expected)] * 3 + [("guest", 10)])
                self.assertEqual(report["host_tool_budget"]["requested_seconds"], expected)
                self.assertEqual(report["host_tool_budget"]["limit_seconds"], 600)
                self.assertTrue(report["host_tool_budget"]["per_command"])
                self.assertEqual([c["timeout_seconds"] for c in report["compile"]], [expected] * 3)
                self.assertEqual(report["observation_budget"]["requested_seconds"], 10)
                self.assertEqual(report["observation_budget"]["limit_seconds"], 60)

    def test_invalid_programmatic_host_budget_fails_before_tool_or_guest_launch(self):
        for selected in (0, 0.499, 600.001, float("nan"), float("inf"), True, "600"):
            with self.subTest(selected=selected), tempfile.TemporaryDirectory() as folder:
                calls = []
                report, observed = self.run_report_fixture(Path(folder), host_tool_timeout=selected,
                                                            timeout_calls=calls)
                self.assertEqual(report["status"], "failed")
                self.assertIn("host tool timeout", report["error"])
                self.assertEqual(calls, [])
                self.assertEqual(observed, [])
                self.assertFalse(report["qemu_kernel_entry_executed"])

    def test_firmware_payloads_are_pinned_and_changes_invalidate_execution(self):
        for machine, native in (("virt", False), ("tb371fc", False), ("tb371fc", True)):
            for changed in (False, True):
                with self.subTest(machine=machine, native=native, changed=changed), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    report, observed = self.run_report_fixture(root, machine=machine, native_gicv3=native,
                                                               payloads=True, mutate_payload=changed)
                    self.assertEqual(observed, [True])
                    self.assertEqual([p["name"] for p in report["layout"]["firmware_payloads"]], ["TrustCache", "RAMDisk"])
                    self.assertTrue(any(x["path"] == str(root / "inputs/owned-cache.bin") for x in report["inputs"]))
                    self.assertEqual(report["qemu_kernel_entry_executed"], not changed)
                    self.assertEqual(report["input_recheck"]["unchanged"], not changed)
                    boot = (root / "out/boot-args.bin").read_bytes()
                    tree_size, = struct.unpack_from("<I", boot, 0x68)
                    tree, consumed = parse_adt(boot[0x1000:0x1000 + tree_size])
                    self.assertEqual(consumed, tree_size)
                    chosen = next(n for n in tree["children"] if n["properties"]["name"] == b"chosen\0")
                    memory_map = next(n for n in chosen["children"] if n["properties"]["name"] == b"memory-map\0")
                    first = M.BOOT_SIZE + (0x92000000 if machine == "tb371fc" else 0x52000000)
                    self.assertEqual(struct.unpack("<QQ", memory_map["properties"]["TrustCache"]),
                                     (first, len(b"opaque kernel-validated input")))
                    self.assertEqual(struct.unpack("<QQ", memory_map["properties"]["RAMDisk"]),
                                     (first + 0x4000, 4096))
                    command_line = boot[0x6c:].split(b"\0", 1)[0]
                    self.assertEqual(command_line, b"-v armcpu-skip-gic=1" if native else b"-v")

    def test_board_payloads_require_the_selected_synthetic_adt(self):
        with tempfile.TemporaryDirectory() as folder:
            report, observed = self.run_report_fixture(Path(folder), machine="tb371fc",
                payloads=True, seed_file=False, adt="none")
            self.assertEqual(observed, [])
            self.assertEqual(report["status"], "failed")
            self.assertIn("selected machine's synthetic ADT", report["error"])
            self.assertNotIn("compile", report)

    def test_ufs_root_is_a_pinned_readonly_block_input_outside_firmware_ram(self):
        for changed in (False, True):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                report, observed = self.run_report_fixture(root, machine="tb371fc",
                    native_devices=True, storage="valid", mutate_storage=changed,
                    command_line="rd=ufs0 native-ufs-apfs-root=1")
                self.assertEqual(observed, [True])
                disk, = report["layout"]["storage_devices"]
                self.assertEqual((disk["lun"], disk["logical_block_size"], disk["read_only"]),
                                 (0, 4096, True))
                self.assertEqual(report["layout"]["firmware_payloads"], [])
                self.assertEqual(disk["path"], str(root / "inputs/ufs-root.raw"))
                self.assertTrue(any(x["path"] == disk["path"] for x in report["inputs"]))
                self.assertEqual(report["input_recheck"]["unchanged"], not changed)
                self.assertEqual(report["qemu_kernel_entry_executed"], not changed)

    def test_ufs_root_conflicts_and_invalid_container_fail_before_any_launch(self):
        base = dict(machine="tb371fc", native_devices=True, storage="valid",
                    command_line="rd=ufs0 native-ufs-apfs-root=1")
        for change in ({"machine": "virt"}, {"native_devices": False}, {"payloads": True},
                       {"storage": "bad"}, {"command_line": "rd=ufs0"},
                       {"command_line": "rd=ufs0 native-ufs-apfs-root=1 rd=md0"},
                       {"command_line": "rd=ufs0 native-ufs-apfs-root=1 native-ufs-apfs-root=0"}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as folder:
                report, observed = self.run_report_fixture(Path(folder), **dict(base, **change))
                self.assertEqual(observed, [])
                self.assertEqual(report["status"], "failed")
                self.assertNotIn("compile", report)
                self.assertNotIn("qemu", report)

    def test_ufs_launcher_makes_both_block_nodes_readonly(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            args = SimpleNamespace(machine="tb371fc", cpu=None, clock_mode="instruction-4ns",
                                   qemu="authored-test-tool", loaded_image=root / "kernel.raw", timeout=1)
            disk = {"path": str(root / "root.raw"), "lun": 0, "read_only": True}
            layout = {"physical_base": 0x90004000, "boot_args_pa": 0x92000000,
                      "storage_devices": [disk]}
            process = SimpleNamespace(pid=1234, returncode=1, poll=lambda: 1)
            connection = SimpleNamespace(close=lambda: None)
            report = {}
            with patch.object(M.subprocess, "Popen", return_value=process) as launch, \
                    patch.object(M.socket, "socket", return_value=connection):
                with self.assertRaisesRegex(M.EntryError, "exited before debugger attachment"):
                    M.run_qemu(args, root, layout, {}, b"", {}, report)
            argv = launch.call_args.args[0]
            nodes = [json.loads(argv[i + 1]) for i, value in enumerate(argv) if value == "-blockdev"]
            self.assertEqual([node["driver"] for node in nodes], ["file", "raw"])
            self.assertTrue(all(node["read-only"] is True for node in nodes))
            self.assertEqual(nodes[0]["filename"], disk["path"])
            self.assertEqual(nodes[1]["file"], nodes[0]["node-name"])
            self.assertIn("ufs-lu,bus=ufs0,drive=ufs-disk0,lun=0", argv)
            self.assertIn("ufs-embedded-ref-clock=on", argv[argv.index("-M") + 1])

    def test_tb371fc_defaults_bind_firmware_helpers_and_actual_board_layout(self):
        with tempfile.TemporaryDirectory() as folder:
            report, observed = self.run_report_fixture(Path(folder), machine="tb371fc")
            self.assertEqual(observed, [True])
            self.assertEqual(report["status"], "qemu_debugger_snapshot_observed")
            self.assertTrue(report["tb371fc_primary_entry_verified"])
            self.assertEqual(report["machine"], "tb371fc")
            self.assertEqual(report["adt"]["kind"], "tb371fc")
            self.assertEqual(report["adt"]["bytes"], 10352)
            self.assertEqual(report["layout"]["physical_base"], "0x90004000")
            self.assertEqual(report["layout"]["boot_args_pa"], "0x92000000")
            self.assertEqual(report["layout"]["ram_base"], "0x80000000")
            self.assertEqual((report["layout"]["modeled_cpus"], report["layout"]["boot_cpus"]), (8, 1))
            self.assertEqual((report["exception"]["BootEL"], report["exception"]["CurrentEL"],
                              report["exception"]["CNTFRQ"]), ("0x8", "0x4", 19200000))
            for name in ("route_a_qemu_platform.py", "route_a_tb371fc_boot.py", "route_a_tb371fc_nvram.py"):
                self.assertIn(M.identity(ROOT / "scripts" / name), report["inputs"])
            self.assertIn(str(ROOT / "scripts/route_a_tb371fc_entry/entry.S"), report["compile"][0]["argv"])
            self.assertIn("-DBOOT_ARGS_PA=2449473536", report["compile"][0]["argv"])
            for flag in ("smp_boot_verified", "native_kernel_console_verified"):
                self.assertFalse(report["layout"][flag])
            for flag in ("board_adt_verified", "tb371fc_kernel_qualified", "os_boot_verified"):
                self.assertFalse(report[flag])

    def test_machine_conflicts_are_rejected_before_compilation_and_qemu(self):
        for changes in ({"machine": "other"}, {"machine": "tb371fc", "cpu": "cortex-a76"},
                        {"machine": "tb371fc", "adt": "qemu-virt"}, {"adt": "tb371fc"},
                        {"machine": "tb371fc", "physical_base": 0x50004000},
                        {"machine": "tb371fc", "boot_args_pa": 0x52000000},
                        {"machine": "tb371fc", "physical_base": 0x87004000},
                        {"cpu": "max,pauth=on"}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as folder:
                report, observed = self.run_report_fixture(Path(folder), **changes)
                self.assertEqual(observed, [])
                self.assertEqual(report["status"], "failed")
                self.assertNotIn("compile", report)
                self.assertNotIn("qemu", report)
                self.assertFalse(report["tb371fc_primary_entry_verified"])

    def test_tb371fc_firmware_el_and_frequency_remain_required(self):
        for changes in ({"boot_el": None}, {"boot_el": 4}, {"current_el": 8}, {"counter": 62500000}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as folder:
                report, _ = self.run_report_fixture(Path(folder), machine="tb371fc", **changes)
                self.assertEqual(report["status"], "failed")
                self.assertFalse(report["tb371fc_primary_entry_verified"])
                self.assertFalse(report["qemu_debugger_snapshot_verified"])
                self.assertFalse(report["debugger_snapshot"]["verified"])

    def test_tb371fc_helper_changes_revoke_all_qualified_observations(self):
        for name in ("route_a_qemu_platform.py", "route_a_tb371fc_boot.py", "route_a_tb371fc_nvram.py"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                report, _ = self.run_report_fixture(Path(folder), machine="tb371fc", changed_source=name)
                self.assertEqual(report["status"], "failed")
                self.assertEqual(report["input_recheck"]["changed_paths"], [str(ROOT / "scripts" / name)])
                for flag in ("qemu_kernel_entry_executed", "qemu_early_cpu_entry_observed",
                             "qemu_debugger_snapshot_verified", "tb371fc_primary_entry_verified"):
                    self.assertFalse(report[flag])

    def test_automatic_virt_defaults_preserve_explicit_legacy_firmware_inputs(self):
        records = []
        for changes in ({}, {"adt": "qemu-virt", "cpu": "cortex-a76", "physical_base": 0x50004000,
                             "boot_args_pa": 0x52000000}):
            with tempfile.TemporaryDirectory() as folder:
                report, _ = self.run_report_fixture(Path(folder), **changes)
                self.assertEqual(report["status"], "qemu_debugger_snapshot_observed")
                self.assertFalse(report["tb371fc_primary_entry_verified"])
                records.append({Path(item["path"]).name: (item["size"], item["sha256"])
                                for item in report["generated_inputs"]})
        self.assertEqual(records[0], records[1])

    def test_tb371fc_launch_uses_fixed_cpus_sources_and_loader_addresses(self):
        # The real argv/teardown path runs against authored process and GDB
        # facades. It does not execute or qualify a real guest.
        actual_driver = M.run_qemu
        for payloads in (False, True):
            with self.subTest(payloads=payloads), tempfile.TemporaryDirectory() as folder:
                peer, launched = SnapshotRemote(), []
                class Process:
                    pid, returncode = 1234, None
                    def poll(self): return self.returncode
                    def terminate(self): self.returncode = 0
                    def wait(self, timeout): return self.returncode
                def launch(argv, **_):
                    launched.append(list(argv))
                    serial = Path(argv[argv.index("-serial") + 1].removeprefix("file:"))
                    serial.write_text("ENTRY-PROBE: BootEL=0x8\nENTRY-PROBE: CurrentEL=0x4\n"
                                      "ENTRY-PROBE: CNTFRQ=0x124f800\n")
                    return Process()
                def remote(connection, deadline, *_):
                    peer.deadline = deadline
                    return peer
                connection = SimpleNamespace(connect=lambda _: None, close=lambda: None)
                with patch.object(M.subprocess, "Popen", side_effect=launch), \
                        patch.object(M.socket, "socket", return_value=connection), \
                        patch.object(M, "Remote", side_effect=remote), \
                        patch.object(M, "observe_entry", return_value={"fixture": True}):
                    report, _ = self.run_report_fixture(Path(folder), machine="tb371fc", adt="tb371fc",
                                                        clock_mode="instruction-1ns", qemu_driver=actual_driver,
                                                        native_gicv3=payloads, payloads=payloads)
                self.assertEqual(report["status"], "qemu_debugger_snapshot_observed")
                self.assertEqual(len(launched), 1)
                argv = launched[0]
                self.assertEqual(argv, report["qemu"]["argv"])
                self.assertEqual(argv[argv.index("-M") + 1], "tb371fc,kernel-load-base=0x80000000")
                self.assertEqual(argv[argv.index("-smp") + 1], "8")
                self.assertEqual(argv[argv.index("-m") + 1], "512")
                self.assertNotIn("-cpu", argv)
                self.assertEqual(argv[argv.index("-icount") + 1], "shift=0,align=off,sleep=on")
                loaders = [argv[index + 1] for index, arg in enumerate(argv) if arg == "-device"]
                self.assertEqual(len(loaders), 4 if payloads else 2)
                self.assertTrue(loaders[0].endswith(",addr=0x90004000,force-raw=on"))
                self.assertTrue(loaders[1].endswith(",addr=0x92000000,force-raw=on"))
                if payloads:
                    self.assertTrue(loaders[2].endswith(",addr=0x92008000,force-raw=on"))
                    self.assertTrue(loaders[3].endswith(",addr=0x9200c000,force-raw=on"))
                self.assertEqual((report["qemu"]["modeled_cpus"], report["qemu"]["boot_cpus"]), (8, 1))
                self.assertEqual(report["qemu"]["cpu"], "cortex-a55")

    def test_seed_is_a_protected_input_and_snapshot_addresses_are_exact_strings(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report, observed = self.run_report_fixture(root)
            self.assertEqual(observed, [True])
            self.assertEqual(report["status"], "qemu_debugger_snapshot_observed")
            self.assertTrue(report["qemu_debugger_snapshot_verified"])
            self.assertIn(M.identity(root / "inputs/seed.bin"), report["inputs"])
            self.assertEqual(report["random_seed"]["sha256"], M.digest(bytes(range(256))))
            self.assertEqual(report["layout"]["device_tree_va"], "0xfffffff009001000")
            self.assertEqual(report["debugger_snapshot"]["registers"]["pc"], hex(FIXTURE.BASE + 0x2040))
            self.assertFalse(report["runtime_kernel_slide_verified"])
            self.assertFalse(report["board_adt_verified"])
            self.assertFalse(report["tb371fc_kernel_qualified"])
            self.assertFalse(report["os_boot_verified"])

    def test_seed_change_invalidates_all_execution_and_snapshot_gates(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report, _ = self.run_report_fixture(root, mutate_seed=True)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["input_recheck"]["changed_paths"], [str(root / "inputs/seed.bin")])
            for flag in ("qemu_kernel_entry_executed", "qemu_early_cpu_entry_observed", "qemu_debugger_snapshot_verified"):
                self.assertFalse(report[flag])
            self.assertFalse(report["debugger_snapshot"]["verified"])
            self.assertEqual(report["debugger_snapshot"]["status"], "invalidated-input-change")
            self.assertEqual(len(report["debugger_snapshot"]["registers"]), 34)

    def test_post_observation_el_or_counter_failure_revokes_snapshot_success(self):
        for changes in ({"current_el": 0}, {"counter": 1}):
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as folder:
                report, _ = self.run_report_fixture(Path(folder), **changes)
                self.assertEqual(report["status"], "failed")
                self.assertFalse(report["qemu_debugger_snapshot_verified"])
                self.assertFalse(report["debugger_snapshot"]["verified"])
                self.assertEqual(report["debugger_snapshot"]["status"], "invalidated-diagnostic-failure")
                self.assertTrue(report["debugger_snapshot"]["registers_captured"])

    def test_partial_snapshot_returns_failure_and_preserves_entry_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            report, _ = self.run_report_fixture(Path(folder), partial=True)
            self.assertEqual(report["status"], "failed")
            self.assertFalse(report["qemu_debugger_snapshot_verified"])
            self.assertTrue(report["qemu_kernel_entry_executed"])
            self.assertEqual(report["debugger_snapshot"]["status"], "partial")

    def test_seed_without_adt_is_rejected_before_emulator_stage(self):
        with tempfile.TemporaryDirectory() as folder:
            report, observed = self.run_report_fixture(Path(folder), adt="none")
            self.assertEqual(observed, [])
            self.assertEqual(report["status"], "failed")
            self.assertIn("seed file requires", report["error"])
            self.assertFalse(report["qemu_debugger_snapshot_verified"])

    def test_default_report_keeps_entry_status_and_legacy_fields_without_snapshot(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(M, "debugger_target", side_effect=AssertionError("opt-in resolver called by default")):
            report, _ = self.run_report_fixture(Path(folder), snapshot=False, seed_file=False)
            self.assertEqual(report["status"], "qemu_entry_observed")
            self.assertNotIn("debugger_snapshot", report)
            self.assertNotIn("address_encoding", report)
            self.assertIsInstance(report["layout"]["device_tree_va"], int)
            self.assertEqual(report["random_seed"]["source"], "generated")


    def test_unknown_clock_mode_is_rejected_before_any_emulator_stage(self):
        with tempfile.TemporaryDirectory() as folder:
            report, observed = self.run_report_fixture(Path(folder), clock_mode="auto")
            self.assertEqual(observed, [])
            self.assertEqual(report["status"], "failed")
            self.assertIn("unsupported clock mode", report["error"])
            self.assertNotIn("qemu", report)
            self.assertFalse(report["qemu_debugger_snapshot_verified"])

    def test_clock_report_matches_actual_launch_and_preserves_generated_input_identity(self):
        # Exercise the real launcher/report path while replacing the process,
        # socket and target peer. This does not launch QEMU or any compiler.
        actual_driver = M.run_qemu
        records = []
        class Process:
            pid, returncode = 1234, None
            def poll(self):
                return self.returncode
            def terminate(self):
                self.returncode = 0
            def wait(self, timeout):
                return self.returncode
        for mode in ("host-virtual", "instruction-1ns", "instruction-4ns"):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                peer = SnapshotRemote()
                launched = []
                def launch(argv, **_):
                    launched.append(list(argv))
                    serial = Path(argv[argv.index("-serial") + 1].removeprefix("file:"))
                    serial.write_text("ENTRY-PROBE: CurrentEL=0x4\nENTRY-PROBE: CNTFRQ=0x3b9aca0\n")
                    return Process()
                def remote(connection, deadline, *_):
                    peer.deadline = deadline
                    return peer
                connection = SimpleNamespace(connect=lambda _: None, close=lambda: None)
                observed_entry = {"before_branch": {"pc": peer.layout["entry_pa"], "x0": 0x52000000, "cpsr": 5},
                                  "after_branch": {"pc": peer.layout["entry_pa"] + 16, "x0": 0x52000000, "cpsr": 5}}
                with patch.object(M.subprocess, "Popen", side_effect=launch), \
                        patch.object(M.socket, "socket", return_value=connection), \
                        patch.object(M, "Remote", side_effect=remote), \
                        patch.object(M, "observe_entry", return_value=observed_entry):
                    report, _ = self.run_report_fixture(root, clock_mode=mode, qemu_driver=actual_driver)
                self.assertEqual(report["status"], "qemu_debugger_snapshot_observed")
                self.assertEqual(len(launched), 1)
                self.assertEqual(report["qemu"]["argv"], launched[0])
                self.assertEqual(report["qemu"]["clock_mode"], mode)
                argv = launched[0]
                icount = [argv[i + 1] for i, value in enumerate(argv) if value == "-icount"]
                self.assertEqual(icount, [] if mode == "host-virtual" else
                                 ["shift=" + ("2" if mode == "instruction-4ns" else "0") + ",align=off,sleep=on"])
                self.assertEqual(report["qemu"]["icount"], icount[0] if icount else None)
                if icount:
                    at = argv.index("-icount")
                    argv = argv[:at] + argv[at + 2:]
                records.append(([value.replace(str(root), "<fixture>") for value in argv],
                                {Path(item["path"]).name: (item["size"], item["sha256"])
                                 for item in report["generated_inputs"]}))
        self.assertEqual(records[0], records[1])
        self.assertEqual(records[0], records[2])


class EvidenceTests(unittest.TestCase):
    def test_tool_version_default_and_explicit_budgets_reach_real_subprocess(self):
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder) / "version-tool"
            tool.write_text('#!/bin/sh\n[ "$1" = "--version" ] || exit 42\nprintf "authored version\\n"\n')
            tool.chmod(0o755)
            actual_run = M.subprocess.run
            for options, expected in (({}, 30), ({"timeout": 600}, 600)):
                with self.subTest(options=options), patch.object(M.subprocess, "run", wraps=actual_run) as command:
                    invocation, record = M.select_tool(str(tool), **options)
                    self.assertEqual(invocation, str(tool))
                    self.assertEqual(record["version"], "authored version\n")
                    command.assert_called_once_with([str(tool), "--version"], capture_output=True, timeout=expected)
            with patch.object(M.subprocess, "run") as command:
                for selected in (None, True, 0, 601, float("nan"), float("inf")):
                    with self.subTest(selected=selected), self.assertRaises(M.EntryError):
                        M.select_tool(str(tool), timeout=selected)
                command.assert_not_called()

    def test_multicall_tool_keeps_selected_symlink_basename(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            binary = root / "multicall"
            binary.write_text('#!/bin/sh\ncase "$0" in */ld.lld) echo "test LLD";; *) exit 42;; esac\n')
            binary.chmod(0o755)
            selected = root / "ld.lld"
            selected.symlink_to(binary.name)
            invocation, record = M.select_tool(str(selected))
            self.assertEqual(invocation, str(selected))
            self.assertEqual(record["invocation_path"], str(selected))
            self.assertEqual(record["resolved_binary"]["path"], str(binary))
            self.assertEqual(record["resolved_binary"]["sha256"], M.digest(binary.read_bytes()))
            self.assertEqual(record["version"], "test LLD\n")
            with self.assertRaisesRegex(M.EntryError, "version check failed"):
                M.select_tool(str(binary))

    def test_uart_intent_does_not_establish_instruction_execution(self):
        kernel, image, report, config = inputs()
        strict, _ = M.validate_inputs(kernel, image, report, config)
        _, layout = M.make_boot_args(report["load_contract"], 0x50004000, 0x52000000, b"", "")
        result = M.exception_summary("", "ENTRY-PROBE: entering unchanged kernel\r\n", strict, image, layout)
        self.assertFalse(result["exception_observed"])
        self.assertNotIn("qemu_kernel_entry_executed", result)

    def test_physical_fault_maps_to_real_candidate_instruction(self):
        kernel, image, report, config = inputs()
        strict, symbols = M.validate_inputs(kernel, image, report, config)
        _, layout = M.make_boot_args(report["load_contract"], 0x50004000, 0x52000000, b"", "")
        trace = f"Taking exception 1 [Undefined Instruction]\n...with ELR 0x{layout['entry_pa']:x}\n"
        result = M.exception_summary(trace, "", strict, image, layout)
        self.assertEqual(result["first_exception"], {"number": 1, "description": "Undefined Instruction", "cpu": None})
        self.assertEqual(result["fault_va"], symbols["entry"]["value"])
        self.assertEqual(result["fault_address_space"], "kernel-physical")
        self.assertEqual(result["fault_opcode"], "0x14000004")

    def test_vendored_source_identity_matches_manifest(self):
        manifest = json.loads((M.SOURCES / "sources.json").read_text())
        self.assertEqual(manifest["commit"], "8542980d02b4d2cc5c32ee3542de1760b2562aac")
        for record in manifest["files"]:
            M.loader.verify_bytes((M.SOURCES / record["path"]).read_bytes(), record, record["path"])


if __name__ == "__main__":
    unittest.main()
