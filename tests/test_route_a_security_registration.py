"""Authored GDB transcripts for registration evidence, not guest execution."""
from pathlib import Path
import struct
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import probe_route_a_fileset_entry as adapter
import probe_route_a_qemu_entry as entry
import route_a_fileset_image as image
import route_a_security_registration as security
from test_route_a_fileset_collection import entry as member_entry, write_header, BASE


def segment(name, offset, size, protection, section=None):
    raw = struct.pack("<II16s4Q4I", 0x19, 152 if section else 72, name,
                      BASE + offset, size, offset, size, protection, protection, int(bool(section)), 0)
    if section:
        flags = 0x80000400 if section == b"__text" else 0
        raw += struct.pack("<16s16s2Q8I", section, name, BASE + offset, size,
                           offset, 3, 0, 0, flags, 0, 0, 0)
    return raw


def fixture():
    data = bytearray(0xb000)
    names = (security.NATIVE, security.IMAGE4, security.AMFI)
    root_commands = [segment(b"__PRELINK_TEXT", 0, 0x4000, 1),
                     segment(b"__TEXT_EXEC", 0x4000, 0x3000, 5),
                     segment(b"__DATA_CONST", 0x7000, 0x3000, 3),
                     segment(b"__LINKEDIT", 0xa000, 0x1000, 1)]
    root_commands += [member_entry(name, (index + 1) * 0x1000) for index, name in enumerate(names)]
    write_header(data, 0, 12, root_commands)
    for index in range(3):
        at, code, const = (index + 1) * 0x1000, (index + 4) * 0x1000, (index + 7) * 0x1000
        commands = [segment(b"__TEXT", at, 0x1000, 1),
                    segment(b"__TEXT_EXEC", code, 0x1000, 5, b"__text"),
                    segment(b"__DATA_CONST", const, 0x1000, 3, b"__const")]
        write_header(data, at, 2 if index == 0 else 11, commands)
        data[code:code + 0x1000] = struct.pack("<I", 0xd503201f) * 1024
    struct.pack_into("<Q", data, 0x8000, 7)
    struct.pack_into("<Q", data, 0x9000, 9)
    struct.pack_into("<Q", data, 0x7800, 9)
    records = [dict(name=name, value=BASE + 0x4000 + index * 4, n_type=0xf, n_sect=1)
               for index, name in enumerate(security.FUNCTIONS)]
    records += [dict(name=name, value=BASE + 0x7000 + index * 8, n_type=0xf, n_sect=2)
                for index, name in enumerate(security.CELLS)]
    root = image.header(data)
    native = image.member(data, root, security.NATIVE)
    return data, root, native, records


class Remote:
    def __init__(self, data):
        self.data = bytearray(data)
        self.deadline = time.monotonic() + 60
        self.commands, self.installed = [], set()
        self.registers = {0: 0, 30: 0, 32: 0, 33: 5}

    def stop(self, pc, *, argument=0, returning=0):
        self.registers.update({0: argument, 30: returning, 32: pc})

    def pointer(self, address, value):
        struct.pack_into("<Q", self.data, address - BASE, value)

    def request(self, command):
        self.commands.append(command)
        if command.startswith(("Z1,", "z1,")):
            address = int(command.split(",")[1], 16)
            if command[0] == "Z":
                if address in self.installed:
                    raise AssertionError("double installation")
                self.installed.add(address)
            else:
                self.installed.remove(address)
            return "OK"
        if command.startswith("p"):
            number = int(command[1:], 16)
            return self.registers[number].to_bytes(4 if number == 33 else 8, "little").hex()
        if command.startswith("m"):
            address, size = (int(value, 16) for value in command[1:].split(","))
            if not BASE <= address < address + size <= BASE + len(self.data):
                return "E01"
            return self.data[address - BASE:address - BASE + size].hex()
        if command == "s":
            self.registers[32] += 4
            return "T05"
        raise AssertionError("unexpected or writing debugger request: " + command)


class SecurityRegistration(unittest.TestCase):
    def setUp(self):
        data, root, native, records = fixture()
        self.contract = security.Contract(bytes(data), root, native, records)
        self.remote = Remote(data)
        self.report = {}
        self.observer = security.Observer(self.contract, (BASE, BASE + len(data)), self.report)
        self.observer.install(self.remote)

    def consume(self, name=None, *, pc=None, argument=0, returning=0):
        pc = self.contract.symbols[name] if name else pc
        self.remote.stop(pc, argument=argument, returning=returning)
        return self.observer.consume(self.remote, pc)

    def register_image4(self):
        self.consume("_img4_interface_register", argument=BASE + 0x8000, returning=BASE + 0x5020)
        self.remote.pointer(self.contract.symbols["_img4if"], BASE + 0x8000)
        self.consume(pc=BASE + 0x5020)

    def test_call_alone_cannot_claim_registration_then_actual_publication_and_return_can(self):
        self.consume("_img4_interface_register", argument=BASE + 0x8000, returning=BASE + 0x5020)
        self.assertFalse(self.report["image4_registration_observed"])
        self.assertEqual(len(self.report["events"]), 1)
        self.remote.pointer(self.contract.symbols["_img4if"], BASE + 0x8000)
        self.consume(pc=BASE + 0x5020)
        self.assertTrue(self.report["image4_registration_observed"])
        self.assertFalse(self.report["trust_cache_runtime_init_return_observed"])
        self.observer.cleanup(self.remote)
        self.assertFalse(self.remote.installed)
        self.assertTrue(self.report["breakpoints_removed"])
        self.assertNotIn("g", self.remote.commands)

    def test_return_without_publication_retains_failed_event_and_never_claims_success(self):
        self.consume("_img4_interface_register", argument=BASE + 0x8000, returning=BASE + 0x5020)
        with self.assertRaisesRegex(entry.EntryError, "did not publish"):
            self.consume(pc=BASE + 0x5020)
        self.assertFalse(self.report["image4_registration_observed"])
        self.assertEqual(self.report["events"][-1]["interfaces"]["_img4if"], "0x0")
        self.assertFalse(self.report["events"][-1]["verified"])
        self.observer.cleanup(self.remote)
        self.assertFalse(self.remote.installed)

    def test_image4_argument_cannot_use_another_provider_or_code_as_its_table(self):
        for pointer in (BASE + 0x9000, BASE + 0x5000):
            with self.subTest(pointer=pointer), self.assertRaises(entry.EntryError):
                self.consume("_img4_interface_register", argument=pointer, returning=BASE + 0x5020)
        self.assertFalse(self.report["image4_registration_observed"])
        self.assertFalse(any(command.startswith("m" + format(BASE + 0x9000, "x"))
                             for command in self.remote.commands))

    def test_return_pointer_must_be_a_real_member_code_section(self):
        with self.assertRaisesRegex(entry.EntryError, "no unique member section"):
            self.consume("_img4_interface_register", argument=BASE + 0x8000, returning=BASE + 0x8010)
        self.assertNotIn(BASE + 0x8010, self.remote.installed)
        self.assertEqual(self.report["events"][0]["return_address"], hex(BASE + 0x8010))

    def test_amfi_copy_and_trust_cache_return_have_separate_observations(self):
        self.register_image4()
        self.consume("_amfi_interface_register", argument=BASE + 0x9000, returning=BASE + 0x6020)
        self.remote.pointer(self.contract.symbols["_amfi"], BASE + 0x7800)
        self.consume(pc=BASE + 0x6020)
        self.assertTrue(self.report["amfi_registration_return_observed"])
        self.consume("_trust_cache_runtime_init", returning=BASE + 0x4040)
        self.assertTrue(self.report["interfaces_available_at_trust_cache"])
        self.assertFalse(self.report["trust_cache_runtime_init_return_observed"])
        self.consume(pc=BASE + 0x4040)
        self.assertTrue(self.report["trust_cache_runtime_init_return_observed"])
        self.assertEqual(self.report["status"], "trust_cache_initializer_returned")

    def test_image4_success_survives_later_amfi_failure(self):
        self.register_image4()
        with self.assertRaisesRegex(entry.EntryError, "outside its actual provider"):
            self.consume("_amfi_interface_register", argument=BASE + 0x8000, returning=BASE + 0x6020)
        self.assertTrue(self.report["image4_registration_observed"])
        self.assertFalse(self.report["amfi_registration_return_observed"])
        self.assertEqual(self.report["status"], "observation_failed")
        self.assertEqual(len(self.report["events"]), 3)

    def test_trust_cache_entry_records_missing_amfi_without_inventing_return(self):
        self.register_image4()
        self.consume("_trust_cache_runtime_init", returning=BASE + 0x4040)
        self.assertEqual(self.report["events"][-1]["interfaces"]["_amfi"], "0x0")
        self.assertFalse(self.report["interfaces_available_at_trust_cache"])
        self.assertFalse(self.report["trust_cache_runtime_init_return_observed"])
        self.observer.cleanup(self.remote)
        self.assertFalse(self.remote.installed)

    def test_changed_instruction_and_wrong_el_preserve_diagnostics(self):
        struct.pack_into("<I", self.remote.data, 0x4000, 0xd65f03c0)
        with self.assertRaisesRegex(entry.EntryError, "instruction changed"):
            self.consume("_img4_interface_register", argument=BASE + 0x8000, returning=BASE + 0x5020)
        self.assertIn("reads", self.report["events"][-1])
        self.assertNotIn("s", self.remote.commands)
        self.remote.registers[33] = 0
        with self.assertRaisesRegex(entry.EntryError, "outside EL1"):
            self.consume("_amfi_interface_register", argument=BASE + 0x9000, returning=BASE + 0x6020)
        self.assertEqual(self.report["events"][-1]["cpsr"], "0x0")

    def test_unowned_stop_is_not_consumed_or_resumed(self):
        commands = list(self.remote.commands)
        self.assertFalse(self.consume(pc=BASE + 0x4100))
        self.assertEqual(commands, self.remote.commands)
        self.assertFalse(self.report["events"])

    def test_expired_deadline_does_not_send_cleanup_packets_to_a_running_guest(self):
        self.observer.paused = False
        self.remote.deadline = time.monotonic() - 1
        commands = list(self.remote.commands)
        self.observer.cleanup(self.remote)
        self.assertEqual(commands, self.remote.commands)
        self.assertFalse(self.report["breakpoints_removed"])

    def test_symbol_binding_rejects_undefined_duplicates_and_wrong_sections(self):
        data, root, native, records = fixture()
        for mutation in (lambda rows: rows.__setitem__(0, dict(rows[0], n_type=1)),
                         lambda rows: rows.append(dict(rows[0])),
                         lambda rows: rows.__setitem__(0, dict(rows[0], n_sect=2))):
            rows = [dict(record) for record in records]
            mutation(rows)
            with self.assertRaises(entry.EntryError):
                security.Contract(bytes(data), root, native, rows)

    def test_observer_option_is_explicit_and_preserves_command_line_override(self):
        required = [f"--{name}=/unused/{name}" for name in
                    ("kernel", "loaded-image", "loader-report", "seed-file", "output")]
        self.assertFalse(adapter.parse_args(required).observe_security_registration)
        args = adapter.parse_args(required + ["--observe-security-registration", "--observe-lifecycle",
                                             "--command-line=-v -noprogress"])
        self.assertTrue(args.observe_security_registration)
        self.assertTrue(args.observe_lifecycle)
        self.assertEqual(args.command_line, "-v -noprogress")


if __name__ == "__main__":
    unittest.main()
