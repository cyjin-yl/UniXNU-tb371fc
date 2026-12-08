"""Host ABI/chain and authored GDB transcript checks for macOS pthread/BSD observation.

These tests exercise real format-8 chained fixup decoding and strict fail-closed
GDB observation logic on synthetic collections. They do not claim guest QEMU
execution, Apple root-volume mount, or OS boot.
"""
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import probe_route_a_qemu_entry as entry
import route_a_fileset_image as image
import route_a_pthread_registration as pthread_obs
from test_route_a_fileset_collection import entry as member_entry, write_header, BASE


def _segment(name, offset, size, protection, section=None):
    raw = struct.pack("<II16s4Q4I", 0x19, 152 if section else 72, name,
                      BASE + offset, size, offset, size, protection, protection, int(bool(section)), 0)
    if section:
        flags = 0x80000400 if section == b"__text" else 0
        raw += struct.pack("<16s16s2Q8I", section, name, BASE + offset, size,
                           offset, 3, 0, 0, flags, 0, 0, 0)
    return raw


def _encode_format8(target_va, step_words, *, auth=0, key=0, diversity=0, addrdiv=0):
    rel = target_va - BASE
    assert 0 <= rel < (1 << 30)
    assert 0 <= step_words < (1 << 12)
    return (
        rel
        | (0 << 30)
        | (diversity << 32)
        | (addrdiv << 48)
        | (key << 49)
        | (step_words << 51)
        | (auth << 63)
    )


def _build_collection(*, version=0, include_register2=False, drop_slot=None,
                      auth_slot=None, foreign_target_slot=None,
                      include_vfs_mountroot=True, ordinary_header=True):
    """Build a thin ordinary MH_FILESET with real format-8 chained fixups."""
    # Layout (each 0x1000 = 4 KiB page):
    #   0x0000..0x3000 __PRELINK_TEXT (root header @0x0000, kernel @0x1000, pthread @0x2000)
    #   0x3000..0x5000 __TEXT_EXEC (kernel code @0x3000, pthread code @0x4000)
    #   0x5000..0x7000 __DATA_CONST (kernel data @0x5000, pthread data @0x6000)
    #   0x7000..0x8000 __LINKEDIT (LC_DYLD_CHAINED_FIXUPS @0x7000)
    data = bytearray(0x8000)
    table_off = 0x6000
    table_va = BASE + table_off
    pthread_code_va = BASE + 0x4000
    kernel_code_va = BASE + 0x3000

    # Populate version at +0x000
    struct.pack_into("<iI", data, table_off, version, 0)

    # Determine which named slots go on the format-8 chain
    active_slots = []
    expected_targets = {}
    for idx, (off, name) in enumerate(pthread_obs.NAMED_SLOTS):
        if name == "bsdthread_register2" and not include_register2:
            continue
        if name == drop_slot:
            continue
        target_va = (kernel_code_va + 0x200) if name == foreign_target_slot else (pthread_code_va + idx * 0x10)
        active_slots.append((off, name, target_va))
        expected_targets[name] = target_va

    # Write format-8 chained words in ascending offset order inside page 1 (offset 0x1000 of __DATA_CONST)
    for pos, (off, name, target_va) in enumerate(active_slots):
        if pos + 1 < len(active_slots):
            next_off = active_slots[pos + 1][0]
            step_words = (next_off - off) // 4
        else:
            step_words = 0
        auth = 1 if name == auth_slot else 0
        word = _encode_format8(target_va, step_words, auth=auth, key=auth, diversity=(0x1234 if auth else 0))
        struct.pack_into("<Q", data, table_off + off, word)

    # Build LC_DYLD_CHAINED_FIXUPS blob at 0x7000
    # 4 segments: __PRELINK_TEXT (0), __TEXT_EXEC (1), __DATA_CONST (2), __LINKEDIT (3)
    starts_table_off = 28
    seg_info_off = 4 + 4 * 4  # seg_count + 4 offsets = 20
    # __DATA_CONST has 2 pages (4 KiB each): page 0 (kernel @0x5000) = 0xffff, page 1 (pthread @0x6000) = first slot off
    first_off = active_slots[0][0] if active_slots else 0xffff
    seg_info = struct.pack("<IHHQIH", 22 + 4, 4096, 8, 0x5000, 0, 2) + struct.pack("<2H", 0xffff, first_off)
    starts_blob = struct.pack("<I4I", 4, 0, 0, seg_info_off, 0) + seg_info
    fixup_hdr = struct.pack("<7I", 0, starts_table_off, starts_table_off + len(starts_blob),
                            starts_table_off + len(starts_blob), 0, 1, 0)
    fixup_blob = fixup_hdr + starts_blob
    data[0x7000:0x7000 + len(fixup_blob)] = fixup_blob

    lc_chained = struct.pack("<4I", image.LC_CHAINED, 16, 0x7000, len(fixup_blob))
    root_commands = [
        _segment(b"__PRELINK_TEXT", 0x0000, 0x3000, 1),
        _segment(b"__TEXT_EXEC", 0x3000, 0x2000, 5),
        _segment(b"__DATA_CONST", 0x5000, 0x2000, 3),
        _segment(b"__LINKEDIT", 0x7000, 0x1000, 1),
        lc_chained,
        member_entry(pthread_obs.NATIVE, 0x1000),
        member_entry(pthread_obs.PTHREAD, 0x2000),
    ]
    write_header(data, 0, 12, root_commands)
    if not ordinary_header:
        struct.pack_into("<I", data, 8, 0x80000002)

    # Member headers: com.apple.kernel (@0x1000) and com.apple.kec.pthread (@0x2000)
    for idx, (at, code, const, kind) in enumerate((
        (0x1000, 0x3000, 0x5000, 2),
        (0x2000, 0x4000, 0x6000, 11),
    )):
        cmds = [
            _segment(b"__TEXT", at, 0x1000, 1),
            _segment(b"__TEXT_EXEC", code, 0x1000, 5, b"__text"),
            _segment(b"__DATA_CONST", const, 0x1000, 3, b"__const"),
        ]
        write_header(data, at, kind, cmds)
        if not ordinary_header:
            struct.pack_into("<I", data, at + 8, 0x80000002)
        data[code:code + 0x1000] = struct.pack("<I", 0xd503201f) * 1024

    # Native callback table at 0x5800 (version = 1)
    struct.pack_into("<i", data, 0x5800, 1)

    records = [
        dict(name=name, value=BASE + 0x3000 + idx * 0x10, n_type=0xf, n_sect=1)
        for idx, name in enumerate(pthread_obs.FUNCTIONS)
    ]
    if include_vfs_mountroot:
        records.append(dict(name="_vfs_mountroot", value=BASE + 0x3100, n_type=0xf, n_sect=1))
    records.append(dict(name="_pthread_functions", value=BASE + 0x5000, n_type=0xf, n_sect=2))

    root = image.header(data)
    native = image.member(data, root, pthread_obs.NATIVE)
    return data, root, native, records, table_va, expected_targets


class Remote:
    def __init__(self, data, table_va, expected_targets):
        self.data = bytearray(data)
        # Simulate runtime kernel chain fixup application: materialize resolved pointers in guest RAM!
        for off, name in pthread_obs.NAMED_SLOTS:
            if name in expected_targets:
                struct.pack_into("<Q", self.data, (table_va - BASE) + off, expected_targets[name])
        self.deadline = time.monotonic() + 60
        self.commands, self.installed = [], set()
        self.registers = {n: 0 for n in range(34)}
        self.registers[31] = 0xfffffff00a001000  # sp
        self.registers[33] = 5  # EL1h
        for n in range(19, 30):
            self.registers[n] = 0x1000 + n

    def stop(self, pc, *, x0=None, x1=None, returning=None, sp=None, frame_overrides=None):
        self.registers[32] = pc
        if x0 is not None:
            self.registers[0] = x0
        if x1 is not None:
            self.registers[1] = x1
        if returning is not None:
            self.registers[30] = returning
        if sp is not None:
            self.registers[31] = sp
        if frame_overrides:
            for k, v in frame_overrides.items():
                self.registers[k] = v

    def write_u64(self, address, value):
        struct.pack_into("<Q", self.data, address - BASE, value)

    def request(self, command):
        self.commands.append(command)
        if command.startswith(("Z1,", "z1,")):
            address = int(command.split(",")[1], 16)
            if command[0] == "Z":
                if address in self.installed:
                    raise AssertionError("double installation: " + hex(address))
                self.installed.add(address)
            else:
                self.installed.remove(address)
            return "OK"
        if command.startswith("p"):
            number = int(command[1:], 16)
            return self.registers[number].to_bytes(4 if number == 33 else 8, "little").hex()
        if command.startswith("m"):
            address, size = (int(v, 16) for v in command[1:].split(","))
            if not BASE <= address < address + size <= BASE + len(self.data):
                return "E01"
            return self.data[address - BASE:address - BASE + size].hex()
        if command == "s":
            self.registers[32] += 4
            return "T05"
        raise AssertionError("unexpected debugger request: " + command)


class PthreadTableAbiTests(unittest.TestCase):
    def test_v0_table_allows_optional_bsdthread_register2_and_resolves_early_slots(self):
        data, root, _, _, table_va, expected = _build_collection(version=0, include_register2=False)
        audit = pthread_obs.audit_pthread_table(bytes(data), root, table_va, ordinary=True)
        self.assertEqual(audit["version"], 0)
        self.assertEqual(audit["named_slot_count"], 26)
        self.assertEqual(audit["populated_named_count"], 25)
        self.assertEqual([s["name"] for s in audit["empty_optional_slots"]], ["bsdthread_register2"])
        self.assertEqual(audit["empty_optional_slots"][0]["offset"], "0xe0")
        for slot in ("pthread_init", "pth_proc_hashinit", "pth_proc_hashdelete"):
            self.assertEqual(int(audit["early_targets"][slot]["target"], 16), expected[slot])
            self.assertEqual(audit["early_targets"][slot]["target_member"], pthread_obs.PTHREAD)
            self.assertFalse(audit["early_targets"][slot]["authenticated"])

    def test_v1_table_requires_bsdthread_register2(self):
        data, root, _, _, table_va, _ = _build_collection(version=1, include_register2=False)
        with self.assertRaisesRegex(entry.EntryError, "bsdthread_register2"):
            pthread_obs.audit_pthread_table(bytes(data), root, table_va, ordinary=True)
        data_ok, root_ok, _, _, table_va_ok, _ = _build_collection(version=1, include_register2=True)
        audit = pthread_obs.audit_pthread_table(bytes(data_ok), root_ok, table_va_ok, ordinary=True)
        self.assertEqual(audit["populated_named_count"], 26)
        self.assertEqual(audit["empty_optional_slots"], [])

    def test_rejects_missing_required_slot_authenticated_pointer_and_foreign_target(self):
        data_miss, root_miss, _, _, va_miss, _ = _build_collection(version=0, drop_slot="pth_proc_hashinit")
        with self.assertRaisesRegex(entry.EntryError, "pth_proc_hashinit"):
            pthread_obs.audit_pthread_table(bytes(data_miss), root_miss, va_miss, ordinary=True)

        data_auth, root_auth, _, _, va_auth, _ = _build_collection(version=0, auth_slot="pthread_init")
        with self.assertRaisesRegex((entry.EntryError, ValueError), "authentication metadata"):
            pthread_obs.audit_pthread_table(bytes(data_auth), root_auth, va_auth, ordinary=True)

        data_for, root_for, _, _, va_for, _ = _build_collection(version=0, foreign_target_slot="pthread_init")
        with self.assertRaisesRegex(entry.EntryError, "leaves com.apple.kec.pthread"):
            pthread_obs.audit_pthread_table(bytes(data_for), root_for, va_for, ordinary=True)

    def test_cli_audit_table_verifies_pinned_shims_header_mismatch(self):
        data, _, _, _, table_va, _ = _build_collection(version=0, include_register2=False)
        with tempfile.TemporaryDirectory() as tmp:
            col = Path(tmp) / "col.macho"
            bad_h = Path(tmp) / "pthread_shims.h"
            out = Path(tmp) / "out.json"
            col.write_bytes(data)
            bad_h.write_text("not the pinned header\n")
            with self.assertRaisesRegex(entry.EntryError, "SHA-256 differs"):
                pthread_obs.main(["audit-table", "--collection", str(col),
                                  "--table", hex(table_va), "--shims-header", str(bad_h)])
            rc = pthread_obs.main(["audit-table", "--collection", str(col),
                                   "--table", hex(table_va), "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue(out.is_file())


class PthreadObserverTranscriptTests(unittest.TestCase):
    def setUp(self):
        data, root, native, records, table_va, expected = _build_collection(version=0, include_register2=False)
        self.data = bytes(data)
        self.table_va = table_va
        self.expected = expected
        self.callbacks_out_va = BASE + 0x6800  # inside pthread __DATA_CONST
        self.native_callbacks_va = BASE + 0x5800  # inside native __DATA_CONST (version=1)
        self.contract = pthread_obs.Contract(self.data, root, native, records)
        self.remote = Remote(data, table_va, expected)
        self.report = {}
        self.observer = pthread_obs.Observer(self.contract, (BASE, BASE + len(data)), self.report)
        self.observer.install(self.remote)

    def consume(self, name=None, *, pc=None, **kw):
        pc = self.contract.symbols[name] if name in self.contract.symbols else (
            self.contract.milestones[name] if name in self.contract.milestones else pc
        )
        self.remote.stop(pc, **kw)
        return self.observer.consume(self.remote, pc)

    def register_pthread(self):
        ret_addr = BASE + 0x4500
        self.consume("_pthread_kext_register", x0=self.table_va, x1=self.callbacks_out_va, returning=ret_addr)
        self.assertFalse(self.report["pthread_registration_verified"])
        self.remote.write_u64(self.contract.symbols["_pthread_functions"], self.table_va)
        self.remote.write_u64(self.callbacks_out_va, self.native_callbacks_va)
        self.consume(pc=ret_addr)
        self.assertTrue(self.report["pthread_registration_verified"])

    def test_full_pthread_registration_init_dispatch_and_bsd_milestones(self):
        self.register_pthread()
        bsd_ret = BASE + 0x3500
        self.consume("_bsd_init", returning=bsd_ret)
        self.assertTrue(self.report["pthread_table_persisted"])

        init_ret = BASE + 0x3600
        self.consume("_pthread_init", returning=init_ret)
        self.assertTrue(self.report["pthread_init_entry_observed"])
        self.assertTrue(self.report["pthread_init_slot_matched"])
        self.assertFalse(self.report["pthread_kext_init_entry_observed"])
        self.assertFalse(self.report["pthread_init_return_observed"])

        self.consume(pc=self.expected["pthread_init"])
        self.assertTrue(self.report["pthread_kext_init_entry_observed"])

        self.consume(pc=init_ret)
        self.assertTrue(self.report["pthread_init_return_observed"])

        self.consume("_vfs_mountroot")
        self.assertTrue(self.report["vfs_mountroot_entry_observed"])

        self.consume(pc=bsd_ret)
        self.assertTrue(self.report["bsd_init_return_observed"])
        # False gates never flip to true from kernel milestone observations.
        self.assertFalse(self.report["os_boot_verified"])
        self.assertFalse(self.report["apple_userspace_verified"])
        self.assertFalse(self.report["physical_device_boot_verified"])

        self.observer.cleanup(self.remote)
        self.assertFalse(self.remote.installed)
        self.assertTrue(self.report["breakpoints_removed"])

    def test_return_frame_mismatch_is_rejected(self):
        ret_addr = BASE + 0x4500
        self.consume("_pthread_kext_register", x0=self.table_va, x1=self.callbacks_out_va, returning=ret_addr)
        self.remote.write_u64(self.contract.symbols["_pthread_functions"], self.table_va)
        self.remote.write_u64(self.callbacks_out_va, self.native_callbacks_va)
        with self.assertRaisesRegex(entry.EntryError, "return frame"):
            self.consume(pc=ret_addr, frame_overrides={19: 0xdead})
        self.assertFalse(self.report["pthread_registration_verified"])

    def test_runtime_slot_drift_from_static_chain_is_rejected(self):
        self.register_pthread()
        self.consume("_bsd_init", returning=BASE + 0x3500)
        # Tamper runtime *(table + 8) to another pthread code address
        self.remote.write_u64(self.table_va + 8, self.expected["pthread_init"] + 0x10)
        with self.assertRaisesRegex(entry.EntryError, "disagrees with static format-8 target"):
            self.consume("_pthread_init", returning=BASE + 0x3600)
        self.assertFalse(self.report["pthread_init_slot_matched"])

    def test_pthread_init_return_without_kext_entry_is_rejected(self):
        self.register_pthread()
        self.consume("_bsd_init", returning=BASE + 0x3500)
        init_ret = BASE + 0x3600
        self.consume("_pthread_init", returning=init_ret)
        with self.assertRaisesRegex(entry.EntryError, "without observing com.apple.kec.pthread init target entry"):
            self.consume(pc=init_ret)
        self.assertFalse(self.report["pthread_init_return_observed"])

    def test_unowned_stop_ignored_and_expired_cleanup_safe(self):
        before_cmds = list(self.remote.commands)
        self.assertFalse(self.consume(pc=BASE + 0x3300))
        self.assertEqual(before_cmds, self.remote.commands)
        self.observer.paused = False
        self.remote.deadline = time.monotonic() - 1
        self.observer.cleanup(self.remote)
        self.assertEqual(before_cmds, self.remote.commands)
        self.assertFalse(self.report["breakpoints_removed"])


if __name__ == "__main__":
    unittest.main()
