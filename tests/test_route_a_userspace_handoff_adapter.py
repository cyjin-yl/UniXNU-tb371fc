"""Authored adapter integration for the opt-in first userspace handoff observer.

The collection and CPU transcript are synthetic. Collection/entry-symbol
admission and entry.run are isolated. Native nlist parsing, the actual handoff
Contract and Observer, entry.observe_debugger, bounded reads and cleanup are used.
These tests execute no compiler, QEMU, Apple binary, guest or physical device.
"""
import builtins
import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import load_route_a_fileset as fileset_loader
import probe_route_a_fileset_entry as adapter
import probe_route_a_qemu_entry as entry
import route_a_macos_userspace_handoff as handoff
from test_route_a_fileset_collection import BASE, write_header
from test_route_a_macos_userspace_handoff import (
    _build_collection, _make_saved_state64, _MockRemote)

STOP = BASE + 0x3300
SAVED = BASE + 0x4400
PANIC_TEXT = BASE + 0x4600
MSGBUF = b"authored-message-buffer\n"


def collection_fixture(missing=None):
    raw, _root, native, records, symbols = _build_collection()
    data = bytearray(raw)
    records = [dict(item) for item in records if item["name"] != missing]
    records.append(dict(name="_msgbufp", value=BASE + 0x4000,
                        n_type=0xf, n_sect=2))
    strings, nlist = bytearray(b"\0"), bytearray()
    for item in records:
        offset = len(strings)
        strings += item["name"].encode() + b"\0"
        nlist += struct.pack("<IBBHQ", offset, item["n_type"],
                             item["n_sect"], 0, item["value"])
    symoff, stroff = 0x5000, 0x5200
    assert symoff + len(nlist) <= stroff
    assert stroff + len(strings) <= 0x5800
    data[symoff:symoff + len(nlist)] = nlist
    data[stroff:stroff + len(strings)] = strings
    commands = [bytes(data[at:at + size]) for at, size in sorted(
        item for values in native.commands.values() for item in values)]
    commands.append(struct.pack("<6I", 2, 24, symoff, len(records),
                                stroff, len(strings)))
    write_header(data, 0x1000, 2, commands)
    saved = _make_saved_state64()
    data[SAVED - BASE:SAVED - BASE + len(saved)] = saved
    text = b"authored handoff panic\0"
    data[PANIC_TEXT - BASE:PANIC_TEXT - BASE + len(text)] = text
    struct.pack_into("<Q", data, 0x4000, BASE + 0x4010)
    struct.pack_into("<iiiiQ", data, 0x4010, adapter.MSGBUF_MAGIC,
                     len(MSGBUF), 0, 0, BASE + 0x4040)
    data[0x4040:0x4040 + len(MSGBUF)] = MSGBUF
    return bytes(data), symbols


class TranscriptRemote(_MockRemote):
    def __init__(self, data, symbols, scenario):
        super().__init__()
        self.data = data
        self.commands = []
        self.stops = []
        self.scenario = scenario
        self.symbols = symbols
        self.steps = [
            dict(pc=symbols["_vfs_mountroot"], x30=BASE + 0x3100),
            dict(pc=BASE + 0x3100, x0=0),
            dict(pc=symbols["_load_init_program"], x30=BASE + 0x3140),
            dict(pc=symbols["_exec_mach_imgact"], x30=BASE + 0x3180),
            dict(pc=symbols["_load_machfile"], x30=BASE + 0x31c0),
            dict(pc=symbols["_load_dylinker"], x30=BASE + 0x3200),
            dict(pc=BASE + 0x3200, x0=0),
            dict(pc=BASE + 0x31c0, x0=0),
            dict(pc=BASE + 0x3180, x0=0),
            dict(pc=symbols["_sleh_synchronous"], x0=SAVED,
                 x1=(0x15 << 26) | 0x80, x2=0),
            dict(pc=symbols["_unix_syscall"], x0=SAVED),
            dict(pc=STOP, x1=0, x2=0, x3=0),
        ]
        if scenario == "early-stop":
            self.steps = self.steps[-1:]
        elif scenario == "stop-alias":
            self.steps[0]["x30"] = STOP
        elif scenario == "symbol-alias":
            self.steps[0]["x30"] = symbols["_load_machfile"]
        elif scenario == "pending-alias":
            self.steps[3]["x30"] = self.steps[2]["x30"]
        elif scenario in ("errno", "errno-cleanup"):
            self.steps[1]["x0"] = 2
        elif scenario == "frame":
            self.steps[1]["sp"] = self.regs["sp"] + 16
        elif scenario == "panic-cleanup":
            self.steps.insert(-1, dict(pc=symbols["_panic"], x0=PANIC_TEXT))
        elif scenario == "el1-cap":
            live = bytearray(data)
            state = _make_saved_state64(cpsr=0x05, pc=BASE + 0x2200)
            live[SAVED - BASE:SAVED - BASE + len(state)] = state
            self.data = bytes(live)
            self.steps = [dict(pc=symbols["_sleh_synchronous"], x0=SAVED,
                               x1=(0x25 << 26) | 0x4f, x2=0x1000)
                          for _ in range(257)] + self.steps[-1:]

    def core_registers(self, _record=None):
        registers = {f"x{index}": self.regs.get(f"x{index}", 0) for index in range(31)}
        registers.update((name, self.regs[name]) for name in ("sp", "pc", "cpsr"))
        return registers

    def request(self, command):
        self.commands.append(command)
        if command == "c":
            if not self.steps:
                raise AssertionError("continued beyond the authored transcript")
            step = self.steps.pop(0)
            self.regs.update(step)
            self.stops.append(step["pc"])
            return "T05"
        if command.startswith("m"):
            address, size = (int(part, 16) for part in command[1:].split(","))
            if BASE <= address and address + size <= BASE + len(self.data):
                return self.data[address - BASE:address - BASE + size].hex()
            return "E22"
        if command == "p20" and self.scenario in ("pc-error", "expired"):
            if self.scenario == "expired":
                self.deadline = 0
            return "E22"
        if command == "s" and self.scenario == "step-ended":
            return "W00"
        if (command.startswith("Z1,") and self.scenario == "install-error"
                and self.breakpoints):
            return "E22"
        if (self.scenario in ("errno-cleanup", "panic-cleanup")
                and command == f"z1,{self.symbols['_thread_bootstrap_return']:x},4"):
            return "E22"
        return super().request(command)


class UserspaceHandoffAdapterTests(unittest.TestCase):
    REQUIRED = [f"--{name}=/unused/{name}" for name in
                ("kernel", "loaded-image", "loader-report", "seed-file", "output")]

    def run_adapter(self, *, enabled=True, scenario="complete", missing=None,
                    changed_helper=False, read_msgbuf=False, alias=False):
        data, symbols = collection_fixture(missing)
        remote = TranscriptRemote(data, symbols, scenario)
        geometry = dict(virtual_base=BASE, memory_span=len(data), entry_offset=0x2000)
        strict = dict(metadata={"load_contract": geometry},
                      segments=[dict(vmaddr=BASE, fileoff=0, filesize=len(data))])
        facts = dict(ordinary_arm64=True, authenticated_pointer_count=0)
        loader_receipt = dict(
            status="fileset_loaded", input_unchanged=True,
            input={"sha256": entry.digest(data), "size": len(data)},
            collection=facts, load_contract=geometry,
            byte_load={"image": {"size": len(data), "sha256": entry.digest(data)}})
        actual_identity, actual_debugger = entry.identity, entry.observe_debugger
        helper = Path(handoff.__file__).resolve()
        completed, invocations = [], []

        def identity(path):
            item = actual_identity(path)
            if changed_helper and completed and Path(path).resolve() == helper:
                return dict(item, sha256="0" * 64)
            return item

        def run(invocation, **options):
            invocations.append((invocation, options))
            snapshot = {}
            result = dict(status="authored_debugger_snapshot",
                          qemu_kernel_entry_executed=False,
                          input_recheck={"unchanged": True},
                          debugger_snapshot=snapshot)
            try:
                entry.validate_inputs(data, data, loader_receipt, {})
                address = symbols["_vfs_mountroot"] if alias else STOP
                entry.observe_debugger(remote, {
                    "va": hex(address),
                    "instruction_bytes": data[address - BASE:address - BASE + 4].hex(),
                }, (BASE, BASE + len(data)), snapshot)
                entry.require(snapshot["verified"],
                              "debugger snapshot was not complete; inspect partial evidence")
            except entry.EntryError as error:
                result.update(status="failed", error=str(error))
            completed.append(True)
            return result

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            candidate, output = folder / "authored-collection", folder / "output"
            candidate.write_bytes(data)
            output.mkdir()
            arguments = ["--kernel", str(candidate), "--output", str(output),
                         "--loaded-image", "/unused/image", "--loader-report", "/unused/report",
                         "--seed-file", "/unused/seed"]
            if enabled:
                arguments += ["--observe-userspace-handoff", "--userspace-window"]
            if read_msgbuf:
                arguments.append("--read-msgbuf")
            with patch.object(fileset_loader, "collection", return_value=(strict, facts)), \
                    patch.object(entry.loader, "check_entry_symbols", return_value={}), \
                    patch.object(entry, "run", side_effect=run), \
                    patch.object(entry, "identity", side_effect=identity), \
                    patch.object(entry, "validate_inputs"), patch.object(entry, "debugger_target"), \
                    patch.object(entry, "observe_debugger", actual_debugger), \
                    patch.object(entry, "STRING_LIMIT", entry.STRING_LIMIT), \
                    patch.object(sys, "argv", ["fileset-entry", *arguments]), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = adapter.main()
            report = json.loads((output / "report.json").read_text())
            msgbuf = (output / "msgbuf.txt").read_bytes() if (output / "msgbuf.txt").exists() else None
        return code, report, remote, invocations, msgbuf

    def assert_no_boot_claim(self, report):
        self.assertFalse(report["kernel_executed"])
        self.assertFalse(report["os_boot_verified"])
        self.assertFalse(report["userland_execution_observed"])
        observed = report.get("userspace_handoff", {})
        for key in ("os_boot_verified", "apple_userspace_verified", "physical_device_boot_verified"):
            self.assertFalse(observed.get(key, False))

    def test_opt_in_conflicts_and_default_import_boundary(self):
        args = adapter.parse_args(self.REQUIRED)
        self.assertFalse(args.observe_userspace_handoff)
        self.assertEqual(args.timeout, 55)
        enabled = ["--observe-userspace-handoff", "--userspace-window"]
        args = adapter.parse_args(self.REQUIRED + enabled + ["--read-msgbuf"])
        self.assertTrue(args.observe_userspace_handoff and args.read_msgbuf)
        bad = [["--observe-userspace-handoff"]] + [
            enabled + [flag] for flag in ("--observe-lifecycle", "--observe-vm-finalize",
                                        "--observe-security-registration",
                                        "--observe-pthread-registration")]
        for flags in bad:
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as raised:
                adapter.parse_args(self.REQUIRED + flags)
            self.assertEqual(raised.exception.code, 2)
        previous = adapter.parse_args(self.REQUIRED + [
            "--observe-lifecycle", "--observe-vm-finalize", "--observe-security-registration"])
        self.assertTrue(previous.observe_lifecycle and previous.observe_vm_finalize
                        and previous.observe_security_registration)

        original_import = builtins.__import__
        attempts = []
        def guarded_import(name, *args, **kwargs):
            if name == "route_a_macos_userspace_handoff":
                attempts.append(name)
                raise ModuleNotFoundError("optional handoff helper unavailable", name=name)
            return original_import(name, *args, **kwargs)
        with patch.object(builtins, "__import__", side_effect=guarded_import):
            code, report, remote, invocations, _ = self.run_adapter(
                enabled=False, scenario="early-stop")
        self.assertEqual(code, 0)
        self.assertEqual(attempts, [])
        self.assertNotIn("userspace_handoff", report)
        self.assertNotIn(str(Path(handoff.__file__).resolve()),
                         [item["path"] for item in report["adapter_inputs"]])
        invocation, options = invocations[0]
        self.assertTrue(invocation.debugger_snapshot)
        self.assertEqual((invocation.timeout, options["timeout_limit"]), (55, 60))
        self.assertEqual(remote.stops, [STOP])
        self.assertFalse(remote.breakpoints)
        self.assert_no_boot_claim(report)
        with patch.object(builtins, "__import__", side_effect=guarded_import), \
                self.assertRaises(ModuleNotFoundError):
            self.run_adapter()
        self.assertEqual(attempts, ["route_a_macos_userspace_handoff"])

    def test_actual_contract_dynamic_handoff_continues_to_original_debugger(self):
        code, report, remote, invocations, msgbuf = self.run_adapter(read_msgbuf=True)
        self.assertEqual(code, 0)
        observed = report["userspace_handoff"]
        self.assertEqual(observed, report["debugger_snapshot"]["userspace_handoff"])
        self.assertTrue(observed["contract"]["require_dylinker"])
        for key in ("vfs_mountroot_succeeded", "load_machfile_succeeded",
                    "dynamic_dylinker_loaded", "exec_mach_imgact_succeeded",
                    "dynamic_dylinker_handoff_observed", "first_el0_syscall_observed",
                    "first_el0_exception_observed", "breakpoints_removed", "input_identity_valid"):
            self.assertTrue(observed[key], key)
        self.assertEqual(observed["first_el0_exception"]["ec"], "0x15")
        self.assertEqual(remote.stops[-2:], [remote.symbols["_unix_syscall"], STOP])
        self.assertFalse(remote.steps)
        self.assertFalse(remote.breakpoints)
        self.assertTrue(report["debugger_snapshot"]["verified"])
        self.assertEqual(invocations[0][1]["timeout_limit"], 300)
        self.assertTrue(invocations[0][0].debugger_snapshot)
        self.assertEqual(msgbuf, MSGBUF)
        self.assertIn(str(Path(handoff.__file__).resolve()),
                      [item["path"] for item in report["adapter_inputs"]])
        self.assertTrue(all(command in ("c", "s") or command.startswith(
            ("p", "m", "Z1,", "z1,")) for command in remote.commands))
        self.assert_no_boot_claim(report)

    def test_missing_symbols_and_debugger_watch_alias_are_refused(self):
        for name in ("_load_dylinker", "_panic", "_sleh_synchronous", "_unix_syscall"):
            with self.subTest(missing=name):
                code, report, remote, _, _ = self.run_adapter(missing=name)
                self.assertEqual(code, 1)
                self.assertIn("userspace handoff", report["error"])
                self.assertEqual(remote.commands, [])
                self.assert_no_boot_claim(report)
        code, report, remote, _, _ = self.run_adapter(alias=True)
        self.assertEqual(code, 1)
        self.assertIn("aliases the existing debugger stop", report["error"])
        self.assertEqual(remote.commands, [])
        self.assert_no_boot_claim(report)

    def test_return_watch_cannot_take_over_an_existing_stop(self):
        for scenario in ("stop-alias", "symbol-alias", "pending-alias"):
            with self.subTest(scenario=scenario):
                code, report, remote, _, msgbuf = self.run_adapter(
                    scenario=scenario, read_msgbuf=True)
                self.assertEqual(code, 1)
                self.assertIn("return watch conflicts", report["userspace_handoff"]["error"])
                self.assertEqual(remote.commands.count(f"Z1,{STOP:x},4"), 1)
                self.assertEqual(remote.commands.count(f"z1,{STOP:x},4"), 1)
                self.assertFalse(remote.breakpoints)
                self.assertIsNone(msgbuf)
                self.assert_no_boot_claim(report)

    def test_unknown_stop_and_partial_setup_or_pc_error_clean_owned_watches(self):
        for scenario in ("early-stop", "install-error", "pc-error"):
            with self.subTest(scenario=scenario):
                code, report, remote, _, _ = self.run_adapter(scenario=scenario)
                self.assertEqual(code, 0 if scenario == "early-stop" else 1)
                observed = report["userspace_handoff"]
                self.assertFalse(observed["first_el0_syscall_observed"])
                self.assertTrue(observed["breakpoints_removed"])
                self.assertFalse(remote.breakpoints)
                if scenario == "pc-error":
                    snapshot = report["debugger_snapshot"]
                    self.assertIn("invalid selected userspace handoff register reply: pc",
                                  snapshot["error"])
                    self.assertTrue(snapshot["breakpoint_removed"])
                    self.assertEqual(remote.commands.count(f"z1,{STOP:x},4"), 1)
                self.assert_no_boot_claim(report)

    def test_original_observation_failure_survives_second_cleanup_failure(self):
        for scenario, primary in (("errno-cleanup", "_vfs_mountroot failed with errno 2"),
                                  ("panic-cleanup", "kernel panic reached during userspace handoff"),
                                  ("frame", "return stop did not match captured caller")):
            with self.subTest(scenario=scenario):
                code, report, remote, _, _ = self.run_adapter(scenario=scenario)
                self.assertEqual(code, 1)
                snapshot, observed = report["debugger_snapshot"], report["userspace_handoff"]
                self.assertIn(primary, snapshot["error"])
                self.assertIn(primary, observed["error"])
                self.assertNotIn("cleanup was incomplete", report["error"])
                self.assertFalse(snapshot["verified"])
                self.assertTrue(snapshot["breakpoint_removed"])
                self.assertNotEqual(remote.stops[-1], STOP)
                if scenario.endswith("cleanup"):
                    self.assertIn("cleanup was incomplete", snapshot["userspace_cleanup_error"])
                    self.assertEqual(remote.breakpoints, {remote.symbols["_thread_bootstrap_return"]})
                    self.assertFalse(observed["breakpoints_removed"])
                else:
                    self.assertFalse(remote.breakpoints)
                if scenario == "panic-cleanup":
                    self.assertTrue(observed["first_el0_syscall_observed"])
                    self.assertTrue(observed["panic_observed"])
                self.assert_no_boot_claim(report)

    def test_running_or_expired_remote_is_not_treated_as_stopped_or_booted(self):
        for scenario, last in (("step-ended", "s"), ("expired", "p20")):
            with self.subTest(scenario=scenario):
                code, report, remote, _, _ = self.run_adapter(scenario=scenario)
                self.assertEqual(code, 1)
                snapshot = report["debugger_snapshot"]
                self.assertFalse(snapshot["verified"])
                self.assertFalse(snapshot["breakpoint_removed"])
                self.assertTrue(remote.breakpoints)
                self.assertFalse(report["userspace_handoff"]["breakpoints_removed"])
                tail = remote.commands[remote.commands.index(last) + 1:]
                self.assertFalse(any(command.startswith("z1,") for command in tail))
                self.assert_no_boot_claim(report)

    def test_repeated_el1_events_refuse_at_the_bound_and_clean_up(self):
        code, report, remote, _, _ = self.run_adapter(scenario="el1-cap")
        self.assertEqual(code, 1)
        observed, snapshot = report["userspace_handoff"], report["debugger_snapshot"]
        self.assertEqual(len(observed["events"]), 257)
        self.assertEqual(observed["el1_synchronous_skipped"], 256)
        self.assertIn("too many userspace handoff observations", observed["error"])
        self.assertIn("too many userspace handoff observations", snapshot["error"])
        self.assertEqual(len(remote.stops), 257)
        self.assertEqual(remote.commands.count("c"), 257)
        self.assertEqual(remote.commands.count("s"), 256)
        self.assertNotEqual(remote.stops[-1], STOP)
        self.assertFalse(remote.breakpoints)
        self.assertTrue(observed["breakpoints_removed"])
        self.assertTrue(snapshot["breakpoint_removed"])
        self.assert_no_boot_claim(report)

    def test_changed_helper_identity_invalidates_observed_handoff(self):
        code, report, remote, _, _ = self.run_adapter(changed_helper=True)
        self.assertEqual(code, 1)
        self.assertEqual(report["error"], "collection adapter inputs changed during observation")
        self.assertFalse(report["adapter_inputs_unchanged"])
        self.assertFalse(report["userspace_handoff"]["input_identity_valid"])
        self.assertTrue(report["userspace_handoff"]["first_el0_syscall_observed"])
        self.assertFalse(remote.breakpoints)
        self.assert_no_boot_claim(report)


if __name__ == "__main__":
    unittest.main()
