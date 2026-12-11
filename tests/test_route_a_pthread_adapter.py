"""Fileset adapter integration with the real pthread observer and authored GDB stops.

The collection, CPU transitions and memory contents are authored fixtures. The
C-loader boundary and entry.run are isolated; no compiler, QEMU, Apple collection,
guest or device is executed. Observer Contract/Observer, nlist parsing, format-8
decoding, adapter dispatch, bounded reads, cleanup and report binding are real.
"""
from pathlib import Path
import contextlib
import io
import json
import struct
import subprocess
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
import route_a_fileset_image as image
import route_a_pthread_registration as pthread
from test_route_a_fileset_collection import entry as member_entry, write_header, BASE
from test_route_a_pthread_registration import _build_collection, _segment, Remote

STOP = BASE + 0x3300
REGISTER_RETURN = BASE + 0x4500
BSD_RETURN = BASE + 0x3500
INIT_RETURN = BASE + 0x3600
CALLBACKS_OUT = BASE + 0x6800
NATIVE_CALLBACKS = BASE + 0x5800
MSGBUF = b"observed-msgbuf\n"


def collection_fixture(*, provider=True):
    data, root, _native, records, table_va, expected = _build_collection()
    # Supply a genuine LC_SYMTAB for the adapter's existing native nlist parser.
    records.append(dict(name="_msgbufp", value=BASE + 0x5500, n_type=0xf, n_sect=2))
    strings = bytearray(b"\0")
    symbols = bytearray()
    for record in records:
        string = len(strings)
        strings += record["name"].encode() + b"\0"
        symbols += struct.pack("<IBBHQ", string, record["n_type"],
                               record["n_sect"], 0, record["value"])
    symoff, stroff = 0x7800, 0x7900
    assert symoff + len(symbols) <= stroff
    assert stroff + len(strings) <= len(data)
    data[symoff:symoff + len(symbols)] = symbols
    data[stroff:stroff + len(strings)] = strings
    commands = [
        _segment(b"__TEXT", 0x1000, 0x1000, 1),
        _segment(b"__TEXT_EXEC", 0x3000, 0x1000, 5, b"__text"),
        _segment(b"__DATA_CONST", 0x5000, 0x1000, 3, b"__const"),
        _segment(b"__LINKEDIT", 0x7000, 0x1000, 1),
        struct.pack("<6I", 2, 24, symoff, len(records), stroff, len(strings)),
    ]
    write_header(data, 0x1000, 2, commands)
    if not provider:
        at, size = root.commands[image.LC_CHAINED][0]
        root_commands = [
            _segment(b"__PRELINK_TEXT", 0, 0x3000, 1),
            _segment(b"__TEXT_EXEC", 0x3000, 0x2000, 5),
            _segment(b"__DATA_CONST", 0x5000, 0x2000, 3),
            _segment(b"__LINKEDIT", 0x7000, 0x1000, 1),
            bytes(data[at:at + size]),
            member_entry(pthread.NATIVE, 0x1000),
        ]
        write_header(data, 0, 12, root_commands)
    struct.pack_into("<Q", data, 0x5500, BASE + 0x5510)
    struct.pack_into("<iiiiQ", data, 0x5510, adapter.MSGBUF_MAGIC,
                     len(MSGBUF), 0, 0, BASE + 0x5540)
    data[0x5540:0x5540 + len(MSGBUF)] = MSGBUF
    return bytes(data), records, table_va, expected


class TranscriptRemote(Remote):
    def __init__(self, data, records, table_va, expected, *, scenario):
        super().__init__(data, table_va, expected)
        self.registers[31] = BASE + 0x5200
        self.symbols = {record["name"]: record["value"] for record in records}
        self.table_va = table_va
        self.scenario = scenario
        self.steps = [
            dict(pc=self.symbols["_pthread_kext_register"], x0=table_va,
                 x1=CALLBACKS_OUT, returning=REGISTER_RETURN),
            dict(pc=REGISTER_RETURN, publish=True),
            dict(pc=self.symbols["_bsd_init"], returning=BSD_RETURN),
            dict(pc=self.symbols["_pthread_init"], returning=INIT_RETURN),
            dict(pc=expected["pthread_init"]),
            dict(pc=INIT_RETURN),
            dict(pc=self.symbols["_vfs_mountroot"]),
            dict(pc=BSD_RETURN),
            dict(pc=STOP),
        ]
        if scenario == "default":
            self.steps = [dict(pc=STOP)]
        elif scenario == "early-stop":
            self.steps = self.steps[:1] + [dict(pc=STOP)]
        elif scenario in ("invalid-table", "entry-remove-refused"):
            self.steps[0]["x0"] = 0

    def core_registers(self, _evidence):
        result = {f"x{index}": self.registers[index] for index in range(31)}
        result.update(sp=self.registers[31], pc=self.registers[32],
                      cpsr=self.registers[33])
        return result

    def request(self, command):
        if command == "c":
            self.commands.append(command)
            if not self.steps:
                raise AssertionError("adapter continued past the authored transcript")
            transition = dict(self.steps.pop(0))
            if transition.pop("publish", False):
                # Authored CPU-state transition, not a debugger memory-write packet.
                self.write_u64(self.symbols["_pthread_functions"], self.table_va)
                self.write_u64(CALLBACKS_OUT, NATIVE_CALLBACKS)
            self.stop(**transition)
            return "T05"
        if self.scenario in ("register-refused", "register-expired") and command == "p20":
            self.commands.append(command)
            if self.scenario == "register-expired":
                self.deadline = 0
            return "E22"
        if self.scenario == "entry-remove-refused" and command == f"z1,{STOP:x},4":
            self.commands.append(command)
            return "E22"
        if self.scenario == "install-refused" and command.startswith("Z1,") and self.installed:
            self.commands.append(command)
            return "E22"
        if self.scenario == "step-ended" and command == "s":
            self.commands.append(command)
            return "W00"
        return super().request(command)


class PthreadFilesetAdapterTests(unittest.TestCase):
    REQUIRED = [f"--{name}=/unused/{name}" for name in
                ("kernel", "loaded-image", "loader-report", "seed-file", "output")]

    def run_adapter(self, *, enabled=True, read_msgbuf=False, scenario="complete",
                    provider=True, changed_helper=False, inner_debugger=False):
        data, records, table_va, expected = collection_fixture(provider=provider)
        remote = TranscriptRemote(data, records, table_va, expected, scenario=scenario)
        contract = dict(virtual_base=BASE, memory_span=len(data), entry_offset=0x3000)
        strict = dict(metadata={"load_contract": contract},
                      segments=[dict(vmaddr=BASE, fileoff=0, filesize=len(data))])
        facts = dict(ordinary_arm64=True, authenticated_pointer_count=0)
        loader_report = dict(
            status="fileset_loaded", input_unchanged=True,
            input={"sha256": entry.digest(data), "size": len(data)},
            collection=facts, load_contract=contract,
            byte_load={"image": {"size": len(data), "sha256": entry.digest(data)}})
        helper = Path(pthread.__file__).resolve()
        actual_identity = entry.identity
        actual_debugger = entry.observe_debugger
        completed = []

        def identity(path):
            value = actual_identity(path)
            if changed_helper and completed and Path(path).resolve() == helper:
                return dict(value, sha256="0" * 64)
            return value

        def debugger(proxy, target, window, record):
            self.assertEqual(proxy.request("c"), "T05")
            self.assertEqual(proxy.core_registers({})["pc"], STOP)

        def run(_invocation, **_options):
            record = {}
            result = dict(status="qemu_debugger_snapshot_observed",
                          qemu_kernel_entry_executed=False,
                          input_recheck={"unchanged": True},
                          debugger_snapshot=record)
            try:
                entry.validate_inputs(data, data, loader_report, {})
                entry.observe_debugger(remote, {
                    "va": hex(STOP),
                    "instruction_bytes": data[STOP - BASE:STOP - BASE + 4].hex(),
                }, (BASE, BASE + len(data)), record)
                if inner_debugger:
                    # entry.run is isolated; retain its existing verified gate.
                    entry.require(record["verified"],
                                  "debugger snapshot was not complete; inspect partial evidence")
            except entry.EntryError as error:
                result.update(status="failed", error=str(error))
            completed.append(True)
            return result

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            candidate = folder / "authored-collection"
            candidate.write_bytes(data)
            output = folder / "output"
            output.mkdir()
            arguments = ["--kernel", str(candidate), "--output", str(output),
                         "--loaded-image", "/unused/image", "--loader-report", "/unused/report",
                         "--seed-file", "/unused/seed"]
            if enabled:
                arguments.append("--observe-pthread-registration")
            if read_msgbuf:
                arguments.append("--read-msgbuf")
            with patch.object(fileset_loader, "collection", return_value=(strict, facts)), \
                    patch.object(entry.loader, "check_entry_symbols", return_value={}), \
                    patch.object(entry, "run", side_effect=run), \
                    patch.object(entry, "identity", side_effect=identity), \
                    patch.object(entry, "validate_inputs"), patch.object(entry, "debugger_target"), \
                    patch.object(entry, "observe_debugger", actual_debugger if inner_debugger else debugger), \
                    patch.object(entry, "STRING_LIMIT", entry.STRING_LIMIT), \
                    patch.object(sys, "argv", ["fileset-entry", *arguments]), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = adapter.main()
            report = json.loads((output / "report.json").read_text())
            msgbuf = (output / "msgbuf.txt").read_bytes() if (output / "msgbuf.txt").exists() else None
        return code, report, remote, msgbuf

    def test_opt_in_and_conflicts_preserve_the_default_path(self):
        self.assertFalse(adapter.parse_args(self.REQUIRED).observe_pthread_registration)
        args = adapter.parse_args(self.REQUIRED + ["--observe-pthread-registration", "--read-msgbuf"])
        self.assertTrue(args.observe_pthread_registration and args.read_msgbuf)
        others = ("--observe-lifecycle", "--observe-vm-finalize", "--observe-security-registration")
        for flag in others:
            with self.subTest(flag=flag), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as raised:
                adapter.parse_args(self.REQUIRED + ["--observe-pthread-registration", flag])
            self.assertEqual(raised.exception.code, 2)
        # Existing combinations retain their previous CLI behavior.
        previous = adapter.parse_args(self.REQUIRED + list(others))
        self.assertTrue(previous.observe_lifecycle and previous.observe_vm_finalize
                        and previous.observe_security_registration)
        with patch.object(pthread, "Contract", side_effect=AssertionError("default created pthread contract")):
            code, report, remote, msgbuf = self.run_adapter(enabled=False, scenario="default")
        self.assertEqual(code, 0)
        self.assertNotIn("pthread_registration", report)
        self.assertNotIn(str(Path(pthread.__file__).resolve()),
                         [item["path"] for item in report["adapter_inputs"]])
        self.assertEqual(remote.commands, ["c"])
        self.assertIsNone(msgbuf)

    def test_real_observer_dispatch_receipt_and_msgbuf_share_the_adapter(self):
        code, report, remote, msgbuf = self.run_adapter(read_msgbuf=True)
        self.assertEqual(code, 0)
        observed = report["pthread_registration"]
        self.assertEqual(observed, report["debugger_snapshot"]["pthread_registration"])
        self.assertEqual(observed["schema"], "route-a-macos-bsd-pthread-observation-v1")
        self.assertEqual(observed["status"], "bsd_init_returned")
        for name in ("pthread_registration_verified", "pthread_table_abi_verified",
                     "pthread_table_persisted", "pthread_init_entry_observed",
                     "pthread_init_slot_matched", "pthread_kext_init_entry_observed",
                     "pthread_init_return_observed", "vfs_mountroot_entry_observed",
                     "bsd_init_return_observed", "breakpoints_removed", "input_identity_valid"):
            self.assertTrue(observed[name], name)
        self.assertEqual([event["entry"] for event in observed["events"]],
                         ["_pthread_kext_register", "_pthread_kext_register.return",
                          "_bsd_init", "_pthread_init", "pthread_kext_init",
                          "_pthread_init.return", "_vfs_mountroot", "_bsd_init.return"])
        self.assertIn(str(Path(pthread.__file__).resolve()),
                      [item["path"] for item in report["adapter_inputs"]])
        self.assertFalse(remote.installed)
        self.assertFalse(remote.steps)
        self.assertEqual(msgbuf, MSGBUF)
        self.assertEqual(report["debugger_snapshot"]["message_buffer"]["sha256"], entry.digest(MSGBUF))
        for name in ("os_boot_verified", "apple_userspace_verified", "physical_device_boot_verified"):
            self.assertFalse(observed[name])
        self.assertFalse(report["kernel_executed"])
        self.assertFalse(report["os_boot_verified"])
        self.assertFalse(report["userland_execution_observed"])
        self.assertTrue(all(command in ("c", "s") or command.startswith(("p", "m", "Z1,", "z1,"))
                            for command in remote.commands))

    def test_early_stop_and_failed_setup_or_step_preserve_cleanup_state(self):
        code, report, remote, _ = self.run_adapter(scenario="early-stop")
        self.assertEqual(code, 0)
        observed = report["pthread_registration"]
        self.assertFalse(observed["pthread_registration_verified"])
        self.assertFalse(observed["pthread_init_return_observed"])
        self.assertTrue(observed["breakpoints_removed"])
        self.assertFalse(remote.installed)
        for scenario, message, cleaned in (("install-refused", "breakpoint rejected", True),
                                            ("step-ended", "instruction step failed", False)):
            with self.subTest(scenario=scenario):
                code, report, remote, _ = self.run_adapter(scenario=scenario)
                self.assertEqual(code, 1)
                self.assertIn(message, report["error"])
                observed = report["pthread_registration"]
                self.assertEqual(observed["breakpoints_removed"], cleaned)
                self.assertFalse(observed["pthread_registration_verified"])
                self.assertFalse(observed["pthread_init_return_observed"])
                if cleaned:
                    self.assertFalse(remote.installed)
                else:
                    self.assertTrue(remote.installed)
                    self.assertEqual(remote.commands[remote.commands.index("s") + 1:], [])

    def test_changed_observer_identity_invalidates_the_promoted_receipt(self):
        code, report, remote, _ = self.run_adapter(changed_helper=True)
        self.assertEqual(code, 1)
        self.assertEqual(report["error"], "collection adapter inputs changed during observation")
        self.assertFalse(report["adapter_inputs_unchanged"])
        self.assertFalse(report["pthread_registration"]["input_identity_valid"])
        self.assertTrue(report["pthread_registration"]["breakpoints_removed"])
        self.assertFalse(remote.installed)
        self.assertFalse(report["os_boot_verified"])
        self.assertFalse(report["userland_execution_observed"])

    def test_missing_actual_provider_is_refused_before_debugger_use(self):
        code, report, remote, _ = self.run_adapter(provider=False)
        self.assertEqual(code, 1)
        self.assertIn("actual com.apple.kec.pthread member", report["error"])
        self.assertEqual(remote.commands, [])
        self.assertNotIn("pthread_registration", report["debugger_snapshot"])
        self.assertFalse(report["kernel_executed"])
        self.assertFalse(report["os_boot_verified"])
        self.assertFalse(report["userland_execution_observed"])


    def test_real_entry_cleanup_after_pthread_observation_errors(self):
        removal = f"z1,{STOP:x},4"
        code, report, remote, _ = self.run_adapter(inner_debugger=True)
        self.assertEqual(code, 0)
        self.assertEqual(report["debugger_snapshot"]["status"], "captured")
        self.assertTrue(report["debugger_snapshot"]["verified"])
        self.assertEqual(remote.commands.count(removal), 1)
        self.assertFalse(remote.installed)
        for scenario, message in (("invalid-table", "pthread_functions table VA"),
                                  ("register-refused", "invalid selected pthread register reply: pc")):
            with self.subTest(scenario=scenario):
                code, report, remote, _ = self.run_adapter(
                    scenario=scenario, inner_debugger=True)
                self.assertEqual(code, 1)
                snapshot = report["debugger_snapshot"]
                self.assertEqual(snapshot["status"], "failed")
                self.assertFalse(snapshot["verified"])
                self.assertFalse(snapshot["debugger_entry_observed"])
                self.assertIn(message, snapshot["error"])
                self.assertTrue(snapshot["breakpoint_installed"])
                self.assertTrue(snapshot["breakpoint_removed"])
                self.assertEqual(snapshot["breakpoint_remove_response"], "OK")
                self.assertNotIn("cleanup_error", snapshot)
                self.assertEqual(remote.commands.count(removal), 1)
                self.assertTrue(report["pthread_registration"]["breakpoints_removed"])
                self.assertFalse(report["pthread_registration"]["pthread_registration_verified"])
                self.assertFalse(remote.installed)
                self.assertFalse(report["os_boot_verified"])
                self.assertFalse(report["userland_execution_observed"])

    def test_real_entry_cleanup_preserves_failure_running_and_deadline_bounds(self):
        removal = f"z1,{STOP:x},4"
        code, report, remote, _ = self.run_adapter(
            scenario="entry-remove-refused", inner_debugger=True)
        self.assertEqual(code, 1)
        snapshot = report["debugger_snapshot"]
        self.assertEqual(snapshot["status"], "failed")
        self.assertFalse(snapshot["verified"])
        self.assertIn("pthread_functions table VA", snapshot["error"])
        self.assertIn("could not remove debugger breakpoint", snapshot["cleanup_error"])
        self.assertFalse(snapshot["breakpoint_removed"])
        self.assertEqual(snapshot["breakpoint_remove_response"], "E22")
        self.assertEqual(remote.commands.count(removal), 1)
        self.assertEqual(remote.installed, {STOP})
        self.assertTrue(report["pthread_registration"]["breakpoints_removed"])
        self.assertTrue(snapshot["lifecycle_breakpoints_removed"])
        for scenario, last, message in (
                ("step-ended", "s", "instruction step failed"),
                ("register-expired", "p20", "invalid selected pthread register reply: pc")):
            with self.subTest(scenario=scenario):
                code, report, remote, _ = self.run_adapter(
                    scenario=scenario, inner_debugger=True)
                self.assertEqual(code, 1)
                snapshot = report["debugger_snapshot"]
                self.assertEqual(snapshot["status"], "failed")
                self.assertFalse(snapshot["verified"])
                self.assertIn(message, snapshot["error"])
                self.assertFalse(snapshot["breakpoint_removed"])
                self.assertNotIn("breakpoint_remove_response", snapshot)
                self.assertNotIn(removal, remote.commands)
                self.assertFalse(any(command.startswith("z1,") for command in
                                     remote.commands[remote.commands.index(last) + 1:]))
                self.assertTrue(remote.installed)
                self.assertFalse(report["pthread_registration"]["breakpoints_removed"])

    def test_default_off_runs_in_fresh_process_without_optional_helper(self):
        # The child imports neither this test module nor the pthread fixture.
        # Its import guard precedes the real adapter import, so a cached helper
        # cannot conceal an unconditional import in the default-off path.
        data, _records, _table, _targets = collection_fixture()
        contract = dict(virtual_base=BASE, memory_span=len(data), entry_offset=0x3000)
        strict = dict(metadata={"load_contract": contract},
                      segments=[dict(vmaddr=BASE, fileoff=0, filesize=len(data))])
        facts = dict(ordinary_arm64=True, authenticated_pointer_count=0)
        loader_report = dict(
            status="fileset_loaded", input_unchanged=True,
            input={"sha256": entry.digest(data), "size": len(data)},
            collection=facts, load_contract=contract,
            byte_load={"image": {"size": len(data), "sha256": entry.digest(data)}})
        child = r"""
import builtins
import contextlib
import io
import json
from pathlib import Path
import sys
from unittest.mock import patch

scripts, folder, mode = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
sys.path.insert(0, str(scripts))
helper = "route_a_pthread_registration"
attempts = []
original_import = builtins.__import__
def guarded_import(name, *args, **kwargs):
    if name == helper or name.startswith(helper + "."):
        attempts.append(name)
        raise ModuleNotFoundError("optional pthread helper unavailable", name=name)
    return original_import(name, *args, **kwargs)
builtins.__import__ = guarded_import
if helper in sys.modules:
    raise AssertionError("fresh child unexpectedly contains the optional helper")
import probe_route_a_fileset_entry as adapter
import probe_route_a_qemu_entry as entry
import load_route_a_fileset as loader

inputs = json.loads((folder / "fixture.json").read_text())
data = (folder / "collection").read_bytes()
output = folder / mode
output.mkdir()
called = []
def run(_invocation, **_options):
    entry.validate_inputs(data, data, inputs["loader_report"], {})
    called.append(True)
    return dict(status="fixture_boundary_checked",
                qemu_kernel_entry_executed=False, input_recheck={"unchanged": True})
argv = ["fileset-entry", "--kernel", str(folder / "collection"), "--output", str(output),
        "--loaded-image", "/unused/image", "--loader-report", "/unused/report",
        "--seed-file", "/unused/seed"]
if mode == "enabled":
    argv.append("--observe-pthread-registration")
with patch.object(loader, "collection", return_value=(inputs["strict"], inputs["facts"])), \
        patch.object(entry.loader, "check_entry_symbols", return_value={}), \
        patch.object(entry, "run", side_effect=run), \
        patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
    if mode == "default":
        if adapter.main() != 0:
            raise AssertionError("default-off adapter failed")
    else:
        try:
            adapter.main()
        except ModuleNotFoundError as error:
            if error.name != helper:
                raise
        else:
            raise AssertionError("enabled adapter did not attempt the blocked helper import")
if mode == "default":
    result = json.loads((output / "report.json").read_text())
    if attempts or called != [True] or helper in sys.modules:
        raise AssertionError("default-off adapter imported or skipped its isolated input boundary")
    if "pthread_registration" in result or any(
            Path(item["path"]).name == helper + ".py" for item in result["adapter_inputs"]):
        raise AssertionError("default-off adapter retained a helper receipt")
    if result["os_boot_verified"] or result["userland_execution_observed"]:
        raise AssertionError("authored import test gained runtime qualification")
elif attempts != [helper] or called:
    raise AssertionError("enabled import guard did not stop before entry.run")
print(json.dumps({"mode": mode, "blocked_imports": attempts, "entry_run_calls": len(called)}))
"""
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "collection").write_bytes(data)
            (folder / "fixture.json").write_text(json.dumps({
                "strict": strict, "facts": facts, "loader_report": loader_report}))
            for mode in ("default", "enabled"):
                with self.subTest(mode=mode):
                    result = subprocess.run(
                        [sys.executable, "-I", "-c", child, str(ROOT / "scripts"),
                         str(folder), mode], cwd=folder, capture_output=True,
                        text=True, timeout=30, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr[:4096])
                    summary = json.loads(result.stdout)
                    self.assertEqual(summary, {
                        "mode": mode,
                        "blocked_imports": [] if mode == "default" else ["route_a_pthread_registration"],
                        "entry_run_calls": 1 if mode == "default" else 0,
                    })


if __name__ == "__main__":
    unittest.main()
