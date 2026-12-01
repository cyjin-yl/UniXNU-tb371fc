"""Synthetic packet/ownership rejection tests; these are not guest observations."""
from __future__ import annotations

import copy
import itertools
import struct
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_commpage import capture
from route_a_commpage.capture import SnapshotRemote, capture_snapshot
from route_a_commpage.contract import (
    BASE_COMMIT, BASE_TREE, BASE_OBSERVER_SHA256, BASE_SEALER_SHA256,
    GLOBALS, USER_BASE, USER_RO, bind_contract, sha)
from route_a_commpage.seal import SOURCE_NAMES, validate_generation, validate_binding
from route_a_commpage.verify import verify_observations
from test_route_a_syscall38_runtime import fixture, CODE, set_core, registers, change_core

EXECUTION = "fd64b087-7b61-4ca8-bd62-70ed133fc046"
RW = 0xfffffff103200000
CAPS = 0x1020304050607080


class FakeRemote:
    def __init__(self, values, *, flags=0, mode=0):
        self.values = values
        self.requests = []
        self.mode = "0"
        self.fail = None
        self.corrupt_core = False
        self.core_error = None
        page = bytearray(0x168)
        page[:16] = b"commpage 64-bit\0"
        struct.pack_into("<Q", page, 0x10, CAPS)
        struct.pack_into("<H", page, 0x1e, 3)
        struct.pack_into("<I", page, 0x20, CAPS & 0xffffffff)
        page[0x10c] = mode
        struct.pack_into("<Q", page, 0x160, flags)
        self.pages = {USER_BASE: bytes(page), USER_RO: bytes(page), RW: bytes(page)}
        self.globals = {address: struct.pack("<Q", dict(kernel_rw=RW, kernel_ro=RW,
            cpu_capabilities=CAPS, dyld_flags=flags)[role])
            for role, (_, address) in GLOBALS.items()}

    def request(self, command):
        self.requests.append(command)
        if command == "qqemu.PhyMemMode":
            return self.mode
        if command == self.fail:
            return "E22"
        if not command.startswith("m"):
            return "unchanged:" + command
        address, size = (int(v, 16) for v in command[1:].split(","))
        if address in self.globals:
            return self.globals[address][:size].hex()
        for base, data in self.pages.items():
            if base <= address and address + size <= base + len(data):
                return data[address - base:address - base + size].hex()
        raise AssertionError("unexpected synthetic read coordinate")

    def core_registers(self, event):
        if self.core_error:
            raise self.core_error
        values = self.values if not self.corrupt_core else dict(self.values, x15=0x9999)
        set_core(event, values)
        return values


def add_capture(event, phase, flags=0, mode=0, execution=EXECUTION):
    remote = FakeRemote(registers(event), flags=flags, mode=mode)
    clock = itertools.count(event["host_time"] + 0.001, 0.001)
    with mock.patch.object(capture.time, "monotonic", side_effect=clock):
        result = capture_snapshot(remote, event, remote.values, phase, execution)
    event["commpage_snapshot"] = result
    return remote, result


def observations(pre_flags=0, post_flags=None, mode=0):
    progress, contract, gate = fixture()
    add_capture(progress["events"][0], "pre", pre_flags, mode)
    add_capture(progress["events"][7], "post", pre_flags if post_flags is None else post_flags, mode)
    return progress, contract, gate


def check(progress, contract, gate):
    return verify_observations(progress, contract, gate, CODE, EXECUTION)


def generation(progress):
    root = "/frozen/source"
    def row(path, digest="a" * 64):
        return dict(path=path, bytes=1, sha256=digest)
    files = {
        "observer": row(root + "/scripts/route_a_syscall38/observe.py", BASE_OBSERVER_SHA256),
        "source:scripts/route_a_syscall38/seal.py":
            row(root + "/scripts/route_a_syscall38/seal.py", BASE_SEALER_SHA256),
        "sealer": row(root + "/scripts/route_a_commpage/seal.py"),
        "commpage_observer": row(root + "/scripts/route_a_commpage/observe.py"),
        "kernel": row("/frozen/kernel"), "original_dyld": row("/frozen/original-dyld"),
        "pin_file": row("/frozen/original-observer-pins.json"),
        "commpage_pin_file": row("/frozen/commpage-inputs.json"),
    }
    for name in SOURCE_NAMES:
        files["source:scripts/" + name] = row(root + "/scripts/" + name,
            BASE_OBSERVER_SHA256 if name == "route_a_syscall38/observe.py" else "a" * 64)
    args = [files["commpage_observer"]["path"], "--commpage-input-pins",
        files["commpage_pin_file"]["path"], "--observer-input-pins",
        files["pin_file"]["path"], "--output", "/frozen/new-run"]
    preflight = dict(schema="route-a-owned-commpage-runtime-inputs-v1",
        base_commit=BASE_COMMIT, base_tree=BASE_TREE, execution_id=EXECUTION,
        guest_started_at_creation=False, raw_trace_sealer_fixed_before_guest=True,
        files=files, source_root=root, observer_script_argv=args,
        python_invocation="/frozen/python", run_directory="/frozen/new-run")
    contract = {"synthetic_static_binding": True}
    binding = dict(schema="route-a-commpage-observer-binding-v1",
        base_commit=BASE_COMMIT, execution_id=EXECUTION, contract=contract,
        guest_bytes_modified=False, source_unchanged=True, additional_inputs_unchanged=True,
        invocation_argv=args, python_invocation="/frozen/python",
        input_identities={key: files[role] for key, role in dict(kernel="kernel",
            dyld="original_dyld", observer_inputs="pin_file", pin_file="commpage_pin_file").items()},
        source_identities={name: files["source:scripts/" + name] for name in SOURCE_NAMES},
        captures=[dict(phase=e["commpage_snapshot"]["phase"],
            pc=e["commpage_snapshot"]["context"]["pc"], status=e["commpage_snapshot"]["status"])
            for e in progress["events"] if "commpage_snapshot" in e])
    progress["commpage_observation"] = copy.deepcopy(binding)
    return preflight, contract


class CommpageTests(unittest.TestCase):
    def test_bit_zero_keeps_original_field_conditionally(self):
        p, c, g = observations()
        result = check(p, c, g)
        shot = result["observations"]["pre"]
        self.assertEqual(shot["conditional_manager_branch"]["next_pc"], "0x71ec")
        self.assertFalse(shot["conditional_manager_branch"]["would_clear_object_byte_22"])
        self.assertEqual(shot["version"], 3)
        self.assertTrue(shot["capability_global_matches"])
        for key in ("debugger_virtual_bytes_observed", "runtime_page_table_permissions_verified",
                    "el0_load_access_verified", "actual_dyld_branch_executed", "a01_closed"):
            self.assertIs(result[key], False)

    def test_bit_one_and_nonzero_mode_are_observed_without_rewriting(self):
        p, c, g = observations((1 << 23) | 0x500, mode=97)
        result = check(p, c, g)
        shot = result["observations"]["pre"]
        self.assertEqual(shot["mode_byte_10c"], 97)
        self.assertEqual(shot["byte_162"], 0x80)
        self.assertEqual(shot["dyld_flags_bit23"], 1)
        self.assertEqual(shot["conditional_manager_branch"]["next_pc"], "0x71e8")
        self.assertTrue(shot["conditional_manager_branch"]["would_clear_object_byte_22"])

    def test_endpoint_change_is_retained(self):
        p, c, g = observations(0, 1 << 23)
        result = check(p, c, g)
        self.assertFalse(result["sampled_fields_equal_between_stops"]["dyld_flags"])
        self.assertEqual(result["observations"]["pre"]["dyld_flags_bit23"], 0)
        self.assertEqual(result["observations"]["post"]["dyld_flags_bit23"], 1)

    def test_alias_and_global_disagreement_is_diagnostic_not_erased(self):
        p, c, g = observations()
        event = p["events"][0]
        remote = FakeRemote(registers(event))
        changed = bytearray(remote.pages[USER_RO]); changed[0x10c] = 4
        remote.pages[USER_RO] = bytes(changed)
        remote.globals[GLOBALS["dyld_flags"][1]] = struct.pack("<Q", 8)
        with mock.patch.object(capture.time, "monotonic",
                               side_effect=itertools.count(1.001, 0.001)):
            event["commpage_snapshot"] = capture_snapshot(remote, event, remote.values, "pre", EXECUTION)
        shot = check(p, c, g)["observations"]["pre"]
        self.assertFalse(shot["debugger_alias_bytes_equal"]["user_ro"])
        self.assertFalse(shot["dyld_flags_global_matches"])

    def test_protocol_error_retained_and_not_qualified(self):
        p, c, g = observations()
        event = p["events"][0]; remote = FakeRemote(registers(event))
        remote.fail = f"m{USER_BASE:x},28"
        with mock.patch.object(capture.time, "monotonic",
                               side_effect=itertools.count(1.001, 0.001)):
            event["commpage_snapshot"] = capture_snapshot(remote, event, remote.values, "pre", EXECUTION)
        snapshot = event["commpage_snapshot"]
        self.assertEqual(snapshot["status"], "failed")
        self.assertTrue(any(packet.get("response") == "E22" for packet in snapshot["packets"]))
        self.assertEqual(snapshot["packets"][-1]["response"], "0")
        with self.assertRaises(ValueError):
            check(p, c, g)

    def test_physical_mode_never_changed_and_capture_rejected(self):
        p, c, g = observations()
        event = p["events"][0]; remote = FakeRemote(registers(event)); remote.mode = "1"
        with mock.patch.object(capture.time, "monotonic",
                               side_effect=itertools.count(1.001, 0.001)):
            event["commpage_snapshot"] = capture_snapshot(remote, event, remote.values, "pre", EXECUTION)
        self.assertEqual(remote.requests, ["qqemu.PhyMemMode", "qqemu.PhyMemMode"])
        with self.assertRaises(ValueError):
            check(p, c, g)

    def test_wrong_raw_mode_before_or_after_rejected(self):
        for index in (0, 14):
            with self.subTest(index=index):
                p, c, g = observations()
                packet = p["events"][0]["commpage_snapshot"]["packets"][index]
                packet.update(response="1", response_sha256=sha(b"1"))
                with self.assertRaises(ValueError):
                    check(p, c, g)

    def test_wrong_read_coordinates_length_and_packet_alias_rejected(self):
        changes = (("address", hex(USER_RO)), ("bytes", 39), ("packet", 6), ("bytes", True))
        for key, value in changes:
            with self.subTest(key=key, value=value):
                p, c, g = observations()
                row = p["events"][0]["commpage_snapshot"]["windows"]["user_legacy"][0]
                row[key] = value
                with self.assertRaises(ValueError):
                    check(p, c, g)

    def test_paired_raw_command_and_coordinate_substitution_rejected(self):
        p, c, g = observations()
        shot = p["events"][0]["commpage_snapshot"]
        shot["windows"]["user_legacy"][0]["address"] = hex(USER_RO)
        shot["packets"][5]["command"] = f"m{USER_RO:x},28"
        with self.assertRaises(ValueError):
            check(p, c, g)

    def test_truncated_nonhex_and_rehashed_extra_reply_rejected(self):
        for response in ("00", "E22", "gg" * 40, "00" * 41):
            with self.subTest(response=response[:8]):
                p, c, g = observations()
                shot = p["events"][0]["commpage_snapshot"]
                packet = shot["packets"][5]
                packet.update(response=response, response_chars=len(response),
                              response_sha256=sha(response.encode()))
                with self.assertRaises(ValueError):
                    check(p, c, g)

    def test_mixed_execution_or_phase_rejected(self):
        for key, value in (("execution_id", "b28737fb-e74c-4625-a9f0-42b4cb9fb70c"),
                           ("phase", "pre")):
            with self.subTest(key=key):
                p, c, g = observations()
                p["events"][7]["commpage_snapshot"][key] = value
                with self.assertRaises(ValueError):
                    check(p, c, g)

    def test_raw_stop_context_cannot_be_substituted(self):
        for key in ("label", "stop_reply", "pc", "sp", "cpsr", "raw_core_sha256"):
            with self.subTest(key=key):
                p, c, g = observations()
                p["events"][0]["commpage_snapshot"]["context"][key] = "different"
                with self.assertRaises(ValueError):
                    check(p, c, g)

    def test_changed_after_core_raw_packet_rejected(self):
        p, c, g = observations()
        after = p["events"][0]["commpage_snapshot"]["core_after"]
        change_core(after, x15=0x9999)
        with self.assertRaises(ValueError):
            check(p, c, g)

    def test_capture_overlapping_a_later_event_rejected(self):
        p, c, g = observations()
        p["events"][0]["commpage_snapshot"]["finished_monotonic"] = 2.1
        with self.assertRaises(ValueError):
            check(p, c, g)

    def test_extra_or_missing_capture_rejected(self):
        for extra in (False, True):
            with self.subTest(extra=extra):
                p, c, g = observations()
                if extra:
                    p["events"][2]["commpage_snapshot"] = copy.deepcopy(p["events"][0]["commpage_snapshot"])
                else:
                    del p["events"][7]["commpage_snapshot"]
                with self.assertRaises(ValueError):
                    check(p, c, g)

    def test_invalid_kernel_pointer_is_preserved_as_failure(self):
        p, c, g = observations()
        event = p["events"][0]; remote = FakeRemote(registers(event))
        remote.globals[GLOBALS["kernel_rw"][1]] = bytes(8)
        with mock.patch.object(capture.time, "monotonic",
                               side_effect=itertools.count(1.001, 0.001)):
            event["commpage_snapshot"] = capture_snapshot(remote, event, remote.values, "pre", EXECUTION)
        self.assertEqual(event["commpage_snapshot"]["globals"]["kernel_rw"]["data_hex"], "00" * 8)
        with self.assertRaises(ValueError):
            check(p, c, g)

    def test_old_full_dispatch_failure_remains_a_failure(self):
        p, c, g = observations()
        change_core(p["events"][4], x0=0)
        with self.assertRaises(ValueError):
            check(p, c, g)

    def test_proxy_returns_original_values_and_forwards_original_requests(self):
        p, _, _ = fixture()
        event = p["events"][0]
        remote = FakeRemote(registers(event))
        proxy = SnapshotRemote(remote, EXECUTION)
        with mock.patch.object(capture.time, "monotonic",
                               side_effect=itertools.count(1.001, 0.001)):
            values = proxy.core_registers(event)
        self.assertIs(values, remote.values)
        self.assertTrue(all(x == "qqemu.PhyMemMode" or x.startswith("m") for x in remote.requests))
        self.assertEqual(proxy.request("Z1,1234,4"), "unchanged:Z1,1234,4")
        self.assertEqual(proxy.captures[0]["phase"], "pre")

    def test_proxy_does_not_swallow_original_core_failure(self):
        remote = FakeRemote({})
        error = RuntimeError("original core read failed")
        remote.core_error = error
        proxy = SnapshotRemote(remote, EXECUTION)
        with self.assertRaises(RuntimeError) as result:
            proxy.core_registers({"label": "_owned_syscall38_pre"})
        self.assertIs(result.exception, error)
        self.assertEqual(proxy.captures, [])

    def test_proxy_ignores_other_stops(self):
        p, _, _ = fixture()
        event = p["events"][7]
        proxy = SnapshotRemote(FakeRemote(registers(event)), EXECUTION)
        proxy.core_registers(event)
        self.assertNotIn("commpage_snapshot", event)
        self.assertEqual(proxy.captures, [])

    def test_unpinned_original_inputs_rejected(self):
        with self.assertRaises(ValueError):
            bind_contract(b"not the original collection", b"not original dyld")

    def test_new_generation_cannot_relabel_old_cli_or_sources(self):
        p, _, _ = observations()
        base, _ = generation(p)
        mutations = (
            ("base_commit", "ed88e7de5f7cca61d2758b7b4898e3ec62b5680c"),
            ("base_tree", "0" * 40), ("execution_id", "not-a-frozen-uuid"),
            ("guest_started_at_creation", True), ("raw_trace_sealer_fixed_before_guest", False))
        for key, value in mutations:
            with self.subTest(key=key):
                bad = copy.deepcopy(base); bad[key] = value
                with self.assertRaises(ValueError):
                    validate_generation(bad)
        bad = copy.deepcopy(base); bad["files"]["observer"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            validate_generation(bad)

    def test_new_generation_invocation_and_source_binding_rejected(self):
        p, _, _ = observations(); base, contract = generation(p)
        validate_binding(base, p, contract)
        mutations = ("execution_id", "python_invocation", "invocation_argv", "source_identities",
                     "input_identities", "captures", "source_unchanged", "additional_inputs_unchanged")
        for key in mutations:
            with self.subTest(key=key):
                bad = copy.deepcopy(p)
                value = bad["commpage_observation"][key]
                bad["commpage_observation"][key] = False if isinstance(value, bool) else (
                    [] if isinstance(value, list) else {} if isinstance(value, dict) else "different")
                with self.assertRaises(ValueError):
                    validate_binding(base, bad, contract)


if __name__ == "__main__":
    unittest.main()
