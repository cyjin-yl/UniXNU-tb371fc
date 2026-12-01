"""Raw commpage predicates, subordinate to the unchanged complete dispatch check."""
from __future__ import annotations

import math
import re

from route_a_commpage.capture import kernel_page
from route_a_commpage.contract import GLOBALS, USER_BASE, USER_RO, WINDOWS, sha
from route_a_pacga_el0.verify import registers
from route_a_syscall38.runtime_check import verify_dispatch
from route_a_syscall38.runtime_contract import require


def finite_time(value):
    return type(value) in (int, float) and math.isfinite(value)


def verify_snapshot(event, snapshot, phase, execution_id, next_event_time=None):
    require(snapshot.get("schema") == "route-a-commpage-snapshot-v1" and
            snapshot.get("phase") == phase and snapshot.get("execution_id") == execution_id,
            "snapshot belongs to another execution or stop phase")
    require(snapshot.get("status") == "complete" and
            "error" not in snapshot and "mode_after_error" not in snapshot,
            "additional read failure is not qualified")
    values = registers(event)
    expected_context = dict(label=event["label"], stop_reply=event["stop_reply"],
        pc=hex(values["pc"]), sp=hex(values["sp"]), cpsr=hex(values["cpsr"]),
        raw_core_sha256=event["register_reply_sha256"])
    require(snapshot["context"] == expected_context and values["cpsr"] & 31 == 0,
            "snapshot context differs from the actual stopped EL0 core")
    require(registers(snapshot["core_after"]) == values,
            "additional reads changed the raw core packet")
    begin, end = snapshot["started_monotonic"], snapshot["finished_monotonic"]
    require(finite_time(begin) and finite_time(end) and event["host_time"] <= begin <= end,
            "snapshot time does not follow its stop")
    if next_event_time is not None:
        require(end <= next_event_time, "snapshot overlaps a later execution event")
    packets = snapshot["packets"]
    require(len(packets) == 15 and type(snapshot["mode_before_packet"]) is int and
            type(snapshot["mode_after_packet"]) is int and
            snapshot["mode_before_packet"] == 0 and snapshot["mode_after_packet"] == 14,
            "missing, reused or extra additional packets")
    previous = begin
    for packet in packets:
        start, finish = packet["started_monotonic"], packet["finished_monotonic"]
        require(finite_time(start) and finite_time(finish) and previous <= start <= finish <= end,
                "unordered additional packet times")
        previous = finish
        response = packet.get("response")
        require(isinstance(response, str) and "error" not in packet and
                "response_prefix" not in packet and "response_truncated" not in packet and
                type(packet["response_chars"]) is int and packet["response_chars"] == len(response) and
                packet["response_sha256"] == sha(response.encode()),
                "missing or inconsistent raw additional reply")
    for index in (0, 14):
        require(packets[index]["command"] == "qqemu.PhyMemMode" and
                packets[index]["response"] == "0",
                "additional reads did not remain in debugger virtual mode")

    def read(row, address, count, index):
        require(set(row) == {"address", "bytes", "packet", "data_hex", "sha256"} and
                row["address"] == hex(address) and type(row["bytes"]) is int and
                row["bytes"] == count and type(row["packet"]) is int and row["packet"] == index,
                "additional read coordinate, alias, size or packet index differs")
        packet = packets[index]
        response = packet["response"]
        require(packet["command"] == f"m{address:x},{count:x}" and
                len(response) == 2 * count and re.fullmatch("[0-9a-fA-F]+", response) is not None,
                "invalid or partial raw additional memory reply")
        data = bytes.fromhex(response)
        require(row["data_hex"] == data.hex() and row["sha256"] == sha(data),
                "derived additional memory bytes differ from raw reply")
        return data

    require(set(snapshot["globals"]) == set(GLOBALS), "different additional global inventory")
    global_values = {}
    for index, (role, (_, address)) in enumerate(GLOBALS.items(), 1):
        data = read(snapshot["globals"][role], address, 8, index)
        global_values[role] = int.from_bytes(data, "little")
    require(kernel_page(global_values["kernel_rw"]) and kernel_page(global_values["kernel_ro"]),
            "observed kernel pointer is not a bounded aligned kernel page")
    bases = dict(user_legacy=USER_BASE, user_ro=USER_RO, kernel_rw=global_values["kernel_rw"])
    require(set(snapshot["windows"]) == set(bases), "different additional alias inventory")
    decoded = {}
    index = 5
    for alias, base in bases.items():
        rows = snapshot["windows"][alias]
        require(len(rows) == len(WINDOWS), "missing or extra commpage window")
        decoded[alias] = []
        for row, (offset, size) in zip(rows, WINDOWS):
            decoded[alias].append(read(row, base + offset, size, index))
            index += 1
    header, configuration, flag_bytes = decoded["user_legacy"]
    flags = int.from_bytes(flag_bytes, "little")
    bit = (flags >> 23) & 1
    return dict(phase=phase, stopped_pc=hex(values["pc"]),
        signature_hex=header[:16].hex(), version=int.from_bytes(header[30:32], "little"),
        cpu_capabilities64=hex(int.from_bytes(header[16:24], "little")),
        cpu_capabilities32=hex(int.from_bytes(header[32:36], "little")),
        mode_byte_10c=configuration[12], dyld_flags=hex(flags),
        byte_162=flag_bytes[2], dyld_flags_bit23=bit,
        global_values={key: hex(value) for key, value in global_values.items()},
        debugger_alias_bytes_equal={alias: rows == decoded["user_legacy"]
                                    for alias, rows in decoded.items()},
        capability_global_matches=(int.from_bytes(header[16:24], "little") ==
            global_values["cpu_capabilities"] and int.from_bytes(header[32:36], "little") ==
            global_values["cpu_capabilities"] & 0xffffffff),
        dyld_flags_global_matches=flags == global_values["dyld_flags"],
        conditional_manager_branch=dict(
            condition="if the original LDRB succeeds and reads this observed byte",
            load_address=hex(USER_BASE + 0x162), branch_pc="0x71e4",
            next_pc="0x71e8" if bit else "0x71ec",
            would_clear_object_byte_22=bool(bit)),
        runtime_page_table_permissions_verified=False, el0_load_access_verified=False,
        actual_dyld_branch_executed=False)


def verify_observations(progress, dispatch_contract, gate, code, execution_id):
    # The existing full raw-entry/BLR/helper/EL0 checks remain mandatory.
    dispatch = verify_dispatch(progress, dispatch_contract, gate, code)
    events = progress["events"]
    indices = dict(pre=dispatch["events"]["pre"], post=dispatch["events"]["el0"])
    actual = [i for i, event in enumerate(events) if "commpage_snapshot" in event]
    require(actual == [indices["pre"], indices["post"]], "different commpage stop inventory")
    observations = {}
    for phase, index in indices.items():
        event = events[index]
        observations[phase] = verify_snapshot(event, event["commpage_snapshot"], phase,
            execution_id, events[index + 1]["host_time"] if index + 1 < len(events) else None)
    keys = ("mode_byte_10c", "dyld_flags", "cpu_capabilities64", "cpu_capabilities32")
    return dict(schema="route-a-commpage-raw-contract-result-v1",
        execution_id=execution_id, raw_virtual_read_contract_verified=True,
        debugger_virtual_bytes_observed=False, events=indices, observations=observations,
        sampled_fields_equal_between_stops={key: observations["pre"][key] == observations["post"][key]
                                           for key in keys},
        equality_scope="sampled endpoints only; no intervening-write exclusion",
        runtime_page_table_permissions_verified=False, el0_load_access_verified=False,
        actual_dyld_branch_executed=False, a01_closed=False,
        full_original_apple_userspace=False)
