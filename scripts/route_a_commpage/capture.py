"""Additional read-only packets at the unchanged syscall observer's two stops."""
from __future__ import annotations

import re
import time

from route_a_commpage.contract import GLOBALS, USER_BASE, USER_RO, WINDOWS, sha
from route_a_syscall38.runtime_contract import PRE_OFFSET, POST_OFFSET, require

MAX_REPLY_CHARS = 4096


def kernel_page(value):
    return (type(value) is int and 0xfffffff000000000 <= value < (1 << 64) - 4096
            and value % 4096 == 0)


def capture_snapshot(remote, event, values, phase, execution_id):
    """Never resumes the guest or substitutes a successful response for an error."""
    result = dict(schema="route-a-commpage-snapshot-v1", phase=phase,
        execution_id=execution_id, status="partial", started_monotonic=time.monotonic(),
        context=dict(label=event["label"], stop_reply=event["stop_reply"],
            pc=hex(values["pc"]), sp=hex(values["sp"]), cpsr=hex(values["cpsr"]),
            raw_core_sha256=event["register_reply_sha256"]),
        packets=[], globals={}, windows={})

    def packet(command):
        row = dict(command=command, started_monotonic=time.monotonic())
        result["packets"].append(row)
        try:
            response = remote.request(command)
        except Exception as error:
            row.update(error=repr(error), finished_monotonic=time.monotonic())
            raise
        row["finished_monotonic"] = time.monotonic()
        require(isinstance(response, str), "non-text debugger reply")
        row.update(response_chars=len(response), response_sha256=sha(response.encode()))
        if len(response) > MAX_REPLY_CHARS:
            row.update(response_prefix=response[:MAX_REPLY_CHARS], response_truncated=True)
            raise ValueError("debugger reply exceeds the additional capture bound")
        row["response"] = response
        return len(result["packets"]) - 1, response

    def read(address, count):
        require(type(address) is int and type(count) is int and
                0 < address < address + count < 1 << 64 and 0 < count <= 0x28,
                "additional memory request leaves the fixed bound")
        index, response = packet(f"m{address:x},{count:x}")
        row = dict(address=hex(address), bytes=count, packet=index)
        require(len(response) == count * 2 and re.fullmatch("[0-9a-fA-F]+", response) is not None,
                "incomplete or invalid additional memory reply")
        data = bytes.fromhex(response)
        row.update(data_hex=data.hex(), sha256=sha(data))
        return row, data

    try:
        index, mode = packet("qqemu.PhyMemMode")
        result["mode_before_packet"] = index
        require(mode == "0", "additional observation did not begin in virtual mode")
        for role, (_, address) in GLOBALS.items():
            row, data = read(address, 8)
            result["globals"][role] = row
        rw = int.from_bytes(bytes.fromhex(result["globals"]["kernel_rw"]["data_hex"]), "little")
        ro = int.from_bytes(bytes.fromhex(result["globals"]["kernel_ro"]["data_hex"]), "little")
        require(kernel_page(rw) and kernel_page(ro), "invalid observed kernel commpage pointer")
        for alias, base in (("user_legacy", USER_BASE), ("user_ro", USER_RO), ("kernel_rw", rw)):
            rows = result["windows"][alias] = []
            for offset, count in WINDOWS:
                row, _ = read(base + offset, count)
                rows.append(row)
        # core_registers is the original Remote method, not the observing proxy.
        after = result["core_after"] = {}
        after_values = remote.core_registers(after)
        after["registers"] = {key: hex(value) for key, value in after_values.items()}
        require(after_values == values, "registers changed during the additional read-only capture")
        result["status"] = "complete"
    except Exception as error:
        result.update(status="failed", error=repr(error))
    finally:
        try:
            index, mode = packet("qqemu.PhyMemMode")
            result["mode_after_packet"] = index
            require(mode == "0", "additional observation did not finish in virtual mode")
        except Exception as error:
            result.update(status="failed", mode_after_error=repr(error))
        result["finished_monotonic"] = time.monotonic()
    return result


class SnapshotRemote:
    """Forward every original call unchanged; attach only additional observations."""

    def __init__(self, remote, execution_id):
        self._remote = remote
        self.execution_id = execution_id
        self.pre_pc = None
        self.captures = []

    def __getattr__(self, name):
        return getattr(self._remote, name)

    def core_registers(self, event):
        # Original failures propagate. No catch or packet replacement occurs here.
        values = self._remote.core_registers(event)
        label = event.get("label")
        phase = None
        if label == "_owned_syscall38_pre":
            phase, self.pre_pc = "pre", values["pc"]
        elif (label == "_owned_syscall_return" and self.pre_pc is not None and
              values["pc"] == self.pre_pc + POST_OFFSET - PRE_OFFSET):
            phase = "post"
        if phase is not None:
            snapshot = capture_snapshot(self._remote, event, values, phase, self.execution_id)
            event["commpage_snapshot"] = snapshot
            self.captures.append(dict(phase=phase, pc=hex(values["pc"]), status=snapshot["status"]))
        return values
