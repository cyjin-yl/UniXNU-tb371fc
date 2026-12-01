"""Check one complete raw namespace-zero syscall-38 observation chain.

A consistent supplied trace is only an intermediate result. The separate sealer
must bind it to the frozen actual QEMU run and unchanged signed inputs.
"""
from __future__ import annotations

import math
import struct

from route_a_ordinary_error import verify_ordinary_error_return
from route_a_pacga_el0.verify import registers, memory
from route_a_pacga_el0.x18_return import state, stop_thread, verify as verify_gate
from .runtime_contract import (
    CODE_BYTES, CODE_SHA256, HANDLER, GETTER, PRE_OFFSET, POST_OFFSET,
    UTHREAD_OFFSET, RETVAL_OFFSET, require, sha)


def read_at(item, address, length):
    value = memory(item)
    require(int(item["address"], 16) == address and len(value) == length,
            "raw memory address/extent differs")
    return value


def complete_read(item, address, expected):
    require(item["status"] == "complete" and int(item["address"], 16) == address and
            item["requested_bytes"] == len(expected), "complete read range differs")
    chunks, cursor = [], address
    for part in item["chunks"]:
        value = memory(part)
        require(int(part["address"], 16) == cursor and value, "noncontiguous complete read")
        cursor += len(value)
        chunks.append(value)
    require(b"".join(chunks) == bytes.fromhex(item["data_hex"]) == expected,
            "actual complete bytes differ from the frozen input")


def kernel_point(event, address):
    value = registers(event)
    require(value["pc"] == address and value["cpsr"] & 31 == 4,
            "kernel observation is not at the bound EL1t PC")
    return value


def frame_at(item, address):
    values, cpsr, marker, esr, raw = state(item, memory)
    require(int(item["address"], 16) == address and marker == 0 and esr == 0x56000080,
            "saved frame address/marker/ordinary ESR differs")
    return values, cpsr, raw


def verify_dispatch(progress, contract, gate, code):
    require(len(code) == CODE_BYTES and sha(code) == CODE_SHA256,
            "owned code is not the fixed separately signed syscall-38 program")
    events = progress["events"]
    times = [e["host_time"] for e in events]
    require(all(type(t) in (int, float) and math.isfinite(t) for t in times) and
            all(a <= b for a, b in zip(times, times[1:])), "nonfinite or unordered raw events")

    def unique(label, predicate=lambda e, i: True):
        matches = [(i, e) for i, e in enumerate(events) if e["label"] == label and predicate(e, i)]
        require(len(matches) == 1, "missing/repeated raw event: " + label)
        return matches[0]

    pre_i, pre = unique("_owned_syscall38_pre")
    pre_regs = registers(pre)
    base = pre_regs["pc"] - PRE_OFFSET
    require(0 < base < base + CODE_BYTES < 1 << 63 and base % 4096 == 0,
            "invalid actual owned PIE code base")
    require(pre_regs["cpsr"] & 31 == 0 and
            pre_regs["cpsr"] & 0xf0000000 == 0x90000000 and pre_regs["sp"] % 16 == 0,
            "owned pre-SVC mode/NZCV/alignment differs")
    sp = pre_regs["sp"]
    post_i, post = unique("_owned_syscall_return",
        lambda e, i: registers(e)["pc"] == base + POST_OFFSET)
    require((pre_regs["x0"], pre_regs["x1"], pre_regs["x2"], pre_regs["x3"],
             pre_regs["x16"], pre_regs["x18"]) == (0, 0x5151, 0, sp + 0x88, 38, 0x1818),
            "actual owned namespace-zero input differs")
    complete_read(pre["owned_code"], base, code)
    require(read_at(pre["instruction"], pre_regs["pc"], 4) == code[PRE_OFFSET:POST_OFFSET],
            "actual pre-SVC instruction differs")
    protected = struct.pack("<6Q", 0xa1, sp + 0xa0, 0xb2, 0xc3, 0, 0xd4)
    require(read_at(pre["protected_output"], sp + 0x80, 48) == protected,
            "owned pointer slot, target or surrounding sentinels differ before SVC")

    entry_i, entered_event = unique("_unix_syscall",
        lambda e, i: pre_i < i < post_i and frame_at(e["actual_saved_state"],
            registers(e)["x0"])[0]["pc"] == base + POST_OFFSET)
    entered_regs = kernel_point(entered_event, int(contract["functions"]["_unix_syscall"]["base"], 16))
    frame = entered_regs["x0"]
    thread, proc = entered_regs["x1"], entered_regs["x2"]
    require(frame >= 1 << 63 and thread >= 1 << 63 and proc >= 1 << 63,
            "actual syscall frame/thread/process pointers are not kernel pointers")
    entered, entered_cpsr, entered_raw = frame_at(entered_event["actual_saved_state"], frame)
    for index in range(31):
        key = "fp" if index == 29 else "lr" if index == 30 else f"x{index}"
        require(entered[key] == pre_regs[f"x{index}"], "entry spill changed a pre-SVC GPR")
    require(entered["sp"] == sp and entered["pc"] == base + POST_OFFSET and
            entered_cpsr == pre_regs["cpsr"], "entry spill SP/PC/CPSR differs")
    unix = contract["functions"]["_unix_syscall"]
    unix_code = bytes.fromhex(unix["code_hex"])
    complete_read(entered_event["unix_code"], int(unix["base"], 16), unix_code)
    require(read_at(entered_event["thread_getter"], int(contract["getter"]["base"], 16), 8) == GETTER,
            "actual thread-to-uthread instructions differ")
    uthread, retval = thread + UTHREAD_OFFSET, thread + UTHREAD_OFFSET + RETVAL_OFFSET
    slot, handler = int(contract["sysent_slot"], 16), int(contract["functions"]["_sys_crossarch_trap"]["base"], 16)
    call_pc, handler_return = int(contract["dispatch_call"], 16), int(contract["handler_return"], 16)

    call_i, call_event = unique("_syscall38_dispatch_call")
    call = kernel_point(call_event, call_pc)
    require(call["sp"] == entered_regs["sp"] - 128, "dispatcher kernel stack frame differs")
    require((call["x0"], call["x1"], call["x2"], call["x8"],
             call["x19"], call["x20"], call["x21"], call["x22"], call["x24"]) ==
            (proc, uthread, retval, handler, uthread, frame, proc, slot, retval),
            "actual dispatcher arguments, frame, target or sysent slot differ")
    require(read_at(call_event["live_sysent"], slot, 24) ==
            bytes.fromhex(contract["expected_expanded_slot_hex"]),
            "live sysent is not the expected expanded handler/munger/ABI tuple")
    require(read_at(call_event["live_nsysent"], int(contract["nsysent_address"], 16), 4) ==
            struct.pack("<I", 558), "live syscall count differs")
    offset = call_pc - int(unix["base"], 16)
    require(read_at(call_event["call_window"], call_pc - 16, 20) == unix_code[offset - 16:offset + 4] and
            struct.unpack_from("<I", unix_code, offset)[0] == 0xd63f0100,
            "observed actual dispatch is not the bound BLR x8")
    require(read_at(call_event["handler_code"], handler, 24) == HANDLER,
            "actual complete namespace-zero handler differs")
    require(read_at(call_event["uu_arg"], uthread, 8) == bytes(8),
            "actual marshalled namespace is not zero")
    retval_before = read_at(call_event["retval"], retval, 8)
    require(retval_before == bytes(8), "dispatcher retval initialization differs")
    require(frame_at(call_event["state"], frame)[2] == entered_raw,
            "saved input changed before actual handler dispatch")

    handler_i, handler_event = unique("_sys_crossarch_trap")
    at_handler = kernel_point(handler_event, handler)
    for name, value in call.items():
        expected = handler if name == "pc" else handler_return if name == "x30" else value
        require(at_handler[name] == expected, "actual BLR entry transition differs: " + name)
    step = call_event["dispatch_step"]
    require(step["removed_watch"] == dict(command=f"z1,{call_pc:x},4", response="OK") and
            step["command"] == "s" and step["response"] == step["after"]["stop_reply"],
            "missing exact pre-BLR watch removal and actual single-step receipt")
    stepped = kernel_point(step["after"], handler)
    require(stepped == at_handler and
            call_event["host_time"] < step["after"]["host_time"] < handler_event["host_time"] and
            stop_thread(step["after"]) == stop_thread(call_event) == stop_thread(handler_event) and
            handler_i == call_i + 1,
            "the actual BLR single-step endpoint is not the next same-thread handler entry")
    require(read_at(handler_event["handler_code"], handler, 24) == HANDLER and
            read_at(handler_event["uu_arg"], uthread, 8) == bytes(8) and
            read_at(handler_event["retval"], retval, 8) == retval_before,
            "handler entry code/arguments/retval differ")
    require(frame_at(handler_event["state"], frame)[2] == entered_raw,
            "handler entry belongs to a changed saved frame")

    returned_i, returned_event = unique("_syscall38_handler_return")
    returned = kernel_point(returned_event, handler_return)
    for name, value in at_handler.items():
        expected = (45 if name in ("x0", "x9") else 22 if name == "x8" else
                    handler_return if name == "pc" else
                    (value & 0x0fffffff) | 0x60000000 if name == "cpsr" else value)
        require(returned[name] == expected, "complete actual handler return differs: " + name)
    require(frame_at(returned_event["state"], frame)[2] == entered_raw and
            read_at(returned_event["retval"], retval, 8) == retval_before,
            "handler changed its saved frame or kernel retval slots")

    helper_i, helper_event = unique("_arm_prepare_syscall_return",
        lambda e, i: entry_i < i < post_i and registers(e)["x1"] == frame)
    helper_base = int(contract["functions"]["_arm_prepare_syscall_return"]["base"], 16)
    helper = kernel_point(helper_event, helper_base)
    require((helper["x0"], helper["x1"], helper["x2"], helper["x3"], helper["x30"]) ==
            (slot, frame, uthread, 45, int(contract["helper_return"], 16)),
            "error helper is not the same actual callp/frame/uthread/errno invocation")
    require(helper["sp"] == call["sp"], "helper kernel SP differs from actual dispatch")
    for name in ("x19", "x20", "x21", "x22", "x24"):
        require(helper[name] == call[name], "dispatcher identity changed before helper: " + name)
    before, before_cpsr, before_raw = frame_at(helper_event["before_return_state"], frame)
    require(before_raw == entered_raw and before_cpsr == entered_cpsr,
            "helper input does not preserve the actual original error-call frame")
    helper_code = bytes.fromhex(contract["functions"]["_arm_prepare_syscall_return"]["code_hex"])
    require(read_at(helper_event["helper_code"], helper_base, len(helper_code)) == helper_code,
            "actual complete error helper differs")

    prepared_i, prepared_event = unique("_arm_prepare_syscall_return.return",
        lambda e, i: helper_i < i < post_i and
        int(e["after_return_state"]["address"], 16) == frame)
    completed = kernel_point(prepared_event, int(contract["helper_return"], 16))
    require(completed["sp"] == helper["sp"] and completed["x30"] == helper["x30"] and
            all(completed[f"x{i}"] == helper[f"x{i}"] for i in range(19, 30)),
            "helper completion does not match its raw SP/LR/callee-saved context")
    prepared, prepared_cpsr, prepared_raw = frame_at(prepared_event["after_return_state"], frame)
    expected_raw = bytearray(entered_raw)
    struct.pack_into("<QQ", expected_raw, 8, 45, 0)
    struct.pack_into("<I", expected_raw, 272, entered_cpsr | (1 << 29))
    require(prepared_raw == bytes(expected_raw), "helper changed additional saved-state bytes")

    actual = registers(post)
    chain = (pre_i, entry_i, call_i, handler_i, returned_i, helper_i, prepared_i, post_i)
    require(all(a < b for a, b in zip(chain, chain[1:])), "actual dispatch observations are out of order")
    selected = [events[i] for i in chain]
    require(all(a["host_time"] < b["host_time"] for a, b in zip(selected, selected[1:])),
            "actual dispatch event interval is not strict")
    require(len({stop_thread(e) for e in selected}) == 1, "actual stopped debugger thread differs")
    policy = verify_gate(post.get("x18_return_gate"), kind="ordinary", gate=gate,
        expected_pc=base + POST_OFFSET, expected_sp=sp, expected_esr=0x56000080,
        before_time=prepared_event["host_time"], after_event=post,
        anchor=dict(entry_event=entry_i, helper_return_event=prepared_i, el0_event=post_i),
        prepared=prepared, ordinary_states=(entered_event["actual_saved_state"],
            helper_event["before_return_state"], prepared_event["after_return_state"]),
        registers=registers, memory=memory)
    require(all(registers(e)["x3"] == thread for e in post["x18_return_gate"]["snapshots"]),
            "actual final-return kernel thread differs from unix_syscall(thread_act)")
    require(policy["preservation_flag"] is False,
            "this independently signed owned input requires the observed x18 clear path")
    transition = verify_ordinary_error_return(entered, entered_cpsr, prepared, prepared_cpsr,
        actual, errno=45, preserve_x18=policy["preservation_flag"])
    context = post["syscall_context"]
    require(type(context["number"]) is int and type(context["error"]) is int and
            context["number"] == 38 and context["error"] == 45 and
            context["restart"] is False and context["special_return"] is None and
            int(context["expected_pc"], 16) == base + POST_OFFSET and
            context["after_carry"] is True,
            "error-return context projection differs from the actual raw chain")
    require(type(context["inputs"]["entry_event_index"]) is int and
            type(context["inputs"]["number"]) is int and
            context["inputs"]["entry_event_index"] == entry_i and
            context["inputs"]["number"] == 38 and
            {k: int(v, 16) for k, v in context["inputs"]["entry_saved"].items()} == entered and
            {k: int(v, 16) for k, v in context["after_saved"].items()} == prepared,
            "error-return context frame/entry projections differ from raw bytes")
    evidence = post["owned_init_el0_verification"]
    complete_read(evidence["code"], base, code)
    require(read_at(evidence["user_instruction"], base + POST_OFFSET, 4) == code[POST_OFFSET:POST_OFFSET + 4],
            "EL0 return is not before the first MRS")
    require(read_at(post["protected_output"], sp + 0x80, 48) == protected,
            "owned output region differs between the pre-SVC and post-SVC observations")
    return dict(raw_chain_consistent=True, actual_xnu_dispatch_verified=False,
        code_base=hex(base), syscall=38, namespace=0, errno=45,
        events=dict(zip(("pre", "entry", "blr", "handler", "handler_return", "helper",
                         "helper_return", "el0"), chain)),
        kernel_thread=hex(thread), uthread=hex(uthread), saved_frame=hex(frame),
        sysent_slot=hex(slot), handler=hex(handler), dispatch_call=hex(call_pc),
        live_sysent_expanded=True, error_transition=transition, x18_return_policy=policy,
        protected_output=dict(address=hex(sp + 0x80), bytes=48, sha256=sha(protected),
            observation="equal before SVC and at the first post-SVC instruction"),
        handler_static_memory_stores=0, kernel_retval_slots_unchanged=True,
        original_apple_userspace_qualified=False, a01_closed=False)
