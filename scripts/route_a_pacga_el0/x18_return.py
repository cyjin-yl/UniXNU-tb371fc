"""Read-only, byte-bound evidence for the Route A final x18 return policy.

The C syscall helper's saved frame precedes the assembly policy. Equality with
that frame is valid for x18 only on a recorded preservation path.
"""
from __future__ import annotations

import hashlib
import math
import re
import struct

GATE_BYTES = bytes.fromhex(
    "bf020091e11741b9ff1701b9e26888522208aa723f00026b81000054"
    "e11341b93f10007280000054120080d241d03bd5410080b6f24f40f9e0030091")
# EL0_64_VECTOR writes its PCB to SP_EL0, then explicitly selects SP0.
# This frozen entry and return path therefore run in EL1t, not EL1h.
ENTRY_SP0_BYTES = bytes.fromhex(
    "e007bfa980d038d501400491200040f9014138d5018000f9004118d5"
    "e007c1a8bf4000d5e08700a9e28f01a9")
FIQ_ENTRY_BYTES = bytes.fromhex(
    "96d038d5d71e41f9e10242b921040011e10202b9e10a42b921040011e10a02b9")
MAX_FIQ_RETURNS = 4
RETURN_GATE_MODE = 4
RETURN_TAG = 0x50414347
PRESERVE_BIT = 48
PHASE_OFFSETS = {"pre": 4, "policy": 48, "common": 56}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def bind_gate(image):
    """Admit one exact linked native gate, with symbols and executable ownership."""
    from route_a_fileset_image import header, member
    native = member(image, header(image), "com.apple.kernel")
    command, = native.commands[2]
    so, count, strings, size = struct.unpack_from("<4I", image, command[0] + 8)
    found = {}
    names = ("exception_return_unint_tpidr_x3",
             "exception_return_unint_tpidr_x3_restore_x18",
             "el0_synchronous_vector_64_long", "_fleh_fiq",
             "el0_irq_vector_64_long", "el0_serror_vector_64_long",
             "el0_fiq_vector_64_long", "fleh_dispatch64",
             "_sleh_fiq", "_sleh_interrupt_handler_prologue")
    for index in range(count):
        string, kind, section, _, value = struct.unpack_from(
            "<IBBHQ", image, so + index * 16)
        if kind & 0xe0 or not section:
            continue
        end = image.find(b"\0", strings + string, strings + size)
        name = image[strings + string:end].decode("ascii")
        if name in names:
            found.setdefault(name, []).append(value)
    require(all(len(found.get(name, [])) == 1 for name in names),
            "final x18 gate symbols are not unique")
    base = found[names[0]][0]
    require(found[names[1]][0] == base + 52, "x18 restore label moved")
    require(any(section["addr"] <= base and
                base + len(GATE_BYTES) <= section["addr"] + section["size"]
                for section in native.code), "x18 gate lacks executable ownership")
    offset = native.offset(base, len(GATE_BYTES))
    require(image[offset:offset + len(GATE_BYTES)] == GATE_BYTES,
            "unsupported final x18 gate machine code")
    entry = found[names[2]][0]
    require(any(section["addr"] <= entry and
                entry + len(ENTRY_SP0_BYTES) <= section["addr"] + section["size"]
                for section in native.code), "EL0 SP0 entry lacks executable ownership")
    entry_offset = native.offset(entry, len(ENTRY_SP0_BYTES))
    require(image[entry_offset:entry_offset + len(ENTRY_SP0_BYTES)] == ENTRY_SP0_BYTES,
            "unsupported EL0 SP0 entry machine code")
    fiq = found[names[3]][0]
    guards = {kind: found[name][0] for kind, name in
              (("sync", names[2]), ("irq", names[4]), ("serror", names[5]))}
    for label, address, code in [("FIQ handler", fiq, FIQ_ENTRY_BYTES)] + [
            (kind + " guard", address, ENTRY_SP0_BYTES)
            for kind, address in guards.items()]:
        require(any(section["addr"] <= address and
                    address + len(code) <= section["addr"] + section["size"]
                    for section in native.code), label + " lacks executable ownership")
        location = native.offset(address, len(code))
        require(image[location:location + len(code)] == code,
                "unsupported " + label + " machine code")
    dispatch_binding = {}
    for label, name, length, digest in (
            ("vector", names[6], 88, "5ba046fe7fa62fd33e11bedf0bb88bc0558defacaee170c45e6761612b598880"),
            ("dispatcher", names[7], 356, "6b7ffeedf9cf157dda2fc8e4b6c2ff8451f00ceaa246e193ae35f77fa8d65227")):
        address = found[name][0]
        require(any(section["addr"] <= address and address + length <=
                    section["addr"] + section["size"] for section in native.code),
                "FIQ " + label + " lacks executable ownership")
        location = native.offset(address, length)
        require(hashlib.sha256(image[location:location + length]).hexdigest() == digest,
                "unsupported FIQ completed-spill " + label)
        dispatch_binding[label] = dict(symbol=name, base=hex(address), bytes=length, sha256=digest)
    far_binding = {}
    far_ranges = (
        ("handler_call", names[3], 60, "3c741fc086c116b6a39a05dfa46a9b9454cef03bd244ef12834f1ca345439d0e", names[8]),
        ("fiq_call", names[8], 72, "c00124dc5fcdb49151e4975ffa84c388300780ff0012b4df93bbfea51edf78bf", names[9]),
        ("prologue", names[9], 108, "deb044dab2503e2536964dc7b8120834e8a275e3cad946b47abcff32783cb07a", None))
    for label, name, length, digest, target in far_ranges:
        address = found[name][0]
        require(any(section["addr"] <= address and address + length <=
                    section["addr"] + section["size"] for section in native.code),
                "FIQ FAR " + label + " lacks executable ownership")
        location = native.offset(address, length)
        code = image[location:location + length]
        require(hashlib.sha256(code).hexdigest() == digest,
                "unsupported FIQ FAR sanitization " + label)
        word, = struct.unpack_from("<I", code, length - 4)
        if target is not None:
            displacement = word & 0x3ffffff
            if displacement & (1 << 25):
                displacement -= 1 << 26
            require(word >> 26 == 0b100101 and
                    address + length - 4 + 4 * displacement == found[target][0],
                    "FIQ FAR sanitization call target differs")
        else:
            require(word == 0xf9008e9f, "FIQ prologue does not clear saved FAR at offset 280")
        far_binding[label] = dict(symbol=name, base=hex(address), bytes=length, sha256=digest)
    far_binding["store_pc"] = hex(found[names[9]][0] + 104)
    far_binding["saved_far_offset"] = 280
    far_binding["required_after"] = "0x0"
    return dict(base=hex(base), code_hex=GATE_BYTES.hex(),
                fiq_far_sanitizer=far_binding,
                fiq_dispatch=dispatch_binding,
                fiq_entry=dict(symbol="_fleh_fiq", base=hex(fiq), pc=hex(fiq + 4),
                               code_hex=FIQ_ENTRY_BYTES.hex(),
                               sha256=hashlib.sha256(FIQ_ENTRY_BYTES).hexdigest()),
                reject_async={kind: hex(address) for kind, address in guards.items()},
                kernel_mode=RETURN_GATE_MODE,
                entry_sp0=dict(base=hex(entry), code_hex=ENTRY_SP0_BYTES.hex(),
                               sha256=hashlib.sha256(ENTRY_SP0_BYTES).hexdigest()),
                sha256=hashlib.sha256(GATE_BYTES).hexdigest(),
                preserve_bit=PRESERVE_BIT, return_tag=hex(RETURN_TAG),
                phases={name: hex(base + offset)
                        for name, offset in PHASE_OFFSETS.items()})


def stop_thread(event):
    match = re.search(r"(?:^T[0-9a-fA-F]{2}|;)thread:([^;]+)(?:;|$)",
                      event["stop_reply"])
    require(match is not None, "return observation has no actual stopped thread")
    return match.group(1)


def state(item, memory):
    raw = memory(item)
    require(len(raw) == 296 and struct.unpack_from("<II", raw) == (21, 72),
            "unexpected final-return saved-state ABI")
    values = {f"x{i}": value for i, value in
              enumerate(struct.unpack_from("<29Q", raw, 8))}
    for name, offset in (("fp", 240), ("lr", 248), ("sp", 256),
                         ("pc", 264), ("far", 280)):
        values[name] = struct.unpack_from("<Q", raw, offset)[0]
    cpsr, marker = struct.unpack_from("<II", raw, 272)
    esr = struct.unpack_from("<Q", raw, 288)[0]
    require(values == {key: int(value, 16) for key, value in item["saved"].items()},
            "final-return frame projection differs from raw memory")
    require(cpsr == int(item["cpsr"], 16) and esr == int(item["esr"], 16),
            "final-return status projection differs from raw memory")
    require(cpsr & 31 == 0, "final-return frame is not EL0")
    return values, cpsr, marker, esr, raw


def fiq_sanitized_state(raw):
    """The bound interrupt prologue clears only the eight-byte EL0 FAR slot."""
    require(len(raw) == 296 and struct.unpack_from("<II", raw) == (21, 72) and
            struct.unpack_from("<I", raw, 272)[0] & 31 == 0,
            "FIQ FAR sanitization requires the actual native EL0 saved-state ABI")
    return raw[:280] + bytes(8) + raw[288:]


def fiq_endpoint(event, gate, registers, memory, frame_address=None,
                 kernel_thread=None):
    """Decode actual saved EL0 bytes at _fleh_fiq+4, never a fabricated core packet.

    The handler has completed SPILL_REGISTERS and its first MRS x22,TPIDR_EL1.
    SP is the interrupt stack; x0 and x21 hold the user PCB.
    """
    regs = registers(event)
    require(event.get("label") == "_x18_fiq_entry" and
            regs["pc"] == int(gate["fiq_entry"]["pc"], 16) and
            regs["cpsr"] & 31 == RETURN_GATE_MODE and
            regs["cpsr"] & 0xc0 == 0xc0,
            "FIQ endpoint is not at the bound completed-spill instruction")
    saved, cpsr, marker, esr, raw = state(event["state"], memory)
    address = int(event["state"]["address"], 16)
    require(regs["x0"] == regs["x21"] == address and
            (frame_address is None or address == frame_address) and
            regs["x22"] != 0 and
            (kernel_thread is None or regs["x22"] == kernel_thread),
            "FIQ endpoint belongs to another PCB or kernel thread")
    require(marker == 0, "FIQ entry inherited a PACGA marker")
    require(int(event["handler_code"]["address"], 16) ==
            int(gate["fiq_entry"]["base"], 16) and
            memory(event["handler_code"]) == FIQ_ENTRY_BYTES,
            "actual FIQ handler differs from the bound entry")
    values = {f"x{i}": saved["fp" if i == 29 else "lr" if i == 30 else f"x{i}"]
              for i in range(31)}
    values.update(sp=saved["sp"], pc=saved["pc"], cpsr=cpsr)
    return values, dict(source="fiq-saved-el0-state", frame_address=hex(address),
                        kernel_thread=hex(regs["x22"]), stopped_thread=stop_thread(event),
                        state_sha256=hashlib.sha256(raw).hexdigest(),
                        esr=hex(esr))


def endpoint(event, source, gate, registers, memory, frame_address=None,
             kernel_thread=None):
    if source == "post-el0-core":
        return registers(event), dict(source=source)
    require(source == "fiq-saved-el0-state", "unknown actual PACGA endpoint source")
    return fiq_endpoint(event, gate, registers, memory, frame_address, kernel_thread)


def verify(receipt, *, kind, gate, expected_pc, expected_sp, expected_esr,
           before_time, after_event, anchor, registers, memory, prepared=None,
           ordinary_states=(), after_source="post-el0-core", fiq_entry=None):
    """Check one matched frame at pre-consumption, policy and common-return PCs.

    Ordinary returns require an actual TPIDR value at the byte-bound TBZ.
    Handled PACGA requires the exact one-shot tag, EL0 frame and common-path
    consumption; it must not use an ordinary-policy observation.
    """
    require(kind in ("ordinary", "pacga", "fiq"), "unknown final-return classification")
    require(gate.get("kernel_mode") == RETURN_GATE_MODE,
            "final-return contract is not bound to EL1t/SP0")
    require(isinstance(receipt, dict) and receipt.get("kind") == kind,
            "missing or mismatched final-return receipt")
    require(receipt.get("anchor") == anchor, "final-return invocation indices differ")
    required = ["pre", "common"] if kind == "pacga" else ["pre", "policy", "common"]
    snapshots = receipt.get("snapshots")
    require(isinstance(snapshots, list) and
            [value.get("phase") for value in snapshots] == required,
            "missing, repeated or unordered final-return observations; flag unknown")
    expected_watches = [
        dict(command=f"Z1,{int(address, 16):x},4", response="OK")
        for address in gate["phases"].values()]
    require(receipt.get("armed_watches") == expected_watches,
            "not all final-return watches were armed")
    require(receipt.get("unconsumed_watches") == [],
            "final-return watches were not fully consumed")
    actual, endpoint_identity = endpoint(after_event, after_source, gate, registers, memory)
    require(actual["cpsr"] & 31 == 0 and actual["sp"] == expected_sp,
            "final observation is not the matched EL0 stack")
    thread = stop_thread(after_event)
    prior_time = before_time
    frames, decoded = [], {}
    address, kernel_thread = None, None
    for phase, event in zip(required, snapshots):
        stamp = event["host_time"]
        require(type(stamp) in (int, float) and math.isfinite(stamp) and
                prior_time < stamp < after_event["host_time"],
                "final-return observation leaves its invocation time interval")
        prior_time = stamp
        require(stop_thread(event) == thread, "final-return stopped thread changed")
        regs = registers(event)
        require(regs["pc"] == int(gate["phases"][phase], 16) and
                regs["cpsr"] & 31 == RETURN_GATE_MODE and regs["cpsr"] & 0xc0 == 0xc0,
                "final-return observation is not at the bound EL1t/SP0 instruction")
        frame, cpsr, marker, esr, raw = state(event["state"], memory)
        frame_address = int(event["state"]["address"], 16)
        if address is None:
            address, kernel_thread = frame_address, regs["x3"]
        require(address == frame_address == regs["sp"] == regs["x21"] and
                regs["x3"] == kernel_thread and kernel_thread != 0,
                "final-return observations belong to different saved frames or threads")
        require(frame["pc"] == expected_pc and frame["sp"] == expected_sp and
                cpsr == actual["cpsr"] and esr == expected_esr,
                "final-return user PC/SP/status differs")
        if frames:
            require(raw[:276] + raw[280:] == frames[0][4][:276] + frames[0][4][280:],
                    "saved frame changed between final-return observations")
        frames.append((frame, cpsr, marker, esr, raw))
        decoded[phase] = regs
        if phase != "pre":
            require(marker == 0, "one-shot PACGA marker leaked past consumption")
    first = snapshots[0]
    require(int(first["gate_code"]["address"], 16) == int(gate["base"], 16) and
            memory(first["gate_code"]) == GATE_BYTES,
            "actual final-return gate differs from the bound native code")
    require(int(first["entry_sp0_code"]["address"], 16) ==
            int(gate["entry_sp0"]["base"], 16) and
            memory(first["entry_sp0_code"]) == ENTRY_SP0_BYTES,
            "actual EL0 entry differs from the bound SP0 selection")
    if after_source == "fiq-saved-el0-state":
        endpoint(after_event, after_source, gate, registers, memory, address, kernel_thread)
    saved, _, marker, _, _ = frames[0]
    if prepared is not None:
        require(saved == prepared, "final-return frame differs from the C helper completion")
    far_sanitization = None
    if kind in ("ordinary", "fiq"):
        require(marker == 0, "ordinary return inherited a PACGA handled marker")
        if kind == "ordinary":
            require(len(ordinary_states) == 3, "ordinary entry/helper chain is incomplete")
            for item in ordinary_states:
                values, _, entry_marker, esr, _ = state(item, memory)
                require(int(item["address"], 16) == address and entry_marker == 0 and
                        esr == 0x56000080,
                        "ordinary entry/helper frame or reserved marker differs")
        else:
            require(isinstance(fiq_entry, dict), "FIQ return has no actual handler entry")
            entered, _ = fiq_endpoint(fiq_entry, gate, registers, memory,
                                      address, kernel_thread)
            require(stop_thread(fiq_entry) == thread and
                    fiq_entry["host_time"] == before_time and
                    fiq_sanitized_state(memory(fiq_entry["state"])) == frames[0][4],
                    "FIQ entry differs from the exact FAR-zeroed final-return frame")
            far_sanitization = dict(
                entry_far=fiq_entry["state"]["saved"]["far"],
                return_far=hex(saved["far"]),
                store_pc=gate["fiq_far_sanitizer"]["store_pc"],
                transformation="entry raw bytes with only offsets 280..287 set to zero")
            for index in range(31):
                if index != 18:
                    require(actual[f"x{index}"] == entered[f"x{index}"],
                            "FIQ changed a non-x18 GPR")
            require(actual["cpsr"] == entered["cpsr"] and
                    actual["sp"] == entered["sp"], "FIQ changed EL0 SP or CPSR")
        policy = decoded["policy"]
        require(policy["x18"] == 0, "ordinary policy point did not clear x18 first")
        tpidr = policy["x1"]
        require(type(tpidr) is int and 0 <= tpidr < 1 << 64,
                "ordinary preservation flag is unknown")
        preserve = bool(tpidr & (1 << PRESERVE_BIT))
        expected = saved["x18"] if preserve else 0
    else:
        for index in range(31):
            key = "fp" if index == 29 else "lr" if index == 30 else f"x{index}"
            require(saved[key] == actual[f"x{index}"],
                    "PACGA saved GPR differs from the actual EL0 return: " + key)
        require(marker == RETURN_TAG, "PACGA lacks its successful one-shot marker")
        require(expected_esr & 0xffff8000 == 0x56008000,
                "handled marker belongs to another exception class")
        tpidr, preserve, expected = None, None, saved["x18"]
    require(decoded["common"]["x18"] == expected,
            "final assembly x18 does not match the observed return policy")
    require(actual["x18"] == expected,
            "actual EL0 x18 does not match the observed return policy")
    result = dict(kind=kind, frame_address=hex(address), stopped_thread=thread,
                marker_before=hex(marker), marker_after=0,
                tpidr_el0=None if tpidr is None else hex(tpidr),
                preservation_flag=preserve, expected_x18=hex(expected),
                actual_x18=hex(actual["x18"]),
                phases=required, endpoint=endpoint_identity)
    if far_sanitization is not None:
        result["far_sanitization"] = far_sanitization
    return result
