"""Synthetic raw-event rejection tests. No guest execution is asserted."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_syscall38.runtime_contract import CODE_SHA256, FUNCTIONS, bind_contract
from route_a_syscall38.runtime_check import verify_dispatch
from route_a_syscall38.seal import bind_run
from route_a_pacga_el0.verify import registers, memory
from route_a_pacga_el0.x18_return import GATE_BYTES, ENTRY_SP0_BYTES, PHASE_OFFSETS

FIXTURE = json.loads((Path(__file__).parent / "fixtures/route-a-syscall38-runtime.json").read_text())
CODE = bytes.fromhex(FIXTURE["owned_code_hex"])
CONTRACT = FIXTURE["contract"]
BASE, SP = 0x100000000, 0x16f000000
FRAME, THREAD, PROC, KSP = (0xfffffff504570000, 0xfffffff251450000,
                           0xfffffff251550000, 0xfffffff504568000)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def core(**changes):
    values = {f"x{i}": 0x1000 + i for i in range(31)}
    values.update(sp=KSP, pc=0, cpsr=0xc4)
    values.update(changes)
    return values


def set_core(event, values):
    raw = struct.pack("<33QI", *[values[f"x{i}"] for i in range(31)],
                      values["sp"], values["pc"], values["cpsr"])
    reply = raw.hex()
    event.update(raw_core_reply=reply, register_reply_chars=len(reply),
                 register_reply_sha256=sha(reply.encode()),
                 registers={key: hex(value) for key, value in values.items()})


def event(label, time, values):
    out = dict(label=label, host_time=time, stop_reply="T05thread:01;")
    set_core(out, values)
    return out


def memory_item(address, raw):
    reply = raw.hex()
    return dict(status="complete", address=hex(address), bytes_read=len(raw),
        limit_bytes=len(raw), data_hex=reply, chunks=[dict(address=hex(address),
            requested_bytes=len(raw), command=f"m{address:x},{len(raw):x}",
            response=reply, response_chars=len(reply), response_sha256=sha(reply.encode()))])


def complete_item(address, raw):
    return dict(status="complete", address=hex(address), requested_bytes=len(raw),
        data_hex=raw.hex(), chunks=[memory_item(address + i, raw[i:i + 1024])
                                   for i in range(0, len(raw), 1024)])


def frame_item(raw, address=FRAME):
    out = memory_item(address, raw)
    saved = {f"x{i}": value for i, value in enumerate(struct.unpack_from("<29Q", raw, 8))}
    for name, offset in (("fp", 240), ("lr", 248), ("sp", 256), ("pc", 264), ("far", 280)):
        saved[name] = struct.unpack_from("<Q", raw, offset)[0]
    cpsr = struct.unpack_from("<I", raw, 272)[0]
    out.update(saved={k: hex(v) for k, v in saved.items()}, cpsr=hex(cpsr),
        esr=hex(struct.unpack_from("<Q", raw, 288)[0]), flavor=21, count=72,
        saved_el0=cpsr & 31 == 0, syscall_number=saved["x16"],
        carry=bool(cpsr & (1 << 29)))
    return out


def raw_frame(values):
    raw = bytearray(296)
    struct.pack_into("<II", raw, 0, 21, 72)
    struct.pack_into("<29Q", raw, 8, *[values[f"x{i}"] for i in range(29)])
    for key, offset in (("x29", 240), ("x30", 248), ("sp", 256), ("pc", 264)):
        struct.pack_into("<Q", raw, offset, values[key])
    struct.pack_into("<I", raw, 272, values["cpsr"])
    struct.pack_into("<Q", raw, 280, 0x123456)
    struct.pack_into("<Q", raw, 288, 0x56000080)
    return bytes(raw)


def make_gate():
    base, entry = 0xfffffff00a000000, 0xfffffff00a001000
    return dict(base=hex(base), code_hex=GATE_BYTES.hex(), kernel_mode=4,
        entry_sp0=dict(base=hex(entry), code_hex=ENTRY_SP0_BYTES.hex()),
        phases={name: hex(base + offset) for name, offset in PHASE_OFFSETS.items()})


def fixture():
    """Build synthetic packets using real pinned instruction bytes."""
    contract, gate = copy.deepcopy(CONTRACT), make_gate()
    uthread, retval = THREAD + 0x690, THREAD + 0x690 + 0x40
    unix = int(contract["functions"]["_unix_syscall"]["base"], 16)
    handler = int(contract["functions"]["_sys_crossarch_trap"]["base"], 16)
    helper = int(contract["functions"]["_arm_prepare_syscall_return"]["base"], 16)
    call_pc, return_pc = int(contract["dispatch_call"], 16), int(contract["handler_return"], 16)
    helper_return = int(contract["helper_return"], 16)
    slot = int(contract["sysent_slot"], 16)
    user = core(pc=BASE + 200, sp=SP, cpsr=0x90000000,
        x0=0, x1=0x5151, x2=0, x3=SP + 0x88, x16=38, x18=0x1818)
    entered_values = dict(user, pc=BASE + 204)
    entered_raw = raw_frame(entered_values)
    prepared_values = dict(entered_values, x0=45, x1=0, cpsr=0xb0000000)
    prepared_raw = raw_frame(prepared_values)
    protected = struct.pack("<6Q", 0xa1, SP + 0xa0, 0xb2, 0xc3, 0, 0xd4)

    pre = event("_owned_syscall38_pre", 1.0, user)
    pre.update(owned_code=complete_item(BASE, CODE),
        instruction=memory_item(BASE + 200, CODE[200:204]),
        protected_output=memory_item(SP + 0x80, protected))
    entered = event("_unix_syscall", 2.0, core(pc=unix, x0=FRAME, x1=THREAD, x2=PROC))
    entered.update(actual_saved_state=frame_item(entered_raw),
        unix_code=complete_item(unix, bytes.fromhex(contract["functions"]["_unix_syscall"]["code_hex"])),
        thread_getter=memory_item(int(contract["getter"]["base"], 16),
            bytes.fromhex(contract["getter"]["code_hex"])))
    call_regs = core(pc=call_pc, sp=KSP - 128, x0=PROC, x1=uthread, x2=retval,
        x8=handler, x19=uthread, x20=FRAME, x21=PROC, x22=slot, x24=retval)
    call = event("_syscall38_dispatch_call", 3.0, call_regs)
    unix_code = bytes.fromhex(contract["functions"]["_unix_syscall"]["code_hex"])
    offset = call_pc - unix
    call.update(state=frame_item(entered_raw), live_sysent=memory_item(slot,
        bytes.fromhex(contract["expected_expanded_slot_hex"])),
        live_nsysent=memory_item(int(contract["nsysent_address"], 16), struct.pack("<I", 558)),
        call_window=memory_item(call_pc - 16, unix_code[offset - 16:offset + 4]),
        handler_code=memory_item(handler, bytes.fromhex(contract["functions"]["_sys_crossarch_trap"]["code_hex"])),
        uu_arg=memory_item(uthread, bytes(8)), retval=memory_item(retval, bytes(8)))
    handler_regs = dict(call_regs, pc=handler, x30=return_pc)
    call["dispatch_step"] = dict(removed_watch=dict(command=f"z1,{call_pc:x},4", response="OK"),
        command="s", response="T05thread:01;", after=event("_syscall38_blr_step", 3.5, handler_regs))
    handled = event("_sys_crossarch_trap", 4.0, handler_regs)
    handled.update(state=frame_item(entered_raw), handler_code=copy.deepcopy(call["handler_code"]),
        uu_arg=memory_item(uthread, bytes(8)), retval=memory_item(retval, bytes(8)))
    returned_regs = dict(handler_regs, pc=return_pc, x0=45, x8=22, x9=45,
                         cpsr=0x600000c4)
    returned = event("_syscall38_handler_return", 5.0, returned_regs)
    returned.update(state=frame_item(entered_raw), retval=memory_item(retval, bytes(8)))
    helper_regs = dict(returned_regs, pc=helper, x0=slot, x1=FRAME, x2=uthread,
                       x3=45, x30=helper_return)
    preparing = event("_arm_prepare_syscall_return", 6.0, helper_regs)
    preparing.update(before_return_state=frame_item(entered_raw),
        helper_code=memory_item(helper, bytes.fromhex(contract["functions"]["_arm_prepare_syscall_return"]["code_hex"])))
    prepared = event("_arm_prepare_syscall_return.return", 7.0, dict(helper_regs, pc=helper_return))
    prepared["after_return_state"] = frame_item(prepared_raw)
    post = event("_owned_syscall_return", 11.0, dict(prepared_values, x18=0))
    post.update(protected_output=memory_item(SP + 0x80, protected),
        owned_init_el0_verification=dict(code=complete_item(BASE, CODE),
            user_instruction=memory_item(BASE + 204, CODE[204:208])),
        syscall_context=dict(number=38, error=45, restart=False, special_return=None,
            expected_pc=hex(BASE + 204), after_carry=True,
            after_saved=copy.deepcopy(prepared["after_return_state"]["saved"]),
            inputs=dict(entry_event_index=1, number=38,
                entry_saved=copy.deepcopy(entered["actual_saved_state"]["saved"]))))
    snapshots = []
    for i, phase in enumerate(("pre", "policy", "common")):
        shot = event("_x18_gate_" + phase, 8.0 + i,
            core(pc=int(gate["phases"][phase], 16), sp=FRAME, x21=FRAME,
                 x3=THREAD, x18=0, x1=0))
        shot.update(phase=phase, state=frame_item(prepared_raw))
        if phase == "pre":
            shot["gate_code"] = memory_item(int(gate["base"], 16), GATE_BYTES)
            shot["entry_sp0_code"] = memory_item(int(gate["entry_sp0"]["base"], 16), ENTRY_SP0_BYTES)
        snapshots.append(shot)
    post["x18_return_gate"] = dict(kind="ordinary",
        anchor=dict(entry_event=1, helper_return_event=6, el0_event=7), snapshots=snapshots,
        armed_watches=[dict(command=f"Z1,{int(address, 16):x},4", response="OK")
                       for address in gate["phases"].values()], unconsumed_watches=[])
    return dict(origin="synthetic unit fixture; no actual execution claim",
        events=[pre, entered, call, handled, returned, preparing, prepared, post]), contract, gate


def change_core(event, **changes):
    values = {key: int(value, 16) for key, value in event["registers"].items()}
    values.update(changes)
    set_core(event, values)


def replace_memory(item, raw):
    return memory_item(int(item["address"], 16), raw)


def paired_prepared(progress, offset, width, value, core_key=None):
    """Update raw helper/gate/EL0 projections together, not just a checksum."""
    events = progress["events"]
    targets = [(events[6], "after_return_state")] + [(e, "state") for e in events[7]["x18_return_gate"]["snapshots"]]
    for owner, key in targets:
        raw = bytearray.fromhex(owner[key]["data_hex"])
        raw[offset:offset + width] = value.to_bytes(width, "little")
        owner[key] = frame_item(bytes(raw))
    events[7]["syscall_context"]["after_saved"] = copy.deepcopy(events[6]["after_return_state"]["saved"])
    if core_key is not None:
        change_core(events[7], **{core_key: value})


class DispatchRawTests(unittest.TestCase):
    def setUp(self):
        self.progress, self.contract, self.gate = fixture()

    def check(self, progress=None):
        return verify_dispatch(self.progress if progress is None else progress,
                               self.contract, self.gate, CODE)

    def rejected(self, mutate):
        candidate = copy.deepcopy(self.progress)
        mutate(candidate)
        with self.assertRaises((ValueError, KeyError, IndexError)):
            self.check(candidate)

    def test_real_byte_fixture_is_not_execution_evidence(self):
        self.assertFalse(FIXTURE["actual_xnu_dispatch_verified"])
        self.assertEqual(sha(CODE), CODE_SHA256)
        for name, (length, digest) in FUNCTIONS.items():
            raw = bytes.fromhex(self.contract["functions"][name]["code_hex"])
            self.assertEqual((len(raw), sha(raw)), (length, digest))
        original = copy.deepcopy(self.progress)
        result = self.check()
        self.assertTrue(result["raw_chain_consistent"])
        self.assertFalse(result["actual_xnu_dispatch_verified"])
        self.assertEqual(result["error_transition"]["compared_registers"], 33)
        self.assertEqual(self.progress, original)

    def test_static_binding_does_not_admit_small_foreign_inputs(self):
        with self.assertRaises(ValueError):
            bind_contract(b"static report is not a kernel", b"not the signed Mach-O")

    def test_missing_or_duplicate_actual_handler_events(self):
        for index in (0, 1, 2, 3, 4, 5, 6, 7):
            with self.subTest(missing=index):
                self.rejected(lambda p: p["events"].pop(index))
        self.rejected(lambda p: p["events"].insert(4, copy.deepcopy(p["events"][3])))

    def test_reordered_or_nonfinite_times(self):
        self.rejected(lambda p: p["events"].__setitem__(slice(2, 4), list(reversed(p["events"][2:4]))))
        for index in range(8):
            with self.subTest(index=index):
                self.rejected(lambda p: p["events"][index].__setitem__("host_time", float("nan")))

    def test_actual_live_sysent_must_be_expanded_with_exact_abi(self):
        def encoded(p):
            item = p["events"][2]["live_sysent"]
            p["events"][2]["live_sysent"] = replace_memory(item, bytes.fromhex(self.contract["encoded_slot_hex"]))
        self.rejected(encoded)
        for offset in (0, 8, 16, 20, 22):
            with self.subTest(offset=offset):
                def mutate(p):
                    item = p["events"][2]["live_sysent"]
                    raw = bytearray.fromhex(item["data_hex"]); raw[offset] ^= 1
                    p["events"][2]["live_sysent"] = replace_memory(item, bytes(raw))
                self.rejected(mutate)

    def test_actual_nsysent_count(self):
        self.rejected(lambda p: p["events"][2].__setitem__("live_nsysent",
            replace_memory(p["events"][2]["live_nsysent"], struct.pack("<I", 559))))

    def test_dispatch_identity_and_target_registers(self):
        for name in ("sp", "x0", "x1", "x2", "x8", "x19", "x20", "x21", "x22", "x24"):
            with self.subTest(register=name):
                self.rejected(lambda p: change_core(p["events"][2],
                    **{name: int(p["events"][2]["registers"][name], 16) + 8}))

    def test_actual_call_and_complete_function_bytes(self):
        for index, key in ((1, "thread_getter"), (2, "call_window"), (2, "handler_code"),
                           (3, "handler_code"), (5, "helper_code")):
            with self.subTest(index=index, key=key):
                def mutate(p):
                    item = p["events"][index][key]
                    raw = bytearray.fromhex(item["data_hex"]); raw[0] ^= 1
                    p["events"][index][key] = replace_memory(item, bytes(raw))
                self.rejected(mutate)
        def unix(p):
            item = p["events"][1]["unix_code"]
            raw = bytearray.fromhex(item["data_hex"]); raw[-1] ^= 1
            p["events"][1]["unix_code"] = complete_item(int(item["address"], 16), bytes(raw))
        self.rejected(unix)

    def test_marshalled_namespace_is_actual_uu_arg(self):
        for index in (2, 3):
            with self.subTest(index=index):
                self.rejected(lambda p: p["events"][index].__setitem__("uu_arg",
                    replace_memory(p["events"][index]["uu_arg"], struct.pack("<Q", 1))))

    def test_handler_entry_all_core_fields_follow_blr(self):
        for name in [f"x{i}" for i in range(31)] + ["sp", "pc", "cpsr"]:
            with self.subTest(register=name):
                self.rejected(lambda p: change_core(p["events"][3],
                    **{name: int(p["events"][3]["registers"][name], 16) ^ 1}))

    def test_blr_single_step_receipt_and_endpoint(self):
        self.rejected(lambda p: p["events"][2].pop("dispatch_step"))
        self.rejected(lambda p: p["events"][2]["dispatch_step"].__setitem__("command", "c"))
        self.rejected(lambda p: p["events"][2]["dispatch_step"]["removed_watch"].__setitem__("response", "E22"))
        self.rejected(lambda p: change_core(p["events"][2]["dispatch_step"]["after"], x8=0))
        self.rejected(lambda p: p["events"][2]["dispatch_step"]["after"].__setitem__("host_time", 4.5))
        self.rejected(lambda p: p["events"][2]["dispatch_step"]["after"].__setitem__("stop_reply", "T05thread:02;"))

    def test_handler_complete_return_behavior(self):
        for name in [f"x{i}" for i in range(31)] + ["sp", "pc", "cpsr"]:
            with self.subTest(register=name):
                self.rejected(lambda p: change_core(p["events"][4],
                    **{name: int(p["events"][4]["registers"][name], 16) ^ 1}))

    def test_kernel_retval_observations(self):
        for index in (2, 3, 4):
            with self.subTest(index=index):
                self.rejected(lambda p: p["events"][index].__setitem__("retval",
                    replace_memory(p["events"][index]["retval"], struct.pack("<Q", 9))))

    def test_saved_frame_address_and_before_helper_bytes(self):
        for index, key in ((1, "actual_saved_state"), (2, "state"), (3, "state"),
                           (4, "state"), (5, "before_return_state"), (6, "after_return_state")):
            with self.subTest(index=index):
                self.rejected(lambda p: p["events"][index].__setitem__(key,
                    frame_item(bytes.fromhex(p["events"][index][key]["data_hex"]), FRAME + 8)))
        for offset in (0, 4, 8 + 7 * 8, 272, 276, 280, 288):
            with self.subTest(offset=offset):
                def mutate(p):
                    raw = bytearray.fromhex(p["events"][5]["before_return_state"]["data_hex"])
                    raw[offset] ^= 1
                    p["events"][5]["before_return_state"] = frame_item(bytes(raw))
                self.rejected(mutate)

    def test_helper_identity_errno_and_matched_completion(self):
        for name in ("pc", "sp", "x0", "x1", "x2", "x3", "x19", "x20", "x21", "x22", "x24", "x30"):
            with self.subTest(entry=name):
                self.rejected(lambda p: change_core(p["events"][5],
                    **{name: int(p["events"][5]["registers"][name], 16) + 8}))
        for name in ("pc", "sp", "x30", *[f"x{i}" for i in range(19, 30)]):
            with self.subTest(returned=name):
                self.rejected(lambda p: change_core(p["events"][6],
                    **{name: int(p["events"][6]["registers"][name], 16) + 8}))

    def test_paired_prepared_gate_actual_register_changes(self):
        fields = [(f"x{i}", 8 + i * 8) for i in range(29)] + [("x29", 240), ("x30", 248), ("sp", 256), ("pc", 264)]
        for name, offset in fields:
            with self.subTest(register=name):
                old = int.from_bytes(bytes.fromhex(self.progress["events"][6]["after_return_state"]["data_hex"])[offset:offset + 8], "little")
                self.rejected(lambda p: paired_prepared(p, offset, 8, old ^ 1, name))

    def test_all_paired_cpsr_bit_mutations(self):
        for bit in range(32):
            with self.subTest(bit=bit):
                self.rejected(lambda p: paired_prepared(p, 272, 4, 0xb0000000 ^ (1 << bit), "cpsr"))

    def test_extra_saved_bytes_are_not_ignored(self):
        for offset, width in ((276, 4), (280, 8), (288, 8)):
            with self.subTest(offset=offset):
                raw = bytes.fromhex(self.progress["events"][6]["after_return_state"]["data_hex"])
                old = int.from_bytes(raw[offset:offset + width], "little")
                self.rejected(lambda p: paired_prepared(p, offset, width, old ^ 1))

    def test_gate_thread_cannot_be_consistently_replaced(self):
        def mutate(p):
            for e in p["events"][7]["x18_return_gate"]["snapshots"]:
                change_core(e, x3=THREAD + 8)
        self.rejected(mutate)

    def test_gate_policy_missing_or_false_preserve(self):
        self.rejected(lambda p: p["events"][7]["x18_return_gate"]["snapshots"].pop(1))
        self.rejected(lambda p: change_core(p["events"][7]["x18_return_gate"]["snapshots"][1], x1=1 << 48))
        self.rejected(lambda p: change_core(p["events"][7], x18=0x1818))

    def test_context_only_projections_cannot_override_raw_chain(self):
        for key, value in (("number", 20), ("number", 38.0), ("error", 0), ("error", 45.0), ("restart", True),
                           ("special_return", "EJUSTRETURN"), ("after_carry", False),
                           ("expected_pc", hex(BASE + 208))):
            with self.subTest(key=key):
                self.rejected(lambda p: p["events"][7]["syscall_context"].__setitem__(key, value))
        self.rejected(lambda p: p["events"][7]["syscall_context"]["inputs"].__setitem__("entry_event_index", 0))
        self.rejected(lambda p: p["events"][7]["syscall_context"]["inputs"].__setitem__("entry_event_index", True))
        self.rejected(lambda p: p["events"][7]["syscall_context"]["inputs"].__setitem__("number", 20))
        self.rejected(lambda p: p["events"][7]["syscall_context"]["inputs"]["entry_saved"].__setitem__("x7", "0x9"))
        self.rejected(lambda p: p["events"][7]["syscall_context"]["after_saved"].__setitem__("x7", "0x9"))

    def test_owned_output_whole_region_and_actual_post_instruction(self):
        for index in (0, 7):
            for offset in (0, 8, 16, 24, 32, 40):
                with self.subTest(event=index, offset=offset):
                    def mutate(p):
                        item = p["events"][index]["protected_output"]
                        raw = bytearray.fromhex(item["data_hex"]); raw[offset] ^= 1
                        p["events"][index]["protected_output"] = replace_memory(item, bytes(raw))
                    self.rejected(mutate)
        self.rejected(lambda p: change_core(p["events"][7], pc=BASE + 208))

    def test_complete_owned_code_required_at_both_el0_points(self):
        for index in (0, 7):
            with self.subTest(index=index):
                def mutate(p):
                    owner = p["events"][0] if index == 0 else p["events"][7]["owned_init_el0_verification"]
                    key = "owned_code" if index == 0 else "code"
                    raw = bytearray(CODE); raw[-1] ^= 1
                    owner[key] = complete_item(BASE, bytes(raw))
                self.rejected(mutate)

    def test_same_stopped_thread_and_valid_packet_projection(self):
        for index in range(8):
            with self.subTest(index=index):
                self.rejected(lambda p: p["events"][index].__setitem__("stop_reply", "T05thread:02;"))
        self.rejected(lambda p: p["events"][4]["registers"].__setitem__("x0", "0x16"))

    def test_actual_el0_complete_register_set(self):
        for name in [f"x{i}" for i in range(31)] + ["sp", "pc", "cpsr"]:
            with self.subTest(register=name):
                self.rejected(lambda p: change_core(p["events"][7],
                    **{name: int(p["events"][7]["registers"][name], 16) ^ 1}))


class RunBindingTests(unittest.TestCase):
    """Synthetic run metadata consistency only; never invoke seal() or main()."""
    def setUp(self):
        # Retain the tiny synthetic raw files for inspection; do not delete evidence.
        self.run = Path(tempfile.mkdtemp(prefix="route-a-syscall38-synthetic-"))
        for name, content in (("progress.json", b"{}"), ("serial.log", b"synthetic\n")):
            (self.run / name).write_bytes(content)
        roles = ("kernel", "native", "owned_init", "probe_build", "static_binding", "root_report",
                 "pin_file", "loaded_image", "loader_report", "seed", "root_image",
                 "trust_cache", "owner_manifest", "qemu", "adapter", "observer")
        files = {role: dict(path="/synthetic/" + role, bytes=1, sha256="a" * 64) for role in roles}
        files["qemu"]["sha256"] = "a8122d00b3148e967674a816f71ea55faf1c7fd024f3f327f45af35b7b10b3eb"
        self.preflight = dict(files=files)
        self.progress = dict(input_identities={role: {k: files[role][k] for k in ("path", "sha256")}
            for role in ("kernel", "native", "owned_init", "probe_build", "static_binding", "root_report", "pin_file")},
            observer_sha256=files["observer"]["sha256"], clock_mode="instruction-4ns",
            full_apple_userspace_claimed=False)
        def row(role):
            f = files[role]
            return dict(path=f["path"], size=f["bytes"], sha256=f["sha256"])
        self.report = dict(inputs=[row(role) for role in
            ("kernel", "loaded_image", "loader_report", "seed", "root_image", "trust_cache", "owner_manifest")],
            tools=dict(qemu=dict(resolved_binary=row("qemu"))),
            adapter=dict(path=files["adapter"]["path"], sha256=files["adapter"]["sha256"], unchanged=True),
            qemu=dict(firmware_payloads=[dict(name="TrustCache", **row("trust_cache")),
                                        dict(name="OwnerRootManifest", **row("owner_manifest"))],
                      argv=["synthetic-qemu", "-m", "896"], timeout_seconds=300, network_devices=[]),
            outputs=[dict(path=str(self.run / name), size=(self.run / name).stat().st_size,
                          sha256=sha((self.run / name).read_bytes())) for name in ("progress.json", "serial.log")])

    def check(self):
        return bind_run(self.preflight, self.progress, self.report, self.run)

    def test_consistent_synthetic_metadata_has_no_proof_return(self):
        self.assertIsNone(self.check())

    def test_changed_actual_inputs_tools_and_trace_rejected(self):
        original = copy.deepcopy(self.report)
        mutations = [
            lambda r: r["inputs"][0].__setitem__("sha256", "b" * 64),
            lambda r: r["tools"]["qemu"]["resolved_binary"].__setitem__("sha256", "b" * 64),
            lambda r: r["adapter"].__setitem__("unchanged", False),
            lambda r: r["qemu"]["firmware_payloads"][1].__setitem__("path", "/another/manifest"),
            lambda r: r["outputs"][0].__setitem__("sha256", "b" * 64),
            lambda r: r["qemu"].__setitem__("timeout_seconds", 301),
            lambda r: r["qemu"].__setitem__("argv", ["synthetic-qemu", "-m", "1024"]),
            lambda r: r["qemu"].__setitem__("network_devices", ["unexpected"])]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                self.report = copy.deepcopy(original); mutate(self.report)
                with self.assertRaises(ValueError):
                    self.check()

    def test_observer_input_inventory_and_identity(self):
        self.progress["input_identities"]["owned_init"]["sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
