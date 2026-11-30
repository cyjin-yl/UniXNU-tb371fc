"""Semantic final-return policy checks with self-consistent raw packet fixtures."""
from pathlib import Path
import copy
import hashlib
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_pacga_el0 import x18_return as policy
from route_a_pacga_el0.verify import registers, memory

BASE = 0xfffffff00aee6994
ENTRY = 0xfffffff00aee6390
FRAME = 0xfffffff010000000
THREAD = 0xfffffff020000000
USER_SP = 0x16f001000
USER_PC = 0x100004004
NAMES = [f"x{i}" for i in range(31)] + ["sp", "pc", "cpsr"]


def packet(values, stamp, thread="01"):
    raw = struct.pack("<33QI", *(values[name] for name in NAMES))
    reply = raw.hex()
    return dict(raw_core_reply=reply, register_reply_chars=len(reply),
                register_reply_sha256=hashlib.sha256(reply.encode()).hexdigest(),
                registers={key: hex(value) for key, value in values.items()},
                stop_reply=f"T05thread:{thread};", host_time=stamp)


def memory_item(address, raw):
    reply = raw.hex()
    return dict(status="complete", address=hex(address), limit_bytes=len(raw),
                bytes_read=len(raw), data_hex=reply,
                chunks=[dict(address=hex(address), requested_bytes=len(raw),
                             command=f"m{address:x},{len(raw):x}", response=reply,
                             response_chars=len(reply),
                             response_sha256=hashlib.sha256(reply.encode()).hexdigest())])


def saved_item(values, marker, esr):
    raw = bytearray(296)
    struct.pack_into("<II", raw, 0, 21, 72)
    struct.pack_into("<29Q", raw, 8, *(values[f"x{i}"] for i in range(29)))
    for key, offset in (("x29", 240), ("x30", 248), ("sp", 256), ("pc", 264)):
        struct.pack_into("<Q", raw, offset, values[key])
    struct.pack_into("<II", raw, 272, values["cpsr"], marker)
    struct.pack_into("<Q", raw, 288, esr)
    item = memory_item(FRAME, raw)
    item["saved"] = {f"x{i}": hex(values[f"x{i}"]) for i in range(29)}
    item["saved"].update(fp=hex(values["x29"]), lr=hex(values["x30"]),
                         sp=hex(values["sp"]), pc=hex(values["pc"]), far="0x0")
    item.update(cpsr=hex(values["cpsr"]), esr=hex(esr))
    return item


def fixture(kind="ordinary", preserve=False):
    saved = {f"x{i}": 0x100 + i for i in range(31)}
    saved.update(x18=0x1818, sp=USER_SP, pc=USER_PC, cpsr=0x60000000)
    esr = 0x56000080 if kind == "ordinary" else 0x56008000
    gate = dict(base=hex(BASE), kernel_mode=policy.RETURN_GATE_MODE,
                entry_sp0=dict(base=hex(ENTRY)),
                phases={k: hex(BASE + v) for k, v in policy.PHASE_OFFSETS.items()})
    phases = ["pre", "policy", "common"] if kind == "ordinary" else ["pre", "common"]
    expected = saved["x18"] if kind == "pacga" or preserve else 0
    anchor = dict(entry_event=0, helper_return_event=2, el0_event=3)
    receipt = dict(kind=kind, anchor=anchor.copy(),
                   armed_watches=[dict(command=f"Z1,{int(v, 16):x},4", response="OK")
                                  for v in gate["phases"].values()],
                   unconsumed_watches=[], snapshots=[])
    for index, phase in enumerate(phases):
        values = dict(saved)
        values.update(sp=FRAME, x21=FRAME, x3=THREAD, cpsr=0x3c4,
                      pc=int(gate["phases"][phase], 16),
                      x1=(1 << policy.PRESERVE_BIT) if preserve else 0,
                      x18=expected if phase == "common" else 0)
        event = packet(values, 2 + index)
        event.update(phase=phase,
                     state=saved_item(saved, policy.RETURN_TAG if kind == "pacga" and
                                      phase == "pre" else 0, esr))
        if phase == "pre":
            event["gate_code"] = memory_item(BASE, policy.GATE_BYTES)
            event["entry_sp0_code"] = memory_item(ENTRY, policy.ENTRY_SP0_BYTES)
        receipt["snapshots"].append(event)
    values = dict(saved)
    values["x18"] = expected
    actual = packet(values, 8)
    prepared = {key: int(value, 16) for key, value in receipt["snapshots"][0]["state"]["saved"].items()}
    options = dict(kind=kind, gate=gate, expected_pc=USER_PC, expected_sp=USER_SP,
                   expected_esr=esr, before_time=1, after_event=actual, anchor=anchor,
                   registers=registers, memory=memory,
                   prepared=prepared if kind == "ordinary" else None,
                   ordinary_states=[saved_item(saved, 0, esr) for _ in range(3)] if kind == "ordinary" else ())
    return receipt, options


def change_register(event, name, value):
    values = registers(event)
    values[name] = value
    event.update(packet(values, event["host_time"]))


def change_marker(item, marker):
    raw = bytearray(memory(item))
    struct.pack_into("<I", raw, 276, marker)
    replacement = memory_item(int(item["address"], 16), raw)
    item.update(replacement)


class ReturnPolicyTests(unittest.TestCase):
    def test_observed_ordinary_clear(self):
        receipt, options = fixture()
        result = policy.verify(receipt, **options)
        self.assertEqual(result["actual_x18"], "0x0")
        self.assertFalse(result["preservation_flag"])

    def test_observed_ordinary_preserve(self):
        receipt, options = fixture(preserve=True)
        result = policy.verify(receipt, **options)
        self.assertEqual(result["actual_x18"], "0x1818")
        self.assertTrue(result["preservation_flag"])

    def test_handled_pacga_preserves(self):
        receipt, options = fixture("pacga")
        self.assertEqual(policy.verify(receipt, **options)["actual_x18"], "0x1818")

    def test_nonzero_ordinary_result_rejected_with_valid_packet_hash(self):
        receipt, options = fixture()
        change_register(options["after_event"], "x18", 0x1818)
        with self.assertRaisesRegex(ValueError, "actual EL0 x18"):
            policy.verify(receipt, **options)

    def test_preserve_flag_requires_saved_frame_value(self):
        receipt, options = fixture(preserve=True)
        change_register(receipt["snapshots"][-1], "x18", 0)
        with self.assertRaisesRegex(ValueError, "assembly x18"):
            policy.verify(receipt, **options)

    def test_wrong_pacga_result_rejected(self):
        receipt, options = fixture("pacga")
        change_register(options["after_event"], "x18", 0)
        with self.assertRaisesRegex(ValueError, "PACGA saved GPR"):
            policy.verify(receipt, **options)

    def test_marker_must_be_consumed(self):
        receipt, options = fixture("pacga")
        change_marker(receipt["snapshots"][-1]["state"], policy.RETURN_TAG)
        with self.assertRaisesRegex(ValueError, "marker leaked"):
            policy.verify(receipt, **options)

    def test_ordinary_cannot_inherit_marker(self):
        receipt, options = fixture()
        change_marker(receipt["snapshots"][0]["state"], policy.RETURN_TAG)
        with self.assertRaisesRegex(ValueError, "inherited"):
            policy.verify(receipt, **options)

    def test_missing_flag_observation_rejects(self):
        receipt, options = fixture()
        del receipt["snapshots"][1]
        with self.assertRaisesRegex(ValueError, "flag unknown"):
            policy.verify(receipt, **options)

    def test_duplicate_phase_rejects(self):
        receipt, options = fixture()
        receipt["snapshots"].insert(1, copy.deepcopy(receipt["snapshots"][1]))
        with self.assertRaisesRegex(ValueError, "unordered"):
            policy.verify(receipt, **options)

    def test_wrong_raw_instruction_pc_rejects(self):
        receipt, options = fixture()
        change_register(receipt["snapshots"][1], "pc", BASE + 44)
        with self.assertRaisesRegex(ValueError, "bound EL1"):
            policy.verify(receipt, **options)

    def test_different_helper_anchor_rejects(self):
        receipt, options = fixture()
        receipt["anchor"]["helper_return_event"] += 1
        with self.assertRaisesRegex(ValueError, "invocation indices"):
            policy.verify(receipt, **options)

    def test_different_kernel_frame_rejects(self):
        receipt, options = fixture()
        change_register(receipt["snapshots"][-1], "sp", FRAME + 16)
        with self.assertRaisesRegex(ValueError, "different saved frames"):
            policy.verify(receipt, **options)

    def test_changed_stopped_thread_rejects(self):
        receipt, options = fixture()
        receipt["snapshots"][-1]["stop_reply"] = "T05thread:02;"
        with self.assertRaisesRegex(ValueError, "stopped thread changed"):
            policy.verify(receipt, **options)

    def test_ordinary_entry_marker_leak_rejects(self):
        receipt, options = fixture()
        change_marker(options["ordinary_states"][0], policy.RETURN_TAG)
        with self.assertRaisesRegex(ValueError, "reserved marker"):
            policy.verify(receipt, **options)

    def test_kernel_mode_is_exactly_el1t_sp0(self):
        for mode in (0, 5, 8, 9):
            with self.subTest(mode=mode):
                receipt, options = fixture()
                change_register(receipt["snapshots"][0], "cpsr", 0x3c0 | mode)
                with self.assertRaisesRegex(ValueError, "bound EL1t/SP0"):
                    policy.verify(receipt, **options)

    def test_actual_sp0_entry_must_match(self):
        receipt, options = fixture()
        changed = bytearray(policy.ENTRY_SP0_BYTES)
        changed[32] ^= 1
        receipt["snapshots"][0]["entry_sp0_code"] = memory_item(ENTRY, changed)
        with self.assertRaisesRegex(ValueError, "bound SP0 selection"):
            policy.verify(receipt, **options)

    def test_unmasked_interrupts_rejects(self):
        receipt, options = fixture()
        change_register(receipt["snapshots"][0], "cpsr", policy.RETURN_GATE_MODE)
        with self.assertRaisesRegex(ValueError, "bound EL1"):
            policy.verify(receipt, **options)


if __name__ == "__main__":
    unittest.main()
