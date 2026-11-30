"""Bounded FIQ chains use genuine saved EL0 state and reject incomplete links."""
import copy
import unittest

from test_route_a_x18_return import (
    BASE, ENTRY, FRAME, THREAD, USER_PC, USER_SP, fixture, packet, memory_item,
    saved_item, change_register, change_marker)
from route_a_pacga_el0 import x18_return as policy
from route_a_pacga_el0 import fiq_chain
from route_a_pacga_el0.verify import registers, memory
from route_a_pacga_el0.negative import change_memory
from route_a_pacga_el0.watch import Watch

FIQ = 0xfffffff00aee66ec
POST = USER_PC + 0x100


def window(flags=(), rd18=False):
    receipt, original = fixture("pacga")
    gate = original["gate"]
    gate.update(fiq_entry=dict(base=hex(FIQ), pc=hex(FIQ + 4)),
                fiq_far_sanitizer=dict(store_pc="0xfffffff00aee97d8"),
                reject_async=dict(sync=hex(ENTRY), irq=hex(ENTRY + 0x100),
                                  serror=hex(ENTRY + 0x200)))
    anchor = dict(pre_event=0, case_index=0, el0_event=1)
    receipt["anchor"] = anchor
    user = registers(original["after_event"])
    if rd18:
        user["x18"] = 0x1234567800000000
        for snapshot in receipt["snapshots"]:
            change_memory(snapshot["state"], 8 + 18 * 8, user["x18"], 8, "x18")
        change_register(receipt["snapshots"][-1], "x18", user["x18"])
    receipt.update(fiq_chain=[], async_armed_watches=fiq_chain.async_arms(gate),
                   window_gate_rearms=[fiq_chain.gate_arms(gate)],
                   window_removed_watches=fiq_chain.close_commands(gate),
                   rejected_async_stops=[])
    stamp = 4
    for index, preserve in enumerate(flags):
        live = {f"x{i}": 0x500 + i for i in range(31)}
        # The live SP is deliberately not the user PCB.
        live.update(x0=FRAME, x21=FRAME, x22=THREAD, x18=0,
                    sp=FRAME + 0x80000, pc=FIQ + 4, cpsr=0x3c4)
        entry = packet(live, stamp)
        entry.update(label="_x18_fiq_entry", state=saved_item(user, 0, 0x56008000),
                     handler_code=memory_item(FIQ, policy.FIQ_ENTRY_BYTES))
        change_memory(entry["state"], 280, 0x12345000 + index * 0x1000, 8, "far")
        row = dict(kind="fiq", entry=entry, anchor=dict(parent=anchor, fiq_index=index),
                   armed_watches=fiq_chain.gate_arms(gate), unconsumed_watches=[],
                   snapshots=[])
        expected = user["x18"] if preserve else 0
        for phase in ("pre", "policy", "common"):
            stamp += 1
            live = dict(user)
            live.update(sp=FRAME, x21=FRAME, x3=THREAD, cpsr=0x3c4,
                        pc=int(gate["phases"][phase], 16),
                        x1=(1 << policy.PRESERVE_BIT) if preserve else 0,
                        x18=expected if phase == "common" else 0)
            event = packet(live, stamp)
            event.update(phase=phase, state=saved_item(user, 0, 0x56008000))
            if phase == "pre":
                event.update(gate_code=memory_item(BASE, policy.GATE_BYTES),
                             entry_sp0_code=memory_item(ENTRY, policy.ENTRY_SP0_BYTES))
            row["snapshots"].append(event)
        receipt["fiq_chain"].append(row)
        receipt["window_gate_rearms"].append(fiq_chain.gate_arms(gate))
        user["x18"] = expected
        stamp += 1
    user["pc"] = POST
    post = packet(user, stamp + 1)
    options = dict(gate=gate, expected_pc=USER_PC, post_pc=POST, expected_sp=USER_SP,
                   expected_esr=0x56008000, before_time=1, post_event=post,
                   anchor=anchor, registers=registers, memory=memory)
    return receipt, options


class FiqWindowTests(unittest.TestCase):
    def test_no_fiq_uses_actual_post_core(self):
        receipt, options = window()
        result, proof = fiq_chain.verify_window(receipt, **options)
        self.assertEqual(proof["endpoint"]["source"], "post-el0-core")
        self.assertEqual(proof["fiq_return_count"], 0)
        self.assertEqual(result, registers(options["post_event"]))

    def test_first_raw_saved_endpoint_including_rd18(self):
        for rd18 in (False, True):
            with self.subTest(rd18=rd18):
                receipt, options = window((False,), rd18)
                result, proof = fiq_chain.verify_window(receipt, **options)
                self.assertEqual(proof["endpoint"]["source"], "fiq-saved-el0-state")
                self.assertEqual(result["x18"], 0x1234567800000000 if rd18 else 0x1818)
                self.assertEqual(proof["final_post_x18"], "0x0")
                self.assertEqual(proof["fiq_return_count"], 1)
                self.assertEqual(proof["fiq_returns"][0]["far_sanitization"]["entry_far"],
                                 "0x12345000")
                self.assertEqual(proof["fiq_returns"][0]["far_sanitization"]["return_far"],
                                 "0x0")
                self.assertEqual(registers(receipt["fiq_chain"][0]["entry"])["x18"], 0)

    def test_each_fiq_applies_its_observed_policy(self):
        receipt, options = window((True, False))
        _, proof = fiq_chain.verify_window(receipt, **options)
        self.assertEqual([r["preservation_flag"] for r in proof["fiq_returns"]],
                         [True, False])
        self.assertEqual([r["actual_x18"] for r in proof["fiq_returns"]],
                         ["0x1818", "0x0"])

    def test_handler_identity_and_original_saved_state_are_required(self):
        for field, value in (("x0", FRAME + 16), ("x22", THREAD + 16),
                             ("pc", FIQ), ("cpsr", 0x3c5)):
            with self.subTest(field=field):
                receipt, options = window((False,))
                change_register(receipt["fiq_chain"][0]["entry"], field, value)
                with self.assertRaises(ValueError):
                    fiq_chain.verify_window(receipt, **options)
        receipt, options = window((False,))
        item = receipt["fiq_chain"][0]["entry"]["state"]
        change_memory(item, 8 + 19 * 8, 0x999, 8, "x19")
        with self.assertRaisesRegex(ValueError, "PACGA saved GPR"):
            fiq_chain.verify_window(receipt, **options)

    def test_incomplete_or_wrong_policy_chain_rejects(self):
        def missing_entry(r, o):
            del r["fiq_chain"][0]["entry"]
        def missing_policy(r, o):
            r["fiq_chain"][0]["snapshots"].pop(1)
        def wrong_common(r, o):
            change_register(r["fiq_chain"][0]["snapshots"][-1], "x18", 0x1818)
        def wrong_final(r, o):
            change_register(o["post_event"], "x18", 0x1818)
        def leaked_marker(r, o):
            row = r["fiq_chain"][0]
            for item in [row["entry"]["state"]] + [e["state"] for e in row["snapshots"]]:
                change_marker(item, policy.RETURN_TAG)
        for mutate in (missing_entry, missing_policy, wrong_common, wrong_final, leaked_marker):
            with self.subTest(fault=mutate.__name__):
                receipt, options = window((False,))
                mutate(receipt, options)
                with self.assertRaises(ValueError):
                    fiq_chain.verify_window(receipt, **options)

    def test_only_the_exact_far_zero_transform_is_accepted(self):
        for offset, name, value in ((280, "far", 0x12345000), (160, "x19", 0x999)):
            with self.subTest(name=name):
                receipt, options = window((False,))
                for event in receipt["fiq_chain"][0]["snapshots"]:
                    change_memory(event["state"], offset, value, 8, name)
                with self.assertRaisesRegex(ValueError, "exact FAR-zeroed"):
                    fiq_chain.verify_window(receipt, **options)

    def test_unknown_exceptions_and_missing_guards_reject(self):
        for field, value in (("rejected_async_stops", [{"label": "_x18_reject_irq"}]),
                             ("async_armed_watches", []),
                             ("window_removed_watches", [])):
            with self.subTest(field=field):
                receipt, options = window((False,))
                receipt[field] = value
                with self.assertRaises(ValueError):
                    fiq_chain.verify_window(receipt, **options)

    def test_repeated_equal_time_and_excess_chain_reject(self):
        receipt, options = window((False,))
        duplicate = copy.deepcopy(receipt["fiq_chain"][0])
        duplicate["anchor"]["fiq_index"] = 1
        receipt["fiq_chain"].append(duplicate)
        receipt["window_gate_rearms"].append(fiq_chain.gate_arms(options["gate"]))
        with self.assertRaisesRegex(ValueError, "time interval"):
            fiq_chain.verify_window(receipt, **options)
        receipt, options = window((False,))
        row = receipt["fiq_chain"][0]
        row["snapshots"][0]["host_time"] = row["entry"]["host_time"]
        with self.assertRaisesRegex(ValueError, "time interval"):
            fiq_chain.verify_window(receipt, **options)
        receipt, options = window((False,) * (policy.MAX_FIQ_RETURNS + 1))
        with self.assertRaisesRegex(ValueError, "unbounded"):
            fiq_chain.verify_window(receipt, **options)

    def test_handler_bytes_and_direct_branch_extent_reject(self):
        receipt, options = window((False,))
        changed = bytearray(policy.FIQ_ENTRY_BYTES)
        changed[0] ^= 1
        receipt["fiq_chain"][0]["entry"]["handler_code"] = memory_item(FIQ, changed)
        with self.assertRaisesRegex(ValueError, "bound entry"):
            fiq_chain.verify_window(receipt, **options)
        receipt, options = window((False,))
        change_memory(receipt["fiq_chain"][0]["entry"]["state"], 264, USER_PC + 8, 8, "pc")
        with self.assertRaisesRegex(ValueError, "unbound EL0"):
            fiq_chain.verify_window(receipt, **options)

    def test_step_stop_at_non_gate_installed_pc_is_preserved(self):
        class Remote:
            def core_registers(self, _):
                return {"pc": POST}
            def request(self, _):
                raise AssertionError("deferred real stop must precede another continue")
        watch = Watch.__new__(Watch)
        watch.remote, watch.installed, watch.deferred_stop = Remote(), {POST}, None
        watch.defer_if_watched("T05thread:01;")
        self.assertEqual(watch.resume(), "T05thread:01;")
        self.assertIsNone(watch.deferred_stop)


if __name__ == "__main__":
    unittest.main()
