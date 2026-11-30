import copy
import hashlib
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_ordinary_return import verify_successful_ordinary_return
from seal_route_a_pacga_el0 import syscall_chain


class OrdinaryReturnTests(unittest.TestCase):
    def fixture(self, x18=0x1818, preserve=False):
        saved = {f"x{i}": 0x100 + i for i in range(29)}
        saved.update(fp=0x4000, lr=0x5000, sp=0x8000, pc=0x100004, far=0xdead)
        saved["x0"] = 1
        saved["x18"] = x18
        core = {{"fp": "x29", "lr": "x30"}.get(k, k): v
                for k, v in saved.items() if k != "far"}
        core["x18"] = x18 if preserve else 0
        core["cpsr"] = 0x90000000
        return saved, core

    def test_nonzero_saved_x18_is_cleared_after_helper(self):
        for sentinel in (0x1818, 0x1100000000000112, 0xffffffffffffffff):
            with self.subTest(sentinel=sentinel):
                saved, core = self.fixture(sentinel)
                before = copy.deepcopy((saved, core))
                result = verify_successful_ordinary_return(saved, core["cpsr"], core, preserve_x18=False)
                self.assertEqual(result["compared_registers"], 33)
                self.assertEqual(result["x18_policy"], "clear")
                self.assertEqual(result["saved_x18"], hex(sentinel))
                self.assertEqual(result["actual_x18"], "0x0")
                self.assertEqual((saved, core), before)

    def test_zero_saved_x18_still_has_an_explicit_policy(self):
        saved, core = self.fixture(0)
        for policy in (False, True):
            result = verify_successful_ordinary_return(saved, core["cpsr"], core, preserve_x18=policy)
            self.assertEqual(result["x18_policy"], "preserve" if policy else "clear")

    def test_preserve_policy_is_exact(self):
        saved, core = self.fixture(preserve=True)
        verify_successful_ordinary_return(saved, core["cpsr"], core, preserve_x18=True)
        core["x18"] = 0
        with self.assertRaisesRegex(ValueError, "x18"):
            verify_successful_ordinary_return(saved, core["cpsr"], core, preserve_x18=True)

    def test_clear_policy_does_not_accept_saved_or_arbitrary_x18(self):
        saved, core = self.fixture()
        for wrong in (saved["x18"], 1, 0xffffffffffffffff):
            core["x18"] = wrong
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "x18"):
                verify_successful_ordinary_return(saved, core["cpsr"], core, preserve_x18=False)

    def test_every_other_restored_register_remains_exact(self):
        saved, baseline = self.fixture()
        for name in baseline:
            if name in ("x18", "cpsr"):
                continue
            core = dict(baseline)
            core[name] ^= 1
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                verify_successful_ordinary_return(saved, baseline["cpsr"], core, preserve_x18=False)

    def test_cpsr_mode_carry_and_all_other_bits_are_checked(self):
        saved, baseline = self.fixture()
        for cpsr in (1, 4, 5, 0x20000000):
            core = dict(baseline, cpsr=cpsr)
            with self.subTest(cpsr=cpsr), self.assertRaisesRegex(ValueError, "EL0t"):
                verify_successful_ordinary_return(saved, cpsr, core, preserve_x18=False)
        for bit in range(32):
            core = dict(baseline, cpsr=baseline["cpsr"] ^ (1 << bit))
            with self.subTest(bit=bit), self.assertRaisesRegex(ValueError, "CPSR"):
                verify_successful_ordinary_return(saved, baseline["cpsr"], core, preserve_x18=False)

    def test_policy_must_be_present_and_boolean(self):
        saved, core = self.fixture()
        with self.assertRaises(TypeError):
            verify_successful_ordinary_return(saved, core["cpsr"], core)
        for policy in (None, 0, 1, "clear", "preserve", [], {}):
            with self.subTest(policy=policy), self.assertRaisesRegex(ValueError, "explicit Boolean"):
                verify_successful_ordinary_return(saved, core["cpsr"], core, preserve_x18=policy)

    def test_complete_register_inventory_is_required(self):
        saved, core = self.fixture()
        for name in saved:
            incomplete = dict(saved)
            del incomplete[name]
            with self.subTest(saved=name), self.assertRaisesRegex(ValueError, "saved-state register set"):
                verify_successful_ordinary_return(incomplete, core["cpsr"], core, preserve_x18=False)
        for name in core:
            incomplete = dict(core)
            del incomplete[name]
            with self.subTest(core=name), self.assertRaisesRegex(ValueError, "core-register set"):
                verify_successful_ordinary_return(saved, core["cpsr"], incomplete, preserve_x18=False)
        with self.assertRaisesRegex(ValueError, "saved-state register set"):
            verify_successful_ordinary_return(dict(saved, x29=saved["fp"]), core["cpsr"], core, preserve_x18=False)
        with self.assertRaisesRegex(ValueError, "core-register set"):
            verify_successful_ordinary_return(saved, core["cpsr"], dict(core, far=0), preserve_x18=False)

    def test_invalid_values_are_rejected_before_comparison(self):
        saved, core = self.fixture()
        for bad in (-1, 1 << 64, True, "0", None):
            for name in ("x18", "far"):
                with self.subTest(bad=bad, name=name), self.assertRaisesRegex(ValueError, "unsigned 64-bit"):
                    verify_successful_ordinary_return(dict(saved, **{name: bad}), core["cpsr"], core, preserve_x18=False)
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "unsigned 64-bit"):
                verify_successful_ordinary_return(saved, core["cpsr"], dict(core, x18=bad), preserve_x18=False)
        for bad in (-1, 1 << 32, True, "0", None):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "unsigned 32-bit"):
                verify_successful_ordinary_return(saved, bad, core, preserve_x18=False)


class RawSyscallChainTests(unittest.TestCase):
    """Exercise the public sealer with independently encoded debugger packets."""

    def chain(self):
        saved, actual = OrdinaryReturnTests().fixture()
        actual["cpsr"] = 0
        address = 0xffff00001000

        def event(label, regs):
            reply = struct.pack("<33QI", *[regs[f"x{i}"] for i in range(31)],
                                regs["sp"], regs["pc"], regs["cpsr"]).hex()
            return dict(label=label, raw_core_reply=reply, register_reply_chars=len(reply),
                        register_reply_sha256=hashlib.sha256(reply.encode()).hexdigest(),
                        registers={k: hex(v) for k, v in regs.items()})

        def memory(state):
            raw = struct.pack("<II29Q4QII2Q", 21, 72,
                              *[state[f"x{i}"] for i in range(29)],
                              state["fp"], state["lr"], state["sp"], state["pc"],
                              0, 0, state["far"], 0x56000080)
            reply = raw.hex()
            return dict(status="complete", address=hex(address), bytes_read=len(raw),
                        limit_bytes=len(raw), data_hex=reply,
                        chunks=[dict(address=hex(address), requested_bytes=len(raw),
                                     command=f"m{address:x},{len(raw):x}", response=reply,
                                     response_chars=len(reply),
                                     response_sha256=hashlib.sha256(reply.encode()).hexdigest())],
                        saved={k: hex(v) for k, v in state.items()}, cpsr="0x0", esr="0x56000080")

        saved["x16"] = actual["x16"] = 20
        entered = dict(saved, x0=0x123)
        entry = event("_unix_syscall", dict(actual, x0=address, pc=0x9000, cpsr=5))
        entry["actual_saved_state"] = memory(entered)
        helper_regs = dict(actual, x1=address, x3=0, x30=0xa000, pc=0x9100, cpsr=5)
        helper = event("_arm_prepare_syscall_return", helper_regs)
        helper["before_return_state"] = memory(entered)
        returned = event("_arm_prepare_syscall_return.return", dict(helper_regs, pc=0xa000))
        returned["after_return_state"] = memory(saved)
        final = event("_owned_syscall_return", actual)
        final["syscall_context"] = dict(number=20, error=0, restart=False, special_return=None,
                                        inputs=dict(entry_event_index=0,
                                                    entry_saved={k: hex(v) for k, v in entered.items()}),
                                        after_saved={k: hex(v) for k, v in saved.items()},
                                        expected_pc=hex(saved["pc"]))
        return [entry, helper, returned, final]

    def replace_core(self, event, name, value):
        index = [f"x{i}" for i in range(31)] + ["sp", "pc", "cpsr"]
        raw = bytearray.fromhex(event["raw_core_reply"])
        struct.pack_into("<I" if name == "cpsr" else "<Q", raw,
                         264 if name == "cpsr" else index.index(name) * 8, value)
        reply = raw.hex()
        event.update(raw_core_reply=reply,
                     register_reply_sha256=hashlib.sha256(reply.encode()).hexdigest())
        event["registers"][name] = hex(value)

    def test_actual_chain_distinguishes_helper_state_and_final_policy(self):
        events = self.chain()
        result = syscall_chain(events, 3)
        self.assertEqual(result["result"], 1)
        self.assertEqual(result["final_ordinary_state"]["saved_x18"], "0x1818")
        self.assertEqual(result["final_ordinary_state"]["actual_x18"], "0x0")

    def test_actual_x18_is_not_ignored(self):
        events = self.chain()
        self.replace_core(events[3], "x18", 0x1818)
        with self.assertRaisesRegex(ValueError, "x18"):
            syscall_chain(events, 3)

    def test_other_actual_register_corruption_still_rejects(self):
        events = self.chain()
        self.replace_core(events[3], "x19", 0x999)
        with self.assertRaisesRegex(ValueError, "x19"):
            syscall_chain(events, 3)

    def test_projected_state_cannot_override_raw_saved_bytes(self):
        events = self.chain()
        events[2]["after_return_state"]["saved"]["x18"] = "0x0"
        events[3]["syscall_context"]["after_saved"]["x18"] = "0x0"
        with self.assertRaisesRegex(ValueError, "projection"):
            syscall_chain(events, 3)

    def test_missing_helper_return_rejects(self):
        events = self.chain()
        events[2]["label"] = "unrelated-return"
        with self.assertRaisesRegex(ValueError, "completion is not unique"):
            syscall_chain(events, 3)

    def test_special_returns_are_not_admitted_as_ordinary(self):
        for key, value in (("restart", True), ("special_return", "sigreturn"), ("error", 4)):
            events = self.chain()
            events[3]["syscall_context"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "ordinary successful"):
                syscall_chain(events, 3)


if __name__ == "__main__":
    unittest.main()
