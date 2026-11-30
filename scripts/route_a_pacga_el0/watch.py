"""Temporary read-only return-gate watches for one owned invocation."""
from __future__ import annotations

from .x18_return import ENTRY_SP0_BYTES, RETURN_GATE_MODE, require


class Watch:
    def __init__(self, remote, gate, watches, installed, add_watch, capture,
                 read_state, bounded):
        self.remote, self.gate = remote, gate
        self.watches, self.installed = watches, installed
        self.add_watch, self.capture = add_watch, capture
        self.read_state, self.bounded = read_state, bounded
        self.pending = None
        self.deferred_stop = None
        self.foreign = []
        self.addresses = {int(value, 16): name for name, value in gate["phases"].items()}

    def resume(self):
        if self.deferred_stop is not None:
            stop, self.deferred_stop = self.deferred_stop, None
            return stop
        return self.remote.request("c")

    def arm(self, kind, anchor, expected_pc, expected_sp, expected_esr, expected_cpsr,
            saved=None, before=None, destination=None, frame_address=None):
        require(self.pending is None, "overlapping tracked final-return invocations")
        self.pending = dict(kind=kind, anchor=dict(anchor), expected_pc=expected_pc,
                            expected_sp=expected_sp, expected_esr=expected_esr,
                            expected_cpsr=expected_cpsr, saved=saved, before=before,
                            destination=destination, frame_address=frame_address,
                            receipt=dict(kind=kind, anchor=dict(anchor),
                                         armed_watches=[], snapshots=[]))
        for address, phase in self.addresses.items():
            self.add_watch(address, "_x18_gate_" + phase)
            self.pending["receipt"]["armed_watches"].append(
                dict(command=f"Z1,{address:x},4", response="OK"))

    def matches(self, item, regs):
        p = self.pending
        if (item.get("flavor"), item.get("count")) != (21, 72):
            return False
        saved = item["saved"]
        if not (item.get("saved_el0") and regs["cpsr"] & 31 == RETURN_GATE_MODE and
                regs["sp"] == regs["x21"] == int(item["address"], 16) and
                int(saved["pc"], 16) == p["expected_pc"] and
                int(saved["sp"], 16) == p["expected_sp"] and
                int(item["esr"], 16) == p["expected_esr"] and
                int(item["cpsr"], 16) == p["expected_cpsr"]):
            return False
        if p["frame_address"] is not None and regs["sp"] != p["frame_address"]:
            return False
        if p["kind"] == "ordinary":
            return {key: int(value, 16) for key, value in saved.items()} == p["saved"]
        for index in range(31):
            key = "fp" if index == 29 else "lr" if index == 30 else f"x{index}"
            if index != p["destination"] and int(saved[key], 16) != p["before"][f"x{index}"]:
                return False
        return True

    def remove(self, address):
        require(self.remote.request(f"z1,{address:x},4") == "OK",
                "could not remove owned final-return watch")
        self.installed.remove(address)
        del self.watches[address]

    def handle(self, pc, name, stop):
        if not name.startswith("_x18_gate_"):
            return False
        require(self.pending is not None and pc in self.addresses,
                "unowned final-return watch stop")
        phase = self.addresses[pc]
        event, regs = self.capture(self.remote, name, stop)
        event["phase"] = phase
        event["state"] = self.read_state(self.remote, regs["sp"])
        matched = self.matches(event["state"], regs)
        if matched:
            receipt = self.pending["receipt"]
            expected = (["pre", "policy", "common"] if self.pending["kind"] == "ordinary"
                        else ["pre", "common"])
            require(len(receipt["snapshots"]) < len(expected) and
                    phase == expected[len(receipt["snapshots"])],
                    "tracked final-return phase is repeated or out of order")
            if phase == "pre":
                self.pending["frame_address"] = regs["sp"]
                event["gate_code"] = self.bounded(
                    self.remote, int(self.gate["base"], 16), 60,
                    "exact linked final x18 policy instructions")
                event["entry_sp0_code"] = self.bounded(
                    self.remote, int(self.gate["entry_sp0"]["base"], 16),
                    len(ENTRY_SP0_BYTES), "exact linked EL0 SP0 entry instructions")
            receipt["snapshots"].append(event)
        else:
            require(len(self.foreign) < 32, "too many foreign final-return stops")
            self.foreign.append(event)
        self.remove(pc)
        step = self.remote.request("s")
        require(step.startswith(("T05", "S05")), "final-return watch step did not stop")
        if not matched:
            self.add_watch(pc, name)
        elif phase == "common":
            # A handled PACGA bypasses the ordinary policy point. Consume its
            # still-armed watch explicitly; missing records alone are not proof.
            for address in self.addresses:
                if address in self.installed:
                    self.remove(address)
            self.pending["receipt"]["unconsumed_watches"] = [
                hex(address) for address in self.addresses if address in self.installed]
        # TBZ single-step can land directly at the still-armed common point.
        # Consume that real stop before resuming, regardless of stub step policy.
        next_pc = self.remote.core_registers({})["pc"]
        if next_pc in self.addresses and next_pc in self.installed:
            require(self.deferred_stop is None, "overlapping deferred gate stops")
            self.deferred_stop = step
        return True

    def finish(self, kind, el0_event):
        require(self.pending is not None and self.pending["kind"] == kind,
                "EL0 return lacks its one tracked gate invocation")
        receipt = self.pending["receipt"]
        require(receipt.get("unconsumed_watches") == [],
                "EL0 arrived before the final-return gate completed")
        receipt["anchor"]["el0_event"] = el0_event
        self.pending = None
        return receipt
