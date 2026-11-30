"""Temporary read-only return gates and a bounded post-PACGA FIQ window."""
from __future__ import annotations

from .x18_return import (
    ENTRY_SP0_BYTES, FIQ_ENTRY_BYTES, MAX_FIQ_RETURNS, RETURN_GATE_MODE, require)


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
        self.async_addresses = {int(gate["fiq_entry"]["pc"], 16): "_x18_fiq_entry"}
        self.async_addresses.update({int(value, 16): "_x18_reject_" + kind
                                     for kind, value in gate["reject_async"].items()})

    def resume(self):
        if self.deferred_stop is not None:
            stop, self.deferred_stop = self.deferred_stop, None
            return stop
        return self.remote.request("c")

    def arm_gates(self):
        commands = []
        for address, phase in self.addresses.items():
            self.add_watch(address, "_x18_gate_" + phase)
            commands.append(dict(command=f"Z1,{address:x},4", response="OK"))
        return commands

    def arm(self, kind, anchor, expected_pc, expected_sp, expected_esr, expected_cpsr,
            saved=None, before=None, destination=None, frame_address=None, post_pc=None):
        require(self.pending is None, "overlapping tracked final-return invocations")
        receipt = dict(kind=kind, anchor=dict(anchor), snapshots=[])
        self.pending = dict(kind=kind, active_kind=kind, stage="primary",
                            anchor=dict(anchor), expected_pc=expected_pc,
                            expected_sp=expected_sp, expected_esr=expected_esr,
                            expected_cpsr=expected_cpsr, saved=saved, before=before,
                            destination=destination, frame_address=frame_address,
                            initial_return_pc=expected_pc, post_pc=post_pc,
                            receipt=receipt, current=receipt)
        if kind == "pacga":
            require(type(post_pc) is int, "PACGA window has no bound post instruction")
            receipt.update(fiq_chain=[], async_armed_watches=[], window_gate_rearms=[],
                           window_removed_watches=[], rejected_async_stops=[])
        receipt["armed_watches"] = self.arm_gates()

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
        active_kind = p.get("active_kind", p["kind"])
        if active_kind != "pacga":
            # The linked EL0 interrupt prologue sanitizes FAR, not user GPRs.
            expected = dict(p["saved"])
            if active_kind == "fiq":
                expected["far"] = 0
            return {key: int(value, 16) for key, value in saved.items()} == expected
        for index in range(31):
            key = "fp" if index == 29 else "lr" if index == 30 else f"x{index}"
            if index != p["destination"] and int(saved[key], 16) != p["before"][f"x{index}"]:
                return False
        return True

    def remove(self, address):
        command = f"z1,{address:x},4"
        response = self.remote.request(command)
        require(response == "OK", "could not remove owned final-return watch")
        self.installed.remove(address)
        del self.watches[address]
        return dict(command=command, response=response)

    def defer_if_watched(self, step):
        require(step.startswith(("T05", "S05")), "return watch step did not stop")
        next_pc = self.remote.core_registers({})["pc"]
        # Includes the main loop's EL0 post and every window guard, not just gates.
        if next_pc in self.installed:
            require(self.deferred_stop is None, "overlapping deferred watched stops")
            self.deferred_stop = step

    def reject_async(self, event, reason):
        self.pending["receipt"]["rejected_async_stops"].append(event)
        raise ValueError(reason)

    def handle_async(self, pc, name, stop):
        p = self.pending
        require(p is not None and p["kind"] == "pacga",
                "unowned asynchronous-window stop")
        event, regs = self.capture(self.remote, name, stop)
        if name != "_x18_fiq_entry":
            event["guard_code"] = self.bounded(
                self.remote, pc, len(ENTRY_SP0_BYTES), "bound rejecting EL0 exception entry")
            self.reject_async(event, "unclassified EL0 exception in the PACGA return window")
        event["state"] = self.read_state(self.remote, regs["x0"])
        event["handler_code"] = self.bounded(
            self.remote, int(self.gate["fiq_entry"]["base"], 16), len(FIQ_ENTRY_BYTES),
            "bound completed-spill FIQ entry and first MRS")
        item = event["state"]
        saved = {key: int(value, 16) for key, value in item.get("saved", {}).items()}
        matched = (p["stage"] == "await-fiq-or-post" and
                   len(p["receipt"]["fiq_chain"]) < MAX_FIQ_RETURNS and
                   regs["cpsr"] & 31 == RETURN_GATE_MODE and
                   regs["cpsr"] & 0xc0 == 0xc0 and
                   (item.get("flavor"), item.get("count")) == (21, 72) and
                   item.get("saved_el0") and
                   regs["x0"] == regs["x21"] == p["frame_address"] ==
                   int(item["address"], 16) and
                   regs["x22"] == p["kernel_thread"] and
                   saved.get("pc") in (p["initial_return_pc"], p["post_pc"]) and
                   not (p["last_user"]["pc"] == p["post_pc"] and
                        saved.get("pc") != p["post_pc"]) and
                   int(item["cpsr"], 16) == p["expected_cpsr"] and
                   all(saved.get(key) == value for key, value in p["last_user"].items()
                       if key not in ("pc", "far")))
        if not matched:
            self.reject_async(event, "FIQ entry is unbounded or does not match the prior EL0 result")
        chain = p["receipt"]["fiq_chain"]
        row = dict(kind="fiq", entry=event, anchor=dict(parent=dict(p["anchor"]), fiq_index=len(chain)),
                   armed_watches=list(p["receipt"]["window_gate_rearms"][-1]), snapshots=[])
        chain.append(row)
        p.update(active_kind="fiq", stage="fiq", current=row, saved=saved,
                 expected_pc=saved["pc"], expected_sp=saved["sp"],
                 expected_esr=int(item["esr"], 16))
        self.remove(pc)
        step = self.remote.request("s")
        self.add_watch(pc, name)
        self.defer_if_watched(step)
        return True

    def handle(self, pc, name, stop):
        if pc in self.async_addresses:
            return self.handle_async(pc, name, stop)
        if not name.startswith("_x18_gate_"):
            return False
        p = self.pending
        require(p is not None and pc in self.addresses, "unowned final-return watch stop")
        phase = self.addresses[pc]
        event, regs = self.capture(self.remote, name, stop)
        event["phase"] = phase
        event["state"] = self.read_state(self.remote, regs["sp"])
        if p["kind"] == "pacga" and p["stage"] == "await-fiq-or-post":
            self.reject_async(event, "return gate reached without a preceding bound EL0 FIQ entry")
        matched = self.matches(event["state"], regs)
        if not matched and p["kind"] == "pacga" and p["stage"] == "fiq":
            self.reject_async(event, "FIQ return gate belongs to a different saved context")
        if matched:
            receipt = p["current"]
            expected = (["pre", "common"] if p["active_kind"] == "pacga"
                        else ["pre", "policy", "common"])
            require(len(receipt["snapshots"]) < len(expected) and
                    phase == expected[len(receipt["snapshots"])],
                    "tracked final-return phase is repeated or out of order")
            if phase == "pre":
                p["frame_address"] = regs["sp"]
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
        reopen = matched and phase == "common" and p["kind"] == "pacga"
        if matched and phase == "common":
            for address in self.addresses:
                if address in self.installed:
                    self.remove(address)
            receipt["unconsumed_watches"] = []
            if p["kind"] == "pacga":
                if p["active_kind"] == "pacga":
                    p["kernel_thread"] = regs["x3"]
                    require(p["kernel_thread"] != 0, "PACGA gate has no kernel thread")
                    # Install before stepping while both IRQ and FIQ remain masked.
                    for address, label in self.async_addresses.items():
                        self.add_watch(address, label)
                        p["receipt"]["async_armed_watches"].append(
                            dict(command=f"Z1,{address:x},4", response="OK"))
                else:
                    require(regs["x3"] == p["kernel_thread"], "FIQ return kernel thread changed")
                p["last_user"] = {key: int(value, 16)
                                  for key, value in event["state"]["saved"].items()}
                p["last_user"]["x18"] = regs["x18"]
                p["stage"] = "await-fiq-or-post"
            else:
                p["stage"] = "complete"
        step = self.remote.request("s")
        if not matched:
            self.add_watch(pc, name)
        elif reopen:
            p["receipt"]["window_gate_rearms"].append(self.arm_gates())
        self.defer_if_watched(step)
        return True

    def finish(self, kind, el0_event):
        p = self.pending
        require(p is not None and p["kind"] == kind,
                "EL0 return lacks its one tracked gate invocation")
        receipt = p["receipt"]
        if kind == "pacga":
            require(p["stage"] == "await-fiq-or-post",
                    "EL0 arrived before its FIQ return chain completed")
            for address in [*self.addresses, *self.async_addresses]:
                require(address in self.installed, "missing active PACGA window monitor")
                receipt["window_removed_watches"].append(self.remove(address))
        require(receipt.get("unconsumed_watches") == [],
                "EL0 arrived before the final-return gate completed")
        receipt["anchor"]["el0_event"] = el0_event
        for row in receipt.get("fiq_chain", []):
            row["anchor"]["parent"] = dict(receipt["anchor"])
        self.pending = None
        return receipt
