"""One bounded PACGA return followed by zero to four observed EL0 FIQ returns.

Endpoints retain their real provenance: the final raw EL0 core packet, or the
first FIQ handler's raw saved EL0 state. No saved frame becomes a core packet.
"""
from __future__ import annotations

from .x18_return import (
    MAX_FIQ_RETURNS, endpoint, fiq_endpoint, require, state, verify)


def gate_arms(gate):
    return [dict(command=f"Z1,{int(value, 16):x},4", response="OK")
            for value in gate["phases"].values()]


def async_arms(gate):
    addresses = [gate["fiq_entry"]["pc"], *gate["reject_async"].values()]
    return [dict(command=f"Z1,{int(value, 16):x},4", response="OK")
            for value in addresses]


def close_commands(gate):
    addresses = [*gate["phases"].values(), gate["fiq_entry"]["pc"],
                 *gate["reject_async"].values()]
    return [dict(command=f"z1,{int(value, 16):x},4", response="OK")
            for value in addresses]


def verify_window(receipt, *, gate, expected_pc, post_pc, expected_sp,
                  expected_esr, before_time, post_event, anchor, registers, memory):
    require(isinstance(receipt, dict) and receipt.get("kind") == "pacga",
            "missing or mismatched final-return receipt")
    chain = receipt.get("fiq_chain")
    require(isinstance(chain, list) and len(chain) <= MAX_FIQ_RETURNS,
            "missing or unbounded FIQ return chain")
    require(receipt.get("async_armed_watches") == async_arms(gate),
            "FIQ and rejecting exception guards were not all armed")
    require(receipt.get("rejected_async_stops") == [],
            "unclassified asynchronous exception in the PACGA window")
    require(receipt.get("window_gate_rearms") == [gate_arms(gate)] * (len(chain) + 1),
            "incomplete final-return monitoring between FIQ entries")
    require(receipt.get("window_removed_watches") == close_commands(gate),
            "PACGA window monitors were not all removed")
    post = registers(post_event)
    require(post["pc"] == post_pc and post["cpsr"] & 31 == 0,
            "PACGA window did not end at the bound actual EL0 post instruction")

    targets = [row.get("entry") for row in chain] + [post_event]
    require(all(isinstance(row, dict) for row in targets),
            "FIQ chain is missing its actual saved-state entry")
    source = "fiq-saved-el0-state" if chain else "post-el0-core"
    result_values, result_identity = endpoint(targets[0], source, gate, registers, memory)
    primary = verify(receipt, kind="pacga", gate=gate, expected_pc=expected_pc,
                     expected_sp=expected_sp, expected_esr=expected_esr,
                     before_time=before_time, after_event=targets[0], anchor=anchor,
                     registers=registers, memory=memory, after_source=source)

    # The signed probe has exactly one direct B between ERET and the post stop.
    # Once the B target is reached, a later FIQ cannot move back to its source.
    rank = 0
    for index, target in enumerate(targets):
        target_source = "fiq-saved-el0-state" if index < len(chain) else "post-el0-core"
        values, _ = endpoint(target, target_source, gate, registers, memory)
        require(values["pc"] in (expected_pc, post_pc),
                "FIQ interrupted an unbound EL0 instruction")
        next_rank = int(values["pc"] == post_pc)
        require(next_rank >= rank, "FIQ chain moved backwards across the direct branch")
        rank = next_rank

    returns = []
    for index, row in enumerate(chain):
        entered, _ = fiq_endpoint(row["entry"], gate, registers, memory)
        _, _, _, esr, _ = state(row["entry"]["state"], memory)
        next_source = ("fiq-saved-el0-state" if index + 1 < len(chain)
                       else "post-el0-core")
        result = verify(row, kind="fiq", gate=gate, expected_pc=entered["pc"],
                        expected_sp=entered["sp"], expected_esr=esr,
                        before_time=row["entry"]["host_time"],
                        after_event=targets[index + 1],
                        anchor=dict(parent=anchor, fiq_index=index),
                        registers=registers, memory=memory,
                        after_source=next_source, fiq_entry=row["entry"])
        returns.append(result)
    return result_values, dict(
        endpoint=result_identity, primary_return=primary, fiq_returns=returns,
        fiq_return_count=len(returns), final_post_x18=hex(post["x18"]),
        unknown_async_accepted=False)
