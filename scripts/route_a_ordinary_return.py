#!/usr/bin/env python3
"""Validate an ordinary successful Darwin syscall after the final EL0 return.

``arm_prepare_syscall_return`` produces a saved state, not the final register
file. In the supported non-protect locore path, the subsequent return gate
clears x18 unless the thread's explicit preserve policy is selected. A handled
PACGA SVC has its own one-shot marker and must be verified separately.

The caller supplies its independently established ordinary-return policy. This
module never infers a policy from the observed x18 value or ignores x18.
"""
from __future__ import annotations

from collections.abc import Mapping

SAVED_NAMES = frozenset([f"x{i}" for i in range(29)] + ["fp", "lr", "sp", "pc", "far"])
CORE_NAMES = frozenset([f"x{i}" for i in range(31)] + ["sp", "pc", "cpsr"])


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _uint(value: object, bits: int, label: str) -> None:
    _require(type(value) is int and 0 <= value < 1 << bits,
             f"{label} is not an unsigned {bits}-bit integer")


def verify_successful_ordinary_return(
    prepared: Mapping[str, int],
    prepared_cpsr: int,
    actual: Mapping[str, int],
    *,
    preserve_x18: bool,
) -> dict[str, object]:
    """Check every EL0 register against the prepared state and final policy.

    ``prepared`` must already be bound to raw saved-state bytes from the matched
    return helper; ``actual`` must be decoded from a raw EL0 core-register packet.
    Those provenance checks belong to the caller. FAR is validated as a saved
    field but is not a general-purpose register restored at EL0.

    An explicit Boolean is required: missing/unknown policy is not permission
    to accept either x18 value. Both clear and preserve modes compare x18 to one
    exact expected value. The input mappings are left unchanged.
    """
    _require(type(preserve_x18) is bool, "ordinary x18 policy must be an explicit Boolean")
    _require(set(prepared) == SAVED_NAMES, "incomplete or unexpected saved-state register set")
    _require(set(actual) == CORE_NAMES, "incomplete or unexpected EL0 core-register set")
    for name, value in prepared.items():
        _uint(value, 64, f"prepared {name}")
    for name, value in actual.items():
        _uint(value, 32 if name == "cpsr" else 64, f"actual {name}")
    _uint(prepared_cpsr, 32, "prepared CPSR")
    _require(prepared_cpsr & 0x2000001f == 0,
             "prepared state is not a successful ordinary EL0t return")
    _require(actual["cpsr"] == prepared_cpsr, "actual EL0 CPSR differs from prepared state")
    expected = {
        {"fp": "x29", "lr": "x30"}.get(name, name): value
        for name, value in prepared.items() if name != "far"
    }
    expected["x18"] = prepared["x18"] if preserve_x18 else 0
    for name, value in expected.items():
        _require(actual[name] == value,
                 "actual EL0 register differs from final ordinary return policy: " + name)
    return {
        "compared_registers": len(expected),
        "x18_policy": "preserve" if preserve_x18 else "clear",
        "saved_x18": hex(prepared["x18"]),
        "actual_x18": hex(actual["x18"]),
        "saved_state_modified": False,
    }
