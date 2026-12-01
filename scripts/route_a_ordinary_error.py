#!/usr/bin/env python3
"""Check the pinned ARM64 ordinary error-return state, without observing a guest.

The caller must independently bind both mappings to raw saved-state replies,
match the same invocation/frame/thread, prove the real handler returned the
supplied positive errno, and decode the final raw EL0 core packet. Passing this
pure state check does not establish syscall dispatch or any userspace boot.

The pinned systemcalls.c ordinary 64-bit error path writes x0=errno, x1=0 and
sets CF. ERESTART and EJUSTRETURN are excluded. The final non-protect locore
gate separately applies its observed x18 policy. This module never infers that
policy from a returned value and never changes the success checker's contract.
"""
from __future__ import annotations

from collections.abc import Mapping

from route_a_ordinary_return import CORE_NAMES, SAVED_NAMES

CF = 1 << 29


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _uint(value: object, bits: int, label: str) -> None:
    _require(type(value) is int and 0 <= value < 1 << bits,
             f"{label} is not an unsigned {bits}-bit integer")


def verify_ordinary_error_return(
    entered: Mapping[str, int],
    entered_cpsr: int,
    prepared: Mapping[str, int],
    prepared_cpsr: int,
    actual: Mapping[str, int],
    *,
    errno: int,
    preserve_x18: bool,
) -> dict[str, object]:
    """Validate the complete ordinary positive-errno state transformation.

    entered is the frame at the matched unix_syscall entry. prepared is the
    same frame after the matched return helper completes. They contain all
    SAVED_NAMES, including FAR, which this C error path leaves unchanged.
    actual contains all CORE_NAMES at the first returned EL0 instruction.
    The caller establishes raw provenance and the actual final x18 gate policy.

    A positive signed-int errno is mandatory. The special negative returns and
    success are not accepted through this API. Neither input mapping is edited.
    """
    _require(type(errno) is int and 0 < errno < 1 << 31,
             "ordinary error requires a positive signed 32-bit errno")
    _require(type(preserve_x18) is bool,
             "ordinary x18 policy must be an explicit Boolean")
    for label, state in (("entry", entered), ("prepared", prepared)):
        _require(isinstance(state, Mapping) and set(state) == SAVED_NAMES,
                 label + " has an incomplete or unexpected saved-state register set")
        for name, value in state.items():
            _uint(value, 64, label + " " + name)
    _require(isinstance(actual, Mapping) and set(actual) == CORE_NAMES,
             "actual has an incomplete or unexpected core-register set")
    for name, value in actual.items():
        _uint(value, 32 if name == "cpsr" else 64, "actual " + name)
    _uint(entered_cpsr, 32, "entry CPSR")
    _uint(prepared_cpsr, 32, "prepared CPSR")
    _require(entered_cpsr & 0x1f == 0, "entry state is not EL0t")
    _require(prepared_cpsr & 0x1f == 0 and prepared_cpsr & CF,
             "prepared state is not an ordinary CF=1 EL0t error return")

    expected_prepared = dict(entered, x0=errno, x1=0)
    for name, value in expected_prepared.items():
        _require(prepared[name] == value,
                 "prepared register differs from ordinary error transformation: " + name)
    expected_cpsr = entered_cpsr | CF
    _require(prepared_cpsr == expected_cpsr,
             "prepared CPSR differs from ordinary error transformation")
    _require(actual["cpsr"] == expected_cpsr,
             "actual EL0 CPSR differs from ordinary error transformation")

    expected_actual = {
        {"fp": "x29", "lr": "x30"}.get(name, name): value
        for name, value in expected_prepared.items() if name != "far"
    }
    expected_actual["x18"] = entered["x18"] if preserve_x18 else 0
    for name, value in expected_actual.items():
        _require(actual[name] == value,
                 "actual EL0 register differs from ordinary error policy: " + name)
    return {
        "compared_registers": len(expected_actual),
        "errno": errno,
        "carry": True,
        "x1": 0,
        "x18_policy": "preserve" if preserve_x18 else "clear",
        "saved_x18": hex(entered["x18"]),
        "actual_x18": hex(actual["x18"]),
        "saved_state_modified": False,
        "actual_xnu_dispatch_verified": False,
    }
