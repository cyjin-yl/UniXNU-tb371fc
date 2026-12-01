"""Auditable, equal-width lowering of the original AArch64 PAuth instructions.

This implements a *plain-pointer compatibility ABI*, not pointer authentication.
It is valid only when loaders, fixups, the kernel and all participating code agree
to produce raw pointers.  In particular, replacing XPAC by NOP does not strip an
arbitrary signed pointer, and replacing AUT by NOP does not validate anything.
The caller must assert that ABI explicitly with ``plain_pointers=True``.

Encoding reference: LLVM's original, accepted PAuth assembler/disassembler patch
https://reviews.llvm.org/D36517 (AuthBase, BaseAuthLoad, SignAuth* and MC vectors).
Semantic reference: https://clang.llvm.org/docs/PointerAuthentication.html .

The decoder accepts the original Armv8.3 PAuth families and the two exact
fixed-register PAuth-LR authentication forms documented below. A
``None`` result means "not recognized here", not "compatible with Cortex-A77".
An independent target-feature scan is still required for an entire executable.
"""

from __future__ import annotations

from typing import Any


NOP = 0xD503201F
RET = 0xD65F03C0


class LoweringError(ValueError):
    """A recognized instruction cannot be lowered under the requested contract."""

    def __init__(self, word: int, mnemonic: str, reason: str) -> None:
        self.word = word
        self.mnemonic = mnemonic
        self.reason = reason
        super().__init__(f"{mnemonic} (0x{word:08x}): {reason}")


_REGISTER_FORMS = {
    0xDAC10000: "PACIA", 0xDAC10400: "PACIB",
    0xDAC10800: "PACDA", 0xDAC10C00: "PACDB",
    0xDAC11000: "AUTIA", 0xDAC11400: "AUTIB",
    0xDAC11800: "AUTDA", 0xDAC11C00: "AUTDB",
}
_ZERO_FORMS = {
    0xDAC123E0: "PACIZA", 0xDAC127E0: "PACIZB",
    0xDAC12BE0: "PACDZA", 0xDAC12FE0: "PACDZB",
    0xDAC133E0: "AUTIZA", 0xDAC137E0: "AUTIZB",
    0xDAC13BE0: "AUTDZA", 0xDAC13FE0: "AUTDZB",
    0xDAC143E0: "XPACI", 0xDAC147E0: "XPACD",
}
# FEAT_PAuth_LR fixed-register authentication: authenticate X17 with X16
# and X15 as its two modifiers (Arm DDI0602, AUTIA171615/AUTIB171615).
# LLVM AArch64 SignAuthFixedRegs fixes all 32 encoding bits. These are not
# hints; only the explicit process-wide plain-pointer ABI permits NOP here.
# Other PAuth-LR, PC-relative signing and GCS forms remain unsupported.
PAUTH_LR_AUTH_FORMS = {
    0xDAC1BBFE: "AUTIA171615", 0xDAC1BFFE: "AUTIB171615",
}

_HINT_FORMS = {
    0xD503211F: "PACIA1716", 0xD503215F: "PACIB1716",
    0xD503219F: "AUTIA1716", 0xD50321DF: "AUTIB1716",
    0xD503231F: "PACIAZ", 0xD503235F: "PACIBZ",
    0xD503239F: "AUTIAZ", 0xD50323DF: "AUTIBZ",
    0xD503233F: "PACIASP", 0xD503237F: "PACIBSP",
    0xD50323BF: "AUTIASP", 0xD50323FF: "AUTIBSP",
    0xD50320FF: "XPACLRI",
}
_BRANCH_REGISTER_FORMS = {
    0xD71F0800: "BRAA", 0xD71F0C00: "BRAB",
    0xD73F0800: "BLRAA", 0xD73F0C00: "BLRAB",
}
_BRANCH_ZERO_FORMS = {
    0xD61F081F: "BRAAZ", 0xD61F0C1F: "BRABZ",
    0xD63F081F: "BLRAAZ", 0xD63F0C1F: "BLRABZ",
}
_RETURNS = {0xD65F0BFF: "RETAA", 0xD65F0FFF: "RETAB"}
_EXCEPTION_RETURNS = {0xD69F0BFF: "ERETAA", 0xD69F0FFF: "ERETAB"}


def _check_word(word: int) -> None:
    if isinstance(word, bool) or not isinstance(word, int):
        raise TypeError("instruction word must be an unsigned 32-bit integer")
    if not 0 <= word <= 0xFFFFFFFF:
        raise ValueError("instruction word must be an unsigned 32-bit integer")


def _record(word: int, mnemonic: str, family: str, replacement: int | None,
            action: str, operands: dict[str, Any] | None = None,
            reason: str | None = None) -> dict[str, Any]:
    return {
        "word": word,
        "mnemonic": mnemonic,
        "family": family,
        "operands": operands or {},
        "requires_plain_pointers": True,
        "authentication_preserved": False,
        "supported": replacement is not None,
        "action": action,
        "replacement": replacement,
        "reason": reason,
    }


def describe(word: int) -> dict[str, Any] | None:
    """Return JSON-serializable PAuth audit information, or ``None``.

    ``supported`` means an equal-width replacement exists under the explicit
    plain-pointer ABI, not that it preserves PAC checks or that an image is safe
    to run. ``operands`` records register numbers, with SP/ZR distinctions where
    they matter. Unsupported instructions retain a machine-readable ``reason``.
    """
    _check_word(word)

    if word in PAUTH_LR_AUTH_FORMS:
        return _record(word, PAUTH_LR_AUTH_FORMS[word], "auth", NOP, "nop", {
            "destination": 17, "modifier": 16, "modifier_is_sp": False,
            "second_modifier": 15, "second_modifier_is_sp": False,
        })

    if word in _HINT_FORMS:
        # These exact hints already execute as NOP on the non-PAuth A77 target.
        # Keep their encodings rather than treating *all* HINT space as PAuth.
        return _record(word, _HINT_FORMS[word], "hint", word, "preserve_hint")

    opcode = word & 0xFFFFFC00
    if opcode in _REGISTER_FORMS:
        mnemonic = _REGISTER_FORMS[opcode]
        return _record(word, mnemonic, "auth" if mnemonic.startswith("AUT") else "sign",
                       NOP, "nop", {
                           "destination": word & 31,
                           "modifier": (word >> 5) & 31,
                           "modifier_is_sp": ((word >> 5) & 31) == 31,
                       })

    opcode = word & 0xFFFFFFE0
    if opcode in _ZERO_FORMS:
        mnemonic = _ZERO_FORMS[opcode]
        family = ("strip" if mnemonic.startswith("XPAC") else
                  "auth" if mnemonic.startswith("AUT") else "sign")
        return _record(word, mnemonic, family, NOP, "nop",
                       {"destination": word & 31})

    opcode = word & 0xFFFFFC00
    mnemonic = _BRANCH_REGISTER_FORMS.get(opcode)
    modifier = word & 31
    zero_modifier = False
    if mnemonic is None:
        # Zero-modifier forms require *all* low five bits to be one. Do not
        # convert neighboring unallocated words into newly executable branches.
        mnemonic = _BRANCH_ZERO_FORMS.get(word & 0xFFFFFC1F)
        modifier = 0
        zero_modifier = True
    if mnemonic is not None:
        is_call = mnemonic.startswith("BLR")
        replacement = (0xD63F0000 if is_call else 0xD61F0000) | (word & 0x3E0)
        return _record(word, mnemonic, "call" if is_call else "branch",
                       replacement, "plain_branch", {
                           "target": (word >> 5) & 31,
                           "modifier": modifier,
                           "modifier_is_sp": not zero_modifier and modifier == 31,
                           "zero_modifier": zero_modifier,
                       })

    if word in _RETURNS:
        return _record(word, _RETURNS[word], "return", RET, "plain_return",
                       {"target": 30, "modifier_is_sp": True})
    if word in _EXCEPTION_RETURNS:
        return _record(word, _EXCEPTION_RETURNS[word], "exception_return", None,
                       "reject", reason="privileged_exception_return_not_supported")

    if word & 0xFF200400 == 0xF8200400:
        key_b = bool(word & (1 << 23))
        writeback = bool(word & (1 << 11))
        base, destination = (word >> 5) & 31, word & 31
        immediate = ((word >> 12) & 0x1FF) | (((word >> 22) & 1) << 9)
        if immediate & 0x200:
            immediate -= 0x400
        offset = immediate * 8
        operands = {
            "base": base, "base_is_sp": base == 31,
            "destination": destination, "destination_is_zero": destination == 31,
            "offset": offset, "writeback": writeback,
        }
        mnemonic = "LDRAB" if key_b else "LDRAA"
        # The original authenticates the *base*, then adds offset, then loads.
        # Ordinary loads are equivalent only when that base is already raw.
        if writeback and base == destination and base != 31:
            return _record(word, mnemonic, "load", None, "reject", operands,
                           "constrained_unpredictable_writeback_overlap")
        registers = (base << 5) | destination
        if writeback:
            if not -256 <= offset <= 255:
                return _record(word, mnemonic, "load", None, "reject", operands,
                               "writeback_offset_needs_expansion")
            replacement = 0xF8400C00 | ((offset & 0x1FF) << 12) | registers
            action = "ldr_pre_index"
        elif offset >= 0:
            replacement = 0xF9400000 | ((offset // 8) << 10) | registers
            action = "ldr_unsigned_offset"
        elif offset >= -256:
            replacement = 0xF8400000 | ((offset & 0x1FF) << 12) | registers
            action = "ldur_signed_offset"
        else:
            return _record(word, mnemonic, "load", None, "reject", operands,
                           "negative_offset_needs_expansion")
        return _record(word, mnemonic, "load", replacement, action, operands)

    if word & 0xFFE0FC00 == 0x9AC03000:
        # PACGA computes a generic data signature; it is neither a pointer nor
        # an identity operation. In particular, Rm==31 denotes SP, not XZR.
        return _record(word, "PACGA", "generic_signature", None, "reject", {
            "destination": word & 31,
            "source": (word >> 5) & 31,
            "source_is_zero": ((word >> 5) & 31) == 31,
            "modifier": (word >> 16) & 31,
            "modifier_is_sp": ((word >> 16) & 31) == 31,
        }, "generic_signature_requires_a_separate_abi")

    return None


def lower(word: int, *, plain_pointers: bool = False,
          pacga_policy: str = "reject") -> tuple[str, int] | None:
    """Return ``(mnemonic, replacement_word)`` under the requested ABI.

    Reject by exception rather than truncating load offsets or inventing a PACGA
    result. The explicit QARMA5 SVC ABI requires a separately matched runtime.
    Hints retain their bytes, but still require the plain-pointer contract: on
    this target they do not authenticate or normalize signed pointers.
    """
    if not isinstance(plain_pointers, bool):
        raise TypeError("plain_pointers must be a bool")
    from . import pacga
    pacga.policy(pacga_policy)
    info = describe(word)
    if pacga_policy == pacga.ABI and pacga.is_pacga(word):
        if not plain_pointers:
            raise LoweringError(word, "PACGA", "plain_pointer_abi_not_asserted")
        return "PACGA", pacga.encode(word)
    if info is None:
        return None
    if not info["supported"]:
        raise LoweringError(word, info["mnemonic"], info["reason"])
    if not plain_pointers:
        raise LoweringError(word, info["mnemonic"], "plain_pointer_abi_not_asserted")
    return info["mnemonic"], info["replacement"]


def monitor_effect(word: int, replacement: int, *, plain_pointers: bool = False,
                   pacga_policy: str = "reject") -> str:
    """Check an exact edit's exclusive/event effect under the plain-pointer ABI.

    This is an instruction-delta certificate, not a claim that the incoming
    monitor is open, that an arbitrary call clears it, or that indirect targets
    are closed. Unchanged instructions keep all their original effects.

    The supported pointer operations add no memory access or exception under
    the already-required plain-pointer contract. Authenticated loads retain the
    same ordinary 64-bit load, including address, writeback and tag-check mode;
    they are NOT assumed to leave a monitor intact. Their possible load effects
    are unchanged. PACGA's SVC is different: its exception return can clear the
    monitor and must pass the separate reservation analysis.

    See Arm DDI0596, LDRAA/LDRAB, LDR (immediate), LDUR, BR/BLR/RET, and
    Arm 110478 section 3.2.4. This models the original PAuth families and the
    two fixed-register auth forms accepted by this module. AUTIA171615 and
    AUTIB171615 only authenticate X17 with two register modifiers; the explicit
    plain-pointer ABI removes that authentication, not a memory/monitor action.
    Other PAuth-LR extensions and GCS remain outside this effect model.
    """
    from . import pacga
    _check_word(word)
    _check_word(replacement)
    if not plain_pointers:
        raise LoweringError(word, "edit", "plain_pointer_abi_not_asserted")
    pacga.policy(pacga_policy)
    if word == replacement:
        return "unchanged"
    info = describe(word)
    if info is None:
        raise LoweringError(word, "edit", "unmodeled_instruction_effect")
    expected = lower(word, plain_pointers=True, pacga_policy=pacga_policy)
    if expected is None or expected[1] != replacement:
        raise LoweringError(word, info["mnemonic"], "replacement_encoding_differs")
    family, action = info["family"], info["action"]
    if family == "generic_signature":
        if pacga_policy != pacga.ABI or replacement != pacga.encode(word):
            raise LoweringError(word, info["mnemonic"], "unmodeled_signature_effect")
        return "introduced_exception_return"
    if family in {"auth", "sign", "strip"} and action == "nop" and replacement == NOP:
        return "same_no_memory_or_monitor_operation"
    if family in {"branch", "call"} and action == "plain_branch":
        # Same target register, link-register update and branch type/BTYPE.
        target = info["operands"]["target"]
        opcode = 0xD63F0000 if family == "call" else 0xD61F0000
        if replacement != opcode | (target << 5):
            raise LoweringError(word, info["mnemonic"], "branch_effect_differs")
        return "same_branch_and_monitor_effect"
    if family == "return" and action == "plain_return" and replacement == RET:
        return "same_branch_and_monitor_effect"
    if family == "load":
        # Decode the ordinary side independently; do not call a load "neutral"
        # merely because the proposed edit has a familiar source mnemonic.
        if replacement & 0xFFC00000 == 0xF9400000:
            offset, writeback = ((replacement >> 10) & 0xFFF) * 8, False
        elif replacement & 0xFFE00C00 in {0xF8400000, 0xF8400C00}:
            offset = (replacement >> 12) & 0x1FF
            offset -= 0x200 if offset & 0x100 else 0
            writeback = (replacement & 0xC00) == 0xC00
        else:
            raise LoweringError(word, info["mnemonic"], "unmodeled_load_effect")
        base, destination = (replacement >> 5) & 31, replacement & 31
        source = info["operands"]
        original = (source["base"], source["destination"], source["offset"],
                    source["writeback"], source["writeback"] or source["base"] != 31)
        ordinary = (base, destination, offset, writeback, writeback or base != 31)
        if original != ordinary:
            raise LoweringError(word, info["mnemonic"], "load_access_effect_differs")
        return "same_64bit_load_and_monitor_effect"
    raise LoweringError(word, info["mnemonic"], "unmodeled_instruction_effect")
