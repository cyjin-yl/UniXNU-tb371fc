"""Observe CPU-capability tests that surround retained instructions.

Apple user code selects optional instruction paths by testing bits of the
64-bit capability word the kernel publishes on the commpage. Seeing such a
test in the function that holds a retained instruction is useful evidence for
the runtime-dispatch contract. It is an observation of nearby code, not a
dominance proof, and it says nothing about what a kernel actually publishes.

Addresses and bit names are from xnu-12377.121.6
(ac9718fb1af618d5ce8678d0dc6e8a58f252216f), osfmk/arm/cpu_capabilities.h,
SHA-256 8936b19289b96b6249719fa641c29d31a2050cd7db39e4dc0e8b741b14f2975d:
_COMM_PAGE64_BASE_ADDRESS 0x0000000FFFFFC000, _COMM_PAGE_CPU_CAPABILITIES64 +0x010.
"""
from __future__ import annotations

import re

CAPABILITIES64 = 0x0000000FFFFFC010
SOURCE = dict(repository="https://github.com/apple-oss-distributions/xnu",
              commit="ac9718fb1af618d5ce8678d0dc6e8a58f252216f",
              path="osfmk/arm/cpu_capabilities.h",
              sha256="8936b19289b96b6249719fa641c29d31a2050cd7db39e4dc0e8b741b14f2975d")
BITS = {
    3: "kHasFeatFP16", 14: "kHasFeatFHM", 24: "kHasARMv8Crypto", 25: "kHasFeatLSE",
    26: "kHasARMv8Crc32", 31: "kHasFeatSHA512", 32: "kHasFeatSHA3", 33: "kHasFeatFCMA",
    34: "kHasFeatAFP", 40: "kHasFEATFlagM", 41: "kHasFEATFlagM2", 42: "kHasFeatDotProd",
    43: "kHasFeatRDM", 44: "kHasFeatSPECRES", 45: "kHasFeatSB", 46: "kHasFeatFRINTTS",
    47: "kHasArmv8GPI", 48: "kHasFeatLRCPC", 49: "kHasFeatLRCPC2", 50: "kHasFeatJSCVT",
    51: "kHasFeatPAuth", 52: "kHasFeatDPB", 53: "kHasFeatDPB2", 54: "kHasFeatLSE2",
    55: "kHasFeatCSV2", 56: "kHasFeatCSV3", 57: "kHasFeatDIT", 58: "kHasFP_SyncExceptions",
    59: "kHasFeatSME", 60: "kHasFeatSME2", 61: "kHasFeatSME2p1",
}
_MOV = re.compile(r"(x\d+), #(0x[0-9a-f]+|\d+)")
_MOVK = re.compile(r"(x\d+), #(0x[0-9a-f]+|\d+)(?:, lsl #(\d+))?")
_LOAD = re.compile(r"(x\d+), \[(x\d+)\]")
_TEST = re.compile(r"[wx](\d+), #(0x[0-9a-f]+|\d+), ")


def capability_tests(insns, proven, start: int, end: int) -> list[int]:
    """Capability bit numbers tested by TBZ/TBNZ in one function's proven code.

    Only the literal MOV/MOVK address, a load through it and bit tests on the
    loaded register are followed, in address order, until that register is
    written again by one of these forms. Anything else is left unreported.
    """
    constant, loaded, bits = {}, set(), set()
    for pc in range(start, end, 4):
        if pc not in proven:
            continue
        mnemonic, operands = insns[pc]
        if mnemonic == "mov" and (found := _MOV.fullmatch(operands)):
            constant[found[1]] = int(found[2], 0)
            loaded.discard(found[1])
        elif mnemonic == "movk" and (found := _MOVK.fullmatch(operands)) and found[1] in constant:
            shift = int(found[3] or 0)
            constant[found[1]] = constant[found[1]] & ~(0xFFFF << shift) | int(found[2], 0) << shift
        elif mnemonic == "ldr" and (found := _LOAD.fullmatch(operands)):
            is_capabilities = constant.get(found[2]) == CAPABILITIES64
            constant.pop(found[1], None)
            (loaded.add if is_capabilities else loaded.discard)(found[1])
        elif mnemonic in ("tbz", "tbnz") and (found := _TEST.match(operands)):
            if "x" + found[1] in loaded:
                bits.add(int(found[2], 0))
    return sorted(bits)
