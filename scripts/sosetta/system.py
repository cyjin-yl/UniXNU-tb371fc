"""Exact classification of the A64 system-instruction class at EL0.

LLVM's disassembler prints any word in this class as a generic MSR, MRS or SYS
whatever features are enabled, so a successful decode says nothing about the
target. This module is therefore an allow-list: a word is native only when its
complete encoding is named here as available at EL0 on an Armv8.2-A core.
Everything else in the class is reported, never assumed.

Encoding: bits 31:22 = 1101010100, L = bit 21, op0 = 20:19, op1 = 18:16,
CRn = 15:12, CRm = 11:8, op2 = 7:5, Rt = 4:0 (Arm DDI 0487, C4.1 "System").
Register and instruction names follow Arm DDI 0487 and DDI 0601; the two
FEAT_S1POE2 registers follow LLVM's AArch64SystemOperands.td.
"""
from __future__ import annotations

from dataclasses import dataclass

MASK, VALUE = 0xFFC00000, 0xD5000000


@dataclass(frozen=True)
class Verdict:
    status: str          # native | foreign | privileged
    name: str
    feature: str | None = None      # the missing feature when foreign
    requires: str | None = None     # a kernel control or ABI condition when native


def in_class(word: int) -> bool:
    return word & MASK == VALUE


_HINTS = {
    0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev", 5: "sevl", 6: "dgh", 7: "xpaclri",
    8: "pacia1716", 10: "pacib1716", 12: "autia1716", 14: "autib1716", 16: "esb",
    17: "psb csync", 18: "tsb csync", 19: "gcsb dsync", 20: "csdb", 22: "clrbhb",
    24: "paciaz", 25: "paciasp", 26: "pacibz", 27: "pacibsp", 28: "autiaz", 29: "autiasp",
    30: "autibz", 31: "autibsp", 32: "bti", 34: "bti c", 36: "bti j", 38: "bti jc",
    39: "pacm", 40: "chkfeat x16",
}
# These hints sign, authenticate or strip on a PAuth CPU. As NOPs they are only
# correct under the process-wide plain-pointer ABI that Route A already requires.
_PAUTH_HINTS = frozenset({7, 8, 10, 12, 14, 24, 25, 26, 27, 28, 29, 30, 31, 39})

_PSTATE_FOREIGN = {(3, 1): ("ssbs", "FEAT_SSBS"), (3, 2): ("dit", "FEAT_DIT"),
                   (3, 3): ("svcr", "FEAT_SME"), (3, 4): ("tco", "FEAT_MTE")}
_PSTATE_PRIVILEGED = {(0, 3): "uao", (0, 4): "pan", (0, 5): "spsel", (1, 0): "allint",
                      (3, 6): "daifset", (3, 7): "daifclr"}
_FLAG_FORMS = {0: ("cfinv", "FEAT_FlagM"), 1: ("xaflag", "FEAT_FlagM2"), 2: ("axflag", "FEAT_FlagM2")}

# SYS instructions an EL0 program may execute: (op1, CRn, CRm, op2).
_SYS_NATIVE = {
    (3, 7, 4, 1): ("dc zva", "SCTLR_EL1.DZE"), (3, 7, 5, 1): ("ic ivau", "SCTLR_EL1.UCI"),
    (3, 7, 10, 1): ("dc cvac", "SCTLR_EL1.UCI"), (3, 7, 11, 1): ("dc cvau", "SCTLR_EL1.UCI"),
    (3, 7, 12, 1): ("dc cvap", "SCTLR_EL1.UCI"), (3, 7, 14, 1): ("dc civac", "SCTLR_EL1.UCI"),
}
_SYS_FOREIGN = {
    (3, 7, 13, 1): ("dc cvadp", "FEAT_DPB2"),
    (3, 7, 3, 4): ("cfp rctx", "FEAT_SPECRES"), (3, 7, 3, 5): ("dvp rctx", "FEAT_SPECRES"),
    (3, 7, 3, 6): ("cosp rctx", "FEAT_SPECRES2"), (3, 7, 3, 7): ("cpp rctx", "FEAT_SPECRES"),
    (3, 7, 4, 3): ("dc gva", "FEAT_MTE"), (3, 7, 4, 4): ("dc gzva", "FEAT_MTE"),
    (3, 7, 10, 3): ("dc cgvac", "FEAT_MTE"), (3, 7, 10, 5): ("dc cgdvac", "FEAT_MTE"),
    (3, 7, 12, 3): ("dc cgvap", "FEAT_MTE"), (3, 7, 12, 5): ("dc cgdvap", "FEAT_MTE"),
    (3, 7, 13, 3): ("dc cgvadp", "FEAT_MTE"), (3, 7, 13, 5): ("dc cgdvadp", "FEAT_MTE"),
    (3, 7, 14, 3): ("dc cigvac", "FEAT_MTE"), (3, 7, 14, 5): ("dc cigdvac", "FEAT_MTE"),
    (3, 7, 7, 0): ("gcspushm", "FEAT_GCS"), (3, 7, 7, 1): ("gcspopm", "FEAT_GCS"),
    (3, 7, 7, 2): ("gcsss1", "FEAT_GCS"), (3, 7, 7, 3): ("gcsss2", "FEAT_GCS"),
}

# System registers with op0 == 3 reachable from EL0: (op1, CRn, CRm, op2) -> (name, access, requires).
_REG_NATIVE = {
    (3, 4, 2, 0): ("NZCV", "rw", None), (3, 4, 4, 0): ("FPCR", "rw", None),
    (3, 4, 4, 1): ("FPSR", "rw", None), (3, 13, 0, 2): ("TPIDR_EL0", "rw", None),
    (3, 13, 0, 3): ("TPIDRRO_EL0", "r", None), (3, 0, 0, 7): ("DCZID_EL0", "r", None),
    (3, 0, 0, 1): ("CTR_EL0", "r", "SCTLR_EL1.UCT"),
    (3, 14, 0, 0): ("CNTFRQ_EL0", "r", "CNTKCTL_EL1.EL0VCTEN"),
    (3, 14, 0, 1): ("CNTPCT_EL0", "r", "CNTKCTL_EL1.EL0PCTEN"),
    (3, 14, 0, 2): ("CNTVCT_EL0", "r", "CNTKCTL_EL1.EL0VCTEN"),
}
# EL0 reads and writes trap unless SCTLR_EL1.UMA is set; XNU does not set it.
_REG_PRIVILEGED = {(3, 4, 2, 1): "DAIF"}
_REG_FOREIGN = {
    (3, 4, 2, 2): ("SVCR", "FEAT_SME"), (3, 4, 2, 5): ("DIT", "FEAT_DIT"),
    (3, 4, 2, 6): ("SSBS", "FEAT_SSBS"), (3, 4, 2, 7): ("TCO", "FEAT_MTE"),
    (3, 4, 4, 2): ("FPMR", "FEAT_FPMR"), (3, 4, 0, 3): ("TINDEX_EL0", "FEAT_S1POE2"),
    (3, 2, 4, 0): ("RNDR", "FEAT_RNG"), (3, 2, 4, 1): ("RNDRRS", "FEAT_RNG"),
    (3, 2, 5, 1): ("GCSPR_EL0", "FEAT_GCS"), (3, 10, 2, 4): ("POR_EL0", "FEAT_S1POE"),
    (3, 13, 0, 0): ("TPIDR3_EL0", "FEAT_S1POE2"), (3, 13, 0, 5): ("TPIDR2_EL0", "FEAT_SME"),
    (3, 13, 0, 7): ("SCXTNUM_EL0", "FEAT_CSV2_2"),
    (3, 14, 0, 5): ("CNTPCTSS_EL0", "FEAT_ECV"), (3, 14, 0, 6): ("CNTVCTSS_EL0", "FEAT_ECV"),
}


def _generic(op0: int, op1: int, crn: int, crm: int, op2: int) -> str:
    return f"S{op0}_{op1}_C{crn}_C{crm}_{op2}"


def classify(word: int) -> Verdict:
    """Classify one word of the system class for an Armv8.2-A EL0 target."""
    if not in_class(word):
        raise ValueError("not a system-class instruction word")
    load, op0 = word >> 21 & 1, word >> 19 & 3
    op1, crn, crm, op2, rt = word >> 16 & 7, word >> 12 & 15, word >> 8 & 15, word >> 5 & 7, word & 31
    generic = _generic(op0, op1, crn, crm, op2)
    if op0 == 0:
        if load:
            if (op1, crn, op2) == (3, 3, 3) and crm in (0, 1):
                return Verdict("foreign", "tstart" if crm == 0 else "ttest", "FEAT_TME")
            return Verdict("foreign", "sysl-class " + generic, "UNALLOCATED")
        if rt != 31:
            if (op1, crn, crm) == (3, 1, 0) and op2 in (0, 1):
                return Verdict("foreign", "wfet" if op2 == 0 else "wfit", "FEAT_WFxT")
            return Verdict("foreign", "system-class " + generic, "UNALLOCATED")
        if op1 == 3 and crn == 2:
            number = crm << 3 | op2
            name = _HINTS.get(number, f"hint #{number}")
            if number == 3:
                return Verdict("native", name, requires="kernel WFI policy at EL0")
            return Verdict("native", name, requires="plain-pointer ABI" if number in _PAUTH_HINTS else None)
        if op1 == 3 and crn == 3:
            if op2 == 2:
                return Verdict("native", "clrex")
            if op2 in (4, 5, 6):
                return Verdict("native", ("dsb", "dmb", "isb")[op2 - 4])
            if op2 == 7 and crm == 0:
                return Verdict("foreign", "sb", "FEAT_SB")
            if op2 == 1 and crm & 3 == 2:
                return Verdict("foreign", "dsb nxs", "FEAT_XS")
            if op2 == 3 and crm == 0:
                return Verdict("foreign", "tcommit", "FEAT_TME")
            return Verdict("foreign", "barrier-class " + generic, "UNALLOCATED")
        if crn == 4:
            if op1 == 0 and crm == 0 and op2 in _FLAG_FORMS:
                return Verdict("foreign", *_FLAG_FORMS[op2])
            if (op1, op2) in _PSTATE_FOREIGN:
                name, feature = _PSTATE_FOREIGN[op1, op2]
                return Verdict("foreign", f"msr {name}, #{crm}", feature)
            if (op1, op2) in _PSTATE_PRIVILEGED:
                return Verdict("privileged", f"msr {_PSTATE_PRIVILEGED[op1, op2]}, #{crm}")
        return Verdict("foreign", "system-class " + generic, "UNALLOCATED")
    if op0 == 1:
        key = (op1, crn, crm, op2)
        if not load and key in _SYS_NATIVE:
            name, control = _SYS_NATIVE[key]
            return Verdict("native", name, requires=control)
        if key in _SYS_FOREIGN and load == (key in ((3, 7, 7, 1), (3, 7, 7, 3))):
            return Verdict("foreign", *_SYS_FOREIGN[key])
        return Verdict("privileged", ("sysl " if load else "sys ") + generic)
    key = (op1, crn, crm, op2)
    operation = "mrs " if load else "msr "
    if op0 == 3:
        if key in _REG_NATIVE:
            name, access, control = _REG_NATIVE[key]
            if load or access == "rw":
                return Verdict("native", operation + name, requires=control)
            return Verdict("privileged", operation + name)
        if key in _REG_PRIVILEGED:
            return Verdict("privileged", operation + _REG_PRIVILEGED[key])
        if key in _REG_FOREIGN:
            name, feature = _REG_FOREIGN[key]
            return Verdict("foreign", operation + name, feature)
        if crn in (11, 15):
            return Verdict("foreign", operation + generic, "IMPLEMENTATION_DEFINED")
        if op1 == 3:
            return Verdict("foreign", operation + generic, "UNALLOCATED")
    return Verdict("privileged", operation + generic)
