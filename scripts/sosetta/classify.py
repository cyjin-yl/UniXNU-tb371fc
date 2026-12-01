"""Whole-instruction-set classification of proven code for one target.

The result is an allow-list decision for every word:

``native``      decodes with only the target's features enabled (LLVM's
                feature-gated decoder), or is an allow-listed system form;
``foreign``     needs a feature the target lacks; the feature is named;
``privileged``  valid A64 that an EL0 program cannot execute;
``unknown``     no decoder recognizes it. It is treated as not native.

Nothing here decides whether a word is code: callers pass only words that the
CFG proof reached. A native verdict states that the target CPU implements the
instruction, not that its use is correct for the target operating system.
"""
from __future__ import annotations

from dataclasses import dataclass
import re

from arm64_lowering.instructions import PAUTH_LR_AUTH_FORMS
from route_a_zeta import zeta_llvm_oracle as llvm
from route_a_zeta import zeta_userland_code as cfg

from . import system

WIDE_FEATURES = cfg.LLVM_FEATURES + ",+pauth-lr"
AMX_FEATURE = "APPLE_AMX"

# Exception-generating and return forms that only higher exception levels may
# execute. SVC, BRK and UDF trap by design at EL0 and stay native.
_PRIVILEGED = (
    (0xFFE0001F, 0xD4000002, "hvc"), (0xFFE0001F, 0xD4000003, "smc"),
    (0xFFE0001F, 0xD4400000, "hlt"), (0xFFE0001F, 0xD4A00001, "dcps1"),
    (0xFFE0001F, 0xD4A00002, "dcps2"), (0xFFE0001F, 0xD4A00003, "dcps3"),
    (0xFFFFFFFF, 0xD69F03E0, "eret"), (0xFFFFFFFF, 0xD6BF03E0, "drps"),
)

# LLVM mnemonic -> missing feature, for words that do not decode on the target.
# Advanced SIMD forms sharing a mnemonic (abs, cnt, smax ...) decode natively
# and never reach this table; only the newer general-register forms do.
_FEATURE_BY_MNEMONIC = tuple((re.compile(pattern), feature) for pattern, feature in (
    (r"auti[ab]171615|paci[ab]171615|(pac|aut)i[ab]sppcr?|pacnbi[ab]sppc|reta[ab]sppcr?", "FEAT_PAuth_LR"),
    (r"pac[id]z?[ab]|aut[id]z?[ab]|xpac[id]|pacga|bl?ra[ab]z?|e?reta[ab]|ldra[ab]", "FEAT_PAuth"),
    (r"fjcvtzs", "FEAT_JSCVT"), (r"fcmla|fcadd", "FEAT_FCMA"),
    (r"ldapur(b|h|sb|sh|sw)?|stlur[bh]?", "FEAT_LRCPC2"),
    (r"rmif|setf8|setf16", "FEAT_FlagM"), (r"frint(32|64)[xz]", "FEAT_FRINTTS"),
    (r"eor3|bcax|rax1|xar", "FEAT_SHA3"), (r"sha512(h2?|su[01])", "FEAT_SHA512"),
    (r"sm3(ss1|tt[12][ab]|partw[12])", "FEAT_SM3"), (r"sm4e(key)?", "FEAT_SM4"),
    (r"fml[as]l2?", "FEAT_FHM"),
    (r"irg|gmi|addg|subg|subps?|cmpp|stz?2?g|stgp|ldgm?|stz?gm", "FEAT_MTE"),
    (r"usdot|sudot|[us]mmla|usmmla", "FEAT_I8MM"), (r"bf(dot|mmla|mlal[bt]|cvtn2?|cvt)", "FEAT_BF16"),
    (r"abs|cnt|ctz|[su]max|[su]min", "FEAT_CSSC"),
    (r"(cpy|set)[a-z]+", "FEAT_MOPS"), (r"ld64b|st64bv?0?", "FEAT_LS64"),
    (r"tcancel", "FEAT_TME"), (r"bc\.[a-z]+", "FEAT_HBC"),
))
_SCALABLE = re.compile(r"\b(z[0-9]+|p[0-9]+|za[0-9a-z.]*|zt0)\b")


@dataclass(frozen=True)
class Verdict:
    status: str
    name: str
    feature: str | None = None
    requires: str | None = None


def _attribute(mnemonic: str, operands: str) -> str:
    for pattern, feature in _FEATURE_BY_MNEMONIC:
        if pattern.fullmatch(mnemonic):
            return feature
    if _SCALABLE.search(operands):
        return "FEAT_SVE_OR_SME"
    return "UNATTRIBUTED"


def classify_words(words, target) -> dict[int, Verdict]:
    """Classify a set of instruction words; one LLVM session covers them all."""
    words = set(words)
    for word in words:
        if type(word) is not int or not 0 <= word <= 0xFFFFFFFF:
            raise ValueError("instruction words must be unsigned 32-bit integers")
    result: dict[int, Verdict] = {}
    general = set()
    for word in words:
        if system.in_class(word):
            verdict = system.classify(word)
            result[word] = Verdict(verdict.status, verdict.name, verdict.feature, verdict.requires)
        else:
            general.add(word)
    with llvm.session():
        native = llvm.disassemble(general, target.llvm_mattr)
        rest = general - native.keys()
        explicit = {}
        for word in rest:
            poe2 = cfg.poe2_instruction(word)
            if poe2:
                explicit[word] = Verdict("foreign", poe2[0], "FEAT_S1POE2")
            elif word & cfg.AMX_MASK == cfg.AMX_BASE:
                explicit[word] = Verdict("foreign", "amx", AMX_FEATURE)
            elif word in PAUTH_LR_AUTH_FORMS:
                explicit[word] = Verdict("foreign", PAUTH_LR_AUTH_FORMS[word].lower(), "FEAT_PAuth_LR")
        wide = llvm.disassemble(rest - explicit.keys(), WIDE_FEATURES)
    for word, (mnemonic, _) in native.items():
        privileged = next((name for mask, value, name in _PRIVILEGED if word & mask == value), None)
        result[word] = Verdict("privileged", privileged) if privileged else Verdict("native", mnemonic)
    result.update(explicit)
    for word in rest - explicit.keys():
        if word in wide:
            mnemonic, operands = wide[word]
            result[word] = Verdict("foreign", mnemonic, _attribute(mnemonic, operands))
        else:
            result[word] = Verdict("unknown", f".word {word:#010x}", "UNKNOWN_ENCODING")
    return result
