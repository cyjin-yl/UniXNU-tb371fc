"""Lowering rules: one foreign instruction to target-native instructions.

A rule returns either one replacement word (``inline``) or a position-
independent sequence executed out of line (``island``). The island engine adds
the branch back; a rule never emits it. A rule that recognizes a form it cannot
lower raises :class:`Reject` with a machine-readable reason, and the site is
retained unchanged.

Contracts shared by every island body:

* It ends with the same architectural state the original instruction would
  leave, including NZCV and FPSR, except where a rule documents otherwise.
* It touches memory below SP only after moving SP down by ``FRAME`` bytes, so
  the 128-byte red zone that XNU preserves on signal delivery stays intact
  (bsd/dev/arm/unix_signal.c, C_64_REDZONE_LEN, xnu-12377.121.6).
* It contains no call, so no return address or unwind entry is created.

Two effects are visible only to a debugger or a fault handler: the program
counter lies in the island while the sequence runs, and a load that faults
after its address was formed in the destination register leaves that register
changed. Neither is observable by code that does not fault.

Encodings are from Arm DDI 0602 (A64 instruction set); semantics are from the
same descriptions and are checked by executing every form against QEMU's
implementation of the original instruction (scripts/sosetta_probe).
"""
from __future__ import annotations

from dataclasses import dataclass

from . import encode as e

FRAME = 0xA0        # 128 bytes of red zone kept clear, then 32 bytes of spill
RED_ZONE = 128
VECTOR_SLOT, PAIR_SLOT = 0, 16
GPR_SCRATCH = (16, 17, 15, 14)
VECTOR_SCRATCH = (31, 30, 29, 28)


class Reject(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Lowering:
    rule: str
    feature: str
    kind: str                 # inline | island
    words: tuple[int, ...]
    strategy: str
    stack_bytes: int = 0
    needs: tuple[str, ...] = ()


class _Body:
    """Instruction list with forward labels for the short branches in a body."""

    def __init__(self):
        self.items, self.labels = [], {}

    def add(self, *words):
        self.items.extend(words)
        return self

    def label(self, name):
        self.labels[name] = len(self.items)
        return self

    def jump(self, make, name):
        self.items.append((make, name))
        return self

    def words(self):
        out = []
        for index, item in enumerate(self.items):
            if isinstance(item, tuple):
                make, name = item
                item = make(self.labels[name] - index)
            out.append(item)
        return tuple(out)


def _scratch(pool, used, count=1):
    free = [register for register in pool if register not in used]
    if len(free) < count:
        raise Reject("no_scratch_register")
    return free[:count]


def _signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


# FEAT_LRCPC2: LDAPUR* / STLUR* -------------------------------------------------

def _lrcpc2(word):
    if word & 0x3F200C00 != 0x19000000:
        return None
    size, opc = word >> 30, word >> 22 & 3
    if (opc == 2 and size == 3) or (opc == 3 and size >= 2):
        return None
    offset, rn, rt = _signed(word >> 12 & 0x1FF, 9), word >> 5 & 31, word & 31
    store, signed = opc == 0, opc >= 2
    rule = ("stlur", "ldapur", "ldapurs", "ldapurs")[opc] + "bhwx"[size]
    needs = () if store else ("FEAT_LRCPC",)
    access = (e.stlr if store else e.ldapr)

    def island(words, strategy, stack=0):
        return Lowering(rule, "FEAT_LRCPC2", "island", tuple(words), strategy, stack, needs)

    extend = [e.sign_extend(rt, rt, 8 << size, to64=opc == 2)] if signed and rt != 31 else []
    if offset == 0 and not extend:
        return Lowering(rule, "FEAT_LRCPC2", "inline", (access(size, rt, rn),), "same_address", 0, needs)
    if not store and rt != 31:
        # The destination is dead before the load, so it can hold the address.
        address = [e.add_imm(rt, rn, offset)] if offset else []
        return island(address + [e.ldapr(size, rt, rt if offset else rn)] + extend, "destination_as_address")
    if rn != 31 and (rt != rn or rt == 31):
        return island([e.add_imm(rn, rn, offset), access(size, rt, rn), e.add_imm(rn, rn, -offset)],
                      "base_adjust")
    if rn == 31 and offset < -RED_ZONE:
        # The access would land in the frame this body is about to use.
        raise Reject("sp_relative_access_below_red_zone")
    scratch, = _scratch(GPR_SCRATCH, {rt, rn})
    base, delta = (31, FRAME + offset) if rn == 31 else (rn, offset)
    return island([e.add_imm(31, 31, -FRAME), e.str_sp(scratch, PAIR_SLOT),
                   e.add_imm(scratch, base, delta), access(size, rt, scratch),
                   e.ldr_sp(scratch, PAIR_SLOT), e.add_imm(31, 31, FRAME)], "stack_scratch", FRAME)


# FEAT_JSCVT: FJCVTZS -----------------------------------------------------------

def _jscvt(word):
    if word & 0xFFFFFC00 != 0x1E7E0000:
        return None
    rn, rd = word >> 5 & 31, word & 31
    a, b, spare = _scratch(GPR_SCRATCH, {rd}, 3)
    d = spare if rd == 31 else rd
    body = _Body().add(e.add_imm(31, 31, -FRAME), e.stp_sp(a, b, PAIR_SLOT))
    if rd == 31:
        body.add(e.str_sp(d, VECTOR_SLOT))
    # Run the saturating conversion with a cleared FPSR: its new flags are
    # exactly FJCVTZS's (IOC for NaN or out of range, IXC for an inexact value
    # in range), and they also tell the cases apart. FPSR ends as old | new.
    body.add(e.mrs(a, "fpsr"), e.msr("fpsr", 31), e.fcvtzs_w_d(d, rn), e.mrs(b, "fpsr"),
             e.orr_reg(a, a, b), e.msr("fpsr", a), e.fmov_x_d(a, rn))
    body.jump(lambda n: e.tbz(b, 0, n, nonzero=True), "modular")
    body.jump(lambda n: e.tbz(b, 4, n, nonzero=True), "inexact")
    body.jump(lambda n: e.cbz(0, d, n, nonzero=True), "exact")
    # A zero result is exact only for +0.0; -0.0 and a flushed denormal clear Z.
    body.jump(lambda n: e.cbz(1, a, n, nonzero=True), "inexact")
    body.label("exact").add(e.adds_reg(31, 31, 31)).jump(e.b_rel, "done")
    # Out of int32 range: the low 32 bits of the truncated integer, taken from
    # the bit pattern. They are zero from 2^84 up, and for infinities and NaNs.
    body.label("modular").add(e.ubfx(b, a, 52, 11), e.add_imm(b, b, -1075), e.cmp_imm(b, 31))
    body.jump(lambda n: e.b_cond(e.GT, n), "zero")
    body.add(e.and_imm(d, a, (1 << 52) - 1), e.orr_imm(d, d, 1 << 52))
    body.jump(lambda n: e.tbz(b, 63, n, nonzero=True), "right")
    body.add(e.shift_variable(d, d, b, right=False)).jump(e.b_rel, "sign")
    body.label("right").add(e.neg(b, b), e.shift_variable(d, d, b, right=True))
    body.label("sign").add(e.cmp_imm(a, 0), e.csneg(d, d, d, e.GE), e.mov_reg(d, d, sf=0))
    body.jump(e.b_rel, "inexact")
    body.label("zero").add(e.mov_reg(d, 31, sf=0))
    body.label("inexact").add(e.msr("nzcv", 31))
    body.label("done")
    if rd == 31:
        body.add(e.ldr_sp(d, VECTOR_SLOT))
    body.add(e.ldp_sp(a, b, PAIR_SLOT), e.add_imm(31, 31, FRAME))
    return Lowering("fjcvtzs", "FEAT_JSCVT", "island", body.words(), "stack_scratch", FRAME,
                    ("FEAT_FP",))


# FEAT_FlagM2 and FEAT_FlagM ----------------------------------------------------

def _flag_conversion(word):
    """AXFLAG / XAFLAG as a branch tree; NZCV is the only state involved.

    ``ccmp xzr, xzr, #flags, cond`` with a condition known to be false on that
    path writes ``flags``; ``cmp xzr, xzr`` writes 0110.
    """
    def put(flags, false_condition):
        return e.ccmp_reg(31, 31, flags, false_condition)

    body = _Body()
    if word == 0xD500403F:      # XAFLAG: (Z,C) 00->1000 01->0010 10->0011 11->0110
        rule = "xaflag"
        body.jump(lambda n: e.b_cond(e.EQ, n), "z").jump(lambda n: e.b_cond(e.CS, n), "c")
        body.add(put(0b1000, e.EQ)).jump(e.b_rel, "done")
        body.label("c").add(put(0b0010, e.EQ)).jump(e.b_rel, "done")
        body.label("z").jump(lambda n: e.b_cond(e.CS, n), "zc")
        body.add(put(0b0011, e.NE)).jump(e.b_rel, "done")
        body.label("zc").add(e.subs_reg(31, 31, 31))
    elif word == 0xD500405F:    # AXFLAG: N=0, Z=Z|V, C=C&~V, V=0
        rule = "axflag"
        body.jump(lambda n: e.b_cond(e.VS, n), "v").jump(lambda n: e.b_cond(e.EQ, n), "z")
        body.jump(lambda n: e.b_cond(e.CS, n), "c")
        body.add(put(0b0000, e.EQ)).jump(e.b_rel, "done")
        body.label("c").add(put(0b0010, e.EQ)).jump(e.b_rel, "done")
        body.label("z").jump(lambda n: e.b_cond(e.CS, n), "zc")
        body.add(put(0b0100, e.NE)).jump(e.b_rel, "done")
        body.label("zc").add(e.subs_reg(31, 31, 31)).jump(e.b_rel, "done")
        body.label("v").add(put(0b0100, e.VC))
    else:
        return None
    body.label("done")
    return Lowering(rule, "FEAT_FlagM2", "island", body.words(), "flag_branch_tree")


def _flag_manipulation(word):
    def framed(rule, scratch, words):
        save, restore = ((e.str_sp(scratch[0], PAIR_SLOT), e.ldr_sp(scratch[0], PAIR_SLOT))
                         if len(scratch) == 1 else
                         (e.stp_sp(*scratch, PAIR_SLOT), e.ldp_sp(*scratch, PAIR_SLOT)))
        return Lowering(rule, "FEAT_FlagM", "island",
                        (e.add_imm(31, 31, -FRAME), save, *words, restore, e.add_imm(31, 31, FRAME)),
                        "stack_scratch", FRAME)

    if word == 0xD500401F:      # CFINV
        a, = _scratch(GPR_SCRATCH, set())
        return framed("cfinv", (a,), (e.mrs(a, "nzcv"), e.eor_imm(a, a, 1 << 29), e.msr("nzcv", a)))
    if word & 0xFFE07C10 == 0xBA000400:     # RMIF Xn, #shift, #mask
        shift, rn, mask = word >> 15 & 63, word >> 5 & 31, word & 15
        if not mask:
            return Lowering("rmif", "FEAT_FlagM", "inline", (e.NOP,), "empty_mask")
        a, b = _scratch(GPR_SCRATCH, {rn}, 2)
        words, low = [e.mrs(a, "nzcv")], 0
        while low < 4:                      # one insertion per run of mask bits
            if not mask >> low & 1:
                low += 1
                continue
            width = 1
            while low + width < 4 and mask >> (low + width) & 1:
                width += 1
            words += [e.extr(b, rn, rn, (shift + low) % 64), e.bfi(a, b, 28 + low, width)]
            low += width
        return framed("rmif", (a, b), (*words, e.msr("nzcv", a)))
    if word & 0xFFFFBC1F == 0x3A00080D:     # SETF8 / SETF16 Wn
        wide, rn = word >> 14 & 1, word >> 5 & 31
        a, b = _scratch(GPR_SCRATCH, {rn}, 2)
        # x = Wn << (31 - msb - 1); x + x sets N, Z and V as specified. C is restored.
        return framed("setf16" if wide else "setf8", (a, b), (
            e.mrs(a, "nzcv"), e.lsl_imm(b, rn, 15 if wide else 23, sf=0), e.adds_reg(b, b, b, sf=0),
            e.mrs(b, "nzcv"), e.ubfx(a, a, 29, 1), e.bfi(b, a, 29, 1), e.msr("nzcv", b)))
    return None


# FEAT_SHA3: EOR3 / BCAX / RAX1 / XAR ------------------------------------------

def _sha3(word):
    if word & 0xFF000000 != 0xCE000000:
        return None
    rm, rn, rd = word >> 16 & 31, word >> 5 & 31, word & 31

    def result(rule, kind, words, strategy, stack=0):
        return Lowering(rule, "FEAT_SHA3", kind, tuple(words), strategy, stack, ("FEAT_AdvSIMD",))

    def spilled(rule, used, make):
        scratch, = _scratch(VECTOR_SCRATCH, used)
        return result(rule, "island", [e.add_imm(31, 31, -FRAME), e.str_q_sp(scratch, VECTOR_SLOT),
                                       *make(scratch), e.ldr_q_sp(scratch, VECTOR_SLOT),
                                       e.add_imm(31, 31, FRAME)], "stack_scratch", FRAME)

    if word & 0xFFE08000 == 0xCE000000:         # EOR3 Vd = Vn ^ Vm ^ Va
        ra = word >> 10 & 31
        for last, first, second in ((ra, rn, rm), (rm, rn, ra), (rn, rm, ra)):
            if last != rd:
                return result("eor3", "island", [e.eor_v(rd, first, second), e.eor_v(rd, rd, last)],
                              "two_step")
        return result("eor3", "inline", [e.NOP], "identity")
    if word & 0xFFE08000 == 0xCE200000:         # BCAX Vd = Vn ^ (Vm & ~Va)
        ra = word >> 10 & 31
        if rd != rn:
            return result("bcax", "island", [e.bic_v(rd, rm, ra), e.eor_v(rd, rd, rn)], "two_step")
        return spilled("bcax", {rd, rn, rm, ra}, lambda s: [e.bic_v(s, rm, ra), e.eor_v(rd, rn, s)])
    if word & 0xFFE0FC00 == 0xCE608C00:         # RAX1 Vd = Vn ^ ROL64(Vm, 1)
        if rd not in (rn, rm):
            return result("rax1", "island", [e.shl_2d(rd, rm, 1), e.sri_2d(rd, rm, 63),
                                             e.eor_v(rd, rd, rn)], "destination_as_temporary")
        return spilled("rax1", {rd, rn, rm},
                       lambda s: [e.shl_2d(s, rm, 1), e.sri_2d(s, rm, 63), e.eor_v(rd, rn, s)])
    if word & 0xFFE00000 == 0xCE800000:         # XAR Vd = ROR64(Vn ^ Vm, #imm6)
        rotate = word >> 10 & 63
        if rotate == 0 or rn == rm:
            return result("xar", "inline", [e.eor_v(rd, rn, rm)], "no_rotation")
        if rd not in (rn, rm):
            # Vn holds Vn ^ Vm for two instructions and is then restored exactly.
            return result("xar", "island", [e.eor_v(rn, rn, rm), e.shl_2d(rd, rn, 64 - rotate),
                                            e.sri_2d(rd, rn, rotate), e.eor_v(rn, rn, rm)],
                          "reversible_source")
        return spilled("xar", {rd, rn, rm}, lambda s: [e.eor_v(s, rn, rm), e.shl_2d(rd, s, 64 - rotate),
                                                       e.sri_2d(rd, s, rotate)])
    return None


# FEAT_SB, FEAT_ECV, FEAT_CSSC (macOS / Armv8.5-v8.9 exact lowerings) ---------

def _sb(word):
    if word != 0xD50330FF:
        return None
    # Arm DDI 0487 speculation barrier fallback for pre-Armv8.5 cores.
    return Lowering("sb", "FEAT_SB", "island", (e.DSB_SY, e.ISB), "barrier_pair")


def _ecv(word):
    # MRS Xt, CNTVCTSS_EL0 (op0=3, op1=3, CRn=14, CRm=0, op2=6): 0xD53BE0C0 | Rt.
    if word & 0xFFFFFFE0 != 0xD53BE0C0:
        return None
    rt = word & 31
    # Self-synchronized view of CNTVCT_EL0 is ISB followed by MRS Xt, CNTVCT_EL0.
    return Lowering("cntvctss", "FEAT_ECV", "island", (e.ISB, e.mrs(rt, "cntvct")),
                    "isb_mrs_cntvct")


def _cssc(word):
    # CTZ Rd, Rn (Armv8.9 / Apple M4): sf | 1011010110000000011000 | Rn | Rd.
    if word & 0x7FFFFC00 != 0x5AC01800:
        return None
    sf, rn, rd = word >> 31, word >> 5 & 31, word & 31
    if rd == 31:
        return Lowering("ctz", "FEAT_CSSC", "inline", (e.NOP,), "zero_destination")
    return Lowering("ctz", "FEAT_CSSC", "island",
                    (e.rbit(rd, rn, sf=sf), e.clz(rd, rd, sf=sf)), "rbit_clz")


RULES = {"FEAT_LRCPC2": _lrcpc2, "FEAT_JSCVT": _jscvt, "FEAT_FlagM2": _flag_conversion,
         "FEAT_FlagM": _flag_manipulation, "FEAT_SHA3": _sha3,
         "FEAT_SB": _sb, "FEAT_ECV": _ecv, "FEAT_CSSC": _cssc}


def lower(word: int, target) -> Lowering | None:
    """The lowering for ``word`` on ``target``; None when no rule covers it.

    Raises :class:`Reject` for a recognized form that cannot be lowered. A rule
    is used only when the target lacks its feature and has everything the
    replacement needs.
    """
    for feature, rule in RULES.items():
        if target.has(feature):
            continue
        lowering = rule(word)
        if lowering is None:
            continue
        missing = [need for need in lowering.needs if not target.has(need)]
        if missing:
            raise Reject("replacement_needs_" + missing[0])
        return lowering
    return None


def shared_helper_body(word: int, lowering: Lowering) -> tuple[int, ...] | None:
    """Callee body (without trailing RET) for a shared X30-saving trampoline, or None.

    Only islands longer than 5 words that never touch X30 and never use stack
    slots below PAIR_SLOT (so [SP, #0..#7] holds saved X30 safely above the
    128-byte red zone) are eligible.
    """
    if lowering.kind != "island" or len(lowering.words) <= 5:
        return None
    if lowering.rule == "fjcvtzs":
        rd = word & 31
        if rd in (30, 31):
            return None
        if lowering.words[0] != e.add_imm(31, 31, -FRAME) or lowering.words[-1] != e.add_imm(31, 31, FRAME):
            return None
        return lowering.words[1:-1]
    if lowering.rule in ("cfinv", "rmif", "setf8", "setf16"):
        rn = word >> 5 & 31
        if lowering.rule != "cfinv" and rn == 30:
            return None
        if lowering.words[0] != e.add_imm(31, 31, -FRAME) or lowering.words[-1] != e.add_imm(31, 31, FRAME):
            return None
        return lowering.words[1:-1]
    if lowering.rule in ("axflag", "xaflag"):
        return lowering.words
    return None
