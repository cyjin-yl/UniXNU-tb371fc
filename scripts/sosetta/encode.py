"""The small, explicit A64 encoder used for Sosetta island bodies.

Only the forms that lowering rules emit are present. Every helper checks its
operand ranges and returns one 32-bit word. Encodings follow the Arm A64
instruction set (DDI 0602); tests disassemble every emitted form with LLVM and
the differential probe executes them, so a wrong bit cannot pass silently.

Register 31 is written explicitly as ``SP`` or ``ZR`` by the caller's choice of
helper: the *_sp helpers and add_imm/sub_imm treat 31 as SP where the
architecture does, the register-form helpers treat it as the zero register.
"""
from __future__ import annotations

NOP = 0xD503201F
RET = 0xD65F03C0
DSB_SY = 0xD5033F9F
ISB = 0xD5033FDF
MASK32 = 0xFFFFFFFF


class EncodeError(ValueError):
    pass


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise EncodeError(message)


def _reg(value: int) -> int:
    _need(type(value) is int and 0 <= value <= 31, f"register out of range: {value!r}")
    return value


def _field(value: int, bits: int, label: str) -> int:
    _need(type(value) is int and 0 <= value < (1 << bits), f"{label} out of range: {value!r}")
    return value


def branch(source: int, target: int) -> int:
    """B from ``source`` to ``target`` (both virtual addresses)."""
    delta = target - source
    _need(delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27), "branch target out of range")
    return 0x14000000 | ((delta >> 2) & 0x03FFFFFF)


def branch_link(source: int, target: int) -> int:
    """BL from ``source`` to ``target`` (both virtual addresses)."""
    delta = target - source
    _need(delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27), "branch-link target out of range")
    return 0x94000000 | ((delta >> 2) & 0x03FFFFFF)


def branch_target(word: int, source: int) -> int | None:
    """Destination of a plain B at ``source``, or None for another word."""
    if word & 0xFC000000 != 0x14000000:
        return None
    offset = word & 0x03FFFFFF
    if offset & 0x02000000:
        offset -= 0x04000000
    return source + 4 * offset


def b_cond(condition: int, words: int) -> int:
    """B.cond over ``words`` instructions relative to this one."""
    _need(-(1 << 18) <= words < (1 << 18), "conditional branch out of range")
    return 0x54000000 | ((words & 0x7FFFF) << 5) | _field(condition, 4, "condition")


def b_rel(words: int) -> int:
    _need(-(1 << 25) <= words < (1 << 25), "branch out of range")
    return 0x14000000 | (words & 0x03FFFFFF)


def cbz(sf: int, rt: int, words: int, *, nonzero: bool = False) -> int:
    _need(-(1 << 18) <= words < (1 << 18), "compare-branch out of range")
    return (0x34000000 | (sf << 31) | (int(nonzero) << 24) | ((words & 0x7FFFF) << 5) | _reg(rt))


def tbz(rt: int, bit: int, words: int, *, nonzero: bool = False) -> int:
    _need(-(1 << 13) <= words < (1 << 13), "test-branch out of range")
    _field(bit, 6, "bit")
    return (0x36000000 | ((bit >> 5) << 31) | (int(nonzero) << 24) | ((bit & 31) << 19)
            | ((words & 0x3FFF) << 5) | _reg(rt))


# Condition codes.
EQ, NE, CS, CC, MI, PL, VS, VC, HI, LS, GE, LT, GT, LE, AL = range(15)


def add_imm(rd: int, rn: int, value: int, *, sf: int = 1) -> int:
    """ADD/SUB (immediate) by a signed ``value``; register 31 is SP for both."""
    _need(-0xFFF <= value <= 0xFFF, "add/sub immediate out of range")
    opcode = 0x11000000 if value >= 0 else 0x51000000
    return opcode | (sf << 31) | (abs(value) << 10) | (_reg(rn) << 5) | _reg(rd)


def ldapr(size: int, rt: int, rn: int) -> int:
    """LDAPRB/LDAPRH/LDAPR (FEAT_LRCPC); ``rn`` 31 is SP, ``rt`` 31 is ZR."""
    return 0x38BFC000 | (_field(size, 2, "size") << 30) | (_reg(rn) << 5) | _reg(rt)


def stlr(size: int, rt: int, rn: int) -> int:
    """STLRB/STLRH/STLR; ``rn`` 31 is SP, ``rt`` 31 is ZR."""
    return 0x089FFC00 | (_field(size, 2, "size") << 30) | (_reg(rn) << 5) | _reg(rt)


def sbfm(sf: int, rd: int, rn: int, immr: int, imms: int) -> int:
    return (0x13000000 | (sf << 31) | (sf << 22) | (_field(immr, 6, "immr") << 16)
            | (_field(imms, 6, "imms") << 10) | (_reg(rn) << 5) | _reg(rd))


def ubfm(sf: int, rd: int, rn: int, immr: int, imms: int) -> int:
    return sbfm(sf, rd, rn, immr, imms) | 0x40000000


def bfm(sf: int, rd: int, rn: int, immr: int, imms: int) -> int:
    return sbfm(sf, rd, rn, immr, imms) | 0x20000000


def sign_extend(rd: int, rn: int, bits: int, *, to64: bool) -> int:
    """SXTB/SXTH/SXTW from the low ``bits`` of ``rn``."""
    _need(bits in (8, 16, 32) and (to64 or bits != 32), "unsupported sign extension")
    return sbfm(int(to64), rd, rn, 0, bits - 1)


def ubfx(rd: int, rn: int, lsb: int, width: int, *, sf: int = 1) -> int:
    _need(width >= 1 and lsb + width <= (64 if sf else 32), "bitfield out of range")
    return ubfm(sf, rd, rn, lsb, lsb + width - 1)


def bfi(rd: int, rn: int, lsb: int, width: int, *, sf: int = 1) -> int:
    size = 64 if sf else 32
    _need(width >= 1 and lsb + width <= size, "bitfield out of range")
    return bfm(sf, rd, rn, (size - lsb) % size, width - 1)


def lsl_imm(rd: int, rn: int, shift: int, *, sf: int = 1) -> int:
    size = 64 if sf else 32
    _need(0 <= shift < size, "shift out of range")
    return ubfm(sf, rd, rn, (size - shift) % size, size - 1 - shift)


def extr(rd: int, rn: int, rm: int, lsb: int, *, sf: int = 1) -> int:
    """EXTR; with rn == rm this is ROR by ``lsb``."""
    _need(0 <= lsb < (64 if sf else 32), "extract position out of range")
    return (0x13800000 | (sf << 31) | (sf << 22) | (_reg(rm) << 16) | (lsb << 10)
            | (_reg(rn) << 5) | _reg(rd))


def logical_immediate(value: int, *, sf: int = 1) -> int:
    """The (N, immr, imms) field of a bitmask immediate, shifted into place."""
    size = 64 if sf else 32
    _need(0 < value < (1 << size) - 1, "value is not a bitmask immediate")
    for element in (2, 4, 8, 16, 32, 64):
        if element > size:
            break
        mask = (1 << element) - 1
        pattern = value & mask
        if any(((value >> at) & mask) != pattern for at in range(0, size, element)):
            continue
        ones = bin(pattern).count("1")
        if ones in (0, element):
            continue
        for rotation in range(element):
            rotated = ((pattern >> rotation) | (pattern << (element - rotation))) & mask
            if rotated == (1 << ones) - 1:
                immr = (element - rotation) % element
                imms = ((~(2 * element - 1)) & 0x3F) | (ones - 1)
                n = 1 if element == 64 else 0
                return (n << 22) | (immr << 16) | (imms << 10)
    raise EncodeError(f"value is not a bitmask immediate: {value:#x}")


def and_imm(rd: int, rn: int, value: int, *, sf: int = 1) -> int:
    return 0x12000000 | (sf << 31) | logical_immediate(value, sf=sf) | (_reg(rn) << 5) | _reg(rd)


def orr_imm(rd: int, rn: int, value: int, *, sf: int = 1) -> int:
    return and_imm(rd, rn, value, sf=sf) | 0x20000000


def eor_imm(rd: int, rn: int, value: int, *, sf: int = 1) -> int:
    return and_imm(rd, rn, value, sf=sf) | 0x40000000


def _logical_reg(opcode: int, rd: int, rn: int, rm: int, shift: int, sf: int, right: bool) -> int:
    return (opcode | (sf << 31) | (int(right) << 22) | (_reg(rm) << 16)
            | (_field(shift, 6, "shift") << 10) | (_reg(rn) << 5) | _reg(rd))


def orr_reg(rd: int, rn: int, rm: int, *, lsl: int = 0, sf: int = 1) -> int:
    return _logical_reg(0x2A000000, rd, rn, rm, lsl, sf, False)


def bic_reg(rd: int, rn: int, rm: int, *, lsl: int = 0, sf: int = 1) -> int:
    return _logical_reg(0x0A200000, rd, rn, rm, lsl, sf, False)


def mov_reg(rd: int, rm: int, *, sf: int = 1) -> int:
    """MOV (register) as ORR with the zero register; a W move zero-extends."""
    return orr_reg(rd, 31, rm, sf=sf)


def adds_reg(rd: int, rn: int, rm: int, *, sf: int = 1) -> int:
    return 0x2B000000 | (sf << 31) | (_reg(rm) << 16) | (_reg(rn) << 5) | _reg(rd)


def subs_reg(rd: int, rn: int, rm: int, *, sf: int = 1) -> int:
    return 0x6B000000 | (sf << 31) | (_reg(rm) << 16) | (_reg(rn) << 5) | _reg(rd)


def neg(rd: int, rm: int, *, sf: int = 1) -> int:
    return 0x4B0003E0 | (sf << 31) | (_reg(rm) << 16) | _reg(rd)


def cmp_imm(rn: int, value: int, *, sf: int = 1) -> int:
    """CMP (SUBS discarding the result) against an unsigned 12-bit immediate."""
    return 0x7100001F | (sf << 31) | (_field(value, 12, "immediate") << 10) | (_reg(rn) << 5)


def ccmp_reg(rn: int, rm: int, nzcv: int, condition: int, *, sf: int = 1) -> int:
    return (0x7A400000 | (sf << 31) | (_reg(rm) << 16) | (_field(condition, 4, "condition") << 12)
            | (_reg(rn) << 5) | _field(nzcv, 4, "nzcv"))


def csneg(rd: int, rn: int, rm: int, condition: int, *, sf: int = 1) -> int:
    return (0x5A800400 | (sf << 31) | (_reg(rm) << 16) | (_field(condition, 4, "condition") << 12)
            | (_reg(rn) << 5) | _reg(rd))


def shift_variable(rd: int, rn: int, rm: int, *, right: bool, sf: int = 1) -> int:
    return (0x1AC02000 | (sf << 31) | (int(right) << 10) | (_reg(rm) << 16)
            | (_reg(rn) << 5) | _reg(rd))


def mrs(rt: int, register: str) -> int:
    return 0xD5300000 | _SYSTEM[register] | _reg(rt)


def msr(register: str, rt: int) -> int:
    return 0xD5100000 | _SYSTEM[register] | _reg(rt)


# op0=3 is implied by bit 19; these are (op1, CRn, CRm, op2) for EL0 registers.
_SYSTEM = {name: (1 << 19) | (op1 << 16) | (crn << 12) | (crm << 8) | (op2 << 5)
           for name, (op1, crn, crm, op2) in {"nzcv": (3, 4, 2, 0), "fpcr": (3, 4, 4, 0),
                                              "fpsr": (3, 4, 4, 1), "cntvct": (3, 14, 0, 2),
                                              "cntpct": (3, 14, 0, 1)}.items()}


def rbit(rd: int, rn: int, *, sf: int = 1) -> int:
    """RBIT Rd, Rn (reverse bits)."""
    return 0x5AC00000 | (_field(sf, 1, "sf") << 31) | (_reg(rn) << 5) | _reg(rd)


def clz(rd: int, rn: int, *, sf: int = 1) -> int:
    """CLZ Rd, Rn (count leading zeros)."""
    return 0x5AC01000 | (_field(sf, 1, "sf") << 31) | (_reg(rn) << 5) | _reg(rd)


def str_sp(rt: int, offset: int) -> int:
    """STR Xt, [SP, #offset]."""
    _need(offset % 8 == 0 and 0 <= offset <= 32760, "stack offset out of range")
    return 0xF90003E0 | ((offset // 8) << 10) | _reg(rt)


def ldr_sp(rt: int, offset: int) -> int:
    return str_sp(rt, offset) | 0x00400000


def str_sp_pre(rt: int, offset: int) -> int:
    """STR Xt, [SP, #offset]! (pre-indexed writeback)."""
    _need(-256 <= offset <= 255, "pre-indexed stack offset out of range")
    return 0xF8000FE0 | ((offset & 0x1FF) << 12) | _reg(rt)


def ldr_sp_post(rt: int, offset: int) -> int:
    """LDR Xt, [SP], #offset (post-indexed writeback)."""
    _need(-256 <= offset <= 255, "post-indexed stack offset out of range")
    return 0xF84007E0 | ((offset & 0x1FF) << 12) | _reg(rt)


def stp_sp(rt: int, rt2: int, offset: int) -> int:
    """STP Xt, Xt2, [SP, #offset]."""
    _need(offset % 8 == 0 and 0 <= offset <= 504, "stack pair offset out of range")
    return 0xA90003E0 | ((offset // 8) << 15) | (_reg(rt2) << 10) | _reg(rt)


def ldp_sp(rt: int, rt2: int, offset: int) -> int:
    return stp_sp(rt, rt2, offset) | 0x00400000


def str_q_sp(rt: int, offset: int) -> int:
    """STR Qt, [SP, #offset]."""
    _need(offset % 16 == 0 and 0 <= offset <= 65520, "vector stack offset out of range")
    return 0x3D8003E0 | ((offset // 16) << 10) | _reg(rt)


def ldr_q_sp(rt: int, offset: int) -> int:
    return str_q_sp(rt, offset) | 0x00400000


def fcvtzs_w_d(rd: int, rn: int) -> int:
    return 0x1E780000 | (_reg(rn) << 5) | _reg(rd)


def fmov_x_d(rd: int, rn: int) -> int:
    return 0x9E660000 | (_reg(rn) << 5) | _reg(rd)


def eor_v(rd: int, rn: int, rm: int) -> int:
    """EOR Vd.16B, Vn.16B, Vm.16B."""
    return 0x6E201C00 | (_reg(rm) << 16) | (_reg(rn) << 5) | _reg(rd)


def bic_v(rd: int, rn: int, rm: int) -> int:
    """BIC Vd.16B, Vn.16B, Vm.16B (Vn AND NOT Vm)."""
    return 0x4E601C00 | (_reg(rm) << 16) | (_reg(rn) << 5) | _reg(rd)


def shl_2d(rd: int, rn: int, shift: int) -> int:
    _need(0 <= shift <= 63, "vector shift out of range")
    return 0x4F005400 | ((64 + shift) << 16) | (_reg(rn) << 5) | _reg(rd)


def sri_2d(rd: int, rn: int, shift: int) -> int:
    _need(1 <= shift <= 64, "vector shift out of range")
    return 0x6F004400 | ((128 - shift) << 16) | (_reg(rn) << 5) | _reg(rd)
