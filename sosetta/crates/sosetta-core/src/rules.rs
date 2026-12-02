// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Lowering rules: one foreign instruction to target-native instructions.
//!
//! Exact port of `scripts/sosetta/rules.py`, shared by static translation
//! (`sosetta-cli`) and the real-time JIT (`sosetta-rt`). The contracts every
//! island body keeps (final state, the 128-byte red zone, no calls) are
//! documented there.

use crate::encode::{self as e, EncodeError, SysReg};

pub const FRAME: u32 = 0xA0; // 128 bytes of red zone kept clear, then 32 bytes of spill
pub const RED_ZONE: i32 = 128;
pub const VECTOR_SLOT: u32 = 0;
pub const PAIR_SLOT: u32 = 16;
/// Longest body any rule emits is 36 words (FJCVTZS with WZR destination).
pub const MAX_BODY_WORDS: usize = 48;

const GPR_SCRATCH: [u8; 4] = [16, 17, 15, 14];
const VECTOR_SCRATCH: [u8; 4] = [31, 30, 29, 28];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoweringKind {
    Inline,
    Island,
}

impl LoweringKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            LoweringKind::Inline => "inline",
            LoweringKind::Island => "island",
        }
    }
}

/// `rules.Reject.reason`. `replacement_needs_*` has no variant: sm8250 has
/// every feature a replacement needs, so `lower` never raises it there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    SpRelativeAccessBelowRedZone,
    NoScratchRegister,
}

impl RejectReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            RejectReason::SpRelativeAccessBelowRedZone => "sp_relative_access_below_red_zone",
            RejectReason::NoScratchRegister => "no_scratch_register",
        }
    }
}

/// `rules.Lowering`; `words` is a fixed buffer so the type stays `no_std` and `Copy`.
#[derive(Debug, Clone, Copy)]
pub struct Lowering {
    pub rule: &'static str,
    pub feature: &'static str,
    pub kind: LoweringKind,
    pub strategy: &'static str,
    pub stack_bytes: u32,
    pub needs: &'static [&'static str],
    pub len: u8,
    pub words: [u32; MAX_BODY_WORDS],
}

impl Lowering {
    pub fn words(&self) -> &[u32] {
        &self.words[..self.len as usize]
    }

    // Argument order follows the Python dataclass.
    fn new(
        rule: &'static str,
        feature: &'static str,
        kind: LoweringKind,
        src: &[u32],
        strategy: &'static str,
        stack_bytes: u32,
        needs: &'static [&'static str],
    ) -> Self {
        let mut words = [0u32; MAX_BODY_WORDS];
        words[..src.len()].copy_from_slice(src);
        Self { rule, feature, kind, strategy, stack_bytes, needs, len: src.len() as u8, words }
    }
}

// Every encoder call below has operands that are in range for every word a
// rule accepts (checked exhaustively), as Python never raises EncodeError here.
fn ok(word: Result<u32, EncodeError>) -> u32 {
    word.unwrap()
}

#[derive(Clone, Copy)]
enum Jump {
    B,
    BCond(u8),
    /// TBNZ Xt, #bit.
    Tbnz(u8, u8),
    /// CBNZ with (sf, Rt).
    Cbnz(u8, u8),
}

#[derive(Clone, Copy)]
enum Item {
    Word(u32),
    Jump(Jump, usize),
}

const LABELS: usize = 8;

/// Port of `rules._Body`: instruction list with forward labels for the short
/// branches in a body. Labels are small indices instead of Python's names.
struct Body {
    items: [Item; MAX_BODY_WORDS],
    len: usize,
    labels: [usize; LABELS],
}

impl Body {
    fn new() -> Self {
        Self { items: [Item::Word(0); MAX_BODY_WORDS], len: 0, labels: [usize::MAX; LABELS] }
    }

    fn add(&mut self, words: &[u32]) -> &mut Self {
        for &w in words {
            self.items[self.len] = Item::Word(w);
            self.len += 1;
        }
        self
    }

    fn label(&mut self, name: usize) -> &mut Self {
        self.labels[name] = self.len;
        self
    }

    fn jump(&mut self, make: Jump, name: usize) -> &mut Self {
        self.items[self.len] = Item::Jump(make, name);
        self.len += 1;
        self
    }

    fn words(&self) -> ([u32; MAX_BODY_WORDS], usize) {
        let mut out = [0u32; MAX_BODY_WORDS];
        for (index, item) in self.items[..self.len].iter().enumerate() {
            out[index] = match *item {
                Item::Word(w) => w,
                Item::Jump(make, name) => {
                    let n = self.labels[name] as i32 - index as i32;
                    ok(match make {
                        Jump::B => e::b_rel(n),
                        Jump::BCond(cond) => e::b_cond(cond, n),
                        Jump::Tbnz(rt, bit) => e::tbz(rt, bit, n, true),
                        Jump::Cbnz(sf, rt) => e::cbz(sf, rt, n, true),
                    })
                }
            };
        }
        (out, self.len)
    }
}

/// Port of `rules._scratch`: the first `N` pool registers not in `used` (a bit set).
fn pick_scratch<const N: usize>(pool: &[u8; 4], used: u32) -> Result<[u8; N], RejectReason> {
    let mut out = [0u8; N];
    let mut got = 0usize;
    for &r in pool {
        if used & (1u32 << r) == 0 {
            out[got] = r;
            got += 1;
            if got == N {
                return Ok(out);
            }
        }
    }
    Err(RejectReason::NoScratchRegister)
}

/// Port of `rules._signed` for a `bits`-wide field.
fn signed(value: u32, bits: u32) -> i32 {
    if value >> (bits - 1) != 0 { value as i32 - (1i32 << bits) } else { value as i32 }
}

/// Port of `rules.lower(word, target)` for target `sm8250-kryo585`. That
/// target has none of the eight rule features, so every rule is tried in the
/// order of Python's `RULES`, and it has every feature a replacement needs
/// (FEAT_LRCPC, FEAT_FP, FEAT_AdvSIMD), so the needs check never rejects.
pub fn lower_sm8250(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if let Some(l) = lrcpc2(word)? {
        return Ok(Some(l));
    }
    if let Some(l) = jscvt(word)? {
        return Ok(Some(l));
    }
    if let Some(l) = flag_conversion(word) {
        return Ok(Some(l));
    }
    if let Some(l) = flag_manipulation(word)? {
        return Ok(Some(l));
    }
    if let Some(l) = sha3(word)? {
        return Ok(Some(l));
    }
    if let Some(l) = sb(word) {
        return Ok(Some(l));
    }
    if let Some(l) = ecv(word) {
        return Ok(Some(l));
    }
    Ok(cssc(word))
}

// Python builds the name as ("stlur", "ldapur", "ldapurs", "ldapurs")[opc] + "bhwx"[size].
const LRCPC2_RULES: [[&str; 4]; 4] = [
    ["stlurb", "stlurh", "stlurw", "stlurx"],
    ["ldapurb", "ldapurh", "ldapurw", "ldapurx"],
    ["ldapursb", "ldapursh", "ldapursw", "ldapursx"],
    ["ldapursb", "ldapursh", "ldapursw", "ldapursx"],
];

/// Port of `rules._lrcpc2` (FEAT_LRCPC2: LDAPUR* / STLUR*).
fn lrcpc2(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if word & 0x3F20_0C00 != 0x1900_0000 {
        return Ok(None);
    }
    let (size, opc) = ((word >> 30) as u8, (word >> 22 & 3) as u8);
    if (opc == 2 && size == 3) || (opc == 3 && size >= 2) {
        return Ok(None);
    }
    let offset = signed(word >> 12 & 0x1FF, 9);
    let (rn, rt) = ((word >> 5 & 31) as u8, (word & 31) as u8);
    let (store, is_signed) = (opc == 0, opc >= 2);
    let rule = LRCPC2_RULES[opc as usize][size as usize];
    let needs: &'static [&'static str] = if store { &[] } else { &["FEAT_LRCPC"] };
    let access: fn(u8, u8, u8) -> Result<u32, EncodeError> = if store { e::stlr } else { e::ldapr };
    let island = |words: &[u32], strategy, stack| {
        Lowering::new(rule, "FEAT_LRCPC2", LoweringKind::Island, words, strategy, stack, needs)
    };

    let extend = if is_signed && rt != 31 { Some(ok(e::sign_extend(rt, rt, 8 << size, opc == 2))) } else { None };
    if offset == 0 && extend.is_none() {
        let words = [ok(access(size, rt, rn))];
        return Ok(Some(Lowering::new(rule, "FEAT_LRCPC2", LoweringKind::Inline, &words, "same_address", 0, needs)));
    }
    if !store && rt != 31 {
        // The destination is dead before the load, so it can hold the address.
        let mut words = [0u32; 3];
        let mut n = 0;
        if offset != 0 {
            words[n] = ok(e::add_imm(rt, rn, offset, 1));
            n += 1;
        }
        words[n] = ok(e::ldapr(size, rt, if offset != 0 { rt } else { rn }));
        n += 1;
        if let Some(x) = extend {
            words[n] = x;
            n += 1;
        }
        return Ok(Some(island(&words[..n], "destination_as_address", 0)));
    }
    if rn != 31 && (rt != rn || rt == 31) {
        let words = [ok(e::add_imm(rn, rn, offset, 1)), ok(access(size, rt, rn)), ok(e::add_imm(rn, rn, -offset, 1))];
        return Ok(Some(island(&words, "base_adjust", 0)));
    }
    if rn == 31 && offset < -RED_ZONE {
        // The access would land in the frame this body is about to use.
        return Err(RejectReason::SpRelativeAccessBelowRedZone);
    }
    let [scratch] = pick_scratch::<1>(&GPR_SCRATCH, 1 << rt | 1 << rn)?;
    let (base, delta) = if rn == 31 { (31, FRAME as i32 + offset) } else { (rn, offset) };
    let words = [
        ok(e::add_imm(31, 31, -(FRAME as i32), 1)),
        ok(e::str_sp(scratch, PAIR_SLOT)),
        ok(e::add_imm(scratch, base, delta, 1)),
        ok(access(size, rt, scratch)),
        ok(e::ldr_sp(scratch, PAIR_SLOT)),
        ok(e::add_imm(31, 31, FRAME as i32, 1)),
    ];
    Ok(Some(island(&words, "stack_scratch", FRAME)))
}

/// Port of `rules._jscvt` (FEAT_JSCVT: FJCVTZS).
fn jscvt(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if word & 0xFFFF_FC00 != 0x1E7E_0000 {
        return Ok(None);
    }
    const MODULAR: usize = 0;
    const INEXACT: usize = 1;
    const EXACT: usize = 2;
    const DONE: usize = 3;
    const ZERO: usize = 4;
    const RIGHT: usize = 5;
    const SIGN: usize = 6;
    let (rn, rd) = ((word >> 5 & 31) as u8, (word & 31) as u8);
    let [a, b, spare] = pick_scratch::<3>(&GPR_SCRATCH, 1 << rd)?;
    let d = if rd == 31 { spare } else { rd };
    let mut body = Body::new();
    body.add(&[ok(e::add_imm(31, 31, -(FRAME as i32), 1)), ok(e::stp_sp(a, b, PAIR_SLOT))]);
    if rd == 31 {
        body.add(&[ok(e::str_sp(d, VECTOR_SLOT))]);
    }
    // Run the saturating conversion with a cleared FPSR: its new flags are
    // exactly FJCVTZS's (IOC for NaN or out of range, IXC for an inexact value
    // in range), and they also tell the cases apart. FPSR ends as old | new.
    body.add(&[
        ok(e::mrs(a, SysReg::Fpsr)),
        ok(e::msr(SysReg::Fpsr, 31)),
        ok(e::fcvtzs_w_d(d, rn)),
        ok(e::mrs(b, SysReg::Fpsr)),
        ok(e::orr_reg(a, a, b, 1)),
        ok(e::msr(SysReg::Fpsr, a)),
        ok(e::fmov_x_d(a, rn)),
    ]);
    body.jump(Jump::Tbnz(b, 0), MODULAR);
    body.jump(Jump::Tbnz(b, 4), INEXACT);
    body.jump(Jump::Cbnz(0, d), EXACT);
    // A zero result is exact only for +0.0; -0.0 and a flushed denormal clear Z.
    body.jump(Jump::Cbnz(1, a), INEXACT);
    body.label(EXACT).add(&[ok(e::adds_reg(31, 31, 31, 1))]).jump(Jump::B, DONE);
    // Out of int32 range: the low 32 bits of the truncated integer, taken from
    // the bit pattern. They are zero from 2^84 up, and for infinities and NaNs.
    body.label(MODULAR);
    body.add(&[ok(e::ubfx(b, a, 52, 11, 1)), ok(e::add_imm(b, b, -1075, 1)), ok(e::cmp_imm(b, 31, 1))]);
    body.jump(Jump::BCond(e::CC_GT), ZERO);
    body.add(&[ok(e::and_imm(d, a, (1 << 52) - 1, 1)), ok(e::orr_imm(d, d, 1 << 52, 1))]);
    body.jump(Jump::Tbnz(b, 63), RIGHT);
    body.add(&[ok(e::shift_variable(d, d, b, false, 1))]).jump(Jump::B, SIGN);
    body.label(RIGHT).add(&[ok(e::neg(b, b, 1)), ok(e::shift_variable(d, d, b, true, 1))]);
    body.label(SIGN).add(&[ok(e::cmp_imm(a, 0, 1)), ok(e::csneg(d, d, d, e::CC_GE, 1)), ok(e::mov_reg(d, d, 0))]);
    body.jump(Jump::B, INEXACT);
    body.label(ZERO).add(&[ok(e::mov_reg(d, 31, 0))]);
    body.label(INEXACT).add(&[ok(e::msr(SysReg::Nzcv, 31))]);
    body.label(DONE);
    if rd == 31 {
        body.add(&[ok(e::ldr_sp(d, VECTOR_SLOT))]);
    }
    body.add(&[ok(e::ldp_sp(a, b, PAIR_SLOT)), ok(e::add_imm(31, 31, FRAME as i32, 1))]);
    let (words, n) = body.words();
    Ok(Some(Lowering::new(
        "fjcvtzs", "FEAT_JSCVT", LoweringKind::Island, &words[..n], "stack_scratch", FRAME, &["FEAT_FP"],
    )))
}

/// Port of `rules._flag_conversion`: AXFLAG / XAFLAG as a branch tree; NZCV is
/// the only state involved. `ccmp xzr, xzr, #flags, cond` with a condition
/// known to be false on that path writes `flags`; `cmp xzr, xzr` writes 0110.
fn flag_conversion(word: u32) -> Option<Lowering> {
    const Z: usize = 0;
    const C: usize = 1;
    const ZC: usize = 2;
    const V: usize = 3;
    const DONE: usize = 4;
    let put = |flags: u8, false_condition: u8| ok(e::ccmp_reg(31, 31, flags, false_condition, 1));
    let mut body = Body::new();
    let rule = if word == 0xD500_403F {
        // XAFLAG: (Z,C) 00->1000 01->0010 10->0011 11->0110
        body.jump(Jump::BCond(e::CC_EQ), Z).jump(Jump::BCond(e::CC_CS), C);
        body.add(&[put(0b1000, e::CC_EQ)]).jump(Jump::B, DONE);
        body.label(C).add(&[put(0b0010, e::CC_EQ)]).jump(Jump::B, DONE);
        body.label(Z).jump(Jump::BCond(e::CC_CS), ZC);
        body.add(&[put(0b0011, e::CC_NE)]).jump(Jump::B, DONE);
        body.label(ZC).add(&[ok(e::subs_reg(31, 31, 31, 1))]);
        "xaflag"
    } else if word == 0xD500_405F {
        // AXFLAG: N=0, Z=Z|V, C=C&~V, V=0
        body.jump(Jump::BCond(e::CC_VS), V).jump(Jump::BCond(e::CC_EQ), Z);
        body.jump(Jump::BCond(e::CC_CS), C);
        body.add(&[put(0b0000, e::CC_EQ)]).jump(Jump::B, DONE);
        body.label(C).add(&[put(0b0010, e::CC_EQ)]).jump(Jump::B, DONE);
        body.label(Z).jump(Jump::BCond(e::CC_CS), ZC);
        body.add(&[put(0b0100, e::CC_NE)]).jump(Jump::B, DONE);
        body.label(ZC).add(&[ok(e::subs_reg(31, 31, 31, 1))]).jump(Jump::B, DONE);
        body.label(V).add(&[put(0b0100, e::CC_VC)]);
        "axflag"
    } else {
        return None;
    };
    body.label(DONE);
    let (words, n) = body.words();
    Some(Lowering::new(rule, "FEAT_FlagM2", LoweringKind::Island, &words[..n], "flag_branch_tree", 0, &[]))
}

/// Port of `rules._flag_manipulation` (FEAT_FlagM: CFINV, RMIF, SETF8, SETF16).
fn flag_manipulation(word: u32) -> Result<Option<Lowering>, RejectReason> {
    // Python's `framed`: spill the scratch registers below the moved SP.
    let framed = |rule: &'static str, scratch: &[u8], words: &[u32]| {
        let (save, restore) = if scratch.len() == 1 {
            (ok(e::str_sp(scratch[0], PAIR_SLOT)), ok(e::ldr_sp(scratch[0], PAIR_SLOT)))
        } else {
            (ok(e::stp_sp(scratch[0], scratch[1], PAIR_SLOT)), ok(e::ldp_sp(scratch[0], scratch[1], PAIR_SLOT)))
        };
        let mut out = [0u32; 16];
        out[0] = ok(e::add_imm(31, 31, -(FRAME as i32), 1));
        out[1] = save;
        out[2..2 + words.len()].copy_from_slice(words);
        out[2 + words.len()] = restore;
        out[3 + words.len()] = ok(e::add_imm(31, 31, FRAME as i32, 1));
        Lowering::new(rule, "FEAT_FlagM", LoweringKind::Island, &out[..4 + words.len()], "stack_scratch", FRAME, &[])
    };

    if word == 0xD500_401F {
        // CFINV
        let [a] = pick_scratch::<1>(&GPR_SCRATCH, 0)?;
        let words = [ok(e::mrs(a, SysReg::Nzcv)), ok(e::eor_imm(a, a, 1 << 29, 1)), ok(e::msr(SysReg::Nzcv, a))];
        return Ok(Some(framed("cfinv", &[a], &words)));
    }
    if word & 0xFFE0_7C10 == 0xBA00_0400 {
        // RMIF Xn, #shift, #mask
        let (shift, rn, mask) = ((word >> 15 & 63) as u8, (word >> 5 & 31) as u8, (word & 15) as u8);
        if mask == 0 {
            let nop = Lowering::new("rmif", "FEAT_FlagM", LoweringKind::Inline, &[e::NOP], "empty_mask", 0, &[]);
            return Ok(Some(nop));
        }
        let [a, b] = pick_scratch::<2>(&GPR_SCRATCH, 1 << rn)?;
        let mut words = [0u32; 6];
        words[0] = ok(e::mrs(a, SysReg::Nzcv));
        let (mut n, mut low) = (1usize, 0u8);
        while low < 4 {
            // one insertion per run of mask bits
            if mask >> low & 1 == 0 {
                low += 1;
                continue;
            }
            let mut width = 1;
            while low + width < 4 && mask >> (low + width) & 1 != 0 {
                width += 1;
            }
            words[n] = ok(e::extr(b, rn, rn, (shift + low) % 64, 1));
            words[n + 1] = ok(e::bfi(a, b, 28 + low, width, 1));
            n += 2;
            low += width;
        }
        words[n] = ok(e::msr(SysReg::Nzcv, a));
        return Ok(Some(framed("rmif", &[a, b], &words[..n + 1])));
    }
    if word & 0xFFFF_BC1F == 0x3A00_080D {
        // SETF8 / SETF16 Wn
        let (wide, rn) = (word >> 14 & 1 != 0, (word >> 5 & 31) as u8);
        let [a, b] = pick_scratch::<2>(&GPR_SCRATCH, 1 << rn)?;
        // x = Wn << (31 - msb - 1); x + x sets N, Z and V as specified. C is restored.
        let words = [
            ok(e::mrs(a, SysReg::Nzcv)),
            ok(e::lsl_imm(b, rn, if wide { 15 } else { 23 }, 0)),
            ok(e::adds_reg(b, b, b, 0)),
            ok(e::mrs(b, SysReg::Nzcv)),
            ok(e::ubfx(a, a, 29, 1, 1)),
            ok(e::bfi(b, a, 29, 1, 1)),
            ok(e::msr(SysReg::Nzcv, b)),
        ];
        return Ok(Some(framed(if wide { "setf16" } else { "setf8" }, &[a, b], &words)));
    }
    Ok(None)
}

/// Port of `rules._sha3` (FEAT_SHA3: EOR3 / BCAX / RAX1 / XAR).
fn sha3(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if word & 0xFF00_0000 != 0xCE00_0000 {
        return Ok(None);
    }
    let (rm, rn, rd) = ((word >> 16 & 31) as u8, (word >> 5 & 31) as u8, (word & 31) as u8);
    let result = |rule, kind, words: &[u32], strategy, stack| {
        Lowering::new(rule, "FEAT_SHA3", kind, words, strategy, stack, &["FEAT_AdvSIMD"])
    };
    // Python's `spilled`, after its `_scratch(VECTOR_SCRATCH, used)` picked `s`:
    // `s` is saved below the moved SP around `body`.
    let spilled = |rule, s: u8, body: &[u32]| {
        let mut words = [0u32; 7];
        words[0] = ok(e::add_imm(31, 31, -(FRAME as i32), 1));
        words[1] = ok(e::str_q_sp(s, VECTOR_SLOT));
        words[2..2 + body.len()].copy_from_slice(body);
        words[2 + body.len()] = ok(e::ldr_q_sp(s, VECTOR_SLOT));
        words[3 + body.len()] = ok(e::add_imm(31, 31, FRAME as i32, 1));
        result(rule, LoweringKind::Island, &words[..4 + body.len()], "stack_scratch", FRAME)
    };

    if word & 0xFFE0_8000 == 0xCE00_0000 {
        // EOR3 Vd = Vn ^ Vm ^ Va
        let ra = (word >> 10 & 31) as u8;
        for (last, first, second) in [(ra, rn, rm), (rm, rn, ra), (rn, rm, ra)] {
            if last != rd {
                let words = [ok(e::eor_v(rd, first, second)), ok(e::eor_v(rd, rd, last))];
                return Ok(Some(result("eor3", LoweringKind::Island, &words, "two_step", 0)));
            }
        }
        return Ok(Some(result("eor3", LoweringKind::Inline, &[e::NOP], "identity", 0)));
    }
    if word & 0xFFE0_8000 == 0xCE20_0000 {
        // BCAX Vd = Vn ^ (Vm & ~Va)
        let ra = (word >> 10 & 31) as u8;
        if rd != rn {
            let words = [ok(e::bic_v(rd, rm, ra)), ok(e::eor_v(rd, rd, rn))];
            return Ok(Some(result("bcax", LoweringKind::Island, &words, "two_step", 0)));
        }
        let [s] = pick_scratch::<1>(&VECTOR_SCRATCH, 1 << rd | 1 << rn | 1 << rm | 1 << ra)?;
        return Ok(Some(spilled("bcax", s, &[ok(e::bic_v(s, rm, ra)), ok(e::eor_v(rd, rn, s))])));
    }
    if word & 0xFFE0_FC00 == 0xCE60_8C00 {
        // RAX1 Vd = Vn ^ ROL64(Vm, 1)
        if rd != rn && rd != rm {
            let words = [ok(e::shl_2d(rd, rm, 1)), ok(e::sri_2d(rd, rm, 63)), ok(e::eor_v(rd, rd, rn))];
            return Ok(Some(result("rax1", LoweringKind::Island, &words, "destination_as_temporary", 0)));
        }
        let [s] = pick_scratch::<1>(&VECTOR_SCRATCH, 1 << rd | 1 << rn | 1 << rm)?;
        let body = [ok(e::shl_2d(s, rm, 1)), ok(e::sri_2d(s, rm, 63)), ok(e::eor_v(rd, rn, s))];
        return Ok(Some(spilled("rax1", s, &body)));
    }
    if word & 0xFFE0_0000 == 0xCE80_0000 {
        // XAR Vd = ROR64(Vn ^ Vm, #imm6)
        let rotate = (word >> 10 & 63) as u8;
        if rotate == 0 || rn == rm {
            return Ok(Some(result("xar", LoweringKind::Inline, &[ok(e::eor_v(rd, rn, rm))], "no_rotation", 0)));
        }
        if rd != rn && rd != rm {
            // Vn holds Vn ^ Vm for two instructions and is then restored exactly.
            let words = [
                ok(e::eor_v(rn, rn, rm)),
                ok(e::shl_2d(rd, rn, 64 - rotate)),
                ok(e::sri_2d(rd, rn, rotate)),
                ok(e::eor_v(rn, rn, rm)),
            ];
            return Ok(Some(result("xar", LoweringKind::Island, &words, "reversible_source", 0)));
        }
        let [s] = pick_scratch::<1>(&VECTOR_SCRATCH, 1 << rd | 1 << rn | 1 << rm)?;
        let body = [ok(e::eor_v(s, rn, rm)), ok(e::shl_2d(rd, s, 64 - rotate)), ok(e::sri_2d(rd, s, rotate))];
        return Ok(Some(spilled("xar", s, &body)));
    }
    Ok(None)
}

/// Port of `rules._sb` (FEAT_SB): the speculation-barrier fallback for pre-Armv8.5 cores.
fn sb(word: u32) -> Option<Lowering> {
    if word != 0xD503_30FF {
        return None;
    }
    Some(Lowering::new("sb", "FEAT_SB", LoweringKind::Island, &[e::DSB_SY, e::ISB], "barrier_pair", 0, &[]))
}

/// Port of `rules._ecv` (FEAT_ECV): MRS Xt, CNTVCTSS_EL0 only. Python has no
/// rule for CNTPCTSS_EL0, so it is not lowered here either.
fn ecv(word: u32) -> Option<Lowering> {
    if word & 0xFFFF_FFE0 != 0xD53B_E0C0 {
        return None;
    }
    let rt = (word & 31) as u8;
    // Self-synchronized view of CNTVCT_EL0 is ISB followed by MRS Xt, CNTVCT_EL0.
    let words = [e::ISB, ok(e::mrs(rt, SysReg::Cntvct))];
    Some(Lowering::new("cntvctss", "FEAT_ECV", LoweringKind::Island, &words, "isb_mrs_cntvct", 0, &[]))
}

/// Port of `rules._cssc` (FEAT_CSSC): CTZ Rd, Rn.
fn cssc(word: u32) -> Option<Lowering> {
    if word & 0x7FFF_FC00 != 0x5AC0_1800 {
        return None;
    }
    let (sf, rn, rd) = ((word >> 31) as u8, (word >> 5 & 31) as u8, (word & 31) as u8);
    if rd == 31 {
        return Some(Lowering::new("ctz", "FEAT_CSSC", LoweringKind::Inline, &[e::NOP], "zero_destination", 0, &[]));
    }
    let words = [ok(e::rbit(rd, rn, sf)), ok(e::clz(rd, rd, sf))];
    Some(Lowering::new("ctz", "FEAT_CSSC", LoweringKind::Island, &words, "rbit_clz", 0, &[]))
}

/// Port of `rules.shared_helper_body`: the callee body (without trailing RET)
/// for a shared X30-saving trampoline, or `None`. Only islands longer than 5
/// words that never touch X30 and never use stack slots below PAIR_SLOT are
/// eligible, so [SP, #0..#7] can hold the saved X30 above the red zone.
pub fn shared_helper_slice(word: u32, lowering: &Lowering) -> Option<&[u32]> {
    let words = lowering.words();
    if lowering.kind != LoweringKind::Island || words.len() <= 5 {
        return None;
    }
    let framed = || {
        let (first, last) = (words[0], words[words.len() - 1]);
        if first != ok(e::add_imm(31, 31, -(FRAME as i32), 1)) || last != ok(e::add_imm(31, 31, FRAME as i32, 1)) {
            return None;
        }
        Some(&words[1..words.len() - 1])
    };
    match lowering.rule {
        "fjcvtzs" => {
            let rd = word & 31;
            if rd == 30 || rd == 31 {
                return None;
            }
            framed()
        }
        "cfinv" | "rmif" | "setf8" | "setf16" => {
            let rn = word >> 5 & 31;
            if lowering.rule != "cfinv" && rn == 30 {
                return None;
            }
            framed()
        }
        "axflag" | "xaflag" => Some(words),
        _ => None,
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::sha256::{hex_encode_32, sha256, Sha256};
    use std::io::Write;

    // (name, mask, value) of every word family rules.py's rules accept, in `RULES` order.
    const FAMILIES: [(&str, u32, u32); 11] = [
        ("lrcpc2", 0x3F20_0C00, 0x1900_0000),
        ("jscvt", 0xFFFF_FC00, 0x1E7E_0000),
        ("xaflag", 0xFFFF_FFFF, 0xD500_403F),
        ("axflag", 0xFFFF_FFFF, 0xD500_405F),
        ("cfinv", 0xFFFF_FFFF, 0xD500_401F),
        ("rmif", 0xFFE0_7C10, 0xBA00_0400),
        ("setf", 0xFFFF_BC1F, 0x3A00_080D),
        ("sha3", 0xFF00_0000, 0xCE00_0000),
        ("sb", 0xFFFF_FFFF, 0xD503_30FF),
        ("ecv", 0xFFFF_FFE0, 0xD53B_E0C0),
        ("cssc", 0x7FFF_FC00, 0x5AC0_1800),
    ];

    fn hex_list(out: &mut Vec<u8>, words: &[u32]) {
        for (i, w) in words.iter().enumerate() {
            write!(out, "{}{w:08x}", if i == 0 { "" } else { "," }).unwrap();
        }
    }

    // One line per word, none when `lower` returns None (format in the digest test).
    fn render(word: u32, out: &mut Vec<u8>) -> bool {
        match lower_sm8250(word) {
            Ok(None) => return false,
            Err(reason) => write!(out, "{word:08x} reject {}", reason.as_str()).unwrap(),
            Ok(Some(l)) => {
                let needs = if l.needs.is_empty() { "-".into() } else { l.needs.join("+") };
                let (kind, stack) = (l.kind.as_str(), l.stack_bytes);
                write!(out, "{word:08x} {kind} {} {} {} {stack} {needs} ", l.rule, l.feature, l.strategy).unwrap();
                hex_list(out, l.words());
                out.push(b' ');
                match shared_helper_slice(word, &l) {
                    Some(body) => hex_list(out, body),
                    None => out.push(b'-'),
                }
            }
        }
        out.push(b'\n');
        true
    }

    // Every word of one family, in increasing order.
    fn family(mask: u32, value: u32) -> impl Iterator<Item = u32> {
        let free = !mask;
        let mut next = Some(0u32);
        core::iter::from_fn(move || {
            let sub = next?;
            next = if sub == free { None } else { Some(sub.wrapping_sub(free) & free) };
            Some(value | sub)
        })
    }

    /// All 25,201,764 words of the 11 families (11,078,756 with a result), every field.
    /// Each word with a result renders as one line (words and helper words as %08x):
    ///   "{word} reject {reason}" or
    ///   "{word} {kind} {rule} {feature} {strategy} {stack_bytes} {needs joined by '+', or -}
    ///    {words joined by ','} {shared_helper_body joined by ',', or -}"
    /// Each family then gives "{name} {mask:08x} {value:08x} {words} {None count} {SHA-256
    /// of its lines}", and the pinned digest is SHA-256 of those 11 lines. Python gave the
    /// same 11 lines: `rules.lower(word, target.load('sm8250-kryo585'))`, catching
    /// `rules.Reject`, and `rules.shared_helper_body(word, lowering)`, rendered in this
    /// format over this enumeration (scripts/sosetta at d707251).
    #[test]
    fn lowering_matches_python_rules_exhaustively() {
        let mut summary = Vec::new();
        let mut buf = Vec::with_capacity(1 << 21);
        for (name, mask, value) in FAMILIES {
            let (mut hash, mut total, mut none) = (Sha256::new(), 0u64, 0u64);
            for word in family(mask, value) {
                total += 1;
                if !render(word, &mut buf) {
                    none += 1;
                }
                if buf.len() > 1 << 20 {
                    hash.update(&buf);
                    buf.clear();
                }
            }
            hash.update(&buf);
            buf.clear();
            let digest = hex_encode_32(&hash.finalize());
            let digest = core::str::from_utf8(&digest).unwrap();
            writeln!(summary, "{name} {mask:08x} {value:08x} {total} {none} {digest}").unwrap();
        }
        let digest = hex_encode_32(&sha256(&summary));
        assert_eq!(
            core::str::from_utf8(&digest).unwrap(),
            "57de30666306ea6c5a3668e317c391a0957d8762a11a8ada53171c6060531739",
            "{}",
            String::from_utf8_lossy(&summary)
        );
    }

    /// Outside the families Python returns None. All 2^32 words were checked once; this
    /// keeps a stride sample and CNTPCTSS_EL0, which Python has no rule for.
    #[test]
    fn words_outside_the_families_are_not_lowered() {
        let outside = |w: u32| FAMILIES.iter().all(|&(_, m, v)| w & m != v);
        let mut word = 0u32;
        while let Some(next) = word.checked_add(7919) {
            if outside(word) {
                assert!(matches!(lower_sm8250(word), Ok(None)), "{word:#010x}");
            }
            word = next;
        }
        for rt in 0..32 {
            assert!(matches!(lower_sm8250(0xD53B_E0A0 | rt), Ok(None)));
        }
    }

    /// encode.py rejects these; the Rust encoder used to return a word for them.
    #[test]
    fn encoder_rejects_what_python_rejects() {
        assert_eq!(e::rbit(1, 2, 2), Err(EncodeError::FieldOutOfRange));
        assert_eq!(e::clz(1, 2, 2), Err(EncodeError::FieldOutOfRange));
        assert_eq!(e::bfi(0, 1, 250, 10, 1), Err(EncodeError::FieldOutOfRange));
        assert_eq!(e::bfi(0, 1, 0, 64, 1), Ok(0xB340_FC20));
        assert_eq!(e::branch(0, u64::MAX - 3), Err(EncodeError::BranchOutOfRange));
    }
}
