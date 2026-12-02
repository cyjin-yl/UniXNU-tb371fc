// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Pure-Rust, `#![no_std]` Sosetta lowering rules shared identically by static
//! translation (`sosetta-cli`) and Tier 2 real-time lazy JIT (`sosetta-rt`).

use crate::encode::{self as e, SysReg};

pub const FRAME: u32 = 0xA0; // 128-byte XNU signal red zone + 32-byte scratch spill
pub const RED_ZONE: i32 = 128;
pub const VECTOR_SLOT: u32 = 0;
pub const PAIR_SLOT: u32 = 16;
pub const MAX_BODY_WORDS: usize = 48;

const GPR_SCRATCH: [u8; 4] = [16, 17, 15, 14];
const VEC_SCRATCH: [u8; 4] = [31, 30, 29, 28];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoweringKind {
    Inline,
    Island,
}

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

#[derive(Debug, Clone, Copy)]
pub struct Lowering {
    pub rule: &'static str,
    pub feature: &'static str,
    pub kind: LoweringKind,
    pub strategy: &'static str,
    pub stack_bytes: u32,
    pub len: u8,
    pub words: [u32; MAX_BODY_WORDS],
}

#[inline(always)]
fn enc(r: Result<u32, e::EncodeError>) -> u32 {
    match r {
        Ok(w) => w,
        Err(_) => e::NOP,
    }
}

#[inline(always)]
fn set_at(buf: &mut [u32], idx: usize, val: u32) {
    if let Some(slot) = buf.get_mut(idx) {
        *slot = val;
    }
}

impl Lowering {
    pub fn words(&self) -> &[u32] {
        let n = (self.len as usize).min(MAX_BODY_WORDS);
        &self.words[..n]
    }

    fn from_slice(
        rule: &'static str,
        feature: &'static str,
        kind: LoweringKind,
        strategy: &'static str,
        stack_bytes: u32,
        src: &[u32],
    ) -> Self {
        let mut words = [0u32; MAX_BODY_WORDS];
        let n = src.len().min(MAX_BODY_WORDS);
        let mut i = 0;
        while i < n {
            words[i] = src[i];
            i += 1;
        }
        Self { rule, feature, kind, strategy, stack_bytes, len: n as u8, words }
    }
}

#[inline]
fn pick_scratch<const N: usize>(pool: &[u8; 4], used_mask: u32) -> Result<[u8; N], RejectReason> {
    let mut out = [0u8; N];
    let mut got = 0usize;
    for &r in pool {
        if (used_mask & (1u32 << r)) == 0 {
            out[got] = r;
            got += 1;
            if got == N {
                return Ok(out);
            }
        }
    }
    Err(RejectReason::NoScratchRegister)
}

#[inline]
fn signed(val: u32, bits: u32) -> i32 {
    let sign = 1u32 << (bits - 1);
    let mask = (1u32 << bits) - 1;
    ((val & mask) ^ sign).wrapping_sub(sign) as i32
}

/// Lower one foreign A64 word for Snapdragon 870 (`sm8250-kryo585`).
/// Returns `Ok(Some(Lowering))`, `Ok(None)` if no static rule applies, or `Err(RejectReason)`.
pub fn lower_sm8250(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if let Some(l) = lower_lrcpc2(word)? { return Ok(Some(l)); }
    if let Some(l) = lower_jscvt(word)? { return Ok(Some(l)); }
    if let Some(l) = lower_flagm2(word) { return Ok(Some(l)); }
    if let Some(l) = lower_flagm(word)? { return Ok(Some(l)); }
    if let Some(l) = lower_sha3(word)? { return Ok(Some(l)); }
    if let Some(l) = lower_sb(word) { return Ok(Some(l)); }
    if let Some(l) = lower_ecv(word) { return Ok(Some(l)); }
    if let Some(l) = lower_cssc(word) { return Ok(Some(l)); }
    Ok(None)
}

fn lower_lrcpc2(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if (word & 0x3F20_0C00) != 0x1900_0000 {
        return Ok(None);
    }
    let size = (word >> 30) as u8;
    let opc = ((word >> 22) & 3) as u8;
    if (opc == 2 && size == 3) || (opc == 3 && size >= 2) {
        return Ok(None);
    }
    let offset = signed((word >> 12) & 0x1FF, 9);
    let rn = ((word >> 5) & 31) as u8;
    let rt = (word & 31) as u8;
    let store = opc == 0;
    let is_signed = opc >= 2;
    let rule = match (opc, size) {
        (0, 0) => "stlurb", (0, 1) => "stlurh", (0, 2) => "stlurw", (0, 3) => "stlurx",
        (1, 0) => "ldapurb", (1, 1) => "ldapurh", (1, 2) => "ldapurw", (1, 3) => "ldapurx",
        (2, 0) => "ldapursb", (2, 1) => "ldapursh", (2, 2) => "ldapursw",
        (3, 0) => "ldapursb", (3, 1) => "ldapursh",
        _ => "ldapur",
    };
    let access = |rt_r: u8, rn_r: u8| {
        if store { enc(e::stlr(size, rt_r, rn_r)) } else { enc(e::ldapr(size, rt_r, rn_r)) }
    };

    if offset == 0 && !(is_signed && rt != 31) {
        return Ok(Some(Lowering::from_slice(
            rule, "FEAT_LRCPC2", LoweringKind::Inline, "same_address", 0, &[access(rt, rn)],
        )));
    }
    let mut buf = [0u32; 8];
    let mut n = 0usize;
    if !store && rt != 31 {
        if offset != 0 {
            set_at(&mut buf, n, enc(e::add_imm(rt, rn, offset, 1)));
            n += 1;
        }
        set_at(&mut buf, n, enc(e::ldapr(size, rt, if offset != 0 { rt } else { rn })));
        n += 1;
        if is_signed {
            set_at(&mut buf, n, enc(e::sign_extend(rt, rt, 8 << size, opc == 2)));
            n += 1;
        }
        return Ok(Some(Lowering::from_slice(
            rule, "FEAT_LRCPC2", LoweringKind::Island, "destination_as_address", 0, buf.get(..n).unwrap_or(&[]),
        )));
    }
    if rn != 31 && (rt != rn || rt == 31) {
        buf[0] = enc(e::add_imm(rn, rn, offset, 1));
        buf[1] = access(rt, rn);
        buf[2] = enc(e::add_imm(rn, rn, -offset, 1));
        return Ok(Some(Lowering::from_slice(
            rule, "FEAT_LRCPC2", LoweringKind::Island, "base_adjust", 0, &buf[..3],
        )));
    }
    if rn == 31 && offset < -RED_ZONE {
        return Err(RejectReason::SpRelativeAccessBelowRedZone);
    }
    let [sc] = pick_scratch::<1>(&GPR_SCRATCH, (1u32 << rt) | (1u32 << rn))?;
    let (base, delta) = if rn == 31 { (31u8, FRAME as i32 + offset) } else { (rn, offset) };
    buf[0] = enc(e::add_imm(31, 31, -(FRAME as i32), 1));
    buf[1] = enc(e::str_sp(sc, PAIR_SLOT));
    buf[2] = enc(e::add_imm(sc, base, delta, 1));
    buf[3] = access(rt, sc);
    buf[4] = enc(e::ldr_sp(sc, PAIR_SLOT));
    buf[5] = enc(e::add_imm(31, 31, FRAME as i32, 1));
    Ok(Some(Lowering::from_slice(
        rule, "FEAT_LRCPC2", LoweringKind::Island, "stack_scratch", FRAME, &buf[..6],
    )))
}

fn lower_jscvt(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if (word & 0xFFFF_FC00) != 0x1E7E_0000 {
        return Ok(None);
    }
    let rn = ((word >> 5) & 31) as u8;
    let rd = (word & 31) as u8;
    let used = if rd < 31 { 1u32 << rd } else { 0 };
    let [a, b, spare] = pick_scratch::<3>(&GPR_SCRATCH, used)?;
    let d = if rd == 31 { spare } else { rd };

    let mut w = [0u32; MAX_BODY_WORDS];
    let mut n = 0usize;
    let push = |w: &mut [u32; MAX_BODY_WORDS], n: &mut usize, insn: u32| {
        set_at(w, *n, insn);
        *n += 1;
    };

    push(&mut w, &mut n, enc(e::add_imm(31, 31, -(FRAME as i32), 1)));
    push(&mut w, &mut n, enc(e::stp_sp(a, b, PAIR_SLOT)));
    if rd == 31 {
        push(&mut w, &mut n, enc(e::str_sp(d, VECTOR_SLOT)));
    }
    push(&mut w, &mut n, enc(e::mrs(a, SysReg::Fpsr)));
    push(&mut w, &mut n, enc(e::msr(SysReg::Fpsr, 31)));
    push(&mut w, &mut n, enc(e::fcvtzs_w_d(d, rn)));
    push(&mut w, &mut n, enc(e::mrs(b, SysReg::Fpsr)));
    push(&mut w, &mut n, enc(e::orr_reg(a, a, b, 1)));
    push(&mut w, &mut n, enc(e::msr(SysReg::Fpsr, a)));
    push(&mut w, &mut n, enc(e::fmov_x_d(a, rn)));

    let idx_mod = n; n += 1;
    let idx_inx1 = n; n += 1;
    let idx_ex1 = n; n += 1;
    let idx_inx2 = n; n += 1;

    let lbl_exact = n;
    push(&mut w, &mut n, enc(e::adds_reg(31, 31, 31, 1)));
    let idx_done1 = n; n += 1;

    let lbl_mod = n;
    push(&mut w, &mut n, enc(e::ubfx(b, a, 52, 11, 1)));
    push(&mut w, &mut n, enc(e::add_imm(b, b, -1075, 1)));
    push(&mut w, &mut n, enc(e::cmp_imm(b, 31, 1)));
    let idx_zero = n; n += 1;
    push(&mut w, &mut n, enc(e::and_imm(d, a, (1u64 << 52) - 1, 1)));
    push(&mut w, &mut n, enc(e::orr_imm(d, d, 1u64 << 52, 1)));
    let idx_right = n; n += 1;
    push(&mut w, &mut n, enc(e::shift_variable(d, d, b, false, 1)));
    let idx_sign1 = n; n += 1;

    let lbl_right = n;
    push(&mut w, &mut n, enc(e::neg(b, b, 1)));
    push(&mut w, &mut n, enc(e::shift_variable(d, d, b, true, 1)));

    let lbl_sign = n;
    push(&mut w, &mut n, enc(e::cmp_imm(a, 0, 1)));
    push(&mut w, &mut n, enc(e::csneg(d, d, d, e::CC_GE, 1)));
    push(&mut w, &mut n, enc(e::mov_reg(d, d, 0)));
    let idx_inx3 = n; n += 1;

    let lbl_zero = n;
    push(&mut w, &mut n, enc(e::mov_reg(d, 31, 0)));

    let lbl_inx = n;
    push(&mut w, &mut n, enc(e::msr(SysReg::Nzcv, 31)));

    let lbl_done = n;
    if rd == 31 {
        push(&mut w, &mut n, enc(e::ldr_sp(d, VECTOR_SLOT)));
    }
    push(&mut w, &mut n, enc(e::ldp_sp(a, b, PAIR_SLOT)));
    push(&mut w, &mut n, enc(e::add_imm(31, 31, FRAME as i32, 1)));

    set_at(&mut w, idx_mod, enc(e::tbz(b, 0, (lbl_mod - idx_mod) as i32, true)));
    set_at(&mut w, idx_inx1, enc(e::tbz(b, 4, (lbl_inx - idx_inx1) as i32, true)));
    set_at(&mut w, idx_ex1, enc(e::cbz(0, d, (lbl_exact - idx_ex1) as i32, true)));
    set_at(&mut w, idx_inx2, enc(e::cbz(1, a, (lbl_inx - idx_inx2) as i32, true)));
    set_at(&mut w, idx_done1, enc(e::b_rel((lbl_done - idx_done1) as i32)));
    set_at(&mut w, idx_zero, enc(e::b_cond(e::CC_GT, (lbl_zero - idx_zero) as i32)));
    set_at(&mut w, idx_right, enc(e::tbz(b, 63, (lbl_right - idx_right) as i32, true)));
    set_at(&mut w, idx_sign1, enc(e::b_rel((lbl_sign - idx_sign1) as i32)));
    set_at(&mut w, idx_inx3, enc(e::b_rel((lbl_inx - idx_inx3) as i32)));

    Ok(Some(Lowering::from_slice(
        "fjcvtzs", "FEAT_JSCVT", LoweringKind::Island, "stack_scratch", FRAME, w.get(..n).unwrap_or(&[]),
    )))
}

fn lower_flagm2(word: u32) -> Option<Lowering> {
    if word == 0xD500_403F {
        let w = [
            enc(e::b_cond(e::CC_EQ, 6)),
            enc(e::b_cond(e::CC_CS, 3)),
            enc(e::ccmp_reg(31, 31, 8, e::CC_EQ, 1)),
            enc(e::b_rel(7)),
            enc(e::ccmp_reg(31, 31, 2, e::CC_EQ, 1)),
            enc(e::b_rel(5)),
            enc(e::b_cond(e::CC_CS, 3)),
            enc(e::ccmp_reg(31, 31, 3, e::CC_NE, 1)),
            enc(e::b_rel(2)),
            enc(e::subs_reg(31, 31, 31, 1)),
        ];
        return Some(Lowering::from_slice(
            "xaflag", "FEAT_FlagM2", LoweringKind::Island, "flag_branch_tree", 0, &w,
        ));
    }
    if word == 0xD500_405F {
        let w = [
            enc(e::b_cond(e::CC_VS, 12)),
            enc(e::b_cond(e::CC_EQ, 6)),
            enc(e::b_cond(e::CC_CS, 3)),
            enc(e::ccmp_reg(31, 31, 0, e::CC_EQ, 1)),
            enc(e::b_rel(9)),
            enc(e::ccmp_reg(31, 31, 2, e::CC_EQ, 1)),
            enc(e::b_rel(7)),
            enc(e::b_cond(e::CC_CS, 3)),
            enc(e::ccmp_reg(31, 31, 4, e::CC_NE, 1)),
            enc(e::b_rel(4)),
            enc(e::subs_reg(31, 31, 31, 1)),
            enc(e::b_rel(2)),
            enc(e::ccmp_reg(31, 31, 4, e::CC_VC, 1)),
        ];
        return Some(Lowering::from_slice(
            "axflag", "FEAT_FlagM2", LoweringKind::Island, "flag_branch_tree", 0, &w,
        ));
    }
    None
}

fn lower_flagm(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if word == 0xD500_401F {
        let a = GPR_SCRATCH[0];
        let w = [
            enc(e::add_imm(31, 31, -(FRAME as i32), 1)),
            enc(e::str_sp(a, PAIR_SLOT)),
            enc(e::mrs(a, SysReg::Nzcv)),
            enc(e::eor_imm(a, a, 1u64 << 29, 1)),
            enc(e::msr(SysReg::Nzcv, a)),
            enc(e::ldr_sp(a, PAIR_SLOT)),
            enc(e::add_imm(31, 31, FRAME as i32, 1)),
        ];
        return Ok(Some(Lowering::from_slice(
            "cfinv", "FEAT_FlagM", LoweringKind::Island, "stack_scratch", FRAME, &w,
        )));
    }
    if (word & 0xFFE0_7C10) == 0xBA00_0400 {
        let shift = ((word >> 15) & 63) as u8;
        let rn = ((word >> 5) & 31) as u8;
        let mask = (word & 15) as u8;
        if mask == 0 {
            return Ok(Some(Lowering::from_slice(
                "rmif", "FEAT_FlagM", LoweringKind::Inline, "empty_mask", 0, &[e::NOP],
            )));
        }
        let used = if rn < 31 { 1u32 << rn } else { 0 };
        let [a, b] = pick_scratch::<2>(&GPR_SCRATCH, used)?;
        let mut w = [0u32; 16];
        let mut n = 0usize;
        set_at(&mut w, n, enc(e::add_imm(31, 31, -(FRAME as i32), 1))); n += 1;
        set_at(&mut w, n, enc(e::stp_sp(a, b, PAIR_SLOT))); n += 1;
        set_at(&mut w, n, enc(e::mrs(a, SysReg::Nzcv))); n += 1;
        let mut low = 0u8;
        while low < 4 {
            if ((mask >> low) & 1) == 0 {
                low += 1;
                continue;
            }
            let mut width = 1u8;
            while low + width < 4 && ((mask >> (low + width)) & 1) != 0 {
                width += 1;
            }
            set_at(&mut w, n, enc(e::extr(b, rn, rn, (shift + low) % 64, 1))); n += 1;
            set_at(&mut w, n, enc(e::bfi(a, b, 28 + low, width, 1))); n += 1;
            low += width;
        }
        set_at(&mut w, n, enc(e::msr(SysReg::Nzcv, a))); n += 1;
        set_at(&mut w, n, enc(e::ldp_sp(a, b, PAIR_SLOT))); n += 1;
        set_at(&mut w, n, enc(e::add_imm(31, 31, FRAME as i32, 1))); n += 1;
        return Ok(Some(Lowering::from_slice(
            "rmif", "FEAT_FlagM", LoweringKind::Island, "stack_scratch", FRAME, w.get(..n).unwrap_or(&[]),
        )));
    }
    if (word & 0xFFFF_BC1F) == 0x3A00_080D {
        let wide = ((word >> 14) & 1) != 0;
        let rn = ((word >> 5) & 31) as u8;
        let used = if rn < 31 { 1u32 << rn } else { 0 };
        let [a, b] = pick_scratch::<2>(&GPR_SCRATCH, used)?;
        let w = [
            enc(e::add_imm(31, 31, -(FRAME as i32), 1)),
            enc(e::stp_sp(a, b, PAIR_SLOT)),
            enc(e::mrs(a, SysReg::Nzcv)),
            enc(e::lsl_imm(b, rn, if wide { 15 } else { 23 }, 0)),
            enc(e::adds_reg(b, b, b, 0)),
            enc(e::mrs(b, SysReg::Nzcv)),
            enc(e::ubfx(a, a, 29, 1, 1)),
            enc(e::bfi(b, a, 29, 1, 1)),
            enc(e::msr(SysReg::Nzcv, b)),
            enc(e::ldp_sp(a, b, PAIR_SLOT)),
            enc(e::add_imm(31, 31, FRAME as i32, 1)),
        ];
        return Ok(Some(Lowering::from_slice(
            if wide { "setf16" } else { "setf8" }, "FEAT_FlagM", LoweringKind::Island, "stack_scratch", FRAME, &w,
        )));
    }
    Ok(None)
}

fn lower_sha3(word: u32) -> Result<Option<Lowering>, RejectReason> {
    if (word & 0xFF00_0000) != 0xCE00_0000 {
        return Ok(None);
    }
    let rm = ((word >> 16) & 31) as u8;
    let rn = ((word >> 5) & 31) as u8;
    let rd = (word & 31) as u8;

    if (word & 0xFFE0_8000) == 0xCE00_0000 {
        let ra = ((word >> 10) & 31) as u8;
        for (last, first, second) in [(ra, rn, rm), (rm, rn, ra), (rn, rm, ra)] {
            if last != rd {
                return Ok(Some(Lowering::from_slice(
                    "eor3", "FEAT_SHA3", LoweringKind::Island, "two_step", 0,
                    &[enc(e::eor_v(rd, first, second)), enc(e::eor_v(rd, rd, last))],
                )));
            }
        }
        return Ok(Some(Lowering::from_slice(
            "eor3", "FEAT_SHA3", LoweringKind::Inline, "identity", 0, &[e::NOP],
        )));
    }
    if (word & 0xFFE0_8000) == 0xCE20_0000 {
        let ra = ((word >> 10) & 31) as u8;
        if rd != rn {
            return Ok(Some(Lowering::from_slice(
                "bcax", "FEAT_SHA3", LoweringKind::Island, "two_step", 0,
                &[enc(e::bic_v(rd, rm, ra)), enc(e::eor_v(rd, rd, rn))],
            )));
        }
        let [s] = pick_scratch::<1>(&VEC_SCRATCH, (1u32 << rd) | (1u32 << rn) | (1u32 << rm) | (1u32 << ra))?;
        let w = [
            enc(e::add_imm(31, 31, -(FRAME as i32), 1)),
            enc(e::str_q_sp(s, VECTOR_SLOT)),
            enc(e::bic_v(s, rm, ra)),
            enc(e::eor_v(rd, rn, s)),
            enc(e::ldr_q_sp(s, VECTOR_SLOT)),
            enc(e::add_imm(31, 31, FRAME as i32, 1)),
        ];
        return Ok(Some(Lowering::from_slice(
            "bcax", "FEAT_SHA3", LoweringKind::Island, "stack_scratch", FRAME, &w,
        )));
    }
    if (word & 0xFFE0_FC00) == 0xCE60_8C00 {
        if rd != rn && rd != rm {
            let w = [
                enc(e::shl_2d(rd, rm, 1)),
                enc(e::sri_2d(rd, rm, 63)),
                enc(e::eor_v(rd, rd, rn)),
            ];
            return Ok(Some(Lowering::from_slice(
                "rax1", "FEAT_SHA3", LoweringKind::Island, "destination_as_temporary", 0, &w,
            )));
        }
        let [s] = pick_scratch::<1>(&VEC_SCRATCH, (1u32 << rd) | (1u32 << rn) | (1u32 << rm))?;
        let w = [
            enc(e::add_imm(31, 31, -(FRAME as i32), 1)),
            enc(e::str_q_sp(s, VECTOR_SLOT)),
            enc(e::shl_2d(s, rm, 1)),
            enc(e::sri_2d(s, rm, 63)),
            enc(e::eor_v(rd, rn, s)),
            enc(e::ldr_q_sp(s, VECTOR_SLOT)),
            enc(e::add_imm(31, 31, FRAME as i32, 1)),
        ];
        return Ok(Some(Lowering::from_slice(
            "rax1", "FEAT_SHA3", LoweringKind::Island, "stack_scratch", FRAME, &w,
        )));
    }
    if (word & 0xFFE0_0000) == 0xCE80_0000 {
        let rot = ((word >> 10) & 63) as u8;
        if rot == 0 || rn == rm {
            return Ok(Some(Lowering::from_slice(
                "xar", "FEAT_SHA3", LoweringKind::Inline, "no_rotation", 0,
                &[enc(e::eor_v(rd, rn, rm))],
            )));
        }
        if rd != rn && rd != rm {
            let w = [
                enc(e::eor_v(rn, rn, rm)),
                enc(e::shl_2d(rd, rn, 64 - rot)),
                enc(e::sri_2d(rd, rn, rot)),
                enc(e::eor_v(rn, rn, rm)),
            ];
            return Ok(Some(Lowering::from_slice(
                "xar", "FEAT_SHA3", LoweringKind::Island, "reversible_source", 0, &w,
            )));
        }
        let [s] = pick_scratch::<1>(&VEC_SCRATCH, (1u32 << rd) | (1u32 << rn) | (1u32 << rm))?;
        let w = [
            enc(e::add_imm(31, 31, -(FRAME as i32), 1)),
            enc(e::str_q_sp(s, VECTOR_SLOT)),
            enc(e::eor_v(s, rn, rm)),
            enc(e::shl_2d(rd, s, 64 - rot)),
            enc(e::sri_2d(rd, s, rot)),
            enc(e::ldr_q_sp(s, VECTOR_SLOT)),
            enc(e::add_imm(31, 31, FRAME as i32, 1)),
        ];
        return Ok(Some(Lowering::from_slice(
            "xar", "FEAT_SHA3", LoweringKind::Island, "stack_scratch", FRAME, &w,
        )));
    }
    Ok(None)
}

fn lower_sb(word: u32) -> Option<Lowering> {
    if word != 0xD503_30FF {
        return None;
    }
    Some(Lowering::from_slice(
        "sb", "FEAT_SB", LoweringKind::Island, "barrier_pair", 0, &[e::DSB_SY, e::ISB],
    ))
}

fn lower_ecv(word: u32) -> Option<Lowering> {
    if (word & 0xFFFF_FFE0) == 0xD53B_E0C0 {
        let rt = (word & 31) as u8;
        return Some(Lowering::from_slice(
            "cntvctss", "FEAT_ECV", LoweringKind::Island, "isb_mrs_cntvct", 0,
            &[e::ISB, enc(e::mrs(rt, SysReg::Cntvct))],
        ));
    }
    if (word & 0xFFFF_FFE0) == 0xD53B_E0A0 {
        let rt = (word & 31) as u8;
        return Some(Lowering::from_slice(
            "cntpctss", "FEAT_ECV", LoweringKind::Island, "isb_mrs_cntpct", 0,
            &[e::ISB, enc(e::mrs(rt, SysReg::Cntpct))],
        ));
    }
    None
}

fn lower_cssc(word: u32) -> Option<Lowering> {
    if (word & 0x7FFF_FC00) != 0x5AC0_1800 {
        return None;
    }
    let sf = (word >> 31) as u8;
    let rn = ((word >> 5) & 31) as u8;
    let rd = (word & 31) as u8;
    if rd == 31 {
        return Some(Lowering::from_slice(
            "ctz", "FEAT_CSSC", LoweringKind::Inline, "zero_destination", 0, &[e::NOP],
        ));
    }
    Some(Lowering::from_slice(
        "ctz", "FEAT_CSSC", LoweringKind::Island, "rbit_clz", 0,
        &[enc(e::rbit(rd, rn, sf)), enc(e::clz(rd, rd, sf))],
    ))
}

/// Slice of `lowering.words()` eligible for a 4-word X30-saving shared helper
/// (callee body without trailing RET), or `None`.
pub fn shared_helper_slice(word: u32, lowering: &Lowering) -> Option<&[u32]> {
    let words = lowering.words();
    if lowering.kind != LoweringKind::Island || words.len() <= 5 {
        return None;
    }
    let sub_sp = enc(e::add_imm(31, 31, -(FRAME as i32), 1));
    let add_sp = enc(e::add_imm(31, 31, FRAME as i32, 1));
    match lowering.rule {
        "fjcvtzs" => {
            let rd = (word & 31) as u8;
            if rd == 30 || rd == 31 { return None; }
            if words[0] == sub_sp && words.last() == Some(&add_sp) {
                words.get(1..words.len().saturating_sub(1))
            } else {
                None
            }
        }
        "cfinv" | "rmif" | "setf8" | "setf16" => {
            let rn = ((word >> 5) & 31) as u8;
            if lowering.rule != "cfinv" && rn == 30 { return None; }
            if words[0] == sub_sp && words.last() == Some(&add_sp) {
                words.get(1..words.len().saturating_sub(1))
            } else {
                None
            }
        }
        "axflag" | "xaflag" => Some(words),
        _ => None,
    }
}
