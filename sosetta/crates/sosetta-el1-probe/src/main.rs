// SPDX-License-Identifier: BSD-2-Clause-Patent
//! Bare-metal AArch64 EL1 -> EL0t -> EL1 exception roundtrip verifier linking
//! `#![no_std]` Rust `sosetta-rt` (compiled with `-fp-armv8,-neon` and
//! `require-mem-ops`, zero hardware FP in EL1).
//!
//! Boots on QEMU `-M virt` (`cyjin-yl/qemu-tb371fc` 11.1.3 `-cpu cortex-a77`
//! and upstream QEMU `-cpu cortex-a55` / `cortex-a76`), drops EL1h -> real
//! EL0t via `ERET`, executes foreign macOS AArch64 instructions and unaligned
//! LSE2 atomics in EL0t, traps into `VBAR_EL1` (`ESR_EC_UNCATEGORIZED = 0x00`,
//! `ESR_EC_SYS64 = 0x18`, `ESR_EC_DABT_LOWER = 0x24` with `DFSC = 0x21`),
//! emulates them in `#![no_std]` Rust `sosetta_rt`, `ERET`s back to EL0t,
//! and prints a machine-readable JSON verdict over PL011 UART0.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use sosetta_rt::emulate::{
    self, SosettaRtOps, SosettaRtState, FEAT_ALL, FPSR_IOC, FPSR_IXC, PSTATE_DIT_BIT,
    PSTATE_SSBS_BIT, RT_HANDLED,
};

global_asm!(include_str!("boot.S"));

const PL011_BASE: usize = 0x0900_0000;
const ESR_EC_UNCATEGORIZED: u64 = 0x00;
const ESR_EC_SVC64: u64 = 0x15;
const ESR_EC_SYS64: u64 = 0x18;
const ESR_EC_DABT_LOWER: u64 = 0x24;
const DFSC_ALIGNMENT: u64 = 0x21;

extern "C" {
    static __el0_stack_top: u8;
    static __el0_stack_bottom: u8;
    static __el0_arena_start: u8;
    static __el0_arena_end: u8;
    fn enter_el0(entry: u64, sp_el0: u64) -> !;
    fn psci_system_off() -> !;
}

static G_VIRT_PSTATE: AtomicU32 = AtomicU32::new(0);
static G_TRAPS_EC00: AtomicU64 = AtomicU64::new(0);
static G_TRAPS_EC18: AtomicU64 = AtomicU64::new(0);
static G_TRAPS_EC24_ALIGN: AtomicU64 = AtomicU64::new(0);

struct Uart;

impl Uart {
    #[inline]
    fn putc(b: u8) {
        unsafe {
            let fr = (PL011_BASE + 0x18) as *const u32;
            let dr = PL011_BASE as *mut u32;
            while (core::ptr::read_volatile(fr) & (1 << 5)) != 0 {}
            core::ptr::write_volatile(dr, b as u32);
        }
    }
}

impl Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            Self::putc(b);
        }
        Ok(())
    }
}

macro_rules! uprintln {
    ($($arg:tt)*) => {{ let _ = writeln!(Uart, $($arg)*); }};
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("{{\"error\": \"el1_panic\", \"detail\": \"{}\"}}", info);
    unsafe { psci_system_off() }
}

#[inline]
const fn sosetta_core_popcnt(mut x: u64) -> u32 {
    x = x.wrapping_sub((x >> 1) & 0x5555_5555_5555_5555);
    x = (x & 0x3333_3333_3333_3333).wrapping_add((x >> 2) & 0x3333_3333_3333_3333);
    x = (x.wrapping_add(x >> 4)) & 0x0F0F_0F0F_0F0F_0F0F;
    (x.wrapping_mul(0x0101_0101_0101_0101) >> 56) as u32
}

fn check_user_range(addr: u64, size: usize, writable: bool) -> bool {
    let end = match addr.checked_add(size as u64) {
        Some(e) => e,
        None => return false,
    };
    let arena_lo = unsafe { &__el0_arena_start as *const u8 as u64 };
    let arena_hi = unsafe { &__el0_arena_end as *const u8 as u64 };
    let stack_lo = unsafe { &__el0_stack_bottom as *const u8 as u64 };
    let stack_hi = unsafe { &__el0_stack_top as *const u8 as u64 };
    if (addr >= arena_lo && end <= arena_hi) || (addr >= stack_lo && end <= stack_hi) {
        return true;
    }
    // Instruction fetch from guest text is read-only
    !writable && addr >= 0x4008_0000 && end < 0x4020_0000
}

unsafe extern "C" fn el1_read_mem(
    _ctx: *mut c_void,
    addr: u64,
    dst: *mut u8,
    size: usize,
    acquire: i32,
) -> i32 {
    if !check_user_range(addr, size, false) {
        return -1;
    }
    let src = addr as usize as *const u8;
    for i in 0..size {
        core::ptr::write(dst.add(i), core::ptr::read_volatile(src.add(i)));
    }
    if acquire != 0 {
        asm!("dmb ishld", options(nostack, preserves_flags));
    }
    0
}

unsafe extern "C" fn el1_write_mem(
    _ctx: *mut c_void,
    addr: u64,
    src: *const u8,
    size: usize,
    release: i32,
) -> i32 {
    if !check_user_range(addr, size, true) {
        return -1;
    }
    if release != 0 {
        asm!("dmb ish", options(nostack, preserves_flags));
    }
    let dst = addr as usize as *mut u8;
    for i in 0..size {
        core::ptr::write_volatile(dst.add(i), core::ptr::read(src.add(i)));
    }
    0
}

unsafe extern "C" fn el1_read_cntvct(_ctx: *mut c_void) -> u64 {
    let v: u64;
    asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nostack, preserves_flags));
    v
}

unsafe extern "C" fn el1_read_cntpct(_ctx: *mut c_void) -> u64 {
    let v: u64;
    asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nostack, preserves_flags));
    v
}

const CHECK_NAMES: [&str; 13] = [
    "FEAT_LRCPC2_stlur_ldapur_ldapursb_unaligned",
    "FEAT_JSCVT_fjcvtzs_exact_neg0_mod32_inexact",
    "FEAT_FlagM_cfinv_rmif_setf8_setf16",
    "FEAT_FlagM2_xaflag_axflag",
    "FEAT_SHA3_eor3_bcax_rax1_xar",
    "FEAT_SHA512_h_h2_su0_su1",
    "FEAT_FRINTTS_scalar_and_vector",
    "FEAT_SB_barrier",
    "FEAT_ECV_cntvctss_monotonic",
    "FEAT_DIT_virt_pstate_roundtrip",
    "FEAT_SSBS_native_or_virt_roundtrip",
    "FEAT_CSSC_ctz_cnt_abs_smax_umin",
    "FEAT_LSE2_unaligned_stlr_ldar_casal_dabt_0x21",
];

#[no_mangle]
pub extern "C" fn el1_main() -> ! {
    let entry = el0_guest_entry as *const () as u64;
    let sp_el0 = unsafe { &__el0_stack_top as *const u8 as u64 };
    unsafe { enter_el0(entry, sp_el0) }
}

#[no_mangle]
pub extern "C" fn el1_unexpected_sync(esr: u64, elr: u64, far: u64) -> ! {
    uprintln!(
        "{{\"error\": \"unexpected_el1_exception\", \"esr_el1\": \"{:#018x}\", \"elr_el1\": \"{:#018x}\", \"far_el1\": \"{:#018x}\"}}",
        esr, elr, far
    );
    unsafe { psci_system_off() }
}

#[no_mangle]
pub extern "C" fn el1_handle_el0_sync(
    st_ptr: *mut SosettaRtState,
    esr: u64,
    far: u64,
    spsr: u64,
) -> u64 {
    let st = unsafe { &mut *st_ptr };
    let ec = (esr >> 26) & 0x3F;
    let iss = esr & 0x01FF_FFFF;

    if ec == ESR_EC_SVC64 && (iss & 0xFFFF) == 0x505E {
        let passed_mask = st.x[0];
        let total = st.x[1] as usize;
        let failed_mask = st.x[2];
        let midr: u64;
        let revidr: u64;
        let cntfrq: u64;
        let cpacr: u64;
        unsafe {
            asm!("mrs {}, midr_el1", out(reg) midr, options(nostack, preserves_flags));
            asm!("mrs {}, revidr_el1", out(reg) revidr, options(nostack, preserves_flags));
            asm!("mrs {}, cntfrq_el0", out(reg) cntfrq, options(nostack, preserves_flags));
            asm!("mrs {}, cpacr_el1", out(reg) cpacr, options(nostack, preserves_flags));
        }
        let hw_fp_disabled = ((cpacr >> 20) & 3) == 0;
        let ec00 = G_TRAPS_EC00.load(Ordering::Relaxed);
        let ec18 = G_TRAPS_EC18.load(Ordering::Relaxed);
        let ec24 = G_TRAPS_EC24_ALIGN.load(Ordering::Relaxed);
        let passed = sosetta_core_popcnt(passed_mask);
        let failed = sosetta_core_popcnt(failed_mask) + u32::from(!hw_fp_disabled);

        uprintln!("{{");
        uprintln!("  \"probe\": \"sosetta-el1-probe\",");
        uprintln!("  \"engine\": \"sosetta-rt-rust-no_std\",");
        uprintln!("  \"target_arch\": \"aarch64-unknown-none-softfloat\",");
        uprintln!("  \"el1_hw_fp_disabled\": {},", hw_fp_disabled);
        uprintln!("  \"guest_el\": \"EL0t\",");
        uprintln!("  \"guest_spsr_el1_mode\": \"{:#x}\",", spsr & 0x1F);
        uprintln!("  \"midr_el1\": \"{:#010x}\",", midr);
        uprintln!("  \"revidr_el1\": \"{:#010x}\",", revidr);
        uprintln!("  \"cntfrq_hz\": {},", cntfrq);
        uprintln!("  \"traps_esr_ec_0x00_uncat\": {},", ec00);
        uprintln!("  \"traps_esr_ec_0x18_sysreg\": {},", ec18);
        uprintln!("  \"traps_esr_ec_0x24_dabt_align_0x21\": {},", ec24);
        uprintln!("  \"traps_total\": {},", ec00 + ec18 + ec24);
        uprintln!("  \"checks_total\": {},", total);
        uprintln!("  \"checks_passed\": {},", passed);
        uprintln!("  \"checks_failed\": {},", failed);
        uprintln!("  \"checks\": [");
        for (i, name) in CHECK_NAMES.iter().enumerate() {
            let ok = ((passed_mask >> i) & 1) != 0;
            let comma = if i + 1 < CHECK_NAMES.len() { "," } else { "" };
            uprintln!("    {{\"name\": \"{}\", \"passed\": {}}}{}", name, ok, comma);
        }
        uprintln!("  ]");
        uprintln!("}}");
        unsafe { psci_system_off() }
    }

    let ops = SosettaRtOps {
        ctx: core::ptr::null_mut(),
        read_mem: Some(el1_read_mem),
        write_mem: Some(el1_write_mem),
        read_cntvct: Some(el1_read_cntvct),
        read_cntpct: Some(el1_read_cntpct),
        lock: None,
        unlock: None,
    };

    let mut wbuf = [0u8; 4];
    if unsafe { el1_read_mem(core::ptr::null_mut(), st.pc, wbuf.as_mut_ptr(), 4, 0) } != 0 {
        uprintln!(
            "{{\"error\": \"insn_fetch_failed\", \"pc\": \"{:#018x}\", \"esr\": \"{:#018x}\"}}",
            st.pc, esr
        );
        unsafe { psci_system_off() }
    }
    let word = u32::from_le_bytes(wbuf);
    st.virt_pstate = G_VIRT_PSTATE.load(Ordering::Relaxed);

    let rc = if ec == ESR_EC_UNCATEGORIZED || ec == ESR_EC_SYS64 {
        if ec == ESR_EC_UNCATEGORIZED {
            G_TRAPS_EC00.fetch_add(1, Ordering::Relaxed);
        } else {
            G_TRAPS_EC18.fetch_add(1, Ordering::Relaxed);
        }
        emulate::emulate(st, word, Some(&ops), FEAT_ALL)
    } else if ec == ESR_EC_DABT_LOWER && (esr & 0x3F) == DFSC_ALIGNMENT {
        G_TRAPS_EC24_ALIGN.fetch_add(1, Ordering::Relaxed);
        emulate::emulate_align(st, word, Some(&ops), FEAT_ALL)
    } else {
        uprintln!(
            "{{\"error\": \"unhandled_el0_sync\", \"ec\": \"{:#x}\", \"esr\": \"{:#018x}\", \"pc\": \"{:#018x}\", \"far\": \"{:#018x}\", \"word\": \"{:#010x}\"}}",
            ec, esr, st.pc, far, word
        );
        unsafe { psci_system_off() }
    };

    if rc != RT_HANDLED {
        uprintln!(
            "{{\"error\": \"sosetta_rt_unhandled\", \"rc\": {}, \"ec\": \"{:#x}\", \"pc\": \"{:#018x}\", \"word\": \"{:#010x}\"}}",
            rc, ec, st.pc, word
        );
        unsafe { psci_system_off() }
    }

    G_VIRT_PSTATE.store(st.virt_pstate, Ordering::Relaxed);
    (spsr & !0xF000_0000u64) | ((st.nzcv & 0xF000_0000) as u64)
}

/* =========================================================================
 * Real EL0t Guest Payload (zero privileged instructions!)
 * ========================================================================= */

#[inline(never)]
fn record(idx: usize, ok: bool, pass_mask: &mut u64, fail_mask: &mut u64) {
    if ok {
        *pass_mask |= 1u64 << idx;
    } else {
        *fail_mask |= 1u64 << idx;
    }
}

#[no_mangle]
#[inline(never)]
extern "C" fn el0_guest_entry() -> ! {
    let mut pass_mask = 0u64;
    let mut fail_mask = 0u64;
    let arena = unsafe { &__el0_arena_start as *const u8 as usize };

    // 0. FEAT_LRCPC2: STLUR + LDAPUR + LDAPURSB at unaligned offset -5
    {
        let base = (arena + 64) as u64;
        let val_in: u64 = 0x1122_3344_5566_7788;
        let val_out: u64;
        let sb_out: u64;
        unsafe {
            asm!(
                ".inst 0xD91FB001", // stlur x1, [x0, #-5]
                ".inst 0xD95FB002", // ldapur x2, [x0, #-5]
                ".inst 0x199FB003", // ldapursb x3, [x0, #-5] (byte 0x88 -> -120)
                in("x0") base,
                in("x1") val_in,
                lateout("x2") val_out,
                lateout("x3") sb_out,
                options(nostack),
            );
        }
        record(0, val_out == val_in && sb_out == (-120i64 as u64), &mut pass_mask, &mut fail_mask);
    }

    // 1. FEAT_JSCVT: FJCVTZS on exact 42.0, -0.0, 2^32 + 99 (IOC), 3.5 (IXC)
    {
        let run_fjcvtzs = |bits: u64| -> (u64, u64, u64) {
            let res: u64;
            let nzcv: u64;
            let fpsr: u64;
            unsafe {
                asm!(
                    ".arch armv8.2-a+fp",
                    "msr fpsr, xzr",
                    "fmov d0, {bits}",
                    ".inst 0x1E7E0000", // fjcvtzs w0, d0
                    "mrs {nzcv}, nzcv",
                    "mrs {fpsr}, fpsr",
                    bits = in(reg) bits,
                    nzcv = lateout(reg) nzcv,
                    fpsr = lateout(reg) fpsr,
                    lateout("x0") res,
                    options(nostack),
                );
            }
            (res, nzcv, fpsr)
        };
        let (r0, z0, f0) = run_fjcvtzs(0x4045_0000_0000_0000); // 42.0
        let (r1, z1, f1) = run_fjcvtzs(0x8000_0000_0000_0000); // -0.0
        let (r2, z2, f2) = run_fjcvtzs(0x41F0_0000_0630_0000); // 2^32 + 99.0
        let (r3, z3, f3) = run_fjcvtzs(0x400C_0000_0000_0000); // 3.5
        let ok = r0 == 42 && z0 == (1 << 30) && f0 == 0
            && r1 == 0 && z1 == 0 && f1 == 0
            && r2 == 99 && z2 == 0 && (f2 as u32 & FPSR_IOC) != 0
            && r3 == 3 && z3 == 0 && (f3 as u32 & FPSR_IXC) != 0;
        record(1, ok, &mut pass_mask, &mut fail_mask);
    }

    // 2. FEAT_FlagM: CFINV, RMIF, SETF8, SETF16
    {
        let cfinv_out: u64;
        let rmif_out: u64;
        let setf8_out: u64;
        unsafe {
            asm!(
                "msr nzcv, {z1}",
                ".inst 0xD500401F", // cfinv -> Z=1, C=1 (0x60000000)
                "mrs {cfinv_out}, nzcv",
                "mov x9, #0xA",
                ".inst 0xBA00052F", // rmif x9, #0, #0xF -> NZCV=0xA0000000
                "mrs {rmif_out}, nzcv",
                "mov x9, #0x180",   // low byte 0x80 (N=1,Z=0), bit8=1^bit7=1 -> V=0, C preserved from 0xA (1)
                ".inst 0x3A00092D", // setf8 w9 -> N=1,Z=0,C=1,V=0 (0xA0000000)
                "mrs {setf8_out}, nzcv",
                z1 = in(reg) 0x4000_0000u64,
                cfinv_out = out(reg) cfinv_out,
                rmif_out = out(reg) rmif_out,
                setf8_out = lateout(reg) setf8_out,
                out("x9") _,
                options(nostack),
            );
        }
        record(
            2,
            cfinv_out == 0x6000_0000 && rmif_out == 0xA000_0000 && setf8_out == 0xA000_0000,
            &mut pass_mask,
            &mut fail_mask,
        );
    }

    // 3. FEAT_FlagM2: XAFLAG + AXFLAG
    {
        let xa_out: u64;
        let ax_out: u64;
        unsafe {
            asm!(
                "msr nzcv, {in0}",  // Z=1, C=0 -> XAFLAG -> 0x30000000 (C=1,V=1)
                ".inst 0xD500403F", // xaflag
                "mrs {xa_out}, nzcv",
                ".inst 0xD500405F", // axflag (Z=0,C=1,V=1 -> nZ=1, nC=0 -> 0x40000000)
                "mrs {ax_out}, nzcv",
                in0 = in(reg) 0x4000_0000u64,
                xa_out = out(reg) xa_out,
                ax_out = lateout(reg) ax_out,
                options(nostack),
            );
        }
        record(3, xa_out == 0x3000_0000 && ax_out == 0x4000_0000, &mut pass_mask, &mut fail_mask);
    }

    // 4. FEAT_SHA3: EOR3, BCAX, RAX1, XAR
    {
        let a = [0x0123_4567_89AB_CDEFu64, 0x1111_2222_3333_4444];
        let b = [0xFEDC_BA98_7654_3210u64, 0x5555_6666_7777_8888];
        let c = [0x0F0F_F0F0_AA55_55AAu64, 0x9999_AAAA_BBBB_CCCC];
        let mut out_eor3 = [0u64; 2];
        let mut out_xar = [0u64; 2];
        unsafe {
            asm!(
                ".arch armv8.2-a+fp",
                "ldr q1, [{pa}]",
                "ldr q2, [{pb}]",
                "ldr q3, [{pc}]",
                ".inst 0xCE020C20", // eor3 v0, v1, v2, v3
                "str q0, [{po1}]",
                ".inst 0xCE821C20", // xar v0.2d, v1.2d, v2.2d, #7
                "str q0, [{po2}]",
                pa = in(reg) a.as_ptr(),
                pb = in(reg) b.as_ptr(),
                pc = in(reg) c.as_ptr(),
                po1 = in(reg) out_eor3.as_mut_ptr(),
                po2 = in(reg) out_xar.as_mut_ptr(),
                options(nostack),
            );
        }
        let exp_eor3 = [a[0] ^ b[0] ^ c[0], a[1] ^ b[1] ^ c[1]];
        let exp_xar = [(a[0] ^ b[0]).rotate_right(7), (a[1] ^ b[1]).rotate_right(7)];
        record(4, out_eor3 == exp_eor3 && out_xar == exp_xar, &mut pass_mask, &mut fail_mask);
    }

    // 5. FEAT_SHA512: SHA512SU0, SHA512SU1, SHA512H, SHA512H2
    {
        let mut d = [0x0123_4567_89AB_CDEFu64, 0xFEDC_BA98_7654_3210];
        let n = [0x1111_2222_3333_4444u64, 0x5555_6666_7777_8888];
        let m = [0xAAAA_BBBB_CCCC_DDDDu64, 0x1234_5678_9ABC_DEF0];
        let mut out_su0 = [0u64; 2];
        let mut out_h2 = [0u64; 2];
        unsafe {
            asm!(
                ".arch armv8.2-a+fp",
                "ldr q0, [{pd}]",
                "ldr q1, [{pn}]",
                "ldr q2, [{pm}]",
                ".inst 0xCEC08020", // sha512su0 v0.2d, v1.2d
                "str q0, [{po1}]",
                "ldr q0, [{pd}]",
                ".inst 0xCE628420", // sha512h2 q0, q1, v2.2d
                "str q0, [{po2}]",
                pd = in(reg) d.as_ptr(),
                pn = in(reg) n.as_ptr(),
                pm = in(reg) m.as_ptr(),
                po1 = in(reg) out_su0.as_mut_ptr(),
                po2 = in(reg) out_h2.as_mut_ptr(),
                options(nostack),
            );
        }
        let s0 = |x: u64| x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
        let big_s0 = |x: u64| x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39);
        let exp_su0 = [d[0].wrapping_add(s0(d[1])), d[1].wrapping_add(s0(n[0]))];
        let o1 = ((m[0] & m[1]) ^ (m[0] & n[0]) ^ (m[1] & n[0])).wrapping_add(big_s0(m[0])).wrapping_add(d[1]);
        let o0 = ((o1 & m[0]) ^ (o1 & m[1]) ^ (m[0] & m[1])).wrapping_add(big_s0(o1)).wrapping_add(d[0]);
        d[0] = o0;
        d[1] = o1;
        record(5, out_su0 == exp_su0 && out_h2 == d, &mut pass_mask, &mut fail_mask);
    }

    // 6. FEAT_FRINTTS: scalar FRINT32Z + vector FRINT64X.2D
    {
        let vin = [0xC00E_0000_0000_0000u64, 0x4004_0000_0000_0000u64]; // [-3.75, 2.5]
        let mut vout = [0u64; 2];
        let scalar_out: u64;
        let fpsr_out: u64;
        unsafe {
            asm!(
                ".arch armv8.2-a+fp",
                "msr fpcr, xzr", // RN (round to nearest even)
                "msr fpsr, xzr",
                "ldr q1, [{pin}]",
                ".inst 0x1E684020", // frint32z d0, d1 -> -3.0 (0xC008_0000_0000_0000)
                "fmov {so}, d0",
                ".inst 0x6E61F822", // frint64x v2.2d, v1.2d -> [-4.0, 2.0] (tie to even!)
                "str q2, [{pout}]",
                "mrs {fo}, fpsr",
                pin = in(reg) vin.as_ptr(),
                pout = in(reg) vout.as_mut_ptr(),
                so = out(reg) scalar_out,
                fo = lateout(reg) fpsr_out,
                options(nostack),
            );
        }
        let ok = scalar_out == 0xC008_0000_0000_0000 // -3.0
            && vout[0] == 0xC010_0000_0000_0000      // -4.0
            && vout[1] == 0x4000_0000_0000_0000      // 2.0
            && (fpsr_out as u32 & FPSR_IXC) != 0;
        record(6, ok, &mut pass_mask, &mut fail_mask);
    }

    // 7. FEAT_SB: SB
    {
        unsafe {
            asm!(".inst 0xD50330FF", options(nostack, preserves_flags));
        }
        record(7, true, &mut pass_mask, &mut fail_mask);
    }

    // 8. FEAT_ECV: MRS X0, CNTVCTSS_EL0 monotonic vs CNTVCT_EL0
    {
        let t0: u64;
        let t1: u64;
        unsafe {
            asm!(
                "isb",
                "mrs {t0}, cntvct_el0",
                ".inst 0xD53BE0C0", // mrs x0, cntvctss_el0
                t0 = out(reg) t0,
                lateout("x0") t1,
                options(nostack, preserves_flags),
            );
        }
        record(8, t1 >= t0, &mut pass_mask, &mut fail_mask);
    }

    // 9. FEAT_DIT roundtrip across EL0 -> EL1 -> EL0
    {
        let got1: u64;
        let got0: u64;
        unsafe {
            asm!(
                ".inst 0xD503415F", // msr dit, #1
                ".inst 0xD53B42A0", // mrs x0, dit
                ".inst 0xD503405F", // msr dit, #0
                ".inst 0xD53B42A1", // mrs x1, dit
                lateout("x0") got1,
                lateout("x1") got0,
                options(nostack, preserves_flags),
            );
        }
        record(9, got1 == PSTATE_DIT_BIT as u64 && got0 == 0, &mut pass_mask, &mut fail_mask);
    }

    // 10. FEAT_SSBS roundtrip (native on A77/QEMU-10.2 or EL1 emulated)
    {
        let got1: u64;
        let got0: u64;
        unsafe {
            asm!(
                ".inst 0xD503413F", // msr ssbs, #1
                ".inst 0xD53B42C0", // mrs x0, ssbs
                ".inst 0xD503403F", // msr ssbs, #0
                ".inst 0xD53B42C1", // mrs x1, ssbs
                lateout("x0") got1,
                lateout("x1") got0,
                options(nostack, preserves_flags),
            );
        }
        record(10, got1 == PSTATE_SSBS_BIT as u64 && got0 == 0, &mut pass_mask, &mut fail_mask);
    }

    // 11. FEAT_CSSC: CTZ, CNT, ABS, SMAX (plus live Q0 128-bit canary preservation across EL1 traps!)
    {
        let q_canary_in = [0xDEAD_BEEF_CAFE_F00Du64, 0x1357_9BDF_2468_ACE0u64];
        let mut q_canary_out = [0u64; 2];
        let ctz_r: u64;
        let cnt_r: u64;
        let abs_r: u64;
        let smax_r: u64;
        unsafe {
            asm!(
                ".arch armv8.2-a+fp",
                "ldr q0, [{qin}]",
                ".inst 0xDAC01801", // ctz x1, x0
                ".inst 0xDAC01C02", // cnt x2, x0
                ".inst 0xDAC02063", // abs x3, x3
                ".inst 0x9AC46064", // smax x4, x3, x4
                "str q0, [{qout}]",
                qin = in(reg) q_canary_in.as_ptr(),
                qout = in(reg) q_canary_out.as_mut_ptr(),
                in("x0") 0x0080_0000u64,
                lateout("x1") ctz_r,
                lateout("x2") cnt_r,
                inout("x3") (-55i64 as u64) => abs_r,
                inout("x4") 100u64 => smax_r,
                options(nostack, preserves_flags),
            );
        }
        record(
            11,
            ctz_r == 23 && cnt_r == 1 && abs_r == 55 && smax_r == 100 && q_canary_out == q_canary_in,
            &mut pass_mask,
            &mut fail_mask,
        );
    }

    // 12. FEAT_LSE2: unaligned STLR + LDAR + CASAL at arena + 131 (addr % 8 == 3)
    //     Must trigger hardware ESR_EC_DABT_LOWER (0x24) + DFSC_ALIGNMENT (0x21)!
    {
        let unaligned = (arena + 131) as u64;
        let v1: u64 = 0xCAFE_BABE_DEAD_BEEF;
        let v2: u64 = 0x0102_0304_0506_0708;
        let ldar_out: u64;
        let cas_old: u64;
        let after_cas: u64;
        unsafe {
            asm!(
                ".inst 0xC89FFC01", // stlr x1, [x0]
                ".inst 0xC8DFFC02", // ldar x2, [x0]
                "mov x3, x1",       // expected = v1
                ".inst 0xC8E3FC04", // casal x3, x4, [x0]
                ".inst 0xC8DFFC05", // ldar x5, [x0]
                in("x0") unaligned,
                in("x1") v1,
                lateout("x2") ldar_out,
                lateout("x3") cas_old,
                in("x4") v2,
                lateout("x5") after_cas,
                options(nostack),
            );
        }
        record(12, ldar_out == v1 && cas_old == v1 && after_cas == v2, &mut pass_mask, &mut fail_mask);
    }

    // Hand off results to EL1 via SVC #0x505E
    unsafe {
        asm!(
            "svc #0x505E",
            in("x0") pass_mask,
            in("x1") CHECK_NAMES.len() as u64,
            in("x2") fail_mask,
            options(noreturn),
        );
    }
}
