#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Compile and execute verbatim XNU 12377.121.6 Sosetta per-thread C + Rust FFI in QEMU.

Applies patches/route-a-pacga-svc-12377.patch and
patches/route-a-sosetta-rust-ffi-12377.patch to the SHA-256-verified public
XNU 12377.121.6 sources (osfmk/arm/thread.h, osfmk/arm64/status.c,
osfmk/arm64/sleh.c, osfmk/arm64/locore.s, osfmk/arm64/exception_asm.h),
extracts the verbatim patched struct machine_thread, status.c lifecycle
functions (machine_thread_state_initialize, machine_thread_dup, get_user_regs),
and sleh.c exception/alignment glue (route_a_sosetta_*, handle_alignment_fault_from_user,
and the ESR_EC_MSR_TRAP / ESR_EC_UNCATEGORIZED dispatch blocks) without
hand-written substitutes, links them against #![no_std] softfloat libsosetta_rt.a,
audits the linked .text section for 0 FP/SIMD instructions and 0 retired global
vstate symbols, and executes 22 EL0t<->EL1 + 65-thread TPIDR_EL1 checks in QEMU.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
XNU_COMMIT = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
XNU_SOURCES = {
    "osfmk/arm/thread.h": (9314, "577387330636febfb4618a0b6ae38bef0c6506ed7ac0ebb1137235336b77799b"),
    "osfmk/arm64/status.c": (75225, "770eb6df762274e6379e93aed10045f2464f64836df104d405c47a97076484a0"),
    "osfmk/arm64/sleh.c": (105843, "4eeb208fb2510bfdc0338d1a1d7d2d702fe9eb65d332eea388720ef6574375d1"),
    "osfmk/arm64/locore.s": (84690, "e18b09d48981bdaec5dbdf43e47f223d953e5b65727e7ba199570b7a10cd6124"),
    "osfmk/arm64/exception_asm.h": (11010, "6175d244c81c112d05df65f0d4a1ee5f8f4a622ceb2f9e6fbcc5239e9e9a918e"),
}
PACGA_PATCH = ROOT / "patches/route-a-pacga-svc-12377.patch"
SOSETTA_PATCH = ROOT / "patches/route-a-sosetta-rust-ffi-12377.patch"
SOSETTA_INCLUDE_DIR = (Path(os.environ["SOSETTA_ROOT"]) if os.environ.get("SOSETTA_ROOT") else (ROOT.parent / "sosetta")) / "crates/sosetta-rt/include"
FFI_HEADER = SOSETTA_INCLUDE_DIR / "sosetta_rt_ffi.h"


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def identity(path: Path) -> dict:
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": sha256_bytes(raw)}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def extract_c_function(source: str, name: str) -> str:
    sig = re.compile(
        r"(?m)^(?:static\s+)?(?:__mockable\s+)?(?:void|int|bool|uint32_t|uint64_t|kern_return_t|struct\s+arm_saved_state\s*\*)\s*\n"
        + re.escape(name) + r"\s*\("
    )
    matches = list(sig.finditer(source))
    require(len(matches) == 1, f"ambiguous or missing C function {name}: found {len(matches)}")
    start = matches[0].start()
    brace = source.index("{", matches[0].end())
    depth = 1
    pos = brace + 1
    while depth > 0:
        require(pos < len(source), f"unterminated C function {name}")
        ch = source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        pos += 1
    return source[start:pos]


def extract_struct_machine_thread(thread_h: str) -> tuple[str, str]:
    masks = re.findall(r"(?m)^#define ARM_THREAD_SOSETTA_PSTATE_MASK .+$", thread_h)
    require(len(masks) == 1, "missing unique ARM_THREAD_SOSETTA_PSTATE_MASK in patched thread.h")
    m = re.search(r"(?m)^struct machine_thread \{", thread_h)
    require(m is not None, "missing struct machine_thread in patched thread.h")
    start = m.start()
    brace = thread_h.index("{", m.start())
    depth = 1
    pos = brace + 1
    while depth > 0:
        require(pos < len(thread_h), "unterminated struct machine_thread")
        depth += (thread_h[pos] == "{") - (thread_h[pos] == "}")
        pos += 1
    end = thread_h.index(";", pos) + 1
    body = thread_h[start:end]
    require("uint32_t                  sosetta_virt_pstate;" in body,
            "patched struct machine_thread lacks sosetta_virt_pstate")
    return masks[0], body


def extract_sleh_sosetta_block_and_dispatch(sleh_c: str) -> tuple[str, str, str]:
    require("route_a_sosetta_vstate" not in sleh_c, "retired global vstate table present in sleh.c")
    begin_marker = "#if CONFIG_ROUTE_A_SOSETTA_RUST_FFI\n#include <arm64/sosetta_rt_ffi.h>"
    end_marker = "#endif /* CONFIG_ROUTE_A_SOSETTA_RUST_FFI */\nstatic void handle_kernel_breakpoint"
    b_idx = sleh_c.index(begin_marker)
    e_idx = sleh_c.index(end_marker, b_idx) + len("#endif /* CONFIG_ROUTE_A_SOSETTA_RUST_FFI */")
    ffi_block = sleh_c[b_idx:e_idx]
    # Replace only the two kernel header paths with local freestanding include equivalents;
    # every C statement, _Static_assert, lock declaration, and function body stays byte-identical.
    ffi_block_adapted = (
        ffi_block
        .replace("#include <arm64/sosetta_rt_ffi.h>\n#include <kern/locks.h>",
                 '#include "sosetta_rt_ffi.h"')
    )

    msr_re = re.search(
        r"\tcase ESR_EC_MSR_TRAP:\n"
        r"#if CONFIG_ROUTE_A_SOSETTA_RUST_FFI\n"
        r"\t\tif \(is_user && route_a_sosetta_handle_undef\(context\)\) \{\n"
        r"\t\t\tbreak;\n"
        r"\t\t\}\n"
        r"#endif /\* CONFIG_ROUTE_A_SOSETTA_RUST_FFI \*/\n"
        r"\t\thandle_msr_trap\(state, esr\);\n"
        r"\t\tbreak;",
        sleh_c,
    )
    require(msr_re is not None, "missing verbatim ESR_EC_MSR_TRAP Sosetta block in sleh.c")

    uncat_re = re.search(
        r"#if CONFIG_ROUTE_A_SOSETTA_RUST_FFI\n"
        r"\t\tif \(is_user && route_a_sosetta_handle_undef\(context\)\) \{\n"
        r"\t\t\tbreak;\n"
        r"\t\t\}\n"
        r"#endif /\* CONFIG_ROUTE_A_SOSETTA_RUST_FFI \*/\n"
        r"\t\thandle_uncategorized\(&context->ss\);\n"
        r"\t\tbreak;",
        sleh_c,
    )
    require(uncat_re is not None, "missing verbatim ESR_EC_UNCATEGORIZED Sosetta block in sleh.c")

    align_fn = extract_c_function(sleh_c, "handle_alignment_fault_from_user")
    dispatch_cases = (
        msr_re.group(0)
        + "\n\tcase ESR_EC_UNCATEGORIZED:\n"
        + uncat_re.group(0)
    )
    return ffi_block_adapted, align_fn, dispatch_cases


def build_extracted_c(patched_dir: Path) -> tuple[str, dict]:
    thread_h = (patched_dir / "osfmk/arm/thread.h").read_text()
    status_c = (patched_dir / "osfmk/arm64/status.c").read_text()
    sleh_c = (patched_dir / "osfmk/arm64/sleh.c").read_text()

    mask_def, mt_struct = extract_struct_machine_thread(thread_h)
    fn_init = extract_c_function(status_c, "machine_thread_state_initialize")
    fn_dup = extract_c_function(status_c, "machine_thread_dup")
    fn_get_regs = extract_c_function(status_c, "get_user_regs")
    ffi_block, fn_align, dispatch_cases = extract_sleh_sosetta_block_and_dispatch(sleh_c)

    extracted_hashes = {
        "mask_def_sha256": sha256_bytes(mask_def.encode()),
        "struct_machine_thread_sha256": sha256_bytes(mt_struct.encode()),
        "machine_thread_state_initialize_sha256": sha256_bytes(fn_init.encode()),
        "machine_thread_dup_sha256": sha256_bytes(fn_dup.encode()),
        "get_user_regs_sha256": sha256_bytes(fn_get_regs.encode()),
        "sleh_ffi_block_sha256": sha256_bytes(ffi_block.encode()),
        "handle_alignment_fault_from_user_sha256": sha256_bytes(fn_align.encode()),
        "sleh_synchronous_cases_sha256": sha256_bytes(dispatch_cases.encode()),
    }

    c_unit = f"""/* Generated from SHA-256-verified Apple XNU {XNU_COMMIT} + Route A Sosetta patches. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "sosetta_rt_ffi.h"

#define __mockable
#define __unused __attribute__((unused))
#define __ARM_USER_PROTECT__ 0
#define HAVE_MACHINE_THREAD_MATRIX_STATE 0
#define CONFIG_SPTM 0
#define SCHED_HYGIENE_DEBUG 0
#define HAS_MTE 0
#define HAS_ARM_FEAT_SME 0
#define XNU_PTRAUTH_SIGNED_PTR(tag)

#define ARM_SAVED_STATE64       21u
#define ARM_NEON_SAVED_STATE64  17u
#define FPCR_DEFAULT            0u
#define FPCR_DEFAULT_32         0u
#define PSR64_USER64_DEFAULT    0u
#define KERN_SUCCESS            0
#define EFAULT                  14
#define FALSE                   0
#define TRUE                    1
#define ESR_EC_UNCATEGORIZED    0x00u
#define ESR_EC_MSR_TRAP         0x18u
#define DMB_ISHLD               9
#define DMB_ISH                 11

typedef int kern_return_t;
typedef int boolean_t;
typedef uint64_t user_addr_t;
typedef uintptr_t vm_address_t;
typedef struct arm_debug_state arm_debug_state_t;
struct cpu_data;
struct perfcontrol_state {{ uint64_t opaque[8]; }};

typedef struct {{
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t reserved;
    uint64_t far;
    uint64_t esr;
}} arm_saved_state64_t;

typedef struct arm_saved_state {{
    struct {{ uint32_t flavor, count; }} ash;
    union {{
        arm_saved_state64_t ss_64;
        unsigned char uss[sizeof(arm_saved_state64_t)];
    }};
}} arm_saved_state_t;

typedef struct {{
    union {{ _Alignas(16) uint8_t q[32][16]; }} v;
    uint32_t fpsr;
    uint32_t fpcr;
}} arm_neon_saved_state64_t;

typedef struct {{ uint32_t fpcr; }} arm_neon_saved_state32_t;

typedef struct {{
    struct {{ uint32_t flavor, count; }} nsh;
    union {{
        arm_neon_saved_state64_t ns_64;
        arm_neon_saved_state32_t ns_32;
        unsigned char uns[sizeof(arm_neon_saved_state64_t)];
    }};
}} arm_neon_saved_state_t;

typedef struct {{
    arm_saved_state_t ss;
    arm_neon_saved_state_t ns;
}} arm_context_t;

{mask_def}

{mt_struct}

/* Exact XNU 12377 ordinary-arm64 release layout & assym.s offset verification */
_Static_assert(sizeof(struct machine_thread) == 256, "mt_sizeof == 256");
_Static_assert(_Alignof(struct machine_thread) == 8, "mt_alignof == 8");
_Static_assert(offsetof(struct machine_thread, arm_machine_flags) == 12, "mt_off_flags == 12");
_Static_assert(offsetof(struct machine_thread, contextData) == 16, "mt_off_contextData == 16");
_Static_assert(offsetof(struct machine_thread, upcb) == 24, "mt_off_upcb == 24");
_Static_assert(offsetof(struct machine_thread, uNeon) == 32, "mt_off_uneon == 32");
_Static_assert(offsetof(struct machine_thread, DebugData) == 64, "mt_off_DebugData == 64");
_Static_assert(offsetof(struct machine_thread, cthread_self) == 72, "mt_off_cthread_self == 72");
_Static_assert(offsetof(struct machine_thread, kstackptr) == 88, "mt_off_kstackptr == 88");
_Static_assert(offsetof(struct machine_thread, CpuDatap) == 184, "mt_off_cpudatap == 184");
_Static_assert(offsetof(struct machine_thread, preemption_count) == 192, "mt_off_preempt == 192");
_Static_assert(offsetof(struct machine_thread, reserved14) == 240, "mt_off_reserved14 == 240");
_Static_assert(offsetof(struct machine_thread, reserved15) == 248, "mt_off_reserved15 == 248");
_Static_assert(offsetof(struct machine_thread, sosetta_virt_pstate) == 252, "mt_off_sosetta_virt_pstate == 252");

struct thread {{
    uint8_t th_prefix[248];
    struct machine_thread machine;
    uint64_t post_canary;
}};
typedef struct thread *thread_t;

_Static_assert(offsetof(struct thread, machine.arm_machine_flags) == 260, "TH_ARM_MACHINE_FLAGS == 260");
_Static_assert(offsetof(struct thread, machine.contextData) == 264, "TH_CONTEXTDATA == 264");
_Static_assert(offsetof(struct thread, machine.upcb) == 272, "TH_UPCB == 272");
_Static_assert(offsetof(struct thread, machine.DebugData) == 312, "ACT_DEBUGDATA == 312");
_Static_assert(offsetof(struct thread, machine.cthread_self) == 320, "TH_CTH_SELF == 320");
_Static_assert(offsetof(struct thread, machine.kstackptr) == 336, "TH_KSTACKPTR == 336");

union thread_page {{
    struct thread thread;
    uint8_t page[4096];
}};
_Static_assert(sizeof(union thread_page) == 4096, "page-aligned colliding thread stride");

void *memcpy(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void bzero(void *dst, size_t n);
#define bcopy(src, dst, len) memmove((dst), (src), (len))

int copyin(user_addr_t uaddr, void *kaddr, size_t len);
int copyout(const void *kaddr, user_addr_t uaddr, size_t len);
uint64_t ml_get_timebase(void);
void handle_msr_trap(arm_saved_state_t *state, uint64_t esr);
void handle_uncategorized(arm_saved_state_t *state);

extern uint64_t g_cas_lock_acquires;
extern uint64_t g_cas_lock_releases;
extern uint64_t g_cas_lock_depth;

typedef struct {{ const char *name; }} lck_grp_t;
typedef struct {{ lck_grp_t *grp; uint64_t locked; }} lck_mtx_t;
#define LCK_GRP_DECLARE(var, name_str) lck_grp_t var = {{ (name_str) }}
#define LCK_ATTR_NULL NULL
#define STARTUP(subsystem, rank, fn) static void (*const start_locks)(void) = fn
static inline void lck_mtx_init(lck_mtx_t *m, lck_grp_t *grp, void *attr) {{
    (void)attr;
    m->grp = grp;
    m->locked = 0;
}}

static inline void lck_mtx_lock(lck_mtx_t *m) {{
    m->locked = 1;
    g_cas_lock_acquires++;
    g_cas_lock_depth++;
}}
static inline void lck_mtx_unlock(lck_mtx_t *m) {{
    m->locked = 0;
    g_cas_lock_releases++;
    g_cas_lock_depth--;
}}

static inline thread_t current_thread(void) {{
    thread_t t = NULL;
    __asm__ volatile("mrs %0, tpidr_el1" : "=r"(t));
    return t;
}}

static inline bool is_saved_state64(const arm_saved_state_t *ss) {{
    return ss->ash.flavor == ARM_SAVED_STATE64;
}}
static inline uint32_t get_saved_state_cpsr(const arm_saved_state_t *ss) {{
    return ss->ss_64.cpsr;
}}
static inline bool PSR64_IS_USER64(uint32_t cpsr) {{
    return (cpsr & 0x1Fu) == 0u;
}}
static inline arm_saved_state64_t *saved_state64(arm_saved_state_t *ss) {{
    return &ss->ss_64;
}}
static inline bool is_neon_saved_state64(const arm_neon_saved_state_t *ns) {{
    return ns->nsh.flavor == ARM_NEON_SAVED_STATE64;
}}
static inline arm_neon_saved_state64_t *neon_state64(arm_neon_saved_state_t *ns) {{
    return &ns->ns_64;
}}

/* === Verbatim extracted functions from patched osfmk/arm64/status.c === */
{fn_init}

{fn_dup}

{fn_get_regs}

/* === Verbatim extracted Sosetta block & alignment handler from patched osfmk/arm64/sleh.c === */
{ffi_block}

{fn_align}

/* === Verbatim ESR_EC_MSR_TRAP & ESR_EC_UNCATEGORIZED switch cases from sleh_synchronous === */
int xnu_sleh_dispatch_el0(arm_context_t *context, uint32_t class_ec, uint64_t esr) {{
    arm_saved_state_t *state = &context->ss;
    bool is_user = true;
    switch (class_ec) {{
{dispatch_cases}
    default:
        return -1;
    }}
    return 0;
}}

int xnu_sleh_alignment_el0(arm_saved_state_t *state, kern_return_t *vmfr) {{
    return handle_alignment_fault_from_user(state, vmfr);
}}

#define TOTAL_THREADS_POOL 66u
#define POST_CANARY_VAL    UINT64_C(0xCA4A2700505E77AA)
static _Alignas(4096) union thread_page g_thread_pages[TOTAL_THREADS_POOL];
static _Alignas(16) arm_context_t g_contexts[TOTAL_THREADS_POOL];

thread_t xnu_thread_at(unsigned idx) {{
    return &g_thread_pages[idx].thread;
}}

arm_context_t *xnu_context_at(unsigned idx) {{
    return &g_contexts[idx];
}}

void xnu_init_thread_slot(unsigned idx) {{
    static bool started;
    if (!started) {{
        start_locks();
        started = true;
    }}
    memset(&g_thread_pages[idx], 0, sizeof(g_thread_pages[idx]));
    memset(&g_contexts[idx], 0, sizeof(g_contexts[idx]));
    g_contexts[idx].ss.ash.flavor = ARM_SAVED_STATE64;
    g_contexts[idx].ns.nsh.flavor = ARM_NEON_SAVED_STATE64;
    g_contexts[idx].ns.nsh.count = 68u;
    thread_t t = &g_thread_pages[idx].thread;
    t->machine.contextData = &g_contexts[idx];
    t->machine.upcb = &g_contexts[idx].ss;
    t->machine.uNeon = &g_contexts[idx].ns;
    t->machine.cthread_self = (vm_address_t)(UINT64_C(0x70000000) + idx * 0x100u);
    t->machine.reserved15 = true;
    t->machine.sosetta_virt_pstate = UINT32_MAX;
    t->post_canary = POST_CANARY_VAL;
    machine_thread_state_initialize(t);
}}

uint32_t xnu_raw_vpstate_at(unsigned idx) {{
    return g_thread_pages[idx].thread.machine.sosetta_virt_pstate;
}}

void xnu_or_raw_vpstate_at(unsigned idx, uint32_t bits) {{
    g_thread_pages[idx].thread.machine.sosetta_virt_pstate |= bits;
}}

int xnu_verify_all_thread_invariants(void) {{
    uintptr_t bucket0 = (((uintptr_t)&g_thread_pages[0].thread) >> 6) & 63u;
    for (unsigned i = 0; i < TOTAL_THREADS_POOL; i++) {{
        const struct thread *t = &g_thread_pages[i].thread;
        if (i < 65u && ((((uintptr_t)t) >> 6) & 63u) != bucket0) return 0;
        if (t->post_canary != POST_CANARY_VAL) return 0;
        if (!t->machine.reserved15) return 0;
        if ((t->machine.sosetta_virt_pstate & ~ARM_THREAD_SOSETTA_PSTATE_MASK) != 0u) return 0;
        if (get_user_regs((thread_t)t) != &g_contexts[i].ss) return 0;
    }}
    return 1;
}}
"""
    return c_unit, extracted_hashes


def audit_elf_zero_fp_and_symbols(elf_path: Path) -> dict:
    data = elf_path.read_bytes()
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "expected 64-bit little-endian ELF")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    entsz, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_hdr = data[e_shoff + shstrndx * entsz : e_shoff + (shstrndx + 1) * entsz]
    _, _, _, _, shstr_off, shstr_sz = struct.unpack_from("<IIQQQQ", shstr_hdr, 0)
    shstr = data[shstr_off : shstr_off + shstr_sz]

    def sh_name(off: int) -> str:
        end = shstr.find(b"\0", off)
        return shstr[off:end].decode("latin1")

    sections = {}
    for idx in range(shnum):
        hdr = data[e_shoff + idx * entsz : e_shoff + (idx + 1) * entsz]
        noff, stype, sflags, saddr, soff, ssz, slink, _, _, sentsz = struct.unpack_from("<IIQQQQIIQQ", hdr, 0)
        sections[sh_name(noff)] = (stype, sflags, saddr, soff, ssz, slink, sentsz, idx)

    require(".text" in sections and ".el0_text" in sections, "missing .text or .el0_text section")
    # Parse .symtab + .strtab to verify symbol absence/presence and exempt only entry.S boot/vector save-restore stub
    symtab_info = sections.get(".symtab")
    require(symtab_info is not None, "missing .symtab for symbol audit")
    _, _, _, sym_off, sym_sz, str_idx, sym_entsz, _ = symtab_info
    str_hdr = data[e_shoff + str_idx * entsz : e_shoff + (str_idx + 1) * entsz]
    _, _, _, _, str_off, str_sz = struct.unpack_from("<IIQQQQ", str_hdr, 0)
    strtab = data[str_off : str_off + str_sz]

    symbols = {}
    banned_hits = []
    for pos in range(sym_off, sym_off + sym_sz, sym_entsz):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, pos)
        end = strtab.find(b"\0", st_name)
        name = strtab[st_name:end].decode("latin1")
        if name:
            symbols[name] = (st_value, st_size, st_shndx, st_info)
            if "route_a_sosetta_vstate" in name or "G_VIRT_PSTATE" in name:
                banned_hits.append(name)
    require(not banned_hits, f"banned global thread-state symbol(s) present: {banned_hits}")
    for req in ("machine_thread_state_initialize", "machine_thread_dup",
                "sosetta_rt_emulate_rs", "sosetta_rt_emulate_int_only_rs", "sosetta_rt_emulate_align_int_only_rs",
                "xnu_sleh_dispatch_el0", "xnu_sleh_alignment_el0"):
        require(req in symbols, f"expected symbol {req} missing from linked ELF")

    # Audit every instruction in .text outside the entry.S exception frame save/restore prologue ([_start .. el0_sync_entry_end])
    _, _, text_va, text_off, text_sz, _, _, _ = sections[".text"]
    # entry.o comes first at text_va; C + Rust code begins at the first C/Rust symbol >= mthread_el1_unexpected_sync / xnu_sleh_dispatch_el0
    c_rust_syms = [
        v[0] for k, v in symbols.items()
        if k in ("mthread_el1_unexpected_sync", "mthread_el1_main", "mthread_el1_sync_dispatch",
                 "machine_thread_state_initialize", "xnu_sleh_dispatch_el0",
                 "sosetta_rt_emulate_rs", "sosetta_rt_emulate_int_only_rs", "sosetta_rt_emulate_align_int_only_rs")
    ]
    scan_start_va = min(c_rust_syms)
    scan_off = text_off + (scan_start_va - text_va)
    scan_end = text_off + text_sz
    bad_fp = []
    insn_count = 0
    for off in range(scan_off, scan_end - 3, 4):
        w = struct.unpack_from("<I", data, off)[0]
        insn_count += 1
        fp_dp = ((w >> 25) & 0xF) in (0x7, 0xF)
        fp_ls = (((w & 0x0A000000) == 0x08000000) or ((w & 0x3B000000) == 0x18000000)) and (((w >> 26) & 1) == 1)
        fp_sys = (w & 0xFFDFFF00) == 0xD51B4400
        if fp_dp or fp_ls or fp_sys:
            bad_fp.append((hex(text_va + (off - text_off)), hex(w)))
    require(not bad_fp, f"FP/SIMD instructions leaked into EL1 C/Rust .text: {bad_fp[:5]}")
    return {
        "el1_c_rust_instruction_count": insn_count,
        "el1_c_rust_fp_simd_instruction_count": 0,
        "retired_global_vstate_symbol_count": 0,
        "verified_symbols": sorted(
            k for k in symbols
            if k.startswith(("machine_thread_", "route_a_sosetta_", "sosetta_rt_", "xnu_sleh_"))
        ),
    }



def parse_cpu_list(raw_cpus: str) -> list[str]:
    cpus = [c.strip() for c in raw_cpus.split(",") if c.strip()]
    require(len(cpus) >= 1, "--cpus must specify at least one non-empty QEMU CPU model")
    return cpus


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xnu-dir", type=Path, required=True,
                        help="Directory containing the 5 pinned public XNU 12377.121.6 source files")
    default_sosetta_root = Path(os.environ["SOSETTA_ROOT"]) if os.environ.get("SOSETTA_ROOT") else (ROOT.parent / "sosetta")
    parser.add_argument("--rust-archive", type=Path,
                        default=default_sosetta_root / "target/aarch64-unknown-none-softfloat/release/libsosetta_rt.a")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--lld", default="ld.lld")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--cpus", default="cortex-a55,cortex-a76",
                        help="Non-empty comma-separated QEMU -cpu models to execute")
    parser.add_argument("--build-only", action="store_true",
                        help="Compile and statically audit ELF only without claiming runtime pass")
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)

    # 1. Verify pinned XNU inputs and patches
    staged = out / "xnu-patched"
    xnu_identities = {}
    for rel, (exp_sz, exp_sha) in XNU_SOURCES.items():
        src_p = args.xnu_dir / rel
        require(src_p.is_file() and not src_p.is_symlink(), f"missing pinned XNU file: {src_p}")
        raw = src_p.read_bytes()
        require(len(raw) == exp_sz and sha256_bytes(raw) == exp_sha, f"pinned XNU digest mismatch: {rel}")
        dst_p = staged / rel
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        dst_p.write_bytes(raw)
        xnu_identities[rel] = {"bytes": len(raw), "sha256": exp_sha}

    for patch in (PACGA_PATCH, SOSETTA_PATCH):
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "apply", "--check", str(patch)],
                       cwd=staged, check=True)
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "apply", str(patch)],
                       cwd=staged, check=True)

    # 2. Generate verbatim extracted XNU C unit and compile objects
    extracted_c, extracted_hashes = build_extracted_c(staged)
    extracted_c_path = out / "xnu_extracted.c"
    extracted_c_path.write_text(extracted_c)

    require(args.rust_archive.is_file(), f"missing softfloat libsosetta_rt.a: {args.rust_archive}")
    clang = shutil.which(args.clang) or args.clang
    lld = shutil.which(args.lld) or args.lld
    qemu = shutil.which(args.qemu) or args.qemu

    common_el1 = [
        clang, "--target=aarch64-unknown-none-elf", "-std=c11",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-fno-pie",
        "-mgeneral-regs-only", "-O2", "-Wall", "-Wextra", "-Werror",
        "-DCONFIG_ROUTE_A_SOSETTA_RUST_FFI=1",
        "-I", str(SOSETTA_INCLUDE_DIR),
    ]
    entry_o = out / "entry.o"
    xnu_o = out / "xnu_extracted.o"
    el1_o = out / "guest_el1.o"
    el0_o = out / "guest_el0.o"
    elf = out / "sosetta-xnu-mthread-sleh-probe.elf"

    subprocess.run([clang, "--target=aarch64-unknown-none-elf", "-c", str(HERE / "entry.S"), "-o", str(entry_o)], check=True)
    subprocess.run([*common_el1, "-c", str(extracted_c_path), "-o", str(xnu_o)], check=True)
    subprocess.run([*common_el1, "-DMTHREAD_ROLE_EL1=1", "-c", str(HERE / "guest.c"), "-o", str(el1_o)], check=True)
    subprocess.run([
        clang, "--target=aarch64-unknown-none-elf", "-march=armv8.2-a+fp+simd", "-std=c11",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-fno-pie",
        "-O2", "-Wall", "-Wextra", "-Werror", "-DMTHREAD_ROLE_EL0=1",
        "-I", str(SOSETTA_INCLUDE_DIR),
        "-c", str(HERE / "guest.c"), "-o", str(el0_o),
    ], check=True)

    subprocess.run([
        lld, "-T", str(HERE / "link.ld"), "--gc-sections",
        str(entry_o), str(xnu_o), str(el1_o), str(el0_o), str(args.rust_archive),
        "-o", str(elf),
    ], check=True)

    elf_audit = audit_elf_zero_fp_and_symbols(elf)

    if args.build_only:
        build_only_report = {
            "schema": "route-a-sosetta-xnu-mthread-sleh-build-audit-v1",
            "complete": False,
            "passed": False,
            "runtime_executed": False,
            "xnu_commit": XNU_COMMIT,
            "inputs": {
                "xnu_sources": xnu_identities,
                "pacga_patch": identity(PACGA_PATCH),
                "sosetta_patch": identity(SOSETTA_PATCH),
                "ffi_header": identity(FFI_HEADER),
                "entry_asm": identity(HERE / "entry.S"),
                "guest_c": identity(HERE / "guest.c"),
                "linker_script": identity(HERE / "link.ld"),
                "runner": identity(Path(__file__).resolve()),
                "rust_archive": identity(args.rust_archive),
            },
            "extracted_production_fragments": extracted_hashes,
            "elf_audit": {**elf_audit, "elf": identity(elf)},
        }
        (out / "build-audit.json").write_text(json.dumps(build_only_report, indent=2) + "\n")
        print("BUILD-ONLY AUDIT OK: runtime execution not performed")
        return

    # 3. Execute across requested QEMU CPU models (must be non-empty)
    cpus = parse_cpu_list(args.cpus)
    runs = []
    for cpu in cpus:
        machine = "virt,gic-version=3" if cpu == "cortex-a77" else "virt"
        t0 = time.monotonic()
        proc = subprocess.run(
            [qemu, "-M", machine, "-cpu", cpu, "-m", "64M", "-nic", "none",
             "-display", "none", "-monitor", "none", "-serial", "stdio", "-kernel", str(elf)],
            check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=args.timeout,
        )
        elapsed = round(time.monotonic() - t0, 4)
        payload = json.loads(proc.stdout.decode("utf-8"))
        require(payload["xnu_functions_verbatim"] is True, f"{cpu}: xnu_functions_verbatim false")
        require(payload["el1_hw_fp_disabled"] is True, f"{cpu}: el1_hw_fp_disabled false")
        require(payload["stage1_mmu_enabled"] is True, f"{cpu}: stage1_mmu_enabled false")
        require(payload["el1_secret_intact"] is True, f"{cpu}: el1_secret_intact false")
        require(payload["thread_invariants_intact"] is True, f"{cpu}: thread_invariants_intact false")
        require(payload["checks_total"] == 22 and payload["checks_passed"] == 22 and payload["checks_failed"] == 0,
                f"{cpu}: check failure: {payload}")
        require(payload["cas_mtx_final_depth"] == 0 and payload["cas_mtx_acquires"] >= 2,
                f"{cpu}: cas_mtx imbalance")
        payload["cpu_requested"] = cpu
        payload["machine"] = machine
        payload["elapsed_seconds"] = elapsed
        runs.append(payload)

    require(len(runs) == len(cpus) and len(runs) >= 1, "expected at least one completed QEMU CPU run")
    report = {
        "schema": "route-a-sosetta-xnu-mthread-sleh-probe-v1",
        "complete": True,
        "passed": True,
        "xnu_commit": XNU_COMMIT,
        "os_boot_verified": False,
        "apple_userspace_verified": False,
        "full_xnu_scheduler_boot_verified": False,
        "physical_xnu_boot_verified": False,
        "current_mthread_sleh_rust_ffi_probe_verified": True,
        "current_mthread_dit_ssbs_lifecycle_verified": True,
        "inputs": {
            "xnu_sources": xnu_identities,
            "pacga_patch": identity(PACGA_PATCH),
            "sosetta_patch": identity(SOSETTA_PATCH),
            "ffi_header": identity(FFI_HEADER),
            "entry_asm": identity(HERE / "entry.S"),
            "guest_c": identity(HERE / "guest.c"),
            "linker_script": identity(HERE / "link.ld"),
            "runner": identity(Path(__file__).resolve()),
            "rust_archive": identity(args.rust_archive),
        },
        "extracted_production_fragments": extracted_hashes,
        "elf_audit": {
            **elf_audit,
            "elf": identity(elf),
        },
        "runs": runs,
    }
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"PASS: 22/22 verbatim XNU status.c/sleh.c + Rust FFI checks across {[r['cpu_requested'] for r in runs]}")


if __name__ == "__main__":
    main()
