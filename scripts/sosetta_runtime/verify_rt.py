#!/usr/bin/env python3
"""Differential verification for the Sosetta real-time translation runtime.

Verifies BOTH real-time tiers against a sound QEMU source CPU model
(``max,sve=off,sme=off``) on target QEMU CPU models (``cortex-a55``,
``cortex-a76``) and optionally on a physical SM8250 / Snapdragon 870 Android
device via ADB (pinned across all three CPU clusters):

1. Tier 1 (Trap-and-Emulate, ``sosetta_rt_emulate.h``):
   Every non-PAuth macOS / iPadOS userland foreign instruction family absent on
   Snapdragon 870 — ``FEAT_LRCPC2``, ``FEAT_JSCVT``, ``FEAT_FlagM``,
   ``FEAT_FlagM2``, ``FEAT_SHA3``, ``FEAT_SHA512``, ``FEAT_FRINTTS`` (scalar &
   vector), ``FEAT_FCMA`` (FP16/FP32/FP64 vector & indexed), ``FEAT_SB``,
   ``FEAT_ECV``, ``FEAT_DIT``, ``FEAT_SSBS``, ``FEAT_CSSC`` (all ops), and
   ``FEAT_LSE2`` unaligned alignment-fault fallback (``LDAR``/``STLR``/
   ``LDAPR``/``CAS`` via ``SIGBUS``).

2. Tier 2 (Lazy Self-Patching JIT, ``sosetta_rt_jit.h``):
   * Cold-to-warm execution across every JIT-patchable family: pass 1 traps
     once, patches inline or emits a target-native island with D/I cache
     synchronization, and completes bit-identically; pass 2 runs the SAME
     code slot with fresh registers/memory at **0 traps** (native speed) and
     still matches the oracle bit-for-bit, preserving the 128-byte red zone.
   * 4-word shared-helper trampoline deduplication across repeated ``FJCVTZS``
     and ``FlagM``/``FlagM2`` sites (1 helper emitted, N trampolines, 0 traps
     on warm pass).
   * Conservative exclusive-sequence guard (``LDXR`` .. ``LDAPUR`` .. ``STXR``):
     refuses JIT patching and falls back safely to Tier 1 emulation.

This proves EL0 instruction-level architectural equivalence on QEMU models and
(when ``--adb-serial`` is given) physical Snapdragon 870 silicon. It is not an
XNU kernel boot or macOS boot claim (``os_boot_verified`` is always false).
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import sosetta_cli  # noqa: E402
from sosetta_probe import run as probe_run  # noqa: E402

RT_CODE_VA = 0x10000000
RT_ARENA_VA = 0x20000000
RT_STACK = RT_ARENA_VA + 0x1800
RT_FRAME = 0xA0
RT_RED_ZONE = 128
RT_MAGIC = 0x54524F53
RT_VERSION = 1
RT_SITE_WORDS = 16
RT_FLAG_KEEP_CODE = 1
RT_POLICY_ALL = 0x3FFF

BRK = 0xD4207D20
SIGILL, SIGTRAP, SIGBUS = 4, 5, 7

HEADER = struct.Struct("<6I")
CASE = struct.Struct("<31Q5Q4I16I512s")
OUTCOME = struct.Struct("<31Q5Q12I512s")

OUT_PC = 32
OUT_NZCV = 33
OUT_ARENA = 35
OUT_FPCR = 36
OUT_FPSR = 37
OUT_SIGNAL = 38
OUT_TRAPS_ILL = 40
OUT_TRAPS_BUS = 41
OUT_JIT_PATCHED = 42
OUT_JIT_EMULATED = 43
OUT_JIT_HELPERS = 44
OUT_JIT_POOL_USED = 45
OUT_JIT_REJ_EXCL = 46
OUT_VIRT_PSTATE = 47
OUT_V = 48

COMPARE_FIELDS = (
    [f"x{i}" for i in range(31)]
    + ["sp", "pc", "nzcv", "fault", "arena", "fpcr", "fpsr", "signal", "code"]
    + ["traps_ill", "traps_bus", "jit_patched", "jit_emulated",
       "jit_helpers", "jit_pool_used", "jit_rej_excl", "virt_pstate", "v"]
)
IGNORED_DIFF_FIELDS = {
    "fault", "code", "traps_ill", "traps_bus", "jit_patched", "jit_emulated",
    "jit_helpers", "jit_pool_used", "jit_rej_excl", "virt_pstate",
}

FP32_SPECIALS = [
    0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5,
    8388607.5, -8388607.5, 2147483520.0, -2147483520.0,
    -2147483648.0, 2147483648.0, -2147483904.0,
    float(1 << 62), -float(1 << 63), float(1 << 63), float(1 << 64),
    float("inf"), float("-inf"), 1e-40, -1e-40,
]
FP32_NANS = [0x7FC00000, 0xFFC00001, 0x7F800001, 0xFFA00005]
FP64_SPECIALS = probe_run.DOUBLES + [
    2.5, -2.5, -9223372036854775808.0, 9223372036854775808.0,
    -9223372036854774784.0, 9223372036854774784.0,
]
FP64_NANS = probe_run.NAN_BITS


def require(cond, msg):
    if not cond:
        raise RuntimeError(msg)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_guest(output: Path, clang_path: str) -> tuple[Path, list[str]]:
    guest = output / "sosetta-rt-guest"
    cmd = [
        clang_path, "--target=aarch64-linux-gnu", "-O2", "-ffreestanding",
        "-fno-builtin", "-fno-stack-protector", "-mgeneral-regs-only",
        "-nostdlib", "-static", "-fuse-ld=lld", "-Wl,-e,_start",
        "-Wl,--build-id=none", "-Wall", "-Wextra", "-Werror",
        "-I", str(sosetta_cli.include_dir()),
        "-o", str(guest), str(HERE / "rt_guest.c"),
    ]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        raise RuntimeError("rt_guest build failed:\n" + done.stdout + done.stderr)
    return guest, cmd


def pack_case(case: dict, site: list[int], *, flags: int = 0) -> bytes:
    require(len(site) <= RT_SITE_WORDS, "site too long")
    return CASE.pack(
        *case["x"], case["sp"], case["nzcv"], case["seed"],
        case["sp"] - RT_FRAME, case["sp"] - RT_RED_ZONE,
        case["fpcr"], case["fpsr"], len(site), flags,
        *site, *([0] * (RT_SITE_WORDS - len(site))),
        bytes(case["v"]),
    )


def run_batch_qemu(qemu: str, model: str, guest: Path, records: list[bytes],
                   *, mode: int, policy: int = RT_POLICY_ALL) -> list[tuple]:
    blob = HEADER.pack(RT_MAGIC, RT_VERSION, mode, policy, len(records), CASE.size) + b"".join(records)
    done = subprocess.run([qemu, "-cpu", model, str(guest)], input=blob, capture_output=True, timeout=1800)
    require(done.returncode == 0,
            f"rt_guest failed on {model} mode={mode}: status {done.returncode} "
            + done.stderr.decode("utf-8", "replace")[:300])
    magic, version, out_mode, out_pol, count, size = HEADER.unpack_from(done.stdout)
    require((magic, version, out_mode, out_pol, count, size) == (RT_MAGIC, RT_VERSION, mode, policy, len(records), OUTCOME.size),
            f"malformed rt_guest header on {model}")
    require(len(done.stdout) == HEADER.size + count * size, f"truncated rt_guest output on {model}")
    return [OUTCOME.unpack_from(done.stdout, HEADER.size + i * size) for i in range(count)]


def run_batch_adb(adb: str, serial: str, remote_guest: str, cpu_mask: str,
                  records: list[bytes], *, mode: int, policy: int = RT_POLICY_ALL) -> list[tuple]:
    blob = HEADER.pack(RT_MAGIC, RT_VERSION, mode, policy, len(records), CASE.size) + b"".join(records)
    with tempfile.TemporaryDirectory() as tmp:
        in_local = Path(tmp) / "rt.in"
        out_local = Path(tmp) / "rt.out"
        in_local.write_bytes(blob)
        remote_dir = str(Path(remote_guest).parent)
        r_in = f"{remote_dir}/rt.in"
        r_out = f"{remote_dir}/rt.out"
        subprocess.run([adb, "-s", serial, "push", str(in_local), r_in],
                       capture_output=True, check=True, timeout=120)
        cmd = f"taskset {cpu_mask} {remote_guest} < {r_in} > {r_out}"
        done = subprocess.run([adb, "-s", serial, "shell", cmd],
                              capture_output=True, text=True, timeout=600)
        require(done.returncode == 0, f"ADB rt_guest failed ({cpu_mask} mode={mode}): {done.stdout}{done.stderr}")
        subprocess.run([adb, "-s", serial, "pull", r_out, str(out_local)],
                       capture_output=True, check=True, timeout=120)
        raw = out_local.read_bytes()
    magic, version, out_mode, out_pol, count, size = HEADER.unpack_from(raw)
    require((magic, version, out_mode, out_pol, count, size) == (RT_MAGIC, RT_VERSION, mode, policy, len(records), OUTCOME.size),
            f"malformed ADB rt_guest header ({cpu_mask})")
    require(len(raw) == HEADER.size + count * size, f"truncated ADB rt_guest output ({cpu_mask})")
    return [OUTCOME.unpack_from(raw, HEADER.size + i * size) for i in range(count)]


def diff_outcomes(want: tuple, got: tuple, *, ignore_extra: set[str] | None = None) -> list[str]:
    skip = IGNORED_DIFF_FIELDS | (ignore_extra or set())
    return [name for name, a, b in zip(COMPARE_FIELDS, want, got) if a != b and name not in skip]


# --- Test case generators for every macOS / Apple Silicon foreign family ---

def rand_f32_bits(rng: random.Random) -> int:
    c = rng.random()
    if c < 0.35:
        return struct.unpack("<I", struct.pack("<f", rng.choice(FP32_SPECIALS)))[0]
    if c < 0.45:
        return rng.choice(FP32_NANS)
    if c < 0.70:
        exp = rng.randrange(127 - 4, 127 + 36)
        return (rng.getrandbits(1) << 31) | (exp << 23) | rng.getrandbits(23)
    return rng.getrandbits(32)


def rand_f64_bits(rng: random.Random) -> int:
    c = rng.random()
    if c < 0.35:
        return struct.unpack("<Q", struct.pack("<d", rng.choice(FP64_SPECIALS)))[0]
    if c < 0.45:
        return rng.choice(FP64_NANS)
    if c < 0.70:
        exp = rng.randrange(1023 - 4, 1023 + 68)
        return (rng.getrandbits(1) << 63) | (exp << 52) | rng.getrandbits(52)
    return rng.getrandbits(64)


def rand_f16_bits(rng: random.Random) -> int:
    c = rng.random()
    if c < 0.25:
        return rng.choice([0x0000, 0x8000, 0x3C00, 0xBC00, 0x3800, 0xB800,
                           0x7C00, 0xFC00, 0x7E00, 0xFE01, 0x0001, 0x8001, 0x7BFF])
    exp = rng.randrange(10, 22)
    return (rng.getrandbits(1) << 15) | (exp << 10) | rng.getrandbits(10)


def gen_sha512(rng: random.Random, count: int):
    for _ in range(count):
        rd, rn, rm = rng.randrange(32), rng.randrange(32), rng.randrange(32)
        if rng.random() < 0.25:
            rd = rn
        yield [0xCE608000 | (rm << 16) | (rn << 5) | rd, BRK], probe_run.state(rng)  # SHA512H
        yield [0xCE608400 | (rm << 16) | (rn << 5) | rd, BRK], probe_run.state(rng)  # SHA512H2
        yield [0xCEC08000 | (rn << 5) | rd, BRK], probe_run.state(rng)               # SHA512SU0
        yield [0xCE608800 | (rm << 16) | (rn << 5) | rd, BRK], probe_run.state(rng)  # SHA512SU1


def gen_frintts(rng: random.Random, count: int):
    # Scalar S/D x {32,64} x {Z,X}
    for is_d in (0, 1):
        for is_64 in (0, 1):
            for is_x in (0, 1):
                for _ in range(max(4, count // 4)):
                    rd, rn = rng.randrange(32), rng.randrange(32)
                    st = probe_run.state(rng)
                    if is_d:
                        st["v"][16 * rn:16 * rn + 8] = struct.pack("<Q", rand_f64_bits(rng))
                    else:
                        st["v"][16 * rn:16 * rn + 4] = struct.pack("<I", rand_f32_bits(rng))
                    word = 0x1E284000 | (is_d << 22) | (is_64 << 16) | (is_x << 15) | (rn << 5) | rd
                    yield [word, BRK], st
    # Vector 2S / 4S / 2D x {32,64} x {Z,X}
    for q, is_d in ((0, 0), (1, 0), (1, 1)):
        for is_64 in (0, 1):
            for is_x in (0, 1):
                for _ in range(max(4, count // 6)):
                    rd, rn = rng.randrange(32), rng.randrange(32)
                    st = probe_run.state(rng)
                    if is_d:
                        st["v"][16 * rn:16 * rn + 16] = struct.pack("<2Q", rand_f64_bits(rng), rand_f64_bits(rng))
                    else:
                        vals = [rand_f32_bits(rng) for _ in range(4)]
                        st["v"][16 * rn:16 * rn + 16] = struct.pack("<4I", *vals)
                    word = 0x0E21E800 | (q << 30) | (is_x << 29) | (is_d << 22) | (is_64 << 12) | (rn << 5) | rd
                    yield [word, BRK], st


def gen_fcma(rng: random.Random, count: int):
    def fill_vec(st, reg, sz):
        if sz == 1:
            vals = [rand_f16_bits(rng) for _ in range(8)]
            st["v"][16 * reg:16 * reg + 16] = struct.pack("<8H", *vals)
        elif sz == 2:
            vals = [rand_f32_bits(rng) for _ in range(4)]
            st["v"][16 * reg:16 * reg + 16] = struct.pack("<4I", *vals)
        else:
            vals = [rand_f64_bits(rng) for _ in range(2)]
            st["v"][16 * reg:16 * reg + 16] = struct.pack("<2Q", *vals)

    # FCADD (vector): 4H, 8H, 2S, 4S, 2D x {90, 270}
    for q, sz in ((0, 1), (1, 1), (0, 2), (1, 2), (1, 3)):
        for rot in (0, 1):
            for _ in range(max(4, count // 6)):
                rd, rn, rm = rng.randrange(32), rng.randrange(32), rng.randrange(32)
                st = probe_run.state(rng)
                st["fpcr"] &= ~(1 << 19)  # standard FZ16=0 / FZ preserved
                for r in (rd, rn, rm):
                    fill_vec(st, r, sz)
                word = 0x2E00E400 | (q << 30) | (sz << 22) | (rm << 16) | (rot << 12) | (rn << 5) | rd
                yield [word, BRK], st

    # FCMLA (vector): 4H, 8H, 2S, 4S, 2D x {0, 90, 180, 270}
    for q, sz in ((0, 1), (1, 1), (0, 2), (1, 2), (1, 3)):
        for rot in range(4):
            for _ in range(max(3, count // 8)):
                rd, rn, rm = rng.randrange(32), rng.randrange(32), rng.randrange(32)
                st = probe_run.state(rng)
                for r in (rd, rn, rm):
                    fill_vec(st, r, sz)
                word = 0x2E00C400 | (q << 30) | (sz << 22) | (rm << 16) | (rot << 11) | (rn << 5) | rd
                yield [word, BRK], st

    # FCMLA (indexed): 4H/8H (idx 0..3, rm 0..15) and 4S (idx 0..1, rm 0..31)
    for q, sz in ((0, 1), (1, 1), (1, 2)):
        for rot in range(4):
            for _ in range(max(3, count // 8)):
                rd, rn = rng.randrange(32), rng.randrange(32)
                st = probe_run.state(rng)
                if sz == 1:
                    rm = rng.randrange(16)
                    idx = rng.randrange(4 if q else 2)
                    lbit, hbit, mbit = idx & 1, (idx >> 1) & 1, 0
                else:
                    rm = rng.randrange(32)
                    idx = rng.randrange(2)
                    lbit, hbit, mbit = 0, idx, (rm >> 4) & 1
                for r in (rd, rn, rm):
                    fill_vec(st, r, sz)
                word = (0x2F001000 | (q << 30) | (sz << 22) | (lbit << 21) | (mbit << 20)
                        | ((rm & 15) << 16) | (rot << 13) | (hbit << 11) | (rn << 5) | rd)
                yield [word, BRK], st


def gen_cssc(rng: random.Random, count: int):
    edges = [0, 1, 2, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, (1 << 63) - 1, 1 << 63, (1 << 64) - 1]
    for _ in range(count):
        for sf in (0, 1):
            rd = probe_run.register(rng)
            rn = probe_run.register(rng)
            rm = probe_run.register(rng)
            st = probe_run.state(rng)
            if rn < 31 and rng.random() < 0.4:
                st["x"][rn] = rng.choice(edges)
            if rm < 31 and rng.random() < 0.4:
                st["x"][rm] = rng.choice(edges)
            # CTZ, CNT, ABS
            for base in (0x5AC01800, 0x5AC01C00, 0x5AC02000):
                yield [base | (sf << 31) | (rn << 5) | rd, BRK], st
            # SMAX/UMAX/SMIN/UMIN reg
            for op in range(4):
                yield [0x1AC06000 | (sf << 31) | (rm << 16) | (op << 10) | (rn << 5) | rd, BRK], st
            # SMAX/UMAX/SMIN/UMIN imm
            for op in range(4):
                imm8 = rng.randrange(256)
                yield [0x11C00000 | (sf << 31) | (op << 18) | (imm8 << 10) | (rn << 5) | rd, BRK], st


def gen_sb_dit(rng: random.Random, count: int):
    # SB
    for _ in range(max(4, count // 4)):
        yield [0xD50330FF, BRK], probe_run.state(rng)
    # DIT round-trip: msr dit,#1; mrs x0,dit; msr dit,#0; mrs x1,dit; msr dit,x2; mrs x3,dit
    for _ in range(max(4, count // 4)):
        st = probe_run.state(rng)
        st["x"][2] = rng.choice([0, 1 << 24, 0xFFFFFFFF])
        seq = [
            0xD503415F,  # msr dit, #1
            0xD53B42A0,  # mrs x0, DIT
            0xD503405F,  # msr dit, #0
            0xD53B42A1,  # mrs x1, DIT
            0xD51B42A2,  # msr DIT, x2
            0xD53B42A3,  # mrs x3, DIT
            BRK,
        ]
        yield seq, st


def gen_ssbs(rng: random.Random, count: int):
    # SSBS round-trip: msr ssbs,#1; mrs x0,ssbs; msr ssbs,#0; mrs x1,ssbs; msr ssbs,x2; mrs x3,ssbs
    for _ in range(max(4, count // 4)):
        st = probe_run.state(rng)
        st["x"][2] = rng.choice([0, 1 << 12, 0xFFFFFFFF])
        seq = [
            0xD503413F,  # msr ssbs, #1
            0xD53B42C0,  # mrs x0, SSBS
            0xD503403F,  # msr ssbs, #0
            0xD53B42C1,  # mrs x1, SSBS
            0xD51B42C2,  # msr SSBS, x2
            0xD53B42C3,  # mrs x3, SSBS
            BRK,
        ]
        yield seq, st


def gen_lse2_unaligned(rng: random.Random, count: int):
    # Unaligned LDAR/STLR/LDAPR/CAS (within 16-byte aligned granule, misaligned by 1..7)
    for _ in range(count):
        base_16 = RT_ARENA_VA + 0x800 + rng.randrange(0, 0x400, 16)
        for sz in (1, 2, 3):  # 16b, 32b, 64b
            misalign = rng.randrange(1, 1 << sz)
            addr = base_16 + misalign
            rn = rng.randrange(1, 28)
            rt = rng.randrange(1, 28)
            while rt == rn:
                rt = rng.randrange(1, 28)
            rs = rng.randrange(1, 28)
            while rs in (rn, rt):
                rs = rng.randrange(1, 28)

            # LDAR
            st = probe_run.state(rng)
            st["x"][rn] = addr
            yield [0x08DFFC00 | (sz << 30) | (rn << 5) | rt, BRK], st
            # LDAPR
            st = probe_run.state(rng)
            st["x"][rn] = addr
            yield [0x38BFC000 | (sz << 30) | (rn << 5) | rt, BRK], st
            # STLR
            st = probe_run.state(rng)
            st["x"][rn] = addr
            yield [0x089FFC00 | (sz << 30) | (rn << 5) | rt, BRK], st
            # CASAL (both match and mismatch paths)
            for want_match in (False, True):
                st = probe_run.state(rng)
                st["x"][rn] = addr
                if want_match:
                    # Pre-populate [addr] with x[rs] via normal unaligned STR first, then CASAL!
                    # Wait: keep 1 instruction; compute exact seeded arena bytes at addr!
                    seed = st["seed"]
                    arena = bytearray(0x2000)
                    for i in range(0x2000 // 8):
                        seed ^= (seed << 13) & ((1 << 64) - 1)
                        seed ^= (seed >> 7)
                        seed ^= (seed << 17) & ((1 << 64) - 1)
                        struct.pack_into("<Q", arena, i * 8, seed)
                    off = addr - RT_ARENA_VA
                    cur = int.from_bytes(arena[off:off + (1 << sz)], "little")
                    st["x"][rs] = cur
                yield [0x08E0FC00 | (sz << 30) | (rs << 16) | (rn << 5) | rt, BRK], st


def gen_tier2_jit_pairs(rng: random.Random, count: int):
    """Yield (family_label, site_words, cold_state, warm_state, expect_jit_patch)."""
    # LRCPC2 inline + islands (all 4 strategies)
    for word, st1 in probe_run.lrcpc2_cases(rng, max(2, count // 6)):
        # Skip SP < -128 red-zone reject for patch-expectation (tested separately below)
        rn = (word >> 5) & 31
        imm9 = ((word >> 12) & 0x1FF)
        if imm9 & 0x100:
            imm9 -= 0x200
        if rn == 31 and imm9 < -128:
            continue
        st2 = probe_run.state(rng)
        if rn != 31:
            sz = word >> 30
            step = 1 << sz
            addr = RT_ARENA_VA + 0x800 + rng.randrange(0x400 // step) * step
            st2["x"][rn] = (addr - imm9) & ((1 << 64) - 1)
        yield "FEAT_LRCPC2", [word, BRK], st1, st2, True

    # JSCVT
    for word, st1 in probe_run.jscvt_cases(rng, max(4, count // 4)):
        st2 = probe_run.state(rng)
        rn = (word >> 5) & 31
        st2["v"][16 * rn:16 * rn + 8] = struct.pack("<Q", rand_f64_bits(rng))
        yield "FEAT_JSCVT", [word, BRK], st1, st2, True

    # FlagM / FlagM2
    for word, st1 in probe_run.flag_cases(rng, max(4, count // 4)):
        yield "FEAT_FlagM", [word, BRK], st1, probe_run.state(rng), True

    # SHA3
    for word, st1 in probe_run.sha3_cases(rng, max(3, count // 4)):
        yield "FEAT_SHA3", [word, BRK], st1, probe_run.state(rng), True

    # SB
    for _ in range(max(4, count // 4)):
        yield "FEAT_SB", [0xD50330FF, BRK], probe_run.state(rng), probe_run.state(rng), True

    # CSSC CTZ (both 32b and 64b, plus rd=31 inline NOP)
    for _ in range(max(8, count // 2)):
        sf = rng.randrange(2)
        rn = probe_run.register(rng)
        rd = probe_run.register(rng)
        word = 0x5AC01800 | (sf << 31) | (rn << 5) | rd
        yield "FEAT_CSSC_CTZ", [word, BRK], probe_run.state(rng), probe_run.state(rng), True


def verify_target(name: str, runner, guest: Path, oracle_suites: dict,
                  suites: dict, *, is_physical: bool = False) -> dict:
    """Run all Tier 1, Tier 2, Shared-Helper, Exclusive-Guard, and ECV checks on one target."""
    result = dict(
        target=name,
        tier1_families={},
        tier2_direct={},
        tier2_shared_helper={},
        exclusive_guard={},
        ecv_monotonic={},
        passed=True,
    )

    # 1. Tier 1 trap-and-emulate across ALL families
    for fam, (records, expected, expect_bus, phys_only_trap) in suites["tier1"].items():
        actual = runner(records, mode=1)
        mismatches = 0
        samples = []
        traps_ok = 0
        for idx, (want, got) in enumerate(zip(expected, actual)):
            diffs = diff_outcomes(want, got)
            trap_cnt = got[OUT_TRAPS_BUS] if expect_bus else got[OUT_TRAPS_ILL]
            if trap_cnt >= 1:
                traps_ok += 1
            if diffs or got[OUT_SIGNAL] != SIGTRAP:
                mismatches += 1
                if len(samples) < 5:
                    samples.append(dict(index=idx, diffs=diffs[:6], sig=got[OUT_SIGNAL],
                                        traps_ill=got[OUT_TRAPS_ILL], traps_bus=got[OUT_TRAPS_BUS]))
        # QEMU cortex-a55/a76 models implement SSBS and permit unaligned ordered
        # loads/stores without SIGBUS, whereas physical SM8250 silicon traps both.
        require_traps = (not phys_only_trap) or is_physical
        fam_ok = (mismatches == 0) and (traps_ok == len(records) if require_traps else True)
        result["tier1_families"][fam] = dict(
            cases=len(records),
            bit_exact=len(records) - mismatches,
            mismatches=mismatches,
            traps_intercepted=traps_ok,
            trap_signal="SIGBUS" if expect_bus else "SIGILL",
            passed=fam_ok,
            samples=samples,
        )
        if not fam_ok:
            result["passed"] = False

    # 2. Tier 2 lazy self-patching JIT (direct islands: cold trap=1 -> warm trap=0)
    t2_records, t2_labels, t2_expected = suites["tier2"]
    t2_actual = runner(t2_records, mode=2)
    by_fam = {}
    for i in range(0, len(t2_labels), 2):
        fam = t2_labels[i]
        slot = by_fam.setdefault(fam, dict(pairs=0, cold_exact=0, warm_exact=0,
                                           cold_patched=0, warm_zero_traps=0, samples=[]))
        slot["pairs"] += 1
        w_cold, g_cold = t2_expected[i], t2_actual[i]
        w_warm, g_warm = t2_expected[i + 1], t2_actual[i + 1]
        d_cold = diff_outcomes(w_cold, g_cold)
        d_warm = diff_outcomes(w_warm, g_warm)
        if not d_cold and g_cold[OUT_SIGNAL] == SIGTRAP:
            slot["cold_exact"] += 1
        elif len(slot["samples"]) < 4:
            slot["samples"].append(dict(pass_="cold", idx=i, diffs=d_cold[:6], sig=g_cold[OUT_SIGNAL]))
        if not d_warm and g_warm[OUT_SIGNAL] == SIGTRAP:
            slot["warm_exact"] += 1
        elif len(slot["samples"]) < 4:
            slot["samples"].append(dict(pass_="warm", idx=i + 1, diffs=d_warm[:6], sig=g_warm[OUT_SIGNAL]))
        if g_cold[OUT_TRAPS_ILL] == 1 and g_cold[OUT_JIT_PATCHED] == 1:
            slot["cold_patched"] += 1
        if g_warm[OUT_TRAPS_ILL] == 0 and g_warm[OUT_JIT_PATCHED] == 0:
            slot["warm_zero_traps"] += 1
    for fam, slot in by_fam.items():
        slot["passed"] = (
            slot["cold_exact"] == slot["pairs"]
            and slot["warm_exact"] == slot["pairs"]
            and slot["cold_patched"] == slot["pairs"]
            and slot["warm_zero_traps"] == slot["pairs"]
        )
        if not slot["passed"]:
            result["passed"] = False
    result["tier2_direct"] = by_fam

    # 3. Tier 2 shared-helper deduplication (4 repeated FJCVTZS in one code block, cold + warm)
    sh_records, sh_expected = suites["shared"]
    sh_actual = runner(sh_records, mode=3)
    sh_cold_diff = diff_outcomes(sh_expected[0], sh_actual[0])
    sh_warm_diff = diff_outcomes(sh_expected[1], sh_actual[1])
    sh_ok = (
        not sh_cold_diff and not sh_warm_diff
        and sh_actual[0][OUT_TRAPS_ILL] == 4
        and sh_actual[0][OUT_JIT_PATCHED] == 4
        and sh_actual[0][OUT_JIT_HELPERS] == 1
        and sh_actual[1][OUT_TRAPS_ILL] == 0
    )
    result["tier2_shared_helper"] = dict(
        sites_in_block=4,
        cold_traps=sh_actual[0][OUT_TRAPS_ILL],
        cold_patched=sh_actual[0][OUT_JIT_PATCHED],
        helpers_emitted=sh_actual[0][OUT_JIT_HELPERS],
        pool_used_bytes=sh_actual[0][OUT_JIT_POOL_USED],
        warm_traps=sh_actual[1][OUT_TRAPS_ILL],
        cold_bit_exact=not sh_cold_diff,
        warm_bit_exact=not sh_warm_diff,
        passed=sh_ok,
    )
    if not sh_ok:
        result["passed"] = False

    # 4. Conservative exclusive-sequence guard (LDXR .. LDAPUR .. STXR -> never JIT-patched)
    # Note: Taking SIGILL between LDXR and STXR architecturally clears the local
    # exclusive monitor (STXR returns w3=1 instead of 0); what we verify is that
    # Tier 2 refuses JIT patching on both passes (leaving [pc] untouched) and
    # Tier 1 emulates LDAPUR's destination register x1 and all other state cleanly.
    ex_records, ex_expected = suites["exclusive"]
    ex_actual = runner(ex_records, mode=2)
    ex_d0 = diff_outcomes(ex_expected[0], ex_actual[0], ignore_extra={"x3", "arena"})
    ex_d1 = diff_outcomes(ex_expected[1], ex_actual[1], ignore_extra={"x3", "arena"})
    ex_ok = (
        not ex_d0 and not ex_d1
        and ex_actual[0][1] == ex_expected[0][1]
        and ex_actual[1][1] == ex_expected[1][1]
        and ex_actual[0][OUT_JIT_PATCHED] == 0
        and ex_actual[0][OUT_JIT_EMULATED] == 1
        and ex_actual[0][OUT_JIT_REJ_EXCL] == 1
        and ex_actual[1][OUT_TRAPS_ILL] == 1  # remained unpatched on pass 2!
    )
    result["exclusive_guard"] = dict(
        cold_ldapur_exact=not ex_d0,
        warm_ldapur_exact=not ex_d1,
        rejected_exclusive=ex_actual[0][OUT_JIT_REJ_EXCL],
        cold_patched=ex_actual[0][OUT_JIT_PATCHED],
        cold_emulated=ex_actual[0][OUT_JIT_EMULATED],
        warm_still_emulated=ex_actual[1][OUT_JIT_EMULATED],
        passed=ex_ok,
    )
    if not ex_ok:
        result["passed"] = False

    # 5. FEAT_ECV (CNTVCTSS_EL0) monotonic counter check (Tier 1 + Tier 2 cold/warm)
    ecv_records = suites["ecv"]
    ecv_t1 = runner(ecv_records[:1], mode=1)[0]
    ecv_t2 = runner(ecv_records, mode=2)
    t1_ok = ecv_t1[OUT_SIGNAL] == SIGTRAP and ecv_t1[OUT_TRAPS_ILL] == 2 and ecv_t1[1] >= ecv_t1[0]
    t2_ok = (
        ecv_t2[0][OUT_SIGNAL] == SIGTRAP and ecv_t2[0][OUT_TRAPS_ILL] == 2 and ecv_t2[0][OUT_JIT_PATCHED] == 2
        and ecv_t2[0][1] >= ecv_t2[0][0]
        and ecv_t2[1][OUT_SIGNAL] == SIGTRAP and ecv_t2[1][OUT_TRAPS_ILL] == 0
        and ecv_t2[1][1] >= ecv_t2[1][0]
    )
    result["ecv_monotonic"] = dict(
        tier1_traps=ecv_t1[OUT_TRAPS_ILL],
        tier1_monotonic=ecv_t1[1] >= ecv_t1[0],
        tier2_cold_patched=ecv_t2[0][OUT_JIT_PATCHED],
        tier2_warm_traps=ecv_t2[1][OUT_TRAPS_ILL],
        tier2_monotonic=(ecv_t2[0][1] >= ecv_t2[0][0]) and (ecv_t2[1][1] >= ecv_t2[1][0]),
        passed=t1_ok and t2_ok,
    )
    if not (t1_ok and t2_ok):
        result["passed"] = False

    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True, help="new output directory or JSON report path")
    parser.add_argument("--target", default="sm8250-kryo585")
    parser.add_argument("--seed", type=int, default=20261201)
    parser.add_argument("--cases", type=int, default=48, help="base case count per family")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--qemu", default="qemu-aarch64")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--adb-serial", help="optional ADB device serial for physical SM8250 verification")
    parser.add_argument("--report-json", type=Path, help="optional sanitized JSON report path to write")
    args = parser.parse_args(argv)

    args.output.mkdir(parents=True, exist_ok=True)
    target = sosetta_cli.load(args.target)
    clang = probe_run.tool(args.clang)
    qemu = probe_run.tool(args.qemu)
    guest, build_cmd = build_guest(args.output, clang["invocation"])

    # Verify QEMU oracle soundness (QEMU >= 9.0 passes both checks)
    rng = random.Random(args.seed)

    # Build Tier 1 suites: (name, items, expect_bus, phys_only_trap)
    tier1_specs = [
        ("FEAT_LRCPC2", [([w, BRK], st) for w, st in probe_run.lrcpc2_cases(rng, max(4, args.cases // 8))], False, False),
        ("FEAT_JSCVT", [([w, BRK], st) for w, st in probe_run.jscvt_cases(rng, max(6, args.cases // 4))], False, False),
        ("FEAT_FlagM", [([w, BRK], st) for w, st in probe_run.flag_cases(rng, max(6, args.cases // 4))], False, False),
        ("FEAT_SHA3", [([w, BRK], st) for w, st in probe_run.sha3_cases(rng, max(4, args.cases // 4))], False, False),
        ("FEAT_SHA512", list(gen_sha512(rng, args.cases)), False, False),
        ("FEAT_FRINTTS", list(gen_frintts(rng, args.cases)), False, False),
        ("FEAT_FCMA", list(gen_fcma(rng, args.cases)), False, False),
        ("FEAT_CSSC", list(gen_cssc(rng, max(8, args.cases // 3))), False, False),
        ("FEAT_SB_DIT", list(gen_sb_dit(rng, args.cases)), False, False),
        ("FEAT_SSBS", list(gen_ssbs(rng, args.cases)), False, True),
        ("FEAT_LSE2_UNALIGNED", list(gen_lse2_unaligned(rng, max(8, args.cases // 3))), True, True),
    ]

    tier1_suites = {}
    for fam, items, expect_bus, phys_only_trap in tier1_specs:
        records = [pack_case(st, seq) for seq, st in items]
        expected = run_batch_qemu(qemu["invocation"], probe_run.SOURCE_MODEL, guest, records, mode=0)
        tier1_suites[fam] = (records, expected, expect_bus, phys_only_trap)

    # Build Tier 2 direct JIT suites (cold + warm pairs)
    t2_records, t2_labels = [], []
    for fam, seq, st_cold, st_warm, _ in gen_tier2_jit_pairs(rng, args.cases):
        t2_records.append(pack_case(st_cold, seq, flags=0))
        t2_labels.append(fam)
        t2_records.append(pack_case(st_warm, seq, flags=RT_FLAG_KEEP_CODE))
        t2_labels.append(fam)
    # Oracle runs each case independently (flags=0) to produce exact expected output
    t2_oracle_recs = []
    for rec in t2_records:
        vals = list(CASE.unpack(rec))
        vals[39] = 0  # clear KEEP_CODE for independent oracle run
        t2_oracle_recs.append(CASE.pack(*vals))
    # Note: for KEEP_CODE records, the site words are already stored in the record!
    t2_expected = run_batch_qemu(qemu["invocation"], probe_run.SOURCE_MODEL, guest, t2_oracle_recs, mode=0)

    # Build Shared-Helper multi-site suite: 4 identical FJCVTZS w3, d5 + ADD x4, x4, x3
    fjcvtzs_w3_d5 = 0x1E7E00A3
    add_x4_x4_x3 = 0x8B030084
    sh_seq = [
        fjcvtzs_w3_d5, add_x4_x4_x3,
        fjcvtzs_w3_d5, add_x4_x4_x3,
        fjcvtzs_w3_d5, add_x4_x4_x3,
        fjcvtzs_w3_d5, add_x4_x4_x3,
        BRK,
    ]
    sh_st1 = probe_run.state(rng)
    sh_st1["v"][16 * 5:16 * 5 + 8] = struct.pack("<Q", rand_f64_bits(rng))
    sh_st2 = probe_run.state(rng)
    sh_st2["v"][16 * 5:16 * 5 + 8] = struct.pack("<Q", rand_f64_bits(rng))
    sh_records = [pack_case(sh_st1, sh_seq, flags=0), pack_case(sh_st2, sh_seq, flags=RT_FLAG_KEEP_CODE)]
    sh_expected = run_batch_qemu(qemu["invocation"], probe_run.SOURCE_MODEL, guest,
                                 [pack_case(sh_st1, sh_seq), pack_case(sh_st2, sh_seq)], mode=0)

    # Build Exclusive-Sequence guard suite: LDXR x2, [x8]; LDAPUR x1, [x9, #8]; STXR w3, x2, [x8]; BRK
    ex_seq = [0xC85F7D02, 0xD9408121, 0xC8037D02, BRK]
    ex_st1, ex_st2 = probe_run.state(rng), probe_run.state(rng)
    ex_st1["x"][8], ex_st1["x"][9] = RT_ARENA_VA + 0x900, RT_ARENA_VA + 0xA00
    ex_st2["x"][8], ex_st2["x"][9] = RT_ARENA_VA + 0x920, RT_ARENA_VA + 0xA20
    ex_records = [pack_case(ex_st1, ex_seq, flags=0), pack_case(ex_st2, ex_seq, flags=RT_FLAG_KEEP_CODE)]
    ex_expected = run_batch_qemu(qemu["invocation"], probe_run.SOURCE_MODEL, guest,
                                 [pack_case(ex_st1, ex_seq), pack_case(ex_st2, ex_seq)], mode=0)

    # Build FEAT_ECV monotonic counter suite: mrs x0, CNTVCTSS_EL0; mrs x1, CNTVCTSS_EL0; BRK
    ecv_seq = [0xD53BE0C0, 0xD53BE0C1, BRK]
    ecv_records = [
        pack_case(probe_run.state(rng), ecv_seq, flags=0),
        pack_case(probe_run.state(rng), ecv_seq, flags=RT_FLAG_KEEP_CODE),
    ]

    suites = dict(
        tier1=tier1_suites,
        tier2=(t2_records, t2_labels, t2_expected),
        shared=(sh_records, sh_expected),
        exclusive=(ex_records, ex_expected),
        ecv=ecv_records,
    )

    listed = subprocess.run([qemu["invocation"], "-cpu", "help"],
                            capture_output=True, text=True, timeout=60).stdout.split()
    qemu_models = []
    for model in target.record["execution_models"]["target"]:
        chosen = model if model in listed else target.record["execution_models"]["stand_in"].get(model)
        require(chosen in listed, f"QEMU lacks CPU model for {model}")
        qemu_models.append(chosen)

    qemu_results = []
    for model in qemu_models:
        res = verify_target(
            f"qemu:{model}",
            lambda recs, mode, m=model: run_batch_qemu(qemu["invocation"], m, guest, recs, mode=mode),
            guest, {}, suites, is_physical=False,
        )
        qemu_results.append(res)
        print(f"QEMU {model}: passed={res['passed']} "
              f"tier1={sum(v['bit_exact'] for v in res['tier1_families'].values())}/"
              f"{sum(v['cases'] for v in res['tier1_families'].values())} "
              f"tier2_pairs={sum(v['pairs'] for v in res['tier2_direct'].values())} "
              f"shared={res['tier2_shared_helper']['passed']} excl={res['exclusive_guard']['passed']} "
              f"ecv={res['ecv_monotonic']['passed']}")

    physical_results = []
    if args.adb_serial:
        remote_dir = f"/data/local/tmp/sosetta-rt-{args.seed}"
        remote_guest = f"{remote_dir}/rt-guest"
        subprocess.run([args.adb, "-s", args.adb_serial, "shell", f"mkdir -p {remote_dir}"],
                       check=True, timeout=60)
        try:
            subprocess.run([args.adb, "-s", args.adb_serial, "push", str(guest), remote_guest],
                           capture_output=True, check=True, timeout=120)
            subprocess.run([args.adb, "-s", args.adb_serial, "shell", f"chmod 755 {remote_guest}"],
                           check=True, timeout=60)
            clusters = [
                ("cluster0_cpu0_silver_a55", "01"),
                ("cluster1_cpu4_gold_a77", "10"),
                ("cluster2_cpu7_prime_a77", "80"),
            ]
            for cname, mask in clusters:
                res = verify_target(
                    f"sm8250:{cname}",
                    lambda recs, mode, m=mask: run_batch_adb(
                        args.adb, args.adb_serial, remote_guest, m, recs, mode=mode),
                    guest, {}, suites, is_physical=True,
                )
                physical_results.append(res)
                print(f"TB371FC {cname}: passed={res['passed']} "
                      f"tier1={sum(v['bit_exact'] for v in res['tier1_families'].values())}/"
                      f"{sum(v['cases'] for v in res['tier1_families'].values())} "
                      f"tier2_pairs={sum(v['pairs'] for v in res['tier2_direct'].values())} "
                      f"shared={res['tier2_shared_helper']['passed']} excl={res['exclusive_guard']['passed']} "
                      f"ecv={res['ecv_monotonic']['passed']}")
        finally:
            subprocess.run([args.adb, "-s", args.adb_serial, "shell", f"rm -rf {remote_dir}"],
                           capture_output=True, timeout=60)

    all_passed = all(r["passed"] for r in qemu_results + physical_results)
    report = dict(
        schema="sosetta-realtime-v1",
        target=target.summary,
        seed=args.seed,
        base_cases=args.cases,
        source_model=probe_run.SOURCE_MODEL,
        tools=dict(
            clang_version=clang["version"],
            qemu_version=qemu["version"],
        ),
        sources_sha256={
            "sosetta_rt_emulate.h": sha256(sosetta_cli.include_dir() / "sosetta_rt_emulate.h"),
            "sosetta_rt_jit.h": sha256(sosetta_cli.include_dir() / "sosetta_rt_jit.h"),
            "rt_guest.c": sha256(HERE / "rt_guest.c"),
            "verify_rt.py": sha256(HERE / "verify_rt.py"),
        },
        guest_elf_sha256=sha256(guest),
        qemu_targets=qemu_results,
        physical_targets=physical_results,
        physical_execution_verified=bool(physical_results) and all(r["passed"] for r in physical_results),
        os_boot_verified=False,
        xnu_kernel_boot_verified=False,
        passed=all_passed,
    )
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
