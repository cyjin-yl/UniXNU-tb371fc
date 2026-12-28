#!/usr/bin/env python3
"""Execute every Sosetta lowering against the instruction it replaces.

Each case runs twice from one fully specified state (x0-x30, SP, NZCV, V0-V31,
FPCR, FPSR and a memory arena):

* the original instruction on a QEMU user-mode CPU that implements it;
* the exact site and island words the translator emits, on CPU models whose
  instruction-set ID registers match the target's cores.

The two resulting states must be identical, including the 128-byte red zone
below SP. The original must also raise SIGILL on every target model, which
confirms from a second implementation that the instruction is foreign there.

This is evidence about QEMU's CPU models. It is not an execution on the
physical SoC and says nothing about an operating-system boot.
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

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import sosetta_cli                                              # noqa: E402

CODE_VA, ISLAND_OFF, ARENA_VA, ARENA_BYTES = 0x10000000, 0x1000, 0x20000000, 0x2000
SITE_WORDS, ISLAND_WORDS = 4, 60
STACK = ARENA_VA + 0x1800
BRK = 0xD4207D20
CASE = struct.Struct("<31Q5Q4I4I60I512s")
OUTCOME = struct.Struct("<31Q5Q4I512s")
MAGIC = 0x45534F53
SIGILL, SIGTRAP = 4, 5
PC, NZCV, FPSR, SIGNAL = 32, 33, 37, 38           # positions in an unpacked outcome
FPSR_BITS = (1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 1 << 7, 1 << 27)
SOURCE_MODEL = "max,sve=off,sme=off"     # the frame's FPSIMD record is authoritative only without SVE
# A lowering that borrows stack first moves SP down by FRAME and leaves the
# RED_ZONE below the original SP untouched (sosetta-core rules.rs). The guest
# checks both bounds; lowerings() holds every borrowed size to FRAME.
FRAME, RED_ZONE = 0xA0, 128


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tool(name):
    path = shutil.which(name)
    require(path, f"required tool not found: {name}")
    version = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=60).stdout
    resolved = str(Path(path).resolve())
    return dict(invocation=path, resolved=resolved, sha256=sha256(resolved),
                version=version.splitlines()[0] if version else "")


def lowerings(words, target):
    """The Rust translator's row for each word, its island placed for a site at CODE_VA."""
    rows = sosetta_cli.lower(words, target=target, site_va=CODE_VA, pool_va=CODE_VA + ISLAND_OFF,
                             pool_bytes=4 * ISLAND_WORDS)
    for row in rows:
        borrowed = (row.get("lowering") or {}).get("stack_bytes", 0)
        require(borrowed in (0, FRAME), f"lowering of {row['word']:#010x} borrows {borrowed} bytes, not {FRAME}")
    return rows


def placed(row):
    """Site and island words that execute one lowering row in the guest."""
    lowering = row["lowering"]
    if lowering["kind"] == "inline":
        return [lowering["words"][0], BRK], ()
    return [row["island"]["site_word"], BRK], row["island"]["words"]


def state(rng):
    return dict(x=[rng.getrandbits(64) for _ in range(31)], sp=STACK, nzcv=rng.randrange(16),
                seed=rng.getrandbits(64) | 1, v=bytearray(rng.randbytes(512)),
                fpcr=rng.randrange(4) << 22 | rng.getrandbits(1) << 24 | rng.getrandbits(1) << 25,
                fpsr=sum(bit for bit in FPSR_BITS if rng.getrandbits(1)))


def register(rng, special=(31,), weight=0.2):
    return rng.choice(special) if rng.random() < weight else rng.randrange(31)


def lrcpc2_cases(rng, count):
    forms = [(size, opc) for size in range(4) for opc in range(4)
             if not (opc == 2 and size == 3) and not (opc == 3 and size >= 2)]
    for size, opc in forms:
        for _ in range(count):
            rn, rt = register(rng), register(rng)
            if rng.random() < 0.15:
                rt = rn
            step = 1 << size
            if rn == 31:
                offset = rng.randrange(-128 // step, 255 // step + 1) * step
            else:
                offset = 0 if rng.random() < 0.1 else rng.randrange(-256, 256)
            word = size << 30 | 0x19000000 | opc << 22 | (offset & 0x1FF) << 12 | rn << 5 | rt
            case = state(rng)
            if rn != 31:
                # Ordered accesses must be naturally aligned without FEAT_LSE2.
                address = ARENA_VA + 0x800 + rng.randrange(0x400 // step) * step
                case["x"][rn] = (address - offset) & (2 ** 64 - 1)
            yield word, case


DOUBLES = [0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, -1.5, 2147483647.0, 2147483648.0, -2147483648.0,
           -2147483649.0, 2147483647.5, -2147483648.5, 4294967295.0, 4294967296.0, 4294967295.5,
           -4294967296.0, 2.0 ** 52, 2.0 ** 53, -(2.0 ** 53), 2.0 ** 62, 2.0 ** 63, -(2.0 ** 63),
           2.0 ** 64, 2.0 ** 83, -(2.0 ** 83), 2.0 ** 84, 2.0 ** 100, 1e300, -1e300,
           float("inf"), float("-inf"), 5e-324, -5e-324, 2.2250738585072009e-308]
NAN_BITS = [0x7FF8000000000000, 0xFFF8000000000001, 0x7FF0000000000001, 0xFFF4000000000000]


def jscvt_input(rng):
    """Bits of a double for FJCVTZS: boundary values, NaNs, integers beyond int32 and random fractions."""
    choice = rng.random()
    if choice < 0.15:
        return struct.unpack("<Q", struct.pack("<d", rng.choice(DOUBLES)))[0]
    if choice < 0.2:
        return rng.choice(NAN_BITS)
    if choice < 0.4:
        return rng.getrandbits(64)
    if choice < 0.6:    # an exact integer, often outside int32
        value = float(rng.randrange(-(1 << rng.randrange(1, 70)), 1 << rng.randrange(1, 70)))
        return struct.unpack("<Q", struct.pack("<d", value))[0]
    exponent = rng.randrange(1023 - 6, 1023 + 92)
    return rng.getrandbits(1) << 63 | exponent << 52 | rng.getrandbits(52)


def jscvt_cases(rng, count):
    for _ in range(count * 12):
        rd, rn = register(rng), rng.randrange(32)
        case = state(rng)
        case["v"][16 * rn:16 * rn + 8] = struct.pack("<Q", jscvt_input(rng))
        yield 0x1E7E0000 | rn << 5 | rd, case


def flag_cases(rng, count):
    for word in (0xD500403F, 0xD500405F, 0xD500401F):       # XAFLAG, AXFLAG, CFINV
        for nzcv in range(16):
            for _ in range(max(1, count // 16)):
                yield word, dict(state(rng), nzcv=nzcv)
    for _ in range(count * 4):
        rn, mask = register(rng), rng.randrange(16)
        yield 0xBA000400 | rng.randrange(64) << 15 | rn << 5 | mask, state(rng)
    for _ in range(count * 4):
        rn, case = register(rng), state(rng)
        if rn != 31 and rng.random() < 0.5:
            case["x"][rn] = rng.choice((0, 0x80, 0x100, 0x180, 0x8000, 0x10000, 0x18000, 0xFF, 0xFFFF,
                                        0x7F, 0x7FFF)) | rng.getrandbits(32) << 32
        yield 0x3A00080D | rng.getrandbits(1) << 14 | rn << 5, case


def sha3_cases(rng, count):
    def vector():
        return rng.randrange(4) if rng.random() < 0.5 else rng.randrange(32)

    for _ in range(count * 4):
        rd, rn, rm, ra = vector(), vector(), vector(), vector()
        yield 0xCE000000 | rm << 16 | ra << 10 | rn << 5 | rd, state(rng)          # EOR3
        yield 0xCE200000 | rm << 16 | ra << 10 | rn << 5 | rd, state(rng)          # BCAX
        yield 0xCE608C00 | rm << 16 | rn << 5 | rd, state(rng)                     # RAX1
        rotate = 0 if rng.random() < 0.05 else rng.randrange(64)
        yield 0xCE800000 | rm << 16 | rotate << 10 | rn << 5 | rd, state(rng)      # XAR


def frintts_cases(rng, count):
    """Exercise every format and rounding mode, including mixed exception lanes."""
    for vector, q, d in ((False, 0, 0), (False, 0, 1), (True, 0, 0), (True, 1, 0), (True, 1, 1)):
        width = 8 if d else 4
        for wide in (0, 1):
            limit = 2.0 ** (63 if wide else 31)
            points = [0.0, -0.0, 0.5, -0.5, 1.5, -1.5, float("inf"), float("-inf")]
            points += [sign * (limit + delta) for sign in (-1, 1) for delta in (-0.75, -0.5, 0, 0.25, 0.75)]
            bits = [int.from_bytes(struct.pack("<d" if d else "<f", v), "little") for v in points]
            bits += [1, (1 << (width * 8 - 1)) | 1]
            bits += NAN_BITS if d else [0x7fc00000, 0xffc00001, 0x7f800001, 0xff800001]
            for current in (0, 1):
                base = (0x0E21E800 | q << 30 | current << 29 | wide << 12 if vector
                        else 0x1E284000 | wide << 16 | current << 15)
                for i in range(count):
                    rn = register(rng, (29, 30, 31))
                    rd = rn if i % 3 == 0 else register(rng, (29, 30, 31))
                    case = state(rng)
                    if i < 4 * len(bits):
                        case["fpcr"] = (i & 3) << 22 | (case["fpcr"] & 0x03000000)
                        case["fpsr"] = 0
                        for lane in range((16 if q else 8) // width if vector else 1):
                            off = 16 * rn + lane * width
                            value = bits[(i // 4 + lane * 7) % len(bits)]
                            case["v"][off:off + width] = value.to_bytes(width, "little")
                    yield base | d << 22 | rn << 5 | rd, case


def fcma_cases(rng, count):
    """Paired lanes, repeated operands and collisions with spill registers."""
    for q, size in ((0, 1), (1, 1), (0, 2), (1, 2), (1, 3)):
        forms = [0x2E00E400 | rot << 12 for rot in range(2)]
        forms += [0x2E00C400 | rot << 11 for rot in range(4)]
        if size == 1 or (size == 2 and q):
            for lane in range((4 if q else 2) if size == 1 else 2):
                index = ((lane & 1) << 21 | (lane >> 1) << 11) if size == 1 else lane << 11
                forms += [0x2F001000 | rot << 13 | index for rot in range(4)]
        for form in forms:
            for i in range(count):
                rm = rng.randrange(32)
                rd = rng.randrange(32)
                rn = rng.randrange(32)
                if i % 6 == 0:
                    rd = rn = rm = 31
                elif i % 6 == 1:
                    rd, rn, rm = 31, 30, 29
                elif i % 6 == 2:
                    rd = rn
                elif i % 6 == 3:
                    rd = rm
                case = state(rng)
                if i % 2 == 0:
                    case["fpsr"] = 0
                if i % 5 < 2:
                    width = 1 << size
                    sign = 1 << (width * 8 - 1)
                    inf = {1: 0x7C00, 2: 0x7F800000, 3: 0x7FF0000000000000}[size]
                    bits = (0, 1, inf - 1, inf, inf + 1, inf + 3, sign - 1)
                    for reg in (rd, rn, rm):
                        for off in range(reg * 16, (reg + 1) * 16, width):
                            val = rng.choice(bits) | rng.choice((0, sign))
                            case["v"][off:off + width] = val.to_bytes(width, "little")
                yield form | q << 30 | size << 22 | rm << 16 | rn << 5 | rd, case


FAMILIES = (("FEAT_LRCPC2", lrcpc2_cases), ("FEAT_JSCVT", jscvt_cases),
            ("FEAT_FlagM", flag_cases), ("FEAT_SHA3", sha3_cases),
            ("FEAT_FRINTTS", frintts_cases), ("FEAT_FCMA", fcma_cases))


def oracle_checks(qemu, guest):
    """Known defects of older QEMU releases in the instructions used as the oracle.

    The architecture, not the emulator, defines the original instruction. These
    cases are tested on the source model before it is trusted:

    * LDAPUR/STLUR take a signed 9-bit offset (Arm DDI 0602). QEMU 8.2 decodes
      it unsigned; later releases use ``imm:s9`` in target/arm/tcg/a64.decode.
    * FJCVTZS clears Z when FPCR.FZ flushes a nonzero denormal input
      (FPToFixedJS in Arm DDI 0487). QEMU 8.2 sets Z for that input.
    * Indexed FCMLA.4H must ignore the high halves of Rd and Rn. QEMU
      8.2 accumulates FP exceptions from those inactive lanes as well.
    """
    rng = random.Random(1)
    case = state(rng)
    case["x"][8] = ARENA_VA + 0xA00
    loads = [pack(case, [0x19400000 | (-75 & 0x1FF) << 12 | 8 << 5 | 28, BRK]),     # ldapurb w28, [x8, #-75]
             pack(case, [0x38400000 | (-75 & 0x1FF) << 12 | 8 << 5 | 28, BRK])]     # ldurb   w28, [x8, #-75]
    acquire, plain = execute(qemu, SOURCE_MODEL, guest, loads)
    flushed = dict(state(rng), fpcr=1 << 24)
    flushed["v"][16 * 5:16 * 5 + 8] = struct.pack("<Q", 1)
    converted, = execute(qemu, SOURCE_MODEL, guest, [pack(flushed, [0x1E7E00A3, BRK])])
    # Only the inactive half contains a signaling NaN. All active inputs
    # are zero and all lanes of the result must be zero.
    inactive = dict(state(rng), fpcr=0, fpsr=0, v=bytearray(512))
    struct.pack_into("<H", inactive["v"], 16 + 8, 0x7C01)
    probe, = execute(qemu, SOURCE_MODEL, guest, [pack(inactive, [0x2F421020, BRK])])
    require(probe[SIGNAL] == SIGTRAP and probe[PC] == CODE_VA + 4 and
            probe[-1][:16] == bytes(16) and probe[FPSR] in (0, 1),
            "unexpected indexed FCMLA.4H oracle result")
    return dict(fcmla_4h_inactive_lanes=probe[FPSR] == 0,
                ldapur_signed_offset=acquire[28] == plain[28],
                fjcvtzs_flushed_denormal_clears_z=not converted[NZCV] & 0b0100)


def check_indexed_fpsr(qemu, guest, words, originals, expected):
    """Use identical active pairs twice to obtain the cumulative flags.

    The second source execution repeats the low halves of Rd and Rn in
    the ignored lanes. The indexed multiplier always selects a low pair,
    even with aliases. Repeating an active operation is idempotent for
    cumulative flags. Never change an input on the target, or replace any
    other field of the original source result.
    """
    indices, mirrored = [], []
    for i, word in enumerate(words):
        if word & 0xFFC09C00 != 0x2F401000:  # indexed .4h, H=0
            continue
        record = CASE.unpack(originals[i])
        v = bytearray(record[-1])
        for reg in (word & 31, word >> 5 & 31):
            offset = 16 * reg
            v[offset + 8:offset + 16] = v[offset:offset + 8]
        indices.append(i)
        mirrored.append(CASE.pack(*record[:-1], bytes(v)))
    require(indices, "no indexed FCMLA.4H controls")
    differences = []
    for i, check in zip(indices, execute(qemu, SOURCE_MODEL, guest, mirrored)):
        original = expected[i]
        rd = (words[i] & 31) * 16
        require(check[SIGNAL] == SIGTRAP and check[PC] == CODE_VA + 4 and
                original[-1][rd:rd + 16] == check[-1][rd:rd + 16] and
                original[FPSR] & check[FPSR] == check[FPSR],
                "inconsistent FCMLA.4H source controls")
        if original[FPSR] != check[FPSR]:
            differences.append(i)
            expected[i] = original[:FPSR] + (check[FPSR],) + original[FPSR + 1:]
    return len(indices), differences


def reference(feature, word, case, oracle):
    """The instruction executed on the source model, or None to skip the case.

    With a sound oracle this is always the original. Where the source model is
    known to mis-execute it, LDAPUR/STLUR fall back to the unordered LDUR/STUR
    form, which moves the same data to and from the same address, and the
    FJCVTZS flushed-denormal input has no substitute and is not compared.
    """
    if feature == "FEAT_LRCPC2" and not oracle["ldapur_signed_offset"] and word >> 20 & 1:
        return word & 0xC0DFFFFF | 0x38000000, "unordered_form_for_negative_offset"
    if feature == "FEAT_JSCVT" and not oracle["fjcvtzs_flushed_denormal_clears_z"]:
        bits = struct.unpack_from("<Q", case["v"], 16 * (word >> 5 & 31))[0]
        if case["fpcr"] >> 24 & 1 and not bits >> 52 & 0x7FF and bits & (1 << 52) - 1:
            return None, "flushed_denormal_input"
    return word, None


def pack(case, site, island=()):
    require(len(site) <= SITE_WORDS and len(island) <= ISLAND_WORDS, "case code does not fit the guest")
    return CASE.pack(*case["x"], case["sp"], case["nzcv"], case["seed"],
                     case["sp"] - FRAME, case["sp"] - RED_ZONE,
                     case["fpcr"], case["fpsr"], len(site), len(island),
                     *site, *([0] * (SITE_WORDS - len(site))),
                     *island, *([0] * (ISLAND_WORDS - len(island))), bytes(case["v"]))


def execute(qemu, model, guest, records):
    blob = struct.pack("<4I", MAGIC, 1, len(records), CASE.size) + b"".join(records)
    done = subprocess.run([qemu, "-cpu", model, str(guest)], input=blob, capture_output=True, timeout=1800)
    require(done.returncode == 0, f"guest failed on {model}: status {done.returncode} "
            + done.stderr.decode("utf-8", "replace")[:300])
    magic, version, count, size = struct.unpack_from("<4I", done.stdout)
    require((magic, version, count, size) == (MAGIC, 1, len(records), OUTCOME.size) and
            len(done.stdout) == 16 + count * size, f"malformed guest output on {model}")
    return [OUTCOME.unpack_from(done.stdout, 16 + index * size) for index in range(count)]


FIELDS = ([f"x{index}" for index in range(31)] + ["sp", "pc", "nzcv", "fault", "arena", "fpcr", "fpsr",
                                                  "signal", "code", "v"])


def difference(expected, actual):
    return [name for name, a, b in zip(FIELDS, expected, actual) if a != b and name not in ("fault", "code")]


def build(output, clang):
    guest = output / "sosetta-guest"
    command = [clang["invocation"], "--target=aarch64-linux-gnu", "-O1", "-ffreestanding", "-fno-builtin",
               "-fno-stack-protector", "-mgeneral-regs-only", "-nostdlib", "-static", "-fuse-ld=lld",
               "-Wl,-e,_start", "-Wl,--build-id=none", "-Wall", "-Wextra", "-Werror",
               "-o", str(guest), str(HERE / "guest.c")]
    done = subprocess.run(command, capture_output=True, text=True, timeout=300)
    (output / "build.log").write_text(done.stdout + done.stderr)
    require(done.returncode == 0, "guest build failed; see build.log")
    return guest, command


def cssc_abs_cases(rng, count):
    for sf in (0, 1):
        sign = 1 << ((32 << sf) - 1)
        upper = 0 if sf else 0xD15EA5ED00000000
        for rn, rd in ((1, 0), (0, 0), (30, 30), (31, 2), (3, 31), (31, 31)):
            word = 0x5AC02000 | sf << 31 | rn << 5 | rd
            for nzcv in range(16):
                for value in (0, 1, sign - 1, sign, sign + 1, 2 * sign - 1):
                    case = dict(state(rng), nzcv=nzcv)
                    if rn != 31:
                        case["x"][rn] = upper | value
                    yield word, case
        for _ in range(count):
            yield 0x5AC02000 | sf << 31 | register(rng) << 5 | register(rng), state(rng)


def cssc_cnt_cases(rng):
    """Every W/X register pairing, including aliases, scratch registers and ZR."""
    for sf in (0, 1):
        bits = 32 << sf
        edges = (0, (1 << bits) - 1, 1 << (bits - 1))
        for rn in range(32):
            for rd in range(32):
                case = state(rng)
                if rn != 31:
                    if rd < len(edges):
                        case["x"][rn] = edges[rd]
                    if not sf:  # W inputs must ignore a dirty upper half.
                        case["x"][rn] |= 0xD15EA5ED00000000
                yield 0x5AC01C00 | sf << 31 | rn << 5 | rd, case


def check_cssc(qemu, guest, target, models, rule, cases):
    """Check emitted instructions even on older QEMU builds lacking scalar CSSC."""
    require(rule in ("abs", "cnt") and cases, "expected a nonempty ABS or CNT suite")
    name = rule.upper()
    rows = lowerings([word for word, _ in cases], target)
    require(len(rows) == len(cases), f"CSSC {name} cases omitted")
    original, control, lowered = [], [], []
    for (word, case), row in zip(cases, rows):
        require(row["word"] == word and (row.get("lowering") or {}).get("rule") == rule,
                f"missing {name} lowering for {word:#010x}")
        original.append(pack(case, [word, BRK]))
        control.append(pack(case, [0xD503201F, BRK]))  # NOP captures unmodified guest state.
        lowered.append(pack(case, *placed(row)))

    # Model only the destination using Python integer arithmetic. The NOP control
    # supplies the guest's unchanged vector, memory and FP state for comparison.
    expected = []
    for (word, case), baseline in zip(cases, execute(qemu, SOURCE_MODEL, guest, control)):
        require(baseline[SIGNAL] == SIGTRAP and baseline[PC] == CODE_VA + 4 and
                list(baseline[:31]) == case["x"] and baseline[NZCV] == case["nzcv"],
                f"unexpected {name} control state")
        bits = 64 if word >> 31 else 32
        mask = (1 << bits) - 1
        rn, rd = (word >> 5) & 31, word & 31
        value = (case["x"][rn] if rn != 31 else 0) & mask
        want = list(baseline)
        if rd != 31:
            if rule == "cnt":
                want[rd] = value.bit_count()
            else:
                signed = value - (1 << bits) if value >> (bits - 1) else value
                want[rd] = abs(signed) & mask
        expected.append(want)

    raw = execute(qemu, SOURCE_MODEL, guest, original)
    unavailable = all(r[SIGNAL] == SIGILL and r[PC] == CODE_VA for r in raw)
    if not unavailable:
        require(all(not difference(want, got) for want, got in zip(expected, raw)),
                f"source {name} differs from integer semantics")
    result = dict(cases=len(cases), oracle=f"integer_{rule}", models={}, passed=True)
    result[f"source_{rule}_executed"] = not unavailable
    for model in models:
        actual = execute(qemu, model, guest, lowered)
        trapped = execute(qemu, model, guest, original)
        identical = sum(not difference(want, got) for want, got in zip(expected, actual))
        undefined = sum(r[SIGNAL] == SIGILL and r[PC] == CODE_VA for r in trapped)
        result["models"][model] = dict(identical=identical, original_raises_sigill=undefined)
        result["passed"] &= identical == undefined == len(cases)
    print(f"CSSC {name} integer oracle", json.dumps(result, sort_keys=True))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the repository")
    parser.add_argument("--target", default="sm8250-kryo585")
    parser.add_argument("--seed", type=int, default=20261201)
    parser.add_argument("--cases", type=int, default=160, help="base case count per instruction form")
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--qemu", default="qemu-aarch64")
    args = parser.parse_args(argv)
    args.output.mkdir(parents=True)
    target = sosetta_cli.load(args.target)
    clang, qemu = tool(args.clang), tool(args.qemu)
    listed = subprocess.run([qemu["invocation"], "-cpu", "help"], capture_output=True, text=True,
                            timeout=60).stdout.split()
    models, stand_ins = [], {}
    for model in target.record["execution_models"]["target"]:
        chosen = model if model in listed else target.record["execution_models"]["stand_in"].get(model)
        require(chosen in listed, f"this QEMU has no CPU model for {model}")
        models.append(chosen)
        if chosen != model:
            stand_ins[model] = chosen
    guest, command = build(args.output, clang)
    rng = random.Random(args.seed)
    report = dict(schema="sosetta-differential-v1", complete=False, target=target.summary,
                  seed=args.seed, base_cases=args.cases, source_model=SOURCE_MODEL, target_models=models,
                  target_model_stand_ins=stand_ins,
                  tools=dict(clang=clang, qemu=qemu),
                  guest=dict(source_sha256=sha256(HERE / "guest.c"), sha256=sha256(guest), command=command),
                  sosetta_cli=sosetta_cli.binding(),
                  scope="QEMU user-mode CPU models; not the physical SoC, not an OS boot",
                  physical_execution_verified=False, families=[])
    oracle = oracle_checks(qemu["invocation"], guest)
    report["source_model_checks"] = oracle
    failures = 0
    for feature, generate in FAMILIES:
        originals, references, lowered, names, rejected = [], [], [], [], Counter()
        strategies, sizes, substituted = Counter(), Counter(), Counter()
        generated = list(generate(rng, args.cases))
        for (word, case), row in zip(generated, lowerings([word for word, _ in generated], target.name)):
            if feature in ("FEAT_FRINTTS", "FEAT_FCMA"):
                require("reject" not in row and (row.get("lowering") or {}).get("feature") == feature,
                        f"missing {feature} lowering for {word:#010x}")
            if "reject" in row:
                rejected[row["reject"]] += 1
                continue
            lowering = row["lowering"]
            require(lowering is not None, f"no rule for generated word {word:#010x}")
            executed, why = reference(feature, word, case, oracle)
            if why:
                substituted[why] += 1
            if executed is None:
                continue
            site, island = placed(row)
            strategies[f"{lowering['rule']}:{lowering['kind']}:{lowering['strategy']}"] += 1
            sizes[lowering["rule"]] = max(sizes[lowering["rule"]], len(island))
            originals.append(pack(case, [word, BRK]))
            references.append(pack(case, [executed, BRK]))
            lowered.append(pack(case, site, island))
            names.append((word, lowering["rule"]))
        if feature in ("FEAT_FRINTTS", "FEAT_FCMA"):
            forms = 20 if feature == "FEAT_FRINTTS" else 62
            require(len(names) == forms * args.cases and names, f"incomplete {feature} coverage")
        expected = execute(qemu["invocation"], SOURCE_MODEL, guest, references)
        if feature == "FEAT_FCMA" and not oracle["fcmla_4h_inactive_lanes"]:
            controls, changed = check_indexed_fpsr(qemu["invocation"], guest,
                                                    [word for word, _ in names], originals, expected)
            differences = len(changed)
            require(controls == 8 * args.cases, "incomplete indexed .4h source controls")
            substituted["inactive_half_fpsr"] = differences
            print(f"Indexed FCMLA.4H: {controls} source controls, {differences} FPSR corrections")
        family = dict(feature=feature, cases=len(names), forms=dict(sorted(strategies.items())),
                      longest_island_words=dict(sorted(sizes.items())), rejected=dict(rejected),
                      source_model_exceptions=dict(sorted(substituted.items())),
                      compared_with_original=(len(names) - substituted["unordered_form_for_negative_offset"]
                                              - substituted["inactive_half_fpsr"]),
                      source_completed=0, models={})
        for outcome in expected:
            family["source_completed"] += outcome[SIGNAL] == SIGTRAP and outcome[PC] == CODE_VA + 4
        mismatched = family["source_completed"] != len(names)
        for model in models:
            actual = execute(qemu["invocation"], model, guest, lowered)
            trapped = execute(qemu["invocation"], model, guest, originals)
            samples, different = [], 0
            for (word, rule), want, got in zip(names, expected, actual):
                fields = difference(want, got)
                if fields:
                    different += 1
                    if len(samples) < 8:
                        samples.append(dict(word=f"{word:#010x}", rule=rule, fields=fields[:6]))
            undefined = sum(outcome[SIGNAL] == SIGILL and outcome[PC] == CODE_VA for outcome in trapped)
            family["models"][model] = dict(identical=len(names) - different, different=different,
                                           samples=samples, original_raises_sigill=undefined)
            mismatched |= bool(different) or undefined != len(names)
        family["passed"] = not mismatched
        failures += mismatched
        report["families"].append(family)
        print(f"{feature}: {len(names)} cases, " + ", ".join(
            f"{model} identical {result['identical']} sigill {result['original_raises_sigill']}"
            for model, result in family["models"].items()) + ("" if not mismatched else "  FAILED"))
    # Keep the legacy family counts, random sequence and original-word comparisons separate.
    for rule, cases in (("abs", list(cssc_abs_cases(rng, args.cases))), ("cnt", list(cssc_cnt_cases(rng)))):
        if rule == "cnt":
            require(len(cases) == len({word for word, _ in cases}) == 2048, "incomplete CNT coverage")
        result = check_cssc(qemu["invocation"], guest, target.name, models, rule, cases)
        report[f"cssc_{rule}"] = result
        failures += not result["passed"]
    report.update(complete=True, passed=not failures,
                  source_model_sound=all(oracle.values()),
                  total_cases=sum(family["cases"] for family in report["families"]))
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
