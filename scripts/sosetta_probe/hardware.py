#!/usr/bin/env python3
"""Verify Sosetta's target profile, retained boundaries and lowerings on physical hardware.

This script runs over ADB against a physical AArch64 Android device (such as the
Lenovo TB371FC / Snapdragon 870) with no root required:

1. Per-core CPUID & auxv audit (`silicon_id.c`): reads AT_HWCAP, AT_HWCAP2,
   AT_PAGESZ, MIDR_EL1, REVIDR_EL1, CTR_EL0, DCZID_EL0 and the EL0-visible
   ID_AA64* registers on every online CPU core, then cross-checks every field
   against the target profile in `configs/sosetta-targets.json`.
2. Empirical silicon boundary & retained-instruction matrix: runs every
   retained instruction class observed in real iPadOS/macOS `dyld`, plus
   SSBS, PAuth hint vs non-hint, BTI, FRINTTS, FCMA, AMX, kernel-enabled EL0
   controls and FEAT_LSE2 aligned/unaligned atomic accesses through the
   unchanged `guest.c` harness on every CPU cluster.
3. Full Sosetta differential execution replay: runs the exact same 8,320
   lowered site+island cases and 8,320 original foreign instructions generated
   by `run.py` on every physical CPU cluster, comparing every register
   (x0-x30, SP, PC, NZCV, V0-V31, FPCR, FPSR) and the 8 KiB memory arena hash
   (including the 128-byte red zone) against a sound QEMU `max` oracle.

Reports omit device serial numbers and host paths so they can be archived in
`docs/evidence/`. This proves EL0 instruction execution on the physical SoC; it
is not an XNU kernel or operating-system boot.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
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

from sosetta import encode as e, islands, rules, target as targets  # noqa: E402
from sosetta_probe import run as probe  # noqa: E402

SCHEMA = "sosetta-hardware-v1"
SIG_NAMES = {4: "SIGILL", 5: "SIGTRAP", 7: "SIGBUS", 8: "SIGFPE", 11: "SIGSEGV"}

# Bit positions (low_bit, width) for ID register fields checked against configs/sosetta-targets.json.
ID_FIELDS = {
    "ID_AA64ISAR0_EL1": {
        "AES": (4, 4), "SHA1": (8, 4), "SHA2": (12, 4), "CRC32": (16, 4),
        "Atomic": (20, 4), "RDM": (28, 4), "SHA3": (32, 4), "SM3": (36, 4),
        "SM4": (40, 4), "DP": (44, 4), "TS": (52, 4),
    },
    "ID_AA64ISAR1_EL1": {
        "DPB": (0, 4), "APA": (4, 4), "API": (8, 4), "JSCVT": (12, 4),
        "FCMA": (16, 4), "LRCPC": (20, 4), "GPA": (24, 4), "GPI": (28, 4),
        "FRINTTS": (32, 4), "SB": (36, 4),
    },
    "ID_AA64PFR0_EL1": {
        "FP": (16, 4), "AdvSIMD": (20, 4), "SVE": (32, 4), "DIT": (48, 4),
    },
    "ID_AA64PFR1_EL1": {
        "BT": (0, 4), "SSBS": (4, 4), "MTE": (8, 4),
    },
    "ID_AA64MMFR2_EL1": {
        "AT": (32, 4),
    },
}


def _sys(load: int, op0: int, op1: int, crn: int, crm: int, op2: int, rt: int) -> int:
    return (0xD5000000 | (load << 21) | (op0 << 19) | (op1 << 16)
            | (crn << 12) | (crm << 8) | (op2 << 5) | rt)


def boundary_cases() -> list[dict]:
    """Retained dyld classes, target boundaries, EL0 controls and LSE2 alignment checks."""
    return [
        # Retained classes found in real iPadOS 27.0.1 & macOS 27.3 dyld:
        dict(group="retained_dyld", feature="FEAT_DIT", name="mrs x0, DIT",
             word=_sys(1, 3, 3, 4, 2, 5, 0), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_DIT", name="msr dit, #0",
             word=_sys(0, 0, 3, 4, 0, 2, 31), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_DIT", name="msr dit, #1",
             word=_sys(0, 0, 3, 4, 1, 2, 31), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_ECV", name="mrs x0, CNTVCTSS_EL0",
             word=_sys(1, 3, 3, 14, 0, 6, 0), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_ECV", name="mrs x0, CNTPCTSS_EL0",
             word=_sys(1, 3, 3, 14, 0, 5, 0), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_MTE", name="irg x0, x1",
             word=0x9AC01020, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_MTE", name="ldg x0, [x1]",
             word=0xD9600020, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_MTE", name="stg x0, [x1]",
             word=0xD9200820, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_MTE", name="msr tco, #0",
             word=_sys(0, 0, 3, 4, 0, 4, 31), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_MTE", name="msr tco, #1",
             word=_sys(0, 0, 3, 4, 1, 4, 31), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_S1POE2", name="mrs x0, TINDEX_EL0",
             word=_sys(1, 3, 3, 4, 0, 3, 0), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_S1POE2", name="tchangeb x0",
             word=0xD5900040, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_S1POE2", name="tchangef x0",
             word=0xD5900000, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_SB", name="sb",
             word=0xD50330FF, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_SHA512", name="sha512h q0, q1, v2.2d",
             word=0xCE628020, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_SHA512", name="sha512h2 q0, q1, v2.2d",
             word=0xCE628420, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_SHA512", name="sha512su0 v0.2d, v1.2d",
             word=0xCEC08020, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="FEAT_SHA512", name="sha512su1 v0.2d, v1.2d, v2.2d",
             word=0xCE628820, offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="IMPLEMENTATION_DEFINED", name="mrs x0, S3_4_C15_C10_6",
             word=_sys(1, 3, 4, 15, 10, 6, 0), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="IMPLEMENTATION_DEFINED", name="mrs x0, S3_6_C15_C1_5",
             word=_sys(1, 3, 6, 15, 1, 5, 0), offset=0, expect="SIGILL"),
        dict(group="retained_dyld", feature="IMPLEMENTATION_DEFINED", name="msr S3_6_C15_C1_5, x0",
             word=_sys(0, 3, 6, 15, 1, 5, 0), offset=0, expect="SIGILL"),
        # Architectural boundary checks:
        dict(group="isa_boundary", feature="FEAT_SSBS", name="mrs x0, SSBS",
             word=_sys(1, 3, 3, 4, 2, 6, 0), offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_SSBS", name="msr ssbs, #0",
             word=_sys(0, 0, 3, 4, 0, 1, 31), offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_SSBS", name="msr ssbs, #1",
             word=_sys(0, 0, 3, 4, 1, 1, 31), offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_PAuth_HINT", name="paciasp (hint #25)",
             word=0xD503233F, offset=0, expect="EXECUTED"),
        dict(group="isa_boundary", feature="FEAT_PAuth_HINT", name="autiasp (hint #29)",
             word=0xD50323BF, offset=0, expect="EXECUTED"),
        dict(group="isa_boundary", feature="FEAT_PAuth_HINT", name="xpaclri (hint #7)",
             word=0xD50320FF, offset=0, expect="EXECUTED"),
        dict(group="isa_boundary", feature="FEAT_BTI_HINT", name="bti c (hint #34)",
             word=0xD503245F, offset=0, expect="EXECUTED"),
        dict(group="isa_boundary", feature="FEAT_PAuth", name="pacia x0, x1",
             word=0xDAC10020, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_PAuth", name="autia x0, x1",
             word=0xDAC11020, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_PAuth", name="xpaci x0",
             word=0xDAC143E0, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_PAuth", name="pacga x0, x1, x2",
             word=0x9AC23020, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_PAuth", name="retab",
             word=0xD65F0FFF, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_PAuth_LR", name="pacibsppc",
             word=0xDAC1BBFE, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_FRINTTS", name="frint32z s0, s1",
             word=0x1E284020, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="FEAT_FCMA", name="fcmla v0.4s, v1.4s, v2.4s, #0",
             word=0x6E82C420, offset=0, expect="SIGILL"),
        dict(group="isa_boundary", feature="APPLE_AMX", name="amx",
             word=0x00201000, offset=0, expect="SIGILL"),
        # Kernel-controlled EL0 instructions (observed under stock Android Linux 4.19):
        dict(group="kernel_el0", feature="CNTKCTL_EL1.EL0VCTEN", name="mrs x0, CNTVCT_EL0",
             word=0xD53BE040, offset=0, expect="EXECUTED"),
        dict(group="kernel_el0", feature="CNTKCTL_EL1.EL0VCTEN", name="mrs x0, CNTFRQ_EL0",
             word=0xD53BE000, offset=0, expect="EXECUTED"),
        dict(group="kernel_el0", feature="CNTKCTL_EL1.EL0PCTEN", name="mrs x0, CNTPCT_EL0",
             word=0xD53BE020, offset=0, expect=None),
        dict(group="kernel_el0", feature="SCTLR_EL1.UCT", name="mrs x0, CTR_EL0",
             word=0xD53B0020, offset=0, expect="EXECUTED"),
        dict(group="kernel_el0", feature="SCTLR_EL1.DZE", name="dc zva, x1",
             word=0xD50B7421, offset=0, expect="EXECUTED"),
        dict(group="kernel_el0", feature="SCTLR_EL1.UCI", name="dc cvau, x1",
             word=0xD50B7B21, offset=0, expect="EXECUTED"),
        dict(group="kernel_el0", feature="SCTLR_EL1.UCI", name="dc cvap, x1",
             word=0xD50B7C21, offset=0, expect="EXECUTED"),
        # FEAT_LSE2 alignment behavior (LDAR/STLR/LDAPR/CAS vs ordinary LDUR):
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="ldar x0, [x1] (aligned)",
             word=0xC8DFFC20, offset=0, expect="EXECUTED"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="ldapr x0, [x1] (aligned)",
             word=e.ldapr(3, 0, 1), offset=0, expect="EXECUTED"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="ldar x0, [x1+1] (unaligned)",
             word=0xC8DFFC20, offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="stlr x0, [x1+1] (unaligned)",
             word=e.stlr(3, 0, 1), offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="stlr w0, [x1+1] (32b unaligned)",
             word=e.stlr(2, 0, 1), offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="stlrh w0, [x1+1] (16b unaligned)",
             word=e.stlr(1, 0, 1), offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="ldapr x0, [x1+1] (64b unaligned)",
             word=e.ldapr(3, 0, 1), offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="ldapr w0, [x1+1] (32b unaligned)",
             word=e.ldapr(2, 0, 1), offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="ldaprh w0, [x1+1] (16b unaligned)",
             word=e.ldapr(1, 0, 1), offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="cas x0, x2, [x1+1] (unaligned)",
             word=0xC8A07C22, offset=1, expect="SIGBUS"),
        dict(group="lse2_alignment", feature="FEAT_LSE2", name="ldur x0, [x1+1] (ordinary unaligned)",
             word=0xF8400020, offset=1, expect="EXECUTED"),
    ]


def build_c(output: Path, source: Path, binary_name: str, clang: dict) -> tuple[Path, list[str]]:
    binary = output / binary_name
    command = [
        clang["invocation"], "--target=aarch64-linux-gnu", "-march=armv8-a", "-O2",
        "-static", "-ffreestanding", "-fno-stack-protector",
        "-fno-asynchronous-unwind-tables", "-nostdlib", "-fuse-ld=lld",
        "-Wl,--build-id=none,-z,noexecstack", "-o", str(binary), str(source),
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=60)
    (output / f"{binary_name}.build.log").write_text(done.stdout + done.stderr)
    probe.require(done.returncode == 0, f"{binary_name} build failed:\n{done.stderr}")
    return binary, command


def adb_run(serial: str, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["adb", "-s", serial, *args], capture_output=True, text=True, check=True, timeout=timeout
    )


def parse_kv(text: str) -> dict[str, str]:
    parsed = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def decode_id_fields(raw_regs: dict[str, str]) -> dict[str, dict[str, int]]:
    decoded = {}
    for reg, fields in ID_FIELDS.items():
        val = int(raw_regs[reg], 16)
        decoded[reg] = {
            name: (val >> shift) & ((1 << width) - 1)
            for name, (shift, width) in fields.items()
        }
    return decoded


def check_target_alignment(target, raw_regs: dict[str, str], decoded: dict[str, dict[str, int]]) -> dict:
    observed_cfg = target.record["observed"]
    hwcap_match = int(raw_regs["AT_HWCAP"], 16) == int(observed_cfg["at_hwcap"], 16)
    hwcap2_match = int(raw_regs["AT_HWCAP2"], 16) == int(observed_cfg["at_hwcap2"], 16)
    mismatches = []
    if not hwcap_match:
        mismatches.append(f"AT_HWCAP: got {raw_regs['AT_HWCAP']}, target {observed_cfg['at_hwcap']}")
    if not hwcap2_match:
        mismatches.append(f"AT_HWCAP2: got {raw_regs['AT_HWCAP2']}, target {observed_cfg['at_hwcap2']}")
    checked_fields = 0
    for core_name, core_spec in target.record["described"]["cores"].items():
        for reg, expected_fields in core_spec.items():
            if reg not in ID_FIELDS:
                continue
            for field, expected_val in expected_fields.items():
                checked_fields += 1
                actual_val = decoded[reg][field]
                if actual_val != expected_val:
                    mismatches.append(
                        f"{core_name}.{reg}.{field}: silicon={actual_val}, described={expected_val}"
                    )
    return dict(
        passed=not mismatches,
        hwcap_match=hwcap_match,
        hwcap2_match=hwcap2_match,
        checked_core_fields=checked_fields,
        mismatches=mismatches,
    )


def execute_device(serial: str, remote_dir: str, mask_hex: str, records: list[bytes],
                   scratch: Path, tag: str) -> list[tuple]:
    payload = struct.pack("<4I", probe.MAGIC, 1, len(records), probe.CASE.size) + b"".join(records)
    local_in = scratch / f"{tag}.in"
    local_out = scratch / f"{tag}.out"
    local_in.write_bytes(payload)
    adb_run(serial, "push", str(local_in), f"{remote_dir}/in.bin")
    done = adb_run(
        serial, "shell",
        f"taskset {mask_hex} {remote_dir}/sosetta-guest < {remote_dir}/in.bin > {remote_dir}/out.bin; echo EXIT=$?",
        timeout=180,
    )
    probe.require("EXIT=0" in done.stdout, f"device guest failed ({tag}, mask 0x{mask_hex}): {done.stdout} {done.stderr}")
    adb_run(serial, "pull", f"{remote_dir}/out.bin", str(local_out))
    raw = local_out.read_bytes()
    probe.require(len(raw) >= 16, f"truncated device outcome stream ({tag})")
    magic, version, count, record = struct.unpack_from("<4I", raw)
    probe.require((magic, version, count, record) == (probe.MAGIC, 1, len(records), probe.OUTCOME.size),
                  f"unexpected device outcome header ({tag}): {(magic, version, count, record)}")
    probe.require(len(raw) == 16 + count * probe.OUTCOME.size, f"device outcome length mismatch ({tag})")
    return [probe.OUTCOME.unpack_from(raw, 16 + i * probe.OUTCOME.size) for i in range(count)]


def discover_clusters(serial: str, remote_dir: str) -> tuple[list[dict], list[dict]]:
    """Run silicon_id on every online CPU and group identical (MIDR, max_freq) clusters."""
    online_raw = adb_run(serial, "shell", "cat /sys/devices/system/cpu/online").stdout.strip()
    cpus = []
    for part in online_raw.split(","):
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            cpus.extend(range(lo, hi + 1))
        elif part:
            cpus.append(int(part))
    probe.require(bool(cpus), f"could not parse online CPUs: {online_raw!r}")
    per_cpu = []
    for cpu in cpus:
        mask_hex = format(1 << cpu, "x")
        freq_out = adb_run(
            serial, "shell",
            f"cat /sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq 2>/dev/null || echo 0",
        ).stdout.strip()
        regs = parse_kv(adb_run(serial, "shell", f"taskset {mask_hex} {remote_dir}/sosetta-silicon-id").stdout)
        probe.require("MIDR_EL1" in regs and "ID_AA64ISAR0_EL1" in regs,
                      f"silicon_id incomplete on cpu{cpu}: {regs}")
        per_cpu.append(dict(
            cpu=cpu,
            taskset_mask=f"0x{mask_hex}",
            max_freq_khz=int(freq_out) if freq_out.isdigit() else 0,
            registers=regs,
        ))
    clusters = []
    seen = {}
    for entry in per_cpu:
        key = (entry["registers"]["MIDR_EL1"], entry["max_freq_khz"])
        if key not in seen:
            cluster = dict(
                name=f"cluster{len(clusters)}_cpu{entry['cpu']}",
                representative_cpu=entry["cpu"],
                taskset_mask=entry["taskset_mask"],
                taskset_arg=entry["taskset_mask"][2:],
                midr_el1=entry["registers"]["MIDR_EL1"],
                max_freq_khz=entry["max_freq_khz"],
                cpus=[entry["cpu"]],
            )
            seen[key] = cluster
            clusters.append(cluster)
        else:
            seen[key]["cpus"].append(entry["cpu"])
    return per_cpu, clusters


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--serial", required=True, help="ADB target serial (not stored in the report)")
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the repository")
    parser.add_argument("--target", default="sm8250-kryo585")
    parser.add_argument("--cases", type=int, default=160)
    parser.add_argument("--seed", type=int, default=0x534F5345)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--qemu", default="qemu-aarch64", help="host QEMU for the architectural oracle")
    parser.add_argument("--remote-dir", default="/data/local/tmp/sosetta-hw-verify")
    parser.add_argument("--keep-remote", action="store_true")
    args = parser.parse_args(argv)

    probe.require(not args.output.exists(), f"output directory already exists: {args.output}")
    repo = HERE.parents[1].resolve()
    probe.require(not args.output.resolve().is_relative_to(repo), "output directory must be outside the repository")
    args.output.mkdir(parents=True)
    scratch = args.output / "scratch"
    scratch.mkdir()

    target = targets.load(args.target)
    clang = probe.tool(args.clang)
    qemu = probe.tool(args.qemu)

    guest, guest_cmd = probe.build(args.output, clang)
    silicon_id, id_cmd = build_c(args.output, HERE / "silicon_id.c", "sosetta-silicon-id", clang)

    # Check host oracle soundness before touching the device.
    oracle = probe.oracle_checks(qemu["invocation"], guest)
    probe.require(all(oracle.values()), f"host oracle failed self-check: {oracle}")

    # Collect sanitized device identity (never record ADB serial).
    device_meta = parse_kv(adb_run(
        args.serial, "shell",
        "echo model=$(getprop ro.product.model); "
        "echo soc=$(getprop ro.soc.model); "
        "echo hardware=$(getprop ro.hardware); "
        "echo kernel=$(uname -r); "
        "echo arch=$(uname -m); "
        "echo slot=$(getprop ro.boot.slot_suffix); "
        "echo verifiedboot=$(getprop ro.boot.verifiedbootstate)",
    ).stdout)

    adb_run(args.serial, "shell", f"rm -rf {args.remote_dir} && mkdir -p {args.remote_dir}")
    adb_run(args.serial, "push", str(guest), f"{args.remote_dir}/sosetta-guest")
    adb_run(args.serial, "push", str(silicon_id), f"{args.remote_dir}/sosetta-silicon-id")
    adb_run(args.serial, "shell", f"chmod 755 {args.remote_dir}/sosetta-guest {args.remote_dir}/sosetta-silicon-id")

    try:
        per_cpu, clusters = discover_clusters(args.serial, args.remote_dir)
        decoded_ids = decode_id_fields(per_cpu[0]["registers"])
        # Verify sanitized system-wide ID registers are identical on all CPUs.
        sys_id_consistent = all(
            {k: c["registers"][k] for k in ID_FIELDS} == {k: per_cpu[0]["registers"][k] for k in ID_FIELDS}
            for c in per_cpu[1:]
        )
        profile_check = check_target_alignment(target, per_cpu[0]["registers"], decoded_ids)
        print(f"CPUID: {len(per_cpu)} online CPUs in {len(clusters)} clusters; "
              f"profile_match={profile_check['passed']} ({profile_check['checked_core_fields']} fields)")

        # Phase 2: Empirical silicon boundary & retained-instruction matrix.
        bcases = boundary_cases()
        brng = random.Random(args.seed ^ 0x424F554E)
        brecords = []
        for item in bcases:
            c = probe.state(brng)
            c["x"][1] = probe.ARENA_VA + 0x800 + item["offset"]
            brecords.append(probe.pack(c, [item["word"], probe.BRK]))
        boundary_results = []
        boundary_failures = 0
        per_cluster_boundary = {}
        for cl in clusters:
            outs = execute_device(args.serial, args.remote_dir, cl["taskset_arg"], brecords,
                                  scratch, f"boundary-{cl['name']}")
            per_cluster_boundary[cl["name"]] = outs
        for idx, item in enumerate(bcases):
            observed = {}
            ok = True
            for cl in clusters:
                out = per_cluster_boundary[cl["name"]][idx]
                sig = SIG_NAMES.get(out[probe.SIGNAL], f"SIG{out[probe.SIGNAL]}")
                pc = out[probe.PC]
                verdict = "EXECUTED" if sig == "SIGTRAP" and pc == probe.CODE_VA + 4 else sig
                observed[cl["name"]] = dict(verdict=verdict, signal=sig, si_code=out[39],
                                            pc_offset=hex(pc - probe.CODE_VA))
                if item["expect"] is not None and verdict != item["expect"]:
                    ok = False
            consistent = len({v["verdict"] for v in observed.values()}) == 1
            if not ok or not consistent:
                boundary_failures += 1
            boundary_results.append(dict(
                group=item["group"], feature=item["feature"], name=item["name"],
                word=f"{item['word']:#010x}", address_offset=item["offset"],
                expected=item["expect"], all_clusters_identical=consistent,
                passed=ok and consistent, clusters=observed,
            ))
        print(f"Boundary matrix: {len(bcases)} instructions x {len(clusters)} clusters, "
              f"failures={boundary_failures}")

        # Phase 3: Full 8,320-case differential execution replay on physical silicon
        # (plus shared-helper trampoline replay for all eligible FEAT_JSCVT and FEAT_FlagM/FlagM2 cases).
        rng = random.Random(args.seed)
        families = []
        shared_families = []
        diff_failures = 0
        for feature, generate in probe.FAMILIES:
            originals, references, lowered, names, rejected = [], [], [], [], Counter()
            shared_refs, shared_lows, shared_origs, shared_names = [], [], [], []
            strategies, sizes = Counter(), Counter()
            for word, case in generate(rng, args.cases):
                try:
                    lowering = rules.lower(word, target)
                except rules.Reject as error:
                    rejected[error.reason] += 1
                    continue
                probe.require(lowering is not None, f"no rule for generated word {word:#010x}")
                executed, why = probe.reference(feature, word, case, oracle)
                probe.require(executed == word and not why, f"unexpected oracle substitution: {why}")
                if lowering.kind == "inline":
                    site, island = [lowering.words[0], probe.BRK], ()
                else:
                    pool = islands.Pool("probe", probe.CODE_VA + probe.ISLAND_OFF, 0, 4 * probe.ISLAND_WORDS)
                    placed = islands.Allocator(pool).place(probe.CODE_VA, lowering.words)
                    site, island = [placed["site_word"], probe.BRK], placed["words"]
                strategies[f"{lowering.rule}:{lowering.kind}:{lowering.strategy}"] += 1
                sizes[lowering.rule] = max(sizes[lowering.rule], len(island))
                originals.append(probe.pack(case, [word, probe.BRK]))
                references.append(probe.pack(case, [executed, probe.BRK]))
                lowered.append(probe.pack(case, site, island))
                names.append((word, lowering.rule))
                helper = rules.shared_helper_body(word, lowering)
                if helper is not None:
                    spool = islands.Pool("probe", probe.CODE_VA + probe.ISLAND_OFF, 0, 4 * probe.ISLAND_WORDS)
                    salloc = islands.Allocator(spool)
                    splaced = salloc.place_shared(probe.CODE_VA, word, helper, rules.FRAME)
                    swords = list(salloc.helpers[word]["words"]) + list(splaced["words"])
                    shared_origs.append(probe.pack(case, [word, probe.BRK]))
                    shared_refs.append(probe.pack(case, [executed, probe.BRK]))
                    shared_lows.append(probe.pack(case, [splaced["site_word"], probe.BRK], swords))
                    shared_names.append((word, lowering.rule))
            expected = probe.execute(qemu["invocation"], probe.SOURCE_MODEL, guest, references)
            source_completed = sum(
                o[probe.SIGNAL] == probe.SIGTRAP and o[probe.PC] == probe.CODE_VA + 4 for o in expected
            )
            mismatched = source_completed != len(names)
            cluster_results = {}
            for cl in clusters:
                actual = execute_device(args.serial, args.remote_dir, cl["taskset_arg"], lowered,
                                        scratch, f"{feature}-{cl['name']}-low")
                trapped = execute_device(args.serial, args.remote_dir, cl["taskset_arg"], originals,
                                         scratch, f"{feature}-{cl['name']}-orig")
                samples, different = [], 0
                for (word, rule), want, got in zip(names, expected, actual):
                    fields = probe.difference(want, got)
                    if fields:
                        different += 1
                        if len(samples) < 8:
                            samples.append(dict(word=f"{word:#010x}", rule=rule, fields=fields[:6]))
                undefined = sum(
                    o[probe.SIGNAL] == probe.SIGILL and o[probe.PC] == probe.CODE_VA for o in trapped
                )
                cluster_results[cl["name"]] = dict(
                    cpu=cl["representative_cpu"], taskset_mask=cl["taskset_mask"],
                    midr_el1=cl["midr_el1"], max_freq_khz=cl["max_freq_khz"],
                    identical=len(names) - different, different=different,
                    samples=samples, original_raises_sigill=undefined,
                )
                mismatched |= bool(different) or undefined != len(names)
            diff_failures += int(mismatched)
            families.append(dict(
                feature=feature, cases=len(names),
                forms=dict(sorted(strategies.items())),
                longest_island_words=dict(sorted(sizes.items())),
                rejected=dict(rejected),
                source_completed=source_completed,
                clusters=cluster_results,
                passed=not mismatched,
            ))
            print(f"{feature}: {len(names)} cases | " + " | ".join(
                f"{cname} identical={res['identical']}/{len(names)} sigill={res['original_raises_sigill']}/{len(names)}"
                for cname, res in cluster_results.items()
            ) + ("" if not mismatched else " FAILED"))
            if shared_names:
                sexpected = probe.execute(qemu["invocation"], probe.SOURCE_MODEL, guest, shared_refs)
                smismatched = sum(
                    o[probe.SIGNAL] == probe.SIGTRAP and o[probe.PC] == probe.CODE_VA + 4 for o in sexpected
                ) != len(shared_names)
                scluster_results = {}
                for cl in clusters:
                    sactual = execute_device(args.serial, args.remote_dir, cl["taskset_arg"], shared_lows,
                                             scratch, f"shared-{feature}-{cl['name']}-low")
                    ssamples, sdifferent = [], 0
                    for (word, rule), want, got in zip(shared_names, sexpected, sactual):
                        fields = probe.difference(want, got)
                        if fields:
                            sdifferent += 1
                            if len(ssamples) < 8:
                                ssamples.append(dict(word=f"{word:#010x}", rule=rule, fields=fields[:6]))
                    scluster_results[cl["name"]] = dict(
                        cpu=cl["representative_cpu"], taskset_mask=cl["taskset_mask"],
                        midr_el1=cl["midr_el1"], max_freq_khz=cl["max_freq_khz"],
                        identical=len(shared_names) - sdifferent, different=sdifferent,
                        samples=ssamples,
                    )
                    smismatched |= bool(sdifferent)
                diff_failures += int(smismatched)
                shared_families.append(dict(
                    feature=feature, cases=len(shared_names),
                    clusters=scluster_results, passed=not smismatched,
                ))
                print(f"shared-helper {feature}: {len(shared_names)} cases | " + " | ".join(
                    f"{cname} identical={res['identical']}/{len(shared_names)}"
                    for cname, res in scluster_results.items()
                ) + ("" if not smismatched else " FAILED"))
    finally:
        if not args.keep_remote:
            subprocess.run(["adb", "-s", args.serial, "shell", f"rm -rf {args.remote_dir}"],
                           capture_output=True, timeout=30)

    total_cases = sum(f["cases"] for f in families)
    total_shared_cases = sum(f["cases"] for f in shared_families)
    passed = profile_check["passed"] and sys_id_consistent and not boundary_failures and not diff_failures
    report = dict(
        schema=SCHEMA,
        date_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        complete=True,
        passed=passed,
        scope="Physical TB371FC / Snapdragon 870 EL0 execution under stock Android Linux 4.19; not an XNU kernel or OS boot",
        physical_execution_verified=passed,
        os_boot_verified=False,
        device=device_meta,
        target=target.summary(),
        seed=args.seed,
        base_cases=args.cases,
        total_cases=total_cases,
        total_shared_helper_cases=total_shared_cases,
        total_cluster_executions=(total_cases + total_shared_cases) * len(clusters),
        source_model=probe.SOURCE_MODEL,
        source_model_sound=all(oracle.values()),
        source_model_checks=oracle,
        tools=dict(
            clang=dict(version=clang["version"], sha256=clang["sha256"]),
            qemu_oracle=dict(version=qemu["version"], sha256=qemu["sha256"]),
        ),
        binaries=dict(
            guest=dict(source_sha256=probe.sha256(HERE / "guest.c"), sha256=probe.sha256(guest),
                       bytes=guest.stat().st_size),
            silicon_id=dict(source_sha256=probe.sha256(HERE / "silicon_id.c"), sha256=probe.sha256(silicon_id),
                            bytes=silicon_id.stat().st_size),
        ),
        rules_sha256={p.name: probe.sha256(p) for p in sorted((HERE.parent / "sosetta").glob("*.py"))},
        cpuid=dict(
            hwcap_cpuid_note=(
                "Linux 4.19 HWCAP_CPUID traps EL0 MRS of ID_AA64* registers and returns the kernel's "
                "sanitised system-wide visible fields (MIDR_EL1/REVIDR_EL1 are per-CPU). Direct per-cluster "
                "execution in boundary_matrix and families independently tests each cluster's physical decoder."
            ),
            online_cpus=len(per_cpu),
            clusters=[{k: v for k, v in cl.items() if k != "taskset_arg"} for cl in clusters],
            per_cpu=per_cpu,
            decoded_id_fields=decoded_ids,
            system_id_registers_consistent_across_cpus=sys_id_consistent,
            target_profile_alignment=profile_check,
        ),
        boundary_matrix=dict(
            total=len(boundary_results),
            failures=boundary_failures,
            results=boundary_results,
        ),
        families=families,
        shared_helper_families=shared_families,
    )
    (args.output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"DONE: passed={passed}, total_cases={total_cases}+{total_shared_cases} x {len(clusters)} clusters "
          f"= {(total_cases + total_shared_cases) * len(clusters)} physical executions")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
