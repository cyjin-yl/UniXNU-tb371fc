#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Unit and tamper-rejection tests for route_a_sosetta_mthread_probe."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import sosetta_cli
RUNNER_PATH = ROOT / "scripts/route_a_sosetta_mthread_probe/run.py"
EVIDENCE_PATH = ROOT / "docs/evidence/sosetta-xnu-mthread-sleh-probe-20261204.json"


# The 2026-12-04 receipt stays frozen. Only these two case6 source additions
# are projected back to that receipt's exact source bytes; current identities
# are checked separately against source-manifest.json. This is a source test,
# not evidence that the new EL0 instructions have executed.
FRINT_PROBE_SOURCES = {
    "guest_c": {
        "path": "scripts/route_a_sosetta_mthread_probe/guest.c",
        "historical": (43961, "66b5583ff5eb6213f39d275c6fb2a0b3703e6df9ba6e17301d7be8765065bca5"),
        "current": (47054, "3f838ceca90f0d08f372483286119f974e82846909c71d986778631865f9bfdb"),
        "begin": b"        /* BEGIN FRINT32_NEGATIVE_BOUNDARY_PROBE */\n",
        "end": b"        /* END FRINT32_NEGATIVE_BOUNDARY_PROBE */\n",
        "predicate": b"(fo & SOSETTA_RT_FPSR_IXC) != 0u && boundary_ok, &pass_m, &fail_m);",
    },
    "el1_probe_rust_main": {
        "path": "crates/sosetta-el1-probe/src/main.rs",
        "external_sosetta": True,
        "historical": (46309, "827e014e9a0cc7b2fc128aa4675f1e85047fdb76660b95e65a26a49976d71f73"),
        "current": (49602, "83c17b2b7ce79f5bf8f2c4bb68a242645359d7ef762bd6e2d0e19364a699f365"),
        "begin": b"        // BEGIN FRINT32_NEGATIVE_BOUNDARY_PROBE\n",
        "end": b"        // END FRINT32_NEGATIVE_BOUNDARY_PROBE\n",
        "predicate": b"(fpsr_out as u32 & FPSR_IXC) != 0 && boundary_ok;",
    },
}


def historical_frint_probe_bytes(key: str, raw: bytes) -> bytes:
    """Undo only the pinned case6 addition; never update the historical receipt."""
    pin = FRINT_PROBE_SOURCES[key]
    if (len(raw), hashlib.sha256(raw).hexdigest()) != pin["current"]:
        raise ValueError("current FRINT probe source identity differs")
    begin, end = pin["begin"], pin["end"]
    if raw.count(begin) != 1 or raw.count(end) != 1:
        raise ValueError("FRINT boundary block markers differ")
    start, stop = raw.index(begin), raw.index(end) + len(end)
    if start >= stop:
        raise ValueError("FRINT boundary block order differs")
    historical = raw[:start] + raw[stop:]
    predicate = pin["predicate"]
    if historical.count(predicate) != 1:
        raise ValueError("FRINT boundary predicate differs")
    historical = historical.replace(predicate, predicate.replace(b" && boundary_ok", b""), 1)
    if (len(historical), hashlib.sha256(historical).hexdigest()) != pin["historical"]:
        raise ValueError("historical FRINT probe source identity differs")
    return historical


RUNNER_SOSETTA_ROOT_PIN = {
    "historical": (29079, '955ff484eae76bead26d21f272de3aa27f9ea7f721c70e70cb395fceda050b09'),
    "current": (29329, 'de7286291175292589c4dadbfa3dd3410d23308eb091134d2ae60b4b3cdee743'),
    "replacements": (
        (
            b'SOSETTA_INCLUDE_DIR = (Path(os.environ["SOSETTA_ROOT"]) if os.environ.get("SOSETTA_ROOT") else (ROOT.parent / "sosetta")) / "crates/sosetta-rt/include"\n'
            b'FFI_HEADER = SOSETTA_INCLUDE_DIR / "sosetta_rt_ffi.h"',
            b'FFI_HEADER = ROOT / "scripts/sosetta_runtime/sosetta_rt_ffi.h"',
            1,
        ),
        (
            b'"-I", str(SOSETTA_INCLUDE_DIR),',
            b'"-I", str(ROOT / "scripts/sosetta_runtime"),',
            2,
        ),
        (
            b'    default_sosetta_root = Path(os.environ["SOSETTA_ROOT"]) if os.environ.get("SOSETTA_ROOT") else (ROOT.parent / "sosetta")\n'
            b'    parser.add_argument("--rust-archive", type=Path,\n'
            b'                        default=default_sosetta_root / "target/aarch64-unknown-none-softfloat/release/libsosetta_rt.a")',
            b'    parser.add_argument("--rust-archive", type=Path,\n'
            b'                        default=ROOT / "sosetta/target/aarch64-unknown-none-softfloat/release/libsosetta_rt.a")',
            1,
        ),
    ),
}


def historical_runner_bytes(raw: bytes) -> bytes:
    """Undo only the SOSETTA_ROOT path/include migration; never update the historical receipt."""
    pin = RUNNER_SOSETTA_ROOT_PIN
    if (len(raw), hashlib.sha256(raw).hexdigest()) != pin["current"]:
        raise ValueError("current runner source identity differs")
    historical = raw
    for current_block, historical_block, expected_count in pin["replacements"]:
        if historical.count(current_block) != expected_count:
            raise ValueError("runner SOSETTA_ROOT migration block differs")
        historical = historical.replace(current_block, historical_block, expected_count)
    if (len(historical), hashlib.sha256(historical).hexdigest()) != pin["historical"]:
        raise ValueError("historical runner source identity differs")
    return historical


def load_runner():
    spec = importlib.util.spec_from_file_location("mthread_probe_run", RUNNER_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_minimal_elf64_for_audit(
    extra_symbol: str | None = None,
    inject_fp_insn: bool = False,
) -> bytes:
    """Construct a minimal 64-bit little-endian ELF with .text, .el0_text, .symtab, .strtab, .shstrtab."""
    shstr = b"\x00.text\x00.el0_text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    sh_offs = {
        "": 0,
        ".text": shstr.index(b".text\x00"),
        ".el0_text": shstr.index(b".el0_text\x00"),
        ".symtab": shstr.index(b".symtab\x00"),
        ".strtab": shstr.index(b".strtab\x00"),
        ".shstrtab": shstr.index(b".shstrtab\x00"),
    }

    # .text: 4 NOPs for entry.o stub + 8 instructions for C/Rust body
    nop = 0xD503201F
    fmov_d0_x0 = 0x9E670000
    text_words = [nop] * 5 + ([fmov_d0_x0] + [nop] * 6 if inject_fp_insn else [nop] * 7)
    text_bytes = struct.pack(f"<{len(text_words)}I", *text_words)
    el0_bytes = struct.pack("<2I", nop, nop)

    sym_names = [
        "_start",
        "machine_thread_state_initialize",
        "machine_thread_dup",
        "sosetta_rt_emulate_rs",
        "sosetta_rt_emulate_align_rs",
        "xnu_sleh_dispatch_el0",
        "xnu_sleh_alignment_el0",
    ]
    if extra_symbol:
        sym_names.append(extra_symbol)

    strtab = bytearray(b"\x00")
    sym_entries = bytearray(b"\x00" * 24)
    text_va = 0x40080000
    for idx, name in enumerate(sym_names):
        st_name = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        va = text_va if name == "_start" else text_va + 16 + idx * 4
        sym_entries.extend(struct.pack("<IBBHQQ", st_name, 0x12, 0, 1, va, 4))

    cur = 64
    text_off = cur
    cur += len(text_bytes)
    el0_off = cur
    cur += len(el0_bytes)
    sym_off = cur
    cur += len(sym_entries)
    str_off = cur
    cur += len(strtab)
    shstr_off = cur
    cur += len(shstr)
    cur = (cur + 7) & ~7
    shoff = cur

    def shdr(name_off, stype, sflags, saddr, soff, ssz, slink=0, sentsz=0):
        return struct.pack("<IIQQQQIIQQ", name_off, stype, sflags, saddr, soff, ssz, slink, 0, 8, sentsz)

    shdrs = b"".join([
        shdr(0, 0, 0, 0, 0, 0),
        shdr(sh_offs[".text"], 1, 0x6, text_va, text_off, len(text_bytes)),
        shdr(sh_offs[".el0_text"], 1, 0x6, 0x40086000, el0_off, len(el0_bytes)),
        shdr(sh_offs[".symtab"], 2, 0, 0, sym_off, len(sym_entries), slink=4, sentsz=24),
        shdr(sh_offs[".strtab"], 3, 0, 0, str_off, len(strtab)),
        shdr(sh_offs[".shstrtab"], 3, 0, 0, shstr_off, len(shstr)),
    ])

    e_ident = b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 9
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 2, 183, 1, text_va, 0, shoff, 0, 64, 0, 0, 64, 6, 5)
    pad = b"\x00" * (shoff - (shstr_off + len(shstr)))
    return ehdr + text_bytes + el0_bytes + bytes(sym_entries) + bytes(strtab) + shstr + pad + shdrs


class SosettaMthreadProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = load_runner()

    def test_evidence_json_bindings_and_scope(self):
        data = json.loads(EVIDENCE_PATH.read_text())
        self.assertEqual(data["schema"], "route-a-sosetta-xnu-mthread-sleh-probe-v1")
        self.assertTrue(data["complete"])
        self.assertTrue(data["passed"])
        self.assertEqual(data["xnu_commit"], self.runner.XNU_COMMIT)

        # Honest provenance gates
        self.assertFalse(data["os_boot_verified"])
        self.assertFalse(data["apple_userspace_verified"])
        self.assertFalse(data["full_xnu_scheduler_boot_verified"])
        self.assertFalse(data["physical_xnu_boot_verified"])
        self.assertTrue(data["current_mthread_sleh_rust_ffi_probe_verified"])
        self.assertTrue(data["current_mthread_dit_ssbs_lifecycle_verified"])
        self.assertTrue(data["physical_tb371fc_el0_dit_ssbs_trap_verified"])

        # Current manifest bindings do not turn the frozen receipt into a new run.
        current_files = {
            item["path"]: item
            for item in json.loads((ROOT / "upstream/source-manifest.json").read_bytes())["files"]
        }
        # Frozen historical bindings; only the two pinned case6 additions are removed.
        tracked = {
            "pacga_patch": ROOT / "patches/route-a-pacga-svc-12377.patch",
            "sosetta_patch": ROOT / "patches/route-a-sosetta-rust-ffi-12377.patch",
            "ffi_header": sosetta_cli.include_dir() / "sosetta_rt_ffi.h",
            "entry_asm": ROOT / "scripts/route_a_sosetta_mthread_probe/entry.S",
            "guest_c": ROOT / "scripts/route_a_sosetta_mthread_probe/guest.c",
            "linker_script": ROOT / "scripts/route_a_sosetta_mthread_probe/link.ld",
            "runner": ROOT / "scripts/route_a_sosetta_mthread_probe/run.py",
            "el1_probe_rust_main": sosetta_cli.sosetta_root() / "crates/sosetta-el1-probe/src/main.rs",
        }
        pin_entry = sosetta_cli.pinned_source()
        self.assertEqual(pin_entry["repository"], sosetta_cli.SOSETTA_REPO_URL)
        for key, path in tracked.items():
            raw = path.read_bytes()
            if key in FRINT_PROBE_SOURCES:
                pin = FRINT_PROBE_SOURCES[key]
                if pin.get("external_sosetta"):
                    self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), pin["current"], key)
                else:
                    current = current_files[pin["path"]]
                    self.assertEqual((current["bytes"], current["sha256"]), pin["current"], key)
                raw = historical_frint_probe_bytes(key, raw)
            elif key == "runner":
                raw = historical_runner_bytes(raw)
            rec = data["inputs"][key]
            self.assertEqual(rec["bytes"], len(raw), key)
            self.assertEqual(rec["sha256"], hashlib.sha256(raw).hexdigest(), key)

        # ELF audit invariants
        audit = data["elf_audit"]
        self.assertEqual(audit["el1_c_rust_fp_simd_instruction_count"], 0)
        self.assertEqual(audit["retired_global_vstate_symbol_count"], 0)
        self.assertGreater(audit["el1_c_rust_instruction_count"], 1000)

        # Verbatim XNU + Rust FFI 22/22 runs across cortex-a77, cortex-a76, cortex-a55
        runs = {r["cpu_requested"]: r for r in data["xnu_mthread_sleh_runs"]}
        self.assertEqual(set(runs.keys()), {"cortex-a77", "cortex-a76", "cortex-a55"})
        self.assertEqual(runs["cortex-a77"]["midr_el1"], "0x411fd0d0")
        for cpu, r in runs.items():
            self.assertTrue(r["xnu_functions_verbatim"], cpu)
            self.assertTrue(r["el1_hw_fp_disabled"], cpu)
            self.assertTrue(r["stage1_mmu_enabled"], cpu)
            self.assertTrue(r["el1_secret_intact"], cpu)
            self.assertTrue(r["thread_invariants_intact"], cpu)
            self.assertEqual(r["checks_total"], 22, cpu)
            self.assertEqual(r["checks_passed"], 22, cpu)
            self.assertEqual(r["checks_failed"], 0, cpu)
            self.assertEqual(len(r["checks"]), 22, cpu)
            self.assertTrue(all(c["passed"] for c in r["checks"]), cpu)
            self.assertEqual(r["traps_esr_ec_0x18_sysreg"], 2, cpu)
            self.assertEqual(r["traps_esr_ec_0x24_dabt_align_0x21"], 5, cpu)
            self.assertEqual(r["stage1_efault_caught"], 4, cpu)
            self.assertEqual(r["unhandled_msr_fallbacks"], 1, cpu)
            self.assertEqual(r["unhandled_udf_fallbacks"], 1, cpu)
            self.assertEqual(r["cas_mtx_final_depth"], 0, cpu)
            self.assertEqual(r["colliding_threads_verified"], 65, cpu)
            self.assertGreaterEqual(r["tpidr_context_switches"], 140, cpu)

        # Upgraded 65-thread Rust sosetta-el1-probe runs
        rust_runs = {r["cpu_requested"]: r for r in data["rust_el1_probe_runs"]}
        self.assertEqual(set(rust_runs.keys()), {"cortex-a77", "cortex-a76", "cortex-a55"})
        for cpu, r in rust_runs.items():
            self.assertEqual(r["checks_passed"], 15, cpu)
            self.assertEqual(r["checks_failed"], 0, cpu)
            self.assertEqual(r["colliding_threads_verified"], 65, cpu)
            self.assertEqual(r["tpidr_context_switches"], 132, cpu)

        # Physical TB371FC 3-cluster EL0 trap evidence
        hw = data["physical_tb371fc_el0_trap_observation"]
        self.assertEqual(hw["total_probes"], 24)
        self.assertEqual(hw["total_trapped_sigill"], 24)
        self.assertEqual([c["cluster"] for c in hw["clusters"]], ["silver_cpu0", "gold_cpu4", "prime_cpu7"])
        for c in hw["clusters"]:
            self.assertEqual(c["affinity_rc"], 0)
            self.assertEqual(c["target_cpu"], c["actual_cpu"])
            self.assertEqual(len(c["probes"]), 8)
            by_op = {p["op"]: p["word"] for p in c["probes"]}
            self.assertEqual(by_op["msr_ssbs_imm1"], "0xd503413f")
            self.assertEqual(by_op["msr_ssbs_reg"], "0xd51b42c0")
            self.assertEqual(by_op["mrs_ssbs"], "0xd53b42c0")
            self.assertEqual(by_op["msr_dit_imm1"], "0xd503415f")
            self.assertEqual(by_op["msr_dit_reg"], "0xd51b42a0")
            self.assertEqual(by_op["mrs_dit"], "0xd53b42a0")
            self.assertTrue(all(p["trapped"] and p["sig"] == 4 and p["si_code"] == 1 for p in c["probes"]))

    def test_elf_zero_fp_and_banned_symbol_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok_elf = Path(tmp) / "ok.elf"
            ok_elf.write_bytes(build_minimal_elf64_for_audit())
            res = self.runner.audit_elf_zero_fp_and_symbols(ok_elf)
            self.assertEqual(res["el1_c_rust_fp_simd_instruction_count"], 0)
            self.assertEqual(res["retired_global_vstate_symbol_count"], 0)

            fp_elf = Path(tmp) / "fp.elf"
            fp_elf.write_bytes(build_minimal_elf64_for_audit(inject_fp_insn=True))
            with self.assertRaisesRegex(ValueError, "FP/SIMD instructions leaked"):
                self.runner.audit_elf_zero_fp_and_symbols(fp_elf)

            vstate_elf = Path(tmp) / "vstate.elf"
            vstate_elf.write_bytes(build_minimal_elf64_for_audit(extra_symbol="_route_a_sosetta_vstate"))
            with self.assertRaisesRegex(ValueError, "banned global thread-state symbol"):
                self.runner.audit_elf_zero_fp_and_symbols(vstate_elf)

            for idx, sym in enumerate((
                "G_VIRT_PSTATE",
                "_ZN5probe13G_VIRT_PSTATE17hedfe81947c313135E",
                "_RNvCs123_5probe13G_VIRT_PSTATE",
                "_ZN7sosetta22route_a_sosetta_vstate17h0011223344556677E",
            )):
                gpstate_elf = Path(tmp) / f"gpstate_{idx}.elf"
                gpstate_elf.write_bytes(build_minimal_elf64_for_audit(extra_symbol=sym))
                with self.assertRaisesRegex(ValueError, "banned global thread-state symbol"):
                    self.runner.audit_elf_zero_fp_and_symbols(gpstate_elf)

    def test_empty_cpu_list_rejected(self):
        for empty in ("", "   ", ",", " , , "):
            with self.assertRaisesRegex(ValueError, "--cpus must specify at least one"):
                self.runner.parse_cpu_list(empty)
        self.assertEqual(self.runner.parse_cpu_list("cortex-a55, cortex-a76"), ["cortex-a55", "cortex-a76"])

    def test_tamper_rejection_on_extracted_sources(self):
        bad_sleh = "static uint32_t route_a_sosetta_vstate[64];\n"
        with self.assertRaisesRegex(ValueError, "retired global vstate table"):
            self.runner.extract_sleh_sosetta_block_and_dispatch(bad_sleh)

        bad_thread_h = "#define ARM_THREAD_SOSETTA_PSTATE_MASK 0x3u\nstruct machine_thread { uint32_t x; };\n"
        with self.assertRaisesRegex(ValueError, "lacks sosetta_virt_pstate"):
            self.runner.extract_struct_machine_thread(bad_thread_h)

        xnu_dir_env = os.environ.get("SOSETTA_MTHREAD_PROBE_XNU_DIR")
        if xnu_dir_env and Path(xnu_dir_env).is_dir():
            import subprocess
            with tempfile.TemporaryDirectory() as tmp:
                staged = Path(tmp) / "patched"
                for rel, (exp_sz, exp_sha) in self.runner.XNU_SOURCES.items():
                    raw = (Path(xnu_dir_env) / rel).read_bytes()
                    self.assertEqual(len(raw), exp_sz)
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), exp_sha)
                    dst = staged / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(raw)
                for patch in (self.runner.PACGA_PATCH, self.runner.SOSETTA_PATCH):
                    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "apply", str(patch)],
                                   cwd=staged, check=True)
                _, hashes = self.runner.build_extracted_c(staged)
                ev = json.loads(EVIDENCE_PATH.read_text())
                self.assertEqual(hashes, ev["extracted_production_fragments"])


if __name__ == "__main__":
    unittest.main()
