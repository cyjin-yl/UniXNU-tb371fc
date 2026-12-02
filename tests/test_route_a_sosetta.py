"""Sosetta through its Rust CLI: whole-ISA classification, lowering
strategies, the hardware probe's target checks, and the realtime runtime.

The Python translator these tests once imported is retired. Its translations
of every fixture they used are frozen in
tests/fixtures/sosetta_python_translation_cases.json and replayed by
sosetta/crates/sosetta-core/tests/translation_cases.rs; target-catalog
mutations are checked in sosetta-core's target.rs. Inputs are authored
fixtures; lowering sequences are executed against the original instructions
by scripts/sosetta_probe/run.py, not here.
"""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import sosetta_cli
from sosetta_probe import hardware as hw_probe

TARGET = "sm8250-kryo585"
LDAPUR_8, LDAPUR_0, FJCVTZS, EOR3 = 0xD9408041, 0xD9400041, 0x1E7E00A3, 0xCE031041
SHA512H, SB = 0xCE608020, 0xD50330FF
CNTVCTSS_X8, CTZ_X0_X1 = 0xD53BE0C8, 0xDAC01820
FRAME = 0xA0


def classify(words):
    return {word: (row["status"], row["name"], row["feature"], row["requires"])
            for word, row in sosetta_cli.classify(words, target=TARGET).items()}


class ClassificationTests(unittest.TestCase):
    def test_system_class_is_an_exact_el0_allow_list(self):
        expected = {
            0xD503201F: ("native", "nop", None), 0xD503237F: ("native", "pacibsp", None),
            0xD5033FDF: ("native", "isb", None), 0xD50330FF: ("foreign", "sb", "FEAT_SB"),
            0xD503415F: ("foreign", "msr dit, #1", "FEAT_DIT"), 0xD500401F: ("foreign", "cfinv", "FEAT_FlagM"),
            0xD500405F: ("foreign", "axflag", "FEAT_FlagM2"), 0xD53BD068: ("native", "mrs TPIDRRO_EL0", None),
            0xD51BD068: ("privileged", "msr TPIDRRO_EL0", None),
            0xD53B4068: ("foreign", "mrs TINDEX_EL0", "FEAT_S1POE2"),
            0xD51EF1A0: ("foreign", "msr S3_6_C15_C1_5", "IMPLEMENTATION_DEFINED"),
            0xD53BE0C8: ("foreign", "mrs CNTVCTSS_EL0", "FEAT_ECV"),
            0xD5380000: ("privileged", "mrs S3_0_C0_C0_0", None),
            0xD50B7D20: ("foreign", "dc cvadp", "FEAT_DPB2"),
        }
        verdicts = classify(set(expected) | {0xD503237F, 0xD53BE040})
        for word, (status, name, feature) in expected.items():
            with self.subTest(hex(word)):
                self.assertEqual(verdicts[word][:3], (status, name, feature))
        self.assertEqual(verdicts[0xD503237F][3], "plain-pointer ABI")
        self.assertEqual(verdicts[0xD53BE040][3], "CNTKCTL_EL1.EL0VCTEN")

    def test_feature_gated_decoding_names_the_missing_feature_and_fails_closed(self):
        expected = {
            0xDAC10820: ("foreign", "FEAT_PAuth"), 0xD61F081F: ("foreign", "FEAT_PAuth"),
            FJCVTZS: ("foreign", "FEAT_JSCVT"), LDAPUR_8: ("foreign", "FEAT_LRCPC2"),
            0x3A00080D: ("foreign", "FEAT_FlagM"), 0x1E284020: ("foreign", "FEAT_FRINTTS"),
            EOR3: ("foreign", "FEAT_SHA3"), SHA512H: ("foreign", "FEAT_SHA512"),
            0x6E82C420: ("foreign", "FEAT_FCMA"), 0x9AC01020: ("foreign", "FEAT_MTE"),
            0xD5900040: ("foreign", "FEAT_S1POE2"), 0xDAC1BBFE: ("foreign", "FEAT_PAuth_LR"),
            0x00201000: ("foreign", "APPLE_AMX"), 0x04200000: ("foreign", "FEAT_SVE_OR_SME"),
            0x38BFC020: ("native", None), 0x88A27C20: ("native", None), 0x2E829420: ("native", None),
            0xD4000001: ("native", None), 0xD4000002: ("privileged", None), 0xD69F03E0: ("privileged", None),
            0xFFFFFFFF: ("unknown", "UNKNOWN_ENCODING"),
        }
        verdicts = classify(expected)
        for word, (status, feature) in expected.items():
            with self.subTest(hex(word)):
                self.assertEqual((verdicts[word][0], verdicts[word][2]), (status, feature))


class LoweringTests(unittest.TestCase):
    def test_rules_choose_documented_strategies_and_emit_only_target_instructions(self):
        expected = {
            LDAPUR_0: ("inline", "same_address", 1), LDAPUR_8: ("island", "destination_as_address", 2),
            0x991000C5: ("island", "base_adjust", 3),       # stlur w5, [x6, #-256]
            0xD90100E7: ("island", "stack_scratch", 6),     # stlur x7, [x7, #16]
            0xD90083E0: ("island", "stack_scratch", 6),     # stlur x0, [sp, #8]
            FJCVTZS: ("island", "stack_scratch", 34), 0xD500403F: ("island", "flag_branch_tree", 10),
            0xD500401F: ("island", "stack_scratch", 7), 0xBA038460: ("inline", "empty_mask", 1),
            EOR3: ("island", "two_step", 2), 0xCE010421: ("inline", "identity", 1),
            0xCE231021: ("island", "stack_scratch", 6),     # bcax v1, v1, v3, v4
            0xCE834441: ("island", "reversible_source", 4), 0xCE830041: ("inline", "no_rotation", 1),
            SB: ("island", "barrier_pair", 2),
            CNTVCTSS_X8: ("island", "isb_mrs_cntvct", 2),
            CTZ_X0_X1: ("island", "rbit_clz", 2),
            0x5AC0183F: ("inline", "zero_destination", 1),  # ctz wzr, w1
        }
        words = [*expected, SHA512H, 0x8B020020, 0xD91383E0]  # the last is stlur x0, [sp, #-200]
        rows = sosetta_cli.lower(words, target=TARGET, site_va=0x1000, pool_va=0x2000, pool_bytes=0x1000)
        emitted = set()
        for (word, (kind, strategy, length)), row in zip(expected.items(), rows):
            with self.subTest(hex(word)):
                lowering = row["lowering"]
                self.assertEqual((lowering["kind"], lowering["strategy"], len(lowering["words"])), (kind, strategy, length))
                self.assertEqual(lowering["stack_bytes"], FRAME if strategy == "stack_scratch" else 0)
                emitted.update(lowering["words"])
        self.assertEqual({verdict[0] for verdict in classify(emitted).values()}, {"native"})
        self.assertEqual([row.get("lowering", "absent") for row in rows[-3:-1]], [None, None])
        self.assertEqual(rows[-1].get("reject"), "sp_relative_access_below_red_zone")


class HardwareProbeTests(unittest.TestCase):
    def test_sm8250_observed_id_registers_match_target_profile(self):
        target = sosetta_cli.load(TARGET)
        raw = {
            "AT_HWCAP": "0x0000000000119fff",
            "AT_HWCAP2": "0x0000000000000000",
            "ID_AA64ISAR0_EL1": "0x0000100010211120",
            "ID_AA64ISAR1_EL1": "0x0000000000100001",
            "ID_AA64PFR0_EL1": "0x0000000000110011",
            "ID_AA64PFR1_EL1": "0x0000000000000010",
            "ID_AA64MMFR2_EL1": "0x0000000000000000",
        }
        decoded = hw_probe.decode_id_fields(raw)
        result = hw_probe.check_target_alignment(target, raw, decoded)
        self.assertTrue(result["passed"], result)
        self.assertEqual(result["checked_core_fields"], 58)
        raw_bad = dict(raw, ID_AA64ISAR1_EL1="0x0000000000200001")
        bad_result = hw_probe.check_target_alignment(target, raw_bad, hw_probe.decode_id_fields(raw_bad))
        self.assertFalse(bad_result["passed"])
        self.assertTrue(any("LRCPC" in item for item in bad_result["mismatches"]))

    def test_boundary_matrix_words_match_sosetta_classification(self):
        cases = hw_probe.boundary_cases()
        verdicts = classify({item["word"] for item in cases})
        for item in cases:
            status, _, feature, _ = verdicts[item["word"]]
            with self.subTest(item["name"]):
                if item["group"] == "retained_dyld":
                    self.assertEqual((status, feature), ("foreign", item["feature"]))
                elif item["group"] == "isa_boundary":
                    if item["feature"].endswith("_HINT"):
                        self.assertEqual(status, "native")
                    else:
                        self.assertEqual((status, feature), ("foreign", item["feature"]))
                elif item["group"] in ("kernel_el0", "lse2_alignment"):
                    self.assertEqual(status, "native")


class RealtimeRuntimeTests(unittest.TestCase):
    def test_xnu_undef_patch_targets_sleh_with_pan_safe_el1_guardrails(self):
        patch = (ROOT / "patches/route-a-sosetta-undef-12377.patch").read_text(encoding="utf-8")
        for marker in (
            "diff --git a/osfmk/arm64/sleh.c b/osfmk/arm64/sleh.c",
            "CONFIG_ROUTE_A_SOSETTA_UNDEF",
            "SOSETTA_RT_NO_HW_FP",
            "SOSETTA_RT_REQUIRE_MEM_OPS",
            "copyin(",
            "copyout(",
            "sosetta_rt_emulate(",
            "sosetta_rt_emulate_align(",
            "handle_alignment_fault_from_user",
            "os_boot_verified=false",
        ):
            self.assertIn(marker, patch)

    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld.lld"),
                         "clang and ld.lld are required for freestanding AArch64 runtime compilation")
    def test_realtime_runtime_compiles_for_el0_jit_and_el1_kernel_modes(self):
        rt_dir = ROOT / "scripts/sosetta_runtime"
        clang = shutil.which("clang")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            el0_bin = root / "rt-guest"
            el0 = subprocess.run([
                clang, "--target=aarch64-linux-gnu", "-O2", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector", "-mgeneral-regs-only",
                "-nostdlib", "-static", "-fuse-ld=lld", "-Wl,-e,_start",
                "-Wl,--build-id=none", "-Wall", "-Wextra", "-Werror",
                "-o", str(el0_bin), str(rt_dir / "rt_guest.c"),
            ], capture_output=True, text=True, timeout=120)
            self.assertEqual(el0.returncode, 0, el0.stderr)
            self.assertTrue(el0_bin.stat().st_size > 0)

            el1_src = root / "el1_probe.c"
            el1_src.write_text(
                '#include "sosetta_rt_emulate.h"\n'
                "int probe_el1(struct sosetta_rt_state *st, uint32_t w, const struct sosetta_rt_ops *ops) {\n"
                "    return sosetta_rt_emulate(st, w, ops, SOSETTA_RT_FEAT_ALL) |\n"
                "           sosetta_rt_emulate_align(st, w, ops, SOSETTA_RT_FEAT_ALL);\n"
                "}\n",
                encoding="utf-8",
            )
            el1 = subprocess.run([
                clang, "--target=aarch64-linux-gnu", "-O2", "-ffreestanding",
                "-fno-builtin", "-mgeneral-regs-only",
                "-DSOSETTA_RT_NO_HW_FP=1", "-DSOSETTA_RT_REQUIRE_MEM_OPS=1",
                "-I", str(rt_dir), "-Wall", "-Wextra", "-Werror",
                "-c", "-o", str(root / "el1.o"), str(el1_src),
            ], capture_output=True, text=True, timeout=120)
            self.assertEqual(el1.returncode, 0, el1.stderr)


    def test_xnu_rust_ffi_patch_and_roundtrip_evidence_guardrails(self):
        patch = (ROOT / "patches/route-a-sosetta-rust-ffi-12377.patch").read_text(encoding="utf-8")
        for marker in (
            "diff --git a/osfmk/arm64/sleh.c b/osfmk/arm64/sleh.c",
            "CONFIG_ROUTE_A_SOSETTA_RUST_FFI",
            "#include <arm64/sosetta_rt_ffi.h>",
            "LCK_MTX_DECLARE(route_a_sosetta_cas_mtx, &route_a_sosetta_lck_grp)",
            "lck_mtx_lock(&route_a_sosetta_cas_mtx);",
            "lck_mtx_unlock(&route_a_sosetta_cas_mtx);",
            "case ESR_EC_MSR_TRAP:",
            "handle_uncategorized(&context->ss);",
            "handle_alignment_fault_from_user",
            "sosetta_rt_emulate_rs(",
            "sosetta_rt_emulate_align_rs(",
            "os_boot_verified=false",
            "apple_userspace_verified=false",
        ):
            self.assertIn(marker, patch)

        # Ensure CAS lock/unlock never acquires lck_spin_lock across copyin/copyout
        cas_block = patch.split("route_a_sosetta_cas_lock", 1)[1].split("static const struct sosetta_rt_ops", 1)[0]
        self.assertNotIn("lck_spin_lock", cas_block)

        ev = json.loads((ROOT / "docs/evidence/xnu12377-sosetta-rt-roundtrip-20261202.json").read_text(encoding="utf-8"))
        self.assertFalse(ev["os_boot_verified"])
        self.assertFalse(ev["apple_userspace_verified"])
        self.assertFalse(ev["xnu_kernel_boot_verified"])
        self.assertTrue(ev["macho_archive"]["zero_fp_verified"])
        self.assertEqual(ev["macho_archive"]["total_fp_simd_instruction_count"], 0)
        self.assertEqual(ev["macho_archive"]["external_undefined_symbols"], ["_bzero", "_memcpy"])
        self.assertEqual(ev["xnu_12377_kernel_link"]["sleh_object"]["fp_simd_instruction_count"], 0)
        self.assertEqual(ev["xnu_12377_kernel_link"]["linked_kernel_candidate"]["undefined_symbol_count"], 0)
        self.assertEqual(ev["el1_roundtrip_verification"]["runs"][0]["cpu"], "cortex-a77")
        self.assertEqual(ev["el1_roundtrip_verification"]["runs"][0]["checks_passed"], 15)
        self.assertEqual(ev["el1_roundtrip_verification"]["runs"][0]["checks_failed"], 0)

    @unittest.skipUnless(shutil.which("clang"), "clang is required for C11 FFI ABI static assertions")
    def test_sosetta_rt_ffi_header_passes_c11_abi_static_assertions(self):
        rt_dir = ROOT / "scripts/sosetta_runtime"
        clang = shutil.which("clang")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            probe_c = root / "ffi_abi_check.c"
            probe_c.write_text(
                '#include "sosetta_rt_ffi.h"\n'
                "int check_ffi_entry(struct sosetta_rt_state *st, uint32_t w, const struct sosetta_rt_ops *ops) {\n"
                "    return sosetta_rt_emulate_rs(st, w, ops, SOSETTA_RT_FEAT_ALL & ~SOSETTA_RT_FEAT_FCMA) |\n"
                "           sosetta_rt_emulate_align_rs(st, w, ops, SOSETTA_RT_FEAT_ALL & ~SOSETTA_RT_FEAT_FCMA);\n"
                "}\n",
                encoding="utf-8",
            )
            res = subprocess.run([
                clang, "--target=aarch64-linux-gnu", "-std=c11", "-O2", "-ffreestanding",
                "-mgeneral-regs-only", "-I", str(rt_dir), "-Wall", "-Wextra", "-Werror",
                "-c", "-o", str(root / "ffi_abi_check.o"), str(probe_c),
            ], capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
