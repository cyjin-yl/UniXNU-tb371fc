"""Sosetta through its Rust CLI: whole-ISA classification, lowering
strategies, the hardware probe's target checks, and the realtime runtime.

The Python translator these tests once imported is retired. Its translations
of every fixture they used are frozen in
tests/fixtures/sosetta_python_translation_cases.json and replayed by
cyjin-yl/sosetta's crates/sosetta-core/tests/translation_cases.rs; target-catalog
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
    def test_frintts_rounds_before_range_check_in_real_c_header(self):
        # Native host calls to the production integer dispatcher; no Arm
        # instruction execution or copied implementation is used as an oracle.
        # Fixed QEMU 39d9bd999c5f126e6cd4b30dad0ec7a556c32c69,
        # target/arm/tcg/vfp_helper.c:1294-1328, rounds then checks range.
        compiler = shutil.which("cc") or shutil.which("clang")
        self.assertIsNotNone(compiler, "a host C compiler is required")
        source = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "sosetta_rt_emulate.h"

#define MIN32 UINT64_C(0xc1e0000000000000)
#define MAX32 UINT64_C(0x41dfffffffc00000)
#define I SOSETTA_RT_FPSR_IOC
#define X SOSETTA_RT_FPSR_IXC
struct boundary {
    uint64_t bits;
    uint64_t outputs[4];
    uint32_t flags[4];
};
/* Columns are RN, RP, RM, RZ. These are authored mathematical bit patterns,
   not outputs computed by the production implementation. */
static const struct boundary cases[] = {
    {MIN32, {MIN32, MIN32, MIN32, MIN32}, {0, 0, 0, 0}},
    {UINT64_C(0xc1e0000000080000), {MIN32, MIN32, MIN32, MIN32}, {X, X, I, X}},
    {UINT64_C(0xc1e0000000100000), {MIN32, MIN32, MIN32, MIN32}, {X, X, I, X}},
    {UINT64_C(0xc1e0000000180000), {MIN32, MIN32, MIN32, MIN32}, {I, X, I, X}},
    {UINT64_C(0xc1e0000000200000), {MIN32, MIN32, MIN32, MIN32}, {I, I, I, I}},
    {MAX32, {MAX32, MAX32, MAX32, MAX32}, {0, 0, 0, 0}},
    {UINT64_C(0x41dfffffffd00000), {MAX32, MIN32, MAX32, MAX32}, {X, I, X, X}},
    {UINT64_C(0x41dfffffffe00000), {MIN32, MIN32, MAX32, MAX32}, {I, I, X, X}},
    {UINT64_C(0x41dffffffff00000), {MIN32, MIN32, MAX32, MAX32}, {I, I, X, X}},
    {UINT64_C(0x41e0000000000000), {MIN32, MIN32, MIN32, MIN32}, {I, I, I, I}},
};
static const uint32_t seeds[] = {0, SOSETTA_RT_FPSR_IDC | X | I | (1u << 3)};
static unsigned checks;

static void initial(struct sosetta_rt_state *st, uint64_t bits, unsigned mode,
                    uint32_t sticky) {
    memset(st, 0, sizeof(*st));
    st->x[7] = UINT64_C(0x123456789abcdef0);
    st->sp = UINT64_C(0x8000);
    st->pc = UINT64_C(0x1000);
    st->nzcv = UINT32_C(0xa0000000);
    st->fpcr = (mode << 22) | (1u << 24);
    st->fpsr = sticky;
    st->virt_pstate = SOSETTA_RT_PSTATE_DIT_BIT | SOSETTA_RT_PSTATE_SSBS_BIT;
    memset(st->v, 0xa5, sizeof(st->v));
    sosetta_rt_vset64(st, 1, 0, bits);
}

static int check(struct sosetta_rt_state *st, const struct sosetta_rt_state *want,
                 uint32_t word, uint32_t policy, int expected_rc) {
    int rc = sosetta_rt_emulate(st, word, NULL, policy);
    checks++;
    if (rc != expected_rc || memcmp(st, want, sizeof(*st)) != 0) {
        fprintf(stderr, "check=%u word=%08x rc=%d fpsr=%08x expected=%08x\n",
                checks, word, rc, st->fpsr, want->fpsr);
        return 0;
    }
    return 1;
}

int main(void) {
    const uint32_t policy = SOSETTA_RT_FEAT_ALL & ~SOSETTA_RT_FEAT_FCMA;
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        for (unsigned mode = 0; mode < 4; mode++) {
            for (unsigned is_x = 0; is_x < 2; is_x++) {
                unsigned col = is_x ? mode : 3u;
                for (unsigned rd = 0; rd < 2; rd++) {
                    for (size_t s = 0; s < sizeof(seeds) / sizeof(seeds[0]); s++) {
                        struct sosetta_rt_state st, want;
                        initial(&st, cases[c].bits, mode, seeds[s]);
                        memcpy(&want, &st, sizeof(want));
                        sosetta_rt_vzero(&want, rd);
                        sosetta_rt_vset64(&want, rd, 0, cases[c].outputs[col]);
                        want.fpsr |= cases[c].flags[col];
                        want.pc += 4;
                        uint32_t word = UINT32_C(0x1e684020) | (is_x << 15) | rd;
                        if (!check(&st, &want, word, policy, SOSETTA_RT_HANDLED)) {
                            return 1;
                        }

                        initial(&st, cases[c].bits, mode, seeds[s]);
                        sosetta_rt_vset64(&st, 1, 1, UINT64_C(0x401c000000000000));
                        memcpy(&want, &st, sizeof(want));
                        sosetta_rt_vset64(&want, rd, 0, cases[c].outputs[col]);
                        sosetta_rt_vset64(&want, rd, 1, UINT64_C(0x401c000000000000));
                        want.fpsr |= cases[c].flags[col];
                        want.pc += 4;
                        word = UINT32_C(0x4e61e820) | (is_x << 29) | rd;
                        if (!check(&st, &want, word, policy, SOSETTA_RT_HANDLED)) {
                            return 1;
                        }
                    }
                }
            }
        }
    }

    struct sosetta_rt_state st, want;
    initial(&st, UINT64_C(0x41e0000000000000), 0, SOSETTA_RT_FPSR_IDC);
    sosetta_rt_vset64(&st, 1, 1, UINT64_C(0xc00a000000000000)); /* -3.25 */
    memcpy(&want, &st, sizeof(want));
    sosetta_rt_vset64(&want, 0, 0, MIN32);
    sosetta_rt_vset64(&want, 0, 1, UINT64_C(0xc008000000000000)); /* -3 */
    want.fpsr |= I | X;
    want.pc += 4;
    if (!check(&st, &want, UINT32_C(0x4e61e820), policy, SOSETTA_RT_HANDLED)) {
        return 1;
    }

    static const struct {
        uint32_t word;
        uint64_t bits, output;
        uint32_t flags;
    } widths[] = {
        {UINT32_C(0x1e284020), UINT64_C(0xcf000000), UINT64_C(0xcf000000), 0},
        {UINT32_C(0x1e284020), UINT64_C(0xcf000001), UINT64_C(0xcf000000), I},
        {UINT32_C(0x1e284020), UINT64_C(0x4f000000), UINT64_C(0xcf000000), I},
        {UINT32_C(0x1e694020), UINT64_C(0xc3e0000000000000), UINT64_C(0xc3e0000000000000), 0},
        {UINT32_C(0x1e694020), UINT64_C(0xc3e0000000000001), UINT64_C(0xc3e0000000000000), I},
        {UINT32_C(0x1e694020), UINT64_C(0x43e0000000000000), UINT64_C(0xc3e0000000000000), I},
    };
    for (size_t n = 0; n < sizeof(widths) / sizeof(widths[0]); n++) {
        initial(&st, widths[n].bits, 0, SOSETTA_RT_FPSR_IDC);
        memcpy(&want, &st, sizeof(want));
        sosetta_rt_vzero(&want, 0);
        sosetta_rt_vset64(&want, 0, 0, widths[n].output);
        want.fpsr |= widths[n].flags;
        want.pc += 4;
        if (!check(&st, &want, widths[n].word, policy, SOSETTA_RT_HANDLED)) {
            return 1;
        }
    }

    static const uint32_t words[] = {UINT32_C(0x1e684020), UINT32_C(0x4e61e820)};
    for (size_t n = 0; n < sizeof(words) / sizeof(words[0]); n++) {
        initial(&st, UINT64_C(0xc1e0000000080000), 0, X);
        memcpy(&want, &st, sizeof(want));
        if (!check(&st, &want, words[n], policy & ~SOSETTA_RT_FEAT_FRINTTS,
                   SOSETTA_RT_UNHANDLED)) {
            return 1;
        }
    }
    printf("frint-boundary-checks=%u\n", checks);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src, exe = root / "frint-boundary.c", root / "frint-boundary"
            src.write_text(source, encoding="utf-8")
            compiled = subprocess.run([
                compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DSOSETTA_RT_NO_HW_FP=1", "-DSOSETTA_RT_REQUIRE_MEM_OPS=1",
                "-I", str(sosetta_cli.include_dir()),
                str(src), "-o", str(exe),
            ], capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            checked = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertEqual(checked.stdout, "frint-boundary-checks=649\n")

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
        inc_dir = sosetta_cli.include_dir()
        clang = shutil.which("clang")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            el0_bin = root / "rt-guest"
            el0 = subprocess.run([
                clang, "--target=aarch64-linux-gnu", "-O2", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector", "-mgeneral-regs-only",
                "-nostdlib", "-static", "-fuse-ld=lld", "-Wl,-e,_start",
                "-Wl,--build-id=none", "-Wall", "-Wextra", "-Werror",
                "-I", str(inc_dir),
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
                "-I", str(inc_dir), "-Wall", "-Wextra", "-Werror",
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
        rt_dir = sosetta_cli.include_dir()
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




class PostRiirUpgradeContractTests(unittest.TestCase):
    def _build_multifunc_signed_macho(self, text_words, fn_offsets, *, text_size=None, const_offset=0x800, const_size=16):
        """Construct a minimal thin arm64e MH_EXECUTE with LC_FUNCTION_STARTS and ad-hoc CodeDirectory."""
        import hashlib, struct
        base, text_off, sig_off = 0x100000000, 0x400, 0x1000
        code_bytes = b"".join(struct.pack("<I", w) for w in text_words)
        actual_text_size = text_size if text_size is not None else len(code_bytes)
        assert actual_text_size >= len(code_bytes)

        uleb = bytearray()
        prev = 0
        for off in fn_offsets:
            delta = off - prev
            prev = off
            while True:
                b = delta & 0x7F
                delta >>= 7
                uleb.append(b | (0x80 if delta else 0))
                if not delta:
                    break
        while len(uleb) % 8 != 0:
            uleb.append(0)
        fs_bytes = bytes(uleb)

        fs_off = sig_off
        # Mach-O LC_CODE_SIGNATURE must be 16-byte aligned and CodeDirectory codeLimit == real_sig_off
        while len(fs_bytes) % 16 != 0:
            fs_bytes += b"\0"
        real_sig_off = fs_off + len(fs_bytes)
        n_pages = (real_sig_off + 0xFFF) // 0x1000
        ident = b"post-riir-contract\0"
        ident_off = 48
        hash_off = max(88, (ident_off + len(ident) + 7) // 8 * 8)
        cd = bytearray(hash_off + 32 * n_pages)
        struct.pack_into(
            ">9I4BI", cd, 0,
            0xFADE0C02, len(cd), 0x20100, 2,
            hash_off, ident_off, 0, n_pages, real_sig_off,
            32, 2, 0, 12, 0,
        )
        cd[ident_off:ident_off + len(ident)] = ident
        sb_len = 20 + len(cd)
        link_filesz = len(fs_bytes) + sb_len

        def sec(name, off, sz, flags):
            return struct.pack("<16s16s2Q8I", name.encode(), b"__TEXT", base + off, sz, off, 2, 0, 0, flags, 0, 0, 0)

        lc_text = (
            struct.pack("<2I16s4Q4I", 0x19, 232, b"__TEXT", base, sig_off, 0, sig_off, 5, 5, 2, 0)
            + sec("__text", text_off, actual_text_size, 0x80000400)
            + sec("__const", const_offset, const_size, 0)
        )
        lc_link = struct.pack("<2I16s4Q4I", 0x19, 72, b"__LINKEDIT", base + sig_off, 0x1000, sig_off, link_filesz, 1, 1, 0, 0)
        lc_fs = struct.pack("<4I", 0x26, 16, fs_off, len(fs_bytes))
        lc_main = struct.pack("<2I2Q", 0x80000028, 24, fn_offsets[0], 0)
        lc_sig = struct.pack("<4I", 0x1D, 16, real_sig_off, sb_len)
        cmds = [lc_text, lc_link, lc_fs, lc_main, lc_sig]

        data = bytearray(sig_off + link_filesz)
        data[:32] = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0x80000002, 2, len(cmds), sum(map(len, cmds)), 0, 0)
        at = 32
        for cmd in cmds:
            data[at:at + len(cmd)] = cmd
            at += len(cmd)
        data[text_off:text_off + len(code_bytes)] = code_bytes
        # Non-zero sentinel in __const
        struct.pack_into("<I", data, const_offset + const_size - 4, 0xDEADBEEF)
        data[fs_off:fs_off + len(fs_bytes)] = fs_bytes

        for pidx in range(n_pages):
            lo = pidx * 0x1000
            hi = min((pidx + 1) * 0x1000, real_sig_off)
            cd[hash_off + 32 * pidx:hash_off + 32 * (pidx + 1)] = hashlib.sha256(bytes(data[lo:hi])).digest()
        data[real_sig_off:real_sig_off + sb_len] = struct.pack(">5I", 0xFADE0CC0, sb_len, 1, 0, 20) + cd
        return bytes(data)

    # fn0 holds the sites; fn1 at 0x41c is libsyscall's __getpid shape, with a
    # lowerable ctz inside its window. Its early exit returns with the
    # reservation set, which the reference treats as an escape.
    GETPID_STYLE = [
        SB,          # 0x400: 12 B island
        CNTVCTSS_X8, # 0x404: 12 B island
        0x94000005,  # 0x408: bl 0x41c
        SHA512H,     # 0x40c: no rule -> tier1_emulate_only
        0x9AC01020,  # 0x410: irg -> architectural_unlowerable
        FJCVTZS,     # 0x414: 140 B island
        0xD65F03C0,  # 0x418: ret
        0x885F7D2A,  # 0x41c: ldxr w10, [x9]
        CTZ_X0_X1,   # 0x420: inside the window -> exclusive_blocked
        0x3500004A,  # 0x424: cbnz w10, 0x42c
        0x881F7D20,  # 0x428: stxr wzr, w0, [x9]
        0xD65F03C0,  # 0x42c: ret
    ]

    def _translate(self, folder, name, image, *flags):
        """Translate and verify through the CLI; the Sosetta section of the report."""
        source = folder / f"{name}.macho"
        source.write_bytes(image)
        common = ["--target", TARGET, "--plain-pointer-abi", "--retained", "report", *flags]
        sosetta_cli.run("translate", *common, "--input", source,
                        "--output", folder / f"{name}.out", "--report", folder / f"{name}.json")
        verified = json.loads(sosetta_cli.run("verify", *common, "--original", source,
                                              "--translated", folder / f"{name}.out", "--report", folder / f"{name}.json"))
        self.assertTrue(verified["verified"])
        return json.loads((folder / f"{name}.json").read_text(encoding="utf-8"))["sosetta"]

    def test_cli_closed_store_exclusive_keeps_islands_that_the_reference_blocks(self):
        # __text is exactly the code (0x400..0x430) and __const is 0x480..0xff8,
        # so the segment has no tail pool and the only bytes no section owns
        # are 0x430..0x480: 64 B after the 16 B guard.
        image = self._build_multifunc_signed_macho(self.GETPID_STYLE, [0x400, 0x41C], const_offset=0x480, const_size=0xB78)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            reference = self._translate(folder, "reference", image, "--legacy-v1")
            self.assertIsNone(reference["island_pool"])
            self.assertEqual(reference["lowered"]["islands"], [])
            self.assertTrue(reference["exclusive_state"]["unresolved_escape_blocks_islands"])
            self.assertNotIn("store_exclusives_closed", reference["exclusive_state"])

            report = self._translate(folder, "post", image)
            state = report["exclusive_state"]
            self.assertEqual(state["mode"], "closed-consumers-v1")
            # The escape is still listed; it blocks nothing because the store-exclusive is closed.
            self.assertEqual([escape["va"] for escape in state["escapes"]], ["0x10000042c"])
            self.assertEqual((state["store_exclusives"], state["store_exclusives_closed"], state["open_store_exclusives"]),
                             (1, True, []))
            self.assertFalse(state["unresolved_escape_blocks_islands"])
            pool = report["island_pool"]
            self.assertEqual((pool["va"], pool["bytes"], pool["used_bytes"], pool["span_count"]), ("0x100000440", 64, 24, 1))
            self.assertEqual(pool["spans"][0]["section"], "__text")
            self.assertEqual(report["lowered"]["by_rule"], {"cntvctss": 1, "sb": 1})
            self.assertEqual(report["retained_runtime_tiers"],
                             {"tier2_jit_eligible": 1, "tier1_emulate_only": 1,
                              "exclusive_blocked": 1, "architectural_unlowerable": 1})

            # The same code in a __text declared up to 0x480: the zeros after the
            # code now belong to the section, and no pool is taken from them.
            padded = self._build_multifunc_signed_macho(self.GETPID_STYLE, [0x400, 0x41C], text_size=0x80,
                                                        const_offset=0x480, const_size=0xB78)
            report = self._translate(folder, "padded", padded)
            self.assertIsNone(report["island_pool"])
            self.assertEqual(report["lowered"]["islands"], [])
            self.assertEqual(report["retained_runtime_tiers"]["tier2_jit_eligible"], 3)

    def test_cli_open_store_exclusive_blocks_every_island(self):
        # fn2 at 0x430 consumes whatever fn1's early exit left: bl 0x41c; stxr w2, x0, [x1]; ret.
        words = self.GETPID_STYLE + [0x97FFFFFB, 0xC8027C20, 0xD65F03C0]
        image = self._build_multifunc_signed_macho(words, [0x400, 0x41C, 0x430], const_offset=0x480, const_size=0xB78)
        with tempfile.TemporaryDirectory() as directory:
            report = self._translate(Path(directory), "open", image)
        state = report["exclusive_state"]
        self.assertEqual((state["store_exclusives"], state["store_exclusives_closed"]), (2, False))
        self.assertEqual(state["open_store_exclusives"],
                         [dict(va="0x100000434", at="0x100000434",
                               reason="reachable from a call return without a load-exclusive")])
        self.assertTrue(state["unresolved_escape_blocks_islands"])
        self.assertEqual(report["lowered"]["islands"], [])
        self.assertEqual(report["retained_runtime_tiers"]["exclusive_blocked"], 4)

    def test_batch_admits_an_escape_only_while_no_supplied_store_exclusive_is_open(self):
        import route_a_batch as batch
        # img_a: sb; cbnz x0, 0x40c; ret; bl 0x414; ret;  fn1: ldxr x0, [x1]; ret
        # fn1 returns with the reservation set and nothing in img_a consumes it.
        img_a = self._build_multifunc_signed_macho(
            [SB, 0xB5000040, 0xD65F03C0, 0x94000002, 0xD65F03C0, 0xC85F7C20, 0xD65F03C0], [0x400, 0x414])
        img_b = self._build_multifunc_signed_macho([CNTVCTSS_X8, 0xD65F03C0], [0x400])
        # img_c: a store-exclusive at its entry takes whatever reservation its caller holds.
        img_c = self._build_multifunc_signed_macho([0xC8027C20, 0xD65F03C0], [0x400])
        rows = {}
        for name, image in (("img_a", img_a), ("img_b", img_b), ("img_c", img_c)):
            _, report = sosetta_cli.translate(image, target=TARGET, retained="report")
            report["owner_trust_entry_ready"] = False
            rows[name] = batch.result_summary(name, report)
        state_a = rows["img_a"]["sosetta"]["exclusive_state"]
        self.assertEqual(rows["img_a"]["sosetta"]["lowered_by_rule"], {"sb": 1})
        self.assertEqual((len(state_a["escapes"]), state_a["store_exclusives_closed"]), (1, True))
        self.assertFalse(rows["img_c"]["sosetta"]["exclusive_state"]["store_exclusives_closed"])

        closed = batch.sosetta_domain_admission([rows["img_a"], rows["img_b"]])
        self.assertTrue(closed["admitted"])
        self.assertEqual(closed["live_state_escapes"][0]["owner"], "img_a")
        self.assertEqual((closed["open_store_exclusive_owners"], closed["blocked"]), ([], []))

        refused = batch.sosetta_domain_admission(list(rows.values()))
        self.assertFalse(refused["admitted"])
        self.assertEqual([owner["owner"] for owner in refused["open_store_exclusive_owners"]], ["img_c"])
        self.assertEqual(refused["blocked"][0]["owner"], "img_a")

        # A report without the closure, as --legacy-v1 writes it, counts as open.
        legacy = json.loads(json.dumps(rows["img_b"]))
        for key in ("store_exclusives_closed", "open_store_exclusives"):
            del legacy["sosetta"]["exclusive_state"][key]
        unknown = batch.sosetta_domain_admission([rows["img_a"], legacy])
        self.assertFalse(unknown["admitted"])
        self.assertEqual(unknown["open_store_exclusive_owners"],
                         [dict(owner="img_b", closure_reported=False, open_store_exclusives=[])])

    def test_post_riir_evidence_and_source_manifest_guardrails(self):
        raw_text = (ROOT / "docs/evidence/sosetta-post-riir-20261202.json").read_text(encoding="utf-8")
        self.assertNotIn("/work/", raw_text)
        ev = json.loads(raw_text)
        self.assertEqual(ev["schema"], "sosetta-post-riir-upgrade-v1")
        self.assertFalse(ev["os_boot_verified"])
        self.assertFalse(ev["apple_userspace_verified"])
        self.assertFalse(ev["xnu_kernel_boot_verified"])
        self.assertFalse(ev["physical_tb371fc_verified"])

        dyld = ev["standalone_real_inputs"]["ipados_27_0_1_dyld"]
        self.assertEqual(dyld["post_riir_default"]["lowered"]["by_rule"], {"cntvctss": 2, "sb": 1})
        self.assertEqual(dyld["post_riir_default"]["retained_sites_total"], 1343)
        self.assertEqual(
            dyld["post_riir_default"]["retained_runtime_tiers"],
            {
                "architectural_unlowerable": 1196,
                "exclusive_blocked": 0,
                "tier1_emulate_only": 147,
                "tier2_jit_eligible": 0,
            },
        )
        self.assertTrue(dyld["post_riir_default"]["verify"]["verified"])
        self.assertEqual(dyld["legacy_v1_mode"]["retained_sites_total"], 1346)
        self.assertTrue(dyld["legacy_v1_mode"]["verify"]["verified"])

        mt = ev["xnu_12377_machine_thread_layout"]["configurations"]
        for cfg_name, expected_sz in (
            ("route_a_ordinary_arm64_release", 256),
            ("route_a_ordinary_arm64_xnupost", 280),
            ("route_a_ordinary_arm64_sched_hygiene_xnupost", 320),
        ):
            self.assertEqual(mt[cfg_name]["mt_sizeof_before"], expected_sz)
            self.assertEqual(mt[cfg_name]["mt_sizeof_after"], expected_sz)
            self.assertEqual(mt[cfg_name]["mt_alignof"], 8)
            self.assertEqual(mt[cfg_name]["mt_off_sosetta_virt_pstate"], expected_sz - 4)

        self.assertTrue(ev["macho_rt_archive"]["zero_fp_verified"])
        self.assertEqual(ev["macho_rt_archive"]["total_fp_simd_instruction_count"], 0)
        for run in ev["el1_roundtrip_probe"]["runs"]:
            self.assertEqual((run["checks_passed"], run["checks_failed"]), (15, 0))

        manifest = json.loads((ROOT / "upstream/source-manifest.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(manifest["files"]), 668)
        self.assertFalse(any(entry["path"].startswith("sosetta/") for entry in manifest["files"]))
        self.assertFalse((ROOT / "configs/sosetta-targets.json").exists())
        self.assertFalse((ROOT / "scripts/sosetta_runtime/build_macho_rt.py").exists())
        for hdr in ("sosetta_rt_emulate.h", "sosetta_rt_ffi.h", "sosetta_rt_jit.h"):
            self.assertFalse((ROOT / "scripts/sosetta_runtime" / hdr).exists())
            self.assertTrue((sosetta_cli.include_dir() / hdr).is_file())
        pin = sosetta_cli.pinned_source()
        self.assertEqual(pin["repository"], sosetta_cli.SOSETTA_REPO_URL)
        sroot = sosetta_cli.sosetta_root()
        self.assertTrue((sroot / "crates/sosetta-core/src/runtime_tier.rs").is_file())
        self.assertTrue(sosetta_cli.catalog_path().is_file())


if __name__ == "__main__":
    unittest.main()
