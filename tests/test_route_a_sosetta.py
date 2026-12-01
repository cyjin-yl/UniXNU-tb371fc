"""Sosetta: target description, whole-ISA classification, lowering and translation.

Inputs are authored fixtures. The lowering sequences themselves are executed
against the original instructions by scripts/sosetta_probe/run.py, not here.
"""

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from arm64_lowering.macho import parse_macho
from arm64_lowering.pipeline import rewrite_userland, verify_code_pages
from sosetta import classify, encode, islands, rules, system, target as targets, translate
from sosetta.cli import thin_arm64e
from test_route_a_pipeline import signed_fixture

LLVM = shutil.which("llvm-mc")
needs_llvm = unittest.skipUnless(LLVM, "llvm-mc is required for feature-gated decoding")
TARGET = "sm8250-kryo585"
BASE = 0x100000000
PACIASP, RETAA, RET = 0xD503233F, 0xD65F0BFF, 0xD65F03C0
LDAPUR_8, LDAPUR_0, FJCVTZS, EOR3 = 0xD9408041, 0xD9400041, 0x1E7E00A3, 0xCE031041
SHA512H, SB, MRS_TPIDRRO = 0xCE608020, 0xD50330FF, 0xD53BD068


class TargetTests(unittest.TestCase):
    def test_declared_features_equal_observed_hwcap_and_documented_core_intersection(self):
        target = targets.load(TARGET)
        self.assertEqual(target.features, targets.hwcap_features(0x119FFF))
        self.assertNotIn("FEAT_PAuth", target.features)
        self.assertNotIn("FEAT_LRCPC2", target.features)
        self.assertFalse(target.summary()["physical_execution_verified"])
        # One core gaining a feature must not widen the target: threads migrate.
        widened = json.loads(targets.CONFIG.read_text())
        widened["targets"][TARGET]["described"]["cores"]["cortex-a77"]["ID_AA64ISAR1_EL1"]["JSCVT"] = 1
        catalog = json.loads(targets.CONFIG.read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "widened.json"
            path.write_text(json.dumps(widened))
            self.assertEqual(targets.load(TARGET, path).features, target.features)
            for label, edit in (
                    ("hwcap", lambda r: r["observed"].update(at_hwcap="0x11bfff")),
                    ("core", lambda r: r["described"]["cores"]["cortex-a55"]["ID_AA64ISAR1_EL1"].update(LRCPC=0)),
                    ("declared", lambda r: r["features"].remove("FEAT_LRCPC"))):
                changed = json.loads(json.dumps(catalog))
                edit(changed["targets"][TARGET])
                path = Path(directory) / f"{label}.json"
                path.write_text(json.dumps(changed))
                with self.subTest(label), self.assertRaises(targets.TargetError):
                    targets.load(TARGET, path)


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
        for word, (status, name, feature) in expected.items():
            with self.subTest(hex(word)):
                verdict = system.classify(word)
                self.assertEqual((verdict.status, verdict.name, verdict.feature), (status, name, feature))
        self.assertEqual(system.classify(0xD503237F).requires, "plain-pointer ABI")
        self.assertEqual(system.classify(0xD53BE040).requires, "CNTKCTL_EL1.EL0VCTEN")
        with self.assertRaises(ValueError):
            system.classify(0x8B020020)

    @needs_llvm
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
        verdicts = classify.classify_words(expected, targets.load(TARGET))
        for word, (status, feature) in expected.items():
            with self.subTest(hex(word)):
                self.assertEqual((verdicts[word].status, verdicts[word].feature), (status, feature))


class LoweringTests(unittest.TestCase):
    @needs_llvm
    def test_every_encoder_form_disassembles_as_intended(self):
        e = encode
        cases = [
            (e.add_imm(3, 31, 24), "add x3, sp, #24"), (e.add_imm(3, 4, -200), "sub x3, x4, #200"),
            (e.ldapr(3, 1, 2), "ldapr x1, [x2]"), (e.ldapr(0, 1, 31), "ldaprb w1, [sp]"),
            (e.stlr(2, 5, 6), "stlr w5, [x6]"), (e.stlr(3, 31, 31), "stlr xzr, [sp]"),
            (e.sign_extend(1, 1, 8, to64=True), "sxtb x1, w1"), (e.sign_extend(1, 1, 16, to64=False), "sxth w1, w1"),
            (e.sign_extend(2, 2, 32, to64=True), "sxtw x2, w2"), (e.ubfx(16, 17, 52, 11), "ubfx x16, x17, #52, #11"),
            (e.bfi(16, 17, 28, 4), "bfi x16, x17, #28, #4"), (e.lsl_imm(16, 3, 23, sf=0), "lsl w16, w3, #23"),
            (e.extr(16, 3, 3, 7), "ror x16, x3, #7"), (e.and_imm(0, 16, (1 << 52) - 1), "and x0, x16, #0xfffffffffffff"),
            (e.orr_imm(0, 0, 1 << 52), "orr x0, x0, #0x10000000000000"), (e.eor_imm(16, 16, 1 << 29), "eor x16, x16, #0x20000000"),
            (e.orr_reg(16, 16, 17), "orr x16, x16, x17"), (e.mov_reg(3, 3, sf=0), "mov w3, w3"),
            (e.adds_reg(31, 31, 31), "cmn xzr, xzr"), (e.adds_reg(16, 16, 16, sf=0), "adds w16, w16, w16"),
            (e.subs_reg(31, 31, 31), "cmp xzr, xzr"), (e.neg(17, 17), "neg x17, x17"), (e.cmp_imm(17, 31), "cmp x17, #31"),
            (e.ccmp_reg(31, 31, 8, e.EQ), "ccmp xzr, xzr, #8, eq"), (e.csneg(0, 0, 0, e.GE), "cneg x0, x0, lt"),
            (e.shift_variable(0, 0, 17, right=False), "lsl x0, x0, x17"), (e.shift_variable(0, 0, 17, right=True), "lsr x0, x0, x17"),
            (e.mrs(16, "nzcv"), "mrs x16, NZCV"), (e.msr("nzcv", 31), "msr NZCV, xzr"),
            (e.mrs(16, "fpsr"), "mrs x16, FPSR"), (e.msr("fpsr", 16), "msr FPSR, x16"),
            (e.str_sp(16, 16), "str x16, [sp, #16]"), (e.ldr_sp(16, 16), "ldr x16, [sp, #16]"),
            (e.stp_sp(16, 17, 16), "stp x16, x17, [sp, #16]"), (e.ldp_sp(16, 17, 16), "ldp x16, x17, [sp, #16]"),
            (e.str_q_sp(31, 0), "str q31, [sp]"), (e.ldr_q_sp(31, 0), "ldr q31, [sp]"),
            (e.fcvtzs_w_d(3, 5), "fcvtzs w3, d5"), (e.fmov_x_d(16, 5), "fmov x16, d5"),
            (e.eor_v(1, 2, 3), "eor v1.16b, v2.16b, v3.16b"), (e.bic_v(1, 2, 3), "bic v1.16b, v2.16b, v3.16b"),
            (e.shl_2d(1, 2, 37), "shl v1.2d, v2.2d, #37"), (e.sri_2d(1, 2, 27), "sri v1.2d, v2.2d, #27"),
            (e.b_cond(e.GT, 4), "b.gt #16"), (e.b_rel(3), "b #12"), (e.cbz(1, 16, 5, nonzero=True), "cbnz x16, #20"),
            (e.tbz(17, 63, 3, nonzero=True), "tbnz x17, #63, #12"), (e.tbz(17, 4, 3), "tbz w17, #4, #12"),
        ]
        text = "".join(" ".join(f"0x{word >> shift & 255:02x}" for shift in (0, 8, 16, 24)) + "\n" for word, _ in cases)
        done = subprocess.run([LLVM, "--disassemble", "-triple=aarch64", "-mattr=+v8.2a,+rcpc"],
                              input=text, capture_output=True, text=True, check=True)
        decoded = [line.strip().replace("\t", " ") for line in done.stdout.splitlines()
                   if line.strip() and line.strip() != ".text"]
        self.assertEqual(decoded, [wanted for _, wanted in cases])
        self.assertEqual(encode.branch_target(encode.branch(0x1000, 0x20000), 0x1000), 0x20000)
        with self.assertRaises(encode.EncodeError):
            encode.branch(0, 1 << 27)
        with self.assertRaises(encode.EncodeError):
            encode.logical_immediate(0b101)

    @needs_llvm
    def test_rules_choose_documented_strategies_and_emit_only_target_instructions(self):
        target = targets.load(TARGET)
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
        }
        emitted = set()
        for word, (kind, strategy, length) in expected.items():
            with self.subTest(hex(word)):
                lowering = rules.lower(word, target)
                self.assertEqual((lowering.kind, lowering.strategy, len(lowering.words)), (kind, strategy, length))
                self.assertEqual(lowering.stack_bytes, rules.FRAME if strategy == "stack_scratch" else 0)
                emitted.update(lowering.words)
        self.assertEqual({v.status for v in classify.classify_words(emitted, target).values()}, {"native"})
        self.assertIsNone(rules.lower(SHA512H, target))
        self.assertIsNone(rules.lower(0x8B020020, target))
        with self.assertRaises(rules.Reject) as rejected:
            rules.lower(0xD91383E0, target)                 # stlur x0, [sp, #-200]
        self.assertEqual(rejected.exception.reason, "sp_relative_access_below_red_zone")


class ExclusiveAnalysisTests(unittest.TestCase):
    def test_direct_callee_is_live_and_reset_stops_only_its_own_path(self):
        insns = {
            0x1000: ("ldxr", "x0, [x1]"), 0x1004: ("bl", "#0x2000"),
            0x1008: ("fjcvtzs", "w3, d5"), 0x100C: ("stxr", "w2, x0, [x1]"),
            0x1010: ("fjcvtzs", "w3, d5"), 0x1014: ("ret", ""),
            0x2000: ("fjcvtzs", "w3, d5"), 0x2004: ("clrex", ""),
            0x2008: ("fjcvtzs", "w3, d5"), 0x200C: ("ret", ""),
        }
        result = islands.exclusive_analysis(insns, set(insns), [])
        self.assertEqual(result["live"], {0x1004, 0x1008, 0x100C, 0x2000, 0x2004})
        self.assertEqual(result["escapes"], [])
        # The callee's CLREX is not a return-state proof for its caller.
        self.assertIn(0x1008, result["live"])

    def test_callee_return_is_an_escape_not_an_assumed_clear(self):
        insns = {
            0x1000: ("ldxr", "x0, [x1]"), 0x1004: ("bl", "#0x2000"),
            0x1008: ("stxr", "w2, x0, [x1]"), 0x100C: ("fjcvtzs", "w3, d5"),
            0x1010: ("ret", ""), 0x2000: ("fjcvtzs", "w3, d5"), 0x2004: ("ret", ""),
        }
        result = islands.exclusive_analysis(insns, set(insns), [])
        self.assertIn(0x2000, result["live"])
        self.assertNotIn(0x100C, result["live"])
        self.assertEqual(result["escapes"], [dict(
            va="0x2004", reason="unsupported exclusive-state escape: return with live reservation")])
        self.assertEqual(islands.live_exclusive(insns, set(insns), []), set(insns))

    def test_reservation_established_in_callee_can_escape_to_caller(self):
        insns = {
            0x1000: ("bl", "#0x2000"), 0x1004: ("fjcvtzs", "w3, d5"),
            0x1008: ("stxr", "w2, x0, [x1]"), 0x100C: ("ret", ""),
            0x2000: ("ldxr", "x0, [x1]"), 0x2004: ("ret", ""),
        }
        result = islands.exclusive_analysis(insns, set(insns), [])
        self.assertEqual(result["live"], {0x2004})
        self.assertEqual(result["escapes"][0]["va"], "0x2004")
        self.assertIn(0x1004, islands.live_exclusive(insns, set(insns), []))

    def test_unknown_computed_transfers_retain_other_proven_sites(self):
        for mnemonic in ("blr", "blraa", "blraaz", "blrab", "blrabz", "br", "braa", "brab"):
            with self.subTest(mnemonic=mnemonic):
                insns = {
                    0x1000: ("ldxr", "x0, [x1]"), 0x1004: (mnemonic, "x3"),
                    0x1008: ("stxr", "w2, x0, [x1]"), 0x100C: ("ret", ""),
                    0x2000: ("fjcvtzs", "w3, d5"), 0x2004: ("ret", ""),
                }
                result = islands.exclusive_analysis(insns, set(insns), [])
                self.assertEqual(len(result["escapes"]), 1)
                self.assertEqual(result["escapes"][0]["va"], "0x1004")
                self.assertNotIn(0x2000, result["live"])
                self.assertEqual(islands.live_exclusive(insns, set(insns), []), set(insns))

    def test_direct_edges_outside_proof_and_unparsed_edges_are_escapes(self):
        for mnemonic, operand in (("b", "#0x2000"), ("bl", "#0x2000"),
                                  ("b.eq", "#0x2000"), ("cbnz", "x3, #0x2000"),
                                  ("b", "unresolved"), ("bl", "unresolved")):
            with self.subTest(mnemonic=mnemonic, operand=operand):
                insns = {0x1000: ("ldxr", "x0, [x1]"), 0x1004: (mnemonic, operand),
                         0x1008: ("clrex", ""), 0x100C: ("ret", "")}
                result = islands.exclusive_analysis(insns, set(insns), [])
                self.assertEqual(len(result["escapes"]), 1)
                self.assertEqual(result["escapes"][0]["va"], "0x1004")
                if "#" in operand:
                    self.assertEqual(result["escapes"][0]["target"], "0x2000")
                self.assertNotIn(0x2000, result["live"])
        # Falling out of the proof after a load is also an escape.
        result = islands.exclusive_analysis({0x1000: ("ldxr", "x0, [x1]")}, {0x1000}, [])
        self.assertEqual(result["escapes"][0]["target"], "0x1004")

    def test_conditional_and_proven_table_edges_keep_both_reservation_paths(self):
        insns = {
            0x1000: ("ldxr", "x0, [x1]"), 0x1004: ("cbz", "x3, #0x1020"),
            0x1008: ("br", "x16"), 0x1020: ("fjcvtzs", "w3, d5"),
            0x1024: ("clrex", ""), 0x1028: ("fjcvtzs", "w3, d5"),
            0x1040: ("fjcvtzs", "w3, d5"), 0x1044: ("stxr", "w2, x0, [x1]"),
        }
        tables = [dict(dispatch=0x1008, targets=[0x1020, 0x1040])]
        result = islands.exclusive_analysis(insns, set(insns), tables)
        self.assertEqual(result["live"], {0x1004, 0x1008, 0x1020, 0x1024, 0x1040, 0x1044})
        self.assertEqual(result["escapes"], [])
        result = islands.exclusive_analysis(insns, set(insns), [dict(dispatch=0x1008, targets=[0x2000])])
        self.assertEqual(result["escapes"][0]["target"], "0x2000")

    def test_nested_recursive_calls_terminate_without_dropping_callees(self):
        insns = {
            0x1000: ("ldxr", "x0, [x1]"), 0x1004: ("bl", "#0x2000"),
            0x1008: ("stxr", "w2, x0, [x1]"), 0x100C: ("ret", ""),
            0x2000: ("fjcvtzs", "w3, d5"), 0x2004: ("bl", "#0x3000"),
            0x2008: ("clrex", ""), 0x200C: ("ret", ""),
            0x3000: ("fjcvtzs", "w3, d5"), 0x3004: ("bl", "#0x2000"),
            0x3008: ("clrex", ""), 0x300C: ("ret", ""),
        }
        result = islands.exclusive_analysis(insns, set(insns), [])
        self.assertTrue({0x2000, 0x3000} <= result["live"])
        self.assertEqual(result["escapes"], [])

    def test_resets_and_no_local_load_do_not_invent_a_live_origin(self):
        for reset in islands.END_EXCLUSIVE:
            with self.subTest(reset=reset):
                insns = {0x1000: ("ldxr", "x0, [x1]"), 0x1004: (reset, ""),
                         0x1008: ("blr", "x3"), 0x100C: ("fjcvtzs", "w3, d5")}
                self.assertEqual(islands.exclusive_analysis(insns, set(insns), []),
                                 dict(live={0x1004}, escapes=[]))
        insns = {0x1000: ("blr", "x3"), 0x1004: ("fjcvtzs", "w3, d5"), 0x1008: ("ret", "")}
        self.assertEqual(islands.exclusive_analysis(insns, set(insns), []), dict(live=set(), escapes=[]))


@needs_llvm
class TranslationTests(unittest.TestCase):
    def setUp(self):
        self.target = targets.load(TARGET)

    def test_islands_use_zero_slack_and_every_changed_byte_is_accounted_for(self):
        words = (PACIASP, LDAPUR_8, LDAPUR_0, FJCVTZS, EOR3, SHA512H, SB, MRS_TPIDRRO, RETAA)
        original = signed_fixture(words)
        stage1, _ = rewrite_userland(original, plain_pointers=True)
        output, report = translate.translate_userland(original, target=self.target, plain_pointers=True)
        section = report["sosetta"]
        self.assertEqual(len(output), len(original))
        self.assertEqual(section["lowered"]["by_rule"], {"eor3": 1, "fjcvtzs": 1, "ldapurx": 2})
        self.assertEqual({g["feature"]: g["sites"] for g in section["retained"]}, {"FEAT_SB": 1, "FEAT_SHA512": 1})
        self.assertEqual(section["census"], {"foreign": 6, "native": 3})
        self.assertFalse(section["native_on_target"])
        self.assertTrue(report["target_isa_audited"])
        self.assertFalse(report["os_boot_verified"])
        got = struct.unpack_from(f"<{len(words)}I", output, 0x400)
        self.assertEqual((got[0], got[2], got[5], got[6], got[7], got[8]),
                         (PACIASP, encode.ldapr(3, 1, 2), SHA512H, SB, MRS_TPIDRRO, RET))
        pool = section["island_pool"]
        self.assertEqual((pool["segment"], pool["va"], pool["fileoff"]), ("__TEXT", hex(BASE + 0x520), 0x520))
        cursor = BASE + 0x520
        for index, island in zip((1, 3, 4), section["lowered"]["islands"]):
            site = BASE + 0x400 + 4 * index
            body = [int(word, 16) for word in island["words"]]
            self.assertEqual((int(island["va"], 16), int(island["island_va"], 16)), (site, cursor))
            self.assertEqual(encode.branch_target(got[index], site), cursor)
            self.assertEqual(encode.branch_target(body[-1], cursor + 4 * (len(body) - 1)), site + 4)
            self.assertEqual(list(struct.unpack_from(f"<{len(body)}I", output, cursor - BASE)), body)
            self.assertEqual(tuple(body[:-1]), rules.lower(words[index], self.target).words)
            cursor += 4 * len(body)
        self.assertEqual(pool["used_bytes"], cursor - BASE - 0x520)
        signature = parse_macho(output).code_signature
        slot = signature["offset"] + 20 + 88
        changed = {index for index in range(len(output)) if output[index] != stage1[index]}
        owned = set(range(0x404, 0x408)) | set(range(0x408, 0x40C)) | set(range(0x40C, 0x414)) | \
            set(range(0x520, cursor - BASE)) | set(range(slot, slot + 32))
        self.assertTrue(changed <= owned and changed)
        self.assertEqual(output[slot:slot + 32], hashlib.sha256(output[:0x1000]).digest())
        self.assertEqual(verify_code_pages(output, signature)["cdhash"], report["cdhash"])
        self.assertNotEqual(report["cdhash"], report["equal_width_stage"]["cdhash"])
        with self.assertRaisesRegex(translate.TranslationError, "FEAT_SB:1, FEAT_SHA512:1"):
            translate.translate_userland(original, target=self.target, plain_pointers=True, retained="reject")

    def test_image_without_foreign_code_is_exactly_the_equal_width_result(self):
        original = signed_fixture()
        stage1, legacy = rewrite_userland(original, plain_pointers=True)
        output, report = translate.translate_userland(original, target=self.target, plain_pointers=True)
        self.assertEqual(output, stage1)
        self.assertEqual(report["cdhash"], legacy["cdhash"])
        self.assertTrue(report["sosetta"]["native_on_target"])
        self.assertEqual(report["sosetta"]["native_requires"], {"plain-pointer ABI": 1})
        self.assertEqual(report["sosetta"]["proof"]["equal_width_edits"], legacy["instruction_edits"])
        audit = translate.audit_userland(original, target=self.target)
        self.assertEqual(audit["sosetta"], json.loads(json.dumps(report["sosetta"])))
        self.assertFalse(audit["image_written"])

    def test_exclusive_sequences_and_full_pools_retain_the_original_instruction(self):
        ldxr, stxr = 0xC85F7C20, 0xC8037C20
        guarded = signed_fixture((ldxr, LDAPUR_8, stxr, LDAPUR_8, RETAA))
        output, report = translate.translate_userland(guarded, target=self.target, plain_pointers=True)
        group, = report["sosetta"]["retained"]
        self.assertEqual((group["sites"], group["reasons"]), (1, {"inside_exclusive_sequence": 1}))
        self.assertEqual(struct.unpack_from("<I", output, 0x404)[0], LDAPUR_8)
        self.assertEqual(len(report["sosetta"]["lowered"]["islands"]), 1)
        crowded = signed_fixture((FJCVTZS,) * 30 + (RETAA,))
        output, report = translate.translate_userland(crowded, target=self.target, plain_pointers=True)
        placed = len(report["sosetta"]["lowered"]["islands"])
        group, = report["sosetta"]["retained"]
        self.assertEqual(placed, report["sosetta"]["island_pool"]["bytes"] // (4 * 35))
        self.assertEqual((placed + group["sites"], group["reasons"]), (30, {"island_pool_exhausted": 30 - placed}))
        self.assertEqual(struct.unpack_from("<I", output, 0x400 + 4 * 29)[0], FJCVTZS)
        image = parse_macho(guarded)
        self.assertIsNone(islands.find_pool(image, guarded[:0x600] + b"\x01" + guarded[0x601:]))

    def test_direct_callee_island_is_retained_while_post_store_site_can_lower(self):
        # LDXR; BL helper; STXR; LDAPUR; RET; helper: FJCVTZS; CLREX; RET.
        original = signed_fixture((0xC85F7C20, 0x94000004, 0xC8037C20, LDAPUR_8, RET,
                                   FJCVTZS, 0xD5033F5F, RET))
        output, report = translate.translate_userland(original, target=self.target, plain_pointers=True)
        section = report["sosetta"]
        self.assertEqual(section["exclusive_state"]["escapes"], [])
        self.assertEqual(section["lowered"]["by_rule"], {"ldapurx": 1})
        self.assertEqual(struct.unpack_from("<I", output, 0x414)[0], FJCVTZS)
        self.assertEqual(section["retained"][0]["reasons"], {"inside_exclusive_sequence": 1})

    def test_unresolved_return_retention_has_a_distinct_reason(self):
        original = signed_fixture((0xC85F7C20, 0x94000004, 0xC8037C20, LDAPUR_8, RET,
                                   FJCVTZS, RET))
        output, report = translate.translate_userland(original, target=self.target, plain_pointers=True)
        section = report["sosetta"]
        self.assertEqual(section["lowered"]["islands"], [])
        retained = {group["feature"]: group for group in section["retained"]}
        self.assertEqual(retained["FEAT_JSCVT"]["reasons"], {"inside_exclusive_sequence": 1})
        self.assertEqual(retained["FEAT_LRCPC2"]["reasons"], {"unresolved_exclusive_state_escape": 1})
        state = section["exclusive_state"]
        self.assertTrue(state["unresolved_escape_blocks_islands"])
        self.assertFalse(state["external_entry_state_proven"])
        self.assertEqual(state["escapes"], [dict(
            va=hex(BASE + 0x418), reason="unsupported exclusive-state escape: return with live reservation")])
        self.assertEqual(struct.unpack_from("<I", output, 0x40C)[0], LDAPUR_8)

    def test_image_without_candidate_islands_still_reports_live_escape(self):
        original = signed_fixture((0xC85F7C20, 0xD63F0060, 0xC8037C20, RET))
        output, report = translate.translate_userland(original, target=self.target, plain_pointers=True)
        section = report["sosetta"]
        self.assertEqual(section["lowered"]["islands"], [])
        self.assertEqual(section["exclusive_state"]["escapes"], [dict(
            va=hex(BASE + 0x404), reason="unsupported exclusive-state escape: unresolved call with live reservation")])
        self.assertEqual(section["exclusive_state"]["live_instruction_count"], 2)
        self.assertTrue(section["native_on_target"])

    def test_cli_translates_verifies_and_never_replaces_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, output, report = root / "input", root / "output", root / "report.json"
            source.write_bytes(signed_fixture((PACIASP, LDAPUR_8, SB, RETAA)))
            tool = [sys.executable, str(ROOT / "scripts/sosetta.py")]
            common = ["--target", TARGET, "--plain-pointer-abi"]
            translate_command = tool + ["translate", *common, "--input", str(source), "--output", str(output),
                                        "--report", str(report)]
            first = subprocess.run(translate_command, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(json.loads(first.stdout)["retained"], {"FEAT_SB": 1})
            saved = output.read_bytes()
            verify = tool + ["verify", *common, "--original", str(source), "--translated", str(output),
                             "--report", str(report)]
            self.assertEqual(subprocess.run(verify, capture_output=True, text=True).returncode, 0)
            self.assertNotEqual(subprocess.run(translate_command, capture_output=True, text=True).returncode, 0)
            self.assertEqual(output.read_bytes(), saved)
            output.write_bytes(saved[:0x520] + b"\x1f\x20\x03\xd5" + saved[0x524:])
            tampered = subprocess.run(verify, capture_output=True, text=True)
            self.assertEqual(tampered.returncode, 2)
            self.assertFalse(json.loads(tampered.stdout)["checks"]["image_identical"])
            strict = subprocess.run(tool + ["audit", "--target", TARGET, "--strict", "--input", str(source)],
                                    capture_output=True, text=True)
            self.assertEqual(strict.returncode, 2, strict.stderr)
        thin = signed_fixture()
        fat = struct.pack(">2I", 0xCAFEBABE, 2) + struct.pack(">5I", 0x01000007, 3, 0x100, 16, 4) + \
            struct.pack(">5I", 0x0100000C, 0x80000002, 0x4000, len(thin), 14)
        fat = fat.ljust(0x4000, b"\0") + thin
        selected, record = thin_arm64e(fat)
        self.assertEqual((selected, record["offset"], record["bytes"]), (thin, 0x4000, len(thin)))
        self.assertEqual(thin_arm64e(thin), (thin, None))


if __name__ == "__main__":
    unittest.main()
