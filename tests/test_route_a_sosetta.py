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

    def test_cli_post_riir_vs_legacy_v1_callgraph_multislack_and_runtime_tiers(self):
        # Place __const at 0xFF0..0x1000 so segment-tail slack after __const is 0 bytes (find_pool == None!),
        # while __text spans 0x400..0x480 (used up to 0x44c -> 16B guard -> 0x460..0x480 = 32 B section slack!).
        bl_fn1 = 0x94000000 | ((0x424 - 0x404) >> 2)
        bl_fn2 = 0x94000000 | ((0x434 - 0x408) >> 2)
        bl_fn3 = 0x94000000 | ((0x444 - 0x438) >> 2)
        words = [
            0xD4001001,  # 0x400: svc #0x80 (monitor clear, NOT unpaired STXR)
            bl_fn1,      # 0x404: bl fn1
            bl_fn2,      # 0x408: bl fn2
            SB,          # 0x40c: sb -> 12 B island in harvested __text slack
            CNTVCTSS_X8, # 0x410: mrs x8, cntvctss_el0 -> 12 B island in harvested __text slack
            SHA512H,     # 0x414: sha512h -> tier1_emulate_only
            0x9AC01020,  # 0x418: irg x0, x1 -> architectural_unlowerable
            FJCVTZS,     # 0x41c: fjcvtzs -> needs 140 B > remaining 8 B slack -> tier2_jit_eligible
            0xD65F03C0,  # 0x420: ret
            # fn1 (+0x424): dyld-style early-abort helper
            0x885F7D2A,  # 0x424: ldxr w10, [x9]
            0x3500004A,  # 0x428: cbnz w10, 0x430
            0x881F7D20,  # 0x42c: stxr wzr, w0, [x9]
            0xD65F03C0,  # 0x430: ret
            # fn2 (+0x434): caller holding live reservation across bl fn3
            0xC85F7C20,  # 0x434: ldxr x0, [x1]
            bl_fn3,      # 0x438: bl fn3
            0xC8027C20,  # 0x43c: stxr w2, x0, [x1]
            0xD65F03C0,  # 0x440: ret
            # fn3 (+0x444): callee under live exclusive
            CTZ_X0_X1,   # 0x444: ctz x0, x1 -> blocked by reachable_under_live_exclusive -> exclusive_blocked
            0xD65F03C0,  # 0x448: ret
        ]
        macho_bytes = self._build_multifunc_signed_macho(
            words, [0x400, 0x424, 0x434, 0x444], text_size=0x80, const_offset=0xFF0, const_size=16
        )
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src = tdir / "in.macho"
            src.write_bytes(macho_bytes)

            # 1. Legacy v1 (--legacy-v1): no segment-tail pool AND whole-image escape -> 0 islands lowered
            sosetta_cli.run(
                "translate", "--target", TARGET, "--plain-pointer-abi", "--retained", "report", "--legacy-v1",
                "--input", src, "--output", tdir / "leg.out", "--report", tdir / "leg.json",
            )
            leg_ver = json.loads(sosetta_cli.run(
                "verify", "--target", TARGET, "--plain-pointer-abi", "--retained", "report", "--legacy-v1",
                "--original", src, "--translated", tdir / "leg.out", "--report", tdir / "leg.json",
            ))
            self.assertTrue(leg_ver["verified"])
            leg_rep = json.loads((tdir / "leg.json").read_text(encoding="utf-8"))["sosetta"]
            self.assertIsNone(leg_rep["island_pool"])
            self.assertEqual(leg_rep["lowered"]["islands"], [])
            self.assertTrue(leg_rep["exclusive_state"]["unresolved_escape_blocks_islands"])

            # 2. Default PostRiir: harvests 0x460..0xFF0 (or __text slack), isolates 0x430 as abandoned_early_exit_returns,
            #    lowers sb + cntvctss while capping pool at text_size=0x80..const_offset=0x480 so fjcvtzs overflows!
            #    Wait: let's set const_offset=0x480 and const_size=0xB78 (0x480..0xFF8, leaving 8 B < 16 B at segment tail)
            #    so ONLY the 32 B of __text slack (0x460..0x480) is harvestable!
            src_tight = tdir / "tight.macho"
            src_tight.write_bytes(self._build_multifunc_signed_macho(
                words, [0x400, 0x424, 0x434, 0x444], text_size=0x80, const_offset=0x480, const_size=0xB78
            ))
            sosetta_cli.run(
                "translate", "--target", TARGET, "--plain-pointer-abi", "--retained", "report",
                "--input", src_tight, "--output", tdir / "post.out", "--report", tdir / "post.json",
            )
            post_ver = json.loads(sosetta_cli.run(
                "verify", "--target", TARGET, "--plain-pointer-abi", "--retained", "report",
                "--original", src_tight, "--translated", tdir / "post.out", "--report", tdir / "post.json",
            ))
            self.assertTrue(post_ver["verified"])
            post_rep = json.loads((tdir / "post.json").read_text(encoding="utf-8"))["sosetta"]
            es = post_rep["exclusive_state"]
            self.assertEqual(es["mode"], "callgraph-scc-v1")
            self.assertFalse(es["whole_image_fallback"])
            self.assertEqual(es["abandoned_early_exit_returns"], ["0x100000430"])
            self.assertEqual(es["escapes"], [])
            self.assertEqual(es["reachable_under_live_exclusive_functions"], ["0x100000444"])
            self.assertEqual(post_rep["island_pool"]["bytes"], 32)
            self.assertEqual(post_rep["island_pool"]["used_bytes"], 24)
            self.assertEqual(post_rep["island_pool"]["spans"][0]["section"], "__text")
            self.assertEqual(post_rep["lowered"]["by_rule"], {"cntvctss": 1, "sb": 1})
            self.assertEqual(
                post_rep["retained_runtime_tiers"],
                {
                    "tier2_jit_eligible": 1,
                    "tier1_emulate_only": 1,
                    "exclusive_blocked": 1,
                    "architectural_unlowerable": 1,
                },
            )

    def test_unpaired_live_return_unblocks_intra_image_siblings_but_blocks_cross_image_batch(self):
        import route_a_batch as batch
        bl_fn1 = 0x94000000 | ((0x40c - 0x400) >> 2)
        # fn0 (+0x400): sb; ret (unrelated to fn1; fn1 is reachable via a conditional branch that never executes or separate root)
        # Wait: LC_FUNCTION_STARTS is only a start hint unless proven reachable, OR unwind/pointer root!
        # Let's make fn0 call fn1 AFTER sb (`sb; cbnz x0, +8; ret; bl fn1; ret`) so fn1 is CFG-proven reachable!
        bl_to_fn1 = 0x94000000 | ((0x414 - 0x40c) >> 2)
        img_a = self._build_multifunc_signed_macho(
            [
                SB,          # 0x400: sb (executes BEFORE bl fn1 -> NOT under live reservation -> lowers!)
                0xB5000040,  # 0x404: cbnz x0, 0x40c
                0xD65F03C0,  # 0x408: ret
                bl_to_fn1,   # 0x40c: bl 0x414
                0xD65F03C0,  # 0x410: ret (receives live reservation from fn1 -> recorded in escapes!)
                0xC85F7C20,  # 0x414 (fn1): genuinely unpaired ldxr x0, [x1]
                0xD65F03C0,  # 0x418: ret (recorded in escapes!)
            ],
            [0x400, 0x414],
        )
        img_b = self._build_multifunc_signed_macho([CNTVCTSS_X8, 0xD65F03C0], [0x400])
        _, rep_a = sosetta_cli.translate(img_a, target=TARGET, retained="report")
        _, rep_b = sosetta_cli.translate(img_b, target=TARGET, retained="report")
        rep_a["owner_trust_entry_ready"] = False
        rep_b["owner_trust_entry_ready"] = False
        self.assertEqual(rep_a["sosetta"]["lowered"]["by_rule"], {"sb": 1})
        self.assertGreaterEqual(len(rep_a["sosetta"]["exclusive_state"]["escapes"]), 1)
        domain = batch.sosetta_domain_admission([
            batch.result_summary("img_a", rep_a),
            batch.result_summary("img_b", rep_b),
        ])
        self.assertFalse(domain["admitted"])
        self.assertEqual(domain["live_state_escapes"][0]["owner"], "img_a")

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
        self.assertGreaterEqual(len(manifest["files"]), 671)
        by_path = {entry["path"]: entry for entry in manifest["files"]}
        self.assertIn("sosetta/crates/sosetta-core/src/runtime_tier.rs", by_path)


if __name__ == "__main__":
    unittest.main()
