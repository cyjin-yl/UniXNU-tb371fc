"""Exact fixed-register PAuth-LR auth forms under the plain-pointer ABI.

Encoding vectors: LLVM AArch64 SignAuthFixedRegs and Arm DDI0602
AUTIA171615/AUTIB171615. This does not preserve cryptographic authentication.
"""
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from arm64_lowering import instructions as isa, pacga
from route_a_zeta import zeta_userland_code as cfg
from route_a_zeta import zeta_userland_pauth as adapter
from route_a_zeta import zeta_llvm_oracle as llvm


FORMS = {0xDAC1BBFE: "AUTIA171615", 0xDAC1BFFE: "AUTIB171615"}


def prove_words(words, *, rooted=True):
    base = 0x1000
    raw = struct.pack("<" + "I" * len(words), *words)
    sections = [dict(addr=base, offset=0, size=len(raw))]
    insns = cfg.decode(raw, sections, cfg.llvm_oracle)
    def offset(va, size=4):
        if va < base or size < 0 or va + size > base + len(raw):
            raise ValueError("outside fixture")
        return va - base
    roots = {base} if rooted else set()
    result = cfg.prove_roots(insns, raw, offset, set(), roots, roots, set(),
                            section_ends={base + len(raw)})
    return raw, result


class PAuthLRAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = llvm.session()
        cls.decoder = cls.session.__enter__()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.decoder.verify()
        finally:
            cls.session.__exit__(None, None, None)

    def test_exact_forms_describe_both_fixed_modifiers(self):
        self.assertEqual(isa.PAUTH_LR_AUTH_FORMS, FORMS)
        for word, name in FORMS.items():
            with self.subTest(word=hex(word)):
                info = isa.describe(word)
                self.assertEqual(info["mnemonic"], name)
                self.assertEqual(info["family"], "auth")
                self.assertEqual(info["operands"], dict(
                    destination=17, modifier=16, modifier_is_sp=False,
                    second_modifier=15, second_modifier_is_sp=False))
                self.assertTrue(info["requires_plain_pointers"])
                self.assertFalse(info["authentication_preserved"])
                self.assertEqual(isa.lower(word, plain_pointers=True), (name, isa.NOP))

    def test_plain_pointer_contract_is_still_required(self):
        for word in FORMS:
            with self.assertRaisesRegex(isa.LoweringError, "plain_pointer_abi_not_asserted"):
                isa.lower(word)
            with self.assertRaisesRegex(isa.LoweringError, "plain_pointer_abi_not_asserted"):
                isa.monitor_effect(word, isa.NOP)

    def test_only_exact_forms_enter_vector_census(self):
        words = np.array([0xD503201F, 0xDAC1BBFE, 0xDAC1BFFF, 0xDAC1BFFE,
                          0xDAC10528, 0xDAC1BBFF, 0xDAC1BFE0], dtype=np.uint32)
        self.assertEqual(adapter.candidate_indices(words).tolist(), [1, 3, 4])
        for word, name in FORMS.items():
            self.assertEqual(adapter.lower(word), (name.lower(), isa.NOP))

    def test_unhandled_fixed_encoding_neighbors_stay_unrecognized(self):
        for word in (0xDAC1BBFD, 0xDAC1BBFF, 0xDAC1BFFD, 0xDAC1BFFF,
                     0xDAC1BBDE, 0xDAC1BFDE, 0xFFFFFFFF):
            with self.subTest(word=hex(word)):
                self.assertIsNone(isa.describe(word))
                self.assertIsNone(isa.lower(word, plain_pointers=True))

    def test_actual_llvm_decodes_forms_but_not_reserved_neighbor(self):
        known = cfg.llvm_oracle({*FORMS, 0xDAC1BFFF, 0xFFFFFFFF})
        self.assertEqual(known, {word: (name.lower(), "") for word, name in FORMS.items()})
        self.assertNotIn("+pauth-lr", cfg.LLVM_FEATURES.split(","))

    def test_extension_feature_is_requested_only_for_the_exact_pair(self):
        calls = []
        def disassemble(words, features):
            calls.append((set(words), features))
            return {word: (FORMS[word].lower(), "") for word in words if word in FORMS}
        with mock.patch.object(llvm, "disassemble", side_effect=disassemble):
            result = cfg.llvm_oracle({0xDAC1BFFE, 0xFFFFFFFF})
        self.assertEqual(result, {0xDAC1BFFE: ("autib171615", "")})
        self.assertEqual(calls, [({0xFFFFFFFF}, cfg.LLVM_FEATURES),
                                 ({0xDAC1BFFE}, cfg.LLVM_FEATURES + ",+pauth-lr")])

    def test_wrong_decoder_mnemonic_or_operands_is_not_admitted(self):
        for decoded in (("autia171615", ""), ("autib171615", "x0"), ("ret", "")):
            with self.subTest(decoded=decoded):
                def disassemble(words, features):
                    return {0xDAC1BFFE: decoded} if 0xDAC1BFFE in words else {}
                with mock.patch.object(llvm, "disassemble", side_effect=disassemble):
                    with self.assertRaisesRegex(ValueError, "fixed-register PAuth-LR"):
                        cfg.llvm_oracle({0xDAC1BFFE})

    def test_llvm_only_register_effect_remains_unknown(self):
        # The new decode is not evidence that Capstone knows its write set.
        for word in FORMS:
            self.assertIsNone(cfg.word_writes(word))

    def test_real_nine_word_function_shape_has_a_complete_strict_walk(self):
        words = (0xAA0103F1, 0xAA0203EF, 0xF9407C10, 0x91040009, 0xDAC1BFFE,
                 0xAA1103E8, 0xDAC10528, 0xF9008008, 0xD65F03C0)
        raw, result = prove_words(words)
        insns, code, data, tables, anomalies, roots = result
        self.assertEqual(set(code), set(range(0x1000, 0x1000 + len(raw), 4)))
        self.assertFalse(data or tables or anomalies or roots["rejected"])
        self.assertEqual(roots["start_accepted"], 1)
        edits = [(0x1000 + int(i) * 4, int(words[i]), adapter.lower(int(words[i]))[1])
                 for i in adapter.candidate_indices(np.array(words, dtype=np.uint32))]
        self.assertEqual([pc for pc, _, _ in edits], [0x1010, 0x1018])
        admission = pacga.exclusive_edit_admission(
            insns, code, [], edits, selected=pacga.ABI)
        self.assertTrue(admission["admitted"])
        self.assertEqual(admission["introduced_exception_addresses"], [])
        self.assertEqual(admission["effect_counts"],
                         {"same_no_memory_or_monitor_operation": 2})

    def test_new_decode_does_not_create_an_entry_root(self):
        _, result = prove_words((0xDAC1BFFE, 0xDAC10528, 0xD65F03C0), rooted=False)
        self.assertEqual(result[1], {})
        self.assertEqual(result[5]["start_accepted"], 0)

    def test_reserved_neighbor_does_not_make_the_later_pacib_proven(self):
        _, result = prove_words((0xDAC1BFFF, 0xDAC10528, 0xD65F03C0))
        self.assertEqual(result[1], {})
        self.assertEqual(result[5]["start_accepted"], 0)
        self.assertTrue(result[5]["rejected"])

    def test_edit_keeps_live_return_and_cross_owner_exception_rejection(self):
        insns = {0: ("ldxr", "x0, [x1]"), 4: ("autib171615", ""), 8: ("ret", "")}
        auth = pacga.exclusive_edit_admission(
            insns, insns, [], [(4, 0xDAC1BFFE, isa.NOP)], selected=pacga.ABI)
        self.assertTrue(auth["admitted"])
        self.assertEqual(len(auth["live_state_escapes"]), 1)
        self.assertEqual(auth["live_state_escapes"][0]["va"], "0x8")
        other = {0x100: ("pacga", "x0, x1, x2"), 0x104: ("ret", "")}
        exception = pacga.exclusive_edit_admission(
            other, other, [], [(0x100, 0x9AC23020, pacga.encode(0x9AC23020))],
            selected=pacga.ABI)
        domain = pacga.exclusive_domain_admission(
            [("auth", auth), ("exception", exception)], selected=pacga.ABI)
        self.assertFalse(domain["admitted"])
        self.assertEqual(domain["blocked"][0]["owner"], "auth")

    def test_no_other_monitor_or_replacement_effect_is_granted(self):
        for word in FORMS:
            self.assertEqual(isa.monitor_effect(word, isa.NOP, plain_pointers=True),
                             "same_no_memory_or_monitor_operation")
            for replacement in (isa.RET, 0xD5033F5F, 0xD4001001):
                with self.assertRaisesRegex(ValueError, "replacement_encoding_differs"):
                    isa.monitor_effect(word, replacement, plain_pointers=True)


if __name__ == "__main__":
    unittest.main()
