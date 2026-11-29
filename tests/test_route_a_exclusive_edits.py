"""Instruction-delta gates: keep live state when the edits keep its effects."""
from pathlib import Path
import importlib.util
import struct
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from arm64_lowering import instructions as isa, pacga
from route_a_zeta import zeta_userland_code as cfg


def module(name):
    spec = importlib.util.spec_from_file_location(
        name.replace('-', '_'), ROOT / 'scripts/route_a_zeta' / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def edit(pc, word, policy=pacga.ABI):
    return pc, word, isa.lower(word, plain_pointers=True, pacga_policy=policy)[1]


def load_word(offset, base=9, target=0, writeback=False, key_b=False):
    immediate = (offset // 8) & 0x3FF
    return (0xF8200400 | (int(key_b) << 23) | ((immediate >> 9) << 22)
            | ((immediate & 0x1FF) << 12) | (int(writeback) << 11)
            | (base << 5) | target)


class ExclusiveEditsTests(unittest.TestCase):
    def test_domain_rejects_neutral_live_caller_with_exception_in_another_owner(self):
        caller = {0: ('ldxr', 'x0, [x1]'), 4: ('bl', '#0x100'),
                  8: ('stxr', 'w2, x0, [x1]'), 12: ('retab', '')}
        callee = {0x100: ('pacga', 'x0, x1, x2'), 0x104: ('retab', '')}
        a = pacga.exclusive_edit_admission(caller, caller, [], [edit(12, 0xD65F0FFF)], selected=pacga.ABI)
        b = pacga.exclusive_edit_admission(callee, callee, [],
            [edit(0x100, 0x9AC23020), edit(0x104, 0xD65F0FFF)], selected=pacga.ABI)
        self.assertTrue(a['admitted'] and b['admitted'])
        result = pacga.exclusive_domain_admission([('caller', a), ('callee', b)], selected=pacga.ABI)
        self.assertFalse(result['admitted'])
        self.assertEqual(result['introduced_exceptions'], [{'owner': 'callee', 'va': '0x100'}])
        self.assertEqual(result['blocked'][0]['owner'], 'caller')
        self.assertEqual(result['blocked'][0]['va'], '0x4')
        self.assertIn('call with live reservation', result['blocked'][0]['reason'])

    def test_domain_all_neutral_does_not_invent_an_exclusive_reset(self):
        owner = {0: ('ldxr', 'x0, [x1]'), 4: ('retab', '')}
        admission = pacga.exclusive_edit_admission(owner, owner, [], [edit(4, 0xD65F0FFF)], selected=pacga.ABI)
        result = pacga.exclusive_domain_admission([('image', admission)], selected=pacga.ABI)
        self.assertTrue(result['admitted'] and result['equivalent_monitor_effects'])
        self.assertEqual(len(result['live_state_escapes']), 1)
        self.assertFalse(result['computed_target_closure_claimed'])
        self.assertFalse(result['omitted_external_owners_qualified'])

    def test_domain_missing_or_duplicate_owner_certificate_is_not_silently_dropped(self):
        with self.assertRaisesRegex(ValueError, 'missing owner'):
            pacga.exclusive_domain_admission([('image', None)], selected=pacga.ABI)
        owner = {0: ('retab', '')}
        admission = pacga.exclusive_edit_admission(owner, owner, [], [edit(0, 0xD65F0FFF)], selected=pacga.ABI)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            pacga.exclusive_domain_admission([('image', admission)] * 2, selected=pacga.ABI)

    def test_live_plain_return_is_not_misreported_as_a_new_monitor_effect(self):
        # These are the real original getpid slow-path words, without a name or
        # address allowlist. The RET at +12 is already ordinary and stays so.
        insns = {0: ('ldxr', 'w10, [x9]'), 4: ('cbnz', 'w10, #0xc'),
                 8: ('stxr', 'wzr, w0, [x9]'), 12: ('ret', '')}
        before = pacga.exclusive_analysis(insns, insns, [])
        self.assertEqual(before['escapes'][0]['va'], '0xc')
        result = pacga.exclusive_edit_admission(insns, insns, [], [], selected=pacga.ABI)
        self.assertTrue(result['admitted'] and result['equivalent_monitor_effects'])
        self.assertEqual(result['live_state_escapes'], before['escapes'])
        self.assertFalse(result['monitor_or_event_reset_assumed'])
        self.assertFalse(result['computed_target_closure_claimed'])

    def test_live_authenticated_return_edit_preserves_return_effect(self):
        insns = {0: ('ldxr', 'x0, [x1]'), 4: ('retab', '')}
        result = pacga.exclusive_edit_admission(insns, insns, [],
                                               [edit(4, 0xD65F0FFF)], selected=pacga.ABI)
        self.assertTrue(result['admitted'])
        self.assertEqual(result['effect_counts'], {'same_branch_and_monitor_effect': 1})
        self.assertEqual(len(result['live_state_escapes']), 1)

    def test_unknown_callback_is_not_assumed_to_clear_incoming_state(self):
        insns = {0: ('ldxr', 'x0, [x1]'), 4: ('blraa', 'x5, x4'),
                 8: ('stxr', 'w3, x0, [x1]'), 12: ('ret', '')}
        result = pacga.exclusive_edit_admission(insns, insns, [],
                                               [edit(4, 0xD73F08A4)], selected=pacga.ABI)
        self.assertTrue(result['admitted'])
        self.assertIn('call with live reservation', result['live_state_escapes'][0]['reason'])
        self.assertFalse(result['inter_owner_entry_state_proven'])

    def test_added_pacga_exception_still_rejects_a_live_interval(self):
        insns = {0: ('ldxr', 'x0, [x1]'), 4: ('pacga', 'x0, x1, x2'),
                 8: ('stxr', 'w3, x0, [x1]'), 12: ('ret', '')}
        result = pacga.exclusive_edit_admission(insns, insns, [],
                                               [edit(4, 0x9AC23020)], selected=pacga.ABI)
        self.assertFalse(result['admitted'])
        self.assertEqual(result['blocked'], [dict(va='0x4',
            reason='PACGA spans a live load-exclusive reservation')])

    def test_pacga_elsewhere_keeps_unsupported_live_escape_rejection(self):
        insns = {0: ('ldxr', 'x0, [x1]'), 4: ('ret', ''),
                 16: ('pacga', 'x0, x1, x2'), 20: ('ret', '')}
        result = pacga.exclusive_edit_admission(insns, insns, [],
                                               [edit(16, 0x9AC23020)], selected=pacga.ABI)
        self.assertFalse(result['admitted'])
        self.assertIn('return with live reservation', result['blocked'][0]['reason'])

    def test_existing_syscall_is_unchanged_but_new_pacga_svc_is_not(self):
        self.assertEqual(isa.monitor_effect(0xD4001001, 0xD4001001,
                                           plain_pointers=True), 'unchanged')
        insns = {0: ('ldxr', 'x0, [x1]'), 4: ('svc', '#0x80'),
                 8: ('pacga', 'x0, x1, x2'), 12: ('ret', '')}
        result = pacga.exclusive_edit_admission(insns, insns, [],
                                               [edit(8, 0x9AC23020)], selected=pacga.ABI)
        self.assertTrue(result['admitted'])
        self.assertFalse(result['equivalent_monitor_effects'])
        self.assertEqual(result['introduced_exception_addresses'], ['0x8'])

    def test_zero_pacga_count_does_not_authorize_removing_wfe_or_exclusive_ops(self):
        # Exact known edits, not absence of PACGA, confer the neutral result.
        for word in (0xD503205F, 0xD503207F, 0xD5033F5F, 0x885F7D2A, 0x881F7D20,
                     0xD4001001, 0xD65F03C0):
            with self.subTest(word=hex(word)):
                with self.assertRaisesRegex(ValueError, 'unmodeled_instruction_effect'):
                    isa.monitor_effect(word, isa.NOP, plain_pointers=True)

    def test_pointer_operations_do_not_add_memory_or_monitor_operations(self):
        for word in (0xDAC10020, 0xDAC11462, 0xDAC123E0, 0xDAC13FEA, 0xDAC143E7):
            self.assertEqual(isa.monitor_effect(word, isa.NOP, plain_pointers=True),
                             'same_no_memory_or_monitor_operation')

    def test_branch_target_and_link_encoding_cannot_drift(self):
        for base in (0xD71F0800, 0xD71F0C00, 0xD73F0800, 0xD73F0C00):
            for target in range(32):
                word = base | (target << 5) | 4
                ordinary = isa.lower(word, plain_pointers=True)[1]
                self.assertEqual(isa.monitor_effect(word, ordinary, plain_pointers=True),
                                 'same_branch_and_monitor_effect')
                with self.assertRaisesRegex(ValueError, 'replacement_encoding_differs'):
                    isa.monitor_effect(word, ordinary ^ 0x20, plain_pointers=True)

    def test_authenticated_load_keeps_exact_read_address_width_and_writeback(self):
        for offset in (-256, -8, 0, 8, 248, 4088):
            for base, target in ((0, 1), (9, 0), (31, 2), (9, 31)):
                for key_b in (False, True):
                    for writeback in (False, True):
                        if writeback and offset > 255:
                            continue
                        word = load_word(offset, base, target, writeback, key_b)
                        ordinary = isa.lower(word, plain_pointers=True)[1]
                        with self.subTest(word=hex(word)):
                            self.assertEqual(isa.monitor_effect(word, ordinary, plain_pointers=True),
                                             'same_64bit_load_and_monitor_effect')
                            with self.assertRaisesRegex(ValueError, 'replacement_encoding_differs'):
                                isa.monitor_effect(word, ordinary ^ 1, plain_pointers=True)

    def test_invalid_load_overlap_offset_and_privileged_return_stay_rejected(self):
        for word in (load_word(8, 9, 9, True), load_word(-264),
                     load_word(256, 9, 0, True), 0xD69F0FFF):
            with self.subTest(word=hex(word)):
                with self.assertRaises(ValueError):
                    isa.monitor_effect(word, isa.NOP, plain_pointers=True)

    def test_missing_plain_pointer_contract_and_fake_replacements_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'plain_pointer_abi'):
            isa.monitor_effect(0xD65F0FFF, isa.RET)
        with self.assertRaisesRegex(ValueError, 'replacement_encoding_differs'):
            isa.monitor_effect(0xD65F0FFF, 0xD5033F5F, plain_pointers=True)
        with self.assertRaisesRegex(ValueError, 'separate_abi'):
            isa.monitor_effect(0x9AC23020, pacga.encode(0x9AC23020), plain_pointers=True)

    def test_duplicate_or_unproven_edits_cannot_get_a_certificate(self):
        insns = {0: ('retab', '')}
        for edits in ([edit(0, 0xD65F0FFF)] * 2, [edit(4, 0xD65F0FFF)]):
            with self.assertRaises(ValueError):
                pacga.exclusive_edit_admission(insns, insns, [], edits, selected=pacga.ABI)

    def test_standalone_uses_actual_edits_before_reservation_admission(self):
        engine = module('rewrite-zeta-userland')
        # Real getpid slow-path sequence followed by a separate RETAB edit.
        words = (0x885F7D2A, 0x3500004A, 0x881F7D20, 0xD65F03C0, 0xD65F0FFF)
        data = struct.pack('<5I', *words)
        insns = {0: ('ldxr', 'w10, [x9]'), 4: ('cbnz', 'w10, #0xc'),
                 8: ('stxr', 'wzr, w0, [x9]'), 12: ('ret', ''), 16: ('retab', '')}
        proven = {pc: 'start' for pc in insns}
        info = dict(dice=[], segments=[dict(vmaddr=0, fileoff=0, filesize=len(data), initprot=5,
            sections=[dict(name='__text', addr=0, offset=0, size=len(data), flags=0x80000400)])])
        with mock.patch.object(engine.code_proof, 'prove', return_value=(
                insns, proven, set(), [], [], {})):
            edits, proof = engine.lower(data, info, pacga_policy=pacga.ABI)
        self.assertEqual([int(e['va'], 16) for e in edits], [16])
        self.assertTrue(proof['exclusive_edit_admission']['admitted'])
        self.assertEqual(proof['exclusive_edit_admission']['live_state_escapes'][0]['va'], '0xc')
        # A real SVC lowering in the live interval is still blocked by the same
        # public entry, not merely by a helper exercised in isolation.
        changed = bytearray(data); struct.pack_into('<I', changed, 4, 0x9AC23020)
        hazard = dict(insns)
        hazard[4] = ('pacga', 'x0, x1, x2')
        with mock.patch.object(engine.code_proof, 'prove', return_value=(
                hazard, proven, set(), [], [], {})):
            with self.assertRaisesRegex(ValueError, 'live load-exclusive reservation'):
                engine.lower(changed, info, pacga_policy=pacga.ABI)

    def test_cache_owner_uses_the_same_exact_edit_admission(self):
        import numpy as np
        engine = module('prove-zeta-dyld-cache')
        words = (0x885F7D2A, 0x3500004A, 0x881F7D20, 0xD65F03C0, 0xD65F0FFF)
        data = struct.pack('<5I', *words)
        insns = {0: ('ldxr', 'w10, [x9]'), 4: ('cbnz', 'w10, #0xc'),
                 8: ('stxr', 'wzr, w0, [x9]'), 12: ('ret', ''), 16: ('retab', '')}
        proven = {pc: 'start' for pc in insns}
        cache = SimpleNamespace(files=[SimpleNamespace(data=data)],
                                locate=lambda address: (0, address, len(data) - address))
        engine.STATE.update(targets=np.zeros(0, dtype=np.uint64),
                            guard_targets=np.zeros(0, dtype=np.uint64),
                            coverage=SimpleNamespace(reached=set()), pacga_policy=pacga.ABI)
        sections = [dict(file=0, addr=0, size=len(data), offset=0)]
        try:
            with mock.patch.object(engine.code, 'decode', return_value=insns), \
                 mock.patch.object(engine.code, 'prove_roots', return_value=(
                     {}, proven, set(), [], [], {})):
                result = engine.prove_code(cache, sections, set(), set(), set(), [], 'fixture')
            self.assertEqual(len(result['edits']), 1)
            self.assertEqual(result['unlowerable'], [])
            self.assertTrue(result['exclusive_edit_admission']['admitted'])
            changed = bytearray(data); struct.pack_into('<I', changed, 4, 0x9AC23020)
            cache.files[0].data = changed
            insns[4] = ('pacga', 'x0, x1, x2')
            with mock.patch.object(engine.code, 'decode', return_value=insns), \
                 mock.patch.object(engine.code, 'prove_roots', return_value=(
                     {}, proven, set(), [], [], {})):
                result = engine.prove_code(cache, sections, set(), set(), set(), [], 'fixture')
            self.assertFalse(result['exclusive_edit_admission']['admitted'])
            self.assertEqual(result['unlowerable'], [dict(va='0x4', word='0x9ac23020',
                reason='PACGA spans a live load-exclusive reservation')])
        finally:
            engine.STATE.clear()


if __name__ == '__main__':
    unittest.main()
