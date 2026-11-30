"""Ordinary A64 address/data semantics over synthetic code and memory only.

The fixture's 106 authored instructions assembled byte-identically with LLVM
MC 19 and GNU as. No original dyld fragment or target kernel is used here.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from audit_route_a_nontpro_state import Analyzer, Pointer, Program, State
from audit_route_a_nontpro_stack import ReturnStates

FIXTURE = json.loads((ROOT / 'tests/fixtures/route_a_nontpro_addressing.json').read_text())
VECTORS = FIXTURE['vectors']
BASE, RET, HAZARD = 0x1000, 0xd65f03c0, 0xd53b4068
MASK64 = (1 << 64) - 1


def word(name):
    return int(VECTORS[name]['word'], 16)


def execute(instructions, state, *, analyzer=Analyzer, entry=BASE):
    values = [word(item) if isinstance(item, str) else item for item in instructions]
    program = Program([('synthetic', entry, struct.pack('<' + 'I' * len(values), *values))])
    return analyzer(program, {'ordinary_call_returns': True}).run(entry, state)


def nzcv(n=False, z=False, c=False, v=False):
    return dict(n=n, z=z, c=c, v=v)


class AddressArithmeticTests(unittest.TestCase):
    def test_fixture_bytes_match_the_independent_assembler_digest(self):
        blob = b''.join(struct.pack('<I', word(name)) for name in VECTORS)
        self.assertEqual(len(VECTORS), 106)
        self.assertEqual(hashlib.sha256(blob).hexdigest(), FIXTURE['text_sha256'])

    def test_all_extended_operand_kinds_use_their_low_signed_or_unsigned_bits(self):
        offsets = {'uxtb': 0x80, 'uxth': 0x8180, 'uxtw': 0x80008180,
                   'uxtx': 0xffffffff80008180, 'sxtb': -128, 'sxth': -32384,
                   'sxtw': -2147450496, 'sxtx': -2147450496}
        for width in (32, 64):
            for extension, value in offsets.items():
                if width == 32 and extension.endswith('x'):
                    continue
                with self.subTest(width=width, extension=extension):
                    flags = nzcv(z=True, v=True)
                    state = State(registers={'x0': MASK64, 'x1': 17,
                                             'x2': 0xffffffff80008180}, flags=dict(flags))
                    result = execute([f'add_{"x" if width == 64 else "w"}_{extension}', RET], state)
                    self.assertEqual(result.returned, 1)
                    self.assertFalse(result.unmodeled)
                    self.assertEqual(state.get('x0'), (17 + 4 * value) % (1 << width))
                    self.assertEqual(state.flags, flags)

    def test_shifted_arithmetic_distinguishes_lsl_lsr_asr_and_neg_alias(self):
        cases = [('add_x_lsl', 3, 5, 43),
                 ('sub_x_lsr', 100, 0x84, 67),
                 ('subs_x_asr', 8, 1 << 63, 9),
                 ('add_w_lsr', 7, 0xffffffff80000000, 8),
                 ('neg_x_asr', 1 << 63, 0, 1)]
        for name, left, right, expected in cases:
            with self.subTest(name=name):
                state = State(registers={'x1': left, 'x2': right})
                result = execute([name, RET], state)
                self.assertEqual(result.returned, 1)
                self.assertEqual(state.get('x0'), expected)

    def test_flag_setting_forms_and_comparison_aliases_use_transformed_operand(self):
        for name, initial, expected in (
                ('adds_w_lsl', {'x1': 0x7ffffffe, 'x2': 1}, nzcv(n=True, v=True)),
                ('cmp_x_lsl', {'x0': 2, 'x1': 1}, nzcv(z=True, c=True)),
                ('cmn_w_uxtb', {'x1': 0xfffff010, 'x2': 0xff}, nzcv(z=True, c=True))):
            with self.subTest(name=name):
                state = State(registers=initial, flags=nzcv(v=True))
                self.assertEqual(execute([name, RET], state).returned, 1)
                self.assertEqual(state.flags, expected)

    def test_shifted_immediate_and_extended_sp_forms_preserve_the_sp_role(self):
        state = State(registers={'sp': Pointer('stack', -0x1000), 'x2': 3})
        result = execute(['add_sp_imm', 'add_x_sp', 'sub_sp_imm', RET], state)
        self.assertEqual(result.returned, 1)
        self.assertEqual(state.get('x0'), Pointer('stack', 12))
        self.assertEqual(state.get('sp'), Pointer('stack', -0x1000))

    def test_wsp_reads_low_bits_and_writes_zero_extend_the_same_stack_register(self):
        state = State(registers={'sp': MASK64, 'x1': 0x100000007, 'x2': 2})
        execute(['add_wsp', RET], state)
        self.assertEqual(state.get('sp'), 39)
        self.assertEqual(state.get('wsp'), 39)
        self.assertNotIn('xsp', state.registers)
        state.put('x2', 39)
        execute(['cmp_wsp', RET], state)
        self.assertEqual(state.flags, nzcv(z=True, c=True))
        self.assertEqual(state.get('sp'), 39)  # CMP writes WZR, never WSP.
        execute(['mov_wsp', 'mov_from_wsp', RET], state)
        self.assertEqual(state.get('sp'), 7)
        self.assertEqual(state.get('x0'), 7)

    def test_symbolic_objects_keep_identity_only_for_known_address_offsets(self):
        state = State(registers={'x1': Pointer('object', 32), 'x2': 0xffffffff})
        execute(['add_x_sxtw', RET], state)
        self.assertEqual(state.get('x0'), Pointer('object', 28))
        state.put('x2', Pointer('object', 8))
        execute(['sub_x_plain', RET], state)
        self.assertEqual(state.get('x0'), 24)
        state.put('x2', Pointer('other', 8))
        execute(['sub_x_plain', RET], state)
        self.assertIsNone(state.get('x0'))
        state.put('x2', 1)
        execute(['add_w_uxtw', RET], state)
        self.assertIsNone(state.get('x0'))  # A 32-bit view cannot retain an object pointer.
        state.put('x1', Pointer('image', 0))
        state.put('x2', MASK64)
        execute(['add_x_sxtx', RET], state)
        self.assertIsNone(state.get('x0'))  # Do not wrap the symbolic image interval.

    def test_unknown_shifted_operand_cannot_preserve_flags_or_exclude_a_hazard(self):
        state = State(registers={'x1': 0, 'x2': None}, flags=nzcv(z=True))
        result = execute(['adds_w_lsl', 0x54000040, HAZARD, RET], state)
        self.assertEqual(result.reached_hazards, {BASE + 8})
        self.assertIsNone(result.branches[0]['taken'])
        self.assertIsNone(state.flags)

    def test_reserved_arithmetic_encodings_never_enter_the_plain_operand_model(self):
        invalid = [(word('add_x_lsl') & ~(3 << 22)) | (3 << 22),
                   word('add_w_lsr') | (32 << 10),
                   (word('add_x_sxtw') & ~(7 << 10)) | (5 << 10),
                   word('add_x_sxtw') | (1 << 22),
                   word('add_sp_imm') | (1 << 23)]
        for opcode in invalid:
            with self.subTest(word=hex(opcode)):
                state = State(registers={'x0': 37}, flags=nzcv(z=True))
                result = execute([opcode, RET], state)
                self.assertEqual(result.returned, 0)
                self.assertTrue(result.unmodeled)
                self.assertIsNone(state.get('x0'))
                self.assertIsNone(state.flags)


class IntegerMemoryTests(unittest.TestCase):
    def test_signed_immediate_loads_use_memory_width_and_destination_width_separately(self):
        cases = [('ldrsb_w_imm', 3, 1, 0x80, 0xffffff80),
                 ('ldrsb_x_imm', 3, 1, 0x80, 0xffffffffffffff80),
                 ('ldrsh_w_imm', 6, 2, 0x8001, 0xffff8001),
                 ('ldrsh_x_imm', 6, 2, 0x8001, 0xffffffffffff8001),
                 ('ldrsw_x_imm', 12, 4, 0x80000001, 0xffffffff80000001)]
        for name, offset, width, value, expected in cases:
            with self.subTest(name=name):
                state = State(registers={'x0': MASK64, 'x1': Pointer('object', 0)})
                state.store(Pointer('object', offset), width, value, None)
                result = execute([name, RET], state)
                self.assertEqual(result.returned, 1)
                self.assertEqual(state.get('x0'), expected)
                # No adjacent bytes are supplied; reading the X destination's
                # width would produce unknown rather than this signed value.
                self.assertEqual(len(state.memory), width)

    def test_unscaled_signed_loads_and_halfword_store_accept_negative_byte_offsets(self):
        for name, width, value, expected in (
                ('ldursb_x', 1, 0xfe, MASK64 - 1),
                ('ldursh_w', 2, 0xfffe, 0xfffffffe),
                ('ldursw_x', 4, 0xfffffffe, MASK64 - 1)):
            with self.subTest(name=name):
                state = State(registers={'x1': Pointer('object', 16)})
                state.store(Pointer('object', 16 - width), width, value, None)
                self.assertEqual(execute([name, RET], state).returned, 1)
                self.assertEqual(state.get('x0'), expected)
        state = State(registers={'x0': 0x12345678, 'x1': Pointer('object', 16)})
        state.store(Pointer('object', 12), 8, MASK64, None)
        execute(['sturh_w', RET], state)
        self.assertEqual(state.load(Pointer('object', 12), 8), 0xffffffff5678ffff)

    def test_pre_and_post_index_signed_loads_use_the_right_address_and_writeback(self):
        state = State(registers={'x1': Pointer('object', 16)})
        state.store(Pointer('object', 15), 1, 0x80, None)
        execute(['ldrsb_x_pre', RET], state)
        self.assertEqual(state.get('x0'), 0xffffffffffffff80)
        self.assertEqual(state.get('x1'), Pointer('object', 15))
        state.store(Pointer('object', 15), 4, 0x80000000, None)
        execute(['ldrsw_x_post', RET], state)
        self.assertEqual(state.get('x0'), 0xffffffff80000000)
        self.assertEqual(state.get('x1'), Pointer('object', 11))

    def test_all_integer_register_offset_load_sizes_and_extensions(self):
        kinds = [('b', 1, False, 32), ('h', 2, False, 32),
                 ('w', 4, False, 32), ('x', 8, False, 64),
                 ('sbw', 1, True, 32), ('sbx', 1, True, 64),
                 ('shw', 2, True, 32), ('shx', 2, True, 64), ('sw', 4, True, 64)]
        for kind, width, sign, destination in kinds:
            for extension in ('uxtw', 'sxtw', 'lsl', 'sxtx'):
                with self.subTest(kind=kind, extension=extension):
                    negative = extension in ('sxtw', 'sxtx')
                    index = MASK64 if negative else 3
                    # UXTW ignores high bits, unlike a full X index.
                    if extension == 'uxtw':
                        index |= 0xdeadbeef << 32
                    address = Pointer('object', 64 + (-1 if negative else 3) * width)
                    value = (1 << (width * 8 - 1)) + 1
                    expected = value - (1 << (width * 8)) if sign else value
                    state = State(registers={'x1': Pointer('object', 64), 'x2': index})
                    state.store(address, width, value, None)
                    result = execute([f'load_{kind}_{extension}', RET], state)
                    self.assertEqual(result.returned, 1)
                    self.assertEqual(state.get('x0'), expected % (1 << destination))

    def test_indexed_stores_change_only_the_selected_byte_interval(self):
        for kind, width in (('b', 1), ('h', 2), ('w', 4), ('x', 8)):
            with self.subTest(kind=kind):
                state = State(registers={'x0': 0x8877665544332211,
                                         'x1': Pointer('object', 32), 'x2': 0xffffffff})
                state.store(Pointer('object', 16), 16, (1 << 128) - 1, None)
                state.store(Pointer('object', 32), 1, 0xaa, None)
                execute([f'store_{kind}_sxtw', RET], state)
                self.assertEqual(state.load(Pointer('object', 32 - width), width),
                                 0x8877665544332211 % (1 << (8 * width)))
                self.assertEqual(state.load(Pointer('object', 31 - width), 1), 0xff)
                self.assertEqual(state.load(Pointer('object', 32), 1), 0xaa)

    def test_zero_index_sp_base_and_destination_alias_use_original_operands(self):
        state = State(registers={'x1': Pointer('object', 0), 'sp': Pointer('object', 0), 'x2': 1})
        state.store(Pointer('object', 0), 8, Pointer('target', 7), None)
        state.store(Pointer('object', 8), 8, 99, None)
        execute(['ldr_x_zr', RET], state)
        self.assertEqual(state.get('x0'), Pointer('target', 7))
        execute(['ldr_x_sp', RET], state)
        self.assertEqual(state.get('x0'), 99)
        execute(['ldr_x_alias_index', RET], state)
        self.assertEqual(state.get('x2'), 99)
        self.assertEqual(state.get('x1'), Pointer('object', 0))

    def test_unknown_indexed_load_keeps_both_branches_and_store_kills_alias_facts(self):
        state = State(registers={'x1': Pointer('object', 0), 'x2': None})
        result = execute(['load_x_lsl', 0xb4000040, HAZARD, RET], state)
        self.assertEqual(result.reached_hazards, {BASE + 8})
        self.assertIsNone(result.branches[0]['taken'])
        state.put('x0', 0)
        state.store(Pointer('object', 0), 8, 0, None)
        result = execute(['store_x_sxtw', RET], state)
        self.assertEqual(state.memory, {})
        self.assertTrue(any(e['kind'] == 'unknown_alias_write' for e in result.events))

    def test_literal_loads_are_pc_relative_and_signed_word_still_reads_four_bytes(self):
        cases = [('ldr_x_literal', 256, 8, 0x8765432112345678, 0x8765432112345678),
                 ('ldr_w_literal', -256, 4, 0x80000000, 0x80000000),
                 ('ldrsw_literal', 256, 4, 0x80000000, 0xffffffff80000000)]
        for name, offset, width, data, expected in cases:
            with self.subTest(name=name):
                state = State()
                state.store(BASE + offset, width, data, None)
                self.assertEqual(execute([name, RET], state).returned, 1)
                self.assertEqual(state.get('x0'), expected)

    def test_ldpsw_pair_stride_and_writeback_are_eight_bytes_not_sixteen(self):
        for name, start, final in (('ldpsw_offset', 24, 16),
                                   ('ldpsw_pre', 8, 8), ('ldpsw_post', 16, 24)):
            with self.subTest(name=name):
                state = State(registers={'x1': Pointer('object', 16)})
                state.store(Pointer('object', start), 4, 0x80000000, None)
                state.store(Pointer('object', start + 4), 4, 0x7fffffff, None)
                result = execute([name, RET], state)
                self.assertEqual(result.returned, 1)
                self.assertEqual(state.get('x0'), 0xffffffff80000000)
                self.assertEqual(state.get('x2'), 0x7fffffff)
                self.assertEqual(state.get('x1'), Pointer('object', final))

    def test_nontemporal_pairs_and_existing_whole_q_transfers_preserve_values(self):
        state = State(registers={'x1': Pointer('object', 0), 'x0': 1, 'x2': 2}, flags=nzcv(c=True))
        execute(['stnp_w', RET], state)
        self.assertEqual(state.load(Pointer('object', 0), 8), 0x200000001)
        state.store(Pointer('object', 8), 8, 3, None)
        execute(['ldnp_x', RET], state)
        self.assertEqual((state.get('x0'), state.get('x2')), (0x200000001, 3))
        self.assertEqual(state.flags, nzcv(c=True))
        state.put('x0', Pointer('object', 32))
        state.put('q0', (1 << 127) + 7)
        state.put('q1', 11)
        execute(['stp_q_pre', 'ldp_q_post', RET], state)
        self.assertEqual(state.get('q0'), (1 << 127) + 7)
        self.assertEqual(state.get('q1'), 11)
        self.assertEqual(state.get('x0'), Pointer('object', 0))
        self.assertEqual(state.get('x1'), Pointer('object', 32))
        execute(['str_q_imm', RET], state)
        state.put('x1', Pointer('object', 64))
        state.put('q0', 0)
        execute(['ldur_q', RET], state)
        self.assertEqual(state.get('q0'), (1 << 127) + 7)

    def test_special_and_unallocated_transfers_remain_unresolved(self):
        invalid = ['ldtr_x', 'ldar_x', 'ldxr_x', 'prfm', 'ldr_d', 'str_s', 'ldr_q_index',
                   word('load_x_uxtw') & ~(2 << 13),  # Sub-word index option.
                   word('load_sw_uxtw') | (1 << 22),  # Reserved sign-load size/opc.
                   word('ldpsw_offset') & ~(1 << 22)]  # No signed-word pair store.
        for opcode in invalid:
            with self.subTest(opcode=opcode):
                state = State(registers={'x1': Pointer('object', 0), 'x0': 7, 'x2': 0})
                state.store(Pointer('object', 0), 8, 19, None)
                result = execute([opcode, RET], state)
                self.assertEqual(result.returned, 0)
                self.assertTrue(result.unmodeled)
                self.assertEqual(state.memory, {})

    def test_new_signed_writeback_and_pair_overlap_forms_are_not_given_an_order(self):
        invalid = [(word('ldrsb_x_pre') & ~31) | 1,
                   (word('ldrsw_x_post') & ~31) | 1,
                   (word('str_w_post') & ~31) | 1,
                   (word('ldpsw_post') & ~(31 << 10)) | (1 << 10),
                   word('ldpsw_offset') & ~(31 << 10)]
        for opcode in invalid:
            with self.subTest(word=hex(opcode)):
                state = State(registers={'x1': Pointer('object', 16), 'x0': 7, 'x2': 8})
                result = execute([opcode, RET], state)
                self.assertEqual(result.returned, 0)
                self.assertTrue(result.unmodeled)


class LiveObjectBoundsTests(unittest.TestCase):
    def test_last_byte_signed_x_load_is_bounded_by_one_byte(self):
        state = State(registers={'x1': Pointer('process_config', 0x33c)})
        state.store(Pointer('process_config', 0x33f), 1, 0x80, None)
        result = execute(['ldrsb_x_imm', RET], state, analyzer=ReturnStates)
        self.assertEqual(result.returned, 1)
        self.assertFalse(result.events)
        self.assertEqual(state.get('x0'), 0xffffffffffffff80)

    def test_indexed_signed_word_uses_four_byte_object_boundary(self):
        for offset, expected in ((0x33c, True), (0x33d, False)):
            with self.subTest(offset=offset):
                state = State(registers={'x1': Pointer('process_config', offset), 'x2': 0})
                state.store(Pointer('process_config', offset), 4, 0x80000000, None)
                result = execute(['load_sw_uxtw', RET], state, analyzer=ReturnStates)
                self.assertEqual(result.returned, int(expected))
                self.assertEqual(bool(result.unmodeled), not expected)
                if expected:
                    self.assertEqual(state.get('x0'), 0xffffffff80000000)
                else:
                    self.assertTrue(any(e['kind'] == 'unresolved_object_access' and e['width'] == 4
                                        for e in result.events))

    def test_pair_bounds_cover_both_words_before_any_load(self):
        for offset, expected in ((0x330, True), (0x334, False)):
            with self.subTest(offset=offset):
                state = State(registers={'x1': Pointer('process_config', offset)})
                state.store(Pointer('process_config', offset + 8), 8, 0x7fffffff80000000, None)
                result = execute(['ldpsw_offset', RET], state, analyzer=ReturnStates)
                self.assertEqual(result.returned, int(expected))
                if not expected:
                    self.assertTrue(any(e['kind'] == 'unresolved_object_access' and e['width'] == 8
                                        for e in result.events))

    def test_indexed_unknown_or_outside_object_load_even_to_xzr_cannot_bypass_bounds(self):
        for base, index in ((Pointer('process_config', 0x338), 16),
                            (Pointer('process_config', 0), None),
                            (Pointer('unnamed', 0), 0)):
            with self.subTest(base=base, index=index):
                state = State(registers={'x1': base, 'x2': index})
                result = execute(['ldr_xzr_index', RET], state, analyzer=ReturnStates)
                self.assertEqual(result.returned, 0)
                self.assertTrue(any(e['kind'] == 'unresolved_object_access' for e in result.events))

    def test_literal_access_uses_the_same_named_image_bounds(self):
        for entry, expected in ((0xcbf88, True), (BASE, False)):
            with self.subTest(entry=entry):
                state = State()
                state.store(entry + 256, 8, 123, None)
                result = execute(['ldr_x_literal', RET], state, analyzer=ReturnStates, entry=entry)
                self.assertEqual(result.returned, int(expected))
                if expected:
                    self.assertEqual(state.get('x0'), 123)

    def test_unknown_indexed_store_retains_alias_diagnostic_and_stops_composition(self):
        state = State(registers={'x1': Pointer('process_config', 0), 'x2': None, 'x0': 0})
        state.store(Pointer('process_config', 0), 8, 7, None)
        result = execute(['store_x_sxtw', RET], state, analyzer=ReturnStates)
        self.assertEqual(result.returned, 0)
        self.assertEqual(state.memory, {})
        self.assertEqual({e['kind'] for e in result.events},
                         {'unknown_alias_write', 'unresolved_object_access'})


if __name__ == '__main__':
    unittest.main()
