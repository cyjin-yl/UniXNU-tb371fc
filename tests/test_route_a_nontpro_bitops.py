"""Ordinary scalar bit operations over authored code and synthetic state.

The checked-in words are assembled independently by LLVM MC and GNU as. These
tests neither read Apple inputs nor execute an XNU/dyld instruction fragment.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from audit_route_a_nontpro_state import (Analyzer, Instruction, Pointer, Program, State,
                                       bitfield_data, decode_bit_masks, logical_data,
                                       move_wide, variable_shift)
from audit_route_a_nontpro_stack import ReturnStates

FIXTURE = json.loads((ROOT / 'tests/fixtures/route_a_nontpro_bitops.json').read_text())
VECTORS = FIXTURE['vectors']
BASE, RET, HAZARD = 0x1000, 0xd65f03c0, 0xd53b4068
MASK64 = (1 << 64) - 1


def word(name):
    return int(VECTORS[name]['word'], 16)


def execute(instructions, state, analyzer=Analyzer):
    values = [word(item) if isinstance(item, str) else item for item in instructions]
    program = Program([('synthetic', BASE, struct.pack('<' + 'I' * len(values), *values))])
    return analyzer(program, {'ordinary_call_returns': True}).run(BASE, state)


def flags(n=False, z=False, c=False, v=False):
    return dict(n=n, z=z, c=c, v=v)


def signed_bits(value, width):
    return value if value < 1 << (width - 1) else value - (1 << width)


class LogicalTests(unittest.TestCase):
    def test_fixture_matches_the_independent_assembler_bytes(self):
        blob = b''.join(struct.pack('<I', word(name)) for name in VECTORS)
        self.assertEqual(len(VECTORS), 198)
        self.assertEqual(hashlib.sha256(blob).hexdigest(), FIXTURE['text_sha256'])

    def test_all_authored_aliases_execute_without_an_unmodeled_fallback(self):
        for name in VECTORS:
            with self.subTest(name=name):
                state = State(registers={**{'x' + str(i): 0 for i in range(31)}, 'sp': 0},
                              flags=flags(c=True, v=True))
                result = execute([name, RET], state)
                self.assertEqual(result.returned, 1)
                self.assertEqual(result.unmodeled, [])

    def test_logical_immediates_apply_repeated_and_wrapping_masks(self):
        for prefix, width, masks in (
                ('w', 32, (0x00ff00ff, 0x80000001, 0xffff0000, 0xf0f0f0f0)),
                ('x', 64, (0xff00ff00ff00ff00, 0x00ff00ff00ff00ff,
                           0x8000000000000001, 0xffff0000ffff0000))):
            limit = (1 << width) - 1
            for op, mask in zip(('and', 'orr', 'eor', 'ands'), masks):
                with self.subTest(width=width, op=op):
                    source = 0xfedcba9876543210 & limit
                    state = State(registers={'x0': MASK64, 'x1': 0xfedcba9876543210},
                                  flags=flags(c=True, v=True))
                    result = execute([f'{op}_{prefix}_imm', RET], state)
                    expected = {'and': source & mask, 'orr': source | mask,
                                'eor': source ^ mask, 'ands': source & mask}[op]
                    self.assertEqual(result.returned, 1)
                    self.assertEqual(state.get('x0'), expected)
                    self.assertEqual(state.flags, flags(bool(expected >> (width - 1)), expected == 0)
                                     if op == 'ands' else flags(c=True, v=True))

    def test_all_shifted_logical_operations_shift_before_inversion(self):
        for prefix, width in (('w', 32), ('x', 64)):
            limit = (1 << width) - 1
            left, right = 0x76543210fedcba98 & limit, 0x8000000080000081 & limit
            for kind, amount in (('lsl', 7), ('lsr', 9), ('asr', width - 1), ('ror', 13)):
                # Reference the operation named by the authored assembly, not
                # fields extracted by the implementation under test.
                shifted = {'lsl': (right * (1 << amount)) & limit,
                           'lsr': right // (1 << amount),
                           'asr': (signed_bits(right, width) // (1 << amount)) & limit,
                           'ror': ((right % (1 << amount)) << (width - amount)) + (right >> amount)}[kind]
                for op in ('and', 'orr', 'eor', 'ands', 'bic', 'orn', 'eon', 'bics'):
                    with self.subTest(width=width, kind=kind, op=op):
                        operand = limit ^ shifted if op in ('bic', 'orn', 'eon', 'bics') else shifted
                        expected = ((left & operand) if op in ('and', 'ands', 'bic', 'bics') else
                                    (left | operand) if op in ('orr', 'orn') else left ^ operand)
                        state = State(registers={'x0': MASK64, 'x1': left, 'x2': right},
                                      flags=flags(c=True, v=True))
                        result = execute([f'{op}_{prefix}_{kind}', RET], state)
                        self.assertEqual(result.returned, 1)
                        self.assertEqual(state.get('x0'), expected)
                        self.assertEqual(state.flags,
                                         flags(bool(expected >> (width - 1)), expected == 0)
                                         if op in ('ands', 'bics') else flags(c=True, v=True))

    def test_immediate_sp_destinations_and_register_zr_destinations_differ(self):
        for name, expected in (('and_sp', 0xfffffffffffffff0), ('and_wsp', 0xfffffff0),
                               ('orr_sp_zero', 255), ('orr_wsp_zero', 0xff00)):
            with self.subTest(name=name):
                state = State(registers={'sp': Pointer('stack', 16), 'x1': MASK64})
                self.assertEqual(execute([name, RET], state).returned, 1)
                self.assertEqual(state.get('sp'), expected)
        for name in ('and_x_discard', 'and_w_discard', 'bfm_x_discard',
                     'lslv_x_discard', 'movk_x_zr'):
            state = State(registers={'sp': Pointer('stack', 16), 'x1': 1, 'x2': 2})
            self.assertEqual(execute([name, RET], state).returned, 1)
            self.assertEqual(state.get('sp'), Pointer('stack', 16))
            self.assertNotIn('xzr', state.registers)
        state = State(registers={'sp': MASK64, 'x2': MASK64})
        self.assertEqual(execute(['and_x_zero', RET], state).returned, 1)
        self.assertEqual(state.get('x0'), 0)

    def test_test_aliases_update_flags_without_writing_sp_or_source(self):
        for name, width in (('tst_x_imm', 64), ('tst_w_imm', 32),
                            ('tst_x_reg', 64), ('tst_w_reg', 32)):
            with self.subTest(name=name):
                state = State(registers={'sp': Pointer('stack', 0), 'x1': 1 << (width - 1),
                                         'x2': MASK64}, flags=flags(c=True, v=True))
                self.assertEqual(execute([name, RET], state).returned, 1)
                self.assertEqual(state.flags, flags(n=True))
                self.assertEqual(state.get('sp'), Pointer('stack', 0))
                self.assertEqual(state.get('x1'), 1 << (width - 1))

    def test_unknown_logical_values_destroy_stale_destination_and_flags(self):
        state = State(registers={'x0': 7, 'x1': None}, flags=flags(z=True, c=True))
        result = execute(['ands_x_imm', 0x54000040, HAZARD, RET], state)
        self.assertIsNone(state.get('x0'))
        self.assertIsNone(state.flags)
        self.assertEqual(result.reached_hazards, {BASE + 8})
        self.assertEqual(result.returned, 1)
        self.assertEqual(result.unmodeled, [])

    def test_logical_flags_clear_old_carry_before_a_conditional_branch(self):
        state = State(registers={'x1': 1 << 63}, flags=flags(c=True, v=True))
        result = execute(['tst_x_imm', 0x54000048, HAZARD, RET], state)  # B.HI
        self.assertEqual(result.reached_hazards, {BASE + 8})
        self.assertEqual(result.returned, 0)
        self.assertEqual(state.flags, flags(n=True))

    def test_only_whole_pointer_identities_preserve_symbolic_provenance(self):
        pointer = Pointer('MM', 24)
        for name in ('mov_x_reg', 'orr_x_identity', 'orr_x_ror0'):
            state = State(registers={'x1': pointer})
            self.assertEqual(execute([name, RET], state).returned, 1)
            self.assertEqual(state.get('x0'), pointer)
        for name in ('mov_w_reg', 'and_x_imm', 'eor_x_imm', 'orn_x_lsl', 'orr_x_ror'):
            state = State(registers={'x0': 7, 'x1': pointer, 'x2': pointer})
            self.assertEqual(execute([name, RET], state).returned, 1)
            self.assertIsNone(state.get('x0'))

    def test_decode_bit_masks_repeats_rotates_and_separates_logical_reservations(self):
        cases = [(0, 60, 0, 64, 0x5555555555555555, 0x5555555555555555),
                 (0, 60, 1, 64, 0xaaaaaaaaaaaaaaaa, MASK64),
                 (0, 57, 1, 32, 0x99999999, 0x11111111),
                 (0, 39, 8, 64, 0xff00ff00ff00ff00, MASK64),
                 (1, 0, 63, 64, 2, 3)]
        for n, s, r, width, write, top in cases:
            self.assertEqual(decode_bit_masks(n, s, r, width, immediate=True), (write, top))
        self.assertEqual(decode_bit_masks(1, 63, 0, 64, immediate=False), (MASK64, MASK64))
        for n, s, r, width in ((1, 63, 0, 64), (0, 31, 0, 32), (0, 62, 0, 64),
                               (0, 63, 0, 64), (1, 0, 0, 32), (2, 0, 0, 64)):
            self.assertIsNone(decode_bit_masks(n, s, r, width, immediate=True))
        # immr's unused high bits are valid for repeated logical elements.
        self.assertEqual(decode_bit_masks(0, 60, 63, 32, immediate=True),
                         decode_bit_masks(0, 60, 1, 32, immediate=True))


class BitfieldTests(unittest.TestCase):
    def test_extract_insert_and_boundary_bitfields_use_field_geometry(self):
        for prefix, width in (('w', 32), ('x', 64)):
            limit = (1 << width) - 1
            source, old = 0xFEDCBA9880800081 & limit, 0xA5A5A5A5A5A5A5A5 & limit
            for case, r, s in (('extract', 12, 23), ('insert', width - 4, 7),
                               ('identity', 0, width - 1), ('top', width - 1, width - 1),
                               ('bottom', 1, 0)):
                start, count, target = (r, s - r + 1, 0) if s >= r else (0, s + 1, width - r)
                field = (source >> start) & ((1 << count) - 1)
                field_mask = ((1 << count) - 1) << target
                for op in ('ubfm', 'sbfm', 'bfm'):
                    with self.subTest(width=width, case=case, op=op):
                        expected = ((field << target) if op == 'ubfm' else
                                    (signed_bits(field, count) << target) if op == 'sbfm' else
                                    ((old & ~field_mask) | (field << target))) & limit
                        state = State(registers={'x0': old, 'x1': source}, flags=flags(c=True, v=True))
                        result = execute([f'{op}_{prefix}_{case}', RET], state)
                        self.assertEqual(result.returned, 1)
                        self.assertEqual(state.get('x0'), expected)
                        self.assertEqual(state.flags, flags(c=True, v=True))

    def test_signed_unsigned_extension_and_bitfield_aliases(self):
        aliases = [('sxtb_x', 0x80, 0xffffffffffffff80), ('sxtb_w', 0x80, 0xffffff80),
                   ('sxth_x', 0x8001, 0xffffffffffff8001), ('sxth_w', 0x8001, 0xffff8001),
                   ('sxtw_x', 0x80000001, 0xffffffff80000001),
                   ('uxtb_w', 0x12345678, 0x78), ('uxth_w', 0x12345678, 0x5678)]
        for name, source, expected in aliases:
            state = State(registers={'x0': MASK64, 'x1': source})
            self.assertEqual(execute([name, RET], state).returned, 1)
            self.assertEqual(state.get('x0'), expected)
        for prefix, width in (('w', 32), ('x', 64)):
            limit = (1 << width) - 1
            for op, expected in (('ubfx', 0x80), ('sbfx', limit - 127),
                                 ('ubfiz', 0x8100), ('sbfiz', (-(127 << 8)) & limit),
                                 ('bfi', (limit & ~0xff00) | 0x8100),
                                 ('bfxil', (limit & ~0xff) | 0x80)):
                state = State(registers={'x0': MASK64, 'x1': 0x8081})
                self.assertEqual(execute([f'{op}_{prefix}', RET], state).returned, 1)
                self.assertEqual(state.get('x0'), expected)

    def test_bfm_keeps_destination_bits_and_reads_before_an_overlap_write(self):
        state = State(registers={'x0': MASK64})
        self.assertEqual(execute(['bfc_x', RET], state).returned, 1)
        self.assertEqual(state.get('x0'), MASK64 ^ 0xff00)
        # BFM x0,x0,#12,#23: use the old destination as both operands.
        instruction = word('bfm_x_extract') & ~(31 << 5)
        state = State(registers={'x0': 0x123456789abcdef0})
        self.assertEqual(execute([instruction, RET], state).returned, 1)
        self.assertEqual(state.get('x0'), 0x123456789abcdBCD)

    def test_unknown_insert_destination_or_source_cannot_keep_stale_bits(self):
        for initial in ({'x0': None, 'x1': 0x55}, {'x0': 7, 'x1': None}):
            state = State(registers=initial, flags=flags(v=True))
            self.assertEqual(execute(['bfm_x_insert', RET], state).returned, 1)
            self.assertIsNone(state.get('x0'))
            self.assertEqual(state.flags, flags(v=True))
        state = State(registers={'x1': 0x1234})
        self.assertEqual(execute(['bfm_x_identity', RET], state).returned, 1)
        self.assertEqual(state.get('x0'), 0x1234)

    def test_bitfield_pointer_identity_does_not_extend_to_masked_fields(self):
        pointer = Pointer('runtime', 8)
        for op in ('ubfm', 'sbfm', 'bfm'):
            state = State(registers={'x1': pointer})
            self.assertEqual(execute([f'{op}_x_identity', RET], state).returned, 1)
            self.assertEqual(state.get('x0'), pointer)
            state = State(registers={'x0': 7, 'x1': pointer})
            self.assertEqual(execute([f'{op}_x_extract', RET], state).returned, 1)
            self.assertIsNone(state.get('x0'))

    def test_extr_uses_rn_high_rm_low_and_modular_widths(self):
        for prefix, width in (('w', 32), ('x', 64)):
            limit = (1 << width) - 1
            for high, low in ((0x123456789abcdef0, 0x0fedcba987654321), (-1, -2)):
                for amount in (0, 8, width - 1):
                    state = State(registers={'x1': high, 'x2': low}, flags=flags(c=True))
                    self.assertEqual(execute([f'extr_{prefix}_{amount}', RET], state).returned, 1)
                    expected = (((high & limit) * (1 << width) + (low & limit)) // (1 << amount)) & limit
                    self.assertEqual(state.get('x0'), expected)
                    self.assertEqual(state.flags, flags(c=True))

    def test_extr_zero_shift_does_not_require_irrelevant_high_bits(self):
        pointer = Pointer('MM', 32)
        for low in (0x1234, pointer):
            state = State(registers={'x1': None, 'x2': low})
            self.assertEqual(execute(['extr_x_0', RET], state).returned, 1)
            self.assertEqual(state.get('x0'), low)
        state = State(registers={'x1': None, 'x2': 0x1234, 'x0': 7})
        self.assertEqual(execute(['extr_x_8', RET], state).returned, 1)
        self.assertIsNone(state.get('x0'))

    def test_immediate_shift_and_rotate_aliases_keep_their_exact_width(self):
        for prefix, width in (('w', 32), ('x', 64)):
            limit = (1 << width) - 1
            value = (1 << (width - 1)) | 0x81
            expected = {'lsl': (value << 7) & limit, 'lsr': value >> 7,
                        'asr': (signed_bits(value, width) >> 7) & limit,
                        'ror': ((value >> 13) | ((value & 0x1fff) << (width - 13)))}
            for op, result in expected.items():
                state = State(registers={'x0': MASK64, 'x1': value})
                self.assertEqual(execute([f'{op}_{prefix}_imm', RET], state).returned, 1)
                self.assertEqual(state.get('x0'), result)


class ShiftAndMoveTests(unittest.TestCase):
    def test_variable_counts_use_low_five_or_six_bits_including_aliases(self):
        for prefix, width in (('w', 32), ('x', 64)):
            limit = (1 << width) - 1
            value = (1 << (width - 1)) | 0x91
            for count in (0, 1, width - 1, width, width + 1, 0xffffffffffffffff):
                amount = count % width
                expected = {'lsl': (value << amount) & limit, 'lsr': value >> amount,
                            'asr': (signed_bits(value, width) >> amount) & limit,
                            'ror': ((value >> amount) | (value << (width - amount))) & limit}
                for op, wanted in expected.items():
                    for name in (f'{op}v_{prefix}', f'{op}_{prefix}_reg'):
                        state = State(registers={'x0': MASK64, 'x1': value, 'x2': count},
                                      flags=flags(n=True, v=True))
                        self.assertEqual(execute([name, RET], state).returned, 1)
                        self.assertEqual(state.get('x0'), wanted)
                        self.assertEqual(state.flags, flags(n=True, v=True))

    def test_unknown_variable_count_overwrites_value_without_changing_flags(self):
        for name in ('lslv_x', 'lsrv_w', 'asrv_x', 'rorv_w'):
            state = State(registers={'x0': 7, 'x1': 0x80000000, 'x2': None}, flags=flags(v=True))
            self.assertEqual(execute([name, RET], state).returned, 1)
            self.assertIsNone(state.get('x0'))
            self.assertEqual(state.flags, flags(v=True))

    def test_variable_pointer_identity_requires_known_zero_modulo_count(self):
        for op in ('lslv', 'lsrv', 'asrv', 'rorv'):
            for count, expected in ((64, Pointer('MM', 24)), (1, None), (None, None)):
                state = State(registers={'x1': Pointer('MM', 24), 'x2': count})
                self.assertEqual(execute([f'{op}_x', RET], state).returned, 1)
                self.assertEqual(state.get('x0'), expected)

    def test_move_wide_uses_each_halfword_and_zero_extends_writes(self):
        for prefix, width in (('w', 32), ('x', 64)):
            limit = (1 << width) - 1
            for shift in range(0, width, 16):
                value = 0xbeef << shift
                expected = {'movz': value, 'movn': limit ^ value,
                            'movk': (0x123456789abcdef0 & limit & ~(0xffff << shift)) | value}
                for op, wanted in expected.items():
                    state = State(registers={'x0': 0x123456789abcdef0}, flags=flags(z=True))
                    self.assertEqual(execute([f'{op}_{prefix}_{shift}', RET], state).returned, 1)
                    self.assertEqual(state.get('x0'), wanted)
                    self.assertEqual(state.flags, flags(z=True))
        for prefix in ('w', 'x'):
            state = State(registers={'x0': None})
            self.assertEqual(execute([f'movk_{prefix}_0', RET], state).returned, 1)
            self.assertIsNone(state.get('x0'))

    def test_bitmask_mov_and_mvn_aliases_do_not_use_textual_immediates(self):
        for name, expected in (('mov_x_mask', 0xff00ff00ff00ff00), ('mov_w_mask', 0x00ff00ff),
                               ('mvn_x_reg', MASK64 ^ (0x8000000000000000 >> 3)),
                               ('mvn_w_reg', 0xffffffff)):
            state = State(registers={'x1': 0x8000000000000000})
            self.assertEqual(execute([name, RET], state).returned, 1)
            self.assertEqual(state.get('x0'), expected)

    def test_shared_protected_stack_interpreter_uses_the_same_bitfield_result(self):
        state = State(registers={'x1': 0x8000}, flags=flags(c=True))
        result = execute(['sbfx_x', RET], state, analyzer=ReturnStates)
        self.assertEqual(result.returned, 1)
        self.assertEqual(len(result.return_states), 1)
        self.assertEqual(result.return_states[0].get('x0'), 0xffffffffffffff80)
        self.assertEqual(result.return_states[0].flags, flags(c=True))


class AllocationTests(unittest.TestCase):
    def test_reserved_forms_reject_before_mutating_any_state(self):
        cases = [
            (logical_data, word('and_w_imm') | (1 << 22)),
            (logical_data, (word('and_x_imm') & ~(63 << 10)) | (63 << 10)),
            (logical_data, word('and_w_lsl') | (1 << 15)),
            (bitfield_data, word('ubfm_x_extract') & ~(1 << 22)),
            (bitfield_data, word('bfm_w_extract') | (1 << 22)),
            (bitfield_data, word('ubfm_w_extract') | (1 << 21)),
            (bitfield_data, word('sbfm_w_extract') | (1 << 15)),
            (bitfield_data, word('ubfm_x_extract') | (1 << 29)),
            (bitfield_data, word('extr_x_8') & ~(1 << 22)),
            (bitfield_data, word('extr_w_8') | (1 << 15)),
            (bitfield_data, word('extr_x_8') | (1 << 21)),
            (variable_shift, word('lslv_x') | (1 << 29)),
            (variable_shift, word('lslv_x') | (1 << 12)),
            (move_wide, word('movz_w_0') | (1 << 22)),
            (move_wide, (word('movz_x_0') & ~(3 << 29)) | (1 << 29)),
        ]
        for handler, encoding in cases:
            with self.subTest(handler=handler.__name__, word=hex(encoding)):
                state = State(registers={'x0': 7, 'x1': 8, 'x2': 9}, flags=flags(c=True))
                state.store(Pointer('stack', 0), 8, 0x1234, BASE)
                before = state.clone()
                self.assertFalse(handler(state, encoding))
                self.assertEqual(state, before)

    def test_reserved_word_cannot_reenter_the_old_textual_mov_fallback(self):
        encoding = word('movz_w_0') | (1 << 22)
        program = Program([('synthetic', BASE, struct.pack('<II', encoding, RET))])
        program.instructions[BASE] = Instruction(BASE, encoding, 'mov', 'w0, #0', BASE)
        state = State(registers={'x0': 7}, flags=flags(z=True))
        result = Analyzer(program, {'ordinary_call_returns': True}).run(BASE, state)
        self.assertEqual(result.returned, 0)
        self.assertEqual(len(result.unmodeled), 1)
        self.assertIsNone(state.get('x0'))
        self.assertIsNone(state.flags)

    def test_neighbor_families_do_not_become_bit_operations(self):
        for encoding in (0x9ac20820, 0x9ac20c20, 0x9a020020, 0x9b027c20, 0x4ea11c20):
            # UDIV, SDIV, ADC, MUL and vector ORR are not bit operations.
            # MUL now has its own scalar multiply handler; the other four
            # families remain conservatively unmodeled by the Analyzer.
            state = State(registers={'x0': 7, 'x1': 8, 'x2': 9})
            before = state.clone()
            for handler in (logical_data, bitfield_data, variable_shift, move_wide):
                self.assertFalse(handler(state, encoding))
                self.assertEqual(state, before)
            result = execute([encoding, RET], state)
            if encoding == 0x9b027c20:  # mul x0, x1, x2
                self.assertEqual(result.returned, 1)
                self.assertEqual(result.unmodeled, [])
                self.assertEqual(state.get('x0'), 72)
            else:
                self.assertEqual(result.returned, 0)
                self.assertEqual(len(result.unmodeled), 1)
                self.assertIsNone(state.get('x0'))


if __name__ == '__main__':
    unittest.main()
