"""Ordinary A64 synthetic programs; no Apple inputs or target OS execution.

Valid instruction words below were independently assembled with LLVM MC 19.
The writeback-overlap cases change only Rt/Rt2 in those architectural encodings.
"""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from audit_route_a_nontpro_state import (Analyzer, Pointer, Program, State,
                                        condition, conditional_data)

BASE, RET, HAZARD = 0x1000, 0xd65f03c0, 0xd53b4068


def flags(n=False, z=False, c=False, v=False):
    return dict(n=n, z=z, c=c, v=v)


def execute(instructions, state):
    blob = struct.pack('<' + 'I' * len(instructions), *instructions)
    program = Program([('synthetic', BASE, blob)])
    return Analyzer(program, {'ordinary_call_returns': True}).run(BASE, state)


class ConditionalDataTests(unittest.TestCase):
    def test_select_families_preserve_flags_and_choose_correct_operand(self):
        cases = ((0x9a820020, 7, 0xffffffffffffffff),   # CSEL X0,X1,X2,EQ
                 (0x1a820420, 7, 0),                  # CSINC W0,W1,W2,EQ
                 (0xda820020, 7, 0),                  # CSINV X0,X1,X2,EQ
                 (0x5a820420, 7, 1))                  # CSNEG W0,W1,W2,EQ
        for word, on_true, on_false in cases:
            for z, expected in ((True, on_true), (False, on_false)):
                with self.subTest(word=hex(word), z=z):
                    old = flags(n=True, z=z, c=True, v=True)
                    state = State(registers={'x1': 7, 'x2': (1 << 64) - 1}, flags=dict(old))
                    result = execute([word, RET], state)
                    self.assertEqual(result.returned, 1)
                    self.assertFalse(result.unmodeled)
                    self.assertEqual(state.get('x0'), expected)
                    self.assertEqual(state.flags, old)

    def test_aliases_use_the_inverted_encoded_condition(self):
        cases = ((0x1a9f17e0, 1, 0),                  # CSET W0,EQ
                 (0xda9f03e0, 0, (1 << 64) - 1),    # CSETM X0,NE
                 (0x9a811420, 10, 9),               # CINC X0,X1,EQ
                 (0x5a810020, 9, 0xfffffff6),        # CINV W0,W1,NE
                 (0xda811420, (1 << 64) - 9, 9))     # CNEG X0,X1,EQ
        for word, on_true, on_false in cases:
            for z, expected in ((True, on_true), (False, on_false)):
                with self.subTest(word=hex(word), z=z):
                    state = State(registers={'x1': 9}, flags=flags(z=z))
                    result = execute([word, RET], state)
                    self.assertEqual(result.returned, 1)
                    self.assertEqual(state.get('x0'), expected)

    def test_32_bit_selection_zero_extends_the_destination(self):
        state = State(registers={'x0': (1 << 64) - 1, 'x1': 1 << 32, 'x2': 8},
                      flags=flags(z=True))
        execute([0x1a820020, RET], state)               # CSEL W0,W1,W2,EQ
        self.assertEqual(state.get('x0'), 0)

    def test_unknown_condition_joins_only_identical_values_and_pointer_objects(self):
        cases = ((Pointer('mm', 0), Pointer('mm', 0), Pointer('mm', 0)),
                 (Pointer('mm', 0), Pointer('other', 0), None),
                 (Pointer('mm', 0), 0, None), (0, 0, 0), (0, 1, None))
        for left, right, expected in cases:
            with self.subTest(left=left, right=right):
                state = State(registers={'x1': left, 'x2': right})
                execute([0x9a820020, RET], state)
                self.assertEqual(state.get('x0'), expected)
                self.assertIsNone(state.flags)

    def test_unknown_conditional_select_cannot_hide_a_hazard(self):
        state = State(registers={'x1': 0, 'x2': 1})
        # CSEL W0,W1,W2,EQ; CBZ W0,ret; MRS hazard; RET
        result = execute([0x1a820020, 0x34000040, HAZARD, RET], state)
        self.assertEqual(result.reached_hazards, {BASE + 8})
        self.assertIsNone(result.branches[0]['taken'])

    def test_zero_register_and_unconditional_conditions_do_not_need_known_flags(self):
        for word, expected in ((0x9a82e3e0, 0), (0x9a82f020, 11)):
            with self.subTest(word=hex(word)):
                state = State(registers={'x1': 11, 'x2': 19})
                execute([word, RET], state)
                self.assertEqual(state.get('x0'), expected)
        state = State(registers={'x1': 11, 'x2': 19, 'sp': Pointer('stack', 0)}, flags=flags(z=True))
        execute([0x9a82003f, RET], state)               # CSEL XZR,X1,X2,EQ
        self.assertEqual(state.get('sp'), Pointer('stack', 0))
        self.assertEqual(state.get('xzr'), 0)
        self.assertNotIn('xzr', state.registers)
        self.assertTrue(condition(None, 'al'))
        self.assertTrue(condition(None, 'nv'))

    def test_compare_register_add_and_subtract_flags(self):
        cases = ((0xfa42002a, 0, 1, flags(n=True)),     # CCMP X1,X2,#10,EQ
                 (0x3a420020, 0x7fffffff, 1, flags(n=True, v=True)),
                 (0x3a420020, 0xffffffff, 1, flags(z=True, c=True)))
        for word, left, right, expected in cases:
            with self.subTest(word=hex(word), left=left):
                state = State(registers={'x1': left, 'x2': right}, flags=flags(z=True))
                result = execute([word, RET], state)
                self.assertEqual(result.returned, 1)
                self.assertEqual(state.flags, expected)
                self.assertEqual(state.get('x1'), left)

    def test_compare_immediates_and_false_path_replace_nzcv(self):
        state = State(registers={'x1': 31}, flags=flags(z=True))
        execute([0x7a5f0825, RET], state)               # CCMP W1,#31,#5,EQ
        self.assertEqual(state.flags, flags(z=True, c=True))
        state = State(registers={'x1': 0xffffffffffffffff}, flags=flags(z=True))
        execute([0xba410826, RET], state)               # CCMN X1,#1,#6,EQ
        self.assertEqual(state.flags, flags(z=True, c=True))
        state = State(flags=flags(z=False))
        execute([0xfa42002a, RET], state)
        self.assertEqual(state.flags, flags(n=True, c=True))  # literal 0b1010

    def test_unknown_compare_condition_merges_equal_flags_only(self):
        for left, right, expected in ((7, 7, flags(z=True, c=True)), (7, 8, None), (None, None, None)):
            with self.subTest(left=left, right=right):
                state = State(registers={'x1': left, 'x2': right})
                execute([0xfa420026, RET], state)       # CCMP X1,X2,#6,EQ
                self.assertEqual(state.flags, expected)

    def test_unknown_compare_does_not_preserve_old_flags_or_skip_hazard(self):
        state = State(registers={'x1': None, 'x2': 0}, flags=flags(z=True))
        result = execute([0xfa420026, 0x54000040, HAZARD, RET], state)
        self.assertEqual(result.reached_hazards, {BASE + 8})
        self.assertIsNone(result.branches[0]['taken'])

    def test_reserved_neighbor_encodings_are_not_selected(self):
        words = (0x9a820020 | (1 << 29), 0x9a820020 | (1 << 11),
                 0xfa420026 & ~(1 << 29), 0xfa420026 | (1 << 10),
                 0xfa420026 | (1 << 4))
        for word in words:
            with self.subTest(word=hex(word)):
                state = State(registers={'x0': 37}, flags=flags(z=True))
                self.assertFalse(conditional_data(state, word))
                self.assertEqual(state.get('x0'), 37)
                self.assertEqual(state.flags, flags(z=True))


class WritebackTests(unittest.TestCase):
    def test_constrained_unpredictable_writeback_and_pair_overlap_stop(self):
        cases = (0xf8408c21,  # LDR X1,[X1,#8]!
                 0xf8008421,  # STR X1,[X1],#8
                 0xb8404c21,  # LDR W1,[X1,#4]!
                 0xb8004421,  # STR W1,[X1],#4
                 0xa8c10821,  # LDP X1,X2,[X1],#16
                 0xa8c10420,  # LDP X0,X1,[X1],#16
                 0xa9400020,  # LDP X0,X0,[X1]
                 0xad400020)  # LDP Q0,Q0,[X1]
        for word in cases:
            with self.subTest(word=hex(word)):
                state = State(registers={'x0': 0, 'x1': Pointer('object', 0), 'q0': 0})
                state.store(Pointer('object', 0), 16, 0, None)
                result = execute([word, RET], state)
                self.assertEqual(result.returned, 0)
                self.assertTrue(result.unmodeled)
                self.assertIsNone(state.get('x0'))
                self.assertEqual(state.memory, {})

    def test_valid_pre_and_post_index_use_old_address_and_update_base_once(self):
        state = State(registers={'x1': Pointer('object', 0)})
        state.store(Pointer('object', 8), 8, 0x1234, None)
        execute([0xf8408c20, RET], state)               # LDR X0,[X1,#8]!
        self.assertEqual(state.get('x0'), 0x1234)
        self.assertEqual(state.get('x1'), Pointer('object', 8))
        state.put('x0', 0x5678)
        execute([0xf8008420, RET], state)               # STR X0,[X1],#8
        self.assertEqual(state.load(Pointer('object', 8), 8), 0x5678)
        self.assertEqual(state.get('x1'), Pointer('object', 16))

    def test_simd_register_does_not_alias_same_numbered_gpr_base(self):
        state = State(registers={'x0': Pointer('object', 32), 'q0': 3, 'q1': 5})
        result = execute([0xadbf0400, RET], state)       # STP Q0,Q1,[X0,#-32]!
        self.assertEqual(result.returned, 1)
        self.assertEqual(state.get('x0'), Pointer('object', 0))
        self.assertEqual(state.load(Pointer('object', 0), 16), 3)
        self.assertEqual(state.load(Pointer('object', 16), 16), 5)


if __name__ == '__main__':
    unittest.main()
