"""Standard-library tests of authored multiply words and synthetic state.

These tests do not invoke a disassembler or execute A64 target instructions.
The separate multiply_decode suite exercises the real Capstone byte path.
"""
from pathlib import Path
import json
import random
import sys
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from audit_route_a_nontpro_state import (Analyzer, Instruction, Pointer, State,
                                       multiply_data)
from audit_route_a_nontpro_stack import ReturnStates

FIXTURE = json.loads((ROOT / 'tests/fixtures/route_a_nontpro_multiply.json').read_text())
VECTORS = FIXTURE['vectors']
MASK64 = (1 << 64) - 1
BASE, RET, HAZARD = 0x1000, 0xd65f03c0, 0xd53b4068


def word(name):
    return int(VECTORS[name]['word'], 16)


def registers(value, *, rd=0, rn=1, rm=2, ra=3):
    """Change only operand fields of an independently recorded instruction."""
    return (value & ~0x1f7fff) | rd | rn << 5 | ra << 10 | rm << 16


def flags():
    return dict(n=True, z=False, c=True, v=True)


def unsigned_product(left, right, width):
    """Independent base-2**16 schoolbook product, without a wide multiply."""
    a = [(left >> shift) & 0xffff for shift in range(0, width, 16)]
    b = [(right >> shift) & 0xffff for shift in range(0, width, 16)]
    digits = [0] * (len(a) + len(b))
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            digits[i + j] += x * y
    for i in range(len(digits) - 1):
        digits[i + 1] += digits[i] // 65536
        digits[i] %= 65536
    return sum(digit << (16 * i) for i, digit in enumerate(digits))


def oracle(vector, left, right, addend):
    """Interpret the authored operation, independently of its encoded fields."""
    width = vector['source_width']
    modulus = 1 << width
    left, right = left % modulus, right % modulus
    product = unsigned_product(left, right, width)
    if vector['signed']:
        # Two's-complement correction to the unsigned double-width product.
        product -= (right * modulus if left >= modulus // 2 else 0)
        product -= (left * modulus if right >= modulus // 2 else 0)
    operation = vector['operation']
    result_width = 64 if vector['widening'] else width
    if operation == 'high':
        return (product % (1 << 128)) // (1 << 64)
    if operation == 'add':
        result = addend + product
    elif operation == 'sub':
        result = addend - product
    elif operation == 'neg':
        result = -product
    else:
        result = product
    return result % (1 << result_width)


def execute(items, state, analyzer=Analyzer):
    """Use the real Analyzer with explicitly authored instruction records."""
    instructions = {}
    for index, item in enumerate(items):
        pc = BASE + index * 4
        if isinstance(item, tuple):
            value, mnemonic, operands = item
        else:
            value = word(item) if isinstance(item, str) else item
            mnemonic, operands = ('ret', '') if value == RET else ('authored', '')
        instructions[pc] = Instruction(pc, value, mnemonic, operands, BASE)
    program = SimpleNamespace(instructions=instructions, functions={BASE: {'name': 'synthetic'}})
    return analyzer(program, {'ordinary_call_returns': True}).run(BASE, state)


class MultiplyStateTests(unittest.TestCase):
    def test_all_authored_forms_have_their_mathematical_effect(self):
        self.assertEqual(len(VECTORS), 18)
        for name, vector in VECTORS.items():
            with self.subTest(name=name):
                left, right, addend = 0xdeadbeeffffffffe, 0xbadc0de000000003, 0x7fffffff00000005
                state = State(registers={'x0': 17, 'x1': left, 'x2': right, 'x3': addend}, flags=flags())
                self.assertTrue(multiply_data(state, word(name)))
                self.assertEqual(state.get('x0'), oracle(vector, left, right, addend))
                self.assertEqual(state.flags, flags())

    def test_same_width_wraparound_and_subtraction_order(self):
        for suffix, width in (('w', 32), ('x', 64)):
            mask = (1 << width) - 1
            cases = ((2, 3, 5, 11, mask), (mask, 2, 1, mask, 3),
                     (1 << (width - 1), 2, 7, 7, 7), (0, mask, mask, mask, mask))
            for left, right, addend, added, subtracted in cases:
                for operation, expected in (('madd', added), ('msub', subtracted)):
                    with self.subTest(width=width, operation=operation, left=left):
                        state = State(registers={'x1': left, 'x2': right, 'x3': addend})
                        self.assertTrue(multiply_data(state, word(operation + '_' + suffix)))
                        self.assertEqual(state.get('x0'), expected)

    def test_writes_to_w_zero_extend_without_changing_source_x_registers(self):
        for name in ('madd_w', 'msub_w', 'mul_w', 'mneg_w'):
            state = State(registers={'x0': MASK64, 'x1': 0x12345678fffffffe,
                                     'x2': 0xabcdef0100000003, 'x3': 0xfedcba9800000007})
            before = dict(state.registers)
            self.assertTrue(multiply_data(state, word(name)))
            self.assertEqual(state.get('x0'), oracle(VECTORS[name], before['x1'], before['x2'], before['x3']))
            self.assertLess(state.get('x0'), 1 << 32)
            self.assertEqual({key: state.get(key) for key in ('x1', 'x2', 'x3')},
                             {key: before[key] for key in ('x1', 'x2', 'x3')})

    def test_long_forms_distinguish_signed_and_unsigned_low_words(self):
        cases = {'smaddl': 1, 'smsubl': 13,
                 'umaddl': 0x300000001, 'umsubl': 0xfffffffd0000000d,
                 'smull': 0xfffffffffffffffa, 'smnegl': 6,
                 'umull': 0x2fffffffa, 'umnegl': 0xfffffffd00000006}
        for name, expected in cases.items():
            state = State(registers={'x1': 0x12345678fffffffe, 'x2': 0xabcdef0100000003, 'x3': 7})
            self.assertTrue(multiply_data(state, word(name)))
            self.assertEqual(state.get('x0'), expected, name)

    def test_long_forms_keep_all_64_accumulator_bits(self):
        for name in ('smaddl', 'smsubl', 'umaddl', 'umsubl'):
            state = State(registers={'x1': 2, 'x2': 3, 'x3': (1 << 60) + 5})
            self.assertTrue(multiply_data(state, word(name)))
            self.assertEqual(state.get('x0'), (1 << 60) + (11 if 'add' in name else -1))

    def test_signed_long_extremes_wrap_after_the_full_product(self):
        for name in ('smaddl', 'smsubl'):
            state = State(registers={'x1': 0x80000000, 'x2': 0x80000000, 'x3': MASK64})
            self.assertTrue(multiply_data(state, word(name)))
            expected = 0x3fffffffffffffff if name == 'smaddl' else 0xbfffffffffffffff
            self.assertEqual(state.get('x0'), expected)

    def test_high_halves_use_signed_or_unsigned_128_bit_products(self):
        cases = ((MASK64, 1, MASK64, 0),
                 (MASK64, MASK64, 0, MASK64 - 1),
                 (1 << 63, 1 << 63, 1 << 62, 1 << 62),
                 (1 << 63, 2, MASK64, 1),
                 ((1 << 63) - 1, (1 << 63) - 1, (1 << 62) - 1, (1 << 62) - 1),
                 (0, MASK64, 0, 0))
        for left, right, signed_high, unsigned_high in cases:
            for name, expected in (('smulh', signed_high), ('umulh', unsigned_high)):
                state = State(registers={'x1': left, 'x2': right})
                self.assertTrue(multiply_data(state, word(name)))
                self.assertEqual(state.get('x0'), expected, (name, left, right))

    def test_high_halves_match_an_independent_limb_product_matrix(self):
        generator = random.Random(0x981130)
        for _ in range(256):
            left, right = generator.getrandbits(64), generator.getrandbits(64)
            for name in ('smulh', 'umulh'):
                state = State(registers={'x1': left, 'x2': right})
                self.assertTrue(multiply_data(state, word(name)))
                self.assertEqual(state.get('x0'), oracle(VECTORS[name], left, right, 0))

    def test_low_and_long_forms_match_an_independent_limb_product_matrix(self):
        generator = random.Random(0x30a64)
        for _ in range(64):
            left, right, addend = (generator.getrandbits(64) for _ in range(3))
            for name, vector in VECTORS.items():
                if vector['operation'] == 'high':
                    continue
                state = State(registers={'x1': left, 'x2': right, 'x3': addend})
                self.assertTrue(multiply_data(state, word(name)))
                self.assertEqual(state.get('x0'), oracle(vector, left, right, addend))

    def test_every_source_is_read_before_an_aliased_destination_is_written(self):
        for name, vector in VECTORS.items():
            for destination in (1, 2, 3):
                with self.subTest(name=name, destination=destination):
                    original = {'x1': MASK64 - 2, 'x2': 17, 'x3': 41}
                    state = State(registers=dict(original))
                    value = (word(name) & ~31) | destination
                    self.assertTrue(multiply_data(state, value))
                    self.assertEqual(state.get('x' + str(destination)),
                                     oracle(vector, original['x1'], original['x2'], original['x3']))

    def test_zero_register_sources_are_not_sp(self):
        for name, vector in VECTORS.items():
            for source in ('rn', 'rm'):
                state = State(registers={'x1': 11, 'x2': 17, 'x3': 41, 'sp': 0x9999})
                ra = 31 if vector['operation'] in ('mul', 'neg', 'high') else 3
                value = registers(word(name), **{source: 31, 'ra': ra})
                self.assertTrue(multiply_data(state, value))
                expected = 41 if vector['operation'] in ('add', 'sub') else 0
                self.assertEqual(state.get('x0'), expected)
                self.assertEqual(state.get('sp'), 0x9999)

    def test_zero_accumulator_selects_the_mul_and_mneg_aliases(self):
        for name, alias in (('madd_w', 'mul_w'), ('msub_w', 'mneg_w'),
                            ('madd_x', 'mul_x'), ('msub_x', 'mneg_x'),
                            ('smaddl', 'smull'), ('smsubl', 'smnegl'),
                            ('umaddl', 'umull'), ('umsubl', 'umnegl')):
            self.assertEqual(registers(word(name), ra=31), word(alias))
            state = State(registers={'x1': MASK64, 'x2': 2, 'sp': Pointer('stack', 64)})
            self.assertTrue(multiply_data(state, word(alias)))
            self.assertEqual(state.get('x0'), oracle(VECTORS[alias], MASK64, 2, 0))
            self.assertEqual(state.get('sp'), Pointer('stack', 64))

    def test_discarded_results_leave_sp_flags_and_memory_untouched(self):
        for name in VECTORS:
            state = State(registers={'x0': 23, 'x1': 3, 'x2': 5, 'x3': 7,
                                     'sp': Pointer('stack', -16)}, flags=flags(),
                          memory={('stack', 0): (0x42, 1)})
            before = state.clone()
            self.assertTrue(multiply_data(state, word(name) | 31))
            self.assertEqual(state, before)
            self.assertNotIn('xzr', state.registers)

    def test_unknown_sources_clear_only_the_destination(self):
        for name, vector in VECTORS.items():
            sources = ('x1', 'x2', 'x3') if vector['operation'] in ('add', 'sub') else ('x1', 'x2')
            for source in sources:
                state = State(registers={'x0': 7, 'x1': 3, 'x2': 5, 'x3': 11, source: None,
                                         'sp': Pointer('stack', -16)}, flags=flags(),
                              memory={('stack', 0): (0x42, 1)})
                before = state.clone()
                self.assertTrue(multiply_data(state, word(name)))
                self.assertIsNone(state.get('x0'))
                before.put('x0', None)
                self.assertEqual(state, before)

    def test_symbolic_pointer_bits_are_never_invented(self):
        for name, vector in VECTORS.items():
            sources = ('x1', 'x2', 'x3') if vector['operation'] in ('add', 'sub') else ('x1', 'x2')
            for source in sources:
                state = State(registers={'x0': 7, 'x1': 1, 'x2': 1, 'x3': 0,
                                         source: Pointer('object', 24)})
                self.assertTrue(multiply_data(state, word(name)))
                self.assertIsNone(state.get('x0'))

    def test_unknown_times_zero_is_kept_conservative(self):
        state = State(registers={'x0': 7, 'x1': None, 'x2': 0, 'x3': 11})
        self.assertTrue(multiply_data(state, word('madd_x')))
        self.assertIsNone(state.get('x0'))

    def test_known_inputs_are_normalized_to_their_register_width(self):
        for name, vector in VECTORS.items():
            state = State(registers={'x1': -3, 'x2': (1 << 100) + 7, 'x3': -5})
            self.assertTrue(multiply_data(state, word(name)))
            self.assertEqual(state.get('x0'), oracle(vector, -3, (1 << 100) + 7, -5))

    def test_noncanonical_high_ra_fields_are_rejected_without_mutation(self):
        for name in ('smulh', 'umulh'):
            for accumulator in range(31):
                state = State(registers={'x0': 7, 'x1': 3, 'x2': 5}, flags=flags())
                before = state.clone()
                self.assertFalse(multiply_data(state, registers(word(name), ra=accumulator)))
                self.assertEqual(state, before)

    def test_reserved_and_feature_specific_opcode_shapes_are_rejected(self):
        allowed = {(0, 0, 0, 0), (0, 0, 0, 1), (1, 0, 0, 0), (1, 0, 0, 1),
                   (1, 0, 1, 0), (1, 0, 1, 1), (1, 0, 2, 0),
                   (1, 0, 5, 0), (1, 0, 5, 1), (1, 0, 6, 0)}
        for sf in range(2):
            for op54 in range(4):
                for op31 in range(8):
                    for o0 in range(2):
                        shape = sf, op54, op31, o0
                        value = 0x1b000000 | sf << 31 | op54 << 29 | op31 << 21 | o0 << 15
                        value = registers(value, ra=31)
                        state = State(registers={'x0': 7, 'x1': 3, 'x2': 5}, flags=flags())
                        before = state.clone()
                        self.assertEqual(multiply_data(state, value), shape in allowed, shape)
                        if shape not in allowed:
                            self.assertEqual(state, before)

    def test_unrelated_instruction_classes_are_not_multiply(self):
        for value in (0x8b020020, 0x9ac20820, 0x9ac20c20, 0x4e229c20,
                      0x1f020c20, 0x9a820020, RET, HAZARD, 0):
            state = State(registers={'x0': 7, 'x1': 3, 'x2': 5}, flags=flags())
            before = state.clone()
            self.assertFalse(multiply_data(state, value))
            self.assertEqual(state, before)


class MultiplyControlFlowTests(unittest.TestCase):
    def test_analyzer_dispatch_uses_words_without_trusting_mnemonics(self):
        for name, vector in VECTORS.items():
            state = State(registers={'x1': MASK64, 'x2': 3, 'x3': 5})
            result = execute([name, RET], state)
            self.assertEqual(result.returned, 1)
            self.assertEqual(result.unmodeled, [])
            self.assertEqual(state.get('x0'), oracle(vector, MASK64, 3, 5))

    def test_known_product_controls_only_the_correct_branch(self):
        for addend, reaches_hazard in ((-6, False), (0, True)):
            state = State(registers={'x1': 2, 'x2': 3, 'x3': addend})
            result = execute(['madd_x', (0xb4000040, 'cbz', 'x0, #0x100c'), HAZARD, RET], state)
            self.assertEqual(result.reached_hazards, {BASE + 8} if reaches_hazard else set())
            self.assertEqual(result.returned, 0 if reaches_hazard else 1)
            self.assertEqual(result.unmodeled, [])

    def test_unknown_product_keeps_both_hazard_and_return_paths(self):
        state = State(registers={'x0': 0, 'x1': None, 'x2': 3, 'x3': 0})
        result = execute(['madd_x', (0xb4000040, 'cbz', 'x0, #0x100c'), HAZARD, RET], state)
        self.assertIsNone(state.get('x0'))
        self.assertEqual(result.reached_hazards, {BASE + 8})
        self.assertEqual(result.returned, 1)
        self.assertEqual(result.branches[0]['taken'], None)
        self.assertEqual(result.unmodeled, [])

    def test_flags_remain_available_to_later_conditional_branches(self):
        for zero in (False, True):
            state = State(registers={'x1': 0, 'x2': 7, 'x3': 0}, flags={**flags(), 'z': zero})
            result = execute(['madd_x', (0x54000040, 'b.eq', '#0x100c'), HAZARD, RET], state)
            self.assertEqual(result.reached_hazards, set() if zero else {BASE + 8})
            self.assertEqual(result.returned, int(zero))
            self.assertEqual(state.flags, {**flags(), 'z': zero})

    def test_rejected_words_do_not_fall_back_to_a_textual_mul_alias(self):
        state = State(registers={'x0': 7, 'x1': 3, 'x2': 5}, flags=flags(),
                      memory={('object', 0): (0x42, 1)})
        result = execute([(word('smulh') & ~(31 << 10), 'mul', 'x0, x1, x2'), RET], state)
        self.assertEqual(result.returned, 0)
        self.assertEqual(len(result.unmodeled), 1)
        self.assertEqual(state.registers, {'x0': None, 'x1': None, 'x2': None})
        self.assertEqual(state.memory, {})
        self.assertIsNone(state.flags)

    def test_shared_return_state_collector_observes_the_same_result(self):
        state = State(registers={'x1': 0xfffffffe, 'x2': 3, 'x3': 7,
                                 'sp': Pointer('stack', -16)}, flags=flags())
        result = execute(['smaddl', RET], state, ReturnStates)
        self.assertEqual(result.returned, 1)
        self.assertEqual(result.unmodeled, [])
        self.assertEqual(len(result.return_states), 1)
        self.assertEqual(result.return_states[0].get('x0'), 1)
        self.assertEqual(result.return_states[0].get('sp'), Pointer('stack', -16))
        self.assertEqual(result.return_states[0].flags, flags())


if __name__ == '__main__':
    unittest.main()
