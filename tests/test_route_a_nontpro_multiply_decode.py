"""Real Capstone decoding of independently authored scalar multiply bytes.

Requires the repository's normal Capstone dependency; absence is an import
failure, never a skipped test or a substituted decoder. No guest is executed.
"""
from pathlib import Path
import struct
import sys
import unittest

import capstone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'tests'))
import audit_route_a_nontpro_state as core
from audit_route_a_nontpro_stack import ReturnStates
from test_route_a_nontpro_multiply import BASE, RET, HAZARD, VECTORS, flags, oracle, word


def execute(values, state, analyzer=core.Analyzer):
    blob = struct.pack('<' + 'I' * len(values), *values)
    program = core.Program([('synthetic-multiply', BASE, blob)])
    return analyzer(program, {'ordinary_call_returns': True}).run(BASE, state)


class MultiplyDecodeTests(unittest.TestCase):
    def test_all_18_authored_encodings_use_real_disassembly_and_analysis(self):
        for name, vector in VECTORS.items():
            with self.subTest(name=name):
                left, right, addend = 0xdeadbeeffffffffe, 0xbadc0de000000003, 0x7fffffff00000005
                state = core.State(registers={'x1': left, 'x2': right, 'x3': addend}, flags=flags())
                result = execute([word(name), RET], state)
                self.assertEqual(result.returned, 1)
                self.assertEqual(result.unmodeled, [])
                self.assertEqual(state.get('x0'), oracle(vector, left, right, addend))
                self.assertEqual(state.flags, flags())

    def test_real_cbz_does_not_reach_a_hazard_for_a_known_zero_product_sum(self):
        state = core.State(registers={'x1': 2, 'x2': 3, 'x3': -6})
        result = execute([word('madd_x'), 0xb4000040, HAZARD, RET], state)
        self.assertEqual(result.returned, 1)
        self.assertEqual(result.unmodeled, [])
        self.assertEqual(result.reached_hazards, set())

    def test_real_cbz_keeps_the_hazard_path_for_an_unknown_product(self):
        state = core.State(registers={'x0': 0, 'x1': None, 'x2': 3, 'x3': 0})
        result = execute([word('madd_x'), 0xb4000040, HAZARD, RET], state)
        self.assertEqual(result.returned, 1)
        self.assertEqual(result.unmodeled, [])
        self.assertEqual(result.reached_hazards, {BASE + 8})

    def test_real_program_keeps_the_existing_capstone_version_metadata_alias(self):
        core.Program([('ret', BASE, struct.pack('<I', RET))])
        self.assertIs(core.capstone, capstone)
        self.assertEqual(core.capstone.__version__, capstone.__version__)

    def test_shared_stack_analyzer_uses_the_real_decoded_multiply(self):
        state = core.State(registers={'x1': 0xfffffffe, 'x2': 3, 'x3': 7})
        result = execute([word('smaddl'), RET], state, ReturnStates)
        self.assertEqual(result.returned, 1)
        self.assertEqual(result.unmodeled, [])
        self.assertEqual(len(result.return_states), 1)
        self.assertEqual(result.return_states[0].get('x0'), 1)


if __name__ == '__main__':
    unittest.main()
