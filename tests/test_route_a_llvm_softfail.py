"""LLVM SoftFail consumes output but grants no instruction or CFG evidence."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from route_a_zeta import zeta_llvm_oracle as llvm
from route_a_zeta import zeta_userland_code as code

NOP, RET, SOFT, INVALID = 0xd503201f, 0xd65f03c0, 0xd192e819, 0xffffffff


def diagnostic(words, number, *, soft=True):
    reason = ('potentially undefined instruction encoding' if soft else 'invalid instruction encoding')
    source = ' '.join(f'0x{x:02x}' for x in words[number - 1].to_bytes(4, 'little'))
    return f'<stdin>:{number}:1: warning: {reason}\n{source}\n^\n'


class LLVMSoftFailTests(unittest.TestCase):
    def test_soft_and_hard_failures_cannot_shift_successful_words(self):
        words = [NOP, SOFT, INVALID, RET]
        stdout = '\t.text\n\tnop\n\tsubg\tx25, x0, #288, #10\n\tret\n'
        stderr = diagnostic(words, 2) + diagnostic(words, 3, soft=False)
        self.assertEqual(llvm.parse_output(words, '+mte', stdout, stderr),
                         {NOP: ('nop', ''), RET: ('ret', '')})

    def test_softfail_alone_remains_undecodable(self):
        self.assertEqual(llvm.parse_output([SOFT], '+mte', '\t.text\n\tsubg\tx25, x0, #288, #10\n',
                                          diagnostic([SOFT], 1)), {})

    def test_duplicate_and_conflicting_diagnostics_reject(self):
        for second in (diagnostic([SOFT], 1), diagnostic([SOFT], 1, soft=False)):
            with self.subTest(second=second), self.assertRaisesRegex(ValueError, 'duplicate'):
                llvm.parse_output([SOFT], '+mte', '\t.text\n\tsubg\tx25, x0, #288, #10\n',
                                  diagnostic([SOFT], 1) + second)

    def test_missing_or_extra_emitted_soft_instruction_rejects(self):
        for stdout in ('\t.text\n', '\t.text\n\tsubg\tx25, x0, #288, #10\n\tnop\n'):
            with self.subTest(stdout=stdout), self.assertRaisesRegex(ValueError, 'count differs'):
                llvm.parse_output([SOFT], '+mte', stdout, diagnostic([SOFT], 1))

    def test_softfail_source_caret_and_index_must_match(self):
        valid = diagnostic([SOFT], 1)
        for stderr in (valid.replace('0x19', '0x18'), valid.replace('\n^\n', '\n ^\n'),
                       valid.replace('<stdin>:1:', '<stdin>:2:')):
            with self.subTest(stderr=stderr), self.assertRaises(ValueError):
                llvm.parse_output([SOFT], '+mte', '\t.text\n\tsubg\tx25, x0, #288, #10\n', stderr)

    def test_unrecognized_warning_still_rejects_the_protocol(self):
        stderr = diagnostic([SOFT], 1).replace('potentially undefined', 'possibly odd')
        with self.assertRaisesRegex(ValueError, 'unexpected llvm-mc diagnostic'):
            llvm.parse_output([SOFT], '+mte', '\t.text\n\tsubg\tx25, x0, #288, #10\n', stderr)

    def test_rejected_word_does_not_become_a_cfg_bridge(self):
        parsed = llvm.parse_output([SOFT], '+mte', '\t.text\n\tsubg\tx25, x0, #288, #10\n',
                                   diagnostic([SOFT], 1))
        data = struct.pack('<2I', SOFT, 0xd65f0fff)
        insns = code.decode(data, [dict(offset=0, addr=0x1000, size=len(data))], lambda words: parsed)
        self.assertTrue(insns[0x1000][0].startswith('.'))
        self.assertIsNone(code.walk(insns, data, lambda address, size: address - 0x1000,
                                    [0x1000], set(), set(), True, set()))

    def test_requested_feature_warning_does_not_change_softfail_alignment(self):
        stderr = "'+example' is not a recognized feature for this target (ignoring feature)\n"
        stderr += diagnostic([SOFT, RET], 1)
        stdout = '\t.text\n\tsubg\tx25, x0, #288, #10\n\tret\n'
        self.assertEqual(llvm.parse_output([SOFT, RET], '+mte,+example', stdout, stderr),
                         {RET: ('ret', '')})
        with self.assertRaisesRegex(ValueError, 'unrequested feature'):
            llvm.parse_output([SOFT, RET], '+mte', stdout, stderr)


if __name__ == '__main__':
    unittest.main()
