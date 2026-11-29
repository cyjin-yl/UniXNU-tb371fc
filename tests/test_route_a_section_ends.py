"""Declared section ends bound noreturn fallthrough; they never authorize roots.

The byte-backed Mach-O/cache fixtures use independently encoded A64 branches.
The queued call target must still prove, and all other missing code stays fatal.
"""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'tests'))
from route_a_zeta import zeta_userland_code as code
from route_a_zeta import zeta_dyld_cache as dc
from test_route_a_proof import BASE, cache_bytes, module, signed_image

RETAB, BRK, NOP = 0xD65F0FFF, 0xD4200020, 0xD503201F
WORDS = [0x94000003, RETAB, BRK, 0x97FFFFFF]


def standalone(words=WORDS, *, extra_section=False):
    data = bytearray(signed_image())
    # The existing fixture's __text and LC_FUNCTION_STARTS describe a weak
    # caller plus a final function whose last call targets the preceding BRK.
    struct.pack_into('<Q', data, 32 + 72 + 40, len(words) * 4)
    struct.pack_into(f'<{len(words)}I', data, 0x400, *words)
    data[0x1000:0x1004] = b'\x80\x08\x0c\0'
    struct.pack_into('<I', data, 32 + 152 + 72 + 12, 4)
    rewriter = module('rewrite-zeta-userland')
    info = rewriter.parse(data)
    sections = rewriter.instruction_sections(info)
    if extra_section:
        # A second, separate declared code range must not fill the hole.
        struct.pack_into('<I', data, 0x500, BRK)
        sections.append(dict(addr=BASE + 0x500, offset=0x500, size=4))
    return data, info, sections, rewriter.va_to_off(info)


class SectionEndProofTests(unittest.TestCase):
    def prove(self, words=WORDS, **kw):
        return code.prove(*standalone(words, **kw))

    def test_final_call_at_declared_text_end_keeps_caller_proof(self):
        result = self.prove()
        self.assertIn(BASE + 0x404, result[1])
        self.assertEqual(result[1][BASE + 0x404], 'start')
        self.assertFalse(result[4])

    def test_call_stack_cleanup_at_declared_end_is_preserved(self):
        result = self.prove(WORDS + [0x910043FF])  # add sp, sp, #16
        self.assertIn(BASE + 0x404, result[1])
        self.assertIn(BASE + 0x410, result[1])

    def test_ordinary_fallthrough_still_rejects_the_weak_caller(self):
        result = self.prove(WORDS[:-1] + [NOP])
        self.assertNotIn(BASE + 0x404, result[1])

    def test_actual_call_target_must_still_prove(self):
        for target in (0x94000040, 0x94000002):
            # An unmapped callee, or an explicitly undecodable UDF callee.
            words = [target, RETAB, 0, 0x97FFFFFF]
            with self.subTest(target=hex(target)):
                self.assertNotIn(BASE + 0x404, self.prove(words)[1])

    def test_direct_branch_to_section_end_is_not_noreturn_fallthrough(self):
        result = self.prove([0x14000004, RETAB, BRK, 0x97FFFFFF])
        self.assertNotIn(BASE + 0x404, result[1])

    def test_an_undeclared_hole_after_a_call_is_not_a_section_end(self):
        data, info, sections, translate = standalone(WORDS + [NOP], extra_section=True)
        insns = code.decode(data, sections)
        del insns[BASE + 0x410]
        result = code.prove_roots(insns, data, translate, set(), {BASE + 0x400},
                                  {BASE + 0x400}, set(),
                                  section_ends={s['addr'] + s['size'] for s in sections})
        self.assertNotIn(BASE + 0x404, result[1])

    def test_end_addresses_are_not_roots(self):
        data, info, sections, translate = standalone()
        insns = code.decode(data, sections)
        result = code.prove_roots(insns, data, translate, set(), set(), set(), set(),
                                  section_ends={BASE + 0x410})
        self.assertEqual(result[1], {})

    def test_strong_noncall_fallthrough_remains_an_anomaly(self):
        data, info, sections, translate = standalone([NOP])
        insns = code.decode(data, sections)
        result = code.prove_roots(insns, data, translate, {BASE + 0x400}, set(),
                                  {BASE + 0x400}, set(), section_ends={BASE + 0x404})
        self.assertEqual(result[4], [dict(kind='leaves_instruction_sections', address=hex(BASE + 0x404))])

    def test_actual_cache_prover_passes_section_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'dyld_shared_cache_arm64e'
            blob = cache_bytes()
            struct.pack_into('<Q', blob, 0x1000 + 104 + 40, len(WORDS) * 4)
            struct.pack_into('<4I', blob, 0x1100, *WORDS)
            path.write_bytes(blob)
            cache = dc.Cache(path)
            try:
                image = dc.Image(cache, BASE, '/usr/lib/test0.dylib')
                sections = image.instruction_sections()
                prover = module('prove-zeta-dyld-cache')
                empty = np.empty(0, dtype=np.uint64)
                prover.init(cache, [(BASE + 0x100, BASE + 0x110)], empty,
                            Path(temporary), guard_targets=empty)
                result = prover.prove_code(cache, sections, set(), {BASE + 0x100},
                                           {BASE + 0x100}, [], 'fixture')
                self.assertEqual(result['unproven'], [])
                self.assertEqual(result['edits'], [(BASE + 0x104, 0x1104, RETAB,
                                                    0xD65F03C0, prover.GRADES.index('start'))])
            finally:
                for member in cache.files:
                    member.close()


if __name__ == '__main__':
    unittest.main()
