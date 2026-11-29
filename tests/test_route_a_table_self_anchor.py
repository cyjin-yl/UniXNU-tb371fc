"""A dispatch's own relative base is not an independent entry into its clamp."""
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from route_a_zeta import zeta_userland_code as code
from test_route_a_jump_tables import BASE, TABLE, ANCHOR, CMP_ONE, CSEL, fixture
from test_route_a_jump_table_entries import branch, adr, add_words

def self_fixture():
    insns, data, translate, pc = fixture([CMP_ONE, CSEL])
    anchor = pc - 8
    add_words(insns, data, anchor, [adr(17, anchor, anchor)])
    struct.pack_into("<2i", data, TABLE - BASE, ANCHOR - anchor, ANCHOR + 4 - anchor)
    return insns, data, translate, pc, anchor

class SelfAnchorTests(unittest.TestCase):
    def test_actual_dispatch_base_does_not_create_a_second_entry(self):
        insns, data, translate, pc, anchor = self_fixture()
        self.assertIn(anchor, code.materialized(insns, insns))
        table = code.table_entry_context(insns, data, translate, {BASE})
        self.assertEqual(table["candidates"][pc]["anchor"], anchor)
        self.assertNotIn(pc, table["rejected"])
        walked = code.walk(insns, data, translate, [BASE], set(), set(), False, set())
        self.assertEqual(walked[1][0]["dispatch"], pc)

    def test_independent_producer_of_same_address_is_still_an_entry(self):
        for producer in (branch, lambda source, target: adr(8, source, target)):
            insns, data, translate, pc, anchor = self_fixture()
            at = BASE + 0x100
            add_words(insns, data, at, [producer(at, anchor)])
            with self.subTest(producer=producer.__name__), self.assertRaisesRegex(ValueError, "clamp.*bypassed"):
                code.walk(insns, data, translate, [BASE], set(), set(), False, set())

    def test_root_or_pointer_to_same_anchor_is_never_removed(self):
        for mode in ("strong", "pointer", "declared"):
            insns, data, translate, pc, anchor = self_fixture()
            kwargs = dict(strong={BASE}, weak=set(), starts={BASE}, pointers=set())
            if mode == "strong":
                kwargs["strong"].add(anchor)
            elif mode == "pointer":
                kwargs["pointers"].add(anchor)
            else:
                kwargs["guard_entries"] = {anchor}
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "clamp.*bypassed"):
                code.prove_roots(insns, data, translate, **kwargs)

    def test_table_target_that_enters_its_own_anchor_is_rejected(self):
        insns, data, translate, pc, anchor = self_fixture()
        struct.pack_into("<i", data, TABLE - BASE, 0)
        with self.assertRaisesRegex(ValueError, "clamp.*bypassed"):
            code.walk(insns, data, translate, [BASE], set(), set(), False, set())

    def test_materialization_into_other_dispatch_word_is_not_excluded(self):
        insns, data, translate, pc, anchor = self_fixture()
        add_words(insns, data, anchor, [adr(17, anchor, anchor + 4)])
        struct.pack_into("<2i", data, TABLE - BASE, ANCHOR - anchor - 4, ANCHOR - anchor)
        with self.assertRaisesRegex(ValueError, "clamp.*bypassed"):
            code.walk(insns, data, translate, [BASE], set(), set(), False, set())

if __name__ == "__main__":
    unittest.main()
