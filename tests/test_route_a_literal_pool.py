"""Address-use diagnostics never weaken the existing code/data proof gates."""
from pathlib import Path
import struct
import sys
import unittest

import numpy as np

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / "scripts"),
               str(Path(__file__).resolve().parent)]
from arm64_lowering import proof
from route_a_zeta import zeta_userland_code as code, zeta_literal_pool as literal

BASE, DATA, FALSE_PAUTH = 0x1000, 0x1020, 0xf8e397b6


def adr(pc, target, reg=0):
    delta = target - pc
    return 0x10000000 | (delta & 3) << 29 | ((delta >> 2) & 0x7ffff) << 5 | reg


def fixture():
    words = [adr(BASE, DATA), 0x1e22c000, 0x0c402c10, 0xd65f03c0] + [0] * 4
    words += [0xffffffff, 0xffffffff, FALSE_PAUTH, 0xffffffff] + [0xffffffff] * 4
    words += [0xd65f03c0]
    return bytearray(struct.pack("<%dI" % len(words), *words))


def analyze(changes=(), *, strong=True, root=True, end=BASE + 64):
    raw = fixture()
    for offset, word in changes:
        struct.pack_into("<I", raw, offset, word)
    starts = {BASE, end} if root else {end}
    strongs = {BASE} if strong and root else set()
    weak = starts - strongs
    insns = code.decode(raw, [dict(addr=BASE, offset=0, size=len(raw))])
    translate = lambda pc, size: pc - BASE
    result = code.prove_roots(insns, raw, translate, strongs, weak, starts, set())
    observations = literal.literal_use_observations(
        insns, raw, translate, strongs, starts, result[1], starts)
    return raw, result, observations


class LiteralDiagnosticTests(unittest.TestCase):
    def observation(self, changes=(), **kwargs):
        raw, result, rows = analyze(changes, **kwargs)
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["data_exclusion_admitted"])
        self.assertTrue(rows[0]["materialized_address_entry_present"])
        self.assertNotIn(DATA + 8, result[1])
        self.assertNotIn(DATA + 8, result[2])
        self.assertNotIn("literal_pools", result[5])
        self.assertEqual(struct.unpack_from("<I", raw, 40)[0], FALSE_PAUTH)
        return rows[0]

    def test_data_read_with_live_return_keeps_materialized_entry_and_unproven_word(self):
        row = self.observation()
        self.assertEqual(row["data_end"] - row["data_start"], 32)
        self.assertEqual(row["address_lifetime"]["at"], BASE + 12)
        self.assertFalse(row["address_lifetime"]["address_lifetime_closed"])

    def test_exact_x_and_w_zero_kills_close_local_lifetime_without_data_admission(self):
        for word in (0xd2800000, 0x52800000, 0xaa1f03e0, 0x2a1f03e0):
            with self.subTest(word=hex(word)):
                row = self.observation(((12, word), (16, 0xd65f03c0)))
                self.assertTrue(row["address_lifetime"]["address_lifetime_closed"])
                self.assertEqual(row["address_lifetime"]["kill"], BASE + 12)

    def test_str_x_or_w_before_and_after_load_is_not_preservation_of_use(self):
        for word in (0xf9000040, 0xb9000040):
            self.assertNotIn("x0", code.word_writes(word))
            for changes in (((4, word),), ((12, word), (16, 0xd65f03c0))):
                with self.subTest(word=hex(word), changes=changes):
                    row = self.observation(changes)
                    self.assertEqual(row["address_lifetime"]["reason"], "additional-address-read-copy-or-store")

    def test_mov_x_or_w_alias_before_and_after_load_is_an_address_copy(self):
        for word in (0xaa0003e2, 0x2a0003e2):
            self.assertNotIn("x0", code.word_writes(word))
            for changes in (((4, word),), ((12, word), (16, 0xd65f03c0))):
                with self.subTest(word=hex(word), changes=changes):
                    row = self.observation(changes)
                    self.assertEqual(row["address_lifetime"]["reason"], "additional-address-read-copy-or-store")

    def test_movk_and_conditional_write_are_never_full_value_kills(self):
        for word in (0xf2a00000, 0x72a00000, 0x9a9f0000):
            with self.subTest(word=hex(word)):
                row = self.observation(((12, word), (16, 0xd65f03c0)))
                self.assertFalse(row["address_lifetime"]["address_lifetime_closed"])
                self.assertEqual(row["address_lifetime"]["reason"], "overwrite-is-not-an-exact-kill")

    def test_store_on_one_branch_and_kill_on_only_one_branch_remain_open(self):
        cases = (
            ((12, 0xb4000041), (16, 0xf9000040), (20, 0xd65f03c0)),
            ((12, 0xb4000061), (16, 0xd2800000), (20, 0xd65f03c0), (24, 0xd65f03c0)),
        )
        for changes in cases:
            with self.subTest(changes=changes):
                row = self.observation(changes)
                self.assertFalse(row["address_lifetime"]["address_lifetime_closed"])
                self.assertEqual(row["address_lifetime"]["at"], BASE + 12)

    def test_wrong_load_width_postindex_sp_and_changed_extent_do_not_match(self):
        for changes in (((8, 0x4c402c10),), ((8, 0x0cc02c10),),
                        ((8, 0x0c402ff0),), ((0, adr(BASE, DATA + 8)),)):
            with self.subTest(changes=changes):
                self.assertEqual(analyze(changes)[2], [])
        self.assertEqual(analyze(end=BASE + 60)[2], [])

    def test_unknown_instruction_and_unproven_base_definition_fail_closed(self):
        for changes in (((4, 0xffffffff),), ((0, 0xffffffff),), ((4, 0xaa0103e0),)):
            with self.subTest(changes=changes):
                self.assertEqual(analyze(changes)[2], [])

    def test_metadata_root_class_is_observed_without_inventing_missing_roots(self):
        self.assertEqual(self.observation()["root_kind"], "unwind")
        self.assertEqual(self.observation(strong=False)["root_kind"], "function-start")
        self.assertEqual(analyze(root=False)[2], [])

    def test_diagnostics_do_not_mutate_raw_bytes_or_proof_state(self):
        raw, result, rows = analyze()
        saved = (bytes(raw), dict(result[1]), set(result[2]), dict(result[5]))
        literal.literal_use_observations(result[0], raw, lambda pc, size: pc - BASE,
                                         {BASE}, {BASE, BASE + 64}, result[1], {BASE, BASE + 64})
        self.assertEqual(saved, (bytes(raw), result[1], result[2], result[5]))



def macho_fixture():
    # Actual LC_SEGMENT_64, __unwind_info and LC_FUNCTION_STARTS bytes.
    from test_route_a_macho_entries import segment, uleb
    base = 0x10000
    raw = bytearray(0x3000)
    text = bytearray(segment(b"__TEXT", base, 0x2000, 0, 0x2000,
                             executable=True, section=True))
    struct.pack_into("<I", text, 4, 232)
    struct.pack_into("<I", text, 64, 2)
    struct.pack_into("<QQ", text, 72 + 32, base + 0x800, 68)
    second = struct.pack("<16s16sQQIIIIIIII", b"__unwind_info", b"__TEXT",
                         base + 0x1800, 72, 0x1800, 2, 0, 0, 0, 0, 0, 0)
    text.extend(second)
    starts = uleb(0x800) + uleb(64) + b"\0"
    raw[0x2000:0x2000 + len(starts)] = starts
    commands = [bytes(text), segment(b"__LINKEDIT", base + 0x2000, 0x1000, 0x2000, 0x1000),
                struct.pack("<4I", 0x26, 16, 0x2000, len(starts))]
    encoded = b"".join(commands)
    struct.pack_into("<8I", raw, 0, 0xfeedfacf, 0x0100000c, 2, 2,
                     len(commands), len(encoded), 0, 0)
    raw[32:32 + len(encoded)] = encoded
    raw[0x800:0x800 + 68] = fixture()
    struct.pack_into("<7I", raw, 0x1800, 1, 28, 1, 0, 0, 32, 2)
    struct.pack_into("<I", raw, 0x1800 + 28, 0x04000000)
    struct.pack_into("<6I", raw, 0x1800 + 32, 0x800, 56, 0, 0x844, 0, 0)
    struct.pack_into("<IHH", raw, 0x1800 + 56, 2, 8, 1)
    struct.pack_into("<2I", raw, 0x1800 + 64, 0x800, 0x04000000)
    return raw


class LiteralConsumerGuardTests(unittest.TestCase):
    def image(self, two_producers=False, unwind=True):
        from test_route_a_declared_guard_entries import cache_for
        from route_a_zeta import zeta_dyld_cache as dc
        raw = macho_fixture()
        if two_producers:
            struct.pack_into("<5I", raw, 0x800,
                adr(0x10800, 0x10820, 0), 0x0c402c10,
                adr(0x10808, 0x10820, 1), 0x0c402c34, 0xd65f03c0)
        if not unwind:
            struct.pack_into("<I", raw, 0x1800 + 68, 0)
        cache = cache_for(raw)
        parsed = dc.Image(cache, 0x10000, "byte-backed-diagnostic")
        strong, weak, starts = parsed.roots()
        sections = parsed.instruction_sections()
        insns = code.decode(raw, sections)
        result = code.prove_roots(insns, raw, lambda a, n: a - 0x10000, strong, weak, starts, set())
        observations = literal.literal_use_observations(
            insns, raw, lambda a, n: a - 0x10000, strong, starts, result[1], starts)
        geometry = dict(address="0x10000", file=0,
                        regions=[dict(address=s["addr"], offset=s["offset"], size=s["size"])
                                 for s in sections])
        return cache, geometry, result, observations

    def test_actual_macho_bare_start_still_leaves_literal_candidate_unproven(self):
        _, _, result, rows = self.image(unwind=False)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["root_kind"], "function-start")
        self.assertNotIn(0x10828, result[1])
        self.assertNotIn(0x10828, result[2])

    def test_forged_single_and_paired_data_claims_are_rejected_by_actual_consumer(self):
        for pair in (False, True):
            cache, geometry, result, rows = self.image(two_producers=pair)
            self.assertEqual(len(rows), 2 if pair else 1)
            self.assertTrue(all(row["materialized_address_entry_present"] for row in rows))
            self.assertNotIn("literal_pools", result[5])
            for label in ("literal", "table"):
                entry = dict(roots={"literal_pools": rows}, kept={label: 1}, tables=0, table_dispatches=[])
                with self.subTest(pair=pair, label=label):
                    with self.assertRaisesRegex(ValueError, "kept-data counts differ|not in a decoded jump table"):
                        proof._candidate_census(cache, 0, geometry, entry,
                            np.zeros((0, 5), dtype=np.uint64),
                            np.array([[0x10828, 0x828, FALSE_PAUTH]], dtype=np.uint64))

    def test_other_materializers_never_disappear_from_the_existing_entry_context(self):
        from test_route_a_declared_guard_entries import image, cache_for
        from route_a_zeta import zeta_dyld_cache as dc
        raw = macho_fixture()
        extra = image("absolute-export", 0x10828, base=0x14000, roots=False, executable=False)
        cache = cache_for(raw, extra)
        parsed = dc.Image(cache, 0x10000, "entry-diagnostic")
        strong, weak, starts = parsed.roots()
        sections = parsed.instruction_sections()
        insns = code.decode(raw, sections)
        from route_a_zeta.zeta_macho_entries import cache_declared_entries
        declared = cache_declared_entries(cache, 0x14000)
        self.assertIn(0x10828, declared)
        context = code.table_entry_context(insns, raw, lambda a, n: a - 0x10000, declared)
        self.assertIn(0x10820, context["entries"])
        self.assertIn(0x10828, context["entries"])


if __name__ == "__main__":
    unittest.main()
