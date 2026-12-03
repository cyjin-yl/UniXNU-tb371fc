"""Plan, digest and binding checks for real_words.py; no claim of device execution."""
from argparse import Namespace
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from sosetta_probe import real_words, run as probe

PLAN_128 = ROOT / "docs/evidence/sosetta-real-words-plan-20261203.json"
RESULT_128 = ROOT / "docs/evidence/sosetta-real-words-tb371fc-20261203.json"
PLAN_133 = ROOT / "docs/evidence/sosetta-real-words-133-plan-20261203.json"
RESULT_133 = ROOT / "docs/evidence/sosetta-real-words-133-tb371fc-20261203.json"
COVERAGE = ROOT / "docs/evidence/sosetta-real-cache-coverage-20261203.json"
RT_BENCH_20261203 = ROOT / "docs/evidence/sosetta-rust-tb371fc-20261203.json"


def outcome(**fields):
    values = [0] * 40 + [bytes(512)]
    for name, value in fields.items():
        values[probe.FIELDS.index(name)] = value
    return tuple(values)


class PlanTests(unittest.TestCase):
    def test_published_plan_regenerates_its_case_streams_and_matches_the_record(self):
        for plan_path, result_path, expected_words in (
            (PLAN_128, RESULT_128, 128),
            (PLAN_133, RESULT_133, 133),
        ):
            with self.subTest(words=expected_words):
                plan, plan_sha = real_words.load_plan(plan_path)
                lowered, original, _reference = real_words.materialize(plan)
                self.assertEqual(real_words.digest(real_words.stream(lowered)), plan["lowered_cases_sha256"])
                self.assertEqual(real_words.digest(real_words.stream(original)), plan["original_cases_sha256"])
                result = json.loads(result_path.read_text())
                self.assertEqual(
                    (result["plan_sha256"], result["cases"], result["unique_words"]),
                    (plan_sha, plan["cases"], expected_words),
                )
                self.assertIs(result["passed"], True)
                self.assertIs(result["physical_execution_verified"], True)
                self.assertIs(result["native_original_semantics_verified"], True)
                self.assertIs(result["os_boot_verified"], False)
                self.assertIs(result["apple_userspace_verified"], False)
                self.assertEqual([cluster["cpu"] for cluster in result["clusters"]], [0, 4, 7])
                self.assertTrue(
                    all(
                        cluster["projection_sha256"] == plan["expected_projection_sha256"]
                        and cluster["rows_different"] == 0
                        and cluster["original_raises_sigill"] == plan["cases"]
                        and cluster["counter_order_violations"] == 0
                        for cluster in result["clusters"]
                    )
                )

    def test_133_word_plan_covers_whole_cache_closure_additions_and_preserves_its_source_binding(self):
        plan_128, _ = real_words.load_plan(PLAN_128)
        plan_133, _ = real_words.load_plan(PLAN_133)
        coverage = json.loads(COVERAGE.read_text())
        words_128 = {row["word"] for row in plan_128["rows"]}
        words_133 = {row["word"] for row in plan_133["rows"]}
        added = set(coverage["lowered_unique_words"]["added"]["FEAT_JSCVT"])
        self.assertEqual(len(added), 5)
        self.assertEqual(words_133 - words_128, added)
        self.assertEqual(words_128 - words_133, set())
        # These are immutable observations of the source that ran on the
        # tablet. Later cache-writer changes must not relabel those old
        # observations as a physical execution of the current checkout.
        rt_bench = json.loads(RT_BENCH_20261203.read_text())
        self.assertIs(rt_bench["physical_tb371fc_verified"], True)
        self.assertIs(rt_bench["os_boot_verified"], False)
        self.assertIs(rt_bench["xnu_kernel_boot_verified"], False)
        self.assertIs(rt_bench["apple_userspace_verified"], False)
        self.assertEqual(rt_bench["sources_sha256"], plan_133["sosetta_cli"]["sources_sha256"])
        self.assertEqual([c["cpu"] for c in rt_bench["clusters"]], [0, 4, 7])
        self.assertTrue(all(c["checks_passed"] == 14 and c["checks_failed"] == 0 for c in rt_bench["clusters"]))

    def test_current_translator_reproduces_the_physically_verified_lowering_sequences(self):
        plan, _ = real_words.load_plan(PLAN_133)
        words = {}
        for row in plan["rows"]:
            words.setdefault(row["feature"], set()).add(row["word"])
        current = real_words.plan_rows(words, "sm8250-kryo585")
        recorded = [{key: value for key, value in row.items() if key != "expected"}
                    for row in plan["rows"]]
        # Compare every generated site, helper, register projection and
        # reference sequence, rather than requiring unrelated source files
        # to retain their historical hashes. A changed lowering still fails.
        self.assertEqual(current, recorded)

    def test_counter_rows_bracket_the_read_and_leave_its_registers_out_of_the_digest(self):
        # mrs x9, cntvctss_el0 must not use x9 as its own scratch; mrs xzr has no value to order.
        rows = real_words.plan_rows({"FEAT_ECV": ["0xd53be0c9", "0xd53be0df"], "FEAT_SB": ["0xd50330ff"]},
                                    "sm8250-kryo585")
        own, zero, barrier = rows
        self.assertEqual((own["ordered"], own["ignore"]), (["x10", "x9"], ["x10", "x9"]))
        self.assertEqual(own["reference"], ["0xd53be04a", "0xd53be0c9", f"{probe.BRK:#010x}"])
        self.assertEqual(own["site"][0], "0xd53be04a")
        self.assertEqual((zero["ordered"], barrier["ordered"], barrier["ignore"]), (["x9"], [], []))
        plan = dict(states=2, rows=[own])
        ordered = [outcome(x10=5, x9=6, fault=1), outcome(x10=6, x9=9, code=2)]
        late = [outcome(x10=5, x9=6), outcome(x10=4, x9=9)]      # the next scratch read precedes this read
        self.assertEqual(real_words.order_violations(plan, ordered), (0, 4))
        self.assertEqual(real_words.order_violations(plan, late), (1, 4))
        self.assertEqual(real_words.digests(plan, ordered), real_words.digests(plan, late))
        self.assertNotEqual(real_words.digests(plan, ordered),
                            real_words.digests(plan, [outcome(x10=5, x9=6, x3=1), ordered[1]]))
        with self.assertRaisesRegex(ValueError, "unsupported feature"):
            real_words.plan_rows({"FEAT_LRCPC2": ["0x19400000"]}, "sm8250-kryo585")

    def test_verify_binds_the_record_and_fails_on_any_shortfall(self):
        plan, plan_sha = real_words.load_plan(PLAN_133)
        reads = sum(len(row["ordered"]) for row in plan["rows"]) * plan["states"]

        def check(kind="native", **changes):
            cluster = dict(cpu=0, projection_sha256=plan["expected_projection_sha256"], rows_different=0,
                           original_raises_sigill=plan["cases"], counter_reads=reads, counter_order_violations=0)
            record = dict(schema=real_words.EXECUTION, execution_kind=kind, label="fixture", plan_sha256=plan_sha,
                          guest_sha256=plan["guest"]["sha256"], cases=plan["cases"],
                          lowered_cases_sha256=plan["lowered_cases_sha256"],
                          original_cases_sha256=plan["original_cases_sha256"], clusters=[cluster])
            for name, value in changes.items():
                (cluster if name in cluster else record)[name] = value
            with tempfile.TemporaryDirectory() as temp:
                path = Path(temp)
                (path / "execution.json").write_text(json.dumps(record))
                with contextlib.redirect_stdout(io.StringIO()):
                    status = real_words.verify(Namespace(plan=PLAN_133, execution=path / "execution.json",
                                                         report=path / "report.json"))
                return status, json.loads((path / "report.json").read_text())

        status, report = check()
        self.assertEqual((status, report["passed"], report["physical_execution_verified"]), (0, True, True))
        status, report = check(kind="qemu-control")
        self.assertEqual((status, report["passed"], report["physical_execution_verified"]), (0, True, False))
        for change in (dict(projection_sha256="0" * 64), dict(original_raises_sigill=plan["cases"] - 1),
                       dict(counter_order_violations=1), dict(counter_reads=reads - 1), dict(rows_different=1)):
            with self.subTest(change=change):
                status, report = check(**change)
                self.assertEqual((status, report["passed"], report["physical_execution_verified"]),
                                 (1, False, False))
        with self.assertRaisesRegex(ValueError, "execution identity differs: guest_sha256"):
            check(guest_sha256="0" * 64)


if __name__ == "__main__":
    unittest.main()
