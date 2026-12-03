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

PLAN = ROOT / "docs/evidence/sosetta-real-words-plan-20261203.json"
RESULT = ROOT / "docs/evidence/sosetta-real-words-tb371fc-20261203.json"


def outcome(**fields):
    values = [0] * 40 + [bytes(512)]
    for name, value in fields.items():
        values[probe.FIELDS.index(name)] = value
    return tuple(values)


class PlanTests(unittest.TestCase):
    def test_published_plan_regenerates_its_case_streams_and_matches_the_record(self):
        plan, plan_sha = real_words.load_plan(PLAN)
        lowered, original, _reference = real_words.materialize(plan)
        self.assertEqual(real_words.digest(real_words.stream(lowered)), plan["lowered_cases_sha256"])
        self.assertEqual(real_words.digest(real_words.stream(original)), plan["original_cases_sha256"])
        result = json.loads(RESULT.read_text())
        self.assertEqual((result["plan_sha256"], result["cases"], result["unique_words"]),
                         (plan_sha, plan["cases"], 128))
        self.assertTrue(all(cluster["projection_sha256"] == plan["expected_projection_sha256"]
                            for cluster in result["clusters"]))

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
        plan, plan_sha = real_words.load_plan(PLAN)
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
                    status = real_words.verify(Namespace(plan=PLAN, execution=path / "execution.json",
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
