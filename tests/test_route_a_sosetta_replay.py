"""Portable replay transport/accounting checks; no claim of device execution."""
from argparse import Namespace
import contextlib
import io
import json
from pathlib import Path
import random
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from sosetta_probe import replay, run as probe


def outcome(index=0, *, original=False):
    values = [0] * 40 + [bytes(512)]
    values[0] = index
    values[probe.PC] = probe.CODE_VA if original else probe.CODE_VA + 4
    values[probe.SIGNAL] = probe.SIGILL if original else probe.SIGTRAP
    return probe.OUTCOME.pack(*values)


class RecordTests(unittest.TestCase):
    def test_rejects_truncated_trailing_wrong_format_and_count(self):
        raw = replay.encode_records(probe.OUTCOME, [outcome()])
        self.assertEqual(len(replay.decode_records(raw, probe.OUTCOME, "fixture", 1)), 1)
        bad = [raw[:12], raw[:-1], raw + b"x", raw[:8] + struct.pack("<I", 0) + raw[12:],
               raw[:12] + struct.pack("<I", probe.CASE.size) + raw[16:],
               struct.pack("<I", 0) + raw[4:], raw[:4] + struct.pack("<I", 2) + raw[8:]]
        for item in bad:
            with self.subTest(size=len(item)), self.assertRaises(ValueError):
                replay.decode_records(item, probe.OUTCOME, "fixture", 1)
        with self.assertRaisesRegex(ValueError, "count differs"):
            replay.decode_records(raw, probe.OUTCOME, "fixture", 2)

    def test_indexed_half_control_cannot_mask_an_active_lane_difference(self):
        word = 0x2F421020
        cases = [probe.pack(probe.state(random.Random(2)), [word, probe.BRK])]
        row = list(probe.OUTCOME.unpack(outcome()))
        row[probe.FPSR] = 0x11
        reference = [tuple(row)]
        row[probe.FPSR] = 0x10
        with mock.patch.object(probe, "execute", return_value=[tuple(row)]):
            self.assertEqual(probe.check_indexed_fpsr(None, None, [word], cases, reference), (1, [0]))
            self.assertEqual(reference, [tuple(row)])
        bad = row.copy()
        bad[-1] = b"\\x01" + bytes(511)
        missing = row.copy()
        missing[probe.FPSR] = 0x14
        for control in (bad, missing):
            with mock.patch.object(probe, "execute", return_value=[tuple(control)]):
                with self.assertRaisesRegex(RuntimeError, "inconsistent FCMLA"):
                    probe.check_indexed_fpsr(None, None, [word], cases, reference)
        self.assertEqual(reference, [tuple(row)])

    def test_old_source_oracle_substitutions_and_skips_stay_explicit(self):
        def load_cases(rng, _count):
            case = probe.state(rng)
            case["x"][8] = probe.ARENA_VA + 0xA00
            yield 0x19400000 | (-75 & 0x1FF) << 12 | 8 << 5 | 28, case

        def convert_cases(rng, _count):
            case = probe.state(rng)
            case["fpcr"] = 1 << 24
            case["v"][5 * 16:5 * 16 + 8] = struct.pack("<Q", 1)
            yield 0x1E7E00A3, case

        oracle = dict(ldapur_signed_offset=False, fjcvtzs_flushed_denormal_clears_z=False)
        with mock.patch.object(probe, "FAMILIES", (("FEAT_LRCPC2", load_cases),
                                                  ("FEAT_JSCVT", convert_cases))):
            original, reference, _lowered, records, families = replay.generate(
                probe.sosetta_cli.load("sm8250-kryo585"), 1, 1, oracle)
        self.assertEqual(len(records), 1)
        self.assertNotEqual(original, reference)
        self.assertFalse(records[0]["reference_is_original"])
        self.assertEqual(families[0]["substituted"], 1)
        self.assertEqual(families[1]["skipped"], 1)

    def test_guest_limit_stops_generation_before_excess_records_are_packed(self):
        def cases(rng, _count):
            for _ in range(3):
                yield 0x1E7E00A3, probe.state(rng)

        oracle = dict(ldapur_signed_offset=True, fjcvtzs_flushed_denormal_clears_z=True)
        with mock.patch.object(probe, "FAMILIES", (("FEAT_JSCVT", cases),)), \
                mock.patch.object(replay, "MAX_CASES", 2), \
                mock.patch.object(probe, "pack", wraps=probe.pack) as pack:
            with self.assertRaisesRegex(ValueError, "generated case count exceeds guest limit"):
                replay.generate(probe.sosetta_cli.load("sm8250-kryo585"), 1, 65536, oracle)
            # Two accepted cases each retain original, reference and lowered.
            self.assertEqual(pack.call_count, 6)


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.bundle = self.directory / "bundle"
        self.bundle.mkdir()
        (self.bundle / "sosetta-guest").write_bytes(b"authored guest identity fixture")
        cases = [probe.pack(probe.state(random.Random(index)), [probe.BRK]) for index in range(2)]
        for name in ("original.cases", "lowered.cases"):
            (self.bundle / name).write_bytes(replay.encode_records(probe.CASE, cases))
        self.expected = replay.encode_records(probe.OUTCOME, [outcome(1), outcome(2)])
        (self.bundle / "expected.outcomes").write_bytes(self.expected)
        self.manifest = dict(
            schema="sosetta-replay-bundle-v1", total_cases=2, target={"id": "fixture"},
            files={name: replay.identity(self.bundle / name) for name in replay.PAYLOADS},
            records=[dict(feature="fixture", word="0x1e7e00a3", rule="fixture",
                          reference_is_original=True) for _ in range(2)],
            families=[dict(feature="fixture", start=0, cases=2, generated=2,
                           rejected={}, source_model_exceptions={}, skipped=0, substituted=0)],
            source_model_checks=dict(ldapur_signed_offset=True, fjcvtzs_flushed_denormal_clears_z=True),
            source_model_sound=True, scope="authored packet fixture; no device execution")
        self.args = Namespace(bundle=self.bundle,
                              lowered_outcomes=self.directory / "lowered.outcomes",
                              original_outcomes=self.directory / "original.outcomes",
                              execution_record=self.directory / "execution.json",
                              report=self.directory / "report.json")
        self.args.lowered_outcomes.write_bytes(self.expected)
        self.args.original_outcomes.write_bytes(replay.encode_records(probe.OUTCOME,
                                                                       [outcome(1, original=True),
                                                                        outcome(2, original=True)]))
        self.refresh()

    def refresh(self, **changes):
        (self.bundle / "bundle.json").write_text(json.dumps(self.manifest))
        self.execution = dict(
            schema="sosetta-replay-execution-v1", execution_kind="qemu-control", label="authored-fixture",
            bundle_sha256=probe.sha256(self.bundle / "bundle.json"),
            guest_sha256=probe.sha256(self.bundle / "sosetta-guest"),
            lowered_input_sha256=probe.sha256(self.bundle / "lowered.cases"),
            original_input_sha256=probe.sha256(self.bundle / "original.cases"),
            lowered_output_sha256=probe.sha256(self.args.lowered_outcomes),
            original_output_sha256=probe.sha256(self.args.original_outcomes),
            lowered_exit_code=0, original_exit_code=0)
        self.execution.update(changes)
        self.args.execution_record.write_text(json.dumps(self.execution))

    def verify(self):
        with contextlib.redirect_stdout(io.StringIO()):
            result = replay.verify(self.args)
        return result, json.loads(self.args.report.read_text())

    def test_control_comparison_does_not_become_physical_evidence(self):
        code, result = self.verify()
        self.assertEqual(code, 0)
        self.assertTrue(result["passed"])
        self.assertTrue(result["all_original_semantics_verified"])
        self.assertFalse(result["physical_execution_verified"])
        self.assertFalse(result["native_original_semantics_verified"])

    def test_detects_reordered_outcomes_and_reports_changed_register(self):
        self.args.lowered_outcomes.write_bytes(replay.encode_records(probe.OUTCOME, [outcome(2), outcome(1)]))
        self.refresh()
        code, result = self.verify()
        self.assertEqual(code, 1)
        self.assertEqual(result["families"][0]["different"], 2)
        self.assertEqual(result["families"][0]["samples"][0]["fields"], ["x0"])

    def test_detects_original_instruction_executing_instead_of_sigill(self):
        self.args.original_outcomes.write_bytes(self.expected)
        self.refresh()
        code, result = self.verify()
        self.assertEqual(code, 1)
        self.assertEqual(result["families"][0]["original_raises_sigill"], 0)

    def test_successful_partial_reference_is_not_complete_semantic_proof(self):
        self.manifest["source_model_checks"]["ldapur_signed_offset"] = False
        self.manifest["source_model_sound"] = False
        self.manifest["records"][0]["reference_is_original"] = False
        self.manifest["families"][0]["substituted"] = 1
        self.manifest["families"][0]["skipped"] = 1
        self.manifest["families"][0]["generated"] = 3
        self.refresh(execution_kind="native")
        code, result = self.verify()
        self.assertEqual(code, 0)
        self.assertTrue(result["physical_execution_verified"])
        self.assertFalse(result["all_original_semantics_verified"])
        self.assertFalse(result["native_original_semantics_verified"])
        self.assertEqual((result["substituted"], result["skipped"]), (1, 1))

    def test_rejects_tampered_bundle_payload(self):
        (self.bundle / "sosetta-guest").write_bytes(b"different guest")
        with self.assertRaisesRegex(ValueError, "bundle identity differs"):
            self.verify()

    def test_rejects_unbound_execution_and_failed_process(self):
        for changes, message in (({"guest_sha256": "wrong"}, "execution identity differs"),
                                 ({"bundle_sha256": "wrong"}, "execution identity differs"),
                                 ({"lowered_output_sha256": "wrong"}, "execution identity differs"),
                                 ({"lowered_exit_code": 1}, "did not exit successfully"),
                                 ({"lowered_exit_code": False}, "did not exit successfully"),
                                 ({"original_exit_code": False}, "did not exit successfully")):
            self.refresh(**changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, message):
                self.verify()

    def test_rejects_missing_or_overlapping_family_coverage(self):
        self.manifest["families"][0]["start"] = 1
        self.refresh()
        with self.assertRaisesRegex(ValueError, "ranges overlap or have gaps"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
