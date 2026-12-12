#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Targeted binary rejection checks and optional real assembler integration."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "owned_sosetta_build", ROOT / "scripts/route_a_sosetta_userspace/build.py")
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


def instruction_fixture():
    # This is only a shape fixture for the rejection checks, never a build result.
    words = []
    for word, (_, count) in PROBE.EXPECTED_WORD_COUNTS.items():
        words.extend([word] * count)
    words.append(0xD4001001)  # Darwin svc #0x80
    return words


def packed(words):
    return struct.pack(f"<{len(words)}I", *words)


class OwnedSosettaInputTests(unittest.TestCase):
    def test_ssbs_typo_and_missing_undef_rejected(self):
        words = instruction_fixture()
        with self.subTest("historical DAIFSet word"):
            changed = words.copy()
            changed[changed.index(0xD503413F)] = 0xD50341DF
            with self.assertRaisesRegex(ValueError, "DAIFSet"):
                PROBE.audit_probe_code(packed(changed))
        with self.subTest("CFINV removed"):
            changed = words.copy()
            changed[changed.index(0xD500401F)] = 0xD503201F
            with self.assertRaisesRegex(ValueError, "cfinv"):
                PROBE.audit_probe_code(packed(changed))

    def test_synthetic_context_switch_svc_rejected(self):
        for word in (0xD40A0B81, 0xD4000001):  # svc #0x505c, svc #0
            with self.subTest(word=hex(word)):
                with self.assertRaisesRegex(ValueError, "Darwin"):
                    PROBE.audit_probe_code(packed(instruction_fixture() + [word]))

    def test_truncated_code_rejected(self):
        with self.assertRaisesRegex(ValueError, "unaligned"):
            PROBE.audit_probe_code(packed(instruction_fixture())[:-1])

    def test_actual_assembly_and_independent_signature_verification(self):
        clang = os.environ.get("ROUTE_A_SOSETTA_INIT_CLANG")
        if not clang:
            self.skipTest("set ROUTE_A_SOSETTA_INIT_CLANG to run real Mach-O assembly")
        with tempfile.TemporaryDirectory() as work:
            out = Path(work) / "candidate"
            report = PROBE.build_probe(out, clang)
            self.assertTrue(report["build_verified"])
            self.assertEqual(report["expected_runtime_checks"], 18)
            for key in ("guest_executed", "full_xnu_runtime_verified",
                        "apple_userspace_verified", "physical_device_executed"):
                self.assertIs(report[key], False, key)
            independent = PROBE.verify((out / "launchd").read_bytes())
            self.assertEqual(independent["cdhash"], report["artifact"]["cdhash"])
            self.assertEqual(report["negative_integrity_checks"],
                             ["code", "padding", "signature-hash"])
            saved = json.loads((out / "report.json").read_text())
            self.assertEqual(saved, report)
            with self.assertRaises(FileExistsError):
                PROBE.build_probe(out, clang)


# The following fixtures are self-authored static objects and transcripts. They
# exercise ordinary file/protocol contracts, never a Darwin or Sosetta execution.
import copy
import subprocess
import sys
from unittest import mock


class OwnedSosettaTranscriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "owned_sosetta_observation",
            ROOT / "scripts/route_a_sosetta_userspace/verify_transcript.py")
        cls.observer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.observer)

    @staticmethod
    def serial():
        return (
            b"unrelated kernel message\n"
            b"ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001\n"
            b"ROUTE_A_SOSETTA_EL0_BEGIN checks=18\n"
            b"ROUTE_A_SOSETTA_SELECT_BEGIN\n"
            b"ROUTE_A_SOSETTA_SELECT_RETURN\n"
            b"ROUTE_A_SOSETTA_EL0_COMPLETED checks=0x0000000000000012\n"
            b"ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001\n"
        )

    @staticmethod
    def object_fixture():
        code = packed(instruction_fixture())
        # These are the source's actual string literals, not inferred results.
        strings = (
            b"ROUTE_A_OWN_INIT_EL0 getpid=0x\0"
            b"ROUTE_A_SOSETTA_EL0_BEGIN checks=18\n\0"
            b"ROUTE_A_SOSETTA_SELECT_BEGIN\n\0"
            b"ROUTE_A_SOSETTA_SELECT_RETURN\n\0"
            b"ROUTE_A_SOSETTA_EL0_COMPLETED checks=0x\0"
            b"ROUTE_A_SOSETTA_EL0_FAILED check=0x\0"
            b"ROUTE_A_SOSETTA_EL0_ACTUAL value=0x\0"
            b"ROUTE_A_SOSETTA_EL0_EXPECTED value=0x\0"
            b"ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x\0"
            b"ROUTE_A_OWN_INIT console_open_errno=0x\0"
            b"ROUTE_A_OWN_INIT select_errno=0x\0"
            b"ROUTE_A_OWN_INIT getpid_errno=0x\0"
        )
        payload = code + strings
        offset = 32 + 152 + 24
        symoff = offset + len(payload)
        names = b"\0_route_a_init_start\0_route_a_code_end\0"
        section = struct.pack(
            "<16s16sQQIIIIIIII", b"__text", b"__TEXT",
            0, len(payload), offset, 2, 0, 0, 0x80000400, 0, 0, 0)
        segment = struct.pack("<II16sQQQQiiII", 0x19, 152, b"__TEXT",
                              0, len(payload), offset, len(payload), 5, 5, 1, 0)
        symbols = (
            struct.pack("<IBBHQ", 1, 0x0f, 1, 0, 0) +
            struct.pack("<IBBHQ", names.index(b"_route_a_code_end"),
                        0x0f, 1, 0, len(code)))
        commands = segment + section + struct.pack(
            "<6I", 2, 24, symoff, 2, symoff + len(symbols), len(names))
        return (struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 1, 2,
                            len(commands), 0, 0) +
                commands + payload + symbols + names)

    def inputs(self, directory):
        directory = Path(directory)
        obj = self.object_fixture()
        payload, size = PROBE.text_from_object(obj)
        image, artifact = PROBE.build(obj, PROBE.IDENTIFIER)
        artifact.update(object_sha256=PROBE.sha(obj), sha256=PROBE.sha(image),
                        bytes=len(image))
        built = {
            "schema": "route-a-owned-sosetta-init-build-v1",
            "build_verified": True,
            "guest_executed": False, "full_xnu_runtime_verified": False,
            "apple_userspace_verified": False, "physical_device_executed": False,
            "source": "scripts/route_a_sosetta_userspace/route_a_init.S",
            "source_sha256": PROBE.sha(PROBE.SOURCE.read_bytes()),
            "builder_sha256": PROBE.sha(Path(PROBE.__file__).read_bytes()),
            "static_writer_sha256": PROBE.sha(
                (ROOT / "scripts/route_a_userspace_init/build_static_macho.py").read_bytes()),
            "static_verifier_sha256": PROBE.sha(
                (ROOT / "scripts/route_a_userspace_init/verify_static_macho.py").read_bytes()),
            "expected_runtime_checks": 18,
            "instruction_audit": PROBE.audit_probe_code(payload[:size]),
            "artifact": artifact, "verification": PROBE.verify(image),
            "negative_integrity_checks": ["code", "padding", "signature-hash"],
        }
        paths = {
            "serial": directory / "serial.log",
            "build_report": directory / "report.json",
            "object_file": directory / "init.o",
            "program": directory / "launchd",
        }
        paths["serial"].write_bytes(self.serial())
        paths["object_file"].write_bytes(obj)
        paths["program"].write_bytes(image)
        paths["build_report"].write_text(json.dumps(built) + "\n")
        return paths, built

    def require_scope_false(self, report):
        for field in self.observer.SCOPE_FALSE:
            self.assertIs(report[field], False, field)
        self.assertIs(report["compiler_identity_rechecked"], False)
        self.assertIs(report["assembly_executed"], False)

    def test_complete_lf_and_crlf_bind_actual_input_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, _built = self.inputs(directory)
            for raw in (self.serial(), self.serial().replace(b"\n", b"\r\n")):
                with self.subTest(crlf=b"\r" in raw):
                    paths["serial"].write_bytes(raw)
                    result = self.observer.inspect_transcript(**paths)
                    self.assertIs(result["transcript_complete"], True, result)
                    self.assertIs(result["inputs_retained"], True)
                    self.assertIs(result["sources_retained"], True)
                    self.assertIs(result["static_object_to_program_replayed"], True)
                    self.assertEqual(result["inputs"]["serial"],
                                     {"bytes": len(raw), "sha256": PROBE.sha(raw)})
                    observed = result["observations"]
                    self.assertEqual(observed["program_reported_check_count"], 18)
                    self.assertEqual(observed["post_completion_heartbeats"], 1)
                    self.assertEqual([r["kind"] for r in observed["records"]],
                                     ["pid1", "begin", "select_begin", "select_return",
                                      "completed", "heartbeat"])
                    self.assertEqual(observed["records"][0]["physical_line"], 2)
                    self.assertEqual(observed["records"][0]["record_index"], 0)
                    self.require_scope_false(result)

    def test_optional_real_console_fallback_is_bounded_and_ordered(self):
        lines = self.serial().splitlines(keepends=True)
        fallback = b"ROUTE_A_OWN_INIT console_open_errno=0x0000000000000006\n"
        raw = b"".join(lines[:2] + [fallback] + lines[2:])
        result = self.observer.parse_transcript(raw)
        self.assertTrue(result["console_open_fallback_reported"])
        self.assertEqual(result["console_open_errno"], 6)
        for bad in (
                raw.replace(b"0000000000000006", b"0000000000000000"),
                b"".join(lines[:1] + [fallback] + lines[1:]),
                b"".join(lines[:2] + [fallback, fallback] + lines[2:])):
            with self.subTest(raw_sha=PROBE.sha(bad)):
                with self.assertRaises(self.observer.TranscriptError):
                    self.observer.parse_transcript(bad)

    def test_order_duplicates_and_canonical_integer_spellings(self):
        raw = self.serial()
        lines = raw.splitlines(keepends=True)
        bad_inputs = [
            b"".join(lines[:3] + [lines[4], lines[3]] + lines[5:]),
            b"".join(lines[:3] + [lines[2]] + lines[3:]),
            raw + lines[5],
            raw.replace(b"checks=18\n", b"checks=018\n"),
            raw.replace(b"checks=18\n", b"checks=18.0\n"),
            raw.replace(b"checks=18\n", b"checks=+18\n"),
            raw.replace(b"checks=0x0000000000000012", b"checks=0x12"),
            raw.replace(b"checks=0x0000000000000012", b"checks=0X0000000000000012"),
            raw.replace(b"getpid=0x0000000000000001", b"getpid=0x0000000000000002"),
            raw.replace(b"ROUTE_A_SOSETTA_SELECT_RETURN", b"quote: ROUTE_A_SOSETTA_SELECT_RETURN"),
        ]
        for bad in bad_inputs:
            with self.subTest(raw_sha=PROBE.sha(bad)):
                with self.assertRaises(self.observer.TranscriptError):
                    self.observer.parse_transcript(bad)

    def test_missing_truncated_and_control_byte_records_fail(self):
        raw = self.serial()
        lines = raw.splitlines(keepends=True)
        for bad in (
                raw[:-1], b"".join(lines[:-1]), b"".join(lines[:4] + lines[5:]),
                raw.replace(b"SELECT_RETURN\n", b"SELECT_RETURN\r\r\n"),
                raw.replace(b"SELECT_RETURN\n", b"SELECT_RETURN\x00\n"),
                raw.replace(b"SELECT_RETURN\n", b"SELECT_RETURN\xe2\x80\xa8\n"),
                raw + lines[-1] * self.observer.MAX_RECORDS):
            with self.subTest(raw_sha=PROBE.sha(bad)):
                with self.assertRaises(self.observer.TranscriptError):
                    self.observer.parse_transcript(bad)

    def test_failure_markers_never_become_success_after_completion(self):
        for marker in (
                b"ROUTE_A_SOSETTA_EL0_FAILED check=0x000000000000000d\n",
                b"ROUTE_A_SOSETTA_EL0_ACTUAL value=0x0000000000000001\n",
                b"ROUTE_A_SOSETTA_EL0_EXPECTED value=0x0000000000000000\n",
                b"ROUTE_A_OWN_INIT select_errno=0x0000000000000005\n",
                b"ROUTE_A_OWN_INIT getpid_errno=0x0000000000000005\n"):
            for bad in (marker + self.serial(), self.serial() + marker):
                with self.subTest(raw_sha=PROBE.sha(bad)):
                    with self.assertRaisesRegex(self.observer.TranscriptError,
                                                "program_reported_failure"):
                        self.observer.parse_transcript(bad)

    def test_build_identity_scope_and_integer_types_are_not_coerced(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, original = self.inputs(directory)
            variants = []
            for key, value in (
                    ("build_verified", 1), ("expected_runtime_checks", 18.0),
                    ("expected_runtime_checks", True),
                    ("guest_executed", 0), ("physical_device_executed", True),
                    ("source_sha256", "0" * 64), ("builder_sha256", "0" * 64),
                    ("source", "another/program.S")):
                changed = copy.deepcopy(original)
                changed[key] = value
                variants.append(changed)
            for key in ("bytes", "object_sha256", "sha256"):
                changed = copy.deepcopy(original)
                changed["artifact"][key] = (
                    float(changed["artifact"][key]) if key == "bytes" else "0" * 64)
                variants.append(changed)
            for changed in variants:
                with self.subTest(changed=changed):
                    paths["build_report"].write_text(json.dumps(changed) + "\n")
                    result = self.observer.inspect_transcript(**paths)
                    self.assertIs(result["transcript_complete"], False)
                    self.assertIn("error", result)
                    self.require_scope_false(result)

    def test_actual_object_program_and_marker_payload_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, _original = self.inputs(directory)
            originals = {key: path.read_bytes() for key, path in paths.items()}
            for key in ("object_file", "program"):
                with self.subTest(key=key):
                    changed = bytearray(originals[key])
                    changed[0] ^= 1
                    paths[key].write_bytes(changed)
                    result = self.observer.inspect_transcript(**paths)
                    self.assertIs(result["transcript_complete"], False)
                    paths[key].write_bytes(originals[key])
            # An otherwise signed/well-formed authored object omitting a source
            # marker must be refused independently of the report's word counts.
            changed = originals["object_file"].replace(
                b"ROUTE_A_SOSETTA_SELECT_RETURN\n", b"ROUTE_A_SOSETTA_SELECT_RETURX\n")
            image, artifact = PROBE.build(changed, PROBE.IDENTIFIER)
            built = json.loads(originals["build_report"])
            artifact.update(object_sha256=PROBE.sha(changed), sha256=PROBE.sha(image),
                            bytes=len(image))
            built.update(artifact=artifact, verification=PROBE.verify(image))
            paths["object_file"].write_bytes(changed)
            paths["program"].write_bytes(image)
            paths["build_report"].write_text(json.dumps(built) + "\n")
            result = self.observer.inspect_transcript(**paths)
            self.assertEqual(result["error"]["code"], "owned_marker_literal_differs")

    def test_duplicate_json_and_nonfinite_numbers_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, _built = self.inputs(directory)
            original = paths["build_report"].read_bytes()
            for raw in (
                    original.replace(b'"build_verified": true',
                                     b'"build_verified": true, "build_verified": true'),
                    original.rstrip()[:-1] + b', "unused": NaN}\n'):
                with self.subTest(raw_sha=PROBE.sha(raw)):
                    paths["build_report"].write_bytes(raw)
                    result = self.observer.inspect_transcript(**paths)
                    self.assertIs(result["transcript_complete"], False)
                    self.assertIn(result["error"]["code"],
                                  ("duplicate_json_key", "nonfinite_json_number"))

    def test_final_retention_rejects_changes_and_same_bytes_new_inode(self):
        for field in ("serial", "build_report", "object_file", "program"):
            for replace_inode in (False, True):
                with self.subTest(field=field, replacement=replace_inode):
                    with tempfile.TemporaryDirectory() as directory:
                        paths, _built = self.inputs(directory)
                        parse = self.observer.parse_transcript

                        def mutate_after_parse(raw):
                            result = parse(raw)
                            target = paths[field]
                            content = target.read_bytes()
                            if replace_inode:
                                replacement = target.with_name("replacement")
                                replacement.write_bytes(content)
                                os.replace(replacement, target)
                            else:
                                target.write_bytes(content + b"\n")
                            return result

                        with mock.patch.object(self.observer, "parse_transcript",
                                               side_effect=mutate_after_parse):
                            result = self.observer.inspect_transcript(**paths)
                        self.assertIs(result["transcript_complete"], False)
                        self.assertIs(result["inputs_retained"], False)
                        self.assertIs(result["sources_retained"], False)
                        self.assertEqual(result["error"]["stage"], "retention")
                        self.require_scope_false(result)

    def test_symlink_directory_and_empty_input_are_refused(self):
        for kind in ("symlink", "directory", "empty"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                paths, _built = self.inputs(directory)
                original = paths["serial"].read_bytes()
                paths["serial"].unlink()
                if kind == "symlink":
                    target = Path(directory) / "actual.log"
                    target.write_bytes(original)
                    paths["serial"].symlink_to(target)
                elif kind == "directory":
                    paths["serial"].mkdir()
                else:
                    paths["serial"].write_bytes(b"")
                result = self.observer.inspect_transcript(**paths)
                self.assertIs(result["transcript_complete"], False)
                self.assertEqual(result["error"]["stage"], "snapshot")

    def test_cli_exit_and_finite_output_under_normal_and_optimized_python(self):
        verifier = ROOT / "scripts/route_a_sosetta_userspace/verify_transcript.py"
        with tempfile.TemporaryDirectory() as directory:
            paths, _built = self.inputs(directory)
            for optimized in (False, True):
                for valid in (True, False):
                    with self.subTest(optimized=optimized, valid=valid):
                        paths["serial"].write_bytes(
                            self.serial() if valid else self.serial().replace(
                                b"checks=18\n", b"checks=true\n"))
                        output = Path(directory) / f"observation-{optimized}-{valid}.json"
                        command = [sys.executable, "-B"]
                        if optimized:
                            command.append("-O")
                        command += [
                            str(verifier), "--serial", str(paths["serial"]),
                            "--build-report", str(paths["build_report"]),
                            "--object", str(paths["object_file"]),
                            "--program", str(paths["program"]), "--output", str(output)]
                        proc = subprocess.run(command, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, timeout=30)
                        self.assertEqual(proc.returncode, 0 if valid else 1, proc.stderr)
                        self.assertEqual(proc.stderr, b"")
                        self.assertEqual(proc.stdout, output.read_bytes())
                        record = json.loads(proc.stdout)
                        self.assertIs(record["transcript_complete"], valid)
                        self.require_scope_false(record)
                        self.assertNotIn(b"unrelated kernel message", proc.stdout)
                        self.assertLessEqual(len(proc.stdout), self.observer.MAX_REPORT)
            old = output.read_bytes()
            with self.assertRaises(FileExistsError):
                self.observer.main([
                    "--serial", str(paths["serial"]),
                    "--build-report", str(paths["build_report"]),
                    "--object", str(paths["object_file"]),
                    "--program", str(paths["program"]), "--output", str(output)])
            self.assertEqual(output.read_bytes(), old)

    def test_actual_assembler_inputs_with_authored_transcript_remain_host_only(self):
        clang = os.environ.get("ROUTE_A_SOSETTA_INIT_CLANG")
        if not clang:
            self.skipTest("set ROUTE_A_SOSETTA_INIT_CLANG to check real builder inputs")
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            out = work / "real-build"
            PROBE.build_probe(out, clang)
            serial = work / "authored-transcript.log"
            serial.write_bytes(self.serial())
            result = self.observer.inspect_transcript(
                serial=serial, build_report=out / "report.json",
                object_file=out / "init.o", program=out / "launchd")
            self.assertIs(result["transcript_complete"], True, result)
            self.require_scope_false(result)


    @staticmethod
    def failure_serial(check=13, *, crlf=False, fallback=False):
        # Authored source-shaped data, never an execution observation.
        phase = 0 if check == 0 else 2 if check <= 12 else 3 if check == 13 else 4
        prefix = [
            b"ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001",
            b"ROUTE_A_SOSETTA_EL0_BEGIN checks=18",
            b"ROUTE_A_SOSETTA_SELECT_BEGIN",
            b"ROUTE_A_SOSETTA_SELECT_RETURN",
        ][:phase]
        if fallback and phase:
            prefix.insert(1, b"ROUTE_A_OWN_INIT console_open_errno=0x0000000000000006")
        expected = {0: 1, 3: 0x1000000, 5: 0x1000, 6: 0x1000000,
                    8: 0x1000, 9: 0x1000000, 11: 0x1000000, 12: 0x1000,
                    14: 0x1000000, 15: 0x1000, 16: 0x60000000, 19: 18}.get(check, 0)
        records = prefix + [
            f"ROUTE_A_SOSETTA_EL0_FAILED check=0x{check:016x}".encode("ascii"),
            b"ROUTE_A_SOSETTA_EL0_ACTUAL value=0xffffffffffffffff",
            f"ROUTE_A_SOSETTA_EL0_EXPECTED value=0x{expected:016x}".encode("ascii"),
        ]
        delimiter = b"\r\n" if crlf else b"\n"
        return delimiter.join([b"unrelated private fixture", *records]) + delimiter

    def original_failure(self, raw):
        try:
            self.observer.parse_transcript(raw)
        except self.observer.TranscriptError as rejected:
            return rejected
        self.fail("authored failure unexpectedly accepted by the original parser")

    def require_original_failure(self, result, rejected):
        self.assertEqual(result["status"], "failed")
        self.assertIs(result["transcript_complete"], False)
        self.assertIs(result["inputs_retained"], False)
        self.assertIs(result["sources_retained"], False)
        self.assertIs(result["static_object_to_program_replayed"], False)
        self.assertEqual(result["error"]["stage"], "transcript")
        self.assertEqual(result["error"]["code"], rejected.code)
        if rejected.location is not None:
            self.assertEqual(result["error"]["location"], rejected.location)
        self.require_scope_false(result)

    def test_failed_triplet_is_finite_retained_data_and_never_a_success(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, _built = self.inputs(directory)
            for check in range(20):
                for crlf in (False, True):
                    with self.subTest(check=check, crlf=crlf):
                        raw = self.failure_serial(check, crlf=crlf, fallback=check > 0)
                        paths["serial"].write_bytes(raw)
                        rejected = self.original_failure(raw)
                        result = self.observer.inspect_transcript(**paths)
                        self.require_original_failure(result, rejected)
                        failure = result["failure_observation"]
                        self.assertIs(failure["triplet_complete"], True, failure)
                        self.assertIs(failure["inputs_retained"], True)
                        self.assertIs(failure["sources_retained"], True)
                        self.assertIs(failure["original_rejection_preserved"], True)
                        observed = failure["observations"]
                        self.assertEqual(observed["program_reported_check"], check)
                        self.assertEqual(observed["program_reported_actual_hex"], "0xffffffffffffffff")
                        declared_expected = raw.split(b"ROUTE_A_SOSETTA_EL0_EXPECTED value=")[1]
                        self.assertEqual(observed["program_reported_expected_hex"],
                                         declared_expected.rstrip(b"\r\n").decode("ascii"))
                        self.assertEqual(observed["serial"], self.observer.identity(raw))
                        self.assertEqual([r["kind"] for r in observed["records"]],
                                         ["failed", "actual", "expected"])
                        self.assertEqual(
                            {k: observed["records"][0][k] for k in rejected.location},
                            rejected.location)
                        framed = raw.split(b"\n")[-4:-1]
                        for record, original in zip(observed["records"], framed):
                            self.assertEqual(record["line"], self.observer.identity(original + b"\n"))
                        for key in ("reported_values_authenticated",
                                    "failure_instruction_or_trap_observed", "failure_cause_proven"):
                            self.assertIs(observed[key], False)
                        encoded = json.dumps(result)
                        self.assertNotIn("unrelated private fixture", encoded)
                        self.assertLessEqual(len(encoded.encode()), self.observer.MAX_REPORT)

    def test_failed_triplet_unknown_duplicate_missing_and_integer_forms_stay_incomplete(self):
        raw = self.failure_serial()
        lines = raw.splitlines(keepends=True)
        failed, actual, expected = lines[-3:]
        variants = [
            raw.replace(failed, failed.replace(b"000000000000000d", b"0000000000000014")),
            raw.replace(failed, failed.replace(b"000000000000000d", b"0000000000000001")),
            raw.replace(failed, failed.replace(b"000000000000000d", b"000000000000000D")),
            raw.replace(failed, failed.replace(b"000000000000000d", b"+00000000000000d")),
            raw.replace(failed, failed.replace(b"000000000000000d", b"0000000000000000d")),
            raw.replace(failed, b"quoted " + failed),
            raw.replace(failed, failed.replace(b"check=", b"check=\x00")),
            raw.replace(failed, failed.replace(b"FAILED", b"UNKNOWN")),
            raw.replace(actual, b""), raw.replace(expected, b""),
            raw.replace(failed, failed + failed),
            raw.replace(actual, actual + actual),
            raw.replace(actual + expected, expected + actual),
            raw.replace(actual, actual.replace(b"ffffffffffffffff", b"0000000000000000")),
            raw.replace(expected, expected.replace(b"0000000000000000", b"0000000000000001")),
            raw.replace(actual, actual.replace(b"ffffffffffffffff", b"00000000000000-1")),
            raw.replace(actual, actual.replace(b"value=", b"value=\r")),
            raw + failed, raw + self.observer.HEARTBEAT + b"\n",
            raw[:-1], actual + expected, self.serial() + failed + actual + expected,
        ]
        with tempfile.TemporaryDirectory() as directory:
            paths, _built = self.inputs(directory)
            for bad in variants:
                with self.subTest(serial_sha=PROBE.sha(bad)):
                    paths["serial"].write_bytes(bad)
                    rejected = self.original_failure(bad)
                    result = self.observer.inspect_transcript(**paths)
                    self.require_original_failure(result, rejected)
                    failure = result["failure_observation"]
                    self.assertIs(failure["triplet_complete"], False)
                    self.assertNotIn("observations", failure)
                    self.assertIs(failure["inputs_retained"], True)
                    self.assertIs(failure["sources_retained"], True)

    def test_failure_diagnostic_requires_original_static_input_bindings(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, built = self.inputs(directory)
            paths["serial"].write_bytes(self.failure_serial())
            built["source_sha256"] = "0" * 64
            paths["build_report"].write_text(json.dumps(built) + "\n")
            result = self.observer.inspect_transcript(**paths)
            self.assertEqual(result["error"]["code"], "build_source_identity_differs")
            self.assertNotIn("failure_observation", result)
            self.assertIs(result["transcript_complete"], False)
            self.require_scope_false(result)

    def test_failure_retention_detects_actual_input_writes_and_same_bytes_new_inode(self):
        for field in ("serial", "build_report", "object_file", "program"):
            for replace_inode in (False, True):
                with self.subTest(field=field, replace_inode=replace_inode):
                    with tempfile.TemporaryDirectory() as directory:
                        paths, _built = self.inputs(directory)
                        raw = self.failure_serial()
                        paths["serial"].write_bytes(raw)
                        rejected = self.original_failure(raw)
                        parse, calls = self.observer.parse_transcript, []

                        def mutate_after_actual_rejection(data):
                            calls.append(self.observer.identity(data))
                            try:
                                return parse(data)
                            finally:
                                target = paths[field]
                                content = target.read_bytes()
                                if replace_inode:
                                    replacement = target.with_name("failure-replacement")
                                    replacement.write_bytes(content)
                                    os.replace(replacement, target)
                                else:
                                    target.write_bytes(content + b"\n")

                        # Instrument the real rejection; do not replace its
                        # verdict, the triplet parser or any Snapshot recheck.
                        with mock.patch.object(self.observer, "parse_transcript",
                                               side_effect=mutate_after_actual_rejection):
                            result = self.observer.inspect_transcript(**paths)
                        self.assertEqual(calls, [self.observer.identity(raw)])
                        self.require_original_failure(result, rejected)
                        failure = result["failure_observation"]
                        self.assertIs(failure["triplet_complete"], False)
                        self.assertIs(failure["inputs_retained"], False)
                        self.assertIs(failure["sources_retained"], False)
                        self.assertIn("retention_error", failure)
                        self.assertNotIn("observations", failure)

    def test_failure_retention_rechecks_actual_copied_sources(self):
        for replace_inode in (False, True):
            with self.subTest(replace_inode=replace_inode), tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                source_root = work / "source"
                sources = {}
                for name, source in self.observer.SOURCES.items():
                    target = source_root / source.relative_to(ROOT)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(source.read_bytes())
                    sources[name] = target
                input_dir = work / "inputs"
                input_dir.mkdir()
                paths, _built = self.inputs(input_dir)
                raw = self.failure_serial()
                paths["serial"].write_bytes(raw)
                rejected = self.original_failure(raw)
                parse = self.observer.parse_transcript

                def change_source_after_actual_rejection(data):
                    try:
                        return parse(data)
                    finally:
                        target = sources["assembly"]
                        content = target.read_bytes()
                        if replace_inode:
                            replacement = target.with_name("source-replacement")
                            replacement.write_bytes(content)
                            os.replace(replacement, target)
                        else:
                            target.write_bytes(content + b"\n")

                with mock.patch.object(self.observer, "ROOT", source_root), \
                        mock.patch.dict(self.observer.SOURCES, sources, clear=True), \
                        mock.patch.object(self.observer, "parse_transcript",
                                          side_effect=change_source_after_actual_rejection):
                    result = self.observer.inspect_transcript(**paths)
                self.require_original_failure(result, rejected)
                failure = result["failure_observation"]
                self.assertIs(failure["triplet_complete"], False)
                self.assertIs(failure["sources_retained"], False)
                self.assertIn("retention_error", failure)
                self.assertNotIn("observations", failure)

    def test_missing_failure_input_preserves_first_error_and_separate_retention_error(self):
        with tempfile.TemporaryDirectory() as directory:
            paths, _built = self.inputs(directory)
            raw = self.failure_serial()
            paths["serial"].write_bytes(raw)
            rejected = self.original_failure(raw)
            parse = self.observer.parse_transcript

            def unlink_after_actual_rejection(data):
                try:
                    return parse(data)
                finally:
                    paths["serial"].unlink()

            with mock.patch.object(self.observer, "parse_transcript",
                                   side_effect=unlink_after_actual_rejection):
                result = self.observer.inspect_transcript(**paths)
            self.require_original_failure(result, rejected)
            failure = result["failure_observation"]
            self.assertIs(failure["triplet_complete"], False)
            self.assertIs(failure["inputs_retained"], False)
            self.assertEqual(failure["retention_error"]["exception_type"], "FileNotFoundError")
            self.assertEqual(failure["retention_error"]["errno"], 2)
            self.assertNotIn("observations", failure)

    def test_failed_triplet_cli_preserves_exit_one_in_normal_and_optimized_python(self):
        verifier = ROOT / "scripts/route_a_sosetta_userspace/verify_transcript.py"
        with tempfile.TemporaryDirectory() as directory:
            paths, _built = self.inputs(directory)
            for optimized in (False, True):
                for complete in (False, True):
                    with self.subTest(optimized=optimized, complete=complete):
                        raw = self.failure_serial()
                        if not complete:
                            raw = raw[:raw.rfind(b"ROUTE_A_SOSETTA_EL0_EXPECTED")]
                        paths["serial"].write_bytes(raw)
                        output = Path(directory) / f"failure-{optimized}-{complete}.json"
                        command = [sys.executable, "-B"]
                        if optimized:
                            command.append("-O")
                        command += [
                            str(verifier), "--serial", str(paths["serial"]),
                            "--build-report", str(paths["build_report"]),
                            "--object", str(paths["object_file"]),
                            "--program", str(paths["program"]), "--output", str(output)]
                        proc = subprocess.run(command, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE, timeout=30)
                        self.assertEqual(proc.returncode, 1, proc.stderr)
                        self.assertEqual(proc.stderr, b"")
                        self.assertEqual(proc.stdout, output.read_bytes())
                        result = json.loads(proc.stdout)
                        self.require_original_failure(result, self.original_failure(raw))
                        self.assertIs(result["failure_observation"]["triplet_complete"], complete)
                        self.assertLessEqual(len(proc.stdout), self.observer.MAX_REPORT)
                        self.assertNotIn(str(directory).encode(), proc.stdout)
                        self.assertNotIn(b"unrelated private fixture", proc.stdout)



    def selection_inputs(self, directory):
        # Two owned same-name sets. Only filesystem traversal through via/..
        # selects the valid set; lexical collapse selects the poisoned decoys.
        work = Path(directory)
        anchor, selected = work / "anchor", work / "selected"
        anchor.mkdir()
        (selected / "nested").mkdir(parents=True)
        actual, _built = self.inputs(selected)
        for path in actual.values():
            (anchor / path.name).write_bytes(b"unselected same-name input\n")
        link = anchor / "via"
        link.symlink_to(selected / "nested", target_is_directory=True)
        supplied = {key: str(anchor) + "/via/../" + path.name
                    for key, path in actual.items()}
        return anchor, actual, supplied, link

    def test_parent_symlink_dotdot_selects_actual_inputs_and_failure_triplet(self):
        with tempfile.TemporaryDirectory() as directory:
            anchor, actual, supplied, _link = self.selection_inputs(directory)
            for failed in (False, True):
                with self.subTest(failed=failed):
                    raw = self.failure_serial() if failed else self.serial()
                    actual["serial"].write_bytes(raw)
                    (anchor / "serial.log").write_bytes(
                        self.serial() if failed else self.failure_serial())
                    result = self.observer.inspect_transcript(**supplied)
                    for field, path in actual.items():
                        key = "object" if field == "object_file" else field
                        self.assertEqual(result["inputs"][key],
                                         self.observer.identity(path.read_bytes()))
                        self.assertNotEqual(path.read_bytes(),
                                            (anchor / path.name).read_bytes())
                    if failed:
                        self.require_original_failure(result, self.original_failure(raw))
                        failure = result["failure_observation"]
                        self.assertIs(failure["triplet_complete"], True, failure)
                        self.assertIs(failure["inputs_retained"], True)
                        self.assertEqual(failure["observations"]["program_reported_check"], 13)
                        self.assertEqual(failure["observations"]["serial"],
                                         self.observer.identity(raw))
                    else:
                        self.assertIs(result["transcript_complete"], True, result)
                        self.assertIs(result["inputs_retained"], True)
                        self.assertEqual(result["observations"]["serial"],
                                         self.observer.identity(raw))
                    self.require_scope_false(result)
                    self.assertNotIn(str(directory), json.dumps(result))

    def test_initial_cwd_is_shared_by_all_snapshots_and_final_rechecks(self):
        with tempfile.TemporaryDirectory() as directory:
            anchor, actual, _supplied, _link = self.selection_inputs(directory)
            other = Path(directory) / "other-cwd"
            other.mkdir()
            relative = {key: "via/../" + path.name for key, path in actual.items()}
            snapshot, held = self.observer.Snapshot, []

            def capture_then_change_cwd(path, limit, **kwargs):
                item = snapshot(path, limit, **kwargs)
                held.append(item)
                if len(held) == 1:
                    os.chdir(other)
                return item

            previous = os.getcwd()
            try:
                os.chdir(anchor)
                with mock.patch.object(self.observer, "Snapshot",
                                       side_effect=capture_then_change_cwd):
                    result = self.observer.inspect_transcript(**relative)
            finally:
                os.chdir(previous)
            self.assertIs(result["transcript_complete"], True, result)
            self.assertIs(result["inputs_retained"], True)
            self.assertIs(result["sources_retained"], True)
            self.assertEqual(len(held), len(self.observer.SOURCES) + 4)
            for field, path in actual.items():
                key = "object" if field == "object_file" else field
                self.assertEqual(result["inputs"][key],
                                 self.observer.identity(path.read_bytes()))
            for item in held:
                with self.assertRaises(OSError):
                    os.fstat(item.fd)
            self.require_scope_false(result)

    def test_parent_link_retarget_preserves_first_error_and_rejects_new_inode(self):
        for failed in (False, True):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as directory:
                _anchor, actual, supplied, link = self.selection_inputs(directory)
                raw = self.failure_serial() if failed else self.serial()
                actual["serial"].write_bytes(raw)
                replacement = Path(directory) / "replacement"
                (replacement / "nested").mkdir(parents=True)
                for path in actual.values():
                    (replacement / path.name).write_bytes(path.read_bytes())
                self.assertNotEqual(actual["serial"].stat().st_ino,
                                    (replacement / "serial.log").stat().st_ino)
                parse = self.observer.parse_transcript

                def retarget_after_actual_parse(data):
                    try:
                        return parse(data)
                    finally:
                        link.unlink()
                        link.symlink_to(replacement / "nested", target_is_directory=True)

                # Real parsing and real FD/path rechecks remain in place.
                with mock.patch.object(self.observer, "parse_transcript",
                                       side_effect=retarget_after_actual_parse):
                    result = self.observer.inspect_transcript(**supplied)
                self.assertIs(result["transcript_complete"], False)
                self.assertIs(result["inputs_retained"], False)
                if failed:
                    self.require_original_failure(result, self.original_failure(raw))
                    failure = result["failure_observation"]
                    self.assertIs(failure["triplet_complete"], False)
                    self.assertIs(failure["inputs_retained"], False)
                    self.assertNotIn("observations", failure)
                    self.assertEqual(failure["retention_error"]["code"],
                                     "input_inode_or_metadata_changed")
                else:
                    self.assertEqual(result["error"]["stage"], "retention")
                    self.assertEqual(result["error"]["code"],
                                     "input_inode_or_metadata_changed")
                self.require_scope_false(result)

    def test_selected_malformed_triplets_keep_exact_diagnostic_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            _anchor, actual, supplied, _link = self.selection_inputs(directory)
            raw = self.failure_serial()
            _failed, actual_line, expected_line = raw.splitlines(keepends=True)[-3:]
            variants = (
                (raw.replace(expected_line, b""), "failure_triplet_incomplete"),
                (raw.replace(actual_line, actual_line + actual_line),
                 "failure_triplet_order_or_number"),
                (raw.replace(actual_line, actual_line.replace(b"ACTUAL", b"UNKNOWN")),
                 "failure_triplet_order_or_number"),
                (raw.replace(expected_line, expected_line.replace(
                    b"0000000000000000", b"0000000000000001")),
                 "failure_expected_value_differs"),
            )
            for bad, diagnostic in variants:
                with self.subTest(diagnostic=diagnostic, sha=PROBE.sha(bad)):
                    actual["serial"].write_bytes(bad)
                    result = self.observer.inspect_transcript(**supplied)
                    self.require_original_failure(result, self.original_failure(bad))
                    self.assertEqual(result["inputs"]["serial"],
                                     self.observer.identity(bad))
                    failure = result["failure_observation"]
                    self.assertIs(failure["triplet_complete"], False)
                    self.assertIs(failure["inputs_retained"], True)
                    self.assertIs(failure["sources_retained"], True)
                    self.assertEqual(failure["diagnostic_error"]["code"], diagnostic)
                    self.assertNotIn("observations", failure)

    def test_cli_keeps_path_spelling_in_normal_and_optimized_python(self):
        verifier = ROOT / "scripts/route_a_sosetta_userspace/verify_transcript.py"
        with tempfile.TemporaryDirectory() as directory:
            anchor, actual, _supplied, _link = self.selection_inputs(directory)
            (anchor / "final-link").symlink_to(actual["serial"])
            cases = (
                ("complete", "via/../serial.log", False, None),
                ("failure", "via/../serial.log", True, "program_reported_failure"),
                ("missing-parent", "missing/../serial.log", False,
                 "input_or_static_check_failed"),
                ("regular-parent", "serial.log/../serial.log", False,
                 "input_or_static_check_failed"),
                ("trailing-slash", "via/../serial.log/", False,
                 "input_or_static_check_failed"),
                ("trailing-dot", "via/../serial.log/.", False,
                 "input_or_static_check_failed"),
                ("final-link", "final-link", False, "input_or_static_check_failed"),
                ("empty", "", False, "input_path_invalid"),
            )
            for optimized in (False, True):
                for name, spelling, failed, error_code in cases:
                    with self.subTest(optimized=optimized, name=name):
                        raw = self.failure_serial() if failed else self.serial()
                        actual["serial"].write_bytes(raw)
                        (anchor / "serial.log").write_bytes(
                            self.serial() if failed else self.failure_serial())
                        output = Path(directory) / f"path-{optimized}-{name}.json"
                        command = [sys.executable, "-B"]
                        if optimized:
                            command.append("-O")
                        command += [
                            str(verifier), "--serial", spelling,
                            "--build-report", "via/../report.json",
                            "--object", "via/../init.o", "--program", "via/../launchd",
                            "--output", str(output)]
                        proc = subprocess.run(
                            command, cwd=anchor, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30)
                        self.assertEqual(proc.returncode, 0 if error_code is None else 1,
                                         proc.stderr)
                        self.assertEqual(proc.stderr, b"")
                        self.assertEqual(proc.stdout, output.read_bytes())
                        result = json.loads(proc.stdout)
                        self.require_scope_false(result)
                        if error_code is None:
                            self.assertIs(result["transcript_complete"], True, result)
                            self.assertEqual(result["inputs"]["serial"],
                                             self.observer.identity(raw))
                        elif failed:
                            self.require_original_failure(result, self.original_failure(raw))
                            failure = result["failure_observation"]
                            self.assertIs(failure["triplet_complete"], True, failure)
                            self.assertEqual(failure["observations"]["serial"],
                                             self.observer.identity(raw))
                        else:
                            self.assertIs(result["transcript_complete"], False)
                            self.assertEqual(result["error"]["stage"], "snapshot")
                            self.assertEqual(result["error"]["code"], error_code)
                            self.assertNotIn("failure_observation", result)
                        self.assertLessEqual(len(proc.stdout), self.observer.MAX_REPORT)
                        self.assertNotIn(str(directory).encode(), proc.stdout)


if __name__ == "__main__":
    unittest.main()
