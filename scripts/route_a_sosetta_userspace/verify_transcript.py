#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read an owned Sosetta PID1 transcript; never execute or qualify a guest.

The marker grammar comes from the adjacent route_a_init.S. A complete transcript
is a bounded statement about those bytes and the supplied static input, not proof
of an exception path, scheduling, pthread registration, or macOS execution.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILD_SPEC = importlib.util.spec_from_file_location(
    "owned_sosetta_transcript_build", HERE / "build.py")
BUILD = importlib.util.module_from_spec(BUILD_SPEC)
BUILD_SPEC.loader.exec_module(BUILD)

MAX_SERIAL = 16 * 1024 * 1024
MAX_BUILD_REPORT = 1024 * 1024
MAX_PROGRAM = 1024 * 1024
MAX_RECORDS = 256
MAX_REPORT = 128 * 1024
SCHEMA = "route-a-owned-sosetta-transcript-v1"
SOURCES = {
    "verifier": Path(__file__),
    "builder": HERE / "build.py",
    "assembly": HERE / "route_a_init.S",
    "static_writer": HERE.parent / "route_a_userspace_init/build_static_macho.py",
    "static_verifier": HERE.parent / "route_a_userspace_init/verify_static_macho.py",
}
SCOPE_FALSE = (
    "guest_executed", "full_xnu_runtime_verified", "os_boot_verified",
    "production_sosetta_trap_verified", "scheduler_context_switch_verified",
    "pthread_registration_verified", "apple_userspace_verified",
    "macos_boot_verified", "physical_device_executed",
    "kernel_root_runtime_binding_verified",
)
# Exact string literals emitted by the fixed adjacent source. Numeric values are
# checked below; counting encoded sites or seeing a marker does not prove a trap.
LITERALS = (
    b"ROUTE_A_OWN_INIT_EL0 getpid=0x",
    b"ROUTE_A_SOSETTA_EL0_BEGIN checks=18\n",
    b"ROUTE_A_SOSETTA_SELECT_BEGIN\n",
    b"ROUTE_A_SOSETTA_SELECT_RETURN\n",
    b"ROUTE_A_SOSETTA_EL0_COMPLETED checks=0x",
    b"ROUTE_A_SOSETTA_EL0_FAILED check=0x",
    b"ROUTE_A_SOSETTA_EL0_ACTUAL value=0x",
    b"ROUTE_A_SOSETTA_EL0_EXPECTED value=0x",
    b"ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x",
    b"ROUTE_A_OWN_INIT console_open_errno=0x",
    b"ROUTE_A_OWN_INIT select_errno=0x",
    b"ROUTE_A_OWN_INIT getpid_errno=0x",
)
START = b"ROUTE_A_OWN_INIT_EL0 getpid=0x0000000000000001"
BEGIN = b"ROUTE_A_SOSETTA_EL0_BEGIN checks=18"
SELECT_BEGIN = b"ROUTE_A_SOSETTA_SELECT_BEGIN"
SELECT_RETURN = b"ROUTE_A_SOSETTA_SELECT_RETURN"
COMPLETE = b"ROUTE_A_SOSETTA_EL0_COMPLETED checks=0x0000000000000012"
HEARTBEAT = b"ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001"
ORDERED = (START, BEGIN, SELECT_BEGIN, SELECT_RETURN, COMPLETE)
ORDER_NAMES = ("pid1", "begin", "select_begin", "select_return", "completed")
OPEN_ERROR = re.compile(rb"ROUTE_A_OWN_INIT console_open_errno=0x([0-9a-f]{16})")
PREFIXES = (b"ROUTE_A_OWN_INIT", b"ROUTE_A_SOSETTA_")
FAILURE_PREFIXES = (
    b"ROUTE_A_SOSETTA_EL0_FAILED", b"ROUTE_A_SOSETTA_EL0_ACTUAL",
    b"ROUTE_A_SOSETTA_EL0_EXPECTED", b"ROUTE_A_OWN_INIT select_errno=",
    b"ROUTE_A_OWN_INIT getpid_errno=",
)


class TranscriptError(ValueError):
    def __init__(self, code, location=None):
        super().__init__(code)
        self.code = code
        self.location = location


def require(condition, code, location=None):
    if not condition:
        raise TranscriptError(code, location)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def same_json(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False)


def json_object(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate_json_key")
            result[key] = value
        return result

    def constant(_value):
        raise TranscriptError("nonfinite_json_number")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=constant)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise TranscriptError("invalid_build_report_json") from exc
    require(type(value) is dict, "build_report_not_object")
    return value


class Snapshot:
    """One owned read-only descriptor, retained until all final rereads finish."""
    def __init__(self, path, limit):
        self.path = Path(os.path.abspath(os.fspath(path)))
        self.fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            self.before = os.fstat(self.fd)
            require(stat.S_ISREG(self.before.st_mode), "input_not_regular")
            require(0 < self.before.st_size <= limit, "input_size_out_of_range")
            self.limit = limit
            self.raw = self._read()
            self.digest = identity(self.raw)
            self.recheck()
        except BaseException:
            os.close(self.fd)
            raise

    @staticmethod
    def key(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    def _read(self):
        os.lseek(self.fd, 0, os.SEEK_SET)
        chunks = []
        remaining = self.limit + 1
        while remaining:
            chunk = os.read(self.fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        require(0 < len(raw) <= self.limit, "input_size_out_of_range")
        return raw

    def recheck(self):
        current = os.stat(self.path, follow_symlinks=False)
        require(stat.S_ISREG(current.st_mode), "input_not_regular")
        require(self.key(current) == self.key(self.before) ==
                self.key(os.fstat(self.fd)), "input_inode_or_metadata_changed")
        require(self._read() == self.raw, "input_bytes_changed")
        require(self.key(os.fstat(self.fd)) == self.key(self.before) ==
                self.key(os.stat(self.path, follow_symlinks=False)),
                "input_inode_or_metadata_changed")

    def close(self):
        os.close(self.fd)


def parse_transcript(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_SERIAL,
            "serial_size_out_of_range")
    require(raw.endswith(b"\n"), "truncated_serial")
    stage = 0
    heartbeats = 0
    console_errno = None
    records = []
    # LF is the physical boundary. Permit exactly one transport CR immediately
    # before LF; never split arbitrary Unicode separators or normalize payload.
    for physical_line, framed in enumerate(raw.split(b"\n")[:-1], 1):
        payload = framed[:-1] if framed.endswith(b"\r") else framed
        if not any(prefix in payload for prefix in PREFIXES):
            continue
        location = {
            "physical_line": physical_line, "record_index": len(records),
            "line": identity(framed + b"\n"), "payload": identity(payload),
        }
        require(len(records) < MAX_RECORDS, "too_many_owned_records", location)
        require(any(payload.startswith(prefix) for prefix in PREFIXES),
                "marker_not_at_line_start", location)
        require(all(0x20 <= byte <= 0x7e for byte in payload),
                "noncanonical_marker_bytes", location)
        require(not payload.startswith(FAILURE_PREFIXES),
                "program_reported_failure", location)
        open_error = OPEN_ERROR.fullmatch(payload)
        if open_error:
            require(stage == 1 and console_errno is None,
                    "console_fallback_out_of_order", location)
            console_errno = int(open_error[1], 16)
            require(console_errno != 0, "zero_console_failure_errno", location)
            kind = "console_open_fallback"
        elif stage < len(ORDERED) and payload == ORDERED[stage]:
            kind = ORDER_NAMES[stage]
            stage += 1
        elif stage == len(ORDERED) and payload == HEARTBEAT:
            heartbeats += 1
            kind = "heartbeat"
        else:
            raise TranscriptError("unexpected_or_out_of_order_marker", location)
        records.append({"kind": kind, **location})
    require(stage == len(ORDERED), "incomplete_owned_transcript")
    require(heartbeats > 0, "missing_post_completion_heartbeat")
    return {
        "program_reported_pid": 1,
        "program_reported_check_count": 18,
        "post_completion_heartbeats": heartbeats,
        "console_open_fallback_reported": console_errno is not None,
        "console_open_errno": console_errno,
        "records": records,
        "serial": identity(raw),
        "physical_lf_count": raw.count(b"\n"),
        "marker_identity_convention": (
            "line includes original LF/optional CR; payload excludes LF and one terminal CR"),
    }


def inspect_transcript(*, serial, build_report, object_file, program):
    report = {
        "schema": SCHEMA, "status": "failed", "transcript_complete": False,
        "inputs_retained": False, "sources_retained": False,
        "static_object_to_program_replayed": False,
        "compiler_identity_rechecked": False, "assembly_executed": False,
        **dict.fromkeys(SCOPE_FALSE, False),
    }
    stage = "snapshot"
    try:
        with ExitStack() as stack:
            def read(path, limit):
                item = Snapshot(path, limit)
                stack.callback(item.close)
                return item

            sources = {key: read(path, MAX_PROGRAM)
                       for key, path in SOURCES.items()}
            inputs = {
                "serial": read(serial, MAX_SERIAL),
                "build_report": read(build_report, MAX_BUILD_REPORT),
                "object": read(object_file, MAX_PROGRAM),
                "program": read(program, MAX_PROGRAM),
            }
            report["sources"] = {
                key: {"path": str(path.relative_to(ROOT)),
                      **sources[key].digest}
                for key, path in SOURCES.items()
            }
            report["inputs"] = {key: item.digest for key, item in inputs.items()}
            stage = "build_report"
            built = json_object(inputs["build_report"].raw)
            require(built.get("schema") == "route-a-owned-sosetta-init-build-v1",
                    "build_schema_differs")
            require(built.get("build_verified") is True, "build_not_verified")
            for key in ("guest_executed", "full_xnu_runtime_verified",
                        "apple_userspace_verified", "physical_device_executed"):
                require(built.get(key) is False, "build_scope_differs")
            require(type(built.get("expected_runtime_checks")) is int and
                    built["expected_runtime_checks"] == 18,
                    "build_check_count_differs")
            require(built.get("source") == str(SOURCES["assembly"].relative_to(ROOT)),
                    "build_source_path_differs")
            for field, source in (
                    ("source_sha256", "assembly"), ("builder_sha256", "builder"),
                    ("static_writer_sha256", "static_writer"),
                    ("static_verifier_sha256", "static_verifier")):
                require(built.get(field) == sources[source].digest["sha256"],
                        "build_source_identity_differs")
            require(same_json(built.get("negative_integrity_checks"),
                              ["code", "padding", "signature-hash"]),
                    "build_static_checks_differ")
            stage = "static_program"
            raw_object = inputs["object"].raw
            raw_program = inputs["program"].raw
            payload, code_size = BUILD.text_from_object(raw_object)
            audit = BUILD.audit_probe_code(payload[:code_size])
            require(same_json(built.get("instruction_audit"), audit),
                    "build_instruction_audit_differs")
            for literal in LITERALS:
                require(payload.count(literal) == 1, "owned_marker_literal_differs")
            replayed, artifact = BUILD.build(raw_object, BUILD.IDENTIFIER)
            require(replayed == raw_program, "object_to_program_bytes_differ")
            artifact.update({"object_sha256": identity(raw_object)["sha256"],
                             **inputs["program"].digest})
            require(same_json(built.get("artifact"), artifact),
                    "build_artifact_differs")
            verified = BUILD.verify(raw_program)
            require(same_json(built.get("verification"), verified),
                    "build_verification_differs")
            stage = "transcript"
            observed = parse_transcript(inputs["serial"].raw)
            # Do not publish a child success before the final open-FD and path
            # observations; same bytes at a substituted inode are not retention.
            stage = "retention"
            for item in (*sources.values(), *inputs.values()):
                item.recheck()
            finished = dict(
                report, status="complete", transcript_complete=True,
                inputs_retained=True, sources_retained=True,
                static_object_to_program_replayed=True, observations=observed,
                retention_scope="held read-only FDs and current paths, same inode/metadata/bytes",
                build_provenance_scope=(
                    "current public source hashes match the supplied build declaration; "
                    "object-to-program replay and page seals rechecked, assembler not rerun"),
            )
            require(len((json.dumps(finished, sort_keys=True, indent=2,
                                    allow_nan=False) + "\n").encode()) <= MAX_REPORT,
                    "report_size_exceeded")
            report = finished
    except (TranscriptError, OSError, ValueError, TypeError, KeyError,
            OverflowError, RecursionError, struct.error) as exc:
        report.update(status="failed", transcript_complete=False,
                      inputs_retained=False, sources_retained=False,
                      static_object_to_program_replayed=False)
        report["error"] = {
            "stage": stage,
            "code": exc.code if isinstance(exc, TranscriptError) else "input_or_static_check_failed",
            "exception_type": type(exc).__name__,
        }
        if isinstance(exc, TranscriptError) and exc.location is not None:
            report["error"]["location"] = exc.location
        if isinstance(exc, OSError):
            report["error"]["errno"] = exc.errno
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", type=Path, required=True)
    parser.add_argument("--build-report", type=Path, required=True)
    parser.add_argument("--object", type=Path, required=True, dest="object_file")
    parser.add_argument("--program", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    target = args.output.parent.resolve() / args.output.name
    require(not target.is_relative_to(ROOT), "report_must_be_outside_repository")
    # O_EXCL preserves all existing files, including the selected inputs.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        report = inspect_transcript(serial=args.serial, build_report=args.build_report,
                                    object_file=args.object_file, program=args.program)
        encoded = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        require(len(encoded) <= MAX_REPORT, "report_size_exceeded")
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(encoded)
        print(encoded.decode(), end="")
    finally:
        os.close(fd)
    return 0 if report["transcript_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
