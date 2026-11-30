"""Reject semantic faults derived from actual frozen guest traces.

Copies exist only in memory. Register and memory replies, projections and hashes
are rewritten together so rejection exercises policy, not a checksum mismatch.
These derived cases are not additional guest runs or runtime branch coverage.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from route_a_pacga_el0 import verify as verifier
from route_a_pacga_el0.x18_return import (
    bind_gate, state, fiq_endpoint, fiq_sanitized_state,
    RETURN_GATE_MODE, RETURN_TAG, PRESERVE_BIT)
from route_a_pacga_el0.watch import Watch


def sha(data):
    return hashlib.sha256(data).hexdigest()


def change_register(event, name, value):
    values = verifier.registers(event)
    values[name] = value
    names = [f"x{i}" for i in range(31)] + ["sp", "pc", "cpsr"]
    reply = struct.pack("<33QI", *(values[key] for key in names)).hex()
    event.update(raw_core_reply=reply, register_reply_chars=len(reply),
                 register_reply_sha256=sha(reply.encode()),
                 registers={key: hex(value) for key, value in values.items()})
    assert verifier.registers(event) == values


def change_memory(item, offset, value, width, saved_name=None):
    raw = bytearray(verifier.memory(item))
    raw[offset:offset + width] = value.to_bytes(width, "little")
    item["data_hex"] = raw.hex()
    cursor = 0
    for part in item["chunks"]:
        length = part["requested_bytes"]
        reply = raw[cursor:cursor + length].hex()
        part.update(response=reply, response_chars=len(reply),
                    response_sha256=sha(reply.encode()))
        cursor += length
    if saved_name is not None:
        item["saved"][saved_name] = hex(value)
    assert verifier.memory(item) == bytes(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--legacy-missing-gate", action="store_true")
    mode.add_argument("--matcher-regression", action="store_true",
                      help="test original unmatched mode-4 snapshots without qualifying the run")
    mode.add_argument("--far-regression", action="store_true",
                      help="check original FIQ entry and rejected pre gate without completing the run")
    args = parser.parse_args()
    preflight = json.loads(args.preflight.read_text())
    def load(role):
        row = preflight["files"][role]
        data = Path(row["path"]).read_bytes()
        verifier.require(sha(data) == row["sha256"] and len(data) == row["bytes"],
                         "negative-test input pin changed: " + role)
        return data
    gate = bind_gate(load("kernel"))
    build = json.loads(load("probe_build"))
    code = load("owned_init")[0x4000:0x4000 + build["code_bytes"]]
    path = args.run / "progress.json"
    original = path.read_bytes()
    progress = json.loads(original)
    out = dict(schema="route-a-x18-derived-negatives-v1",
               raw_progress_sha256=sha(original),
               preflight_sha256=sha(args.preflight.read_bytes()),
               test_source_sha256=sha(Path(__file__).read_bytes()),
               guest_replayed=False, original_receipts_modified=False,
               synthetic_mutations_are_not_runtime_branch_coverage=True,
               cases=[])
    if args.far_regression:
        verifier.require(progress["status"] == "partial" and progress["error"] ==
                         "ValueError('FIQ return gate belongs to a different saved context')",
                         "FAR regression input is not the preserved FIQ context failure")
        pending = progress["x18_gate_pending"]
        receipt = pending["receipt"]
        verifier.require(pending["active_kind"] == "fiq" and
                         len(receipt["fiq_chain"]) == 1 and
                         receipt["fiq_chain"][0]["snapshots"] == [] and
                         len(receipt["rejected_async_stops"]) == 1,
                         "FAR regression does not contain the original incomplete first FIQ")
        entry = receipt["fiq_chain"][0]["entry"]
        rejected = receipt["rejected_async_stops"][0]
        regs = verifier.registers(rejected)
        verifier.require(rejected["phase"] == "pre" and
                         regs["pc"] == int(gate["phases"]["pre"], 16),
                         "FAR regression is not the original first return gate")
        fiq_endpoint(entry, gate, verifier.registers, verifier.memory,
                     int(rejected["state"]["address"], 16), regs["x3"])
        _, _, _, _, before = state(entry["state"], verifier.memory)
        _, _, _, _, after = state(rejected["state"], verifier.memory)
        verifier.require(int(entry["state"]["saved"]["far"], 16) != 0 and
                         fiq_sanitized_state(before) == after,
                         "original raw frames do not have the exact FAR-zero transformation")
        watch = Watch.__new__(Watch)
        watch.pending = copy.deepcopy(pending)
        verifier.require(watch.matches(rejected["state"], regs),
                         "strict sanitized-FAR matcher still rejects the original raw frame")
        out.update(schema="route-a-fiq-far-regression-v1",
                   far_regression_passed=True, runtime_proof_passed=False,
                   preserved_run_status=progress["status"],
                   preserved_run_error=progress["error"],
                   entry_far=entry["state"]["saved"]["far"],
                   return_far=rejected["state"]["saved"]["far"],
                   changed_byte_offsets=[i for i in range(296) if before[i] != after[i]],
                   bound_store_pc=gate["fiq_far_sanitizer"]["store_pc"],
                   missing_phases=["policy", "common", "post"],
                   matcher_source_sha256=sha(Path(Watch.matches.__code__.co_filename).read_bytes()))
    elif args.matcher_regression:
        verifier.require(progress["status"] == "partial" and progress["error"] ==
                         "ValueError('EL0 arrived before the final-return gate completed')",
                         "matcher regression input is not the preserved mode failure")
        pending = progress["x18_gate_pending"]
        foreign = progress["foreign_x18_gate_stops"]
        verifier.require(pending["kind"] == "ordinary" and
                         pending["receipt"]["snapshots"] == [] and
                         [row["phase"] for row in foreign] == ["pre", "policy", "common"],
                         "matcher regression lacks the three original unmatched phases")
        watch = Watch.__new__(Watch)
        watch.pending = copy.deepcopy(pending)
        for row in foreign:
            regs = verifier.registers(row)
            state(row["state"], verifier.memory)
            verifier.require(regs["pc"] == int(gate["phases"][row["phase"]], 16) and
                             regs["cpsr"] & 31 == RETURN_GATE_MODE,
                             "matcher regression raw PC or mode differs")
            verifier.require(watch.matches(row["state"], regs),
                             "strict SP0 matcher still rejects the original raw state")
            out["cases"].append(dict(phase=row["phase"], pc=hex(regs["pc"]),
                                     cpsr=hex(regs["cpsr"]), mode=regs["cpsr"] & 31,
                                     strict_sp0_match=True))
        out.update(schema="route-a-x18-matcher-regression-v1",
                   matcher_regression_passed=True, runtime_proof_passed=False,
                   preserved_run_status=progress["status"],
                   preserved_run_error=progress["error"],
                   previous_matcher_required_mode=5,
                   matched_mode=RETURN_GATE_MODE,
                   matcher_source_sha256=sha(Path(Watch.matches.__code__.co_filename).read_bytes()))
    elif args.legacy_missing_gate:
        try:
            verifier.check_pacga(progress, build, code, gate)
        except ValueError as error:
            verifier.require("missing or mismatched final-return receipt" in str(error),
                             "legacy trace failed for an unexpected reason: " + str(error))
            out["cases"].append(dict(name="legacy-trace-without-flag-or-marker-observations",
                                     rejected=True, error=str(error)))
        else:
            raise ValueError("legacy trace was accepted without final-return evidence")
    else:
        baseline = verifier.check_pacga(progress, build, code, gate)
        ordinary_indices = [i for i, event in enumerate(progress["events"])
                            if event["label"] == "_owned_syscall_return"]
        ordinary = [verifier.syscall_chain(progress["events"], i, gate)
                    for i in ordinary_indices]
        verifier.require(baseline["completed_cases"] == 54 and len(ordinary) == 12,
                         "actual baseline is incomplete")
        target = next(i for i in ordinary_indices
                      if progress["events"][i]["syscall_context"]["number"] == 20 and
                      int(progress["events"][i]["syscall_context"]["after_saved"]["x18"], 16))
        case = baseline["cases"][0]
        pacga_post = case["post_event"]
        out.update(baseline_pacga_cases=54, baseline_ordinary_chains=12)
        def event(p):
            return p["events"][target]
        def snapshot(p, phase, pacga=False):
            selected = p["events"][pacga_post] if pacga else event(p)
            return next(row for row in selected["x18_return_gate"]["snapshots"]
                        if row["phase"] == phase)
        def ordinary_value(p):
            value = int(event(p)["syscall_context"]["after_saved"]["x18"], 16)
            change_register(event(p), "x18", value)
        def preserve_but_zero(p):
            row = snapshot(p, "policy")
            change_register(row, "x1", verifier.registers(row)["x1"] | (1 << PRESERVE_BIT))
        def pacga_wrong_x18(p):
            row = p["events"][pacga_post]
            change_register(row, "x18", verifier.registers(row)["x18"] ^ 1)
        def pacga_wrong_other_frame_register(p):
            for phase in ("pre", "common"):
                item = snapshot(p, phase, True)["state"]
                value = int(item["saved"]["x19"], 16) ^ 1
                change_memory(item, 8 + 19 * 8, value, 8, "x19")
        def missing_flag(p):
            event(p)["x18_return_gate"]["snapshots"].pop(1)
        def duplicate_phase(p):
            rows = event(p)["x18_return_gate"]["snapshots"]
            rows.insert(1, copy.deepcopy(rows[1]))
        def wrong_frame_sp(p):
            row = snapshot(p, "common")
            change_register(row, "sp", verifier.registers(row)["sp"] + 16)
        def leaked_marker(p):
            change_memory(snapshot(p, "common", True)["state"], 276, RETURN_TAG, 4)
        def ordinary_marker(p):
            change_memory(snapshot(p, "pre")["state"], 276, RETURN_TAG, 4)
        def entry_marker(p):
            index = event(p)["syscall_context"]["inputs"]["entry_event_index"]
            change_memory(p["events"][index]["actual_saved_state"], 276, RETURN_TAG, 4)
        cases = [
            ("flag-zero-nonzero-ordinary-x18", False, ordinary_value),
            ("flag-one-incorrectly-cleared-x18", False, preserve_but_zero),
            ("PACGA-wrong-final-x18", True, pacga_wrong_x18),
            ("PACGA-wrong-non-x18-saved-GPR", True, pacga_wrong_other_frame_register),
            ("missing-policy-unknown-flag", False, missing_flag),
            ("duplicate-policy-phase", False, duplicate_phase),
            ("different-final-frame-SP", False, wrong_frame_sp),
            ("PACGA-marker-not-consumed", True, leaked_marker),
            ("ordinary-return-inherited-marker", False, ordinary_marker),
            ("ordinary-entry-marker-leak", False, entry_marker),
        ]
        fiq_cases = [row for row in baseline["cases"]
                     if row["x18_return_policy"]["fiq_return_count"]]
        out["baseline_fiq_returns"] = baseline["observed_fiq_return_count"]
        out["runtime_fiq_branch_observed"] = bool(fiq_cases)
        out["derived_fiq_mutations"] = 0
        if fiq_cases:
            fiq_post = fiq_cases[0]["post_event"]
            def fiq_receipt(p):
                return p["events"][fiq_post]["x18_return_gate"]
            def missing_fiq_entry(p):
                del fiq_receipt(p)["fiq_chain"][0]["entry"]
            def wrong_first_saved_x18(p):
                item = fiq_receipt(p)["fiq_chain"][0]["entry"]["state"]
                change_memory(item, 8 + 18 * 8, int(item["saved"]["x18"], 16) ^ 1, 8, "x18")
            def fiq_marker_leak(p):
                row = fiq_receipt(p)["fiq_chain"][0]
                for item in [row["entry"]["state"]] + [e["state"] for e in row["snapshots"]]:
                    change_memory(item, 276, RETURN_TAG, 4)
            def missing_async_guard(p):
                fiq_receipt(p)["async_armed_watches"].pop()
            def nonzero_sanitized_far(p):
                for event in fiq_receipt(p)["fiq_chain"][0]["snapshots"]:
                    change_memory(event["state"], 280, 1, 8, "far")
            extra = [
                ("FIQ-missing-actual-entry", True, missing_fiq_entry),
                ("FIQ-wrong-first-saved-x18", True, wrong_first_saved_x18),
                ("FIQ-inherited-marker", True, fiq_marker_leak),
                ("FIQ-missing-unknown-exception-guard", True, missing_async_guard),
                ("FIQ-nonzero-sanitized-FAR", True, nonzero_sanitized_far),
            ]
            original_fiq = fiq_receipt(progress)["fiq_chain"][0]
            original_policy = original_fiq["snapshots"][1]
            if (int(original_fiq["entry"]["state"]["saved"]["x18"], 16) and
                    not verifier.registers(original_policy)["x1"] & (1 << PRESERVE_BIT)):
                def fiq_wrong_preserve(p):
                    row = fiq_receipt(p)["fiq_chain"][0]["snapshots"][1]
                    change_register(row, "x1", verifier.registers(row)["x1"] | (1 << PRESERVE_BIT))
                extra.append(("FIQ-flag-one-incorrectly-cleared-x18", True, fiq_wrong_preserve))
            out["derived_fiq_mutations"] = len(extra)
            cases.extend(extra)
        for name, is_pacga, mutate in cases:
            changed = copy.deepcopy(progress)
            mutate(changed)
            try:
                if is_pacga:
                    verifier.check_pacga(changed, build, code, gate)
                else:
                    verifier.syscall_chain(changed["events"], target, gate)
            except ValueError as error:
                out["cases"].append(dict(name=name, rejected=True, error=str(error)))
            else:
                raise ValueError("semantic fault was accepted: " + name)
    verifier.require(path.read_bytes() == original, "original trace changed")
    if not args.matcher_regression and not args.far_regression:
        out["negative_test_suite_passed"] = True
    with args.output.open("x") as stream:
        stream.write(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
