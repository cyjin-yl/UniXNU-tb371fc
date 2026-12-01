#!/usr/bin/env python3
"""Seal a bounded actual owned namespace-zero syscall-38 QEMU observation.

The raw predicate is deliberately separate from this actual-run/input binding.
This does not qualify original Apple userspace or close the whole A01 gate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from route_a_ordinary_return import verify_successful_ordinary_return
from route_a_pacga_el0.verify import (
    file_pin, registers, memory, saved_state, syscall_chain)
from route_a_pacga_el0.x18_return import bind_gate
from route_a_syscall38.runtime_contract import (
    bind_contract, CODE_BYTES, RETURN_OFFSETS, ORDINARY_SEQUENCE, require, sha)
from route_a_syscall38.runtime_check import verify_dispatch, complete_read

INPUT_ROLES = ("kernel", "native", "owned_init", "probe_build", "static_binding", "root_report", "pin_file")
BASE_COMMIT = "ed88e7de5f7cca61d2758b7b4898e3ec62b5680c"
ROOT_UUID = "93995dd8-4ef1-4d81-b4cf-e55a3784f96a"


def bind_run(preflight, progress, report, run):
    files = preflight["files"]
    require(set(progress["input_identities"]) == set(INPUT_ROLES),
            "unexpected actual observer input inventory")
    for role, identity in progress["input_identities"].items():
        require(identity == {key: files[role][key] for key in ("path", "sha256")},
                "observer belongs to another frozen input: " + role)
    require(progress["observer_sha256"] == files["observer"]["sha256"],
            "a different observer produced the trace")
    require(progress["clock_mode"] == "instruction-4ns" and
            progress["full_apple_userspace_claimed"] is False,
            "observer execution scope changed")
    for role in ("kernel", "loaded_image", "loader_report", "seed",
                 "root_image", "trust_cache", "owner_manifest"):
        row = files[role]
        expected = dict(path=row["path"], size=row["bytes"], sha256=row["sha256"])
        require([value for value in report["inputs"] if value["path"] == row["path"]] == [expected],
                "adapter belongs to another frozen input: " + role)
    qemu = files["qemu"]
    require(report["tools"]["qemu"]["resolved_binary"] ==
            dict(path=qemu["path"], size=qemu["bytes"], sha256=qemu["sha256"]) and
            qemu["sha256"] == "a8122d00b3148e967674a816f71ea55faf1c7fd024f3f327f45af35b7b10b3eb",
            "different actual QEMU binary")
    require(report["adapter"]["path"] == files["adapter"]["path"] and
            report["adapter"]["sha256"] == files["adapter"]["sha256"] and
            report["adapter"]["unchanged"] is True, "fileset adapter changed")
    require([item["name"] for item in report["qemu"]["firmware_payloads"]] ==
            ["TrustCache", "OwnerRootManifest"], "unexpected firmware payload inventory")
    for name, role in (("TrustCache", "trust_cache"), ("OwnerRootManifest", "owner_manifest")):
        found = [value for value in report["qemu"]["firmware_payloads"] if value["name"] == name]
        row = files[role]
        require(len(found) == 1 and {key: found[0][key] for key in ("path", "size", "sha256")} ==
                dict(path=row["path"], size=row["bytes"], sha256=row["sha256"]),
                "different actual firmware payload: " + name)
    for name in ("progress.json", "serial.log"):
        path = run / name
        pin = file_pin(path)
        require([value for value in report["outputs"] if value["path"] == str(path)] ==
                [dict(path=str(path), size=pin["bytes"], sha256=pin["sha256"])],
                "raw evidence belongs to another adapter run: " + name)
    argv = report["qemu"]["argv"]
    require(argv.count("-m") == 1 and argv[argv.index("-m") + 1] == "896" and
            report["qemu"]["timeout_seconds"] == 300 and
            report["qemu"]["network_devices"] == [],
            "actual guest memory/time/network bounds differ")


def check_static_generation(files):
    root = json.loads(Path(files["root_report"]["path"]).read_text())
    require(root["status"] == "static-inputs-ready" and root["generation"] == 5 and
            root["root"]["volume_uuid"] == ROOT_UUID and
            root["source_generations_unchanged"] is True and
            root["guest_executed"] is False,
            "the separately signed static generation was relabeled or changed")
    for role, row in (("root_image", root["root"]["image"]),
                      ("trust_cache", root["engineering"]["input"]),
                      ("owner_manifest", root["policy"]["files"]["signed/manifest.bin"])):
        require(files[role] == row, "actual run does not use the independently prepared gen5: " + role)
    verification = root["policy"]["verification"]
    require(verification["generation"] == 5 and verification["blocks_verified"] == 16384 and
            verification["real_c_signature_and_block_verification"] is True and
            verification["host_only"] is True and root["policy"]["minimum_generation_6_rejected"] is True,
            "fresh input lacks its separate full C verification")
    binding = json.loads(Path(files["static_binding"]["path"]).read_text())
    require(binding["passed"] is True and binding["actual_xnu_dispatch_verified"] is False and
            binding["runtime_sysent_materialization_verified"] is False,
            "static fileset binding was relabeled as execution")
    for role in ("kernel", "native", "loaded_image", "loader_report"):
        require(files[role] == binding["inputs"][role], "static binding belongs to another input: " + role)


def seal(preflight, progress, report, serial, run):
    files = preflight["files"]
    bind_run(preflight, progress, report, run)
    check_static_generation(files)
    kernel = Path(files["kernel"]["path"]).read_bytes()
    init = Path(files["owned_init"]["path"]).read_bytes()
    contract, gate = bind_contract(kernel, init), bind_gate(kernel)
    code = init[0x4000:0x4000 + CODE_BYTES]
    require(progress["dispatch_contract"] == contract and progress["x18_gate_contract"] == gate and
            progress["x18_gate_pending"] is None, "bound contract or gate completion differs")
    require(progress["status"] == "actual-checkpoints-and-stopped-registers-captured" and
            progress.get("bounded_capture_complete") is True and "error" not in progress,
            "observer did not complete its bounded capture")
    require(all(progress[name] is True for name in
            ("observer_unchanged", "owned_init_input_unchanged", "pinned_inputs_unchanged")) and
            progress["guest_bytes_modified"] is False, "actual observed inputs changed")
    require(report["input_recheck"] == {"unchanged": True, "changed_paths": []} and
            report["adapter_inputs_unchanged"] is True, "adapter input changes")
    require(report["machine"] == "tb371fc" and report["qemu"]["clock_mode"] == "instruction-4ns" and
            report["qemu_kernel_entry_executed"] is True,
            "actual TB371FC entry was not observed")
    require(report["qemu"]["reaped"] is True and report["qemu"]["exit_code"] == 0,
            "owned QEMU was not reaped normally")
    require(report["status"] == "failed" and
            report["qemu"]["stop_reason"] == "debugger-snapshot-incomplete" and
            report["os_boot_verified"] is False, "generic full-OS status was relabeled")
    require(not any(e["label"] in ("timed-interrupt", "unexpected-stop", "_DebuggerTrapWithState")
                    for e in progress["events"]), "unexpected terminal stop or panic")
    storage, = report["qemu"]["storage_devices"]
    root = files["root_image"]
    require(storage["read_only"] is True and storage["lun"] == 0 and storage["bus"] == "ufs0" and
            {key: storage[key] for key in ("path", "size", "sha256")} ==
            dict(path=root["path"], size=root["bytes"], sha256=root["sha256"]),
            "different actual read-only UFS root")
    result = verify_dispatch(progress, contract, gate, code)
    base = int(result["code_base"], 16)
    returns = [(i, e) for i, e in enumerate(progress["events"]) if e["label"] == "_owned_syscall_return"]
    raw_sequence = tuple(registers(e)["x16"] for _, e in returns)
    require(raw_sequence == ORDINARY_SEQUENCE and
            tuple(e["syscall_context"]["number"] for _, e in returns) == raw_sequence and
            progress["owned_sequence"] == list(ORDINARY_SEQUENCE) and
            progress["events"][-1] is returns[-1][1],
            "actual owned syscall/continuation sequence differs")
    successful = []
    for index, event in returns:
        actual = registers(event)
        number = actual["x16"]
        require(actual["pc"] - base in RETURN_OFFSETS[number], "ordinary return leaves the signed owned code")
        complete_read(event["owned_init_el0_verification"]["code"], base, code)
        if number == 38:
            require(index == result["events"]["el0"], "another error return replaced the dispatch chain")
            continue
        chain = syscall_chain(progress["events"], index, gate)
        helper = progress["events"][chain["helper_return_event"]]
        prepared, cpsr = saved_state(helper["after_return_state"])
        chain["complete_return_check"] = verify_successful_ordinary_return(
            prepared, cpsr, actual, preserve_x18=chain["x18_return_policy"]["preservation_flag"])
        entry = registers(progress["events"][chain["entry_event"]])
        require(entry["x1"] == int(result["kernel_thread"], 16),
                "ordinary continuation belongs to another kernel thread")
        if number == 20:
            require(actual["x0"] == 1, "actual owned process is not PID 1")
        if number == 93:
            require(actual["x0"] == 0, "actual select continuation did not succeed")
        if number == 4:
            saved, _ = saved_state(progress["events"][chain["entry_event"]]["actual_saved_state"])
            require(actual["x0"] == saved["x2"] > 0,
                    "bounded console write did not consume the actual requested bytes")
        successful.append(chain)
    normalized = serial.replace(b"\r", b"")
    marker = b"ROUTE_A_OWN_SYSCALL38 returned_errno=0x000000000000002d\n"
    heartbeat = b"ROUTE_A_OWN_INIT_HEARTBEAT getpid=0x0000000000000001\n"
    require(normalized.count(marker) == 1 and heartbeat in normalized.split(marker, 1)[1] and
            b"ROUTE_A_OWN_SYSCALL38 state_mismatch" not in normalized,
            "owned error-return and subsequent PID 1 heartbeat were not both printed")
    result.update(schema="route-a-owned-syscall38-actual-proof-v1", passed=True,
        actual_xnu_dispatch_verified=True, successful_ordinary_return_chains=successful,
        ordinary_sequence=list(ORDINARY_SEQUENCE), owner_generation=5, root_uuid=ROOT_UUID,
        x18_gate_contract=gate, dispatch_contract=contract,
        observer_sha256=progress["observer_sha256"],
        progress=file_pin(run / "progress.json"), generic_report=file_pin(run / "report.json"),
        generic_debugger_endpoint_still_failed=True, full_original_apple_userspace=False,
        physical_hardware=False, a01_closed=False)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", type=Path, required=True)
    parser.add_argument("--preflight-sha256", required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = args.preflight.read_bytes()
    require(sha(raw) == args.preflight_sha256, "preflight was not frozen")
    preflight = json.loads(raw)
    require(preflight["schema"] == "route-a-owned-syscall38-runtime-inputs-v1" and
            preflight["base_commit"] == BASE_COMMIT and
            preflight["guest_started_at_creation"] is False and
            preflight["raw_trace_sealer_fixed_before_guest"] is True,
            "not an independently frozen new runtime generation")
    for role, row in preflight["files"].items():
        path = Path(row["path"])
        require(path.is_absolute() and path.is_file() and not path.is_symlink(),
                "frozen input is not an absolute regular file: " + role)
        actual = file_pin(path)
        require(actual["sha256"] == row["sha256"] and actual["bytes"] == row["bytes"],
                "input changed after freezing: " + role)
    require(preflight["files"]["sealer"]["sha256"] == sha(Path(__file__).read_bytes()),
            "sealer changed after the input freeze")
    source = Path(preflight["source_root"]).resolve(strict=True)
    require(Path(__file__).resolve() == source / "scripts/route_a_syscall38/seal.py",
            "sealer does not belong to the frozen runtime source")
    python_sources = {str(p.relative_to(source)) for p in source.rglob("*.py") if p.is_file()}
    require(python_sources == set(preflight["python_sources"]),
            "Python source inventory changed after freezing")
    for relative in python_sources:
        require(preflight["files"]["source:" + relative]["path"] == str(source / relative),
                "Python import source is not frozen: " + relative)
    run = args.run.resolve(strict=True)
    require(str(run) == preflight["run_directory"], "run directory differs from the frozen invocation")
    progress = json.loads((run / "progress.json").read_text())
    report = json.loads((run / "report.json").read_text())
    result = seal(preflight, progress, report, (run / "serial.log").read_bytes(), run)
    result["preflight_sha256"] = args.preflight_sha256
    with args.output.open("x") as output:
        output.write(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(passed=True, syscall=38, namespace=0, errno=45,
        proof=file_pin(args.output), full_original_apple_userspace=False, a01_closed=False)))


if __name__ == "__main__":
    main()
