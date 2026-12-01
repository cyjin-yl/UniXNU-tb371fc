#!/usr/bin/env python3
"""Bind a new additional-observation generation and retain the old full run contract."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from route_a_commpage.contract import (
    BASE_COMMIT, BASE_TREE, BASE_OBSERVER_SHA256, BASE_SEALER_SHA256,
    bind_contract, require, sha)
from route_a_commpage.verify import verify_observations
from route_a_pacga_el0.verify import file_pin
from route_a_pacga_el0.x18_return import bind_gate
from route_a_syscall38.runtime_contract import bind_contract as bind_dispatch, CODE_BYTES
from route_a_syscall38.seal import seal as seal_original_run

SOURCE_NAMES = ("route_a_commpage/observe.py", "route_a_commpage/capture.py",
                "route_a_commpage/contract.py", "route_a_syscall38/observe.py")


def validate_generation(preflight):
    """New main/source generation; the old CLI's ed88 constraint is not rewritten."""
    require(preflight["schema"] == "route-a-owned-commpage-runtime-inputs-v1" and
            preflight["base_commit"] == BASE_COMMIT and preflight["base_tree"] == BASE_TREE and
            preflight["guest_started_at_creation"] is False and
            preflight["raw_trace_sealer_fixed_before_guest"] is True,
            "not an independently frozen current commpage generation")
    execution_id = preflight["execution_id"]
    require(isinstance(execution_id, str) and str(uuid.UUID(execution_id)) == execution_id,
            "invalid independently frozen execution id")
    files = preflight["files"]
    source = Path(preflight["source_root"])
    require(files["observer"]["sha256"] == BASE_OBSERVER_SHA256 and
            files["observer"]["path"] == str(source / "scripts/route_a_syscall38/observe.py") and
            files["source:scripts/route_a_syscall38/seal.py"]["sha256"] == BASE_SEALER_SHA256,
            "old complete observation/sealing source changed")
    require(files["sealer"]["path"] == str(source / "scripts/route_a_commpage/seal.py") and
            files["commpage_observer"]["path"] == str(source / "scripts/route_a_commpage/observe.py"),
            "new entry point or sealer does not belong to its frozen source")
    argv = preflight["observer_script_argv"]
    require(isinstance(argv, list) and all(isinstance(v, str) for v in argv) and
            argv[0] == files["commpage_observer"]["path"] and
            argv.count("--commpage-input-pins") == 1 and argv.count("--observer-input-pins") == 1 and
            argv.count("--output") == 1 and
            argv[argv.index("--commpage-input-pins") + 1] == files["commpage_pin_file"]["path"] and
            argv[argv.index("--observer-input-pins") + 1] == files["pin_file"]["path"] and
            argv[argv.index("--output") + 1] == preflight["run_directory"],
            "different new observer invocation")


def validate_binding(preflight, progress, contract):
    validate_generation(preflight)
    files, source = preflight["files"], Path(preflight["source_root"]) / "scripts"
    binding = progress["commpage_observation"]
    require(binding["schema"] == "route-a-commpage-observer-binding-v1" and
            binding["base_commit"] == BASE_COMMIT and binding["execution_id"] == preflight["execution_id"] and
            binding["contract"] == contract and binding["guest_bytes_modified"] is False and
            binding["source_unchanged"] is True and binding["additional_inputs_unchanged"] is True,
            "new observation provenance or immutable-input checks differ")
    require(binding["invocation_argv"] == preflight["observer_script_argv"] and
            binding["python_invocation"] == preflight["python_invocation"],
            "different executed observer or interpreter invocation")
    input_roles = dict(kernel="kernel", dyld="original_dyld",
                       observer_inputs="pin_file", pin_file="commpage_pin_file")
    require(binding["input_identities"] == {key: files[role] for key, role in input_roles.items()},
            "additional hook used different input files")
    expected_sources = {name: files["source:scripts/" + name] for name in SOURCE_NAMES}
    require(binding["source_identities"] == expected_sources and
            all(row["path"] == str(source / name) for name, row in expected_sources.items()),
            "different additional or original observer source")
    found = [dict(phase=e["commpage_snapshot"]["phase"],
                  pc=e["commpage_snapshot"]["context"]["pc"],
                  status=e["commpage_snapshot"]["status"])
             for e in progress["events"] if "commpage_snapshot" in e]
    require(binding["captures"] == found and len(found) == 2,
            "additional summary differs from the raw stop inventory")


def seal(preflight, progress, report, serial, run):
    files = preflight["files"]
    kernel = Path(files["kernel"]["path"]).read_bytes()
    init = Path(files["owned_init"]["path"]).read_bytes()
    dyld = Path(files["original_dyld"]["path"]).read_bytes()
    contract = bind_contract(kernel, dyld)
    validate_binding(preflight, progress, contract)
    # This is the original complete run predicate, not its historical CLI.
    # Its source and all new inputs are independently frozen above and in main.
    original = seal_original_run(preflight, progress, report, serial, run)
    raw = verify_observations(progress, bind_dispatch(kernel, init), bind_gate(kernel),
        init[0x4000:0x4000 + CODE_BYTES], preflight["execution_id"])
    raw.update(schema="route-a-owned-commpage-actual-observation-v1", passed=True,
        debugger_virtual_bytes_observed=True, static_contract=contract,
        actual_xnu_dispatch_verified=original["actual_xnu_dispatch_verified"],
        original_full_run_contract=original, observer_source=files["commpage_observer"],
        base_commit=BASE_COMMIT, base_tree=BASE_TREE, reused_owner_generation=5,
        fresh_owned_init_built=False, root_generation_changed=False,
        physical_hardware=False, generic_debugger_endpoint_still_failed=True)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", type=Path, required=True)
    parser.add_argument("--preflight-sha256", required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = args.preflight.read_bytes()
    require(sha(data) == args.preflight_sha256, "new preflight was not independently frozen")
    preflight = json.loads(data)
    validate_generation(preflight)
    for role, row in preflight["files"].items():
        path = Path(row["path"])
        require(path.is_absolute() and path.is_file() and not path.is_symlink() and
                path.resolve(strict=True) == path, "frozen input is not a canonical regular file: " + role)
        actual = file_pin(path)
        require(actual["sha256"] == row["sha256"] and actual["bytes"] == row["bytes"],
                "new frozen input changed: " + role)
    source = Path(preflight["source_root"]).resolve(strict=True)
    require(Path(__file__).resolve() == source / "scripts/route_a_commpage/seal.py" and
            preflight["files"]["sealer"]["sha256"] == sha(Path(__file__).read_bytes()),
            "new sealer differs from its frozen source")
    python_sources = {str(p.relative_to(source)) for p in source.rglob("*.py") if p.is_file()}
    require(python_sources == set(preflight["python_sources"]),
            "new complete Python import inventory changed")
    for relative in python_sources:
        require(preflight["files"]["source:" + relative]["path"] == str(source / relative),
                "new Python import source not frozen: " + relative)
    run = args.run.resolve(strict=True)
    require(str(run) == preflight["run_directory"], "new actual run directory differs")
    progress = json.loads((run / "progress.json").read_text())
    report = json.loads((run / "report.json").read_text())
    result = seal(preflight, progress, report, (run / "serial.log").read_bytes(), run)
    result["preflight_sha256"] = args.preflight_sha256
    with args.output.open("x") as output:
        output.write(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(passed=True, debugger_virtual_bytes_observed=True,
        execution_id=preflight["execution_id"], proof=file_pin(args.output),
        el0_load_access_verified=False, runtime_page_table_permissions_verified=False,
        actual_dyld_branch_executed=False, a01_closed=False)))


if __name__ == "__main__":
    main()
