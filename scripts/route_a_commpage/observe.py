#!/usr/bin/env python3
"""Run the unchanged syscall observer with an explicit additional read-only hook."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import runpy
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import probe_route_a_fileset_entry as adapter
import probe_route_a_qemu_entry as entry
from route_a_commpage.capture import SnapshotRemote
from route_a_commpage.contract import (
    BASE_COMMIT, BASE_OBSERVER_SHA256, BASE_SEALER_SHA256, DYLD_SHA256,
    KERNEL_SHA256, bind_contract, require, sha)

SOURCE = Path(__file__).resolve().parents[1]


def file_pin(path):
    path = Path(path)
    require(path.is_absolute() and not path.is_symlink() and path.resolve(strict=True) == path,
            "additional input must be a canonical regular path")
    before = path.stat()
    require(path.is_file(), "additional input is not a regular file")
    data = path.read_bytes()
    after = path.stat()
    require((before.st_dev, before.st_ino, before.st_mode, before.st_nlink,
             before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_mode, after.st_nlink,
             after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "additional input changed while reading")
    return dict(path=str(path), bytes=len(data), sha256=sha(data)), data


def read_pin(row, digest=None):
    require(set(row) == {"path", "bytes", "sha256"} and type(row["bytes"]) is int,
            "malformed additional input pin")
    actual, data = file_pin(row["path"])
    require(actual == row and (digest is None or actual["sha256"] == digest),
            "additional input differs from its frozen pin")
    return data


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--commpage-input-pins", type=Path, required=True)
    options, remaining = parser.parse_known_args(sys.argv[1:])
    pin_identity, raw_pins = file_pin(options.commpage_input_pins)
    pins = json.loads(raw_pins)
    require(set(pins) == {"schema", "base_commit", "execution_id", "kernel", "dyld", "observer_inputs"} and
            pins["schema"] == "route-a-commpage-observer-inputs-v1" and
            pins["base_commit"] == BASE_COMMIT, "different additional observation generation")
    execution_id = pins["execution_id"]
    require(isinstance(execution_id, str) and str(uuid.UUID(execution_id)) == execution_id,
            "invalid frozen execution id")
    kernel = read_pin(pins["kernel"], KERNEL_SHA256)
    dyld = read_pin(pins["dyld"], DYLD_SHA256)
    observer_inputs = json.loads(read_pin(pins["observer_inputs"]))
    require(remaining.count("--observer-input-pins") == 1 and
            Path(remaining[remaining.index("--observer-input-pins") + 1]).resolve(strict=True) ==
            Path(pins["observer_inputs"]["path"]),
            "base observer and additional hook use different input pins")
    require(observer_inputs["kernel"]["path"] == pins["kernel"]["path"] and
            observer_inputs["kernel"]["sha256"] == KERNEL_SHA256,
            "base observer and additional hook use different kernels")
    contract = bind_contract(kernel, dyld)
    del kernel, dyld
    original_observer = SOURCE / "route_a_syscall38/observe.py"
    original_sealer = SOURCE / "route_a_syscall38/seal.py"
    require(file_pin(original_observer)[0]["sha256"] == BASE_OBSERVER_SHA256 and
            file_pin(original_sealer)[0]["sha256"] == BASE_SEALER_SHA256,
            "the original observation/qualification contracts were modified")
    source_names = ("route_a_commpage/observe.py", "route_a_commpage/capture.py",
                    "route_a_commpage/contract.py", "route_a_syscall38/observe.py")
    source_pins = {name: file_pin(SOURCE / name)[0] for name in source_names}
    inputs = {key: pins[key] for key in ("kernel", "dyld", "observer_inputs")}
    inputs["pin_file"] = pin_identity
    metadata = dict(schema="route-a-commpage-observer-binding-v1", execution_id=execution_id,
        base_commit=BASE_COMMIT, contract=contract, input_identities=inputs,
        source_identities=source_pins, guest_bytes_modified=False,
        invocation_argv=list(sys.argv), python_invocation=sys.executable)
    old_main = adapter.main

    def run_with_additional_reads():
        # The original script has installed its observer by this point.
        original_observe = entry.observe_debugger

        def observe_with_additional_reads(remote, target, window, record):
            proxy = SnapshotRemote(remote, execution_id)
            try:
                # No exception from the original observer is caught or replaced.
                return original_observe(proxy, target, window, record)
            finally:
                progress = record.get("progress")
                if isinstance(progress, dict):
                    binding = dict(metadata, captures=proxy.captures,
                        source_unchanged=all(file_pin(row["path"])[0] == row
                                             for row in source_pins.values()),
                        additional_inputs_unchanged=all(file_pin(row["path"])[0] == row
                                                       for row in inputs.values()))
                    progress["commpage_observation"] = binding
                    output = Path(sys.argv[sys.argv.index("--output") + 1])
                    (output / "progress.json").write_text(json.dumps(progress, indent=2) + "\n")
        entry.observe_debugger = observe_with_additional_reads
        return old_main()

    # This adapts only the existing observer call interface in this new process.
    adapter.main = run_with_additional_reads
    sys.argv[1:] = remaining
    runpy.run_path(str(original_observer), run_name="__main__")


if __name__ == "__main__":
    main()
