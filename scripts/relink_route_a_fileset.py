#!/usr/bin/env python3
"""Relink retained ordinary ARM64 objects with genuine fileset input metadata.

The output is unsealed linker input for a future ordinary-pointer fileset path.
It must not be passed to the existing flat-image loader or a boot command.
Run under the existing foreground build/resource wrapper.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_route_a_corecrypto as corecrypto
from route_a_fileset_native import metadata, ordinary_native, require
from arm64_lowering import pacga

FLAGS = ("-Wl,-kernel", "-Wl,-add_split_seg_info", "-Wl,-fixup_chains")


def identity(path):
    path = Path(path)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": str(path), "size": path.stat().st_size, "sha256": digest}


def verify(record):
    actual = identity(record["path"])
    require(all(actual[key] == record[key] for key in ("size", "sha256")),
            "input changed: " + record["path"])
    return actual


def relink_command(command, output):
    argv = list(command)
    require(argv.count("-arch") == 1 and argv[argv.index("-arch") + 1] == "arm64",
            "retained link must use ordinary arm64")
    require(argv.count("-o") == 1 and argv.count("-filelist") == 1,
            "retained link needs one output and one filelist")
    require(not any(flag in argv for flag in FLAGS) and
            not any("-no_fixup_chains" in arg or "-threaded_starts" in arg for arg in argv),
            "retained link already selects a relocation mode")
    map_indices = [i for i, arg in enumerate(argv) if arg.startswith("-Wl,-map,")]
    require(len(map_indices) == 1, "retained link map is ambiguous")
    argv[argv.index("-o") + 1] = str(output / "kernel.fileset-input.macho")
    argv[map_indices[0]] = "-Wl,-map," + str(output / "kernel.map")
    return argv + list(FLAGS)


def run(build_report, output):
    build_report = build_report.resolve()
    source = json.loads(build_report.read_bytes())
    require(source.get("schema") == "route-a-corecrypto-build-v1" and
            source.get("build_verified") is True and source.get("input_recheck", {}).get("unchanged") is True,
            "source build did not complete with unchanged inputs")
    commands = [c for c in source["commands"] if "-filelist" in c.get("argv", [])]
    require(len(commands) == 1, "source build has no unique link command")
    command = commands[0]
    require(command.get("exit") == 0 and command.get("reaped") is True and
            command.get("group_absent_after_wait") is True, "source link did not finish cleanly")
    verify(source["kernel"])
    ordinary_native(Path(source["kernel"]["path"]).read_bytes())
    output = corecrypto.fresh(output)
    journal = corecrypto.Journal(output)
    result = {"schema": "route-a-fileset-native-link-v1", "status": "running",
              "source_report": identity(build_report), "source_kernel": source["kernel"],
              "added_linker_flags": list(FLAGS), "kernel_sealed": False,
              "provider_conversion_complete": False, "boot_verified": False}
    try:
        journal.protect(build_report)
        # Reuse the identified build's input set and process management. There is
        # no new source admission framework and no recompilation of provider TUs.
        for record in source["inputs"]:
            actual = journal.protect(record["path"], tool=record.get("kind") == "tool")
            require(actual == record, "source build input changed: " + record["path"])
        for record in (source["archive"], source["link_contract"]["filelist"],
                       source["link_contract"]["unsealed_kernel"]):
            verify(record)
            journal.protect(record["path"])
        protected = {record["path"]: record for record in source["inputs"]}
        # PACGA's existing verifier also protects its own checkout's source.
        # An isolated checkout changes those paths, not their admitted bytes.
        # Bind the six relocated verifier inputs to the original identities.
        validation_sources = []
        for relative in ("scripts/build_route_a_pacga.py", "scripts/route_a_pacga_probe/run.py",
                         "scripts/arm64_lowering/pacga.py", pacga.HEADER, pacga.ABI_HEADER, pacga.PATCH):
            record = journal.protect(corecrypto.ROOT / relative)
            previous = [item for item in source["inputs"] if item["path"].endswith("/" + relative)]
            require(previous and all(all(item[key] == record[key] for key in ("size", "sha256"))
                                     for item in previous), "relocated verifier source differs: " + relative)
            protected[record["path"]] = record
            validation_sources.append(record)
        result["relocated_validation_sources"] = validation_sources
        result["implementation"] = [journal.protect(path) for path in
                                    (Path(__file__), Path(__file__).with_name("route_a_fileset_native.py"),
                                     Path(corecrypto.__file__))]

        def checked_input(path):
            path = str(path.absolute())
            require(path in protected, "link input was not protected by source build: " + path)
            return journal.records[path]

        corecrypto.verify_link_contract(source, build_report.parent, protected, checked_input)
        argv = relink_command(command["argv"], output)
        environment = dict(command["environment"], TMPDIR=str(output))
        journal.execute(argv, "fileset-native-link", cwd=Path(command["cwd"]),
                        env=environment, timeout=180)
        kernel = output / "kernel.fileset-input.macho"
        result.update(status="relinked_with_fileset_metadata", kernel=identity(kernel),
                      metadata=metadata(kernel.read_bytes()))
    except Exception as exc:
        result.update(status="failed", error=f"{type(exc).__name__}: {exc}")
    finally:
        result["input_recheck"] = journal.recheck()
        if not result["input_recheck"]["unchanged"]:
            result.update(status="failed", error="inputs changed while relinking")
        result["commands"] = journal.commands
        (output / "report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.build_report, args.output)
    print(json.dumps({key: value for key, value in result.items() if key != "commands"}, indent=2))
    return result["status"] != "relinked_with_fileset_metadata"


if __name__ == "__main__":
    raise SystemExit(main())
