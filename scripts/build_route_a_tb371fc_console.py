#!/usr/bin/env python3
"""Build native GENI console and architectural GICv3 IRQ handling on the PAN kernel.

The prepared source and existing build remain read-only. Compile the serial
translation unit in a new overlay, reuse the three bound GICv3 objects from
their completed build, and relink the complete preceding PAN native. In
particular the GIC SLEH object retains the already compiled PACGA SVC path.
This builds a candidate; only a separate board boot establishes execution.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import time

import build_route_a_vm_finalize as common
from build_route_a_qemu_platform import link_inputs

SOURCE_PINS = {
    "pexpert/arm/pe_serial.c": "e603267e9b6948f8eedd59afb199d38a33621e44e91ba7a39f7aa42986cbd6b2",
    "pexpert/pexpert/arm/protos.h": "b667af4a892e4ac96c76039a0e0771aa55c4ae80e6d065d4e11c36dedbf082cd",
}
RECIPES = (
    ("pe_serial", "pexpert/DEVELOPMENT/pe_serial.o.json", "pexpert/arm/pe_serial.c"),
)
GIC_OBJECTS = {
    "pe_fiq": "fffcad100a6f3e2e3ed92be7c3d17462c3b76b78359badb390ad1ec72e1f2b4f",
    "pe_identify_machine": "93f9f77c119967776cebdd23b303f696a8a614f9a72fd729dd38536039e0fee3",
    "sleh": "58cf717967af03d3f8c1bc79beb5313707827a3c612dd7cf1444ed47fcc51a4b",
}


def identity(path):
    path = Path(path)
    data = path.read_bytes()
    return {"path": str(path), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_symbol_contract(original, final):
    """Retain implementations; permit only observed private assert renumbering.

    Adding GENI assertions changes Clang's numeric suffix for one existing
    serial assertion. Its private __DATA_CONST,__assert family remains one
    descriptor. External symbols and every named code definition still require
    the original name, binding and section; this is not a linker ABI exception.
    """
    before, after = common.defined_symbols(original), common.defined_symbols(final)
    families = ("_arm_vm_auxkc_init.__desc.", "_arm_vm_physmap_slide.__desc.",
                "_get_serial_device_phandle.__desc.")
    absent = sorted(set(before) - set(after))
    for name in absent:
        for item in before[name]:
            require(any(re.fullmatch(re.escape(prefix) + r"\d+", name) for prefix in families)
                    and item["kind"] == 0x0e and item["section"]
                    and (item["section"]["segment"], item["section"]["name"], item["section"]["flags"])
                    == ("__DATA_CONST", "__assert", 0), "original definition lost: " + name)
    for name, items in before.items():
        for item in items:
            section = item["section"]
            if item["kind"] & 1 or (section and section["flags"] & 0x80000400):
                require(any(other["kind"] == item["kind"] and
                            (other["section"] is None if section is None else
                             other["section"] and other["section"]["name"] == section["name"]
                             and other["section"]["segment"] == section["segment"])
                            for other in after.get(name, [])),
                        "external or named code definition changed: " + name)
    for prefix in families:
        old = [item for name, items in before.items() if name.startswith(prefix) for item in items]
        new = [item for name, items in after.items() if name.startswith(prefix) for item in items]
        require(len(old) == len(new), "assertion descriptor family count changed: " + prefix)
        require(all(item["kind"] == 0x0e and item["section"] and
                    (item["section"]["segment"], item["section"]["name"], item["section"]["flags"])
                    == ("__DATA_CONST", "__assert", 0) for item in old + new),
                "assertion descriptor family kind changed: " + prefix)
    return dict(all_external_definitions_retained=True, all_named_code_retained=True,
                compiler_local_diagnostic_labels_renumbered=absent)


def execute(argv, cwd, output, label, report, environment=None):
    record = {"label": label, "argv": argv, "cwd": str(cwd), "started": time.time()}
    report["commands"].append(record)
    with (output / (label + ".stdout")).open("xb") as stdout, \
         (output / (label + ".stderr")).open("xb") as stderr:
        result = subprocess.run(argv, cwd=cwd, env=environment,
                                stdout=stdout, stderr=stderr, timeout=300)
    record.update(returncode=result.returncode, finished=time.time())
    require(result.returncode == 0, label + " failed; inspect its preserved logs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("prepared-source", "compile-root", "baseline-dir", "gic-build", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--baseline-sha256", required=True)
    args = parser.parse_args()
    source = args.prepared_source.resolve(strict=True)
    build = args.compile_root.resolve(strict=True)
    baseline = args.baseline_dir.resolve(strict=True)
    gic_build = args.gic_build.resolve(strict=True)
    repository = Path(__file__).resolve().parents[1]
    output = args.output.absolute()
    require(not output.exists() and not output.is_symlink(), "output must be new")
    resolved = output.resolve()
    for protected in (source, build, baseline, gic_build, repository):
        require(not resolved.is_relative_to(protected) and not protected.is_relative_to(resolved),
                "output overlaps input or repository")
    base_native = baseline / "kernel.fileset-input.macho"
    bound = [identity(base_native)]
    require(bound[0]["sha256"] == args.baseline_sha256, "baseline native changed")
    base_report = json.loads((baseline / "report.json").read_text())
    require(base_report["status"] == "linked" and base_report["protected_inputs_unchanged"],
            "baseline must be the completed native link")
    for relative, digest in SOURCE_PINS.items():
        item = identity(source / relative)
        require(item["sha256"] == digest, "prepared source changed: " + relative)
        bound.append(item)
    patches = [repository / "patches/route-a-native-geni-uart-12377.patch"]
    bound.extend(identity(p) for p in patches)
    gic_report = json.loads((gic_build / "report.json").read_text())
    require(gic_report["schema"] == "tb371fc-native-gic-incremental-v1" and
            gic_report["status"] == "linked-and-checked", "GIC prerequisite build is incomplete")
    require(len(gic_report["compile_commands"]) == 3 and
            all(c["exit_code"] == 0 for c in gic_report["compile_commands"]),
            "GIC prerequisite compilation did not complete")
    bound.append(identity(gic_build / "report.json"))
    for record in gic_report["overlay_files"]:
        current = identity(record["path"])
        require(current["sha256"] == record["sha256"], "GIC prerequisite source changed")
        bound.append(current)
    filelist_path = baseline / "native.filelist"
    link_path = baseline / "link.json"
    bound.extend(identity(p) for p in (filelist_path, link_path, baseline / "report.json"))
    original_lines = filelist_path.read_text().splitlines()
    previous = json.loads(link_path.read_text())["command"]
    output.mkdir(parents=True)
    report = {"schema": "route-a-tb371fc-console-build-v1", "status": "running",
              "started": time.time(), "commands": [], "protected_inputs": bound,
              "kernel_executed": False, "whole_kernel_recompiled": False,
              "baseline_native": bound[0]}
    try:
        overlay = output / "source"
        for relative in SOURCE_PINS:
            destination = overlay / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / relative, destination)
        for index, patch in enumerate(patches):
            execute(["patch", "-p1", "--fuzz=0", "--batch", "-i", str(patch)],
                    overlay, output, "patch-" + str(index), report)
        replacements = {}
        for name, digest in GIC_OBJECTS.items():
            record = gic_report["objects"][name]
            item = identity(record["path"])
            require(item["sha256"] == record["sha256"] == digest,
                    "GIC prerequisite object changed: " + name)
            old = [p for p in original_lines if Path(p).name == name + ".o"]
            require(len(old) == 1, "ambiguous original GIC object slot: " + name)
            bound.extend((identity(old[0]), item))
            replacements[old[0]] = item["path"]
        compiled = {}
        for name, recipe_relative, source_relative in RECIPES:
            recipe_path = build / recipe_relative
            recipe = json.loads(recipe_path.read_text().rstrip().rstrip(","))
            bound.append(identity(recipe_path))
            argv = recipe["arguments"].copy()
            require(argv.count("-o") == argv.count(recipe["file"]) == 1,
                    "ambiguous original compile recipe: " + name)
            require(Path(recipe["file"]).resolve() == source / source_relative,
                    "compile recipe source differs: " + name)
            require(not set(argv).intersection({"-MD", "-MMD", "-MF", "-MJ", "-save-temps",
                                               "-ftime-trace", "-serialize-diagnostics"}),
                    "compile recipe has unowned output side effects")
            original = str((Path(recipe["directory"]) / argv[argv.index("-o") + 1]).resolve())
            # PAN's predecessor already enabled the native PL011 backend in a
            # separate object. Its source is unchanged; replace that exact slot.
            if name == "pe_serial":
                matches = [p for p in original_lines if Path(p).name == "pl011.o"]
                require(len(matches) == 1, "expected one preceding platform serial object")
                original = matches[0]
                require(identity(original)["sha256"] ==
                        "2f4d7593580ab846f15d709ec00fe6429b1f7ede54b6f6211e1c08230dcf1813",
                        "preceding platform serial object changed")
            require(original_lines.count(original) == 1, "replacement slot missing: " + name)
            bound.append(identity(original))
            target = output / (name + ".o")
            argv[argv.index(recipe["file"])] = str(overlay / source_relative)
            argv[argv.index("-o") + 1] = str(target)
            argv[1:1] = ["-I", str(overlay / "pexpert"), "-iquote", str((source / source_relative).parent)]
            if name == "pe_serial":
                argv += ["-DPL011_UART=1", "-DGENI_UART=1"]
            argv += ["-MD", "-MF", str(output / (name + ".d"))]
            execute(argv, recipe["directory"], output, "compile-" + name, report)
            require(struct.unpack_from("<4I", target.read_bytes()) == (0xfeedfacf, 0x100000c, 0, 1),
                    "candidate is not an ordinary ARM64 object")
            replacements[original] = str(target)
            compiled[name] = identity(target)
        report.update(replacements=replacements, objects=compiled,
                      reused_gic_objects=gic_report["objects"], gic_sources_unchanged=True)
        lines = [replacements.get(line, line) for line in original_lines]
        filelist = output / "native.filelist"
        filelist.write_text("\n".join(lines) + "\n")
        argv = previous["argv"].copy()
        require(argv.count("-o") == argv.count("-filelist") == 1, "ambiguous link recipe")
        argv[argv.index("-filelist") + 1] = str(filelist)
        native = output / "kernel.fileset-input.macho"
        argv[argv.index("-o") + 1] = str(native)
        for index, word in enumerate(argv):
            if word.startswith("-Wl,-map,"):
                argv[index] = "-Wl,-map," + str(output / "kernel.map")
        temporary = output / "tmp"
        temporary.mkdir()
        environment = dict(previous["environment"], TMPDIR=str(temporary), TMP=str(temporary), TEMP=str(temporary))
        command = {"argv": argv, "cwd": previous["cwd"], "environment": environment}
        (output / "link.json").write_text(json.dumps({"command": command}, indent=2) + "\n")
        inputs = [identity(p) for p in link_inputs(argv, lines)]
        (output / "link-inputs-before.json").write_text(json.dumps(inputs, indent=2) + "\n")
        execute(argv, previous["cwd"], output, "link", report, environment)
        require(inputs == [identity(p["path"]) for p in inputs], "link inputs changed")
        require(bound == [identity(p["path"]) for p in bound], "protected inputs changed")
        symbols = common.defined_symbols(native)
        required = ("_copyin", "_copyout", "_copyinstr", "_arm_init", "_pe_init_fiq", "_sleh_fiq",
                    "_geni_uart_transmit_data", "_geni_uart_receive_data", "_pl011_uart_transmit_data")
        require(all(name in symbols for name in required), "required native implementation missing")
        report.update(status="linked", kernel=identity(native), protected_inputs_unchanged=True,
                      link_inputs_unchanged=len(inputs),
                      symbol_contract=verify_symbol_contract(base_native, native))
    except Exception as error:
        report.update(status="failed", error=repr(error))
        raise
    finally:
        report["finished"] = time.time()
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({key: report.get(key) for key in ("status", "error", "kernel", "finished")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
