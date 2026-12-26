#!/usr/bin/env python3
"""Refresh Sosetta's XNU translation units using retained ordinary-arm64 recipes.

This is an incremental iOS kernel link, not a clean macOS build or boot test.
The input build and linker recipe stay read-only. Run in a visible foreground
build session; only --output is written. Native GICv3 preserves the qualified
board link's other objects and platform libraries.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time


ORIGINALS = {
    "osfmk/arm/thread.h": "577387330636febfb4618a0b6ae38bef0c6506ed7ac0ebb1137235336b77799b",
    "osfmk/arm64/status.c": "770eb6df762274e6379e93aed10045f2464f64836df104d405c47a97076484a0",
    "osfmk/arm64/sleh.c": "4eeb208fb2510bfdc0338d1a1d7d2d702fe9eb65d332eea388720ef6574375d1",
    "osfmk/arm64/locore.s": "e18b09d48981bdaec5dbdf43e47f223d953e5b65727e7ba199570b7a10cd6124",
    "osfmk/arm64/exception_asm.h": "6175d244c81c112d05df65f0d4a1ee5f8f4a622ceb2f9e6fbcc5239e9e9a918e",
}
PATCHES = ["route-a-pacga-svc-12377.patch", "route-a-sosetta-rust-ffi-12377.patch"]
HEADERS = {
    "scripts/arm64_lowering/runtime/pacga_qarma5.h": "route_a_pacga_qarma5.h",
    "scripts/arm64_lowering/runtime/route_a_pacga_abi.h": "route_a_pacga_abi.h",
}
SOSETTA_HEADERS = {
    "sosetta_rt_ffi.h": "sosetta_rt_ffi.h",
}
GIC_PATCH = "route-a-native-gicv3-timer-12377.patch"
GIC_SOURCES = ["pexpert/pexpert/arm64/BCM2837.h", "pexpert/pexpert/arm64/VMAPPLE.h",
               "pexpert/pexpert/arm64/Makefile", "pexpert/arm/pe_identify_machine.c"]
PACGA_IDENTITY_FILES = [
    "scripts/arm64_lowering/__init__.py", "scripts/arm64_lowering/pacga.py",
    "scripts/arm64_lowering/macho.py", "scripts/arm64_lowering/runtime/pacga_qarma5.h",
    "patches/route-a-pacga-svc-12377.patch",
    "scripts/arm64_lowering/runtime/route_a_pacga_abi.h",
]


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity(path):
    path = Path(path)
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest(path))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def assym_definitions(assembly):
    # Clang may print the label and .ascii on the same line or adjacent lines.
    rows = re.findall(r'^\s*DEFINITION__define__([^:\n]+):\s*\.ascii\s+"[$#]*([-0-9#]+)"',
                      assembly, re.M)
    require(bool(rows) and len(dict(rows)) == len(rows), "missing or duplicate genassym declarations")
    text = "".join("#define " + key + " " + value + "\n#define " + key + "_NUM " +
                   value.replace("#", "") + "\n" for key, value in rows)
    return text, dict(rows)


def frozen_pacga_identity(snapshot_root, kernel=None):
    """Use the selected source snapshot, never the runner's checkout/module cache.

    The build macro identifies the contract, XNU commit, QARMA5 implementation,
    exception patch and ABI header together. A single header hash is not that
    identity. Admission additionally checks the actual linked Mach-O section.
    """
    code = """import json, sys
from pathlib import Path
root = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(root / 'scripts'))
from arm64_lowering import pacga
assert Path(pacga.__file__).resolve() == root / 'scripts/arm64_lowering/pacga.py'
assert pacga.ROOT == root
value = pacga.runtime_kernel(sys.argv[2]) if len(sys.argv) == 3 else pacga.implementation()
print(json.dumps(value))
"""
    argv = [sys.executable, "-I", "-B", "-c", code, str(Path(snapshot_root).resolve())]
    if kernel is not None:
        argv.append(str(Path(kernel).resolve()))
    result = subprocess.run(argv, capture_output=True, text=True)
    require(result.returncode == 0, "frozen PACGA identity validation failed: " + result.stderr.strip())
    return json.loads(result.stdout)


def run(args):
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    build = args.retained_build.resolve()
    source = build / ".cache/xnu-work"
    obj = build / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    osfmk = obj / "osfmk/DEVELOPMENT"
    repo = args.source_root.resolve()
    report = dict(schema="route-a-sosetta-retained-kernel-refresh-v1", status="preparing",
                  scope="ordinary-arm64 iOS XNU retained-object refresh",
                  native_gicv3=args.native_gicv3, full_clean_build=False,
                  macos_kernel_verified=False, os_boot_verified=False,
                  apple_userspace_verified=False, physical_device_tested=False, commands=[])

    def execute(label, argv, cwd=osfmk, env=None):
        argv = [str(arg) for arg in argv]
        command = dict(argv=argv, cwd=str(cwd))
        write_json(out / (label + ".command.json"), command)
        print("RUN", label, flush=True)
        start = time.monotonic()
        with (out / (label + ".log")).open("w") as log:
            result = subprocess.run(argv, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
        command.update(label=label, exit_code=result.returncode, seconds=time.monotonic() - start)
        report["commands"].append(command)
        write_json(out / "report.json", report)
        print("DONE", label, "exit", result.returncode, flush=True)
        if result.returncode:
            print((out / (label + ".log")).read_text(errors="replace")[-12000:], flush=True)
            raise RuntimeError(f"{label} exited {result.returncode}")

    def snapshot(relative):
        path = out / "snapshot" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(subprocess.check_output(["git", "-C", str(repo), "show", commit + ":" + relative]))
        return path

    def copy_source(relative):
        path = out / "source" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, path)

    def compile_args(unit, input_path, output_path, overlay=True):
        recipe_path = osfmk / (unit + ".o.json")
        recipe = json.loads(recipe_path.read_text().strip().removesuffix(","))
        argv = list(recipe["arguments"])
        require(argv.count(recipe["file"]) == 1 and argv.count("-o") == 1,
                "ambiguous retained compiler recipe: " + unit)
        argv[argv.index(recipe["file"])] = str(input_path)
        argv[argv.index("-o") + 1] = str(output_path)
        includes = ["-I", str(out / "objects")]
        if overlay:
            includes += ["-I", str(out / "source/osfmk")]
            if args.native_gicv3:
                includes += ["-I", str(out / "source/pexpert"), "-DXNU_NATIVE_GICV3=1"]
        includes += ["-iquote", str(source / "osfmk/arm64")]
        argv[1:1] = includes
        argv += ["-march=armv8-a", "-DCONFIG_ROUTE_A_PACGA_SVC=1", "-DCONFIG_ROUTE_A_SOSETTA_RUST_FFI=1",
                 '-DROUTE_A_PACGA_IMPLEMENTATION_SHA256="' + pacga_implementation["sha256"] + '"',
                 "-MD", "-MF", str(output_path.with_suffix(".d"))]
        if unit != "locore":
            argv.append("-mgeneral-regs-only")
        return argv

    try:
        for name in ("objects", "tmp", "snapshot", "inputs"):
            (out / name).mkdir()
        commit = subprocess.check_output(["git", "-C", str(repo), "rev-parse", args.source_commit], text=True).strip()
        report["source_commit"] = commit
        report["runner"] = identity(Path(__file__).resolve())
        report["original_sources"] = {}
        for name, expected in ORIGINALS.items():
            require(digest(source / name) == expected, "original source identity differs: " + name)
            report["original_sources"][name] = identity(source / name)
            copy_source(name)
        copy_source("osfmk/machine/thread.h")
        patches = list(PATCHES)
        if args.native_gicv3:
            for name in GIC_SOURCES:
                copy_source(name)
            patches.append(GIC_PATCH)
        report["patches"] = {}
        for name in patches:
            patch = snapshot("patches/" + name)
            report["patches"][name] = identity(patch)
            execute("check-" + name, ["git", "apply", "--check", patch], out / "source")
            execute("apply-" + name, ["git", "apply", patch], out / "source")
        for relative, name in HEADERS.items():
            shutil.copy2(snapshot(relative), out / "source/osfmk/arm64" / name)
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import sosetta_cli
        inc = sosetta_cli.include_dir()
        for src_name, dst_name in SOSETTA_HEADERS.items():
            shutil.copy2(inc / src_name, out / "source/osfmk/arm64" / dst_name)
        report["pacga_identity_sources"] = {name: identity(snapshot(name)) for name in PACGA_IDENTITY_FILES}
        pacga_implementation = frozen_pacga_identity(out / "snapshot")
        report["pacga_implementation"] = pacga_implementation
        shutil.copy2(args.runtime_archive, out / "libsosetta_rt.a")
        report["runtime_archive"] = identity(out / "libsosetta_rt.a")
        report["staged_sources"] = {str(p.relative_to(out / "source")): identity(p)
                                    for p in sorted((out / "source").rglob("*")) if p.is_file()}
        definitions = []
        for label, overlay in [("baseline-genassym", False), ("current-genassym", True)]:
            assembly = out / (label + ".s")
            argv = compile_args("sleh", source / "osfmk/arm64/genassym.c", assembly, overlay)
            argv.remove("-c")
            argv += ["-S", "-fno-integrated-as"]
            execute(label, argv)
            text, parsed = assym_definitions(assembly.read_text())
            (out / (label + ".assym.s")).write_text(text)
            definitions.append(parsed)
            if not overlay:
                require(text == (osfmk / "assym.s").read_text(),
                        "regenerated baseline differs from retained assym")
        require(definitions[0] == definitions[1], "assembly-visible ABI changed; rebuild every dependent object")
        shutil.copy2(out / "current-genassym.assym.s", out / "objects/assym.s")
        report["assym"] = dict(definitions=len(definitions[1]), fresh_matches_baseline=True,
                               sha256=digest(out / "objects/assym.s"))
        report["objects"] = {}
        for unit in ("status", "sleh", "locore"):
            input_path = out / "source/osfmk/arm64" / (unit + (".s" if unit == "locore" else ".c"))
            output_path = out / "objects" / (unit + ".o")
            execute("compile-" + unit, compile_args(unit, input_path, output_path))
            dependencies = output_path.with_suffix(".d").read_text()
            expected = out / ("objects/assym.s" if unit == "locore" else "source/osfmk/arm/thread.h")
            require(str(expected) in dependencies, "new header absent from " + unit + " dependencies")
            require(str(source / "osfmk/arm/thread.h") not in dependencies, "stale thread header used by " + unit)
            report["objects"][unit] = identity(output_path)
        link = json.loads(args.link_recipe.read_text())
        if "driver_and_flags" in link:
            argv = [*link["driver_and_flags"], "-filelist", link["filelist"], *link["extra_objects"],
                    "-o", "unused", *link["runtime_libraries"], *link["archive_arguments"], "-Wl,-map,unused"]
            command = dict(argv=argv, cwd=link["cwd"],
                           environment=json.loads((build / ".route-a/build-report.json").read_text())["environment"])
        else:
            command = link["command"]
            argv = list(command["argv"])
        require(argv.count("-filelist") == 1 and argv.count("-o") == 1, "ambiguous retained link recipe")
        require("-DXNU_TARGET_OS_IOS" in argv and not any("SOSETTA" in arg for arg in argv),
                "expected an iOS baseline link without an existing Sosetta runtime")
        old_filelist = Path(argv[argv.index("-filelist") + 1])
        rows = old_filelist.read_text().splitlines()
        report["link_recipe"] = identity(args.link_recipe)
        report["retained_filelist"] = identity(old_filelist)
        inputs = [identity(Path(path)) for path in rows]
        write_json(out / "inputs/retained-objects.json", inputs)
        report["retained_objects"] = dict(count=len(inputs), manifest=identity(out / "inputs/retained-objects.json"))
        report["replaced_objects"] = {}
        for unit in ("status", "sleh", "locore"):
            matches = [i for i, path in enumerate(rows) if Path(path).name == unit + ".o"]
            require(len(matches) == 1, "unique retained object missing: " + unit)
            index = matches[0]
            report["replaced_objects"][unit] = inputs[index]
            rows[index] = str(out / "objects" / (unit + ".o"))
        filelist = out / "inputs/link.filelist"
        filelist.write_text("\n".join(rows) + "\n")
        argv[argv.index("-filelist") + 1] = str(filelist)
        kernel = out / "kernel.sosetta-thread.macho"
        argv[argv.index("-o") + 1] = str(kernel)
        indices = [i for i, arg in enumerate(argv) if arg.startswith("-Wl,-map,")]
        require(len(indices) == 1, "ambiguous retained link map")
        argv[indices[0]] = "-Wl,-map," + str(out / "kernel.map")
        argv.append(str(out / "libsosetta_rt.a"))
        environment = {**os.environ, **{k: str(v) for k, v in command["environment"].items()}}
        for key in ("TMPDIR", "TEMP", "TMP", "CLANG_MODULE_CACHE_PATH", "XDG_CACHE_HOME"):
            environment[key] = str(out / "tmp")
        execute("link", argv, Path(command["cwd"]), environment)
        nm = shutil.which(args.nm)
        require(nm is not None, "llvm-nm is unavailable")
        execute("undefined", [nm, "--undefined-only", kernel], out)
        require(not (out / "undefined.log").read_text().strip(), "linked kernel has undefined symbols")
        execute("symbols", [nm, "--defined-only", kernel], out)
        symbols = (out / "symbols.log").read_text().splitlines()
        required = ("_sosetta_rt_emulate_rs", "_sosetta_rt_emulate_int_only_rs",
                    "_sosetta_rt_emulate_align_int_only_rs", "_route_a_pacga_abi_v1")
        report["ffi_symbols"] = {name: [line for line in symbols if line.endswith(" " + name)] for name in required}
        require(all(len(rows) == 1 for rows in report["ffi_symbols"].values()), "required linked FFI symbol absent")
        require(not any("_route_a_sosetta_vstate" in line for line in symbols), "legacy shared thread table remains")
        magic, cpu, subtype, filetype = struct.unpack_from("<IIII", kernel.read_bytes())
        require((magic, cpu, subtype & 0xffffff, filetype) == (0xfeedfacf, 0x100000c, 0, 2),
                "linked kernel is not ordinary ARM64_ALL MH_EXECUTE")
        members = [line for line in (out / "kernel.map").read_text(errors="surrogateescape").splitlines()
                   if str(out / "libsosetta_rt.a") + "(" in line]
        require(any("sosetta_rt.o" in line for line in members) and any("sosetta_core.o" in line for line in members),
                "link map does not contain both runtime archive members")
        report["pacga_runtime_binding"] = frozen_pacga_identity(out / "snapshot", kernel)
        require(report["pacga_runtime_binding"]["implementation"] == pacga_implementation,
                "linked PACGA identity differs from the compile-time contract")
        require(all(identity(row["path"]) == row for row in report["pacga_identity_sources"].values()),
                "frozen PACGA identity source changed during the build")
        report.update(status="linked-and-validated", kernel=identity(kernel), undefined_symbols=0,
                      runtime_linked_members=members, legacy_thread_state_table_present=False)
    except Exception as error:
        report.update(status="failed", error=f"{type(error).__name__}: {error}")
        raise
    finally:
        write_json(out / "report.json", report)
        print(json.dumps({key: report[key] for key in ("status", "scope", "kernel", "error") if key in report}, indent=2), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retained-build", type=Path, required=True)
    parser.add_argument("--link-recipe", type=Path, required=True)
    parser.add_argument("--runtime-archive", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--source-commit", default="HEAD")
    parser.add_argument("--native-gicv3", action="store_true")
    parser.add_argument("--nm", default="llvm-nm")
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
