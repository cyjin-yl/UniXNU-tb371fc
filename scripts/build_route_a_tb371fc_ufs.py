#!/usr/bin/env python3
"""Build the explicit read-only TB371FC UFS root on a reviewed native kernel.

Compile three translation units from owned snapshots: the transport, BSD block
front end, and the prepared IOKit root selector with its default-off hook. All
other native implementations, including PAN and the PACGA SVC handler, retain
their exact input objects. A link result is not filesystem/guest qualification.
"""
from pathlib import Path
import argparse
from collections import Counter
import json
import shutil
import struct
import time

import build_route_a_vm_finalize as common
from build_route_a_qemu_platform import link_inputs
from build_route_a_tb371fc_console import execute, identity, require
from route_a_fileset_native import offset_fixups

SOURCE_PINS = {
    "bsd/dev/memdev.c": "4d50d2fb61096aca3ab354f402069c4ffea1f82d6b6be719518954588e97747a",
    "iokit/bsddev/IOKitBSDInit.cpp": "5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd",
}
RECIPE_PINS = {
    "bsd/DEVELOPMENT/memdev.o.json": "23d80186e85e8d1ef11675144df81ed1822e477bd2eb8792e68f54caec82ad9b",
    "iokit/DEVELOPMENT/IOKitBSDInit.cpo.json": "e32237d62467f47155bdaf9d168c040c6ba8becfc327c51f8a22e3c3d356cf6e",
}
PLATFORM_RECIPE_PIN = "96690f3b3b0cd67fa62660ca627a767329bc6b1d4012a7eb49b3fe87d3840726"

# STARTUP macros append the source line to these private data labels. The
# default-off hook adds 17 lines before all five original declarations. Their
# actual startup records, including both chained pointer targets, must survive.
STARTUP_LABELS = (
    ("__ZL47__startup_LOCKS_entry_lck_grp_startup_init_", 1201,
     "_lck_grp_startup_init", "__ZL43__startup_lck_grp_spec_gIOPolledCoreFileGrp"),
    ("__ZL47__startup_LOCKS_entry_lck_mtx_startup_init_", 1202,
     "_lck_mtx_startup_init", "__ZL43__startup_lck_mtx_spec_gIOPolledCoreFileMtx"),
    ("__ZL53__startup_EARLY_BOOT_entry_IOResolveCoreFilePath_", 1294,
     "__ZL21IOResolveCoreFilePathv", None),
    ("__ZZ21IOVnodeGetEntitlementE48__startup_ZALLOC_entry___zone_site_register_", 1939,
     "___zone_site_register", "__ZZ21IOVnodeGetEntitlementE4site"),
    ("__ZZL21copyOSStringAsCStringP8OSStringE48__startup_ZALLOC_entry___zone_site_register_", 1612,
     "___zone_site_register", "__ZZL21copyOSStringAsCStringP8OSStringE4site"),
)


def verify_ufs_symbol_contract(original, final):
    paths = (Path(original), Path(final))
    blobs = [path.read_bytes() for path in paths]
    symbols = [common.defined_symbols(path) for path in paths]
    fixups = [offset_fixups(blob) for blob in blobs]
    renamed = {prefix + str(line): prefix + str(line + 17)
               for prefix, line, _, _ in STARTUP_LABELS}
    require(set(symbols[0]) - set(symbols[1]) == set(renamed),
            "unexpected original native definition lost")

    def shape(item):
        section = item["section"]
        return (item["kind"], None if section is None else
                (section["segment"], section["name"], section["flags"]))

    for name, items in symbols[0].items():
        if name in renamed:
            continue
        require(not (Counter(map(shape, items)) -
                     Counter(map(shape, symbols[1].get(name, [])))),
                "original symbol binding or section changed: " + name)
    records = []
    for prefix, line, function, argument in STARTUP_LABELS:
        old_name, new_name = prefix + str(line), prefix + str(line + 17)
        descriptors = []
        for index, name in enumerate((old_name, new_name)):
            definitions = symbols[index].get(name, [])
            require(len(definitions) == 1, "ambiguous startup record: " + name)
            item = definitions[0]
            require(shape(item) == (0x0e, ("__BOOTDATA", "__init_entry_set", 0)),
                    "startup label is not its original private data kind")
            section = item["section"]
            relative = item["value"] - section["address"]
            require(0 <= relative <= section["size"] - 24,
                    "startup record leaves its section")
            offset = section["offset"] + relative
            data = blobs[index][offset:offset + 24]
            for at, target in ((8, function), (16, argument)):
                pointer = fixups[index].get(item["value"] + at)
                if target is None:
                    require(pointer is None and data[at:at + 8] == bytes(8),
                            "startup null argument changed")
                else:
                    destinations = symbols[index].get(target, [])
                    require(len(destinations) == 1 and
                            pointer == (destinations[0]["value"], 0, None, None, None),
                            "startup pointer target changed: " + target)
            descriptors.append(data[:8])
        require(descriptors[0] == descriptors[1], "startup subsystem/rank changed")
        records.append(dict(before=old_name, after=new_name,
                            subsystem_rank=struct.unpack("<II", descriptors[0]),
                            function=function, argument=argument))
    return dict(all_external_definitions_retained=True, all_named_code_retained=True,
                all_other_symbol_bindings_and_sections_retained=True,
                compiler_local_startup_labels_renumbered=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("prepared-source", "compile-root", "platform-build", "baseline-dir",
                   "baseline-review", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--baseline-sha256", required=True)
    args = parser.parse_args()
    source = args.prepared_source.resolve(strict=True)
    build = args.compile_root.resolve(strict=True)
    platform = args.platform_build.resolve(strict=True)
    baseline = args.baseline_dir.resolve(strict=True)
    review_path = args.baseline_review.resolve(strict=True)
    output = args.output.absolute()
    repository = Path(__file__).resolve().parents[1]
    package = repository / "scripts/route_a_tb371fc_ufs"
    require(not output.exists(), "output must be new")
    for protected in (source, build, platform, baseline, repository):
        require(output != protected and protected not in output.parents,
                "output cannot be inside a protected input tree")
    native_before = identity(baseline / "kernel.fileset-input.macho")
    require(native_before["sha256"] == args.baseline_sha256, "baseline native changed")
    review = json.loads(review_path.read_text())
    require(review.get("status") == "linked-and-reviewed" and
            review.get("protected_inputs_unchanged") is True and
            review.get("kernel") == native_before, "baseline review does not bind this native")
    bound = [native_before, identity(review_path), identity(Path(__file__)),
             identity(Path(common.__file__)), identity(baseline / "link.json"),
             identity(baseline / "native.filelist")]
    for relative, digest in SOURCE_PINS.items():
        record = identity(source / relative)
        require(record["sha256"] == digest, "prepared source changed: " + relative)
        bound.append(record)
    for relative, digest in RECIPE_PINS.items():
        record = identity(build / relative)
        require(record["sha256"] == digest, "original compile recipe changed: " + relative)
        bound.append(record)
    recipe_path = platform / "ArmCpu/compile-command.json"
    require(identity(recipe_path)["sha256"] == PLATFORM_RECIPE_PIN, "platform C++ recipe changed")
    bound.extend((identity(recipe_path), identity(platform / "report.json")))
    source_lock = json.loads((package / "source-lock.json").read_text())
    for name, digest in source_lock["files"].items():
        require(identity(package / "upstream" / name)["sha256"] == digest,
                "pinned NativeUfs core changed: " + name)
    port = source_lock["smmu_port"]
    require(identity(package / port["path"])["sha256"] == port["sha256"],
            "pinned SM8250 SMMU adaptation changed")
    package_inputs = [identity(p) for p in sorted(package.rglob("*")) if p.is_file()]
    require(all(not Path(r["path"]).is_symlink() for r in package_inputs), "source package contains a symlink")
    bound.extend(package_inputs)
    original_lines = (baseline / "native.filelist").read_text().splitlines()
    previous = json.loads((baseline / "link.json").read_text())["command"]
    output.mkdir(parents=True)
    report = dict(schema="route-a-tb371fc-ufs-build-v1", status="running", started=time.time(),
                  commands=[], protected_inputs=bound, baseline_native=native_before,
                  kernel_executed=False, ufs_root_verified=False, whole_kernel_recompiled=False)
    try:
        snapshot = output / "package"
        shutil.copytree(package, snapshot)
        overlay = output / "source"
        original_hook = source / "iokit/bsddev/IOKitBSDInit.cpp"
        hook = overlay / "iokit/bsddev/IOKitBSDInit.cpp"
        hook.parent.mkdir(parents=True)
        shutil.copyfile(original_hook, hook)
        execute(["patch", "-p1", "--fuzz=0", "--batch", "-i",
                 str(snapshot / "tb371fc-ufs-bsd-hooks.patch")], overlay, output, "patch-root-hook", report)
        compiled, replacements = {}, {}
        definitions = (("bsd", "bsd/DEVELOPMENT/memdev.o.json", "bsd/dev/memdev.c",
                        snapshot / "source/route_a_tb371fc_ufs_bsd.c", False),
                       ("root_hook", "iokit/DEVELOPMENT/IOKitBSDInit.cpo.json",
                        "iokit/bsddev/IOKitBSDInit.cpp", hook, True))
        for name, recipe_relative, original_source, new_source, replace in definitions:
            recipe = json.loads((build / recipe_relative).read_text().rstrip().rstrip(","))
            argv = list(recipe["arguments"])
            require(argv.count(recipe["file"]) == 1 and argv.count("-o") == 1,
                    "ambiguous compile input/output: " + name)
            require(Path(recipe["file"]).resolve() == source / original_source,
                    "compile recipe source differs: " + name)
            require(not set(argv).intersection({"-MD", "-MMD", "-MF", "-MJ", "-save-temps",
                                               "-ftime-trace", "-serialize-diagnostics"}),
                    "compile recipe has unowned output side effects")
            original = str((Path(recipe["directory"]) / argv[argv.index("-o") + 1]).resolve())
            target = output / (name + ".o")
            argv[argv.index(recipe["file"])] = str(new_source)
            argv[argv.index("-o") + 1] = str(target)
            argv[1:1] = ["-I", str(snapshot / "include")]
            argv += ["-DXNU_NATIVE_TB371FC_UFS=1", "-MD", "-MF", str(output / (name + ".d"))]
            execute(argv, recipe["directory"], output, "compile-" + name, report)
            compiled[name] = identity(target)
            if replace:
                require(original_lines.count(original) == 1, "original root hook slot is absent or ambiguous")
                bound.append(identity(original))
                replacements[original] = str(target)
        argv = json.loads(recipe_path.read_text())
        old_source = str(platform / "sources/ArmCpu/ArmCpu.cpp")
        require(argv.count(old_source) == argv.count("-o") == 1, "ambiguous platform C++ recipe")
        platform_report = json.loads((platform / "report.json").read_text())
        matches = [c for c in platform_report["commands"] if old_source in c["argv"]]
        require(len(matches) == 1 and matches[0]["exit_code"] == 0, "original platform compile did not complete")
        argv[argv.index(old_source)] = str(snapshot / "source/route_a_tb371fc_ufs_transport.cpp")
        target = output / "transport.o"
        argv[argv.index("-o") + 1] = str(target)
        for flag, value in (("-MF", output / "transport.d"), ("-MT", target)):
            require(argv.count(flag) == 1, "platform dependency output differs")
            argv[argv.index(flag) + 1] = str(value)
        argv += ["-I", str(snapshot / "include"), "-I", str(snapshot / "upstream"),
                 "-DXNU_NATIVE_TB371FC_UFS=1", "-Wno-unused-function"]
        # The pinned core contains unused optional store/log functions. They are
        # not exported or called by this read-only adapter; all other warning
        # flags from the successful platform recipe, including -Werror, remain.
        execute(argv, matches[0]["cwd"], output, "compile-transport", report)
        compiled["transport"] = identity(target)
        for record in compiled.values():
            require(struct.unpack_from("<4I", Path(record["path"]).read_bytes()) ==
                    (0xfeedfacf, 0x100000c, 0, 1), "candidate object is not ordinary ARM64")
        report.update(objects=compiled, replacements=replacements)
        lines = [replacements.get(line, line) for line in original_lines]
        lines += [compiled[name]["path"] for name in ("bsd", "transport")]
        filelist = output / "native.filelist"
        filelist.write_text("\n".join(lines) + "\n")
        argv = list(previous["argv"])
        require(argv.count("-o") == argv.count("-filelist") == 1, "ambiguous baseline link recipe")
        argv[argv.index("-filelist") + 1] = str(filelist)
        native = output / "kernel.fileset-input.macho"
        argv[argv.index("-o") + 1] = str(native)
        for index, word in enumerate(argv):
            if word.startswith("-Wl,-map,"):
                argv[index] = "-Wl,-map," + str(output / "kernel.map")
        temporary = output / "tmp"
        temporary.mkdir()
        environment = dict(previous["environment"], TMPDIR=str(temporary), TMP=str(temporary), TEMP=str(temporary))
        command = dict(argv=argv, cwd=previous["cwd"], environment=environment)
        (output / "link.json").write_text(json.dumps(dict(command=command), indent=2) + "\n")
        inputs = [identity(p) for p in link_inputs(argv, lines)]
        (output / "link-inputs-before.json").write_text(json.dumps(inputs, indent=2) + "\n")
        execute(argv, previous["cwd"], output, "link", report, environment)
        require(inputs == [identity(p["path"]) for p in inputs], "link inputs changed during build")
        require(bound == [identity(p["path"]) for p in bound], "protected inputs changed during build")
        symbols = common.defined_symbols(native)
        required = ("_RouteATb371fcUfsOpen", "_RouteATb371fcUfsRead", "_RouteATb371fcUfsBsdRoot",
                    "_RouteATb371fcUfsRootRequested", "_copyin", "_copyout", "_copyinstr", "_arm_init",
                    "_pe_init_fiq", "_sleh_fiq", "_geni_uart_transmit_data", "_geni_uart_receive_data")
        require(all(name in symbols for name in required), "required implementation missing from native")
        report.update(status="linked", kernel=identity(native), required_symbols=required,
                      protected_inputs_unchanged=True, link_inputs_unchanged=len(inputs),
                      symbol_contract=verify_ufs_symbol_contract(native_before["path"], native))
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
