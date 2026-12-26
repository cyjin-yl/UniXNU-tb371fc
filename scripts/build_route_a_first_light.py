#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Add the TB371FC first-light evidence to an already verified Route A kernel.

The input is a finished build_route_a_macos_startup.py report. Its kernel is
relinked byte for byte first. Then nine units are compiled with their own
recorded commands, plus one new unit, and the kernel is linked again:

- boot_progress.c (new): console text and level blocks on the bootloader's
  panel, the same text in RAM, and a finite APSS watchdog time per level;
- pe_fiq.c, sleh.c: the virtual timer as a Group 1 interrupt when the GIC has
  two Security states, where Group 0 belongs to EL3;
- debug.c: a panic before the console exists goes to the panel, not only to memory;
- machine_routines.c: no write to the EL1 physical timer on GICv3 targets;
- arm_init.c, startup.c, bsd_init.c, video_console.c, serial_console.c: the
  existing XNU_BOOT_PROGRESS calls, compiled in.

The result is private: it contains corecrypto. A successful build is not a
boot result and not a hardware result.
"""
import argparse
import datetime
import json
from pathlib import Path
import struct

import build_route_a_corecrypto as crypto
import build_route_a_macos_corecrypto as macos
import build_route_a_macos_startup as startup

require = startup.require
HERE = Path(__file__).resolve().parent
PATCH = HERE.parent / "patches/route-a-first-light-evidence-12377.patch"
NEW_SOURCE = HERE / "route_a_first_light/boot_progress.c"
USB_CONSOLE_SOURCE = HERE / "route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.c"
USB_CONSOLE_HEADER = HERE / "route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.h"
HEADER = "osfmk/kern/boot_progress.h"
# object: source, its digest, whether the patch changes it
UNITS = {
    "osfmk/DEVELOPMENT/arm_init.o": ("osfmk/arm/arm_init.c",
        "8dc6ab51fdf2689afd8071df7ddf7f9a063fd0da41cf15163e16b79cf5f2ff50", True),
    "osfmk/DEVELOPMENT/debug.o": ("osfmk/kern/debug.c",
        "061de685fab552a0031ab547d75600a16b9d993a54740b461760ebf038b8b5be", True),
    "osfmk/DEVELOPMENT/machine_routines.o": ("osfmk/arm64/machine_routines.c",
        "9eda506bb12eb80516987b3c75d27ecd7113684650fd7a7895052e32fb3bb4a0", True),
    "osfmk/DEVELOPMENT/sleh.o": ("osfmk/arm64/sleh.c",
        "b6758f8d2783651f8881dc3997878c4027309ec0303d3700077c742a69f3ac28", True),
    "pexpert/DEVELOPMENT/pe_fiq.o": ("pexpert/arm/pe_fiq.c",
        "c67135846514ce529291ae9566adc091cc3a8dd64ad6f643d4deb862f13bc194", True),
    "osfmk/DEVELOPMENT/startup.o": ("osfmk/kern/startup.c",
        "c4f226c70e0ae819609e56837298f071c979a22fe8d71986c4c06f8de11bdcc2", False),
    "osfmk/DEVELOPMENT/video_console.o": ("osfmk/console/video_console.c",
        "e6196daa2cb7d9c7ae080f3a75e70f5f63da5e9cea11f7d32bf3f24efb08cea5", False),
    "osfmk/DEVELOPMENT/serial_console.o": ("osfmk/console/serial_console.c",
        "66c1d4c709836891be5fd6cc858cab400ad627a02591b45369024cdc43b45c36", False),
    "bsd/DEVELOPMENT/bsd_init.o": ("bsd/kern/bsd_init.c",
        "d12a88ac0a47d1748dd87b8c0650b685c362062f95352775a59baf216b3650ed", False),
}
# data that video_console.c includes; the parent build declared only its own units
INCLUDED = {
    "osfmk/console/iso_font.c":
        "48e6340485eaeb2c2a283927f374a511d5e016de69e6ef87377f35fab7370500",
    "osfmk/console/progress_meter_data.c":
        "d74c0bfdda67767935bfde046ecd13de408e0c0bdecda22bc83e8f28e7147c5e",
}
SYMBOLS = ("_boot_progress_early", "_boot_progress_stage", "_boot_progress_putc")


def recorded_command(source, root, name, linked_object):
    """The command that produced the object the input kernel was linked from."""
    for entry in source["commands"]:
        argv = entry["argv"]
        if "-o" in argv and argv[argv.index("-o") + 1] == linked_object:
            return list(argv[:argv.index("-MD")] if "-MD" in argv else argv), entry["cwd"]
    require(Path(linked_object) == root / startup.OBJECTS / name, "no recorded command for " + linked_object)
    record = json.loads((root / startup.OBJECTS / (name + ".json")).read_text().strip().rstrip(","))
    return list(record["arguments"]), record["directory"]


def first_light_command(argv, tree, relative, compiled, output, overlays):
    source = tree / relative
    inputs = [i for i, value in enumerate(argv) if value.endswith("/" + Path(relative).name)]
    require(len(inputs) == argv.count("-o") == 1, "ambiguous compile command: " + relative)
    argv = list(argv)
    argv[inputs[0]] = str(compiled)
    argv[argv.index("-o") + 1] = str(output)
    require(argv.count("XNU_BOOT_PROGRESS=0") == 1, "command does not select boot progress: " + relative)
    argv[argv.index("XNU_BOOT_PROGRESS=0")] = "XNU_BOOT_PROGRESS=1"
    argv[1:1] = ["-DXNU_ROUTE_A_TB371FC_USB_CONSOLE=1"]
    if "--no-default-config" not in argv:
        argv[1:1] = ["--no-default-config"]
    argv[1:1] = ["-iquote", str(source.parent)]
    for overlay in reversed(overlays):  # the first one is searched first
        argv = startup.with_overlay(argv, overlay)
    return argv


def check_mmu_probe(data):
    """boot_progress.c must read PAR_EL1 after every AT.

    Darwin's assembler takes ';' as a comment, so an earlier version lost the
    read and called every address writable. The compiler said nothing.
    """
    words = [value & ~0x1f for value in struct.unpack(f"<{len(data) // 4}I", data[:len(data) & ~3])]
    probes = [at for at, word in enumerate(words) if word == 0xd5087820]  # at s1e1w, xN
    require(probes, "boot_progress.o does not probe the MMU")
    require(all(words[at + 1] == 0xd5033fdf & ~0x1f and words[at + 2] == 0xd5387400 for at in probes),
            "boot_progress.o has an AT without ISB and PAR_EL1 read")
    return len(probes)


def build(args):
    root, source_path = args.build_root.resolve(), args.build_report.resolve()
    out = crypto.fresh(args.output.absolute())
    journal = crypto.Journal(out)
    report = dict(schema="route-a-first-light-build-v1", status="failed", build_verified=False,
                  build_root=str(root), kernel_boot_verified=False, physical_device_boot_verified=False,
                  started_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    try:
        report["source_report"] = journal.protect(source_path)
        source = json.loads(source_path.read_text())
        require(source["build_verified"] and source.get("launchd") is not None,
                "the input must be a verified build with the launchd increment")
        checked = lambda record: macos.protect_record(journal, record)
        for record in source["inputs"]:
            actual = journal.protect(record["path"], tool=record.get("kind") == "tool")
            require(actual == record, "source build input changed: " + record["path"])
        checked(source["kernel"])
        unsealed, listing = checked(source["link"]["unsealed_kernel"]), checked(source["link"]["filelist"])
        for relative, digest in INCLUDED.items():
            crypto.pin(root / ".cache/xnu-work" / relative, digest)
            journal.protect(root / ".cache/xnu-work" / relative)
        for path in (Path(__file__), PATCH, NEW_SOURCE, USB_CONSOLE_SOURCE, USB_CONSOLE_HEADER):
            journal.protect(path)
        environment = dict(source["environment"])
        (out / "tmp").mkdir()
        for key in ("TMPDIR", "TEMP", "TMP", "CLANG_MODULE_CACHE_PATH", "XDG_CACHE_HOME"):
            environment[key] = str(out / "tmp")
        plan, cwd = {"argv": source["link"]["argv"]}, Path(source["link"]["cwd"])

        (out / "baseline").mkdir()
        baseline = out / "baseline" / Path(unsealed["path"]).name
        journal.execute(macos.redirected_link(plan, baseline, listing["path"], out / "baseline/kernel.map"),
                        "baseline-link", cwd=cwd, env=environment, timeout=180)
        require(crypto.sha(baseline.read_bytes()) == unsealed["sha256"], "input kernel does not relink byte for byte")
        report["baseline_relink_identical"] = True

        tree, patch = root / ".cache/xnu-work", PATCH.read_bytes()
        overlay = out / "overlay"
        header = overlay / "kern/boot_progress.h"
        header.parent.mkdir(parents=True)
        journal.protect(tree / HEADER)
        header.write_bytes(startup.replay_patch((tree / HEADER).read_bytes(), patch, HEADER))
        journal.protect(header)
        overlays = [overlay, Path(source["launchd"]["overlay"])]
        rows = Path(listing["path"]).read_text().splitlines()
        report["units"] = {}
        (out / "source").mkdir()

        def compile_unit(name, relative, compiled, linked_object, output):
            argv, directory = recorded_command(source, root, name, linked_object)
            argv = first_light_command(argv, tree, relative, compiled, output, overlays)
            journal.protect(argv[0], tool=True)
            dependencies = macos.compile_command(journal, argv, "first-light-" + output.stem,
                                                 cwd=Path(directory), env=environment, timeout=300)
            read = Path(dependencies["dependency_file"]["path"]).read_text()
            require("boot_progress.h" not in read.replace(str(header), ""),
                    "compiler did not use the patched boot_progress.h: " + relative)
            report["units"][output.name] = dict(source=relative, object=journal.protect(output))

        inventory = source["macos_prepared_inventory_sha256"]
        for name, (relative, digest, patched) in UNITS.items():
            original = crypto.pin(tree / relative, macos.runtime.source_hashes(inventory).get(relative, digest))
            journal.protect(tree / relative)
            compiled = tree / relative
            if patched:
                compiled = out / "source" / Path(relative).name
                # All three IRQ hunks follow the enlarged Sosetta block in the pinned sleh.c.
                delta = 115 if relative == "osfmk/arm64/sleh.c" and inventory == macos.runtime.DISPLAY_INVENTORY else 0
                compiled.write_bytes(startup.replay_patch(original, patch, relative, line_delta=delta))
                journal.protect(compiled)
            linked = [row for row in rows if Path(row).name == Path(name).name]
            require(len(linked) == 1, "original object is ambiguous: " + name)
            output = out / Path(name).name
            compile_unit(name, relative, compiled, linked[0], output)
            rows = macos.replace_object(rows, output.name, str(output), expected=linked[0])
            if relative == "osfmk/console/video_console.c":
                # The new unit has no recipe of its own; the console is its closest neighbour.
                compile_unit(name, relative, NEW_SOURCE, linked[0], out / "boot_progress.o")
                rows.append(str(out / "boot_progress.o"))
                report["mmu_probes"] = check_mmu_probe((out / "boot_progress.o").read_bytes())
                compile_unit(name, relative, USB_CONSOLE_SOURCE, linked[0], out / "tb371fc_usb_dwc3_cdc.o")
                rows.append(str(out / "tb371fc_usb_dwc3_cdc.o"))

        final = out / "link.filelist"
        final.write_text("\n".join(rows) + "\n")
        linked = out / Path(unsealed["path"]).name
        journal.execute(macos.redirected_link(plan, linked, final, out / "kernel.map"),
                        "first-light-link", cwd=cwd, env=environment, timeout=180)
        journal.execute([str(args.nm), "-u", str(linked)], "undefined")
        require(not (out / "undefined.stdout").read_text().strip(), "kernel has undefined symbols")
        data, seal = crypto.seal_kernel(linked.read_bytes())
        kernel = out / "kernel.first-light.macho"
        kernel.write_bytes(data)
        strict = crypto.loader.strict_kernel(data)
        for symbol in SYMBOLS:
            crypto.symbol_span(strict, data, symbol, 1)
        report["launchd_kernel"] = startup.launchd_kernel_contract(data)
        config = json.loads(crypto.loader.CONFIG.read_text())
        symbols = crypto.loader.check_entry_symbols(strict, config, data)
        sources = crypto.loader.public_sources(config, args.loader_sources.resolve())
        crypto.load_kernel(journal, sources, out / "loader", args.cc, kernel, data, strict, symbols,
                           (root / crypto.ASSYM_REL).read_text())
        report.update(status="built_linked_loaded", build_verified=True, seal=seal,
                      kernel=journal.protect(kernel), link_map=journal.protect(out / "kernel.map"))
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    report["commands"], report["input_recheck"] = journal.commands, journal.recheck()
    if not report["input_recheck"]["unchanged"]:
        report.update(status="failed", build_verified=False, error="declared inputs changed during the build")
    startup.save(out / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--build-root", type=Path, required=True)
    parser.add_argument("--build-report", type=Path, required=True, help="report.json of the --with-launchd build")
    parser.add_argument("--loader-sources", type=Path, required=True)
    parser.add_argument("--nm", type=Path, required=True)
    parser.add_argument("--cc", type=Path, default=Path("/usr/bin/cc"))
    parser.add_argument("--output", type=Path, required=True)
    report = build(parser.parse_args())
    print(json.dumps({key: report[key] for key in ("status", "kernel", "error") if key in report}, indent=2))
    return 0 if report["build_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
