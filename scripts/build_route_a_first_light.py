#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Add the TB371FC first-light evidence to an already verified Route A kernel.

The input is a finished build_route_a_macos_startup.py report. Its kernel is
relinked byte for byte first. Then eleven units are compiled with their own
recorded commands, plus new units, and the kernel is linked again:

- boot_progress.c (new): console text and level blocks on the bootloader's
  panel, the same text in RAM, and a finite APSS watchdog time per level;
- pe_fiq.c, sleh.c: the virtual timer as a Group 1 interrupt when the GIC has
  two Security states, where Group 0 belongs to EL3;
- start.s, IOCPU.cpp, SecondaryCpu.cpp (new): the other seven processors, started
  through PSCI, with SGI 0 as the interrupt between processors;
- CpuFrequency.cpp (new): the clocks of the processors, only with a boot-arg;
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
PHASE2A_PATCH = HERE.parent / "patches/route-a-first-light-phase2a-12377.patch"
NEW_SOURCE = HERE / "route_a_first_light/boot_progress.c"
USB_CONSOLE_SOURCE = HERE / "route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.c"
SECONDARY_CPU_SOURCE = HERE.parent / "package/Tb371fcCpu/SecondaryCpu.cpp"
CPU_FREQUENCY_SOURCE = HERE.parent / "package/Tb371fcCpu/CpuFrequency.cpp"
USB_CONSOLE_HEADER = HERE / "route_a_tb371fc_usb_console/source/tb371fc_usb_dwc3_cdc.h"
HEADER = "osfmk/kern/boot_progress.h"
PHASE2A_EXTRA_UNITS = {
    # IOStartIOKit.cpp comes from the launchd increment's patched source directory.
    "iokit/DEVELOPMENT/IOStartIOKit.cpo": ("iokit/Kernel/IOStartIOKit.cpp",
        "14b31c4411b858ac52e39b0abec7bdb4132d3ef6686f7ea60c706781591ff645", True),
    "iokit/DEVELOPMENT/IOPlatformExpert.cpo": ("iokit/Kernel/IOPlatformExpert.cpp",
        "59650602ded0f82dbc8000463042a592d72acceee28caa23da1f6b1699eff476", False),
    "iokit/DEVELOPMENT/IOKitBSDInit.cpo": ("iokit/bsddev/IOKitBSDInit.cpp",
        "5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd", False),
}
PHASE2A_PATCHED_BASE = {"osfmk/kern/startup.c", "bsd/kern/bsd_init.c"}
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
    "osfmk/DEVELOPMENT/start.o": ("osfmk/arm64/start.s",
        "115d15ee67b62c480b2122ced06bfd64e0151c514cf63a2cd578a1feff19548d", True),
    "iokit/DEVELOPMENT/IOCPU.cpo": ("iokit/Kernel/IOCPU.cpp",
        "832013e8681fab08cc9552a060a631786b372716a3b78ef3ed1b1edf544a9d13", True),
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
SYMBOLS = ("_boot_progress_early", "_boot_progress_stage", "_boot_progress_putc",
           "_boot_progress_irq", "_pe_init_fiq")
PHASE2A_SYMBOLS = SYMBOLS + ("_boot_progress_complete",)


def recorded_command(source, root, name, linked_object):
    """The command that produced the object the input kernel was linked from."""
    for entry in source["commands"]:
        argv = entry["argv"]
        if "-o" in argv and argv[argv.index("-o") + 1] == linked_object:
            return list(argv[:argv.index("-MD")] if "-MD" in argv else argv), entry["cwd"]
    require(Path(linked_object) == root / startup.OBJECTS / name, "no recorded command for " + linked_object)
    record = json.loads((root / startup.OBJECTS / (name + ".json")).read_text().strip().rstrip(","))
    return list(record["arguments"]), record["directory"]


def first_light_command(argv, tree, relative, compiled, output, overlays, disable_board_hw=False):
    source = tree / relative
    inputs = [i for i, value in enumerate(argv) if value.endswith("/" + Path(relative).name)]
    require(len(inputs) == argv.count("-o") == 1, "ambiguous compile command: " + relative)
    argv = list(argv)
    argv[inputs[0]] = str(compiled)
    argv[argv.index("-o") + 1] = str(output)
    if not relative.endswith(".s"):  # XNU gives its assembler no such definition
        require(argv.count("XNU_BOOT_PROGRESS=0") == 1, "command does not select boot progress: " + relative)
        argv[argv.index("XNU_BOOT_PROGRESS=0")] = "XNU_BOOT_PROGRESS=1"
    argv[1:1] = ["-DXNU_ROUTE_A_TB371FC_USB_CONSOLE=1"]
    if disable_board_hw:
        for i, arg in enumerate(argv):
            if arg == "XNU_ROUTE_A_TB371FC_BOARD_HW=1":
                argv[i] = "XNU_ROUTE_A_TB371FC_BOARD_HW=0"
    if "--no-default-config" not in argv:
        argv[1:1] = ["--no-default-config"]
    argv[1:1] = ["-iquote", str(source.parent), "-iquote", str(NEW_SOURCE.parent)]
    for overlay in reversed(overlays):  # the first one is searched first
        argv = startup.with_overlay(argv, overlay)
    return argv


def patch_phase2a_header(header_bytes):
    header_text = header_bytes.decode("utf-8")
    if_anchor = "#if defined(XNU_BOOT_PROGRESS) && XNU_BOOT_PROGRESS\n"
    else_anchor = "#else\n"
    require(if_anchor in header_text, "boot_progress.h missing XNU_BOOT_PROGRESS #if anchor")
    require(else_anchor in header_text, "boot_progress.h missing #else anchor")
    orig_endif = header_text.rfind("#endif")
    require(orig_endif != -1 and orig_endif > header_text.find(else_anchor),
            "boot_progress.h missing closing #endif")
    updated = header_text.replace(
        if_anchor,
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n" + if_anchor
        + "void boot_progress_complete(const char *, unsigned);\n",
        1,
    )
    require(updated != header_text, "boot_progress.h #if replacement had no effect")
    header_text = updated
    updated = header_text.replace(
        else_anchor,
        "#else\n#define boot_progress_complete(...) ((void)0)\n",
        1,
    )
    require(updated != header_text, "boot_progress.h #else replacement had no effect")
    header_text = updated
    idx = header_text.rfind("#endif")
    require(idx != -1, "boot_progress.h missing closing #endif")
    header_text = header_text[:idx] + "#ifdef __cplusplus\n}\n#endif\n" + header_text[idx:]
    return header_text.encode("utf-8")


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


# Private board payloads are distinct from the public SQE accepted by
# route_a_native_adreno. Never add a fallback to the model firmware.
BOARD_FW = {
    # linux-firmware's qcom/a650_gmu.bin and the tablet's own are the same file
    "gmu": ("a650_gmu.bin", ("df79fa8482fcc7587bb239b9c9e2b24bce4729893b990fe3f82b30da8175b01c",)),
    # the tablet's own, then linux-firmware's qcom/a650_sqe.fw, which Fedora runs on this board
    "sqe": ("a650_sqe.fw", ("b4c27420fd6a5c6b511b254cc0fad8cdd40eea38ceb3418f895a1084f4460487",
                            "c863ceac3a823af215205d7803776bfdc68098c2c2a5d2fd05b4aa77cd336b4b")),
}


def compile_board_gpu(journal, root, directory, environment, units, rows):
    """Compile the mode 9 subset only. No EARLY_BOOT hook, user client, ZAP or N2."""
    import route_a_native_adreno as native

    directory = directory.resolve(strict=True)
    require(not directory.is_relative_to(crypto.ROOT), "private firmware must be outside the repository")
    assembly = [".section __DATA,__const"]
    for kind, (name, digests) in BOARD_FW.items():
        path = directory / name
        require(not path.is_symlink() and path.stat().st_mode & 0o077 == 0, "expected a private firmware file")
        require(journal.protect(path)["sha256"] in digests, "unexpected board firmware: " + name)
        symbol = "_native_gpu_" + kind + "_firmware"
        assembly.extend([".p2align 4", f".globl {symbol}, {symbol}_size", f"{symbol}:",
                         f'.incbin "{name}"', f"{symbol}_size:", f".long {symbol}_size - {symbol}"])
    journal.protect(Path(native.__file__))
    recipes = {}
    for suffix, recipe in native.RECIPES.items():
        path = root / native.RECIPE_DIRECTORY / recipe
        journal.protect(path)
        recipes[suffix] = json.JSONDecoder().raw_decode(path.read_text())[0]
        compiler = Path(recipes[suffix]["arguments"][0]).resolve(strict=True)
        require(str(compiler) in journal.records and journal.records[str(compiler)].get("kind") == "tool",
                "GPU recipe does not use a verified kernel compiler")
    includes = [crypto.ROOT / part for part in native.INCLUDES] + [NEW_SOURCE.parent]
    for directory_includes in includes:
        for header in directory_includes.glob("*.h"):
            journal.protect(header)
    out = journal.out
    asm = out / "board_gpu.S"
    asm.write_text("\n".join(assembly) + "\n")
    journal.protect(asm)
    payload = out / "board_gpu.o"
    journal.execute([recipes[".c"]["arguments"][0], "--no-default-config", "--target=arm64-apple-ios27.0",
                     "-c", str(asm), "-o", str(payload)], "board-gpu-payload", cwd=directory, env=environment)
    units[payload.name] = dict(source=asm.name, object=journal.protect(payload))
    rows.append(str(payload))
    for src in native.sources():
        if src.parent.name == "Tb371fcGpu" and src.name != "GpuProbe.cpp":
            continue
        if src.name in ("NativeAdrenoPublish.cpp", "NativeAdrenoUserClient.cpp", "NativeAdrenoSubmit.cpp",
                        "NativeAdrenoTimer.cpp", "NativeAdrenoIrq.cpp"):
            continue
        journal.protect(src)
        record = recipes[src.suffix]
        obj = out / (src.stem + ".board.o")
        argv = native.unit_command(record, src, obj, includes) + ["-DTB371FC_FIRST_LIGHT_GPU=1"]
        macos.compile_command(journal, argv, "board-" + src.stem, cwd=Path(record["directory"]),
                              env=environment, timeout=300)
        units[obj.name] = dict(source=str(src.relative_to(crypto.ROOT)), object=journal.protect(obj))
        rows.append(str(obj))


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
        for path in (Path(__file__), PATCH, NEW_SOURCE, NEW_SOURCE.parent / "dwc3_console.h", NEW_SOURCE.parent / "hw_probes.h", NEW_SOURCE.parent / "rpmh_probes.h", NEW_SOURCE.parent / "p2d_probes.h", NEW_SOURCE.parent / "p2f_probes.h", USB_CONSOLE_SOURCE, USB_CONSOLE_HEADER, SECONDARY_CPU_SOURCE,
                     CPU_FREQUENCY_SOURCE):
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

        phase2a = getattr(args, "phase2a", False)
        gpu_dir = getattr(args, "board_gpu_firmware", None)
        if gpu_dir:
            require(phase2a, "the GPU probe requires --phase2a")
            out.chmod(0o700)
            journal.protect(NEW_SOURCE.parent / "p2i_gpu.h")
        if phase2a:
            journal.protect(PHASE2A_PATCH)
        tree, patch = root / ".cache/xnu-work", PATCH.read_bytes()
        p2a_patch = PHASE2A_PATCH.read_bytes() if phase2a else None
        overlay = out / "overlay"
        header = overlay / "kern/boot_progress.h"
        header.parent.mkdir(parents=True)
        journal.protect(tree / HEADER)
        header_bytes = startup.replay_patch((tree / HEADER).read_bytes(), patch, HEADER)
        if phase2a:
            header_bytes = patch_phase2a_header(header_bytes)
        header.write_bytes(header_bytes)
        journal.protect(header)
        overlays = [overlay, Path(source["launchd"]["overlay"])]
        rows = Path(listing["path"]).read_text().splitlines()
        report["units"] = {}
        (out / "source").mkdir()

        def compile_unit(name, relative, compiled, linked_object, output, disable_board_hw=False):
            argv, directory = recorded_command(source, root, name, linked_object)
            argv = first_light_command(argv, tree, relative, compiled, output, overlays,
                                       disable_board_hw=disable_board_hw)
            if gpu_dir and compiled == NEW_SOURCE:
                argv.append("-DTB371FC_FIRST_LIGHT_GPU=1")
            journal.protect(argv[0], tool=True)
            dependencies = macos.compile_command(journal, argv, "first-light-" + output.stem,
                                                 cwd=Path(directory), env=environment, timeout=300)
            read = Path(dependencies["dependency_file"]["path"]).read_text()
            require("boot_progress.h" not in read.replace(str(header), ""),
                    "compiler did not use the patched boot_progress.h: " + relative)
            report["units"][output.name] = dict(source=relative, object=journal.protect(output))

        inventory = source["macos_prepared_inventory_sha256"]
        owner_ufs_units = source.get("owner_ufs_root", {}).get("units", {})
        for name, (relative, digest, patched) in UNITS.items():
            base_name = Path(name).name
            if base_name in owner_ufs_units and relative == "bsd/kern/bsd_init.c":
                owner_src = owner_ufs_units[base_name]["source"]
                original = crypto.pin(Path(owner_src["path"]), owner_src["sha256"])
                journal.protect(Path(owner_src["path"]))
                compiled = Path(owner_src["path"])
            else:
                original = crypto.pin(tree / relative, macos.runtime.source_hashes(inventory).get(relative, digest))
                journal.protect(tree / relative)
                compiled = tree / relative
            content = original
            modified = False
            if patched:
                # The IRQ hunks follow the enlarged Sosetta block in the pinned sleh.c; the include hunk precedes it.
                delta = macos.runtime.SLEH_LINE_DELTAS.get(inventory, 0) if relative == "osfmk/arm64/sleh.c" else 0
                content = startup.replay_patch(content, patch, relative, line_delta=delta,
                                               delta_from=macos.runtime.SLEH_DELTA_FROM)
                modified = True
            if phase2a and relative in PHASE2A_PATCHED_BASE:
                content = startup.replay_patch(content, p2a_patch, relative)
                modified = True
            if modified:
                compiled = out / "source" / Path(relative).name
                compiled.write_bytes(content)
                journal.protect(compiled)
            linked = [row for row in rows if Path(row).name == Path(name).name]
            require(len(linked) == 1, "original object is ambiguous: " + name)
            output = out / Path(name).name
            compile_unit(name, relative, compiled, linked[0], output)
            rows = macos.replace_object(rows, output.name, str(output), expected=linked[0])
            if relative == "iokit/Kernel/IOCPU.cpp":
                compile_unit(name, relative, SECONDARY_CPU_SOURCE, linked[0], out / "SecondaryCpu.o")
                rows.append(str(out / "SecondaryCpu.o"))
                compile_unit(name, relative, CPU_FREQUENCY_SOURCE, linked[0], out / "CpuFrequency.o")
                rows.append(str(out / "CpuFrequency.o"))
            if relative == "osfmk/console/video_console.c":
                # The new unit has no recipe of its own; the console is its closest neighbour.
                compile_unit(name, relative, NEW_SOURCE, linked[0], out / "boot_progress.o")
                rows.append(str(out / "boot_progress.o"))
                report["mmu_probes"] = check_mmu_probe((out / "boot_progress.o").read_bytes())
                compile_unit(name, relative, USB_CONSOLE_SOURCE, linked[0], out / "tb371fc_usb_dwc3_cdc.o")
                rows.append(str(out / "tb371fc_usb_dwc3_cdc.o"))

        if phase2a:
            launchd_src_dir = Path(source["launchd"]["overlay"]).parent / "source"
            for name, (relative, digest, from_launchd) in PHASE2A_EXTRA_UNITS.items():
                base_name = Path(name).name
                if base_name in owner_ufs_units and relative == "iokit/bsddev/IOKitBSDInit.cpp":
                    owner_src = owner_ufs_units[base_name]["source"]
                    src_path = Path(owner_src["path"])
                    original = crypto.pin(src_path, owner_src["sha256"])
                    journal.protect(src_path)
                    txt = original.decode("utf-8")
                    inc_anchor = "#include <kern/startup.h>\n"
                    done_anchor = "\tchar namep[8];\n\tif (needNetworkKexts"
                    require(inc_anchor in txt and done_anchor in txt,
                            "owner-ufs IOKitBSDInit.cpp anchors missing for phase2a overlay")
                    txt = txt.replace(inc_anchor, inc_anchor + "#include <kern/boot_progress.h>\n", 1)
                    txt = txt.replace(
                        done_anchor,
                        "#if defined(XNU_BOOT_PROGRESS) && XNU_BOOT_PROGRESS\n"
                        "\t{\n\t\tchar root_arg[32];\n"
                        "\t\tif (boot_progress_active() &&\n"
                        "\t\t    !PE_parse_boot_argn(\"rd\", root_arg, sizeof(root_arg)) &&\n"
                        "\t\t    !PE_parse_boot_argn(\"rootdev\", root_arg, sizeof(root_arg))) {\n"
                        "\t\t\tboot_progress_complete(\"waiting-for-IOMedia (no root disk)\", 10);\n"
                        "\t\t}\n\t}\n#endif\n\n" + done_anchor,
                        1,
                    )
                    patched_bytes = txt.encode("utf-8")
                else:
                    src_path = (launchd_src_dir / Path(relative).name) if from_launchd else (tree / relative)
                    original = crypto.pin(src_path, digest)
                    journal.protect(src_path)
                    patched_bytes = startup.replay_patch(original, p2a_patch, relative)
                compiled = out / "source" / Path(relative).name
                compiled.write_bytes(patched_bytes)
                journal.protect(compiled)
                linked = [row for row in rows if Path(row).name == Path(name).name]
                require(len(linked) == 1, "original object is ambiguous: " + name)
                output = out / Path(name).name
                compile_unit(name, relative, compiled, linked[0], output,
                             disable_board_hw=(relative == "iokit/Kernel/IOStartIOKit.cpp"))
                rows = macos.replace_object(rows, output.name, str(output), expected=linked[0])

        if gpu_dir:
            compile_board_gpu(journal, root, gpu_dir, environment, report["units"], rows)
        final = out / "link.filelist"
        final.write_text("\n".join(rows) + "\n")
        linked = out / Path(unsealed["path"]).name
        final_argv = macos.redirected_link(plan, linked, final, out / "kernel.map")
        link_env = dict(source["link"]["environment"])
        journal.execute(final_argv, "first-light-link", cwd=cwd, env=link_env, timeout=180)
        journal.execute([str(args.nm), "-u", str(linked)], "undefined")
        require(not (out / "undefined.stdout").read_text().strip(), "kernel has undefined symbols")
        data, seal = crypto.seal_kernel(linked.read_bytes())
        kernel = out / "kernel.first-light.macho"
        kernel.write_bytes(data)
        strict = crypto.loader.strict_kernel(data)
        req_symbols = PHASE2A_SYMBOLS if phase2a else SYMBOLS
        if gpu_dir:
            req_symbols += ("_tb371fc_first_light_gpu", "_native_gpu_gmu_firmware", "_native_gpu_sqe_firmware")
            for name, _ in BOARD_FW.values():
                require((gpu_dir / name).read_bytes() in data, "firmware payload missing from linked kernel")
        for symbol in req_symbols:
            crypto.symbol_span(strict, data, symbol, 1)
        report["launchd_kernel"] = startup.launchd_kernel_contract(data)
        config = json.loads(crypto.loader.CONFIG.read_text())
        symbols = crypto.loader.check_entry_symbols(strict, config, data)
        sources = crypto.loader.public_sources(config, args.loader_sources.resolve())
        crypto.load_kernel(journal, sources, out / "loader", args.cc, kernel, data, strict, symbols,
                           (root / crypto.ASSYM_REL).read_text())
        from build_route_a_macos_platform import verify_linked_platform
        kernel_id = journal.protect(kernel)
        unsealed_id = journal.protect(linked)
        filelist_id = journal.protect(final)
        link_map_id = journal.protect(out / "kernel.map")
        retained_kernel = crypto.retained_startup_native_contract(data)
        require(retained_kernel.get("required") is True, "first-light kernel lost retained startup calls")
        platform_ver = verify_linked_platform(
            kernel, out / "kernel.map", Path(source["platform_report"]["path"]),
            Path(source["runtime_candidate"]["path"]), inventory,
            recompiled_sleh=report["units"]["sleh.o"]["object"],
        )
        for copy_key in ("macos_prepared_inventory_sha256", "macos_configuration",
                         "platform_archives_linked", "platform_report", "runtime_candidate",
                         "runtime_link_report", "archive", "retained_startup", "pacga_runtime",
                         "environment", "amfi_stack", "vm_hint", "native_pan", "launchd"):
            if copy_key in source:
                report[copy_key] = source[copy_key]
        report["link"] = dict(argv=final_argv, cwd=str(cwd), environment=link_env,
                              filelist=filelist_id, unsealed_kernel=unsealed_id,
                              link_map=link_map_id)
        report["first_light"] = dict(
            phase2a=phase2a,
            overlay=str(overlay),
            units=report["units"],
            mmu_probes=report["mmu_probes"],
            required_symbols=list(req_symbols),
        )
        from arm64_lowering import pacga
        report["pacga_runtime"] = pacga.runtime_kernel(kernel)
        report["retained_startup_kernel"] = {k: v for k, v in retained_kernel.items() if k != "required"}
        report["platform_link_verification"] = platform_ver
        report["undefined_symbol_count"] = 0
        report["inputs"] = list(journal.records.values())
        report.update(status="built_linked_loaded", build_verified=True, seal=seal,
                      kernel=kernel_id, link_map=link_map_id)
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
    parser.add_argument("--phase2a", action="store_true",
                        help="include Phase 2A IOKit/platform/trust_cache/pthread markers and bounded IORTC wait")
    parser.add_argument("--board-gpu-firmware", type=Path,
                        help="private board GMU and SQE directory for probe-hw=p2i-gpu (requires --phase2a)")
    parser.add_argument("--output", type=Path, required=True)
    report = build(parser.parse_args())
    print(json.dumps({key: report[key] for key in ("status", "kernel", "error") if key in report}, indent=2))
    return 0 if report["build_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
