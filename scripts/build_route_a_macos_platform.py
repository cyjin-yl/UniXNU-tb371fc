#!/usr/bin/env python3
"""Build ArmDTPlatform/ArmCpu against the independent macOS kernel ABI.

The recorded kernel still uses an iOS-platform compiler triple; the actual OS
selection is XNU_TARGET_OS_OSX.  This adapter consumes that build's own C++/C
recipes, never the old generic-kernel recipe pins.  It only creates archives
and, when needed, a source-backed cpu.o callback replacement.  The caller must
link them and check their constructors before claiming provider integration.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_route_a_kernel_callback as callback
import route_a_fileset_native as native
import build_route_a_macos_runtime as runtime
import build_route_a_platform as platform
import link_route_a_platform as linker

ROOT = Path(__file__).resolve().parents[1]
OBJECTS = Path("build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837")
SCHEMA = "route-a-macos-platform-build-v1"
require = platform.require
identity = platform.file_identity
save_json = platform.save_json


def verify_identity(record):
    path = Path(record["path"])
    require(path.is_absolute(), "input identity must use an absolute path")
    current = identity(path)
    require(current["sha256"] == record["sha256"] and
            current["size"] == record.get("size", record.get("bytes")),
            "retained input changed: " + str(path))
    return path.resolve()


def require_macos_recipe(recipe):
    """The shared Darwin triple cannot distinguish the two kernel OS ABIs."""
    args = recipe["arguments"]
    definitions, undefinitions = {}, set()
    index = 1
    while index < len(args):
        arg = args[index]
        if arg in ("-D", "-U"):
            require(index + 1 < len(args), "missing macro argument")
            value = args[index + 1]
            index += 1
        elif arg.startswith(("-D", "-U")):
            value, arg = arg[2:], arg[:2]
        else:
            index += 1
            continue
        name, _, value = value.partition("=")
        if arg == "-D":
            definitions[name] = value or "1"
        else:
            undefinitions.add(name)
        index += 1
    require(definitions.get("XNU_TARGET_OS_OSX") == "1" and
            "XNU_TARGET_OS_OSX" not in undefinitions and
            "XNU_TARGET_OS_IOS" not in definitions,
            "compiler recipe does not exclusively select the macOS kernel OS")
    return {"kernel_os": "XNU_TARGET_OS_OSX", "target_value": "1"}


def verify_macos_compiler(recipe, environment, frozen_inputs, kernel_compiler):
    """Bind the actual compiler to the one that built this kernel.

    `kernel_compiler` comes from the build's own receipt chain
    (runtime.kernel_compiler). Prefer a matching runtime inventory entry when
    present; the recorded compiler hash remains mandatory.
    """
    compiler = Path(recipe["arguments"][0])
    cross = Path(environment["CROSS_CLANG"])
    prefix = Path(environment["UNIXNU_TOOLCHAIN"]).resolve()
    require(compiler.is_absolute() and cross.is_absolute() and compiler.is_file() and cross.is_file(),
            "macOS recipe/compiler environment lacks an existing absolute compiler")
    require(compiler.resolve() == cross.resolve() and compiler.resolve().is_relative_to(prefix),
            "recipe compiler differs from the retained macOS CROSS_CLANG tool")
    current = identity(compiler)
    require(current["sha256"] == kernel_compiler["sha256"],
            "C++ compiler differs from the compiler that built this macOS kernel")
    matches = [entry for entry in frozen_inputs.values()
               if Path(entry["path"]).resolve() == compiler.resolve()]
    for entry in matches:
        verify_identity(entry)
    return {**current, "realpath": str(compiler.resolve()), "cross_clang": identity(cross),
            "runtime_inventory_entries_verified": len(matches),
            "identity_basis": "runtime inventory and kernel build receipt" if matches
                              else "kernel build receipt and CROSS_CLANG"}


def macro_command(argv, destination):
    """Keep ABI flags but redirect/remove every compile-only output."""
    result, index = [], 0
    while index < len(argv):
        arg = argv[index]
        if arg == "-o":
            require(index + 1 < len(argv), "missing compiler output")
            result.extend((arg, str(destination)))
            index += 2
            continue
        if arg in ("-MF", "-MJ", "-MT", "-MQ"):
            require(index + 1 < len(argv), "missing dependency output")
            index += 2
            continue
        if arg in ("-c", "-MD", "-MMD", "-MP") or arg.startswith(("-MF", "-MJ", "-MT", "-MQ")):
            index += 1
            continue
        result.append(arg)
        index += 1
    require(result.count("-o") == 1, "expected one isolated macro output")
    return result + ["-E", "-dM"]


def check_macros(path):
    macros = dict(re.findall(r"^#define\s+([A-Za-z_]\w*)\s+(.*)$", path.read_text(), re.M))
    require(macros.get("XNU_TARGET_OS_OSX") == "1" and "XNU_TARGET_OS_IOS" not in macros,
            "preprocessed provider does not target macOS")
    require("__arm64e__" not in macros and macros.get("__ARM_KERNEL_PROTECT__", "0") == "0",
            "provider selected an incompatible pointer/thread ABI")
    return dict(kernel_os="XNU_TARGET_OS_OSX", compiler_platform="arm64-apple-ios27.0",
                ordinary_arm64=True, arm_kernel_protect=0,
                native_gicv3=macros.get("XNU_NATIVE_GICV3", "0"), macros=identity(path))


def callback_object_evidence(path):
    raw = path.read_bytes()
    _, symbols, sections, relocations = callback.object_layout(raw)
    decoder, decoder_id = callback.decoder_identity()
    evidence = callback.callback_evidence(raw, symbols, sections, relocations, decoder)
    return {"object": identity(path), "definition": linker.hook_definition(linker.macho(raw, 1)),
            "bounded_codegen": evidence, "decoder": decoder_id}


def callback_input(build, filelist, out, execution, freeze, compiler, baseline_frozen):
    objects = [Path(row) for row in filelist]
    matches = [p for p in objects if p.name == "cpu.o"]
    require(len(matches) == 1, "runtime filelist has no unique cpu.o")
    original = matches[0]
    require(original.resolve().is_relative_to(build), "cpu.o is outside the independent macOS build")
    require(str(original) in baseline_frozen, "runtime did not bind its original cpu.o")
    verify_identity(baseline_frozen[str(original)])
    freeze(original)
    parsed = linker.macho(original.read_bytes(), 1)
    if any(s["name"] == linker.CALLBACK_SYMBOL for s in parsed["symbols"]["defined_external"]):
        evidence = callback_object_evidence(original)
        return {"already_in_runtime": True, **evidence}

    source = build / callback.SOURCE_RELATIVE
    recipe_path = original.with_suffix(".o.json")
    recipe = json.loads(recipe_path.read_text().strip().rstrip(","))
    require_macos_recipe(recipe)
    require(Path(recipe["arguments"][0]).resolve() == compiler.resolve(), "callback compiler differs from the macOS C++ compiler")
    require(Path(recipe["directory"]).resolve() / recipe["output"] == original.resolve(),
            "callback recipe does not produce the retained macOS cpu.o")
    freeze(recipe_path)
    before = freeze(source)
    config = json.loads((ROOT / "configs/route-a-kernel-callback.json").read_text())
    patch = ROOT / config["patch"]["path"]
    patch_id = callback.verify_patch(patch, config["patch"])
    freeze(patch)
    selected = linker.apply_cpu_patch(source.read_bytes(), patch.read_bytes())
    destination = out / "callback"
    destination.mkdir()
    modified = destination / "cpu.c"
    modified.write_bytes(selected)
    argv, changes = callback.replay_recipe(recipe, build, modified, destination)
    macro_path = destination / "macros.txt"
    result = execution.run("callback-macros", macro_command(argv, macro_path), destination)
    require(result["exit_code"] == 0, "callback macro preprocessing failed")
    macros = check_macros(macro_path)
    result = execution.run("callback-compile", argv, destination)
    require(result["exit_code"] == 0, "source-backed callback compilation failed")
    replacement = destination / "cpu.o"
    deps = platform.dependencies(destination / "dependencies.d", destination,
                                 [build, Path(execution.env["UNIXNU_TOOLCHAIN"]), destination])
    for entry in deps:
        freeze(Path(entry["path"]))
    evidence = callback_object_evidence(replacement)
    old = {s["name"] for s in parsed["symbols"]["defined_external"]}
    after = linker.macho(replacement.read_bytes(), 1)
    new = {s["name"] for s in after["symbols"]["defined_external"]}
    require(new == old | {linker.CALLBACK_SYMBOL}, "callback changes other externally defined symbols")
    return {"already_in_runtime": False, "original_object": identity(original),
            "replacement_object": identity(replacement), "source_before": before,
            "source_after": identity(modified), "patch": patch_id, "provenance": config["provenance"],
            "recipe": identity(recipe_path), "recipe_changes": changes,
            "configuration": macros, **evidence}


def link_payload(report_path, expected_kernel):
    """Recheck compiled bytes before another adapter consumes these archives."""
    report = json.loads(report_path.read_text())
    require(report.get("schema") == SCHEMA and report.get("status") == "archives-built" and
            report.get("retained_inputs_unchanged") is True, "macOS platform build is incomplete")
    kernel = verify_identity(report["kernel"])
    require(kernel == expected_kernel.resolve(), "platform was compiled for another runtime kernel")
    frozen = json.loads(verify_identity(report["frozen_inputs"]).read_text())
    for record in frozen.values():
        verify_identity(record)
    components = report.get("components", [])
    require(len(components) == 2 and {c.get("name") for c in components} == set(linker.COMPONENTS),
            "macOS platform report must contain both real providers")
    records = []
    for component in components:
        require(component["status"] == "archive_built", "provider archive is not complete")
        configuration = component["configuration"]
        macro_path = verify_identity(configuration["macros"])
        require(check_macros(macro_path) == configuration, "provider macOS configuration evidence differs")
        obj, archive = verify_identity(component["object"]), verify_identity(component["archive"])
        members = linker.archive_members(archive.read_bytes())
        require(len(members) == 1 and members[0]["name"] == component["name"] + ".o" and
                members[0]["sha256"] == identity(obj)["sha256"], "archive/object contents differ")
        parsed = linker.macho(obj.read_bytes(), 1)
        require(not parsed["symbols"]["common_external"], "provider has unexpected common symbols")
        records.append({"name": component["name"], "archive": identity(archive),
                        "member": {k:v for k,v in members[0].items() if k != "data"}, "macho": parsed})
    item = report["callback"]
    if not item["already_in_runtime"]:
        verify_identity(item["original_object"])
        replacement = verify_identity(item["replacement_object"])
        actual = callback_object_evidence(replacement)
        require(actual["bounded_codegen"] == item["bounded_codegen"], "callback generated-code evidence changed")
    return records, item


# The board-provider archive's GIC SPI controller (scripts/route_a_gic_spi,
# archive member route_a_gic_spi.cpp.o) names the interrupt backend it uses by
# the symbols it imports, so admission derives the required providers from the
# actual controller object rather than from a fixed list:
# - native GICv3 (the target since #130): sleh.c's FIQ hook pointer from build
#   fix native-gicv3-fiq-spi, a data definition in the kernel's own sleh.o;
# - ArmCpu (the controller before #130): ArmCpu's SPI functions, which must
#   replace the board archive's weak stand-ins.
# A controller built without XNU_NATIVE_GICV3 imports neither and is never
# published, so it needs no provider. The controller and sleh.o are bound to
# the runtime link report's records (board_provider_archive, objects.sleh), so
# neither a rewritten archive nor a same-named object elsewhere passes.
SPI_CONTROLLER_MEMBER = "route_a_gic_spi.cpp.o"
SPI_CONTROLLER_PUBLISH_SYMBOL = "_RouteAGicSpiControllerPublish"
ARMCPU_SPI_SYMBOLS = ("_armcpu_spi_attach", "_armcpu_spi_mask")
NATIVE_GICV3_SPI_SYMBOLS = ("_gic_v3_fiq_spi_handler",)
NATIVE_GICV3_SPI_OWNER = "sleh.o"
SPI_BACKENDS = {"armcpu": ARMCPU_SPI_SYMBOLS, "native-gicv3-fiq": NATIVE_GICV3_SPI_SYMBOLS, "none": ()}


def strong_spi_definition(parsed, name, row=None, *, executable=True, owner="ArmCpu",
                          required_size=None, required_alignment=None):
    definitions = [symbol for symbol in parsed["symbols"]["defined_external"] if symbol["name"] == name]
    require(len(definitions) == 1 and (definitions[0]["n_type"] & 0xE) == 0xE and
            not definitions[0]["n_desc"] & 0x80 and definitions[0]["n_sect"] > 0,
            f"{owner} does not provide a strong section-backed SPI definition: {name}")
    definition = definitions[0]
    sections = [section for section in parsed["sections"] if section["index"] == definition["n_sect"]]
    require(len(sections) == 1 and bool(sections[0]["flags"] & 0x80000400) == executable,
            f"{owner} SPI definition is not in {'an executable' if executable else 'a data'} section: {name}")
    section = sections[0]
    if executable or parsed["file_type"] == 2:
        segments = [segment for index, segment in enumerate(parsed["segments"])
                    if index == section["segment_index"]]
        require(len(segments) == 1, f"{owner} SPI definition has no actual parent segment: {name}")
        segment = segments[0]
    if executable:
        require(segment["initprot"] & linker.VM_PROT_EXECUTE,
                f"{owner} SPI definition is not in an executable segment: {name}")
    size = row["size"] if row is not None else (1 if required_size is None else required_size)
    require(size > 0 and section["addr"] <= definition["value"] and
            definition["value"] + size <= section["addr"] + section["size"],
            f"{owner} SPI definition has no {'executable function body' if executable else 'data body'}: {name}")
    if required_alignment is not None:
        require(definition["value"] % required_alignment == 0,
                f"{owner} SPI definition is not {required_alignment}-byte aligned: {name}")
    if row is not None:
        require(definition["value"] == row["address"],
                f"{name} is not the strong {owner} definition at its mapped kernel address")
    if parsed["file_type"] == 2:
        # MH_OBJECT sections are relocatable inputs, not final VM mappings.
        # In the linked image, section flags alone do not establish storage.
        require(not segment["flags"] & linker.SG_HIGHVM,
                f"{owner} SPI definition uses an unsupported high-VM segment: {name}")
        require(segment["initprot"] & ~segment["maxprot"] == 0,
                f"{owner} SPI segment initial protection exceeds its maximum: {name}")
        relative = section["addr"] - segment["vmaddr"]
        require(segment["vmaddr"] + segment["vmsize"] <= 1 << 64 and
                0 <= relative <= segment["vmsize"] and
                section["size"] <= segment["vmsize"] - relative,
                f"{owner} SPI section is outside its parent memory mapping: {name}")
        if not executable:
            # The hook is installed at runtime, after final-image fixups.
            require(segment["initprot"] & linker.VM_PROT_WRITE and
                    not segment["flags"] & linker.SG_READ_ONLY,
                    f"{owner} SPI hook is not in writable mapped storage: {name}")
        zero_fill = (section["flags"] & 0xFF) in {1, 0xC, 0x12}
        require(not executable or not zero_fill,
                f"{owner} SPI code has no file-backed body: {name}")
        if not zero_fill:
            require(relative <= segment["filesize"] and
                    section["size"] <= segment["filesize"] - relative and
                    section["offset"] == segment["fileoff"] + relative,
                    f"{owner} SPI section does not match its parent file mapping: {name}")
    return definition


def runtime_link_record(report_path, original_kernel):
    """The runtime link report that the platform report names, read through its identity."""
    report = json.loads(report_path.read_text())
    require(isinstance(report.get("runtime_report"), dict), "macOS platform report names no runtime link report")
    runtime = json.loads(verify_identity(report["runtime_report"]).read_text())
    require(runtime.get("schema") == "route-a-macos-runtime-link-v1" and
            runtime.get("status") == "linked-and-validated" and runtime.get("retained_inputs_unchanged") is True,
            "macOS runtime link report is incomplete")
    require(isinstance(runtime.get("kernel"), dict) and
            verify_identity(runtime["kernel"]) == Path(original_kernel).resolve(),
            "macOS runtime link report names a different original kernel")
    return runtime


def spi_controller(objects):
    """The linked GIC SPI controller member and the backend its imports name.

    A backend symbol counts only as an undefined reference, except for the
    historical ArmCpu controller's documented weak stand-ins. Native hooks may
    never be supplied by the controller itself."""
    members = [path for path in objects.values() if path.endswith(f"({SPI_CONTROLLER_MEMBER})")]
    require(len(members) <= 1, "link map has more than one GIC SPI controller")
    if not members:
        return None, "none"
    archive_path, _, member_name = members[0][:-1].rpartition("(")
    found = [m for m in linker.archive_members(Path(archive_path).read_bytes()) if m["name"] == member_name]
    require(len(found) == 1, "GIC SPI controller is not a unique archive member")
    parsed = linker.macho(found[0]["data"], 1)
    strong_spi_definition(parsed, SPI_CONTROLLER_PUBLISH_SYMBOL, owner="GIC SPI controller")
    symbols = parsed["symbols"]
    backend_names = {name for names in SPI_BACKENDS.values() for name in names}
    defined = [record for record in symbols["records"]
               if record["name"] in backend_names and record["n_type"] & 0xE]
    weak_legacy = {record["name"] for record in defined
                   if record["name"] in ARMCPU_SPI_SYMBOLS and record["n_desc"] & 0x80 and
                   record["n_sect"] > 0}
    require(len(weak_legacy) == len(defined),
            f"GIC SPI controller defines its interrupt backend itself: {[r['name'] for r in defined]}")
    common = sorted(record["name"] for record in symbols["records"]
                    if record["name"] in backend_names and record["n_type"] & 0xE == 0 and record["value"])
    require(not common, f"GIC SPI controller uses an unsupported common backend allocation: {common}")
    names = {record["name"] for record in symbols["strong_undefined"] + symbols["weak_undefined"]} | weak_legacy
    used = [backend for backend, symbols in SPI_BACKENDS.items() if symbols and names & set(symbols)]
    require(len(used) <= 1, f"GIC SPI controller names more than one interrupt backend: {used}")
    backend = used[0] if used else "none"
    require(names >= set(SPI_BACKENDS[backend]), f"GIC SPI controller names only part of its {backend} backend")
    return members[0], backend


def bind_spi_controller(controller, runtime):
    """The controller must be the member of the board archive the runtime link recorded.

    A board archive that holds a controller must have it in the link map, so a
    missing map entry is not read as a controller that names no backend."""
    board = runtime.get("link_inputs", {}).get("extra_kernel_link_inputs", {}).get("board_provider_archive")
    if board is None:
        require(controller is None, "GIC SPI controller is not from a recorded board archive")
        return
    archive = verify_identity(board)
    held = [m for m in linker.archive_members(archive.read_bytes()) if m["name"] == SPI_CONTROLLER_MEMBER]
    require(len(held) <= 1, "board archive holds more than one GIC SPI controller")
    if controller is None:
        require(not held, "board archive's GIC SPI controller is missing from the link map")
        return
    require(Path(controller[:-1].rpartition("(")[0]).resolve() == archive and held,
            "GIC SPI controller is not the recorded board archive's member")


def spi_backend_definitions(text, components, linked, runtime, recompiled_sleh=None):
    """recompiled_sleh is the identity of a later reviewed compile of the same
    sleh.c. The startup receipt that names it must verify that compile itself
    (build_route_a_macos_startup.verify_launchd)."""
    objects, symbols = linker.parse_link_map(text)
    controller, backend = spi_controller(objects)
    cpu = [c for c in components if c["name"] == "ArmCpu"]
    require(len(cpu) == 1, "platform link has no single ArmCpu member")
    definitions = {}
    for name in SPI_BACKENDS[backend]:
        rows = [row for row in symbols if row["name"] == name]
        owners = [objects.get(row["object_index"]) for row in rows]
        if backend == "armcpu":
            member = f"{cpu[0]['archive']['path']}({cpu[0]['member']['name']})"
            require(len(rows) == 1 and owners == [member], f"{name} is not ArmCpu's definition: {owners}")
            strong_spi_definition(cpu[0]["macho"], name)
            strong_spi_definition(linked, name, rows[0])
        else:
            sleh = runtime.get("objects", {}).get(Path(NATIVE_GICV3_SPI_OWNER).stem)
            require(isinstance(sleh, dict), f"runtime link report names no {NATIVE_GICV3_SPI_OWNER}")
            if recompiled_sleh is not None:
                require(str(verify_identity(sleh)) not in objects.values(),
                        f"link still contains the replaced {NATIVE_GICV3_SPI_OWNER}")
                sleh = recompiled_sleh
            sleh_path = verify_identity(sleh)
            strong_spi_definition(linker.macho(sleh_path.read_bytes(), 1), name,
                                  executable=False, owner=NATIVE_GICV3_SPI_OWNER,
                                  required_size=8, required_alignment=8)
            require(len(rows) == 1 and isinstance(owners[0], str) and "(" not in owners[0] and
                    Path(owners[0]).resolve() == sleh_path,
                    f"{name} is not the runtime link's own {NATIVE_GICV3_SPI_OWNER} definition: {owners}")
            require(rows[0]["size"] == 8 and rows[0]["address"] % 8 == 0,
                    f"{name} is not an aligned pointer-sized hook: {rows[0]['size']} at 0x{rows[0]['address']:x}")
            strong_spi_definition(linked, name, rows[0], executable=False, owner=NATIVE_GICV3_SPI_OWNER)
        definitions[name] = owners[0]
    bind_spi_controller(controller, runtime)
    return {"controller": controller, "backend": backend, "definitions": definitions}


def resolved_constructor_tables(raw, parsed):
    """Constructor tables as addresses, for the link-map member check.

    The ordinary startup link stores plain addresses. The fileset-metadata
    relink (relink_route_a_fileset.py) stores format-6 chained rebases, so the
    raw words are encodings (b11's native kernel: 0x10000000a22ea8 for
    0xfffffff007a26ea8). Each constructor slot must then be a rebase site; only
    the copy handed to the check is rewritten."""
    ncmds, sizeofcmds = struct.unpack_from("<2I", raw, 16)
    cursor, chained = 32, False
    for _ in range(ncmds):
        command, length = struct.unpack_from("<2I", raw, cursor)
        chained |= command == 0x80000034  # LC_DYLD_CHAINED_FIXUPS
        cursor += length
    if not chained:
        return raw
    rebases = native.offset_fixups(raw)
    data = bytearray(raw)
    for section in parsed["sections"]:
        if section["name"] != "__mod_init_func":
            continue
        for site in range(section["addr"], section["addr"] + section["size"], 8):
            require(site in rebases, "constructor slot is not a chained rebase")
            struct.pack_into("<Q", data, section["offset"] + site - section["addr"], rebases[site][0])
    return bytes(data)


def verify_linked_platform(kernel, map_path, report_path, original_kernel, expected_inventory=None,
                           recompiled_sleh=None):
    components, cpu = link_payload(report_path, original_kernel)
    raw = kernel.read_bytes()
    parsed = linker.macho(raw, 2)
    require(not parsed["symbols"]["strong_undefined"] and not parsed["symbols"]["weak_undefined"],
            "linked macOS platform kernel has unresolved symbols")
    text, decoding = linker.decode_link_map(map_path.read_bytes())
    result = linker.verify_link_map(text, components, parsed, resolved_constructor_tables(raw, parsed))
    baseline = runtime_link_record(report_path, original_kernel)
    spi = spi_backend_definitions(text, components, parsed, baseline, recompiled_sleh)
    inventory = baseline.get("prepared_inventory_sha256")
    if inventory == runtime.DISPLAY_INVENTORY or expected_inventory == runtime.DISPLAY_INVENTORY:
        require(spi["backend"] == "native-gicv3-fiq",
                "display provider requires the native GIC FIQ controller")
    if expected_inventory is not None:
        require(inventory == expected_inventory, "fileset and runtime preparation differ")
    if inventory == runtime.DISPLAY_INVENTORY:
        build_root = Path(json.loads(report_path.read_text())["build_root"])
        frozen = json.loads(verify_identity(baseline["frozen_inputs"]).read_text())
        runtime.check_native_board(baseline, build_root, frozen)
    result.update(link_map_decoding=decoding, callback_definition=linker.hook_definition(parsed),
                  spi_backend=spi)
    if not cpu["already_in_runtime"]:
        objects, _ = linker.parse_link_map(text)
        require(str(Path(cpu["replacement_object"]["path"]).resolve()) in objects.values() and
                str(Path(cpu["original_object"]["path"]).resolve()) not in objects.values(),
                "link map did not replace the original macOS cpu.o")
    return result


def build(args):
    build_root, receipt = args.build_root.resolve(), args.runtime_report.resolve()
    baseline = json.loads(receipt.read_text())
    require(baseline.get("schema") == "route-a-macos-runtime-link-v1" and
            baseline.get("status") == "linked-and-validated" and
            baseline.get("retained_inputs_unchanged") is True, "independent macOS runtime build is not complete")
    environment = dict(baseline["environment"])
    require(environment["UNIXNU_XNU_TARGET"] == "macosx" and
            environment["DARWIN_TRIPLE"] == "arm64-apple-ios27.0", "unexpected macOS kernel/compiler ABI")
    kernel = verify_identity(baseline["kernel"])
    prefix = Path(environment["UNIXNU_TOOLCHAIN"]).resolve()
    sources = args.sources.resolve()
    out = platform.new_output(args.output, [build_root, receipt.parent, sources, prefix])
    report = dict(schema=SCHEMA, status="preparing", build_root=str(build_root),
                  runtime_report=identity(receipt), kernel=identity(kernel), runner=identity(Path(__file__)),
                  commands=[], components=[], provider_kernel_link_verified=False,
                  complete_board_archive_closure=False, kernel_boot_verified=False,
                  apple_userspace_verified=False, physical_device_boot_verified=False)
    frozen = {}

    def freeze(path):
        record = identity(path)
        previous = frozen.setdefault(record["path"], record)
        require(previous == record, "input changed while capturing: " + str(path))
        return record

    try:
        freeze(receipt)
        freeze(kernel)
        objroot = build_root / OBJECTS
        recipe_path = objroot / "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
        recipe = json.loads(recipe_path.read_text().strip().rstrip(","))
        require_macos_recipe(recipe)
        require(Path(recipe["directory"]).resolve() == objroot / "iokit/DEVELOPMENT",
                "C++ recipe directory is outside the independent macOS objects")
        compiler = Path(recipe["arguments"][0])
        require(compiler.resolve().is_relative_to(prefix), "C++ compiler is outside the retained toolchain")
        bootstrap = json.loads(verify_identity(baseline["bootstrap_report"]).read_text())
        require(bootstrap["environment"]["CROSS_CLANG"] == environment["CROSS_CLANG"] and
                bootstrap["environment"]["UNIXNU_TOOLCHAIN"] == environment["UNIXNU_TOOLCHAIN"],
                "runtime changed the independently built macOS compiler environment")
        baseline_frozen_path = verify_identity(baseline["frozen_inputs"])
        baseline_frozen = json.loads(baseline_frozen_path.read_text())
        compiler_evidence = runtime.kernel_compiler(baseline)
        report["compiler"] = verify_macos_compiler(recipe, environment, baseline_frozen, compiler_evidence)
        report["compiler"]["kernel_compiler_basis"] = compiler_evidence["basis"]
        compile_labels = {"compile-status", "compile-sleh", "compile-locore"}
        runtime_compiles = [c for c in baseline["commands"] if c["label"] in compile_labels]
        require(len(runtime_compiles) == len(compile_labels) and
                {c["label"] for c in runtime_compiles} == compile_labels and
                all(c["exit_code"] == 0 and Path(c["argv"][0]).resolve() == compiler.resolve()
                    for c in runtime_compiles),
                "runtime translation units used a different or unqualified compiler")
        report["compiler"]["runtime_compile_commands_verified"] = sorted(compile_labels)
        if compiler_evidence["basis"] != "bootstrap report":
            report["compiler"]["historical_evidence"] = freeze(runtime.HISTORICAL_COMPILER_EVIDENCE)
        freeze(baseline_frozen_path)
        freeze(Path(environment["CROSS_CLANG"]))
        prep = json.loads((build_root / ".route-a/preparation-report.json").read_text())
        runtime.check_native_board(baseline, build_root, baseline_frozen)
        if baseline.get("prepared_inventory_sha256") == runtime.DISPLAY_INVENTORY:
            freeze(build_root / ".route-a/source-inventory.json")
        require(prep["source_inventory_sha256"] == baseline["prepared_inventory_sha256"],
                "platform recipes do not belong to the independently prepared macOS build")
        freeze(recipe_path)
        freeze(compiler)
        freeze(Path(recipe["file"]))
        freeze(build_root / ".route-a/preparation-report.json")
        freeze(Path(baseline["bootstrap_report"]["path"]))
        links = [c for c in baseline["commands"] if c["label"] == "runtime-link" and c["exit_code"] == 0]
        require(len(links) == 1 and links[0]["argv"].count("-filelist") == 1, "runtime lacks a unique actual link command")
        filelist = Path(links[0]["argv"][links[0]["argv"].index("-filelist") + 1])
        freeze(filelist)
        rows = filelist.read_text().splitlines()
        require(rows and len(rows) == len(set(rows)), "empty or duplicated runtime object list")
        original = Path(recipe["directory"]) / recipe["output"]
        require(str(original) in rows, "macOS C++ recipe object was not in the runtime link")
        require(str(original) in baseline_frozen, "runtime did not bind the original C++ object")
        verify_identity(baseline_frozen[str(original)])
        freeze(original)
        config = json.loads(platform.CONFIG.read_text())
        freeze(platform.CONFIG)
        for module in (platform, callback, linker, runtime):
            freeze(Path(module.__file__).resolve())
        ar = Path(shutil.which(args.ar) or "")
        require(ar.is_file(), "LLVM ar is required")
        freeze(ar)
        (out / "tmp").mkdir()
        environment.pop("temporary_files", None)
        environment.update(TMPDIR=str(out / "tmp"), TEMP=str(out / "tmp"), TMP=str(out / "tmp"),
                           CLANG_MODULE_CACHE_PATH=str(out / "tmp"), XDG_CACHE_HOME=str(out / "tmp"))
        report["environment"] = environment
        execution = platform.Execution(out, report, environment)
        result = execution.run("archiver-version", [ar, "--version"], out)
        require(result["exit_code"] == 0 and "LLVM" in Path(result["stdout"]).read_text(), "archiver lacks LLVM Darwin support")
        report["recipe"] = freeze(recipe_path)
        report["source_snapshots"] = {}
        for spec in config["components"]:
            name = spec["name"]
            snapshot = platform.snapshot_source(sources / name, spec, out / "sources" / name)
            report["source_snapshots"][name] = snapshot
            source = out / "sources" / name / spec["translation_unit"]
            argv, _ = platform.replay_recipe(recipe, build_root, source, out / name,
                        config["upstream_compile_policy"]["warnings"], config["retained_recipe_warnings"])
            macros = out / (name + ".macros")
            result = execution.run(name + "-macros", macro_command(argv, macros), Path(recipe["directory"]))
            require(result["exit_code"] == 0, name + " macro preprocessing failed")
            configuration = check_macros(macros)
            component = platform.compile_component(spec, snapshot, recipe, build_root, prefix, out, ar,
                        config["upstream_compile_policy"]["warnings"], execution, config["retained_recipe_warnings"])
            require(component["status"] == "archive_built", name + " compilation did not complete")
            component["configuration"] = configuration
            for entry in json.loads(Path(component["dependencies"]["path"]).read_text()):
                freeze(Path(entry["path"]))
        report["callback"] = callback_input(build_root, rows, out, execution, freeze, compiler, baseline_frozen)
        for record in frozen.values():
            verify_identity(record)
        save_json(out / "frozen-inputs.json", frozen)
        report.update(status="archives-built", retained_inputs_unchanged=True,
                      frozen_inputs=identity(out / "frozen-inputs.json"))
    except Exception as exc:
        report.update(status="failed", error=type(exc).__name__ + ": " + str(exc))
        raise
    finally:
        report["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        save_json(out / "report.json", report)
        print(json.dumps({k:report[k] for k in ("status", "error") if k in report}, indent=2), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", type=Path, required=True)
    parser.add_argument("--runtime-report", type=Path, required=True)
    parser.add_argument("--sources", type=Path, required=True, help="parent of the two pinned clean provider checkouts")
    parser.add_argument("--ar", default="llvm-ar-19")
    parser.add_argument("--output", type=Path, required=True)
    build(parser.parse_args())


if __name__ == "__main__":
    main()
