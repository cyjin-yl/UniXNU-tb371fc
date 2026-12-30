#!/usr/bin/env python3
"""Relink a verified macOS CoreCrypto build with its real OSKext once owner.

OSKext is recompiled, with an explicit optional stack allocator increment for
AMFI's reviewed stack-window import. The existing source-provider archive,
runtime objects and platform archives remain identified inputs. Reproduce the original
unsealed kernel before replacing the unique OSKext object, then seal and load
the new candidate. Provider startup execution remains a separate observation.
"""
from __future__ import annotations

import argparse
import copy
import datetime
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_route_a_macos_corecrypto as macos
import route_a_owner_ram_root as owner_ram_root
import route_a_owner_ufs_root as owner_ufs_root
import route_a_native_adreno as native_adreno
import route_a_native_display as native_display
import route_a_native_input as native_input
import verify_route_a_macos_vm_hint as vm_hint
from route_a_arm_init_pan import verify_arm_init_pan as arm_init_pan
from route_a_copyio_pan import verify_copyio_pan as copyio_pan

crypto = macos.crypto
pacga = macos.pacga
require = crypto.require
save = crypto.save

# These are the actual independent macOS recipes, not the retained iPadOS
# recipe in crypto.STARTUP_PINS. They are pinned by macos.recipe_digest, which
# replaces the build root and toolchain path, so a rebuild on another host
# matches. "130-patch" is the 2026-12-04 build (its raw bytes, under
# /run-work/macos-build, had SHA-256 b8cd7280... and cbbc1452... for stack.o).
# The Stage 6F profile's recipe is that recipe plus exactly the three
# -D XNU_ROUTE_A_TB371FC_{I2C,TLMM_PERIPH,BOARD_HW}=1 board defines; removing
# them and restoring the original roots reproduces both raw pins byte for byte.
MACOS_STARTUP_RECIPE_DIGESTS = {
    "130-patch": "9ab7deb239ddee7c1f532627b953676ad7652851953af0797611034a0fde8e08",
    "stage6f-131-patch": "70469a7e28110c640acf82fb9f3d686d7a4abb0344455c4aeb5348c9f48d6cfd",
}
STACK_RECIPE_DIGESTS = {
    "130-patch": "93e9029a4bb9168bc4ad97c1ca677fa6589ab69197503d39188fbfa470fb5bac",
    "stage6f-131-patch": "98853bdaf96b33c5ce76f1e79b440193cff678dbcf35356205847a3039e2f560",
}
STACK_SOURCE = "osfmk/kern/stack.c"
STACK_RECIPE = "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/stack.o.json"
STACK_PATCH = "patches/route-a-macos-kernel-stack-shift.patch"
VM_SOURCE = "osfmk/arm64/arm_vm_init.c"
VM_HINT_BUILD_KIND = "retained-startup-amfi-stack-and-vm-hint-increment"
VM_RECIPE = "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/arm_vm_init.o.json"
# The 2026-12-05 recipe's raw bytes under /run-work/macos-build had SHA-256
# 865750a1... (verify_route_a_macos_vm_hint.RECIPE_SHA); the Stage 6F recipe
# again differs only by the three board defines.
VM_RECIPE_DIGESTS = {
    "130-patch": "0af7441273223847393499e5953be0ad5d6ba345b6e3cafe6cfc2de201cec757",
    "stage6f-131-patch": "dd5f9c32b3f0d2e4068f3ad3deb1fc1d8e9204b3075974564587da00851b0262",
}
# copyio.c and arm_init.c carry PAN code that BCM2837.h compiles out by default.
# A77/A55 take SPAN=0 exceptions with PAN set, so the default objects fault
# forever on the first copyout. The change is one macro plus the assembler
# feature the generic CPU lacks; both sources stay byte for byte unmodified.
PAN_BUILD_KIND = "retained-startup-amfi-stack-vm-hint-and-native-pan-increment"
PAN_ARGUMENTS = ("-Xclang", "-target-feature", "-Xclang", "+pan")
PAN_UNITS = {
    "copyio": dict(source="osfmk/arm64/copyio.c", object="copyio.o",
                   sha256="3be70427aebd03f130de44ca06db5adcbf16a9576fa43b9ccc47a50f29930456",
                   recipes={"stage6f-131-patch": "f3747a4146bf9f7924c974c14d5eb842c431bdcb5218e454cb3840c10f9a2174"}),
    "arm_init": dict(source="osfmk/arm/arm_init.c", object="arm_init.o",
                     sha256="8dc6ab51fdf2689afd8071df7ddf7f9a063fd0da41cf15163e16b79cf5f2ff50",
                     recipes={"stage6f-131-patch": "d2f0f2313a7d9bc33e5940e241fb47f55e388046e8b2324d0e8093b0aab8ca0c"}),
}
# Apple's launchd needs three more reviewed source changes (docs/
# ROUTE_A_MACOS_STAGE4_APPLE_DYLD_LAUNCHD.md and ..._STAGE5_...): a 39-bit user
# address space, the public lockdown sysctl, and an IOAESAccelerator so that
# AppleImage4 can finish. The first changes two headers. They are compiled from
# an overlay directory. Recompiled are the units that use the address-space
# sizes and those that refer to native_pt_attr, which adds pmap_data and
# pmap_tests to the six of Stage 4. Most other units differ in one expression
# only, the mask that VM_KERNEL_STRIP_PTR applies to user pointers. They keep
# the 38-bit mask.
LAUNCHD_BUILD_KIND = "retained-startup-amfi-stack-vm-hint-native-pan-and-launchd-increment"
LAUNCHD_PATCHES = {
    "va": ("patches/route-a-macos-t0sz25-independent-user-va-12377.patch",
           "95528fa8bd2634baf33f0c3fb4ae1e40ae4453af9e69a96551cd9ca6919605fa"),
    "lockdown": ("patches/route-a-macos27-lockdown-mode-public-sysctl-12377.patch",
                 "33674e5791bf48893238654eefedde171199314208b05058d47bb93a0347feb7"),
    "aes": ("patches/route-a-macos-dev-aes-provider-board-hw-12377.patch",
            "946ce4b9d4226a8aa33cee25e889dd96f1dd3d2adc408e66eb8ff556950fce04"),
}
# overlay include path: source, its digest, digest after the patch
LAUNCHD_HEADERS = {
    "arm/pmap/pmap_pt_geometry.h": ("osfmk/arm/pmap/pmap_pt_geometry.h",
        "907e6976800f9fcc205590df56676861ab465bf05e75d0cc8b04923403de082a",
        "6c06ac1ae4d6688b9ec9401f525c03dae051409b9d6057b7c6a48456bd0b9914"),
    "pexpert/arm64/BCM2837.h": ("pexpert/pexpert/arm64/BCM2837.h",
        "753d8288358b8fcaff64b1435b3c1fe7f94a03a497d81d24a2b68797f40b5b1d",
        "bc93d1b39d8675a01a79b678ebd7968918e6222d0e45e3465baa1923a4c08399"),
}
OBJECTS = "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/"
PACGA_UNITS = ("sleh", "locore")  # these take the runtime builder's recorded command
# object: source, its digest, recipe arguments digest, patch, digest after the patch
LAUNCHD_UNITS = {
    "osfmk/DEVELOPMENT/pmap.o": ("osfmk/arm/pmap/pmap.c",
        "a907fc74b9c2b2deeb46efa46f06f01a78098bd6a97b750c2a9a23d314c0d541",
        "8e878653c03a100a3af7b348fce2c56390599b81f947393dcf45f392f0237337",
        "va", "3fc495483b78c41426d09542a7523f035f2da4c5a67797c2df0ca7774d608bc8"),
    "osfmk/DEVELOPMENT/pmap_data.o": ("osfmk/arm/pmap/pmap_data.c",
        "aabf378bb1c2e8bd73a46443397422e50e5b1687aaf71ab8b501d710b5f5717d",
        "c3e0bcdc0546c681f0437c3c3ef87e32a831a6a938f7d0b3e5430fe598eb8629",
        None, None),
    "osfmk/DEVELOPMENT/pmap_tests.o": ("osfmk/tests/pmap_tests.c",
        "c0cd53b492ad492f84e070034f98e7fe79c1f185edd5ee62eb0fb40f2f98812a",
        "484b51435e0f740bbf7c771aee22b4b81eea9e1a34c60dcbfdc539f71df3d0f5",
        None, None),
    "osfmk/DEVELOPMENT/sleh.o": ("osfmk/arm64/sleh.c",
        "b6758f8d2783651f8881dc3997878c4027309ec0303d3700077c742a69f3ac28",
        "a803f2e8975311ecfe5e35013f595ea5d1da31e60963f23d29b0acd44a495dd6",
        None, None),
    "osfmk/DEVELOPMENT/start.o": ("osfmk/arm64/start.s",
        "115d15ee67b62c480b2122ced06bfd64e0151c514cf63a2cd578a1feff19548d",
        "951f933e5a807e2e7deac8ea279febbdc400bd72f8fc75e6b01dc5383c0a505b",
        None, None),
    "osfmk/DEVELOPMENT/locore.o": ("osfmk/arm64/locore.s",
        "bba47eb65e9f8c27b1414606fdb088ef4bf6b230e0ce26ebf0c2d8271d83b228",
        "04adc31c20574ffcc8f2fcdad34d2f4a57f62a0faeeda46f914e63a54c8e52d6",
        None, None),
    "bsd/DEVELOPMENT/sysctl.o": ("bsd/dev/arm64/sysctl.c",
        "9ecd7b1ed4fa73509d4b1cb005b9d1c977106c30514cde21b32285283e4f4b03",
        "df6b1f9f8aaa74cdb700e7ec062723193ca695780f5d21c9e733537f6ce5278d",
        None, None),
    "bsd/DEVELOPMENT/lockdown_mode.o": ("bsd/kern/lockdown_mode.c",
        "9c04766eec41ae0ee8749ab698d605604f600ccb37f6d181e2d673f3fba04dcf",
        "0a4f026922e8c59e7dd982e18ff4c6d46a4f0de1189bf1f95c510012ef6e9175",
        "lockdown", "0b5cb40b8194281879bfceb36fd955af4e7c14557c173f598510b5575b0ad686"),
    "iokit/DEVELOPMENT/IOStartIOKit.cpo": ("iokit/Kernel/IOStartIOKit.cpp",
        "7ec28ed1bae153bbcd9dc9b5724115375c3ae8f8417f0c5baf6baa6eb827d924",
        "0c6430a6817e86ce625dc456cddc2cf97896bbadd6707f423222301bdd56bca8",
        "aes", "217159212033a0a9f119f454a8db43e36bbb32e69b06e80e9d34298101f85b17"),
}
LAUNCHD_DEFINES = {"IOStartIOKit": ("-DXNU_ROUTE_A_TB371FC_NATIVE_AES=1",)}
STACK_PINS = {
    "source": "c1bfddf91ec4fcdc982f0edee755aaf1f384f7faa4b09f064131d124b439befe",
    "patch": "523b5fc41eadf8f616116ee5ae9f1ef3ee3a28d3c3f7e93e8f1cbfdd575b7ae1",
    "derived": "275f7a8978195edd40e231d94cfe9539dc9c5b43bc9e5578290952107e20c829",
}


def apply_stack_patch(original, patch):
    """Replay the two pinned source hunks without fuzz, relocation or tools."""
    require(crypto.sha(original) == STACK_PINS["source"] and crypto.sha(patch) == STACK_PINS["patch"],
            "stack allocator source or reviewed patch identity differs")
    marker = b"--- a/osfmk/kern/stack.c\n"
    require(patch.count(marker) == 1, "stack patch lacks its unique source header")
    # The pinned preamble records the original patch and the corrected guard
    # explanation; it is provenance rather than an additional source edit.
    lines = patch[patch.index(marker):].splitlines(keepends=True)
    require(lines[:2] == [b"--- a/osfmk/kern/stack.c\n", b"+++ b/osfmk/kern/stack.c\n"],
            "stack patch names another source")
    source, output, cursor, delta, index, hunks = original.splitlines(keepends=True), [], 0, 0, 2, 0
    while index < len(lines):
        match = re.fullmatch(rb"@@ -([1-9][0-9]*),([1-9][0-9]*) \+([1-9][0-9]*),([1-9][0-9]*) @@\n", lines[index])
        require(match is not None, "unsupported stack patch hunk header")
        old_start, old_count, new_start, new_count = map(int, match.groups())
        start = old_start - 1
        require(cursor <= start and start + old_count <= len(source) and new_start == old_start + delta,
                "stack patch hunk positions differ")
        index += 1
        old, new = [], []
        while index < len(lines) and not lines[index].startswith(b"@@"):
            line = lines[index]
            require(line.endswith(b"\n") and line[:1] in (b" ", b"+", b"-"), "invalid stack patch line")
            if line[:1] != b"+":
                old.append(line[1:])
            if line[:1] != b"-":
                new.append(line[1:])
            index += 1
        require(len(old) == old_count and len(new) == new_count and source[start:start + old_count] == old,
                "stack patch source context or line counts differ")
        output.extend(source[cursor:start]); output.extend(new)
        cursor, delta, hunks = start + old_count, delta + new_count - old_count, hunks + 1
    output.extend(source[cursor:])
    result = b"".join(output)
    require(hunks == 2 and crypto.sha(result) == STACK_PINS["derived"], "patched stack allocator identity differs")
    return result


def replay_patch(original, patch, name, *, line_delta=0, delta_from=0):
    """Apply one file's hunks of a unified diff at the pinned line numbers without fuzzy matching.

    This source has line_delta more lines than the patch's, all of them before its line delta_from.
    """
    lines = patch.decode().splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line == f"--- a/{name}\n"]
    require(len(starts) == 1 and lines[starts[0] + 1] == f"+++ b/{name}\n", "patch does not name " + name + " once")
    source, output, cursor, index = original.decode().splitlines(keepends=True), [], 0, starts[0] + 2
    while index < len(lines) and not lines[index].startswith("--- a/"):
        match = re.fullmatch(r"@@ -(\d+),(\d+) \+(\d+),(\d+) @@.*\n", lines[index])
        require(match is not None, "unsupported hunk header in the patch for " + name)
        old_start, old_count, new_start, new_count = map(int, match.groups())
        if old_start >= delta_from:
            old_start += line_delta
            new_start += line_delta
        index += 1
        old, new = [], []
        while (len(old), len(new)) != (old_count, new_count):
            require(index < len(lines) and lines[index][:1] in " +-" and len(old) <= old_count
                    and len(new) <= new_count, "malformed hunk in the patch for " + name)
            kind, text = lines[index][:1], lines[index][1:]
            old += [text] if kind != "+" else []
            new += [text] if kind != "-" else []
            index += 1
        start = old_start - 1
        require(cursor <= start and source[start:start + old_count] == old
                and len(output) + start - cursor == new_start - 1, "patch context differs in " + name)
        output += source[cursor:start] + new
        cursor = start + old_count
    return "".join(output + source[cursor:]).encode()


def unit_recipe(record, root, source_rel, recipe_rel, derived, output, label):
    """Keep an actual XNU recipe and cwd; change only its owned source/output."""
    source = root / ".cache/xnu-work" / source_rel
    directory = root / Path(recipe_rel).parent
    name = Path(recipe_rel).name.removesuffix(".json")
    require(record.get("file") == str(source) and record.get("directory") == str(directory)
            and record.get("output") == name, label + " recipe belongs to another source/build")
    argv = list(record.get("arguments", []))
    require(argv and all(isinstance(a, str) for a in argv) and argv.count(str(source)) == 1
            and argv.count("-c") == argv.count("-o") == 1 and "-mcpu=generic" in argv,
            "ambiguous " + label + " compiler recipe")
    require(argv.index("-o") + 1 < len(argv) and argv[argv.index("-o") + 1] == name,
            label + " recipe output differs")
    require(not any("XNU_TARGET_OS_IOS" in a or "__arm64e__" in a or "XNU_SOURCE_CORECRYPTO14" in a
                    or a.startswith(("@", "-MJ", "-MF", "-MT", "-MQ", "-save-temps", "-ftime-trace"))
                    or a in ("-MD", "-MMD", "-S", "-E") for a in argv),
            label + " recipe has a foreign target or side output")
    selected = False
    index = 1
    while index < len(argv):
        flag = argv[index]
        if flag in ("-D", "-U"):
            require(index + 1 < len(argv), "missing " + label + " recipe macro argument")
            definition = argv[index + 1]
            index += 1
        elif flag.startswith(("-D", "-U")):
            definition, flag = flag[2:], flag[:2]
        else:
            index += 1
            continue
        macro, separator, value = definition.partition("=")
        if macro == "XNU_TARGET_OS_OSX":
            require(flag == "-D" and (value if separator else "1") == "1", label + " recipe changes the macOS target")
            selected = True
        index += 1
    require(selected, label + " recipe is not macOS")
    argv[argv.index(str(source))] = str(derived)
    argv[argv.index("-o") + 1] = str(output / name)
    # Relative includes keep the original compilation directory. Quoted
    # neighbours of the source must also retain their original search location.
    argv[1:1] = ["--no-default-config", "-iquote", str(source.parent)]
    return argv


def stack_recipe(record, root, derived, output):
    return unit_recipe(record, root, STACK_SOURCE, STACK_RECIPE, derived, output, "stack")


def vm_hint_recipe(record, root, derived, output, overlay=None):
    argv = unit_recipe(record, root, VM_SOURCE, VM_RECIPE, derived, output, "VM hint")
    return argv if overlay is None else with_overlay(argv, overlay)


def with_overlay(argv, overlay):
    """Find the patched headers before the build's own copies."""
    return [argv[0], "-I", str(overlay), *argv[1:]]


def stack_kernel_contract(data):
    strict = crypto.loader.strict_kernel(data)
    variable = crypto.symbol_span(strict, data, "_unixnu_kernel_stack_shift", 4)
    carriers = {name: crypto.symbol_span(strict, data, name, 8)
                for name in ("_kernel_stack_size", "_kernel_stack_mask")}
    require((variable["segment"], variable["section"]) == ("__DATA_CONST", "__const")
            and all((variable["segment"], variable["section"]) == (item["segment"], item["section"])
                    for item in carriers.values()),
            "stack alignment shift differs from its actual readonly-late allocator globals")
    return dict(variable=variable, allocator_globals=carriers,
                initializer=crypto.function_span(strict, data, "_stack_init"),
                value_source="stack_init computes log2 of the actual allocation alignment after boot-argument sizing",
                runtime_initialized_verified=False)


def compile_stack(journal, root, environment, kernel_compiler_sha256):
    source = root / ".cache/xnu-work" / STACK_SOURCE
    original = crypto.pin(source, STACK_PINS["source"])
    patch_path = crypto.ROOT / STACK_PATCH
    patch = crypto.pin(patch_path, STACK_PINS["patch"])
    source_identity, patch_identity = journal.protect(source), journal.protect(patch_path)
    out = journal.out / "amfi-stack"
    out.mkdir()
    derived = out / "stack.c"
    derived.write_bytes(apply_stack_patch(original, patch))
    derived_identity = journal.protect(derived)
    recipe_path = root / STACK_RECIPE
    recipe = macos.pin_recipe(recipe_path, root, environment["UNIXNU_TOOLCHAIN"], STACK_RECIPE_DIGESTS)
    recipe_identity = journal.protect(recipe_path)
    argv = stack_recipe(recipe, root, derived, out)
    compiler = journal.protect(argv[0], tool=True)
    require(compiler["sha256"] == kernel_compiler_sha256, "stack compiler identity differs")
    raw = journal.execute(macos.macro_command(argv), "stack-macros", cwd=Path(recipe["directory"]), env=environment)
    configuration = {**macos.macos_macros(raw.decode(), source_crypto=False),
                     "macros": journal.protect(journal.out / "stack-macros.stdout")}
    dependencies = macos.compile_command(journal, argv, "amfi-stack", cwd=Path(recipe["directory"]),
                                          env=environment, timeout=120)
    return dict(original_source=source_identity, patch=patch_identity, derived_source=derived_identity,
                recipe=recipe_identity, compiler=compiler, object=journal.protect(out / "stack.o"),
                configuration=configuration, dependencies=dependencies,
                behavior="align the complete stack plus three guard pages; publish its actual 32-bit alignment shift")


def kernel_compiler_sha256(source):
    """The compiler that built the kernel, as the CoreCrypto receipt recorded it.

    Receipts written before that field existed come from the 2026-12-04 host,
    whose compiler is the one crypto.PINS records.
    """
    record = source.get("kernel_compiler")
    return crypto.PINS["compiler"] if record is None else record["sha256"]


def completed_compile(source, expected, cwd, label):
    """Require exactly one recorded, cleanly reaped compile of `expected`."""
    environment = dict(crypto.Journal(Path(source["link"]["unsealed_kernel"]["path"]).parent).environment,
                       **source.get("environment", {}))
    environment.update(SOURCE_DATE_EPOCH=crypto.SOURCE_DATE_EPOCH, ZERO_AR_DATE="1", TZ="UTC")
    commands = [item for item in source["commands"] if item.get("argv") == expected]
    require(len(commands) == 1 and commands[0].get("exit") == 0
            and commands[0].get("reaped") is True and commands[0].get("group_absent_after_wait") is True
            and commands[0].get("cleanup", {}).get("group_absent") is True
            and commands[0].get("cleanup", {}).get("direct_child_reaped") is True
            and commands[0].get("environment") == environment
            and commands[0].get("cwd") == cwd, label + " object lacks its actual completed compile receipt")
    for name in ("stdout", "stderr"):
        record = commands[0][name]
        require(crypto.loader.identity(Path(record["path"])) == record, label + " compile log identity changed")


def verify_stack_increment(source, checked):
    """Independently admit the optional real allocator object during relinking."""
    stack = source.get("amfi_stack")
    if stack is None:
        return None
    require(source.get("vm_hint_increment") is None or source.get("vm_hint") is None,
            "macOS receipt carries both the composed and the built VM hint increment")
    if source.get("vm_hint_increment") is not None:
        require(source.get("compiled_translation_units") == 3 and
                source.get("build_kind") == "retained-startup-stack-and-vm-hint-increment",
                "VM hint receipt does not identify all three real macOS translation units")
    elif source.get("vm_hint") is not None:
        require(source.get("compiled_translation_units") == 3 and
                source.get("build_kind") == VM_HINT_BUILD_KIND or native_pan_shape(source),
                "VM hint receipt does not identify all three real macOS translation units")
    else:
        require(source.get("compiled_translation_units") == 2 and
                source.get("build_kind") == "retained-startup-and-amfi-stack-increment",
                "stack receipt does not identify the two actual macOS translation units")
    for key in ("original_source", "patch", "derived_source", "recipe", "compiler", "object", "original_object"):
        checked(stack[key])
    original = Path(stack["original_source"]["path"]).read_bytes()
    patch = Path(stack["patch"]["path"]).read_bytes()
    derived = Path(stack["derived_source"]["path"])
    require(apply_stack_patch(original, patch) == derived.read_bytes(), "stack source no longer reproduces its patch")
    recipe_path = Path(stack["recipe"]["path"])
    root = Path(source["build_root"])
    recipe = macos.pin_recipe(recipe_path, root, source["environment"]["UNIXNU_TOOLCHAIN"], STACK_RECIPE_DIGESTS)
    obj = Path(stack["object"]["path"])
    expected = stack_recipe(recipe, root, derived, obj.parent)
    require(stack["compiler"]["path"] == expected[0]
            and stack["compiler"]["sha256"] == kernel_compiler_sha256(source), "stack compiler receipt differs")
    expected += ["-MD", "-MF", str(Path(stack["object"]["path"]).parent.parent / "amfi-stack.d")]
    environment = dict(crypto.Journal(Path(source["link"]["unsealed_kernel"]["path"]).parent).environment,
                       **source.get("environment", {}))
    environment.update(SOURCE_DATE_EPOCH=crypto.SOURCE_DATE_EPOCH, ZERO_AR_DATE="1", TZ="UTC")
    completed_compile(source, expected, recipe["directory"], "stack")
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    require([row for row in rows if Path(row).name == "stack.o"] == [str(obj)],
            "macOS final link does not select its unique allocator object")
    checked(stack["configuration"]["macros"])
    macros = macos.macos_macros(Path(stack["configuration"]["macros"]["path"]).read_text(), source_crypto=False)
    require(all(stack["configuration"].get(k) == v for k, v in macros.items()), "stack preprocessing ABI differs")
    actual = stack_kernel_contract(Path(source["kernel"]["path"]).read_bytes())
    require(crypto.safe_json(actual) == crypto.safe_json(source.get("amfi_stack_kernel")),
            "linked allocator definition differs from the stack receipt")
    return actual


def startup_recipe(record, root, output):
    """Keep the macOS compile directory and reject target/output overrides."""
    source = root / ".cache/xnu-work/libkern/c++/OSKext.cpp"
    directory = root / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/libkern/DEVELOPMENT"
    require(record.get("file") == str(source) and record.get("directory") == str(directory),
            "OSKext recipe belongs to another source/build")
    argv = record.get("arguments")
    require(isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)
            and argv.count("-c") == 1, "invalid OSKext compile command")
    require("-DXNU_TARGET_OS_OSX" in argv or "-DXNU_TARGET_OS_OSX=1" in argv or "XNU_TARGET_OS_OSX" in argv,
            "OSKext recipe is not macOS")
    require(not any("XNU_TARGET_OS_IOS" in a or "__arm64e__" in a or "XNU_SOURCE_CORECRYPTO14" in a
                    or a.startswith(("@", "-MJ", "-MF", "-MT", "-MQ", "-save-temps", "-ftime-trace"))
                    or a in ("-MD", "-MMD", "-S", "-E") for a in argv),
            "OSKext recipe has a foreign target, prior owner or side output")
    return crypto.replay_retained_startup(record, root, output)


def completed_link(source):
    """Select the recorded final link by its complete argv, not by -filelist."""
    link = source.get("link", {})
    argv = link.get("argv")
    require(isinstance(argv, list) and argv and all(isinstance(a, str) and not a.startswith("@") for a in argv),
            "source build has no explicit final link command")
    matches = [item for item in source.get("commands", []) if item.get("argv") == argv]
    require(len(matches) == 1, "source build has no unique final link command")
    command = matches[0]
    require(command.get("exit") == 0 and command.get("reaped") is True
            and command.get("group_absent_after_wait") is True
            and command.get("cleanup", {}).get("group_absent") is True
            and command.get("cleanup", {}).get("direct_child_reaped") is True,
            "source final link did not complete and clean up")
    require(command.get("cwd") == link.get("cwd"), "source final link directory differs")
    return command


def reuse_provider_objects(journal, source):
    manifest = macos.protect_record(journal, source["object_manifest"])
    rows = [json.loads(line) for line in Path(manifest["path"]).read_text().splitlines()]
    require(len(rows) == 529 and len({row["source"] for row in rows}) == 529
            and len({row["object"]["path"] for row in rows}) == 529,
            "source provider object inventory is incomplete or duplicated")
    for row in rows:
        macos.protect_record(journal, row["object"])
    return dict(count=len(rows), object_manifest=manifest,
                archive=macos.protect_record(journal, source["archive"]))


def source_link_plan(source, root, journal):
    """Recover the exact admitted macOS increment from its own runtime recipe."""
    require(source.get("schema") == macos.SCHEMA and source.get("status") == "provider_built_linked_loaded"
            and source.get("build_verified") is True and source.get("input_recheck", {}).get("unchanged") is True
            and source.get("undefined_symbol_count") == 0 and source.get("compiled_c_sources") == 529,
            "source macOS provider build was not qualified")
    require(Path(source.get("build_root", "")).resolve() == root, "source build belongs to another build root")
    require(not source.get("retained_startup") and not source.get("incremental_source_report"),
            "source build already contains a retained startup increment")
    command = completed_link(source)
    # Executable identities must retain their role before any replay invokes
    # them; the original macOS build already records wrapper/alias identities.
    for record in source["inputs"]:
        actual = journal.protect(record["path"], tool=record.get("kind") == "tool")
        require(actual == record, "source build input changed: " + record["path"])
    runtime_record = macos.protect_record(journal, source["runtime_link_report"])
    runtime_report = json.loads(Path(runtime_record["path"]).read_text())
    plan = macos.runtime_link_plan(runtime_report, root, journal)
    require(source.get("macos_prepared_inventory_sha256") == runtime_report["prepared_inventory_sha256"]
            and source.get("pacga_implementation") == runtime_report["pacga_implementation"],
            "source provider build differs from its runtime preparation or ABI")
    candidate = macos.protect_record(journal, source["runtime_candidate"])
    require(candidate == plan["candidate"], "source build named another runtime candidate")
    baseline = source["baseline_relink"]
    actual_baseline = macos.protect_record(journal, baseline["candidate"])
    require(baseline.get("matches_runtime_candidate") is True
            and all(actual_baseline[k] == candidate[k] for k in ("size", "sha256")),
            "source build did not reproduce its runtime baseline")
    configuration = source["macos_configuration"]
    macros = macos.protect_record(journal, configuration["macros"])
    require(macos.macos_macros(Path(macros["path"]).read_text(), source_crypto=True)
            == {key: configuration[key] for key in ("kernel_os", "ordinary_arm64", "source_crypto_provider")},
            "source build PRNG macros differ from its macOS configuration")
    rows = macos.replace_object(plan["rows"], "prng_random.o",
                                macos.protect_record(journal, source["bootstrap"])["path"])
    platform_report, archives = None, []
    if source.get("platform_report") is not None:
        bound = macos.protect_record(journal, source["platform_report"])
        platform_report, identity, rows, archives = macos.admit_platform(
            Path(bound["path"]), journal, runtime_record, candidate, root, rows)
        require(identity == bound, "source platform receipt changed")
    require(source.get("platform_archives_linked") is bool(archives), "source platform link selection differs")
    link = source["link"]
    filelist = macos.protect_record(journal, link["filelist"])
    require(Path(filelist["path"]).read_text().splitlines() == rows,
            "source link contains an undeclared object replacement")
    unsealed = macos.protect_record(journal, link["unsealed_kernel"])
    archive = macos.protect_record(journal, source["archive"])
    require(link.get("cwd") == plan["cwd"], "source provider link belongs to another compile directory")
    expected = macos.redirected_link(plan, unsealed["path"], filelist["path"],
                                     Path(unsealed["path"]).parent / "kernel.map")
    expected += [archive["path"], *("-Wl,-force_load," + path for path in archives)]
    require(expected == link["argv"], "source provider link differs from its admitted runtime increment")
    kernel = macos.protect_record(journal, source["kernel"])
    sealed, seal = crypto.seal_kernel(Path(unsealed["path"]).read_bytes())
    require(sealed == Path(kernel["path"]).read_bytes() and seal == source["seal"],
            "source kernel does not reproduce the original POST seal")
    require(pacga.runtime_kernel(kernel["path"]) == source["pacga_runtime"],
            "source provider kernel PACGA descriptor changed")
    return dict(argv=expected, rows=rows, cwd=plan["cwd"], environment=dict(command["environment"]),
                candidate=unsealed, sealed_kernel=kernel, filelist=filelist,
                runtime_candidate=candidate, platform_report=platform_report,
                runtime_report=runtime_report)


def compile_vm_hint(journal, root, environment, kernel_compiler_sha256, overlay=None):
    """Recompile arm_vm_init.c with the reviewed no-hint-before-activation fix.

    The 2026-12-05 kernel got this object from a compile outside the public
    builders (see verify_route_a_macos_vm_hint). This is the same source
    change, compiled here from the build's own recipe like the stack unit.
    """
    source = root / ".cache/xnu-work" / VM_SOURCE
    original = crypto.pin(source, vm_hint.SOURCE_SHA)
    patch_path = crypto.ROOT / vm_hint.EXPECTED_PATCH_NAME
    patch = crypto.pin(patch_path, vm_hint.PATCH_SHA)
    source_identity, patch_identity = journal.protect(source), journal.protect(patch_path)
    out = journal.out / "vm-hint"
    out.mkdir()
    derived = out / "arm_vm_init.c"
    derived.write_bytes(vm_hint.replay_patch(original, patch))
    require(crypto.sha(derived.read_bytes()) == vm_hint.DERIVED_SHA, "patched VM source identity differs")
    derived_identity = journal.protect(derived)
    recipe_path = root / VM_RECIPE
    recipe = macos.pin_recipe(recipe_path, root, environment["UNIXNU_TOOLCHAIN"], VM_RECIPE_DIGESTS)
    recipe_identity = journal.protect(recipe_path)
    argv = vm_hint_recipe(recipe, root, derived, out, overlay)
    compiler = journal.protect(argv[0], tool=True)
    require(compiler["sha256"] == kernel_compiler_sha256, "VM hint compiler identity differs")
    raw = journal.execute(macos.macro_command(argv), "vm-hint-macros", cwd=Path(recipe["directory"]), env=environment)
    configuration = {**macos.macos_macros(raw.decode(), source_crypto=False),
                     "macros": journal.protect(journal.out / "vm-hint-macros.stdout")}
    dependencies = macos.compile_command(journal, argv, "vm-hint", cwd=Path(recipe["directory"]),
                                          env=environment, timeout=120)
    return dict(original_source=source_identity, patch=patch_identity, derived_source=derived_identity,
                recipe=recipe_identity, compiler=compiler, object=journal.protect(out / "arm_vm_init.o"),
                configuration=configuration, dependencies=dependencies,
                behavior="no contiguous hint on native __TEXT pages that overlap __PRELINK_TEXT before activation")


def verify_vm_hint(source, checked):
    """Independently admit the built VM hint object during relinking."""
    vm = source.get("vm_hint")
    require(isinstance(vm, dict) and source.get("amfi_stack") is not None and
            (source.get("build_kind") == VM_HINT_BUILD_KIND and source.get("compiled_translation_units") == 3
             or native_pan_shape(source)),
            "VM hint receipt does not extend the stack increment")
    for key in ("original_source", "patch", "derived_source", "recipe", "compiler", "object", "original_object"):
        checked(vm[key])
    original = Path(vm["original_source"]["path"]).read_bytes()
    patch = Path(vm["patch"]["path"]).read_bytes()
    derived = Path(vm["derived_source"]["path"])
    require(crypto.sha(original) == vm_hint.SOURCE_SHA and
            Path(vm["patch"]["path"]).name == Path(vm_hint.EXPECTED_PATCH_NAME).name and
            vm_hint.replay_patch(original, patch) == derived.read_bytes() and
            crypto.sha(derived.read_bytes()) == vm_hint.DERIVED_SHA,
            "VM source no longer reproduces its patch")
    root = Path(source["build_root"])
    recipe = macos.pin_recipe(Path(vm["recipe"]["path"]), root, source["environment"]["UNIXNU_TOOLCHAIN"],
                              VM_RECIPE_DIGESTS)
    obj = Path(vm["object"]["path"])
    launchd = source.get("launchd")
    expected = vm_hint_recipe(recipe, root, derived, obj.parent, launchd and Path(launchd["overlay"]))
    require(vm["compiler"]["path"] == expected[0]
            and vm["compiler"]["sha256"] == kernel_compiler_sha256(source), "VM hint compiler receipt differs")
    expected += ["-MD", "-MF", str(obj.parent.parent / "vm-hint.d")]
    completed_compile(source, expected, recipe["directory"], "VM hint")
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    require([row for row in rows if Path(row).name == "arm_vm_init.o"] == [str(obj)],
            "macOS final link does not select its unique VM hint object")
    checked(vm["configuration"]["macros"])
    macros = macos.macos_macros(Path(vm["configuration"]["macros"]["path"]).read_text(), source_crypto=False)
    require(all(vm["configuration"].get(k) == v for k, v in macros.items()), "VM hint preprocessing ABI differs")
    return dict(verified=True, object=vm["object"], guest_execution_qualified=False)


def native_pan_shape(source):
    launchd = source.get("launchd")
    kind, count = ((PAN_BUILD_KIND, 5) if launchd is None
                   else (LAUNCHD_BUILD_KIND, 5 + len(LAUNCHD_UNITS)))
    owner = source.get("owner_ram_root")
    owner_ufs = source.get("owner_ufs_root")
    require(not (owner is not None and owner_ufs is not None),
            "owner_ram_root and owner_ufs_root cannot both be present")
    if owner is not None:
        require(launchd is not None, "the owner RAM root does not extend the launchd increment")
        count += len(owner["units"])
    if owner_ufs is not None:
        require(launchd is not None, "the owner UFS root does not extend the launchd increment")
        count += len(owner_ufs["units"])
    native = source.get("native_adreno")
    if native is not None:
        require(launchd is not None, "the driver increment does not extend the launchd increment")
        count += len(native["units"])
    if source.get("native_display") is not None:
        require(launchd is not None, "the display increment does not extend the launchd increment")
        count += 1
    if source.get("native_input") is not None:
        require(source.get("native_display") is not None, "the input increment does not extend the display increment")
        count += len(source["native_input"]["units"])
    return (set(source.get("native_pan") or ()) == set(PAN_UNITS) and source.get("vm_hint") is not None
            and (launchd is None or set(launchd["units"]) == set(LAUNCHD_UNITS))
            and source.get("build_kind") == kind and source.get("compiled_translation_units") == count)


def native_pan_recipe(record, root, name, output):
    """The unit's own recipe with its existing PAN path selected, nothing else."""
    unit = PAN_UNITS[name]
    source = root / ".cache/xnu-work" / unit["source"]
    recipe_rel = str(Path(VM_RECIPE).parent / (unit["object"] + ".json"))
    argv = unit_recipe(record, root, unit["source"], recipe_rel, source, output, name + " PAN")
    require(argv.count("XNU_NATIVE_PAN=0") == 1 and argv[argv.index("XNU_NATIVE_PAN=0") - 1] == "-D",
            name + " recipe has no unique disabled PAN selection")
    argv[argv.index("XNU_NATIVE_PAN=0")] = "XNU_NATIVE_PAN=1"
    return argv + list(PAN_ARGUMENTS)


def native_pan_object(name, baseline, candidate):
    """Check the emitted PAN writes, not only the flags that asked for them.

    arm_init: each boot, secondary and idle entry sets PAN once and never clears
    it. copyio: every wrapper clears PAN right before its one low-level copy and
    sets it again right after.
    """
    reader = copyio_pan if name == "copyio" else arm_init_pan
    zero, one = copyio_pan.PAN_ZERO, copyio_pan.PAN_ONE
    _, before, _ = reader.read_object(baseline, crypto.sha(baseline.read_bytes()))
    _, after, _ = reader.read_object(candidate, crypto.sha(candidate.read_bytes()))
    for function, unit in after.items():
        words = unit["words"]
        require(not {zero, one} & set(before[function]["words"]), function + " baseline already writes PAN")
        if name == "arm_init":
            require(words.count(one) == 1 and zero not in words, function + " does not set PAN exactly once")
            continue
        calls = [i for i, target in unit["relocations"].items() if target == (copyio_pan.CALLS[function], 2)]
        require(len(calls) == 1 and words.count(zero) == words.count(one) == 1
                and words[calls[0] - 1] == zero and words[calls[0] + 1] == one,
                function + " PAN window does not bracket its low-level copy")
    return sorted(after)


def compile_native_pan(journal, root, environment, kernel_compiler_sha256, rows):
    units = {}
    for name, unit in PAN_UNITS.items():
        source = root / ".cache/xnu-work" / unit["source"]
        crypto.pin(source, unit["sha256"])
        source_identity = journal.protect(source)
        recipe_path = root / Path(VM_RECIPE).parent / (unit["object"] + ".json")
        recipe = macos.pin_recipe(recipe_path, root, environment["UNIXNU_TOOLCHAIN"], unit["recipes"])
        out = journal.out / ("native-pan-" + name)
        out.mkdir()
        argv = native_pan_recipe(recipe, root, name, out)
        compiler = journal.protect(argv[0], tool=True)
        require(compiler["sha256"] == kernel_compiler_sha256, name + " PAN compiler identity differs")
        dependencies = macos.compile_command(journal, argv, out.name, cwd=Path(recipe["directory"]),
                                             env=environment, timeout=120)
        originals = [row for row in rows if Path(row).name == unit["object"]]
        require(len(originals) == 1, "original " + name + " object is ambiguous")
        obj = out / unit["object"]
        functions = native_pan_object(name, Path(originals[0]), obj)
        rows = macos.replace_object(rows, unit["object"], str(obj), expected=originals[0])
        units[name] = dict(source=source_identity, recipe=journal.protect(recipe_path), compiler=compiler,
                           object=journal.protect(obj), original_object=journal.protect(originals[0]),
                           dependencies=dependencies, pan_functions=functions)
    return units, rows


def verify_native_pan(source, checked):
    """Independently admit the PAN objects during relinking."""
    require(native_pan_shape(source), "PAN receipt does not extend the VM hint increment")
    root = Path(source["build_root"])
    for name, unit in source["native_pan"].items():
        for key in ("source", "recipe", "compiler", "object", "original_object"):
            checked(unit[key])
        require(unit["source"]["sha256"] == PAN_UNITS[name]["sha256"], name + " PAN source differs")
        recipe = macos.pin_recipe(Path(unit["recipe"]["path"]), root, source["environment"]["UNIXNU_TOOLCHAIN"],
                                  PAN_UNITS[name]["recipes"])
        obj = Path(unit["object"]["path"])
        expected = native_pan_recipe(recipe, root, name, obj.parent)
        require(unit["compiler"]["path"] == expected[0]
                and unit["compiler"]["sha256"] == kernel_compiler_sha256(source), name + " PAN compiler differs")
        expected += ["-MD", "-MF", str(obj.parent.parent / (obj.parent.name + ".d"))]
        completed_compile(source, expected, recipe["directory"], name + " PAN")
        rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
        require([row for row in rows if Path(row).name == obj.name] == [str(obj)],
                "macOS final link does not select its unique " + name + " PAN object")
        require(native_pan_object(name, Path(unit["original_object"]["path"]), obj) == unit["pan_functions"],
                name + " PAN object differs from its receipt")
    return dict(verified=True, guest_execution_qualified=False)


def arguments_digest(argv, roots):
    """Digest a compile command with this build's own directories replaced."""
    text = json.dumps(argv)
    for path, name in sorted(roots.items(), key=lambda item: len(item[0]), reverse=True):
        text = text.replace(path, name)
    return crypto.sha(text.encode())


def launchd_sources(root, inventory):
    """Replay the reviewed patches: {overlay path or object: patched bytes or None}."""
    tree = root / ".cache/xnu-work"
    patches = {key: crypto.pin(crypto.ROOT / path, digest) for key, (path, digest) in LAUNCHD_PATCHES.items()}
    results = {}
    for name, (relative, digest, derived) in LAUNCHD_HEADERS.items():
        results[name] = replay_patch(crypto.pin(tree / relative, digest), patches["va"], relative)
        require(crypto.sha(results[name]) == derived, "patched header identity differs: " + name)
    for name, (relative, digest, _, patch, derived) in LAUNCHD_UNITS.items():
        original = crypto.pin(tree / relative, macos.runtime.source_hashes(inventory).get(relative, digest))
        results[name] = None
        if patch is not None:
            results[name] = replay_patch(original, patches[patch], relative)
            require(crypto.sha(results[name]) == derived, "patched source identity differs: " + relative)
    return results


def write_launchd_overlay(journal, root, inventory):
    for path, _ in LAUNCHD_PATCHES.values():
        journal.protect(crypto.ROOT / path)
    out = journal.out / "launchd"
    for name, data in launchd_sources(root, inventory).items():
        path = out / "overlay" / name if name in LAUNCHD_HEADERS else launchd_derived(out, name)
        if data is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            journal.protect(path)
    return out / "overlay"


def launchd_derived(out, name):
    return out / "source" / Path(LAUNCHD_UNITS[name][0]).name


def launchd_command(root, runtime_path, runtime, toolchain, name, out):
    """The unit's own compile command with the overlay, its source and its output changed."""
    relative, _, digest, patch, _ = LAUNCHD_UNITS[name]
    source, stem = root / ".cache/xnu-work" / relative, Path(name).stem
    roots = {str(root): "$BUILD", str(toolchain): "$TOOLCHAIN"}
    if stem in PACGA_UNITS:
        # The linked objects are the runtime builder's, with its PACGA options.
        commands = [c for c in runtime["commands"] if c.get("label") == "compile-" + stem]
        require(len(commands) == 1, "runtime build has no unique command for " + stem)
        argv, directory = list(commands[0]["argv"]), commands[0]["cwd"]
        argv = argv[:argv.index("-MD")]
        roots[str(runtime_path.parent)] = "$RUNTIME"
    else:
        record = json.loads((root / OBJECTS / (name + ".json")).read_text().strip().rstrip(","))
        argv, directory = list(record["arguments"]), record["directory"]
    require(arguments_digest(argv, roots) == digest, "unreviewed compile command: " + name)
    require(argv.count(str(source)) == argv.count("-o") == 1, "ambiguous compile command: " + name)
    argv[argv.index(str(source))] = str(source if patch is None else launchd_derived(out, name))
    argv[argv.index("-o") + 1] = str(out / Path(name).name)
    argv[1:1] = ["--no-default-config", "-iquote", str(source.parent)]
    return with_overlay(argv, out / "overlay") + list(LAUNCHD_DEFINES.get(stem, ())), directory


def launchd_kernel_contract(data):
    """Read the address-space sizes and the new owners back from the linked kernel."""
    strict = crypto.loader.strict_kernel(data)
    value = lambda name: int.from_bytes(
        data[(at := crypto.symbol_span(strict, data, name, 8)["file_offset"]):at + 8], "little")
    contract = {"user_tnsz": value("_gT0Sz"), "kernel_tnsz": value("_gT1Sz"),
                "user_va_limit": value("_arm64_pmap_max_offset_default")}
    require(contract == {"user_tnsz": 25, "kernel_tnsz": 26, "user_va_limit": 1 << 39},
            f"linked kernel has another address-space layout: {contract}")
    crypto.symbol_span(strict, data, "_sysctl__security_mac_lockdown_mode_state_public", 8)
    require(b"RouteA: registered IOAESAccelerator provider natively" in data, "linked kernel lacks the AES provider")
    return contract


def compile_launchd(journal, root, environment, kernel_compiler_sha256, runtime_record, rows):
    out = journal.out / "launchd"
    runtime_path = Path(runtime_record["path"])
    runtime = json.loads(runtime_path.read_text())
    units = {}
    for name in LAUNCHD_UNITS:
        object_name, stem = Path(name).name, Path(name).stem
        argv, directory = launchd_command(root, runtime_path, runtime, environment["UNIXNU_TOOLCHAIN"], name, out)
        compiler = journal.protect(argv[0], tool=True)
        require(compiler["sha256"] == kernel_compiler_sha256, stem + " compiler identity differs")
        journal.protect(root / ".cache/xnu-work" / LAUNCHD_UNITS[name][0])
        dependencies = macos.compile_command(journal, argv, "launchd-" + stem, cwd=Path(directory),
                                             env=environment, timeout=300)
        require_overlay(Path(dependencies["dependency_file"]["path"]), out / "overlay")
        originals = [row for row in rows if Path(row).name == object_name]
        require(len(originals) == 1, "original object is ambiguous: " + object_name)
        rows = macos.replace_object(rows, object_name, str(out / object_name), expected=originals[0])
        units[name] = dict(compiler=compiler, object=journal.protect(out / object_name),
                           original_object=journal.protect(originals[0]), dependencies=dependencies)
    return dict(overlay=str(out / "overlay"), runtime_report=runtime_record, units=units,
                stand_in="performAES of the IOAESAccelerator is a software placeholder, not AES and not a GID key",
                unchanged_objects="VM_KERNEL_STRIP_PTR still masks user pointers to 38 bits elsewhere"), rows


def require_overlay(dependency_file, overlay):
    """The compiler must have read every patched header it used from the overlay."""
    paths = dependency_file.read_text().replace("\\\n", " ").split()
    for name in LAUNCHD_HEADERS:
        used = [path for path in paths if path.rstrip(":").endswith("/" + name)]
        require(all(path.rstrip(":") == str(overlay / name) for path in used),
                "compiler read an unpatched " + name)
    require(any(path.startswith(str(overlay)) for path in paths), "compiler did not use the overlay")


def recompiled_sleh(source):
    """The sleh.o identity that replaced the runtime builder's, if any."""
    first_light = source.get("first_light")
    if isinstance(first_light, dict) and "sleh.o" in first_light.get("units", {}):
        return first_light["units"]["sleh.o"]["object"]
    launchd = source.get("launchd")
    return None if launchd is None else launchd["units"]["osfmk/DEVELOPMENT/sleh.o"]["object"]


def verify_launchd(source, checked, overridden=()):
    """Independently admit the launchd objects during relinking."""
    shape_source = source
    if source.get("first_light") is not None and isinstance(source.get("source_report"), dict):
        shape_source = json.loads(Path(checked(source["source_report"])["path"]).read_text())
    require(source.get("launchd") is not None and native_pan_shape(shape_source),
            "launchd receipt does not extend the PAN increment")
    launchd, root = source["launchd"], Path(source["build_root"])
    overlay = Path(launchd["overlay"])
    out, runtime_path = overlay.parent, Path(checked(launchd["runtime_report"])["path"])
    runtime = json.loads(runtime_path.read_text())
    for name, data in launchd_sources(root, runtime["prepared_inventory_sha256"]).items():
        path = overlay / name if name in LAUNCHD_HEADERS else launchd_derived(out, name)
        require(data is None or path.read_bytes() == data, "launchd source no longer reproduces its patch: " + name)
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    for name, unit in launchd["units"].items():
        stem = Path(name).stem
        for key in ("compiler", "object", "original_object"):
            checked(unit[key])
        expected, directory = launchd_command(root, runtime_path, runtime,
                                              source["environment"]["UNIXNU_TOOLCHAIN"], name, out)
        require(unit["compiler"]["path"] == expected[0]
                and unit["compiler"]["sha256"] == kernel_compiler_sha256(shape_source), stem + " compiler differs")
        dependency_file = out.parent / ("launchd-" + stem + ".d")
        compile_journal = source
        if source.get("first_light") is not None and isinstance(source.get("source_report"), dict):
            compile_journal = json.loads(Path(source["source_report"]["path"]).read_text())
        completed_compile(compile_journal, expected + ["-MD", "-MF", str(dependency_file)], directory, stem)
        require_overlay(dependency_file, overlay)
        if Path(name).name not in overridden:
            require([row for row in rows if Path(row).name == Path(name).name] == [unit["object"]["path"]]
                    == [str(out / Path(name).name)], "macOS final link does not select its unique " + stem + " object")
    actual = launchd_kernel_contract(Path(source["kernel"]["path"]).read_bytes())
    require(actual == source.get("launchd_kernel"), "linked kernel differs from the launchd receipt")
    return actual


def compile_startup(journal, root, environment, kernel_compiler_sha256):
    source = root / ".cache/xnu-work/libkern/c++/OSKext.cpp"
    recipe_path = root / crypto.STARTUP_RECIPE_REL
    crypto.pin(source, crypto.STARTUP_PINS["source"])
    source_identity = journal.protect(source)
    recipe = macos.pin_recipe(recipe_path, root, environment["UNIXNU_TOOLCHAIN"], MACOS_STARTUP_RECIPE_DIGESTS)
    recipe_identity = journal.protect(recipe_path)
    out = journal.out / "retained-startup"
    out.mkdir()
    argv = startup_recipe(recipe, root, out)
    compiler = journal.protect(argv[0], tool=True)
    require(compiler["sha256"] == kernel_compiler_sha256, "OSKext compiler identity differs")
    # All headers were frozen by the parent build. Dependencies found by this
    # compile must be in that retained inventory; none is admitted afterward.
    raw = journal.execute(macos.macro_command(argv), "startup-macros", cwd=Path(recipe["directory"]), env=environment)
    configuration = {**macos.macos_macros(raw.decode(), source_crypto=True),
                     "macros": journal.protect(journal.out / "startup-macros.stdout")}
    dependencies = macos.compile_command(journal, argv, "retained-startup",
                                          cwd=Path(recipe["directory"]), env=environment, timeout=120)
    obj = out / "OSKext.cpo"
    calls = crypto.startup_object_calls(obj.read_bytes())
    return dict(source=source_identity, recipe=recipe_identity, compiler=compiler,
                object=journal.protect(obj), dependencies=dependencies, calls=calls,
                configuration=configuration, kernel_build=str(root))


def build(args):
    root = args.build_root.resolve()
    source_path = args.build_report.resolve()
    logical = args.output.absolute()
    require(not logical.is_symlink() and not logical.exists(), "output must be new")
    output = logical.resolve()
    for base in (root, source_path.parent):
        require(not output.is_relative_to(base) and not base.is_relative_to(output),
                "output overlaps a protected input root")
    out = crypto.fresh(output)
    journal = crypto.Journal(out)
    report = dict(schema=macos.SCHEMA, build_kind="retained-startup-increment", status="failed",
                  build_verified=False, build_root=str(root),
                  started_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    try:
        source_identity = report["incremental_source_report"] = journal.protect(source_path)
        source = json.loads(source_path.read_text())
        plan = source_link_plan(source, root, journal)
        reused = reuse_provider_objects(journal, source)
        report = copy.deepcopy(source)
        report.update(build_kind="retained-startup-increment", status="running", build_verified=False,
                      incremental_source_report=source_identity,
                      provider_objects_reused=reused["count"], compiled_translation_units=0,
                      provider_compilation=dict(kind="reused-identified-archive", source_report=source_identity, **reused),
                      started_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      runtime_provider_verified=False, os_boot_verified=False, apple_userspace_verified=False,
                      tb371fc_kernel_qualified=False, kernel_boot_verified=False, physical_device_boot_verified=False,
                      qualification_scope="one macOS OSKext compile and relink/load; provider registration requires runtime observation")
        for path in (Path(__file__), Path(macos.__file__), Path(crypto.__file__), Path(pacga.__file__)):
            journal.protect(path)
        for name in pacga.implementation()["sources"]:
            journal.protect(pacga.ROOT / name)
        for directory in ("tmp", "baseline", "inputs"):
            (out / directory).mkdir()
        environment = dict(plan["environment"])
        for key in ("TMPDIR", "TEMP", "TMP", "CLANG_MODULE_CACHE_PATH", "XDG_CACHE_HOME"):
            environment[key] = str(out / "tmp")
        report["environment"] = environment
        # The linker includes the output basename in its deterministic UUID.
        # Preserve it when reproducing the unsealed source candidate.
        baseline = out / "baseline" / Path(plan["candidate"]["path"]).name
        argv = macos.redirected_link(plan, baseline, plan["filelist"]["path"], out / "baseline/kernel.map")
        journal.execute(argv, "startup-baseline-link", cwd=Path(plan["cwd"]), env=environment, timeout=180)
        identity = journal.protect(baseline)
        require(all(identity[k] == plan["candidate"][k] for k in ("size", "sha256")),
                "source provider unsealed baseline did not relink byte for byte")
        report["startup_baseline_relink"] = dict(candidate=identity, original=plan["candidate"], byte_identical=True)
        save(out / "report.json", report)
        compiler_sha256 = kernel_compiler_sha256(source)
        startup = compile_startup(journal, root, environment, compiler_sha256)
        report.update(retained_startup=startup, compiled_translation_units=1)
        originals = [row for row in plan["rows"] if Path(row).name == "OSKext.cpo"]
        require(len(originals) == 1, "original OSKext object is ambiguous")
        report["retained_startup"]["original_object"] = journal.protect(originals[0])
        rows = macos.replace_object(plan["rows"], "OSKext.cpo", startup["object"]["path"], expected=originals[0])
        if getattr(args, "with_amfi_stack", False):
            stack = compile_stack(journal, root, environment, compiler_sha256)
            originals = [row for row in rows if Path(row).name == "stack.o"]
            require(len(originals) == 1, "original stack allocator object is ambiguous")
            stack["original_object"] = journal.protect(originals[0])
            rows = macos.replace_object(rows, "stack.o", stack["object"]["path"], expected=originals[0])
            report.update(amfi_stack=stack, compiled_translation_units=2,
                          build_kind="retained-startup-and-amfi-stack-increment",
                          qualification_scope="two macOS C/C++ compiles and relink/load; provider registration requires runtime observation")
        overlay = None
        if getattr(args, "with_launchd", False):
            require(getattr(args, "with_native_pan", False), "--with-launchd extends the PAN increment")
            overlay = write_launchd_overlay(journal, root, source["macos_prepared_inventory_sha256"])
        if getattr(args, "with_vm_hint", False):
            require(getattr(args, "with_amfi_stack", False), "--with-vm-hint extends the AMFI stack increment")
            vm = compile_vm_hint(journal, root, environment, compiler_sha256, overlay)
            originals = [row for row in rows if Path(row).name == "arm_vm_init.o"]
            require(len(originals) == 1, "original VM object is ambiguous")
            vm["original_object"] = journal.protect(originals[0])
            rows = macos.replace_object(rows, "arm_vm_init.o", vm["object"]["path"], expected=originals[0])
            report.update(vm_hint=vm, compiled_translation_units=3, build_kind=VM_HINT_BUILD_KIND,
                          qualification_scope="three macOS C/C++ compiles and relink/load; provider registration requires runtime observation")
        if getattr(args, "with_native_pan", False):
            require(getattr(args, "with_vm_hint", False), "--with-native-pan extends the VM hint increment")
            for module in (copyio_pan, arm_init_pan):
                journal.protect(Path(module.__file__))
            units, rows = compile_native_pan(journal, root, environment, compiler_sha256, rows)
            report.update(native_pan=units, compiled_translation_units=5, build_kind=PAN_BUILD_KIND,
                          qualification_scope="five macOS C/C++ compiles and relink/load; user copies require runtime observation")
        if overlay is not None:
            launchd, rows = compile_launchd(journal, root, environment, compiler_sha256,
                                            source["runtime_link_report"], rows)
            report.update(launchd=launchd, compiled_translation_units=5 + len(LAUNCHD_UNITS),
                          build_kind=LAUNCHD_BUILD_KIND,
                          qualification_scope="macOS C/C++ and assembly compiles and relink/load; launchd requires runtime observation")
        if getattr(args, "with_ufs_normal_boot", False):
            require(getattr(args, "owner_ram_root_key", None) is not None and overlay is not None and args.verified_root is not None,
                    "--with-ufs-normal-boot extends --with-launchd --owner-ram-root-key and needs --verified-root")
            owner_ufs, rows = owner_ufs_root.compile_units(journal, root, environment, compiler_sha256, replay_patch,
                                                           overlay, args.verified_root.resolve(), args.owner_ram_root_key, rows,
                                                           storage_kernelcache=getattr(args, "storage_kernelcache", None),
                                                           kernel=baseline.read_bytes())
            report.update(owner_ufs_root=owner_ufs,
                          compiled_translation_units=report["compiled_translation_units"] + len(owner_ufs["units"]))
        elif getattr(args, "owner_ram_root_key", None) is not None:
            require(overlay is not None and args.verified_root is not None,
                    "--owner-ram-root-key extends --with-launchd and needs --verified-root")
            owner, rows = owner_ram_root.compile_units(journal, root, environment, compiler_sha256, replay_patch,
                                                       overlay, args.verified_root.resolve(), args.owner_ram_root_key, rows)
            report.update(owner_ram_root=owner,
                          compiled_translation_units=report["compiled_translation_units"] + len(owner["units"]))
        if getattr(args, "with_native_adreno", False):
            require(overlay is not None and args.adreno_sqe and args.adreno_encoder,
                    "--with-native-adreno extends --with-launchd and needs --adreno-sqe and --adreno-encoder")
            native, rows = native_adreno.compile_units(journal, root, environment, compiler_sha256, args.adreno_sqe,
                                                       args.adreno_encoder, args.nm.with_name(args.nm.name.replace("nm", "ar")), rows,
                                                       board=args.adreno_board_firmware)
            report.update(native_adreno=native,
                          compiled_translation_units=report["compiled_translation_units"] + len(native["units"]))
        if getattr(args, "display_kernelcache", None) is not None:
            require(overlay is not None, "--display-kernelcache extends --with-launchd")
            storage = report.get("owner_ufs_root")
            before = len(storage["units"]) if storage else 0
            display, rows = native_display.compile_units(journal, root, environment, compiler_sha256, args.display_kernelcache,
                                                         baseline.read_bytes(), rows, storage=storage)
            moved = before - len(storage["units"]) if storage else 0
            report.update(native_display=display,
                          compiled_translation_units=report["compiled_translation_units"] + 1 - moved)
            if getattr(args, "with_native_input", False):
                units, rows = native_input.compile_units(journal, root, environment, compiler_sha256, args.display_kernelcache,
                                                         baseline.read_bytes(), rows, display, firmware=args.touch_firmware,
                                                         wifi_sources=args.wifi_sources, wifi_firmware=args.wifi_firmware)
                report.update(native_input=units,
                              compiled_translation_units=report["compiled_translation_units"] + len(units["units"]))
        listing = out / "inputs/link.filelist"
        listing.write_text("\n".join(rows) + "\n")
        linked = out / Path(plan["candidate"]["path"]).name
        argv = macos.redirected_link(plan, linked, listing, out / "kernel.map")
        require(journal.recheck()["unchanged"], "input changed before startup linking")
        journal.execute(argv, "startup-link", cwd=Path(plan["cwd"]), env=environment, timeout=180)
        journal.execute([str(args.nm), "-u", str(linked)], "undefined")
        require(not (out / "undefined.stdout").read_text().strip(), "startup kernel has undefined symbols")
        report["link"] = dict(argv=argv, cwd=plan["cwd"], environment=environment,
                              filelist=journal.protect(listing), unsealed_kernel=journal.protect(linked),
                              link_map=journal.protect(out / "kernel.map"))
        data, seal = crypto.seal_kernel(linked.read_bytes())
        kernel = out / Path(plan["sealed_kernel"]["path"]).name
        kernel.write_bytes(data)
        save(out / "seal.json", seal)
        report.update(seal=seal, seal_receipt=journal.protect(out / "seal.json"), pacga_runtime=pacga.runtime_kernel(kernel))
        strict = crypto.loader.strict_kernel(data)
        report["retained_startup_kernel"] = crypto.retained_startup_kernel_calls(strict, data)
        if report.get("amfi_stack") is not None:
            report["amfi_stack_kernel"] = stack_kernel_contract(data)
        if report.get("launchd") is not None:
            report["launchd_kernel"] = launchd_kernel_contract(data)
        if report.get("owner_ram_root") is not None:
            report["owner_ram_root_kernel"] = owner_ram_root.kernel_contract(data)
        if report.get("owner_ufs_root") is not None:
            report["owner_ufs_root_kernel"] = owner_ufs_root.kernel_contract(data)
        if report.get("native_adreno") is not None:
            report["native_adreno_kernel"] = native_adreno.kernel_contract(data)
        if plan["platform_report"] is not None:
            import build_route_a_macos_platform as platform
            report["platform_link_verification"] = platform.verify_linked_platform(
                kernel, out / "kernel.map", Path(source["platform_report"]["path"]), Path(plan["runtime_candidate"]["path"]),
                recompiled_sleh=recompiled_sleh(report))
        config = json.loads(crypto.loader.CONFIG.read_text())
        journal.protect(crypto.loader.CONFIG)
        symbols = crypto.loader.check_entry_symbols(strict, config, data)
        assym = root / crypto.ASSYM_REL
        report["assym"] = macos.protect_record(journal, source["assym"])
        require(Path(report["assym"]["path"]).resolve() == assym, "source assym belongs to another build")
        sources = crypto.loader.public_sources(config, args.loader_sources.resolve())
        for item in sources.values():
            journal.protect(item["path"])
        host = out / "loader"
        crypto.load_kernel(journal, sources, host, args.cc, kernel, data, strict, symbols, assym.read_text())
        report.update(status="provider_built_linked_loaded", build_verified=True,
                      kernel=journal.protect(kernel), loaded_image=journal.protect(host / "kernel.load.bin"),
                      loader_report=journal.protect(host / "report.json"), undefined_symbol_count=0)
    except Exception as error:
        report.update(status="failed", build_verified=False, error=f"{type(error).__name__}: {error}")
    finally:
        report["inputs"] = list(journal.records.values())
        report["commands"] = journal.commands
        report["input_recheck"] = journal.recheck()
        if not report["input_recheck"]["unchanged"]:
            report.update(status="failed", build_verified=False, error="declared inputs changed during macOS startup increment")
        save(out / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", type=Path, required=True)
    parser.add_argument("--build-report", type=Path, required=True)
    parser.add_argument("--loader-sources", type=Path, required=True)
    parser.add_argument("--nm", type=Path, required=True)
    parser.add_argument("--cc", type=Path, default=Path("/usr/bin/cc"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--with-amfi-stack", action="store_true",
                        help="recompile the real allocator with the reviewed AMFI alignment-shift export")
    parser.add_argument("--with-vm-hint", action="store_true",
                        help="also recompile arm_vm_init.c without contiguous hints on pages that overlap "
                             "__PRELINK_TEXT before the page tables are active")
    parser.add_argument("--with-native-pan", action="store_true",
                        help="also recompile copyio.c and arm_init.c with their existing PAN code, which "
                             "the A77/A55 cores need for every user copy")
    parser.add_argument("--with-launchd", action="store_true",
                        help="also apply the reviewed changes Apple's launchd needs: 39-bit user addresses, "
                             "the public lockdown sysctl and the software IOAESAccelerator stand-in")
    parser.add_argument("--owner-ram-root-key", type=Path,
                        help="also accept, with rootdev=md0 only, a RAM root signed by the owner of this VerifiedRoot "
                             "public key file (route_a_owner_ram_root); this switches on the development owner policy")
    parser.add_argument("--verified-root", type=Path, help="checkout of UniXNU/VerifiedRoot at the pinned revision")
    parser.add_argument("--storage-kernelcache", type=Path,
                        help="decompressed macOS kernelcache supplying com.apple.iokit.IOStorageFamily imports for --with-ufs-normal-boot")
    parser.add_argument("--with-ufs-normal-boot", action="store_true",
                        help="extend --owner-ram-root-key with the macOS 27 UFS normal-boot bridge (rootdev=ufs0 + "
                             "read-only GPT partition-slice reader) while keeping rootdev=md0 and rd=ufs0 working")
    parser.add_argument("--with-native-adreno", action="store_true",
                        help="also link the A650 driver (route_a_native_adreno.py); it runs only with the tb371fc-gpu boot-arg")
    parser.add_argument("--adreno-sqe", type=Path, help="local copy of the public linux-firmware a650_sqe.fw")
    parser.add_argument("--adreno-board-firmware", type=Path,
                        help="private directory with the tablet's a650_gmu.bin and a650_zap.elf, for a kernel that starts the real GPU")
    parser.add_argument("--adreno-encoder", type=Path, help="static library of drivers/a650-pm4/ffi")
    parser.add_argument("--display-kernelcache", type=Path,
                        help="also link the macOS display service (route_a_native_display.py) against the display family of this "
                             "decompressed kernelcache; it runs only with the tb371fc-display boot-arg")
    parser.add_argument("--with-native-input", action="store_true",
                        help="with --display-kernelcache: also link the touch panel and the keyboard cover (route_a_native_input.py); "
                             "they run only with the tb371fc-touch and tb371fc-keyboard boot-args")
    parser.add_argument("--wifi-sources", type=Path, help="with --with-native-input: OpenBSD's sources that route_a_native_wifi.py fetched")
    parser.add_argument("--wifi-firmware", type=Path, help="with --wifi-sources: the user's directory with amss.bin, m3.bin and board-2.bin")
    parser.add_argument("--touch-firmware", type=Path, help="the user's copy of the touch controller's firmware for --with-native-input")
    args = parser.parse_args()
    report = build(args)
    print(json.dumps({key: report[key] for key in ("status", "kernel", "error") if key in report}, indent=2))
    return 0 if report["build_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
