#!/usr/bin/env python3
"""Build and load source CoreCrypto against an independent macOS runtime kernel.

The historical iPadOS pins and products are unchanged. This driver consumes a
successful macOS runtime receipt, reproduces its link byte for byte, and uses
that build's own PRNG recipe and SDK. Provider POST and the real PRNG stay in
the resulting kernel; executing them is a separate runtime probe.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_route_a_corecrypto as crypto
import build_route_a_macos_runtime as runtime
from arm64_lowering import pacga

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "route-a-macos-corecrypto-build-v1"
require = crypto.require
save = crypto.save


def recipe_digest(raw, build_root, toolchain):
    """Digest a compile recipe with this build's two absolute roots replaced.

    XNU's make writes the build root and the toolchain path into every
    recipe, so its bytes differ on each host. Everything else in it (flags,
    defines, relative layout) is what a review pins. The longer root is
    replaced first so neither can rewrite part of the other.
    """
    text = raw.decode()
    roots = sorted(((str(Path(build_root)), "$BUILD"), (str(Path(toolchain)), "$TOOLCHAIN")),
                   key=lambda item: len(item[0]), reverse=True)
    for root, name in roots:
        require(root.startswith("/") and root != "/", "recipe root is not an absolute directory")
        text = text.replace(root, name)
    return hashlib.sha256(text.encode()).hexdigest()


def pin_recipe(path, build_root, toolchain, accepted):
    """Read a recipe whose root-independent digest is one of the reviewed ones."""
    raw = Path(path).read_bytes()
    require(recipe_digest(raw, build_root, toolchain) in accepted.values(),
            "unreviewed compile recipe: " + str(path))
    return json.loads(raw.decode().strip().rstrip(","))


def protect_record(journal, record):
    """Accept both established identity spellings, without accepting new bytes."""
    require(isinstance(record, dict) and isinstance(record.get("path"), str), "missing input identity")
    path = Path(record["path"])
    prior = journal.records.get(str(path.absolute()), {})
    actual = journal.protect(path, tool=record.get("kind") == "tool" or path.is_symlink()
                             or prior.get("kind") == "tool")
    size = record.get("size", record.get("bytes"))
    require(type(size) is int and actual["size"] == size and actual["sha256"] == record.get("sha256"),
            "input identity changed: " + str(path))
    return actual


def register_runtime_tools(journal, report):
    """Assign executable roles before importing the runtime's byte-only inventory.

    The original runtime receipt records regular wrappers with the same simple
    identity as data files. Journal.execute additionally binds tool aliases.
    Register the actual argv[0] paths and their targets first so a regular
    clang++ wrapper has one identity type throughout this new build.
    """
    commands = report.get("commands")
    require(isinstance(commands, list) and commands, "runtime has no recorded commands")
    paths = set()
    for command in commands:
        argv = command.get("argv")
        require(isinstance(argv, list) and argv and isinstance(argv[0], str)
                and Path(argv[0]).is_absolute(), "runtime command has no absolute executable")
        path = Path(argv[0]).absolute()
        paths.update((path, path.resolve(strict=True)))
    wrapper = report.get("linker_wrapper")
    require(isinstance(wrapper, dict) and isinstance(wrapper.get("path"), str), "runtime linker wrapper identity is missing")
    path = Path(wrapper["path"])
    require(path.is_absolute(), "runtime linker wrapper must be absolute")
    paths.update((path.absolute(), path.resolve(strict=True)))
    for path in sorted(paths):
        journal.protect(path, tool=True)
    protect_record(journal, wrapper)


def runtime_link_plan(report, root, journal):
    """Reconstruct the admitted three-object runtime increment independently."""
    require(report.get("schema") == "route-a-macos-runtime-link-v1"
            and report.get("status") == "linked-and-validated"
            and report.get("bootstrap_relink_byte_identical") is True
            and report.get("retained_inputs_unchanged") is True
            and report.get("undefined_symbol_count") == 0,
            "macOS runtime link was not qualified")
    require(report.get("prepared_inventory_sha256") in runtime.NATIVE_BOARD_INVENTORIES,
            "runtime did not use the independent macOS preparation")
    for unit in ("status", "sleh", "locore"):
        config = report.get("configurations", {}).get(unit, {})
        require(config.get("kernel_os") == "XNU_TARGET_OS_OSX"
                and config.get("ordinary_arm64") is True and config.get("pacga_svc") == 1
                and config.get("sosetta_rust_ffi") == 1,
                "runtime object does not select the ordinary macOS ABI: " + unit)
    require(report.get("pacga_implementation") == pacga.implementation(),
            "macOS runtime uses a different PACGA implementation")
    register_runtime_tools(journal, report)
    for name, expected in runtime.source_hashes(report["prepared_inventory_sha256"]).items():
        record = report["source_files"][name]
        require(Path(record["path"]).resolve() == root / ".cache/xnu-work" / name
                and record["sha256"] == expected, "runtime source comes from another build: " + name)
        protect_record(journal, record)
    frozen = report["frozen_inputs"]
    protect_record(journal, frozen)
    inventory = json.loads(Path(frozen["path"]).read_text())
    require(isinstance(inventory, dict) and inventory, "empty runtime input inventory")
    runtime.check_native_board(report, root, inventory)
    for path, record in inventory.items():
        require(path == record["path"], "runtime inventory path differs")
        protect_record(journal, record)
    candidate = protect_record(journal, report["kernel"])
    require(pacga.runtime_kernel(candidate["path"]) == report["pacga_descriptor_verification"],
            "runtime kernel does not reproduce the admitted PACGA descriptor")
    original = protect_record(journal, report["retained_filelist"])
    rows = Path(original["path"]).read_text().splitlines()
    require(rows and len(rows) == len(set(rows)) and all(Path(row).is_absolute() for row in rows),
            "runtime baseline filelist is empty, duplicated or relative")
    for unit in ("status", "sleh", "locore"):
        obj = protect_record(journal, report["objects"][unit])
        matches = [i for i, row in enumerate(rows) if Path(row).name == unit + ".o"]
        require(len(matches) == 1, "runtime object replacement is ambiguous: " + unit)
        rows[matches[0]] = obj["path"]
    selected = [item for item in report["commands"] if item.get("label") == "runtime-link"]
    require(len(selected) == 1 and selected[0].get("exit_code") == 0, "missing successful runtime link command")
    command = selected[0]
    argv = command["argv"]
    require(isinstance(argv, list) and argv and all(isinstance(a, str) and not a.startswith("@") for a in argv),
            "invalid runtime link argv")
    require(argv.count("-filelist") == argv.count("-o") == 1, "ambiguous runtime link outputs")
    require(Path(argv[argv.index("-o") + 1]).resolve() == Path(candidate["path"]), "runtime command names another kernel")
    filelist = Path(argv[argv.index("-filelist") + 1])
    require(filelist.read_text().splitlines() == rows, "runtime filelist is not its admitted object increment")
    journal.protect(filelist)
    for row in rows:
        journal.protect(row)
    archive = report["runtime"]["archive"]
    archive_args = [a for a in argv if Path(a).name == "libsosetta_rt.a"]
    require(len(archive_args) == 1, "runtime archive selection is ambiguous")
    actual_archive = journal.protect(archive_args[0])
    require(actual_archive["sha256"] == archive["sha256"]
            and actual_archive["size"] == archive.get("size", archive.get("bytes")), "linked Rust archive changed")
    cwd = Path(command["cwd"]).resolve()
    require(cwd == root / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837", "link cwd belongs to another build")
    env = dict(report["environment"])
    env.pop("temporary_files", None)
    require(env.get("UNIXNU_XNU_TARGET") == "macosx" and env.get("DARWIN_TRIPLE") == "arm64-apple-ios27.0",
            "runtime link environment is not the macOS kernel profile")
    require(all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()), "invalid link environment")
    return dict(argv=list(argv), cwd=str(cwd), environment=env, rows=rows, candidate=candidate,
                filelist=crypto.loader.identity(filelist), runtime_archive=actual_archive)


def redirected_link(plan, output, filelist, map_path):
    """Change only owned outputs and a separately checked ordered filelist."""
    argv = list(plan["argv"])
    require(argv.count("-o") == argv.count("-filelist") == 1, "ambiguous link recipe")
    argv[argv.index("-o") + 1] = str(output)
    argv[argv.index("-filelist") + 1] = str(filelist)
    maps = [i for i, value in enumerate(argv) if value.startswith("-Wl,-map,")]
    require(len(maps) == 1, "link map output is ambiguous")
    argv[maps[0]] = "-Wl,-map," + str(map_path)
    require(not any(value in ("-dependency_info", "-MF", "-MJ") for value in argv), "link recipe has a side output")
    return argv


def prng_recipe(record, root, source, output):
    """Keep the actual macOS recipe, reject target/source/side-output substitution."""
    expected = root / ".cache/xnu-work/osfmk/prng/prng_random.c"
    directory = root / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT"
    require(Path(record["file"]).resolve() == expected and Path(record["directory"]).resolve() == directory,
            "PRNG recipe belongs to another source/build")
    argv = record["arguments"]
    require(isinstance(argv, list) and all(isinstance(a, str) for a in argv)
            and argv.count(record["file"]) == argv.count("-c") == argv.count("-o") == 1,
            "ambiguous PRNG compiler recipe")
    macos, index = False, 1
    while index < len(argv):
        flag = argv[index]
        if flag in ("-D", "-U"):
            require(index + 1 < len(argv), "PRNG recipe has a missing macro argument")
            definition = argv[index + 1]
            index += 1
        elif flag.startswith(("-D", "-U")):
            definition, flag = flag[2:], flag[:2]
        else:
            index += 1
            continue
        name, separator, value = definition.partition("=")
        if name == "XNU_TARGET_OS_OSX":
            # An empty explicit value is not the implicit 1 of bare -DNAME.
            require(flag == "-D" and (value if separator else "1") == "1",
                    "PRNG recipe undefines or overrides the macOS kernel OS")
            macos = True
        index += 1
    require(macos, "PRNG recipe is not macOS")
    require(not any("XNU_TARGET_OS_IOS" in a or "__arm64e__" in a or "XNU_SOURCE_CORECRYPTO14" in a
                    or a.startswith(("@", "-MJ", "-MF", "-MT", "-MQ"))
                    or a in ("-MD", "-MMD", "-S", "-E") for a in argv),
            "PRNG recipe has a foreign target, prior provider or side output")
    return crypto.replay_bootstrap(record, root, source, output)


def macro_command(argv):
    command = list(argv)
    require(command.count("-c") == command.count("-o") == 1, "ambiguous compile command")
    command.remove("-c")
    at = command.index("-o")
    del command[at:at + 2]
    return command + ["-E", "-dM"]


def compile_command(journal, argv, label, *, cwd=None, **options):
    """Resolve compiler dependencies in the recorded invocation directory.

    Clang can retain a relative forced include (such as meta_features.h) in
    its depfile. The controller's own cwd is unrelated to that translation
    unit. Inputs must still have been declared before compilation and retain
    exactly those identities; no newly discovered dependency is admitted.
    """
    directory = Path(cwd or journal.out).resolve(strict=True)
    dependency_file = journal.out / (label + ".d")
    journal.execute([*argv, "-MD", "-MF", str(dependency_file)], label, cwd=directory, **options)
    text = dependency_file.read_text().replace("\\\n", " ")
    require(":" in text, "compiler did not record dependencies")
    paths = []
    for item in shlex.split(text.split(":", 1)[1]):
        path = Path(item)
        paths.append((path if path.is_absolute() else directory / path).resolve())
    require(paths, "compiler dependency list is empty")
    for path in paths:
        require(str(path) in journal.records, "compiler consumed an undeclared input: " + str(path))
        journal.protect(path, tool=journal.records[str(path)].get("kind") == "tool")
    return dict(dependency_file=crypto.loader.identity(dependency_file), input_count=len(paths),
                compilation_directory=str(directory))


def macos_macros(raw, *, source_crypto):
    macros = dict(re.findall(r"^#define\s+([A-Za-z_]\w*)(?:[ \t]+(.*))?$", raw, re.M))
    require(macros.get("XNU_TARGET_OS_OSX") == "1" and "XNU_TARGET_OS_IOS" not in macros
            and "__arm64e__" not in macros and macros.get("__aarch64__") == "1",
            "preprocessor did not select ordinary macOS ARM64")
    if source_crypto:
        require(macros.get("XNU_SOURCE_CORECRYPTO14") == "1", "source CoreCrypto is not enabled")
    return dict(kernel_os="XNU_TARGET_OS_OSX", ordinary_arm64=True,
                source_crypto_provider=1 if source_crypto else 0)


def replace_object(rows, name, replacement, expected=None):
    result = list(rows)
    matches = [i for i, row in enumerate(result) if Path(row).name == name]
    require(len(matches) == 1, "ordered link object replacement is ambiguous: " + name)
    if expected is not None:
        require(Path(result[matches[0]]).resolve() == Path(expected).resolve(), "platform replacement targets another object")
    result[matches[0]] = str(replacement)
    require(len(result) == len(set(result)), "replacement duplicates an existing link member")
    return result


def admit_platform(path, journal, runtime_record, runtime_candidate, root, rows):
    identity = journal.protect(path)
    report = json.loads(Path(path).read_text())
    require(report.get("schema") == "route-a-macos-platform-build-v1" and report.get("status") == "archives-built"
            and report.get("retained_inputs_unchanged") is True and Path(report["build_root"]).resolve() == root,
            "platform build was not independently qualified for this macOS build")
    bound = protect_record(journal, report["runtime_report"])
    require(bound == runtime_record, "platform compiled against another runtime receipt")
    require(protect_record(journal, report["kernel"]) == runtime_candidate, "platform names another runtime kernel")
    protect_record(journal, report["frozen_inputs"])
    frozen = json.loads(Path(report["frozen_inputs"]["path"]).read_text())
    for record in frozen.values() if isinstance(frozen, dict) else frozen:
        protect_record(journal, record)
    components = report["components"]
    require(len(components) == 2 and {c["name"] for c in components} == {"ArmDTPlatform", "ArmCpu"},
            "unexpected platform component closure")
    archives = []
    for component in components:
        require(component.get("status") == "archive_built", "platform archive was not built")
        protect_record(journal, component["object"])
        archives.append(protect_record(journal, component["archive"])["path"])
    callback = report["callback"]
    if not callback["already_in_runtime"]:
        prior = protect_record(journal, callback["original_object"])
        after = protect_record(journal, callback["replacement_object"])
        rows = replace_object(rows, "cpu.o", after["path"], expected=prior["path"])
    return report, identity, rows, archives


def build(args):
    root = args.build_root.resolve()
    logical = args.output.absolute()
    require(not logical.is_symlink() and not logical.exists(), "output must be new")
    outpath = logical.resolve()
    for base in (root, args.runtime_report.resolve().parent):
        require(not outpath.is_relative_to(base) and not base.is_relative_to(outpath), "output overlaps a protected input root")
    out = crypto.fresh(outpath)
    journal = crypto.Journal(out)
    report = dict(schema=SCHEMA, status="failed", build_verified=False, runtime_provider_verified=False,
                  os_boot_verified=False, apple_userspace_verified=False, tb371fc_kernel_qualified=False,
                  kernel_boot_verified=False, physical_device_boot_verified=False,
                  build_root=str(root), scope="source provider compiled against the independent macOS SDK and actual PRNG recipe",
                  started_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    try:
        for path in (Path(__file__), Path(crypto.__file__), Path(runtime.__file__), Path(crypto.loader.__file__),
                     Path(crypto.loader.platform_link.__file__), Path(pacga.__file__), crypto.loader.CONFIG):
            journal.protect(path)
        for path in crypto.GLUE.iterdir():
            if path.is_file(): journal.protect(path)
        runtime_record = report["runtime_link_report"] = journal.protect(args.runtime_report)
        parent = json.loads(args.runtime_report.read_text())
        plan = runtime_link_plan(parent, root, journal)
        report["runtime_candidate"] = plan["candidate"]
        report["macos_prepared_inventory_sha256"] = parent["prepared_inventory_sha256"]
        report["repository_base_commit"] = parent["repository_base_commit"]
        report["pacga_implementation"] = parent["pacga_implementation"]
        for name in pacga.implementation()["sources"]:
            journal.protect(pacga.ROOT / name)
        for dirname in ("tmp", "inputs", "baseline"):
            (out / dirname).mkdir()
        environment = dict(plan["environment"])
        for key in ("TMPDIR", "TEMP", "TMP", "CLANG_MODULE_CACHE_PATH", "XDG_CACHE_HOME"):
            environment[key] = str(out / "tmp")
        report["environment"] = environment
        baseline = out / "baseline" / Path(plan["candidate"]["path"]).name
        baseline_argv = redirected_link(plan, baseline, plan["filelist"]["path"], out / "baseline/kernel.map")
        journal.execute(baseline_argv, "baseline-relink", cwd=Path(plan["cwd"]), env=environment, timeout=180)
        baseline_id = journal.protect(baseline)
        require(baseline_id["sha256"] == plan["candidate"]["sha256"] and baseline_id["size"] == plan["candidate"]["size"],
                "macOS runtime baseline did not relink byte for byte")
        report["baseline_relink"] = dict(candidate=baseline_id, matches_runtime_candidate=True)
        save(out / "report.json", report)

        archive_source = journal.protect(args.source_archive)
        source = crypto.extract_source(args.source_archive, out)
        pbx_path = root / "scripts/pbxproj.py"
        crypto.pin(pbx_path, crypto.PINS["pbxproj"])
        journal.protect(pbx_path)
        sources = crypto.target_sources(source, crypto.module(pbx_path, "macos_corecrypto_pbx"))
        report["provider_abi_overlay"] = crypto.prepare_provider_digest_abi(journal, source, root)
        for path in source.rglob("*"):
            if path.is_file(): journal.protect(path)
        journal.headers((root / ".cache/fakeroot", root / ".cache/xnu-work", root / "build/xnu/ios-obj"))
        recipe_path = root / crypto.RECIPE_REL
        recipe_identity = journal.protect(recipe_path)
        recipe = json.loads(recipe_path.read_text().strip().rstrip(","))
        compiler = Path(recipe["arguments"][0]).absolute()
        compiler_identity = journal.protect(compiler, tool=True)
        kernel_compiler = report["kernel_compiler"] = runtime.kernel_compiler(parent)
        require(compiler_identity["sha256"] == kernel_compiler["sha256"],
                "PRNG compiler differs from the compiler that built this macOS kernel")
        resource = journal.execute([str(compiler), "--no-default-config", "-print-resource-dir"], "compiler-resource-dir").decode().strip()
        journal.headers((Path(resource) / "include",))
        journal.protect(root / "build/xnu/ios-obj/san/kasan-denylist-arm64")
        glue = out / "glue"
        shutil.copytree(crypto.GLUE, glue)
        crypto.pin(glue / "namespace.h", crypto.PINS["namespace"])
        provider = crypto.pin(source / "corecrypto_kext/corecrypto_kext.c", crypto.PINS["provider"])
        bootstrap, report["bootstrap_reconstruction"] = crypto.reconstruct_bootstrap(journal, root)
        report["bridge"] = crypto.prepare_overlay(provider, bootstrap, glue)
        for path in glue.iterdir():
            if path.is_file(): journal.protect(path)
        bootout = out / "bootstrap"
        bootout.mkdir()
        bootstrap_argv = prng_recipe(recipe, root, glue / "prng_random.c", bootout)
        provider_argv = crypto.provider_command(compiler, root, source, out) + ["-DXNU_TARGET_OS_OSX=1"]
        for flag in provider_argv:
            if flag.startswith("-I"):
                directory = Path(flag[2:])
                if directory.is_dir():
                    for path in directory.glob("*.h"):
                        if path.is_file():
                            journal.protect(path.resolve())
                            if path.absolute() != path.resolve(): journal.protect(path.absolute(), tool=True)
        raw = journal.execute(macro_command(bootstrap_argv), "bootstrap-macros", cwd=Path(recipe["directory"]), env=environment)
        report["macos_configuration"] = {**macos_macros(raw.decode(), source_crypto=True),
            "macros": journal.protect(out / "bootstrap-macros.stdout"), "recipe": recipe_identity,
            "compiler": compiler_identity}
        provider_tu = provider_argv + ["-c", str(glue / "corecrypto_kext.c"), "-o", str(out / "abi-provider.o")]
        raw = journal.execute(macro_command(provider_tu), "provider-macros", env=environment)
        report["provider_configuration"] = {**macos_macros(raw.decode(), source_crypto=False),
                                            "macros": journal.protect(out / "provider-macros.stdout")}
        report["abi"] = crypto.abi_check(journal, provider_tu, bootstrap_argv, out)
        report["abi_receipt"] = journal.protect(out / "abi.json")
        report["abi_outputs"] = {side: crypto.loader.identity(out / ("abi-" + side + ".stdout")) for side in ("provider", "consumer")}
        report["bootstrap_dependencies"] = compile_command(journal, bootstrap_argv, "bootstrap", cwd=Path(recipe["directory"]), env=environment, timeout=90)
        crypto.loader.platform_link.macho((bootout / "prng_random.o").read_bytes(), 1)
        report["bootstrap"] = journal.protect(bootout / "prng_random.o")
        save(out / "report.json", report)
        objects = out / "objects"
        objects.mkdir()
        entries = []
        with (out / "objects.jsonl").open("x", buffering=1) as receipt:
            for index, path in enumerate(sources):
                relative = str(path.relative_to(source))
                obj = objects / (crypto.sha(relative.encode())[:16] + "-" + path.stem + ".o")
                actual = glue / "corecrypto_kext.c" if relative == "corecrypto_kext/corecrypto_kext.c" else path
                deps = compile_command(journal, provider_argv + ["-c", str(actual), "-o", str(obj)], "object-%03d" % index, env=environment, timeout=60)
                crypto.loader.platform_link.macho(obj.read_bytes(), 1)
                entry = dict(source=relative, source_sha256=crypto.sha(actual.read_bytes()), object=crypto.loader.identity(obj), dependencies=deps)
                entries.append(entry)
                receipt.write(json.dumps(entry) + "\n")
                if index % 50 == 0: print("provider C sources: %d/529" % (index + 1), flush=True)
        require(len(entries) == 529, "provider source inventory changed")
        built_archive = out / "libcorecrypto_kernel_noasm.a"
        journal.execute([str(args.ar), "rcsD", str(built_archive), *[item["object"]["path"] for item in entries]], "archive")
        raw_names = journal.execute([str(args.nm), "--extern-only", "--defined-only", str(built_archive)], "archive-names").decode()
        defined = {line.split()[-1] for line in raw_names.splitlines() if len(line.split()) == 3}
        original = crypto.loader.strict_kernel(Path(plan["candidate"]["path"]).read_bytes())
        names = {s["name"] for s in original["metadata"]["symbols"]["defined_external"]}
        require(not defined.intersection(names), "source provider collides with an existing kernel definition")
        namespace = re.findall(r"^#define (\w+) (\w+)$", (glue / "namespace.h").read_text(), re.M)
        require(len(namespace) == 64 and all("_" + new in defined and "_" + old not in defined for old, new in namespace), "provider namespace contract differs")
        rows = replace_object(plan["rows"], "prng_random.o", bootout / "prng_random.o")
        platform_report, platform_archives = None, []
        if args.platform_report is not None:
            platform_report, platform_identity, rows, platform_archives = admit_platform(
                args.platform_report, journal, runtime_record, plan["candidate"], root, rows)
            report["platform_report"] = platform_identity
        filelist = out / "inputs/link.filelist"
        filelist.write_text("\n".join(rows) + "\n")
        linked = out / "kernel.macos27.corecrypto.unsealed.macho"
        argv = redirected_link(plan, linked, filelist, out / "kernel.map") + [str(built_archive)]
        argv += ["-Wl,-force_load," + path for path in platform_archives]
        require(journal.recheck()["unchanged"], "input changed before final linking")
        journal.execute(argv, "link", cwd=Path(plan["cwd"]), env=environment, timeout=180)
        journal.execute([str(args.nm), "-u", str(linked)], "undefined")
        require(not (out / "undefined.stdout").read_text().strip(), "new kernel has undefined symbols")
        report["link"] = dict(argv=argv, cwd=plan["cwd"], environment=environment,
                              filelist=journal.protect(filelist), unsealed_kernel=journal.protect(linked),
                              link_map=journal.protect(out / "kernel.map"))
        data, seal = crypto.seal_kernel(linked.read_bytes())
        kernel = out / "kernel.macos27.corecrypto.macho"
        kernel.write_bytes(data)
        save(out / "seal.json", seal)
        report["seal"] = seal
        report["seal_receipt"] = journal.protect(out / "seal.json")
        report["pacga_runtime"] = pacga.runtime_kernel(kernel)
        report["pacga_overlay"] = dict(implementation=pacga.implementation(), runtime_boot_verified=False)
        strict = crypto.loader.strict_kernel(data)
        if platform_report is not None:
            import build_route_a_macos_platform as platform
            report["platform_link_verification"] = platform.verify_linked_platform(
                kernel, out / "kernel.map", args.platform_report, Path(plan["candidate"]["path"]))
        config = json.loads(crypto.loader.CONFIG.read_text())
        symbols = crypto.loader.check_entry_symbols(strict, config, data)
        assym = root / crypto.ASSYM_REL
        assym_identity = journal.protect(assym)
        require(assym_identity["sha256"] == parent["assym"]["sha256"] and parent["assym"]["regenerated_matches_retained"] is True,
                "macOS assym changed since the independent runtime build")
        report["assym"] = assym_identity
        loader_sources = crypto.loader.public_sources(config, args.loader_sources.resolve())
        for item in loader_sources.values(): journal.protect(item["path"])
        host = out / "loader"
        crypto.load_kernel(journal, loader_sources, host, args.cc, kernel, data, strict, symbols, assym.read_text())
        report.update(status="provider_built_linked_loaded", build_verified=True,
                      source_revision=crypto.SOURCE_REVISION, source_archive=archive_source,
                      compiled_c_sources=len(entries), namespace=namespace, archive=journal.protect(built_archive),
                      kernel=journal.protect(kernel), loaded_image=journal.protect(host / "kernel.load.bin"),
                      loader_report=journal.protect(host / "report.json"), object_manifest=journal.protect(out / "objects.jsonl"),
                      undefined_symbol_count=0, platform_archives_linked=bool(platform_archives),
                      complete_board_archive_closure=False,
                      qualification_scope="macOS source provider build/type/layout/load only; POST and PRNG require actual runtime observation")
    except Exception as error:
        report.update(status="failed", build_verified=False, error=f"{type(error).__name__}: {error}")
    finally:
        report["inputs"] = list(journal.records.values())
        report["commands"] = journal.commands
        report["input_recheck"] = journal.recheck()
        if not report["input_recheck"]["unchanged"]:
            report.update(status="failed", build_verified=False, error="declared inputs changed during macOS provider build")
        save(out / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", type=Path, required=True)
    parser.add_argument("--runtime-report", type=Path, required=True)
    parser.add_argument("--source-archive", type=Path, required=True)
    parser.add_argument("--loader-sources", type=Path, required=True)
    parser.add_argument("--platform-report", type=Path)
    parser.add_argument("--ar", type=Path, required=True)
    parser.add_argument("--nm", type=Path, required=True)
    parser.add_argument("--cc", type=Path, default=Path("/usr/bin/cc"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build(args)
    print(json.dumps({key: report[key] for key in ("status", "kernel", "error") if key in report}, indent=2))
    return 0 if report["build_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
