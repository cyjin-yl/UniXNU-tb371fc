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
import route_a_fileset_native as native_layout
from route_a_fileset_native import metadata, ordinary_native, require
from arm64_lowering import pacga

FLAGS = ("-Wl,-kernel", "-Wl,-add_split_seg_info", "-Wl,-fixup_chains")
MACOS_SCHEMA = "route-a-macos-corecrypto-build-v1"
FIRST_LIGHT_SCHEMA = "route-a-first-light-build-v1"
MACOS_SCHEMAS = {MACOS_SCHEMA, FIRST_LIGHT_SCHEMA}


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


def macos_platform_contract(source, argv):
    """Recompute the GIC SPI backend's provider ownership from the admitted artifacts."""
    from build_route_a_macos_startup import recompiled_sleh
    from build_route_a_macos_platform import SPI_BACKENDS, SPI_CONTROLLER_MEMBER, verify_linked_platform
    require(source.get("platform_archives_linked") is True,
            "macOS fileset requires linked ArmCpu and ArmDTPlatform archives")
    verification = source.get("platform_link_verification")
    require(isinstance(verification, dict), "macOS fileset requires platform link verification")
    spi = verification.get("spi_backend")
    require(isinstance(spi, dict) and spi.get("backend") in SPI_BACKENDS,
            "macOS fileset requires the GIC SPI controller's backend contract")
    definitions = spi.get("definitions")
    require(isinstance(definitions, dict) and set(definitions) == set(SPI_BACKENDS[spi["backend"]]),
            "macOS fileset requires every SPI definition its controller's backend names")
    components = verification.get("components")
    require(isinstance(components, list) and len(components) == 2 and
            all(isinstance(component, dict) for component in components) and
            {component.get("component") for component in components} == {"ArmCpu", "ArmDTPlatform"},
            "macOS fileset requires both verified platform archive members")
    members = {}
    for component in components:
        name, member = component["component"], component.get("map_member")
        require(isinstance(member, str) and member.endswith(")"), "platform archive member is malformed")
        archive, _, member_name = member[:-1].rpartition("(")
        require(archive and Path(archive).is_absolute() and member_name == name + ".o",
                f"{name} platform link names the wrong archive member")
        require(argv.count("-Wl,-force_load," + archive) == 1,
                f"{name} platform archive was not force-loaded by the final link")
        members[name] = member
    if spi["backend"] == "armcpu":
        require(definitions == {name: members["ArmCpu"] for name in SPI_BACKENDS["armcpu"]},
                "ArmCpu SPI symbols are not the verified ArmCpu archive member definitions")

    def protected_path(record, label):
        require(isinstance(record, dict) and isinstance(record.get("path"), str) and
                Path(record["path"]).is_absolute(), "macOS fileset lacks an absolute " + label)
        return Path(verify(record)["path"])

    maps = [argument[len("-Wl,-map,"):] for argument in argv if argument.startswith("-Wl,-map,")]
    require(len(maps) == 1 and Path(maps[0]).is_absolute(), "macOS final link map is ambiguous")
    link_map = protected_path(source.get("link", {}).get("link_map"), "final link map")
    require(str(link_map) == maps[0], "macOS final link map differs from its recorded identity")
    platform_path = protected_path(source.get("platform_report"), "platform build report")
    candidate = protected_path(source.get("runtime_candidate"), "runtime candidate")
    inventory = source["macos_prepared_inventory_sha256"]
    actual = verify_linked_platform(
        protected_path(source.get("kernel"), "linked kernel"), link_map, platform_path, candidate, inventory,
        recompiled_sleh=recompiled_sleh(source))
    require(corecrypto.safe_json(actual) == corecrypto.safe_json(verification),
            "platform link verification differs from the actual kernel, map and archives")
    from build_route_a_macos_runtime import DISPLAY_PLANS
    if inventory in DISPLAY_PLANS or "runtime_link_report" in source:
        report = json.loads(platform_path.read_text())
        recorded = protected_path(source.get("runtime_link_report"), "runtime link report")
        require(recorded.resolve() == Path(report["runtime_report"]["path"]).resolve(),
                "platform and fileset name different runtime reports")
        if inventory in DISPLAY_PLANS:
            require(Path(source["build_root"]).resolve() == Path(report["build_root"]).resolve(),
                    "display provider platform and fileset build roots differ")
    controller = actual["spi_backend"].get("controller")
    if controller is not None:
        require(isinstance(controller, str) and controller.endswith(")"),
                "GIC SPI controller link member is malformed")
        archive, _, member = controller[:-1].rpartition("(")
        require(archive and member == SPI_CONTROLLER_MEMBER and Path(archive).is_absolute() and
                argv.count("-Wl,-force_load," + archive) == 1,
                "macOS final link did not force-load its recorded GIC SPI controller archive")


def macos_link_command(source):
    """Select the actual final link, independently of earlier baseline links."""
    from build_route_a_macos_runtime import NATIVE_BOARD_INVENTORIES
    expected_status = "built_linked_loaded" if source.get("schema") == FIRST_LIGHT_SCHEMA else "provider_built_linked_loaded"
    require(source.get("schema") in MACOS_SCHEMAS and
            source.get("status") == expected_status and
            source.get("build_verified") is True and
            source.get("input_recheck", {}).get("unchanged") is True and
            source.get("undefined_symbol_count") == 0 and
            source.get("macos_prepared_inventory_sha256") in NATIVE_BOARD_INVENTORIES,
            "macOS source build did not complete against its own prepared inputs")
    config = source.get("macos_configuration", {})
    require(config.get("kernel_os") == "XNU_TARGET_OS_OSX" and
            config.get("ordinary_arm64") is True and config.get("source_crypto_provider") == 1,
            "source build does not select the ordinary macOS provider ABI")
    link = source.get("link", {})
    argv = link.get("argv")
    require(isinstance(argv, list) and argv and all(isinstance(a, str) and not a.startswith("@") for a in argv),
            "macOS build has no explicit final link argv")
    macos_platform_contract(source, argv)
    commands = [item for item in source.get("commands", []) if item.get("argv") == argv]
    require(len(commands) == 1, "macOS build has no unique recorded final link")
    command = commands[0]
    require(command.get("exit") == 0 and command.get("reaped") is True and
            command.get("group_absent_after_wait") is True,
            "macOS final link did not finish cleanly")
    expected_env = dict(corecrypto.Journal(Path(link.get("unsealed_kernel", {}).get("path", "/")).parent).environment,
                        **link.get("environment", {}))
    expected_env.update(SOURCE_DATE_EPOCH=corecrypto.SOURCE_DATE_EPOCH, ZERO_AR_DATE="1", TZ="UTC")
    require(command.get("cwd") == link.get("cwd") and command.get("environment") == expected_env,
            "macOS final link invocation differs from its receipt")
    env = link.get("environment", {})
    require(env.get("UNIXNU_XNU_TARGET") == "macosx" and env.get("DARWIN_TRIPLE") == "arm64-apple-ios27.0",
            "macOS final link environment selects a different kernel OS")
    require(argv.count("-filelist") == argv.count("-o") == 1 and
            argv[argv.index("-filelist") + 1] == link.get("filelist", {}).get("path") and
            argv[argv.index("-o") + 1] == link.get("unsealed_kernel", {}).get("path") and
            argv.count(source.get("archive", {}).get("path")) == 1,
            "macOS final link does not consume its recorded objects and provider archive")
    return command


def verify_macos_link_contract(source, journal):
    """Verify the macOS increment's real inputs, macros and linked startup owner."""
    from build_route_a_macos_corecrypto import macos_macros
    command = macos_link_command(source)
    protected = {record["path"]: record for record in source["inputs"]}

    def checked(record):
        path = record["path"]
        require(path in protected and
                all(protected[path][key] == record[key] for key in ("size", "sha256")),
                "macOS link input was not protected by its source build: " + path)
        return verify(record)

    for record in (source["kernel"], source["archive"], source["link"]["filelist"],
                   source["link"]["unsealed_kernel"], source["macos_configuration"]["macros"]):
        checked(record)
    macros = macos_macros(Path(source["macos_configuration"]["macros"]["path"]).read_text(), source_crypto=True)
    require(all(source["macos_configuration"].get(key) == value for key, value in macros.items()),
            "macOS configuration differs from the actual preprocessor output")
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    require(rows and len(rows) == len(set(rows)) and all(Path(row).is_absolute() for row in rows),
            "macOS link filelist is empty, duplicated or relative")
    for row in rows:
        require(row in protected, "macOS object was not protected by its source build: " + row)
        checked(protected[row])
    retained = source.get("retained_startup")
    require(isinstance(retained, dict), "macOS fileset needs the actual OSKext retained-provider startup owner")
    for key in ("source", "recipe", "object"):
        checked(retained[key])
    require(retained["source"]["sha256"] == corecrypto.STARTUP_PINS["source"] and
            corecrypto.startup_object_calls(Path(retained["object"]["path"]).read_bytes()) == retained["calls"],
            "macOS retained-provider startup source or generated object calls differ")
    owners = [row for row in rows if Path(row).name == "OSKext.cpo"]
    require(owners == [retained["object"]["path"]], "macOS final link does not select its unique startup owner")
    data = Path(source["kernel"]["path"]).read_bytes()
    actual_owner = corecrypto.retained_startup_native_contract(data)
    require(actual_owner.get("required") is True and
            corecrypto.safe_json({key: value for key, value in actual_owner.items() if key != "required"}) ==
            corecrypto.safe_json(source.get("retained_startup_kernel")),
            "macOS kernel startup calls differ from the recorded increment")
    require(pacga.runtime_kernel(source["kernel"]["path"]) == source.get("pacga_runtime"),
            "macOS kernel no longer binds its admitted PACGA runtime")
    sealed, seal = corecrypto.seal_kernel(Path(source["link"]["unsealed_kernel"]["path"]).read_bytes())
    require(sealed == data and corecrypto.safe_json(seal) == corecrypto.safe_json(source.get("seal")),
            "macOS kernel seal does not reproduce its unsealed link")
    parent_src = source
    if source.get("schema") == FIRST_LIGHT_SCHEMA and isinstance(source.get("source_report"), dict):
        parent_src = json.loads(Path(checked(source["source_report"])["path"]).read_text())
    if source.get("amfi_stack") is not None:
        from build_route_a_macos_startup import verify_stack_increment
        verify_stack_increment(parent_src, checked)
    if source.get("vm_hint_increment") is not None:
        from verify_route_a_macos_vm_hint import verify_vm_hint_increment
        verify_vm_hint_increment(parent_src, checked)
    if source.get("vm_hint") is not None:
        from build_route_a_macos_startup import verify_vm_hint
        verify_vm_hint(parent_src, checked)
    if source.get("native_pan") is not None:
        from build_route_a_macos_startup import verify_native_pan
        verify_native_pan(parent_src, checked)
    fl_info = source.get("first_light")
    overridden = set(fl_info["units"].keys()) if isinstance(fl_info, dict) else set()
    if source.get("launchd") is not None:
        from build_route_a_macos_startup import verify_launchd
        verify_launchd(source, checked, overridden=overridden)
    if isinstance(fl_info, dict):
        for unit_name, unit_info in fl_info["units"].items():
            checked(unit_info["object"])
            require([row for row in rows if Path(row).name == unit_name] == [unit_info["object"]["path"]],
                    "first-light final link does not select its unique " + unit_name)
        strict_fl = corecrypto.loader.strict_kernel(data)
        for symbol in fl_info.get("required_symbols", ()):
            corecrypto.symbol_span(strict_fl, data, symbol, 1)
    if source.get("owner_ram_root") is not None:
        from route_a_owner_ram_root import verify as verify_owner_ram_root
        verify_owner_ram_root(source, checked)
    if source.get("owner_ufs_root") is not None:
        from route_a_owner_ufs_root import verify as verify_owner_ufs_root
        verify_owner_ufs_root(source, checked)
    if source.get("native_adreno") is not None:
        from route_a_native_adreno import verify as verify_native_adreno
        verify_native_adreno(source, checked)
    if source.get("native_display") is not None:
        from route_a_native_display import verify as verify_native_display
        verify_native_display(source, checked)
    if source.get("native_input") is not None:
        from route_a_native_input import verify as verify_native_input
        verify_native_input(source, checked)
    return command, actual_owner


def run(build_report, output):
    build_report = build_report.resolve()
    source = json.loads(build_report.read_bytes())
    is_macos = source.get("schema") in MACOS_SCHEMAS
    require(source.get("schema") in {"route-a-corecrypto-build-v1"} | MACOS_SCHEMAS and
            source.get("build_verified") is True and source.get("input_recheck", {}).get("unchanged") is True,
            "source build did not complete with unchanged inputs")
    if is_macos:
        command = macos_link_command(source)
    else:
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
              "kernel_profile": "macos27" if is_macos else "ipados27",
              "added_linker_flags": list(FLAGS), "kernel_sealed": False,
              "provider_conversion_complete": False, "boot_verified": False}
    try:
        journal.protect(build_report)
        # Reuse the identified build's input set and process management. There is
        # no new source admission framework and no recompilation of provider TUs.
        for record in source["inputs"]:
            actual = journal.protect(record["path"], tool=record.get("kind") == "tool")
            require(actual == record, "source build input changed: " + record["path"])
        contract = source["link"] if is_macos else source["link_contract"]
        for record in (source["archive"], contract["filelist"], contract["unsealed_kernel"]):
            verify(record)
            journal.protect(record["path"])
        protected = {record["path"]: record for record in source["inputs"]}
        # PACGA's existing verifier also protects its own checkout's source.
        # An isolated checkout changes those paths, not their admitted bytes.
        # Bind each profile's actual relocated verifier inputs to the original
        # identities. macOS has its independent runtime builder, not the iOS
        # PACGA-stage builder used by the earlier source report.
        validation_sources = []
        validation_builder = "scripts/build_route_a_macos_runtime.py" if is_macos else "scripts/build_route_a_pacga.py"
        for relative in (validation_builder, "scripts/route_a_pacga_probe/run.py",
                         "scripts/arm64_lowering/pacga.py", pacga.HEADER, pacga.ABI_HEADER, pacga.PATCH):
            previous = [item for item in source["inputs"] if item["path"].endswith("/" + relative)]
            record = journal.protect(corecrypto.ROOT / relative)
            if not (previous and all(all(item[key] == record[key] for key in ("size", "sha256")) for item in previous)):
                require(relative == validation_builder and previous and
                        all(Path(item["path"]).is_file() and verify(item) for item in previous),
                        "relocated verifier source differs: " + relative)
                for item in previous:
                    journal.protect(item["path"])
                    protected[item["path"]] = item
                    validation_sources.append(item)
                continue
            protected[record["path"]] = record
            validation_sources.append(record)
        result["relocated_validation_sources"] = validation_sources
        result["implementation"] = [journal.protect(path) for path in
                                    (Path(__file__), Path(native_layout.__file__),
                                     Path(corecrypto.__file__))]

        def checked_input(path):
            path = str(path.absolute())
            require(path in protected, "link input was not protected by source build: " + path)
            return journal.records[path]

        if is_macos:
            _, result["source_retained_startup"] = verify_macos_link_contract(source, journal)
        else:
            corecrypto.verify_link_contract(source, build_report.parent, protected, checked_input)
        argv = relink_command(command["argv"], output)
        environment = dict(command["environment"], TMPDIR=str(output))
        journal.execute(argv, "fileset-native-link", cwd=Path(command["cwd"]),
                        env=environment, timeout=180)
        kernel = output / "kernel.fileset-input.macho"
        link_map = journal.protect(output / "kernel.map")
        result.update(status="relinked_with_fileset_metadata", kernel=identity(kernel), link_map=link_map,
                      metadata=metadata(kernel.read_bytes()))
        if is_macos:
            from build_route_a_macos_platform import verify_linked_platform
            from build_route_a_macos_startup import recompiled_sleh
            result["platform_link_verification"] = verify_linked_platform(
                kernel, Path(link_map["path"]), Path(source["platform_report"]["path"]),
                Path(source["runtime_candidate"]["path"]), recompiled_sleh=recompiled_sleh(source))
            relinked_bytes = kernel.read_bytes()
            result["retained_startup"] = corecrypto.retained_startup_native_contract(relinked_bytes)
            if isinstance(source.get("first_light"), dict):
                from build_route_a_macos_platform import linker as platform_linker
                parsed_relinked = platform_linker.macho(relinked_bytes, 2)
                defined_syms = {s["name"] for s in parsed_relinked["symbols"]["defined_external"]}
                verified_syms = []
                for symbol in source["first_light"].get("required_symbols", ()):
                    require(symbol in defined_syms, "relinked fileset input lost symbol: " + symbol)
                    verified_syms.append(symbol)
                result["first_light_symbols"] = verified_syms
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
