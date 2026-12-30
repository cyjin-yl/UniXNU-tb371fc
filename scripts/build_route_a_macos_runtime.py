#!/usr/bin/env python3
"""Link PACGA and Sosetta into an independently built macOS bootstrap candidate.

This consumes the current macOS source tree and its own compiler/link records.
It writes only a new output directory. A byte-identical bootstrap relink is
required before changing three translation units and adding the real runtime.
It does not select a crypto/PRNG provider, construct a board archive, or claim a kernel boot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import time


SOURCE_HASHES = {
    "osfmk/arm/thread.h": "32937da9ecf3d6a2db7f1c57c9228030a9b3eb8a57d69896a25fbec82c819cad",
    "osfmk/arm64/status.c": "a1fbfd5c885666acf14d12c328090371dbd4941b8b858e4df7150923d60c7a36",
    "osfmk/arm64/sleh.c": "7af7ebcdc1e97595a02c18e0c324d6434ad8211e4f82c4fc943a738f7e1bdb43",
    "osfmk/arm64/locore.s": "bba47eb65e9f8c27b1414606fdb088ef4bf6b230e0ce26ebf0c2d8271d83b228",
    "osfmk/arm64/exception_asm.h": "205d6b747f8d18c093931355c4b13cdd0a8ff22a9c0e4eed69a1c32e6cbc98e6",
    "osfmk/arm64/route_a_pacga_qarma5.h": "402aabd6dbf2faf61b036610d8ef717a9572acd2f3856795ba518d109337c695",
    "osfmk/arm64/route_a_pacga_abi.h": "039f5af6a55e912647246232c20477364c596136857150045290cef1f543f782",
    "osfmk/arm64/sosetta_rt_ffi.h": "84e9884690cc5292db7d618c55aeea00379fbead6a5e236839a154a81bf36f46",
}
PRE_FCMA_SOURCE_HASHES = {
    **SOURCE_HASHES,
    "osfmk/arm64/sleh.c": "f8344bab61352777c0d38cff87ae2c9d5a9c7ca106c5eb7b2279f5b460bbeb4d",
}
LEGACY_SOURCE_HASHES = {
    **SOURCE_HASHES,
    "osfmk/arm64/sleh.c": "b6758f8d2783651f8881dc3997878c4027309ec0303d3700077c742a69f3ac28",
    "osfmk/arm64/sosetta_rt_ffi.h": "89143418244e8d24e5298487015b17a1bdf19ed452062aaec204c45725ffe576",
}
LEGACY_EXPORTS = {"_sosetta_rt_emulate_rs", "_sosetta_rt_emulate_align_rs",
                  "_sosetta_jit_init_rs", "_sosetta_jit_handle_sigill_rs", "_sosetta_jit_handle_sigbus_rs"}
REQUIRED_EXPORTS = LEGACY_EXPORTS | {
    "_sosetta_rt_emulate_int_only_rs", "_sosetta_rt_emulate_align_int_only_rs",
    "_sosetta_jit_prewarm_helpers_rs", "_sosetta_jit_warmup_page_policy_rs",
}
BOARD_KERNEL_SYMBOLS = {"_RouteATb371fcBoardHwInitialize", "_RouteATb371fcBoardHwRefreshLive",
                        "_RouteAGicSpiControllerPublish",
                        "_sysctl__hw_tb371fc", "___startup_SYSCTL_entry_sysctl__hw__tb371fc"}
# Board archives prepared before scripts/route_a_gic_spi joined them.
BOARD_KERNEL_SYMBOLS_BEFORE_GIC_SPI = BOARD_KERNEL_SYMBOLS - {"_RouteAGicSpiControllerPublish"}
# The published Stage 6F work-007 inputs; its kernel exports CPU topology v2.
STAGE6F_INVENTORY = "86d4883b9368f2323808b101da79339700cf7d530113fe581d2fbcc1378cf23c"
# Boot b6 of docs/evidence/route-a-macos27-vma2-m1-qemu-boot-20261210.json:
# adds route-a-cpu-topology-v3-12377.patch, the layout the 26C5035r kexts
# check (AppleARMGIC panics on version 2), and the first
# route-a-dt-interrupt-controller-name-12377.patch (OSSymbol controller names).
TOPOLOGY_V3_INVENTORY = "bc3da78d43b063c9ade51dea21d2afd27900e1881ee903353a8050de5534f239"
# First native GIC preparation: that patch also registers the board-provider archive's
# GIC SPI controller (scripts/route_a_gic_spi) for non-master GIC nodes, now on
# the native Group 0 FIQ path;
# that source also holds the boot-arg MSI self-test.
PREPARED_INVENTORY = "8d27a15f14c10355b763731308a4e9292372d07a83d41a9038e887411d3baf25"
# The SE13 report map and bounded firmware scanout use a new board archive.
# Keep the published native GIC inventory reproducible on its own tree.
LEGACY_DISPLAY_INVENTORY = "db2755f97dba9e9ccef5ed54ba64ba96412e0a916a98f0e955e539cf9f695aa1"
PRE_FCMA_INVENTORY = "2f0740963f9e791cee28dc9da0f3242fad87750c74bd24f992182f635b83cd0a"
DISPLAY_INVENTORY = "9bc72783208638c8f8e44d07e83b9a2fd29940aeb5963729983a14011150407b"
DISPLAY_FIXES = "c85645b0579bd71d791da56685718aa8af34cbdba4d6f36a437425f4c3c8febf"
GENI_FIXES = "4cb5cfda1e893bf39f4d0a7f3bd6be339230a075552d12324d0521aacea77d70"
# IRQ hunks start after the Sosetta handler. Keep the old replay offset
# bound to its exact source inventory and its own two build manifests.
SLEH_LINE_DELTAS = {PRE_FCMA_INVENTORY: 115, DISPLAY_INVENTORY: 132}
# The include lines before it are the same in every inventory.
SLEH_DELTA_FROM = 160
DISPLAY_PLANS = {
    LEGACY_DISPLAY_INVENTORY: ("dac43279516ad323c8dd3102831ae6323327d038d1022568f23dea5bd0d041c2",
                               "74714e8c4ee5a448afd7aeeb3242041bd9321a93eb857254d5e2d824967608ac"),
    PRE_FCMA_INVENTORY: ("3eb7809356570ebe322d1d312ad7830f3e0c9cf6226e3ba561b599b32b457180",
                         "1b537783357bf6f34660b4007ee3335d720906aeacabaa3659ddcbe25161f9c5"),
    DISPLAY_INVENTORY: (DISPLAY_FIXES, GENI_FIXES),
}


def source_hashes(inventory):
    if inventory == PRE_FCMA_INVENTORY:
        return PRE_FCMA_SOURCE_HASHES
    return SOURCE_HASHES if inventory == DISPLAY_INVENTORY else LEGACY_SOURCE_HASHES


GENI_SYMBOLS = ("_geni_uart_init", "_geni_uart_transmit_data", "_geni_uart_serial_functions",
                "__unsafe_kernel_text_initialized", "__unsafe_kernel_text")
NATIVE_BOARD_INVENTORIES = (PREPARED_INVENTORY, *DISPLAY_PLANS)
DISPLAY_BOARD_SYMBOLS = BOARD_KERNEL_SYMBOLS | {"_RouteATb371fcBoardHwReadDisplay"}
SUPPORTED_PREPARED_INVENTORIES = {
    "fa3f24f108bc42dc8c9195942ee03d001524c2597c2e5973ab914baa62cb6a51":
        "ad32ba53b89f1409c798f069db95c6013fb1dfc5",
    STAGE6F_INVENTORY: "ca24347947311a10cd3e8693dd55b8dc274c84af",
    TOPOLOGY_V3_INVENTORY: None,
    PREPARED_INVENTORY: None,
    LEGACY_DISPLAY_INVENTORY: None,
    PRE_FCMA_INVENTORY: None,
    DISPLAY_INVENTORY: None,
}
BOARD_INVENTORIES = {STAGE6F_INVENTORY, TOPOLOGY_V3_INVENTORY, *NATIVE_BOARD_INVENTORIES}
STAGE6F_UNIXNU_COMMIT = "8542980d02b4d2cc5c32ee3542de1760b2562aac"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest(path))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


HISTORICAL_COMPILER_EVIDENCE = Path(__file__).resolve().parents[1] / "docs/evidence/route-a-macos-bootstrap-20261204.json"


def kernel_compiler(runtime_report):
    """Return the compiler that built this kernel, as the build itself recorded it.

    Every host builds Clang from the same pinned LLVM commit, but the binary
    embeds its build paths, so its digest differs between hosts (the 2026-12-04
    host and the Stage 6F cloud job each have their own). Later steps must use
    the same compiler that built the kernel. A driver report records that
    compiler after checking it against the toolchain's own verification, so
    read it from the bootstrap report this runtime link consumed. The older
    owner-repair report shape has no compiler record; it was built on the
    2026-12-04 host, whose compiler the bootstrap evidence records.
    """
    import prepare_route_a_toolchain as toolchain

    record = runtime_report["bootstrap_report"]
    raw = Path(record["path"]).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == record["sha256"] and len(raw) == record["bytes"],
            "bootstrap report changed after the runtime link")
    compiler = json.loads(raw).get("compiler")
    basis = "bootstrap report"
    if compiler is None:
        compiler, basis = json.loads(HISTORICAL_COMPILER_EVIDENCE.read_text())["compiler"], "2026-12-04 bootstrap evidence"
    first, _, rest = compiler["version"].partition("\n")
    require(re.fullmatch(r"[0-9a-f]{64}", compiler["sha256"]) is not None and
            first.startswith("clang version ") and first.endswith(" " + toolchain.LLVM_COMMIT + ")") and
            "Build config: +assertions" in rest,
            "kernel compiler was not built from the pinned LLVM commit")
    return dict(sha256=compiler["sha256"], version=compiler["version"], basis=basis)


def archive_members(raw):
    require(raw.startswith(b"!<arch>\n"), "runtime is not a BSD archive")
    result = {}
    offset = 8
    while offset < len(raw):
        header = raw[offset:offset + 60]
        require(len(header) == 60 and header[58:] == b"`\n", "invalid archive member")
        size = int(header[48:58].decode("ascii").strip())
        payload = raw[offset + 60:offset + 60 + size]
        require(len(payload) == size, "truncated archive member")
        name = header[:16].decode("ascii").strip()
        if name.startswith("#1/"):
            length = int(name[3:])
            require(length <= len(payload), "truncated BSD member name")
            name = payload[:length].rstrip(b"\0").decode("ascii")
            payload = payload[length:]
        require(name not in result, "duplicate archive member")
        result[name] = payload
        offset += 60 + size + (size & 1)
    require(offset == len(raw), "archive trailing bytes")
    require(set(result) == {"__.SYMDEF SORTED", "sosetta_rt.o", "sosetta_core.o"},
            "runtime archive contains unexpected members")
    return result


def ios_platform(raw):
    _, _, _, _, count, _, _, _ = struct.unpack_from("<8I", raw)
    cursor, versions = 32, []
    for _ in range(count):
        command, size = struct.unpack_from("<2I", raw, cursor)
        require(size >= 8 and cursor + size <= len(raw), "invalid Mach-O load command")
        if command == 0x25:  # LC_VERSION_MIN_IPHONEOS
            version, sdk = struct.unpack_from("<2I", raw, cursor + 8)
            versions.append(dict(command="LC_VERSION_MIN_IPHONEOS", platform=2,
                                 minimum_version=version, sdk_version=sdk))
        elif command == 0x32:  # LC_BUILD_VERSION
            platform, version, sdk = struct.unpack_from("<3I", raw, cursor + 8)
            versions.append(dict(command="LC_BUILD_VERSION", platform=platform,
                                 minimum_version=version, sdk_version=sdk))
        cursor += size
    require(len(versions) == 1 and versions[0]["platform"] == 2,
            "runtime member does not target the kernel's iOS platform")
    require(versions[0]["minimum_version"] <= (27 << 16), "runtime requires a newer platform")
    return versions[0]


def source_version(raw):
    count = struct.unpack_from("<I", raw, 16)[0]
    cursor, versions = 32, []
    for _ in range(count):
        command, size = struct.unpack_from("<2I", raw, cursor)
        require(size >= 8 and cursor + size <= len(raw), "invalid Mach-O load command")
        if command == 0x2A:
            require(size == 16, "invalid LC_SOURCE_VERSION")
            versions.append(struct.unpack_from("<Q", raw, cursor + 8)[0])
        cursor += size
    require(len(versions) == 1, "missing or duplicated LC_SOURCE_VERSION")
    return versions[0]


def capture_external_sosetta_verifier(contract_sosetta_cli, contract_root: Path, freeze_fn) -> dict:
    """Freeze and bind the external SOSETTA_BIN verifier and pinned sources.lock.json."""
    lock_path = (contract_root / "upstream/sources.lock.json").resolve()
    require(Path(contract_sosetta_cli.SOURCES_LOCK).resolve() == lock_path,
            "external Sosetta client does not read contract_root/upstream/sources.lock.json")
    pin = contract_sosetta_cli.pinned_source()
    lock_record = freeze_fn(lock_path)
    bin_path = Path(contract_sosetta_cli.binary()).resolve()
    bin_record = freeze_fn(bin_path)
    return {
        "kind": "sosetta-cli-binary",
        "binary": bin_record,
        "ffi_header": freeze_fn(contract_sosetta_cli.include_dir() / "sosetta_rt_ffi.h"),
        "sources_lock": lock_record,
        "pinned_source": {
            "name": pin["name"],
            "repository": pin["repository"],
            "commit": pin["commit"],
        },
    }


def verify_external_sosetta_verifier(bound: dict, contract_sosetta_cli, contract_root: Path) -> None:
    """Re-verify that SOSETTA_BIN and pinned sources.lock.json did not change."""
    lock_path = (contract_root / "upstream/sources.lock.json").resolve()
    require(Path(contract_sosetta_cli.SOURCES_LOCK).resolve() == lock_path,
            "external Sosetta client lockfile path changed")
    require(identity(lock_path) == bound["sources_lock"],
            "external Sosetta sources.lock.json changed during runtime verification")
    pin = contract_sosetta_cli.pinned_source()
    expected_pin = bound["pinned_source"]
    require(
        pin.get("name") == expected_pin["name"]
        and pin.get("repository") == expected_pin["repository"]
        and pin.get("commit") == expected_pin["commit"],
        "external Sosetta pinned source changed during runtime verification",
    )
    bin_path = Path(contract_sosetta_cli.binary()).resolve()
    require(identity(contract_sosetta_cli.include_dir() / "sosetta_rt_ffi.h") == bound["ffi_header"],
            "external Sosetta FFI header changed during runtime verification")
    require(identity(bin_path) == bound["binary"],
            "external Sosetta verifier binary changed during runtime verification")


def verify_runtime(archive, receipt, inspect_object, required_exports=REQUIRED_EXPORTS):
    expected = json.loads(receipt.read_text())
    require(expected["target"] == "aarch64-apple-ios" and expected["zero_fp_verified"],
            "expected a verified ordinary-arm64 iOS-platform Rust runtime")
    require(digest(archive) == expected["archive"]["sha256"], "runtime receipt hash differs")
    members = archive_members(archive.read_bytes())
    verified, definitions, undefined = [], set(), set()
    for name in ("sosetta_rt.o", "sosetta_core.o"):
        record = inspect_object(name, members[name])
        declared = next(item for item in expected["members"] if item["name"] == name)
        require(record == declared and record["fp_simd_instruction_count"] == 0,
                "runtime member differs from its zero-FP receipt")
        require(not definitions.intersection(record["defined_external"]), "duplicate runtime symbol")
        definitions.update(record["defined_external"])
        undefined.update(record["undefined_external"])
        verified.append(dict(name=name, sha256=record["sha256"],
                             instructions=record["instruction_count"],
                             fp_simd_instructions=0, platform=ios_platform(members[name])))
    require(required_exports <= definitions, "runtime lacks an FFI export")
    undefined -= definitions
    require(undefined <= {"_bzero", "_memcpy", "_memset"}, "runtime has unexpected dependencies")
    return dict(archive=identity(archive), receipt=identity(receipt), members=verified,
                exported_ffi_symbols=sorted(required_exports), external_undefined_symbols=sorted(undefined))


def assym_definitions(text):
    rows = re.findall(r'^\s*DEFINITION__define__([^:\n]+):\s*\.ascii\s+"[$#]*([-0-9#]+)"', text, re.M)
    require(rows and len(dict(rows)) == len(rows), "invalid generated assym definitions")
    return "".join("#define " + key + " " + value + "\n#define " + key + "_NUM " +
                   value.replace("#", "") + "\n" for key, value in rows), dict(rows)


def bootstrap_contract(bootstrap, prepared_inventory):
    """Accept the two published macOS report shapes without weakening qualification."""
    require(prepared_inventory in SUPPORTED_PREPARED_INVENTORIES,
            "unsupported macOS preparation inventory")
    require(bootstrap.get("status") == "builder_completed" and bootstrap.get("exit_code") == 0,
            "bootstrap link is not qualified")
    if prepared_inventory in DISPLAY_PLANS:
        fixes = bootstrap.get("build_fixes")
        require(isinstance(fixes, dict) and bootstrap.get("kernel_profile") == "macos27" and bootstrap.get("native_gicv3") is True
                and bootstrap.get("xnu_commit") == "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
                and fixes.get("manifest_sha256") in DISPLAY_PLANS[prepared_inventory]
                and isinstance(fixes.get("applied"), list) and fixes["applied"],
                "display provider requires the pinned native GIC macOS bootstrap")
    expected_commit = SUPPORTED_PREPARED_INVENTORIES[prepared_inventory]
    repository_commit = bootstrap.get("repository_base_commit")
    if repository_commit is None:
        # The published Stage 6F work-007 report predates the runtime
        # qualification and repository-contract fields. Bind that report shape
        # to its fixed upstream builder and the PR head that produced it; the
        # candidate still needs an independent nm -u check in run().
        require(prepared_inventory == STAGE6F_INVENTORY
                and bootstrap.get("kernel_profile") == "macos27"
                and bootstrap.get("unixnu_commit") == STAGE6F_UNIXNU_COMMIT,
                "bootstrap report lacks its fixed repository contract")
    elif prepared_inventory not in BOARD_INVENTORIES:
        require(repository_commit == expected_commit,
                "bootstrap repository contract differs from its prepared inventory")
    else:
        require(isinstance(repository_commit, str) and re.fullmatch(r"[0-9a-f]{40}", repository_commit),
                "bootstrap repository contract is not a fixed commit")
    qualification = bootstrap.get("linked_candidates_have_no_undefined_symbols")
    if qualification is None:
        provider = bootstrap.get("board_provider", {})
        require(prepared_inventory == STAGE6F_INVENTORY
                and provider.get("status") == "archive_built"
                and provider.get("kernel_linked") is True
                and provider.get("kernel_symbols", {}).get("status") == "verified",
                "bootstrap report lacks linked-candidate qualification")
    else:
        require(qualification is True, "bootstrap link is not qualified")
    return repository_commit or expected_commit, qualification is True


def check_display_fixes(bootstrap, manifest, inventory=DISPLAY_INVENTORY):
    """Compare the applied set with the source-bound native GIC plan, including both GIC fixes."""
    version = hashlib.sha256(manifest).hexdigest()
    require(version in DISPLAY_PLANS[inventory]
            and version == bootstrap["build_fixes"]["manifest_sha256"], "display build fix manifest changed")
    spec = json.loads(manifest)
    expected = [{"id": fix["id"], "source_patch": fix["patch"],
                 "stored_patch": f"build-fixes/{index:03d}-{fix['id']}.patch",
                 "patch_sha256": fix["patch_sha256"], "files": fix["files"]}
                for index, fix in enumerate(spec["fixes"], 1)]
    require(spec["base_source_inventory_sha256"] == inventory
            and bootstrap["build_fixes"]["applied"] == expected,
            "display provider did not apply the native GIC build fixes")


def native_console_symbols(symbols):
    """Require one definition per native entry point before the stricter Mach-O check at launch."""
    found = {}
    for name in GENI_SYMBOLS:
        rows = [line for line in symbols if line.split()[-1:] == [name]]
        require(len(rows) == 1 and re.fullmatch(r"[0-9a-fA-F]{16}\s+[TtDdSsBb]\s+" + re.escape(name), rows[0]),
                "missing or duplicate native console definition: " + name)
        found[name] = rows[0]
    return found


def required_board_symbols(inventory):
    require(inventory in SUPPORTED_PREPARED_INVENTORIES, "unsupported macOS preparation inventory")
    if inventory in DISPLAY_PLANS:
        return DISPLAY_BOARD_SYMBOLS
    if inventory == PREPARED_INVENTORY:
        return BOARD_KERNEL_SYMBOLS
    return BOARD_KERNEL_SYMBOLS_BEFORE_GIC_SPI


def check_native_board(report, root, frozen):
    """Keep subsequent platform and provider builds on the same preparation."""
    inventory = report.get("prepared_inventory_sha256")
    require(inventory in NATIVE_BOARD_INVENTORIES, "runtime did not use the independent macOS preparation")
    if inventory == PREPARED_INVENTORY:
        require("board_preparation" not in report, "display provider cannot use the historical inventory")
        return
    metadata = Path(root) / ".route-a"
    records = report.get("board_preparation")
    require(isinstance(records, dict) and isinstance(records.get("inventory"), dict)
            and records["inventory"].get("sha256") == inventory,
            "missing display provider inventory")
    require(records == {"inventory": identity(metadata / "source-inventory.json"),
                        "preparation": identity(metadata / "preparation-report.json")}
            and json.loads((metadata / "preparation-report.json").read_text())["source_inventory_sha256"] == inventory,
            "display provider preparation changed")
    require(isinstance(frozen, dict) and all(frozen.get(row["path"]) == row for row in records.values()),
            "display provider preparation missing from frozen inputs")
    symbols = report.get("linked_board_symbols", {})
    require(report.get("board_provider_archive_linked") is True
            and isinstance(symbols, dict) and set(symbols) == DISPLAY_BOARD_SYMBOLS
            and all(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], str)
                    and rows[0].endswith(" " + name) for name, rows in symbols.items()),
            "display provider runtime lacks its linked board symbols")


def board_provider_link_inputs(build, bootstrap, candidate, *, require_board=False):
    """Validate and replay the exact board force-load recorded by the driver."""
    raw = bootstrap.get("environment", {}).get("XNU_EXTRA_KERNEL_LINK_INPUTS")
    if raw is None:
        require(not require_board, "Stage 6F bootstrap lacks its recorded board-provider link input")
        return [], None
    argv = shlex.split(raw)
    require(len(argv) == 1 and argv[0].startswith("-Wl,-force_load,"),
            "unexpected board-provider link input")
    path = Path(argv[0].removeprefix("-Wl,-force_load,"))
    require(path.is_absolute() and path.resolve().is_relative_to(build) and path.is_file(),
            "board-provider archive is outside the retained build")
    provider = bootstrap.get("board_provider", {})
    require(provider.get("status") == "archive_built" and provider.get("kernel_linked") is True,
            "board-provider archive was not linked by the bootstrap")
    require(Path(provider.get("archive", "")).resolve() == path.resolve(),
            "board-provider link input differs from its archive record")
    record = identity(path)
    require(record["sha256"] == provider.get("archive_sha256"),
            "board-provider archive digest differs from its build report")
    symbols = provider.get("kernel_symbols", {})
    require(symbols.get("status") == "verified"
            and any(item.get("path") == candidate["path"] and item.get("sha256") == candidate["sha256"]
                    for item in symbols.get("kernels", [])),
            "board-provider symbols were not verified in the selected candidate")
    return argv, record


def run(args):
    build, out = args.build_root.resolve(), args.output.resolve()
    require(not out.exists() and not out.is_relative_to(build), "output must be new and outside the retained build")
    source = build / ".cache/xnu-work"
    obj = build / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    osfmk = obj / "osfmk/DEVELOPMENT"
    out.mkdir(parents=True)
    for name in ("objects", "inputs", "tmp"):
        (out / name).mkdir()
    report = dict(schema="route-a-macos-runtime-link-v1", status="preparing",
                  scope="macOS bootstrap with real PACGA and Rust FFI hooks linked",
                  runner=identity(Path(__file__)), commands=[],
                  crypto_provider_post_verified=False, prng_provider_initialized=False,
                  complete_board_archive_closure=False, full_kernel_isa_audited=False,
                  kernel_boot_verified=False, apple_userspace_verified=False, physical_device_boot_verified=False)
    frozen = {}

    def freeze(path):
        record = identity(path)
        previous = frozen.setdefault(record["path"], record)
        require(previous == record, "input changed during capture: " + str(path))
        return record

    def execute(label, argv, cwd, env):
        argv = [str(v) for v in argv]
        command = dict(label=label, argv=argv, cwd=str(cwd))
        write_json(out / (label + ".command.json"), command)
        print("RUN", label, flush=True)
        started = time.monotonic()
        with (out / (label + ".log")).open("w") as log:
            process = subprocess.run(argv, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=300)
        command.update(exit_code=process.returncode, seconds=time.monotonic() - started,
                       log_sha256=digest(out / (label + ".log")))
        report["commands"].append(command)
        write_json(out / "report.json", report)
        print("DONE", label, process.returncode, flush=True)
        if process.returncode:
            raise RuntimeError(label + " failed: " + (out / (label + ".log")).read_text(errors="replace")[-4000:])

    try:
        # The runner can live in a newer checkout. Import the contract and
        # verifiers from the explicitly selected, immutable bootstrap checkout.
        contract_root = args.contract_source_root.resolve()
        sys.path.insert(0, str(contract_root / "scripts"))
        from arm64_lowering import pacga
        from route_a_pacga_probe.run import dependency_paths
        legacy_builder = contract_root / "scripts/sosetta_runtime/build_macho_rt.py"
        contract_sosetta_cli = None
        if legacy_builder.is_file():
            from sosetta_runtime.build_macho_rt import inspect_macho_object
            verifier_rel = "scripts/sosetta_runtime/build_macho_rt.py"
        else:
            import sosetta_cli as contract_sosetta_cli
            inspect_macho_object = contract_sosetta_cli.inspect_macho_object
            verifier_rel = "scripts/sosetta_cli.py"
        module_files = {Path(pacga.__file__).resolve(): "scripts/arm64_lowering/pacga.py",
            Path(dependency_paths.__code__.co_filename).resolve(): "scripts/route_a_pacga_probe/run.py",
            Path(inspect_macho_object.__code__.co_filename).resolve(): verifier_rel}
        require(all(path == contract_root / relative for path, relative in module_files.items()),
                "imported contract/verifier came from another source directory")
        report["contract_source_root"] = str(contract_root)
        bootstrap = json.loads(args.bootstrap_report.read_text())
        report["bootstrap_report"] = freeze(args.bootstrap_report)
        metadata = build / ".route-a"
        prep_record = freeze(metadata / "preparation-report.json")
        prep = json.loads((metadata / "preparation-report.json").read_text())
        prepared_inventory = prep.get("source_inventory_sha256")
        repository_commit, recorded_undefined_check = bootstrap_contract(bootstrap, prepared_inventory)
        if prepared_inventory in DISPLAY_PLANS:
            inventory = freeze(metadata / "source-inventory.json")
            require(inventory["sha256"] == prepared_inventory, "display provider inventory bytes differ")
            report["board_preparation"] = {"inventory": inventory, "preparation": prep_record}
        report["repository_base_commit"] = repository_commit
        report["bootstrap_link_qualification"] = {
            "linked_candidates_have_no_undefined_symbols_recorded": recorded_undefined_check,
            "independent_nm_undefined_check_required": not recorded_undefined_check,
        }
        runtime_source_commit = subprocess.check_output(
            ["git", "-C", str(pacga.ROOT), "rev-parse", "HEAD"], text=True).strip()
        require(runtime_source_commit == repository_commit,
                "runtime contract must come from the bootstrap's fixed repository commit")
        contract_sources = [pacga.HEADER, pacga.PATCH, pacga.ABI_HEADER,
                            "scripts/arm64_lowering/pacga.py", "scripts/arm64_lowering/macho.py",
                            verifier_rel, "scripts/route_a_pacga_probe/run.py"]
        if contract_sosetta_cli is not None:
            contract_sources.append("upstream/sources.lock.json")
        if prepared_inventory in DISPLAY_PLANS:
            contract_sources.extend(["scripts/run_route_a_kernel_build.py", "upstream/route-a-macos-build-fixes.json"])
            require(digest(contract_root / "scripts/run_route_a_kernel_build.py") == bootstrap.get("driver_sha256"),
                    "display provider driver differs from the bootstrap")
            check_display_fixes(bootstrap, (contract_root / "upstream/route-a-macos-build-fixes.json").read_bytes(), prepared_inventory)
        report["contract_sources"] = {}
        for relative in contract_sources:
            raw = subprocess.check_output(["git", "-C", str(pacga.ROOT), "show", runtime_source_commit + ":" + relative])
            require((pacga.ROOT / relative).read_bytes() == raw, "contract source differs from its commit: " + relative)
            report["contract_sources"][relative] = freeze(pacga.ROOT / relative)
        candidate = next(a for a in bootstrap["artifacts"] if a["path"].endswith(".unstripped.noctf"))
        candidate_path = build / candidate["path"]
        require(freeze(candidate_path)["sha256"] == candidate["sha256"], "bootstrap candidate changed")
        extra_link_inputs, board_archive = board_provider_link_inputs(
            build, bootstrap, candidate, require_board=prepared_inventory in BOARD_INVENTORIES)
        if board_archive:
            freeze(Path(board_archive["path"]))
        report["prepared_inventory_sha256"] = prepared_inventory
        report["source_files"] = {name: freeze(source / name) for name in SOURCE_HASHES}
        hashes = source_hashes(prepared_inventory)
        for name, expected in hashes.items():
            require(report["source_files"][name]["sha256"] == expected, "prepared source changed: " + name)
        external_verifier = None
        if contract_sosetta_cli is not None:
            external_verifier = capture_external_sosetta_verifier(contract_sosetta_cli, contract_root, freeze)
            require(external_verifier["ffi_header"]["sha256"] == hashes["osfmk/arm64/sosetta_rt_ffi.h"],
                    "external Sosetta header differs from the prepared kernel ABI")
            report["macho_verifier"] = external_verifier
        exports = REQUIRED_EXPORTS if prepared_inventory in (PRE_FCMA_INVENTORY, DISPLAY_INVENTORY) else LEGACY_EXPORTS
        report["runtime"] = verify_runtime(args.runtime_archive, args.runtime_report, inspect_macho_object, exports)
        if external_verifier is not None:
            verify_external_sosetta_verifier(external_verifier, contract_sosetta_cli, contract_root)
        freeze(args.runtime_archive)
        freeze(args.runtime_report)
        shutil.copy2(args.runtime_archive, out / "libsosetta_rt.a")
        environment = {**os.environ, **bootstrap["environment"]}
        # The upstream builder passes these on the make command line; make
        # exports them to ld even though .LDFLAGS does not record them.
        environment["RC_ProjectSourceVersion"] = environment["UNIXNU_XNU_VERSION"]
        environment["RC_DARWIN_KERNEL_VERSION"] = environment["UNIXNU_XNU_DARWIN"]
        version = [int(v) for v in environment["RC_ProjectSourceVersion"].split(".")]
        require(len(version) == 3, "unexpected XNU source-version format")
        encoded_version = (version[0] << 40) | (version[1] << 30) | (version[2] << 20)
        require(source_version((build / candidate["path"]).read_bytes()) == encoded_version,
                "original LC_SOURCE_VERSION differs from the pinned builder's make argument")
        report["original_load_commands"] = dict(source_version=encoded_version,
            platform=ios_platform((build / candidate["path"]).read_bytes()))
        for key in ("TMPDIR", "TEMP", "TMP", "CLANG_MODULE_CACHE_PATH", "XDG_CACHE_HOME"):
            environment[key] = str(out / "tmp")
        require(environment["UNIXNU_XNU_TARGET"] == "macosx" and environment["DARWIN_TRIPLE"] == "arm64-apple-ios27.0",
                "wrong kernel OS or compiler platform")
        report["environment"] = {**bootstrap["environment"], "temporary_files": str(out / "tmp"),
            "RC_ProjectSourceVersion": environment["RC_ProjectSourceVersion"],
            "RC_DARWIN_KERNEL_VERSION": environment["RC_DARWIN_KERNEL_VERSION"]}
        nm = shutil.which(args.nm)
        require(nm, "requested Mach-O nm is unavailable")
        if not recorded_undefined_check:
            execute("bootstrap-undefined", [nm, "-u", candidate_path], out, environment)
            require(not (out / "bootstrap-undefined.log").read_text().strip(),
                    "bootstrap candidate has undefined symbols")
            report["bootstrap_link_qualification"].update(
                independent_nm_undefined_check_passed=True,
                evidence=identity(out / "bootstrap-undefined.log"))
        implementation = pacga.implementation()
        require(implementation["sources"][pacga.HEADER] == SOURCE_HASHES["osfmk/arm64/route_a_pacga_qarma5.h"]
                and implementation["sources"][pacga.ABI_HEADER] == SOURCE_HASHES["osfmk/arm64/route_a_pacga_abi.h"],
                "runtime implementation differs from prepared helpers")
        for relative in implementation["sources"]:
            freeze(pacga.ROOT / relative)
        report["pacga_implementation"] = implementation
        flags_path, archive_path = obj / ".LDFLAGS", obj / "mach.development.bcm2837.link/mach.development.bcm2837.linkarchives"
        flags = shlex.split(flags_path.read_text().rstrip("\0\n"))
        archives = shlex.split(archive_path.read_text())
        require("-DXNU_TARGET_OS_OSX" in flags and "-DXNU_TARGET_OS_IOS" not in flags
                and "-miphoneos-version-min=27.0" in flags, "link flags do not select the recorded macOS kernel")
        library = flags.pop()
        require(library == str(build / ".cache/fakeroot/usr/local/lib/kernel/libcc_kext.a"), "unexpected kernel support library")
        require(archives == ["-L" + str(build / ".cache/fakeroot/usr/local/lib/kernel"),
                             "-L" + str(build / ".cache/fakeroot/usr/local/lib/kernel/platform"), "-lfirehose_kernel"],
                "bootstrap archives changed; review provider selection before linking")
        report["link_inputs"] = {"ldflags": freeze(flags_path), "archive_arguments": freeze(archive_path),
                                  "make_rule": freeze(source / "makedefs/MakeInc.kernel"),
                                  "extra_kernel_link_inputs": {"argv": extra_link_inputs,
                                                               "board_provider_archive": board_archive}}
        for path in (Path(library), build / ".cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a",
                     obj / "all-alias.exp", obj / "symbolsets.plist"):
            freeze(path)
        rows = (obj / "link.filelist").read_text().splitlines()
        require(rows and len(rows) == len(set(rows)), "empty or duplicate object list")
        require(all(Path(path).is_absolute() and Path(path).resolve().is_relative_to(build) for path in rows),
                "link list includes objects outside this macOS build")
        extras = [obj / name for name in ("lastkerneldataconst.o", "lastkernelconstructor.o", "nonlto.o", "version.o")]
        for path in [Path(p) for p in rows] + extras:
            freeze(path)
        report["retained_object_count"] = len(rows)
        report["retained_filelist"] = freeze(obj / "link.filelist")
        report["linker_wrapper"] = freeze(Path(flags[0]).resolve())

        def link_command(filelist, output):
            return flags + ["-filelist", str(filelist), *map(str, extras), "-o", str(output), library, *archives,
                            *extra_link_inputs]

        # Pinned ld64 computeContentUUID hashes the output basename as a salt.
        # Preserve that basename in this new directory; do not mask the UUID.
        baseline = out / Path(candidate["path"]).name
        execute("baseline-relink", link_command(obj / "link.filelist", baseline), obj, environment)
        report["baseline_relink"] = identity(baseline)
        require(digest(baseline) == candidate["sha256"], "reconstructed link differs from the recorded bootstrap bytes")
        report["bootstrap_relink_byte_identical"] = True

        def compile_arguments(unit, input_path, output_path):
            recipe_path = osfmk / (unit + ".o.json")
            freeze(recipe_path)
            recipe = json.loads(recipe_path.read_text().rstrip().removesuffix(","))
            argv = list(recipe["arguments"])
            expected_source = source / "osfmk/arm64" / (unit + (".s" if unit == "locore" else ".c"))
            require(Path(recipe["file"]).resolve() == expected_source and Path(recipe["directory"]).resolve() == osfmk,
                    "compiler recipe is from another source/build")
            require(argv.count(recipe["file"]) == 1 and argv.count("-o") == 1 and argv.count("-c") == 1,
                    "ambiguous compiler recipe")
            require(not any(a.startswith(("@", "-MJ", "-MF")) or a in ("-MD", "-MMD", "-S", "-E") for a in argv),
                    "compiler recipe has unexpected outputs")
            require("XNU_TARGET_OS_OSX" in argv or "-DXNU_TARGET_OS_OSX" in argv, "recipe is not a macOS TU")
            require(not any("CONFIG_ROUTE_A_" in a for a in argv), "recipe already enables a Route A runtime")
            argv[argv.index(recipe["file"])] = str(input_path)
            argv[argv.index("-o") + 1] = str(output_path)
            argv[1:1] = ["-I", str(out / "objects")]
            argv += ["-march=armv8-a", "-DCONFIG_ROUTE_A_PACGA_SVC=1", "-DCONFIG_ROUTE_A_SOSETTA_RUST_FFI=1",
                     '-DROUTE_A_PACGA_IMPLEMENTATION_SHA256="' + implementation["sha256"] + '"']
            if unit != "locore":
                argv.append("-mgeneral-regs-only")
            return argv

        assym = out / "genassym.s"
        argv = compile_arguments("sleh", source / "osfmk/arm64/genassym.c", assym)
        argv.remove("-c")
        execute("genassym", argv + ["-S", "-fno-integrated-as"], osfmk, environment)
        generated, definitions = assym_definitions(assym.read_text())
        require(generated == (osfmk / "assym.s").read_text(), "runtime flags change assembly-visible layout")
        (out / "objects/assym.s").write_text(generated)
        freeze(osfmk / "assym.s")
        report["assym"] = dict(definitions=len(definitions), regenerated_matches_retained=True,
                               sha256=digest(out / "objects/assym.s"))
        report["objects"], report["configurations"] = {}, {}
        for unit in ("status", "sleh", "locore"):
            input_path = source / "osfmk/arm64" / (unit + (".s" if unit == "locore" else ".c"))
            output = out / "objects" / (unit + ".o")
            argv = compile_arguments(unit, input_path, output)
            macros_path = out / (unit + ".macros")
            cpp = list(argv)
            cpp.remove("-c")
            cpp[cpp.index("-o") + 1] = str(macros_path)
            execute("config-" + unit, cpp + ["-E", "-dM"], osfmk, environment)
            macros = dict(re.findall(r"^#define\s+([A-Za-z_]\w*)\s+(.*)$", macros_path.read_text(), re.M))
            require(macros.get("CONFIG_ROUTE_A_PACGA_SVC") == "1" and macros.get("CONFIG_ROUTE_A_SOSETTA_RUST_FFI") == "1",
                    "CPP did not enable both runtime hooks")
            require("XNU_TARGET_OS_OSX" in macros and "XNU_TARGET_OS_IOS" not in macros and "__arm64e__" not in macros
                    and macros.get("__ARM_KERNEL_PROTECT__", "0") == "0", "unexpected kernel runtime ABI")
            report["configurations"][unit] = dict(macros_sha256=digest(macros_path),
                kernel_os="XNU_TARGET_OS_OSX", pacga_svc=1, sosetta_rust_ffi=1,
                arm_kernel_protect=0, ordinary_arm64=True, source_crypto_provider=macros.get("XNU_SOURCE_CORECRYPTO14", "0"))
            execute("compile-" + unit, argv + ["-MD", "-MF", str(output.with_suffix(".d"))], osfmk, environment)
            dependencies = dependency_paths(output.with_suffix(".d"), osfmk)
            required = {source / "osfmk/arm64/exception_asm.h", out / "objects/assym.s"} if unit == "locore" else {source / "osfmk/arm/thread.h"}
            if unit == "sleh":
                required |= {source / name for name in SOURCE_HASHES if name.endswith(".h") and "/arm64/" in name and "exception_asm" not in name}
            require(required <= dependencies, "runtime compile omitted a required current header")
            for path in dependencies:
                freeze(path)
            require(struct.unpack_from("<4I", output.read_bytes()) == (0xFEEDFACF, 0x100000C, 0, 1), "runtime object is not ordinary arm64")
            report["objects"][unit] = dict(**identity(output), dependency_count=len(dependencies))
            matches = [i for i, path in enumerate(rows) if Path(path).name == unit + ".o"]
            require(len(matches) == 1, "retained object replacement is ambiguous")
            rows[matches[0]] = str(output)
        filelist = out / "inputs/link.filelist"
        filelist.write_text("\n".join(rows) + "\n")
        kernel = out / "kernel.macos27.pacga-sosetta.macho"
        execute("runtime-link", link_command(filelist, kernel) + [str(out / "libsosetta_rt.a"), "-Wl,-map," + str(out / "kernel.map")], obj, environment)
        execute("undefined", [nm, "-u", kernel], out, environment)
        require(not (out / "undefined.log").read_text().strip(), "runtime kernel has undefined symbols")
        execute("symbols", [nm, kernel], out, environment)
        symbols = (out / "symbols.log").read_text().splitlines()
        required = exports | {"_route_a_pacga_abi_v1", "_route_a_pacga_ready"}
        report["linked_runtime_symbols"] = {name: [line for line in symbols if line.endswith(" " + name)] for name in sorted(required)}
        require(all(len(lines) == 1 for lines in report["linked_runtime_symbols"].values()), "runtime symbol missing or duplicate")
        require(not any("_route_a_sosetta_vstate" in line for line in symbols), "legacy shared state table remains")
        if board_archive:
            report["linked_board_symbols"] = {
                name: [line for line in symbols if line.endswith(" " + name)]
                for name in sorted(required_board_symbols(prepared_inventory))}
            require(all(len(lines) == 1 for lines in report["linked_board_symbols"].values()),
                    "board-provider symbol missing or duplicate after runtime link")
        members = [line for line in (out / "kernel.map").read_text(errors="surrogateescape").splitlines() if str(out / "libsosetta_rt.a") + "(" in line]
        require(any("sosetta_rt.o" in line for line in members) and any("sosetta_core.o" in line for line in members), "ordinary archive lookup did not load both Rust members")
        require(struct.unpack_from("<4I", kernel.read_bytes()) == (0xFEEDFACF, 0x100000C, 0, 2), "runtime kernel is not ordinary arm64 MH_EXECUTE")
        report["pacga_descriptor_verification"] = pacga.runtime_kernel(kernel)
        report["board_provider_archive_linked"] = board_archive is not None
        if prepared_inventory in DISPLAY_PLANS:
            if bootstrap["build_fixes"]["manifest_sha256"] == DISPLAY_PLANS[prepared_inventory][1]:
                report["linked_native_console_symbols"] = native_console_symbols(symbols)
            check_native_board(report, build, frozen)
        if external_verifier is not None:
            verify_external_sosetta_verifier(external_verifier, contract_sosetta_cli, contract_root)
        for path, before in frozen.items():
            require(identity(path) == before, "retained input changed: " + path)
        write_json(out / "inputs/frozen-inputs.json", frozen)
        report.update(status="linked-and-validated", kernel=identity(kernel), undefined_symbol_count=0,
                      runtime_linked_members=members, retained_inputs_unchanged=True,
                      frozen_inputs=identity(out / "inputs/frozen-inputs.json"))
    except Exception as error:
        report.update(status="failed", error=f"{type(error).__name__}: {error}")
        raise
    finally:
        write_json(out / "report.json", report)
        print(json.dumps({k:report[k] for k in ("status", "scope", "kernel", "error") if k in report}, indent=2), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", type=Path, required=True)
    parser.add_argument("--bootstrap-report", type=Path, required=True)
    parser.add_argument("--contract-source-root", type=Path, required=True,
                        help="clean checkout at the bootstrap report's repository_base_commit")
    parser.add_argument("--runtime-archive", type=Path, required=True)
    parser.add_argument("--runtime-report", type=Path, required=True)
    parser.add_argument("--nm", required=True)
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
