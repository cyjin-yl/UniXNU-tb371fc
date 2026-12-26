#!/usr/bin/env python3
"""Stage pinned public inputs and execute the first ordinary-arm64 XNU build.

stage downloads public sources into a new external work tree. run invokes the
fixed upstream builder once, retaining the actual exit status and partial
outputs. Neither command selects a crypto provider or produces a boot claim.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import fcntl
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
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prepare_route_a_toolchain as toolchain

ROOT = Path(__file__).resolve().parents[1]
UNIXNU_COMMIT = toolchain.UNIXNU_COMMIT
XNU_COMMIT = "ac9718fb1af618d5ce8678d0dc6e8a58f252216f"
SOURCE_INVENTORY_SHA256 = "16aed427ee21f60f7e8697dbd21f1fce75db653749e677a787c4844c44a438b8"
PROFILE_PATH = "profiles/os/ipados-27.0.1-24A446/profile.toml"
MACOS_SOURCE_INVENTORY_SHA256 = "2f0740963f9e791cee28dc9da0f3242fad87750c74bd24f992182f635b83cd0a"
MACOS_PROFILE_PATH = "profiles/os/macos-27.3-26C5035r/profile.toml"
XNU_URL = "https://github.com/apple-oss-distributions/xnu.git"
PUBLIC_REFERENCES = {
    "libplatform": ("libplatform-375.120.2", "b7ed7cf5cf7dd12b98672435db2225a860f199d8"),
    "libdispatch": ("libdispatch-1542.100.32", "701f4d1a24ae9c6863901bbbb22624b7d1b87321"),
    "AvailabilityVersions": ("AvailabilityVersions-157.2", "149b1777f3e8c2133042d8e188f72e3adf6a7110"),
}
TRUSTCACHE_COMMIT = "aca3beaa3dfbd42498b42c5e5ce20a938e6554e5"
LIBC_COMMIT = "899a3b2d52d95d75e05fb286a5e64975ec3de757"
PREPARATION_SCOPE = "architecture-darwin26-plain-pager"
BUILD_ENVIRONMENT = {
    "UNIXNU_XNU_ARCH": "arm64", "UNIXNU_XNU_TAG": "xnu-12377.121.6",
    "UNIXNU_XNU_COMMIT": XNU_COMMIT, "UNIXNU_XNU_VERSION": "12377.121.6",
    "UNIXNU_XNU_DARWIN": "25.5.0", "UNIXNU_XNU_TARGET": "ios",
    "UNIXNU_IOS_VERSION": "27.0", "XNU_BOOT_PROGRESS": "0",
}
# XNU_EXTRA_CFLAGS replaces, rather than appends to, this fixed builder default.
# Keep the warnings from UniXNU 8542980d's build-xnu-4k-baseline.sh when selecting
# the native GIC feature; no flags are accepted from the caller's environment.
UPSTREAM_EXTRA_CFLAGS = (
    "-Wno-reserved-identifier -Wno-pre-c11-compat -Wno-missing-designated-field-initializers "
    "-Wno-suggest-override -Wno-unnecessary-virtual-specifier "
    "-Wno-suggest-destructor-override -Wno-ms-bitfield-padding"
)
MACOS_BOARD_ARCHIVE = Path("build/route-a-tb371fc-board-hw/libRouteATb371fcBoardHw.a")
MACOS_BOARD_SOURCES = (
    ("route-a/scripts/route_a_tb371fc_i2c/source/route_a_tb371fc_i2c.cpp", "cxx",
     ("XNU_ROUTE_A_TB371FC_I2C",)),
    ("route-a/scripts/route_a_tb371fc_tlmm_periph/source/route_a_tb371fc_tlmm_periph.cpp", "cxx",
     ("XNU_ROUTE_A_TB371FC_I2C", "XNU_ROUTE_A_TB371FC_TLMM_PERIPH")),
    ("route-a/scripts/route_a_tb371fc_board_hw/source/route_a_tb371fc_board_hw.cpp", "cxx",
     ("XNU_ROUTE_A_TB371FC_I2C", "XNU_ROUTE_A_TB371FC_TLMM_PERIPH", "XNU_ROUTE_A_TB371FC_BOARD_HW")),
    ("route-a/scripts/route_a_tb371fc_board_hw/source/route_a_tb371fc_board_sysctl.c", "c",
     ("XNU_ROUTE_A_TB371FC_BOARD_HW",)),
    ("route-a/scripts/route_a_gic_spi/source/route_a_gic_spi.cpp", "cxx",
     ("XNU_ROUTE_A_TB371FC_BOARD_HW",)),
    ("route-a/package/QcomGeniSpi/GeniSpi.c", "c", ()),
    ("route-a/package/NovatekProtocol/NvtProtocol.c", "c", ()),
)
MACOS_BOARD_CFLAGS = (
    "-DXNU_ROUTE_A_TB371FC_I2C=1",
    "-DXNU_ROUTE_A_TB371FC_TLMM_PERIPH=1",
    "-DXNU_ROUTE_A_TB371FC_BOARD_HW=1",
)
MACOS_BOARD_EXPORTS = {"RouteATb371fcBoardHwInitialize", "RouteATb371fcBoardHwRefreshLive",
                       "RouteAGicSpiControllerPublish"}
# This helper connects two objects in the current archive. Historical linked
# kernels and their runtime reports retain the same public export contract.
MACOS_BOARD_ARCHIVE_SYMBOLS = MACOS_BOARD_EXPORTS | {"RouteATb371fcBoardHwReadDisplay"}
MACOS_BOARD_SYSCTL_SYMBOLS = {"sysctl__hw_tb371fc", "__startup_SYSCTL_entry_sysctl__hw__tb371fc"}
MACOS_BOARD_KERNEL_SYMBOLS = MACOS_BOARD_EXPORTS | MACOS_BOARD_SYSCTL_SYMBOLS


class BuildError(RuntimeError):
    pass


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text())


def command(args, *, cwd=None):
    return toolchain.command(args, cwd=cwd)


def inventory(tree: Path) -> list[dict]:
    records = []
    for directory, dirs, files in os.walk(tree, followlinks=False):
        if Path(directory) == tree:
            dirs[:] = [name for name in dirs if name != ".git"]
        for name in sorted(dirs + files):
            path = Path(directory) / name
            if path.is_symlink():
                data, kind = os.readlink(path).encode(), "symlink"
            elif path.is_file():
                data, kind = path.read_bytes(), "file"
            else:
                continue
            records.append({"path": str(path.relative_to(tree)), "kind": kind,
                            "mode": path.lstat().st_mode & 0o777,
                            "size": len(data), "sha256": digest(data)})
    return sorted(records, key=lambda item: item["path"])


def safe_child(root: Path, relative: str) -> Path:
    part = Path(relative)
    if part.is_absolute() or ".." in part.parts or not part.parts:
        raise BuildError(f"invalid relative input path: {relative}")
    path = root / part
    if not path.resolve().is_relative_to(root.resolve()):
        raise BuildError(f"input path escapes its workspace: {relative}")
    return path


def profile_settings(kernel_profile: str = "ipados27") -> dict:
    """Keep the historical preparation separate from the fresh macOS sources."""
    if kernel_profile == "ipados27":
        return {"path": PROFILE_PATH, "inventory_sha256": SOURCE_INVENTORY_SHA256,
                "patch_count": 71, "environment": dict(BUILD_ENVIRONMENT),
                "build_fixes": "upstream/route-a-build-fixes.json"}
    if kernel_profile == "macos27":
        return {"path": MACOS_PROFILE_PATH, "inventory_sha256": MACOS_SOURCE_INVENTORY_SHA256,
                "patch_count": 133, "environment": dict(BUILD_ENVIRONMENT, UNIXNU_XNU_TARGET="macosx"),
                "build_fixes": "upstream/route-a-macos-build-fixes.json"}
    raise BuildError(f"unsupported kernel profile: {kernel_profile}")


def verify_prepared(prepared: Path, *, kernel_profile: str = "ipados27") -> dict:
    settings = profile_settings(kernel_profile)
    report = read_json(prepared / "preparation-report.json")
    if (report.get("status") != "sources_prepared" or
            report.get("preparation_scope") != PREPARATION_SCOPE or
            report.get("full_upstream_profile_applied") is not False or
            report["sources"]["unixnu"]["commit"] != UNIXNU_COMMIT or
            report["sources"]["xnu"]["commit"] != XNU_COMMIT):
        raise BuildError("prepared kernel does not match the qualified source subset")
    data = (prepared / "source-inventory.json").read_bytes()
    if digest(data) != settings["inventory_sha256"] or report["source_inventory_sha256"] != digest(data):
        raise BuildError(f"source inventory differs from the {kernel_profile} {settings['patch_count']}-patch baseline")
    tree = prepared / "tree"
    if not (tree / ".git").is_dir() or (tree / ".git/objects/info/alternates").exists():
        raise BuildError("prepared XNU must have its own Git object store")
    if command(["git", "-C", tree, "rev-parse", "HEAD"]).stdout.decode().strip() != XNU_COMMIT:
        raise BuildError("prepared XNU HEAD differs from its pinned base")
    if inventory(tree) != json.loads(data):
        raise BuildError("prepared XNU files changed after source preparation")
    selected = read_json(prepared / "selected-patches.json")
    if len(selected) != settings["patch_count"] or selected != report["applied_patches"]:
        raise BuildError("selected patch manifest is incomplete or differs from its report")
    for entry in selected:
        if toolchain.sha256_file(safe_child(prepared, entry["stored_file"])) != entry["sha256"]:
            raise BuildError(f"selected patch bytes changed: {entry['stored_file']}")
    if read_json(prepared / "build-environment.json") != settings["environment"]:
        raise BuildError(f"prepared build environment differs from ordinary-arm64/{kernel_profile}")
    if kernel_profile == "macos27" and report.get("target", {}).get("id") != "tb371fc-macos27-plain-arm64":
        raise BuildError("prepared target is not the independent macOS candidate")
    return report


def logged(argv, log: Path, *, cwd=None, env=None) -> int:
    argv = [str(item) for item in argv]
    with log.open("ab") as output:
        output.write(("COMMAND " + json.dumps(argv) + "\n").encode())
        output.flush()
        return subprocess.run(argv, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT).returncode


def checkout(destination: Path, source: str, commit: str, log: Path, paths=(), shared=False):
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise BuildError(f"refuse to overwrite an existing source: {destination}")
    if shared:
        # This optional fast path only accepts a born, ordinary LLVM working
        # tree. The original build source and its objects must be retained.
        existing = Path(source).resolve()
        if not (existing / ".git").is_dir():
            raise BuildError("shared LLVM input must be a normal working repository")
        if command(["git", "-C", existing, "rev-parse", "HEAD"]).stdout.decode().strip() != commit:
            raise BuildError("shared LLVM input has a different source commit")
        commands = [["git", "clone", "--quiet", "--shared", "--no-checkout", existing, destination]]
    else:
        destination.mkdir()
        commands = [["git", "-C", destination, "init", "--quiet"]]
    if paths:
        commands.append(["git", "-C", destination, "sparse-checkout", "set", "--no-cone", *paths])
    if not shared:
        filters = ["--filter=blob:none"] if paths and source.startswith("https://") else []
        commands.append(["git", "-C", destination, "fetch", "--quiet", "--depth", "1", "--no-tags",
                         *filters, source, commit])
    commands.append(["git", "-C", destination, "checkout", "--quiet", "--detach", commit])
    for argv in commands:
        if logged(argv, log):
            raise BuildError(f"fixed source checkout failed; see {log}")
    actual = command(["git", "-C", destination, "rev-parse", "HEAD"]).stdout.decode().strip()
    if actual != commit:
        raise BuildError("source checkout does not match its fixed commit")
    return {"source": source, "commit": commit, "path": str(destination),
            "sparse_paths": list(paths), "shared_object_store": shared}


def seed_header_cache(repository: Path, commit: str, directory: str, target: Path,
                      cache: Path) -> list[dict]:
    listing = command(["git", "-C", repository, "ls-tree", commit, f"{directory}/"]).stdout.decode()
    entries, records = [], []
    for line in listing.splitlines():
        metadata, relative = line.split("\t", 1)
        mode, kind, blob = metadata.split()
        name = relative.removeprefix(directory + "/")
        if kind != "blob" or "/" in name or not name.endswith(".h"):
            continue
        if mode not in ("100644", "100755"):
            raise BuildError(f"unexpected public header mode: {relative}")
        data = command(["git", "-C", repository, "show", f"{commit}:{relative}"]).stdout
        target_file = safe_child(target, name)
        existed = target_file.exists()
        if not existed:
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_bytes(data)
        # Existing headers can contain the selected Darwin 26 patches. Preserve
        # their verified prepared bytes instead of replacing them with old ones.
        entries.append({"type": "file", "name": name, "sha": blob,
                        "download_url": f"https://raw.githubusercontent.com/apple-oss-distributions/xnu/{commit}/{relative}"})
        records.append({"source_commit": commit, "source_path": relative, "git_blob": blob,
                        "source_sha256": digest(data), "installed_sha256": toolchain.sha256_file(target_file),
                        "target": str(target_file), "preserved_prepared_header": existed})
    if not entries:
        raise BuildError(f"no public headers found at the fixed source: {directory}")
    cache.parent.mkdir(parents=True, exist_ok=True)
    toolchain.save_json(cache, entries)
    return records


def native_gicv3_option(value: bool) -> bool:
    if type(value) is not bool:
        raise BuildError("native_gicv3 must be an explicit boolean")
    return value


def upstream_extra_cflags(*, native_gicv3: bool = False, kernel_profile: str = "ipados27") -> str:
    native_gicv3_option(native_gicv3)
    flags = UPSTREAM_EXTRA_CFLAGS
    if native_gicv3:
        flags += " -DXNU_NATIVE_GICV3=1"
    if kernel_profile == "macos27":
        flags += " " + " ".join(MACOS_BOARD_CFLAGS)
    return flags


def board_archive_path(work: Path) -> Path:
    return work / MACOS_BOARD_ARCHIVE


def force_load_argument(path: Path) -> str:
    """Quote the complete linker argument for make's shell-expanded link recipes."""
    if "," in str(path):
        raise BuildError(f"board-provider archive path contains the linker argument separator: {path}")
    return shlex.quote(f"-Wl,-force_load,{path}")


def source_environment(work: Path, *, native_gicv3: bool = False, kernel_profile: str = "ipados27") -> dict:
    env = {**profile_settings(kernel_profile)["environment"], "UNIXNU_DRIVERKIT_TAG": "xnu-12377.121.6",
           "UNIXNU_TRUSTCACHE_TAG": "xnu-8796.101.5",
           "UNIXNU_PATCH_LIST": str(work / ".route-a/selected-patches.txt")}
    for name, (tag, commit) in PUBLIC_REFERENCES.items():
        env[f"UNIXNU_{name.upper()}_TAG"] = tag
        env[f"UNIXNU_{name.upper()}_COMMIT"] = commit
    if native_gicv3 or kernel_profile == "macos27":
        env["XNU_EXTRA_CFLAGS"] = upstream_extra_cflags(
            native_gicv3=native_gicv3, kernel_profile=kernel_profile)
    if kernel_profile == "macos27":
        env["XNU_EXTRA_KERNEL_LINK_INPUTS"] = force_load_argument(board_archive_path(work))
    return env


def read_compile_recipe(path: Path) -> dict:
    text = path.read_text().strip()
    # XNU's compile_commands JSON is an array fragment and retains its trailing comma.
    if text.endswith(","):
        text = text[:-1]
    recipe = json.loads(text)
    if not isinstance(recipe.get("arguments"), list) or not recipe["arguments"]:
        raise BuildError(f"invalid XNU compile recipe: {path}")
    return recipe


def one_compile_recipe(root: Path, name: str) -> tuple[Path, dict]:
    matches = sorted(root.rglob(name))
    if len(matches) != 1:
        raise BuildError(f"expected one XNU compile recipe for {name}, found {len(matches)}")
    return matches[0], read_compile_recipe(matches[0])


def redirect_compile_sidecars(argv: list[str], obj: Path) -> tuple[Path, Path]:
    """Redirect dependency and compile-database outputs away from XNU's recipes."""
    dependency, compile_database = obj.with_suffix(".d"), obj.with_suffix(".json")
    for flag, target in (("-MF", dependency), ("-MJ", compile_database)):
        matches = [index for index, item in enumerate(argv) if item == flag or item.startswith(flag)]
        if len(matches) > 1:
            raise BuildError(f"XNU recipe has duplicate sidecar options: {flag}")
        if matches:
            index = matches[0]
            if argv[index] == flag:
                if index + 1 >= len(argv):
                    raise BuildError(f"truncated XNU sidecar option: {flag}")
                argv[index + 1] = str(target)
            else:
                argv[index] = flag + str(target)
        else:
            argv.extend((flag, str(target)))
    if not any(item in ("-MD", "-MMD") for item in argv):
        argv.append("-MD")
    return dependency, compile_database


def llvm_tool(prefix: Path, name: str) -> str:
    for candidate in (prefix / "llvm/bin" / name, prefix / "bin" / name):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise BuildError(f"required LLVM tool is unavailable: {name}")


def defined_symbols(argv, *, cwd=None) -> set[str]:
    result = command([*argv, "--defined-only", "--format=just-symbols"], cwd=cwd)
    if result.returncode:
        raise BuildError(f"symbol inspection failed: {argv}")
    return {line.strip().removeprefix("_") for line in result.stdout.decode().splitlines() if line.strip()}


def build_board_bootstrap_archive(work: Path, prefix: Path, metadata: Path) -> Path:
    """Build a deliberately tiny link-only stub for the header/recipe bootstrap pass."""
    directory = metadata / "board-provider-bootstrap"
    directory.mkdir()
    source = directory / "bootstrap.c"
    source.write_text(
        "int RouteATb371fcBoardHwInitialize(void) { return 0; }\n"
        "void RouteATb371fcBoardHwRefreshLive(void) {}\n"
        "void RouteAGicSpiControllerPublish(void *nub, const void *name) { (void)nub; (void)name; }\n")
    obj, archive = directory / "bootstrap.o", directory / "libRouteATb371fcBoardHw.a"
    clang = str(prefix / "llvm/bin/clang")
    if logged([clang, "--target=arm64-apple-ios27.0", "-mkernel", "-c", source, "-o", obj],
              directory / "compile.log"):
        raise BuildError("board-provider bootstrap stub compilation failed")
    if logged([llvm_tool(prefix, "llvm-ar"), "rcs", archive, obj], directory / "archive.log"):
        raise BuildError("board-provider bootstrap stub archive creation failed")
    return archive


def build_board_provider_archive(work: Path, prefix: Path, metadata: Path, *, env: dict) -> dict:
    """Compile the seven staged provider units with XNU's own generated recipes."""
    xnu = work / ".cache/xnu-work"
    archive = board_archive_path(work)
    if os.path.lexists(archive):
        raise BuildError(f"refuse to overwrite board-provider archive: {archive}")
    archive.parent.mkdir(parents=True)
    recipes = {
        "cxx": one_compile_recipe(work / "build/xnu/ios-obj", "IOPlatformExpert.cpo.json"),
        "c": one_compile_recipe(work / "build/xnu/ios-obj", "kern_sysctl.o.json"),
    }
    # Hash every original recipe before any provider compiler can emit a sidecar.
    recipe_hashes = {language: toolchain.sha256_file(path) for language, (path, _) in recipes.items()}
    components, objects = [], []
    for relative, language, macros in MACOS_BOARD_SOURCES:
        source = xnu / relative
        if source.is_symlink() or not source.is_file():
            raise BuildError(f"staged board-provider source is missing: {relative}")
        recipe_path, recipe = recipes[language]
        argv = [str(item) for item in recipe["arguments"]]
        language_flag = "-xc++" if language == "cxx" else "-xc"
        try:
            language_index = argv.index(language_flag)
            output_index = argv.index("-o")
        except ValueError as exc:
            raise BuildError(f"XNU recipe lacks its language/output operands: {recipe_path}") from exc
        if language_index + 1 >= len(argv) or output_index + 1 >= len(argv):
            raise BuildError(f"truncated XNU compile recipe: {recipe_path}")
        obj = archive.parent / f"{source.name}.o"
        argv[language_index + 1] = str(source)
        argv[output_index + 1] = str(obj)
        argv.extend(f"-D{macro}=1" for macro in macros)
        dependency, compile_database = redirect_compile_sidecars(argv, obj)
        log = archive.parent / f"{source.name}.log"
        code = logged(argv, log, cwd=recipe["directory"], env=env)
        record = {"source": relative, "source_sha256": toolchain.sha256_file(source),
                  "language": language, "macros": list(macros), "recipe": str(recipe_path),
                  "recipe_sha256": recipe_hashes[language], "argv": argv,
                  "dependency_file": str(dependency), "compile_database_file": str(compile_database),
                  "output": str(obj), "log": str(log), "exit_code": code}
        if code == 0:
            for sidecar in (dependency, compile_database):
                if not sidecar.is_file():
                    raise BuildError(f"board-provider compiler omitted its sidecar: {sidecar}")
                record[sidecar.suffix[1:] + "_sha256"] = toolchain.sha256_file(sidecar)
            record.update(output_sha256=toolchain.sha256_file(obj), output_bytes=obj.stat().st_size)
            objects.append(obj)
        components.append(record)
        if code:
            raise BuildError(f"board-provider translation unit failed: {relative}; see {log}")
    for language, (path, _) in recipes.items():
        if toolchain.sha256_file(path) != recipe_hashes[language]:
            raise BuildError(f"XNU compile recipe changed during provider compilation: {path}")
    ar = llvm_tool(prefix, "llvm-ar")
    ar_argv = [ar, "rcs", str(archive), *(str(item) for item in objects)]
    ar_code = logged(ar_argv, archive.parent / "archive.log", env=env)
    if ar_code:
        raise BuildError("board-provider archive creation failed")
    nm = llvm_tool(prefix, "llvm-nm")
    symbols = defined_symbols([nm, str(archive)])
    missing = MACOS_BOARD_ARCHIVE_SYMBOLS - symbols
    if missing:
        raise BuildError(f"board-provider archive lacks exports: {sorted(missing)}")
    return {"status": "archive_built", "archive": str(archive),
            "archive_sha256": toolchain.sha256_file(archive), "archive_bytes": archive.stat().st_size,
            "archive_argv": ar_argv, "components": components,
            "defined_exports": sorted(MACOS_BOARD_EXPORTS), "kernel_linked": False,
            "os_boot_verified": False}


def verify_board_provider_kernel_symbols(work: Path, prefix: Path, metadata: Path, kernels: list[Path]) -> dict:
    nm = llvm_tool(prefix, "llvm-nm")
    evidence = metadata / "board-provider-kernel-symbols.log"
    verified = []
    with evidence.open("w") as output:
        for kernel in kernels:
            matches = []
            with subprocess.Popen([nm, "--defined-only", "--format=just-symbols", str(kernel)],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as process:
                for line in process.stdout:
                    symbol = line.strip().removeprefix("_")
                    if symbol in MACOS_BOARD_KERNEL_SYMBOLS:
                        matches.append(symbol)
                        output.write(f"{kernel.relative_to(work)} {line}")
                code = process.wait()
            if code:
                raise BuildError(f"kernel symbol inspection failed: {kernel}")
            if MACOS_BOARD_KERNEL_SYMBOLS <= set(matches):
                verified.append({"path": str(kernel.relative_to(work)),
                                 "sha256": toolchain.sha256_file(kernel),
                                 "defined_exports": sorted(set(matches))})
    if not verified:
        missing = MACOS_BOARD_KERNEL_SYMBOLS - set().union(*(set(item["defined_exports"]) for item in verified))
        raise BuildError(f"final kernel does not define all Stage 6F board-provider symbols: {sorted(missing)}")
    return {"status": "verified", "kernels": verified,
            "log": str(evidence), "log_sha256": toolchain.sha256_file(evidence)}


def verify_kernel_undefined_symbols(work: Path, prefix: Path, metadata: Path, kernels: list[Path]) -> dict:
    nm = llvm_tool(prefix, "llvm-nm")
    evidence = metadata / "kernel-undefined-symbols.log"
    verified = []
    with evidence.open("w") as output:
        for kernel in kernels:
            result = subprocess.run([nm, "-u", str(kernel)], stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
            output.write(f"{kernel.relative_to(work)} exit_code={result.returncode}\n{result.stdout}")
            if result.returncode:
                raise BuildError(f"kernel undefined-symbol inspection failed: {kernel}")
            if result.stdout.strip():
                raise BuildError(f"linked kernel has undefined symbols: {kernel}; see {evidence}")
            verified.append({"path": str(kernel.relative_to(work)),
                             "sha256": toolchain.sha256_file(kernel), "undefined_symbol_count": 0})
    if not verified:
        raise BuildError("no linked kernel candidates for undefined-symbol verification")
    return {"status": "verified", "kernels": verified,
            "log": str(evidence), "log_sha256": toolchain.sha256_file(evidence)}


def build_fix_plan(source_root: Path, *, native_gicv3: bool = False, kernel_profile: str = "ipados27"):
    """Bind narrowly scoped build repairs to the unchanged prepared baseline."""
    native_gicv3_option(native_gicv3)
    settings = profile_settings(kernel_profile)
    raw = (source_root / settings["build_fixes"]).read_bytes()
    spec = json.loads(raw)
    version = spec.get("schema_version")
    if (type(version) is not int or version not in (1, 2) or spec.get("xnu_commit") != XNU_COMMIT or
            spec.get("base_source_inventory_sha256") != settings["inventory_sha256"] or
            not isinstance(spec.get("fixes"), list) or not spec["fixes"]):
        raise BuildError("build-fix manifest does not match the prepared baseline")
    records, payloads, identifiers, features = [], [], set(), set()
    for index, fix in enumerate(spec["fixes"], 1):
        name = fix["id"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) or name in identifiers:
            raise BuildError("build-fix identifiers must be unique simple names")
        identifiers.add(name)
        feature = fix.get("feature")
        # Several fixes may belong to the native GICv3 feature; they apply in order.
        if feature is not None:
            if version != 2 or feature != "native-gicv3":
                raise BuildError("unrecognized build-fix feature")
            features.add(feature)
        patch = safe_child(source_root, fix["patch"])
        if patch.is_symlink() or not patch.is_file():
            raise BuildError("build fix must be a regular patch file")
        data = patch.read_bytes()
        if digest(data) != fix["patch_sha256"]:
            raise BuildError(f"build-fix patch digest changed: {name}")
        files, paths = fix["files"], set()
        if not isinstance(files, list) or not files:
            raise BuildError("build fix must declare its modified files")
        for item in files:
            path = item["path"]
            safe_child(source_root, path)
            if path in paths or item["before_sha256"] == item["after_sha256"]:
                raise BuildError("build-fix file declarations must be unique actual changes")
            paths.add(path)
            before, after = item["before_sha256"], item["after_sha256"]
            if not isinstance(after, str) or not re.fullmatch(r"[0-9a-f]{64}", after):
                raise BuildError("invalid build-fix file digest")
            if before is None:
                if version != 2 or type(item.get("mode")) is not int or item["mode"] != 0o644:
                    raise BuildError("new build-fix files require schema 2 and explicit mode 0644")
                if set(item) != {"path", "before_sha256", "after_sha256", "mode"}:
                    raise BuildError("unrecognized new build-fix file declaration")
            elif not isinstance(before, str) or not re.fullmatch(r"[0-9a-f]{64}", before):
                raise BuildError("invalid build-fix file digest")
            elif "mode" in item:
                raise BuildError("existing build-fix files must preserve their input mode")
        if feature == "native-gicv3" and not native_gicv3:
            continue
        records.append({"id": name, "source_patch": fix["patch"],
                        "stored_patch": f"build-fixes/{index:03d}-{name}.patch",
                        "patch_sha256": fix["patch_sha256"], "files": files})
        payloads.append(data)
    if native_gicv3 and "native-gicv3" not in features:
        raise BuildError("native GICv3 was selected without its declared source fix")
    return raw, records, payloads


def apply_build_fixes(tree: Path, metadata: Path, source_root: Path = ROOT, *, native_gicv3: bool = False,
                      kernel_profile: str = "ipados27") -> dict:
    raw, records, payloads = build_fix_plan(source_root, native_gicv3=native_gicv3, kernel_profile=kernel_profile)
    (metadata / "build-fixes").mkdir(exist_ok=False)
    (metadata / "build-fixes/manifest.json").write_bytes(raw)
    for record, data in zip(records, payloads):
        before = {item["path"]: item for item in inventory(tree)}
        paths = {item["path"] for item in record["files"]}
        for item in record["files"]:
            entry = before.get(item["path"])
            target = safe_child(tree, item["path"])
            if item["before_sha256"] is None:
                if entry is not None or os.path.lexists(target):
                    raise BuildError(f"new build-fix input already exists: {item['path']}")
            elif not entry or entry["kind"] != "file" or entry["sha256"] != item["before_sha256"]:
                raise BuildError(f"build-fix input changed: {item['path']}")
        patch = safe_child(metadata, record["stored_patch"])
        patch.write_bytes(data)
        numstat = command(["git", "-C", tree, "apply", "--numstat", "-z", patch]).stdout
        touched = {entry.split(b"\t", 2)[2].decode() for entry in numstat.split(b"\0") if entry}
        if touched != paths:
            raise BuildError("patch changes files outside its build-fix declaration")
        command(["git", "-C", tree, "apply", "--check", "--whitespace=error-all", patch])
        command(["git", "-C", tree, "apply", "--whitespace=error-all", patch])
        after = {item["path"]: item for item in inventory(tree)}
        changed = {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}
        if changed != paths:
            raise BuildError("build fix changed an unexpected source inventory entry")
        for item in record["files"]:
            entry = after.get(item["path"])
            mode = item["mode"] if item["before_sha256"] is None else before[item["path"]]["mode"]
            if (not entry or entry["kind"] != "file" or entry["sha256"] != item["after_sha256"] or
                    entry["mode"] != mode or
                    (item["before_sha256"] is None and (tree / item["path"]).stat().st_mode & 0o7777 != mode)):
                raise BuildError(f"build-fix output does not match its declaration: {item['path']}")
    return {"manifest_sha256": digest(raw), "applied": records}


def verify_build_fixes(tree: Path, metadata: Path, receipt: dict, source_root: Path = ROOT, *,
                       native_gicv3: bool = False, kernel_profile: str = "ipados27"):
    raw, records, payloads = build_fix_plan(source_root, native_gicv3=native_gicv3, kernel_profile=kernel_profile)
    if receipt != {"manifest_sha256": digest(raw), "applied": records}:
        raise BuildError("staged build-fix receipt differs from the current fixed plan")
    if (metadata / "build-fixes/manifest.json").read_bytes() != raw:
        raise BuildError("saved build-fix manifest changed")
    for record, data in zip(records, payloads):
        if safe_child(metadata, record["stored_patch"]).read_bytes() != data:
            raise BuildError("saved build-fix patch changed")
    # Later fixes may intentionally update a file again; check its final digest.
    final = {item["path"]: item for record in records for item in record["files"]}
    created_modes = {item["path"]: item["mode"] for record in records for item in record["files"]
                     if item["before_sha256"] is None}
    for name, item in final.items():
        path = safe_child(tree, name)
        if (path.is_symlink() or not path.is_file() or toolchain.sha256_file(path) != item["after_sha256"] or
                (name in created_modes and path.stat().st_mode & 0o7777 != created_modes[name])):
            raise BuildError(f"staged build-fix source changed: {name}")


def stage_inputs(args):
    native_gicv3 = native_gicv3_option(getattr(args, "native_gicv3", False))
    kernel_profile = getattr(args, "profile", "ipados27")
    settings = profile_settings(kernel_profile)
    prepared = args.prepared_kernel.resolve()
    preparation = verify_prepared(prepared, kernel_profile=kernel_profile)
    work = toolchain.require_external_work(args.work_dir)
    # The fixed UniXNU checkout is the work root, beside .cache and scripts.
    work.mkdir(parents=True, exist_ok=False)
    metadata = work / ".route-a"
    metadata.mkdir()
    log = metadata / "stage.log"
    report = {"schema_version": 1, "status": "staging", "unixnu_commit": UNIXNU_COMMIT,
              "xnu_commit": XNU_COMMIT, "prepared_source_inventory_sha256": settings["inventory_sha256"],
              "kernel_profile": kernel_profile,
              "preparation_scope": PREPARATION_SCOPE, "full_upstream_profile_applied": False,
              "sources": [], "restored_headers": [], "kernel_compiled": False,
              "kernel_linked": False, "os_boot_verified": False,
              "driver_sha256": toolchain.sha256_file(Path(__file__)), "native_gicv3": native_gicv3}
    try:
        # work already contains only our state directory; initialize and fetch
        # explicitly, which also works with bare, shallow, FETCH_HEAD-only input.
        for argv in (["git", "-C", work, "init", "--quiet"],
                     ["git", "-C", work, "fetch", "--quiet", "--depth", "1", "--no-tags",
                      args.unixnu_repository.resolve(), UNIXNU_COMMIT],
                     ["git", "-C", work, "checkout", "--quiet", "--detach", UNIXNU_COMMIT]):
            if logged(argv, log):
                raise BuildError(f"pinned UniXNU checkout failed; see {log}")
        profile = tomllib.loads((work / settings["path"]).read_text())
        if profile["os"].get("target", "ios") != settings["environment"]["UNIXNU_XNU_TARGET"]:
            raise BuildError("upstream profile target differs from the selected kernel target")
        entries = {entry["name"]: entry for entry in profile["source"]}
        for name, (tag, commit) in PUBLIC_REFERENCES.items():
            entry = entries[name]
            if (entry["ref"], entry["commit"], entry["git"]) != (
                    tag, commit, f"https://github.com/apple-oss-distributions/{name}.git"):
                raise BuildError(f"unexpected 27 profile source: {name}")
        xnu = work / ".cache/xnu-work"
        shutil.copytree(prepared / "tree", xnu, symlinks=True)
        if inventory(xnu) != read_json(prepared / "source-inventory.json"):
            raise BuildError("staged source copy differs from its prepared inventory")
        shutil.copytree(prepared / "patches", metadata / "patches")
        for name in ("preparation-report.json", "selected-patches.json", "source-inventory.json"):
            shutil.copy2(prepared / name, metadata / name)
        (metadata / "selected-patches.txt").write_text("".join(
            str(metadata / entry["stored_file"]) + "\n" for entry in preparation["applied_patches"]))
        report["sources"].append(checkout(work / "refer/xnu", str(xnu), XNU_COMMIT, log))
        for name, (tag, commit) in PUBLIC_REFERENCES.items():
            print(f"stage public source: {name} {commit}", flush=True)
            report["sources"].append(checkout(work / f"refer/{name}", entries[name]["git"], commit, log))
            toolchain.save_json(metadata / "stage-report.json", report)
        trust = work / ".cache/route-a-sources/xnu-trustcache"
        report["sources"].append(checkout(trust, XNU_URL, TRUSTCACHE_COMMIT, log,
            ("/EXTERNAL_HEADERS/TrustCache/", "/APPLE_LICENSE")))
        for repository, commit, directory, target, cache_name in (
            (work / "refer/xnu", XNU_COMMIT, "iokit/DriverKit", xnu / "iokit/DriverKit", "xnu-driverkit-12377.121.6.json"),
            (work / "refer/xnu", XNU_COMMIT, "iokit/DriverKit/crypto", xnu / "iokit/DriverKit/crypto", "xnu-driverkit-crypto-12377.121.6.json"),
            (trust, TRUSTCACHE_COMMIT, "EXTERNAL_HEADERS/TrustCache", xnu / "EXTERNAL_HEADERS/TrustCache", "xnu-trustcache-8796.101.5.json"),
        ):
            report["restored_headers"].extend(seed_header_cache(repository, commit, directory, target,
                                                               work / ".cache/sources" / cache_name))
        llvm_source = str(args.llvm_repository.resolve()) if args.llvm_repository else toolchain.LLVM_URL
        report["sources"].append(checkout(work / ".cache/linux/llvm-project", llvm_source,
            toolchain.LLVM_COMMIT, log, ("/compiler-rt/lib/profile/", "/compiler-rt/include/profile/", "/LICENSE.TXT"),
            shared=args.llvm_repository is not None))
        report["sources"].append(checkout(work / ".cache/linux/Libc",
            "https://github.com/apple-oss-distributions/Libc.git", LIBC_COMMIT, log,
            ("/include/", "/APPLE_LICENSE")))
        toolchain.save_json(metadata / "pre-build-fix-source-inventory.json", inventory(xnu))
        report["pre_build_fix_source_inventory_sha256"] = toolchain.sha256_file(
            metadata / "pre-build-fix-source-inventory.json")
        report["build_fixes"] = apply_build_fixes(xnu, metadata, native_gicv3=native_gicv3,
                                                 kernel_profile=kernel_profile)
        toolchain.save_json(metadata / "staged-source-inventory.json", inventory(xnu))
        report["staged_source_inventory_sha256"] = toolchain.sha256_file(metadata / "staged-source-inventory.json")
        report["source_environment"] = source_environment(work, native_gicv3=native_gicv3,
                                                          kernel_profile=kernel_profile)
        report.update(status="inputs_staged", crypto_provider_selected=False,
                      complete_board_archive_closure=False)
        toolchain.save_json(metadata / "stage-report.json", report)
        print(json.dumps({"status": report["status"], "work_dir": str(work),
                          "report": str(metadata / "stage-report.json")}, indent=2))
    except (BuildError, toolchain.ToolchainError, OSError, ValueError, KeyError) as exc:
        report.update(status="failed", error=str(exc))
        toolchain.save_json(metadata / "stage-report.json", report)
        raise


def build_environment(work: Path, prefix: Path, jobs: int, *, native_gicv3: bool = False,
                      kernel_profile: str = "ipados27") -> dict:
    # A caller's other board configuration must not enable providers or supply
    # foreign archives in this explicit source-only first pass.
    reserved = {"CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "MAKEFLAGS", "MFLAGS",
                "SDKROOT", "CLT_PREFIX", "XCTOOLCHAIN_PREFIX", "CCC_OVERRIDE_OPTIONS"}
    env = {key: value for key, value in os.environ.items()
           if key not in reserved and not key.startswith(("XNU_", "UNIXNU_", "CROSS_"))}
    env.update(toolchain.toolchain_environment(prefix, work / ".cache/fakeroot"))
    env.update(source_environment(work, native_gicv3=native_gicv3, kernel_profile=kernel_profile))
    env.update(XNU_BOOTSTRAP="1", XNU_BUILD_TARGET="build", JOBS=str(jobs))
    env["PATH"] = os.pathsep.join((str(prefix / "CommandLineTools/usr/bin"),
                                  str(prefix / "bin"), env.get("PATH", "/usr/bin:/bin")))
    return env


def kernel_header(path: Path) -> dict:
    words = None
    if path.stat().st_size >= 32:
        with path.open("rb") as stream:
            words = list(struct.unpack("<IIII", stream.read(16)))
    return {"macho_header_words": words,
            "ordinary_arm64_mh_execute": words == [0xFEEDFACF, 0x0100000C, 0, 2],
            "full_instruction_set_audited": False}


def verify_staged_sources(work: Path, report: dict):
    metadata = work / ".route-a"
    native_gicv3 = native_gicv3_option(report.get("native_gicv3", False))
    kernel_profile = report.get("kernel_profile", "ipados27")
    settings = profile_settings(kernel_profile)
    for name, key in (
            ("source-inventory.json", "prepared_source_inventory_sha256"),
            ("pre-build-fix-source-inventory.json", "pre_build_fix_source_inventory_sha256"),
            ("staged-source-inventory.json", "staged_source_inventory_sha256")):
        actual = toolchain.sha256_file(metadata / name)
        if actual != report.get(key):
            raise BuildError(f"staged inventory changed after its report: {name}")
        if name == "source-inventory.json" and actual != settings["inventory_sha256"]:
            raise BuildError(f"staged original inventory differs from the {kernel_profile} baseline")
    if inventory(work / ".cache/xnu-work") != read_json(metadata / "staged-source-inventory.json"):
        raise BuildError("staged XNU sources changed before the build")
    verify_build_fixes(work / ".cache/xnu-work", metadata, report.get("build_fixes"),
                       native_gicv3=native_gicv3, kernel_profile=kernel_profile)
    if report.get("source_environment") != source_environment(work, native_gicv3=native_gicv3,
                                                              kernel_profile=kernel_profile):
        raise BuildError("staged source environment differs from its selected build fixes")
    return native_gicv3


def build_diagnostics(log: Path, limit: int = 20) -> dict:
    """Retain the actual error even when other make jobs emit a long warning tail."""
    hasher, diagnostics, count = hashlib.sha256(), [], 0
    location = re.compile(r"^.+:\d+(?::\d+)?: (?:fatal )?error: ")
    driver = re.compile(r"^(?:clang(?:\+\+)?(?:-\d+)?|ld(?:64)?|ld\.lld): (?:fatal )?error: ")
    with log.open("rb") as stream:
        for number, raw in enumerate(stream, 1):
            hasher.update(raw)
            if b"error:" not in raw and not raw.startswith((b"Undefined symbols for architecture", b"ld: symbol(s) not found")):
                continue
            text = raw.decode("utf-8", "replace").rstrip("\r\n")
            if not (location.match(text) or driver.match(text) or
                    text.startswith(("Undefined symbols for architecture", "ld: symbol(s) not found"))):
                continue
            count += 1
            if len(diagnostics) < limit:
                diagnostics.append({"log_line": number, "diagnostic": text})
    return {"build_log_sha256": hasher.hexdigest(), "error_diagnostic_count": count,
            "first_error_diagnostics": diagnostics, "error_diagnostics_truncated": count > len(diagnostics)}


def run_build(args):
    if sys.platform != "linux" or args.jobs < 1:
        raise BuildError("run requires Linux and a positive job limit")
    work = toolchain.require_external_work(args.work_dir)
    metadata = work / ".route-a"
    report = read_json(metadata / "stage-report.json")
    if report.get("status") != "inputs_staged" or report.get("unixnu_commit") != UNIXNU_COMMIT:
        raise BuildError("source staging has not succeeded")
    if (work / "build").exists() or (metadata / "build-report.json").exists():
        raise BuildError("first-pass execution requires unused outputs; retain this attempt and stage a new work tree")
    if command(["git", "-C", work, "rev-parse", "HEAD"]).stdout.decode().strip() != UNIXNU_COMMIT:
        raise BuildError("UniXNU builder HEAD differs from the fixed commit")
    if command(["git", "-C", work, "status", "--porcelain", "-uno"]).stdout:
        raise BuildError("pinned UniXNU tracked build scripts have changed")
    for source in report["sources"]:
        path = Path(source["path"])
        if command(["git", "-C", path, "rev-parse", "HEAD"]).stdout.decode().strip() != source["commit"]:
            raise BuildError(f"staged source commit changed: {path}")
        if command(["git", "-C", path, "status", "--porcelain", "-uno"]).stdout:
            raise BuildError(f"staged public source files changed: {path}")
    toolwork = args.toolchain_work.resolve()
    with ExitStack() as locks:
        for path, mode in ((metadata / "build.lock", fcntl.LOCK_EX),
                           (toolwork / "build.lock", fcntl.LOCK_SH),
                           (toolwork / "host-tools.lock", fcntl.LOCK_SH)):
            lock = locks.enter_context(path.open("a"))
            try:
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise BuildError("build or toolchain installation is active; retry when it finishes") from exc
        # Recheck within the workspace lock; do not run two first passes.
        if (metadata / "build-report.json").exists():
            raise BuildError("this first-pass attempt has already started")
        native_gicv3 = verify_staged_sources(work, report)
        identity, clang_state = read_json(toolwork / "identity.json"), read_json(toolwork / "state.json")
        host_state = read_json(toolwork / "host-tools-state.json")
        prefix = Path(identity["prefix"])
        if (clang_state.get("status") != "clang_verified" or host_state.get("status") != "host_tools_built" or
                host_state.get("combined_toolchain_verified") is not True):
            raise BuildError("complete custom compiler and host tools have not been verified")
        clang = prefix / "llvm/bin/clang"
        if toolchain.sha256_file(clang) != clang_state["verification"]["compiler"]["sha256"]:
            raise BuildError("current Clang differs from its verified build")
        for entry in host_state["outputs"]:
            if toolchain.sha256_file(Path(entry["path"])) != entry["sha256"]:
                raise BuildError(f"host tool changed after verification: {entry['path']}")
        kernel_profile = report.get("kernel_profile", "ipados27")
        env = build_environment(work, prefix, args.jobs, native_gicv3=native_gicv3, kernel_profile=kernel_profile)
        public_env = {key: value for key, value in env.items() if
                      key.startswith(("XNU_", "UNIXNU_", "CROSS_")) or
                      key in ("PATH", "JOBS", "CLT_PREFIX", "XCTOOLCHAIN_PREFIX", "ZERO_AR_DATE", "LC_ALL", "CCC_OVERRIDE_OPTIONS", "DARWIN_TRIPLE")}
        repository_base_commit = command(["git", "-C", ROOT, "rev-parse", "HEAD"]).stdout.decode().strip()
        if not re.fullmatch(r"[0-9a-f]{40}", repository_base_commit):
            raise BuildError("runtime contract repository HEAD is not a fixed commit")
        result = {"schema_version": 1, "status": "checking_cpu", "scope": "generic-architecture-first-pass",
                  "kernel_profile": kernel_profile,
                  "repository_base_commit": repository_base_commit,
                  "unixnu_commit": UNIXNU_COMMIT, "xnu_commit": XNU_COMMIT, "environment": public_env,
                  "driver_sha256": toolchain.sha256_file(Path(__file__)), "compiler": clang_state["verification"]["compiler"],
                  "toolchain_driver_sha256": toolchain.sha256_file(Path(toolchain.__file__)),
                  "build_fixes": report["build_fixes"], "native_gicv3": native_gicv3,
                  "whole_profile_applied": False, "complete_board_archive_closure": False,
                  "linked_candidates_have_no_undefined_symbols": False,
                  "kernel_compiled": False, "kernel_linked": False, "os_boot_verified": False}
        toolchain.save_json(metadata / "build-report.json", result)
        try:
            # Exercise the installed production shim and environment. Neither
            # the probe nor its argv supplies -mcpu/-march: the real CROSS flags
            # must select the generic CPU instead of Darwin's Apple default.
            result["cpu_verification"] = toolchain.verify_return_address_codegen(
                str(prefix / "CommandLineTools/usr/bin/clang"), metadata / "cpu-verification",
                target_flags=("-arch", "arm64", "-mkernel", "-mno-implicit-sme",
                              "-momit-leaf-frame-pointer", "-fno-strict-aliasing"), env=env)
        except (toolchain.ToolchainError, OSError, ValueError) as exc:
            result.update(status="cpu_verification_failed", error=str(exc), builder_completed=False)
            toolchain.save_json(metadata / "build-report.json", result)
            raise
        result["status"] = "running"
        toolchain.save_json(metadata / "build-report.json", result)
        log = metadata / "build.log"
        builder = ["bash", "scripts/build-xnu-4k-baseline.sh"]
        if kernel_profile == "macos27":
            result["status"] = "bootstrapping_board_provider"
            toolchain.save_json(metadata / "build-report.json", result)
            stub = build_board_bootstrap_archive(work, prefix, metadata)
            bootstrap_env = dict(env, XNU_EXTRA_KERNEL_LINK_INPUTS=force_load_argument(stub))
            bootstrap_code = logged(builder, log, cwd=work, env=bootstrap_env)
            result["board_provider_bootstrap"] = {
                "archive": str(stub), "archive_sha256": toolchain.sha256_file(stub),
                "purpose": "link-only stub while XNU generates SDK headers and compile recipes",
                "builder_exit_code": bootstrap_code,
            }
            toolchain.save_json(metadata / "build-report.json", result)
            if bootstrap_code:
                result.update(status="bootstrap_builder_failed", exit_code=bootstrap_code,
                              builder_completed=False)
                result.update(build_diagnostics(log))
                toolchain.save_json(metadata / "build-report.json", result)
                raise BuildError(f"board-provider bootstrap builder failed ({bootstrap_code}); see {log}")
            result["status"] = "building_board_provider_archive"
            toolchain.save_json(metadata / "build-report.json", result)
            try:
                result["board_provider"] = build_board_provider_archive(work, prefix, metadata, env=env)
            except (BuildError, toolchain.ToolchainError, OSError, ValueError, KeyError) as exc:
                result.update(status="board_archive_failed", error=str(exc), builder_completed=False)
                toolchain.save_json(metadata / "build-report.json", result)
                raise
            # The bootstrap kernel is not a deliverable. Removing only its link
            # outputs forces the final pass to relink the real archive while
            # retaining the compiled XNU objects and generated headers.
            for pattern in ("mach.development.bcm2837.unstripped",
                            "mach.development.bcm2837.unstripped.noctf"):
                for path in (work / "build/xnu").rglob(pattern):
                    if path.is_file():
                        path.unlink()
            result["status"] = "linking_board_provider"
            toolchain.save_json(metadata / "build-report.json", result)
        code = logged(builder, log, cwd=work, env=env)
        objects = sorted((work / "build/xnu/ios-obj").rglob("*.o"))
        objects += sorted((work / "build/xnu/ios-obj").rglob("*.cpo"))
        filelists = sorted((work / "build/xnu").rglob("*link.filelist"))
        kernels = sorted((work / "build/xnu").rglob("mach.development.bcm2837.unstripped"))
        kernels += sorted((work / "build/xnu").rglob("mach.development.bcm2837.unstripped.noctf"))
        if kernel_profile == "macos27" and code == 0:
            try:
                result["board_provider"].update(
                    kernel_linked=True,
                    kernel_symbols=verify_board_provider_kernel_symbols(work, prefix, metadata, kernels),
                    undefined_symbols=verify_kernel_undefined_symbols(work, prefix, metadata, kernels))
                result["linked_candidates_have_no_undefined_symbols"] = True
            except (BuildError, toolchain.ToolchainError, OSError, ValueError) as exc:
                result.update(status="board_symbol_check_failed", error=str(exc), exit_code=code,
                              builder_completed=True)
                toolchain.save_json(metadata / "build-report.json", result)
                raise
        artifacts = []
        for path in [*filelists, *kernels]:
            if path.is_file():
                artifact = {"path": str(path.relative_to(work)), "size": path.stat().st_size,
                            "sha256": toolchain.sha256_file(path)}
                if path in kernels:
                    artifact.update(kernel_header(path))
                artifacts.append(artifact)
        with log.open("rb") as stream:
            stream.seek(max(0, log.stat().st_size - 24000))
            tail = stream.read().decode("utf-8", "replace")
        result.update(status="builder_completed" if code == 0 else "builder_failed", exit_code=code,
                      builder_completed=code == 0, compiled_object_file_count=len(objects),
                      link_filelist_count=len(filelists), artifacts=artifacts, log_tail=tail,
                      sdk_headers_marker_present=(work / ".cache/fakeroot/.xnu-12377.121.6-headers").exists())
        result.update(build_diagnostics(log))
        candidate_headers = [item["ordinary_arm64_mh_execute"] for item in artifacts
                             if "ordinary_arm64_mh_execute" in item]
        result["ordinary_arm64_candidate_headers_verified"] = bool(candidate_headers) and all(candidate_headers)
        if code == 0 and not result["ordinary_arm64_candidate_headers_verified"]:
            result.update(status="output_check_failed",
                          error="builder returned zero without verified ordinary-arm64 MH_EXECUTE kernel candidates")
        # Artifact existence and builder exit are reported directly. Qualifying
        # a full kernel/ISA/archive closure is a separate operation.
        toolchain.save_json(metadata / "build-report.json", result)
        print(json.dumps({"status": result["status"], "exit_code": code,
                          "report": str(metadata / "build-report.json"), "log": str(log)}, indent=2))
        if code:
            raise BuildError(f"upstream first-pass builder failed ({code}); see {log}")
        if result["status"] == "output_check_failed":
            raise BuildError(result["error"])


def main(argv=None):
    # Staged inventories record permission bits; the recorded baselines were
    # staged under umask 022 (see prepare_route_a_kernel.main).
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    stage = commands.add_parser("stage")
    stage.add_argument("--unixnu-repository", type=Path, required=True)
    stage.add_argument("--prepared-kernel", type=Path, required=True)
    stage.add_argument("--work-dir", type=Path, required=True)
    stage.add_argument("--profile", choices=("ipados27", "macos27"), default="ipados27",
                       help="select an independent pinned source inventory and XNU kernel OS target")
    stage.add_argument("--native-gicv3", action="store_true",
                       help="stage the native BCM2837 GICv3/architectural-timer source fix and compiler flag")
    stage.add_argument("--llvm-repository", type=Path,
                       help="reuse this retained LLVM working repository's Git objects instead of downloading them")
    run = commands.add_parser("run")
    run.add_argument("--work-dir", type=Path, required=True)
    run.add_argument("--toolchain-work", type=Path, required=True)
    run.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args(argv)
    try:
        stage_inputs(args) if args.command == "stage" else run_build(args)
    except (BuildError, toolchain.ToolchainError, OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
