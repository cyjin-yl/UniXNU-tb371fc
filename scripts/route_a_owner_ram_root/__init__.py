# SPDX-License-Identifier: BSD-2-Clause-Patent
"""The owner-verified RAM root (rootdev=md0) as an increment of the Route A macOS kernel.

Five prepared XNU files are patched and compiled with their recorded commands,
bsd_init.c with its existing owner-root gate switched on. Four units are added:
ram_root.c, machine_uuid.cpp, and the parser and XNU crypto adapter of UniXNU VerifiedRoot at the
revision the UFS owner root is pinned to. The owner's public key is an input of
the build and becomes read-only kernel data; a private key is never read here.

Without rootdev=md0 the kernel boots as before: the gate has nothing to accept.
"""
import json
from pathlib import Path

import build_route_a_corecrypto as crypto
import build_route_a_macos_corecrypto as macos

require = crypto.require
HERE = Path(__file__).resolve().parent
PATCH = crypto.ROOT / "patches/route-a-owner-ram-root-12377.patch"
OBJECTS = "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/"
# object: prepared source, its digest
UNITS = {
    "bsd/DEVELOPMENT/memdev.o": ("bsd/dev/memdev.c",
        "4d50d2fb61096aca3ab354f402069c4ffea1f82d6b6be719518954588e97747a"),
    "bsd/DEVELOPMENT/bsd_init.o": ("bsd/kern/bsd_init.c",
        "d12a88ac0a47d1748dd87b8c0650b685c362062f95352775a59baf216b3650ed"),
    "iokit/DEVELOPMENT/IOKitBSDInit.cpo": ("iokit/bsddev/IOKitBSDInit.cpp",
        "5cc55d800c6e141e1f2cf7ed060f4c51b780d79460091c8ae64e68e5a64510fd"),
    "pexpert/DEVELOPMENT/bootargs.o": ("pexpert/gen/bootargs.c",
        "d1e3aba9f4e36ae257b1c034be43aa7b0f5d132be9b10ea615c59b25fde47abf"),
    "security/DEVELOPMENT/mac_base.o": ("security/mac_base.c",
        "b50b830ede821960d7e6dbfaea851af6ebdbccbcd097f1f7a161a43f08ced37d"),
}
CXX = "iokit/DEVELOPMENT/IOKitBSDInit.cpo"  # lends its command to the added C++ unit
GATE = "bsd/DEVELOPMENT/bsd_init.o"  # also lends its command to the added C units
VERIFIED_ROOT = {
    "include/verified_root.h": "f2adaf66667c291123b850564a778db1618f96cd8d5b3c0122ac7d9c3882da9b",
    "src/verified_root.c": "9f61a30277c28eec8d11b4ac088275389917894349bb18e2cf09f697eec1e1e3",
    "adapters/xnu_crypto.c": "af24f73b42dbbd3d99d346fda62596bd2f6e525d7185d435a712b2b8a66d21b7",
}
KEY_BYTES = 395
KEY_SYMBOL = "_route_a_owner_root_public_key"
SYMBOLS = ("_route_a_ram_root_verify", "_native_verified_block_root_authorized", "_vr_open", "_vr_verify_block",
           "_mdevprotect", "_native_owner_root_trust_enabled", "_route_a_publish_machine_uuid")


def unit_command(record, source, compiled, output, includes, gate):
    """The recorded command with its source and output changed; nothing else but the gate."""
    argv = list(record["arguments"])
    require(argv.count(str(source)) == argv.count("-o") == argv.count("-c") == 1, "ambiguous owner-root compile recipe")
    argv[argv.index(str(source))] = str(compiled)
    argv[argv.index("-o") + 1] = str(output)
    if gate:
        for flag in ("XNU_OWNER_ROOT_AUDIT", "XNU_OWNER_ROOT_TRUST"):
            require(argv.count(flag + "=0") == 1, "the owner-root gate is not off by default: " + flag)
            argv[argv.index(flag + "=0")] = flag + "=1"
    argv[1:1] = ["--no-default-config", "-iquote", str(source.parent)]
    return argv + ["-I" + str(path) for path in includes]


def key_source(key):
    return ("    .section __TEXT,__const\n    .p2align 4\n"
            f"    .globl {KEY_SYMBOL}\n    .private_extern {KEY_SYMBOL}\n{KEY_SYMBOL}:\n    .incbin \"{key}\"\n")


def compile_units(journal, root, environment, compiler_sha256, replay_patch, overlay, verified_root, key, rows):
    out, tree = journal.out / "owner-ram-root", root / ".cache/xnu-work"
    out.mkdir()
    (out / "source").mkdir()
    patch = PATCH.read_bytes()
    for path in (PATCH, Path(__file__), HERE / "ram_root.h"):
        journal.protect(path)
    for name, digest in VERIFIED_ROOT.items():
        crypto.pin(verified_root / name, digest)
        journal.protect(verified_root / name)
    public = journal.protect(key.resolve())
    require(public["size"] == KEY_BYTES and key.read_bytes()[:8] == b"VROOTKEY", "not a VerifiedRoot public key")
    includes, units = (HERE, verified_root / "include"), {}

    def recipe(name):
        path = root / OBJECTS / (name + ".json")
        journal.protect(path)
        return json.loads(path.read_text().strip().rstrip(","))

    def compile_unit(record, relative, compiled, output, gate=False):
        argv = unit_command(record, tree / relative, compiled, output, includes, gate)
        if overlay is not None:
            argv = [argv[0], "-I", str(overlay), *argv[1:]]
        require(journal.protect(argv[0], tool=True)["sha256"] == compiler_sha256, "owner-root compiler identity differs")
        source = journal.protect(compiled)
        macos.compile_command(journal, argv, "owner-" + output.name.split(".")[0], cwd=Path(record["directory"]),
                              env=environment, timeout=300)
        units[output.name] = dict(source=source, object=journal.protect(output))

    for name, (relative, digest) in UNITS.items():
        original = crypto.pin(tree / relative, digest)
        journal.protect(tree / relative)
        compiled = out / "source" / Path(relative).name
        compiled.write_bytes(replay_patch(original, patch, relative))
        output = out / Path(name).name
        linked = [row for row in rows if Path(row).name == output.name]
        require(len(linked) == 1, "original object is ambiguous: " + output.name)
        compile_unit(recipe(name), relative, compiled, output, gate=name == GATE)
        rows = macos.replace_object(rows, output.name, str(output), expected=linked[0])
    record = recipe(GATE)
    for source in (HERE / "ram_root.c", verified_root / "src/verified_root.c", verified_root / "adapters/xnu_crypto.c"):
        output = out / (source.stem + ".owner.o")
        compile_unit(record, UNITS[GATE][0], source, output)
        rows = [*rows, str(output)]
    output = out / "machine_uuid.owner.o"
    compile_unit(recipe(CXX), UNITS[CXX][0], HERE / "machine_uuid.cpp", output)
    rows = [*rows, str(output)]
    assembly, output = out / "key.S", out / "key.owner.o"
    assembly.write_text(key_source(public["path"]))
    journal.protect(assembly)
    journal.execute([record["arguments"][0], "--no-default-config", "--target=arm64-apple-ios27.0", "-c",
                     str(assembly), "-o", str(output)], "owner-key", env=environment)
    units[output.name] = dict(source=public, object=journal.protect(output))
    return dict(units=units, public_key=public, trust="development owner policy, only with rootdev=md0; not an Apple seal",
                guest_execution_verified=False), [*rows, str(output)]


def kernel_contract(data):
    strict = crypto.loader.strict_kernel(data)
    contract = {name: crypto.symbol_span(strict, data, name, 1)["segment"] for name in SYMBOLS}
    key = crypto.symbol_span(strict, data, KEY_SYMBOL, KEY_BYTES)
    require(key["segment"] == "__TEXT", "the owner's key is not read-only kernel data")
    contract["public_key_sha256"] = crypto.sha(data[key["file_offset"]:key["file_offset"] + KEY_BYTES])
    return contract


def verify(source, checked):
    """Admit the owner-root objects during relinking."""
    owner = source["owner_ram_root"]
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    for name, unit in owner["units"].items():
        checked(unit["object"])
        require([row for row in rows if Path(row).name == name] == [unit["object"]["path"]],
                "macOS final link does not select its unique owner-root object: " + name)
    actual = kernel_contract(Path(source["kernel"]["path"]).read_bytes())
    require(actual == source["owner_ram_root_kernel"] and
            actual["public_key_sha256"] == checked(owner["public_key"])["sha256"],
            "linked kernel differs from the owner-root receipt")
