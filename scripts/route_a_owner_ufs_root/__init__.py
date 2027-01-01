# SPDX-License-Identifier: MIT
"""The macOS 27 owner-verified UFS normal-boot bridge (rootdev=ufs0 + GPT partition slice).

Extends the owner-verified RAM root increment (route_a_owner_ram_root) with:
  - Strictly read-only, fail-closed, bounds-clamped 4 KiB-sector GPT partition-slice
    reader (route_a_tb371fc_ufs_gpt_slice.c/.h) so physical TB371FC runs never touch
    Android partitions on UFS LUN 0 while preserving raw LUN 0 for Stage 6A / QEMU.
  - rootdev=ufs0 normal multi-user boot (when rd= is absent and native-ufs-apfs-root=1)
    sharing route_a_owner_ram_root's writable tmpfs overlay (/private/var, /private/tmp,
    /Library, /Volumes), /System/Library/Templates/Data copy, IOPlatformUUID, and Sandbox
    mpo_policy_init read-only root handling.
  - Zero edits to frozen Stage 6A files in scripts/route_a_tb371fc_ufs/ and
    scripts/route_a_tb371fc_owner_root/.
"""
import json
from pathlib import Path
import shutil

import build_route_a_corecrypto as crypto
import build_route_a_macos_corecrypto as macos
import route_a_owner_ram_root as ram_owner

require = crypto.require
HERE = Path(__file__).resolve().parent
RAM_DIR = ram_owner.HERE
UFS_DIR = crypto.ROOT / "scripts/route_a_tb371fc_ufs"
PATCH = crypto.ROOT / "patches/route-a-owner-ufs-root-12377.patch"
OBJECTS = ram_owner.OBJECTS
# kernel_mount() of a file system on a device: XNU has it for the BaseSystem only, and this kernel is configured without that. The Data
# volume (ram_root.c) is mounted this way before launchd.
KERNEL_MOUNT = "bsd/DEVELOPMENT/vfs_syscalls.o"
UNITS = {**ram_owner.UNITS, KERNEL_MOUNT: ("bsd/vfs/vfs_syscalls.c", "611c791a79152582812da21380c9b885d4a94f33fd4ecf4ab789b2284f14b21b")}
CXX = ram_owner.CXX
GATE = ram_owner.GATE
VERIFIED_ROOT = ram_owner.VERIFIED_ROOT
KEY_BYTES = ram_owner.KEY_BYTES
KEY_SYMBOL = ram_owner.KEY_SYMBOL

SYMBOLS = (
    "_route_a_ram_root_verify",
    "_route_a_ram_root_authorized",
    "_route_a_ufs_normal_root_requested",
    "_route_a_ufs_any_root_requested",
    "_RouteATb371fcUfsNormalBlockPublish",
    "_RouteATb371fcUfsNormalIokitRoot",
    "_route_a_ufs_root_authorized",
    "_route_a_owner_root_post_mount",
    "_route_a_ufs_slice_open",
    "_route_a_ufs_slice_read",
    "_route_a_ufs_resolve_part_guid_selector",
    "_RouteATb371fcUfsOpen",
    "_RouteATb371fcUfsRead",
    "_RouteASdcc2Open",
    "_RouteASdcc2Read",
    "_sdcc2_slice_open",
    "_sdcc2_slice_read",
    "_native_verified_block_root_authorized",
    "_vr_open",
    "_vr_verify_block",
    "_mdevprotect",
    "_native_owner_root_trust_enabled",
    "_route_a_publish_machine_uuid",
)

UFS_DEFINES = (
    "-DXNU_NATIVE_TB371FC_UFS=1",
    "-DXNU_OWNER_UFS_NORMAL_BOOT=1",
    "-DXNU_ROUTE_A_MACOS_IOSTORAGE_ABI=1",
)


def unit_command(record, source, compiled, output, includes, gate, extra_flags=()):
    """Preserve recorded XNU compile command; add only the reviewed owner/UFS flags."""
    argv = ram_owner.unit_command(record, source, compiled, output, includes, gate)
    for flag in extra_flags:
        if flag not in argv:
            argv.append(flag)
    return argv



def _storage_family_contract(raw, undefined, kernel_names):
    import hashlib
    import route_a_fileset_image as fimg
    import route_a_native_provider_imports as imports

    provider = "com.apple.iokit.IOStorageFamily"
    img = fimg.member(raw, fimg.header(raw), provider)
    starts = sorted(fimg.function_starts(raw, img))
    start_set = set(starts)
    syms = imports.symbols(raw, img)
    fixups = fimg.kernel_fixups(raw)
    bindings = {}
    for name in sorted(undefined - kernel_names):
        rows = [r for r in syms.get(name, []) if r["kind"] & 0xe == 0xe]
        require(len(rows) >= 1, "IOStorageFamily does not define " + name)
        target = rows[0]["value"]
        if target in start_set:
            code = next(s for s in img.code if s["addr"] <= target < s["addr"] + s["size"])
            end = min([a for a in starts if target < a < code["addr"] + code["size"]] + [code["addr"] + code["size"]])
            blob = raw[img.offset(target, end - target):][:end - target]
            bindings[name] = dict(
                kind="function", provider=provider, target=hex(target),
                function_bytes=end - target, function_sha256=hashlib.sha256(blob).hexdigest(),
                evidence=dict(symbol=name),
            )
        else:
            sec = next(s for s in img.sections if s["segment"] == "__DATA_CONST" and s["name"] == "__const"
                       and s["addr"] <= target < s["addr"] + s["size"])
            # Scan slots from target + 16 until the terminating zero word or section end.
            sec_end = sec["addr"] + sec["size"]
            cursor = target + 16
            slots = []
            while cursor < sec_end and cursor in fixups:
                t_val, auth, key, div, ad = fixups[cursor]
                slots.append(dict(
                    offset=cursor - target, site=hex(cursor), target=hex(t_val),
                    auth=auth, key=key, diversity=div, address_diversity=ad,
                ))
                cursor += 8
            require(len(slots) > 0, "IOStorageFamily vtable has no function slots: " + name)
            size = min((cursor - target) + 8, sec_end - target)
            blob = raw[img.offset(target, size):][:size]
            bindings[name] = dict(
                kind="vtable", provider=provider, target=hex(target),
                data_bytes=size, data_sha256=hashlib.sha256(blob).hexdigest(),
                evidence=dict(
                    symbol=name, address_point_addend=16, address_point=hex(target + 16),
                    entries=size // 8, function_slots=slots,
                ),
            )
    return (json.dumps(dict(
        schema=imports.NAMED_SCHEMA,
        source_sha256=hashlib.sha256(raw).hexdigest(),
        provider=provider,
        bindings=bindings,
    ), indent=1, sort_keys=True) + "\n").encode()


def compile_units(journal, root, environment, compiler_sha256, replay_patch,
                  overlay, verified_root, key, rows, *, storage_kernelcache=None, kernel=None):
    out, tree = journal.out / "owner-ufs-root", root / ".cache/xnu-work"
    out.mkdir()
    (out / "source").mkdir()
    patch = PATCH.read_bytes()
    for path in (
        PATCH,
        Path(__file__),
        HERE / "route_a_owner_ufs_root.h",
        HERE / "route_a_tb371fc_ufs_gpt_slice.h",
        HERE / "ufs_transport_bootarg.h",
        HERE / "sdcc2.h",
        HERE / "hash_table.h",
        HERE / "data_disk.h",
        UFS_DIR / "source/route_a_tb371fc_ufs_transport.cpp",
        UFS_DIR / "source/sm8250_smmu.h",
        UFS_DIR / "include/route_a_tb371fc_ufs.h",
        *sorted((UFS_DIR / "upstream").glob("*.h")),
        UFS_DIR / "source/sm8250_phy_values.inc",
        RAM_DIR / "ram_root.h",
    ):
        journal.protect(path)
    for name, digest in VERIFIED_ROOT.items():
        crypto.pin(verified_root / name, digest)
        journal.protect(verified_root / name)
    public = journal.protect(key.resolve())
    require(public["size"] == KEY_BYTES and key.read_bytes()[:8] == b"VROOTKEY",
            "not a VerifiedRoot public key")

    c_includes = (HERE, RAM_DIR, verified_root / "include", UFS_DIR / "include")
    staged_inc = out / "include"
    iokit_storage = staged_inc / "IOKit/storage"
    iokit_storage.mkdir(parents=True)
    vendor_pin = UFS_DIR / "vendor/source-pin.json"
    journal.protect(vendor_pin)
    for hdr_name, hdr_info in json.loads(vendor_pin.read_text())["files"].items():
        if hdr_name.endswith(".h"):
            hdr_src = UFS_DIR / "vendor/IOStorageFamily" / hdr_name
            crypto.pin(hdr_src, hdr_info["sha256"])
            journal.protect(hdr_src)
            shutil.copyfile(hdr_src, iokit_storage / hdr_name)
            journal.protect(iokit_storage / hdr_name)

    tc_hdr = root / ".cache/fakeroot/usr/include/TargetConditionals.h"
    if tc_hdr.is_file():
        journal.protect(tc_hdr)

    cxx_includes = (
        HERE,
        RAM_DIR,
        verified_root / "include",
        UFS_DIR / "include",
        UFS_DIR / "source",
        UFS_DIR / "upstream",
        staged_inc,
        *([root / ".cache/fakeroot/usr/include"] if (root / ".cache/fakeroot/usr/include").is_dir() else []),
    )
    units = {}

    def recipe(name):
        path = root / OBJECTS / (name + ".json")
        journal.protect(path)
        return json.loads(path.read_text().strip().rstrip(","))

    def compile_unit(record, relative, compiled, output, includes, gate=False, extra_flags=()):
        argv = unit_command(record, tree / relative, compiled, output, includes, gate, extra_flags)
        if overlay is not None:
            argv = [argv[0], "-I", str(overlay), *argv[1:]]
        require(journal.protect(argv[0], tool=True)["sha256"] == compiler_sha256,
                "owner-ufs-root compiler identity differs")
        source = journal.protect(compiled)
        macos.compile_command(journal, argv, "owner-ufs-" + output.name.split(".")[0],
                              cwd=Path(record["directory"]), env=environment, timeout=300)
        units[output.name] = dict(source=source, object=journal.protect(output))

    for name, (relative, digest) in UNITS.items():
        original = crypto.pin(tree / relative, digest)
        journal.protect(tree / relative)
        compiled = out / "source" / Path(relative).name
        compiled.write_bytes(replay_patch(original, patch, relative))
        output = out / Path(name).name
        linked = [row for row in rows if Path(row).name == output.name]
        require(len(linked) == 1, "original object is ambiguous: " + output.name)
        compile_unit(recipe(name), relative, compiled, output, c_includes,
                     gate=(name == GATE), extra_flags=("-DCONFIG_BASESYSTEMROOT=1",) if name == KERNEL_MOUNT else UFS_DEFINES)
        rows = macos.replace_object(rows, output.name, str(output), expected=linked[0])

    c_record = recipe(GATE)
    for source in (
        RAM_DIR / "ram_root.c",
        HERE / "route_a_tb371fc_ufs_gpt_slice.c",
        HERE / "sdcc2.c",
        HERE / "sdcc2_gpt.c",
        verified_root / "src/verified_root.c",
        verified_root / "adapters/xnu_crypto.c",
    ):
        output = out / (source.stem + ".owner.o")
        compile_unit(c_record, UNITS[GATE][0], source, output, c_includes, extra_flags=UFS_DEFINES)
        rows = [*rows, str(output)]

    cxx_record = recipe(CXX)
    for source, extra in (
        (RAM_DIR / "machine_uuid.cpp", UFS_DEFINES),
        (HERE / "ufs_normal_root.cpp", (*UFS_DEFINES, "-DTARGET_OS_OSX=1")),
        (HERE / "data_disk.cpp", (*UFS_DEFINES, "-DTARGET_OS_OSX=1")),
        (HERE / "sdcc2_transport.cpp", UFS_DEFINES),
        (HERE / "ufs_normal_transport.cpp", (*UFS_DEFINES, "-Wno-unused-function")),
    ):
        output = out / (source.stem + ".owner.o")
        compile_unit(cxx_record, UNITS[CXX][0], source, output, cxx_includes, extra_flags=extra)
        rows = [*rows, str(output)]

    assembly, output = out / "key.S", out / "key.owner.o"
    assembly.write_text(ram_owner.key_source(public["path"]))
    journal.protect(assembly)
    journal.execute([c_record["arguments"][0], "--no-default-config", "--target=arm64-apple-ios27.0",
                     "-c", str(assembly), "-o", str(output)], "owner-ufs-key", env=environment)
    units[output.name] = dict(source=public, object=journal.protect(output))
    extra_rows = [str(output)]
    extra_meta = {}
    if storage_kernelcache is not None:
        import route_a_native_display as ndisp
        import route_a_native_provider_imports as imports
        journal.protect(Path(imports.__file__))
        cache = journal.protect(storage_kernelcache.resolve())
        require(kernel is not None, "--storage-kernelcache requires source kernel bytes")
        storage = [(out / name).read_bytes() for name in ("ufs_normal_root.owner.o", "data_disk.owner.o")]
        defined = set(ndisp.external_names(kernel, True))
        for obj_info in units.values():
            defined |= ndisp.external_names(Path(obj_info["object"]["path"]).read_bytes(), True)
        contract = _storage_family_contract(Path(cache["path"]).read_bytes(),
                                            set().union(*(ndisp.external_names(data, False) for data in storage)),
                                            defined)
        contract_path = out / "contract.json"
        contract_path.write_bytes(contract)
        imp_s, imp_o = out / "imports.S", out / "imports.owner.o"
        imp_s.write_text(imports.assembly(contract))
        journal.protect(imp_s)
        journal.execute([c_record["arguments"][0], "--no-default-config", "--target=arm64-apple-ios27.0",
                         "-c", str(imp_s), "-o", str(imp_o)], "owner-ufs-imports", env=environment)
        units[imp_o.name] = dict(source=journal.protect(contract_path), object=journal.protect(imp_o))
        extra_rows.append(str(imp_o))
        extra_meta["contract"] = journal.protect(contract_path)
        extra_meta["imports"] = units[imp_o.name]["object"]
    return dict(
        units=units,
        public_key=public,
        **extra_meta,
        trust="development owner policy for rootdev=sd0 (GPT only), rootdev=ufs0/rd=ufs0 and rootdev=md0; not an Apple seal",
        guest_execution_verified=False,
        hardware_boot_verified=False,
    ), [*rows, *extra_rows]


def kernel_contract(data):
    strict = crypto.loader.strict_kernel(data)
    contract = {name: crypto.symbol_span(strict, data, name, 1)["segment"] for name in SYMBOLS}
    key = crypto.symbol_span(strict, data, KEY_SYMBOL, KEY_BYTES)
    require(key["segment"] == "__TEXT", "the owner's key is not read-only kernel data")
    contract["public_key_sha256"] = crypto.sha(data[key["file_offset"]:key["file_offset"] + KEY_BYTES])
    return contract


def verify(source, checked):
    """Admit the owner-ufs-root objects during relinking."""
    owner = source["owner_ufs_root"]
    rows = Path(source["link"]["filelist"]["path"]).read_text().splitlines()
    for name, unit in owner["units"].items():
        checked(unit["object"])
        require([row for row in rows if Path(row).name == name] == [unit["object"]["path"]],
                "macOS final link does not select its unique owner-ufs-root object: " + name)
    actual = kernel_contract(Path(source["kernel"]["path"]).read_bytes())
    require(actual == source["owner_ufs_root_kernel"] and
            actual["public_key_sha256"] == checked(owner["public_key"])["sha256"],
            "linked kernel differs from the owner-ufs-root receipt")
