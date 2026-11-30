#!/usr/bin/env python3
"""Verify the reviewed 24A446 IOStorageFamily ABI and reconstruct its contract.

The public projection has no original instruction evidence. Only the exact
input and exact reviewed output hashes are accepted. This is a fixed-review
reproducer, not a name inference tool or a new binding approval mechanism.
"""
from __future__ import annotations

import argparse
import bisect
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types


CONTRACT_SHA256 = "14775fed27ee3b34c5fa72ea90b62fada1632b52e7de52ad87d6ae0d2352aa19"
METADATA_SHA256 = "4e216818e99fd03921a6d7b5aad6d94b11c010ceb84043a22af993d1f10626db"
KERNEL_SHA256 = "38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a"
HELPER_SHA256 = "0827ad4e5eabcfeca74aa8606cbc1e0cd56dfba577be0334b662c930b11355c5"
LAYOUT_SHA256 = "3ff6a491849be9d08edca6e8ee186c65ac26e6bb7d4cf96d36857de8114b890d"
HEADER_SHA256 = "afe6609327355c84a70f764c55291d41931e47dedbfb49dc9a2b3601902cdd9c"
IMPLEMENTATION_SHA256 = "91391448f3abced8238f71cce6b9f1062bd22e43994243e25c86df3e73ffd848"
PROVIDER = "com.apple.iokit.IOStorageFamily"
CAPSTONE_VERSION = "5.0.7"
KERNEL_BYTES = 80035840


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, indent=2).encode() + b"\n"


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_pinned(path, expected, maximum):
    """Read regular inputs only; nonblocking open prevents FIFO hangs."""
    path = Path(path).resolve(strict=True)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "input is not a regular file: " + str(path))
        require(0 < before.st_size <= maximum, "input size is outside its bound: " + str(path))
        chunks, remaining = [], before.st_size
        while remaining:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            require(chunk, "input became truncated: " + str(path))
            chunks.append(chunk)
            remaining -= len(chunk)
        require(os.read(fd, 1) == b"", "input grew during read: " + str(path))
        require(file_identity(before) == file_identity(os.fstat(fd)), "input changed during read")
        data = b"".join(chunks)
    finally:
        os.close(fd)
    require(digest(data) == expected, "input SHA-256 mismatch: " + str(path))
    return data, {"path": str(path), "bytes": len(data), "sha256": expected,
                  "file_identity": list(file_identity(before))}


def checked_output(requested, input_paths, package=None):
    """No writes here. Both lexical and resolved paths protect input trees."""
    requested = Path(os.path.abspath(requested))
    require(not os.path.lexists(requested), "output already exists")
    for parent in requested.parents:
        require(not parent.is_symlink() or parent.exists(), "dangling output parent")
    output = requested.resolve()
    require(not os.path.lexists(output), "resolved output already exists")
    require(output.parent.is_dir(), "create an explicit scratch parent before running")
    protected = {Path(package or Path(__file__).resolve().parents[2]).resolve()}
    protected.update(Path(p).resolve().parent for p in input_paths)
    for start in list(protected):
        for parent in (start, *start.parents):
            if os.path.lexists(parent / ".git"):
                protected.add(parent)
    for boundary in protected:
        require(not requested.is_relative_to(boundary) and not output.is_relative_to(boundary),
                "output is inside protected input/package/Git tree: " + str(boundary))
    return output, sorted(str(p) for p in protected)


def walk(value, path=()):
    if isinstance(value, dict):
        yield path, value
        for key, child in value.items():
            yield from walk(child, path + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk(child, path + (index,))


def node_at(value, path):
    for part in path:
        value = value[part]
    return value


def read_metadata(data):
    require(digest(data) == METADATA_SHA256, "metadata projection changed")
    value = json.loads(data)
    require(value["schema"] == "route-a-iostorage-abi-metadata-projection-v1" and
            value["approved_contract_sha256"] == CONTRACT_SHA256 and
            value["binding_approval"] is False, "projection is not the fixed reviewed metadata")
    for _, node in walk(value["contract_projection"]):
        require(not set(node).intersection({"instructions", "word", "mnemonic", "operands"}),
                "public projection contains original instruction evidence")
    require(value["inputs"] == {"kernelcache_sha256": KERNEL_SHA256,
            "kernelcache_bytes": KERNEL_BYTES, "kc_image_sha256": HELPER_SHA256,
            "capstone_version": CAPSTONE_VERSION}, "projection input pins differ")
    return value


def verify_source_layout(contract, layout, implementation):
    first = layout.decode().split("Vtable for '(anonymous namespace)")[0]
    labels = {int(a): b for a, b in re.findall(r"^\s*(\d+) \| (.*)$", first, re.M)}
    require(set(labels) == set(range(193)), "compiler vtable coverage differs")
    table = contract["bindings"]["__ZTV20IOBlockStorageDevice"]["evidence"]
    for row in table["header_entries"] + [table["trailing_entry"]]:
        require(labels[row["index"]] == row["compiler_abi"], "compiler header/tail differs")
    for row in table["function_slots"]:
        require(labels[row["table_index"]] == row["compiler_abi"], "compiler slot ABI differs")
    source = implementation.decode().splitlines()
    for name, lines in contract["evidence"]["source_pins"]["implementation"]["method_lines"].items():
        actual = [i + 1 for i, line in enumerate(source)
                  if re.search(r"IOBlockStorageDevice::\s*" + re.escape(name) + r"\s*\(", line)]
        require(actual == lines, "public source method lines differ: " + name)


def reconstruct(raw, helper_bytes, metadata, layout, implementation):
    require(len(raw) == KERNEL_BYTES and digest(raw) == KERNEL_SHA256, "original input differs")
    require(digest(helper_bytes) == HELPER_SHA256, "image reader changed")
    require(digest(layout) == LAYOUT_SHA256 and digest(implementation) == IMPLEMENTATION_SHA256,
            "source ABI inputs changed")
    # Execute only these pinned parser bytes. No adjacent Python module is
    # imported, and no bytecode cache is written into its source checkout.
    helper = types.ModuleType("pinned_route_a_kc_image")
    exec(compile(helper_bytes, "<pinned-kc_image>", "exec"), helper.__dict__)
    import capstone
    require(capstone.__version__ == CAPSTONE_VERSION, "Capstone version differs from reviewed extraction")
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    contract = copy.deepcopy(metadata["contract_projection"])
    require(contract["source_sha256"] == KERNEL_SHA256 and contract["provider"] == PROVIDER,
            "contract projection source differs")
    verify_source_layout(contract, layout, implementation)
    root = helper.Image(raw)
    images = {name: helper.Image(raw, root.entries[name][1])
              for name in ("com.apple.kernel", PROVIDER)}
    family = images[PROVIDER]
    starts = {name: image.function_starts() for name, image in images.items()}
    require(len(starts[PROVIDER]) == 563 and not family.symbols() and
            family.command(0x80000033) is None, "stripped provider metadata differs")
    fixups = root.fixups()
    verified = {}

    def body(member, target, size, fingerprint, kind="lc-function-starts"):
        image = images[member]
        owners = [s for s in image.sections
                  if s["va"] <= target and target + size <= s["va"] + s["size"]]
        require(len(owners) == 1, "body lacks a unique section owner")
        section = owners[0]
        require(section["segment"] == "__TEXT_EXEC", "body is outside executable provider section")
        if kind == "auth-stub-slot":
            require(section["name"] == "__auth_stubs" and size == 16 and
                    (target - section["va"]) % 16 == 0, "stub is not its complete auth-stub slot")
        else:
            require(kind == "lc-function-starts" and section["name"] == "__text",
                    "unknown function extent kind")
            fs = starts[member]
            index = bisect.bisect_left(fs, target)
            require(index < len(fs) and fs[index] == target, "target is not a declared function start")
            end = min(section["va"] + section["size"], fs[index + 1] if index + 1 < len(fs) else 1 << 64)
            require(end - target == size, "body is not the complete function extent")
        code = image.read(target, size)
        require(len(code) == size and digest(code) == fingerprint, "original body bytes differ")
        verified[(member, target)] = {"member": member, "target": hex(target),
                                     "bytes": size, "sha256": fingerprint, "extent_kind": kind}
        return code

    bindings = contract["bindings"]
    require(len(bindings) == 9, "binding set differs")
    for record in bindings.values():
        if record["kind"] == "function":
            body(PROVIDER, int(record["target"], 16), record["function_bytes"], record["function_sha256"])

    # Verify every recorded chained pointer, including class init, getMetaClass,
    # parent auth GOT, derived destructor slots, and all 190 vtable functions.
    pointer_sites = set()
    keys = {"site", "target", "auth", "key", "diversity", "address_diversity"}
    for _, record in walk(contract):
        if keys.issubset(record):
            site = int(record["site"], 16)
            require(fixups.get(site) == (int(record["target"], 16), record["auth"],
                    record["key"], record["diversity"], record["address_diversity"]),
                    "original pointer metadata differs at " + hex(site))
            pointer_sites.add(site)
    table = bindings["__ZTV20IOBlockStorageDevice"]
    base, size = int(table["target"], 16), table["data_bytes"]
    section = family.section(base)
    require(section is not None and (section["segment"], section["name"]) == ("__DATA_CONST", "__const")
            and base + size <= section["va"] + section["size"], "vtable data ownership differs")
    blob = family.read(base, size)
    evidence = table["evidence"]
    require(size == 1544 and digest(blob) == table["data_sha256"] and blob[:16] == bytes(16)
            and blob[-8:] == bytes(8), "complete original vtable data differs")
    require(evidence["entries"] == 193 and evidence["address_point_addend"] == 16
            and int(evidence["address_point"], 16) == base + 16, "vtable address point differs")
    slots = evidence["function_slots"]
    require(len(slots) == 190 and [s["offset"] for s in slots] == list(range(16, 1536, 8))
            and [s["address_point_index"] for s in slots] == list(range(190))
            and [s["table_index"] for s in slots] == list(range(2, 192)), "vtable coverage differs")
    require({a for a in fixups if base <= a < base + size} == {base + s["offset"] for s in slots},
            "undeclared or absent vtable fixup")
    anchor = contract["evidence"]["class_anchor"]
    require(family.cstring(int(anchor["classname"]["address"], 16)) == anchor["classname"]["value"],
            "class-name anchor differs")
    for a in (anchor, contract["evidence"]["derived_base_structor_evidence"]):
        section = family.section(int(a["initializer_slot"]["site"], 16))
        require(section is not None and section["name"] == "__mod_init_func",
                "class initializer is not an actual module init slot")

    # Re-extract each omitted instruction array. The projection supplies only
    # its full span/hash/schema; no original word or disassembly is embedded.
    restorations = metadata["instruction_restorations"]
    require(len(restorations) == 14, "instruction evidence coverage differs")
    total = 0
    for record in restorations:
        path = record["path"]
        parent = node_at(contract, path[:-1])
        require(path[-1] == "instructions" and "instructions" not in parent,
                "duplicate or invalid restoration path")
        target, member = int(record["target"], 16), record["member"]
        code = body(member, target, record["bytes"], record["sha256"], record["extent_kind"])
        instructions = list(decoder.disasm(code, target))
        require(len(instructions) == record["instruction_count"] and
                [i.address for i in instructions] == list(range(target, target + len(code), 4)) and
                all(i.size == 4 for i in instructions), "decoder did not cover the complete body")
        fields = set(record["fields"])
        require(fields in ({"pc", "mnemonic", "operands"}, {"pc", "word", "mnemonic", "operands"}),
                "unreviewed instruction representation")
        rows = []
        for i in instructions:
            row = {"pc": hex(i.address), "mnemonic": i.mnemonic, "operands": i.op_str}
            if "word" in fields:
                row["word"] = bytes(i.bytes).hex()
            rows.append(row)
        calls, refs, _ = helper.scan(code, target)
        if record["extent_kind"] == "auth-stub-slot":
            require([(hex(pc), hex(at)) for pc, at, _ in refs] ==
                    [(r["pc"], r["site"]) for r in parent["refs"]], "auth GOT reference differs")
            for r in parent["refs"]:
                f = r["fixup"]
                require(fixups[int(r["site"], 16)] == (int(f["target"], 16), f["auth"],
                        f["key"], f["diversity"], f["address_diversity"]), "parent target differs")
        else:
            require(parent["calls"] == [{"pc": hex(pc), "target": hex(at), "link": link}
                                        for pc, at, link in calls], "recorded direct calls differ")
            string_key = "string" if "parent_original_body" in path else "cstring"
            require(parent["refs"] == [{"pc": hex(pc), "target": hex(at), "kind": kind,
                    string_key: images[member].cstring(at)} for pc, at, kind in refs],
                    "recorded code references differ")
        parent["instructions"] = rows
        total += len(rows)
    data = encoded(contract)
    require(len(data) == metadata["approved_contract_bytes"] and digest(data) == CONTRACT_SHA256,
            "reconstructed evidence differs from the already reviewed contract")
    return data, {"function_and_stub_spans_verified": list(verified.values()),
                  "chained_pointer_sites_verified": len(pointer_sites), "vtable_slots_verified": 190,
                  "instruction_arrays_reconstructed": len(restorations), "instructions_reconstructed": total}


def write_result(output, contract, report):
    """Create exactly one fresh directory and two exclusive regular files."""
    parent = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.mkdir(output.name, 0o700, dir_fd=parent)
        directory = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            for name, data in (("provider-imports.json", contract), ("report.json", encoded(report))):
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
        finally:
            os.close(directory)
    finally:
        os.close(parent)


def main(argv=None):
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernelcache", "kc-image", "layout", "header", "implementation", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--metadata", type=Path, default=Path(__file__).with_name("metadata-only.json"))
    args = parser.parse_args(argv)
    input_specs = {
        "metadata": (args.metadata, METADATA_SHA256, 2 * 1024 * 1024),
        "kc_image": (args.kc_image, HELPER_SHA256, 1024 * 1024),
        "layout": (args.layout, LAYOUT_SHA256, 1024 * 1024),
        "header": (args.header, HEADER_SHA256, 1024 * 1024),
        "implementation": (args.implementation, IMPLEMENTATION_SHA256, 1024 * 1024),
        "kernelcache": (args.kernelcache, KERNEL_SHA256, KERNEL_BYTES),
    }
    data, inputs = {}, {}
    # No output mkdir, helper execution, or decoder import precedes these pins.
    for key, (path, fingerprint, maximum) in input_specs.items():
        data[key], inputs[key] = read_pinned(path, fingerprint, maximum)
    metadata = read_metadata(data["metadata"])
    output, protected = checked_output(args.output, [r["path"] for r in inputs.values()])
    contract, evidence = reconstruct(data["kernelcache"], data["kc_image"], metadata,
                                     data["layout"], data["implementation"])
    for record in inputs.values():
        require(file_identity(os.stat(record["path"])) == tuple(record["file_identity"]),
                "input file identity changed during analysis")
    # Recheck immediately before exclusive creation; an existing output is never reused.
    require(checked_output(args.output, [r["path"] for r in inputs.values()])[0] == output,
            "output resolution changed")
    report = {"schema": "route-a-iostorage-abi-extraction-v1", "status": "reproduced-exact-reviewed-contract",
              "inputs": inputs, "capstone_version": CAPSTONE_VERSION, "output": str(output),
              "contract_sha256": digest(contract), "contract_bytes": len(contract),
              "input_file_identities_unchanged": True, "source_opened_read_only": True,
              "protected_output_roots": protected, "binding_approval_changed": False,
              "guest_executed": False, "compiler_executed": False, "evidence": evidence}
    write_result(output, contract, report)
    print(json.dumps({"status": report["status"], "output": str(output),
                      "contract_sha256": digest(contract), "report_sha256": digest(encoded(report))}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, IndexError) as error:
        print("rejected: " + str(error), file=sys.stderr)
        raise SystemExit(1)
