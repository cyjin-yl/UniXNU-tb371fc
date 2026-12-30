"""Bind native imports to reviewed, retained provider implementations.

The intermediate native link uses private, non-executable data symbols for its
provider imports. A fileset can be emitted only after every use has been
resolved through linker split-segment records or rebase chains. Destinations
must be original provider function entries covered by the ordinary conversion
proof. This does not add code roots or supply executable diagnostic stubs.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import json
import re
import struct

from route_a_fileset_image import header, member, function_starts, kernel_fixups
from route_a_fileset_native import MASK64, offset_fixups, require, span

CELL_SECTION = ("__DATA_CONST", "__ra_imports")
META_SECTION = ("__DATA_CONST", "__ra_impmeta")
CELL_MAGIC = 0x5546534900000000
# In a contract of this schema every import carries the provider's own mangled symbol name, and the
# provider's symbol table must define that name at the target. The name fixes the ABI, so the
# contract needs no list of reviewed digests; it may name several providers, functions, and vtables.
NAMED_SCHEMA = "route-a-native-named-imports-v1"

# Added only after review of the fixed source ABI and original metadata.
# Internal consistency alone never admits an unknown import contract.
APPROVED_CONTRACTS = {
    "14775fed27ee3b34c5fa72ea90b62fada1632b52e7de52ad87d6ae0d2352aa19": {
        "source_sha256": "38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a",
        "provider": "com.apple.iokit.IOStorageFamily",
    },
    "0878cdcbc73b1b6a69df7c5ac29e739268b9e734d9bc69cc5caa968c6b8b5533": {
        "source_sha256": "d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9",
        "provider": "com.apple.iokit.IOStorageFamily",
    },
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def symbols(data, image):
    require(2 in image.commands, "native import image has no symbol table")
    command, _ = image.commands[2][0]
    offset, count, strings, size = struct.unpack_from("<4I", data, command + 8)
    span(data, offset, count * 16, "native import symbols")
    span(data, strings, size, "native import symbol strings")
    result = {}
    for index in range(count):
        at = offset + 16 * index
        name_offset, kind, section, description, value = struct.unpack_from("<IBBHQ", data, at)
        if kind & 0xe0 or not name_offset:
            continue
        if kind & 0xe == 0xe:
            require(1 <= section <= len(image.sections), "native symbol section ordinal is invalid")
        require(name_offset < size, "symbol name leaves its string table")
        end = data.find(b"\0", strings + name_offset, strings + size)
        require(end >= 0, "unterminated native import symbol")
        name = data[strings + name_offset:end].decode("utf-8")
        result.setdefault(name, []).append(dict(at=at, kind=kind, section=section,
                                                description=description, value=value))
    return result


def export_names(data, image):
    """Read names from the bounded export trie; imports must remain private."""
    command = image.commands.get(0x80000033)
    if not command:
        return set()
    offset, size = struct.unpack_from("<II", data, command[0][0] + 8)
    blob = span(data, offset, size, "native export trie")
    if not blob:
        return set()

    def uleb(at):
        value = 0
        for shift in range(0, 70, 7):
            require(at < len(blob), "truncated export trie ULEB")
            byte = blob[at]
            at += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                require(value <= MASK64, "overflowing export trie ULEB")
                return value, at
        raise ValueError("overflowing export trie ULEB")

    pending, names, visits = [(0, "", frozenset())], set(), 0
    while pending:
        at, prefix, ancestors = pending.pop()
        visits += 1
        require(visits <= len(blob) and len(prefix) <= 4096 and at not in ancestors,
                "cyclic or excessive native export trie")
        ancestors = ancestors | {at}
        terminal, cursor = uleb(at)
        require(terminal <= len(blob) - cursor, "export trie terminal leaves blob")
        if terminal:
            require(prefix not in names, "duplicate native export name")
            names.add(prefix)
        cursor += terminal
        require(cursor < len(blob), "export trie child count is absent")
        children = blob[cursor]
        cursor += 1
        for _ in range(children):
            end = blob.find(b"\0", cursor)
            require(end > cursor, "empty or unterminated export edge")
            edge = blob[cursor:end].decode("utf-8")
            child, cursor = uleb(end + 1)
            require(child < len(blob), "export child leaves blob")
            pending.append((child, prefix + edge, ancestors))
    return names


def read_contract(contract_bytes):
    fingerprint = digest(contract_bytes)
    contract = json.loads(contract_bytes)
    named = contract.get("schema") == NAMED_SCHEMA
    if not named:
        approval = APPROVED_CONTRACTS.get(fingerprint)
        require(approval is not None, "native provider contract has no reviewed identity")
        require(contract.get("schema") == "route-a-native-provider-imports-v1",
                "unsupported native provider import contract")
        require(contract.get("source_sha256") == approval["source_sha256"] and
                contract.get("provider") == approval["provider"], "reviewed contract source differs")
    require(isinstance(contract.get("bindings"), dict) and contract["bindings"],
            "native provider contract has no bindings")
    for name, record in contract["bindings"].items():
        require(not named or (record.get("kind") in ("function", "vtable") and isinstance(record.get("provider"), str)),
                "a named import must be a function or vtable of a stated provider")
        if named and record.get("kind") == "vtable":
            ev = record.get("evidence") or {}
            require(ev.get("address_point_addend") == 16 and
                    isinstance(ev.get("function_slots"), list) and len(ev["function_slots"]) > 0,
                    "a named vtable import requires reviewed address_point_addend=16 and non-empty function_slots")
        require(re.fullmatch(r"_[A-Za-z0-9_]+", name) is not None,
                "unsupported native import name")
        require(record.get("kind") in ("function", "vtable") and
                isinstance(record.get("evidence"), dict) and record["evidence"],
                "native import lacks its reviewed ABI evidence")
        prefix = "function" if record["kind"] == "function" else "data"
        require(re.fullmatch(r"[0-9a-f]{64}", record.get(prefix + "_sha256", "")) is not None,
                "native import lacks a complete object digest")
        require(type(record.get(prefix + "_bytes")) is int and record[prefix + "_bytes"] > 0,
                "native import lacks a complete object extent")
        require(re.fullmatch(r"0x[0-9a-f]+", record.get("target", "")) is not None,
                "native import lacks a source address")
    return contract, fingerprint


def merged(first, second):
    """One contract for a kernel that links two of them: it holds a single fingerprint and one run of cells."""
    one, two = read_contract(first)[0], read_contract(second)[0]
    require(one["schema"] == two["schema"] == NAMED_SCHEMA, "only named contracts can be merged")
    require(one["source_sha256"] == two["source_sha256"], "the contracts describe different kernelcaches")
    bindings = {name: dict(record, provider=record.get("provider", part["provider"]))
                for part in (one, two) for name, record in part["bindings"].items()}
    require(all(bindings[name] == record for part in (one, two) for name, record in part["bindings"].items()),
            "the contracts bind one name differently")
    return (json.dumps(dict(schema=NAMED_SCHEMA, source_sha256=one["source_sha256"], provider=one["provider"],
                            bindings=bindings), indent=1, sort_keys=True) + "\n").encode()


def cell_size(record):
    if record["kind"] == "function":
        return 8
    size = record["data_bytes"]
    require(size >= 24 and size % 8 == 0, "unsupported vtable import geometry")
    return size


def assembly(contract_bytes):
    """Private data-only definitions for exactly one reviewed contract."""
    contract, fingerprint = read_contract(contract_bytes)
    lines = ["// Import data: the intermediate native image is not executable.",
             ".section __DATA_CONST,__ra_impmeta,regular,no_dead_strip", ".p2align 3",
             ".byte " + ",".join(str(byte) for byte in bytes.fromhex(fingerprint)),
             ".section __DATA_CONST,__ra_imports,regular,no_dead_strip", ".p2align 3"]
    for index, name in enumerate(sorted(contract["bindings"]), 1):
        lines.extend((".globl " + name, ".private_extern " + name, name + ":",
                      ".quad " + hex(CELL_MAGIC | index)))
        padding = cell_size(contract["bindings"][name]) - 8
        if padding:
            lines.append(".space " + str(padding) + ",0")
    return "\n".join(lines) + "\n"


def prepare(raw, native_data, contract_bytes, roots, closure):
    native = header(native_data)
    cells = [s for s in native.sections if (s["segment"], s["name"]) == CELL_SECTION]
    metadata = [s for s in native.sections if (s["segment"], s["name"]) == META_SECTION]
    if not cells and not metadata:
        require(contract_bytes is None, "contract supplied for a native without imports")
        return None
    require(contract_bytes is not None, "native import cells require their reviewed provider contract")
    require(len(cells) == len(metadata) == 1, "native provider import sections are incomplete")
    contract, fingerprint = read_contract(contract_bytes)
    require(digest(raw) == contract["source_sha256"], "native provider source changed")
    provider = contract["provider"]
    named = contract["schema"] == NAMED_SCHEMA
    bindings = contract["bindings"]
    providers = {}
    for item in {provider, *(record.get("provider", provider) for record in bindings.values())}:
        require(item in closure and (named or item in roots),
                "native import provider must be an explicit root with its personalities")
        image = member(raw, header(raw), item)
        providers[item] = (image, sorted(function_starts(raw, image)), symbols(raw, image) if named else None)
        require(providers[item][1], "native import provider lacks function boundaries")
    cell, meta = cells[0], metadata[0]
    # ld64 consumes the object's no_dead_strip attribute; the final linked
    # sections are ordinary constant data with no instruction/type flags.
    require(cell["flags"] == meta["flags"] == 0 and
            cell["size"] == sum(cell_size(r) for r in bindings.values()) and meta["size"] == 32,
            "native import section geometry differs")
    require(not next(s for s in native.segments if s["name"] == cell["segment"])["initprot"] & 4,
            "native import cells must not be executable")
    require(native_data[meta["offset"]:meta["offset"] + 32] == bytes.fromhex(fingerprint),
            "native was linked for a different provider contract")
    names = symbols(native_data, native)
    require(not export_names(native_data, native).intersection(bindings),
            "native provider imports must not be kernel exports")
    records = {}
    cursor = cell["addr"]
    source_fixups = kernel_fixups(raw)
    for index, name in enumerate(sorted(bindings), 1):
        definitions = names.get(name, [])
        require(len(definitions) == 1, "native import has no unique definition: " + name)
        definition = definitions[0]
        expected = cursor
        require(definition["kind"] & 0xe == 0xe and
                (not definition["kind"] & 1 or definition["kind"] & 0x10) and
                1 <= definition["section"] <= len(native.sections) and
                native.sections[definition["section"] - 1] == cell and
                definition["value"] == expected,
                "native import is not its private data cell: " + name)
        require(struct.unpack_from("<Q", native_data, native.offset(expected, 8))[0] == CELL_MAGIC | index,
                "native import cell identity differs: " + name)
        record = bindings[name]
        owner = record.get("provider", provider)
        source, starts, source_names = providers[owner]
        if named:
            # Inline functions may have several copies of the same name.
            require(int(record["target"], 16) in [row["value"] for row in source_names.get(name, [])
                                                  if row["kind"] & 0xe == 0xe], "the provider does not define this import at its target: " + name)
        size = cell_size(record)
        require(span(native_data, native.offset(expected, size), size, "native import object") ==
                struct.pack("<Q", CELL_MAGIC | index) + bytes(size - 8),
                "native import object contains undeclared bytes")
        cursor += size
        target = int(record["target"], 16)
        result = dict(name=name, kind=record["kind"], provider=owner, cell=expected, cell_bytes=size, source_target=target)
        if record["kind"] == "function":
            require(target in starts, "provider target is not an original function start: " + name)
            code = [s for s in source.code if s["addr"] <= target < s["addr"] + s["size"]]
            require(len(code) == 1, "provider target has no unique instruction owner")
            end = min([a for a in starts if target < a < code[0]["addr"] + code[0]["size"]]
                      + [code[0]["addr"] + code[0]["size"]])
            require(record["function_bytes"] == end - target and
                    digest(span(raw, source.offset(target, end - target), end - target,
                                "provider function")) == record["function_sha256"],
                    "provider function extent or bytes changed: " + name)
            result.update(function_bytes=end - target, function_sha256=record["function_sha256"])
        else:
            owners = [s for s in source.sections if s["addr"] <= target and
                      target + size <= s["addr"] + s["size"]]
            require(len(owners) == 1 and owners[0]["segment"] == "__DATA_CONST" and
                    owners[0]["name"] == "__const", "provider vtable has no constant data owner")
            blob = span(raw, source.offset(target, size), size, "provider vtable")
            require(digest(blob) == record["data_sha256"], "provider vtable bytes changed")
            evidence = record["evidence"]
            require(evidence["address_point_addend"] == 16 and
                    int(evidence["address_point"], 16) == target + 16 and
                    evidence["entries"] * 8 == size and blob[:16] == bytes(16) and
                    blob[-8:] == bytes(8), "provider vtable address point/header differs")
            slots = evidence["function_slots"]
            require(len(slots) == size // 8 - 3 and
                    [r["offset"] for r in slots] == list(range(16, size - 8, 8)),
                    "provider vtable slot coverage differs")
            for slot in slots:
                site = target + slot["offset"]
                require(int(slot["site"], 16) == site and source_fixups.get(site) ==
                        (int(slot["target"], 16), slot["auth"], slot["key"],
                         slot["diversity"], slot["address_diversity"]),
                        "provider vtable original chained target differs")
            require(set(a for a in source_fixups if target <= a < target + size) ==
                    {target + s["offset"] for s in slots}, "undeclared provider vtable pointer")
            result.update(data_bytes=size, data_sha256=record["data_sha256"],
                          address_point_addend=16, original_slots=slots)
        records[expected] = result
    cell_symbols = {name for name, values in names.items() for item in values
                    if item["kind"] & 0xe == 0xe and item["section"] and
                    native.sections[item["section"] - 1] == cell}
    require(cell_symbols == set(bindings), "undeclared native import cell symbol")
    return dict(contract_sha256=fingerprint, source_sha256=contract["source_sha256"],
                provider=provider, native=native, records=records, cell_section=cell,
                branches=[], pointers=[], uses=Counter())


def _branch_target(word, address):
    require(word & 0x7c000000 == 0x14000000, "import branch is not B/BL")
    immediate = word & 0x3ffffff
    if immediate & (1 << 25):
        immediate -= 1 << 26
    return (address + immediate * 4) & MASK64


def _page_target(word, address):
    require(word & 0x9f000000 == 0x90000000, "import page relocation is not ADRP")
    immediate = ((word >> 5 & 0x7ffff) << 2) | (word >> 29 & 3)
    if immediate & (1 << 20):
        immediate -= 1 << 21
    return ((address & ~4095) + immediate * 4096) & MASK64


def _add_offset(word):
    require(word & 0xffc00000 == 0x91000000,
            "import page offset is not unshifted 64-bit ADD")
    return word >> 10 & 4095


def bind(writer, state, split_references, slide):
    """Resolve linker-authored uses before building the collection chains."""
    if state is None:
        return
    native, data = state["native"], writer.native.data
    records, cell = state["records"], state["cell_section"]
    current_fixups = offset_fixups(data)
    pointers, branches, addresses, uses = [], [], [], Counter()

    def imported(target):
        if cell["addr"] <= target < cell["addr"] + cell["size"]:
            owners = [r for r in records.values() if r["cell"] <= target < r["cell"] + r["cell_bytes"]]
            require(len(owners) == 1, "native import reference has no unique cell owner")
            record = owners[0]
            addend = target - record["cell"]
            allowed = (0, record["address_point_addend"]) if record["kind"] == "vtable" else (0,)
            require(addend in allowed, "native import reference uses an unreviewed cell interior")
            return dict(record, addend=addend)
        return None

    for site, pointer in current_fixups.items():
        record = imported(pointer[0])
        if record is None:
            continue
        require(pointer[1:] == (0, None, None, None), "native import pointer is not ordinary")
        actual_site = writer.layout.translate(site)
        expected = (writer.layout.translate(pointer[0]), 0, None, None, None)
        require(writer.native_pointers.get(actual_site) == expected,
                "ordinary native import rebase differs from the linker")
        target = (record["source_target"] + record["addend"] + slide) & MASK64
        pointers.append(dict(site=actual_site, target=target, name=record["name"]))
        uses[record["name"]] += 1
    for kind, si, so, ti, to in split_references(writer.native):
        site = writer.layout.section_address(si, so)
        target = writer.layout.section_address(ti, to)
        record = imported(target)
        if record is None:
            continue
        if kind in (2, 13):
            require(current_fixups.get(site) == (target, 0, None, None, None),
                    "native import split pointer lacks its matching rebase")
            continue
        require(kind in (5, 6, 7), "unsupported native import split relocation: " + str(kind))
        require(any(s["addr"] <= site and site + 4 <= s["addr"] + s["size"] for s in native.code),
                "native import branch has no instruction owner")
        word, = struct.unpack_from("<I", data, native.offset(site, 4))
        actual_site = writer.layout.translate(site)
        current_word, = struct.unpack_from("<I", writer.data, actual_site - writer.cache.base)
        destination = (record["source_target"] + record["addend"] + slide) & MASK64
        if kind in (5, 6):
            if kind == 5:
                require(_page_target(word, site) == target & ~4095 and
                        _page_target(current_word, actual_site) == writer.layout.translate(target) & ~4095,
                        "native import ADRP disagrees with linker target")
                displacement = (destination & ~4095) - (actual_site & ~4095)
                pages = displacement // 4096
                require(-(1 << 20) <= pages < 1 << 20, "provider is outside ADRP range")
                replacement = (word & 0x9f00001f) | ((pages & 3) << 29) | ((pages >> 2 & 0x7ffff) << 5)
            else:
                require(_add_offset(word) == target & 4095 and
                        _add_offset(current_word) == writer.layout.translate(target) & 4095,
                        "native import ADD disagrees with linker target")
                replacement = (word & ~(4095 << 10)) | ((destination & 4095) << 10)
            addresses.append(dict(kind=kind, source_site=site, source_target=target, site=actual_site,
                                  target=destination, word=replacement, name=record["name"]))
            uses[record["name"]] += 1
            continue
        require(record["kind"] == "function", "branch to a provider data import")
        require(_branch_target(word, site) == target, "native import branch disagrees with linker target")
        require(_branch_target(current_word, actual_site) == writer.layout.translate(target),
                "ordinary native import branch relocation differs")
        displacement = destination - actual_site
        require(displacement % 4 == 0 and -(1 << 27) <= displacement < 1 << 27,
                "retained provider is outside native B/BL range")
        replacement = (word & 0xfc000000) | ((displacement >> 2) & 0x3ffffff)
        branches.append(dict(site=actual_site, target=destination, word=replacement, name=record["name"]))
        uses[record["name"]] += 1
    require(set(uses) == {r["name"] for r in records.values()},
            "declared native provider import has no linker-authored use")
    require(len({row["site"] for row in branches + addresses}) == len(branches + addresses),
            "duplicate import instruction site")
    # The linked provider uses adjacent ADRP/ADD and up to two register MOV
    # instructions between them. Admit that exact instruction family only when
    # each MOV neither overwrites nor reads the incomplete page register. Calls,
    # their own proof and remain unsupported.
    pages = {r["source_site"]: r for r in addresses if r["kind"] == 5}
    offsets = {r["source_site"]: r for r in addresses if r["kind"] == 6}
    paired, passthrough = set(), []
    for at, page in pages.items():
        candidates = [offsets[p] for p in (at + 4, at + 8, at + 12) if p in offsets]
        require(len(candidates) == 1, "unsupported ADRP/ADD instruction sequence")
        low = candidates[0]
        require(low["source_site"] not in paired, "shared import ADD consumer")
        paired.add(low["source_site"])
        require(page["source_target"] == low["source_target"] and
                page["word"] & 31 != 31 and low["word"] & 31 != 31 and
                page["word"] & 31 == low["word"] >> 5 & 31,
                "import ADRP/ADD producer or destination differs")
        for mid in range(at + 4, low["source_site"], 4):
            between, = struct.unpack_from("<I", data, native.offset(mid, 4))
            require(between & 0xffe0ffe0 == 0xaa0003e0 and
                    between & 31 != page["word"] & 31 and
                    ((between >> 16) & 31) != (page["word"] & 31),
                    "instruction between ADRP/ADD does not preserve the page register")
            actual_site = writer.layout.translate(mid)
            current, = struct.unpack_from("<I", writer.data, actual_site - writer.cache.base)
            require(current == between, "intervening import MOV changed during ordinary relocation")
            passthrough.append(dict(site=actual_site, word=between))
    require(paired == set(offsets), "import ADD has no supported page producer")
    final_slots = []
    for record in records.values():
        for slot in record.get("original_slots", []):
            site = (int(slot["site"], 16) + slide) & MASK64
            target = (int(slot["target"], 16) + slide) & MASK64
            rebound = writer.rebind(target, site)
            require(rebound is not None, "retained vtable slot has no ordinary native binding")
            final_slots.append(dict(site=site, target=rebound, name=record["name"], offset=slot["offset"]))
    # All validation precedes writes. Cells themselves supply no operation.
    for row in pointers:
        writer.native_pointers[row["site"]] = (row["target"], 0, None, None, None)
    for row in branches + addresses:
        struct.pack_into("<I", writer.data, row["site"] - writer.cache.base, row["word"])
    state.update(branches=branches, pointers=pointers, addresses=addresses,
                 address_passthrough=passthrough, final_slots=final_slots, uses=uses, slide=slide)


def finish_symbols(writer, state):
    if state is None:
        return
    image = header(writer.data)
    native = member(writer.data, image, "com.apple.kernel")
    names = symbols(writer.data, native)
    for record in state["records"].values():
        definitions = names.get(record["name"], [])
        require(len(definitions) == 1, "emitted import symbol is ambiguous")
        definition = definitions[0]
        require(definition["value"] == writer.layout.translate(record["cell"]) and
                definition["kind"] & 0xe == 0xe, "emitted import symbol changed before binding")
        # An import is a private resolved address, not an object in the native
        # kernel's data section. Keep it out of the exported kernel namespace.
        writer.data[definition["at"] + 4] = (definition["kind"] & ~0xe) | 2
        writer.data[definition["at"] + 5] = 0
        target = (record["source_target"] + state["slide"]) & MASK64
        struct.pack_into("<Q", writer.data, definition["at"] + 8, target)
    cell = state["cell_section"]
    at = writer.layout.translate(cell["addr"]) - writer.cache.base
    writer.data[at:at + cell["size"]] = bytes(cell["size"])


def verify_final(data, state, layout):
    if state is None:
        return None
    root = header(data)
    native = member(data, root, "com.apple.kernel")
    providers = {}
    for item in {record["provider"] for record in state["records"].values()}:
        image = member(data, root, item)
        providers[item] = (image, function_starts(data, image))
    fixups = kernel_fixups(data, root, ordinary=True)
    names = symbols(data, native)
    records = []
    for record in state["records"].values():
        target = (record["source_target"] + state["slide"]) & MASK64
        provider, starts = providers[record["provider"]]
        if record["kind"] == "function":
            require(target in starts, "resolved import leaves its retained function entry")
        else:
            blob = span(data, provider.offset(target, record["data_bytes"]),
                        record["data_bytes"], "final provider vtable")
            require(blob[:16] == bytes(16) and blob[-8:] == bytes(8),
                    "retained vtable header or trailing ABI word changed")
        symbol = names[record["name"]][0]
        require(symbol["kind"] & 0xe == 2 and symbol["section"] == 0 and symbol["value"] == target,
                "final import symbol does not describe its resolved provider")
        metadata = {k: record[k] for k in ("kind", "function_bytes", "function_sha256", "data_bytes",
                                         "data_sha256", "address_point_addend") if k in record}
        records.append(dict(name=record["name"], provider=record["provider"], source_target=hex(record["source_target"]),
                            target=hex(target), uses=state["uses"][record["name"]], **metadata))
    for row in state["pointers"]:
        require(fixups.get(row["site"]) == (row["target"], 0, None, None, None),
                "final native import pointer target differs")
    for row in state["branches"]:
        word, = struct.unpack_from("<I", data, root.offset(row["site"], 4))
        require(word == row["word"] and _branch_target(word, row["site"]) == row["target"],
                "final native import branch target differs")
    for row in state["addresses"]:
        word, = struct.unpack_from("<I", data, root.offset(row["site"], 4))
        require(word == row["word"], "final native import address instruction changed")
        if row["kind"] == 5:
            require(_page_target(word, row["site"]) == row["target"] & ~4095,
                    "final native import ADRP target differs")
        else:
            require(_add_offset(word) == row["target"] & 4095, "final native import ADD target differs")
    for row in state["address_passthrough"]:
        require(struct.unpack_from("<I", data, root.offset(row["site"], 4))[0] == row["word"],
                "final import register MOV changed")
    actual_starts = set()
    for identifier in root.entries:
        actual_starts.update(function_starts(data, member(data, root, identifier)))
    for row in state["final_slots"]:
        require(fixups.get(row["site"]) == (row["target"], 0, None, None, None) and
                row["target"] in actual_starts, "final retained vtable slot target/ordinary ABI differs")
    cell = state["cell_section"]
    begin = layout.translate(cell["addr"])
    end = begin + cell["size"]
    require(not any(begin <= pointer[0] < end for pointer in fixups.values()),
            "final collection still references an unresolved import cell")
    require(data[root.offset(begin, cell["size"]):root.offset(begin, cell["size"]) + cell["size"]]
            == bytes(cell["size"]), "resolved import data cells were not retired")
    return dict(contract_sha256=state["contract_sha256"], source_sha256=state["source_sha256"],
                provider=state["provider"], bindings=records,
                branch_sites=len(state["branches"]), pointer_sites=len(state["pointers"]),
                address_instruction_sites=len(state["addresses"]),
                address_passthrough_sites=len(state["address_passthrough"]),
                provider_vtable_slots_verified=len(state["final_slots"]),
                all_imports_bound=True, unresolved_import_cells=0,
                conversion_roots_added=False, diagnostic_stubs_emitted=False,
                provider_runtime_qualified=False)
