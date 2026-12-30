"""Real Mach-O pointer/ARM64 relocation failures, using only authored bytes."""
from pathlib import Path
from types import SimpleNamespace
import copy
import json
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import route_a_native_provider_imports as imports
from route_a_fileset_image import header
from route_a_fileset_native import offset_fixups

BASE = 0xfffffff007004000
FUNCTION = BASE + 0x2100
VTABLE = BASE + 0x2108


def branch(site, target):
    return 0x94000000 | (((target - site) // 4) & 0x3ffffff)


def adrp(site, target, register=8):
    pages = ((target & ~4095) - (site & ~4095)) // 4096
    return 0x90000000 | ((pages & 3) << 29) | ((pages >> 2 & 0x7ffff) << 5) | register


def add(target, destination=8, source=8):
    return 0x91000000 | ((target & 4095) << 10) | (source << 5) | destination


def fixture():
    data = bytearray(0x4000)
    commands = []
    sections = (
        [], [(b"__text", 0x1000, 0x20, 0x80000400)],
        [(b"__got", 0x2000, 16, 0), (b"__ra_imports", 0x2100, 40, 0),
         (b"__ra_impmeta", 0x2130, 32, 0)], [],
    )
    for index, (name, protection) in enumerate(((b"__TEXT", 1), (b"__TEXT_EXEC", 5),
                                               (b"__DATA_CONST", 3), (b"__LINKEDIT", 1))):
        items = sections[index]
        command = struct.pack("<II16s4Q4I", 0x19, 72 + 80 * len(items), name,
                              BASE + index * 4096, 4096, index * 4096, 4096,
                              protection, protection, len(items), 0)
        for section_name, offset, size, flags in items:
            command += struct.pack("<16s16s2Q8I", section_name, name, BASE + offset, size,
                                   offset, 3, 0, 0, flags, 0, 0, 0)
        commands.append(command)
    commands += [struct.pack("<4I", 0x80000034, 16, 0x3000, 72),
                 struct.pack("<4I", 0x1e, 16, 0x3100, 8)]
    raw = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 2, len(commands),
                      sum(map(len, commands)), 0x200001, 0) + b"".join(commands)
    data[:len(raw)] = raw
    struct.pack_into("<7I", data, 0x3000, 0, 28, 72, 72, 0, 0, 0)
    struct.pack_into("<5I", data, 0x301c, 4, 0, 0, 20, 0)
    struct.pack_into("<IHHQIH", data, 0x3030, 24, 4096, 6, 0x2000, 0, 1)
    struct.pack_into("<H", data, 0x3046, 0)
    struct.pack_into("<QQ", data, 0x2000, 0x2100 | (2 << 51), 0x2108)
    data[0x3100] = 0x7f
    struct.pack_into("<4I", data, 0x1000, branch(BASE + 0x1000, FUNCTION),
                     adrp(BASE + 0x1004, VTABLE + 16), add(VTABLE + 16), 0xd65f03c0)
    return data


class Layout:
    def __init__(self, native):
        self.native = native

    def translate(self, address):
        return address + (0x8000 if address < BASE + 0x2000 else 0x10000)

    def section_address(self, ordinal, offset):
        return self.native.sections[ordinal - 1]["addr"] + offset


def construction():
    data = fixture()
    native = header(data)
    layout = Layout(native)
    writer = SimpleNamespace(native=SimpleNamespace(data=data), layout=layout,
                             cache=SimpleNamespace(base=BASE), data=bytearray(0x50000),
                             native_pointers={layout.translate(k): (layout.translate(v[0]), *v[1:])
                                              for k, v in offset_fixups(data).items()})
    struct.pack_into("<3I", writer.data, 0x9000,
                     branch(BASE + 0x9000, layout.translate(FUNCTION)),
                     adrp(BASE + 0x9004, layout.translate(VTABLE + 16)),
                     add(layout.translate(VTABLE + 16)))
    state = dict(native=native, records={
        FUNCTION: dict(name="_provider_function", kind="function", cell=FUNCTION,
                       cell_bytes=8, source_target=BASE + 0x28040),
        VTABLE: dict(name="_provider_vtable", kind="vtable", cell=VTABLE,
                     cell_bytes=32, source_target=BASE + 0x301f0, address_point_addend=16),
    }, cell_section=native.sections[2])
    references = [(2, 2, 0, 3, 0), (2, 2, 8, 3, 8),
                  (7, 1, 0, 3, 0), (5, 1, 4, 3, 24), (6, 1, 8, 3, 24)]
    return writer, state, references


class NativeProviderImports(unittest.TestCase):
    def bind(self, writer, state, references):
        imports.bind(writer, state, lambda _: references, 0)

    def rejected_without_mutation(self, writer, state, references, reason):
        before = bytes(writer.data), copy.deepcopy(writer.native_pointers)
        with self.assertRaisesRegex(ValueError, reason):
            self.bind(writer, state, references)
        self.assertEqual(before, (bytes(writer.data), writer.native_pointers))

    def test_function_and_vtable_resolve_across_distinct_pages_and_low_offsets(self):
        writer, state, references = construction()
        self.bind(writer, state, references)
        self.assertEqual(writer.native_pointers[BASE + 0x12000],
                         (BASE + 0x28040, 0, None, None, None))
        self.assertEqual(writer.native_pointers[BASE + 0x12008],
                         (BASE + 0x301f0, 0, None, None, None))
        # Exact destination addresses are decoded independently from the output.
        call, page, low = struct.unpack_from("<3I", writer.data, 0x9000)
        self.assertEqual(BASE + 0x9000 + (call & 0x3ffffff) * 4, BASE + 0x28040)
        self.assertEqual(page, adrp(BASE + 0x9004, BASE + 0x30200))
        self.assertEqual(low, 0x91000000 | (0x200 << 10) | (8 << 5) | 8)
        self.assertEqual(state["uses"], {"_provider_function": 2, "_provider_vtable": 3})

    def test_default_rejects_data_import_cells_without_the_reviewed_contract(self):
        with self.assertRaisesRegex(ValueError, "require their reviewed"):
            imports.prepare(b"", fixture(), None, [], [])

    def test_unknown_contract_cannot_create_linker_definitions(self):
        with self.assertRaisesRegex(ValueError, "no reviewed identity"):
            imports.assembly(b'{"schema":"route-a-native-provider-imports-v1"}')

    def test_branch_relocation_cannot_hide_another_instruction_target(self):
        writer, state, references = construction()
        struct.pack_into("<I", writer.native.data, 0x1000, branch(BASE + 0x1000, FUNCTION + 4))
        self.rejected_without_mutation(writer, state, references, "branch disagrees")

    def test_data_is_not_callable_and_function_interiors_are_not_imports(self):
        for target_offset, reason in ((8, "branch to a provider data"), (4, "unreviewed cell interior")):
            writer, state, references = construction()
            references[2] = (7, 1, 0, 3, target_offset)
            self.rejected_without_mutation(writer, state, references, reason)

    def test_vtable_middle_cannot_alias_a_different_object(self):
        writer, state, references = construction()
        struct.pack_into("<Q", writer.native.data, 0x2008, 0x2110)
        self.rejected_without_mutation(writer, state, references, "unreviewed cell interior")

    def test_wrong_page_register_and_nonadjacent_address_pairs_are_rejected(self):
        writer, state, references = construction()
        struct.pack_into("<I", writer.native.data, 0x1008, add(VTABLE + 16, source=9))
        struct.pack_into("<I", writer.data, 0x9008, add(writer.layout.translate(VTABLE + 16), source=9))
        self.rejected_without_mutation(writer, state, references, "producer or destination")
        writer, state, references = construction()
        references.pop()
        self.rejected_without_mutation(writer, state, references, "unsupported ADRP/ADD")

    def test_single_register_move_between_page_and_add_preserves_the_producer(self):
        for destination in (19, 8):
            writer, state, references = construction()
            move = 0xaa0003e0 | destination  # MOV Xd, X0; Rn is XZR, no shift.
            struct.pack_into("<2I", writer.native.data, 0x1008, move, add(VTABLE + 16))
            struct.pack_into("<2I", writer.data, 0x9008, move,
                             add(writer.layout.translate(VTABLE + 16)))
            references[-1] = (6, 1, 12, 3, 24)
            if destination == 8:
                self.rejected_without_mutation(writer, state, references, "does not preserve")
            else:
                self.bind(writer, state, references)
                self.assertEqual(struct.unpack_from("<2I", writer.data, 0x9008),
                                 (move, add(BASE + 0x30200)))
                self.assertEqual(state["address_passthrough"], [{"site": BASE + 0x9008, "word": move}])

    def test_xzr_page_producer_does_not_produce_the_add_stack_pointer_base(self):
        writer, state, references = construction()
        struct.pack_into("<2I", writer.native.data, 0x1004,
                         adrp(BASE + 0x1004, VTABLE + 16, register=31),
                         add(VTABLE + 16, source=31))
        struct.pack_into("<2I", writer.data, 0x9004,
                         adrp(BASE + 0x9004, writer.layout.translate(VTABLE + 16), register=31),
                         add(writer.layout.translate(VTABLE + 16), source=31))
        self.rejected_without_mutation(writer, state, references, "producer or destination")

    def test_unsupported_relocation_and_branch_range_never_wrap(self):
        writer, state, references = construction()
        references[2] = (3, 1, 0, 3, 0)
        self.rejected_without_mutation(writer, state, references, "unsupported native import")
        writer, state, references = construction()
        state["records"][FUNCTION]["source_target"] += 1 << 28
        self.rejected_without_mutation(writer, state, references, "outside native B/BL range")

    def test_linker_and_native_chain_must_agree(self):
        writer, state, references = construction()
        writer.native_pointers[BASE + 0x12000] = (BASE + 0x12001, 0, None, None, None)
        self.rejected_without_mutation(writer, state, references, "rebase differs from the linker")

    def test_approved_contracts_include_24a446_and_macos27_iostorage(self):
        self.assertEqual(
            imports.APPROVED_CONTRACTS["14775fed27ee3b34c5fa72ea90b62fada1632b52e7de52ad87d6ae0d2352aa19"],
            {
                "source_sha256": "38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a",
                "provider": "com.apple.iokit.IOStorageFamily",
            },
        )
        self.assertEqual(
            imports.APPROVED_CONTRACTS["0878cdcbc73b1b6a69df7c5ac29e739268b9e734d9bc69cc5caa968c6b8b5533"],
            {
                "source_sha256": "d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9",
                "provider": "com.apple.iokit.IOStorageFamily",
            },
        )


    def test_two_named_contracts_become_one(self):
        def contract(provider, name, source="1" * 64, size=8):
            return json.dumps(dict(schema=imports.NAMED_SCHEMA, source_sha256=source, provider=provider, bindings={
                name: dict(kind="function", provider=provider, target="0x1000", function_bytes=size,
                           function_sha256="2" * 64, evidence=dict(symbol=name))})).encode()

        whole = imports.merged(contract("storage", "_b"), contract("display", "_a"))
        loaded, _ = imports.read_contract(whole)
        self.assertEqual({n: r["provider"] for n, r in loaded["bindings"].items()}, {"_a": "display", "_b": "storage"})
        self.assertEqual(imports.assembly(whole).count("__DATA_CONST,__ra_impmeta"), 1)
        for other in (contract("display", "_a", source="3" * 64), contract("storage", "_b", size=12)):
            with self.assertRaises(ValueError):
                imports.merged(contract("storage", "_b"), other)

    def test_two_register_moves_between_page_and_add_and_source_reg_rejection(self):
        # Two intervening register MOVs that neither clobber nor read the page register (X8) succeed.
        writer, state, references = construction()
        mov1 = 0xaa0003e0 | 19           # MOV X19, X0
        mov2 = 0xaa0003e0 | (1 << 16) | 20  # MOV X20, X1
        struct.pack_into("<3I", writer.native.data, 0x1008, mov1, mov2, add(VTABLE + 16))
        struct.pack_into("<3I", writer.data, 0x9008, mov1, mov2,
                         add(writer.layout.translate(VTABLE + 16)))
        references[-1] = (6, 1, 16, 3, 24)
        self.bind(writer, state, references)
        self.assertEqual(struct.unpack_from("<3I", writer.data, 0x9008),
                         (mov1, mov2, add(BASE + 0x30200)))
        self.assertEqual(state["address_passthrough"],
                         [{"site": BASE + 0x9008, "word": mov1},
                          {"site": BASE + 0x900c, "word": mov2}])

        # Reading the incomplete page register (Rm == 8) between ADRP and ADD MUST be rejected
        # for both 1-MOV (at + 8) and 2-MOV (at + 12) sequences.
        bad_read_page = 0xaa0003e0 | (8 << 16) | 19  # MOV X19, X8
        writer, state, references = construction()
        struct.pack_into("<2I", writer.native.data, 0x1008, bad_read_page, add(VTABLE + 16))
        struct.pack_into("<2I", writer.data, 0x9008, bad_read_page,
                         add(writer.layout.translate(VTABLE + 16)))
        references[-1] = (6, 1, 12, 3, 24)
        self.rejected_without_mutation(writer, state, references, "does not preserve")

        writer, state, references = construction()
        struct.pack_into("<3I", writer.native.data, 0x1008, mov1, bad_read_page, add(VTABLE + 16))
        struct.pack_into("<3I", writer.data, 0x9008, mov1, bad_read_page,
                         add(writer.layout.translate(VTABLE + 16)))
        references[-1] = (6, 1, 16, 3, 24)
        self.rejected_without_mutation(writer, state, references, "does not preserve")

    def test_named_schema_vtable_contract_validation(self):
        import hashlib, json
        # Construct minimal NAMED_SCHEMA contract with a reviewed vtable binding and verify assembly + validation.
        vtable_blob = struct.pack("<4Q", 0, 0, BASE + 0x28040, 0)
        contract_obj = {
            "schema": imports.NAMED_SCHEMA,
            "source_sha256": hashlib.sha256(b"dummy-cache").hexdigest(),
            "provider": "com.apple.iokit.IOStorageFamily",
            "bindings": {
                "__ZTV20IOBlockStorageDevice": {
                    "kind": "vtable",
                    "provider": "com.apple.iokit.IOStorageFamily",
                    "target": hex(BASE + 0x301f0),
                    "data_bytes": len(vtable_blob),
                    "data_sha256": hashlib.sha256(vtable_blob).hexdigest(),
                    "evidence": {
                        "symbol": "__ZTV20IOBlockStorageDevice",
                        "address_point_addend": 16,
                        "address_point": hex(BASE + 0x30200),
                        "entries": 4,
                        "function_slots": [
                            {"offset": 16, "site": hex(BASE + 0x30200), "target": hex(BASE + 0x28040),
                             "auth": 0, "key": None, "diversity": None, "address_diversity": None},
                        ],
                    },
                },
            },
        }
        asm = imports.assembly(json.dumps(contract_obj).encode())
        self.assertIn("__ZTV20IOBlockStorageDevice", asm)
        self.assertIn("__ra_imports", asm)
        # Validate contract schema loader accepts vtable under NAMED_SCHEMA and rejects bad addend.
        loaded, _ = imports.read_contract(json.dumps(contract_obj).encode())
        self.assertEqual(loaded["schema"], imports.NAMED_SCHEMA)
        bad = copy.deepcopy(contract_obj)
        bad["bindings"]["__ZTV20IOBlockStorageDevice"]["data_bytes"] = 16
        with self.assertRaisesRegex(ValueError, "vtable import geometry"):
            imports.assembly(json.dumps(bad).encode())
        bad_ev = copy.deepcopy(contract_obj)
        bad_ev["bindings"]["__ZTV20IOBlockStorageDevice"]["evidence"] = {"symbol": "__ZTV20IOBlockStorageDevice"}
        with self.assertRaisesRegex(ValueError, "non-empty function_slots"):
            imports.read_contract(json.dumps(bad_ev).encode())
        # Verify _storage_family_contract enforces section bounds and non-empty slots.
        import route_a_owner_ufs_root as owner_ufs
        src = Path(owner_ufs.__file__).read_text()
        self.assertIn("sec[\"addr\"] + sec[\"size\"]", src)
        self.assertIn("len(slots)", src)


if __name__ == "__main__":
    unittest.main()
