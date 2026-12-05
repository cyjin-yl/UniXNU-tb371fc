"""Authored named-kext metadata and resolved chains; no Apple input bytes."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import route_a_fileset_image as image
from test_route_a_fileset_collection import BASE, CHAIN, fixture as collection_fixture, segment, write_header

PROVIDER = "org.example.provider"
SYMTAB, STRINGS, INDIRECT = 0x4420, 0x4460, 0x4408


def section(label, segment_name, offset, size, flags, first=0, stride=0):
    return struct.pack("<16s16s2Q8I", label, segment_name, BASE + offset, size,
                       offset, 3, 0, 0, flags, first, stride, 0)


def named_fixture(*, ordinary=False):
    data = collection_fixture()
    code = struct.pack("<II16s4Q4I", 0x19, 232, b"__TEXT_EXEC", BASE + 0x2800,
                       0x100, 0x2800, 0x100, 5, 5, 2, 0)
    code += section(b"__stubs", b"__TEXT_EXEC", 0x2800, 16, 0x80000408, 0, 16)
    code += section(b"__text", b"__TEXT_EXEC", 0x2820, 32, 0x80000400)
    const = struct.pack("<II16s4Q4I", 0x19, 152, b"__DATA_CONST", BASE + 0x3800,
                        0x100, 0x3800, 0x100, 3, 3, 1, 0)
    const += section(b"__got", b"__DATA_CONST", 0x3800, 8, 6, 1)
    names = b"\0_local\0_provider\0_kernel_function\0_unused_direct_import\0"
    groups = (0, 1, 1, 1, 2, 2)
    dynamic = struct.pack("<20I", 0xb, 80, *groups, 0, 0, 0, 0, 0, 0, INDIRECT, 2, 0, 0, 0, 0)
    write_header(data, 0x1800, 11, [segment(b"__TEXT", 0x1800, 0x800, 1), code, const,
        segment(b"__LINKEDIT", 0x4400, 0x100, 1),
        struct.pack("<4I", 0x26, 16, 0x4400, 4),
        struct.pack("<6I", 2, 24, SYMTAB, 4, STRINGS, len(names)), dynamic])
    for at in (0, 0x1000, 0x1800):
        struct.pack_into("<I", data, at + 8, 0 if ordinary else 0x80000002)
    struct.pack_into("<I", data, 0x1800 + 24, 0x80000085)  # IN_FILESET | NOUNDEFS | DYLDLINK | TWOLEVEL.
    data[0x4400:0x4404] = b"\x80\x20\x20\0"
    struct.pack_into("<2I", data, INDIRECT, 2, 2)  # stub and GOT refer to the same N_UNDF.
    data[STRINGS:STRINGS + len(names)] = names
    symbols = ((names.index(b"_local"), 0xe, 2, 0, BASE + 0x2820),
               (names.index(b"_provider"), 0xf, 2, 0, BASE + 0x2820),
               (names.index(b"_kernel_function"), 1, 0, 0xfe00, 0),
               (names.index(b"_unused_direct_import"), 1, 0, 0xfe40, 0))
    for index, symbol in enumerate(symbols):
        struct.pack_into("<IBBHQ", data, SYMTAB + index * 16, *symbol)
    # Actual arm64e import stub: ADRP X17,+0x1000; ADD X17,X17,#0x800;
    # LDR X16,[X17]; BRAA X16,X17. Ordinary conversion changes only BRAA.
    struct.pack_into("<4I", data, 0x2800, 0xb0000011, 0x91200231, 0xf9400230,
                     0xd61f0200 if ordinary else 0xd71f0a11)
    data[0x2820:0x2840] = struct.pack("<I", 0xd503201f) * 8
    # Keep the old native rebase, then visit the actual provider GOT slot.
    struct.pack_into("<Q", data, 0x3000, 0x2000 | (0x200 << 51))
    struct.pack_into("<Q", data, 0x3800, 0x2000 | (0 if ordinary else 1 << 63))
    return data


def parsed(data):
    root = image.header(data)
    return root, image.member(data, root, PROVIDER)


class NamedFilesetImports(unittest.TestCase):
    def test_full_symbol_metadata_uses_real_stub_slot_and_zero_import_root_chain(self):
        data = named_fixture()
        root, provider = parsed(data)
        self.assertEqual(provider.flags, 0x80000085)
        self.assertEqual(image.kernel_fixups(data, root)[BASE + 0x3800][0], BASE + 0x2000)
        self.assertEqual(image.function_starts(data, provider), {BASE + 0x2800, BASE + 0x2820})
        self.assertEqual(struct.unpack_from("<I", data, CHAIN + 16)[0], 0)
        # A retained but unused N_UNDF name does not create a runtime bind.
        self.assertEqual(struct.unpack_from("<Q", data, SYMTAB + 3 * 16 + 8)[0], 0)
        # An actually used weak reference has the same resolved-slot contract.
        struct.pack_into("<H", data, SYMTAB + 2 * 16 + 6, 0xfe40)
        parsed(data)

    def test_ordinary_br_stub_retains_same_resolved_target(self):
        data = named_fixture(ordinary=True)
        root, _ = parsed(bytes(data))
        self.assertEqual(image.kernel_fixups(data, root, ordinary=True)[BASE + 0x3800],
                         (BASE + 0x2000, 0, None, None, None))

    def test_stub_cannot_change_its_slot_symbol_index_or_branch_shape(self):
        mutations = ((0x2804, 0x91202231),  # ADD addresses the next, undeclared GOT slot.
                     (INDIRECT + 4, 3),     # A different valid N_UNDF name cannot replace the stub's slot.
                     (INDIRECT, 4),         # Index outside nlist.
                     (INDIRECT, 0x80000000),
                     (0x280c, 0xd63f0200))  # BLR is not either reviewed stub form.
        for offset, value in mutations:
            data = named_fixture()
            struct.pack_into("<I", data, offset, value)
            with self.subTest(offset=hex(offset), value=hex(value)), self.assertRaises(ValueError):
                parsed(data)
        data = named_fixture()
        root, provider = parsed(data)
        stub_flags = provider.commands[0x19][1][0] + 72 + 64
        struct.pack_into("<I", data, stub_flags, 8)  # It must remain an instruction section.
        with self.assertRaises(ValueError):
            image.member(data, root, PROVIDER)

    def test_actual_got_chain_cannot_be_missing_or_target_data_or_unmapped_memory(self):
        for native_word, got_target in ((0x2000, 0x2000),
                                        (0x2000 | (0x200 << 51), 0x3800),
                                        (0x2000 | (0x200 << 51), 0x800000)):
            data = named_fixture()
            struct.pack_into("<Q", data, 0x3000, native_word)
            struct.pack_into("<Q", data, 0x3800, got_target)
            with self.subTest(native_word=native_word, got_target=got_target), self.assertRaises(ValueError):
                parsed(data)

    def test_real_dynamic_imports_and_external_or_local_relocations_stay_rejected(self):
        for field in (None, 14, 15, 16, 17):
            data = named_fixture()
            root, provider = parsed(data)
            if field is None:
                struct.pack_into("<I", data, CHAIN + 16, 1)
            else:
                command = provider.commands[0xb][0][0]
                struct.pack_into("<I", data, command + 8 + 4 * field, 1)
            with self.subTest(field=field), self.assertRaises(ValueError):
                image.member(data, root, PROVIDER)

    def test_named_undefined_metadata_needs_the_collection_and_noundefs_flag(self):
        data = named_fixture()
        with self.assertRaises(ValueError):
            image.header(data, 0x1800)
        struct.pack_into("<I", data, 0x1800 + 24, 0x80000084)
        with self.assertRaises(ValueError):
            parsed(data)

    def test_undefined_record_cannot_be_common_or_section_defined_or_untyped(self):
        for within, fmt, value in ((8, "<Q", 1), (5, "<B", 1), (4, "<B", 0), (6, "<H", 0)):
            data = named_fixture()
            struct.pack_into(fmt, data, SYMTAB + 2 * 16 + within, value)
            with self.subTest(within=within, value=value), self.assertRaises(ValueError):
                parsed(data)

    def test_indirect_section_range_cannot_overlap_or_leave_entries_unowned(self):
        for index, value in ((2, 0), (1, 2)):
            data = named_fixture()
            root, provider = parsed(data)
            # reserved1 is at +68 in the section record.
            command = provider.commands[0x19][index][0]
            struct.pack_into("<I", data, command + 72 + 68, value)
            with self.subTest(segment_index=index, value=value), self.assertRaises(ValueError):
                image.member(data, root, PROVIDER)

    def test_mutable_source_change_cannot_reuse_a_previous_chain_validation(self):
        data = named_fixture()
        parsed(data)
        struct.pack_into("<Q", data, 0x3800, 0x800000)
        with self.assertRaises(ValueError):
            parsed(data)
        good = bytes(named_fixture())
        parsed(good)
        bad = bytearray(good)
        struct.pack_into("<Q", bad, 0x3800, 0x800000)
        with self.assertRaises(ValueError):
            parsed(bytes(bad))


if __name__ == "__main__":
    unittest.main()
