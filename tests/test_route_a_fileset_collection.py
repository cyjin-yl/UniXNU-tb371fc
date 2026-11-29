"""Authored collection boundaries; no Apple bytes and no guest success claims."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_route_a_fileset as build
import load_route_a_fileset as load
import route_a_fileset_image as image
from route_a_fileset_providers import apply_edits

BASE = 0xfffffff007004000
CHAIN = 0x4800
SEG_STARTS = CHAIN + 48


def segment(name, offset, size, protection, *, maximum=None, instruction=False):
    maximum = protection if maximum is None else maximum
    command = struct.pack("<II16s4Q4I", 0x19, 152 if instruction else 72, name,
                          BASE + offset, size, offset, size, maximum, protection,
                          int(instruction), 0)
    if instruction:
        command += struct.pack("<16s16s2Q8I", b"__text", name, BASE + offset, size,
                               offset, 2, 0, 0, 0x80000400, 0, 0, 0)
    return command


def thread(entry):
    data = bytearray(288)
    struct.pack_into("<4I", data, 0, 5, 288, 6, 68)
    struct.pack_into("<Q", data, 272, entry)
    return bytes(data)


def entry(identifier, offset):
    name = identifier.encode() + b"\0"
    size = (32 + len(name) + 7) & -8
    return struct.pack("<II2Q2I", 0x80000035, size, BASE + offset, offset, 32, 0) + name.ljust(size - 32, b"\0")


def write_header(data, offset, kind, commands):
    raw = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, kind, len(commands),
                      sum(map(len, commands)), 0x80000000 if kind != 12 else 0, 0) + b"".join(commands)
    data[offset:offset + len(raw)] = raw


def fixture(*, member_const_name=b"__DATA_CONST", member_const_protection=3,
            member_const_maximum=3, root_const_maximum=1):
    """Root header, kernel, and kext have distinct bases in five mapped pages."""
    data = bytearray(0x5000)
    write_header(data, 0, 12, [
        # This real format convention deliberately has instruction flags on a
        # read-only aggregate. It cannot establish ownership of instructions.
        segment(b"__PRELINK_TEXT", 0, 0x2000, 1, instruction=True),
        segment(b"__TEXT_EXEC", 0x2000, 0x1000, 5),
        segment(b"__DATA_CONST", 0x3000, 0x1000, 1, maximum=root_const_maximum),
        segment(b"__LINKEDIT", 0x4000, 0x1000, 1),
        thread(BASE + 0x2000),
        struct.pack("<4I", 0x80000034, 16, CHAIN, 72),
        entry("com.apple.kernel", 0x1000), entry("org.example.provider", 0x1800),
    ])
    for offset, code, const, link, kind in ((0x1000, 0x2000, 0x3000, 0x4000, 2),
                                          (0x1800, 0x2800, 0x3800, 0x4400, 11)):
        commands = [segment(b"__TEXT", offset, 0x800, 1),
                    segment(b"__TEXT_EXEC", code, 0x100, 5, instruction=True),
                    segment(member_const_name if kind == 11 else b"__DATA_CONST", const, 0x100,
                            member_const_protection if kind == 11 else 3,
                            maximum=member_const_maximum if kind == 11 else 3),
                    segment(b"__LINKEDIT", link, 0x100, 1),
                    struct.pack("<4I", 0x26, 16, link, 3)]
        if kind == 2:
            commands.append(thread(BASE + code))
        write_header(data, offset, kind, commands)
        struct.pack_into("<I", data, code, 0xd65f03c0)
        data[link:link + 3] = b"\x80\x20\0"  # member base + 0x1000, terminator
    struct.pack_into("<7I", data, CHAIN, 0, 28, 72, 72, 0, 0, 0)
    struct.pack_into("<5I", data, CHAIN + 28, 4, 0, 0, 20, 0)
    struct.pack_into("<IHHQIH", data, SEG_STARTS, 24, 4096, 8, 0x3000, 0, 1)
    struct.pack_into("<H", data, SEG_STARTS + 22, 0)
    struct.pack_into("<Q", data, 0x3000, 0x2000)
    return data


class CollectionGeometry(unittest.TestCase):
    def test_absolute_member_offsets_and_distinct_kernel_base(self):
        data = fixture(); root = image.header(data)
        kernel = image.member(data, root, "com.apple.kernel")
        provider = image.member(data, root, "org.example.provider")
        self.assertEqual((root.base, kernel.base, provider.base), (BASE, BASE + 0x1000, BASE + 0x1800))
        self.assertEqual(provider.offset(BASE + 0x2800, 4), 0x2800)
        self.assertEqual(image.function_starts(data, provider), {BASE + 0x2800})
        strict, facts = load.collection(data)
        self.assertEqual(strict["metadata"]["load_contract"],
                         dict(virtual_base=BASE, memory_span=0x5000, entry_offset=0x2000))
        self.assertEqual(facts["chained_pointer_count"], 1)
        self.assertFalse(facts["fixups_applied_by_loader"])
        self.assertEqual(facts["fixups_owned_by"], "XNU arm_init")

    def test_read_only_aggregate_never_establishes_code_ownership(self):
        data = fixture(); root = image.header(data)
        with self.assertRaisesRegex(ValueError, "aggregate fileset"):
            _ = root.code
        provider = image.member(data, root, "org.example.provider")
        self.assertEqual([s["addr"] for s in provider.code], [BASE + 0x2800])
        command, _ = provider.commands[0x19][1]
        struct.pack_into("<2I", data, command + 56, 1, 1)
        with self.assertRaisesRegex(ValueError, "invalid instruction section"):
            image.member(data, root, "org.example.provider")

    def test_data_const_exception_does_not_grant_other_permissions(self):
        self.assertTrue(load.collection(fixture())[1]["ordinary_arm64"])
        mutations = [dict(member_const_name=b"__DATA"),
                     dict(member_const_protection=7, member_const_maximum=7),
                     dict(member_const_protection=5, member_const_maximum=5),
                     dict(member_const_maximum=7), dict(root_const_maximum=3)]
        for change in mutations:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "permissions absent"):
                load.collection(fixture(**change))

    def test_member_cannot_reinterpret_offsets_as_relative(self):
        data = fixture(); root = image.header(data); provider = image.member(data, root, "org.example.provider")
        command, _ = provider.commands[0x19][1]
        struct.pack_into("<Q", data, command + 40, 0x1000)
        with self.assertRaises(ValueError):
            image.member(data, root, "org.example.provider")

    def test_entry_cannot_disagree_with_embedded_kernel(self):
        data = fixture(); root = image.header(data)
        command, _ = root.commands[5][0]
        struct.pack_into("<Q", data, command + 272, BASE + 0x2004)
        with self.assertRaisesRegex(ValueError, "entries differ"):
            load.collection(data)

    def test_indexed_header_address_and_member_mapping_must_agree(self):
        data = fixture(); root = image.header(data)
        command, _ = root.commands[0x80000035][1]
        struct.pack_into("<Q", data, command + 8, BASE + 0x1804)
        with self.assertRaisesRegex(ValueError, "member header differs"):
            load.collection(data)

    def test_function_start_is_bounded_by_member_code_and_terminator(self):
        data = fixture(); root = image.header(data); provider = image.member(data, root, "org.example.provider")
        command, _ = provider.commands[0x26][0]
        struct.pack_into("<I", data, command + 12, 4)
        data[0x4403] = 1
        with self.assertRaisesRegex(ValueError, "after function-start terminator"):
            image.function_starts(data, provider)
        data[0x4400:0x4404] = b"\x80\x10\0\0"  # points at read-only header/constants
        with self.assertRaisesRegex(ValueError, "leaves instruction sections"):
            image.function_starts(data, provider)


class ChainAndProofBoundaries(unittest.TestCase):
    def test_early_initializer_rejects_void_callee_and_unreviewed_provider(self):
        for request in ({build.AMFI_PROVIDER: 0xfffffe00092549f4},
                        {"org.example.provider": build.AMFI_INITIALIZER}):
            with self.subTest(request=request), self.assertRaisesRegex(ValueError, "ABI identity"):
                build.review_early_security(b"", None, set(request), request)

    def test_early_initializer_requires_exact_source_image(self):
        self.assertEqual(build.review_early_security(b"", None, set(), {}), {})
        with self.assertRaisesRegex(ValueError, "source identity"):
            build.review_early_security(fixture(), None, {build.AMFI_PROVIDER},
                                       {build.AMFI_PROVIDER: build.AMFI_INITIALIZER})

    def test_plain_conversion_preserves_targets_and_four_byte_next_stride(self):
        data = fixture()
        struct.pack_into("<Q", data, 0x3000, 0x2000 | (2 << 51) | (1 << 63) |
                         (0xabcd << 32) | (1 << 48) | (2 << 49))
        struct.pack_into("<Q", data, 0x3008, 0x2080 | (1 << 63) | (3 << 49))
        with self.assertRaisesRegex(ValueError, "authentication metadata"):
            load.collection(data)
        report = build.clear_authentication(data)
        self.assertEqual(report["authenticated_sites_removed"], 2)
        self.assertEqual(struct.unpack_from("<Q", data, 0x3000)[0], 0x2000 | (2 << 51))
        self.assertEqual(image.kernel_fixups(data, ordinary=True), {
            BASE + 0x3000: (BASE + 0x2000, 0, None, None, None),
            BASE + 0x3008: (BASE + 0x2080, 0, None, None, None)})

    def test_chain_levels_and_page_escapes_are_rejected(self):
        for value in (1 << 30, 0x400 << 51):
            data = fixture(); struct.pack_into("<Q", data, 0x3000, value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                image.kernel_fixups(data)
        data = fixture(); struct.pack_into("<H", data, SEG_STARTS + 22, 0xffc)
        with self.assertRaisesRegex(ValueError, "leaves its page/segment"):
            image.kernel_fixups(data)

    def test_provider_edit_requires_exact_proved_word(self):
        original = bytearray(struct.pack("<2I", 0xd65f0fff, 0xd503201f))
        edit = dict(offset=0, before=0xd65f0fff, after=0xd65f03c0)
        data = bytearray(original); apply_edits(data, [edit])
        self.assertEqual(data, struct.pack("<2I", 0xd65f03c0, 0xd503201f))
        with self.assertRaisesRegex(ValueError, "changed between proof"):
            apply_edits(data, [edit])
        for changes in ([edit, edit], [dict(edit, offset=2)], [dict(edit, offset=8)]):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "out-of-bounds"):
                apply_edits(bytearray(original), changes)


if __name__ == "__main__":
    unittest.main()
