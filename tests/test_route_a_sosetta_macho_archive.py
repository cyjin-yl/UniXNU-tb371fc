"""Darwin ranlib lookup must resolve symbols across all Rust archive members."""
from __future__ import annotations

import bisect
import importlib.util
from pathlib import Path
import struct
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "sosetta_macho_archive", ROOT / "scripts/sosetta_runtime/build_macho_rt.py")
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


def read_archive(raw):
    """Decode BSD members and the ranlib table independently of the writer."""
    if raw[:8] != b"!<arch>\n":
        raise AssertionError("not an ar archive")
    members = {}
    cursor = 8
    while cursor < len(raw):
        header = raw[cursor:cursor + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise AssertionError("invalid ar header")
        size = int(header[48:58])
        name_field = header[:16].rstrip()
        if not name_field.startswith(b"#1/"):
            raise AssertionError("not a BSD extended-name member")
        name_len = int(name_field[3:])
        body = raw[cursor + 60:cursor + 60 + size]
        name = body[:name_len].rstrip(b"\0")
        members[cursor] = (name, body[name_len:])
        cursor += 60 + size + size % 2
    if cursor != len(raw):
        raise AssertionError("archive size does not match members")
    name, index = members[8]
    if name != b"__.SYMDEF SORTED":
        raise AssertionError("wrong ranlib ordering contract")
    count_bytes, = struct.unpack_from("<I", index)
    strings_size, = struct.unpack_from("<I", index, 4 + count_bytes)
    strings = index[8 + count_bytes:8 + count_bytes + strings_size]
    symbols = []
    for offset in range(4, 4 + count_bytes, 8):
        string_offset, member_offset = struct.unpack_from("<II", index, offset)
        end = strings.index(b"\0", string_offset)
        symbols.append((strings[string_offset:end], member_offset))
    return members, symbols


class DarwinArchiveLookupTests(unittest.TestCase):
    def test_sorted_index_resolves_interleaved_symbols_to_their_members(self):
        # Rust core symbols sort before runtime symbols, while the externally
        # named C functions interleave across the two objects. Member-local
        # sorting produces a misleading SORTED index and binary lookup misses.
        source = [
            ("sosetta_rt.o", b"runtime-object\0", ["_z_runtime", "_m_runtime", "_sosetta_rt_emulate_rs"]),
            ("sosetta_core.o", b"core-object", ["_b_core", "_a_core", "_n_core"]),
        ]
        members, symbols = read_archive(BUILDER.build_darwin_archive(source))
        keys = [name for name, _ in symbols]
        self.assertEqual(len(symbols), 6)
        for member_name, payload, definitions in source:
            for symbol in definitions:
                key = symbol.encode()
                at = bisect.bisect_left(keys, key)
                self.assertLess(at, len(keys), f"ranlib cannot find {symbol}")
                self.assertEqual(keys[at], key, f"ranlib cannot find {symbol}")
                self.assertEqual(members[symbols[at][1]], (member_name.encode(), payload))

    def test_index_does_not_depend_on_symbol_enumeration_order(self):
        first = [("rt.o", b"123", ["_z", "_a"]), ("core.o", b"4567", ["_y", "_b"])]
        second = [(name, data, list(reversed(symbols))) for name, data, symbols in first]
        self.assertEqual(BUILDER.build_darwin_archive(first), BUILDER.build_darwin_archive(second))

    def test_no_symbols_keeps_each_object_and_valid_offsets(self):
        members, symbols = read_archive(BUILDER.build_darwin_archive([
            ("no_exports.o", b"odd", []), ("another.o", b"even", []),
        ]))
        self.assertEqual(symbols, [])
        self.assertEqual(list(members.values())[1:], [(b"no_exports.o", b"odd"), (b"another.o", b"even")])


if __name__ == "__main__":
    unittest.main()
