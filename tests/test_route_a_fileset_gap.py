"""Authored fileset bytes for the __PRELINK_TEXT gap; no Apple bytes."""
from pathlib import Path
import plistlib
import struct
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import route_a_fileset_gap as gap
import route_a_fileset_image as image

BASE = 0xfffffff007004000
CHAIN, STARTS, SYMS, STRINGS = 0x6000, 0x6400, 0x6600, 0x6700
RET = 0xd65f03c0


def signed(value):
    return value - (1 << 64)


def segment(name, offset, size, protection, *, section=None):
    command = struct.pack("<II16s4Q4I", 0x19, 152 if section else 72, name, BASE + offset, size,
                          offset, size, protection, protection, int(bool(section)), 0)
    if section:
        command += struct.pack("<16s16s2Q8I", section, name, BASE + offset, size, offset, 2, 0, 0,
                               0x80000400 if section == b"__text" else 0, 0, 0, 0)
    return command


def entry(identifier, offset):
    name = identifier.encode() + b"\0"
    size = (32 + len(name) + 7) & -8
    return struct.pack("<II2Q2I", 0x80000035, size, BASE + offset, offset, 32, 0) + name.ljust(size - 32, b"\0")


def write_header(data, offset, kind, commands):
    raw = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, kind, len(commands),
                      sum(map(len, commands)), 0x80000000 if kind != 12 else 0, 0) + b"".join(commands)
    data[offset:offset + len(raw)] = raw


def fixture(extra_metadata=None):
    """Root header page, then __PRELINK_TEXT with a kernel and one kext, as in a real boot collection."""
    data = bytearray(0x7000)
    write_header(data, 0, 12, [
        segment(b"__TEXT", 0, 0x1000, 1),
        segment(b"__PRELINK_TEXT", 0x1000, 0x2000, 1, section=b"__text"),
        segment(b"__TEXT_EXEC", 0x3000, 0x1000, 5),
        segment(b"__DATA_CONST", 0x4000, 0x1000, 1),
        segment(b"__PRELINK_INFO", 0x5000, 0x1000, 1, section=b"__info"),
        segment(b"__LINKEDIT", 0x6000, 0x1000, 1),
        struct.pack("<4I", 0x80000034, 16, CHAIN, 80),
        entry("com.apple.kernel", 0x1000), entry("org.example.provider", 0x2000),
    ])
    for offset, code, const, starts, kind in ((0x1000, 0x3000, 0x4000, STARTS, 2),
                                             (0x2000, 0x3800, 0x4800, STARTS + 0x100, 11)):
        commands = [segment(b"__TEXT", offset, 0x800, 1),
                    segment(b"__TEXT_EXEC", code, 0x100, 5, section=b"__text"),
                    segment(b"__DATA_CONST", const, 0x200, 3),
                    segment(b"__LINKEDIT", starts, 0x100, 1),
                    struct.pack("<4I", 0x26, 16, starts, 3)]
        if kind == 11:
            commands.append(struct.pack("<6I", 2, 24, SYMS, 1, STRINGS, 8))
        write_header(data, offset, kind, commands)
        struct.pack_into("<I", data, code, RET)
        uleb = code - offset
        data[starts:starts + 3] = bytes([uleb & 0x7f | 0x80, uleb >> 7, 0])
    # The kext's kmod_info.address (outside the chains) and one chained pointer to its code.
    struct.pack_into("<Q", data, 0x4800 + gap.KMOD_ADDRESS, BASE + 0x2000)
    struct.pack_into("<Q", data, 0x4900, 0x3800)
    struct.pack_into("<IBBHQ", data, SYMS, 1, 0x0f, 2, 0, BASE + 0x3800)
    data[STRINGS:STRINGS + 7] = b"\0_start"
    struct.pack_into("<7I", data, CHAIN, 0, 28, 80, 80, 0, 0, 0)
    struct.pack_into("<7I", data, CHAIN + 28, 6, 0, 0, 0, 28, 0, 0)
    struct.pack_into("<IHHQIH", data, CHAIN + 56, 24, 4096, 8, 0x4000, 0, 1)
    struct.pack_into("<H", data, CHAIN + 78, 0x900)
    provider = dict(CFBundleIdentifier="org.example.provider",
                    _PrelinkExecutableLoadAddr=signed(BASE + 0x2000), _PrelinkKmodInfo=signed(BASE + 0x4800))
    provider.update(extra_metadata or {})
    xml = plistlib.dumps(dict(_PrelinkInfoDictionary=[provider])) + b"\0"
    data[0x5000:0x5000 + len(xml)] = xml
    return bytes(data)


def native(used):
    return SimpleNamespace(segments=[dict(name="__TEXT", va=0, size=0x4000)],
                           sections=[dict(segment="__TEXT", va=0, size=used)])


class PrelinkTextGap(unittest.TestCase):
    def test_gap_moves_every_collection_address_and_no_code(self):
        data = fixture()
        closure = {"org.example.provider"}
        # One 4 KiB page is free before the kext; a hole that fits needs no gap.
        self.assertEqual(gap.needed(data, closure, native(0x800)), 0)
        self.assertEqual(gap.needed(data, closure, native(0x1800)), 0x4000)
        out, moved, report = gap.open_gap(data, 0x4000)
        self.assertEqual((report["chain_sites"], report["kmod_addresses"]), (1, 1))
        root = image.header(out)
        prelink = next(s for s in root.segments if s["name"] == "__PRELINK_TEXT")
        self.assertEqual((prelink["va"], prelink["size"], prelink["fileoff"]), (BASE + 0x1000, 0x6000, 0x1000))
        self.assertEqual(root.sections[0]["size"], 0x6000)
        provider = image.member(out, root, "org.example.provider")
        self.assertEqual(provider.base, BASE + 0x6000)
        self.assertEqual(image.function_starts(out, provider), {BASE + 0x7800})
        self.assertEqual(image.kernel_fixups(out, root),
                         {BASE + 0x8900: (BASE + 0x7800, 0, None, None, None)})
        self.assertEqual(struct.unpack_from("<Q", out, 0x8800 + gap.KMOD_ADDRESS)[0], BASE + 0x6000)
        self.assertEqual(struct.unpack_from("<Q", out, SYMS + 0x4000 + 8)[0], BASE + 0x7800)
        metadata = plistlib.loads(out[0x9000:0xa000].split(b"\0", 1)[0])["_PrelinkInfoDictionary"][0]
        self.assertEqual(metadata["_PrelinkExecutableLoadAddr"] & (1 << 64) - 1, BASE + 0x6000)
        self.assertEqual(metadata["_PrelinkKmodInfo"] & (1 << 64) - 1, BASE + 0x8800)
        self.assertEqual(out[0x1000:0x5000], bytes(0x4000))
        self.assertEqual(struct.unpack_from("<I", out, 0x7800)[0], RET)
        self.assertEqual(moved.address(BASE + 0x800), BASE + 0x800)

    def test_unknown_addresses_and_misplaced_headers_are_refused(self):
        with self.assertRaisesRegex(ValueError, "unknown collection addresses: _Other"):
            gap.open_gap(fixture(dict(_Other=signed(BASE + 0x3000))), 0x4000)
        with self.assertRaisesRegex(ValueError, "multiple of 16 KiB"):
            gap.open_gap(fixture(), 0x1000)


if __name__ == "__main__":
    unittest.main()
