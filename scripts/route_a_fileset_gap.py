"""Open a page-aligned gap at the start of a collection's __PRELINK_TEXT.

XnuPrelink places the native kernel's __TEXT in a hole of the source
collection's __PRELINK_TEXT, between retained kexts that keep their original
addresses. XNU needs the root header at VM_KERNEL_LINK_ADDRESS, so the header
cannot move down. When no hole is large enough, this module moves everything
after the root header up by the same gap instead. The gap becomes the start of
__PRELINK_TEXT. All distances between retained members stay the same, so no
instruction changes. Only metadata that names a collection address or file
offset moves:

- root and member load commands (segments, sections, fileset entries, symbol
  tables, linkedit payload offsets, thread state);
- the targets and segment offsets of the root's format-8 chained fixups;
- kmod_info.address, which lies outside the chains (pack(4), +156);
- addresses in the __PRELINK_INFO dictionary.

The input is checked first: the collection must be flat (file offset equals
address minus base), and __PRELINK_TEXT must carry no chained fixups, so its
page starts need no new entries.
"""
from __future__ import annotations

import plistlib
import struct

from route_a_fileset_image import LC_SEGMENT_64, LC_FILESET_ENTRY, LC_CHAINED, LINKEDIT, header, kernel_fixups
from route_a_fileset_native import require, MASK64

PAGE = 0x4000
TEXT_PAGE = 0x1000
PRELINK_ADDRESS_KEYS = ("_PrelinkExecutableLoadAddr", "_PrelinkExecutableSourceAddr",
                        "_PrelinkKmodInfo", "_NativePrelinkEarlySecurityInit")
KMOD_ADDRESS = 156


def align(value, alignment=PAGE):
    return (value + alignment - 1) & -alignment


def signed64(value):
    return value - (1 << 64) if value & (1 << 63) else value


class Gap:
    """Address and file-offset translation for one gap opened at (address, offset)."""

    def __init__(self, address, offset, size):
        self.at, self.file_at, self.size = address, offset, size

    def address(self, value):
        return value + self.size if value >= self.at else value

    def offset(self, value):
        return value + self.size if value >= self.file_at else value

    def describe(self):
        return dict(address=hex(self.at), file_offset=hex(self.file_at), size=hex(self.size))


def text_used(native):
    """Bytes from native __TEXT's start to the end of its last section, as Layout.used reads them."""
    segment = next(s for s in native.segments if s["name"] == "__TEXT")
    ends = [s["va"] + s["size"] - segment["va"] for s in native.sections
            if s.get("segment") == "__TEXT" and s["size"]]
    return max(ends) if ends else segment["size"]


def needed(cache_data, closure, native):
    """The smallest gap that lets native __TEXT fit, or 0 when a hole already fits.

    Mirrors fileset_layout.Layout: the hole starts page-aligned and must hold
    the used bytes, and the mapping it leaves is whole 4 KiB pages.
    """
    root = header(cache_data)
    prelink = next(s for s in root.segments if s["name"] == "__PRELINK_TEXT")
    begin, limit = prelink["va"], prelink["va"] + prelink["size"]
    used = text_used(native)
    occupied = []
    for identifier, (_, offset) in root.entries.items():
        if identifier == "com.apple.kernel" or identifier not in closure:
            continue
        for segment in header(cache_data, offset, collection=root).segments:
            if segment["size"] and segment["name"] != "__LINKEDIT" and begin <= segment["va"] < limit:
                occupied.append((segment["va"], segment["va"] + segment["size"]))
    cursor = begin
    for start, end in sorted(occupied) + [(limit, limit)]:
        if end <= cursor:
            continue
        room = start - align(cursor)
        if align(cursor) + used <= start and room // TEXT_PAGE * TEXT_PAGE >= used:
            return 0
        cursor = max(cursor, end)
    first = min([start for start, _ in occupied] + [limit])
    return align(align(used, TEXT_PAGE) - (first - begin))


def open_gap(data, size):
    """Return (widened bytes, Gap). Raise rather than guess on any unexpected field."""
    require(size > 0 and size % PAGE == 0, "gap must be a positive multiple of 16 KiB")
    root = header(data)
    require(root.kind == 12, "gap needs a fileset")
    for segment in root.segments:
        require(segment["fileoff"] == segment["va"] - root.base, "collection is not flat")
    prelink = next(s for s in root.segments if s["name"] == "__PRELINK_TEXT")
    gap = Gap(prelink["va"], prelink["fileoff"], size)
    require(root.size <= gap.file_at, "root header lies in __PRELINK_TEXT")
    fixups = kernel_fixups(data, root)
    end = max(s["va"] + s["size"] for s in root.segments)
    require(not any(prelink["va"] <= site < prelink["va"] + prelink["size"] for site in fixups),
            "__PRELINK_TEXT carries chained fixups")
    out = bytearray(data[:gap.file_at]) + bytearray(size) + bytearray(data[gap.file_at:])

    def put(fmt, original, *values):
        struct.pack_into(fmt, out, gap.offset(original), *values)

    def in_collection(value):
        return root.base <= value < end

    symbol_tables = set()
    for at in [0] + sorted(offset for _, offset in root.entries.values()):
        item = header(data, at, collection=root)
        for command, commands in item.commands.items():
            for cursor, _ in commands:
                if command == LC_SEGMENT_64:
                    va, vmsize, fileoff, filesize = struct.unpack_from("<4Q", data, cursor + 24)
                    count, = struct.unpack_from("<I", data, cursor + 64)
                    grow = at == 0 and va == gap.at
                    if grow:
                        put("<4Q", cursor + 24, va, vmsize + size, fileoff, filesize + size)
                    else:
                        put("<4Q", cursor + 24, gap.address(va), vmsize, gap.offset(fileoff), filesize)
                    for index in range(count):
                        field = cursor + 72 + 80 * index + 32
                        address, amount, offset = struct.unpack_from("<QQI", data, field)
                        if grow and address == gap.at:
                            put("<QQI", field, address, amount + size, offset)
                        else:
                            put("<QQI", field, gap.address(address), amount,
                                gap.offset(offset) if offset else 0)
                elif command == LC_FILESET_ENTRY:
                    va, offset = struct.unpack_from("<2Q", data, cursor + 8)
                    put("<2Q", cursor + 8, gap.address(va), gap.offset(offset))
                elif command == 5:
                    # The replaced Apple kernel entry keeps an unrelocated pc outside
                    # the collection; only a pc that names a collection address moves.
                    pc, = struct.unpack_from("<Q", data, cursor + 272)
                    if in_collection(pc):
                        put("<Q", cursor + 272, gap.address(pc))
                elif command == 2:
                    symoff, count, stroff, strsize = struct.unpack_from("<4I", data, cursor + 8)
                    require(not count or symoff not in symbol_tables, "members share a symbol table")
                    symbol_tables.add(symoff)
                    put("<4I", cursor + 8, gap.offset(symoff), count, gap.offset(stroff), strsize)
                    for index in range(count):
                        symbol = symoff + 16 * index
                        kind = data[symbol + 4]
                        if not kind & 0xe0 and kind & 0x0e == 0x0e:
                            value, = struct.unpack_from("<Q", data, symbol + 8)
                            put("<Q", symbol + 8, gap.address(value))
                elif command == 0xb:
                    indirect, = struct.unpack_from("<I", data, cursor + 8 + 12 * 4)
                    if indirect:
                        put("<I", cursor + 8 + 12 * 4, gap.offset(indirect))
                elif command in LINKEDIT:
                    offset, _ = struct.unpack_from("<2I", data, cursor + 8)
                    if offset:
                        put("<I", cursor + 8, gap.offset(offset))
    # Chained fixups: segment offsets after the gap move, targets after it move.
    cursor, _ = root.commands[LC_CHAINED][0]
    blob_at, blob_size = struct.unpack_from("<2I", data, cursor + 8)
    starts, = struct.unpack_from("<I", data, blob_at + 4)
    table = blob_at + starts
    count, = struct.unpack_from("<I", data, table)
    for index in range(count):
        relative, = struct.unpack_from("<I", data, table + 4 + 4 * index)
        if relative:
            field = table + relative + 8
            segment_offset, = struct.unpack_from("<Q", data, field)
            put("<Q", field, gap.address(root.base + segment_offset) - root.base)
    for site, (target, *_) in fixups.items():
        offset = root.offset(site, 8)
        word, = struct.unpack_from("<Q", data, offset)
        moved = gap.address(target) - root.base
        require(0 <= moved < 1 << 30, "moved chain target leaves format 8")
        put("<Q", offset, word & ~0x3fffffff | moved)
    # __PRELINK_INFO: kmod_info.address, then the dictionary's own addresses.
    info = next(s for s in root.segments if s["name"] == "__PRELINK_INFO")
    xml = data[info["fileoff"]:info["fileoff"] + info["filesize"]].split(b"\0", 1)[0]
    metadata = plistlib.loads(xml)
    moved_kmods = 0
    for entry in metadata["_PrelinkInfoDictionary"]:
        kmod = entry.get("_PrelinkKmodInfo", 0) & MASK64
        if kmod and in_collection(kmod):
            field = root.offset(kmod + KMOD_ADDRESS, 8)
            value, = struct.unpack_from("<Q", data, field)
            if value:
                require(in_collection(value), "kmod_info.address leaves the collection")
                put("<Q", field, gap.address(value))
                moved_kmods += 1
        for key in PRELINK_ADDRESS_KEYS:
            value = entry.get(key, 0) & MASK64
            if in_collection(value):
                entry[key] = signed64(gap.address(value))
    stray = sorted({key for key, value in _integers(metadata)
                    if key not in PRELINK_ADDRESS_KEYS and in_collection(value & MASK64)})
    require(not stray, "prelink metadata names unknown collection addresses: " + ", ".join(stray))
    encoded = plistlib.dumps(metadata, sort_keys=False) + b"\0"
    require(len(encoded) <= info["filesize"], "moved prelink metadata exceeds its segment")
    begin = gap.offset(info["fileoff"])
    out[begin:begin + info["filesize"]] = encoded + bytes(info["filesize"] - len(encoded))
    # The moved collection must read back as the same pointers at the moved sites.
    widened = bytes(out)
    moved = kernel_fixups(widened, header(widened))
    require(moved == {gap.address(site): (gap.address(target), *rest) for site, (target, *rest) in fixups.items()},
            "moved chained fixups differ from the original")
    return widened, gap, dict(gap.describe(), chain_sites=len(fixups), kmod_addresses=moved_kmods)


def _integers(value, key=None):
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _integers(item, name)
    elif isinstance(value, list):
        for item in value:
            yield from _integers(item, key)
    elif isinstance(value, int) and not isinstance(value, bool):
        yield key, value
