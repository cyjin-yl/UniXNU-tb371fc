"""Ordinary ARM64 linker metadata needed by the later fileset assembler.

This is a native-input reader, not a provider converter or a kernel loader.
Format 6 follows Apple's dyld/include/mach-o/fixup-chains.h: a 36-bit runtime
offset, high8, seven reserved zero bits, a 12-bit next field and a bind bit.
"""
from __future__ import annotations

import struct
from arm64_lowering.macho import parse_macho

MASK64 = (1 << 64) - 1
PTR_64_OFFSET = 6


def require(value, message):
    if not value:
        raise ValueError(message)


def span(data, offset, size, label):
    require(0 <= offset <= len(data) and 0 <= size <= len(data) - offset,
            label + " is outside its containing data")
    return data[offset:offset + size]


def ordinary_native(data):
    image = parse_macho(data)
    require(image.cpu_type == 0x100000c and image.subtype_raw == 0 and image.file_type == 2,
            "expected ordinary ARM64 MH_EXECUTE")
    require(not image.blockers, "blocked Mach-O: " + "; ".join(image.blockers))
    return image


def offset_fixups(data, image=None):
    """Read format-6 rebase chains without editing or authenticating pointers.

The values match XnuPrelink's Image.fixups result contract. Only native,
fully-linked input is accepted: imports, binds and other formats are errors.
"""
    image = image or ordinary_native(data)
    command = image.chained_fixups
    require(command is not None, "native image has no chained fixups")
    blob = span(data, command["offset"], command["size"], "chained fixups")
    require(len(blob) >= 28, "truncated chained-fixups header")
    version, starts, imports, symbols, count, import_format, symbol_format = struct.unpack_from("<7I", blob)
    require(version == 0 and count == 0 and symbol_format == 0,
            "unsupported chained-fixups header or nonempty imports")
    require(28 <= starts < len(blob) and imports <= len(blob) and symbols <= len(blob),
            "chained-fixups table offsets are out of range")
    table = span(blob, starts, len(blob) - starts, "starts table")
    require(len(table) >= 4, "truncated starts table")
    segments, = struct.unpack_from("<I", table)
    require(segments <= len(image.segments), "starts table has too many segments")
    offsets = span(table, 4, 4 * segments, "segment offsets")
    bases = [s.vmaddr for s in image.segments if s.fileoff == 0 and s.filesize]
    require(len(bases) == 1, "native image has no unique header mapping")
    base, result = bases[0], {}
    for index, relative in enumerate(struct.unpack("<" + str(segments) + "I", offsets)):
        if not relative:
            continue
        require(relative >= 4 + 4 * segments, "segment starts overlaps the offset table")
        header = span(table, relative, 22, "segment starts header")
        size, page_size, fmt, segment_offset, max_pointer, pages = struct.unpack("<IHHQIH", header)
        piece = span(table, relative, size, "segment starts")
        require(fmt == PTR_64_OFFSET and page_size in (4096, 16384) and max_pointer == 0,
                "unsupported native pointer format, page size or max pointer")
        page_starts = span(piece, 22, pages * 2, "page starts")
        segment = image.segments[index]
        require(segment.vmaddr >= base and segment_offset == segment.vmaddr - base,
                "chain segment offset differs from its Mach-O segment")
        require(pages <= (segment.filesize + page_size - 1) // page_size,
                "chain pages exceed file-backed segment")
        for page, start in enumerate(struct.unpack("<" + str(pages) + "H", page_starts)):
            if start == 0xffff:
                continue
            require(not start & 0x8000, "multi-start pages are unsupported")
            offset = start
            while True:
                # ld64 deliberately permits an eight-byte kernel pointer to
                # straddle a page. Its start owns the chain page; all bytes
                # must still be backed by this segment. This is offline native
                # input, not a dyld page-in-linking eligibility check.
                require(offset % 4 == 0 and offset < page_size,
                        "chain site leaves its page or is unaligned")
                local = page * page_size + offset
                require(local + 8 <= segment.filesize, "chain site leaves file-backed segment")
                site = segment.vmaddr + local
                require(site not in result, "duplicate chained-fixup site")
                value, = struct.unpack_from("<Q", data, segment.fileoff + local)
                require(value >> 63 == 0, "native chained binds are unsupported")
                require((value >> 44) & 0x7f == 0, "nonzero reserved bits in native rebase")
                target_offset = (value & ((1 << 36) - 1)) | (((value >> 36) & 0xff) << 56)
                target = (base + target_offset) & MASK64
                result[site] = (target, 0, None, None, None)
                step = (value >> 51) & 0xfff
                if not step:
                    break
                offset += step * 4
    return result


def metadata(data):
    image = ordinary_native(data)
    split = None
    cursor = 32
    for _ in range(image.ncmds):
        command, size = struct.unpack_from("<II", data, cursor)
        if command == 0x1e:
            require(split is None and size == 16, "duplicate or malformed split-segment command")
            offset, amount = struct.unpack_from("<II", data, cursor + 8)
            blob = span(data, offset, amount, "split-segment data")
            require(blob and blob[0] == 0x7f, "expected split-segment v2 metadata")
            split = {"offset": offset, "size": amount, "version": 2}
        cursor += size
    require(split is not None, "native image has no split-segment metadata")
    fixups = offset_fixups(data, image)
    require(fixups, "native image has no rebase sites")
    return {"cpu_subtype": 0, "file_type": 2, "split_segment": split,
            "chained_fixups": image.chained_fixups, "pointer_format": PTR_64_OFFSET,
            "rebase_sites": len(fixups), "authenticated_sites": 0,
            "provider_conversion_complete": False, "boot_verified": False}
