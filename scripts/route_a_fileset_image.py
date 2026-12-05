"""Bounded Mach-O geometry and format-8 chains for kernel collections.

Fileset members use collection-absolute file offsets. They are not standalone
userland binaries and must not be admitted by changing a userland file type.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct

from route_a_fileset_native import require, span, MASK64

LC_SEGMENT_64, LC_FILESET_ENTRY, LC_CHAINED = 0x19, 0x80000035, 0x80000034
KNOWN = {LC_SEGMENT_64, LC_FILESET_ENTRY, LC_CHAINED, 2, 5, 0xb, 0x1b,
         0x1d, 0x1e, 0x26, 0x29, 0x2a, 0x2b, 0x2e, 0x32, 0x80000033}
LINKEDIT = {LC_CHAINED, 0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x2e, 0x80000033}
ZEROFILL = {1, 0xc, 0x12}
MH_NOUNDEFS, MH_IN_FILESET = 1, 0x80000000

# Keep at most one private resolved-chain view. Only immutable bytes can reuse
# it: an emitter changes bytearray chains in place and must always reread them.
_metadata_fixups = None


def name(raw):
    value, _, padding = raw.partition(b"\0")
    require(not padding.strip(b"\0"), "nonzero Mach-O name padding")
    return value.decode("ascii")


def disjoint(spans, label):
    previous = None
    for start, end in sorted((a, b) for a, b in spans if a != b):
        require(0 <= start < end <= 1 << 64, label + " overflows")
        require(previous is None or start >= previous, label + " overlap")
        previous = end


@dataclass
class Header:
    at: int
    subtype: int
    kind: int
    flags: int
    commands: dict
    segments: list
    sections: list
    entries: dict
    size: int

    @property
    def base(self):
        return next(s["va"] for s in self.segments if s["fileoff"] == self.at and s["filesize"])

    @property
    def code(self):
        require(self.kind != 12, "aggregate fileset sections do not establish instruction ownership")
        return [s for s in self.sections if s["size"] and s["flags"] & 0x80000400]

    def offset(self, address, size=1):
        found = [s["fileoff"] + address - s["va"] for s in self.segments
                 if s["va"] <= address and address + size <= s["va"] + s["filesize"]]
        require(len(found) == 1, "address has no unique file mapping: " + hex(address))
        return found[0]


def header(data, at=0, *, collection=None):
    raw = span(data, at, 32, "Mach-O header")
    magic, cpu, subtype, kind, count, size, flags, reserved = struct.unpack("<8I", raw)
    require(magic == 0xfeedfacf and cpu == 0x100000c and subtype in (0, 0x80000002, 0xc0000002, 2),
            "expected thin ARM64 kernel image")
    require(kind in (2, 11, 12) and reserved == 0 and count <= size // 8,
            "unsupported kernel Mach-O header")
    span(data, at + 32, size, "load commands")
    commands, segments, sections, entries = {}, [], [], {}
    cursor = at + 32
    for _ in range(count):
        cmd, length = struct.unpack("<II", span(data, cursor, 8, "load command"))
        require(length >= 8 and length % 8 == 0 and cursor + length <= at + 32 + size,
                "load command leaves declared span")
        require(cmd in KNOWN, "unsupported kernel load command: " + hex(cmd))
        require(cmd in (LC_SEGMENT_64, LC_FILESET_ENTRY) or cmd not in commands,
                "duplicate singleton load command")
        commands.setdefault(cmd, []).append((cursor, length))
        if cmd == LC_SEGMENT_64:
            require(length >= 72, "truncated segment command")
            label = name(data[cursor + 8:cursor + 24])
            va, vmsize, off, backed, maxprot, initprot, nsects, segflags = struct.unpack_from("<4Q4I", data, cursor + 24)
            require(length == 72 + 80 * nsects and backed <= vmsize and va + vmsize <= 1 << 64,
                    "invalid segment span")
            span(data, off, backed, "segment bytes")
            require(maxprot & ~7 == 0 and initprot & ~maxprot == 0, "invalid segment protection")
            require(label not in {s["name"] for s in segments}, "duplicate segment name")
            segment = dict(name=label, va=va, size=vmsize, fileoff=off, filesize=backed,
                           maxprot=maxprot, initprot=initprot, flags=segflags)
            segments.append(segment)
            for i in range(nsects):
                pos = cursor + 72 + 80 * i
                sectname, segname = name(data[pos:pos + 16]), name(data[pos + 16:pos + 32])
                addr, amount, fileoff, alignment, reloff, nreloc, sf, r1, r2, r3 = struct.unpack_from("<2Q8I", data, pos + 32)
                require(segname == label and va <= addr and addr + amount <= va + vmsize,
                        "section leaves containing segment")
                require(alignment <= 63 and nreloc == 0 and reloff == 0, "unsupported section relocation/alignment")
                if sf & 0xff not in ZEROFILL and amount:
                    require(fileoff == off + addr - va and fileoff + amount <= off + backed,
                            "section file/VM mappings differ")
                # A fileset's __PRELINK_TEXT,__text is an aggregate RO mapping
                # of member headers/constants; Apple still sets instruction
                # flags on it. Only member sections establish code ownership.
                if kind != 12 and sf & 0x80000400 and amount:
                    require(initprot & 4 and addr % 4 == 0 and fileoff % 4 == 0 and amount % 4 == 0
                            and sf & 0xff not in ZEROFILL, "invalid instruction section")
                sections.append(dict(name=sectname, segment=label, addr=addr, size=amount,
                                     offset=fileoff, flags=sf, reserved1=r1, reserved2=r2))
        elif cmd == LC_FILESET_ENTRY:
            require(kind == 12 and length >= 40, "invalid fileset entry command")
            va, off, string, zero = struct.unpack_from("<2Q2I", data, cursor + 8)
            require(32 <= string < length and zero == 0 and off % 4 == 0,
                    "invalid fileset entry fields")
            payload = data[cursor + string:cursor + length]
            require(b"\0" in payload, "unterminated fileset identifier")
            identifier, _, padding = payload.partition(b"\0")
            require(identifier and not padding.strip(b"\0"), "invalid fileset identifier padding")
            identifier = identifier.decode("ascii")
            require(identifier not in entries and off not in {v[1] for v in entries.values()},
                    "duplicate fileset member")
            span(data, off, 32, "fileset member header")
            entries[identifier] = (va, off)
        elif cmd in LINKEDIT:
            require(length == 16, "invalid linkedit command size")
            off, amount = struct.unpack_from("<2I", data, cursor + 8)
            span(data, off, amount, "linkedit payload")
        elif cmd == 2:
            require(length == 24, "invalid symbol table command")
            off, nsyms, stroff, strsize = struct.unpack_from("<4I", data, cursor + 8)
            span(data, off, 16 * nsyms, "symbol table")
            span(data, stroff, strsize, "string table")
        elif cmd == 0xb:
            require(length == 80, "invalid dynamic symbol table command")
            values = struct.unpack_from("<18I", data, cursor + 8)
            require(not any(values[6:12]) and not any(values[14:]),
                    "fileset member has dynamic imports/relocations")
            # Fully linked stripped kexts retain a zeroed stub/GOT indirect
            # symbol inventory even with an empty nlist symbol table.
            span(data, values[12], values[13] * 4, "indirect symbol table")
        elif cmd == 5:
            require(length == 288 and struct.unpack_from("<2I", data, cursor + 8) == (6, 68),
                    "unsupported ARM64 thread command")
        cursor += length
    require(cursor == at + 32 + size and segments, "load-command size differs")
    disjoint([(s["va"], s["va"] + s["size"]) for s in segments], "segment VM ranges")
    disjoint([(s["fileoff"], s["fileoff"] + s["filesize"]) for s in segments], "segment file ranges")
    for segment in segments:
        disjoint([(s["addr"], s["addr"] + s["size"]) for s in sections
                  if s["segment"] == segment["name"]], "section VM ranges")
    result = Header(at, subtype, kind, flags, commands, segments, sections, entries, 32 + size)
    require(result.offset(result.base, 32 + size) == at, "header is not in its complete file mapping")
    if 0xb in commands:
        values = struct.unpack_from("<18I", data, commands[0xb][0][0] + 8)
        if values[5]:
            _resolved_symbol_metadata(data, result, collection, values)
    return result


def member(data, root, identifier):
    require(identifier in root.entries, "missing fileset member: " + identifier)
    va, offset = root.entries[identifier]
    item = header(data, offset, collection=root)
    require(item.kind in (2, 11) and item.base == va and not item.entries and LC_CHAINED not in item.commands,
            "member header differs from fileset entry")
    for segment in item.segments:
        if not segment["size"]:
            continue
        owners = [s for s in root.segments if s["va"] <= segment["va"] and
                  segment["va"] + segment["size"] <= s["va"] + s["size"]]
        require(len(owners) == 1, identifier + ": member segment leaves one root mapping")
        if segment["filesize"]:
            require(root.offset(segment["va"], segment["filesize"]) == segment["fileoff"],
                    "member file/VM mapping differs from root")
    return item


def _resolved_metadata_chains(data, root):
    """An immutable input may share one chain map across its named members."""
    global _metadata_fixups
    ordinary = root.subtype == 0
    geometry = (root.at, root.size, tuple(root.commands.get(LC_CHAINED, ())),
                tuple((s["va"], s["size"], s["fileoff"], s["filesize"]) for s in root.segments))
    if type(data) is bytes and _metadata_fixups is not None:
        original, selected, shape, fixups = _metadata_fixups
        if original is data and selected == ordinary and shape == geometry:
            return fixups
    fixups = kernel_fixups(data, root, ordinary=ordinary)
    if type(data) is bytes:
        _metadata_fixups = (data, ordinary, geometry, fixups)
    return fixups


def _auth_stub_slot(data, section, index):
    """Decode the retained macOS ADRP/ADD/LDR/BRAA stub and its plain form."""
    offset = section["offset"] + index * 16
    pc = section["addr"] + index * 16
    page, add, load, branch = struct.unpack_from("<4I", data, offset)
    require(page & 0x9f00001f == 0x90000011 and add & 0xffc003ff == 0x91000231
            and load == 0xf9400230 and branch in (0xd71f0a11, 0xd61f0200),
            "unsupported named fileset stub; expected ADRP/ADD/LDR/BRAA-or-BR")
    immediate = ((page >> 5 & 0x7ffff) << 2) | (page >> 29 & 3)
    if immediate & (1 << 20):
        immediate -= 1 << 21
    return ((pc & ~0xfff) + (immediate << 12) + (add >> 10 & 0xfff)) & MASK64


def _resolved_symbol_metadata(data, item, root, values):
    """Admit retained nlist names only when the actual collection bound them.

    Apple's loader.h defines MH_NOUNDEFS in terms of undefined references, not
    the absence of nlist names. Named macOS kexts retain N_UNDF entries after
    linking. Their active pointer slots are already format-8 rebases owned by
    the collection. No dynamic relocations or chained imports are admitted.
    """
    require(root is not None and root.kind == 12 and root.at == 0 and item.kind in (2, 11)
            and item.flags & (MH_IN_FILESET | MH_NOUNDEFS) == (MH_IN_FILESET | MH_NOUNDEFS)
            and (item.base, item.at) in root.entries.values(),
            "named undefined symbols need a fully linked fileset member and its collection")
    require(2 in item.commands and LC_CHAINED not in item.commands,
            "named fileset member lacks its nlist or has independent dynamic fixups")
    pos, _ = item.commands[2][0]
    symoff, nsyms, stroff, strsize = struct.unpack_from("<4I", data, pos + 8)
    local, nlocal, external, nexternal, undefined, nundefined = values[:6]
    require(local == 0 and external == nlocal and undefined == external + nexternal
            and undefined + nundefined == nsyms,
            "named fileset symbol groups do not partition the nlist table")
    strings = span(data, stroff, strsize, "named symbol strings")
    require(strings and strings[0] == 0, "named symbol string table lacks its empty entry")
    symbols = []
    for index in range(nsyms):
        string, kind, section, description, value = struct.unpack_from("<IBBHQ", data, symoff + index * 16)
        require(0 <= string < len(strings) and strings.find(b"\0", string) >= 0,
                "named fileset symbol string leaves its table")
        symbols.append((kind, section, description, value))
        if index >= undefined:
            require(string != 0 and kind == 1 and section == 0 and value == 0
                    and description in (0xfe00, 0xfe40),
                    "unsupported retained undefined nlist metadata")
        elif kind & 0xe0:
            require(index < external, "debug symbol appears in named external definitions")
        else:
            require(bool(kind & 1) == (index >= external) and kind & 0xe in (2, 0xe),
                    "named fileset definition has an unresolved or indirect type")
            if kind & 0xe == 0xe:
                require(1 <= section <= len(item.sections), "named definition has no concrete section")
                owner = item.sections[section - 1]
                require(owner["addr"] <= value <= owner["addr"] + owner["size"],
                        "named definition leaves its section")
            else:
                require(section == 0, "absolute named definition has a section ordinal")
    indirect_offset, indirect_count = values[12:14]
    indirect = struct.unpack("<" + str(indirect_count) + "I",
                             span(data, indirect_offset, indirect_count * 4, "named indirect symbols"))
    require(indirect and all(index < nsyms and not symbols[index][0] & 0xe0 for index in indirect),
            "named indirect symbols contain an unsupported marker or nlist index")
    pointer_slots, stubs, ranges = {}, [], []
    for section in item.sections:
        kind = section["flags"] & 0xff
        if kind not in (6, 7, 8):
            continue
        stride = section["reserved2"] if kind == 8 else 8
        require(stride == (16 if kind == 8 else 8) and section["size"] % stride == 0,
                "unsupported named indirect section stride")
        count = section["size"] // stride
        first = section["reserved1"]
        require(first + count <= indirect_count, "named indirect section leaves its table")
        ranges.append((first, first + count))
        if kind == 8:
            require(section["flags"] & 0x80000400,
                    "named stub is not a declared instruction section")
            stubs.append((section, count))
        else:
            require(section["addr"] % 8 == 0, "unaligned named pointer section")
            for index in range(count):
                pointer_slots[section["addr"] + index * 8] = indirect[first + index]
    disjoint(ranges, "named indirect section indices")
    require(sum(end - start for start, end in ranges) == indirect_count,
            "named indirect symbol entries lack their actual sections")
    fixups = _resolved_metadata_chains(data, root)
    for slot in pointer_slots:
        require(slot in fixups, "named pointer has no resolved collection rebase")
        target = fixups[slot][0]
        require(any(s["va"] <= target < s["va"] + s["size"] for s in root.segments),
                "named pointer rebase leaves the collection mapping")
    for section, count in stubs:
        for index in range(count):
            slot = _auth_stub_slot(data, section, index)
            require(slot in pointer_slots and pointer_slots[slot] == indirect[section["reserved1"] + index],
                    "named stub does not load its declared resolved pointer")
            target = fixups[slot][0]
            require(target % 4 == 0 and any(s["initprot"] & 4 and s["va"] <= target < s["va"] + s["filesize"]
                                          for s in root.segments),
                    "named stub pointer does not target backed executable memory")


def function_starts(data, item):
    require(0x26 in item.commands, "member lacks function starts")
    pos, _ = item.commands[0x26][0]
    offset, size = struct.unpack_from("<2I", data, pos + 8)
    blob = span(data, offset, size, "function starts")
    result, address, cursor, terminated = set(), item.base, 0, False
    while cursor < len(blob):
        delta, shift = 0, 0
        while True:
            require(cursor < len(blob) and shift <= 63, "truncated/overflowing function-start ULEB")
            value = blob[cursor]
            cursor += 1
            require(shift < 63 or value <= 1, "overflowing function-start ULEB")
            delta |= (value & 127) << shift
            if not value & 128:
                break
            shift += 7
        if not delta:
            require(not any(blob[cursor:]), "nonzero bytes after function-start terminator")
            terminated = True
            break
        address += delta
        require(address <= MASK64 and address % 4 == 0 and address not in result and
                any(s["addr"] <= address < s["addr"] + s["size"] for s in item.code),
                "function start leaves instruction sections")
        result.add(address)
    require(terminated, "function starts lack a terminator")
    return result


def kernel_fixups(data, root=None, *, ordinary=False):
    root = root or header(data)
    require(root.kind == 12 and LC_CHAINED in root.commands, "expected chained kernel collection")
    pos, _ = root.commands[LC_CHAINED][0]
    offset, size = struct.unpack_from("<2I", data, pos + 8)
    blob = span(data, offset, size, "kernel chained fixups")
    version, starts, imports, symbols, count, import_format, symbol_format = struct.unpack("<7I", span(blob, 0, 28, "fixup header"))
    require(version == 0 and count == 0 and symbol_format == 0 and
            28 <= starts < len(blob) and imports <= len(blob) and symbols <= len(blob),
            "unsupported kernel fixup header/imports")
    table = blob[starts:]
    segments, = struct.unpack("<I", span(table, 0, 4, "fixup segment count"))
    require(segments == len(root.segments), "fixup segment count differs from root")
    offsets = struct.unpack("<" + str(segments) + "I", span(table, 4, segments * 4, "fixup offsets"))
    result, pieces = {}, []
    for segment, relative in zip(root.segments, offsets):
        if not relative:
            continue
        require(relative >= 4 + 4 * segments, "fixup segment overlaps offsets")
        amount, page_size, fmt, segment_offset, max_pointer, pages = struct.unpack("<IHHQIH", span(table, relative, 22, "segment fixups"))
        piece = span(table, relative, amount, "segment fixups")
        pieces.append((relative, relative + amount))
        require(fmt == 8 and page_size in (4096, 16384) and max_pointer == 0 and
                segment_offset == segment["va"] - root.base, "unsupported kernel chain format/mapping")
        page_starts = struct.unpack("<" + str(pages) + "H", span(piece, 22, 2 * pages, "kernel page starts"))
        require(pages <= (segment["filesize"] + page_size - 1) // page_size,
                "kernel chain pages exceed backed segment")
        for page, start in enumerate(page_starts):
            if start == 0xffff:
                continue
            require(not start & 0x8000, "multi-start kernel pages are unsupported")
            local = start
            while True:
                require(local % 4 == 0 and local < page_size and page * page_size + local + 8 <= segment["filesize"],
                        "kernel chain site leaves its page/segment")
                site = segment["va"] + page * page_size + local
                require(site not in result, "duplicate kernel chain site")
                word, = struct.unpack_from("<Q", data, segment["fileoff"] + page * page_size + local)
                target, level, diversity, addrdiv, key, step, auth = (word & 0x3fffffff, word >> 30 & 3,
                    word >> 32 & 0xffff, word >> 48 & 1, word >> 49 & 3, word >> 51 & 0xfff, word >> 63)
                require(level == 0, "unsupported cross-level kernel pointer")
                require(not ordinary or (auth, key, diversity, addrdiv) == (0, 0, 0, 0),
                        "ordinary kernel pointer retains authentication metadata")
                result[site] = (root.base + target, auth, key if auth else None,
                                diversity if auth else None, addrdiv if auth else None)
                if not step:
                    break
                local += step * 4
    disjoint(pieces, "kernel starts records")
    return result
