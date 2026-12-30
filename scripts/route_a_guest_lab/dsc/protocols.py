"""protocols.py CACHE REPORT: repair the Objective-C protocols of a sealed, cut shared cache, in place.

The cache builder keeps one canonical definition of each protocol and points its method lists into one of the images that
define it. When the cut drops that image, the lists read as zeros: libobjc uses the canonical protocol as soon as any image that
defines it is loaded, and the protocol then has no methods (an NSXPCInterface answers "unrecognized selector").
This points such a protocol at the lists of an image that was kept, and brings the page hashes and the report up to date.
"""
import collections, hashlib, json, os, struct, sys
CACHE, REPORT = sys.argv[1:3]
os.environ["DSC"] = CACHE
import dsc
BASE, MASK, SIZE = 0x180000000, (1 << 34) - 1, 96
NAME, INHERITED, EXTENDED = 1, 2, 9
LISTS = (3, 4, 5, 6, 7)                       # instance, class, optional instance, optional class, properties
FIELDS = (INHERITED, *LISTS, EXTENDED)
cache = dsc.C()


def raw(address):
    return struct.unpack("<Q", cache.rd(address, 8))[0]


def pointer(address):                         # slide info v5: the target is the low 34 bits, the chain is above
    value = raw(address) & MASK
    return BASE + value if value else 0


def name(protocol):
    return cache.rd(pointer(protocol + 8 * NAME), 4096).split(b"\0")[0]


def dropped(protocol):
    return any((p := pointer(protocol + 8 * k)) and cache.rd(p, 8) == bytes(8) for k in LISTS)


def section(image, wanted):
    for command, data in cache.cmds(image):
        if command != 0x19:
            continue
        for at in range(72, 72 + 80 * struct.unpack_from("<I", data, 64)[0], 80):
            if data[at:at + 16].rstrip(b"\0") == wanted:
                start, size = struct.unpack_from("<2Q", data, at + 32)
                yield from range(start, start + size, 8)


kept, references = collections.defaultdict(list), []
for image, path in cache.images:
    if cache.rd(image, 4) != b"\xcf\xfa\xed\xfe":
        continue
    for slot in section(image, b"__objc_protolist"):
        kept[name(pointer(slot))].append(pointer(slot))
    references += [pointer(slot) for slot in section(image, b"__objc_protorefs")]

# The canonical protocols are one array, all with the isa of class Protocol.
isa, _ = collections.Counter(pointer(p) for p in references if p and pointer(p)).most_common(1)[0]
first = last = next(p for p in references if p and pointer(p) == isa)
while pointer(first - SIZE) == isa:
    first -= SIZE
while pointer(last) == isa:
    last += SIZE

writes, repaired, unmatched = {}, [], []
for protocol in range(first, last, SIZE):
    if not dropped(protocol) or not (own := kept.get(name(protocol))):
        continue                              # with no image that defines it, libobjc uses the program's own definition
    shape = [bool(pointer(protocol + 8 * k)) for k in FIELDS]   # a null field is not in the chain of rebases
    match = next((p for p in own if not dropped(p) and [bool(pointer(p + 8 * k)) for k in FIELDS] == shape), None)
    if match is None:
        unmatched.append(name(protocol).decode())
        continue
    for k in FIELDS:
        if shape[FIELDS.index(k)]:
            writes[protocol + 8 * k] = raw(protocol + 8 * k) & ~MASK | raw(match + 8 * k) & MASK
    repaired.append(name(protocol).decode())

pages = collections.defaultdict(set)
handles = {}
for address, value in writes.items():
    file, offset = cache.loc(address)
    handle = handles.setdefault(file, open(os.path.join(CACHE, file), "r+b"))
    handle.seek(offset)
    handle.write(struct.pack("<Q", value))
    pages[file].add(offset)

report = json.loads(open(REPORT).read())
for file, offsets in pages.items():
    handle = handles[file]
    handle.flush()
    handle.seek(0x28)
    start, _ = struct.unpack("<2Q", handle.read(16))
    handle.seek(start)
    magic, _, count, slot, at = struct.unpack(">5I", handle.read(20))
    assert (magic, count, slot) == (0xFADE0CC0, 1, 0), "expected one code directory"
    handle.seek(start + at)
    magic, length, _, _, hashes, _, _, slots, limit, size, kind, _, shift = struct.unpack(">9I4B", handle.read(40))
    assert (magic, size, kind) == (0xFADE0C02, 32, 2), "expected a SHA-256 code directory"
    for page in {offset >> shift for offset in offsets}:
        handle.seek(page << shift)
        data = handle.read(min(1 << shift, limit - (page << shift)))
        handle.seek(start + at + hashes + size * page)
        handle.write(hashlib.sha256(data).digest())
    handle.flush()
    handle.seek(start + at)
    row = next(r for r in report["files"] if r["file"] == file)
    row["cdhash"] = hashlib.sha256(handle.read(length)).hexdigest()[:40]
report["protocols"] = {"repaired": repaired, "unmatched": unmatched}
open(REPORT, "w").write(json.dumps(report, indent=2) + "\n")
print(f"{len(repaired)} protocols repaired, {len(unmatched)} have no matching kept definition; {len(writes)} pointers in {len(pages)} files")
